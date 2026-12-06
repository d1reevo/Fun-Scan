use std::collections::HashSet;
use std::fs;
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::DeflateDecoder;
use rayon::prelude::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::models::{
    ScannerFinding, ScannerModCapability, ScannerModEntry, ScannerStats, ScannerTimelineEvent,
    Severity,
};
use crate::rules::RuleEngine;
use crate::scanners::filesystem::DiscoveredJar;

const MAX_JAR_BYTES: u64 = 120 * 1024 * 1024;
const MAX_ENTRY_READ_BYTES: usize = 8 * 1024 * 1024;

const COMBAT_CHEAT_TOKENS: &[&str] = &[
    "killaura",
    "triggerbot",
    "aimbot",
    "aimassist",
    "autocrit",
    "expandhitbox",
    "reachhack",
    "velocityhack",
    "antiknockback",
    "crithelper",
];

const AUTOMATION_CHEAT_TOKENS: &[&str] = &[
    "autototem",
    "elytraswap",
    "elytratarget",
    "cheststealer",
    "inventorywalk",
    "guimove",
    "scaffoldwalk",
    "nobadpackets",
    "autobuy",
    "auctionhelper",
    "baritone",
];

const VISUAL_CHEAT_TOKENS: &[&str] = &[
    "playeresp",
    "storageesp",
    "chestesp",
    "blockesp",
    "tracersmod",
    "freecam",
    "wallhack",
    "xrayhack",
];

const FRAMEWORK_CHEAT_TOKENS: &[&str] = &[
    "clickgui",
    "hudeditor",
    "modulemanager",
    "commandmanager",
    "altmanager",
    "friendmanager",
];

const POPULAR_LEGIT_MOD_IDS: &[&str] = &[
    "sodium",
    "lithium",
    "iris",
    "modmenu",
    "ferritecore",
    "entityculling",
    "appleskin",
    "cloth-config",
    "fabric-api",
    "immediatelyfast",
    "lambdynamiclights",
    "visuality",
    "reeses-sodium-options",
    "sodium-extra",
    "starlight",
];

#[derive(Debug, Default)]
struct BytecodeCheatAnalysis {
    detected_families: Vec<(&'static str, Vec<String>)>,
    matched_tokens: Vec<String>,
    class_utf8_hit_count: usize,
}

fn detect_bytecode_cheat_modules(
    class_utf8_samples: &[String],
    entry_names: &[String],
    mixin_configs: &[String],
    mixin_packages: &[String],
) -> BytecodeCheatAnalysis {
    let mut combat_hits: Vec<String> = Vec::new();
    let mut automation_hits: Vec<String> = Vec::new();
    let mut visual_hits: Vec<String> = Vec::new();
    let mut framework_hits: Vec<String> = Vec::new();
    let mut seen_tokens: HashSet<&'static str> = HashSet::new();

    let mut scan_text = |text: &str| {
        let lower = text.to_ascii_lowercase();
        for &tok in COMBAT_CHEAT_TOKENS {
            if lower.contains(tok) && seen_tokens.insert(tok) {
                combat_hits.push(tok.to_string());
            }
        }
        for &tok in AUTOMATION_CHEAT_TOKENS {
            if lower.contains(tok) && seen_tokens.insert(tok) {
                automation_hits.push(tok.to_string());
            }
        }
        for &tok in VISUAL_CHEAT_TOKENS {
            if lower.contains(tok) && seen_tokens.insert(tok) {
                visual_hits.push(tok.to_string());
            }
        }
        for &tok in FRAMEWORK_CHEAT_TOKENS {
            if lower.contains(tok) && seen_tokens.insert(tok) {
                framework_hits.push(tok.to_string());
            }
        }
    };

    for sample in class_utf8_samples {
        scan_text(sample);
    }
    for entry in entry_names {
        let lower = entry.to_ascii_lowercase();
        if lower.ends_with(".class") || lower.contains("mixin") {
            scan_text(entry);
        }
    }
    for cfg in mixin_configs {
        scan_text(cfg);
    }
    for pkg in mixin_packages {
        scan_text(pkg);
    }

    let mut detected_families = Vec::new();
    let mut matched_tokens = Vec::new();

    if !combat_hits.is_empty() {
        matched_tokens.extend(combat_hits.iter().cloned());
        detected_families.push((
            "Боевые модули (KillAura / TriggerBot / AimBot / HitBox)",
            combat_hits,
        ));
    }
    if !automation_hits.is_empty() {
        matched_tokens.extend(automation_hits.iter().cloned());
        detected_families.push((
            "Чит-автоматизация (AutoTotem / AutoBuy / ElytraSwap / GuiMove / Baritone)",
            automation_hits,
        ));
    }
    if !visual_hits.is_empty() {
        matched_tokens.extend(visual_hits.iter().cloned());
        detected_families.push((
            "Визуальные читы (ESP / Tracers / FreeCam / WallHack)",
            visual_hits,
        ));
    }

    let has_concrete_cheat = !detected_families.is_empty();
    let has_core_framework_token = framework_hits.iter().any(|t| {
        matches!(
            t.as_str(),
            "clickgui" | "modulemanager" | "altmanager" | "friendmanager"
        )
    });
    let framework_confirmed = (has_concrete_cheat && !framework_hits.is_empty())
        || (framework_hits.len() >= 2 && has_core_framework_token);

    if framework_confirmed {
        matched_tokens.extend(framework_hits.iter().cloned());
        detected_families.push((
            "Интерфейс и ядро чит-клиента (ClickGUI / ModuleManager)",
            framework_hits,
        ));
    }

    let class_utf8_hit_count = if matched_tokens.is_empty() {
        0
    } else {
        class_utf8_samples
            .iter()
            .filter(|sample| {
                let lower = sample.to_ascii_lowercase();
                matched_tokens.iter().any(|tok| lower.contains(tok.as_str()))
            })
            .count()
    };

    BytecodeCheatAnalysis {
        detected_families,
        matched_tokens,
        class_utf8_hit_count,
    }
}

#[derive(Debug, Clone)]
pub struct LocalRecoveredEntry {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Default)]
struct ParsedManifest {
    mod_id: Option<String>,
    name: Option<String>,
    version: Option<String>,
    loader: Option<String>,
    mixin_configs: Vec<String>,
    manifest_mf_flags: Vec<String>,
}

#[derive(Debug)]
struct AnalyzedJarOutcome {
    from_mods_dir: bool,
    mod_entry: ScannerModEntry,
    findings: Vec<ScannerFinding>,
    timeline: Vec<ScannerTimelineEvent>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u16_be(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Recovers entries from malformed/stripped-Central-Directory JAR archives (e.g. `clampss`)
/// by scanning raw `PK\x03\x04` local file headers.
pub fn recover_local_zip_entries(bytes: &[u8]) -> Vec<LocalRecoveredEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut total_uncompressed = 0usize;
    const MAX_RECOVERED_TOTAL: usize = 32 * 1024 * 1024;
    const MAX_RECOVERED_ENTRIES: usize = 8_000;

    while pos + 30 <= bytes.len() && out.len() < MAX_RECOVERED_ENTRIES {
        let Some(rel) = bytes[pos..].windows(4).position(|w| w == [0x50, 0x4b, 0x03, 0x04]) else {
            break;
        };
        let hdr = pos + rel;
        if hdr + 30 > bytes.len() {
            break;
        }
        let version_needed = read_u16_le(bytes, hdr + 4).unwrap_or(999);
        let flags = read_u16_le(bytes, hdr + 6).unwrap_or(0);
        let method = read_u16_le(bytes, hdr + 8).unwrap_or(999);
        let comp_size = read_u32_le(bytes, hdr + 18).unwrap_or(0) as usize;
        let name_len = read_u16_le(bytes, hdr + 26).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, hdr + 28).unwrap_or(0) as usize;

        if version_needed > 63 || !matches!(method, 0 | 8) || name_len == 0 || name_len > 1024 {
            pos = hdr + 4;
            continue;
        }

        let name_start = hdr + 30;
        let data_start = name_start.saturating_add(name_len).saturating_add(extra_len);
        if data_start > bytes.len() {
            pos = hdr + 4;
            continue;
        }

        let raw_name = &bytes[name_start..name_start + name_len];
        let name = String::from_utf8_lossy(raw_name).to_string();
        if name.chars().any(|c| c.is_control()) {
            pos = hdr + 4;
            continue;
        }

        // Determine payload end: use comp_size if valid; if bit 3 (data descriptor) and comp_size == 0,
        // scan forward until the next PK\x07\x08 or PK\x03\x04 / PK\x01\x02 / PK\x05\x06 signature.
        let data_end = if comp_size > 0 && data_start + comp_size <= bytes.len() {
            data_start + comp_size
        } else if (flags & 0x08) != 0 {
            let mut scan = data_start;
            let mut found_end = bytes.len();
            while scan + 4 <= bytes.len() {
                let sig = &bytes[scan..scan + 4];
                if sig == [0x50, 0x4b, 0x07, 0x08]
                    || sig == [0x50, 0x4b, 0x03, 0x04]
                    || sig == [0x50, 0x4b, 0x01, 0x02]
                    || sig == [0x50, 0x4b, 0x05, 0x06]
                {
                    found_end = scan;
                    break;
                }
                scan += 1;
            }
            found_end
        } else {
            data_start
        };

        let payload_slice = &bytes[data_start..data_end];
        let mut decoded = Vec::new();
        let should_decode = is_metadata_or_inspectable(&name)
            && payload_slice.len() <= MAX_ENTRY_READ_BYTES
            && total_uncompressed < MAX_RECOVERED_TOTAL;

        if should_decode && !payload_slice.is_empty() {
            if method == 0 {
                let take = payload_slice.len().min(MAX_ENTRY_READ_BYTES);
                decoded.extend_from_slice(&payload_slice[..take]);
            } else if method == 8 {
                let mut dec = DeflateDecoder::new(payload_slice);
                let mut limited = dec.by_ref().take(MAX_ENTRY_READ_BYTES as u64);
                let _ = limited.read_to_end(&mut decoded);
            }
            total_uncompressed = total_uncompressed.saturating_add(decoded.len());
        }

        out.push(LocalRecoveredEntry {
            name,
            data: decoded,
        });

        pos = data_end.max(hdr + 4);
    }

    out
}

fn is_metadata_or_inspectable(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "fabric.mod.json"
            | "quilt.mod.json"
            | "mcmod.info"
            | "meta-inf/mods.toml"
            | "meta-inf/neoforge.mods.toml"
            | "meta-inf/manifest.mf"
    ) || lower.ends_with(".json")
        || lower.ends_with(".class")
}

fn parse_fabric_or_quilt_json(path_lower: &str, text: &str, out: &mut ParsedManifest) {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return;
    };
    if path_lower == "quilt.mod.json" {
        if let Some(loader) = val.get("quilt_loader") {
            out.mod_id = loader
                .get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            out.version = loader
                .get("version")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            out.name = loader
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            out.loader = Some("Quilt".to_string());
        }
        collect_mixins_value(val.get("mixin"), &mut out.mixin_configs);
    } else if path_lower == "mcmod.info" {
        let entry = if let Some(arr) = val.as_array() {
            arr.first()
        } else {
            val.get("modList")
                .and_then(|l| l.as_array())
                .and_then(|arr| arr.first())
                .or(Some(&val))
        };
        if let Some(obj) = entry {
            out.mod_id = obj
                .get("modid")
                .or_else(|| obj.get("id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            out.name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            out.version = obj
                .get("version")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            out.loader = Some("Forge".to_string());
        }
    } else {
        out.mod_id = val
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        out.name = val
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        out.version = val
            .get("version")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        out.loader = Some("Fabric".to_string());
        collect_mixins_value(val.get("mixins"), &mut out.mixin_configs);
    }
}

fn collect_mixins_value(val: Option<&Value>, out: &mut Vec<String>) {
    let Some(v) = val else {
        return;
    };
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                } else if let Some(s) = item.get("config").and_then(|c| c.as_str()) {
                    out.push(s.to_string());
                }
            }
        }
        _ => {}
    }
}

fn parse_mods_toml(path_lower: &str, text: &str, out: &mut ParsedManifest) {
    out.loader = Some(if path_lower.contains("neoforge") {
        "NeoForge".to_string()
    } else {
        "Forge".to_string()
    });

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
            if val.is_empty() {
                continue;
            }
            match key {
                "modId" if out.mod_id.is_none() => out.mod_id = Some(val),
                "displayName" if out.name.is_none() => out.name = Some(val),
                "version" if out.version.is_none() => out.version = Some(val),
                "config" if val.ends_with(".json") => out.mixin_configs.push(val),
                _ => {}
            }
        }
    }
}

fn parse_manifest_mf(text: &str, out: &mut ParsedManifest) {
    let mut logical_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(last) = logical_lines.last_mut() {
                last.push_str(cont.trim_end());
                continue;
            }
        }
        logical_lines.push(line.trim_end().to_string());
    }

    for line in logical_lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("MixinConfigs") && !val.is_empty() {
                for cfg in val.split(',') {
                    let c = cfg.trim();
                    if !c.is_empty() {
                        out.mixin_configs.push(c.to_string());
                    }
                }
            } else if key.eq_ignore_ascii_case("Fabric-Loom-Client-Only-Entries")
                || key.eq_ignore_ascii_case("Premain-Class")
                || key.eq_ignore_ascii_case("Agent-Class")
                || key.eq_ignore_ascii_case("TweakClass")
            {
                out.manifest_mf_flags.push(format!("{key}: {val}"));
            } else if key.eq_ignore_ascii_case("Implementation-Title") && out.name.is_none() {
                out.name = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("Implementation-Version") && out.version.is_none() {
                out.version = Some(val.to_string());
            }
        }
    }
}

/// Extracts UTF-8 constant pool entries from a Java `.class` file (`0xCAFEBABE`) safely.
fn extract_class_utf8_strings(bytes: &[u8]) -> Vec<String> {
    if bytes.len() < 10 || read_u32_be(bytes, 0) != Some(0xCAFEBABE) {
        return Vec::new();
    }
    let cp_count = read_u16_be(bytes, 8).unwrap_or(0) as usize;
    if cp_count <= 1 || cp_count > 65_535 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut off = 10usize;
    let mut idx = 1usize;

    while idx < cp_count && off < bytes.len() {
        let tag = bytes[off];
        off += 1;
        match tag {
            1 => {
                let Some(len) = read_u16_be(bytes, off) else {
                    break;
                };
                off += 2;
                let len = len as usize;
                if off + len > bytes.len() {
                    break;
                }
                if (3..=240).contains(&len) {
                    if let Ok(s) = std::str::from_utf8(&bytes[off..off + len]) {
                        out.push(s.to_string());
                    }
                }
                off += len;
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => off += 4,
            5 | 6 => {
                off += 8;
                idx += 1; // Long / Double consume 2 constant pool slots
            }
            7 | 8 | 16 | 19 | 20 => off += 2,
            15 => off += 3,
            _ => break,
        }
        idx += 1;
    }

    out
}

fn is_embedded_binary_name(lower: &str) -> bool {
    lower.ends_with(".dll")
        || lower.ends_with(".so")
        || lower.ends_with(".dylib")
        || lower.ends_with(".exe")
        || lower.ends_with(".dvm")
        || lower.ends_with(".dbd")
        || lower.ends_with(".onnx")
        || lower.ends_with(".ps1")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
}

fn is_safe_standard_native(lower: &str) -> bool {
    let base = lower.rsplit('/').next().unwrap_or(lower);
    matches!(
        base,
        "discord-rpc.dll"
            | "libdiscord-rpc.so"
            | "libdiscord-rpc.dylib"
            | "harfbuzz.dll"
            | "jnidispatch.dll"
            | "libjnidispatch.so"
            | "jffi-1.2.dll"
    )
}

fn analyze_single_jar(item: &DiscoveredJar, rules: &RuleEngine) -> Option<AnalyzedJarOutcome> {
    let path_str = item.path.to_string_lossy().to_string();
    let filename = item
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown.jar")
        .to_string();

    let meta = fs::metadata(&item.path).ok()?;
    let size = meta.len();
    let modified_at = meta
        .modified()
        .ok()
        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339());

    if size > MAX_JAR_BYTES {
        return Some(AnalyzedJarOutcome {
            from_mods_dir: item.from_mods_dir,
            mod_entry: ScannerModEntry {
                filename,
                file_path: Some(path_str.clone()),
                path: Some(path_str),
                size: Some(size),
                status: "unknown".to_string(),
                minecraft_dir: item.minecraft_dir.clone(),
                notes: Some("Файл превышает 120 МБ и пропущен при полном анализе.".to_string()),
                modified_at,
                ..Default::default()
            },
            findings: Vec::new(),
            timeline: Vec::new(),
        });
    }

    let bytes = fs::read(&item.path).ok()?;
    let sha256 = sha256_hex(&bytes);
    let allowed_meta = rules.is_allowed_sha256(&sha256);

    let mut zip_anomalies: Vec<String> = Vec::new();
    let mut entry_names: Vec<String> = Vec::new();
    let mut manifest = ParsedManifest::default();
    let mut mixin_packages: Vec<String> = Vec::new();
    let mut namespaces: HashSet<String> = HashSet::new();
    let mut embedded_files: Vec<String> = Vec::new();
    let mut nested_jars: Vec<String> = Vec::new();
    let mut class_files_total = 0u32;
    let mut short_class_files = 0u32;
    let mut unicode_classes = false;
    let mut class_utf8_samples: Vec<String> = Vec::new();
    let mut seen_entry_names: HashSet<String> = HashSet::new();

    let mut inspect_entry = |entry_name: &str, content: Option<&[u8]>| {
        let norm = entry_name.replace('\\', "/");
        let lower = norm.to_ascii_lowercase();

        if !seen_entry_names.insert(lower.clone()) && !lower.ends_with('/') {
            zip_anomalies.push(format!("Дублирующаяся запись в архиве: {norm}"));
        }

        entry_names.push(norm.clone());

        if let Some(rest) = lower.strip_prefix("assets/") {
            if let Some(ns) = rest.split('/').next() {
                if !ns.is_empty()
                    && !matches!(
                        ns,
                        "minecraft" | "realms" | "fabric" | "forge" | "neoforge" | "c"
                    )
                {
                    namespaces.insert(ns.to_string());
                }
            }
        }

        if lower.starts_with("meta-inf/jars/") && lower.ends_with(".jar") {
            nested_jars.push(norm.clone());
        }

        if is_embedded_binary_name(&lower) && !is_safe_standard_native(&lower) {
            embedded_files.push(norm.clone());
        }

        if lower.ends_with(".class") && !lower.starts_with("meta-inf/") {
            class_files_total += 1;
            let base = norm
                .rsplit('/')
                .next()
                .unwrap_or(&norm)
                .strip_suffix(".class")
                .unwrap_or(&norm);
            if base.chars().count() <= 2 {
                short_class_files += 1;
            }
            if norm.chars().any(|c| !c.is_ascii() || c.is_control()) {
                unicode_classes = true;
            }
            if allowed_meta.is_none() && class_utf8_samples.len() < 4000 {
                if let Some(raw) = content {
                    for s in extract_class_utf8_strings(raw).into_iter().take(80) {
                        class_utf8_samples.push(s);
                    }
                }
            }
        }

        if let Some(raw) = content {
            let text = String::from_utf8_lossy(raw);
            if matches!(
                lower.as_str(),
                "fabric.mod.json" | "quilt.mod.json" | "mcmod.info"
            ) {
                parse_fabric_or_quilt_json(&lower, &text, &mut manifest);
            } else if lower == "meta-inf/mods.toml" || lower == "meta-inf/neoforge.mods.toml" {
                parse_mods_toml(&lower, &text, &mut manifest);
            } else if lower == "meta-inf/manifest.mf" {
                parse_manifest_mf(&text, &mut manifest);
            } else if lower.ends_with(".json")
                && (lower.contains("mixin")
                    || manifest
                        .mixin_configs
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case(&norm)))
            {
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    if let Some(pkg) = v.get("package").and_then(|p| p.as_str()) {
                        mixin_packages.push(pkg.to_string());
                    }
                }
            }
        }
    };

    let mut archive_corrupt = false;
    let mut recovered_for_anomaly = false;

    match ZipArchive::new(Cursor::new(&bytes)) {
        Ok(mut archive) => {
            for i in 0..archive.len() {
                if let Ok(mut file) = archive.by_index(i) {
                    let name = file.name().to_string();
                    let inspect_content = is_metadata_or_inspectable(&name)
                        && file.size() <= MAX_ENTRY_READ_BYTES as u64;
                    if inspect_content {
                        let mut buf = Vec::new();
                        let _ = file
                            .by_ref()
                            .take(MAX_ENTRY_READ_BYTES as u64)
                            .read_to_end(&mut buf);
                        inspect_entry(&name, Some(&buf));
                    } else {
                        inspect_entry(&name, None);
                    }
                }
            }
        }
        Err(_) => {
            let recovered = recover_local_zip_entries(&bytes);
            if recovered.is_empty() {
                archive_corrupt = true;
            } else {
                recovered_for_anomaly = true;
                for entry in recovered {
                    let data_opt = (!entry.data.is_empty()).then_some(entry.data.as_slice());
                    inspect_entry(&entry.name, data_opt);
                }
            }
        }
    }

    drop(inspect_entry);
    if archive_corrupt {
        zip_anomalies.push("Повреждённый ZIP/JAR заголовок (не удалось прочитать записи)".to_string());
    } else if recovered_for_anomaly {
        zip_anomalies.push(
            "Отсутствует или повреждён Central Directory (восстановлено по локальным PK-заголовкам)"
                .to_string(),
        );
    }

    let short_ratio = if class_files_total > 0 {
        short_class_files as f32 / class_files_total as f32
    } else {
        0.0
    };
    let obfuscated = unicode_classes || (class_files_total >= 15 && short_ratio >= 0.45);

    let mut capabilities: Vec<ScannerModCapability> = Vec::new();
    let mut triggers: Vec<String> = Vec::new();
    let mut matched_rule_ids: Vec<String> = Vec::new();
    let mut findings: Vec<ScannerFinding> = Vec::new();
    let mut timeline: Vec<ScannerTimelineEvent> = Vec::new();

    if unicode_classes {
        capabilities.push(ScannerModCapability {
            id: Some("cap-unicode-classes".to_string()),
            kind: Some("signal".to_string()),
            title: Some("Unicode-имена классов".to_string()),
            detail: Some("В JAR присутствуют не-ASCII имена .class файлов.".to_string()),
            ..Default::default()
        });
    }
    if obfuscated && !unicode_classes {
        capabilities.push(ScannerModCapability {
            id: Some("cap-short-classes".to_string()),
            kind: Some("signal".to_string()),
            title: Some("Обфускация имён классов".to_string()),
            detail: Some(format!(
                "{short_class_files} из {class_files_total} классов имеют короткие имена (<=2 символов)."
            )),
            ..Default::default()
        });
    }
    for flag in &manifest.manifest_mf_flags {
        capabilities.push(ScannerModCapability {
            id: Some("cap-manifest".to_string()),
            kind: Some("signal".to_string()),
            title: Some(flag.clone()),
            ..Default::default()
        });
    }

    let bytecode_analysis = if allowed_meta.is_none() {
        detect_bytecode_cheat_modules(
            &class_utf8_samples,
            &entry_names,
            &manifest.mixin_configs,
            &mixin_packages,
        )
    } else {
        BytecodeCheatAnalysis::default()
    };

    // Build candidate strings for rules matching
    let mut candidates: Vec<String> = vec![filename.clone(), path_str.clone()];
    if let Some(ref mid) = manifest.mod_id {
        candidates.push(mid.clone());
    }
    if let Some(ref mname) = manifest.name {
        candidates.push(mname.clone());
    }
    candidates.extend(manifest.mixin_configs.iter().cloned());
    candidates.extend(mixin_packages.iter().cloned());
    candidates.extend(
        namespaces
            .iter()
            .map(|ns| format!("assets/{ns}/")),
    );
    candidates.extend(embedded_files.iter().cloned());
    candidates.extend(
        entry_names
            .iter()
            .filter(|n| !n.ends_with('/'))
            .take(5000)
            .cloned(),
    );
    candidates.extend(class_utf8_samples);

    let mut matched_rules_seen: HashSet<String> = HashSet::new();
    let mut highest_sev: Option<Severity> = None;
    let mut has_cheat_rule = false;
    let mut has_forbidden_mod_rule = false;
    let mut has_conditional_rule = false;

    let has_hard_embedded = embedded_files.iter().any(|f| {
        let l = f.to_ascii_lowercase();
        l.ends_with(".exe") || l.ends_with(".dvm") || l.ends_with(".dbd")
    });

    if allowed_meta.is_none() || !zip_anomalies.is_empty() || has_hard_embedded {
        for rule in rules.rules_for_target("jar") {
            let mut hit_pattern: Option<String> = None;
            for cand in &candidates {
                if let Some(pat) = crate::rules::match_rule(rule, cand) {
                    hit_pattern = Some(pat);
                    break;
                }
            }
            if let Some(pat) = hit_pattern {
                if matched_rules_seen.insert(rule.id.clone()) {
                    triggers.push(format!("{} ({})", rule.name, pat));
                    matched_rule_ids.push(rule.id.clone());

                    if rule.category == "cheat_client"
                        || rule.category == "injector"
                        || rule.id.starts_with("prot-")
                    {
                        has_cheat_rule = true;
                    } else if rule.id == "mod-recording-conditional" {
                        has_conditional_rule = true;
                    } else {
                        has_forbidden_mod_rule = true;
                    }

                    highest_sev = Some(match highest_sev {
                        Some(prev) => prev.max(rule.severity),
                        None => rule.severity,
                    });

                    capabilities.push(ScannerModCapability {
                        id: Some(rule.id.clone()),
                        kind: Some(if rule.severity >= Severity::High {
                            "cheat".to_string()
                        } else {
                            "forbidden".to_string()
                        }),
                        title: Some(rule.name.clone()),
                        detail: Some(pat.clone()),
                        ..Default::default()
                    });

                    findings.push(ScannerFinding {
                        id: format!("jar-{}-{}", rule.id, &sha256[..8]),
                        category: rule.category.clone(),
                        severity: rule.severity,
                        title: format!("{}: {}", rule.name, filename),
                        description: Some(rule.description.clone()),
                        rule_name: Some(rule.name.clone()),
                        rule_id: Some(rule.id.clone()),
                        signature_name: Some(rule.name.clone()),
                        matched_value: Some(pat),
                        file_path: Some(path_str.clone()),
                        path: Some(path_str.clone()),
                        sha256: Some(sha256.clone()),
                        timestamp: modified_at.clone(),
                        detected_at: modified_at.clone(),
                        source: Some("jar".to_string()),
                        ..Default::default()
                    });
                }
            }
        }
    }

    let matched_cheat_rule = has_cheat_rule;

    if allowed_meta.is_none()
        && !bytecode_analysis.detected_families.is_empty()
        && (bytecode_analysis.detected_families.len() >= 2
            || obfuscated
            || !zip_anomalies.is_empty()
            || unicode_classes
            || bytecode_analysis.class_utf8_hit_count >= 2)
    {
        has_cheat_rule = true;
        highest_sev = Some(match highest_sev {
            Some(prev) => prev.max(Severity::Critical),
            None => Severity::Critical,
        });

        let mut family_labels = Vec::with_capacity(bytecode_analysis.detected_families.len());
        for (label, tokens) in &bytecode_analysis.detected_families {
            family_labels.push(*label);
            triggers.push(format!("{label} ({})", tokens.join(", ")));
        }
        matched_rule_ids.push("bytecode-cheat-modules".to_string());

        let matched_tokens_str = bytecode_analysis.matched_tokens.join(", ");
        capabilities.push(ScannerModCapability {
            id: Some("bytecode-cheat-modules".to_string()),
            kind: Some("cheat".to_string()),
            title: Some("Чит-модули в байткоде".to_string()),
            detail: Some(matched_tokens_str.clone()),
            ..Default::default()
        });

        findings.push(ScannerFinding {
            id: format!("jar-bytecode-cheat-{}", &sha256[..8]),
            category: "cheat_client".to_string(),
            severity: Severity::Critical,
            title: format!("Чит-модули в байткоде JAR: {filename}"),
            description: Some(format!(
                "В классах и строках байткода обнаружены чит-модули: {}. Токены: {}. Путь: {path_str}. SHA-256: {sha256}.",
                family_labels.join("; "),
                matched_tokens_str
            )),
            rule_name: Some("Анализ байткода чит-модулей".to_string()),
            rule_id: Some("bytecode-cheat-modules".to_string()),
            signature_name: Some(family_labels.join("; ")),
            matched_value: Some(matched_tokens_str),
            file_path: Some(path_str.clone()),
            path: Some(path_str.clone()),
            sha256: Some(sha256.clone()),
            timestamp: modified_at.clone(),
            detected_at: modified_at.clone(),
            source: Some("jar".to_string()),
            ..Default::default()
        });
    }

    let spoofed_mod_id = manifest.mod_id.as_deref().and_then(|raw_id| {
        let lower_id = raw_id.trim().to_ascii_lowercase();
        POPULAR_LEGIT_MOD_IDS
            .iter()
            .any(|&known| lower_id == known)
            .then_some(raw_id.trim())
    });

    let is_spoofed_mod = spoofed_mod_id.is_some()
        && allowed_meta.is_none()
        && (!bytecode_analysis.detected_families.is_empty()
            || has_hard_embedded
            || recovered_for_anomaly
            || unicode_classes
            || matched_cheat_rule);

    if is_spoofed_mod {
        if let Some(raw_mod_id) = spoofed_mod_id {
            let prior_triggers = triggers.clone();
            has_cheat_rule = true;
            highest_sev = Some(Severity::Critical);

            let spoof_trigger = format!("Маскировка чита под популярный мод ({raw_mod_id})");
            triggers.push(spoof_trigger.clone());
            matched_rule_ids.push("jar-spoofed-popular-mod".to_string());

            let matched_modules_detail = if !bytecode_analysis.matched_tokens.is_empty() {
                bytecode_analysis.matched_tokens.join(", ")
            } else if !prior_triggers.is_empty() {
                prior_triggers.join(", ")
            } else if has_hard_embedded {
                embedded_files.join(", ")
            } else if recovered_for_anomaly {
                "повреждён Central Directory ZIP/JAR".to_string()
            } else {
                "Unicode-имена классов".to_string()
            };

            capabilities.push(ScannerModCapability {
                id: Some("jar-spoofed-popular-mod".to_string()),
                kind: Some("cheat".to_string()),
                title: Some(spoof_trigger),
                detail: Some(matched_modules_detail.clone()),
                ..Default::default()
            });

            findings.push(ScannerFinding {
                id: format!("jar-spoof-{}", &sha256[..8]),
                category: "cheat_client".to_string(),
                severity: Severity::Critical,
                title: format!("Маскировка чита под мод {raw_mod_id}: {filename}"),
                description: Some(format!(
                    "Файл {filename} выдаёт себя за легитимный мод «{raw_mod_id}», но его SHA-256 ({sha256}) отсутствует в белом списке FunTime и внутри обнаружены признаки чита ({matched_modules_detail}). Путь: {path_str}."
                )),
                rule_name: Some("Маскировка под легитимный мод".to_string()),
                rule_id: Some("jar-spoofed-popular-mod".to_string()),
                signature_name: Some(format!("Spoofed {raw_mod_id}")),
                matched_value: Some(if bytecode_analysis.matched_tokens.is_empty() {
                    raw_mod_id.to_string()
                } else {
                    format!("{raw_mod_id}: {}", bytecode_analysis.matched_tokens.join(", "))
                }),
                file_path: Some(path_str.clone()),
                path: Some(path_str.clone()),
                sha256: Some(sha256.clone()),
                timestamp: modified_at.clone(),
                detected_at: modified_at.clone(),
                source: Some("jar".to_string()),
                ..Default::default()
            });
        }
    }

    // Embedded executable / .dvm / .dbd warning even if specific rule didn't trigger
    if has_hard_embedded && !has_cheat_rule {
        has_cheat_rule = true;
        findings.push(ScannerFinding {
            id: format!("jar-embedded-bin-{}", &sha256[..8]),
            category: "mod".to_string(),
            severity: Severity::Critical,
            title: format!("Встроенный исполняемый/контейнерный файл в JAR: {filename}"),
            description: Some(format!(
                "Внутри архива найдены подозрительные файлы: {}",
                embedded_files.join(", ")
            )),
            matched_value: embedded_files.first().cloned(),
            file_path: Some(path_str.clone()),
            path: Some(path_str.clone()),
            sha256: Some(sha256.clone()),
            timestamp: modified_at.clone(),
            source: Some("jar".to_string()),
            ..Default::default()
        });
    }

    if !zip_anomalies.is_empty() && findings.is_empty() {
        findings.push(ScannerFinding {
            id: format!("jar-zip-anom-{}", &sha256[..8]),
            category: "mod".to_string(),
            severity: Severity::Medium,
            title: format!("Аномалия структуры ZIP/JAR: {filename}"),
            description: Some(zip_anomalies.join("; ")),
            file_path: Some(path_str.clone()),
            path: Some(path_str.clone()),
            sha256: Some(sha256.clone()),
            timestamp: modified_at.clone(),
            source: Some("jar".to_string()),
            ..Default::default()
        });
    }

    let is_conditional = manifest
        .mod_id
        .as_deref()
        .map(|id| rules.is_conditional_mod(id))
        .unwrap_or(false)
        || has_conditional_rule;

    let status = if has_cheat_rule {
        "cheat".to_string()
    } else if has_forbidden_mod_rule {
        "forbidden".to_string()
    } else if allowed_meta.is_some() && zip_anomalies.is_empty() && !has_hard_embedded {
        "allowed".to_string()
    } else if is_conditional {
        "conditional".to_string()
    } else if obfuscated || !zip_anomalies.is_empty() || !embedded_files.is_empty() {
        "suspicious".to_string()
    } else {
        "unknown".to_string()
    };

    if status == "cheat" || status == "forbidden" || status == "suspicious" {
        let sev = highest_sev.unwrap_or(if status == "cheat" {
            Severity::Critical
        } else {
            Severity::Medium
        });
        timeline.push(ScannerTimelineEvent {
            id: Some(format!("tl-jar-{}", &sha256[..10])),
            timestamp: modified_at
                .clone()
                .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
            source: "mods".to_string(),
            severity: Some(sev),
            title: format!("Мод: {}", manifest.name.as_deref().unwrap_or(&filename)),
            description: if triggers.is_empty() {
                Some(zip_anomalies.join("; "))
            } else {
                Some(triggers.join(", "))
            },
            file_path: Some(path_str.clone()),
            path: Some(path_str.clone()),
            action: Some(status.clone()),
            ..Default::default()
        });
    }

    let mut ns_vec: Vec<String> = namespaces.into_iter().collect();
    ns_vec.sort();
    ns_vec.truncate(20);
    zip_anomalies.truncate(10);
    embedded_files.truncate(20);
    nested_jars.truncate(20);

    let notes = if let Some(allowed) = allowed_meta {
        Some(format!(
            "SHA-256 подтверждён в белом списке модов FunTime{}.",
            allowed
                .name
                .as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        ))
    } else if is_spoofed_mod {
        Some(format!(
            "Замаскированный чит под популярный мод ({}).",
            spoofed_mod_id.unwrap_or("unknown")
        ))
    } else if !zip_anomalies.is_empty() {
        Some(zip_anomalies.join("; "))
    } else {
        None
    };

    let mod_entry = ScannerModEntry {
        id: Some(format!("mod-{}", &sha256[..12])),
        filename,
        file_path: Some(path_str.clone()),
        path: Some(path_str),
        size: Some(size),
        sha256: Some(sha256),
        status,
        mod_id: manifest.mod_id,
        name: manifest
            .name
            .or_else(|| allowed_meta.and_then(|m| m.name.clone())),
        version: manifest.version,
        loader: manifest.loader,
        minecraft_dir: item.minecraft_dir.clone(),
        capabilities,
        obfuscated,
        zip_anomalies,
        asset_namespaces: ns_vec,
        embedded_files,
        nested_jars,
        triggers,
        matched_rules: matched_rule_ids,
        notes,
        modified_at,
    };

    Some(AnalyzedJarOutcome {
        from_mods_dir: item.from_mods_dir,
        mod_entry,
        findings,
        timeline,
    })
}

pub fn analyze_jars<F>(
    jars: &[DiscoveredJar],
    rules: &RuleEngine,
    stats: &mut ScannerStats,
    mut on_progress: F,
) -> (Vec<ScannerModEntry>, Vec<ScannerFinding>, Vec<ScannerTimelineEvent>)
where
    F: FnMut(usize, usize, &str, &ScannerStats),
{
    let total = jars.len();
    if total == 0 {
        return (Vec::new(), Vec::new(), Vec::new());
    }

    let done_counter = AtomicU64::new(0);
    // Process in small batches so UI progress updates smoothly while keeping rayon parallelism
    let mut all_outcomes = Vec::with_capacity(total);
    for chunk in jars.chunks(24) {
        let chunk_outcomes: Vec<AnalyzedJarOutcome> = chunk
            .par_iter()
            .filter_map(|jar| {
                let res = analyze_single_jar(jar, rules);
                done_counter.fetch_add(1, Ordering::Relaxed);
                res
            })
            .collect();

        let done = done_counter.load(Ordering::Relaxed) as usize;
        stats.jars_analyzed += chunk_outcomes.len() as u64;
        for outcome in &chunk_outcomes {
            stats.triggers_found += outcome.findings.len() as u64;
        }
        if let Some(last) = chunk.last() {
            on_progress(done, total, &last.path.to_string_lossy(), stats);
        }
        all_outcomes.extend(chunk_outcomes);
    }

    let mut mods = Vec::with_capacity(all_outcomes.len());
    let mut findings = Vec::new();
    let mut timeline = Vec::new();

    for outcome in all_outcomes {
        let skip_clean_non_mod = !outcome.from_mods_dir
            && matches!(outcome.mod_entry.status.as_str(), "unknown" | "allowed")
            && outcome.findings.is_empty();
        if !skip_clean_non_mod {
            mods.push(outcome.mod_entry);
        }
        findings.extend(outcome.findings);
        timeline.extend(outcome.timeline);
    }

    // Sort detected/forbidden mods to the top for convenience
    mods.sort_by_key(|m| match m.status.as_str() {
        "cheat" => 0,
        "forbidden" => 1,
        "suspicious" => 2,
        "conditional" => 3,
        "unknown" => 4,
        "allowed" => 5,
        _ => 6,
    });

    (mods, findings, timeline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile_helper::TempJar;

    mod tempfile_helper {
        use std::fs::{self, File};
        use std::io::Write;
        use std::path::PathBuf;
        use std::time::{SystemTime, UNIX_EPOCH};

        pub struct TempJar {
            pub path: PathBuf,
        }

        impl TempJar {
            pub fn new(name: &str, bytes: &[u8]) -> Self {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let mut dir = std::env::temp_dir();
                dir.push(format!("funscan_test_{nanos}_{}", std::process::id()));
                fs::create_dir_all(&dir).unwrap();
                let path = dir.join(name);
                let mut f = File::create(&path).unwrap();
                f.write_all(bytes).unwrap();
                Self { path }
            }
        }

        impl Drop for TempJar {
            fn drop(&mut self) {
                if let Some(parent) = self.path.parent() {
                    let _ = fs::remove_dir_all(parent);
                }
            }
        }
    }

    fn build_local_header_only_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let name_bytes = name.as_bytes();
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]); // local header sig
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored (0)
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // comp size
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // uncomp size
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);
        }
        // Intentionally NO Central Directory or EOCD (clampss-style stripped archive)
        out
    }

    #[test]
    fn recovers_stripped_central_directory_clampss_jar() {
        let raw_zip = build_local_header_only_zip(&[
            (
                "fabric.mod.json",
                br#"{"id":"clampss","name":"Clampss Helper","version":"1.0"}"#,
            ),
            ("assets/clampss/lang/en_us.json", b"{}"),
            ("assets/exelauncher/myapp.exe", b"MZ\x90\x00"),
        ]);

        let recovered = recover_local_zip_entries(&raw_zip);
        assert_eq!(recovered.len(), 3);
        assert_eq!(recovered[0].name, "fabric.mod.json");

        let tmp = TempJar::new("clampss-mod.jar", &raw_zip);
        let rules = RuleEngine::from_embedded();
        let outcome = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
            },
            &rules,
        )
        .expect("jar analysis must succeed");

        assert_eq!(outcome.mod_entry.status, "cheat");
        assert!(!outcome.mod_entry.zip_anomalies.is_empty());
        assert!(outcome
            .mod_entry
            .embedded_files
            .iter()
            .any(|f| f.ends_with(".exe")));
        assert!(outcome
            .mod_entry
            .matched_rules
            .iter()
            .any(|r| r == "cheat-clampss"));
        assert!(!outcome.findings.is_empty());
    }

    #[test]
    fn detects_valid_fabric_jar_and_obfuscation() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("fabric.mod.json", opts).unwrap();
            zw.write_all(br#"{"id":"testmod","name":"Test Mod","version":"2.0.0"}"#)
                .unwrap();
            for i in 0..20 {
                zw.start_file(format!("a/b/{}.class", (b'a' + (i % 20) as u8) as char), opts)
                    .unwrap();
                zw.write_all(&[0xCA, 0xFE, 0xBA, 0xBE]).unwrap();
            }
            zw.finish().unwrap();
        }
        let tmp = TempJar::new("obf-test.jar", cursor.get_ref());
        let rules = RuleEngine::from_embedded();
        let outcome = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
            },
            &rules,
        )
        .unwrap();

        assert_eq!(outcome.mod_entry.mod_id.as_deref(), Some("testmod"));
        assert_eq!(outcome.mod_entry.loader.as_deref(), Some("Fabric"));
        assert!(outcome.mod_entry.obfuscated);
        assert_eq!(outcome.mod_entry.status, "suspicious");
    }

    #[test]
    fn allowed_sha256_mod_never_false_positives_on_bytecode_strings() {
        let mut class_bytes = vec![
            0xCA, 0xFE, 0xBA, 0xBE, // magic
            0x00, 0x00, // minor
            0x00, 0x34, // major (52)
            0x00, 0x02, // constant_pool_count = 2 (1 entry)
            0x01, // CONSTANT_Utf8
        ];
        let payload = b"com/official/mod/freecamHint";
        class_bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        class_bytes.extend_from_slice(payload);

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("fabric.mod.json", opts).unwrap();
            zw.write_all(br#"{"id":"official-mod","name":"Official Mod (freecam compatible)","version":"1.0.0"}"#)
                .unwrap();
            zw.start_file("com/official/mod/Hint.class", opts).unwrap();
            zw.write_all(&class_bytes).unwrap();
            zw.finish().unwrap();
        }

        let jar_bytes = cursor.into_inner();
        let jar_sha = sha256_hex(&jar_bytes);
        let tmp = TempJar::new("official-mod.jar", &jar_bytes);

        let mut rules = RuleEngine::from_embedded();
        let without_allow = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
            },
            &rules,
        )
        .unwrap();
        assert!(!without_allow.findings.is_empty());

        rules.apply_sync_doc(crate::models::ScannerRulesSync {
            version: serde_json::json!("test"),
            generated_at: None,
            rules: serde_json::json!([]),
            allowed_mod_sha256: serde_json::json!([
                { "sha256": jar_sha, "name": "Official Mod", "modId": "official-mod" }
            ]),
            conditional_mods: serde_json::json!([]),
        });

        let with_allow = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
            },
            &rules,
        )
        .unwrap();
        assert_eq!(with_allow.mod_entry.status, "allowed");
        assert!(with_allow.findings.is_empty());
        assert!(with_allow.mod_entry.triggers.is_empty());
    }

    fn build_class_with_utf8_constants(strings: &[&str]) -> Vec<u8> {
        let mut class_bytes = vec![
            0xCA, 0xFE, 0xBA, 0xBE, // magic
            0x00, 0x00, // minor
            0x00, 0x34, // major (52)
        ];
        let cp_count = (strings.len() + 1) as u16;
        class_bytes.extend_from_slice(&cp_count.to_be_bytes());
        for s in strings {
            let b = s.as_bytes();
            class_bytes.push(0x01); // CONSTANT_Utf8
            class_bytes.extend_from_slice(&(b.len() as u16).to_be_bytes());
            class_bytes.extend_from_slice(b);
        }
        class_bytes
    }

    fn build_test_jar(mod_json: &str, entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("fabric.mod.json", opts).unwrap();
            zw.write_all(mod_json.as_bytes()).unwrap();
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn detects_spoofed_sodium_jar_with_cheat_bytecode() {
        let cheat_class = build_class_with_utf8_constants(&["me/hidden/combat/KillAura"]);
        let jar_bytes = build_test_jar(
            r#"{"id":"sodium","name":"Sodium","version":"0.5.8"}"#,
            &[("net/caffeinemc/mods/sodium/mixin/RenderMixin.class", &cheat_class)],
        );
        let tmp = TempJar::new("sodium-fabric-0.5.8.jar", &jar_bytes);
        let rules = RuleEngine::from_embedded();

        let outcome = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
            },
            &rules,
        )
        .unwrap();

        assert_eq!(outcome.mod_entry.status, "cheat");
        assert!(outcome
            .mod_entry
            .triggers
            .iter()
            .any(|t| t.contains("Маскировка чита под популярный мод (sodium)")));
        assert!(outcome
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical && f.rule_id.as_deref() == Some("jar-spoofed-popular-mod")));
    }

    #[test]
    fn detects_multi_signal_bytecode_cheat_modules() {
        let cheat_class = build_class_with_utf8_constants(&[
            "dev/sample/modules/TriggerBot",
            "dev/sample/modules/AutoBuy",
        ]);
        let jar_bytes = build_test_jar(
            r#"{"id":"fps-booster-plus","name":"FPS Booster Plus","version":"1.2.0"}"#,
            &[("dev/sample/Core.class", &cheat_class)],
        );
        let tmp = TempJar::new("fps-booster-plus.jar", &jar_bytes);
        let rules = RuleEngine::from_embedded();

        let outcome = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
            },
            &rules,
        )
        .unwrap();

        assert_eq!(outcome.mod_entry.status, "cheat");
        assert!(outcome
            .mod_entry
            .matched_rules
            .iter()
            .any(|r| r == "bytecode-cheat-modules"));
        assert!(outcome
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical && f.rule_id.as_deref() == Some("bytecode-cheat-modules")));
    }

    #[test]
    fn filters_clean_non_mods_dir_jars_but_keeps_mods_dir_and_cheats() {
        let clean_class = build_class_with_utf8_constants(&["com/example/Helper"]);
        let clean_lib_bytes = build_test_jar(
            r#"{"id":"clean-helper-lib","name":"Clean Helper Lib","version":"1.0.0"}"#,
            &[("com/example/Helper.class", &clean_class)],
        );
        let clean_mod_bytes = build_test_jar(
            r#"{"id":"legit-hud-mod","name":"Legit HUD","version":"1.0.0"}"#,
            &[("com/example/LegitHud.class", &clean_class)],
        );
        let spoof_class = build_class_with_utf8_constants(&["me/hidden/KillAura", "me/hidden/AutoTotem"]);
        let cheat_outside_bytes = build_test_jar(
            r#"{"id":"sodium","name":"Sodium","version":"0.5.8"}"#,
            &[("me/hidden/SodiumHack.class", &spoof_class)],
        );

        let tmp_lib = TempJar::new("gradle-helper.jar", &clean_lib_bytes);
        let tmp_mod = TempJar::new("legit-hud.jar", &clean_mod_bytes);
        let tmp_cheat = TempJar::new("sodium-download.jar", &cheat_outside_bytes);

        let jars = vec![
            DiscoveredJar {
                path: tmp_lib.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: false,
            },
            DiscoveredJar {
                path: tmp_mod.path.clone(),
                minecraft_dir: Some("C:\\Users\\test\\AppData\\Roaming\\.minecraft".to_string()),
                launcher: Some("Official".to_string()),
                from_mods_dir: true,
            },
            DiscoveredJar {
                path: tmp_cheat.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: false,
            },
        ];

        let rules = RuleEngine::from_embedded();
        let mut stats = ScannerStats::default();
        let (mods, findings, _timeline) = analyze_jars(&jars, &rules, &mut stats, |_, _, _, _| {});

        assert_eq!(stats.jars_analyzed, 3);
        assert_eq!(mods.len(), 2);
        assert!(!mods.iter().any(|m| m.filename == "gradle-helper.jar"));
        assert!(mods.iter().any(|m| m.filename == "legit-hud.jar"));
        assert!(mods
            .iter()
            .any(|m| m.filename == "sodium-download.jar" && m.status == "cheat"));
        assert!(!findings.is_empty());
    }
}
