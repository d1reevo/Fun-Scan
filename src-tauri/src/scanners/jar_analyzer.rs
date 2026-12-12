use std::collections::HashSet;
use std::fs;
use std::io::{BufReader, Cursor, Read};
use std::path::Path;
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
use crate::rules::{RuleEngine, ScanRule};
use crate::scanners::filesystem::DiscoveredJar;

const MAX_JAR_BYTES: u64 = 260 * 1024 * 1024;
const MAX_ENTRY_READ_BYTES: usize = 8 * 1024 * 1024;
const MAX_NESTED_JAR_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_NESTED_BYTES: usize = 64 * 1024 * 1024;
const MAX_NESTED_JARS: usize = 64;
const MAX_CLASSES_INSPECTED: usize = 6_000;
const MAX_CLASS_POOL_BYTES: usize = 64 * 1024 * 1024;
const MAX_UTF8_UNIQUE_SAMPLES: usize = 40_000;

const COMBAT_CHEAT_TOKENS: &[&str] = &[
    "killaura",
    "triggerbot",
    "aimbot",
    "aimassist",
    "autocrit",
    "hitboxexpander",
    "reachhack",
    "velocityhack",
    "antiknockback",
    "crithelper",
];

const AUTOMATION_CHEAT_TOKENS: &[&str] = &[
    "autototem",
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
    "altmanager",
    "friendmanager",
];

const ALLOWED_FUNTIME_MOD_IDS: &[&str] = &[
    "viafabricplus",
    "viaversion",
    "viabackwards",
    "litematica",
    "neat",
    "iris",
    "sodium",
    "lithium",
    "fabric-api",
    "modmenu",
    "yet_another_config_lib_v3",
    "cloth-config",
    "pulsevisuals",
    "flyvisuals",
    "moonlightclient",
    "phantomvisuals",
    "kastrixvisuals",
    "rivalvisuals",
    "destravisuals",
    "reallyvisuals",
    "fillvisuals",
    "rainvisuals",
    "nextvisuals",
    "soupbetter",
    "tapemouse",
    "autodrop",
    "topkaautodrop",
    "autoeat",
    "autoclaninvest",
    "autotrade",
    "autotransfer",
    "macrokeybinds",
    "jjelytraswap",
    "elytraswap",
    "gammautils",
    "nohurtcam",
    "simple-voice-chat",
    "voicechat",
    "plasmovoice",
    "armorhud",
    "minihud",
    "jade",
    "itemscroller",
];

const POPULAR_LEGIT_MOD_IDS: &[&str] = &[
    "replaymod",
    "flashback",
    "viafabricplus",
    "viaversion",
    "viabackwards",
    "litematica",
    "neat",
    "iris",
    "sodium",
    "lithium",
    "fabric-api",
    "modmenu",
    "yet_another_config_lib_v3",
    "cloth-config",
    "ferritecore",
    "entityculling",
    "appleskin",
    "immediatelyfast",
    "lambdynamiclights",
    "visuality",
    "reeses-sodium-options",
    "sodium-extra",
    "starlight",
    "armorhud",
    "minihud",
    "jade",
    "itemscroller",
    "gammautils",
    "nohurtcam",
    "simple-voice-chat",
    "voicechat",
    "plasmovoice",
    "jjelytraswap",
    "elytraswap",
    "architectury",
    "customskinloader",
    "mousetweaks",
    "crash-assistant",
    "crashassistant",
    "mytheria",
];

const HARD_PROTECTOR_MARKERS: &[&str] = &[
    "codexguard",
    "ru/dreamix/protection",
    "ru/dreamix/fabricloader",
    "com/adl/nativeprotect",
    "macan/nativeguard",
    "aethereal/api/obfuscate",
    "aethereal/api/virtualization",
    "antidaunleak/api",
    "ru/kotopushka/compiler",
    "dvm/internal/misc/vm",
];

const HARD_CHEAT_PACKAGE_MARKERS: &[&str] = &[
    "fun.rich.mixins",
    "fun/rich/mixins",
    "fun/rich/rich.class",
    "platform.inject",
    "platform/inject",
    "org/werhovnyi",
    "org.werhovnyi",
    "recovered.fabric.mixin",
    "recovered/fabric/mixin",
    "celestial.mixins",
    "celestial/mixins",
    "ol/yv75",
    "ol.yv75",
    "ineedweed",
    "ru/hogoshi",
    "eom/delora",
    "eom.delora.mixins",
    "tech.exortware.mixins",
    "ru/nedan/spookybuy",
    "ru/white/mixin",
    "org/wild/mixin",
    "render/ddnt/",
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
        let lower = text.to_ascii_lowercase().replace('.', "/");
        // A rendering or compatibility class may legitimately mention a module in
        // help text, settings or a protocol enum. Recognize exact module identities,
        // not arbitrary substrings or names of renderers/handlers.
        let symbol = lower.trim_end_matches(';').trim_end_matches("/class");
        if !symbol.contains('/')
            || symbol.contains(char::is_whitespace)
            || symbol.split('/').any(|s| {
                matches!(
                    s,
                    "compat"
                        | "compatibility"
                        | "integration"
                        | "viabedrock"
                        | "viaversion"
                        | "detector"
                        | "detection"
                        | "anticheat"
                )
            })
        {
            return;
        }
        let leaf = symbol
            .rsplit('/')
            .next()
            .unwrap_or("")
            .split('$')
            .next()
            .unwrap_or("");
        for &tok in COMBAT_CHEAT_TOKENS {
            if tok == "aimassist"
                && (lower.contains("cameraaimassist") || lower.contains("viabedrock"))
            {
                continue;
            }
            if leaf == tok && seen_tokens.insert(tok) {
                combat_hits.push(tok.to_string());
            }
        }
        for &tok in AUTOMATION_CHEAT_TOKENS {
            if leaf == tok && seen_tokens.insert(tok) {
                automation_hits.push(tok.to_string());
            }
        }
        for &tok in VISUAL_CHEAT_TOKENS {
            if leaf == tok && seen_tokens.insert(tok) {
                visual_hits.push(tok.to_string());
            }
        }
        for &tok in FRAMEWORK_CHEAT_TOKENS {
            if leaf == tok && seen_tokens.insert(tok) {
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
            "Чит-автоматизация (AutoTotem / AutoBuy / GuiMove / Baritone)",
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
                matched_tokens
                    .iter()
                    .any(|tok| lower.contains(tok.as_str()))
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
    game_version: Option<String>,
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

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn stream_sha256_hex(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn is_ignored_level2_path(lower_norm: &str) -> bool {
    if lower_norm.ends_with('/') || lower_norm.starts_with("data/") {
        return true;
    }
    if let Some(rest) = lower_norm.strip_prefix("assets/") {
        if let Some((_, sub)) = rest.split_once('/') {
            if sub.starts_with("lang/") {
                return true;
            }
        }
    }
    lower_norm.split('/').any(|seg| {
        matches!(
            seg,
            "compat"
                | "compatibility"
                | "integration"
                | "integrations"
                | "anticheat"
                | "detection"
                | "detector"
                | "detectors"
        )
    })
}

fn is_ignored_class_for_utf8(lower_norm: &str) -> bool {
    lower_norm.starts_with("meta-inf/")
        || lower_norm.split('/').any(|seg| {
            matches!(
                seg,
                "compat"
                    | "compatibility"
                    | "integration"
                    | "integrations"
                    | "anticheat"
                    | "detection"
                    | "detector"
                    | "detectors"
            )
        })
}

fn is_noisy_utf8_constant(s: &str) -> bool {
    const NOISY_PREFIXES: &[&str] = &[
        "java/",
        "javax/",
        "kotlin/",
        "net/minecraft/",
        "com/mojang/",
        "org/lwjgl/",
        "org/joml/",
        "it/unimi/dsi/",
        "Ljava/",
        "Ljavax/",
        "Lkotlin/",
        "Lnet/minecraft/",
        "Lcom/mojang/",
        "Lorg/lwjgl/",
        "Lorg/joml/",
        "Lit/unimi/dsi/",
    ];
    NOISY_PREFIXES.iter().any(|p| s.starts_with(p))
}

fn is_protector_or_cheat_rule(rule: &ScanRule) -> bool {
    rule.category == "cheat_client" || rule.category == "injector" || rule.id.starts_with("prot-")
}

fn is_manifest_path(lower: &str) -> bool {
    matches!(
        lower,
        "fabric.mod.json"
            | "quilt.mod.json"
            | "mcmod.info"
            | "meta-inf/mods.toml"
            | "meta-inf/neoforge.mods.toml"
            | "meta-inf/manifest.mf"
    )
}

fn parse_mixin_json_text(text: &str, out_packages: &mut Vec<String>) {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let pkg = v
        .get("package")
        .and_then(|p| p.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(p) = pkg {
        out_packages.push(p.to_string());
    }
    if let Some(plugin) = v
        .get("plugin")
        .and_then(|p| p.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out_packages.push(plugin.to_string());
    }
    for key in ["mixins", "client", "server"] {
        if let Some(arr) = v.get(key).and_then(|x| x.as_array()) {
            for item in arr.iter().take(200) {
                if let Some(entry) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if let Some(p) = pkg {
                        out_packages.push(format!("{p}.{entry}"));
                    } else {
                        out_packages.push(entry.to_string());
                    }
                }
            }
        }
    }
}

fn compact_mod_key(raw: &str) -> String {
    raw.to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

fn detect_claimed_legit_mod(filename: &str, manifest: &ParsedManifest) -> Option<String> {
    if let Some(ref raw_id) = manifest.mod_id {
        let lower_id = raw_id.trim().to_ascii_lowercase();
        if POPULAR_LEGIT_MOD_IDS.iter().any(|&k| k == lower_id) {
            return Some(raw_id.trim().to_string());
        }
    }

    if let Some(ref raw_name) = manifest.name {
        let compact_name = compact_mod_key(raw_name);
        for &known in POPULAR_LEGIT_MOD_IDS {
            let kc = compact_mod_key(known);
            if !kc.is_empty() && compact_name == kc {
                return Some(known.to_string());
            }
        }
    }

    let base = filename
        .strip_suffix(".jar")
        .or_else(|| filename.strip_suffix(".JAR"))
        .unwrap_or(filename);
    let base_lower = base.to_ascii_lowercase();
    let first_seg = base_lower
        .split(['-', '+', ' ', '('])
        .next()
        .unwrap_or(&base_lower);
    for &known in POPULAR_LEGIT_MOD_IDS {
        let k_lower = known.to_ascii_lowercase();
        if first_seg == k_lower {
            return Some(known.to_string());
        }
        let kc = compact_mod_key(known);
        if kc.len() >= 6 {
            let fc = compact_mod_key(first_seg);
            if fc == kc
                || (fc.starts_with(&kc)
                    && fc
                        .as_bytes()
                        .get(kc.len())
                        .map(|b| b.is_ascii_digit())
                        .unwrap_or(false))
            {
                return Some(known.to_string());
            }
            if base_lower.starts_with(&format!("{k_lower}_"))
                || base_lower.starts_with(&format!("{k_lower}-"))
            {
                return Some(known.to_string());
            }
        }
    }

    None
}

fn has_expected_package_mismatch(claimed_mod: &str, level2_paths: &[String]) -> bool {
    let key = compact_mod_key(claimed_mod);
    let expected: &[&str] = match key.as_str() {
        "viafabricplus" => &["com/viaversion/viafabricplus"],
        "iris" => &["net/irisshaders", "net/coderbot"],
        "sodium" => &["net/caffeinemc/mods/sodium", "me/jellysquid/mods/sodium"],
        "armorhud" => &["com/berdinskiybear/armorhud", "armorhud"],
        "yetanotherconfiglibv3" => &["dev/isxander/yacl3"],
        "customskinloader" => &["customskinloader/"],
        "architectury" => &["dev/architectury/"],
        "mousetweaks" => &["yalter/mousetweaks/"],
        _ => return false,
    };

    let class_paths: Vec<String> = level2_paths
        .iter()
        .filter(|p| p.to_ascii_lowercase().ends_with(".class"))
        .map(|p| p.to_ascii_lowercase())
        .collect();
    if class_paths.len() < 3 {
        return false;
    }

    !class_paths
        .iter()
        .any(|p| expected.iter().any(|prefix| p.starts_with(prefix)))
}

fn is_sha256_hash_rule(rule: &ScanRule) -> bool {
    if rule.match_mode == "sha256" || rule.id == "admin-catalog-forbidden-sha256" {
        return true;
    }
    rule.match_mode == "exact"
        && !rule.patterns.is_empty()
        && rule
            .patterns
            .iter()
            .all(|p| p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn match_rule_on_slice(rule: &ScanRule, slice: &[String]) -> Option<String> {
    if slice.is_empty() {
        return None;
    }
    if rule.match_mode == "regex" {
        for raw_pat in &rule.patterns {
            let pat = raw_pat.trim();
            if pat.is_empty() {
                continue;
            }
            let requires_archive_or_config_ext = pat.ends_with("\\.(?:jar|zip|json|toml|cfg)$")
                || pat.ends_with("\\.(?:jar|zip|disabled)$")
                || pat.ends_with("\\.(?:jar|apk|exe|json)$")
                || pat.ends_with("\\.jar$");
            for cand in slice {
                if requires_archive_or_config_ext {
                    let has_matching_ext = cand
                        .rsplit('.')
                        .next()
                        .map(|ext| {
                            ext.eq_ignore_ascii_case("jar")
                                || ext.eq_ignore_ascii_case("zip")
                                || ext.eq_ignore_ascii_case("json")
                                || ext.eq_ignore_ascii_case("toml")
                                || ext.eq_ignore_ascii_case("cfg")
                                || ext.eq_ignore_ascii_case("disabled")
                                || ext.eq_ignore_ascii_case("apk")
                                || ext.eq_ignore_ascii_case("exe")
                        })
                        .unwrap_or(false)
                        && cand.contains('.');
                    if !has_matching_ext {
                        continue;
                    }
                }
                if crate::rules::bounded_regex_match(pat, cand) {
                    return Some(pat.to_string());
                }
            }
        }
        return None;
    }
    for cand in slice {
        if let Some(pat) = crate::rules::match_rule(rule, cand) {
            return Some(pat);
        }
    }
    None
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
        let Some(rel) = bytes[pos..]
            .windows(4)
            .position(|w| w == [0x50, 0x4b, 0x03, 0x04])
        else {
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
        let data_start = name_start
            .saturating_add(name_len)
            .saturating_add(extra_len);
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
    is_manifest_path(&lower)
        || lower.ends_with(".json")
        || lower.ends_with(".class")
        || (lower.starts_with("meta-inf/jars/") && lower.ends_with(".jar"))
}

fn exact_minecraft_version(v: &str) -> Option<String> {
    let v = v.trim();
    let x = v
        .strip_prefix('=')
        .map(str::trim)
        .or_else(|| v.strip_prefix('[')?.strip_suffix(']'))
        .unwrap_or(v);
    let parts: Vec<_> = x.split('.').collect();
    ((2..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|c| c.is_ascii_digit())))
    .then(|| x.to_owned())
}

fn parse_fabric_or_quilt_json(path_lower: &str, text: &str, out: &mut ParsedManifest) {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return;
    };
    if path_lower == "quilt.mod.json" {
        if let Some(loader) = val.get("quilt_loader") {
            out.game_version = loader
                .get("depends")
                .and_then(Value::as_array)
                .and_then(|deps| {
                    deps.iter()
                        .find(|d| d.get("id").and_then(Value::as_str) == Some("minecraft"))
                })
                .and_then(|d| d.get("versions"))
                .and_then(Value::as_str)
                .and_then(exact_minecraft_version);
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
            out.game_version = obj
                .get("mcversion")
                .and_then(Value::as_str)
                .and_then(exact_minecraft_version);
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
        out.game_version = val
            .pointer("/depends/minecraft")
            .and_then(Value::as_str)
            .and_then(exact_minecraft_version);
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

    let mut minecraft_dep = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            minecraft_dep = false;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
            if val.is_empty() {
                continue;
            }
            match key {
                "modId" => {
                    minecraft_dep = val == "minecraft";
                    if out.mod_id.is_none() && !minecraft_dep {
                        out.mod_id = Some(val);
                    }
                }
                "versionRange" if minecraft_dep => out.game_version = exact_minecraft_version(&val),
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
                if (4..=200).contains(&len) {
                    if let Ok(s) = std::str::from_utf8(&bytes[off..off + len]) {
                        if !is_noisy_utf8_constant(s) {
                            out.push(s.to_string());
                        }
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

#[derive(Default)]
struct CollectedArchiveData {
    behaviour: Vec<ScannerModCapability>,
    class_manifest: Vec<crate::models::ScannerClassHash>,
    class_manifest_bytes: usize,
    manifest_incomplete: bool,
    counted_classes: usize,
    zip_anomalies: Vec<String>,
    manifest: ParsedManifest,
    mixin_packages: Vec<String>,
    namespaces: HashSet<String>,
    embedded_files: Vec<String>,
    nested_jars: Vec<String>,
    nested_identity: Vec<String>,
    nested_paths: Vec<String>,
    level2_paths: Vec<String>,
    level2_dotted_classes: Vec<String>,
    level3_utf8: Vec<String>,
    seen_utf8: HashSet<String>,
    class_files_total: u32,
    short_class_files: u32,
    unicode_classes: bool,
    classes_inspected: usize,
    total_class_pool_bytes: usize,
    seen_entry_names: HashSet<String>,
    total_nested_bytes: usize,
    nested_count: usize,
}

impl CollectedArchiveData {
    fn record_entry_metadata(&mut self, entry_name: &str, is_nested: bool) {
        let norm = entry_name.replace('\\', "/");
        let lower = norm.to_ascii_lowercase();

        if !is_nested && lower.ends_with(".class") {
            self.counted_classes += 1;
        }
        if !is_nested && !self.seen_entry_names.insert(lower.clone()) && !lower.ends_with('/') {
            self.zip_anomalies
                .push(format!("Дублирующаяся запись в архиве: {norm}"));
        }

        if let Some(rest) = lower.strip_prefix("assets/") {
            if let Some(ns) = rest.split('/').next() {
                if !ns.is_empty()
                    && !matches!(
                        ns,
                        "minecraft" | "realms" | "fabric" | "forge" | "neoforge" | "c"
                    )
                {
                    if is_nested {
                        self.nested_identity.push(format!("assets/{ns}/"));
                    } else {
                        self.namespaces.insert(ns.to_string());
                    }
                }
            }
        }

        if !is_nested && lower.starts_with("meta-inf/jars/") && lower.ends_with(".jar") {
            self.nested_jars.push(norm.clone());
        }

        if is_embedded_binary_name(&lower) && !is_safe_standard_native(&lower) {
            self.embedded_files.push(norm.clone());
        }

        if lower.ends_with(".class") && !lower.starts_with("meta-inf/") && !is_nested {
            self.class_files_total += 1;
            let base = norm
                .rsplit('/')
                .next()
                .unwrap_or(&norm)
                .strip_suffix(".class")
                .unwrap_or(&norm);
            if base.chars().count() <= 2 {
                self.short_class_files += 1;
            }
            if norm.chars().any(|c| !c.is_ascii() || c.is_control()) {
                self.unicode_classes = true;
            }
        }

        if !is_ignored_level2_path(&lower) {
            if is_nested {
                self.nested_paths.push(norm.clone());
            } else {
                self.level2_paths.push(norm.clone());
                if lower.ends_with(".class") {
                    let dotted = norm
                        .strip_suffix(".class")
                        .or_else(|| norm.strip_suffix(".CLASS"))
                        .unwrap_or(&norm)
                        .replace('/', ".");
                    self.level2_dotted_classes.push(dotted);
                }
            }
        }
    }

    fn collect_class_utf8(&mut self, name: &str, class_bytes: &[u8]) {
        if self.classes_inspected >= MAX_CLASSES_INSPECTED
            || self.total_class_pool_bytes >= MAX_CLASS_POOL_BYTES
        {
            return;
        }
        self.classes_inspected += 1;
        self.total_class_pool_bytes = self
            .total_class_pool_bytes
            .saturating_add(class_bytes.len());
        let wants_inventory = self.manifest.mod_id.as_deref().is_some_and(|id| {
            POPULAR_LEGIT_MOD_IDS
                .iter()
                .any(|legit| id.trim().eq_ignore_ascii_case(legit))
        }) || self.manifest.name.as_deref().is_some_and(|name| {
            POPULAR_LEGIT_MOD_IDS
                .iter()
                .any(|id| compact_mod_key(name) == compact_mod_key(id))
        });
        let interesting = name.to_ascii_lowercase().contains("mixin");
        let ignored = is_ignored_class_for_utf8(&name.to_ascii_lowercase());
        let mut method_hashes = Vec::new();
        if !ignored {
            if let Some((signals, methods)) = super::jvm::inspect(
                class_bytes,
                wants_inventory && self.class_manifest_bytes < 180_000,
            ) {
                let has_evidence = signals.iter().any(|s| s.affects_verdict == Some(true));
                for signal in signals {
                    if !self
                        .behaviour
                        .iter()
                        .any(|existing| existing.id == signal.id)
                    {
                        self.behaviour.push(signal);
                    }
                }
                if interesting || has_evidence {
                    method_hashes = methods;
                }
            }
        }
        if wants_inventory {
            let cost = name.len() + 100;
            if name.len() > 350
                || !name.ends_with(".class")
                || name.contains(':')
                || name.contains('\\')
                || name.contains("//")
                || name.starts_with('/')
                || name.split('/').any(|s| s == ".." || s == ".")
                || name.chars().any(char::is_control)
                || self.class_manifest.len() >= 2400
                || self.class_manifest_bytes + cost > 750_000
            {
                self.manifest_incomplete = true;
            } else {
                self.class_manifest_bytes += cost;
                method_hashes.retain(|m| {
                    let bytes = m.name.len() + m.descriptor.len() + 128;
                    if self.class_manifest_bytes + bytes > 180_000 {
                        return false;
                    }
                    self.class_manifest_bytes += bytes;
                    true
                });
                self.class_manifest.push(crate::models::ScannerClassHash {
                    name: name.into(),
                    sha256: sha256_hex(class_bytes),
                    methods: method_hashes,
                });
            }
        }
        if ignored {
            return;
        }
        for s in extract_class_utf8_strings(class_bytes) {
            if self.level3_utf8.len() >= MAX_UTF8_UNIQUE_SAMPLES {
                break;
            }
            if self.seen_utf8.insert(s.clone()) {
                self.level3_utf8.push(s);
            }
        }
    }

    fn inspect_nested_jar(&mut self, nested_bytes: &[u8]) {
        let Ok(mut nested_archive) = ZipArchive::new(Cursor::new(nested_bytes)) else {
            return;
        };
        let mut nested_manifest = ParsedManifest::default();
        let mut candidate_jsons: Vec<(String, String)> = Vec::new();
        for i in 0..nested_archive.len() {
            let Ok(mut file) = nested_archive.by_index(i) else {
                continue;
            };
            let name = file.name().to_string();
            let norm = name.replace('\\', "/");
            let lower = norm.to_ascii_lowercase();
            self.record_entry_metadata(&norm, true);

            if is_manifest_path(&lower) && file.size() <= MAX_ENTRY_READ_BYTES as u64 {
                let mut buf = Vec::new();
                if file
                    .by_ref()
                    .take(MAX_ENTRY_READ_BYTES as u64)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    let text = String::from_utf8_lossy(&buf);
                    if matches!(
                        lower.as_str(),
                        "fabric.mod.json" | "quilt.mod.json" | "mcmod.info"
                    ) {
                        parse_fabric_or_quilt_json(&lower, &text, &mut nested_manifest);
                    } else if lower == "meta-inf/mods.toml"
                        || lower == "meta-inf/neoforge.mods.toml"
                    {
                        parse_mods_toml(&lower, &text, &mut nested_manifest);
                    } else if lower == "meta-inf/manifest.mf" {
                        parse_manifest_mf(&text, &mut nested_manifest);
                    }
                }
            } else if lower.ends_with(".json")
                && file.size() <= 256 * 1024
                && candidate_jsons.len() < 64
            {
                let mut buf = Vec::new();
                if file.by_ref().take(256 * 1024).read_to_end(&mut buf).is_ok() {
                    candidate_jsons.push((norm, String::from_utf8_lossy(&buf).into_owned()));
                }
            }
        }

        if let Some(mid) = nested_manifest.mod_id {
            self.nested_identity.push(mid);
        }
        if let Some(mname) = nested_manifest.name {
            self.nested_identity.push(mname);
        }
        self.nested_identity
            .extend(nested_manifest.mixin_configs.iter().cloned());
        self.nested_identity
            .extend(nested_manifest.manifest_mf_flags);

        for (norm, text) in candidate_jsons {
            let lower = norm.to_ascii_lowercase();
            if lower.contains("mixin")
                || nested_manifest
                    .mixin_configs
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&norm))
            {
                parse_mixin_json_text(&text, &mut self.mixin_packages);
            }
        }
    }
}

#[derive(Default)]
struct JarHitState {
    capabilities: Vec<ScannerModCapability>,
    triggers: Vec<String>,
    matched_rule_ids: Vec<String>,
    findings: Vec<ScannerFinding>,
    matched_rules_seen: HashSet<String>,
    highest_sev: Option<Severity>,
    has_cheat_rule: bool,
    has_dll_rule: bool,
    has_forbidden_mod_rule: bool,
    has_name_hint: bool,
    has_conditional_rule: bool,
}

impl JarHitState {
    fn record_rule_hit(
        &mut self,
        rule: &ScanRule,
        pat: String,
        filename: &str,
        path_str: &str,
        sha256: &str,
        modified_at: Option<&str>,
    ) {
        if !self.matched_rules_seen.insert(rule.id.clone()) {
            return;
        }
        if rule.id == "mod-recording-conditional" {
            // Recording compatibility is not itself evidence of a cheat.
            self.has_conditional_rule = true;
            return;
        }
        if rule.id == "prot-known-packers" {
            self.capabilities.push(ScannerModCapability {
                id: Some(rule.id.clone()),
                kind: Some("protection".into()),
                level: Some("protection".into()),
                affects_verdict: Some(false),
                title: Some(rule.name.clone()),
                detail: Some(pat),
                ..Default::default()
            });
            return;
        }
        self.triggers.push(format!("{} ({})", rule.name, pat));
        self.matched_rule_ids.push(rule.id.clone());

        // A filename is reviewable evidence, not a verified ban or a capability.
        let name_hint = rule.id.starts_with("name-hint-");
        if name_hint {
            self.has_name_hint = true;
        } else if is_protector_or_cheat_rule(rule) {
            self.has_cheat_rule = true;
        } else if rule.category == "dll" {
            self.has_dll_rule = true;
            self.has_forbidden_mod_rule = true;
        } else {
            self.has_forbidden_mod_rule = true;
        }

        self.highest_sev = Some(match self.highest_sev {
            Some(prev) => prev.max(rule.severity),
            None => rule.severity,
        });

        if !name_hint {
            self.capabilities.push(ScannerModCapability {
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
        }

        self.findings.push(ScannerFinding {
            id: format!("jar-{}-{}", rule.id, &sha256[..8]),
            category: rule.category.clone(),
            severity: rule.severity,
            title: format!("{}: {}", rule.name, filename),
            description: Some(rule.description.clone()),
            rule_name: Some(rule.name.clone()),
            rule_id: Some(rule.id.clone()),
            signature_name: Some(rule.name.clone()),
            matched_value: Some(pat),
            file_path: Some(path_str.to_string()),
            path: Some(path_str.to_string()),
            sha256: Some(sha256.to_string()),
            timestamp: modified_at.map(|s| s.to_string()),
            detected_at: modified_at.map(|s| s.to_string()),
            source: Some("jar".to_string()),
            ..Default::default()
        });
    }
}

fn class_inspect_priority(norm: &str, mixin_prefixes: &[String]) -> u8 {
    let lower = norm.to_ascii_lowercase();
    let dotted = lower.trim_end_matches(".class").replace('/', ".");
    if lower.contains("mixin")
        || mixin_prefixes
            .iter()
            .any(|p| !p.is_empty() && dotted.starts_with(p))
    {
        return 0;
    }
    if norm.chars().any(|c| !c.is_ascii() || c.is_control()) {
        return 3;
    }
    let base = norm
        .rsplit('/')
        .next()
        .unwrap_or(norm)
        .strip_suffix(".class")
        .unwrap_or(norm);
    if base.chars().count() <= 2 {
        2
    } else {
        1
    }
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
                notes: Some("Файл превышает 260 МБ и пропущен при полном анализе.".to_string()),
                modified_at,
                ..Default::default()
            },
            findings: Vec::new(),
            timeline: Vec::new(),
        });
    }

    let sha256 = stream_sha256_hex(&item.path).ok()?;
    let allowed_meta = rules.is_allowed_sha256(&sha256);

    let mut data = CollectedArchiveData::default();
    let mut archive_corrupt = false;
    let mut recovered_for_anomaly = false;

    let file = fs::File::open(&item.path).ok()?;
    match ZipArchive::new(BufReader::new(file)) {
        Ok(mut archive) => {
            let mut json_indices: Vec<(usize, String)> = Vec::new();
            let mut nested_indices: Vec<usize> = Vec::new();
            let mut class_entries: Vec<(usize, String)> = Vec::new();

            for i in 0..archive.len() {
                let Ok(mut file) = archive.by_index(i) else {
                    data.manifest_incomplete = true;
                    continue;
                };
                let name = file.name().to_string();
                let norm = name.replace('\\', "/");
                let lower = norm.to_ascii_lowercase();
                data.record_entry_metadata(&norm, false);

                if is_manifest_path(&lower) && file.size() <= MAX_ENTRY_READ_BYTES as u64 {
                    let mut buf = Vec::new();
                    if file
                        .by_ref()
                        .take(MAX_ENTRY_READ_BYTES as u64)
                        .read_to_end(&mut buf)
                        .is_ok()
                    {
                        let text = String::from_utf8_lossy(&buf);
                        if matches!(
                            lower.as_str(),
                            "fabric.mod.json" | "quilt.mod.json" | "mcmod.info"
                        ) {
                            parse_fabric_or_quilt_json(&lower, &text, &mut data.manifest);
                        } else if lower == "meta-inf/mods.toml"
                            || lower == "meta-inf/neoforge.mods.toml"
                        {
                            parse_mods_toml(&lower, &text, &mut data.manifest);
                        } else if lower == "meta-inf/manifest.mf" {
                            parse_manifest_mf(&text, &mut data.manifest);
                        }
                    }
                } else if lower.ends_with(".json") && file.size() <= 256 * 1024 {
                    json_indices.push((i, norm));
                } else if lower.starts_with("meta-inf/jars/")
                    && lower.ends_with(".jar")
                    && file.size() <= MAX_NESTED_JAR_BYTES as u64
                {
                    nested_indices.push(i);
                } else if allowed_meta.is_none()
                    && lower.ends_with(".class")
                    && file.size() <= MAX_ENTRY_READ_BYTES as u64
                {
                    class_entries.push((i, norm));
                }
            }

            for (idx, norm) in json_indices {
                let lower = norm.to_ascii_lowercase();
                if lower.contains("mixin")
                    || data
                        .manifest
                        .mixin_configs
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case(&norm))
                {
                    if let Ok(mut f) = archive.by_index(idx) {
                        let mut buf = Vec::new();
                        if f.by_ref().take(256 * 1024).read_to_end(&mut buf).is_ok() {
                            let text = String::from_utf8_lossy(&buf);
                            parse_mixin_json_text(&text, &mut data.mixin_packages);
                        }
                    }
                }
            }

            for idx in nested_indices {
                if data.nested_count >= MAX_NESTED_JARS
                    || data.total_nested_bytes >= MAX_TOTAL_NESTED_BYTES
                {
                    break;
                }
                if let Ok(mut f) = archive.by_index(idx) {
                    let mut buf = Vec::new();
                    if f.by_ref()
                        .take(MAX_NESTED_JAR_BYTES as u64)
                        .read_to_end(&mut buf)
                        .is_ok()
                    {
                        data.nested_count += 1;
                        data.total_nested_bytes = data.total_nested_bytes.saturating_add(buf.len());
                        data.inspect_nested_jar(&buf);
                    }
                }
            }

            if allowed_meta.is_none() && !class_entries.is_empty() {
                let mixin_prefixes: Vec<String> = data
                    .mixin_packages
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect();
                class_entries
                    .sort_by_key(|(_, norm)| class_inspect_priority(norm, &mixin_prefixes));
                for (idx, class_name) in class_entries {
                    if data.classes_inspected >= MAX_CLASSES_INSPECTED
                        || data.total_class_pool_bytes >= MAX_CLASS_POOL_BYTES
                    {
                        break;
                    }
                    if let Ok(mut f) = archive.by_index(idx) {
                        let mut buf = Vec::new();
                        if f.by_ref()
                            .take(MAX_ENTRY_READ_BYTES as u64)
                            .read_to_end(&mut buf)
                            .is_ok()
                        {
                            if buf.len() as u64 == f.size() {
                                data.collect_class_utf8(&class_name, &buf);
                            }
                        }
                    }
                }
            }
        }
        Err(_) => {
            let bytes = fs::read(&item.path).ok()?;
            let recovered = recover_local_zip_entries(&bytes);
            if recovered.is_empty() {
                archive_corrupt = true;
            } else {
                recovered_for_anomaly = true;
                let mut deferred_jsons: Vec<(String, Vec<u8>)> = Vec::new();
                let mut deferred_nested: Vec<Vec<u8>> = Vec::new();
                let mut deferred_classes: Vec<(String, Vec<u8>)> = Vec::new();

                for entry in recovered {
                    let norm = entry.name.replace('\\', "/");
                    let lower = norm.to_ascii_lowercase();
                    data.record_entry_metadata(&norm, false);

                    if entry.data.is_empty() {
                        continue;
                    }
                    if is_manifest_path(&lower) {
                        let text = String::from_utf8_lossy(&entry.data);
                        if matches!(
                            lower.as_str(),
                            "fabric.mod.json" | "quilt.mod.json" | "mcmod.info"
                        ) {
                            parse_fabric_or_quilt_json(&lower, &text, &mut data.manifest);
                        } else if lower == "meta-inf/mods.toml"
                            || lower == "meta-inf/neoforge.mods.toml"
                        {
                            parse_mods_toml(&lower, &text, &mut data.manifest);
                        } else if lower == "meta-inf/manifest.mf" {
                            parse_manifest_mf(&text, &mut data.manifest);
                        }
                    } else if lower.ends_with(".json") {
                        deferred_jsons.push((norm, entry.data));
                    } else if lower.starts_with("meta-inf/jars/") && lower.ends_with(".jar") {
                        deferred_nested.push(entry.data);
                    } else if allowed_meta.is_none()
                        && lower.ends_with(".class")
                        && !is_ignored_class_for_utf8(&lower)
                    {
                        deferred_classes.push((norm, entry.data));
                    }
                }

                for (norm, raw) in deferred_jsons {
                    let lower = norm.to_ascii_lowercase();
                    if lower.contains("mixin")
                        || data
                            .manifest
                            .mixin_configs
                            .iter()
                            .any(|m| m.eq_ignore_ascii_case(&norm))
                    {
                        let text = String::from_utf8_lossy(&raw);
                        parse_mixin_json_text(&text, &mut data.mixin_packages);
                    }
                }
                for nested in deferred_nested {
                    if data.nested_count >= MAX_NESTED_JARS
                        || data.total_nested_bytes >= MAX_TOTAL_NESTED_BYTES
                    {
                        break;
                    }
                    data.nested_count += 1;
                    data.total_nested_bytes = data.total_nested_bytes.saturating_add(nested.len());
                    data.inspect_nested_jar(&nested);
                }
                if allowed_meta.is_none() {
                    let mixin_prefixes: Vec<String> = data
                        .mixin_packages
                        .iter()
                        .map(|p| p.to_ascii_lowercase())
                        .collect();
                    deferred_classes
                        .sort_by_key(|(norm, _)| class_inspect_priority(norm, &mixin_prefixes));
                    for (class_name, raw) in deferred_classes {
                        if data.classes_inspected >= MAX_CLASSES_INSPECTED
                            || data.total_class_pool_bytes >= MAX_CLASS_POOL_BYTES
                        {
                            break;
                        }
                        data.collect_class_utf8(&class_name, &raw);
                    }
                }
            }
        }
    }

    let CollectedArchiveData {
        behaviour,
        mut class_manifest,
        manifest_incomplete,
        counted_classes,
        mut zip_anomalies,
        manifest,
        mixin_packages,
        namespaces,
        mut embedded_files,
        mut nested_jars,
        nested_identity,
        nested_paths,
        level2_paths,
        level2_dotted_classes,
        level3_utf8,
        class_files_total,
        short_class_files,
        unicode_classes,
        ..
    } = data;

    if archive_corrupt {
        zip_anomalies
            .push("Повреждённый ZIP/JAR заголовок (не удалось прочитать записи)".to_string());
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
    let mut obfuscated =
        unicode_classes || (!item.is_version_jar && class_files_total >= 15 && short_ratio >= 0.45);

    let has_hard_embedded = embedded_files.iter().any(|f| {
        let l = f.to_ascii_lowercase();
        l.ends_with(".exe") || l.ends_with(".dvm") || l.ends_with(".dbd")
    });

    // Level 1 (Metadata / Identity)
    let mut level1_identity: Vec<String> = vec![filename.clone()];
    if item.is_version_jar {
        if let Some(parent_name) = item
            .path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
        {
            level1_identity.push(parent_name.to_string());
        }
    }
    if let Some(ref mid) = manifest.mod_id {
        level1_identity.push(mid.clone());
    }
    if let Some(ref mname) = manifest.name {
        level1_identity.push(mname.clone());
    }
    level1_identity.extend(manifest.mixin_configs.iter().cloned());
    for pkg in &mixin_packages {
        level1_identity.push(pkg.clone());
        let slash = pkg.replace('.', "/");
        if slash != *pkg {
            level1_identity.push(slash);
        }
    }
    level1_identity.extend(manifest.manifest_mf_flags.iter().cloned());
    level1_identity.extend(namespaces.iter().map(|ns| format!("assets/{ns}/")));
    level1_identity.extend(embedded_files.iter().cloned());
    level1_identity.extend(nested_jars.iter().cloned());
    level1_identity.extend(nested_identity);

    let mut matched_protector_markers: Vec<&'static str> = Vec::new();
    let mut matched_hard_cheat_markers: Vec<&'static str> = Vec::new();
    for item_str in level1_identity
        .iter()
        .chain(level2_paths.iter())
        .chain(level2_dotted_classes.iter())
        .chain(nested_paths.iter())
    {
        let lower = item_str.to_ascii_lowercase();
        for &pat in HARD_PROTECTOR_MARKERS {
            if lower.contains(pat) && !matched_protector_markers.contains(&pat) {
                matched_protector_markers.push(pat);
            }
        }
        for &pat in HARD_CHEAT_PACKAGE_MARKERS {
            if lower.contains(pat) && !matched_hard_cheat_markers.contains(&pat) {
                matched_hard_cheat_markers.push(pat);
            }
        }
    }
    let has_protector_marker = !matched_protector_markers.is_empty();
    let has_hard_cheat_marker = !matched_hard_cheat_markers.is_empty();

    let mut ns_vec: Vec<String> = namespaces.into_iter().collect();
    ns_vec.sort();
    ns_vec.truncate(20);

    // Priority check for SHA-256 whitelist: only check hard anomalies (exe/dvm/dbd, ZIP spoofing/protector)
    if let Some(allowed) = allowed_meta {
        if !has_hard_embedded && zip_anomalies.is_empty() && !has_protector_marker {
            obfuscated = false;
            embedded_files.truncate(20);
            nested_jars.truncate(20);
            let notes = Some(format!(
                "SHA-256 подтверждён в белом списке модов FunTime{}.",
                allowed
                    .name
                    .as_deref()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default()
            ));
            return Some(AnalyzedJarOutcome {
                from_mods_dir: item.from_mods_dir,
                mod_entry: ScannerModEntry {
                    id: Some(format!("mod-{}", &sha256[..12])),
                    filename,
                    file_path: Some(path_str.clone()),
                    path: Some(path_str),
                    size: Some(size),
                    sha256: Some(sha256),
                    status: "allowed".to_string(),
                    mod_id: manifest.mod_id,
                    name: manifest.name.or_else(|| allowed.name.clone()),
                    version: manifest.version,
                    loader: manifest.loader,
                    minecraft_dir: item.minecraft_dir.clone(),
                    capabilities: Vec::new(),
                    game_version: manifest.game_version,
                    class_manifest: Vec::new(),
                    class_manifest_complete: None,
                    forensic_links: Vec::new(),
                    obfuscated,
                    zip_anomalies,
                    asset_namespaces: ns_vec,
                    embedded_files,
                    nested_jars,
                    triggers: Vec::new(),
                    matched_rules: Vec::new(),
                    notes,
                    modified_at,
                },
                findings: Vec::new(),
                timeline: Vec::new(),
            });
        }
    }

    let mut hits = JarHitState::default();
    for cap in behaviour {
        if cap.affects_verdict == Some(true) {
            let id = cap.id.as_deref().unwrap_or("unknown");
            let title = cap.title.as_deref().unwrap_or("Изменение поведения");
            hits.has_forbidden_mod_rule = true;
            hits.highest_sev = Some(Severity::High);
            hits.triggers.push(format!("JVM Code: {title}"));
            let rule_id = format!("bytecode-{id}");
            hits.matched_rule_ids.push(rule_id.clone());
            hits.findings.push(ScannerFinding {
                id: format!("jar-{rule_id}-{}", &sha256[..8]),
                category: "mod".into(),
                severity: Severity::High,
                title: format!("{title}: {filename}"),
                description: cap.detail.clone(),
                rule_name: cap.title.clone(),
                rule_id: Some(rule_id),
                file_path: Some(path_str.clone()),
                sha256: Some(sha256.clone()),
                timestamp: modified_at.clone(),
                source: Some("jar".into()),
                ..Default::default()
            });
            hits.capabilities.push(cap);
        }
    }
    let mut timeline: Vec<ScannerTimelineEvent> = Vec::new();

    if unicode_classes {
        hits.capabilities.push(ScannerModCapability {
            id: Some("cap-unicode-classes".to_string()),
            kind: Some("signal".to_string()),
            title: Some("Unicode-имена классов".to_string()),
            detail: Some("В JAR присутствуют не-ASCII имена .class файлов.".to_string()),
            ..Default::default()
        });
    }
    if obfuscated && !unicode_classes {
        hits.capabilities.push(ScannerModCapability {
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
        hits.capabilities.push(ScannerModCapability {
            id: Some("cap-manifest".to_string()),
            kind: Some("signal".to_string()),
            title: Some(flag.clone()),
            ..Default::default()
        });
    }

    let bytecode_analysis = if allowed_meta.is_none() {
        detect_bytecode_cheat_modules(
            &level3_utf8,
            &level2_paths,
            &manifest.mixin_configs,
            &mixin_packages,
        )
    } else {
        BytecodeCheatAnalysis::default()
    };

    // Pass A: Explicit cheat_client, injector, prot-*, and (non-version) dll rules
    let mut confirmed_level12_hits: Vec<(&ScanRule, String)> = Vec::new();
    let mut level3_only_hits: Vec<(&ScanRule, String)> = Vec::new();

    let sha256_slice = [sha256.clone()];
    let name_hint = rules.exact_name_hint("jar", &filename);
    for rule in rules.rules_for_target("jar") {
        let is_core_rule = is_protector_or_cheat_rule(rule);
        let is_dll_rule = !item.is_version_jar && rule.category == "dll";
        let is_hash_rule = is_sha256_hash_rule(rule);
        if !is_core_rule && !is_dll_rule && !is_hash_rule {
            continue;
        }
        if allowed_meta.is_some() && !rule.id.starts_with("prot-") && !is_hash_rule {
            continue;
        }

        if is_hash_rule {
            if let Some(pat) = match_rule_on_slice(rule, &sha256_slice) {
                confirmed_level12_hits.push((rule, pat));
            }
            continue;
        }

        // Only the first entry is the bare filename. Keep independent evidence
        // (metadata, payloads, packages and verified hashes) fully effective.
        let identity = if name_hint.is_some_and(|hint| rule.overlaps_name_hint(hint)) {
            &level1_identity[1..]
        } else {
            &level1_identity[..]
        };
        if let Some(pat) = match_rule_on_slice(rule, identity) {
            confirmed_level12_hits.push((rule, pat));
        } else if let Some(pat) = match_rule_on_slice(rule, &level2_paths)
            .or_else(|| match_rule_on_slice(rule, &level2_dotted_classes))
            .or_else(|| {
                if is_core_rule {
                    match_rule_on_slice(rule, &nested_paths)
                } else {
                    None
                }
            })
        {
            confirmed_level12_hits.push((rule, pat));
        } else if is_core_rule && allowed_meta.is_none() {
            if let Some(pat) = match_rule_on_slice(rule, &level3_utf8) {
                level3_only_hits.push((rule, pat));
            }
        }
    }

    for (rule, pat) in &confirmed_level12_hits {
        hits.record_rule_hit(
            rule,
            pat.clone(),
            &filename,
            &path_str,
            &sha256,
            modified_at.as_deref(),
        );
    }

    let bytecode_corroborates = if item.is_version_jar {
        bytecode_analysis.detected_families.len() >= 2
    } else {
        !bytecode_analysis.detected_families.is_empty()
    };
    let has_corroboration_for_l3 = !confirmed_level12_hits.is_empty()
        || has_protector_marker
        || has_hard_cheat_marker
        || has_hard_embedded
        || !embedded_files.is_empty()
        || unicode_classes
        || recovered_for_anomaly
        || bytecode_corroborates
        || level3_only_hits.len() >= 2;

    if has_corroboration_for_l3 {
        for (rule, pat) in level3_only_hits {
            hits.record_rule_hit(
                rule,
                pat,
                &filename,
                &path_str,
                &sha256,
                modified_at.as_deref(),
            );
        }
    }

    if has_protector_marker
        && !hits
            .capabilities
            .iter()
            .any(|c| c.level.as_deref() == Some("protection"))
    {
        hits.capabilities.push(ScannerModCapability {
            id: Some("code_protection".into()),
            kind: Some("protection".into()),
            level: Some("protection".into()),
            affects_verdict: Some(false),
            title: Some("Защита кода".into()),
            detail: Some(matched_protector_markers.join(", ")),
            ..Default::default()
        });
    }
    if has_hard_cheat_marker && !hits.has_cheat_rule {
        hits.has_cheat_rule = true;
        hits.highest_sev = Some(Severity::Critical);
        let mut combined_markers: Vec<&str> = Vec::new();
        combined_markers.extend(matched_protector_markers.iter().copied());
        combined_markers.extend(matched_hard_cheat_markers.iter().copied());
        let markers_str = combined_markers.join(", ");
        hits.triggers
            .push(format!("Протектор/чит-пакет ({markers_str})"));
        hits.matched_rule_ids
            .push("jar-hard-protector-cheat".to_string());
        hits.findings.push(ScannerFinding {
            id: format!("jar-prot-{}", &sha256[..8]),
            category: "cheat_client".to_string(),
            severity: Severity::Critical,
            title: format!("Протектор или скрытый чит-пакет: {filename}"),
            description: Some(format!(
                "В структуре JAR обнаружены явные маркеры протектора или чит-рантайма: {markers_str}."
            )),
            rule_name: Some("Коммерческий протектор / чит-рантайм".to_string()),
            rule_id: Some("jar-hard-protector-cheat".to_string()),
            matched_value: Some(markers_str),
            file_path: Some(path_str.clone()),
            path: Some(path_str.clone()),
            sha256: Some(sha256.clone()),
            timestamp: modified_at.clone(),
            detected_at: modified_at.clone(),
            source: Some("jar".to_string()),
            ..Default::default()
        });
    }

    let trigger_bytecode = if allowed_meta.is_some() {
        false
    } else if item.is_version_jar {
        bytecode_analysis.detected_families.len() >= 2
    } else {
        !bytecode_analysis.detected_families.is_empty()
            && (bytecode_analysis.detected_families.len() >= 2
                || obfuscated
                || !zip_anomalies.is_empty()
                || unicode_classes
                || bytecode_analysis.class_utf8_hit_count >= 2)
    };

    if trigger_bytecode {
        hits.has_cheat_rule = true;
        hits.highest_sev = Some(Severity::Critical);

        let mut family_labels = Vec::with_capacity(bytecode_analysis.detected_families.len());
        for (label, tokens) in &bytecode_analysis.detected_families {
            family_labels.push(*label);
            hits.triggers
                .push(format!("{label} ({})", tokens.join(", ")));
        }
        hits.matched_rule_ids
            .push("bytecode-cheat-modules".to_string());

        let matched_tokens_str = bytecode_analysis.matched_tokens.join(", ");
        hits.capabilities.push(ScannerModCapability {
            id: Some("bytecode-cheat-modules".to_string()),
            kind: Some("cheat".to_string()),
            title: Some("Чит-модули в байткоде".to_string()),
            detail: Some(matched_tokens_str.clone()),
            ..Default::default()
        });

        hits.findings.push(ScannerFinding {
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

    let claimed_legit_mod = detect_claimed_legit_mod(&filename, &manifest);
    let package_mismatch = claimed_legit_mod
        .as_deref()
        .map(|claimed| has_expected_package_mismatch(claimed, &level2_paths))
        .unwrap_or(false);

    let is_spoofed_mod = claimed_legit_mod.is_some()
        && !item.is_version_jar
        && allowed_meta.is_none()
        && (hits.has_cheat_rule
            || hits.has_dll_rule
            || has_hard_embedded
            || has_hard_cheat_marker
            || hits
                .capabilities
                .iter()
                .any(|c| c.affects_verdict == Some(true))
            || bytecode_analysis
                .matched_tokens
                .iter()
                .any(|t| COMBAT_CHEAT_TOKENS.contains(&t.as_str()))
            || (package_mismatch && trigger_bytecode));

    if is_spoofed_mod {
        if let Some(ref raw_mod_id) = claimed_legit_mod {
            let prior_triggers = hits.triggers.clone();
            hits.has_cheat_rule = true;
            hits.highest_sev = Some(Severity::Critical);

            let spoof_trigger = format!("Маскировка чита под популярный мод ({raw_mod_id})");
            hits.triggers.push(spoof_trigger.clone());
            hits.matched_rule_ids
                .push("jar-spoofed-popular-mod".to_string());

            let matched_modules_detail = if !bytecode_analysis.matched_tokens.is_empty() {
                bytecode_analysis.matched_tokens.join(", ")
            } else if !prior_triggers.is_empty() {
                prior_triggers.join(", ")
            } else if has_hard_embedded || !embedded_files.is_empty() {
                embedded_files.join(", ")
            } else if recovered_for_anomaly {
                "повреждён Central Directory ZIP/JAR".to_string()
            } else if unicode_classes {
                "Unicode-имена классов".to_string()
            } else {
                "несоответствие пакетов классов заявленному моду".to_string()
            };

            hits.capabilities.push(ScannerModCapability {
                id: Some("jar-spoofed-popular-mod".to_string()),
                kind: Some("cheat".to_string()),
                title: Some(spoof_trigger),
                detail: Some(matched_modules_detail.clone()),
                ..Default::default()
            });

            hits.findings.push(ScannerFinding {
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
                    format!("{raw_mod_id}: {matched_modules_detail}")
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

    // Pass B: Generic `category == "mod"` rules (ONLY Level 1 & Level 2; skipped for versions/ and clean allowed mod_ids)
    let is_allowed_funtime_mod_id = manifest
        .mod_id
        .as_deref()
        .map(|id| {
            let norm = id.trim().to_ascii_lowercase();
            ALLOWED_FUNTIME_MOD_IDS.iter().any(|&a| a == norm)
        })
        .unwrap_or(false);

    let skip_generic_mod_rules = item.is_version_jar
        || (is_allowed_funtime_mod_id
            && !is_spoofed_mod
            && !hits.has_cheat_rule
            && !hits.has_dll_rule
            && !has_protector_marker
            && !has_hard_cheat_marker
            && !has_hard_embedded
            && !package_mismatch);

    if allowed_meta.is_none() && !skip_generic_mod_rules {
        for rule in rules.rules_for_target("jar") {
            if rule.category != "mod"
                || is_protector_or_cheat_rule(rule)
                || is_sha256_hash_rule(rule)
            {
                continue;
            }
            let matched = if rule.id.starts_with("name-hint-") {
                match_rule_on_slice(rule, std::slice::from_ref(&filename))
            } else {
                match_rule_on_slice(rule, &level1_identity)
                    .or_else(|| match_rule_on_slice(rule, &level2_paths))
                    .or_else(|| match_rule_on_slice(rule, &level2_dotted_classes))
            };
            if let Some(pat) = matched {
                hits.record_rule_hit(
                    rule,
                    pat,
                    &filename,
                    &path_str,
                    &sha256,
                    modified_at.as_deref(),
                );
            }
        }
    }

    // Embedded executable / .dvm / .dbd warning even if specific rule didn't trigger
    if has_hard_embedded && !hits.has_cheat_rule {
        hits.has_cheat_rule = true;
        hits.highest_sev = Some(Severity::Critical);
        hits.findings.push(ScannerFinding {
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

    if !zip_anomalies.is_empty() && hits.findings.is_empty() {
        hits.findings.push(ScannerFinding {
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
        || hits.has_conditional_rule;

    let status = if hits.has_cheat_rule {
        "cheat".to_string()
    } else if hits.has_forbidden_mod_rule {
        "forbidden".to_string()
    } else if allowed_meta.is_some() && zip_anomalies.is_empty() && !has_hard_embedded {
        "allowed".to_string()
    } else if hits.has_name_hint {
        "suspicious".to_string()
    } else if is_conditional {
        "conditional".to_string()
    } else if obfuscated
        || !zip_anomalies.is_empty()
        || (!item.is_version_jar && !embedded_files.is_empty())
    {
        "suspicious".to_string()
    } else {
        "unknown".to_string()
    };

    if status == "cheat" || status == "forbidden" || status == "suspicious" {
        let sev = hits.highest_sev.unwrap_or(if status == "cheat" {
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
            description: if hits.triggers.is_empty() {
                Some(zip_anomalies.join("; "))
            } else {
                Some(hits.triggers.join(", "))
            },
            file_path: Some(path_str.clone()),
            path: Some(path_str.clone()),
            action: Some(status.clone()),
            ..Default::default()
        });
    }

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
            claimed_legit_mod.as_deref().unwrap_or("unknown")
        ))
    } else if !zip_anomalies.is_empty() {
        Some(zip_anomalies.join("; "))
    } else {
        None
    };

    let class_manifest_complete = (!class_manifest.is_empty() || claimed_legit_mod.is_some())
        .then_some(
            !class_manifest.is_empty()
                && !manifest_incomplete
                && !archive_corrupt
                && !recovered_for_anomaly
                && zip_anomalies.is_empty()
                && counted_classes == class_manifest.len(),
        );
    class_manifest.sort_by(|a, b| a.name.cmp(&b.name));
    for cap in &mut hits.capabilities {
        if cap.level.is_none() {
            let level = match cap.kind.as_deref() {
                Some("cheat") => "cheat",
                Some("forbidden") => "function",
                _ => "capability",
            };
            cap.level = Some(level.into());
            cap.affects_verdict = Some(matches!(cap.kind.as_deref(), Some("cheat" | "forbidden")));
        }
    }
    // Keep non-actionable hints local. A reference or rendering hook cannot
    // become a report finding merely because it is present in the input.
    hits.capabilities
        .retain(|cap| cap.affects_verdict == Some(true));
    let mod_entry = ScannerModEntry {
        class_manifest,
        class_manifest_complete,
        game_version: manifest.game_version,
        forensic_links: Vec::new(),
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
        capabilities: hits.capabilities,
        obfuscated,
        zip_anomalies,
        asset_namespaces: ns_vec,
        embedded_files,
        nested_jars,
        triggers: hits.triggers,
        matched_rules: hits.matched_rule_ids,
        notes,
        modified_at,
    };

    Some(AnalyzedJarOutcome {
        from_mods_dir: item.from_mods_dir,
        mod_entry,
        findings: hits.findings,
        timeline,
    })
}

pub fn analyze_jars<F>(
    jars: &[DiscoveredJar],
    rules: &RuleEngine,
    stats: &mut ScannerStats,
    mut on_progress: F,
) -> (
    Vec<ScannerModEntry>,
    Vec<ScannerFinding>,
    Vec<ScannerTimelineEvent>,
)
where
    F: FnMut(usize, usize, &str, &ScannerStats),
{
    let total = jars.len();
    if total == 0 {
        return (Vec::new(), Vec::new(), Vec::new());
    }

    let done_counter = AtomicU64::new(0);
    let mut manifest_budget = 2 * 1024 * 1024usize;
    // Process in small batches so UI progress updates smoothly while keeping rayon parallelism
    let mut all_outcomes = Vec::with_capacity(total);
    for chunk in jars.chunks(24) {
        let mut chunk_outcomes: Vec<AnalyzedJarOutcome> = chunk
            .par_iter()
            .filter_map(|jar| {
                let res = analyze_single_jar(jar, rules);
                done_counter.fetch_add(1, Ordering::Relaxed);
                res
            })
            .collect();

        let done = done_counter.load(Ordering::Relaxed) as usize;
        stats.jars_analyzed += chunk_outcomes.len() as u64;
        for outcome in &mut chunk_outcomes {
            let m = &mut outcome.mod_entry;
            let bytes = serde_json::to_vec(&m.class_manifest)
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            if !m.class_manifest.is_empty() && bytes > manifest_budget {
                m.class_manifest.clear();
                m.class_manifest_complete = Some(false);
            } else if !m.class_manifest.is_empty() {
                manifest_budget -= bytes;
            }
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

    let temp_copies: Vec<_> = all_outcomes
        .iter()
        .filter(|o| !o.from_mods_dir)
        .filter_map(|o| {
            let m = &o.mod_entry;
            Some((
                m.sha256.clone()?,
                m.file_path.clone()?,
                m.modified_at.clone(),
            ))
        })
        .collect();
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

    super::forensics::link_temp_hashes(&mut mods, &temp_copies, &std::env::temp_dir());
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
                is_version_jar: false,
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
                zw.start_file(
                    format!("a/b/{}.class", (b'a' + (i % 20) as u8) as char),
                    opts,
                )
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
                is_version_jar: false,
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
        let payload = b"net/xolt/freecam/KillAura";
        class_bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        class_bytes.extend_from_slice(payload);

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("fabric.mod.json", opts).unwrap();
            zw.write_all(br#"{"id":"freecam","name":"FreeCam","version":"1.0.0"}"#)
                .unwrap();
            zw.start_file("net/xolt/freecam/Hint.class", opts).unwrap();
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
                is_version_jar: false,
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
                is_version_jar: false,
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
    fn filename_hints_alone_are_reviewable_not_forbidden() {
        let rules = RuleEngine::from_embedded();
        let bytes = build_test_jar(r#"{"id":"plain","name":"Plain","version":"1.0"}"#, &[]);
        for base in [
            "Sadnes", "VenusFree", "MarafedovClient", "troxill", "Цветок Client",
            "Arbuz", "nightdlc", "brokke", "zakodlc", "zenith-launcher",
        ] {
            for target in ["file", "usn", "process"] {
                for ext in ["jar", "exe"] {
                    let name = format!("{base}.{ext}");
                    let hits = rules.matching_rules(target, &name);
                    assert!(hits.iter().any(|(rule, _)| rule.severity == Severity::Medium), "{target}: {name}");
                    assert!(hits.iter().all(|(rule, _)| rule.severity < Severity::High), "{target}: {name}");
                }
            }
            let tmp = TempJar::new(&format!("{base}.jar"), &bytes);
            let out = analyze_single_jar(
                &DiscoveredJar {
                    path: tmp.path.clone(),
                    minecraft_dir: None,
                    launcher: None,
                    from_mods_dir: true,
                    is_version_jar: false,
                },
                &rules,
            ).unwrap();
            assert_eq!(out.mod_entry.status, "suspicious", "{base}");
            assert!(out.mod_entry.capabilities.is_empty(), "{base}");
            assert!(out.findings.iter().any(|finding|
                finding.severity == Severity::Medium && finding.category == "mod"
                    && finding.rule_id.as_deref().is_some_and(|id| id.starts_with("name-hint-"))
            ), "{base}");
            let (verdict, _) = super::super::compute_verdict_and_score(
                &out.findings, &[out.mod_entry], false, false,
            );
            assert!(matches!(verdict, crate::models::Verdict::Warnings), "{base}");
        }
    }

    #[test]
    fn ordinary_legit_packages_do_not_create_cheat_evidence() {
        let rules = RuleEngine::from_embedded();
        for id in [
            "viafabricplus",
            "replaymod",
            "flashback",
            "litematica",
            "minihud",
            "jade",
            "sodium",
            "iris",
            "itemscroller",
            "armorhud",
            "neat",
            "pulsevisuals",
        ] {
            let meta = serde_json::json!({"id":id,"name":id,"version":"1.0.0","depends":{"minecraft": ">=1.20"}});
            let pool = build_class_with_utf8_constants(&[
                "Velocity",
                "Freecam",
                "class_310",
                "setBoundingBox",
                "net/viaversion/compat/AimAssist",
                "HudEditor",
                "ModuleManager",
            ]);
            let name = format!("{id}-1.0.0.jar");
            let jar = build_test_jar(&meta.to_string(), &[("demo/Renderer.class", &pool)]);
            let tmp = TempJar::new(&name, &jar);
            let analyzed = analyze_single_jar(
                &DiscoveredJar {
                    path: tmp.path.clone(),
                    minecraft_dir: None,
                    launcher: None,
                    from_mods_dir: true,
                    is_version_jar: false,
                },
                &rules,
            )
            .unwrap();
            assert!(
                !matches!(analyzed.mod_entry.status.as_str(), "forbidden" | "cheat"),
                "{id}: {:?}",
                analyzed.mod_entry.triggers
            );
            assert!(analyzed.mod_entry.capabilities.is_empty(), "{id}");
            assert!(analyzed.mod_entry.game_version.is_none());
            if id == "sodium" {
                assert_eq!(analyzed.mod_entry.class_manifest_complete, Some(true));
                assert_eq!(
                    analyzed.mod_entry.class_manifest[0].sha256,
                    sha256_hex(&pool)
                );
            }
        }
    }

    #[test]
    fn legit_renderers_and_help_text_are_not_module_identities() {
        let text = vec![
            "KillAura".to_string(),
            "show ESP and AutoBuy".to_string(),
            "net/viaversion/compat/AimAssist".into(),
            "client/render/FreeCamRenderer".into(),
            "HudEditor".into(),
        ];
        let samples = detect_bytecode_cheat_modules(&text, &[], &[], &[]);
        assert!(samples.detected_families.is_empty());
        assert!(exact_minecraft_version(">=1.20").is_none());
        assert!(exact_minecraft_version("[1.20,1.21)").is_none());
        assert_eq!(
            exact_minecraft_version("=1.21.4").as_deref(),
            Some("1.21.4")
        );
        let mut data = CollectedArchiveData::default();
        parse_fabric_or_quilt_json(
            "fabric.mod.json",
            r#"{"id":"sodium","depends":{"minecraft":"1.21.4"}}"#,
            &mut data.manifest,
        );
        data.collect_class_utf8("test/Example.class", b"sample");
        assert_eq!(data.manifest.game_version.as_deref(), Some("1.21.4"));
        assert_eq!(data.class_manifest[0].sha256, sha256_hex(b"sample"));
    }

    #[test]
    fn detects_spoofed_sodium_jar_with_cheat_bytecode() {
        let cheat_class = build_class_with_utf8_constants(&["me/hidden/combat/KillAura"]);
        let jar_bytes = build_test_jar(
            r#"{"id":"sodium","name":"Sodium","version":"0.5.8"}"#,
            &[(
                "net/caffeinemc/mods/sodium/mixin/RenderMixin.class",
                &cheat_class,
            )],
        );
        let tmp = TempJar::new("sodium-fabric-0.5.8.jar", &jar_bytes);
        let rules = RuleEngine::from_embedded();

        let outcome = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
                is_version_jar: false,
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
            .any(|f| f.severity == Severity::Critical
                && f.rule_id.as_deref() == Some("jar-spoofed-popular-mod")));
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
                is_version_jar: false,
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
            .any(|f| f.severity == Severity::Critical
                && f.rule_id.as_deref() == Some("bytecode-cheat-modules")));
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
        let spoof_class =
            build_class_with_utf8_constants(&["me/hidden/KillAura", "me/hidden/AutoTotem"]);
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
                is_version_jar: false,
            },
            DiscoveredJar {
                path: tmp_mod.path.clone(),
                minecraft_dir: Some("C:\\Users\\test\\AppData\\Roaming\\.minecraft".to_string()),
                launcher: Some("Official".to_string()),
                from_mods_dir: true,
                is_version_jar: false,
            },
            DiscoveredJar {
                path: tmp_cheat.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: false,
                is_version_jar: false,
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

    #[test]
    fn vanilla_proguard_version_jar_not_obfuscated_and_ignores_single_utf8_celestial() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            let celestial_utf8 =
                build_class_with_utf8_constants(&["celestial", "net/minecraft/client/Render"]);
            for i in 0..26u8 {
                let cls_name = format!("{}.class", (b'a' + i) as char);
                zw.start_file(cls_name, opts).unwrap();
                if i == 0 {
                    zw.write_all(&celestial_utf8).unwrap();
                } else {
                    zw.write_all(&[0xCA, 0xFE, 0xBA, 0xBE]).unwrap();
                }
            }
            zw.finish().unwrap();
        }
        let tmp = TempJar::new("1.21.11.jar", cursor.get_ref());
        let rules = RuleEngine::from_embedded();
        let jar = DiscoveredJar {
            path: tmp.path.clone(),
            minecraft_dir: Some(r"C:\Users\test\AppData\Roaming\.minecraft".to_string()),
            launcher: Some("Official".to_string()),
            from_mods_dir: false,
            is_version_jar: true,
        };

        let outcome = analyze_single_jar(&jar, &rules).unwrap();
        assert!(!outcome.mod_entry.obfuscated);
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.mod_entry.status, "unknown");

        let mut stats = ScannerStats::default();
        let (mods, findings, _) = analyze_jars(&[jar], &rules, &mut stats, |_, _, _, _| {});
        assert!(mods.is_empty());
        assert!(findings.is_empty());
    }

    #[test]
    fn compat_path_and_utf8_mod_strings_do_not_trigger_cheat_or_forbidden() {
        let compat_class = build_class_with_utf8_constants(&["nofog", "hitboxes"]);
        let jar_bytes = build_test_jar(
            r#"{"id":"shader-compat-helper","name":"Shader Compat Helper","version":"1.0.0"}"#,
            &[("compat/replaymod/Hook.class", &compat_class)],
        );
        let tmp = TempJar::new("shader-compat-helper.jar", &jar_bytes);
        let rules = RuleEngine::from_embedded();

        let outcome = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
                is_version_jar: false,
            },
            &rules,
        )
        .unwrap();

        assert_ne!(outcome.mod_entry.status, "cheat");
        assert_ne!(outcome.mod_entry.status, "forbidden");
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn detects_disguised_armorhud_and_viafabricplus_with_platform_inject_or_aethereal_dll() {
        let rules = RuleEngine::from_embedded();

        // Case 1: disguised as armorhud with platform/inject/Bootstrap.class
        let armorhud_bytes = build_test_jar(
            r#"{"id":"armorhud","name":"ArmorHUD","version":"8.1.1"}"#,
            &[("platform/inject/Bootstrap.class", &[0xCA, 0xFE, 0xBA, 0xBE])],
        );
        let tmp_armorhud = TempJar::new("armorhud-8.1.1.jar", &armorhud_bytes);
        let out_armorhud = analyze_single_jar(
            &DiscoveredJar {
                path: tmp_armorhud.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
                is_version_jar: false,
            },
            &rules,
        )
        .unwrap();
        assert_eq!(out_armorhud.mod_entry.status, "cheat");
        assert!(out_armorhud
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical));

        // Case 2: disguised as ViaFabricPlus with aethereal_native.dll
        let via_bytes = build_test_jar(
            r#"{"id":"viafabricplus","name":"ViaFabricPlus","version":"3.4.4"}"#,
            &[("natives/windows-x64/aethereal_native.dll", b"MZ\x90\x00")],
        );
        let tmp_via = TempJar::new("ViaFabricPlus-3.4.4.jar", &via_bytes);
        let out_via = analyze_single_jar(
            &DiscoveredJar {
                path: tmp_via.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
                is_version_jar: false,
            },
            &rules,
        )
        .unwrap();
        assert_eq!(out_via.mod_entry.status, "cheat");
        assert!(out_via
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical));
    }

    #[test]
    fn legitimate_viafabricplus_with_1_8_expandhitbox_and_nested_viabedrock_is_not_flagged() {
        let mut nested_cursor = Cursor::new(Vec::new());
        {
            let mut nzw = zip::ZipWriter::new(&mut nested_cursor);
            let opts = zip::write::SimpleFileOptions::default();
            nzw.start_file("fabric.mod.json", opts).unwrap();
            nzw.write_all(br#"{"id":"viabedrock","name":"ViaBedrock","version":"0.0.16"}"#)
                .unwrap();
            nzw.start_file(
                "net/raphimc/viabedrock/protocol/data/enums/bedrock/CameraAimAssistPresetPacketOperation.class",
                opts,
            )
            .unwrap();
            nzw.write_all(&[0xCA, 0xFE, 0xBA, 0xBE]).unwrap();
            nzw.start_file(
                "com/viaversion/viaversion/commands/ViaCommandManager.class",
                opts,
            )
            .unwrap();
            nzw.write_all(&[0xCA, 0xFE, 0xBA, 0xBE]).unwrap();
            nzw.finish().unwrap();
        }
        let nested_jar_bytes = nested_cursor.into_inner();
        let mixin_class =
            build_class_with_utf8_constants(&["expandHitbox", "net/minecraft/world/entity/Entity"]);
        let jar_bytes = build_test_jar(
            r#"{"id":"viafabricplus","name":"ViaFabricPlus","version":"5.0.1"}"#,
            &[
                (
                    "com/viaversion/viafabricplus/injection/mixin/features/v1_8/movement/MixinEntity.class",
                    &mixin_class,
                ),
                ("META-INF/jars/ViaBedrock-0.0.16.jar", &nested_jar_bytes),
            ],
        );

        let tmp = TempJar::new("ViaFabricPlus-5.0.1.jar", &jar_bytes);
        let rules = RuleEngine::from_embedded();
        let outcome = analyze_single_jar(
            &DiscoveredJar {
                path: tmp.path.clone(),
                minecraft_dir: None,
                launcher: None,
                from_mods_dir: true,
                is_version_jar: false,
            },
            &rules,
        )
        .unwrap();

        assert_eq!(outcome.mod_entry.status, "unknown");
        assert!(!outcome.mod_entry.obfuscated);
        assert!(outcome.findings.is_empty());
        assert!(outcome.mod_entry.triggers.is_empty());
    }
}
