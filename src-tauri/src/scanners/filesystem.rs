use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::models::{
    ScannerFinding, ScannerForensicEntry, ScannerMinecraftInstall, ScannerStats,
    ScannerTimelineEvent, Severity,
};
use crate::rules::RuleEngine;

#[derive(Debug, Clone)]
pub struct DiscoveredJar {
    pub path: PathBuf,
    pub minecraft_dir: Option<String>,
    pub launcher: Option<String>,
    pub from_mods_dir: bool,
    pub is_version_jar: bool,
}

#[derive(Debug, Default)]
pub struct FilesystemDiscovery {
    pub minecraft_installs: Vec<ScannerMinecraftInstall>,
    pub jars: Vec<DiscoveredJar>,
    pub configs: Vec<ScannerForensicEntry>,
    pub findings: Vec<ScannerFinding>,
    pub timeline: Vec<ScannerTimelineEvent>,
}

const KNOWN_CHEAT_ROOT_FOLDERS: &[(&str, &str)] = &[
    ("Nursultan", "Nursultan"),
    ("Celestial", "Celestial"),
    ("Expensive", "Expensive"),
    ("Delta", "Delta"),
    ("Wild", "Wild"),
    ("WildClient", "WildClient"),
    ("WexSide", "WexSide"),
    ("Akrien", "Akrien"),
    ("Catlavan", "Catlavan"),
    ("Rockstar", "Rockstar"),
    ("Excellent", "Excellent"),
    ("Minced", "Minced"),
    ("Doomsday", "Doomsday"),
    ("Venus", "Venus"),
];

pub fn fixed_drive_letters() -> Vec<char> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

        const DRIVE_FIXED: u32 = 3;
        let mask = unsafe { GetLogicalDrives() };
        let mut drives = Vec::new();
        if mask != 0 {
            for i in 0..26u8 {
                if (mask & (1u32 << i)) != 0 {
                    let letter = (b'A' + i) as char;
                    let root = format!("{letter}:\\");
                    let wide: Vec<u16> = OsStr::new(&root)
                        .encode_wide()
                        .chain(std::iter::once(0))
                        .collect();
                    let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
                    if dtype == DRIVE_FIXED {
                        drives.push(letter);
                    }
                }
            }
        }
        if drives.is_empty() {
            drives.push('C');
        }
        drives
    }
    #[cfg(not(windows))]
    {
        vec!['C']
    }
}

fn is_token_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub fn matches_token_boundary(text_lower: &str, token_lower: &str) -> bool {
    let bytes = text_lower.as_bytes();
    let tbytes = token_lower.as_bytes();
    if tbytes.is_empty() || bytes.len() < tbytes.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = text_lower[start..].find(token_lower) {
        let idx = start + rel;
        let end = idx + tbytes.len();
        let left_ok = idx == 0 || !is_token_word_byte(bytes[idx - 1]);
        let right_ok = end == bytes.len() || !is_token_word_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

pub fn is_cheat_config_name(name_lower: &str) -> bool {
    CHEAT_CONFIG_TOKENS
        .iter()
        .any(|tok| matches_token_boundary(name_lower, tok))
}

pub fn is_version_jar_path(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let mut saw_versions = false;
    for comp in parent.components() {
        if let std::path::Component::Normal(os) = comp {
            let Some(name) = os.to_str() else {
                continue;
            };
            if name.eq_ignore_ascii_case("versions") {
                saw_versions = true;
            } else if saw_versions && name.eq_ignore_ascii_case("mods") {
                return false;
            }
        }
    }
    saw_versions
}

const CHEAT_CONFIG_TOKENS: &[&str] = &[
    "nursultan",
    "celestial",
    "expensive",
    "catlavan",
    "wexside",
    "akrien",
    "doomsday",
    "meteor-client",
    "baritone",
    "liquidbounce",
    "wurst",
    "bleachhack",
    "aristois",
    "impact",
    "thunderhack",
    "freecam",
    "xray",
    "litematica",
    "tweakeroo",
    "cheatutils",
];

const APPDATA_FOLDER_TOKENS: &[&str] = &[
    "minecraft",
    "tlauncher",
    "prism",
    "modrinth",
    "feather",
    "lunar",
    "badlion",
    "labymod",
    "curseforge",
    "client",
];

const SKIPPED_DIR_NAMES: &[&str] = &[
    "libraries",
    "runtime",
    "jre",
    "jdk",
    "caches",
    "assets",
    ".gradle",
    ".m2",
    "node_modules",
    "cargo",
    "rustup",
    "target",
];

fn should_skip_dir_entry(entry: &walkdir::DirEntry) -> bool {
    if entry.depth() == 0 || !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
    SKIPPED_DIR_NAMES.iter().any(|skipped| name == *skipped)
}

fn collect_matching_appdata_subdirs(base_dir: &Path, out: &mut Vec<(PathBuf, usize)>) {
    let Ok(entries) = fs::read_dir(base_dir) else {
        return;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if SKIPPED_DIR_NAMES.iter().any(|skipped| dir_name == *skipped) {
            continue;
        }
        let matches_token = is_cheat_config_name(&dir_name)
            || APPDATA_FOLDER_TOKENS
                .iter()
                .any(|tok| dir_name.contains(tok));
        if matches_token {
            out.push((entry.path(), 2));
        }
    }
}

fn normalize_path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn system_time_iso(meta: &fs::Metadata) -> Option<String> {
    let modified = meta.modified().ok()?;
    let dt: chrono::DateTime<chrono::Utc> = modified.into();
    Some(dt.to_rfc3339())
}

fn collect_versions(mc_root: &Path) -> Vec<String> {
    let versions_dir = mc_root.join("versions");
    let Ok(entries) = fs::read_dir(versions_dir) else {
        return Vec::new();
    };
    let mut versions: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .take(25)
        .collect();
    versions.sort();
    versions
}

fn register_mc_dir(
    launcher: &str,
    mc_dir: &Path,
    seen_dirs: &mut HashSet<String>,
    seen_jars: &mut HashSet<String>,
    discovery: &mut FilesystemDiscovery,
) {
    if !mc_dir.is_dir() {
        return;
    }
    let key = normalize_path_key(mc_dir);
    if !seen_dirs.insert(key) {
        return;
    }

    let mods_dir = mc_dir.join("mods");
    let mut mods_count = 0usize;
    let mc_path_str = mc_dir.to_string_lossy().to_string();

    if mods_dir.is_dir() {
        for entry in WalkDir::new(&mods_dir)
            .max_depth(3)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !should_skip_dir_entry(e))
            .filter_map(|e| e.ok())
        {
            if entry.file_type().is_file() {
                let p = entry.path();
                if p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("jar"))
                    .unwrap_or(false)
                {
                    mods_count += 1;
                    let jar_key = normalize_path_key(p);
                    if seen_jars.insert(jar_key) {
                        discovery.jars.push(DiscoveredJar {
                            path: p.to_path_buf(),
                            minecraft_dir: Some(mc_path_str.clone()),
                            launcher: Some(launcher.to_string()),
                            from_mods_dir: true,
                            is_version_jar: false,
                        });
                    }
                }
            }
        }
    }

    let versions = collect_versions(mc_dir);
    let last_played_at = fs::metadata(mc_dir.join("logs").join("latest.log"))
        .ok()
        .or_else(|| fs::metadata(mc_dir).ok())
        .and_then(|m| system_time_iso(&m));

    discovery.minecraft_installs.push(ScannerMinecraftInstall {
        launcher: Some(launcher.to_string()),
        path: mc_path_str,
        mods_dir: mods_dir
            .is_dir()
            .then(|| mods_dir.to_string_lossy().to_string()),
        versions,
        mods_count: Some(mods_count),
        last_played_at,
    });
}

fn discover_minecraft_installations(
    seen_dirs: &mut HashSet<String>,
    seen_jars: &mut HashSet<String>,
    discovery: &mut FilesystemDiscovery,
) -> Vec<(PathBuf, usize)> {
    let mut extra_scan_roots = Vec::new();
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let user_profile = std::env::var_os("USERPROFILE").map(PathBuf::from);

    if let Some(ref ad) = appdata {
        register_mc_dir(
            "Official / .minecraft",
            &ad.join(".minecraft"),
            seen_dirs,
            seen_jars,
            discovery,
        );
        register_mc_dir(
            "TLauncher",
            &ad.join(".tlauncher")
                .join("legacy")
                .join("Minecraft")
                .join("game"),
            seen_dirs,
            seen_jars,
            discovery,
        );
        register_mc_dir(
            "LegacyLauncher",
            &ad.join("LegacyLauncher").join(".minecraft"),
            seen_dirs,
            seen_jars,
            discovery,
        );
        register_mc_dir(
            "Feather Client",
            &ad.join(".feather").join("user-data").join("minecraft"),
            seen_dirs,
            seen_jars,
            discovery,
        );
        register_mc_dir(
            "Feather Client",
            &ad.join(".feather"),
            seen_dirs,
            seen_jars,
            discovery,
        );
        register_mc_dir(
            "Badlion Client",
            &ad.join("Badlion Client"),
            seen_dirs,
            seen_jars,
            discovery,
        );
        register_mc_dir(
            "LabyMod",
            &ad.join(".labymod"),
            seen_dirs,
            seen_jars,
            discovery,
        );

        for (launcher, instances_dir) in [
            ("PrismLauncher", ad.join("PrismLauncher").join("instances")),
            ("MultiMC", ad.join("MultiMC").join("instances")),
            ("ModrinthApp", ad.join("ModrinthApp").join("profiles")),
            (
                "ModrinthApp",
                ad.join("com.modrinth.theseus").join("profiles"),
            ),
        ] {
            if let Ok(entries) = fs::read_dir(&instances_dir) {
                for entry in entries.filter_map(|e| e.ok()) {
                    let base = entry.path();
                    if !base.is_dir() {
                        continue;
                    }
                    let dot_mc = base.join(".minecraft");
                    let plain_mc = base.join("minecraft");
                    if dot_mc.is_dir() {
                        register_mc_dir(launcher, &dot_mc, seen_dirs, seen_jars, discovery);
                    } else if plain_mc.is_dir() {
                        register_mc_dir(launcher, &plain_mc, seen_dirs, seen_jars, discovery);
                    } else if base.join("mods").is_dir() {
                        register_mc_dir(launcher, &base, seen_dirs, seen_jars, discovery);
                    }
                }
            }
        }

        collect_matching_appdata_subdirs(ad, &mut extra_scan_roots);
    }

    if let Some(ref lad) = local_appdata {
        register_mc_dir(
            "ModrinthApp",
            &lad.join("ModrinthApp").join("profiles"),
            seen_dirs,
            seen_jars,
            discovery,
        );
        extra_scan_roots.push((lad.join("Temp"), 3));
        collect_matching_appdata_subdirs(lad, &mut extra_scan_roots);
    }

    if let Some(ref up) = user_profile {
        register_mc_dir(
            "Lunar Client",
            &up.join(".lunarclient"),
            seen_dirs,
            seen_jars,
            discovery,
        );

        let cf_instances = up.join("curseforge").join("minecraft").join("Instances");
        if let Ok(entries) = fs::read_dir(cf_instances) {
            for entry in entries.filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.is_dir() {
                    register_mc_dir("CurseForge", &p, seen_dirs, seen_jars, discovery);
                }
            }
        }

        extra_scan_roots.push((up.join("Downloads"), 4));
        extra_scan_roots.push((up.join("Desktop"), 4));
    }

    if let Some(temp_dir) = std::env::var_os("TEMP").map(PathBuf::from) {
        extra_scan_roots.push((temp_dir, 3));
    }

    extra_scan_roots
}

pub fn discover_and_scan_filesystem<F>(
    rules: &RuleEngine,
    stats: &mut ScannerStats,
    mut on_item: F,
) -> FilesystemDiscovery
where
    F: FnMut(&str, &ScannerStats),
{
    let mut discovery = FilesystemDiscovery::default();
    let mut seen_dirs = HashSet::new();
    let mut seen_jars = HashSet::new();
    let mut seen_files = HashSet::new();
    let mut seen_findings = HashSet::new();

    let mut scan_roots =
        discover_minecraft_installations(&mut seen_dirs, &mut seen_jars, &mut discovery);

    // Explicitly check known root cheat directories on all fixed local drives
    for drive in fixed_drive_letters() {
        for (folder_name, cheat_label) in KNOWN_CHEAT_ROOT_FOLDERS {
            let root_str = format!("{drive}:\\{folder_name}");
            let p = Path::new(&root_str);
            if p.exists() {
                let p_buf = p.to_path_buf();
                let ts = fs::metadata(&p_buf).ok().and_then(|m| system_time_iso(&m));
                let finding_id = format!(
                    "fs-root-{}-{}",
                    drive.to_ascii_lowercase(),
                    folder_name.to_ascii_lowercase()
                );
                if seen_findings.insert(finding_id.clone()) {
                    stats.triggers_found += 1;
                    discovery.findings.push(ScannerFinding {
                        id: finding_id,
                        category: "cheat_client".to_string(),
                        severity: Severity::Critical,
                        title: format!("Обнаружена папка чит-клиента {cheat_label}"),
                        description: Some(format!(
                            "В корне диска обнаружен каталог {root_str}, характерный для чит-клиента {cheat_label}."
                        )),
                        rule_name: Some(cheat_label.to_string()),
                        matched_value: Some(root_str.clone()),
                        file_path: Some(root_str.clone()),
                        path: Some(root_str.clone()),
                        timestamp: ts.clone(),
                        detected_at: ts.clone(),
                        source: Some("filesystem".to_string()),
                        ..Default::default()
                    });
                    discovery.timeline.push(ScannerTimelineEvent {
                        id: Some(format!(
                            "tl-fs-root-{}-{}",
                            drive.to_ascii_lowercase(),
                            folder_name.to_ascii_lowercase()
                        )),
                        timestamp: ts.unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
                        source: "filesystem".to_string(),
                        severity: Some(Severity::Critical),
                        title: format!("Каталог чит-клиента {cheat_label}"),
                        description: Some(format!("Обнаружен каталог {root_str}")),
                        file_path: Some(root_str.clone()),
                        path: Some(root_str),
                        action: Some("directory_detected".to_string()),
                        ..Default::default()
                    });
                }
                scan_roots.push((p_buf, 4));
            }
        }
    }

    // Add each Minecraft install's config/ & mods/ & versions/ dirs for config & file scanning
    for mc in &discovery.minecraft_installs {
        let mc_path = PathBuf::from(&mc.path);
        scan_roots.push((mc_path.join("config"), 3));
        scan_roots.push((mc_path.join("versions"), 2));
        scan_roots.push((mc_path.clone(), 1));
    }

    let mut walked_roots = HashSet::new();
    const MAX_FILES_PER_ROOT: usize = 6_000;

    for (root, max_depth) in scan_roots {
        if !root.exists() {
            continue;
        }
        let root_key = normalize_path_key(&root);
        if !walked_roots.insert(root_key) {
            continue;
        }

        let mut root_count = 0usize;
        for entry in WalkDir::new(&root)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !should_skip_dir_entry(e))
            .filter_map(|e| e.ok())
        {
            if root_count >= MAX_FILES_PER_ROOT {
                break;
            }
            let path = entry.path();
            if entry.file_type().is_dir() {
                stats.dirs_scanned += 1;
                let dir_str = path.to_string_lossy().to_string();
                let dir_name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if is_cheat_config_name(&dir_name) {
                    let ts = entry.metadata().ok().and_then(|m| system_time_iso(&m));
                    discovery.configs.push(ScannerForensicEntry {
                        id: Some(format!("cfg-dir-{}", discovery.configs.len() + 1)),
                        category: Some("config".to_string()),
                        source: Some("Конфиги".to_string()),
                        severity: Some(Severity::High),
                        title: Some(format!("Подозрительная папка конфигурации: {dir_name}")),
                        description: Some("Название каталога совпадает с профилем чит-клиента или запрещённого мода.".to_string()),
                        file_path: Some(dir_str.clone()),
                        path: Some(dir_str),
                        matched_value: Some(dir_name),
                        timestamp: ts,
                        ..Default::default()
                    });
                }
                continue;
            }

            if !entry.file_type().is_file() {
                continue;
            }

            root_count += 1;
            let file_key = normalize_path_key(path);
            if !seen_files.insert(file_key) {
                continue;
            }

            stats.files_scanned += 1;
            let path_str = path.to_string_lossy().to_string();
            if stats.files_scanned % 250 == 0 {
                on_item(&path_str, stats);
            }

            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();

            if ext == "jar" {
                let jar_key = normalize_path_key(path);
                if seen_jars.insert(jar_key) {
                    discovery.jars.push(DiscoveredJar {
                        path: path.to_path_buf(),
                        minecraft_dir: None,
                        launcher: None,
                        from_mods_dir: false,
                        is_version_jar: is_version_jar_path(path),
                    });
                }
                continue;
            }

            let interesting_ext = matches!(
                ext.as_str(),
                "exe"
                    | "dll"
                    | "dvm"
                    | "dbd"
                    | "bat"
                    | "cmd"
                    | "ps1"
                    | "cfg"
                    | "json"
                    | "toml"
                    | "ini"
                    | "txt"
            );
            if !interesting_ext {
                continue;
            }

            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let is_config_ext = matches!(ext.as_str(), "cfg" | "json" | "toml" | "ini" | "txt");
            let target = if is_config_ext { "config" } else { "file" };

            // Check rule hits against filename and full path
            let mut matched = rules.matching_rules(target, file_name);
            if is_config_ext {
                let lower_name = file_name.to_ascii_lowercase();
                matched.retain(|(rule, pat)| {
                    if rule.match_mode.eq_ignore_ascii_case("contains") {
                        let pat_lower = pat.trim().to_ascii_lowercase();
                        if !pat_lower.contains(['.', '/', '\\']) {
                            return matches_token_boundary(&lower_name, &pat_lower);
                        }
                    }
                    true
                });
            }
            if matched.is_empty() && !is_config_ext {
                matched = rules.matching_rules(target, &path_str);
            }
            if !is_config_ext {
                for (r, pat) in rules.matching_rules("dll", file_name) {
                    if !matched.iter().any(|(mr, _)| mr.id == r.id) {
                        matched.push((r, pat));
                    }
                }
            }

            let ts = entry.metadata().ok().and_then(|m| system_time_iso(&m));
            if let Some((rule, pat)) = matched.into_iter().next() {
                let dedup = format!("fs-{}-{}", rule.id, normalize_path_key(path));
                if seen_findings.insert(dedup.clone()) {
                    stats.triggers_found += 1;
                    discovery.findings.push(ScannerFinding {
                        id: format!("fs-{}", discovery.findings.len() + 1),
                        category: rule.category.clone(),
                        severity: rule.severity,
                        title: format!("{}: {}", rule.name, file_name),
                        description: Some(rule.description.clone()),
                        rule_name: Some(rule.name.clone()),
                        rule_id: Some(rule.id.clone()),
                        signature_name: Some(rule.name.clone()),
                        matched_value: Some(pat.clone()),
                        matched_pattern: Some(pat.clone()),
                        file_path: Some(path_str.clone()),
                        path: Some(path_str.clone()),
                        timestamp: ts.clone(),
                        detected_at: ts.clone(),
                        source: Some(
                            if is_config_ext {
                                "config"
                            } else {
                                "filesystem"
                            }
                            .to_string(),
                        ),
                        ..Default::default()
                    });

                    if is_config_ext {
                        discovery.configs.push(ScannerForensicEntry {
                            id: Some(format!("cfg-{}", discovery.configs.len() + 1)),
                            category: Some("config".to_string()),
                            source: Some("Конфиги".to_string()),
                            severity: Some(rule.severity),
                            title: Some(format!("Конфигурация {}", file_name)),
                            description: Some(rule.description.clone()),
                            file_path: Some(path_str.clone()),
                            path: Some(path_str.clone()),
                            matched_value: Some(pat),
                            timestamp: ts.clone(),
                            ..Default::default()
                        });
                    }

                    discovery.timeline.push(ScannerTimelineEvent {
                        id: Some(format!("tl-fs-{}", discovery.timeline.len() + 1)),
                        timestamp: ts.unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
                        source: if is_config_ext {
                            "config"
                        } else {
                            "filesystem"
                        }
                        .to_string(),
                        severity: Some(rule.severity),
                        title: format!("Файл: {file_name}"),
                        description: Some(rule.name.clone()),
                        file_path: Some(path_str.clone()),
                        path: Some(path_str),
                        action: Some("rule_match".to_string()),
                        ..Default::default()
                    });
                }
            } else if is_config_ext {
                let lower_name = file_name.to_ascii_lowercase();
                if is_cheat_config_name(&lower_name) {
                    discovery.configs.push(ScannerForensicEntry {
                        id: Some(format!("cfg-tok-{}", discovery.configs.len() + 1)),
                        category: Some("config".to_string()),
                        source: Some("Конфиги".to_string()),
                        severity: Some(Severity::Medium),
                        title: Some(format!("Конфиг-файл: {file_name}")),
                        description: Some("Файл конфигурации по названию связан с модификацией или клиентом из списка проверки.".to_string()),
                        file_path: Some(path_str.clone()),
                        path: Some(path_str),
                        matched_value: Some(lower_name),
                        timestamp: ts,
                        ..Default::default()
                    });
                }
            }
        }
    }

    discovery
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cheat_config_tokens_respect_word_boundaries() {
        assert!(!is_cheat_config_name("celestial_sky.json"));
        assert!(!is_cheat_config_name("impact_sound.json"));
        assert!(!is_cheat_config_name("superimpact.cfg"));
        assert!(is_cheat_config_name("celestial.json"));
        assert!(is_cheat_config_name("celestial-client.json"));
        assert!(is_cheat_config_name("impact.cfg"));
        assert!(is_cheat_config_name("nursultan.json"));
        assert!(is_cheat_config_name("meteor-client.json"));
        assert!(is_cheat_config_name("baritone"));
    }

    #[test]
    fn detects_version_jar_paths_accurately() {
        assert!(is_version_jar_path(Path::new(
            r"C:\Users\Player\AppData\Roaming\.minecraft\versions\1.21.11\1.21.11.jar"
        )));
        assert!(is_version_jar_path(Path::new(
            "versions/1.21.11/1.21.11.jar"
        )));
        assert!(!is_version_jar_path(Path::new(
            r"C:\Users\Player\AppData\Roaming\.minecraft\mods\sodium.jar"
        )));
        assert!(!is_version_jar_path(Path::new(
            r"C:\Users\Player\AppData\Roaming\.minecraft\versions\1.21.11\mods\freecam.jar"
        )));
    }

    #[test]
    fn fixed_drive_letters_always_returns_non_empty() {
        let drives = fixed_drive_letters();
        assert!(!drives.is_empty());
    }
}
