use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::{
    ScannerDefenderExclusion, ScannerFinding, ScannerForensicEntry, ScannerRecycleBinInfo,
    ScannerRecycleBinItem, ScannerServiceStatus, ScannerSkippedModule, ScannerStats,
    ScannerSystemInfo, ScannerTimelineEvent, Severity,
};
use crate::rules::RuleEngine;

#[derive(Debug, Default)]
pub struct ForensicsOutcome {
    pub prefetch: Vec<ScannerForensicEntry>,
    pub registry: Vec<ScannerForensicEntry>,
    pub usn_journal: Vec<ScannerForensicEntry>,
    pub tamper: Vec<ScannerForensicEntry>,
    pub findings: Vec<ScannerFinding>,
    pub timeline: Vec<ScannerTimelineEvent>,
    pub skipped_modules: Vec<ScannerSkippedModule>,
}

#[cfg(any(windows, test))]
fn usn_severity(rule: &crate::rules::ScanRule, deleted_or_renamed: bool) -> Severity {
    // Renaming or removing a name-only match is still not proof.
    if deleted_or_renamed && !rule.id.starts_with("name-hint-") {
        Severity::Critical
    } else {
        rule.severity
    }
}

/// No directory walk here: correlate only JARs the existing filesystem scan
/// has already hashed. Equal names do not prove identical content.
pub(super) fn link_temp_hashes(
    mods: &mut [crate::models::ScannerModEntry],
    copies: &[(String, String, Option<String>)],
    temp: &Path,
) {
    use std::collections::HashMap;
    let mut by_hash: HashMap<&str, Vec<crate::models::ScannerForensicLink>> = HashMap::new();
    if !temp.is_absolute() {
        return;
    }
    let prefix = temp
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_lowercase()
        + "/";
    for (hash, path, modified) in copies {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let normalized = path.replace('\\', "/").to_lowercase();
        let Some(relative) = normalized.strip_prefix(&prefix) else {
            continue;
        };
        if !relative.ends_with(".jar")
            || relative
                .split('/')
                .any(|s| s == ".." || s == "." || s.is_empty())
        {
            continue;
        }
        let source = if relative
            .split('/')
            .any(|s| s.starts_with("rar$") || s.starts_with("rartemp"))
        {
            "rar_temp"
        } else {
            "temp"
        };
        let links = by_hash.entry(hash.as_str()).or_default();
        if links.len() < 8 {
            links.push(crate::models::ScannerForensicLink {
                source: source.into(),
                evidence_match: "sha256".into(),
                timestamp: modified.clone(),
                file_path: Some(path.clone()),
            });
        }
    }
    for m in mods {
        if let Some(links) = m.sha256.as_deref().and_then(|key| by_hash.get(key)) {
            for evidence in links {
                if m.file_path != evidence.file_path && !m.forensic_links.contains(evidence) {
                    m.forensic_links.push(evidence.clone());
                }
            }
        }
    }
}

/// USN v2 and v3 layouts have distinct 64-bit vs 128-bit reference numbers.
/// Return parent reference, timestamp, reason and name offsets; skip unknown
/// versions completely rather than associating garbage timestamps with JARs.
fn usn_layout(record: &[u8], version: u16) -> Option<(u128, usize, usize, usize, usize)> {
    match version {
        2 if record.len() >= 60 => Some((
            u64::from_le_bytes(record.get(16..24)?.try_into().ok()?) as u128,
            32,
            40,
            56,
            58,
        )),
        3 if record.len() >= 76 => Some((
            u128::from_le_bytes(record.get(24..40)?.try_into().ok()?),
            48,
            56,
            72,
            74,
        )),
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn deletion_match_key(drive: char, parent_id: u128, name: &str) -> Option<(char, u128, String)> {
    if !drive.is_ascii_alphabetic()
        || parent_id == 0
        || name.contains(['/', '\\', ':'])
        || !name.to_ascii_lowercase().ends_with(".jar")
    {
        return None;
    }
    Some((drive.to_ascii_uppercase(), parent_id, name.to_lowercase()))
}

#[cfg(test)]
mod correlation_tests {
    use super::*;
    #[test]
    fn links_require_hash_or_exact_journal_parent() {
        let checksum = "ab".repeat(32);
        let mut records = [crate::models::ScannerModEntry {
            filename: "mod.jar".into(),
            sha256: Some(checksum.clone()),
            ..Default::default()
        }];
        let tmp = std::env::temp_dir();
        let copy =
            |rel: &str, key: String| (key, tmp.join(rel).to_string_lossy().into_owned(), None);
        link_temp_hashes(
            &mut records,
            &[
                copy("mod.jar", "00".repeat(32)),
                copy("Rar$Test/renamed.jar", checksum.clone()),
                copy("../sample.jar", checksum.clone()),
            ],
            &tmp,
        );
        assert_eq!(records[0].forensic_links.len(), 1);
        assert_eq!(records[0].forensic_links[0].source, "rar_temp");
        assert_ne!(
            deletion_match_key('C', 32, "mod.jar"),
            deletion_match_key('C', 3, "mod.jar")
        );
        assert_ne!(
            deletion_match_key('D', 32, "mod.jar"),
            deletion_match_key('C', 32, "mod.jar")
        );
        assert!(deletion_match_key('D', 0, "mod.jar").is_none());
        assert!(deletion_match_key('D', 32, "../mod.jar").is_none());
    }
    #[test]
    fn journal_records_keep_independent_ids_and_times() {
        let mut v3 = [0u8; 76];
        v3[24..40].copy_from_slice(&12345678901234567890u128.to_le_bytes());
        assert_eq!(
            usn_layout(&v3, 3),
            Some((12345678901234567890, 48, 56, 72, 74))
        );
        assert_eq!(usn_layout(&v3[..60], 3), None);
        assert_eq!(usn_layout(&v3, 4), None);
        assert_eq!(usn_layout(&v3, 2), Some((0, 32, 40, 56, 58)));
    }
}

fn filetime_u64_to_iso(ticks: u64) -> Option<String> {
    const WINDOWS_TICK: u64 = 10_000_000;
    const SEC_TO_UNIX_EPOCH: u64 = 11_644_473_600;
    let unix_ticks = ticks.checked_sub(SEC_TO_UNIX_EPOCH * WINDOWS_TICK)?;
    let secs = (unix_ticks / WINDOWS_TICK) as i64;
    let nanos = ((unix_ticks % WINDOWS_TICK) * 100) as u32;
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, nanos).map(|dt| dt.to_rfc3339())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPrefetch {
    pub version: u32,
    pub run_count: Option<u32>,
    pub last_run_time: Option<String>,
    pub referenced_files: Vec<String>,
}

pub fn decompress_prefetch_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() >= 84 && &raw[4..8] == b"SCCA" {
        return Some(raw.to_vec());
    }
    if raw.len() > 8 && &raw[0..3] == b"MAM" && (raw[3] & 0x0F) == 4 {
        #[cfg(windows)]
        {
            return win::decompress_mam_xpress_huff(raw);
        }
        #[cfg(not(windows))]
        {
            return None;
        }
    }
    None
}

pub fn parse_scca_prefetch(scca: &[u8]) -> Option<ParsedPrefetch> {
    if scca.len() < 84 || &scca[4..8] != b"SCCA" {
        return None;
    }

    let u32_le = |off: usize| -> Option<u32> {
        scca.get(off..off + 4)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let u64_le = |off: usize| -> Option<u64> {
        scca.get(off..off + 8)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes)
    };

    let version = u32_le(0)?;
    let run_count = match version {
        17 => u32_le(0x90),
        23 => u32_le(0x98),
        26 => u32_le(0xD0),
        30 => {
            let metrics_off = u32_le(0x54).unwrap_or(0);
            let primary_off = if metrics_off == 0x128 { 0xC8 } else { 0xD0 };
            let fallback_off = if primary_off == 0xC8 { 0xD0 } else { 0xC8 };
            u32_le(primary_off)
                .filter(|&v| v > 0)
                .or_else(|| u32_le(fallback_off).filter(|&v| v > 0))
                .or_else(|| u32_le(primary_off))
        }
        _ => return None,
    };

    let last_run_off = if version == 17 { 0x78 } else { 0x80 };
    let last_run_time = u64_le(last_run_off)
        .filter(|&ft| ft > 0)
        .and_then(filetime_u64_to_iso);

    let mut referenced_files = Vec::new();
    let strings_off = u32_le(0x64).unwrap_or(0) as usize;
    let strings_size = u32_le(0x68).unwrap_or(0) as usize;
    if strings_off >= 84 && strings_size >= 2 && strings_off < scca.len() {
        let strings_end = strings_off.saturating_add(strings_size).min(scca.len());
        let slice = &scca[strings_off..strings_end];
        let mut cur: Vec<u16> = Vec::new();
        for chunk in slice.chunks_exact(2) {
            let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
            if ch == 0 {
                if !cur.is_empty() {
                    referenced_files.push(String::from_utf16_lossy(&cur));
                    cur.clear();
                    if referenced_files.len() >= 1500 {
                        break;
                    }
                }
            } else {
                cur.push(ch);
            }
        }
        if !cur.is_empty() && referenced_files.len() < 1500 {
            referenced_files.push(String::from_utf16_lossy(&cur));
        }
    }

    Some(ParsedPrefetch {
        version,
        run_count,
        last_run_time,
        referenced_files,
    })
}

fn is_ignored_prefetch_ref_path(lower: &str) -> bool {
    lower.contains("\\windows\\system32\\")
        || lower.contains("\\windows\\syswow64\\")
        || lower.contains("\\windows\\winsxs\\")
        || lower.contains("\\program files\\windowsapps\\")
        || lower.contains("\\steamapps\\")
}

fn sys_time_to_iso(st: std::time::SystemTime) -> String {
    let dt: chrono::DateTime<chrono::Utc> = st.into();
    dt.to_rfc3339()
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{s, w, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{
        FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0,
        USN_JOURNAL_DATA_V0,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    };
    use windows::Win32::System::SystemInformation::{
        GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX, OSVERSIONINFOW,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct ScHandleGuard(SC_HANDLE);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn to_wide_z(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn rtl_get_version() -> Option<(u32, u32, u32)> {
        type FnRtlGetVersion = unsafe extern "system" fn(*mut OSVERSIONINFOW) -> i32;
        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")).ok()? };
        let addr = unsafe { GetProcAddress(ntdll, s!("RtlGetVersion"))? };
        let rtl_ver: FnRtlGetVersion = unsafe { std::mem::transmute(addr) };
        let mut info = OSVERSIONINFOW {
            dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
            ..Default::default()
        };
        let status = unsafe { rtl_ver(&mut info) };
        if status == 0 {
            Some((info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber))
        } else {
            None
        }
    }

    fn query_windows_services(
        outcome: &mut ForensicsOutcome,
        stats: &mut ScannerStats,
    ) -> Vec<ScannerServiceStatus> {
        let mut services = Vec::new();
        let Ok(scm) =
            (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) })
        else {
            return services;
        };
        let _scm_guard = ScHandleGuard(scm);

        for (svc_name, display_name, critical_tamper) in [
            ("EventLog", "Журнал событий Windows (EventLog)", true),
            ("SysMain", "SysMain (Superfetch / Prefetch)", true),
            ("DPS", "Служба политики диагностики (DPS)", false),
            (
                "PcaSvc",
                "Помощник по совместимости программ (PcaSvc)",
                false,
            ),
        ] {
            let wide_name = to_wide_z(svc_name);
            let Ok(svc) =
                (unsafe { OpenServiceW(scm, PCWSTR(wide_name.as_ptr()), SERVICE_QUERY_STATUS) })
            else {
                continue;
            };
            let _svc_guard = ScHandleGuard(svc);

            let mut buf = vec![0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
            let mut needed = 0u32;
            if unsafe {
                QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(&mut buf), &mut needed)
            }
            .is_ok()
            {
                let ssp = unsafe { &*(buf.as_ptr() as *const SERVICE_STATUS_PROCESS) };
                let state_str = if ssp.dwCurrentState == SERVICE_RUNNING {
                    "Running"
                } else if ssp.dwCurrentState == SERVICE_STOPPED {
                    "Stopped"
                } else if ssp.dwCurrentState == SERVICE_START_PENDING {
                    "StartPending"
                } else if ssp.dwCurrentState == SERVICE_STOP_PENDING {
                    "StopPending"
                } else {
                    "Paused/Other"
                };

                services.push(ScannerServiceStatus {
                    name: svc_name.to_string(),
                    display_name: Some(display_name.to_string()),
                    status: state_str.to_string(),
                    start_type: None,
                });

                if critical_tamper && state_str == "Stopped" {
                    let now = chrono::Utc::now().to_rfc3339();
                    stats.triggers_found += 1;
                    let title = format!("Остановлена критическая служба Windows: {svc_name}");
                    let desc = format!(
                        "Служба {display_name} остановлена — это частый признак попытки скрыть следы запуска (tamper)."
                    );
                    outcome.tamper.push(ScannerForensicEntry {
                        id: Some(format!("tamper-svc-{}", svc_name.to_ascii_lowercase())),
                        category: Some("tamper".to_string()),
                        source: Some("Службы Windows".to_string()),
                        severity: Some(Severity::Medium),
                        title: Some(title.clone()),
                        description: Some(desc.clone()),
                        matched_value: Some(format!("{svc_name}: Stopped")),
                        timestamp: Some(now.clone()),
                        ..Default::default()
                    });
                    outcome.findings.push(ScannerFinding {
                        id: format!("tamper-svc-{}", svc_name.to_ascii_lowercase()),
                        category: "tamper".to_string(),
                        severity: Severity::Medium,
                        title: title.clone(),
                        description: Some(desc),
                        matched_value: Some(format!("{svc_name}: Stopped")),
                        timestamp: Some(now.clone()),
                        source: Some("tamper".to_string()),
                        ..Default::default()
                    });
                    outcome.timeline.push(ScannerTimelineEvent {
                        id: Some(format!("tl-tamper-svc-{}", svc_name.to_ascii_lowercase())),
                        timestamp: now,
                        source: "tamper".to_string(),
                        severity: Some(Severity::Medium),
                        title,
                        action: Some("service_stopped".to_string()),
                        ..Default::default()
                    });
                }
            }
        }

        services
    }

    fn read_defender_exclusions(
        outcome: &mut ForensicsOutcome,
        stats: &mut ScannerStats,
    ) -> Vec<ScannerDefenderExclusion> {
        let mut exclusions = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for (kind, subkey) in [
            (
                "Path",
                r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
            ),
            (
                "Process",
                r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
            ),
            (
                "Extension",
                r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions",
            ),
        ] {
            if let Ok(key) = hklm.open_subkey_with_flags(subkey, KEY_READ) {
                for (name, _) in key.enum_values().filter_map(|v| v.ok()) {
                    let lower = name.to_ascii_lowercase();
                    exclusions.push(ScannerDefenderExclusion {
                        kind: Some(kind.to_string()),
                        path: Some(name.clone()),
                        value: Some(name.clone()),
                    });
                    if lower.contains("nursultan")
                        || lower.contains("celestial")
                        || lower.contains("expensive")
                        || lower.contains("downloads")
                        || lower.contains("\\temp")
                        || lower.contains(".minecraft")
                    {
                        stats.triggers_found += 1;
                        let now = chrono::Utc::now().to_rfc3339();
                        outcome.tamper.push(ScannerForensicEntry {
                            id: Some(format!("tamper-def-{}", outcome.tamper.len() + 1)),
                            category: Some("tamper".to_string()),
                            source: Some("Defender Exclusions".to_string()),
                            severity: Some(Severity::Medium),
                            title: Some(format!("Подозрительное исключение Defender: {name}")),
                            file_path: Some(name.clone()),
                            path: Some(name.clone()),
                            timestamp: Some(now.clone()),
                            ..Default::default()
                        });
                        outcome.findings.push(ScannerFinding {
                            id: format!("tamper-def-{}", outcome.findings.len() + 1),
                            category: "tamper".to_string(),
                            severity: Severity::Medium,
                            title: format!("Подозрительное исключение Windows Defender: {name}"),
                            file_path: Some(name.clone()),
                            path: Some(name),
                            timestamp: Some(now),
                            source: Some("tamper".to_string()),
                            ..Default::default()
                        });
                    }
                }
            }
        }
        exclusions
    }

    fn parse_recycle_bin_i_file(bytes: &[u8]) -> Option<(u64, Option<String>, String)> {
        if bytes.len() < 28 {
            return None;
        }
        let version = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let size = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let ft = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        let deleted_at = filetime_u64_to_iso(ft);

        let orig_path = if version == 2 {
            let char_len = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
            let byte_end = 28usize
                .saturating_add(char_len.saturating_mul(2))
                .min(bytes.len());
            let u16s: Vec<u16> = bytes[28..byte_end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            String::from_utf16_lossy(&u16s)
        } else if version == 1 {
            let end = bytes.len().min(544);
            let u16s: Vec<u16> = bytes[24..end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            String::from_utf16_lossy(&u16s)
        } else {
            return None;
        };

        Some((size, deleted_at, orig_path))
    }

    fn scan_recycle_bin(
        rules: &RuleEngine,
        outcome: &mut ForensicsOutcome,
        stats: &mut ScannerStats,
    ) -> Option<ScannerRecycleBinInfo> {
        let drives = crate::scanners::filesystem::fixed_drive_letters();
        let mut any_opened = false;
        let mut info = ScannerRecycleBinInfo::default();
        let mut latest_mtime: Option<std::time::SystemTime> = None;
        let now = chrono::Utc::now();

        for drive in drives {
            let rb_root_str = format!("{drive}:\\$Recycle.Bin");
            let rb_root = Path::new(&rb_root_str);
            let Ok(entries) = fs::read_dir(rb_root) else {
                continue;
            };
            any_opened = true;

            for sid_entry in entries.filter_map(|e| e.ok()) {
                let sid_path = sid_entry.path();
                if !sid_path.is_dir() {
                    continue;
                }
                if let Ok(meta) = fs::metadata(&sid_path) {
                    if let Ok(mtime) = meta.modified() {
                        if latest_mtime.map(|prev| mtime > prev).unwrap_or(true) {
                            latest_mtime = Some(mtime);
                        }
                    }
                }
                let Ok(files) = fs::read_dir(&sid_path) else {
                    continue;
                };
                for file_entry in files.filter_map(|e| e.ok()) {
                    let name = file_entry.file_name().to_string_lossy().to_string();
                    let fpath = file_entry.path();
                    if let Ok(meta) = fs::metadata(&fpath) {
                        if let Ok(mtime) = meta.modified() {
                            if latest_mtime.map(|prev| mtime > prev).unwrap_or(true) {
                                latest_mtime = Some(mtime);
                            }
                        }
                    }

                    if name.starts_with("$I") {
                        if let Ok(bytes) = fs::read(&fpath) {
                            if let Some((orig_size, deleted_at, orig_path)) =
                                parse_recycle_bin_i_file(&bytes)
                            {
                                info.item_count += 1;
                                info.total_size_bytes =
                                    info.total_size_bytes.saturating_add(orig_size);

                                let is_recent = deleted_at
                                    .as_deref()
                                    .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
                                    .map(|dt| {
                                        (now - dt.with_timezone(&chrono::Utc)).num_hours() < 24
                                    })
                                    .unwrap_or(false);
                                if is_recent {
                                    info.recent_deleted = true;
                                }

                                let lower_orig = orig_path.to_ascii_lowercase();
                                let file_base = Path::new(&orig_path)
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or(&orig_path)
                                    .to_string();

                                let hits = rules.matching_rules("file", &orig_path);
                                if let Some((rule, pat)) = hits.first() {
                                    stats.triggers_found += 1;
                                    outcome.findings.push(ScannerFinding {
                                        id: format!("rb-{}", outcome.findings.len() + 1),
                                        category: "tamper".to_string(),
                                        severity: rule.severity,
                                        title: format!(
                                            "В корзине найден удалённый файл: {file_base}"
                                        ),
                                        description: Some(rule.description.clone()),
                                        rule_name: Some(rule.name.clone()),
                                        rule_id: Some(rule.id.clone()),
                                        matched_value: Some(pat.clone()),
                                        file_path: Some(orig_path.clone()),
                                        path: Some(orig_path.clone()),
                                        timestamp: deleted_at.clone(),
                                        source: Some("recycle_bin".to_string()),
                                        ..Default::default()
                                    });
                                } else if is_recent
                                    && (lower_orig.ends_with(".jar")
                                        || lower_orig.ends_with(".exe")
                                        || lower_orig.ends_with(".dll"))
                                {
                                    outcome.tamper.push(ScannerForensicEntry {
                                        id: Some(format!("rb-recent-{}", outcome.tamper.len() + 1)),
                                        category: Some("tamper".to_string()),
                                        source: Some("Корзина Windows".to_string()),
                                        severity: Some(Severity::Medium),
                                        title: Some(format!(
                                            "Недавно удалён файл в корзину: {file_base}"
                                        )),
                                        file_path: Some(orig_path.clone()),
                                        path: Some(orig_path.clone()),
                                        timestamp: deleted_at.clone(),
                                        ..Default::default()
                                    });
                                }

                                if info.items.len() < 40 {
                                    info.items.push(ScannerRecycleBinItem {
                                        name: Some(file_base),
                                        original_path: Some(orig_path),
                                        deleted_at,
                                        size_bytes: Some(orig_size),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        if !any_opened {
            return None;
        }

        if let Some(lm) = latest_mtime {
            info.last_modified_at = Some(sys_time_to_iso(lm));
            if info.item_count == 0 {
                let lm_dt: chrono::DateTime<chrono::Utc> = lm.into();
                if (now - lm_dt).num_minutes() <= 30 {
                    info.cleared_recently = true;
                    let ts = sys_time_to_iso(lm);
                    outcome.tamper.push(ScannerForensicEntry {
                        id: Some("tamper-recycle-cleared".to_string()),
                        category: Some("tamper".to_string()),
                        source: Some("Корзина Windows".to_string()),
                        severity: Some(Severity::Medium),
                        title: Some("Корзина Windows недавно очищена".to_string()),
                        description: Some(
                            "Корзина пуста, но каталог $Recycle.Bin изменялся за последние 30 минут."
                                .to_string(),
                        ),
                        timestamp: Some(ts),
                        ..Default::default()
                    });
                }
            }
        }

        Some(info)
    }

    pub fn collect_system_info_win(
        rules: &RuleEngine,
        outcome: &mut ForensicsOutcome,
        stats: &mut ScannerStats,
        started_at: &str,
    ) -> ScannerSystemInfo {
        let hostname = std::env::var("COMPUTERNAME").ok();
        let username = std::env::var("USERNAME").ok();

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let cv =
            hklm.open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ);
        let (reg_product, display_ver, reg_build) = if let Ok(ref key) = cv {
            let p: Option<String> = key.get_value("ProductName").ok();
            let d: Option<String> = key.get_value("DisplayVersion").ok();
            let b: Option<String> = key.get_value("CurrentBuildNumber").ok();
            (p, d, b)
        } else {
            (None, None, None)
        };

        let rtl = rtl_get_version();
        let build_num = rtl
            .map(|(_, _, b)| b)
            .or_else(|| reg_build.as_deref().and_then(|s| s.parse::<u32>().ok()));

        let os_name = match build_num {
            Some(b) if b >= 22000 => "Windows 11".to_string(),
            Some(_) => reg_product
                .clone()
                .unwrap_or_else(|| "Windows 10".to_string()),
            None => reg_product.unwrap_or_else(|| "Windows".to_string()),
        };

        let os_version = display_ver.or_else(|| rtl.map(|(maj, min, _)| format!("{maj}.{min}")));

        let cpu_model: Option<String> = hklm
            .open_subkey_with_flags(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", KEY_READ)
            .ok()
            .and_then(|k| k.get_value::<String, _>("ProcessorNameString").ok())
            .map(|s| s.trim().to_string());

        let cpu_cores = std::thread::available_parallelism()
            .ok()
            .map(|n| n.get() as u32);

        let mut mem = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        let (ram_total_mb, ram_free_mb) = if unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok() {
            (
                Some(mem.ullTotalPhys / (1024 * 1024)),
                Some(mem.ullAvailPhys / (1024 * 1024)),
            )
        } else {
            (None, None)
        };

        let uptime_seconds = Some(unsafe { GetTickCount64() } / 1000);
        let services = query_windows_services(outcome, stats);
        let defender_exclusions = read_defender_exclusions(outcome, stats);
        let recycle_bin = scan_recycle_bin(rules, outcome, stats);

        ScannerSystemInfo {
            os: Some(os_name),
            os_version,
            build: build_num.map(|b| b.to_string()),
            arch: Some(std::env::consts::ARCH.to_string()),
            hostname,
            username,
            cpu_model,
            cpu_cores,
            ram_total_mb,
            ram_free_mb,
            uptime_seconds,
            scan_started_at: Some(started_at.to_string()),
            scan_completed_at: None,
            duration_ms: None,
            services,
            defender_exclusions,
            recycle_bin,
        }
    }

    pub(super) fn decompress_mam_xpress_huff(raw: &[u8]) -> Option<Vec<u8>> {
        if raw.len() <= 8 || &raw[0..3] != b"MAM" || (raw[3] & 0x0F) != 4 {
            return None;
        }
        let hdr_len = if (raw[3] & 0x80) != 0 {
            12usize
        } else {
            8usize
        };
        if raw.len() <= hdr_len {
            return None;
        }
        let uncomp_size = u32::from_le_bytes(raw[4..8].try_into().ok()?) as usize;
        if !(64..=16 * 1024 * 1024).contains(&uncomp_size) {
            return None;
        }

        const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 4;
        type FnRtlGetCompressionWorkSpaceSize =
            unsafe extern "system" fn(u16, *mut u32, *mut u32) -> i32;
        type FnRtlDecompressBufferEx = unsafe extern "system" fn(
            u16,
            *mut u8,
            u32,
            *const u8,
            u32,
            *mut u32,
            *mut c_void,
        ) -> i32;

        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")).ok()? };
        let ws_addr = unsafe { GetProcAddress(ntdll, s!("RtlGetCompressionWorkSpaceSize"))? };
        let decomp_addr = unsafe { GetProcAddress(ntdll, s!("RtlDecompressBufferEx"))? };
        let rtl_get_ws: FnRtlGetCompressionWorkSpaceSize = unsafe { std::mem::transmute(ws_addr) };
        let rtl_decompress: FnRtlDecompressBufferEx = unsafe { std::mem::transmute(decomp_addr) };

        let mut ws_compress = 0u32;
        let mut ws_frag = 0u32;
        let ws_status = unsafe {
            rtl_get_ws(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &mut ws_compress,
                &mut ws_frag,
            )
        };
        if ws_status < 0 {
            return None;
        }

        let ws_size = (ws_frag as usize)
            .max(ws_compress as usize)
            .clamp(256, 4 * 1024 * 1024);
        let mut workspace = vec![0u8; ws_size];
        let mut out = vec![0u8; uncomp_size];
        let mut final_size = 0u32;
        let compressed = &raw[hdr_len..];

        let status = unsafe {
            rtl_decompress(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                out.as_mut_ptr(),
                out.len() as u32,
                compressed.as_ptr(),
                compressed.len() as u32,
                &mut final_size,
                workspace.as_mut_ptr() as *mut c_void,
            )
        };
        let final_len = final_size as usize;
        if status < 0 || final_len < 84 || final_len > out.len() {
            return None;
        }
        out.truncate(final_len);
        if &out[4..8] != b"SCCA" {
            return None;
        }
        Some(out)
    }

    pub fn scan_prefetch_win(
        rules: &RuleEngine,
        outcome: &mut ForensicsOutcome,
        stats: &mut ScannerStats,
    ) {
        let pf_dir = std::env::var_os("SystemRoot")
            .map(|sr| PathBuf::from(sr).join("Prefetch"))
            .unwrap_or_else(|| PathBuf::from("C:\\Windows\\Prefetch"));

        let entries = match fs::read_dir(&pf_dir) {
            Ok(rd) => rd,
            Err(err) => {
                outcome.skipped_modules.push(ScannerSkippedModule {
                    id: Some("prefetch".to_string()),
                    module: Some("prefetch".to_string()),
                    name: Some("Windows Prefetch".to_string()),
                    label: Some("Windows Prefetch".to_string()),
                    reason: Some(if err.kind() == std::io::ErrorKind::PermissionDenied {
                        "Требуются права администратора (UAC) для чтения C:\\Windows\\Prefetch"
                            .to_string()
                    } else {
                        format!("Не удалось открыть Prefetch: {err}")
                    }),
                });
                return;
            }
        };

        let mut seen_pf_hits: HashSet<String> = HashSet::new();

        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if !path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("pf"))
                .unwrap_or(false)
            {
                continue;
            }
            stats.prefetch_entries += 1;
            let file_name = entry.file_name().to_string_lossy().to_string();
            let file_name_lower = file_name.to_ascii_lowercase();
            let exe_part = file_name
                .rsplit_once('-')
                .map(|(left, _)| left)
                .unwrap_or(&file_name)
                .to_string();
            let path_str = path.to_string_lossy().to_string();

            let mtime_iso = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .map(sys_time_to_iso);

            let parsed = fs::read(&path)
                .ok()
                .and_then(|raw| decompress_prefetch_bytes(&raw))
                .and_then(|scca| parse_scca_prefetch(&scca));

            let run_count = parsed.as_ref().and_then(|p| p.run_count);
            let ts = parsed
                .as_ref()
                .and_then(|p| p.last_run_time.clone())
                .or(mtime_iso);

            let hits = rules.matching_rules("prefetch", &exe_part);
            if let Some((rule, pat)) = hits.first() {
                let dedup_key = format!("pf-exe-{file_name_lower}-{}", rule.id);
                if seen_pf_hits.insert(dedup_key) {
                    stats.triggers_found += 1;
                    outcome.prefetch.push(ScannerForensicEntry {
                        id: Some(format!("pf-{}", outcome.prefetch.len() + 1)),
                        category: Some("prefetch".to_string()),
                        source: Some("Prefetch".to_string()),
                        severity: Some(rule.severity),
                        title: Some(format!("Prefetch: {} ({})", exe_part, rule.name)),
                        name: Some(exe_part.clone()),
                        description: Some(rule.description.clone()),
                        file_path: Some(path_str.clone()),
                        path: Some(path_str.clone()),
                        matched_value: Some(pat.clone()),
                        timestamp: ts.clone(),
                        run_count,
                        ..Default::default()
                    });
                    outcome.findings.push(ScannerFinding {
                        id: format!("pf-{}", outcome.findings.len() + 1),
                        category: "prefetch".to_string(),
                        severity: rule.severity,
                        title: format!("След запуска в Prefetch: {exe_part}"),
                        description: Some(rule.description.clone()),
                        rule_name: Some(rule.name.clone()),
                        rule_id: Some(rule.id.clone()),
                        matched_value: Some(pat.clone()),
                        file_path: Some(path_str.clone()),
                        path: Some(path_str.clone()),
                        timestamp: ts.clone(),
                        source: Some("prefetch".to_string()),
                        ..Default::default()
                    });
                    outcome.timeline.push(ScannerTimelineEvent {
                        id: Some(format!("tl-pf-{}", outcome.timeline.len() + 1)),
                        timestamp: ts
                            .clone()
                            .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
                        source: "prefetch".to_string(),
                        severity: Some(rule.severity),
                        title: format!("Запуск в Prefetch: {exe_part}"),
                        description: Some(rule.name.clone()),
                        file_path: Some(path_str.clone()),
                        action: Some("prefetch_exec".to_string()),
                        ..Default::default()
                    });
                }
            }

            if let Some(ref pf) = parsed {
                for ref_path in &pf.referenced_files {
                    let lower = ref_path.to_ascii_lowercase();
                    if is_ignored_prefetch_ref_path(&lower) {
                        continue;
                    }
                    let base_name = ref_path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(ref_path.as_str());
                    let is_bin_or_mod = lower.ends_with(".dll")
                        || lower.ends_with(".exe")
                        || lower.ends_with(".jar")
                        || lower.ends_with(".dvm")
                        || lower.ends_with(".dbd");

                    let mut ref_hits = rules.matching_rules("prefetch", ref_path);
                    if ref_hits.is_empty() && base_name != ref_path {
                        ref_hits = rules.matching_rules("prefetch", base_name);
                    }
                    if is_bin_or_mod {
                        for (r, pat) in rules.matching_rules("dll", base_name) {
                            if !ref_hits.iter().any(|(mr, _)| mr.id == r.id) {
                                ref_hits.push((r, pat));
                            }
                        }
                        for (r, pat) in rules.matching_rules("dll", ref_path) {
                            if !ref_hits.iter().any(|(mr, _)| mr.id == r.id) {
                                ref_hits.push((r, pat));
                            }
                        }
                    }

                    if let Some((rule, pat)) = ref_hits.first() {
                        let dedup_key = format!(
                            "pf-ref-{file_name_lower}-{}-{}",
                            rule.id,
                            base_name.to_ascii_lowercase()
                        );
                        if seen_pf_hits.insert(dedup_key) {
                            stats.triggers_found += 1;
                            let entry_desc = format!(
                                "{} (ссылка внутри {file_name}: {ref_path})",
                                rule.description
                            );
                            outcome.prefetch.push(ScannerForensicEntry {
                                id: Some(format!("pf-{}", outcome.prefetch.len() + 1)),
                                category: Some("prefetch".to_string()),
                                source: Some("Prefetch".to_string()),
                                severity: Some(rule.severity),
                                title: Some(format!(
                                    "Prefetch ({exe_part}): {base_name} ({})",
                                    rule.name
                                )),
                                name: Some(format!("{exe_part} -> {base_name}")),
                                description: Some(entry_desc.clone()),
                                file_path: Some(path_str.clone()),
                                path: Some(ref_path.clone()),
                                matched_value: Some(pat.clone()),
                                timestamp: ts.clone(),
                                run_count,
                                ..Default::default()
                            });
                            outcome.findings.push(ScannerFinding {
                                id: format!("pf-{}", outcome.findings.len() + 1),
                                category: "prefetch".to_string(),
                                severity: rule.severity,
                                title: format!(
                                    "Подозрительный файл в Prefetch ({exe_part}): {base_name}"
                                ),
                                description: Some(entry_desc),
                                rule_name: Some(rule.name.clone()),
                                rule_id: Some(rule.id.clone()),
                                matched_value: Some(pat.clone()),
                                file_path: Some(path_str.clone()),
                                path: Some(ref_path.clone()),
                                timestamp: ts.clone(),
                                source: Some("prefetch".to_string()),
                                ..Default::default()
                            });
                            outcome.timeline.push(ScannerTimelineEvent {
                                id: Some(format!("tl-pf-{}", outcome.timeline.len() + 1)),
                                timestamp: ts
                                    .clone()
                                    .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
                                source: "prefetch".to_string(),
                                severity: Some(rule.severity),
                                title: format!("Prefetch ({exe_part}): {base_name}"),
                                description: Some(rule.name.clone()),
                                file_path: Some(path_str.clone()),
                                path: Some(ref_path.clone()),
                                action: Some("prefetch_ref".to_string()),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
    }

    fn inspect_reg_key_values(
        key: &RegKey,
        key_display: &str,
        source_label: &str,
        timeline_source: &str,
        rules: &RuleEngine,
        outcome: &mut ForensicsOutcome,
        stats: &mut ScannerStats,
        seen: &mut HashSet<String>,
    ) {
        for item in key.enum_values().filter_map(|v| v.ok()) {
            let (val_name, reg_val) = item;
            stats.registry_entries += 1;

            let raw_str = String::from_utf8_lossy(&reg_val.bytes).replace('\0', "");
            let mut matched = rules.matching_rules("registry", &val_name);
            if matched.is_empty() && !raw_str.is_empty() {
                matched = rules.matching_rules("registry", &raw_str);
            }

            if let Some((rule, pat)) = matched.first() {
                let dedup = format!("reg-{}-{}", rule.id, val_name.to_ascii_lowercase());
                if !seen.insert(dedup) {
                    continue;
                }

                // Extract 8-byte BAM FILETIME when present
                let ts = if timeline_source == "bam" && reg_val.bytes.len() >= 8 {
                    let ft = u64::from_le_bytes(reg_val.bytes[0..8].try_into().unwrap_or([0; 8]));
                    filetime_u64_to_iso(ft)
                } else {
                    None
                };

                stats.triggers_found += 1;
                outcome.registry.push(ScannerForensicEntry {
                    id: Some(format!("reg-{}", outcome.registry.len() + 1)),
                    category: Some(timeline_source.to_string()),
                    source: Some(source_label.to_string()),
                    severity: Some(rule.severity),
                    title: Some(format!("{source_label}: {}", rule.name)),
                    description: Some(rule.description.clone()),
                    key_path: Some(key_display.to_string()),
                    value_name: Some(val_name.clone()),
                    file_path: Some(val_name.clone()),
                    path: Some(val_name.clone()),
                    matched_value: Some(pat.clone()),
                    timestamp: ts.clone(),
                    ..Default::default()
                });
                outcome.findings.push(ScannerFinding {
                    id: format!("reg-{}", outcome.findings.len() + 1),
                    category: "registry".to_string(),
                    severity: rule.severity,
                    title: format!("След в реестре ({source_label}): {}", rule.name),
                    description: Some(rule.description.clone()),
                    rule_name: Some(rule.name.clone()),
                    rule_id: Some(rule.id.clone()),
                    matched_value: Some(pat.clone()),
                    file_path: Some(val_name.clone()),
                    path: Some(val_name.clone()),
                    timestamp: ts.clone(),
                    source: Some("registry".to_string()),
                    ..Default::default()
                });
                outcome.timeline.push(ScannerTimelineEvent {
                    id: Some(format!("tl-reg-{}", outcome.timeline.len() + 1)),
                    timestamp: ts.unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
                    source: timeline_source.to_string(),
                    severity: Some(rule.severity),
                    title: format!("{source_label}: {val_name}"),
                    description: Some(rule.name.clone()),
                    file_path: Some(val_name),
                    action: Some("registry_trace".to_string()),
                    ..Default::default()
                });
            }
        }
    }

    pub fn scan_registry_win(
        rules: &RuleEngine,
        outcome: &mut ForensicsOutcome,
        stats: &mut ScannerStats,
    ) {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let mut seen = HashSet::new();

        for (label, subkey) in [
            (
                "MuiCache",
                r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            ),
            (
                "AppCompatFlags",
                r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
            ),
            (
                "FeatureUsage",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched",
            ),
            (
                "OpenSavePidlMRU",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
            ),
        ] {
            if let Ok(key) = hkcu.open_subkey_with_flags(subkey, KEY_READ) {
                inspect_reg_key_values(
                    &key,
                    &format!("HKCU\\{subkey}"),
                    label,
                    "registry",
                    rules,
                    outcome,
                    stats,
                    &mut seen,
                );
                for sub_name in key.enum_keys().filter_map(|k| k.ok()).take(24) {
                    if let Ok(child) = key.open_subkey_with_flags(&sub_name, KEY_READ) {
                        inspect_reg_key_values(
                            &child,
                            &format!("HKCU\\{subkey}\\{sub_name}"),
                            label,
                            "registry",
                            rules,
                            outcome,
                            stats,
                            &mut seen,
                        );
                    }
                }
            }
        }

        let bam_base = r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings";
        match hklm.open_subkey_with_flags(bam_base, KEY_READ) {
            Ok(bam_key) => {
                for sid in bam_key.enum_keys().filter_map(|k| k.ok()) {
                    if let Ok(sid_key) = bam_key.open_subkey_with_flags(&sid, KEY_READ) {
                        inspect_reg_key_values(
                            &sid_key,
                            &format!("HKLM\\{bam_base}\\{sid}"),
                            "BAM",
                            "bam",
                            rules,
                            outcome,
                            stats,
                            &mut seen,
                        );
                    }
                }
            }
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    outcome.skipped_modules.push(ScannerSkippedModule {
                        id: Some("bam".to_string()),
                        module: Some("bam".to_string()),
                        name: Some("BAM (Background Activity Moderator)".to_string()),
                        label: Some("BAM (Реестр запусков)".to_string()),
                        reason: Some(
                            "Требуются права администратора (UAC) для чтения HKLM\\...\\bam\\State\\UserSettings"
                                .to_string(),
                        ),
                    });
                }
            }
        }
    }

    /// Resolve only parents of JARs already included in this scan. The handle
    /// asks for file attributes, not contents or write access. Never guess a
    /// deleted file's path from an unrelated file with the same basename.
    fn mod_path_index(
        mods: &[crate::models::ScannerModEntry],
    ) -> std::collections::HashMap<(char, u128, String), usize> {
        use windows::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_READ_ATTRIBUTES,
        };
        let mut ids = std::collections::HashMap::new();
        let mut parents = std::collections::HashMap::new();
        for (i, m) in mods.iter().enumerate() {
            let Some(path) = m.file_path.as_deref().map(Path::new) else {
                continue;
            };
            let Some(parent) = path.parent() else {
                continue;
            };
            let Some(filename) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(raw) = parent.to_str() else {
                continue;
            };
            if !parent.is_absolute() || !raw.as_bytes().get(1).is_some_and(|&b| b == b':') {
                continue;
            }
            let Some(drive) = raw.chars().next() else {
                continue;
            };
            let parent_id = *parents.entry(parent).or_insert_with(|| {
                let wide = to_wide_z(raw);
                let Ok(handle) = (unsafe {
                    CreateFileW(
                        PCWSTR(wide.as_ptr()),
                        FILE_READ_ATTRIBUTES.0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        None,
                        OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS,
                        None,
                    )
                }) else {
                    return 0u128;
                };
                let guard = HandleGuard(handle);
                let mut info = BY_HANDLE_FILE_INFORMATION::default();
                if unsafe { GetFileInformationByHandle(guard.0, &mut info) }.is_err() {
                    return 0;
                }
                (u128::from(info.nFileIndexHigh) << 32) | u128::from(info.nFileIndexLow)
            });
            if let Some(k) = deletion_match_key(drive, parent_id, filename) {
                ids.insert(k, i);
            }
        }
        ids
    }

    pub fn scan_usn_journal_win(
        mods: &mut [crate::models::ScannerModEntry],
        rules: &RuleEngine,
        outcome: &mut ForensicsOutcome,
        stats: &mut ScannerStats,
    ) {
        const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
        const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
        const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
        const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
        const MAX_USN_RECORDS_PER_DRIVE: u64 = 50_000;
        const MAX_USN_RECORDS_TOTAL: u64 = 200_000;

        let drives = crate::scanners::filesystem::fixed_drive_letters();
        let mut seen_usn_hits: HashSet<String> = HashSet::new();
        let mod_paths = mod_path_index(mods);

        for drive in drives {
            if stats.usn_records >= MAX_USN_RECORDS_TOTAL {
                break;
            }
            let vol_path = format!(r"\\.\{drive}:");
            let vol_wide = to_wide_z(&vol_path);
            let vol = match unsafe {
                CreateFileW(
                    PCWSTR(vol_wide.as_ptr()),
                    FILE_GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            } {
                Ok(h) => h,
                Err(_) => {
                    if drive == 'C' {
                        let err = unsafe { GetLastError() };
                        outcome.skipped_modules.push(ScannerSkippedModule {
                            id: Some("usn_journal".to_string()),
                            module: Some("usn_journal".to_string()),
                            name: Some("NTFS USN Journal".to_string()),
                            label: Some("NTFS USN Journal".to_string()),
                            reason: Some(if err == ERROR_ACCESS_DENIED {
                                "Требуются права администратора (UAC) для чтения \\\\.\\C:"
                                    .to_string()
                            } else {
                                format!("Не удалось открыть том \\\\.\\C: (код {})", err.0)
                            }),
                        });
                    }
                    continue;
                }
            };
            let _vol_guard = HandleGuard(vol);

            let mut journal_data = USN_JOURNAL_DATA_V0::default();
            let mut bytes_ret = 0u32;
            let query_res = unsafe {
                DeviceIoControl(
                    vol,
                    FSCTL_QUERY_USN_JOURNAL,
                    None,
                    0,
                    Some(&mut journal_data as *mut _ as *mut c_void),
                    std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
                    Some(&mut bytes_ret),
                    None,
                )
            };
            if query_res.is_err() {
                if drive == 'C' {
                    let err = unsafe { GetLastError() };
                    if err.0 == 1179 {
                        // ERROR_JOURNAL_NOT_ACTIVE
                        let now = chrono::Utc::now().to_rfc3339();
                        stats.triggers_found += 1;
                        outcome.tamper.push(ScannerForensicEntry {
                            id: Some("tamper-usn-disabled".to_string()),
                            category: Some("tamper".to_string()),
                            source: Some("USN Journal".to_string()),
                            severity: Some(Severity::High),
                            title: Some("NTFS USN Journal отключён или был удалён".to_string()),
                            description: Some(
                                "На системном диске C: журнал USN неактивен — возможен признак fsutil usn deletejournal."
                                    .to_string(),
                            ),
                            timestamp: Some(now.clone()),
                            ..Default::default()
                        });
                        outcome.findings.push(ScannerFinding {
                            id: "tamper-usn-disabled".to_string(),
                            category: "tamper".to_string(),
                            severity: Severity::High,
                            title: "NTFS USN Journal отключён или удалён (диск C:)".to_string(),
                            description: Some(
                                "Журнал изменений NTFS отсутствует — возможна очистка перед проверкой."
                                    .to_string(),
                            ),
                            timestamp: Some(now),
                            source: Some("usn".to_string()),
                            ..Default::default()
                        });
                    } else {
                        outcome.skipped_modules.push(ScannerSkippedModule {
                            id: Some("usn_journal".to_string()),
                            module: Some("usn_journal".to_string()),
                            name: Some("NTFS USN Journal".to_string()),
                            label: Some("NTFS USN Journal".to_string()),
                            reason: Some(format!("FSCTL_QUERY_USN_JOURNAL вернул код {}", err.0)),
                        });
                    }
                }
                continue;
            }

            // Tail read up to last 16 MB of USN journal
            let tail_window = 16 * 1024 * 1024i64;
            let mut start_usn = (journal_data.NextUsn - tail_window).max(journal_data.FirstUsn);
            let mut out_buf = vec![0u8; 64 * 1024];
            let mut drive_usn_records = 0u64;

            for _ in 0..256 {
                if drive_usn_records >= MAX_USN_RECORDS_PER_DRIVE
                    || stats.usn_records >= MAX_USN_RECORDS_TOTAL
                {
                    break;
                }
                let read_req = READ_USN_JOURNAL_DATA_V0 {
                    StartUsn: start_usn,
                    ReasonMask: 0xFFFF_FFFF,
                    ReturnOnlyOnClose: 0,
                    Timeout: 0,
                    BytesToWaitFor: 0,
                    UsnJournalID: journal_data.UsnJournalID,
                };

                let mut ret_len = 0u32;
                let ok = unsafe {
                    DeviceIoControl(
                        vol,
                        FSCTL_READ_USN_JOURNAL,
                        Some(&read_req as *const _ as *const c_void),
                        std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                        Some(out_buf.as_mut_ptr() as *mut c_void),
                        out_buf.len() as u32,
                        Some(&mut ret_len),
                        None,
                    )
                };
                if ok.is_err() || ret_len <= 8 {
                    break;
                }

                let data = &out_buf[..ret_len as usize];
                let next_usn = i64::from_le_bytes(data[0..8].try_into().unwrap_or([0; 8]));

                let mut offset = 8usize;
                while offset + 60 <= data.len() {
                    let rec_len =
                        u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap_or([0; 4]))
                            as usize;
                    if rec_len < 60 || offset + rec_len > data.len() {
                        break;
                    }
                    let major_ver = u16::from_le_bytes(
                        data[offset + 4..offset + 6].try_into().unwrap_or([0; 2]),
                    );

                    let Some((parent_id, ts_off, reason_off, name_len_off, name_off_off)) =
                        usn_layout(&data[offset..offset + rec_len], major_ver)
                    else {
                        offset += rec_len;
                        continue;
                    };

                    if name_off_off + 2 <= rec_len {
                        drive_usn_records += 1;
                        stats.usn_records += 1;
                        let ts_raw = u64::from_le_bytes(
                            data[offset + ts_off..offset + ts_off + 8]
                                .try_into()
                                .unwrap_or([0; 8]),
                        );
                        let reason = u32::from_le_bytes(
                            data[offset + reason_off..offset + reason_off + 4]
                                .try_into()
                                .unwrap_or([0; 4]),
                        );
                        let fn_len = u16::from_le_bytes(
                            data[offset + name_len_off..offset + name_len_off + 2]
                                .try_into()
                                .unwrap_or([0; 2]),
                        ) as usize;
                        let fn_off = u16::from_le_bytes(
                            data[offset + name_off_off..offset + name_off_off + 2]
                                .try_into()
                                .unwrap_or([0; 2]),
                        ) as usize;

                        if fn_len > 0
                            && fn_len % 2 == 0
                            && fn_off >= name_off_off + 2
                            && fn_off + fn_len <= rec_len
                        {
                            let name_bytes = &data[offset + fn_off..offset + fn_off + fn_len];
                            let u16s: Vec<u16> = name_bytes
                                .chunks_exact(2)
                                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                .collect();
                            let file_name = String::from_utf16_lossy(&u16s);
                            let lower = file_name.to_ascii_lowercase();

                            let interesting_reason = (reason
                                & (USN_REASON_FILE_DELETE
                                    | USN_REASON_RENAME_OLD_NAME
                                    | USN_REASON_RENAME_NEW_NAME
                                    | USN_REASON_FILE_CREATE))
                                != 0;
                            let interesting_ext = lower.ends_with(".jar")
                                || lower.ends_with(".exe")
                                || lower.ends_with(".dll")
                                || lower.ends_with(".dvm")
                                || lower.ends_with(".dbd")
                                || lower.ends_with(".pf");

                            if reason & USN_REASON_FILE_DELETE != 0 && lower.ends_with(".jar") {
                                if let Some(idx) = deletion_match_key(drive, parent_id, &file_name)
                                    .and_then(|k| mod_paths.get(&k))
                                {
                                    let m = &mut mods[*idx];
                                    let link = crate::models::ScannerForensicLink {
                                        source: "usn".into(),
                                        evidence_match: "path".into(),
                                        timestamp: filetime_u64_to_iso(ts_raw),
                                        file_path: m.file_path.clone(),
                                    };
                                    if m.forensic_links.len() < 16
                                        && !m.forensic_links.contains(&link)
                                    {
                                        m.forensic_links.push(link);
                                    }
                                }
                            }
                            if interesting_reason && interesting_ext {
                                let hits = rules.matching_rules("usn", &file_name);
                                if let Some((rule, pat)) = hits.first() {
                                    let is_del_or_ren = (reason
                                        & (USN_REASON_FILE_DELETE
                                            | USN_REASON_RENAME_OLD_NAME
                                            | USN_REASON_RENAME_NEW_NAME))
                                        != 0;
                                    let action = if (reason & USN_REASON_FILE_DELETE) != 0 {
                                        "Удаление"
                                    } else if (reason
                                        & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME))
                                        != 0
                                    {
                                        "Переименование"
                                    } else {
                                        "Создание"
                                    };
                                    let dedup = format!("usn-{}-{}", rule.id, lower);
                                    if seen_usn_hits.insert(dedup) {
                                        let ts_iso = filetime_u64_to_iso(ts_raw);
                                        let sev = usn_severity(rule, is_del_or_ren);
                                        stats.triggers_found += 1;
                                        outcome.usn_journal.push(ScannerForensicEntry {
                                            id: Some(format!(
                                                "usn-{}",
                                                outcome.usn_journal.len() + 1
                                            )),
                                            category: Some("usn".to_string()),
                                            source: Some("USN Journal".to_string()),
                                            severity: Some(sev),
                                            title: Some(format!("USN ({action}): {file_name}")),
                                            name: Some(file_name.clone()),
                                            description: Some(rule.description.clone()),
                                            file_path: Some(file_name.clone()),
                                            path: Some(file_name.clone()),
                                            matched_value: Some(pat.clone()),
                                            timestamp: ts_iso.clone(),
                                            ..Default::default()
                                        });
                                        outcome.findings.push(ScannerFinding {
                                            id: format!("usn-{}", outcome.findings.len() + 1),
                                            category: "usn".to_string(),
                                            severity: sev,
                                            title: format!("USN Journal ({action}): {file_name}"),
                                            description: Some(rule.description.clone()),
                                            rule_name: Some(rule.name.clone()),
                                            rule_id: Some(rule.id.clone()),
                                            matched_value: Some(pat.clone()),
                                            file_path: Some(file_name.clone()),
                                            path: Some(file_name.clone()),
                                            timestamp: ts_iso.clone(),
                                            source: Some("usn".to_string()),
                                            ..Default::default()
                                        });
                                        outcome.timeline.push(ScannerTimelineEvent {
                                            id: Some(format!(
                                                "tl-usn-{}",
                                                outcome.timeline.len() + 1
                                            )),
                                            timestamp: ts_iso
                                                .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
                                            source: "usn".to_string(),
                                            severity: Some(sev),
                                            title: format!("USN ({action}): {file_name}"),
                                            description: Some(rule.name.clone()),
                                            file_path: Some(file_name),
                                            action: Some(action.to_string()),
                                            ..Default::default()
                                        });
                                    }
                                }
                            }
                        }
                    }

                    offset += rec_len;
                }

                if next_usn <= start_usn {
                    break;
                }
                start_usn = next_usn;
            }
        }
    }
}

pub fn collect_system_info(
    rules: &RuleEngine,
    outcome: &mut ForensicsOutcome,
    stats: &mut ScannerStats,
    started_at: &str,
) -> ScannerSystemInfo {
    #[cfg(windows)]
    {
        win::collect_system_info_win(rules, outcome, stats, started_at)
    }
    #[cfg(not(windows))]
    {
        let _ = (rules, outcome, stats);
        ScannerSystemInfo {
            os: Some(std::env::consts::OS.to_string()),
            arch: Some(std::env::consts::ARCH.to_string()),
            scan_started_at: Some(started_at.to_string()),
            ..Default::default()
        }
    }
}

pub fn run_forensics(
    mods: &mut [crate::models::ScannerModEntry],
    is_admin: bool,
    elevation_note: Option<&str>,
    rules: &RuleEngine,
    outcome: &mut ForensicsOutcome,
    stats: &mut ScannerStats,
) {
    if !is_admin {
        if elevation_note == Some("uac_declined") {
            outcome.skipped_modules.push(ScannerSkippedModule {
                id: Some("uac_declined".to_string()),
                module: Some("uac".to_string()),
                name: Some("Повышение прав (UAC)".to_string()),
                label: Some("Права администратора (UAC отклонено)".to_string()),
                reason: Some(
                    "Пользователь отклонил запрос UAC — проверка выполнена в ограниченном режиме без доступа к системным журналам."
                        .to_string(),
                ),
            });
        } else {
            outcome.skipped_modules.push(ScannerSkippedModule {
                id: Some("non_admin".to_string()),
                module: Some("uac".to_string()),
                name: Some("Режим без администратора".to_string()),
                label: Some("Ограниченный режим (без UAC)".to_string()),
                reason: Some(
                    "Агент запущен без прав администратора — Prefetch, BAM и USN Journal могут быть недоступны."
                        .to_string(),
                ),
            });
        }
    }

    #[cfg(windows)]
    {
        win::scan_prefetch_win(rules, outcome, stats);
        win::scan_registry_win(rules, outcome, stats);
        win::scan_usn_journal_win(mods, rules, outcome, stats);
    }
    #[cfg(not(windows))]
    {
        let _ = (rules, stats);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rename_or_deletion_does_not_turn_an_exact_name_into_proof() {
        let rules = RuleEngine::from_embedded();
        let mut count = 0;
        for rule in rules.rules_for_target("usn") {
            if rule.id.starts_with("name-hint-") {
                assert_eq!(usn_severity(rule, true), Severity::Medium);
                assert_eq!(usn_severity(rule, false), Severity::Medium);
                count += 1;
            }
        }
        assert_eq!(count, 10);
        assert!(rules.matching_rules("usn", "delta.exe").iter()
            .any(|(rule, _)| usn_severity(rule, true) == Severity::Critical));
    }

    fn build_synthetic_v30_scca(
        metrics_off: u32,
        run_count: u32,
        last_run_ft: u64,
        refs: &[&str],
    ) -> Vec<u8> {
        let mut strings_bytes = Vec::new();
        for r in refs {
            for u in r.encode_utf16() {
                strings_bytes.extend_from_slice(&u.to_le_bytes());
            }
            strings_bytes.extend_from_slice(&0u16.to_le_bytes());
        }

        let strings_off = 0x100usize;
        let total_len = strings_off + strings_bytes.len();
        let mut buf = vec![0u8; total_len];

        buf[0..4].copy_from_slice(&30u32.to_le_bytes());
        buf[4..8].copy_from_slice(b"SCCA");
        buf[0x54..0x58].copy_from_slice(&metrics_off.to_le_bytes());
        buf[0x64..0x68].copy_from_slice(&(strings_off as u32).to_le_bytes());
        buf[0x68..0x6C].copy_from_slice(&(strings_bytes.len() as u32).to_le_bytes());
        buf[0x80..0x88].copy_from_slice(&last_run_ft.to_le_bytes());

        let run_off = if metrics_off == 0x128 { 0xC8 } else { 0xD0 };
        buf[run_off..run_off + 4].copy_from_slice(&run_count.to_le_bytes());
        buf[strings_off..strings_off + strings_bytes.len()].copy_from_slice(&strings_bytes);
        buf
    }

    #[test]
    fn parses_v30_scca_prefetch_variants() {
        // 2026-01-01T00:00:00Z in Windows FILETIME: (11644473600 + 1767225600) * 10_000_000
        let ft_2026: u64 = 134_116_992_000_000_000;
        let refs = [
            r"\DEVICE\HARDDISKVOLUME3\WINDOWS\SYSTEM32\NTDLL.DLL",
            r"\DEVICE\HARDDISKVOLUME3\CHEAT\VEC.DLL",
            r"\DEVICE\HARDDISKVOLUME3\USERS\PLAYER\DOWNLOADS\NURSULTAN.JAR",
        ];

        let scca_128 = build_synthetic_v30_scca(0x128, 7, ft_2026, &refs);
        let parsed_128 = parse_scca_prefetch(&scca_128).expect("v30 0x128 must parse");
        assert_eq!(parsed_128.version, 30);
        assert_eq!(parsed_128.run_count, Some(7));
        assert_eq!(
            parsed_128.last_run_time.as_deref(),
            Some("2026-01-01T00:00:00+00:00")
        );
        assert_eq!(parsed_128.referenced_files.len(), 3);
        assert_eq!(
            parsed_128.referenced_files[1],
            r"\DEVICE\HARDDISKVOLUME3\CHEAT\VEC.DLL"
        );

        let scca_130 = build_synthetic_v30_scca(0x130, 19, ft_2026, &refs);
        let parsed_130 = parse_scca_prefetch(&scca_130).expect("v30 0x130 must parse");
        assert_eq!(parsed_130.run_count, Some(19));
        assert_eq!(
            parsed_130.referenced_files[2],
            r"\DEVICE\HARDDISKVOLUME3\USERS\PLAYER\DOWNLOADS\NURSULTAN.JAR"
        );
    }

    #[cfg(windows)]
    #[test]
    fn roundtrips_mam_xpress_huff_prefetch() {
        use std::ffi::c_void;
        use windows::core::{s, w};
        use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

        const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 4;
        type FnRtlGetCompressionWorkSpaceSize =
            unsafe extern "system" fn(u16, *mut u32, *mut u32) -> i32;
        type FnRtlCompressBuffer = unsafe extern "system" fn(
            u16,
            *const u8,
            u32,
            *mut u8,
            u32,
            u32,
            *mut u32,
            *mut c_void,
        ) -> i32;

        let ft_2026: u64 = 134_116_992_000_000_000;
        let scca = build_synthetic_v30_scca(
            0x128,
            42,
            ft_2026,
            &[
                r"\DEVICE\HARDDISKVOLUME3\CHEAT\VEC.DLL",
                r"\DEVICE\HARDDISKVOLUME3\MODS\NURSULTAN.JAR",
            ],
        );

        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")).unwrap() };
        let ws_addr =
            unsafe { GetProcAddress(ntdll, s!("RtlGetCompressionWorkSpaceSize")).unwrap() };
        let comp_addr = unsafe { GetProcAddress(ntdll, s!("RtlCompressBuffer")).unwrap() };
        let rtl_get_ws: FnRtlGetCompressionWorkSpaceSize = unsafe { std::mem::transmute(ws_addr) };
        let rtl_compress: FnRtlCompressBuffer = unsafe { std::mem::transmute(comp_addr) };

        let mut ws_compress = 0u32;
        let mut ws_frag = 0u32;
        let ws_st = unsafe {
            rtl_get_ws(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &mut ws_compress,
                &mut ws_frag,
            )
        };
        assert!(ws_st >= 0);

        let mut workspace = vec![0u8; (ws_compress as usize).max(4096)];
        let mut comp_buf = vec![0u8; scca.len() * 2 + 4096];
        let mut comp_len = 0u32;
        let comp_st = unsafe {
            rtl_compress(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                scca.as_ptr(),
                scca.len() as u32,
                comp_buf.as_mut_ptr(),
                comp_buf.len() as u32,
                4096,
                &mut comp_len,
                workspace.as_mut_ptr() as *mut c_void,
            )
        };
        assert!(comp_st >= 0);
        comp_buf.truncate(comp_len as usize);

        let mut mam = Vec::with_capacity(8 + comp_buf.len());
        mam.extend_from_slice(b"MAM\x04");
        mam.extend_from_slice(&(scca.len() as u32).to_le_bytes());
        mam.extend_from_slice(&comp_buf);

        let decompressed = decompress_prefetch_bytes(&mam).expect("MAM\\x04 must decompress");
        assert_eq!(decompressed, scca);

        let parsed = parse_scca_prefetch(&decompressed).expect("decompressed SCCA must parse");
        assert_eq!(parsed.version, 30);
        assert_eq!(parsed.run_count, Some(42));
        assert_eq!(parsed.referenced_files.len(), 2);
    }
}
