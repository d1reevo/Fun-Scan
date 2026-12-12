use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::models::{
    ScannerDllEntry, ScannerFinding, ScannerMemoryHit, ScannerProcessEntry, ScannerStats,
    ScannerTimelineEvent, Severity,
};
use crate::rules::{RuleEngine, ScanRule};

#[derive(Debug, Default)]
pub struct ProcessScanOutcome {
    pub processes: Vec<ScannerProcessEntry>,
    pub findings: Vec<ScannerFinding>,
    pub timeline: Vec<ScannerTimelineEvent>,
}

const MINECRAFT_PROCESS_NAMES: &[&str] = &[
    "javaw.exe",
    "java.exe",
    "feather.exe",
    "lunar client.exe",
    "lunarclient.exe",
    "badlion client.exe",
    "labymod.exe",
    "prismlauncher.exe",
    "multimc.exe",
    "modrinthapp.exe",
    "curseforge.exe",
    "tlauncher.exe",
    "legacylauncher.exe",
    "xmcl.exe",
];

fn is_jvm_process(name_lower: &str) -> bool {
    name_lower == "javaw.exe" || name_lower == "java.exe"
}

const KNOWN_LAUNCHER_EXECUTABLES: &[&str] = &[
    "feather.exe",
    "lunar client.exe",
    "lunarclient.exe",
    "badlion client.exe",
    "labymod.exe",
    "prismlauncher.exe",
    "multimc.exe",
    "modrinthapp.exe",
    "curseforge.exe",
    "tlauncher.exe",
    "legacylauncher.exe",
    "xmcl.exe",
    "minecraft.exe",
    "minecraftlauncher.exe",
];

const STANDALONE_CHEAT_EXECUTABLES: &[&str] = &[
    "delta.exe",
    "wildclient.exe",
    "wild.exe",
    "celestial.exe",
    "nursultan.exe",
    "expensive.exe",
    "wexside.exe",
    "akrien.exe",
    "catlavan.exe",
    "rockstar.exe",
    "excellent.exe",
    "minced.exe",
    "doomsday.exe",
    "venus.exe",
    "nurik.exe",
    "exortware.exe",
];

pub fn is_ignored_system_exe_path(exe_path: &str) -> bool {
    let norm = exe_path.replace('/', "\\").to_ascii_lowercase();
    norm.contains("\\windows\\system32\\")
        || norm.contains("\\windows\\syswow64\\")
        || norm.contains("\\windows\\winsxs\\")
        || norm.contains("\\program files\\windowsapps\\")
}

pub fn is_known_launcher_exe(proc_name_lower: &str) -> bool {
    let norm = proc_name_lower.trim().to_ascii_lowercase();
    KNOWN_LAUNCHER_EXECUTABLES.contains(&norm.as_str())
}

pub fn is_standalone_cheat_exe(proc_name_lower: &str) -> bool {
    let norm = proc_name_lower.trim().to_ascii_lowercase();
    STANDALONE_CHEAT_EXECUTABLES.contains(&norm.as_str())
}

pub fn is_path_specific_or_anchored_process_rule(rule: &ScanRule, matched_pattern: &str) -> bool {
    rule.match_mode != "contains" || matched_pattern.contains('\\') || matched_pattern.contains('/')
}

pub fn match_standalone_cheat_process<'a>(
    rules: &'a RuleEngine,
    proc_name: &str,
    exe_path: Option<&str>,
) -> (Vec<(&'a ScanRule, String)>, bool) {
    let proc_lower = proc_name.trim().to_ascii_lowercase();
    if proc_lower.is_empty() {
        return (Vec::new(), false);
    }
    if let Some(path) = exe_path {
        if !path.is_empty() && is_ignored_system_exe_path(path) {
            return (Vec::new(), false);
        }
    }
    if is_known_launcher_exe(&proc_lower) || is_jvm_process(&proc_lower) {
        return (Vec::new(), false);
    }

    let mut hits: Vec<(&'a ScanRule, String)> = Vec::new();
    let mut seen_rule_ids: HashSet<&'a str> = HashSet::new();

    for (rule, pat) in rules.matching_rules("process", proc_name) {
        if seen_rule_ids.insert(rule.id.as_str()) {
            hits.push((rule, pat));
        }
    }
    if let Some(path) = exe_path {
        if !path.is_empty() {
            for (rule, pat) in rules.matching_rules("process", path) {
                if is_path_specific_or_anchored_process_rule(rule, &pat)
                    && seen_rule_ids.insert(rule.id.as_str())
                {
                    hits.push((rule, pat));
                }
            }
        }
    }

    let fallback_cheat_exe = hits.is_empty() && is_standalone_cheat_exe(&proc_lower);
    (hits, fallback_cheat_exe)
}

pub fn is_minecraft_or_jvm_target(
    proc_name_lower: &str,
    exe_path: &str,
    cmdline: &str,
    module_names_lower: &[String],
) -> (bool, bool) {
    let name_match = MINECRAFT_PROCESS_NAMES.contains(&proc_name_lower);
    let has_jvm_module = module_names_lower.iter().any(|m| {
        matches!(
            m.as_str(),
            "jvm.dll" | "java.dll" | "lwjgl.dll" | "lwjgl_opengl.dll"
        )
    });
    let combined = format!("{exe_path} {cmdline}").to_ascii_lowercase();
    let has_strong_mc_flag = [
        "-djava.library.path",
        "net.minecraft",
        ".minecraft",
        "-javaagent:",
        "-xbootclasspath",
    ]
    .iter()
    .any(|t| combined.contains(t));
    let has_loader_context = (combined.contains(".jar") || combined.contains("java"))
        && ["fabric", "forge", "neoforge", "quilt"]
            .iter()
            .any(|t| combined.contains(t));

    let is_mc_target = name_match || has_jvm_module || has_strong_mc_flag || has_loader_context;
    let is_jvm_for_memory = is_jvm_process(proc_name_lower) || has_jvm_module || has_strong_mc_flag;
    (is_mc_target, is_jvm_for_memory)
}

fn infer_launcher(
    exe_path: &str,
    cmdline: &str,
    name_lower: &str,
    proc_name: &str,
    has_jvm_module: bool,
) -> Option<String> {
    let combined = format!("{exe_path} {cmdline}").to_ascii_lowercase();
    if combined.contains("modrinth") || combined.contains("theseus") {
        Some("ModrinthApp".to_string())
    } else if combined.contains("prismlauncher") {
        Some("PrismLauncher".to_string())
    } else if combined.contains("multimc") {
        Some("MultiMC".to_string())
    } else if combined.contains("lunar") || name_lower.contains("lunar") {
        Some("Lunar Client".to_string())
    } else if combined.contains("feather") || name_lower.contains("feather") {
        Some("Feather Client".to_string())
    } else if combined.contains("badlion") || name_lower.contains("badlion") {
        Some("Badlion Client".to_string())
    } else if combined.contains("labymod") || name_lower.contains("labymod") {
        Some("LabyMod".to_string())
    } else if combined.contains("curseforge") {
        Some("CurseForge".to_string())
    } else if combined.contains("tlauncher") {
        Some("TLauncher".to_string())
    } else if combined.contains("legacylauncher") {
        Some("LegacyLauncher".to_string())
    } else if is_jvm_process(name_lower) && combined.contains(".minecraft") {
        Some("Minecraft (JVM)".to_string())
    } else if is_jvm_process(name_lower) {
        Some("Java (JVM)".to_string())
    } else if has_jvm_module || !is_jvm_process(name_lower) {
        Some(format!("Custom JVM ({proc_name})"))
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUnloadedDll {
    pub name: String,
    pub base_addr: u64,
    pub size_of_image: u64,
    pub sequence: u32,
    pub time_date_stamp: u32,
}

pub fn parse_unload_trace_buffer(
    buf: &[u8],
    elem_size: usize,
    elem_count: usize,
) -> Vec<ParsedUnloadedDll> {
    if elem_size < 0x5C || elem_size > 512 || elem_count == 0 || elem_count > 256 {
        return Vec::new();
    }

    let max_entries = (buf.len() / elem_size).min(elem_count);
    let mut parsed = Vec::with_capacity(max_entries);

    for idx in 0..max_entries {
        let base_off = idx * elem_size;
        let rec = &buf[base_off..base_off + elem_size];

        let base_addr = u64::from_le_bytes(rec[0x00..0x08].try_into().unwrap_or([0; 8]));
        let size_of_image = u64::from_le_bytes(rec[0x08..0x10].try_into().unwrap_or([0; 8]));
        let sequence = u32::from_le_bytes(rec[0x10..0x14].try_into().unwrap_or([0; 4]));
        let time_date_stamp = u32::from_le_bytes(rec[0x14..0x18].try_into().unwrap_or([0; 4]));

        if base_addr == 0 {
            continue;
        }

        let mut u16s = [0u16; 32];
        for (i, slot) in u16s.iter_mut().enumerate() {
            let off = 0x1C + i * 2;
            *slot = u16::from_le_bytes([rec[off], rec[off + 1]]);
        }
        let nul_pos = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
        let name = String::from_utf16_lossy(&u16s[..nul_pos])
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }

        parsed.push(ParsedUnloadedDll {
            name,
            base_addr,
            size_of_image,
            sequence,
            time_date_stamp,
        });
    }

    parsed.sort_by(|a, b| {
        b.sequence
            .cmp(&a.sequence)
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut deduped = Vec::with_capacity(parsed.len());
    let mut seen: HashSet<(String, u64)> = HashSet::new();
    for item in parsed {
        let key = (item.name.to_ascii_lowercase(), item.base_addr);
        if seen.insert(key) {
            deduped.push(item);
        }
    }

    deduped
}

fn split_command_line(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in cmdline.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn extract_java_agents(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|a| {
            let l = a.to_ascii_lowercase();
            l.starts_with("-javaagent:") || l.starts_with("-xbootclasspath/a:")
        })
        .cloned()
        .collect()
}

fn is_system_dll_path(path_lower: &str) -> bool {
    path_lower.contains("\\windows\\system32\\")
        || path_lower.contains("\\windows\\syswow64\\")
        || path_lower.contains("\\windows\\winsxs\\")
        || path_lower.starts_with("c:\\windows\\system32\\")
        || path_lower.starts_with("c:\\windows\\syswow64\\")
}

fn is_expected_minecraft_or_java_dir(path_lower: &str) -> bool {
    path_lower.contains("\\.minecraft\\")
        || path_lower.contains("\\natives\\")
        || path_lower.contains("\\java\\")
        || path_lower.contains("\\jdk")
        || path_lower.contains("\\jre")
        || path_lower.contains("\\temurin")
        || path_lower.contains("\\adoptium")
        || path_lower.contains("\\zulu")
        || path_lower.contains("\\corretto")
        || path_lower.contains("\\modrinthapp\\")
        || path_lower.contains("\\prismlauncher\\")
        || path_lower.contains("\\.lunarclient\\")
        || path_lower.contains("\\.feather\\")
        || path_lower.contains("\\badlion")
        || path_lower.contains("\\.labymod\\")
        || path_lower.contains("\\curseforge\\")
        || path_lower.contains("\\program files\\")
        || path_lower.contains("\\program files (x86)\\")
}

fn is_suspicious_dll_location(path_lower: &str) -> bool {
    path_lower.contains("\\temp\\")
        || path_lower.contains("\\downloads\\")
        || path_lower.contains("\\desktop\\")
        || (!is_system_dll_path(path_lower) && !is_expected_minecraft_or_java_dir(path_lower))
}

struct MemoryNeedle<'a> {
    rule: &'a ScanRule,
    pattern_text: String,
    ascii_lower: Vec<u8>,
    utf16_lower: Vec<u8>,
}

fn build_memory_needles(rules: &RuleEngine) -> Vec<MemoryNeedle<'_>> {
    let mut needles = Vec::new();
    for rule in rules.rules_for_target("memory") {
        let mode = rule.match_mode.trim().to_ascii_lowercase();
        if mode == "regex" || mode == "sha256" {
            continue;
        }
        for pat in &rule.patterns {
            let trimmed = pat.trim();
            if trimmed.len() < 5 {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let ascii_lower = lower.as_bytes().to_vec();
            let utf16_lower: Vec<u8> = lower.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            needles.push(MemoryNeedle {
                rule,
                pattern_text: trimmed.to_string(),
                ascii_lower,
                utf16_lower,
            });
        }
    }
    needles
}

fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return None;
    }
    let first = needle_lower[0];
    let nlen = needle_lower.len();
    for i in 0..=haystack.len() - nlen {
        if haystack[i].to_ascii_lowercase() == first {
            let mut matched = true;
            for j in 1..nlen {
                if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
            }
            if matched {
                return Some(i);
            }
        }
    }
    None
}

fn find_utf16le_ci(haystack: &[u8], needle_utf16_lower: &[u8]) -> Option<usize> {
    if needle_utf16_lower.len() < 2 || haystack.len() < needle_utf16_lower.len() {
        return None;
    }
    let first = needle_utf16_lower[0];
    let second = needle_utf16_lower[1];
    let nlen = needle_utf16_lower.len();
    for i in 0..=haystack.len() - nlen {
        if haystack[i].to_ascii_lowercase() == first && haystack[i + 1] == second {
            let mut matched = true;
            let mut j = 2;
            while j < nlen {
                if haystack[i + j].to_ascii_lowercase() != needle_utf16_lower[j]
                    || haystack[i + j + 1] != needle_utf16_lower[j + 1]
                {
                    matched = false;
                    break;
                }
                j += 2;
            }
            if matched {
                return Some(i);
            }
        }
    }
    None
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{s, w, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, HWND};
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertFindCertificateInStore,
        CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose, CryptMsgGetParam,
        CryptQueryObject, CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO,
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
        CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
        MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
        PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, IsWow64Process, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };

    pub(super) struct HandleGuard(pub(super) HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn utf16_z_to_string(slice: &[u16]) -> String {
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..len])
    }

    fn to_wide_z(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn filetime_to_iso(ft: FILETIME) -> Option<String> {
        let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
        const WINDOWS_TICK: u64 = 10_000_000;
        const SEC_TO_UNIX_EPOCH: u64 = 11_644_473_600;
        let unix_ticks = ticks.checked_sub(SEC_TO_UNIX_EPOCH * WINDOWS_TICK)?;
        let secs = (unix_ticks / WINDOWS_TICK) as i64;
        let nanos = ((unix_ticks % WINDOWS_TICK) * 100) as u32;
        chrono::DateTime::<chrono::Utc>::from_timestamp(secs, nanos).map(|dt| dt.to_rfc3339())
    }

    #[repr(C)]
    struct ProcessBasicInformation {
        reserved1: usize,
        peb_base_address: usize,
        affinity_mask: usize,
        base_priority: isize,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    type FnNtQueryInformationProcess =
        unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

    fn read_remote_bytes(handle: HANDLE, addr: usize, size: usize) -> Option<Vec<u8>> {
        if addr == 0 || size == 0 || size > 262_144 {
            return None;
        }
        let mut buf = vec![0u8; size];
        let mut read = 0usize;
        let res = unsafe {
            ReadProcessMemory(
                handle,
                addr as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                size,
                Some(&mut read),
            )
        };
        if res.is_ok() && read > 0 {
            buf.truncate(read);
            Some(buf)
        } else {
            None
        }
    }

    fn read_remote_u32(handle: HANDLE, addr: usize) -> Option<u32> {
        let bytes = read_remote_bytes(handle, addr, 4)?;
        if bytes.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_remote_u64(handle: HANDLE, addr: usize) -> Option<u64> {
        let bytes = read_remote_bytes(handle, addr, 8)?;
        if bytes.len() < 8 {
            return None;
        }
        Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn query_process_command_line(handle: HANDLE) -> Option<String> {
        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")).ok()? };
        let proc_addr = unsafe { GetProcAddress(ntdll, s!("NtQueryInformationProcess"))? };
        let nt_query: FnNtQueryInformationProcess = unsafe { std::mem::transmute(proc_addr) };

        let mut is_wow64 = windows::Win32::Foundation::FALSE;
        let _ = unsafe { IsWow64Process(handle, &mut is_wow64) };

        if is_wow64.as_bool() {
            let mut peb32: usize = 0;
            let mut ret_len = 0u32;
            let status = unsafe {
                nt_query(
                    handle,
                    26, // ProcessWow64Information
                    &mut peb32 as *mut _ as *mut c_void,
                    std::mem::size_of::<usize>() as u32,
                    &mut ret_len,
                )
            };
            if status < 0 || peb32 == 0 {
                return None;
            }
            let params_addr = read_remote_u32(handle, peb32 + 0x10)? as usize;
            if params_addr == 0 {
                return None;
            }
            // UNICODE_STRING32 CommandLine at offset 0x40 in RTL_USER_PROCESS_PARAMETERS32
            let us_bytes = read_remote_bytes(handle, params_addr + 0x40, 8)?;
            if us_bytes.len() < 8 {
                return None;
            }
            let byte_len = u16::from_le_bytes([us_bytes[0], us_bytes[1]]) as usize;
            let buf_ptr =
                u32::from_le_bytes([us_bytes[4], us_bytes[5], us_bytes[6], us_bytes[7]]) as usize;
            let capped = byte_len.min(32_768);
            let raw = read_remote_bytes(handle, buf_ptr, capped)?;
            let u16s: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return Some(utf16_z_to_string(&u16s));
        }

        let mut pbi = ProcessBasicInformation {
            reserved1: 0,
            peb_base_address: 0,
            affinity_mask: 0,
            base_priority: 0,
            unique_process_id: 0,
            inherited_from_unique_process_id: 0,
        };
        let mut ret_len = 0u32;
        let status = unsafe {
            nt_query(
                handle,
                0, // ProcessBasicInformation
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            )
        };
        if status < 0 || pbi.peb_base_address == 0 {
            return None;
        }

        if cfg!(target_pointer_width = "64") {
            let params_addr = read_remote_u64(handle, pbi.peb_base_address + 0x20)? as usize;
            if params_addr == 0 {
                return None;
            }
            // UNICODE_STRING CommandLine at offset 0x70 in RTL_USER_PROCESS_PARAMETERS (64-bit)
            let us_bytes = read_remote_bytes(handle, params_addr + 0x70, 16)?;
            if us_bytes.len() < 16 {
                return None;
            }
            let byte_len = u16::from_le_bytes([us_bytes[0], us_bytes[1]]) as usize;
            let buf_ptr = u64::from_le_bytes([
                us_bytes[8],
                us_bytes[9],
                us_bytes[10],
                us_bytes[11],
                us_bytes[12],
                us_bytes[13],
                us_bytes[14],
                us_bytes[15],
            ]) as usize;
            let capped = byte_len.min(32_768);
            let raw = read_remote_bytes(handle, buf_ptr, capped)?;
            let u16s: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(utf16_z_to_string(&u16s))
        } else {
            let params_addr = read_remote_u32(handle, pbi.peb_base_address + 0x10)? as usize;
            let us_bytes = read_remote_bytes(handle, params_addr + 0x40, 8)?;
            if us_bytes.len() < 8 {
                return None;
            }
            let byte_len = u16::from_le_bytes([us_bytes[0], us_bytes[1]]) as usize;
            let buf_ptr =
                u32::from_le_bytes([us_bytes[4], us_bytes[5], us_bytes[6], us_bytes[7]]) as usize;
            let capped = byte_len.min(32_768);
            let raw = read_remote_bytes(handle, buf_ptr, capped)?;
            let u16s: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(utf16_z_to_string(&u16s))
        }
    }

    fn verify_authenticode_file(path: &str) -> (bool, Option<String>) {
        let wide = to_wide_z(path);
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let mut wt_data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };

        let status = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                &mut wt_data as *mut _ as *mut c_void,
            )
        };

        // Close WinTrust state handle cleanly
        wt_data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrust(
                HWND::default(),
                &mut action,
                &mut wt_data as *mut _ as *mut c_void,
            );
        }

        let signed = status == 0;
        let signer = extract_signer_name(&wide);
        (signed, signer)
    }

    fn extract_signer_name(wide_path: &[u16]) -> Option<String> {
        let mut hstore = HCERTSTORE::default();
        let mut hmsg: *mut c_void = std::ptr::null_mut();

        let ok = unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide_path.as_ptr() as *const c_void,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                None,
                None,
                None,
                Some(&mut hstore),
                Some(&mut hmsg),
                None,
            )
        };
        if ok.is_err() {
            return None;
        }

        let mut signer_name: Option<String> = None;

        if !hmsg.is_null() && !hstore.is_invalid() {
            let mut signer_size = 0u32;
            let q1 = unsafe {
                CryptMsgGetParam(hmsg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_size)
            };
            if q1.is_ok() && signer_size > 0 && signer_size < 65_536 {
                let mut buf = vec![0u8; signer_size as usize];
                let q2 = unsafe {
                    CryptMsgGetParam(
                        hmsg,
                        CMSG_SIGNER_INFO_PARAM,
                        0,
                        Some(buf.as_mut_ptr() as *mut c_void),
                        &mut signer_size,
                    )
                };
                if q2.is_ok() && buf.len() >= std::mem::size_of::<CMSG_SIGNER_INFO>() {
                    let info = unsafe { &*(buf.as_ptr() as *const CMSG_SIGNER_INFO) };
                    let cert_info = CERT_INFO {
                        Issuer: info.Issuer,
                        SerialNumber: info.SerialNumber,
                        ..Default::default()
                    };
                    let cert = unsafe {
                        CertFindCertificateInStore(
                            hstore,
                            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                            0,
                            CERT_FIND_SUBJECT_CERT,
                            Some(&cert_info as *const _ as *const c_void),
                            None,
                        )
                    };
                    if !cert.is_null() {
                        signer_name = read_cert_simple_name(cert);
                        unsafe {
                            let _ = CertFreeCertificateContext(Some(cert));
                        }
                    }
                }
            }
        }

        if signer_name.is_none() && !hstore.is_invalid() {
            let cert = unsafe { CertEnumCertificatesInStore(hstore, None) };
            if !cert.is_null() {
                signer_name = read_cert_simple_name(cert);
                unsafe {
                    let _ = CertFreeCertificateContext(Some(cert));
                }
            }
        }

        if !hstore.is_invalid() {
            unsafe {
                let _ = CertCloseStore(Some(hstore), 0);
            }
        }
        if !hmsg.is_null() {
            unsafe {
                let _ = CryptMsgClose(Some(hmsg as *const c_void));
            }
        }

        signer_name
    }

    fn read_cert_simple_name(cert: *const CERT_CONTEXT) -> Option<String> {
        let mut buf = [0u16; 256];
        let count = unsafe {
            CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf))
        };
        if count > 1 {
            Some(utf16_z_to_string(&buf[..(count as usize - 1)]))
        } else {
            None
        }
    }

    #[derive(Clone)]
    struct CachedDllMeta {
        signed: Option<bool>,
        signer: Option<String>,
        sha256: Option<String>,
    }

    fn inspect_dll_cached(path: &str, cache: &mut HashMap<String, CachedDllMeta>) -> CachedDllMeta {
        let key = path.to_ascii_lowercase();
        if let Some(cached) = cache.get(&key) {
            return cached.clone();
        }

        let meta = if is_system_dll_path(&key) {
            CachedDllMeta {
                signed: Some(true),
                signer: Some("Microsoft Windows (System)".to_string()),
                sha256: None,
            }
        } else {
            let (signed, signer) = if Path::new(path).is_file() {
                verify_authenticode_file(path)
            } else {
                (false, None)
            };
            let sha256 = fs::metadata(path)
                .ok()
                .filter(|m| m.len() <= 32 * 1024 * 1024)
                .and_then(|_| fs::read(path).ok())
                .map(|bytes| {
                    let mut h = Sha256::new();
                    h.update(&bytes);
                    hex::encode(h.finalize())
                });
            CachedDllMeta {
                signed: Some(signed),
                signer,
                sha256,
            }
        };

        cache.insert(key, meta.clone());
        meta
    }

    fn scan_process_memory(
        handle: HANDLE,
        pid: u32,
        proc_name: &str,
        needles: &[MemoryNeedle<'_>],
        findings: &mut Vec<ScannerFinding>,
    ) -> Vec<ScannerMemoryHit> {
        if needles.is_empty() {
            return Vec::new();
        }

        const MAX_TOTAL_READ: usize = 128 * 1024 * 1024;
        const MAX_REGION_SIZE: usize = 16 * 1024 * 1024;
        const CHUNK_SIZE: usize = 512 * 1024;
        const OVERLAP: usize = 128;

        let mut hits = Vec::new();
        let mut seen_hits: HashSet<String> = HashSet::new();
        let mut addr = 0usize;
        let mut total_read = 0usize;
        let mut mbi = MEMORY_BASIC_INFORMATION::default();

        while total_read < MAX_TOTAL_READ && hits.len() < 40 {
            let ret = unsafe {
                VirtualQueryEx(
                    handle,
                    Some(addr as *const c_void),
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if ret == 0 || mbi.RegionSize == 0 {
                break;
            }

            let base = mbi.BaseAddress as usize;
            let region_size = mbi.RegionSize;
            let next_addr = match base.checked_add(region_size) {
                Some(n) if n > addr => n,
                _ => break,
            };
            addr = next_addr;

            if mbi.State != MEM_COMMIT {
                continue;
            }
            if mbi.Type != MEM_PRIVATE && mbi.Type != MEM_IMAGE {
                continue;
            }
            if region_size < 16 || region_size > MAX_REGION_SIZE {
                continue;
            }
            if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)).0 != 0 {
                continue;
            }
            let readable = (mbi.Protect
                & (PAGE_READONLY
                    | PAGE_READWRITE
                    | PAGE_WRITECOPY
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_EXECUTE_WRITECOPY))
                .0
                != 0;
            if !readable {
                continue;
            }

            let region_type = if mbi.Type == MEM_IMAGE {
                "MEM_IMAGE"
            } else {
                "MEM_PRIVATE"
            };

            let mut offset = 0usize;
            while offset < region_size && total_read < MAX_TOTAL_READ && hits.len() < 40 {
                let to_read = (region_size - offset).min(CHUNK_SIZE);
                let mut buf = vec![0u8; to_read];
                let mut bytes_read = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(
                        handle,
                        (base + offset) as *const c_void,
                        buf.as_mut_ptr() as *mut c_void,
                        to_read,
                        Some(&mut bytes_read),
                    )
                };
                if ok.is_err() || bytes_read < 5 {
                    break;
                }
                buf.truncate(bytes_read);
                total_read = total_read.saturating_add(bytes_read);

                for needle in needles {
                    let dedup_key = format!("{}:{}", needle.rule.id, needle.pattern_text);
                    if seen_hits.contains(&dedup_key) {
                        continue;
                    }
                    let match_pos = find_ascii_ci(&buf, &needle.ascii_lower)
                        .or_else(|| find_utf16le_ci(&buf, &needle.utf16_lower));
                    if let Some(pos) = match_pos {
                        seen_hits.insert(dedup_key);
                        let hit_addr = format!("0x{:X}", base + offset + pos);
                        hits.push(ScannerMemoryHit {
                            id: Some(format!("mem-{}-{}", pid, hits.len() + 1)),
                            rule_name: Some(needle.rule.name.clone()),
                            pattern: Some(needle.pattern_text.clone()),
                            matched_text: Some(needle.pattern_text.clone()),
                            matched_value: Some(needle.pattern_text.clone()),
                            address: Some(hit_addr.clone()),
                            region_type: Some(region_type.to_string()),
                            severity: Some(needle.rule.severity),
                            details: Some(format!(
                                "Найдено в области памяти {region_type} по адресу {hit_addr}."
                            )),
                        });

                        findings.push(ScannerFinding {
                            id: format!("mem-{}-{}-{}", pid, needle.rule.id, findings.len() + 1),
                            category: "memory".to_string(),
                            severity: needle.rule.severity,
                            title: format!(
                                "Совпадение в памяти {proc_name} (PID {pid}): {}",
                                needle.rule.name
                            ),
                            description: Some(needle.rule.description.clone()),
                            rule_name: Some(needle.rule.name.clone()),
                            rule_id: Some(needle.rule.id.clone()),
                            signature_name: Some(needle.rule.name.clone()),
                            matched_value: Some(needle.pattern_text.clone()),
                            matched_pattern: Some(needle.pattern_text.clone()),
                            source: Some("memory".to_string()),
                            pid: Some(pid),
                            process_name: Some(proc_name.to_string()),
                            timestamp: Some(chrono::Utc::now().to_rfc3339()),
                            ..Default::default()
                        });
                    }
                }

                if offset + bytes_read >= region_size {
                    break;
                }
                offset += bytes_read.saturating_sub(OVERLAP).max(1);
            }
        }

        hits
    }

    struct RawModuleInfo {
        name: String,
        name_lower: String,
        path: String,
        base_addr: usize,
        size: u32,
    }

    fn snapshot_process_modules(pid: u32) -> Vec<RawModuleInfo> {
        let mut modules = Vec::new();
        let Ok(mod_snap) =
            (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) })
        else {
            return modules;
        };
        let _mod_guard = HandleGuard(mod_snap);
        let mut me = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Module32FirstW(mod_snap, &mut me) }.is_ok() {
            loop {
                let name = utf16_z_to_string(&me.szModule);
                let path = utf16_z_to_string(&me.szExePath);
                if !name.is_empty() {
                    modules.push(RawModuleInfo {
                        name_lower: name.to_ascii_lowercase(),
                        name,
                        path,
                        base_addr: me.modBaseAddr as usize,
                        size: me.modBaseSize,
                    });
                }
                if modules.len() >= 1024 {
                    break;
                }
                if unsafe { Module32NextW(mod_snap, &mut me) }.is_err() {
                    break;
                }
            }
        }
        modules
    }

    pub(super) fn collect_unloaded_dlls(
        handle: HANDLE,
        pid: u32,
        proc_name: &str,
        rules: &RuleEngine,
        stats: &mut ScannerStats,
        seen_proc_findings: &mut HashSet<String>,
        findings: &mut Vec<ScannerFinding>,
    ) -> Vec<ScannerDllEntry> {
        if !cfg!(target_pointer_width = "64") {
            return Vec::new();
        }

        let mut is_wow64 = windows::Win32::Foundation::FALSE;
        if unsafe { IsWow64Process(handle, &mut is_wow64) }.is_err() || is_wow64.as_bool() {
            return Vec::new();
        }

        type FnRtlGetUnloadEventTraceEx =
            unsafe extern "system" fn(*mut *mut u32, *mut *mut u32, *mut *mut c_void);

        let Ok(ntdll) = (unsafe { GetModuleHandleW(w!("ntdll.dll")) }) else {
            return Vec::new();
        };
        let Some(proc_addr) = (unsafe { GetProcAddress(ntdll, s!("RtlGetUnloadEventTraceEx")) })
        else {
            return Vec::new();
        };
        let rtl_unload_trace: FnRtlGetUnloadEventTraceEx =
            unsafe { std::mem::transmute(proc_addr) };

        let mut elem_size_ptr: *mut u32 = std::ptr::null_mut();
        let mut elem_count_ptr: *mut u32 = std::ptr::null_mut();
        let mut event_trace_ptr: *mut c_void = std::ptr::null_mut();

        unsafe {
            rtl_unload_trace(
                &mut elem_size_ptr,
                &mut elem_count_ptr,
                &mut event_trace_ptr,
            );
        }

        if elem_size_ptr.is_null() || elem_count_ptr.is_null() || event_trace_ptr.is_null() {
            return Vec::new();
        }

        let elem_size = unsafe { *elem_size_ptr } as usize;
        let elem_count = unsafe { *elem_count_ptr } as usize;
        if !(0x5C..=512).contains(&elem_size) || !(1..=256).contains(&elem_count) {
            return Vec::new();
        }

        let Some(remote_ptr) = read_remote_u64(handle, event_trace_ptr as usize) else {
            return Vec::new();
        };
        if remote_ptr == 0 {
            return Vec::new();
        }

        let total_bytes = elem_size.saturating_mul(elem_count);
        let Some(raw_buf) = read_remote_bytes(handle, remote_ptr as usize, total_bytes) else {
            return Vec::new();
        };

        let parsed = parse_unload_trace_buffer(&raw_buf, elem_size, elem_count);
        let mut out = Vec::with_capacity(parsed.len());

        for entry in parsed {
            stats.dlls_checked += 1;
            let dll_rules = rules.matching_rules("dll", &entry.name);
            let mut suspicious = false;
            let mut reason: Option<String> = None;

            if let Some((rule, pat)) = dll_rules.first() {
                suspicious = true;
                reason = Some(format!("Выгруженная DLL совпала с правилом: {}", rule.name));
                let fkey = format!(
                    "unloaded-dll-{pid}-{}-{}",
                    rule.id,
                    entry.name.to_ascii_lowercase()
                );
                if seen_proc_findings.insert(fkey.clone()) {
                    stats.triggers_found += 1;
                    findings.push(ScannerFinding {
                        id: fkey,
                        category: "dll".to_string(),
                        severity: rule.severity,
                        title: format!(
                            "Подозрительная выгруженная DLL в {proc_name}: {}",
                            entry.name
                        ),
                        description: Some(format!(
                            "{} (выгружена из процесса, база 0x{:X}, seq {})",
                            rule.description, entry.base_addr, entry.sequence
                        )),
                        rule_name: Some(rule.name.clone()),
                        rule_id: Some(rule.id.clone()),
                        signature_name: Some(rule.name.clone()),
                        matched_value: Some(pat.clone()),
                        matched_pattern: Some(pat.clone()),
                        pid: Some(pid),
                        process_name: Some(proc_name.to_string()),
                        source: Some("unloaded_dll".to_string()),
                        ..Default::default()
                    });
                }
            }

            out.push(ScannerDllEntry {
                name: entry.name,
                path: String::new(),
                base_addr: Some(format!("0x{:X}", entry.base_addr)),
                size: Some(entry.size_of_image),
                signed: None,
                signer: None,
                sha256: None,
                suspicious,
                reason,
            });
        }

        out.sort_by_key(|d| if d.suspicious { 0u8 } else { 1u8 });
        out
    }

    pub fn scan_processes_win<F>(
        rules: &RuleEngine,
        stats: &mut ScannerStats,
        mut on_item: F,
    ) -> ProcessScanOutcome
    where
        F: FnMut(&str, &ScannerStats),
    {
        let mut outcome = ProcessScanOutcome::default();
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return outcome;
        };
        let _snap_guard = HandleGuard(snap);

        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if unsafe { Process32FirstW(snap, &mut pe) }.is_err() {
            return outcome;
        }

        let self_pid = std::process::id();
        let memory_needles = build_memory_needles(rules);
        let mut dll_cache: HashMap<String, CachedDllMeta> = HashMap::new();
        let mut seen_proc_findings: HashSet<String> = HashSet::new();

        loop {
            let pid = pe.th32ProcessID;
            let ppid = pe.th32ParentProcessID;
            let proc_name = utf16_z_to_string(&pe.szExeFile);
            let proc_lower = proc_name.to_ascii_lowercase();
            stats.processes_checked += 1;

            if pid > 4 && pid != self_pid {
                let name_match = MINECRAFT_PROCESS_NAMES.contains(&proc_lower.as_str());

                let handle_opt = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                        false,
                        pid,
                    )
                }
                .or_else(|_| unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
                .ok();

                if let Some(handle) = handle_opt {
                    let _hguard = HandleGuard(handle);

                    let mut exe_path = String::new();
                    let mut path_buf = [0u16; 1024];
                    let mut path_len = path_buf.len() as u32;
                    if unsafe {
                        QueryFullProcessImageNameW(
                            handle,
                            PROCESS_NAME_WIN32,
                            PWSTR(path_buf.as_mut_ptr()),
                            &mut path_len,
                        )
                    }
                    .is_ok()
                    {
                        exe_path = String::from_utf16_lossy(&path_buf[..path_len as usize]);
                    }

                    let is_sys_dir = !exe_path.is_empty() && is_ignored_system_exe_path(&exe_path);

                    if !is_sys_dir || name_match {
                        let command_line = query_process_command_line(handle).unwrap_or_default();
                        let raw_modules = snapshot_process_modules(pid);
                        let module_names_lower: Vec<String> =
                            raw_modules.iter().map(|m| m.name_lower.clone()).collect();
                        let has_jvm_module = module_names_lower.iter().any(|m| {
                            matches!(
                                m.as_str(),
                                "jvm.dll" | "java.dll" | "lwjgl.dll" | "lwjgl_opengl.dll"
                            )
                        });
                        let (is_mc, is_jvm_mem) = is_minecraft_or_jvm_target(
                            &proc_lower,
                            &exe_path,
                            &command_line,
                            &module_names_lower,
                        );
                        let (standalone_hits, fallback_cheat_exe) = if !is_mc {
                            match_standalone_cheat_process(
                                rules,
                                &proc_name,
                                (!exe_path.is_empty()).then_some(exe_path.as_str()),
                            )
                        } else {
                            (Vec::new(), false)
                        };

                        if is_mc || !standalone_hits.is_empty() || fallback_cheat_exe {
                            on_item(&format!("{proc_name} (PID {pid})"), stats);

                            let mut started_at = None;
                            let (mut creation, mut exit_t, mut kernel_t, mut user_t) = (
                                FILETIME::default(),
                                FILETIME::default(),
                                FILETIME::default(),
                                FILETIME::default(),
                            );
                            if unsafe {
                                GetProcessTimes(
                                    handle,
                                    &mut creation,
                                    &mut exit_t,
                                    &mut kernel_t,
                                    &mut user_t,
                                )
                            }
                            .is_ok()
                            {
                                started_at = filetime_to_iso(creation);
                            }

                            if !is_mc {
                                for (rule, pat) in &standalone_hits {
                                    let key = format!("proc-{pid}-{}", rule.id);
                                    if seen_proc_findings.insert(key.clone()) {
                                        stats.triggers_found += 1;
                                        outcome.findings.push(ScannerFinding {
                                            id: key,
                                            category: rule.category.clone(),
                                            severity: rule.severity,
                                            title: format!(
                                                "Запущен подозрительный процесс {proc_name} (PID {pid})"
                                            ),
                                            description: Some(rule.description.clone()),
                                            rule_name: Some(rule.name.clone()),
                                            rule_id: Some(rule.id.clone()),
                                            signature_name: Some(rule.name.clone()),
                                            matched_value: Some(pat.clone()),
                                            file_path: (!exe_path.is_empty())
                                                .then(|| exe_path.clone()),
                                            path: (!exe_path.is_empty())
                                                .then(|| exe_path.clone()),
                                            pid: Some(pid),
                                            process_name: Some(proc_name.clone()),
                                            timestamp: started_at.clone(),
                                            source: Some("process".to_string()),
                                            ..Default::default()
                                        });
                                        outcome.timeline.push(ScannerTimelineEvent {
                                            id: Some(format!("tl-proc-{pid}")),
                                            timestamp: started_at
                                                .clone()
                                                .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
                                            source: "process".to_string(),
                                            severity: Some(rule.severity),
                                            title: format!("Запуск процесса {proc_name}"),
                                            description: Some(rule.name.clone()),
                                            file_path: (!exe_path.is_empty())
                                                .then(|| exe_path.clone()),
                                            action: Some("process_running".to_string()),
                                            ..Default::default()
                                        });
                                    }
                                }
                                if standalone_hits.is_empty() && fallback_cheat_exe {
                                    let key = format!("proc-{pid}-standalone-cheat-exe");
                                    if seen_proc_findings.insert(key.clone()) {
                                        stats.triggers_found += 1;
                                        outcome.findings.push(ScannerFinding {
                                            id: key,
                                            category: "cheat_client".to_string(),
                                            severity: Severity::Critical,
                                            title: format!(
                                                "Запущен подозрительный процесс {proc_name} (PID {pid})"
                                            ),
                                            description: Some(
                                                "Обнаружен исполняемый файл известного чит-клиента."
                                                    .to_string(),
                                            ),
                                            rule_name: Some("Known Cheat Executable".to_string()),
                                            rule_id: Some("standalone-cheat-exe".to_string()),
                                            signature_name: Some(proc_name.clone()),
                                            matched_value: Some(proc_lower.clone()),
                                            file_path: (!exe_path.is_empty())
                                                .then(|| exe_path.clone()),
                                            path: (!exe_path.is_empty())
                                                .then(|| exe_path.clone()),
                                            pid: Some(pid),
                                            process_name: Some(proc_name.clone()),
                                            timestamp: started_at.clone(),
                                            source: Some("process".to_string()),
                                            ..Default::default()
                                        });
                                        outcome.timeline.push(ScannerTimelineEvent {
                                            id: Some(format!("tl-proc-{pid}")),
                                            timestamp: started_at
                                                .clone()
                                                .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
                                            source: "process".to_string(),
                                            severity: Some(Severity::Critical),
                                            title: format!("Запуск процесса {proc_name}"),
                                            description: Some(
                                                "Исполняемый файл чит-клиента".to_string(),
                                            ),
                                            file_path: (!exe_path.is_empty())
                                                .then(|| exe_path.clone()),
                                            action: Some("process_running".to_string()),
                                            ..Default::default()
                                        });
                                    }
                                }
                            } else {
                                let jvm_args = split_command_line(&command_line);
                                let java_agents = extract_java_agents(&jvm_args);
                                let launcher = infer_launcher(
                                    &exe_path,
                                    &command_line,
                                    &proc_lower,
                                    &proc_name,
                                    has_jvm_module,
                                );

                                for agent in &java_agents {
                                    stats.triggers_found += 1;
                                    outcome.findings.push(ScannerFinding {
                                        id: format!("jvm-agent-{pid}-{}", outcome.findings.len() + 1),
                                        category: "jvm_agent".to_string(),
                                        severity: Severity::Critical,
                                        title: format!(
                                            "Обнаружен сторонний JVM-агент в {proc_name} (PID {pid})"
                                        ),
                                        description: Some(
                                            "Параметр -javaagent / -Xbootclasspath позволяет загружать сторонний код до запуска модов."
                                                .to_string(),
                                        ),
                                        rule_name: Some("Сторонний JVM-агент".to_string()),
                                        matched_value: Some(agent.clone()),
                                        file_path: (!exe_path.is_empty())
                                            .then(|| exe_path.clone()),
                                        pid: Some(pid),
                                        process_name: Some(proc_name.clone()),
                                        timestamp: started_at.clone(),
                                        source: Some("process".to_string()),
                                        ..Default::default()
                                    });
                                }

                                // Match process name, command line & path-specific exe rules against process rules
                                let check_proc_name = !is_known_launcher_exe(&proc_lower)
                                    && !is_jvm_process(&proc_lower);
                                let check_exe_path =
                                    !exe_path.is_empty() && !is_ignored_system_exe_path(&exe_path);
                                for (idx, (cand, enabled)) in [
                                    (proc_name.as_str(), check_proc_name),
                                    (command_line.as_str(), !command_line.is_empty()),
                                    (exe_path.as_str(), check_exe_path),
                                ]
                                .into_iter()
                                .enumerate()
                                {
                                    if !enabled || cand.is_empty() {
                                        continue;
                                    }
                                    for (rule, pat) in rules.matching_rules("process", cand) {
                                        if idx == 2
                                            && !is_path_specific_or_anchored_process_rule(
                                                rule, &pat,
                                            )
                                        {
                                            continue;
                                        }
                                        if rule.id == "jvm-agent-flag" && !java_agents.is_empty() {
                                            continue;
                                        }
                                        let key = format!("proc-{pid}-{}", rule.id);
                                        if seen_proc_findings.insert(key.clone()) {
                                            stats.triggers_found += 1;
                                            outcome.findings.push(ScannerFinding {
                                                id: key,
                                                category: rule.category.clone(),
                                                severity: rule.severity,
                                                title: format!(
                                                    "{}: {proc_name} (PID {pid})",
                                                    rule.name
                                                ),
                                                description: Some(rule.description.clone()),
                                                rule_name: Some(rule.name.clone()),
                                                rule_id: Some(rule.id.clone()),
                                                matched_value: Some(pat),
                                                file_path: (!exe_path.is_empty())
                                                    .then(|| exe_path.clone()),
                                                pid: Some(pid),
                                                process_name: Some(proc_name.clone()),
                                                timestamp: started_at.clone(),
                                                source: Some("process".to_string()),
                                                ..Default::default()
                                            });
                                        }
                                    }
                                }

                                // Verify loaded DLLs from snapshot
                                let mut loaded_dlls = Vec::with_capacity(raw_modules.len());
                                for m in raw_modules {
                                    stats.dlls_checked += 1;
                                    let cached = inspect_dll_cached(&m.path, &mut dll_cache);
                                    let dll_lower = m.path.to_ascii_lowercase();
                                    let mut dll_rules = rules.matching_rules("dll", &m.name);
                                    if dll_rules.is_empty() {
                                        dll_rules = rules.matching_rules("dll", &m.path);
                                    }

                                    let mut suspicious = false;
                                    let mut reason: Option<String> = None;

                                    if let Some((rule, pat)) = dll_rules.first() {
                                        suspicious = true;
                                        reason =
                                            Some(format!("Совпадение с правилом: {}", rule.name));
                                        let fkey = format!("dll-{pid}-{}-{}", rule.id, m.name);
                                        if seen_proc_findings.insert(fkey.clone()) {
                                            stats.triggers_found += 1;
                                            outcome.findings.push(ScannerFinding {
                                                id: fkey,
                                                category: "dll".to_string(),
                                                severity: rule.severity,
                                                title: format!(
                                                    "Подозрительная DLL в {proc_name}: {}",
                                                    m.name
                                                ),
                                                description: Some(rule.description.clone()),
                                                rule_name: Some(rule.name.clone()),
                                                rule_id: Some(rule.id.clone()),
                                                matched_value: Some(pat.clone()),
                                                file_path: Some(m.path.clone()),
                                                path: Some(m.path.clone()),
                                                sha256: cached.sha256.clone(),
                                                pid: Some(pid),
                                                process_name: Some(proc_name.clone()),
                                                source: Some("dll".to_string()),
                                                ..Default::default()
                                            });
                                        }
                                    } else if cached.signed == Some(false)
                                        && is_suspicious_dll_location(&dll_lower)
                                    {
                                        suspicious = true;
                                        reason = Some(
                                            "Неподписанная DLL вне стандартных каталогов Windows/Minecraft"
                                                .to_string(),
                                        );
                                        let fkey = format!("dll-unsigned-{pid}-{}", dll_lower);
                                        if seen_proc_findings.insert(fkey.clone()) {
                                            stats.triggers_found += 1;
                                            outcome.findings.push(ScannerFinding {
                                                id: fkey,
                                                category: "dll".to_string(),
                                                severity: Severity::Medium,
                                                title: format!(
                                                    "Неподписанная DLL из нестандартного пути: {}",
                                                    m.name
                                                ),
                                                description: reason.clone(),
                                                file_path: Some(m.path.clone()),
                                                path: Some(m.path.clone()),
                                                sha256: cached.sha256.clone(),
                                                pid: Some(pid),
                                                process_name: Some(proc_name.clone()),
                                                source: Some("dll".to_string()),
                                                ..Default::default()
                                            });
                                        }
                                    }

                                    loaded_dlls.push(ScannerDllEntry {
                                        name: m.name,
                                        path: m.path,
                                        base_addr: Some(format!("0x{:X}", m.base_addr)),
                                        size: Some(m.size as u64),
                                        signed: cached.signed,
                                        signer: cached.signer,
                                        sha256: cached.sha256,
                                        suspicious,
                                        reason,
                                    });
                                }

                                // Prioritize suspicious / unsigned / non-system DLLs first, cap list at 300
                                loaded_dlls.sort_by_key(|d| {
                                    if d.suspicious {
                                        0
                                    } else if d.signed == Some(false) {
                                        1
                                    } else if !is_system_dll_path(&d.path.to_ascii_lowercase()) {
                                        2
                                    } else {
                                        3
                                    }
                                });
                                loaded_dlls.truncate(300);

                                let unloaded_dlls = collect_unloaded_dlls(
                                    handle,
                                    pid,
                                    &proc_name,
                                    rules,
                                    stats,
                                    &mut seen_proc_findings,
                                    &mut outcome.findings,
                                );

                                // Scan memory of active JVM processes
                                let memory_hits = if is_jvm_mem {
                                    let mut mem_findings = Vec::new();
                                    let hits = scan_process_memory(
                                        handle,
                                        pid,
                                        &proc_name,
                                        &memory_needles,
                                        &mut mem_findings,
                                    );
                                    stats.triggers_found += mem_findings.len() as u64;
                                    outcome.findings.extend(mem_findings);
                                    hits
                                } else {
                                    Vec::new()
                                };

                                if let Some(ref ts) = started_at {
                                    outcome.timeline.push(ScannerTimelineEvent {
                                        id: Some(format!("tl-jvm-{pid}")),
                                        timestamp: ts.clone(),
                                        source: "process".to_string(),
                                        severity: Some(
                                            if !memory_hits.is_empty()
                                                || !java_agents.is_empty()
                                                || unloaded_dlls.iter().any(|d| d.suspicious)
                                            {
                                                Severity::Critical
                                            } else {
                                                Severity::Info
                                            },
                                        ),
                                        title: format!("Активный процесс {proc_name} (PID {pid})"),
                                        description: launcher
                                            .as_deref()
                                            .map(|l| format!("Лаунчер: {l}")),
                                        file_path: (!exe_path.is_empty()).then(|| exe_path.clone()),
                                        action: Some("process_active".to_string()),
                                        ..Default::default()
                                    });
                                }

                                outcome.processes.push(ScannerProcessEntry {
                                    network: None,
                                    pid,
                                    ppid: Some(ppid),
                                    name: proc_name,
                                    exe_path: (!exe_path.is_empty()).then(|| exe_path.clone()),
                                    path: (!exe_path.is_empty()).then_some(exe_path),
                                    launcher,
                                    command_line: (!command_line.is_empty())
                                        .then_some(command_line),
                                    jvm_args,
                                    java_agents,
                                    started_at,
                                    loaded_dlls,
                                    unloaded_dlls,
                                    memory_hits,
                                });
                            }
                        }
                    }
                } else {
                    let (standalone_hits, fallback_cheat_exe) =
                        match_standalone_cheat_process(rules, &proc_name, None);
                    if !standalone_hits.is_empty() || fallback_cheat_exe {
                        on_item(&format!("{proc_name} (PID {pid})"), stats);
                        for (rule, pat) in &standalone_hits {
                            let key = format!("proc-{pid}-{}", rule.id);
                            if seen_proc_findings.insert(key.clone()) {
                                stats.triggers_found += 1;
                                outcome.findings.push(ScannerFinding {
                                    id: key,
                                    category: rule.category.clone(),
                                    severity: rule.severity,
                                    title: format!(
                                        "Запущен подозрительный процесс {proc_name} (PID {pid})"
                                    ),
                                    description: Some(rule.description.clone()),
                                    rule_name: Some(rule.name.clone()),
                                    rule_id: Some(rule.id.clone()),
                                    signature_name: Some(rule.name.clone()),
                                    matched_value: Some(pat.clone()),
                                    pid: Some(pid),
                                    process_name: Some(proc_name.clone()),
                                    source: Some("process".to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                        if standalone_hits.is_empty() && fallback_cheat_exe {
                            let key = format!("proc-{pid}-standalone-cheat-exe");
                            if seen_proc_findings.insert(key.clone()) {
                                stats.triggers_found += 1;
                                outcome.findings.push(ScannerFinding {
                                    id: key,
                                    category: "cheat_client".to_string(),
                                    severity: Severity::Critical,
                                    title: format!(
                                        "Запущен подозрительный процесс {proc_name} (PID {pid})"
                                    ),
                                    description: Some(
                                        "Обнаружен исполняемый файл известного чит-клиента."
                                            .to_string(),
                                    ),
                                    rule_name: Some("Known Cheat Executable".to_string()),
                                    rule_id: Some("standalone-cheat-exe".to_string()),
                                    signature_name: Some(proc_name.clone()),
                                    matched_value: Some(proc_lower.clone()),
                                    pid: Some(pid),
                                    process_name: Some(proc_name.clone()),
                                    source: Some("process".to_string()),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }

            if unsafe { Process32NextW(snap, &mut pe) }.is_err() {
                break;
            }
        }

        outcome
    }
}

/// GUI opt-in for this scan only. Never inspect sockets in headless mode.
pub(super) fn attach_network_summary(processes: &mut [ScannerProcessEntry], include_network: bool) {
    #[cfg(windows)]
    if include_network {
        super::network_local::attach_summary(processes);
    }
    #[cfg(not(windows))]
    let _ = (processes, include_network);
}

pub fn scan_processes<F>(
    rules: &RuleEngine,
    stats: &mut ScannerStats,
    on_item: F,
) -> ProcessScanOutcome
where
    F: FnMut(&str, &ScannerStats),
{
    #[cfg(windows)]
    {
        win::scan_processes_win(rules, stats, on_item)
    }
    #[cfg(not(windows))]
    {
        let _ = (rules, stats, on_item);
        ProcessScanOutcome::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_custom_jvm_and_avoids_chrome_false_positive() {
        // Custom JVM detected via jvm.dll module
        assert_eq!(
            is_minecraft_or_jvm_target(
                "pulsejvm.exe",
                r"C:\Games\Pulse\PulseJvm.exe",
                "",
                &["ntdll.dll".to_string(), "jvm.dll".to_string()],
            ),
            (true, true)
        );

        // Custom JVM detected via -Djava.library.path
        assert_eq!(
            is_minecraft_or_jvm_target(
                "pulsejvm.exe",
                r"C:\Games\Pulse\PulseJvm.exe",
                r"-Xmx4G -Djava.library.path=C:\Users\Player\natives",
                &[],
            ),
            (true, true)
        );

        // Launcher inference for custom JVM
        assert_eq!(
            infer_launcher(
                r"C:\Games\Pulse\PulseJvm.exe",
                r"-Xmx4G -Djava.library.path=C:\natives",
                "pulsejvm.exe",
                "PulseJvm.exe",
                true,
            ),
            Some("Custom JVM (PulseJvm.exe)".to_string())
        );

        // Unrelated browser / Node tools must NOT false-match
        assert_eq!(
            is_minecraft_or_jvm_target(
                "chrome.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "--type=renderer --enable-features=NetworkService",
                &["chrome.dll".to_string(), "ntdll.dll".to_string()],
            ),
            (false, false)
        );

        assert_eq!(
            is_minecraft_or_jvm_target(
                "node.exe",
                r"C:\Program Files\nodejs\node.exe",
                r"C:\Projects\fabric-website\server.js",
                &["node.dll".to_string()],
            ),
            (false, false)
        );
    }

    #[test]
    fn parses_rtl_unload_event_trace64_entries() {
        let elem_size = 0x60usize;
        let elem_count = 4usize;
        let mut buf = vec![0u8; elem_size * elem_count];

        let write_entry =
            |slot: usize, buf: &mut [u8], base: u64, size: u64, seq: u32, ts: u32, name: &str| {
                let off = slot * elem_size;
                buf[off..off + 8].copy_from_slice(&base.to_le_bytes());
                buf[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
                buf[off + 16..off + 20].copy_from_slice(&seq.to_le_bytes());
                buf[off + 20..off + 24].copy_from_slice(&ts.to_le_bytes());
                let mut u16s: Vec<u16> = name.encode_utf16().collect();
                u16s.truncate(31);
                for (i, code) in u16s.iter().enumerate() {
                    buf[off + 0x1C + i * 2..off + 0x1C + i * 2 + 2]
                        .copy_from_slice(&code.to_le_bytes());
                }
            };

        // Slot 0: older unload
        write_entry(
            0,
            &mut buf,
            0x7FFA_1000_0000,
            0x24000,
            5,
            0x6500_0001,
            "vec.dll",
        );
        // Slot 1: empty unused slot (base == 0)
        // Slot 2: newer unload
        write_entry(
            2,
            &mut buf,
            0x7FFA_2000_0000,
            0x18000,
            12,
            0x6500_0002,
            "inject.dll",
        );
        // Slot 3: duplicate of slot 0 with lower sequence (should deduplicate)
        write_entry(
            3,
            &mut buf,
            0x7FFA_1000_0000,
            0x24000,
            2,
            0x6500_0001,
            "VEC.DLL",
        );

        let parsed = parse_unload_trace_buffer(&buf, elem_size, elem_count);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "inject.dll");
        assert_eq!(parsed[0].sequence, 12);
        assert_eq!(parsed[0].base_addr, 0x7FFA_2000_0000);
        assert_eq!(parsed[0].size_of_image, 0x18000);
        assert_eq!(parsed[1].name, "vec.dll");
        assert_eq!(parsed[1].sequence, 5);
        assert_eq!(parsed[1].time_date_stamp, 0x6500_0001);
    }

    #[cfg(windows)]
    #[test]
    fn collects_real_unloaded_dll_via_rtl_unload_trace() {
        use windows::core::w;
        use windows::Win32::Foundation::FreeLibrary;
        use windows::Win32::System::LibraryLoader::LoadLibraryW;
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
        };

        if !cfg!(target_pointer_width = "64") {
            return;
        }

        if let Ok(hmod) = unsafe { LoadLibraryW(w!("cabinet.dll")) } {
            let _ = unsafe { FreeLibrary(hmod) };
        }

        let pid = std::process::id();
        let Ok(handle) = (unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                false,
                pid,
            )
        }) else {
            return;
        };
        let _guard = win::HandleGuard(handle);
        let rules = RuleEngine::from_embedded();
        let mut stats = ScannerStats::default();
        let mut seen = HashSet::new();
        let mut findings = Vec::new();
        let unloaded = win::collect_unloaded_dlls(
            handle,
            pid,
            "self-test.exe",
            &rules,
            &mut stats,
            &mut seen,
            &mut findings,
        );
        assert!(
            unloaded
                .iter()
                .any(|d| d.name.eq_ignore_ascii_case("cabinet.dll")),
            "expected cabinet.dll in unloaded trace, got: {unloaded:?}"
        );
    }

    #[test]
    fn ignores_system_and_windowsapps_paths_even_if_binary_matches_cheat_name() {
        assert!(is_ignored_system_exe_path(r"C:\Windows\System32\delta.exe"));
        assert!(is_ignored_system_exe_path(r"C:\Windows\SysWOW64\wild.exe"));
        assert!(is_ignored_system_exe_path(
            r"C:\Windows\WinSxS\amd64_test\celestial.exe"
        ));
        assert!(is_ignored_system_exe_path(
            r"C:\Program Files\WindowsApps\Microsoft.Test_1.0\venus.exe"
        ));
        assert!(!is_ignored_system_exe_path(r"C:\Games\Delta\Delta.exe"));

        let rules = RuleEngine {
            version: "test".to_string(),
            rules: vec![ScanRule {
                id: "cheat-delta-exe".to_string(),
                name: "Delta Client".to_string(),
                category: "cheat_client".to_string(),
                severity: Severity::Critical,
                target_type: "process".to_string(),
                target_types: vec!["process".to_string()],
                match_mode: "regex".to_string(),
                patterns: vec![r"(?:^|[\\/])delta\.exe$".to_string()],
                description: String::new(),
                enabled: true,
            }],
            allowed_sha256: HashMap::new(),
            conditional_mods: HashSet::new(),
            live_synced: false,
        };

        let (sys_hits, sys_fallback) = match_standalone_cheat_process(
            &rules,
            "delta.exe",
            Some(r"C:\Windows\System32\delta.exe"),
        );
        assert!(sys_hits.is_empty() && !sys_fallback);

        let (wa_hits, wa_fallback) = match_standalone_cheat_process(
            &rules,
            "venus.exe",
            Some(r"C:\Program Files\WindowsApps\App_1.0\venus.exe"),
        );
        assert!(wa_hits.is_empty() && !wa_fallback);

        let (real_hits, real_fallback) =
            match_standalone_cheat_process(&rules, "Delta.exe", Some(r"D:\Soft\Delta.exe"));
        assert_eq!(real_hits.len(), 1);
        assert!(!real_fallback);

        let (fallback_hits, fallback_flag) = match_standalone_cheat_process(
            &rules,
            "WildClient.exe",
            Some(r"C:\Temp\WildClient.exe"),
        );
        assert!(fallback_hits.is_empty() && fallback_flag);
    }

    #[test]
    fn never_flags_launchers_or_broad_user_path_prefixes() {
        let contains_rule = ScanRule {
            id: "broad-wild".to_string(),
            name: "Broad Wild".to_string(),
            category: "cheat_client".to_string(),
            severity: Severity::Critical,
            target_type: "process".to_string(),
            target_types: vec!["process".to_string()],
            match_mode: "contains".to_string(),
            patterns: vec!["wild".to_string()],
            description: String::new(),
            enabled: true,
        };
        let path_regex_rule = ScanRule {
            id: "path-nursultan".to_string(),
            name: "Nursultan Path".to_string(),
            category: "cheat_client".to_string(),
            severity: Severity::Critical,
            target_type: "process".to_string(),
            target_types: vec!["process".to_string()],
            match_mode: "regex".to_string(),
            patterns: vec![r"[\\/]nursultan[\\/]".to_string()],
            description: String::new(),
            enabled: true,
        };

        assert!(!is_path_specific_or_anchored_process_rule(
            &contains_rule,
            "wild"
        ));
        assert!(is_path_specific_or_anchored_process_rule(
            &path_regex_rule,
            r"[\\/]nursultan[\\/]"
        ));

        let rules = RuleEngine {
            version: "test".to_string(),
            rules: vec![contains_rule, path_regex_rule],
            allowed_sha256: HashMap::new(),
            conditional_mods: HashSet::new(),
            live_synced: false,
        };

        for launcher in [
            "PrismLauncher.exe",
            "ModrinthApp.exe",
            "MinecraftLauncher.exe",
            "javaw.exe",
        ] {
            let (hits, fb) = match_standalone_cheat_process(
                &rules,
                launcher,
                Some(&format!(r"C:\Users\wild\AppData\Local\{launcher}")),
            );
            assert!(
                hits.is_empty() && !fb,
                "launcher {launcher} under C:\\Users\\wild should never be flagged"
            );
        }

        // Broad contains rule must not flag normal non-launcher exe merely located under C:\Users\wild\
        let (user_dir_hits, user_dir_fb) = match_standalone_cheat_process(
            &rules,
            "obs64.exe",
            Some(r"C:\Users\wild\Tools\obs64.exe"),
        );
        assert!(user_dir_hits.is_empty() && !user_dir_fb);
    }
}
