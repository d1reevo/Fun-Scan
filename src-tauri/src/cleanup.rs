use url::Url;

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(windows)]
static SELF_DELETE_SCHEDULED: AtomicBool = AtomicBool::new(false);

pub fn validate_external_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Пустой URL.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL содержит недопустимые пробелы или управляющие символы.".to_string());
    }
    if trimmed.contains(['"', '\'', '&', '|', '<', '>', '`', '^']) {
        return Err("URL содержит небезопасные символы.".to_string());
    }

    let parsed = Url::parse(trimmed).map_err(|_| "Некорректный формат URL.".to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL не содержит доменное имя или адрес.".to_string())?;

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" => Ok(parsed),
        "http" => Err("Разрешены только https:// или локальные http://localhost / http://127.0.0.1 ссылки.".to_string()),
        _ => Err("Неподдерживаемая схема URL.".to_string()),
    }
}

#[cfg(windows)]
pub fn open_external_url(raw: &str) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let validated = validate_external_url(raw)?;
    let url_str = validated.as_str();
    let wide = |s: &str| -> Vec<u16> { OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect() };
    let verb_w = wide("open");
    let url_w = wide(url_str);

    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(url_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) <= 32 {
        return Err(format!(
            "Не удалось открыть ссылку в браузере (код Windows {}).",
            res.0 as isize
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn open_external_url(raw: &str) -> Result<(), String> {
    let _ = validate_external_url(raw)?;
    Ok(())
}

fn sanitize_cleanup_exe_path(exe_str: &str) -> Option<&str> {
    let normalized = if let Some(rest) = exe_str.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            rest
        } else {
            return None;
        }
    } else {
        exe_str
    };

    if normalized.is_empty()
        || normalized.trim().is_empty()
        || normalized.ends_with('\\')
        || normalized.ends_with('/')
    {
        return None;
    }

    if normalized.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '"' | '^' | '&' | '|' | '<' | '>' | '%' | '!' | '*' | '?'
            )
    }) {
        return None;
    }

    Some(normalized)
}

fn build_silent_cleanup_cmdline_with_wait(
    exe_str: &str,
    pid: u32,
    use_waitfor: bool,
) -> Option<String> {
    let safe_exe = sanitize_cleanup_exe_path(exe_str)?;

    if use_waitfor {
        // Windows waitfor.exe accepts ONLY [a-zA-Z0-9] in signal names (underscores fail immediately).
        let sig1 = format!("FunScanClean{pid}");
        let sig2 = format!("FunScanCleanRetry{pid}");
        Some(format!(
            "cmd.exe /D /Q /C \"waitfor /T 2 {sig1} >nul 2>nul & del /f /q \"{safe_exe}\" >nul 2>nul & if exist \"{safe_exe}\" (waitfor /T 3 {sig2} >nul 2>nul & del /f /q \"{safe_exe}\" >nul 2>nul)\""
        ))
    } else {
        Some(format!(
            "cmd.exe /D /Q /C \"timeout /T 2 /NOBREAK >nul 2>nul & del /f /q \"{safe_exe}\" >nul 2>nul & if exist \"{safe_exe}\" (timeout /T 3 /NOBREAK >nul 2>nul & del /f /q \"{safe_exe}\" >nul 2>nul)\""
        ))
    }
}

pub fn build_silent_cleanup_cmdline(exe_str: &str, pid: u32) -> Option<String> {
    build_silent_cleanup_cmdline_with_wait(exe_str, pid, true)
}

#[cfg(windows)]
fn resolve_system32_dir() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    root.join("System32")
}

#[cfg(windows)]
fn encode_wide_null(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn spawn_silent_cleanup_for_path(exe_str: &str, pid: u32) -> bool {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        CreateProcessW, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let sys32 = resolve_system32_dir();
    let cmd_path = sys32.join("cmd.exe");
    let Some(cmd_path_str) = cmd_path.to_str() else {
        return false;
    };
    let use_waitfor = sys32.join("waitfor.exe").is_file();

    let Some(cmdline) = build_silent_cleanup_cmdline_with_wait(exe_str, pid, use_waitfor) else {
        return false;
    };

    let app_w = encode_wide_null(cmd_path_str);
    let mut cmd_w = encode_wide_null(&cmdline);
    let cwd_w = sys32
        .is_dir()
        .then(|| sys32.to_str().map(encode_wide_null))
        .flatten();

    let mut si = STARTUPINFOW::default();
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE.0 as u16;

    let mut pi = PROCESS_INFORMATION::default();

    let created = unsafe {
        CreateProcessW(
            PCWSTR(app_w.as_ptr()),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            cwd_w
                .as_ref()
                .map(|w| PCWSTR(w.as_ptr()))
                .unwrap_or(PCWSTR::null()),
            &si,
            &mut pi,
        )
    };

    if created.is_err() {
        return false;
    }

    unsafe {
        if !pi.hThread.is_invalid() {
            let _ = CloseHandle(pi.hThread);
        }
        if !pi.hProcess.is_invalid() {
            let _ = CloseHandle(pi.hProcess);
        }
    }

    true
}

#[cfg(windows)]
pub fn schedule_self_delete_if_needed(
    from_trailer: bool,
    no_self_delete: bool,
    scan_uploaded: bool,
) -> bool {
    if !from_trailer || no_self_delete || !scan_uploaded {
        return false;
    }

    if SELF_DELETE_SCHEDULED.swap(true, Ordering::SeqCst) {
        return true;
    }

    let scheduled = (|| -> bool {
        let Ok(exe_path) = std::env::current_exe() else {
            return false;
        };
        let Some(exe_str) = exe_path.to_str() else {
            return false;
        };
        spawn_silent_cleanup_for_path(exe_str, std::process::id())
    })();

    if !scheduled {
        SELF_DELETE_SCHEDULED.store(false, Ordering::SeqCst);
    }

    scheduled
}

#[cfg(not(windows))]
pub fn schedule_self_delete_if_needed(
    _from_trailer: bool,
    _no_self_delete: bool,
    _scan_uploaded: bool,
) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_safe_external_urls() {
        assert!(validate_external_url("https://ft-gpt.su/scan/es3Sjsmx").is_ok());
        assert!(validate_external_url("http://localhost:3001/scan/es3Sjsmx").is_ok());
        assert!(validate_external_url("http://127.0.0.1:5173/scan/es3Sjsmx").is_ok());
    }

    #[test]
    fn rejects_unsafe_or_remote_http_urls() {
        assert!(validate_external_url("http://example.com/scan/1").is_err());
        assert!(validate_external_url("file:///C:/Windows/System32/calc.exe").is_err());
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("https://ft-gpt.su/scan/1&calc.exe").is_err());
    }

    #[test]
    fn builds_silent_cleanup_cmdline_without_ping() {
        let cmd = build_silent_cleanup_cmdline(r"C:\Users\Player\Downloads\funscan_abc.exe", 4242)
            .expect("valid exe path should produce cleanup cmdline");
        let lower = cmd.to_ascii_lowercase();

        assert!(!lower.contains("ping"), "cleanup command must not use ping: {cmd}");
        assert!(cmd.contains("cmd.exe /D /Q /C "), "expected /D /Q /C flags: {cmd}");
        assert!(cmd.contains("del /f /q"), "expected del /f /q: {cmd}");
        assert!(
            cmd.contains("waitfor /T 2 FunScanClean4242"),
            "expected alphanumeric waitfor signal 1: {cmd}"
        );
        assert!(
            cmd.contains("waitfor /T 3 FunScanCleanRetry4242"),
            "expected alphanumeric waitfor signal 2: {cmd}"
        );
    }

    #[test]
    fn allows_spaces_cyrillic_and_parentheses_in_cleanup_path() {
        let path = r"C:\Users\Тест User\Downloads\funscan_abc.exe";
        let cmd = build_silent_cleanup_cmdline(path, 1337)
            .expect("Cyrillic and space path should be accepted");
        assert!(!cmd.to_ascii_lowercase().contains("ping"));
        assert!(cmd.contains(&format!("\"{path}\"")));
        assert!(cmd.contains("waitfor"));
        assert!(cmd.contains("del /f /q"));

        let parens_path = r"C:\Users\Тест User\Downloads\Fun-Scan (1).exe";
        let cmd2 = build_silent_cleanup_cmdline(parens_path, 1338)
            .expect("parentheses path should be accepted");
        assert!(cmd2.contains(&format!("\"{parens_path}\"")));

        let verbatim = r"\\?\C:\Users\Тест User\Downloads\funscan_abc.exe";
        let cmd3 = build_silent_cleanup_cmdline(verbatim, 1339)
            .expect("verbatim drive prefix should be normalized");
        assert!(cmd3.contains(&format!("\"{path}\"")));
        assert!(!cmd3.contains(r"\\?\"));
    }

    #[test]
    fn rejects_unsafe_paths_in_cleanup_cmdline() {
        let bad_paths = [
            "",
            "   ",
            r#"C:\Users\User\fun"scan.exe"#,
            r"C:\Users\User\fun&calc.exe",
            r"C:\Users\User\fun|calc.exe",
            r"C:\Users\%TEMP%\funscan.exe",
            r"C:\Users\User\fun^scan.exe",
            r"C:\Users\User\fun<scan.exe",
            r"C:\Users\User\fun>scan.exe",
            r"C:\Users\User\fun!scan.exe",
            r"C:\Users\User\fun*.exe",
            r"C:\Users\User\fun?.exe",
            "C:\\Users\\User\\fun\nscan.exe",
            "C:\\Users\\User\\fun\rscan.exe",
            "C:\\Users\\User\\fun\0scan.exe",
            r"C:\Users\User\Downloads\",
        ];

        for bad in bad_paths {
            assert!(
                build_silent_cleanup_cmdline(bad, 777).is_none(),
                "path should have been rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn fallback_cleanup_cmdline_has_no_ping() {
        let cmd = build_silent_cleanup_cmdline_with_wait(
            r"C:\Users\Player\Downloads\funscan_abc.exe",
            999,
            false,
        )
        .expect("fallback cmdline should build");
        assert!(!cmd.to_ascii_lowercase().contains("ping"));
        assert!(cmd.contains("timeout /T 2 /NOBREAK"));
        assert!(cmd.contains("del /f /q"));
    }

    #[cfg(windows)]
    #[test]
    fn live_silent_cleanup_deletes_temp_file_without_visible_console() {
        use std::collections::HashSet;
        use std::time::{Duration, Instant};
        use windows::core::BOOL;
        use windows::Win32::Foundation::{HWND, LPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetClassNameW, GetWindowThreadProcessId, IsWindowVisible,
        };

        unsafe extern "system" fn collect_console_windows(hwnd: HWND, lparam: LPARAM) -> BOOL {
            if !IsWindowVisible(hwnd).as_bool() {
                return BOOL(1);
            }
            let mut class_buf = [0u16; 128];
            let len = GetClassNameW(hwnd, &mut class_buf);
            if len > 0 {
                let class_name = String::from_utf16_lossy(&class_buf[..len as usize]);
                if matches!(
                    class_name.as_str(),
                    "ConsoleWindowClass" | "CASCADIA_HOSTING_WINDOW_CLASS" | "PseudoConsoleWindow"
                ) {
                    let mut pid = 0u32;
                    let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
                    let list = &mut *(lparam.0 as *mut Vec<String>);
                    list.push(format!("{class_name}:{pid}:{:?}", hwnd.0));
                }
            }
            BOOL(1)
        }

        let list_visible_console_windows = || -> HashSet<String> {
            let mut found = Vec::<String>::new();
            unsafe {
                let _ = EnumWindows(
                    Some(collect_console_windows),
                    LPARAM(&mut found as *mut Vec<String> as isize),
                );
            }
            found.into_iter().collect()
        };

        let unique = std::process::id();
        let temp_dir = std::env::temp_dir().join(format!("FunScan Тест {unique} (1)"));
        std::fs::create_dir_all(&temp_dir).expect("create temp test dir");
        let temp_file = temp_dir.join("funscan_тест (1).exe");
        std::fs::write(&temp_file, b"funscan silent delete test").expect("write temp file");
        let temp_file_str = temp_file.to_str().expect("utf8 temp file path");

        let before = list_visible_console_windows();
        let started = Instant::now();
        assert!(
            spawn_silent_cleanup_for_path(temp_file_str, unique),
            "CreateProcessW silent cleanup should spawn"
        );

        let mut new_visible_consoles = Vec::<String>::new();
        let mut deleted = false;
        while started.elapsed() < Duration::from_secs(8) {
            for win in list_visible_console_windows() {
                if !before.contains(&win) && !new_visible_consoles.contains(&win) {
                    new_visible_consoles.push(win);
                }
            }
            if !temp_file.exists() {
                deleted = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        let _ = std::fs::remove_dir_all(&temp_dir);

        assert!(
            deleted,
            "temp file should have been deleted within 8s (elapsed {:?})",
            started.elapsed()
        );
        assert!(
            new_visible_consoles.is_empty(),
            "silent cleanup must not open any visible console window, saw: {new_visible_consoles:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn skips_self_delete_when_preconditions_not_met() {
        assert!(!schedule_self_delete_if_needed(false, false, true));
        assert!(!schedule_self_delete_if_needed(true, true, true));
        assert!(!schedule_self_delete_if_needed(true, false, false));
        assert!(!SELF_DELETE_SCHEDULED.load(Ordering::SeqCst));
    }
}
