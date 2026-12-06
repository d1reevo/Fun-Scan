use crate::models::LaunchConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationOutcome {
    NotNeeded,
    Relaunched,
    DeclinedOrFailed(String),
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows::Win32::UI::Shell::IsUserAnAdmin;
    unsafe { IsUserAnAdmin().as_bool() }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

pub fn should_attempt_elevation(cfg: &LaunchConfig) -> bool {
    cfg!(windows)
        && cfg.from_trailer
        && cfg.session_code.is_some()
        && cfg.one_time_token.is_some()
        && !cfg.no_elevate
        && !cfg.elevated_attempt
        && !is_elevated()
}

#[cfg(windows)]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(windows)]
fn build_relaunch_params(extra_args: &[String]) -> String {
    let mut parts: Vec<String> = extra_args
        .iter()
        .filter(|a| a.as_str() != "--elevated-attempt")
        .map(|a| quote_windows_arg(a))
        .collect();
    parts.push("--elevated-attempt".to_string());
    parts.join(" ")
}

#[cfg(windows)]
pub fn maybe_elevate_before_ui(cfg: &LaunchConfig) -> ElevationOutcome {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_CANCELLED, GetLastError, HANDLE, HINSTANCE, HWND};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    #[cfg_attr(target_arch = "x86", repr(C, packed(1)))]
    #[cfg_attr(not(target_arch = "x86"), repr(C))]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: HWND,
        lp_verb: PCWSTR,
        lp_file: PCWSTR,
        lp_parameters: PCWSTR,
        lp_directory: PCWSTR,
        n_show: i32,
        h_inst_app: HINSTANCE,
        lp_id_list: *mut c_void,
        lp_class: PCWSTR,
        hkey_class: *mut c_void,
        dw_hot_key: u32,
        h_monitor: HANDLE,
        h_process: HANDLE,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(pexecinfo: *mut ShellExecuteInfoW) -> i32;
    }

    if !should_attempt_elevation(cfg) {
        return ElevationOutcome::NotNeeded;
    }

    let Ok(exe_path) = std::env::current_exe() else {
        return ElevationOutcome::DeclinedOrFailed("elevation_exe_path_failed".to_string());
    };

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let params = build_relaunch_params(&raw_args);

    let to_wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };
    let verb_w = to_wide(OsStr::new("runas"));
    let file_w = to_wide(exe_path.as_os_str());
    let params_w = to_wide(OsStr::new(&params));
    let dir_w: Option<Vec<u16>> = exe_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| to_wide(p.as_os_str()));
    let lp_directory = dir_w
        .as_ref()
        .map(|v| PCWSTR(v.as_ptr()))
        .unwrap_or_else(PCWSTR::null);

    let mut sei = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: 0,
        hwnd: HWND::default(),
        lp_verb: PCWSTR(verb_w.as_ptr()),
        lp_file: PCWSTR(file_w.as_ptr()),
        lp_parameters: PCWSTR(params_w.as_ptr()),
        lp_directory,
        n_show: SW_SHOWNORMAL.0,
        h_inst_app: HINSTANCE::default(),
        lp_id_list: std::ptr::null_mut(),
        lp_class: PCWSTR::null(),
        hkey_class: std::ptr::null_mut(),
        dw_hot_key: 0,
        h_monitor: HANDLE::default(),
        h_process: HANDLE::default(),
    };

    crate::log_diagnostic("Requesting UAC elevation via ShellExecuteExW");
    let ok = unsafe { ShellExecuteExW(&mut sei) };
    drop(dir_w);
    if ok != 0 {
        crate::log_diagnostic("UAC relaunch spawned elevated process");
        ElevationOutcome::Relaunched
    } else {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            crate::log_diagnostic("UAC elevation declined by user");
            ElevationOutcome::DeclinedOrFailed("uac_declined".to_string())
        } else {
            crate::log_diagnostic(&format!("UAC elevation failed with code {}", code.0));
            ElevationOutcome::DeclinedOrFailed(format!("uac_failed_{}", code.0))
        }
    }
}

#[cfg(not(windows))]
pub fn maybe_elevate_before_ui(_cfg: &LaunchConfig) -> ElevationOutcome {
    ElevationOutcome::NotNeeded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_elevate_and_elevated_attempt_suppress_uac() {
        let mut cfg = LaunchConfig {
            from_trailer: true,
            session_code: Some("es3Sjsmx".to_string()),
            one_time_token: Some("fsk_token_123456".to_string()),
            no_elevate: true,
            ..Default::default()
        };
        assert!(!should_attempt_elevation(&cfg));
        assert_eq!(maybe_elevate_before_ui(&cfg), ElevationOutcome::NotNeeded);

        cfg.no_elevate = false;
        cfg.elevated_attempt = true;
        assert!(!should_attempt_elevation(&cfg));
        assert_eq!(maybe_elevate_before_ui(&cfg), ElevationOutcome::NotNeeded);
    }

    #[cfg(windows)]
    #[test]
    fn relaunch_params_include_elevated_attempt_without_duplicates() {
        let args = vec![
            "--no-self-delete".to_string(),
            "--elevated-attempt".to_string(),
            "--api".to_string(),
            "https://ft-gpt.example/my path".to_string(),
        ];
        let joined = build_relaunch_params(&args);
        assert!(joined.contains("--no-self-delete"));
        assert!(joined.contains("\"https://ft-gpt.example/my path\""));
        assert_eq!(joined.matches("--elevated-attempt").count(), 1);
    }
}
