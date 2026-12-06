#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use fun_scan_lib::elevation::{maybe_elevate_before_ui, ElevationOutcome};
use fun_scan_lib::log_diagnostic;
use fun_scan_lib::trailer::resolve_launch_config;

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_string()
        };
        log_diagnostic(&format!("PANIC at {location}: {payload}"));
        default_hook(info);
    }));
}

fn main() {
    install_panic_hook();

    let launch_cfg = resolve_launch_config();

    let elevation_note = match maybe_elevate_before_ui(&launch_cfg) {
        ElevationOutcome::Relaunched => std::process::exit(0),
        ElevationOutcome::DeclinedOrFailed(note) => Some(note),
        ElevationOutcome::NotNeeded => None,
    };

    if launch_cfg.headless {
        match fun_scan_lib::run_headless(launch_cfg, elevation_note) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                log_diagnostic(&format!("Fun-Scan headless error: {err}"));
                eprintln!("Fun-Scan headless error: {err}");
                std::process::exit(1);
            }
        }
    }

    fun_scan_lib::run(launch_cfg, elevation_note);
}
