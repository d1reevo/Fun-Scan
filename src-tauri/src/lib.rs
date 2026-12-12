pub mod cleanup;
pub mod elevation;
pub mod models;
pub mod rules;
pub mod scanners;
pub mod telemetry;
pub mod trailer;
#[cfg(all(windows, target_env = "gnu"))]
pub mod wv2_shim;

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tauri::{Emitter, Manager, State, WindowEvent};

use crate::models::{
    BootstrapInfo, LaunchConfig, ScannerProgressPayload, ScannerStats, UiProgressEvent,
};
use crate::rules::RuleEngine;
use crate::telemetry::TelemetryClient;

pub struct AppState {
    pub launch_config: Mutex<LaunchConfig>,
    pub is_admin: bool,
    pub elevation_note: Option<String>,
    pub scan_active: AtomicBool,
    pub scan_uploaded: AtomicBool,
}

impl AppState {
    pub fn new(launch_config: LaunchConfig, elevation_note: Option<String>) -> Self {
        let is_admin = elevation::is_elevated();
        Self {
            launch_config: Mutex::new(launch_config),
            is_admin,
            elevation_note,
            scan_active: AtomicBool::new(false),
            scan_uploaded: AtomicBool::new(false),
        }
    }
}

pub fn log_diagnostic(msg: &str) {
    let log_dir = std::env::temp_dir().join("FunScan");
    let _ = std::fs::create_dir_all(&log_dir);
    let log_path = log_dir.join("funscan.log");
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let ts = chrono::Utc::now().to_rfc3339();
        let pid = std::process::id();
        let clean = msg.replace('\r', " ");
        let _ = writeln!(file, "[{ts} pid={pid}] {clean}");
    }
}

fn resolve_webview2_data_dir(is_admin: bool) -> PathBuf {
    let primary = if is_admin {
        std::env::temp_dir().join("FunScan").join("EBWebView_Admin")
    } else if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
        PathBuf::from(local_app)
            .join("FunScan")
            .join("EBWebView_User")
    } else {
        std::env::temp_dir().join("FunScan").join("EBWebView_User")
    };

    if std::fs::create_dir_all(&primary).is_ok() {
        return primary;
    }

    let fallback = std::env::temp_dir().join("FunScan").join(if is_admin {
        "EBWebView_Admin"
    } else {
        "EBWebView_User"
    });
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

fn build_main_window<M: Manager<tauri::Wry>>(
    app: &M,
    data_dir: PathBuf,
) -> tauri::Result<tauri::WebviewWindow> {
    tauri::WebviewWindowBuilder::new(
        app,
        "main",
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("Fun-Scan")
    .inner_size(760.0, 428.0)
    .resizable(false)
    .maximizable(false)
    .decorations(false)
    .shadow(false)
    .transparent(true)
    .background_color(tauri::window::Color(0, 0, 0, 0))
    .center()
    .visible(true)
    .data_directory(data_dir)
    .build()
}

#[cfg(windows)]
fn show_windows_message_box(title: &str, message: &str, ok_cancel: bool) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDOK, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_OKCANCEL,
    };

    let to_wide = |s: &str| -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    };
    let title_w = to_wide(title);
    let msg_w = to_wide(message);
    let flags = if ok_cancel {
        MB_ICONINFORMATION | MB_OKCANCEL
    } else {
        MB_ICONERROR | MB_OK
    };
    let res = unsafe {
        MessageBoxW(
            None,
            PCWSTR(msg_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            flags,
        )
    };
    res == IDOK
}

#[cfg(not(windows))]
fn show_windows_message_box(_title: &str, _message: &str, _ok_cancel: bool) -> bool {
    false
}

fn emit_ui_progress(app: &tauri::AppHandle, evt: UiProgressEvent) {
    let _ = app.emit("scan://progress", evt);
}

fn resolve_safe_ui_probe_path(raw: &std::ffi::OsStr, is_admin: bool) -> Option<PathBuf> {
    if is_admin || raw.is_empty() {
        return None;
    }

    let path = PathBuf::from(raw);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }

    let file_name = path.file_name()?;
    let file_name_str = file_name.to_str()?;
    if file_name_str.contains(':') || file_name_str.contains('/') || file_name_str.contains('\\') {
        return None;
    }

    let ext = path.extension().and_then(|e| e.to_str())?;
    if !ext.eq_ignore_ascii_case("json") {
        return None;
    }

    let parent = path.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }

    let canonical_temp = std::fs::canonicalize(std::env::temp_dir()).ok()?;
    let canonical_parent = std::fs::canonicalize(parent).ok()?;
    if !canonical_parent.starts_with(&canonical_temp) {
        return None;
    }

    let candidate = canonical_parent.join(file_name);
    if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return None;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return None;
            }
        }
    }

    Some(candidate)
}

#[tauri::command]
fn get_bootstrap_info(state: State<'_, Arc<AppState>>) -> BootstrapInfo {
    let cfg = state
        .launch_config
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let has_session = cfg.session_code.is_some() && cfg.one_time_token.is_some();
    let session_code = cfg.session_code.clone().unwrap_or_default();

    if let Some(raw_probe) = std::env::var_os("FUNSCAN_UI_PROBE_FILE").filter(|v| !v.is_empty()) {
        if let Some(probe_file) = resolve_safe_ui_probe_path(&raw_probe, state.is_admin) {
            let probe_json = serde_json::json!({
                "ready": true,
                "hasSession": has_session,
                "isAdmin": state.is_admin,
                "sessionCode": session_code,
            });
            match serde_json::to_vec(&probe_json) {
                Ok(bytes) => {
                    if let Err(err) = std::fs::write(&probe_file, bytes) {
                        log_diagnostic(&format!(
                            "Failed to write FUNSCAN_UI_PROBE_FILE {}: {err}",
                            probe_file.display()
                        ));
                    } else {
                        log_diagnostic(&format!("Wrote UI probe file {}", probe_file.display()));
                    }
                }
                Err(err) => log_diagnostic(&format!("Failed to serialize UI probe JSON: {err}")),
            }
        } else {
            log_diagnostic(
                "Ignored FUNSCAN_UI_PROBE_FILE: rejected by safety check (requires non-admin and .json path inside existing %TEMP% directory)",
            );
        }
    }

    BootstrapInfo {
        has_session,
        session_code,
        api_base_url: cfg.api_base_url.clone(),
        github_url: cfg.github_url.clone(),
        is_admin: state.is_admin,
        from_trailer: cfg.from_trailer,
        self_delete_enabled: cfg.from_trailer && !cfg.no_self_delete,
    }
}

#[tauri::command]
async fn start_scan(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    include_network: Option<bool>,
) -> Result<(), String> {
    let cfg = state
        .launch_config
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    let session_code = cfg
        .session_code
        .clone()
        .ok_or_else(|| "Код сессии не задан.".to_string())?;
    let one_time_token = cfg
        .one_time_token
        .clone()
        .ok_or_else(|| "Одноразовый токен привязки (fsk_…) не задан.".to_string())?;

    if state
        .scan_active
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(());
    }

    let state_arc = Arc::clone(state.inner());
    let http_client = match telemetry::build_http_client() {
        Ok(c) => c,
        Err(err) => {
            state_arc.scan_active.store(false, Ordering::SeqCst);
            return Err(err);
        }
    };
    let telemetry = match TelemetryClient::new(
        http_client.clone(),
        &cfg.api_base_url,
        &session_code,
        &one_time_token,
    ) {
        Ok(t) => Arc::new(t.with_trailer_sig(cfg.trailer_sig.clone())),
        Err(err) => {
            state_arc.scan_active.store(false, Ordering::SeqCst);
            return Err(err);
        }
    };

    tauri::async_runtime::spawn(async move {
        execute_scan_task(
            app,
            state_arc,
            http_client,
            telemetry,
            session_code,
            one_time_token,
            cfg.api_base_url,
            cfg.site_url,
            false,
            include_network.unwrap_or(false),
        )
        .await;
    });

    Ok(())
}

#[tauri::command]
async fn start_manual_scan(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    code: String,
    api_base_url: String,
    include_network: Option<bool>,
) -> Result<(), String> {
    let (session_code, one_time_token, normalized_api) =
        telemetry::parse_manual_pair(&code, &api_base_url)?;

    if state
        .scan_active
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Сканирование уже выполняется.".to_string());
    }

    let http_client = match telemetry::build_http_client() {
        Ok(c) => c,
        Err(err) => {
            state.scan_active.store(false, Ordering::SeqCst);
            return Err(err);
        }
    };

    let telemetry = match TelemetryClient::new(
        http_client.clone(),
        &normalized_api,
        &session_code,
        &one_time_token,
    ) {
        Ok(t) => Arc::new(t),
        Err(err) => {
            state.scan_active.store(false, Ordering::SeqCst);
            return Err(err);
        }
    };

    // Validate token and mark session connected before leaving manual form
    if let Err(err) = telemetry
        .send_connect(state.is_admin, scanners::quick_system_summary(), None)
        .await
    {
        state.scan_active.store(false, Ordering::SeqCst);
        return Err(err);
    }

    let site_url = {
        let mut guard = state
            .launch_config
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.session_code = Some(session_code.clone());
        guard.one_time_token = Some(one_time_token.clone());
        guard.api_base_url = normalized_api.clone();
        guard.site_url.clone()
    };

    let state_arc = Arc::clone(state.inner());
    tauri::async_runtime::spawn(async move {
        execute_scan_task(
            app,
            state_arc,
            http_client,
            telemetry,
            session_code,
            one_time_token,
            normalized_api,
            site_url,
            true,
            include_network.unwrap_or(false),
        )
        .await;
    });

    Ok(())
}

#[tauri::command]
fn request_close(app: tauri::AppHandle, state: State<'_, Arc<AppState>>) {
    let cfg = state
        .launch_config
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let uploaded = state.scan_uploaded.load(Ordering::SeqCst);
    let _ = cleanup::schedule_self_delete_if_needed(cfg.from_trailer, cfg.no_self_delete, uploaded);
    app.exit(0);
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    cleanup::open_external_url(&url)
}

#[allow(clippy::too_many_arguments)]
async fn execute_scan_task(
    app: tauri::AppHandle,
    state: Arc<AppState>,
    http_client: reqwest::Client,
    telemetry: Arc<TelemetryClient>,
    session_code: String,
    one_time_token: String,
    api_base_url: String,
    site_url: Option<String>,
    already_connected: bool,
    include_network: bool,
) {
    let is_admin = state.is_admin;

    emit_ui_progress(
        &app,
        UiProgressEvent {
            stage: "preparing".to_string(),
            stage_label: "Подключение к сессии FT-GPT…".to_string(),
            percent: 2,
            current_item: None,
            is_admin,
            error: None,
            report_url: None,
            verdict: None,
            risk_score: None,
        },
    );

    if !already_connected {
        if let Err(err) = telemetry
            .send_connect(is_admin, scanners::quick_system_summary(), None)
            .await
        {
            emit_ui_progress(
                &app,
                UiProgressEvent {
                    stage: "error".to_string(),
                    stage_label: "Не удалось подключиться к сессии".to_string(),
                    percent: 0,
                    current_item: None,
                    is_admin,
                    error: Some(err),
                    report_url: None,
                    verdict: None,
                    risk_score: None,
                },
            );
            state.scan_active.store(false, Ordering::SeqCst);
            return;
        }
    }

    emit_ui_progress(
        &app,
        UiProgressEvent {
            stage: "preparing".to_string(),
            stage_label: "Синхронизация базы сигнатур…".to_string(),
            percent: 4,
            current_item: None,
            is_admin,
            error: None,
            report_url: None,
            verdict: None,
            risk_score: None,
        },
    );

    let rules = RuleEngine::load_with_live_sync(
        &http_client,
        &api_base_url,
        Some(&one_time_token),
    )
    .await;

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ScannerProgressPayload>();
    let telemetry_progress = Arc::clone(&telemetry);
    let forward_handle = tokio::spawn(async move {
        while let Some(payload) = rx.recv().await {
            telemetry_progress
                .send_progress_throttled(&payload, false)
                .await;
        }
    });

    let app_for_blocking = app.clone();
    let code_for_blocking = session_code.clone();
    let elev_note = state.elevation_note.clone();

    let scan_result = tokio::task::spawn_blocking(move || {
        scanners::run_full_scan(
            Some(&code_for_blocking),
            include_network,
            is_admin,
            elev_note.as_deref(),
            &rules,
            |stage, stage_label, percent, current_item, stats| {
                emit_ui_progress(
                    &app_for_blocking,
                    UiProgressEvent {
                        stage: stage.to_string(),
                        stage_label: stage_label.to_string(),
                        percent,
                        current_item: (!current_item.is_empty())
                            .then(|| current_item.to_string()),
                        is_admin,
                        error: None,
                        report_url: None,
                        verdict: None,
                        risk_score: None,
                    },
                );

                let _ = tx.send(ScannerProgressPayload {
                    stage: stage.to_string(),
                    stage_label: stage_label.to_string(),
                    percent,
                    current_item: current_item.to_string(),
                    is_admin,
                    stats: stats.clone(),
                    updated_at: chrono::Utc::now().to_rfc3339(),
                });
            },
        )
    })
    .await;

    let _ = forward_handle.await;

    let report = match scan_result {
        Ok(rep) => rep,
        Err(join_err) => {
            emit_ui_progress(
                &app,
                UiProgressEvent {
                    stage: "error".to_string(),
                    stage_label: "Внутренняя ошибка сканера".to_string(),
                    percent: 0,
                    current_item: None,
                    is_admin,
                    error: Some(format!("Сбой рабочего потока проверки: {join_err}")),
                    report_url: None,
                    verdict: None,
                    risk_score: None,
                },
            );
            state.scan_active.store(false, Ordering::SeqCst);
            return;
        }
    };

    emit_ui_progress(
        &app,
        UiProgressEvent {
            stage: "uploading".to_string(),
            stage_label: "Отправка отчёта на сервер FT-GPT…".to_string(),
            percent: 96,
            current_item: None,
            is_admin,
            error: None,
            report_url: None,
            verdict: None,
            risk_score: None,
        },
    );

    let final_progress = ScannerProgressPayload {
        stage: "uploading".to_string(),
        stage_label: "Отправка отчёта на сервер FT-GPT…".to_string(),
        percent: 96,
        current_item: "Формирование отчёта".to_string(),
        is_admin,
        stats: ScannerStats {
            files_scanned: report.stats.files_scanned,
            dirs_scanned: report.stats.dirs_scanned,
            jars_analyzed: report.stats.jars_analyzed,
            processes_checked: report.stats.processes_checked,
            dlls_checked: report.stats.dlls_checked,
            prefetch_entries: report.stats.prefetch_entries,
            registry_entries: report.stats.registry_entries,
            usn_records: report.stats.usn_records,
            triggers_found: report.stats.triggers_found,
        },
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    telemetry.send_progress_throttled(&final_progress, true).await;

    if let Err(err) = telemetry.send_report(&report).await {
        emit_ui_progress(
            &app,
            UiProgressEvent {
                stage: "error".to_string(),
                stage_label: "Не удалось отправить отчёт".to_string(),
                percent: 96,
                current_item: None,
                is_admin,
                error: Some(err),
                report_url: None,
                verdict: None,
                risk_score: None,
            },
        );
        state.scan_active.store(false, Ordering::SeqCst);
        return;
    }

    state.scan_uploaded.store(true, Ordering::SeqCst);

    let report_base = site_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&api_base_url)
        .trim_end_matches('/');
    let report_url = format!("{report_base}/scan/{session_code}");

    let _ = cleanup::open_external_url(&report_url);

    emit_ui_progress(
        &app,
        UiProgressEvent {
            stage: "completed".to_string(),
            stage_label: "Проверка завершена".to_string(),
            percent: 100,
            current_item: None,
            is_admin,
            error: None,
            report_url: Some(report_url),
            verdict: Some(report.verdict.as_str().to_string()),
            risk_score: Some(report.risk_score),
        },
    );

    state.scan_active.store(false, Ordering::SeqCst);
}

pub fn run_headless(launch_config: LaunchConfig, elevation_note: Option<String>) -> Result<(), String> {
    let session_code = launch_config
        .session_code
        .clone()
        .ok_or_else(|| "Код сессии не задан.".to_string())?;
    let one_time_token = launch_config
        .one_time_token
        .clone()
        .ok_or_else(|| "Одноразовый токен привязки (fsk_…) не задан.".to_string())?;
    let is_admin = elevation::is_elevated();

    let http_client = telemetry::build_http_client()?;
    let telemetry = Arc::new(
        TelemetryClient::new(
            http_client.clone(),
            &launch_config.api_base_url,
            &session_code,
            &one_time_token,
        )?
        .with_trailer_sig(launch_config.trailer_sig.clone()),
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Не удалось инициализировать tokio runtime: {e}"))?;

    rt.block_on(async move {
        telemetry
            .send_connect(is_admin, scanners::quick_system_summary(), None)
            .await?;

        let rules = RuleEngine::load_with_live_sync(
            &http_client,
            &launch_config.api_base_url,
            Some(&one_time_token),
        )
        .await;

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ScannerProgressPayload>();
        let telemetry_progress = Arc::clone(&telemetry);
        let forward_handle = tokio::spawn(async move {
            while let Some(payload) = rx.recv().await {
                telemetry_progress
                    .send_progress_throttled(&payload, false)
                    .await;
            }
        });

        let code_for_blocking = session_code.clone();
        let elev_note = elevation_note.clone();
        let report = tokio::task::spawn_blocking(move || {
            scanners::run_full_scan(
                Some(&code_for_blocking),
                false,
                is_admin,
                elev_note.as_deref(),
                &rules,
                |stage, stage_label, percent, current_item, stats| {
                    let _ = tx.send(ScannerProgressPayload {
                        stage: stage.to_string(),
                        stage_label: stage_label.to_string(),
                        percent,
                        current_item: current_item.to_string(),
                        is_admin,
                        stats: stats.clone(),
                        updated_at: chrono::Utc::now().to_rfc3339(),
                    });
                },
            )
        })
        .await
        .map_err(|join_err| format!("Сбой рабочего потока проверки: {join_err}"))?;

        let _ = forward_handle.await;

        let final_progress = ScannerProgressPayload {
            stage: "uploading".to_string(),
            stage_label: "Отправка отчёта на сервер FT-GPT…".to_string(),
            percent: 96,
            current_item: "Формирование отчёта".to_string(),
            is_admin,
            stats: report.stats.clone(),
            updated_at: chrono::Utc::now().to_rfc3339(),
        };
        telemetry.send_progress_throttled(&final_progress, true).await;
        telemetry.send_report(&report).await?;

        let _ = cleanup::schedule_self_delete_if_needed(
            launch_config.from_trailer,
            launch_config.no_self_delete,
            true,
        );

        Ok(())
    })
}

pub fn run(launch_config: LaunchConfig, elevation_note: Option<String>) {
    let launch_config_fallback = launch_config.clone();
    let elevation_note_fallback = elevation_note.clone();
    let app_state = Arc::new(AppState::new(launch_config, elevation_note));
    let is_admin = app_state.is_admin;
    let primary_data_dir = resolve_webview2_data_dir(is_admin);
    let has_bound_session = launch_config_fallback.session_code.is_some()
        && launch_config_fallback.one_time_token.is_some();

    log_diagnostic(&format!(
        "Starting Fun-Scan GUI (is_admin={}, from_trailer={}, has_session={}, data_dir={})",
        is_admin,
        launch_config_fallback.from_trailer,
        has_bound_session,
        primary_data_dir.display()
    ));

    std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", &primary_data_dir);

    let primary_for_setup = primary_data_dir.clone();
    let builder_res = tauri::Builder::default()
        .manage(app_state)
        .setup(move |app| {
            if let Err(first_err) = build_main_window(app, primary_for_setup.clone()) {
                log_diagnostic(&format!(
                    "Primary WebView2 window creation failed (data_dir={}): {first_err}",
                    primary_for_setup.display()
                ));

                let fallback_dir = std::env::temp_dir()
                    .join("FunScan")
                    .join(format!("EBWebView_pid_{}", std::process::id()));
                let _ = std::fs::create_dir_all(&fallback_dir);
                std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", &fallback_dir);

                if let Err(second_err) = build_main_window(app, fallback_dir.clone()) {
                    log_diagnostic(&format!(
                        "Fallback WebView2 window creation failed (data_dir={}): {second_err}",
                        fallback_dir.display()
                    ));
                    return Err(Box::new(second_err));
                }

                log_diagnostic(&format!(
                    "Fallback WebView2 window creation succeeded (data_dir={})",
                    fallback_dir.display()
                ));
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_bootstrap_info,
            start_scan,
            start_manual_scan,
            request_close,
            open_external_url,
        ])
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                let state = window.state::<Arc<AppState>>();
                let cfg = state
                    .launch_config
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let uploaded = state.scan_uploaded.load(Ordering::SeqCst);
                let _ = cleanup::schedule_self_delete_if_needed(
                    cfg.from_trailer,
                    cfg.no_self_delete,
                    uploaded,
                );
            }
        })
        .run(tauri::generate_context!());

    if let Err(err) = builder_res {
        log_diagnostic(&format!("Tauri application run failed: {err}"));

        if std::env::var_os("FUNSCAN_UI_PROBE_FILE")
            .and_then(|v| resolve_safe_ui_probe_path(&v, is_admin))
            .is_some()
        {
            log_diagnostic("Skipping modal fallback dialog because FUNSCAN_UI_PROBE_FILE is set");
            return;
        }

        if let (Some(session_code), Some(_token)) = (
            launch_config_fallback.session_code.clone(),
            launch_config_fallback.one_time_token.clone(),
        ) {
            let prompt = "Не удалось запустить графический интерфейс WebView2.\n\nЗапустить проверку в фоновом режиме совместимости и открыть отчёт в браузере по завершении?\n\nЛог диагностики: %TEMP%\\FunScan\\funscan.log";
            if show_windows_message_box("Fun-Scan: режим совместимости", prompt, true) {
                match run_headless(launch_config_fallback.clone(), elevation_note_fallback) {
                    Ok(()) => {
                        let report_base = launch_config_fallback
                            .site_url
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or(&launch_config_fallback.api_base_url)
                            .trim_end_matches('/');
                        let report_url = format!("{report_base}/scan/{session_code}");
                        let _ = cleanup::open_external_url(&report_url);
                    }
                    Err(headless_err) => {
                        log_diagnostic(&format!(
                            "Compatibility headless scan failed: {headless_err}"
                        ));
                        let err_msg = format!(
                            "Не удалось выполнить проверку в режиме совместимости:\n{headless_err}\n\nЛог диагностики: %TEMP%\\FunScan\\funscan.log"
                        );
                        show_windows_message_box("Fun-Scan: ошибка проверки", &err_msg, false);
                    }
                }
            }
        } else {
            let err_msg = format!(
                "Не удалось открыть окно Fun-Scan (ошибка WebView2).\n\nУбедитесь, что в системе установлен Microsoft Edge WebView2 Runtime.\nЛог диагностики: %TEMP%\\FunScan\\funscan.log\n\nПричина: {err}"
            );
            show_windows_message_box("Fun-Scan: ошибка запуска", &err_msg, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn webview2_data_dir_isolates_admin_and_user() {
        let admin_dir = resolve_webview2_data_dir(true);
        let user_dir = resolve_webview2_data_dir(false);
        assert!(admin_dir.ends_with(Path::new("FunScan").join("EBWebView_Admin")));
        assert!(user_dir.ends_with(Path::new("FunScan").join("EBWebView_User")));
        assert_ne!(admin_dir, user_dir);
    }

    #[test]
    fn ui_probe_path_blocks_admin_traversal_outside_temp_and_non_json() {
        use std::ffi::OsStr;

        let temp = std::env::temp_dir();
        let valid_probe = temp.join("funscan_test_probe.json");
        let valid_upper = temp.join("funscan_test_probe.JSON");

        // Admin mode must always reject probe writes.
        assert!(resolve_safe_ui_probe_path(valid_probe.as_os_str(), true).is_none());

        // Paths outside %TEMP% must be rejected.
        assert!(resolve_safe_ui_probe_path(OsStr::new(r"C:\Windows\foo.json"), false).is_none());

        // ParentDir traversal must be rejected even if it stays inside %TEMP%.
        let traversal = temp.join("..").join("probe.json");
        assert!(resolve_safe_ui_probe_path(traversal.as_os_str(), false).is_none());

        // Non-.json extensions must be rejected.
        let bad_ext = temp.join("probe.exe");
        assert!(resolve_safe_ui_probe_path(bad_ext.as_os_str(), false).is_none());

        // Non-existent parent directory inside %TEMP% must be rejected (no create_dir_all).
        let missing_dir = temp
            .join(format!("funscan_nonexistent_dir_{}", std::process::id()))
            .join("probe.json");
        assert!(resolve_safe_ui_probe_path(missing_dir.as_os_str(), false).is_none());

        // Relative filename without parent directory must be rejected.
        assert!(resolve_safe_ui_probe_path(OsStr::new("probe.json"), false).is_none());

        // Valid .json file directly inside %TEMP% for non-admin must be accepted.
        let resolved = resolve_safe_ui_probe_path(valid_probe.as_os_str(), false)
            .expect("valid %TEMP% json probe must be accepted for non-admin");
        assert_eq!(resolved.file_name(), Some(OsStr::new("funscan_test_probe.json")));

        let resolved_upper = resolve_safe_ui_probe_path(valid_upper.as_os_str(), false)
            .expect("case-insensitive .JSON extension must be accepted");
        assert_eq!(
            resolved_upper.file_name(),
            Some(OsStr::new("funscan_test_probe.JSON"))
        );
    }
}
