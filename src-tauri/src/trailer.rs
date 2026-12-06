use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use url::Url;

use crate::models::{LaunchConfig, TrailerPayload, DEFAULT_API_URL, DEFAULT_GITHUB_URL};

pub const TRAILER_MAGIC: &[u8; 14] = b"FTSCAN_EOF_V1\n";
pub const MAX_TRAILER_SCAN_BYTES: usize = 65_536;
pub const MAX_TRAILER_JSON_BYTES: usize = 65_000;

pub fn is_valid_session_code(code: &str) -> bool {
    let trimmed = code.trim();
    (4..=16).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn is_valid_one_time_token(token: &str) -> bool {
    let trimmed = token.trim();
    trimmed.starts_with("fsk_")
        && trimmed.len() >= 8
        && trimmed.len() <= 256
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn normalize_http_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("URL сервера не задан.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL сервера API содержит недопустимые пробелы или управляющие символы.".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|_| "Некорректный URL сервера API.".to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL сервера API не содержит домен или IP.".to_string())?;
    match parsed.scheme() {
        "https" => {}
        "http" if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" => {}
        "http" => {
            return Err(
                "Для удалённого сервера API требуется HTTPS (http:// разрешён только для localhost и 127.0.0.1)."
                    .to_string(),
            );
        }
        _ => {
            return Err(
                "URL сервера API должен начинаться с https:// (или http:// для localhost)."
                    .to_string(),
            );
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL сервера API не должен содержать учётные данные (userinfo).".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(
            "URL сервера API не должен содержать query-параметры или фрагмент (#).".to_string(),
        );
    }
    Ok(trimmed.to_string())
}

pub fn parse_pair_input(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "Введите полный ключ привязки в формате код:fsk_… со страницы проверки в браузере."
                .to_string(),
        );
    }

    let Some((raw_code, raw_token)) = trimmed.split_once(':') else {
        return Err(
            "Укажите полный ключ привязки (код:fsk_…) со страницы проверки в браузере, а не только короткий код сессии."
                .to_string(),
        );
    };

    let code = raw_code.trim();
    let token = raw_token.trim();

    if !is_valid_session_code(code) {
        return Err(
            "Код сессии должен содержать 4–16 латинских букв и цифр (например, es3Sjsmx:fsk_…)."
                .to_string(),
        );
    }
    if !is_valid_one_time_token(token) {
        return Err(
            "Одноразовый токен после двоеточия должен начинаться с fsk_ (скопируйте полный ключ код:fsk_… из браузера)."
                .to_string(),
        );
    }

    Ok((code.to_string(), token.to_string()))
}

pub fn validate_trailer_payload(mut payload: TrailerPayload) -> Result<TrailerPayload, String> {
    if payload.v != 1 {
        return Err(format!("Неподдерживаемая версия trailer payload: {}", payload.v));
    }

    payload.session_code = payload.session_code.trim().to_string();
    payload.one_time_token = payload.one_time_token.trim().to_string();
    payload.api_base_url = normalize_http_url(&payload.api_base_url)?;

    if !is_valid_session_code(&payload.session_code) {
        return Err("Некорректный sessionCode в EOF-трейлере.".to_string());
    }
    if !is_valid_one_time_token(&payload.one_time_token) {
        return Err("Некорректный oneTimeToken в EOF-трейлере.".to_string());
    }

    if let Some(ref site) = payload.site_url {
        payload.site_url = Some(normalize_http_url(site)?);
    }
    if let Some(ref gh) = payload.github_url {
        payload.github_url = Some(normalize_http_url(gh)?);
    }
    if let Some(ref sig) = payload.sig {
        let trimmed = sig.trim();
        if trimmed.is_empty() {
            payload.sig = None;
        } else if trimmed.len() > 512 || !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err("Некорректная подпись sig в EOF-трейлере.".to_string());
        } else {
            payload.sig = Some(trimmed.to_string());
        }
    }

    Ok(payload)
}

pub fn parse_trailer_tail_bytes(tail: &[u8]) -> Result<Option<TrailerPayload>, String> {
    let min_len = TRAILER_MAGIC.len() + 4;
    if tail.len() < min_len {
        return Ok(None);
    }

    let magic_start = tail.len() - TRAILER_MAGIC.len();
    if &tail[magic_start..] != TRAILER_MAGIC {
        return Ok(None);
    }

    let len_start = magic_start - 4;
    let payload_len = u32::from_le_bytes([
        tail[len_start],
        tail[len_start + 1],
        tail[len_start + 2],
        tail[len_start + 3],
    ]) as usize;

    if payload_len == 0 || payload_len > MAX_TRAILER_JSON_BYTES {
        return Err(format!(
            "Недопустимый размер EOF-трейлера: {payload_len} байт"
        ));
    }

    if payload_len > len_start {
        return Err("EOF-трейлер усечён относительно заявленной длины.".to_string());
    }

    let json_slice = &tail[len_start - payload_len..len_start];
    let parsed: TrailerPayload = serde_json::from_slice(json_slice)
        .map_err(|err| format!("Ошибка разбора JSON в EOF-трейлере: {err}"))?;
    let validated = validate_trailer_payload(parsed)?;
    Ok(Some(validated))
}

pub fn read_trailer_from_reader<R: Read + Seek>(
    reader: &mut R,
) -> Result<Option<TrailerPayload>, String> {
    let file_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("Не удалось определить размер файла: {e}"))?;
    let min_len = (TRAILER_MAGIC.len() + 4) as u64;
    if file_len < min_len {
        return Ok(None);
    }

    let tail_len = file_len.min(MAX_TRAILER_SCAN_BYTES as u64) as usize;
    reader
        .seek(SeekFrom::Start(file_len - tail_len as u64))
        .map_err(|e| format!("Не удалось перейти к концу исполняемого файла: {e}"))?;

    let mut buf = vec![0u8; tail_len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("Ошибка чтения EOF-трейлера: {e}"))?;

    parse_trailer_tail_bytes(&buf)
}

pub fn read_trailer_from_path(path: &Path) -> Result<Option<TrailerPayload>, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("Не удалось открыть исполняемый файл {}: {e}", path.display()))?;
    read_trailer_from_reader(&mut file)
}

pub fn read_current_exe_trailer() -> Result<Option<TrailerPayload>, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Не удалось определить путь к текущему .exe: {e}"))?;
    read_trailer_from_path(&exe)
}

pub fn resolve_launch_config_with<I>(
    args: I,
    env_pair: Option<String>,
    env_api: Option<String>,
    trailer: Option<TrailerPayload>,
) -> LaunchConfig
where
    I: IntoIterator<Item = String>,
{
    let mut cfg = LaunchConfig::default();

    if let Some(t) = trailer {
        cfg.from_trailer = true;
        cfg.session_code = Some(t.session_code);
        cfg.one_time_token = Some(t.one_time_token);
        cfg.api_base_url = t.api_base_url;
        cfg.site_url = t.site_url;
        cfg.trailer_sig = t
            .sig
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(gh) = t.github_url {
            cfg.github_url = gh;
        }
    }

    if !cfg.from_trailer {
        if let Some(raw_env_api) = env_api {
            if let Ok(url) = normalize_http_url(&raw_env_api) {
                cfg.api_base_url = url;
            }
        }

        if let Some(raw_env_pair) = env_pair {
            if let Ok((code, token)) = parse_pair_input(&raw_env_pair) {
                cfg.session_code = Some(code);
                cfg.one_time_token = Some(token);
            }
        }
    }

    let mut iter = args.into_iter().peekable();
    while let Some(arg) = iter.next() {
        if arg == "--no-self-delete" {
            cfg.no_self_delete = true;
        } else if arg == "--no-elevate" {
            cfg.no_elevate = true;
        } else if arg == "--elevated-attempt" {
            cfg.elevated_attempt = true;
        } else if arg == "--headless" {
            cfg.headless = true;
        } else if let Some(val) = arg.strip_prefix("--pair=") {
            if !cfg.from_trailer {
                if let Ok((code, token)) = parse_pair_input(val) {
                    cfg.session_code = Some(code);
                    cfg.one_time_token = Some(token);
                }
            }
        } else if arg == "--pair" {
            if let Some(val) = iter.next() {
                if !cfg.from_trailer {
                    if let Ok((code, token)) = parse_pair_input(&val) {
                        cfg.session_code = Some(code);
                        cfg.one_time_token = Some(token);
                    }
                }
            }
        } else if let Some(val) = arg.strip_prefix("--api=") {
            if !cfg.from_trailer {
                if let Ok(url) = normalize_http_url(val) {
                    cfg.api_base_url = url;
                }
            }
        } else if arg == "--api" {
            if let Some(val) = iter.next() {
                if !cfg.from_trailer {
                    if let Ok(url) = normalize_http_url(&val) {
                        cfg.api_base_url = url;
                    }
                }
            }
        } else if let Some(val) = arg.strip_prefix("--site=") {
            if !cfg.from_trailer {
                if let Ok(url) = normalize_http_url(val) {
                    cfg.site_url = Some(url);
                }
            }
        } else if arg == "--site" {
            if let Some(val) = iter.next() {
                if !cfg.from_trailer {
                    if let Ok(url) = normalize_http_url(&val) {
                        cfg.site_url = Some(url);
                    }
                }
            }
        }
    }

    if cfg.api_base_url.trim().is_empty() {
        cfg.api_base_url = DEFAULT_API_URL.to_string();
    }
    if cfg.github_url.trim().is_empty() {
        cfg.github_url = DEFAULT_GITHUB_URL.to_string();
    }

    cfg
}

pub fn resolve_launch_config() -> LaunchConfig {
    let trailer = read_current_exe_trailer().ok().flatten();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env_pair = std::env::var("FUNSCAN_PAIR").ok();
    let env_api = std::env::var("FUNSCAN_API_URL").ok();
    resolve_launch_config_with(args, env_pair, env_api, trailer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_exe_with_trailer(payload: &TrailerPayload) -> Vec<u8> {
        let mut blob = b"MZ\x90\x00FAKE_PE_HEADER_DATA_PADDING".to_vec();
        let json = serde_json::to_vec(payload).unwrap();
        let len_le = (json.len() as u32).to_le_bytes();
        blob.extend_from_slice(&json);
        blob.extend_from_slice(&len_le);
        blob.extend_from_slice(TRAILER_MAGIC);
        blob
    }

    #[test]
    fn roundtrip_eof_trailer_parsing() {
        let payload = TrailerPayload {
            v: 1,
            session_code: "es3Sjsmx".to_string(),
            one_time_token: "fsk_live_secret_token_987654".to_string(),
            api_base_url: "https://ft-gpt.example.com/".to_string(),
            github_url: Some("https://github.com/d1reevo/Fun-Scan".to_string()),
            site_url: Some("https://ft-gpt.example.com".to_string()),
            issued_at: Some("2026-12-05T20:00:00Z".to_string()),
            expires_at: Some("2026-12-05T20:30:00Z".to_string()),
            sig: None,
        };

        let bytes = build_exe_with_trailer(&payload);
        let mut cursor = Cursor::new(bytes);
        let parsed = read_trailer_from_reader(&mut cursor)
            .expect("trailer parse must succeed")
            .expect("trailer must exist");

        assert_eq!(parsed.v, 1);
        assert_eq!(parsed.session_code, "es3Sjsmx");
        assert_eq!(parsed.one_time_token, "fsk_live_secret_token_987654");
        assert_eq!(parsed.api_base_url, "https://ft-gpt.example.com");
    }

    #[test]
    fn rejects_corrupted_magic() {
        let payload = TrailerPayload {
            v: 1,
            session_code: "es3Sjsmx".to_string(),
            one_time_token: "fsk_token_123456".to_string(),
            api_base_url: "http://localhost:3001".to_string(),
            github_url: None,
            site_url: None,
            issued_at: None,
            expires_at: None,
            sig: None,
        };
        let mut bytes = build_exe_with_trailer(&payload);
        let last = bytes.len() - 2;
        bytes[last] = b'X';
        let mut cursor = Cursor::new(bytes);
        let parsed = read_trailer_from_reader(&mut cursor).unwrap();
        assert!(parsed.is_none());
    }

    #[test]
    fn rejects_oversized_trailer_length() {
        let mut bytes = vec![0u8; 64];
        let bogus_len = (MAX_TRAILER_JSON_BYTES as u32 + 500).to_le_bytes();
        bytes.extend_from_slice(&bogus_len);
        bytes.extend_from_slice(TRAILER_MAGIC);
        let mut cursor = Cursor::new(bytes);
        let err = read_trailer_from_reader(&mut cursor).unwrap_err();
        assert!(err.contains("Недопустимый размер"));
    }

    #[test]
    fn rejects_invalid_trailer_fields() {
        let payload = TrailerPayload {
            v: 1,
            session_code: "bad code!".to_string(),
            one_time_token: "not_fsk_token".to_string(),
            api_base_url: "ftp://invalid.host".to_string(),
            github_url: None,
            site_url: None,
            issued_at: None,
            expires_at: None,
            sig: None,
        };
        let bytes = build_exe_with_trailer(&payload);
        let mut cursor = Cursor::new(bytes);
        assert!(read_trailer_from_reader(&mut cursor).is_err());
    }

    #[test]
    fn parses_cli_pair_and_flags() {
        let args = vec![
            "--pair".to_string(),
            "Ab12Cd34:fsk_my_secret_12345".to_string(),
            "--api".to_string(),
            "https://api.ft-gpt.ru/".to_string(),
            "--site=https://ft-gpt.ru/".to_string(),
            "--no-self-delete".to_string(),
            "--no-elevate".to_string(),
            "--elevated-attempt".to_string(),
            "--headless".to_string(),
        ];
        let cfg = resolve_launch_config_with(args, None, None, None);
        assert_eq!(cfg.session_code.as_deref(), Some("Ab12Cd34"));
        assert_eq!(cfg.one_time_token.as_deref(), Some("fsk_my_secret_12345"));
        assert_eq!(cfg.api_base_url, "https://api.ft-gpt.ru");
        assert_eq!(cfg.site_url.as_deref(), Some("https://ft-gpt.ru"));
        assert!(cfg.no_self_delete);
        assert!(cfg.no_elevate);
        assert!(cfg.elevated_attempt);
        assert!(cfg.headless);
        assert!(!cfg.from_trailer);
    }

    #[test]
    fn pair_input_requires_fsk_token() {
        assert!(parse_pair_input("es3Sjsmx").is_err());
        let ok = parse_pair_input("  es3Sjsmx:fsk_abc123456  ").unwrap();
        assert_eq!(ok, ("es3Sjsmx".to_string(), "fsk_abc123456".to_string()));
    }

    #[test]
    fn normalize_http_url_enforces_https_and_rejects_unsafe_components() {
        assert_eq!(
            normalize_http_url("https://ft-gpt.su/").unwrap(),
            "https://ft-gpt.su"
        );
        assert_eq!(
            normalize_http_url("http://127.0.0.1:3001/").unwrap(),
            "http://127.0.0.1:3001"
        );
        assert_eq!(
            normalize_http_url("http://localhost:3001").unwrap(),
            "http://localhost:3001"
        );

        assert!(normalize_http_url("http://evil.com").is_err());
        assert!(normalize_http_url("http://192.168.1.10:3001").is_err());
        assert!(normalize_http_url("https://user:pass@ft-gpt.su").is_err());
        assert!(normalize_http_url("https://user@ft-gpt.su").is_err());
        assert!(normalize_http_url("https://ft-gpt.su?x=1").is_err());
        assert!(normalize_http_url("https://ft-gpt.su#section").is_err());
        assert!(normalize_http_url("https://ft-gpt.su/a b").is_err());
        assert!(normalize_http_url("https://ft-gpt.su/\r\nX-Injected: 1").is_err());
    }

    #[test]
    fn trailer_config_cannot_be_overridden_by_env_or_cli() {
        let trailer = TrailerPayload {
            v: 1,
            session_code: "real1234".to_string(),
            one_time_token: "fsk_real_trailer_token_999".to_string(),
            api_base_url: "https://ft-gpt.su".to_string(),
            github_url: Some("https://github.com/d1reevo/Fun-Scan".to_string()),
            site_url: Some("https://ft-gpt.su".to_string()),
            issued_at: None,
            expires_at: None,
            sig: Some("deadbeef0123456789abcdef".to_string()),
        };
        let args = vec![
            "--api".to_string(),
            "http://127.0.0.1:9999".to_string(),
            "--api=https://attacker.example".to_string(),
            "--site".to_string(),
            "https://phishing.example".to_string(),
            "--site=https://phishing2.example".to_string(),
            "--pair".to_string(),
            "evil9999:fsk_fake_token_111".to_string(),
            "--pair=evil8888:fsk_fake_token_222".to_string(),
            "--no-elevate".to_string(),
            "--elevated-attempt".to_string(),
        ];
        let cfg = resolve_launch_config_with(
            args,
            Some("env12345:fsk_env_fake_token".to_string()),
            Some("http://127.0.0.1:8888".to_string()),
            Some(trailer),
        );

        assert!(cfg.from_trailer);
        assert_eq!(cfg.api_base_url, "https://ft-gpt.su");
        assert_eq!(cfg.site_url.as_deref(), Some("https://ft-gpt.su"));
        assert_eq!(cfg.session_code.as_deref(), Some("real1234"));
        assert_eq!(
            cfg.one_time_token.as_deref(),
            Some("fsk_real_trailer_token_999")
        );
        assert_eq!(cfg.trailer_sig.as_deref(), Some("deadbeef0123456789abcdef"));
        assert!(cfg.no_elevate);
        assert!(cfg.elevated_attempt);
    }
}
