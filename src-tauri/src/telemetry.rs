use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::models::{ScannerProgressPayload, ScannerReport, ScannerSystemSummary};
use crate::trailer;

const PROGRESS_THROTTLE_MS: u64 = 300;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IngestConnectEvent<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    is_admin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_hash: Option<&'a str>,
    system_summary: ScannerSystemSummary,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IngestProgressEvent<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    #[serde(flatten)]
    payload: &'a ScannerProgressPayload,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IngestReportEvent<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    report: &'a ScannerReport,
}

pub fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
        .user_agent("FunScan/1.0")
        .build()
        .map_err(|e| format!("Не удалось инициализировать HTTP-клиент: {e}"))
}

pub fn parse_manual_pair(raw_code: &str, raw_api_url: &str) -> Result<(String, String, String), String> {
    let (code, token) = trailer::parse_pair_input(raw_code)?;
    let api_url = trailer::normalize_http_url(raw_api_url)?;
    Ok((code, token, api_url))
}

pub struct TelemetryClient {
    client: reqwest::Client,
    api_base_url: String,
    ingest_url: String,
    one_time_token: String,
    trailer_sig: Option<String>,
    last_progress_sent: Mutex<Option<Instant>>,
}

impl TelemetryClient {
    pub fn new(
        client: reqwest::Client,
        api_base_url: &str,
        session_code: &str,
        one_time_token: &str,
    ) -> Result<Self, String> {
        let base = trailer::normalize_http_url(api_base_url)?;
        if !trailer::is_valid_session_code(session_code) {
            return Err("Некорректный код сессии.".to_string());
        }
        if !trailer::is_valid_one_time_token(one_time_token) {
            return Err("Некорректный одноразовый токен привязки (fsk_…).".to_string());
        }

        let ingest_url = format!("{base}/api/scanner/ingest/{}", session_code.trim());
        Ok(Self {
            client,
            api_base_url: base,
            ingest_url,
            one_time_token: one_time_token.trim().to_string(),
            trailer_sig: None,
            last_progress_sent: Mutex::new(None),
        })
    }

    pub fn with_trailer_sig(mut self, sig: Option<String>) -> Self {
        self.trailer_sig = sig
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub async fn send_connect(
        &self,
        is_admin: bool,
        system_summary: ScannerSystemSummary,
        machine_hash: Option<&str>,
    ) -> Result<(), String> {
        let body = IngestConnectEvent {
            event_type: "connect",
            is_admin,
            machine_hash,
            system_summary,
        };
        self.post_json(&body).await
    }

    pub async fn send_progress_throttled(&self, payload: &ScannerProgressPayload, force: bool) {
        if !force {
            let mut guard = self.last_progress_sent.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if let Some(prev) = *guard {
                if now.duration_since(prev) < Duration::from_millis(PROGRESS_THROTTLE_MS) {
                    return;
                }
            }
            *guard = Some(now);
        } else if let Ok(mut guard) = self.last_progress_sent.lock() {
            *guard = Some(Instant::now());
        }

        let body = IngestProgressEvent {
            event_type: "progress",
            payload,
        };
        let _ = self.post_json(&body).await;
    }

    pub async fn send_report(&self, report: &ScannerReport) -> Result<(), String> {
        let body = IngestReportEvent {
            event_type: "report",
            report,
        };
        match self.post_json(&body).await {
            Ok(()) => Ok(()),
            Err(first_err) => {
                tokio::time::sleep(Duration::from_millis(800)).await;
                self.post_json(&body)
                    .await
                    .map_err(|second_err| format!("{first_err}; повтор: {second_err}"))
            }
        }
    }

    async fn post_json<T: Serialize + ?Sized>(&self, body: &T) -> Result<(), String> {
        let mut req = self
            .client
            .post(&self.ingest_url)
            .bearer_auth(&self.one_time_token);
        if let Some(ref sig) = self.trailer_sig {
            req = req
                .header("X-FunScan-Trailer-Sig", sig)
                .header("X-FunScan-Api-Base", &self.api_base_url);
        }
        let resp = req
            .json(body)
            .send()
            .await
            .map_err(|e| format!("Ошибка связи с сервером FT-GPT: {e}"))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let text = resp.text().await.unwrap_or_default();
        let api_msg = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .or_else(|| v.get("message"))
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string())
            });

        let detail = match status.as_u16() {
            300..=399 => api_msg.unwrap_or_else(|| {
                format!(
                    "Сервер вернул редирект HTTP {status}, перенаправления отключены в целях безопасности."
                )
            }),
            401 | 403 => api_msg.unwrap_or_else(|| {
                "Неверный или уже использованный одноразовый токен сессии.".to_string()
            }),
            404 => api_msg.unwrap_or_else(|| "Сессия проверки не найдена на сервере.".to_string()),
            410 => api_msg.unwrap_or_else(|| "Срок действия сессии проверки истёк.".to_string()),
            _ => api_msg.unwrap_or_else(|| format!("Сервер вернул статус HTTP {status}")),
        };
        Err(detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_pair_rejects_bare_code_and_accepts_full_key() {
        let err = parse_manual_pair("es3Sjsmx", "http://localhost:3001").unwrap_err();
        assert!(err.contains("код:fsk_"));

        let (code, token, api) =
            parse_manual_pair(" es3Sjsmx:fsk_test_key_99 ", "https://ft-gpt.su/").unwrap();
        assert_eq!(code, "es3Sjsmx");
        assert_eq!(token, "fsk_test_key_99");
        assert_eq!(api, "https://ft-gpt.su");
    }

    #[tokio::test]
    async fn post_json_sends_trailer_sig_headers_and_does_not_follow_redirects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let target_hit = Arc::new(AtomicBool::new(false));
        let target_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect target");
        let target_addr = target_listener.local_addr().unwrap();
        target_listener.set_nonblocking(true).unwrap();
        let target_hit_clone = Arc::clone(&target_hit);
        let target_stop = Arc::new(AtomicBool::new(false));
        let target_stop_clone = Arc::clone(&target_stop);
        let target_thread = std::thread::spawn(move || {
            while !target_stop_clone.load(Ordering::SeqCst) {
                if let Ok((mut stream, _)) = target_listener.accept() {
                    target_hit_clone.store(true, Ordering::SeqCst);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let server_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let server_addr = server_listener.local_addr().unwrap();
        let location = format!("http://{target_addr}/stolen");
        let server_thread = std::thread::spawn(move || {
            let (mut stream, _) = server_listener.accept().expect("accept request");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let raw_req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
            raw_req
        });

        let api_base = format!("http://{server_addr}");
        let http = build_http_client().expect("build http client");
        let client = TelemetryClient::new(http, &api_base, "es3Sjsmx", "fsk_secret_token_42")
            .expect("create client")
            .with_trailer_sig(Some("sig_hmac_abc123".to_string()));

        let err = client
            .send_connect(false, ScannerSystemSummary::default(), None)
            .await
            .expect_err("302 redirect must be rejected");
        assert!(err.contains("302"), "unexpected error: {err}");

        let captured = server_thread.join().expect("server thread");
        let lower = captured.to_ascii_lowercase();
        assert!(
            lower.contains("x-funscan-trailer-sig: sig_hmac_abc123"),
            "missing X-FunScan-Trailer-Sig header in:\n{captured}"
        );
        assert!(
            lower.contains(&format!("x-funscan-api-base: {}", api_base.to_ascii_lowercase())),
            "missing X-FunScan-Api-Base header in:\n{captured}"
        );

        std::thread::sleep(Duration::from_millis(50));
        target_stop.store(true, Ordering::SeqCst);
        let _ = target_thread.join();
        assert!(
            !target_hit.load(Ordering::SeqCst),
            "redirect target must NEVER be contacted"
        );
    }
}
