//! API HTTP lokal untuk kontrol programatik (agent/skrip di
//! mesin yang sama). Logika murni di sini: parse request,
//! autentikasi bearer, routing ke [`ApiAction`], dan bentuk
//! JSON aman. Transport TCP ada di host Windows Service;
//! eksekusi aksinya di `host_control` lewat thread pemilik
//! runtime yang sama dengan pipe kontrol, jadi API tidak
//! pernah membuat runtime kedua.
//!
//! Keamanan: server hanya bind 127.0.0.1 (tidak pernah
//! 0.0.0.0), semua endpoint wajib `Authorization: Bearer
//! <token>`, token acak tersimpan di folder data service
//! (ProgramData, ACL SYSTEM+Administrators) dan tidak pernah
//! masuk log/respons. Config yang diekspos tidak membawa
//! passphrase hotspot maupun blob DPAPI kode voucher.

use super::clients::{format_mac, Client};
use super::config::{BandwidthLimit, Config};
use super::queuetree::{ClassCounter, QueueCounters, QueueTree, TrafficClass};
use super::schedule::NightSchedule;
use super::usage::{DailyUsage, DeviceUsageTotal};
use super::ytlimit::YoutubeLimit;
use serde_json::{json, Value};

/// Port tetap API lokal. Didokumentasikan di README; bind
/// selalu 127.0.0.1 saja.
pub const API_PORT: u16 = 47831;
/// Nama file token di folder data service.
pub const API_TOKEN_FILE: &str = "api-token.txt";

/// Subcommand CLI `api ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiCli {
    Token,
    RotateToken,
    Url,
}

impl ApiCli {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "token" => Some(Self::Token),
            "rotate-token" => Some(Self::RotateToken),
            "url" => Some(Self::Url),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ApiAction {
    Status,
    Clients,
    Usage { days: i64 },
    History { days: i64, from: Option<String>, to: Option<String> },
    Config,
    Start,
    Stop,
    Restart,
    Pause { mac: String },
    Resume { mac: String },
    Blacklist { mac: String, blacklisted: bool },
    Bandwidth(BandwidthLimit),
    QueueTree(QueueTree),
    Night { schedule: NightSchedule, remove: bool },
    Youtube { limit: YoutubeLimit, remove: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
}

impl ApiError {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }
    pub fn body_json(&self) -> Value {
        json!({ "ok": false, "error": self.message })
    }
}

/// Request HTTP terparse: method, path tanpa query, pasangan
/// query, header Authorization mentah, body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub authorization: Option<String>,
    pub body: String,
}

impl HttpRequest {
    pub fn query_get(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse request HTTP/1.1 sederhana. `head` adalah teks
/// sampai baris kosong pertama; body terpisah (Content-Length
/// ditangani transport). Header selain Authorization diabaikan.
pub fn parse_http_request(head: &str, body: &str) -> Result<HttpRequest, ApiError> {
    let mut lines = head.lines();
    let first = lines
        .next()
        .ok_or_else(|| ApiError::new(400, "empty request"))?;
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| ApiError::new(400, "missing method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| ApiError::new(400, "missing path"))?;
    let (path, query_text) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (target.to_string(), ""),
    };
    let query = query_text
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (k.to_string(), percent_decode(v)),
            None => (pair.to_string(), String::new()),
        })
        .collect();
    let mut authorization = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_string());
            }
        }
    }
    Ok(HttpRequest {
        method,
        path,
        query,
        authorization,
        body: body.to_string(),
    })
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("0");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Bearer token cocok? Perbandingan waktu-konstan terhadap
/// token tersimpan; token kosong tersimpan tidak pernah cocok
/// (fail-closed bila file token hilang/rusak).
pub fn bearer_authorized(authorization: Option<&str>, token: &str) -> bool {
    let token = token.trim();
    if token.len() < 32 {
        return false;
    }
    let Some(value) = authorization else { return false };
    let Some(presented) = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
    else {
        return false;
    };
    let presented = presented.trim().as_bytes();
    let expected = token.as_bytes();
    if presented.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in presented.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn body_json(req: &HttpRequest) -> Result<Value, ApiError> {
    if req.body.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&req.body)
        .map_err(|e| ApiError::new(400, format!("invalid JSON body: {e}")))
}

fn require_mac(body: &Value) -> Result<String, ApiError> {
    let mac = body
        .get("mac")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(400, "body needs {\"mac\": \"AA-BB-CC-DD-EE-FF\"}"))?;
    match super::clients::parse_mac(mac) {
        Some(bytes) => Ok(format_mac(bytes)),
        None => Err(ApiError::new(400, format!("invalid MAC: {mac}"))),
    }
}

fn days_param(req: &HttpRequest) -> Result<i64, ApiError> {
    match req.query_get("days") {
        None => Ok(7),
        Some(text) => text
            .parse::<i64>()
            .ok()
            .filter(|d| (1..=365).contains(d))
            .ok_or_else(|| ApiError::new(400, "days must be 1..365")),
    }
}

/// Routing murni request -> aksi. Method/path tidak dikenal
/// = 404/405, body tidak valid = 400; tidak ada aksi yang
/// dijalankan setengah.
pub fn route(req: &HttpRequest) -> Result<ApiAction, ApiError> {
    let path = req.path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    match (req.method.as_str(), path) {
        ("GET", "/api/v1/status") => Ok(ApiAction::Status),
        ("GET", "/api/v1/clients") => Ok(ApiAction::Clients),
        ("GET", "/api/v1/usage") => Ok(ApiAction::Usage { days: days_param(req)? }),
        ("GET", "/api/v1/history") => Ok(ApiAction::History {
            days: days_param(req)?,
            from: req.query_get("from").map(str::to_string),
            to: req.query_get("to").map(str::to_string),
        }),
        ("GET", "/api/v1/config") => Ok(ApiAction::Config),
        ("POST", "/api/v1/start") => Ok(ApiAction::Start),
        ("POST", "/api/v1/stop") => Ok(ApiAction::Stop),
        ("POST", "/api/v1/restart") => Ok(ApiAction::Restart),
        ("POST", "/api/v1/clients/pause") => {
            Ok(ApiAction::Pause { mac: require_mac(&body_json(req)?)? })
        }
        ("POST", "/api/v1/clients/resume") => {
            Ok(ApiAction::Resume { mac: require_mac(&body_json(req)?)? })
        }
        ("POST", "/api/v1/clients/blacklist") => {
            let body = body_json(req)?;
            let blacklisted = body
                .get("blacklisted")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            Ok(ApiAction::Blacklist { mac: require_mac(&body)?, blacklisted })
        }
        ("POST", "/api/v1/limits/bandwidth") => {
            let limit: BandwidthLimit = serde_json::from_value(body_json(req)?)
                .map_err(|e| ApiError::new(400, format!("invalid bandwidth limit: {e}")))?;
            limit
                .validate()
                .map_err(|e| ApiError::new(400, e))?;
            Ok(ApiAction::Bandwidth(limit))
        }
        ("POST", "/api/v1/limits/queue-tree") => {
            let queue: QueueTree = serde_json::from_value(body_json(req)?)
                .map_err(|e| ApiError::new(400, format!("invalid queue tree: {e}")))?;
            queue.validate().map_err(|e| ApiError::new(400, e))?;
            Ok(ApiAction::QueueTree(queue))
        }
        ("POST", "/api/v1/limits/night") => {
            let body = body_json(req)?;
            let remove = body.get("remove").and_then(Value::as_bool).unwrap_or(false);
            let schedule: NightSchedule = serde_json::from_value(body)
                .map_err(|e| ApiError::new(400, format!("invalid night schedule: {e}")))?;
            if !remove {
                schedule.validate().map_err(|e| ApiError::new(400, e))?;
            } else if schedule.mac_bytes().is_none() {
                return Err(ApiError::new(400, "invalid MAC"));
            }
            Ok(ApiAction::Night { schedule, remove })
        }
        ("POST", "/api/v1/limits/youtube") => {
            let body = body_json(req)?;
            let remove = body.get("remove").and_then(Value::as_bool).unwrap_or(false);
            let limit: YoutubeLimit = serde_json::from_value(body)
                .map_err(|e| ApiError::new(400, format!("invalid YouTube limit: {e}")))?;
            if !remove {
                limit.validate().map_err(|e| ApiError::new(400, e))?;
            } else if limit.mac_bytes().is_none() {
                return Err(ApiError::new(400, "invalid MAC"));
            }
            Ok(ApiAction::Youtube { limit, remove })
        }
        (_, "/api/v1/status")
        | (_, "/api/v1/clients")
        | (_, "/api/v1/usage")
        | (_, "/api/v1/history")
        | (_, "/api/v1/config")
        | (_, "/api/v1/start")
        | (_, "/api/v1/stop")
        | (_, "/api/v1/restart")
        | (_, "/api/v1/clients/pause")
        | (_, "/api/v1/clients/resume")
        | (_, "/api/v1/clients/blacklist")
        | (_, "/api/v1/limits/bandwidth")
        | (_, "/api/v1/limits/queue-tree")
        | (_, "/api/v1/limits/night")
        | (_, "/api/v1/limits/youtube") => {
            Err(ApiError::new(405, "method not allowed for this endpoint"))
        }
        _ => Err(ApiError::new(404, "unknown endpoint; see README Local API")),
    }
}

/// Config aman diekspos: tanpa passphrase hotspot, tanpa blob
/// DPAPI kode voucher. Keberadaannya saja yang dilaporkan.
pub fn safe_config_json(cfg: &Config) -> Value {
    json!({
        "mode": cfg.mode,
        "language": cfg.language,
        "ssid": cfg.ssid,
        "passphrase_set": !cfg.passphrase.is_empty(),
        "upstream_adapter": cfg.upstream_adapter,
        "autostart": cfg.autostart,
        "auto_start_hotspot": cfg.auto_start_hotspot,
        "blacklist": cfg.blacklist,
        "paused": cfg.paused,
        "night_schedules": cfg.night_schedules,
        "youtube_limits": cfg.youtube_limits,
        "anti_sleep": cfg.anti_sleep,
        "wlan_power_saving_off": cfg.wlan_power_saving_off,
        "notify_new_client": cfg.notify_new_client,
        "notify_upstream": cfg.notify_upstream,
        "auto_reboot": cfg.auto_reboot,
        "bandwidth": cfg.bandwidth_limit(),
        "queue_tree": cfg.queue_tree,
        "dns_mode": cfg.dns_mode,
        "ttl_normalize": cfg.ttl_normalize,
        "portal_monitor_enabled": cfg.portal_monitor_enabled,
        "portal_auto_login_enabled": cfg.portal_auto_login_enabled,
        "voucher_code_set": !cfg.voucher_code_dpapi.is_empty(),
        "portal_status_url": cfg.portal_status_url,
        "portal_login_url": cfg.portal_login_url,
        "net": cfg.net,
    })
}

fn class_counter_json(counter: &ClassCounter) -> Value {
    json!({
        "packets": counter.packets,
        "bytes": counter.bytes,
        "held_packets": counter.held_packets,
        "held_bytes": counter.held_bytes,
    })
}

/// Counter queue tree per kelas dua arah untuk status API:
/// bukti klasifikasi + prioritas dari angka. Kumulatif
/// sejak runtime Router mulai; `held_*` = paket/byte yang
/// ditahan policer queue tree (0 saat queue tree mati,
/// tapi paket lolos tetap terhitung per kelas).
pub fn queue_counters_json(counters: &QueueCounters) -> Value {
    let mut classes = serde_json::Map::new();
    for class in TrafficClass::ALL {
        let (up, down) = counters.class(class);
        classes.insert(
            class.name().to_string(),
            json!({
                "upload": class_counter_json(&up),
                "download": class_counter_json(&down),
            }),
        );
    }
    json!({
        "enabled": counters.enabled,
        "classes": classes,
    })
}

pub fn client_json(client: &Client) -> Value {
    json!({
        "ip": client.ip.to_string(),
        "mac": format_mac(client.mac),
        "hostname": client.hostname,
        "connected": client.connected,
        "lease_only": !client.connected,
        "upload_bytes": client.upload_bytes,
        "download_bytes": client.download_bytes,
        "today_upload_bytes": client.today_upload_bytes,
        "today_download_bytes": client.today_download_bytes,
        "blacklisted": client.blacklisted,
        "paused": client.paused,
        "night_schedule": client.night_schedule,
        "schedule_active": client.schedule_active,
        "youtube_limit": client.youtube_limit,
        "youtube_limited_remaining_secs": client.youtube_limited_remaining_secs,
        "youtube_used_today_minutes": client.youtube_used_today_minutes,
    })
}

pub fn usage_total_json(total: &DeviceUsageTotal) -> Value {
    json!({
        "mac": total.mac,
        "macs": total.macs,
        "hostname": total.hostname,
        "upload_bytes": total.upload_bytes,
        "download_bytes": total.download_bytes,
        "total_bytes": total.total_bytes(),
    })
}

pub fn history_row_json(row: &DailyUsage) -> Value {
    json!({
        "date": row.date.to_string(),
        "mac": row.mac,
        "macs": row.macs,
        "hostname": row.hostname,
        "upload_bytes": row.upload_bytes,
        "download_bytes": row.download_bytes,
        "total_bytes": row.total_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, target: &str, body: &str) -> HttpRequest {
        parse_http_request(
            &format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer x\r\n"),
            body,
        )
        .unwrap()
    }

    #[test]
    fn parse_request_query_and_auth() {
        let r = req("GET", "/api/v1/history?days=30&from=2026-12-01", "");
        assert_eq!(r.path, "/api/v1/history");
        assert_eq!(r.query_get("days"), Some("30"));
        assert_eq!(r.authorization.as_deref(), Some("Bearer x"));
        assert_eq!(
            route(&r).unwrap(),
            ApiAction::History {
                days: 30,
                from: Some("2026-12-01".into()),
                to: None
            }
        );
    }

    #[test]
    fn bearer_auth_fail_closed() {
        let token = "a".repeat(64);
        assert!(bearer_authorized(Some(&format!("Bearer {token}")), &token));
        assert!(!bearer_authorized(Some("Bearer salah"), &token));
        assert!(!bearer_authorized(None, &token));
        assert!(!bearer_authorized(Some(&format!("Bearer {token}")), ""));
        assert!(!bearer_authorized(Some(&format!("Bearer {token}")), "pendek"));
    }

    #[test]
    fn routes_mutations_validate_body() {
        assert_eq!(
            route(&req("POST", "/api/v1/clients/pause", r#"{"mac":"aa:bb:cc:dd:ee:ff"}"#))
                .unwrap(),
            ApiAction::Pause { mac: "AA-BB-CC-DD-EE-FF".into() }
        );
        assert_eq!(
            route(&req("POST", "/api/v1/clients/blacklist", r#"{"mac":"AA-BB-CC-DD-EE-FF","blacklisted":false}"#))
                .unwrap(),
            ApiAction::Blacklist { mac: "AA-BB-CC-DD-EE-FF".into(), blacklisted: false }
        );
        assert!(route(&req("POST", "/api/v1/clients/pause", "{}")).is_err());
        assert!(route(&req("POST", "/api/v1/clients/pause", "bukan json")).is_err());
        assert!(route(&req(
            "POST",
            "/api/v1/limits/bandwidth",
            r#"{"per_client_kbps":10,"total_kbps":0,"auto_fair":false}"#
        ))
        .is_err());
        assert!(route(&req(
            "POST",
            "/api/v1/limits/queue-tree",
            r#"{"enabled":true,"total_kbps":10000}"#
        ))
        .is_ok());
        assert!(route(&req(
            "POST",
            "/api/v1/limits/queue-tree",
            r#"{"enabled":true,"total_kbps":10}"#
        ))
        .is_err());
        // PCQ toggle lewat API: false tersimpan apa adanya,
        // tanpa field = true (config lama).
        match route(&req(
            "POST",
            "/api/v1/limits/queue-tree",
            r#"{"enabled":true,"total_kbps":8000,"pcq_enabled":false}"#
        )).unwrap() {
            ApiAction::QueueTree(q) => assert!(!q.pcq_enabled),
            other => panic!("{other:?}"),
        }
        match route(&req(
            "POST",
            "/api/v1/limits/queue-tree",
            r#"{"enabled":true,"total_kbps":8000}"#
        )).unwrap() {
            ApiAction::QueueTree(q) => assert!(q.pcq_enabled),
            other => panic!("{other:?}"),
        }
        assert!(route(&req(
            "POST",
            "/api/v1/limits/youtube",
            r#"{"mac":"AA-BB-CC-DD-EE-FF","session_minutes":30,"break_minutes":15,"daily_minutes":240}"#
        ))
        .is_ok());
        assert_eq!(route(&req("GET", "/api/v1/start", "")).unwrap_err().status, 405);
        assert_eq!(route(&req("GET", "/api/v1/tidak-ada", "")).unwrap_err().status, 404);
        assert!(route(&req("GET", "/api/v1/usage?days=9999", "")).is_err());
    }

    #[test]
    fn queue_counters_json_per_class_both_directions() {
        let mut counters = QueueCounters { enabled: true, ..Default::default() };
        counters.upload[TrafficClass::Game.index()] = ClassCounter {
            packets: 10,
            bytes: 5000,
            held_packets: 1,
            held_bytes: 500,
        };
        counters.download[TrafficClass::Youtube.index()] = ClassCounter {
            packets: 20,
            bytes: 30000,
            held_packets: 2,
            held_bytes: 3000,
        };
        let value = queue_counters_json(&counters);
        assert_eq!(value["enabled"], true);
        for name in ["call", "game", "browsing", "youtube", "download"] {
            assert!(value["classes"][name]["upload"]["bytes"].is_number(), "{name}");
            assert!(value["classes"][name]["download"]["held_bytes"].is_number(), "{name}");
        }
        assert_eq!(value["classes"]["game"]["upload"]["bytes"], 5000);
        assert_eq!(value["classes"]["game"]["upload"]["held_packets"], 1);
        assert_eq!(value["classes"]["youtube"]["download"]["bytes"], 30000);
        assert_eq!(value["classes"]["call"]["download"]["bytes"], 0);
    }

    #[test]
    fn safe_config_hides_secrets() {
        let mut cfg = Config::default();
        cfg.passphrase = "KataSandiRahasia".into();
        cfg.voucher_code_dpapi = "DEADBEEF".into();
        let text = safe_config_json(&cfg).to_string();
        assert!(!text.contains("KataSandiRahasia"));
        assert!(!text.contains("DEADBEEF"));
        assert!(text.contains("\"passphrase_set\":true"));
        assert!(text.contains("\"voucher_code_set\":true"));
    }
}
