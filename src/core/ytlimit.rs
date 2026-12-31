//! Limit durasi YouTube per perangkat: deteksi streaming
//! (domain DNS + SNI TLS + pola trafik googlevideo), timer
//! sesi + jeda + kuota harian, dan halaman captive lokal
//! "waktunya istirahat" saat limit tercapai.
//!
//! Logika murni tanpa API Windows supaya teruji di Linux:
//! service memasok waktu (epoch detik + tanggal lokal),
//! sinyal aktif per MAC, dan menerapkan pause NAT + captive
//! DNS/HTTP dari runtime Router.
//!
//! Semantik: timer hanya jalan selagi streaming terdeteksi
//! aktif. Sesi penuh -> jeda (seluruh internet device
//! di-pause). Kuota harian penuh -> pause sampai ganti
//! tanggal. Berhenti menonton >= 5 menit mereset sesi
//! (istirahat sukarela dihitung), kuota harian tetap.

use crate::core::clients::{format_mac, parse_mac};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const DEFAULT_SESSION_MINUTES: u32 = 30;
pub const DEFAULT_BREAK_MINUTES: u32 = 15;
pub const DEFAULT_DAILY_MINUTES: u32 = 240;
/// Idle sekian detik mereset timer sesi.
pub const IDLE_RESET_SECS: u64 = 300;
/// Sinyal DNS/SNI dianggap segar sekian detik.
pub const SIGNAL_FRESH_SECS: u64 = 20;
/// Byte googlevideo minimum per interval tick (~5 detik)
/// supaya dianggap streaming aktif, bukan sekadar buka app.
pub const STREAM_BYTES_PER_TICK: u64 = 50_000;

/// Limit YouTube satu perangkat (MAC). Entri parsial JSON
/// mengisi default 30/15/240 menit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct YoutubeLimit {
    pub mac: String,
    pub enabled: bool,
    pub session_minutes: u32,
    pub break_minutes: u32,
    pub daily_minutes: u32,
}

impl Default for YoutubeLimit {
    fn default() -> Self {
        Self {
            mac: String::new(),
            enabled: true,
            session_minutes: DEFAULT_SESSION_MINUTES,
            break_minutes: DEFAULT_BREAK_MINUTES,
            daily_minutes: DEFAULT_DAILY_MINUTES,
        }
    }
}

impl YoutubeLimit {
    pub fn mac_bytes(&self) -> Option<[u8; 6]> {
        parse_mac(&self.mac)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.mac_bytes().is_none() {
            return Err(format!("MAC limit YouTube tidak valid: {}", self.mac));
        }
        if !(1..=720).contains(&self.session_minutes) {
            return Err("sesi YouTube harus 1-720 menit".into());
        }
        if !(1..=720).contains(&self.break_minutes) {
            return Err("jeda YouTube harus 1-720 menit".into());
        }
        if !(1..=1440).contains(&self.daily_minutes) {
            return Err("kuota YouTube harian harus 1-1440 menit".into());
        }
        Ok(())
    }
    pub fn label(&self) -> String {
        format!(
            "{}/{}/{}m",
            self.session_minutes, self.break_minutes, self.daily_minutes
        )
    }
}

pub fn sanitized_youtube_limits(limits: &[YoutubeLimit]) -> Vec<YoutubeLimit> {
    let mut out: Vec<YoutubeLimit> = Vec::new();
    for limit in limits {
        if limit.validate().is_err() {
            continue;
        }
        let normalized = YoutubeLimit {
            mac: format_mac(limit.mac_bytes().unwrap()),
            ..limit.clone()
        };
        out.retain(|l: &YoutubeLimit| l.mac != normalized.mac);
        out.push(normalized);
    }
    out
}

/// Domain YouTube (termasuk subdomain): youtube.com,
/// youtu.be, youtube-nocookie.com, ytimg.com, ggpht.com,
/// googlevideo.com (CDN video), youtubei.googleapis.com
/// (API app). googleapis.com umum TIDAK ikut (terlalu luas).
pub fn is_youtube_domain(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const SUFFIXES: &[&str] = &[
        "youtube.com",
        "youtu.be",
        "youtube-nocookie.com",
        "ytimg.com",
        "ggpht.com",
        "googlevideo.com",
    ];
    if SUFFIXES
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
    {
        return true;
    }
    host == "youtubei.googleapis.com"
}

pub fn is_googlevideo_domain(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    host == "googlevideo.com" || host.ends_with(".googlevideo.com")
}

/// Parse qname + qtype pertanyaan pertama paket DNS.
pub fn parse_dns_question(packet: &[u8]) -> Option<(String, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]);
    if qd == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + len > packet.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[pos..pos + len]).into_owned());
        pos += len;
    }
    if pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    Some((labels.join("."), qtype))
}

/// Alamat A dari respons DNS (untuk mempelajari IP CDN
/// googlevideo dari jawaban query-nya sendiri).
pub fn parse_dns_a_records(packet: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if packet.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;
    let skip_name = |packet: &[u8], mut pos: usize| -> Option<usize> {
        loop {
            let len = *packet.get(pos)? as usize;
            pos += 1;
            if len == 0 {
                return Some(pos);
            }
            if len & 0xC0 == 0xC0 {
                return Some(pos + 1);
            }
            if len & 0xC0 != 0 {
                return None;
            }
            pos += len;
            if pos > packet.len() {
                return None;
            }
        }
    };
    for _ in 0..qd {
        let Some(next) = skip_name(packet, pos) else { return out };
        pos = next + 4;
        if pos > packet.len() {
            return out;
        }
    }
    for _ in 0..an {
        let Some(next) = skip_name(packet, pos) else { return out };
        pos = next;
        if pos + 10 > packet.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            return out;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(
                packet[pos],
                packet[pos + 1],
                packet[pos + 2],
                packet[pos + 3],
            ));
        }
        pos += rdlen;
    }
    out
}

/// Respons DNS captive: A -> gateway (halaman istirahat),
/// qtype lain NODATA (AAAA kosong memaksa IPv4 ke gateway).
pub fn captive_dns_response(query: &[u8], gateway: Ipv4Addr) -> Option<Vec<u8>> {
    let (_, qtype) = parse_dns_question(query)?;
    // Akhir pertanyaan: label + qtype/qclass.
    let mut pos = 12usize;
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        pos += len;
    }
    let question_end = pos + 4;
    if question_end > query.len() {
        return None;
    }
    let mut resp = Vec::with_capacity(question_end + 16);
    resp.extend_from_slice(&query[0..2]); // ID
    resp.extend_from_slice(&[0x81, 0x80]); // QR RD RA, no error
    resp.extend_from_slice(&[0, 1]); // QDCOUNT
    resp.extend_from_slice(if qtype == 1 { &[0, 1] } else { &[0, 0] });
    resp.extend_from_slice(&[0, 0, 0, 0]); // NS/AR
    resp.extend_from_slice(&query[12..question_end]);
    if qtype == 1 {
        resp.extend_from_slice(&[0xC0, 0x0C]); // pointer nama
        resp.extend_from_slice(&[0, 1, 0, 1]); // A IN
        resp.extend_from_slice(&30u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&[0, 4]);
        resp.extend_from_slice(&gateway.octets());
    }
    Some(resp)
}

/// SNI dari TLS ClientHello (payload TCP port 443).
pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 5 || payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let body = payload.get(5..5 + rec_len.min(payload.len() - 5))?;
    if body.len() < 4 || body[0] != 1 {
        return None;
    }
    let mut pos = 4usize; // handshake type + length
    pos += 2 + 32; // version + random
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_total = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(body.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > body.len() {
            return None;
        }
        if ext_type == 0 {
            // server_name: list len(2) type(1) name len(2) name
            let data = &body[pos..pos + ext_len];
            if data.len() < 5 || data[2] != 0 {
                return None;
            }
            let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
            let name = data.get(5..5 + name_len)?;
            return Some(String::from_utf8_lossy(name).into_owned());
        }
        pos += ext_len;
    }
    None
}

/// Sinyal deteksi bersama thread DNS/NAT runtime.
/// `captive` diisi service: IP ter-limit -> sisa detik,
/// dibaca DNS (belok ke gateway) + HTTP (halaman istirahat).
#[derive(Default)]
pub struct YtSignals {
    last_domain_signal: HashMap<Ipv4Addr, Instant>,
    googlevideo_ips: HashMap<Ipv4Addr, Instant>,
    /// IP remote -> kelas queue tree dari jawaban DNS
    /// (domain call/YouTube/unduhan yang dikenal).
    class_ips: HashMap<Ipv4Addr, (super::queuetree::TrafficClass, Instant)>,
    googlevideo_bytes: HashMap<Ipv4Addr, u64>,
    pub captive: HashMap<Ipv4Addr, u64>,
}

impl YtSignals {
    pub fn note_domain(&mut self, client: Ipv4Addr, host: &str) {
        if is_youtube_domain(host) {
            self.last_domain_signal.insert(client, Instant::now());
        }
    }
    pub fn note_dns_response(&mut self, qname: &str, response: &[u8]) {
        if let Some(class) = super::queuetree::classify_domain(qname) {
            let now = Instant::now();
            for ip in parse_dns_a_records(response) {
                self.class_ips.insert(ip, (class, now));
            }
            self.class_ips
                .retain(|_, (_, at)| at.elapsed() < Duration::from_secs(3600));
        }
        if is_googlevideo_domain(qname) {
            let now = Instant::now();
            for ip in parse_dns_a_records(response) {
                self.googlevideo_ips.insert(ip, now);
            }
            // Pangkas IP CDN basi (>1 jam) supaya map tidak tumbuh.
            self.googlevideo_ips
                .retain(|_, at| at.elapsed() < Duration::from_secs(3600));
        }
    }
    pub fn class_for_ip(&self, ip: Ipv4Addr) -> Option<super::queuetree::TrafficClass> {
        self.class_ips.get(&ip).map(|(class, _)| *class)
    }
    pub fn is_googlevideo_ip(&self, ip: Ipv4Addr) -> bool {
        self.googlevideo_ips.contains_key(&ip)
    }
    pub fn note_googlevideo_bytes(&mut self, client: Ipv4Addr, bytes: u64) {
        *self.googlevideo_bytes.entry(client).or_default() += bytes;
    }
    pub fn googlevideo_bytes_total(&self, client: Ipv4Addr) -> u64 {
        self.googlevideo_bytes.get(&client).copied().unwrap_or(0)
    }
    /// Streaming aktif: trafik googlevideo mengalir, atau
    /// sinyal DNS/SNI segar + download klien mengalir
    /// (buffering awal sebelum IP CDN terpetakan).
    pub fn streaming_active(
        &self,
        client: Ipv4Addr,
        googlevideo_delta: u64,
        download_delta: u64,
    ) -> bool {
        if googlevideo_delta >= STREAM_BYTES_PER_TICK {
            return true;
        }
        let fresh = self
            .last_domain_signal
            .get(&client)
            .map(|at| at.elapsed() <= Duration::from_secs(SIGNAL_FRESH_SECS))
            .unwrap_or(false);
        fresh && download_delta >= STREAM_BYTES_PER_TICK
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YtEvent {
    BreakStarted { remaining_secs: u64 },
    QuotaReached,
    Recovered,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct YtDeviceState {
    pub date: String,
    pub used_today_secs: u64,
    pub session_used_secs: u64,
    pub idle_secs: u64,
    /// Epoch detik jeda sesi berakhir (0 = tidak jeda).
    pub break_until: i64,
    /// Epoch detik kuota harian berakhir (0 = tidak).
    pub quota_until: i64,
}

impl YtDeviceState {
    pub fn limited_remaining(&self, now: i64) -> Option<u64> {
        let until = self.break_until.max(self.quota_until);
        if until > now {
            Some((until - now) as u64)
        } else {
            None
        }
    }
}

/// Tracker semua device ter-limit. Persisten lewat
/// serialize states (service menyimpan ke ytlimit.json).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct YtTracker {
    pub states: HashMap<String, YtDeviceState>,
}

impl YtTracker {
    /// Satu tick (~5 detik). `day_end_epoch` = tengah malam
    /// lokal berikutnya, batas kuota harian.
    pub fn observe(
        &mut self,
        limit: &YoutubeLimit,
        date: &str,
        now: i64,
        day_end_epoch: i64,
        active: bool,
        dt_secs: u64,
    ) -> Option<YtEvent> {
        if !limit.enabled {
            return None;
        }
        let key = format_mac(limit.mac_bytes()?);
        let state = self.states.entry(key).or_default();
        if state.date != date {
            *state = YtDeviceState {
                date: date.to_string(),
                ..Default::default()
            };
        }
        if state.limited_remaining(now).is_some() {
            return None;
        }
        if state.break_until != 0 || state.quota_until != 0 {
            state.break_until = 0;
            state.quota_until = 0;
            state.session_used_secs = 0;
            state.idle_secs = 0;
            // Pulih dari jeda/kuota: tick ini belum menghitung.
            return Some(YtEvent::Recovered);
        }
        if !active {
            state.idle_secs += dt_secs;
            if state.idle_secs >= IDLE_RESET_SECS {
                state.session_used_secs = 0;
            }
            return None;
        }
        state.idle_secs = 0;
        state.session_used_secs += dt_secs;
        state.used_today_secs += dt_secs;
        if state.used_today_secs >= limit.daily_minutes as u64 * 60 {
            state.quota_until = day_end_epoch;
            return Some(YtEvent::QuotaReached);
        }
        if state.session_used_secs >= limit.session_minutes as u64 * 60 {
            state.break_until = now + limit.break_minutes as i64 * 60;
            return Some(YtEvent::BreakStarted {
                remaining_secs: limit.break_minutes as u64 * 60,
            });
        }
        None
    }

    pub fn state_for(&self, mac: [u8; 6]) -> Option<&YtDeviceState> {
        self.states.get(&format_mac(mac))
    }
}

/// Halaman captive istirahat (Bahasa Indonesia, untuk anak
/// + orang tua). Auto-refresh supaya sisa waktu bergerak
/// dan halaman pulih sendiri sesudah jeda.
pub fn captive_page_html(remaining_secs: u64) -> String {
    let minutes = remaining_secs.div_ceil(60);
    format!(
        "<!DOCTYPE html><html lang=\"id\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta http-equiv=\"refresh\" content=\"30\">\
<title>Waktunya Istirahat</title>\
<style>body{{font-family:sans-serif;background:#fff8e1;color:#4e342e;\
display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}}\
.card{{text-align:center;padding:2rem}}\
h1{{font-size:2.2rem;margin:.5rem 0}}p{{font-size:1.2rem}}</style></head>\
<body><div class=\"card\"><div style=\"font-size:4rem\">&#127769;</div>\
<h1>Waktunya Istirahat</h1>\
<p>Nontonnya sudah cukup untuk sekarang.</p>\
<p>Boleh nonton lagi dalam <strong>{minutes} menit</strong>.</p>\
</div></body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_limit() -> YoutubeLimit {
        YoutubeLimit {
            mac: "AA-BB-CC-DD-EE-FF".into(),
            enabled: true,
            session_minutes: 30,
            break_minutes: 15,
            daily_minutes: 240,
        }
    }

    #[test]
    fn domains() {
        assert!(is_youtube_domain("www.youtube.com"));
        assert!(is_youtube_domain("rr1---sn.googlevideo.com"));
        assert!(is_youtube_domain("youtubei.googleapis.com"));
        assert!(is_youtube_domain("i.ytimg.com"));
        assert!(!is_youtube_domain("www.googleapis.com"));
        assert!(!is_youtube_domain("notyoutube.com"));
        assert!(!is_youtube_domain("youtube.com.evil.example"));
    }

    #[test]
    fn dns_question_and_captive() {
        // Query A www.youtube.com
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["www", "youtube", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        let (name, qtype) = parse_dns_question(&q).unwrap();
        assert_eq!(name, "www.youtube.com");
        assert_eq!(qtype, 1);
        let resp = captive_dns_response(&q, Ipv4Addr::new(192, 168, 50, 1)).unwrap();
        assert_eq!(parse_dns_a_records(&resp), vec![Ipv4Addr::new(192, 168, 50, 1)]);
    }

    #[test]
    fn session_break_recover() {
        let mut tracker = YtTracker::default();
        let limit = test_limit();
        // 30 menit aktif dalam tick 60 detik.
        let mut event = None;
        for i in 0..30 {
            event = tracker.observe(&limit, "2026-12-31", 1000 + i * 60, 99999, true, 60);
        }
        assert_eq!(
            event,
            Some(YtEvent::BreakStarted { remaining_secs: 900 })
        );
        let mac = limit.mac_bytes().unwrap();
        assert!(tracker.state_for(mac).unwrap().limited_remaining(2800).is_some());
        // Selama jeda tidak ada event; sesudah jeda pulih.
        assert_eq!(tracker.observe(&limit, "2026-12-31", 3000, 99999, true, 60), None);
        let after = 1000 + 29 * 60 + 900;
        assert_eq!(
            tracker.observe(&limit, "2026-12-31", after, 99999, false, 5),
            Some(YtEvent::Recovered)
        );
    }

    #[test]
    fn quota_and_idle_reset() {
        let mut tracker = YtTracker::default();
        let mut limit = test_limit();
        limit.session_minutes = 720;
        limit.daily_minutes = 60;
        let mut event = None;
        for i in 0..60 {
            event = tracker.observe(&limit, "2026-12-31", i * 60, 86400, true, 60);
        }
        assert_eq!(event, Some(YtEvent::QuotaReached));
        // Ganti tanggal: reset total.
        assert_eq!(tracker.observe(&limit, "2027-01-01", 90000, 172800, true, 60), None);
        let mac = limit.mac_bytes().unwrap();
        assert_eq!(tracker.state_for(mac).unwrap().used_today_secs, 60);
        // Idle 5 menit mereset sesi.
        let mut tracker = YtTracker::default();
        let limit = test_limit();
        tracker.observe(&limit, "2026-12-31", 0, 86400, true, 600);
        tracker.observe(&limit, "2026-12-31", 600, 86400, false, 300);
        assert_eq!(
            tracker.state_for(mac).unwrap().session_used_secs,
            0
        );
    }

    #[test]
    fn tls_sni() {
        // ClientHello minimal dengan SNI www.youtube.com.
        let name = b"www.youtube.com";
        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes());
        let sni_data_len = 2 + 1 + 2 + name.len();
        ext.extend_from_slice(&(sni_data_len as u16).to_be_bytes());
        ext.extend_from_slice(&((sni_data_len - 2) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        let mut body = vec![1u8, 0, 0, 0];
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0); // compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let hs_len = body.len() - 4;
        body[1] = (hs_len >> 16) as u8;
        body[2] = (hs_len >> 8) as u8;
        body[3] = hs_len as u8;
        let mut pkt = vec![0x16, 0x03, 0x01];
        pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&body);
        assert_eq!(parse_tls_sni(&pkt).as_deref(), Some("www.youtube.com"));
        assert_eq!(parse_tls_sni(&[0x17, 0x03, 0x03, 0, 0]), None);
    }

    #[test]
    fn signals_streaming() {
        let mut signals = YtSignals::default();
        let client = Ipv4Addr::new(192, 168, 50, 102);
        assert!(!signals.streaming_active(client, 0, 1_000_000));
        signals.note_domain(client, "www.youtube.com");
        assert!(signals.streaming_active(client, 0, 100_000));
        assert!(!signals.streaming_active(client, 0, 100));
        assert!(signals.streaming_active(client, 100_000, 0));
    }

    #[test]
    fn captive_page() {
        let html = captive_page_html(754);
        assert!(html.contains("Waktunya Istirahat"));
        assert!(html.contains("13 menit"));
    }
}
