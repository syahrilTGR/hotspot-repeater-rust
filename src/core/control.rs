//! Protokol kontrol CLI/GUI <-> pemilik runtime (named pipe di
//! `win::control`). Satu baris perintah masuk, balasan teks
//! multi-baris keluar, baris pertama `OK` atau `ERR <pesan>`.
//! Logika murni di sini supaya teruji di Linux; transport
//! pipe-nya di sisi Windows.
//!
//! Kenapa IPC wajib: runtime Mode Router (DHCP/DNS/NAT) hidup di
//! satu proses pemilik (service sejak fitur 6, GUI legacy bila
//! service tidak terpasang). CLI `start` proses terpisah yang
//! langsung keluar membunuh runtime-nya sendiri dan
//! meninggalkan radio Started tanpa DHCP/NAT (orphan buatan
//! sendiri, klien stuck obtaining IP). CLI `stop` proses
//! terpisah tidak menghentikan runtime pemilik, dan pemulihan
//! orphan pemilik bisa menyalakan hotspot lagi sesudahnya.
//! Deploy yang andal butuh perintah masuk ke proses pemilik
//! runtime, bukan proses baru yang berebut.
//!
//! Bentuk baris: `<verb>` atau `<verb> <payload-json-satu-baris>`.
//! Verb lama (start/stop/restart/status/quit) tidak berubah;
//! verb baru membawa snapshot/config/setting untuk GUI klien
//! service. Payload JSON tidak mengandung newline (serde_json
//! kompak), jadi satu baris tetap utuh.

use super::config::{BandwidthLimit, Config, DnsMode};
use super::schedule::NightSchedule;
use super::ytlimit::YoutubeLimit;
use std::net::Ipv4Addr;

/// Nama named pipe kontrol (tanpa prefix `\\.\pipe\`).
pub const PIPE_NAME: &str = "HotspotRepeaterControl";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlRequest {
    /// Start dari config tersimpan milik pemilik runtime.
    Start,
    Stop,
    Restart,
    Status,
    /// Legacy GUI: stop + GUI keluar. Service: stop hotspot
    /// saja, proses service tetap hidup (CLI yang menghentikan
    /// service lewat SCM bila memang mau exe bebas).
    Quit,
    /// Snapshot GUI lengkap sebagai JSON (termasuk klien,
    /// adapter, notifikasi tray yang mengantre). Menguras
    /// antrean notifikasi pemilik: hanya GUI klien yang boleh
    /// memanggil ini berkala, CLI status memakai `Status`.
    Snapshot,
    /// Start dengan config eksplisit dari GUI klien; pemilik
    /// menyimpannya ke config-nya (ProgramData untuk service)
    /// sebelum start, jadi setting GUI tidak split-brain.
    StartConfig(Config),
    /// Simpan config + terapkan setting hidup (blacklist,
    /// pause, jadwal, bandwidth, DNS, notifikasi, reboot)
    /// tanpa start/stop. Jalur tombol Simpan GUI klien.
    ApplyConfig(Config),
    SetAutostart(bool),
    SetBlacklist(Vec<String>),
    SetPaused(Vec<String>),
    SetAutoReboot(bool),
    SetNotifyUpstream(bool),
    SetBandwidth(BandwidthLimit),
    SetDnsMode(DnsMode, Ipv4Addr),
    SetNightSchedules(Vec<NightSchedule>),
    SetYoutubeLimits(Vec<YoutubeLimit>),
    /// Deploy `update`: exit service berikutnya mempertahankan
    /// radio broadcast + state running (runtime saja yang
    /// dilepas), service baru memulihkan orphan. Hanya service
    /// yang menghormati ini; GUI legacy menolak.
    PrepareUpdate,
}

impl ControlRequest {
    /// Kata kerja saja, untuk log/pesan timeout (payload config
    /// mengandung passphrase, tidak pernah ikut terlog).
    pub fn verb(&self) -> &'static str {
        match self {
            ControlRequest::Start => "start",
            ControlRequest::Stop => "stop",
            ControlRequest::Restart => "restart",
            ControlRequest::Status => "status",
            ControlRequest::Quit => "quit",
            ControlRequest::Snapshot => "snapshot",
            ControlRequest::StartConfig(_) => "start-config",
            ControlRequest::ApplyConfig(_) => "apply-config",
            ControlRequest::SetAutostart(_) => "set-autostart",
            ControlRequest::SetBlacklist(_) => "set-blacklist",
            ControlRequest::SetPaused(_) => "set-paused",
            ControlRequest::SetAutoReboot(_) => "set-auto-reboot",
            ControlRequest::SetNotifyUpstream(_) => "set-notify-upstream",
            ControlRequest::SetBandwidth(_) => "set-bandwidth",
            ControlRequest::SetDnsMode(_, _) => "set-dns-mode",
            ControlRequest::SetNightSchedules(_) => "set-night-schedules",
            ControlRequest::SetYoutubeLimits(_) => "set-youtube-limits",
            ControlRequest::PrepareUpdate => "prepare-update",
        }
    }

    pub fn as_line(&self) -> String {
        fn json<T: serde::Serialize>(verb: &str, payload: &T) -> String {
            // Serialisasi tipe-tipe ini tidak bisa gagal secara
            // realistis; fallback payload kosong akan ditolak
            // parse di seberang sebagai perintah tidak dikenal,
            // bukan diam-diam menjalankan verb tanpa payload.
            match serde_json::to_string(payload) {
                Ok(text) => format!("{verb} {text}"),
                Err(_) => format!("{verb} "),
            }
        }
        match self {
            ControlRequest::StartConfig(cfg) => json("start-config", cfg),
            ControlRequest::ApplyConfig(cfg) => json("apply-config", cfg),
            ControlRequest::SetAutostart(v) => json("set-autostart", v),
            ControlRequest::SetBlacklist(v) => json("set-blacklist", v),
            ControlRequest::SetPaused(v) => json("set-paused", v),
            ControlRequest::SetAutoReboot(v) => json("set-auto-reboot", v),
            ControlRequest::SetNotifyUpstream(v) => {
                json("set-notify-upstream", v)
            }
            ControlRequest::SetBandwidth(v) => json("set-bandwidth", v),
            ControlRequest::SetDnsMode(mode, ip) => {
                json("set-dns-mode", &(*mode, ip.to_string()))
            }
            ControlRequest::SetNightSchedules(v) => {
                json("set-night-schedules", v)
            }
            ControlRequest::SetYoutubeLimits(v) => {
                json("set-youtube-limits", v)
            }
            other => other.verb().to_string(),
        }
    }

    pub fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        let (verb, payload) = match line.split_once(char::is_whitespace) {
            Some((verb, payload)) => (verb, payload.trim()),
            None => (line, ""),
        };
        // Verb tidak peka huruf; payload JSON peka huruf dan
        // tidak boleh ikut di-lowercase (SSID/passphrase).
        match verb.to_ascii_lowercase().as_str() {
            "start" => Some(ControlRequest::Start),
            "stop" => Some(ControlRequest::Stop),
            "restart" => Some(ControlRequest::Restart),
            "status" => Some(ControlRequest::Status),
            "quit" => Some(ControlRequest::Quit),
            "snapshot" => Some(ControlRequest::Snapshot),
            "prepare-update" => Some(ControlRequest::PrepareUpdate),
            "start-config" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::StartConfig),
            "apply-config" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::ApplyConfig),
            "set-autostart" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::SetAutostart),
            "set-blacklist" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::SetBlacklist),
            "set-paused" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::SetPaused),
            "set-auto-reboot" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::SetAutoReboot),
            "set-notify-upstream" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::SetNotifyUpstream),
            "set-bandwidth" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::SetBandwidth),
            "set-dns-mode" => {
                let (mode, ip): (DnsMode, String) =
                    serde_json::from_str(payload).ok()?;
                Some(ControlRequest::SetDnsMode(mode, ip.parse().ok()?))
            }
            "set-night-schedules" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::SetNightSchedules),
            "set-youtube-limits" => serde_json::from_str(payload)
                .ok()
                .map(ControlRequest::SetYoutubeLimits),
            _ => None,
        }
    }
}

/// Balasan kontrol: sukses + badan teks (status ringkas), atau
/// gagal + pesan. Baris pertama selalu `OK`/`ERR ...` supaya CLI
/// bisa memutuskan exit code tanpa menebak isi badan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResponse {
    pub ok: bool,
    pub body: String,
}

impl ControlResponse {
    pub fn ok(body: impl Into<String>) -> Self {
        Self { ok: true, body: body.into() }
    }
    pub fn err(message: impl Into<String>) -> Self {
        Self { ok: false, body: message.into() }
    }
    pub fn encode(&self) -> String {
        if self.ok {
            if self.body.is_empty() {
                "OK\n".to_string()
            } else {
                format!("OK\n{}\n", self.body.trim_end())
            }
        } else {
            // Pesan error satu baris: newline di dalamnya diganti
            // spasi supaya baris pertama tetap utuh terbaca CLI.
            format!("ERR {}\n", self.body.replace(['\n', '\r'], " "))
        }
    }
    pub fn decode(text: &str) -> Self {
        let mut lines = text.lines();
        match lines.next() {
            Some("OK") => Self::ok(lines.collect::<Vec<_>>().join("\n")),
            Some(first) if first.starts_with("ERR ") => {
                Self::err(first[4..].to_string())
            }
            Some(first) => Self::err(format!("balasan kontrol tidak dikenal: {first}")),
            None => Self::err("balasan kontrol kosong"),
        }
    }
}

/// Keadaan hotspot dari tiga bukti: radio Hosted Network,
/// runtime DHCP/DNS/NAT di proses pemilik, dan state persisten
/// `running`. `HalfBroken` adalah pola lapangan 31 Des: radio
/// Started tanpa runtime (stuck IP/no internet) atau state
/// running tapi radio mati (deploy/reboot, GUI idle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// Radio Started + runtime hidup.
    Healthy,
    /// Radio mati, runtime tidak ada, state tidak menuntut nyala.
    Stopped,
    /// Setengah jadi: bukti-buktinya tidak sepakat.
    HalfBroken,
}

pub fn classify_health(
    radio_active: bool,
    runtime_alive: bool,
    persisted_running: bool,
) -> Health {
    match (radio_active, runtime_alive, persisted_running) {
        (true, true, _) => Health::Healthy,
        (false, false, false) => Health::Stopped,
        _ => Health::HalfBroken,
    }
}

/// Exit code CLI `status`: skrip deploy membedakan sehat, mati
/// bersih, dan setengah jadi tanpa parsing teks.
pub fn health_exit_code(health: Health) -> u8 {
    match health {
        Health::Healthy => 0,
        Health::Stopped => 1,
        Health::HalfBroken => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        for req in [
            ControlRequest::Start,
            ControlRequest::Stop,
            ControlRequest::Restart,
            ControlRequest::Status,
            ControlRequest::Quit,
            ControlRequest::Snapshot,
            ControlRequest::PrepareUpdate,
        ] {
            assert_eq!(ControlRequest::parse(&req.as_line()), Some(req.clone()));
            assert_eq!(
                ControlRequest::parse(&format!(
                    "  {} \r\n",
                    req.as_line().to_uppercase()
                )),
                Some(req)
            );
        }
        assert_eq!(ControlRequest::parse("mulai"), None);
        assert_eq!(ControlRequest::parse(""), None);
    }

    #[test]
    fn payload_request_roundtrip_preserves_case() {
        // Payload JSON peka huruf: SSID/passphrase tidak boleh
        // ikut di-lowercase bersama verb.
        let mut cfg = Config::default();
        cfg.ssid = "RumahKeluarga".into();
        cfg.passphrase = "KataSandiRahasia".into();
        for req in [
            ControlRequest::StartConfig(cfg.clone()),
            ControlRequest::ApplyConfig(cfg),
            ControlRequest::SetAutostart(true),
            ControlRequest::SetBlacklist(vec!["AA-BB-CC-DD-EE-FF".into()]),
            ControlRequest::SetPaused(vec![]),
            ControlRequest::SetAutoReboot(false),
            ControlRequest::SetNotifyUpstream(true),
            ControlRequest::SetBandwidth(BandwidthLimit {
                per_client_kbps: 2000,
                total_kbps: 10000,
                auto_fair: true,
            }),
            ControlRequest::SetDnsMode(
                DnsMode::Family,
                Ipv4Addr::new(192, 168, 50, 1),
            ),
            ControlRequest::SetNightSchedules(vec![NightSchedule {
                mac: "AA-BB-CC-DD-EE-FF".into(),
                enabled: true,
                start: "22:00".into(),
                end: "06:00".into(),
            }]),
        ] {
            let line = req.as_line();
            assert!(!line.contains('\n'), "payload harus satu baris: {line}");
            assert_eq!(ControlRequest::parse(&line), Some(req));
        }
        // Payload rusak / verb tanpa payload ditolak, bukan
        // dijalankan setengah.
        assert_eq!(ControlRequest::parse("start-config {rusak"), None);
        assert_eq!(ControlRequest::parse("start-config"), None);
        assert_eq!(ControlRequest::parse("set-autostart mungkin"), None);
    }

    #[test]
    fn response_roundtrip() {
        let ok = ControlResponse::ok("radio=Started\nruntime=hidup");
        assert_eq!(ControlResponse::decode(&ok.encode()), ok);
        let empty = ControlResponse::ok("");
        assert_eq!(ControlResponse::decode(&empty.encode()), empty);
        let err = ControlResponse::err("start gagal kode 87");
        assert_eq!(ControlResponse::decode(&err.encode()), err);
        // Error multi-baris tidak merusak baris pertama.
        let multi = ControlResponse::err("baris satu\nbaris dua");
        let decoded = ControlResponse::decode(&multi.encode());
        assert!(!decoded.ok);
        assert_eq!(decoded.body, "baris satu baris dua");
        assert!(!ControlResponse::decode("").ok);
        assert!(!ControlResponse::decode("???").ok);
    }

    #[test]
    fn health_classification() {
        assert_eq!(classify_health(true, true, true), Health::Healthy);
        assert_eq!(classify_health(false, false, false), Health::Stopped);
        // Radio Started tanpa runtime: orphan stuck IP.
        assert_eq!(classify_health(true, false, true), Health::HalfBroken);
        // State running tapi radio mati: sesudah deploy/reboot.
        assert_eq!(classify_health(false, false, true), Health::HalfBroken);
        // Runtime hidup tapi radio mati: runtime yatim.
        assert_eq!(classify_health(false, true, true), Health::HalfBroken);
        assert_eq!(health_exit_code(Health::Healthy), 0);
        assert_eq!(health_exit_code(Health::Stopped), 1);
        assert_eq!(health_exit_code(Health::HalfBroken), 2);
    }
}
