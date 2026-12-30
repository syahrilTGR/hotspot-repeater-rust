//! Protokol kontrol CLI <-> instance GUI yang sedang jalan
//! (named pipe di `win::control`). Satu baris perintah masuk,
//! balasan teks multi-baris keluar, baris pertama `OK` atau
//! `ERR <pesan>`. Logika murni di sini supaya teruji di Linux;
//! transport pipe-nya di sisi Windows.
//!
//! Kenapa IPC wajib: runtime Mode Router (DHCP/DNS/NAT) hidup di
//! proses GUI. CLI `start` proses terpisah yang langsung keluar
//! membunuh runtime-nya sendiri dan meninggalkan radio Started
//! tanpa DHCP/NAT (orphan buatan sendiri, klien stuck obtaining
//! IP). CLI `stop` proses terpisah tidak menghentikan runtime
//! GUI, dan pemulihan orphan GUI bisa menyalakan hotspot lagi
//! sesudahnya. Deploy yang andal butuh perintah masuk ke proses
//! pemilik runtime, bukan proses baru yang berebut.

/// Nama named pipe kontrol (tanpa prefix `\\.\pipe\`).
pub const PIPE_NAME: &str = "HotspotRepeaterControl";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlRequest {
    Start,
    Stop,
    Restart,
    Status,
    Quit,
}

impl ControlRequest {
    pub fn as_line(self) -> &'static str {
        match self {
            ControlRequest::Start => "start",
            ControlRequest::Stop => "stop",
            ControlRequest::Restart => "restart",
            ControlRequest::Status => "status",
            ControlRequest::Quit => "quit",
        }
    }

    pub fn parse(line: &str) -> Option<Self> {
        match line.trim().to_ascii_lowercase().as_str() {
            "start" => Some(ControlRequest::Start),
            "stop" => Some(ControlRequest::Stop),
            "restart" => Some(ControlRequest::Restart),
            "status" => Some(ControlRequest::Status),
            "quit" => Some(ControlRequest::Quit),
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
        ] {
            assert_eq!(ControlRequest::parse(req.as_line()), Some(req));
            assert_eq!(
                ControlRequest::parse(&format!("  {} \r\n", req.as_line().to_uppercase())),
                Some(req)
            );
        }
        assert_eq!(ControlRequest::parse("mulai"), None);
        assert_eq!(ControlRequest::parse(""), None);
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
