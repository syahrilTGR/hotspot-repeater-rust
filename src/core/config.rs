//! Konfigurasi aplikasi sebagai JSON di disk.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode { #[default] Router, Ics }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Language { Id, #[default] En }

/// Setting jaringan Mode Router, berlaku Start berikutnya.
/// Subnet selalu /24 dari gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouterNet {
    pub gateway: String,
    pub pool_start: String,
    pub pool_end: String,
    pub lease_secs: u32,
    /// DNS yang dibagikan ke klien (option 6). Sama dengan
    /// gateway = forwarder lokal app.
    pub dns: String,
}
impl Default for RouterNet {
    fn default() -> Self {
        Self {
            gateway: "192.168.50.1".into(),
            pool_start: "192.168.50.100".into(),
            pool_end: "192.168.50.200".into(),
            lease_secs: 86400,
            dns: "192.168.50.1".into(),
        }
    }
}
impl RouterNet {
    pub fn gateway_ip(&self) -> Option<std::net::Ipv4Addr> {
        self.gateway.parse().ok()
    }
    /// Validasi: gateway privat /24 host sah, pool di subnet sama
    /// di luar gateway/network/broadcast, start<=end, lease
    /// 5 menit..7 hari, DNS IPv4 sah.
    pub fn validate(&self) -> Result<(), String> {
        use std::net::Ipv4Addr;
        let gw: Ipv4Addr = self.gateway.parse()
            .map_err(|_| format!("gateway tidak valid: {}", self.gateway))?;
        if !gw.is_private() || gw.octets()[3] == 0 || gw.octets()[3] == 255 {
            return Err(format!("gateway harus IP privat host sah: {gw}"));
        }
        let start: Ipv4Addr = self.pool_start.parse()
            .map_err(|_| format!("pool start tidak valid: {}", self.pool_start))?;
        let end: Ipv4Addr = self.pool_end.parse()
            .map_err(|_| format!("pool end tidak valid: {}", self.pool_end))?;
        for (label, ip) in [("pool start", start), ("pool end", end)] {
            if ip.octets()[..3] != gw.octets()[..3]
                || ip.octets()[3] == 0 || ip.octets()[3] == 255 || ip == gw {
                return Err(format!("{label} harus di subnet gateway dan bukan gateway: {ip}"));
            }
        }
        if start > end {
            return Err("pool start harus <= pool end".into());
        }
        if !(300..=604800).contains(&self.lease_secs) {
            return Err("lease harus 300..604800 detik".into());
        }
        let _dns: Ipv4Addr = self.dns.parse()
            .map_err(|_| format!("DNS tidak valid: {}", self.dns))?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub mode: Mode,
    pub language: Language,
    pub ssid: String,
    pub passphrase: String,
    pub upstream_adapter: Option<String>,
    pub autostart: bool,
    pub auto_start_hotspot: bool,
    /// MAC ter-blacklist, format "AA-BB-CC-DD-EE-FF".
    pub blacklist: Vec<String>,
    /// MAC ter-pause: WiFi tetap nyambung + lease DHCP tetap,
    /// trafik NAT didrop sampai di-resume.
    pub paused: Vec<String>,
    /// Cegah Windows sleep selama Mode Router aktif.
    pub anti_sleep: bool,
    /// Matikan WLAN power saving (powercfg maksimum) saat Start.
    pub wlan_power_saving_off: bool,
    /// Notifikasi tray saat MAC baru dapat lease.
    pub notify_new_client: bool,
    /// Reboot otomatis bila upstream putus melewati ambang
    /// watchdog (cooldown anti-loop tetap berlaku).
    pub auto_reboot: bool,
    pub net: RouterNet,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: Mode::Router,
            language: Language::En,
            ssid: "HotspotKeluarga".into(),
            passphrase: String::new(),
            upstream_adapter: None,
            autostart: true,
            auto_start_hotspot: true,
            blacklist: Vec::new(),
            paused: Vec::new(),
            anti_sleep: true,
            wlan_power_saving_off: true,
            notify_new_client: true,
            auto_reboot: true,
            net: RouterNet::default(),
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "gagal membaca/menulis file konfigurasi: {e}"),
            Self::Json(e) => write!(f, "file konfigurasi bukan JSON valid: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Json(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for ConfigError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for ConfigError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

impl Config {
    /// File tidak ada -> konfigurasi default. JSON rusak -> error,
    /// tidak panic dan tidak diam-diam menimpa dengan default.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Config::default());
            }
            Err(e) => return Err(ConfigError::Io(e)),
        };
        Ok(serde_json::from_str(&text)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let text = serde_json::to_string_pretty(self)?;
        std::fs::write(path, text)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("hotspot-repeater-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("config.json")
    }

    fn cleanup(path: &PathBuf) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn save_then_load_round_trip() {
        let path = temp_path("round-trip");
        let cfg = Config {
            mode: Mode::Router,
            language: Language::Id,
            ssid: "RumahKeluarga".into(),
            passphrase: "kata-sandi-123".into(),
            upstream_adapter: Some("Wi-Fi".into()),
            autostart: false,
            auto_start_hotspot: false,
            blacklist: vec!["AA-BB-CC-DD-EE-FF".into()],
            paused: vec!["11-22-33-44-55-66".into()],
            anti_sleep: false,
            wlan_power_saving_off: false,
            notify_new_client: false,
            auto_reboot: false,
            net: RouterNet::default(),
        };
        cfg.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), cfg);
        cleanup(&path);
    }

    #[test]
    fn missing_file_gives_default() {
        let path = temp_path("missing").with_file_name("tidak-ada.json");
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.ssid, "HotspotKeluarga");
        assert!(cfg.autostart);
        assert!(cfg.auto_start_hotspot);
        assert_eq!(cfg, Config::default());
        cleanup(&path);
    }

    #[test]
    fn corrupt_json_is_error_not_panic() {
        let path = temp_path("corrupt");
        std::fs::write(&path, "{ini bukan json").unwrap();
        assert!(matches!(Config::load(&path), Err(ConfigError::Json(_))));
        cleanup(&path);
    }

    #[test]
    fn router_net_validation() {
        assert!(RouterNet::default().validate().is_ok());
        let mut net = RouterNet::default();
        net.pool_start = "192.168.51.100".into();
        assert!(net.validate().is_err());
        net = RouterNet::default();
        net.pool_start = "192.168.50.201".into();
        assert!(net.validate().is_err());
        net = RouterNet::default();
        net.lease_secs = 60;
        assert!(net.validate().is_err());
        net = RouterNet::default();
        net.dns = "bukan-ip".into();
        assert!(net.validate().is_err());
    }

    #[test]
    fn partial_json_fills_defaults() {
        let path = temp_path("partial");
        std::fs::write(&path, r#"{"ssid":"HanyaSsid"}"#).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.ssid, "HanyaSsid");
        assert!(cfg.autostart);
        assert!(cfg.auto_start_hotspot);
        cleanup(&path);
    }

    #[test]
    fn auto_reboot_default_on_old_config() {
        assert!(Config::default().auto_reboot);
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert!(cfg.auto_reboot);
        let cfg: Config = serde_json::from_str(r#"{"auto_reboot":false}"#).unwrap();
        assert!(!cfg.auto_reboot);
    }

    #[test]
    fn default_language_english_old_config_keeps_indonesian() {
        assert_eq!(Config::default().language, Language::En);
        let cfg: Config = serde_json::from_str(r#"{"language":"id"}"#).unwrap();
        assert_eq!(cfg.language, Language::Id);
    }
}
