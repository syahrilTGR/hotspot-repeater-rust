//! Konfigurasi aplikasi sebagai JSON di disk.

use crate::core::portal::parse_portal_url;
use crate::core::schedule::NightSchedule;
use crate::core::queuetree::QueueTree;
use crate::core::ytlimit::YoutubeLimit;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode { #[default] Router, Ics }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Language { Id, #[default] En }

/// Mode DNS forwarder Mode Router (Pengaturan).
///
/// - `Upstream` (bawaan, perilaku lama): race DNS adapter
///   upstream voucher dulu + fallback publik 1.1.1.1/8.8.8.8.
///   Aman untuk captive portal voucher.
/// - `Adblock`: HANYA AdGuard DNS 94.140.14.14/94.140.15.15.
/// - `Family`: HANYA Cloudflare for Families malware+dewasa
///   1.1.1.3/1.0.0.3 (pasangan se-policy; 1.1.1.2 hanya
///   malware, race melawannya membypass filter dewasa).
/// - `Custom`: IP eksplisit `net.dns` sendirian (perilaku lama
///   bila `net.dns` bukan gateway).
///
/// Mode terfilter sengaja TIDAK di-race dengan DNS upstream/
/// publik: satu jawaban tak-terfilter yang menang race membuat
/// filter tidak berlaku. Konsekuensinya portal login voucher
/// yang hanya menjawab lewat DNS-nya sendiri bisa tidak
/// muncul; login dulu dengan `Upstream`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    #[default]
    Upstream,
    Adblock,
    Family,
    Custom,
}

impl DnsMode {
    /// Urutan pilihan combobox Pengaturan.
    pub const ALL: [DnsMode; 4] = [
        DnsMode::Upstream,
        DnsMode::Adblock,
        DnsMode::Family,
        DnsMode::Custom,
    ];

    /// Mode efektif terhadap DNS eksplisit lama: config lama
    /// tanpa `dns_mode` (= Upstream) tapi `net.dns` bukan
    /// gateway dulu berarti "DNS eksplisit sendirian", jadi
    /// dibaca sebagai Custom supaya upgrade tidak diam-diam
    /// mengubah resolver. GUI menampilkan Custom untuk config
    /// seperti itu dan menulisnya eksplisit saat Simpan.
    pub fn effective(self, shared_dns: std::net::Ipv4Addr, gateway: std::net::Ipv4Addr) -> DnsMode {
        if self == DnsMode::Upstream && shared_dns != gateway {
            DnsMode::Custom
        } else {
            self
        }
    }
}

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

/// Batas bandwidth yang sah bila diisi (kbps = kilobit/detik).
/// Di bawah 64 kbps koneksi klien praktis mati (DNS/TCP ACK
/// ikut antre), di atas 1 Gbps tidak masuk akal untuk repeater
/// satu radio; keduanya hampir pasti salah ketik satuan.
pub const BANDWIDTH_MIN_KBPS: u32 = 64;
pub const BANDWIDTH_MAX_KBPS: u32 = 1_000_000;

/// Limit bandwidth Mode Router (NAT). `0` = mati/tanpa batas.
/// Limit berlaku per arah: bucket upload (SNAT) dan download
/// (DNAT) terpisah, masing-masing sebesar rate efektif, supaya
/// download besar tidak menghabiskan jatah ACK upload.
/// Auto-Fair membagi `total_kbps` rata ke klien yang aktif
/// (trafik NAT dalam jendela aktivitas terakhir); bila
/// `per_client_kbps` juga diisi, rate efektif adalah yang
/// lebih kecil dari keduanya (cap per klien tetap menang).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BandwidthLimit {
    pub per_client_kbps: u32,
    pub total_kbps: u32,
    pub auto_fair: bool,
}

impl BandwidthLimit {
    pub fn is_enabled(&self) -> bool {
        self.per_client_kbps > 0 || (self.auto_fair && self.total_kbps > 0)
    }

    pub fn validate(&self) -> Result<(), String> {
        for (label, kbps) in [
            ("bandwidth per klien", self.per_client_kbps),
            ("bandwidth total", self.total_kbps),
        ] {
            if kbps != 0 && !(BANDWIDTH_MIN_KBPS..=BANDWIDTH_MAX_KBPS).contains(&kbps) {
                return Err(format!(
                    "{label} harus 0 (mati) atau {BANDWIDTH_MIN_KBPS}..{BANDWIDTH_MAX_KBPS} kbps, bukan {kbps}"
                ));
            }
        }
        if self.auto_fair && self.total_kbps == 0 {
            return Err(
                "Auto-Fair butuh bandwidth total diisi (kbps), tidak bisa membagi 0".into(),
            );
        }
        Ok(())
    }

    /// Rate efektif satu klien satu arah (bit/detik), atau
    /// `None` bila tanpa batas. `active_clients` minimal 1
    /// (klien yang sedang mengirim paket itu sendiri).
    pub fn effective_rate_bps(&self, active_clients: usize) -> Option<u64> {
        let mut cap: Option<u64> = None;
        if self.per_client_kbps > 0 {
            cap = Some(self.per_client_kbps as u64 * 1000);
        }
        if self.auto_fair && self.total_kbps > 0 {
            let fair = self.total_kbps as u64 * 1000 / active_clients.max(1) as u64;
            cap = Some(cap.map_or(fair, |c| c.min(fair)));
        }
        cap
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
    /// Jadwal jam malam per MAC (enabled, start/end HH:MM
    /// lokal, boleh melewati tengah malam). Config lama tanpa
    /// field ini = kosong = tidak ada jadwal. Saat jendela
    /// aktif, MAC ikut ter-pause NAT (OR dengan `paused`),
    /// lease DHCP tetap utuh.
    pub night_schedules: Vec<NightSchedule>,
    /// Limit durasi YouTube per MAC (sesi/jeda/kuota harian
    /// menit). Config lama tanpa field ini = kosong. Limit
    /// tercapai: seluruh internet device di-pause NAT +
    /// halaman captive lokal waktunya istirahat.
    #[serde(default)]
    pub youtube_limits: Vec<YoutubeLimit>,
    /// Cegah Windows sleep selama Mode Router aktif.
    pub anti_sleep: bool,
    /// Matikan WLAN power saving (powercfg maksimum) saat Start.
    pub wlan_power_saving_off: bool,
    /// Notifikasi tray saat MAC baru dapat lease.
    pub notify_new_client: bool,
    /// Notifikasi tray saat upstream dinyatakan putus/pulih
    /// watchdog (terpisah dari klien baru: user boleh mematikan
    /// salah satu). Config lama tanpa field ini = true.
    pub notify_upstream: bool,
    /// Reboot otomatis bila upstream putus melewati ambang
    /// watchdog (cooldown anti-loop tetap berlaku).
    pub auto_reboot: bool,
    /// Limit bandwidth per klien (kbps, per arah), 0 = mati.
    pub bandwidth_per_client_kbps: u32,
    /// Total bandwidth (kbps, per arah) yang dibagi Auto-Fair,
    /// 0 = tidak diisi.
    pub bandwidth_total_kbps: u32,
    /// Bagi bandwidth total rata ke klien aktif secara dinamis.
    pub bandwidth_auto_fair: bool,
    /// Queue tree HTB kelas trafik (call/game/browsing/YouTube/
    /// unduhan) berbagi total per arah. Config lama tanpa
    /// field ini = mati, perilaku lama tidak berubah.
    #[serde(default)]
    pub queue_tree: QueueTree,
    /// Mode DNS forwarder; config lama tanpa field ini =
    /// Upstream (race DNS voucher + publik, perilaku lama).
    pub dns_mode: DnsMode,
    /// Normalisasi TTL paket NAT keluar (SNAT) ke 128, nilai
    /// bawaan Windows host sendiri, supaya trafik klien
    /// (Android/Linux TTL 64, Windows 128) tidak terlihat
    /// sebagai dua keluarga TTL dari satu sesi upstream.
    /// Config lama tanpa field ini = true (default nyala).
    /// Hanya Mode Router; ICS tidak melewati NAT kita.
    pub ttl_normalize: bool,
    /// Pantau sesi portal voucher MikroTik berkala dari
    /// service + login otomatis saat logout terdeteksi.
    /// Config lama tanpa field ini = mati.
    pub portal_monitor_enabled: bool,
    /// Login otomatis saat logout terdeteksi. Terpisah dari
    /// pantau: monitor boleh nyala untuk notifikasi saja.
    /// Config lama tanpa field ini = true (perilaku saat
    /// fitur pertama dibangun: pantau + login satu toggle).
    pub portal_auto_login_enabled: bool,
    /// Kode voucher terenkripsi DPAPI (machine scope, hex).
    /// TIDAK PERNAH plaintext: config.json ikut backup
    /// berputar, kode asli hanya di memori GUI/service.
    /// Kosong = pantau status saja, tanpa login otomatis.
    pub voucher_code_dpapi: String,
    /// URL cek status portal (diakses dari dalam jaringan
    /// voucher; halaman "Hi, <kode>" = sesi aktif).
    pub portal_status_url: String,
    /// URL login portal (form MikroTik, CHAP bila ada).
    pub portal_login_url: String,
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
            night_schedules: Vec::new(),
            youtube_limits: Vec::new(),
            anti_sleep: true,
            wlan_power_saving_off: true,
            notify_new_client: true,
            notify_upstream: true,
            auto_reboot: true,
            bandwidth_per_client_kbps: 0,
            bandwidth_total_kbps: 0,
            bandwidth_auto_fair: false,
            queue_tree: QueueTree::default(),
            dns_mode: DnsMode::Upstream,
            ttl_normalize: true,
            portal_monitor_enabled: false,
            portal_auto_login_enabled: true,
            voucher_code_dpapi: String::new(),
            portal_status_url: String::new(),
            portal_login_url: String::new(),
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

/// Kelompok config yang berubah di luar GUI (mis. lewat API
/// lokal) sejak bacaan terakhir. GUI polling file config tiap
/// snapshot dan hanya mengadopsi kelompok yang berubah, jadi
/// edit lokal yang belum disimpan tidak tertimpa nilai lama
/// service. Murni, diuji di Linux.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExternalConfigChanges {
    pub youtube_limits: bool,
    pub night_schedules: bool,
    pub queue_tree: bool,
    pub bandwidth: bool,
    pub portal: bool,
    pub network: bool,
    pub identity: bool,
    pub toggles: bool,
    pub lists: bool,
}

pub fn external_config_changes(old: &Config, new: &Config) -> ExternalConfigChanges {
    ExternalConfigChanges {
        youtube_limits: old.youtube_limits != new.youtube_limits,
        night_schedules: old.night_schedules != new.night_schedules,
        queue_tree: old.queue_tree != new.queue_tree,
        bandwidth: old.bandwidth_per_client_kbps != new.bandwidth_per_client_kbps
            || old.bandwidth_total_kbps != new.bandwidth_total_kbps
            || old.bandwidth_auto_fair != new.bandwidth_auto_fair,
        portal: old.portal_monitor_enabled != new.portal_monitor_enabled
            || old.portal_auto_login_enabled != new.portal_auto_login_enabled
            || old.portal_status_url != new.portal_status_url
            || old.portal_login_url != new.portal_login_url,
        network: old.net != new.net
            || old.dns_mode != new.dns_mode
            || old.upstream_adapter != new.upstream_adapter
            || old.mode != new.mode,
        identity: old.ssid != new.ssid || old.language != new.language,
        toggles: old.anti_sleep != new.anti_sleep
            || old.wlan_power_saving_off != new.wlan_power_saving_off
            || old.notify_new_client != new.notify_new_client
            || old.notify_upstream != new.notify_upstream
            || old.auto_reboot != new.auto_reboot
            || old.auto_start_hotspot != new.auto_start_hotspot
            || old.ttl_normalize != new.ttl_normalize,
        lists: old.blacklist != new.blacklist || old.paused != new.paused,
    }
}

impl Config {
    /// Salinan tanpa rahasia untuk perbandingan polling GUI:
    /// passphrase dan blob kode voucher tidak ikut dibandingkan
    /// maupun diadopsi dari bacaan berkala.
    pub fn sanitized_for_polling(&self) -> Config {
        let mut cfg = self.clone();
        cfg.passphrase.clear();
        cfg.voucher_code_dpapi.clear();
        cfg
    }

    pub fn bandwidth_limit(&self) -> BandwidthLimit {
        BandwidthLimit {
            per_client_kbps: self.bandwidth_per_client_kbps,
            total_kbps: self.bandwidth_total_kbps,
            auto_fair: self.bandwidth_auto_fair,
        }
    }

    /// URL portal wajib http:// sah (lihat core::portal).
    /// Default kosong (tidak ada portal bawaan): kosong hanya
    /// sah selama pantau mati; field terisi tetap divalidasi
    /// walau monitor mati supaya salah ketik ketahuan saat
    /// Simpan, bukan saat logout pertama. Config lama yang
    /// sudah terisi tidak diubah.
    pub fn validate_portal(&self) -> Result<(), String> {
        let mut parsed = Vec::new();
        for (label, url) in [
            ("URL status portal", &self.portal_status_url),
            ("URL login portal", &self.portal_login_url),
        ] {
            if url.trim().is_empty() {
                if self.portal_monitor_enabled {
                    return Err(format!(
                        "{label} wajib diisi bila pantau portal aktif"
                    ));
                }
            } else {
                parsed.push(
                    parse_portal_url(url)
                        .map_err(|e| format!("{label}: {e}"))?,
                );
            }
        }
        // Status + login wajib satu origin: target POST kode
        // voucher terkunci ke origin yang sama dengan halaman
        // status yang dipantau.
        if parsed.len() == 2 && !parsed[0].same_origin(&parsed[1]) {
            return Err(
                "URL status dan login portal harus satu origin (host+port sama)"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn validate_bandwidth(&self) -> Result<(), String> {
        self.bandwidth_limit().validate()?;
        self.queue_tree.validate()
    }

    /// Mode DNS efektif (lihat `DnsMode::effective`): DNS
    /// eksplisit lama tanpa `dns_mode` tetap dihormati.
    pub fn effective_dns_mode(&self) -> DnsMode {
        let gateway = self
            .net
            .gateway_ip()
            .unwrap_or(std::net::Ipv4Addr::new(192, 168, 50, 1));
        let shared = self.net.dns.parse().unwrap_or(gateway);
        self.dns_mode.effective(shared, gateway)
    }

    /// `RouterNet` untuk runtime: kecuali Custom, DNS yang
    /// dibagikan DHCP ke klien adalah gateway (forwarder
    /// lokal yang menerapkan mode terpilih), bukan sisa IP
    /// eksplisit lama yang membypass forwarder/filter.
    pub fn router_net_for_runtime(&self) -> RouterNet {
        let mut net = self.net.clone();
        if self.effective_dns_mode() != DnsMode::Custom {
            net.dns = net.gateway.clone();
        }
        net
    }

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
        let mut cfg: Config = serde_json::from_str(&text)?;
        // Config lama sebelum kelas game queue tree: field
        // game_share_pct belum ada, seimbangkan share ke
        // default baru (enabled/total tetap, queue tetap
        // nyala bila sebelumnya nyala).
        let legacy_queue = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v.get("queue_tree").cloned())
            .is_some_and(|q| q.get("game_share_pct").is_none());
        if legacy_queue {
            cfg.queue_tree.migrate_legacy_shares();
        }
        Ok(cfg)
    }

    /// Simpan config: backup berputar dulu (lihat
    /// [`rotate_config_backup`]), lalu tulis atomik lewat
    /// file sementara + rename supaya mati listrik di tengah
    /// tulis tidak meninggalkan config.json setengah jadi.
    /// Isi yang sama persis dengan file sekarang tidak
    /// menulis apa pun dan tidak memutar backup — save
    /// dipanggil tiap checkbox berubah, rotasi tanpa
    /// perubahan hanya akan menghabiskan riwayat backup.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let text = serde_json::to_string_pretty(self)?;
        if std::fs::read_to_string(path).ok().as_deref() == Some(text.as_str()) {
            return Ok(());
        }
        rotate_config_backup(path)?;
        let tmp = path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Jumlah backup config yang dipertahankan:
/// `config.json.bak` (terbaru) sampai `config.json.bak.4`.
pub const CONFIG_BACKUP_KEEP: usize = 5;

fn config_backup_path(path: &Path, index: usize) -> std::path::PathBuf {
    if index == 0 {
        path.with_extension("json.bak")
    } else {
        path.with_extension(format!("json.bak.{index}"))
    }
}

/// Putar backup config sebelum `path` ditimpa: backup lama
/// bergeser satu nomor (yang tertua dibuang), isi `path`
/// sekarang disalin ke `.bak`. File belum ada / kosong =
/// tidak ada yang perlu dibackup. Isi yang sudah sama dengan
/// `.bak` tidak memutar lagi, supaya save/launch berulang
/// tanpa perubahan tidak menghabiskan riwayat.
///
/// Error diteruskan ke pemanggil dan config TIDAK ditimpa:
/// backup yang gagal diam-diam lebih buruk daripada save
/// yang gagal terlihat, dan folder app-data memang milik
/// user sendiri.
pub fn rotate_config_backup(path: &Path) -> Result<(), ConfigError> {
    let current = match std::fs::read(path) {
        Ok(bytes) if !bytes.is_empty() => bytes,
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ConfigError::Io(e)),
    };
    let newest = config_backup_path(path, 0);
    if std::fs::read(&newest).ok().as_deref() == Some(current.as_slice()) {
        return Ok(());
    }
    // Geser dari yang tertua: .bak.3 -> .bak.4, ..., .bak -> .bak.1.
    for index in (0..CONFIG_BACKUP_KEEP - 1).rev() {
        let from = config_backup_path(path, index);
        let to = config_backup_path(path, index + 1);
        if from.exists() {
            std::fs::rename(&from, &to)?;
        }
    }
    std::fs::write(&newest, &current)?;
    Ok(())
}

/// Backup config saat aplikasi mulai: jaring pengaman bila
/// config diubah/diutak-atik di luar aplikasi sejak launch
/// terakhir. Tanpa perubahan sejak backup terakhir ini
/// no-op (lihat dedupe di [`rotate_config_backup`]).
pub fn backup_config_on_start(path: &Path) -> Result<(), ConfigError> {
    rotate_config_backup(path)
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
    fn external_changes_only_report_changed_groups() {
        let old = Config::default();
        assert_eq!(
            external_config_changes(&old, &old.clone()),
            ExternalConfigChanges::default()
        );
        // Jeda YouTube 15 -> 30 lewat API: hanya kelompok
        // youtube_limits yang berubah.
        let mut new = old.clone();
        new.youtube_limits.push(crate::core::ytlimit::YoutubeLimit {
            mac: "AA-BB-CC-DD-EE-FF".into(),
            enabled: true,
            session_minutes: 30,
            break_minutes: 30,
            daily_minutes: 180,
        });
        let changes = external_config_changes(&old, &new);
        assert!(changes.youtube_limits);
        assert!(!changes.night_schedules && !changes.queue_tree);
        // Rahasia tidak ikut perbandingan polling.
        let mut secret = old.clone();
        secret.passphrase = "baru".into();
        secret.voucher_code_dpapi = "abcd".into();
        assert_eq!(
            external_config_changes(
                &old.sanitized_for_polling(),
                &secret.sanitized_for_polling()
            ),
            ExternalConfigChanges::default()
        );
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
            night_schedules: vec![NightSchedule {
                mac: "AA-BB-CC-DD-EE-FF".into(),
                enabled: true,
                start: "22:00".into(),
                end: "06:00".into(),
            }],
            youtube_limits: vec![YoutubeLimit {
                mac: "AA-BB-CC-DD-EE-FF".into(),
                enabled: true,
                session_minutes: 30,
                break_minutes: 15,
                daily_minutes: 240,
            }],
            anti_sleep: false,
            wlan_power_saving_off: false,
            notify_new_client: false,
            notify_upstream: false,
            auto_reboot: false,
            bandwidth_per_client_kbps: 2000,
            bandwidth_total_kbps: 10000,
            bandwidth_auto_fair: true,
            queue_tree: QueueTree { enabled: true, total_kbps: 10000, ..QueueTree::default() },
            dns_mode: DnsMode::Family,
            ttl_normalize: false,
            portal_monitor_enabled: true,
            portal_auto_login_enabled: false,
            voucher_code_dpapi: "deadbeef".into(),
            portal_status_url: "http://10.10.0.1/status".into(),
            portal_login_url: "http://10.10.0.1/login".into(),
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
    fn notify_upstream_default_on_old_config() {
        assert!(Config::default().notify_upstream);
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert!(cfg.notify_upstream);
        let cfg: Config = serde_json::from_str(r#"{"notify_upstream":false}"#).unwrap();
        assert!(!cfg.notify_upstream);
        // Terpisah dari notifikasi klien baru.
        assert!(cfg.notify_new_client);
    }

    #[test]
    fn ttl_normalize_default_on_old_config() {
        assert!(Config::default().ttl_normalize);
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert!(cfg.ttl_normalize);
        let cfg: Config =
            serde_json::from_str(r#"{"ttl_normalize":false}"#).unwrap();
        assert!(!cfg.ttl_normalize);
    }

    #[test]
    fn bandwidth_default_off_old_config() {
        // Config lama tanpa field bandwidth: mati, perilaku lama.
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.bandwidth_limit(), BandwidthLimit::default());
        assert!(!cfg.bandwidth_limit().is_enabled());
        assert!(cfg.validate_bandwidth().is_ok());
        assert_eq!(Config::default().bandwidth_limit().effective_rate_bps(3), None);
    }

    #[test]
    fn bandwidth_validation_bounds() {
        let ok = |per, total, fair| BandwidthLimit {
            per_client_kbps: per, total_kbps: total, auto_fair: fair,
        }.validate().is_ok();
        assert!(ok(0, 0, false));
        assert!(ok(64, 0, false));
        assert!(ok(1_000_000, 1_000_000, true));
        assert!(!ok(63, 0, false));
        assert!(!ok(1_000_001, 0, false));
        assert!(!ok(0, 10, false));
        // Auto-Fair tanpa total tidak bisa membagi apa pun.
        assert!(!ok(0, 0, true));
        assert!(!ok(2000, 0, true));
        assert!(ok(0, 10000, true));
    }

    #[test]
    fn bandwidth_effective_rate_fair_and_cap() {
        // Per klien saja: tetap berapa pun klien aktif.
        let per = BandwidthLimit { per_client_kbps: 2000, total_kbps: 0, auto_fair: false };
        assert_eq!(per.effective_rate_bps(1), Some(2_000_000));
        assert_eq!(per.effective_rate_bps(5), Some(2_000_000));
        // Auto-Fair saja: total dibagi rata klien aktif.
        let fair = BandwidthLimit { per_client_kbps: 0, total_kbps: 10000, auto_fair: true };
        assert_eq!(fair.effective_rate_bps(1), Some(10_000_000));
        assert_eq!(fair.effective_rate_bps(4), Some(2_500_000));
        assert_eq!(fair.effective_rate_bps(0), Some(10_000_000));
        // Keduanya: yang lebih kecil menang.
        let both = BandwidthLimit { per_client_kbps: 2000, total_kbps: 10000, auto_fair: true };
        assert_eq!(both.effective_rate_bps(1), Some(2_000_000));
        assert_eq!(both.effective_rate_bps(10), Some(1_000_000));
        // Total tanpa Auto-Fair bukan limit apa pun.
        let total_only = BandwidthLimit { per_client_kbps: 0, total_kbps: 10000, auto_fair: false };
        assert_eq!(total_only.effective_rate_bps(2), None);
        assert!(!total_only.is_enabled());
    }

    #[test]
    fn night_schedules_default_empty_old_config() {
        // Config lama tanpa field jadwal: kosong, perilaku lama.
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert!(cfg.night_schedules.is_empty());
        assert!(Config::default().night_schedules.is_empty());
        // Entri parsial mengisi default enabled + 22:00-06:00.
        let cfg: Config = serde_json::from_str(
            r#"{"night_schedules":[{"mac":"AA-BB-CC-DD-EE-01"}]}"#,
        )
        .unwrap();
        assert_eq!(cfg.night_schedules.len(), 1);
        assert!(cfg.night_schedules[0].enabled);
        assert_eq!(cfg.night_schedules[0].start, "22:00");
        assert_eq!(cfg.night_schedules[0].end, "06:00");
    }

    #[test]
    fn dns_mode_default_upstream_old_config() {
        // Config lama tanpa dns_mode: Upstream, perilaku lama.
        assert_eq!(Config::default().dns_mode, DnsMode::Upstream);
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.dns_mode, DnsMode::Upstream);
        assert_eq!(cfg.effective_dns_mode(), DnsMode::Upstream);
        for (json, mode) in [
            (r#"{"dns_mode":"upstream"}"#, DnsMode::Upstream),
            (r#"{"dns_mode":"adblock"}"#, DnsMode::Adblock),
            (r#"{"dns_mode":"family"}"#, DnsMode::Family),
            (r#"{"dns_mode":"custom"}"#, DnsMode::Custom),
        ] {
            let cfg: Config = serde_json::from_str(json).unwrap();
            assert_eq!(cfg.dns_mode, mode, "{json}");
        }
    }

    #[test]
    fn dns_mode_legacy_explicit_dns_stays_custom() {
        // Config lama: net.dns eksplisit tanpa dns_mode dulu
        // dihormati sendirian; upgrade tidak boleh mengubahnya
        // jadi race upstream diam-diam.
        let cfg: Config =
            serde_json::from_str(r#"{"net":{"dns":"94.140.14.14"}}"#).unwrap();
        assert_eq!(cfg.dns_mode, DnsMode::Upstream);
        assert_eq!(cfg.effective_dns_mode(), DnsMode::Custom);
        assert_eq!(cfg.router_net_for_runtime().dns, "94.140.14.14");
        // Mode terfilter menang atas sisa IP eksplisit: DHCP
        // membagikan gateway (forwarder), bukan IP lama.
        let cfg: Config = serde_json::from_str(
            r#"{"dns_mode":"adblock","net":{"dns":"8.8.8.8"}}"#,
        )
        .unwrap();
        assert_eq!(cfg.effective_dns_mode(), DnsMode::Adblock);
        assert_eq!(cfg.router_net_for_runtime().dns, cfg.net.gateway);
    }

    #[test]
    fn save_rotates_config_backups_and_keeps_five() {
        let path = temp_path("backup-rotation");
        let read = |p: &PathBuf| std::fs::read_to_string(p).unwrap();
        // Save pertama: belum ada file lama, belum ada backup.
        let mut cfg = Config::default();
        cfg.ssid = "Versi0".into();
        cfg.save(&path).unwrap();
        assert!(!config_backup_path(&path, 0).exists());
        // Tiap save berubah memutar: .bak = versi sebelumnya.
        for i in 1..=7 {
            cfg.ssid = format!("Versi{i}");
            cfg.save(&path).unwrap();
        }
        assert!(read(&path).contains("Versi7"));
        assert!(read(&config_backup_path(&path, 0)).contains("Versi6"));
        assert!(read(&config_backup_path(&path, 1)).contains("Versi5"));
        assert!(read(&config_backup_path(&path, 4)).contains("Versi2"));
        // Hanya 5 backup: .bak.5 tidak pernah ada, Versi0/1
        // sudah terbuang dari rotasi.
        assert!(!config_backup_path(&path, 5).exists());
        // Backup adalah config valid yang bisa di-load lagi.
        assert_eq!(
            Config::load(&config_backup_path(&path, 0)).unwrap().ssid,
            "Versi6"
        );
        cleanup(&path);
    }

    #[test]
    fn save_unchanged_and_start_backup_do_not_churn() {
        let path = temp_path("backup-no-churn");
        let mut cfg = Config::default();
        cfg.ssid = "Tetap".into();
        cfg.save(&path).unwrap();
        // Launch pertama sesudah config ada: backup dibuat.
        backup_config_on_start(&path).unwrap();
        let bak = config_backup_path(&path, 0);
        assert!(std::fs::read_to_string(&bak).unwrap().contains("Tetap"));
        // Launch + save berulang tanpa perubahan: tidak ada
        // rotasi, .bak.1 tidak muncul.
        backup_config_on_start(&path).unwrap();
        cfg.save(&path).unwrap();
        assert!(!config_backup_path(&path, 1).exists());
        // Config diubah di luar aplikasi: launch berikutnya
        // membackup isi baru itu, backup lama bergeser.
        std::fs::write(&path, r#"{"ssid":"DiubahManual"}"#).unwrap();
        backup_config_on_start(&path).unwrap();
        assert!(std::fs::read_to_string(&bak)
            .unwrap()
            .contains("DiubahManual"));
        assert!(std::fs::read_to_string(config_backup_path(&path, 1))
            .unwrap()
            .contains("Tetap"));
        cleanup(&path);
    }

    #[test]
    fn portal_defaults_old_config() {
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert!(!cfg.portal_monitor_enabled);
        assert!(cfg.portal_auto_login_enabled);
        assert!(cfg.voucher_code_dpapi.is_empty());
        assert!(cfg.portal_status_url.is_empty());
        assert!(cfg.portal_login_url.is_empty());
        assert!(cfg.validate_portal().is_ok());
        // Pantau aktif tanpa URL = wajib isi; config lama yang
        // sudah terisi tetap sah dan tidak diubah.
        let mut on = Config::default();
        on.portal_monitor_enabled = true;
        assert!(on.validate_portal().is_err());
        on.portal_status_url = "http://portal.example/status".into();
        on.portal_login_url = "http://portal.example/login".into();
        assert!(on.validate_portal().is_ok());
        let mut bad = Config::default();
        bad.portal_status_url = "https://portal.example/status".into();
        assert!(bad.validate_portal().is_err());
        // Beda origin status/login ditolak; localhost ditolak.
        let mut cross = Config::default();
        cross.portal_status_url = "http://portal.example/status".into();
        cross.portal_login_url = "http://evil.example/login".into();
        assert!(cross.validate_portal().is_err());
        cross.portal_login_url = "http://localhost/login".into();
        assert!(cross.validate_portal().is_err());
    }

    #[test]
    fn default_language_english_old_config_keeps_indonesian() {
        assert_eq!(Config::default().language, Language::En);
        let cfg: Config = serde_json::from_str(r#"{"language":"id"}"#).unwrap();
        assert_eq!(cfg.language, Language::Id);
    }
}

