//! Glue Windows bersama CLI dan GUI: memiliki WinWlan/WinIcs,
//! state persisten, dan log; menjalankan start/stop/refresh/retry.
//!
//! Hanya ter-compile di Windows. Keputusan murninya (retry, pilih
//! upstream, merge indeks lama, persistensi) ada di `core::state`
//! dan teruji di Linux. Pemilik struct ini harus satu thread
//! (worker GUI / proses CLI): WinWlan/WinIcs tidak Sync dan COM
//! diinisialisasi di thread pemanggil.

use crate::core::clients::{
    filter_stale_foreign_clients, format_mac, mark_connected, new_client_macs, parse_mac,
    Client,
    Ipv4Subnet,
};
use crate::core::config::{
    backup_config_on_start, BandwidthLimit, Config, DnsMode, Mode,
};
use crate::core::usage::{
    device_name_key, LocalDate, UsageStore, UsageTracker, FLUSH_INTERVAL_SECS,
    RETENTION_DAYS,
};
use crate::core::schedule::{
    active_schedule_macs, effective_paused_macs, sanitized_schedules,
    schedule_transitions, NightSchedule,
};
use crate::core::watchdog::{
    dns_probe_query, dns_probe_response_ok, format_reboot_marker, parse_reboot_marker,
    parse_wlan_profile, reboot_allowed, UpstreamNotification, UpstreamNotifyTracker, Watchdog,
    WatchdogAction, REBOOT_AFTER_DOWN_CHECKS, REBOOT_COOLDOWN_SECS,
};
use crate::core::hotspot::{start_hotspot, start_hotspot_router, stop_hotspot, IcsSharing, WinError, WlanHostedNetwork};
use crate::core::portal::{
    login_backoff_secs, login_body, mask_code, parse_chap, parse_http_response,
    format_remaining, parse_portal_url, parse_status, resolve_redirect, HttpResponse,
    PortalStatus,
    PortalUrl, LOGIN_MAX_FAILED_ATTEMPTS, PORTAL_CHECK_SECS,
    PORTAL_STATUS_FETCH_SECS,
};
use crate::core::control::{classify_health, Health};
use crate::core::ytlimit::{
    sanitized_youtube_limits, YoutubeLimit, YtEvent, YtTracker,
};
use crate::core::queuetree::{QueueCounters, QueueTree};
use crate::core::service_mode::RuntimeOwner;
use crate::core::state::{
    block_sync_action, corrupt_quarantine_path, decide_retry, hotspot_subnet, merge_old_ics,
    pick_upstream, recovery_needed, reload_action, should_quarantine, stop_is_router,
    unresolved_quarantine_name, BlockSync, ReloadAction, AdapterChoice, AppPaths, Logger,
    PersistedState, RecoveryKind, RetryDecision,
};
use crate::win::{
    adapter_dns_servers, adapter_gateway, adapter_ipv4_address, adapter_ipv4_subnet, arp_clients, arp_foreign_clients, autostart_installed,
    hosted_adapter_index,
    install_autostart, is_admin, list_adapters, local_minutes_of_day, local_timestamp,
    remove_autostart,
    decrypt_voucher_code, disable_wlan_power_saving, local_date, run_quiet,
    AdapterInfo, AntiSleepGuard,
    RouterRuntime,
    SharingKind, WinIcs, WinWlan,
};
use std::time::Duration;

/// Snapshot keadaan untuk ditampilkan GUI (atau dicetak CLI).
/// Serialize/Deserialize: service mengirim snapshot ini sebagai
/// JSON lewat named pipe ke GUI klien (fitur 6); field baru
/// wajib punya default supaya GUI/service beda versi sesaat
/// (deploy) tidak saling menolak.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Snapshot {
    /// Pemilik runtime yang menghasilkan snapshot ini:
    /// "service" atau "gui" (kosong = snapshot lokal GUI yang
    /// belum terhubung / versi lama).
    pub owner: String,
    pub is_admin: bool,
    /// Hotspot dinyalakan aplikasi ini dan belum di-stop.
    pub running: bool,
    /// Ada yang bisa di-stop/di-restore (running, atau state
    /// tersimpan dari run sebelumnya yang belum dibersihkan).
    pub can_stop: bool,
    /// State hosted network mentah: 0 unavailable, 1 idle, 2 active.
    pub hotspot_state: Option<i32>,
    pub active_ssid: String,
    pub peers: u32,
    pub upstream_name: Option<String>,
    pub upstream_up: Option<bool>,
    /// Sharing ICS kita terkonfirmasi aktif (cache cek 30 detik;
    /// `None` = belum/tidak terbaca).
    pub sharing_active: Option<bool>,
    pub upstream_down: bool,
    pub hotspot_down: bool,
    pub adapters: Vec<AdapterInfo>,
    pub clients: Vec<Client>,
    pub autostart_installed: Option<bool>,
    /// state.json rusak/terkarantina belum terselesaikan: Start
    /// diblokir, Stop adalah jalur cleanup-nya.
    pub state_blocked: bool,
    /// State in-memory belum berhasil disimpan ke disk (save gagal,
    /// dicoba lagi tiap snapshot). Restore hanya ada di memori
    /// selama ini true; Quit tetap stop+restore dari memori.
    pub state_dirty: bool,
    pub info: Option<String>,
    pub last_error: Option<String>,
    /// Klien MAC baru yang mengantre untuk notifikasi tray.
    /// Hanya snapshot GUI (`snapshot()` / verb pipe `snapshot`)
    /// yang menguras antrean ini; tick internal service dan
    /// `status_summary` CLI tidak mencurinya.
    pub new_clients: Vec<String>,
    /// Balloon tray upstream yang jatuh tempo (putus/pulih/
    /// eskalasi reboot, sekali per transisi, debounce flap di
    /// tracker core). Antrean yang sama seperti `new_clients`:
    /// notifikasi yang terjadi selagi GUI tertutup tetap sampai
    /// saat GUI dibuka, dibatasi `PENDING_NOTIFICATION_CAP`.
    pub upstream_notifications: Vec<UpstreamNotification>,
    /// Pemulihan orphan otomatis belum selesai (percobaan
    /// gagal, menunggu retry berkala): GUI mengunci Start/Stop
    /// sampai pemulihan selesai/menyerah.
    pub recovering: bool,
    /// Runtime Router (DHCP/DNS/NAT) hidup di proses ini.
    /// Radio Started tanpa ini = setengah jadi (stuck IP).
    pub runtime_alive: bool,
    /// Pantau portal voucher aktif di config service.
    pub portal_monitor_enabled: bool,
    /// Sesi portal terakhir terbaca: Some(true) aktif,
    /// Some(false) logout, None belum terbaca/monitor mati.
    pub portal_logged_in: Option<bool>,
    /// Sisa waktu voucher terakhir terbaca dari halaman
    /// status, sudah dikurangi waktu sejak cek terakhir
    /// (hitung mundur lokal antar cek 60 detik).
    pub portal_remaining_secs: Option<u64>,
    /// Counter queue tree per kelas dua arah dari runtime
    /// Router (kumulatif sejak runtime mulai). Default
    /// nol/mati bila runtime tidak jalan atau service versi
    /// lama belum mengirimnya.
    pub queue_counters: QueueCounters,
}

/// Batas antrean notifikasi tray yang menunggu GUI. Service
/// jalan berbulan-bulan tanpa GUI; antrean tanpa batas adalah
/// kebocoran memori lambat. Yang tertua dibuang.
const PENDING_NOTIFICATION_CAP: usize = 32;

pub struct Service {
    paths: AppPaths,
    logger: Logger,
    /// Peran proses ini: pemilik runtime GUI legacy atau
    /// Windows Service. Menentukan snapshot.owner dan semantik
    /// autostart (task saja vs service+task).
    owner: RuntimeOwner,
    wlan: WinWlan,
    ics: WinIcs,
    router: Option<RouterRuntime>,
    blacklist: Vec<[u8; 6]>,
    paused: Vec<[u8; 6]>,
    /// Jadwal jam malam tersanitasi dari config/GUI.
    night_schedules: Vec<NightSchedule>,
    /// Limit durasi YouTube per MAC tersanitasi config/GUI.
    youtube_limits: Vec<YoutubeLimit>,
    /// State timer limit YouTube (persisten ytlimit.json).
    yt_tracker: YtTracker,
    yt_last_tick: std::time::Instant,
    /// Baseline delta download + byte googlevideo per MAC
    /// untuk deteksi streaming aktif antar tick.
    yt_prev_download: std::collections::HashMap<[u8; 6], u64>,
    yt_prev_googlevideo: std::collections::HashMap<[u8; 6], u64>,
    /// MAC yang jadwalnya sedang di dalam jendela (hasil tick
    /// terakhir); pembeda transisi untuk log + tanda GUI.
    schedule_active_macs: std::collections::HashSet<[u8; 6]>,
    bandwidth: BandwidthLimit,
    queue_tree: QueueTree,
    /// Normalisasi TTL SNAT ke 128 (default nyala, config
    /// `ttl_normalize`); diterapkan Start + apply live.
    ttl_normalize: bool,
    /// Mode DNS forwarder + DNS yang dibagikan ke klien
    /// (gateway kecuali Custom) dari Start/GUI terakhir;
    /// watchdog memakai ini, bukan membaca ulang config file
    /// yang bisa berbeda dari runtime hidup.
    dns_mode: DnsMode,
    dns_shared: std::net::Ipv4Addr,
    anti_sleep: Option<AntiSleepGuard>,
    known_client_macs: Option<std::collections::HashSet<[u8; 6]>>,
    /// Terakhir FORCERENEW per MAC klien subnet asing
    /// (throttle 60 detik supaya tidak membanjiri klien yang
    /// mengabaikannya).
    foreign_force_last: std::collections::HashMap<[u8; 6], std::time::Instant>,
    mode: Mode,
    persisted: Option<PersistedState>,
    running: bool,
    upstream_down: bool,
    /// Watchdog upstream: probe gateway/DNS berkala, deklarasi
    /// putus, reconnect profil Wi-Fi, update IP NAT.
    watchdog: Watchdog,
    /// Profil Wi-Fi tersimpan upstream, ditangkap selagi sehat
    /// untuk `netsh wlan connect` saat putus.
    wlan_profile: Option<String>,
    /// IP upstream terakhir yang dipakai NAT Router.
    upstream_ip: Option<std::net::Ipv4Addr>,
    /// Opsi config reboot otomatis eskalasi watchdog.
    auto_reboot: bool,
    /// Opsi config notifikasi tray upstream putus/pulih
    /// (terpisah dari klien baru). Diisi Start dari config +
    /// toggle GUI; GUI juga memeriksa flag-nya sendiri sebelum
    /// balloon, jadi adopsi state luar tanpa Start di proses
    /// ini tetap menghormati config.
    notify_upstream: bool,
    /// Penentu balloon upstream sekali-per-transisi +
    /// debounce flap (murni, teruji di core::watchdog).
    upstream_notify: UpstreamNotifyTracker,
    /// Balloon yang menunggu snapshot GUI berikutnya.
    pending_upstream_notifications: Vec<UpstreamNotification>,
    /// Nama klien baru yang menunggu snapshot GUI berikutnya.
    pending_new_clients: Vec<String>,
    /// Jam monotonik debounce flap notifikasi.
    notify_clock_start: std::time::Instant,
    hotspot_down: bool,
    sharing_active: Option<bool>,
    autostart_installed: Option<bool>,
    info: Option<String>,
    last_error: Option<String>,
    verified_initial_state: bool,
    /// Error load state.json yang belum terselesaikan (file korup
    /// dikarantina). Selama Some, Start diblokir supaya indeks
    /// restore di file korup tidak tertimpa; Stop cleanup yang
    /// menyelesaikannya.
    state_load_error: Option<String>,
    /// File korup terakhir yang dipindah ke path karantina ini.
    quarantined_state: Option<std::path::PathBuf>,
    /// State in-memory belum tersimpan ke disk (save sesudah start
    /// gagal). Selama true, reload TIDAK mengadopsi disk (itu
    /// membuang restore/running) melainkan mencoba save ulang.
    dirty_state: bool,
    save_error: Option<String>,
    /// Isi state.json terakhir yang kita kenal (hasil load/save/
    /// clear/adopsi kita), pembeda perubahan eksternal.
    last_disk_state: Option<PersistedState>,
    /// State hasil konstruksi/adopsi menunggu verifikasi terhadap
    /// status hotspot asli (dicoba lagi bila status_info gagal
    /// sesaat, bukan sekali lalu dilupakan).
    pending_state_verification: bool,
    /// Cek orphan launch sudah dilakukan (radio Started tapi
    /// runtime Router proses lama mati). Di-arm ulang bila state
    /// baru diadopsi dari disk selagi runtime kita tidak ada.
    orphan_check_done: bool,
    /// Pemulihan orphan terdeteksi tapi belum berhasil: dicoba
    /// lagi berkala terbatas, bukan tiap snapshot.
    orphan_recovery_pending: bool,
    orphan_attempts: u32,
    orphan_last_attempt: Option<std::time::Instant>,
    /// Stop yang sedang jalan adalah bagian pemulihan orphan,
    /// bukan Stop manual: pending retry tidak dibatalkan.
    in_orphan_recovery: bool,
    /// Jenis pemulihan yang sedang pending (radio nyangkut vs
    /// radio mati): menentukan Stop dulu atau Start langsung.
    orphan_kind: Option<RecoveryKind>,
    /// Store SQLite riwayat pemakaian harian. `None` bila
    /// database gagal dibuka (terlog sekali): hotspot tetap
    /// jalan, kolom hari ini hanya dari delta pending sesi ini.
    usage_store: Option<UsageStore>,
    /// Pengubah counter NAT sesi -> delta harian pending.
    usage_tracker: UsageTracker,
    usage_last_flush: std::time::Instant,
    /// Tanggal lokal terakhir terlihat snapshot: pergantian
    /// tanggal memicu flush + prune retensi.
    usage_last_date: Option<LocalDate>,
    /// Error riwayat sudah terlog (anti spam log tiap snapshot).
    usage_error_logged: bool,
    /// Pantau + login otomatis portal voucher MikroTik.
    portal: PortalMonitor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortalState {
    LoggedIn,
    LoggedOut,
    Unknown,
}

/// Keadaan pantau portal voucher di service. Kode voucher
/// hanya disimpan sebagai blob DPAPI config; plaintext hanya
/// sesaat di memori saat login otomatis dicoba.
#[derive(Debug, Clone)]
struct PortalMonitor {
    enabled: bool,
    auto_login: bool,
    code_dpapi: String,
    status_url: String,
    login_url: String,
    state: Option<PortalState>,
    remaining_secs: Option<u64>,
    remaining_at: Option<std::time::Instant>,
    last_check: Option<std::time::Instant>,
    /// Fetch halaman status penuh terakhir (berisi kode):
    /// jauh lebih jarang dari probe login murah.
    last_status_fetch: Option<std::time::Instant>,
    /// ACL folder data terverifikasi terkunci. False =
    /// fail-closed: kode DPAPI tidak dibuka, login otomatis
    /// tidak dicoba.
    acl_locked: bool,
    failed_attempts: u32,
    next_login_at: Option<std::time::Instant>,
    login_failed_notified: bool,
    error_logged: bool,
}

impl Default for PortalMonitor {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_login: true,
            code_dpapi: String::new(),
            status_url: String::new(),
            login_url: String::new(),
            state: None,
            remaining_secs: None,
            remaining_at: None,
            last_check: None,
            last_status_fetch: None,
            acl_locked: true,
            failed_attempts: 0,
            next_login_at: None,
            login_failed_notified: false,
            error_logged: false,
        }
    }
}

impl Service {
    pub fn new(paths: AppPaths) -> Self {
        let logger = Logger::new(paths.log.clone());
        let (persisted, load_error) = match PersistedState::load(&paths.state) {
            Ok(state) => (state, None),
            Err(e) => (None, Some(e)),
        };
        let installed = persisted.as_ref().and_then(|s| s.installed_ics);
        let persisted_mode = persisted.as_ref().and_then(|s| s.mode);
        let running = persisted.as_ref().map(|s| s.running).unwrap_or(false);
        let mut ics = WinIcs::with_installed(installed);
        ics.set_logger(logger.clone());
        // Backup config saat launch + buka riwayat pemakaian:
        // keduanya jaring pengaman, kegagalannya terlog tapi
        // tidak pernah memblokir hotspot.
        if let Err(e) = backup_config_on_start(&paths.config) {
            let _ = logger.log_at(
                &local_timestamp(),
                &format!("PERINGATAN backup config saat start gagal: {e}"),
            );
        }
        let usage_store = match UsageStore::open(&paths.usage) {
            Ok(mut store) => {
                match store.prune(local_date(), RETENTION_DAYS) {
                    Ok(deleted) if deleted > 0 => {
                        let _ = logger.log_at(
                            &local_timestamp(),
                            &format!(
                                "riwayat pemakaian: {deleted} baris lebih tua dari {RETENTION_DAYS} hari dihapus"
                            ),
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        let _ = logger.log_at(
                            &local_timestamp(),
                            &format!("PERINGATAN prune riwayat pemakaian gagal: {e}"),
                        );
                    }
                }
                Some(store)
            }
            Err(e) => {
                let _ = logger.log_at(
                    &local_timestamp(),
                    &format!(
                        "PERINGATAN riwayat pemakaian tidak tersedia: {e}"
                    ),
                );
                None
            }
        };
        let mut service = Self {
            paths,
            logger,
            owner: RuntimeOwner::Gui,
            wlan: WinWlan::new(),
            ics,
            router: None,
            blacklist: Vec::new(),
            paused: Vec::new(),
            night_schedules: Vec::new(),
            youtube_limits: Vec::new(),
            yt_tracker: YtTracker::default(),
            yt_last_tick: std::time::Instant::now(),
            yt_prev_download: std::collections::HashMap::new(),
            yt_prev_googlevideo: std::collections::HashMap::new(),
            schedule_active_macs: std::collections::HashSet::new(),
            bandwidth: BandwidthLimit::default(),
            queue_tree: QueueTree::default(),
            ttl_normalize: true,
            dns_mode: DnsMode::Upstream,
            dns_shared: crate::core::router::GATEWAY,
            anti_sleep: None,
            known_client_macs: None,
            foreign_force_last: std::collections::HashMap::new(),
            mode: persisted_mode.unwrap_or(Mode::Router),
            persisted,
            running,
            upstream_down: false,
            watchdog: Watchdog::default(),
            wlan_profile: None,
            upstream_ip: None,
            auto_reboot: true,
            notify_upstream: true,
            upstream_notify: UpstreamNotifyTracker::default(),
            pending_upstream_notifications: Vec::new(),
            pending_new_clients: Vec::new(),
            notify_clock_start: std::time::Instant::now(),
            hotspot_down: false,
            sharing_active: None,
            autostart_installed: None,
            info: None,
            last_error: load_error.clone(),
            verified_initial_state: false,
            state_load_error: load_error.clone(),
            quarantined_state: None,
            dirty_state: false,
            save_error: None,
            last_disk_state: None,
            pending_state_verification: true,
            orphan_check_done: false,
            orphan_recovery_pending: false,
            orphan_attempts: 0,
            orphan_last_attempt: None,
            in_orphan_recovery: false,
            orphan_kind: None,
            usage_store,
            usage_tracker: UsageTracker::new(),
            usage_last_flush: std::time::Instant::now(),
            usage_last_date: None,
            usage_error_logged: false,
            portal: PortalMonitor::default(),
        };
        service.last_disk_state = service.persisted.clone();
        // Timer limit YouTube lintas restart service/reboot:
        // kuota harian tidak reset hanya karena deploy.
        match std::fs::read_to_string(service.paths.dir.join("ytlimit.json")) {
            Ok(text) => match serde_json::from_str::<YtTracker>(&text) {
                Ok(tracker) => service.yt_tracker = tracker,
                Err(e) => service.log(&format!(
                    "PERINGATAN ytlimit.json tidak terbaca ({e}); timer YouTube mulai dari nol"
                )),
            },
            Err(_) => {}
        }
        // Jadwal jam malam dimuat sejak launch (bukan menunggu
        // Start) supaya tick snapshot + tanda GUI benar walau
        // hotspot belum jalan; Start memuat ulang dari config
        // yang dipakai start itu.
        match Config::load(&service.paths.config) {
            Ok(cfg) => {
                if !cfg.night_schedules.is_empty() {
                    service.set_night_schedules(cfg.night_schedules.clone());
                }
                if !cfg.youtube_limits.is_empty() {
                    service.set_youtube_limits(cfg.youtube_limits.clone());
                }
                service.set_portal_config(&cfg);
            }
            Err(e) => service.log(&format!(
                "jadwal jam malam tidak dimuat, config tidak terbaca: {e}"
            )),
        }
        if let Some(e) = load_error {
            service.log(&format!("state persisten tidak terbaca: {e}"));
            service.quarantine_corrupt_state();
        } else if let Some(name) = service.find_unresolved_quarantine() {
            // Karantina dari proses sebelumnya (mis. sebelum
            // restart-as-admin) yang belum dibersihkan lewat Stop:
            // blokir Start tetap berlaku lintas restart.
            let path = service.paths.dir.join(&name);
            let message = format!(
                "state.json rusak terkarantina di {} belum terselesaikan",
                path.display()
            );
            service.log(&message);
            service.state_load_error = Some(message.clone());
            service.last_error = Some(message);
            service.quarantined_state = Some(path);
        }
        if service.persisted.is_some() {
            service.log(&format!(
                "state tersimpan dimuat: running={} old_ics={:?} installed={:?}",
                service.running,
                service.persisted.as_ref().and_then(|s| s.old_ics_indices),
                installed
            ));
        }
        service
    }

    fn log(&self, message: &str) {
        let _ = self.logger.log_at(&local_timestamp(), message);
    }

    /// Tandai proses ini sebagai Windows Service (host
    /// `win_service`); bawaan GUI legacy.
    pub fn set_owner(&mut self, owner: RuntimeOwner) {
        self.owner = owner;
    }

    pub fn owner(&self) -> RuntimeOwner {
        self.owner
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    /// Simpan config ke file milik pemilik runtime lalu
    /// terapkan setting hidupnya. Jalur GUI klien service:
    /// config GUI tidak boleh split-brain dengan ProgramData
    /// yang dibaca service saat start berikutnya.
    pub fn save_and_apply_config(
        &mut self,
        cfg: &Config,
    ) -> Result<(), WinError> {
        // Validasi portal di service juga, bukan hanya GUI:
        // config lewat pipe tidak boleh melewati GUI.
        cfg.validate_portal().map_err(|e| {
            WinError::new("validasi portal", 0, e)
        })?;
        cfg.save(&self.paths.config).map_err(|e| {
            WinError::new("simpan config", 0, e.to_string())
        })?;
        self.apply_config_live(cfg);
        Ok(())
    }

    /// Terapkan setting config yang berlaku tanpa restart
    /// hotspot (pola toggle Pengaturan GUI). SSID/passphrase/
    /// upstream/mode jaringan tetap butuh Start berikutnya,
    /// persis seperti Simpan di GUI legacy.
    pub fn apply_config_live(&mut self, cfg: &Config) {
        self.set_blacklist(cfg.blacklist.clone());
        self.set_paused(cfg.paused.clone());
        self.set_night_schedules(cfg.night_schedules.clone());
        self.set_youtube_limits(cfg.youtube_limits.clone());
        self.set_bandwidth_limit(cfg.bandwidth_limit());
        self.set_queue_tree(cfg.queue_tree);
        self.set_ttl_normalize(cfg.ttl_normalize);
        let runtime_net = cfg.router_net_for_runtime();
        let shared_dns = runtime_net
            .dns
            .parse()
            .unwrap_or(crate::core::router::GATEWAY);
        self.set_dns_mode(cfg.effective_dns_mode(), shared_dns);
        self.set_auto_reboot(cfg.auto_reboot);
        self.set_notify_upstream(cfg.notify_upstream);
        self.set_portal_config(cfg);
    }

    /// Terapkan setting portal voucher. Perubahan mereset
    /// jadwal cek + backoff supaya setting baru langsung
    /// terbukti pada tick berikutnya; save berulang tanpa
    /// perubahan tidak mengulang log/cek.
    pub fn set_portal_config(&mut self, cfg: &Config) {
        let changed = self.portal.enabled != cfg.portal_monitor_enabled
            || self.portal.auto_login != cfg.portal_auto_login_enabled
            || self.portal.code_dpapi != cfg.voucher_code_dpapi
            || self.portal.status_url != cfg.portal_status_url
            || self.portal.login_url != cfg.portal_login_url;
        if !changed {
            return;
        }
        self.portal.enabled = cfg.portal_monitor_enabled;
        self.portal.auto_login = cfg.portal_auto_login_enabled;
        self.portal.code_dpapi = cfg.voucher_code_dpapi.clone();
        self.portal.status_url = cfg.portal_status_url.clone();
        self.portal.login_url = cfg.portal_login_url.clone();
        self.portal.state = None;
        self.portal.remaining_secs = None;
        self.portal.remaining_at = None;
        self.portal.last_check = None;
        self.portal.last_status_fetch = None;
        self.portal.failed_attempts = 0;
        self.portal.next_login_at = None;
        self.portal.login_failed_notified = false;
        self.portal.error_logged = false;
        self.log(&format!(
            "pantau portal voucher: {}, login otomatis {}, status {}, login {}, kode {}",
            if self.portal.enabled { "aktif" } else { "mati" },
            if self.portal.auto_login { "aktif" } else { "mati" },
            self.portal.status_url,
            self.portal.login_url,
            if self.portal.code_dpapi.is_empty() {
                "kosong (pantau saja)"
            } else {
                "terisi (DPAPI)"
            }
        ));
    }

    /// Hasil penguncian ACL folder data dari host service.
    /// Gagal kunci = fail-closed portal: login otomatis
    /// dimatikan sampai ACL terbukti terkunci.
    pub fn set_data_acl_locked(&mut self, locked: bool) {
        if self.portal.acl_locked != locked {
            self.portal.acl_locked = locked;
            self.log(&format!(
                "ACL folder data {}; login otomatis portal {}",
                if locked { "terkunci SYSTEM+Administrators" } else { "GAGAL dikunci" },
                if locked { "diizinkan" } else { "dimatikan (fail-closed)" }
            ));
        }
    }

    fn fail<T>(&mut self, context: &str, err: WinError) -> Result<T, WinError> {
        self.log(&format!("{context} GAGAL: {err}"));
        self.last_error = Some(err.to_string());
        Err(err)
    }

    fn require_admin(&mut self) -> Result<(), WinError> {
        if is_admin() {
            Ok(())
        } else {
            let err = WinError::new(
                "cek Administrator",
                5,
                "butuh hak Administrator. Gunakan tombol \"Restart as \
                 Administrator\" di GUI, atau jalankan dari Command \
                 Prompt/PowerShell \"Run as administrator\".",
            );
            self.fail("cek Administrator", err)
        }
    }

    /// Pindahkan state.json ke karantina (`state.json.corrupt[.N]`)
    /// HANYA bila isinya saat ini benar-benar korup, terlepas dari
    /// karantina/blokir sebelumnya: file korup kedua yang muncul
    /// selagi terblokir tetap dikarantina dengan nama unik, tidak
    /// pernah dihapus/ditimpa clear(). Mengembalikan true bila
    /// sesudah panggilan ini tidak ada file korup di state.json.
    fn quarantine_corrupt_state(&mut self) -> bool {
        let exists = self.paths.state.exists();
        let corrupt = exists && PersistedState::load(&self.paths.state).is_err();
        if !should_quarantine(exists, corrupt) {
            return !corrupt;
        }
        let target = corrupt_quarantine_path(&self.paths.state, |p| p.exists());
        match std::fs::rename(&self.paths.state, &target) {
            Ok(()) => {
                self.log(&format!(
                    "state.json rusak dikarantina ke {} (tidak ditimpa)",
                    target.display()
                ));
                self.quarantined_state = Some(target);
                true
            }
            Err(e) => {
                self.log(&format!(
                    "karantina state.json rusak ke {} GAGAL: {e}",
                    target.display()
                ));
                false
            }
        }
    }

    /// Sinkronkan blokir state korup dari disk, dua arah, setiap
    /// reload: CLI yang mengarantina saat GUI terbuka membuat GUI
    /// ikut memblokir Start; CLI yang menyelesaikan karantina lalu
    /// start valid membuka blokir basi GUI.
    fn sync_quarantine_block(&mut self) {
        let unresolved = self.find_unresolved_quarantine();
        let state_corrupt = self.paths.state.exists()
            && PersistedState::load(&self.paths.state).is_err();
        match block_sync_action(
            unresolved.is_some(),
            self.state_load_error.is_some(),
            state_corrupt,
        ) {
            BlockSync::Block => {
                if state_corrupt {
                    self.quarantine_corrupt_state();
                }
                let message = match self.find_unresolved_quarantine() {
                    Some(name) => format!(
                        "state.json rusak terkarantina di {} belum terselesaikan",
                        self.paths.dir.join(&name).display()
                    ),
                    None => "state.json rusak belum terselesaikan".to_string(),
                };
                self.log(&format!("blokir state korup dari disk: {message}"));
                self.state_load_error = Some(message.clone());
                self.last_error = Some(message);
                if let Some(name) = self.find_unresolved_quarantine() {
                    self.quarantined_state = Some(self.paths.dir.join(name));
                }
            }
            BlockSync::Unblock => {
                self.log(
                    "blokir state korup dibuka: karantina sudah                      terselesaikan dari disk (CLI/proses lain)",
                );
                self.state_load_error = None;
                self.quarantined_state = None;
                self.last_error = None;
                self.info = Some(
                    "Blokir state korup selesai dari proses lain.".to_string(),
                );
            }
            BlockSync::KeepBlocked => {
                if state_corrupt {
                    // File korup (baru) selagi terblokir: karantina
                    // juga, jangan biarkan clear() menghapusnya.
                    self.quarantine_corrupt_state();
                }
                if let Some(name) = unresolved {
                    self.quarantined_state = Some(self.paths.dir.join(name));
                }
            }
            BlockSync::KeepUnblocked => {}
        }
    }

    /// Coba simpan ulang state in-memory yang dirty. Sukses =
    /// dirty bersih dan error save hilang; gagal = dirty tetap,
    /// error ditampilkan terus sampai tersimpan.
    fn retry_save_state(&mut self) {
        let Some(state) = self.persisted.clone() else {
            self.dirty_state = false;
            return;
        };
        match state.save(&self.paths.state) {
            Ok(()) => {
                self.log("state persisten akhirnya tersimpan sesudah retry");
                self.dirty_state = false;
                self.save_error = None;
                self.last_error = None;
                self.last_disk_state = Some(state);
                self.info =
                    Some("State restore tersimpan ke disk.".to_string());
            }
            Err(e) => {
                self.log(&format!("retry simpan state GAGAL: {e}"));
                self.save_error = Some(e.clone());
                self.last_error = Some(format!(
                    "hotspot nyala, tapi state restore belum tersimpan: {e}"
                ));
            }
        }
    }

    /// Muat ulang state persisten dari disk. CLI dan GUI berbagi
    /// state.json: perubahan eksternal diadopsi, TAPI state
    /// in-memory yang dirty (save gagal) tidak pernah ditimpa
    /// adopsi — reload mencoba save ulang dan restore/running/
    /// can_stop tetap dari memori sampai tersimpan. Blokir
    /// karantina disinkronkan dari disk di sini juga. Mengembalikan
    /// true bila state adopsi berubah (perlu verifikasi ulang).
    fn reload_persisted(&mut self) -> bool {
        self.sync_quarantine_block();
        let disk = PersistedState::load(&self.paths.state);
        let (disk_corrupt, disk_state) = match &disk {
            Ok(state) => (false, state.clone()),
            Err(_) => (true, None),
        };
        let action = reload_action(
            self.dirty_state,
            disk_corrupt,
            !disk_corrupt && disk_state == self.persisted,
            !disk_corrupt && disk_state == self.last_disk_state,
            self.state_load_error.is_some(),
            !disk_corrupt && disk_state.is_none(),
        );
        match action {
            ReloadAction::KeepMemory => {
                if self.dirty_state {
                    // Disk sudah persis state kita.
                    self.dirty_state = false;
                    self.save_error = None;
                    self.last_error = None;
                    self.last_disk_state = self.persisted.clone();
                }
                false
            }
            ReloadAction::RetrySave => {
                self.retry_save_state();
                false
            }
            ReloadAction::RetrySaveOverExternal => {
                self.log(
                    "PERINGATAN: state.json berubah dari luar selagi                      state kita belum tersimpan; state kita (hotspot                      yang jalan) disimpan menimpanya",
                );
                self.retry_save_state();
                false
            }
            ReloadAction::QuarantineThenRetrySave => {
                // Retry-save HANYA bila file korup benar-benar
                // terkarantina; rename yang gagal tidak boleh
                // berujung save menimpa file korup itu. Tetap dirty
                // dan tampilkan error karantina/save.
                if self.quarantine_corrupt_state() {
                    self.retry_save_state();
                } else {
                    let message = "state.json korup belum bisa dikarantina;                                    state restore belum tersimpan supaya file                                    korup tidak tertimpa"
                        .to_string();
                    self.log(&message);
                    self.save_error = Some(message.clone());
                    self.last_error = Some(message);
                }
                false
            }
            ReloadAction::QuarantineCorrupt => {
                // sync_quarantine_block sudah mengarantina+memblokir;
                // salinan in-memory dipertahankan untuk Stop.
                false
            }
            ReloadAction::AdoptDisk => {
                self.log(&format!(
                    "state persisten berubah di disk (CLI/proses lain), diadopsi: {:?}",
                    disk_state
                ));
                self.running =
                    disk_state.as_ref().map(|s| s.running).unwrap_or(false);
                // Rekonsiliasi flag dari nol untuk state adopsi,
                // termasuk restart CLI yang isinya identik byte:
                // hotspot_down/upstream_down basi tidak dipertahankan.
                self.upstream_down = false;
                self.hotspot_down = false;
                // Episode proses lain bukan transisi kita:
                // balloon basi tidak ditampilkan, debounce
                // flap tetap diingat tracker.
                self.upstream_notify.clear_episode();
                self.pending_upstream_notifications.clear();
                self.pending_new_clients.clear();
                self.sharing_active = None;
                self.ics.set_installed(
                    disk_state.as_ref().and_then(|s| s.installed_ics),
                );
                self.last_disk_state = disk_state.clone();
                self.persisted = disk_state;
                self.pending_state_verification = true;
                true
            }
        }
    }

    fn find_unresolved_quarantine(&self) -> Option<String> {
        let names: Vec<String> = std::fs::read_dir(&self.paths.dir)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        unresolved_quarantine_name(&names)
    }

    /// Selesaikan blokir state korup sesudah Stop cleanup sukses:
    /// file korup harus sudah terkarantina (atau terkarantina
    /// sekarang) sebelum blokir dibuka. Bila karantina tetap gagal,
    /// blokir dipertahankan dan error ditampilkan.
    fn resolve_state_block(&mut self) {
        if self.state_load_error.is_none() {
            return;
        }
        self.quarantine_corrupt_state();
        // Tandai semua karantina sebagai resolved (rename, bukan
        // hapus: isi korup tetap tersedia untuk forensik) supaya
        // blokir tidak muncul lagi di launch berikutnya.
        let mut all_resolved = true;
        while let Some(name) = self.find_unresolved_quarantine() {
            let from = self.paths.dir.join(&name);
            let mut to = self.paths.dir.join(format!("{name}.resolved"));
            let mut n = 1;
            while to.exists() {
                to = self.paths.dir.join(format!("{name}.resolved.{n}"));
                n += 1;
            }
            match std::fs::rename(&from, &to) {
                Ok(()) => self.log(&format!(
                    "karantina {} ditandai resolved -> {}",
                    from.display(),
                    to.display()
                )),
                Err(e) => {
                    self.log(&format!(
                        "rename karantina {} ke resolved GAGAL: {e}",
                        from.display()
                    ));
                    all_resolved = false;
                    break;
                }
            }
        }
        if all_resolved
            && self.find_unresolved_quarantine().is_none()
            && self.quarantine_corrupt_state()
        {
            self.log("blokir state korup selesai sesudah cleanup Stop");
            self.state_load_error = None;
            self.quarantined_state = None;
        } else {
            self.last_error = Some(
                "state.json rusak belum bisa dikarantina; Start tetap                  diblokir. Pindahkan file itu manual lalu tekan Stop lagi."
                    .to_string(),
            );
        }
    }

    /// Nyalakan hotspot + ICS dari konfigurasi, simpan state
    /// persisten (indeks ICS lama untuk restore) sesudah sukses.
    /// Deteksi + pulihkan hotspot setengah jadi saat launch
    /// dan selama jalan: radio Started tanpa runtime (orphan),
    /// radio mati padahal state running + auto_start (deploy/
    /// reboot/crash), atau runtime thread mati di tengah jalan.
    /// Pemulihan memakai config tersimpan, tanpa klik manual.
    /// Gagal dicoba lagi tiap 30 detik maks 5 kali, lalu
    /// menyerah dengan log jelas (Stop/Start manual tetap
    /// bisa). Radio aktif tanpa bukti state kita tidak disentuh.
    fn maybe_recover_orphan(&mut self, on_recovery_start: &mut dyn FnMut()) {
        if let Some(r) = &self.router {
            if r.alive() {
                self.orphan_recovery_pending = false;
                self.orphan_kind = None;
                // Hitungan percobaan hanya direset bila runtime
                // terbukti hidup lama: runtime yang mati lagi
                // sesaat sesudah pemulihan tidak boleh memicu
                // Stop+Start flap tanpa batas.
                if self
                    .orphan_last_attempt
                    .map(|t| t.elapsed() >= Duration::from_secs(600))
                    .unwrap_or(true)
                {
                    self.orphan_attempts = 0;
                }
                return;
            }
            // Runtime ada tapi thread-nya mati: setengah jadi
            // yang sama seperti orphan (radio Started, DHCP/NAT
            // berhenti). Buang runtime mati dan pulihkan
            // Stop+Start, jangan mengira sehat dari state.
            self.log(
                "RUNTIME MATI terdeteksi: thread DHCP/DNS/NAT berhenti                  selagi hotspot running; pulihkan otomatis Stop+Start bersih",
            );
            if let Some(mut r) = self.router.take() {
                r.stop();
            }
            self.orphan_check_done = true;
            self.orphan_recovery_pending = true;
            self.orphan_kind = Some(RecoveryKind::OrphanRadio);
            // orphan_attempts/last_attempt dipertahankan: gate
            // 30 detik + maks 5 percobaan membatasi flap.
        }
        if !self.orphan_check_done {
            let status = match self.wlan.status_info() {
                Ok(st) => st,
                Err(e) => {
                    self.log(&format!(
                        "cek pemulihan launch: status hotspot gagal, dicoba lagi: {e}"
                    ));
                    return;
                }
            };
            self.orphan_check_done = true;
            let auto_start = Config::load(&self.paths.config)
                .map(|c| c.auto_start_hotspot)
                .unwrap_or(false);
            let kind = recovery_needed(
                status.state == 2,
                self.persisted.as_ref().map(|s| s.running).unwrap_or(false),
                self.persisted.as_ref().and_then(|s| s.mode),
                false,
                auto_start,
            );
            let Some(kind) = kind else {
                return;
            };
            match kind {
                RecoveryKind::OrphanRadio => self.log(&format!(
                    "ORPHAN terdeteksi saat launch: radio Started SSID {:?} {} klien, \
                     state running mode Router, tapi runtime DHCP/DNS/NAT tidak jalan \
                     di proses ini (app restart/pindah lokasi). Pulihkan otomatis \
                     Stop+Start bersih",
                    status.ssid, status.peers
                )),
                RecoveryKind::RadioOff => self.log(
                    "RADIO MATI terdeteksi saat launch: state running mode Router \
                     dan auto_start_hotspot aktif, tapi radio tidak Started \
                     (deploy/reboot/crash). Start otomatis bersih, tanpa klik manual",
                ),
            }
            self.orphan_recovery_pending = true;
            self.orphan_kind = Some(kind);
        } else if !self.orphan_recovery_pending {
            return;
        } else if self
            .orphan_last_attempt
            .map(|t| t.elapsed() < Duration::from_secs(30))
            .unwrap_or(false)
        {
            return;
        }
        if self.orphan_attempts >= 5 {
            self.orphan_recovery_pending = false;
            self.orphan_kind = None;
            self.log(
                "PEMULIHAN otomatis menyerah sesudah 5 percobaan; \
                 tekan Stop lalu Start manual",
            );
            self.info = Some(
                "Hotspot setengah jadi dan pemulihan otomatis gagal. \
                 Tekan Stop lalu Start."
                    .to_string(),
            );
            return;
        }
        if !is_admin() {
            self.orphan_recovery_pending = false;
            self.orphan_kind = None;
            self.log(
                "PEMULIHAN terdeteksi tapi proses bukan Administrator; \
                 pemulihan menunggu restart as Administrator",
            );
            self.info = Some(
                "Hotspot setengah jadi. Restart as Administrator \
                 untuk pemulihan otomatis."
                    .to_string(),
            );
            return;
        }
        let cfg = match Config::load(&self.paths.config) {
            Ok(cfg) => cfg,
            Err(e) => {
                self.orphan_recovery_pending = false;
                self.orphan_kind = None;
                self.log(&format!(
                    "PEMULIHAN dibatalkan: config tersimpan tidak terbaca: {e}"
                ));
                self.last_error = Some(format!(
                    "hotspot setengah jadi, config tidak terbaca untuk pemulihan: {e}"
                ));
                return;
            }
        };
        self.orphan_attempts += 1;
        self.orphan_last_attempt = Some(std::time::Instant::now());
        let kind = self.orphan_kind.unwrap_or(RecoveryKind::OrphanRadio);
        self.log(&format!(
            "PEMULIHAN percobaan {} ({kind:?}): {} SSID {:?}",
            self.orphan_attempts,
            if kind == RecoveryKind::OrphanRadio { "Stop lalu Start" } else { "Start" },
            cfg.ssid
        ));
        // Beri tahu GUI SEBELUM Stop+Start memblokir belasan
        // detik: Start/Stop dikunci selama pemulihan berjalan,
        // bukan baru sesudah snapshot berikutnya terkirim.
        on_recovery_start();
        if kind == RecoveryKind::OrphanRadio {
            self.in_orphan_recovery = true;
            let stop_result = self.stop();
            self.in_orphan_recovery = false;
            if let Err(e) = stop_result {
                self.log(&format!(
                    "PEMULIHAN Stop gagal, dicoba lagi berkala: {e}"
                ));
                return;
            }
        }
        match self.start(&cfg) {
            Ok(()) => {
                self.orphan_recovery_pending = false;
                self.orphan_attempts = 0;
                self.orphan_kind = None;
                self.log(
                    "PEMULIHAN pulih: runtime DHCP/DNS/NAT hidup lagi",
                );
                self.info = Some(
                    "Hotspot setengah jadi dipulihkan otomatis.".to_string(),
                );
            }
            Err(e) => {
                self.log(&format!(
                    "PEMULIHAN Start gagal, dicoba lagi berkala: {e}"
                ));
            }
        }
    }

    /// Matikan sharing ICS yang melibatkan adapter upstream/
    /// hotspot kita. Mode Router wajib DHCP app satu-satunya
    /// yang menjawab: sisa ICS (MyPublicWiFi mode ICS, ncpa
    /// manual, sesi lama) membuat allocator SharedAccess
    /// membagikan lease 192.168.137.x berdampingan pool kita,
    /// klien subnet asing tidak bisa komunikasi dengan
    /// gateway/NAT (kejadian 31 Des 2026). Mengembalikan
    /// pasangan (public, private) lama bila lengkap, untuk
    /// kewajiban restore saat Stop. Gagal mematikan =
    /// error: Start tidak boleh mengaku DHCP tunggal.
    fn disable_conflicting_ics(
        &mut self,
        upstream_idx: u32,
        hotspot_idx: u32,
    ) -> Result<Option<(u32, u32)>, WinError> {
        let active = self.ics.active_sharing()?;
        let conflicting: Vec<u32> = active
            .iter()
            .map(|a| a.index)
            .filter(|i| *i == upstream_idx || *i == hotspot_idx)
            .collect();
        if conflicting.is_empty() {
            // Sharing COM mati tapi socket allocator
            // SharedAccess bisa tetap bind 137.1:67 (basi):
            // stop service-nya bila tidak ada sharing aktif
            // sama sekali, supaya DHCP app benar-benar
            // satu-satunya yang menjawab.
            if active.is_empty() && self.ics.stop_shared_access()? {
                self.log(
                    "service SharedAccess dihentikan (allocator DHCP ICS basi); DHCP app satu-satunya",
                );
            }
            return Ok(None);
        }
        let pair = match (
            active.iter().find(|a| a.kind == SharingKind::Public),
            active.iter().find(|a| a.kind == SharingKind::Private),
        ) {
            (Some(public), Some(private)) if public.index != private.index => {
                Some((public.index, private.index))
            }
            _ => None,
        };
        self.log(&format!(
            "ICS aktif melibatkan adapter kita {conflicting:?} (pasangan lama {pair:?}); dimatikan supaya DHCP Mode Router satu-satunya yang menjawab"
        ));
        let disabled = self.ics.disable_active(&conflicting)?;
        let still: Vec<u32> = self
            .ics
            .active_sharing()?
            .iter()
            .map(|a| a.index)
            .filter(|i| *i == upstream_idx || *i == hotspot_idx)
            .collect();
        if !still.is_empty() {
            return Err(WinError::new(
                "matikan ICS konflik Mode Router",
                0,
                format!("sharing ICS masih aktif di indeks {still:?} sesudah DisableSharing"),
            ));
        }
        self.log(&format!(
            "ICS konflik dimatikan di indeks {disabled:?}"
        ));
        if self.ics.active_sharing()?.is_empty()
            && self.ics.stop_shared_access()?
        {
            self.log(
                "service SharedAccess dihentikan (allocator DHCP ICS); DHCP app satu-satunya",
            );
        }
        Ok(pair)
    }

    pub fn start(&mut self, cfg: &Config) -> Result<(), WinError> {
        self.require_admin()?;
        cfg.validate_portal().map_err(|e| {
            WinError::new("validasi portal", 0, e)
        })?;
        self.reload_persisted();
        if let Some(e) = &self.state_load_error {
            let err = WinError::new(
                "state persisten",
                0,
                format!(
                    "Start diblokir: state.json rusak ({e}) dan sudah                      dikarantina supaya indeks restore tidak tertimpa.                      Jalankan Stop untuk cleanup dulu."
                ),
            );
            return self.fail("start: state korup", err);
        }
        self.log(&format!(
            "start diminta: SSID {:?}, upstream konfigurasi {:?}",
            cfg.ssid, cfg.upstream_adapter
        ));
        let adapters = match list_adapters() {
            Ok(a) => a,
            Err(e) => return self.fail("start: daftar adapter", e),
        };
        let choices: Vec<AdapterChoice> = adapters
            .iter()
            .map(|a| AdapterChoice {
                name: a.name.clone(),
                description: a.description.clone(),
                index: a.index,
                is_up: a.is_up,
                is_hosted_virtual: a.is_hosted_virtual,
            })
            .collect();
        let upstream = match pick_upstream(&choices, cfg.upstream_adapter.as_deref()) {
            Some(a) => a.clone(),
            None => {
                let err = WinError::new(
                    "pilih adapter upstream",
                    0,
                    match &cfg.upstream_adapter {
                        Some(name) => format!(
                            "adapter upstream \"{name}\" tidak ditemukan; \
                             sambungkan Wi-Fi voucher atau pilih adapter lain"
                        ),
                        None => "tidak ada adapter upstream; sambungkan \
                                 Wi-Fi voucher dulu"
                            .to_string(),
                    },
                );
                return self.fail("start: pilih upstream", err);
            }
        };
        let hotspot_idx = match hosted_adapter_index() {
            Ok(Some(idx)) => idx,
            Ok(None) => match materialize_hosted_adapter(&mut self.wlan, cfg) {
                Ok(idx) => idx,
                Err(e) => return self.fail("start: materialisasi adapter virtual", e),
            },
            Err(e) => return self.fail("start: adapter hotspot", e),
        };
        self.log(&format!(
            "start: upstream {} (indeks {}), adapter hotspot indeks {}",
            upstream.name, upstream.index, hotspot_idx
        ));
        self.mode = cfg.mode;
        let outcome = if cfg.mode == Mode::Router {
            // upstream_ip WAJIB dari adapter upstream terpilih
            // (index), bukan tebakan route default ke 8.8.8.8:
            // NAT/filter balasan harus menunjuk IP adapter itu.
            let upstream_ip = match adapter_ipv4_address(upstream.index) {
                Ok(Some(ip)) => ip,
                Ok(None) => {
                    let err = WinError::new("IP upstream router", 0, format!(
                        "adapter upstream {} (indeks {}) belum punya alamat IPv4; sambungkan Wi-Fi voucher dulu",
                        upstream.name, upstream.index));
                    return self.fail("start router: IP upstream", err);
                }
                Err(e) => return self.fail("start router: IP upstream", e),
            };
            let router_old_ics = match self
                .disable_conflicting_ics(upstream.index, hotspot_idx)
            {
                Ok(pair) => pair,
                Err(e) => return self.fail("start router: matikan ICS konflik", e),
            };
            match start_hotspot_router(&mut self.wlan, cfg, &|d| std::thread::sleep(d)) {
                Ok(()) => {}
                Err(e) => return self.fail("start hotspot router", e),
            }
            let hotspot_name = list_adapters().ok()
                .and_then(|a| a.into_iter().find(|x| x.index == hotspot_idx).map(|x| x.name))
                .unwrap_or_else(|| "Local Area Connection* 9".into());
            let nat_logger = self.logger.clone();
            let nat_log: std::sync::Arc<dyn Fn(String) + Send + Sync> =
                std::sync::Arc::new(move |m| {
                    let _ = nat_logger.log_at(&local_timestamp(), &m);
                });
            let upstream_dns = adapter_dns_servers(upstream.index).unwrap_or_default();
            self.log(&format!("DNS upstream adapter {}: {:?}", upstream.name, upstream_dns));
            // Mode efektif: config lama DNS eksplisit tanpa
            // dns_mode tetap Custom. Net runtime ternormalisasi
            // supaya DHCP membagikan gateway (forwarder) kecuali
            // Custom, bukan sisa IP eksplisit pembypass filter.
            self.dns_mode = cfg.effective_dns_mode();
            let runtime_net = cfg.router_net_for_runtime();
            self.dns_shared = runtime_net.dns.parse()
                .unwrap_or(crate::core::router::GATEWAY);
            self.log(&format!(
                "DNS mode {:?} (config {:?}), DNS dibagikan ke klien {}",
                self.dns_mode, cfg.dns_mode, self.dns_shared
            ));
            match RouterRuntime::start(&hotspot_name, &upstream.name, hotspot_idx, upstream.index, upstream_ip, upstream_dns, self.dns_mode, runtime_net, nat_log) {
                Ok(r) => {
                    self.log(&format!(
                        "router runtime hidup: DHCP {}, DNS {}, NAT WinDivert terbuka, upstream {}",
                        r.dhcp_addr, r.dns_addr, upstream_ip
                    ));
                    self.blacklist = cfg.blacklist.iter()
                        .filter_map(|m| parse_mac(m)).collect();
                    r.set_blacklist(&self.blacklist);
                    self.paused = cfg.paused.iter()
                        .filter_map(|m| parse_mac(m)).collect();
                    self.night_schedules =
                        sanitized_schedules(&cfg.night_schedules);
                    self.youtube_limits =
                        sanitized_youtube_limits(&cfg.youtube_limits);
                    if self.night_schedules.len() != cfg.night_schedules.len() {
                        self.log(&format!(
                            "PERINGATAN {} jadwal jam malam config tidak valid/duplikat dibuang",
                            cfg.night_schedules.len() - self.night_schedules.len()
                        ));
                    }
                    // Pause efektif (manual OR jadwal aktif)
                    // diterapkan tick sesudah router terpasang
                    // di bawah; set awal ini hanya jembatan
                    // sebelum tick pertama itu.
                    r.set_paused(&effective_paused_macs(
                        &self.paused,
                        &self.night_schedules,
                        local_minutes_of_day(),
                    ));
                    self.bandwidth = cfg.bandwidth_limit();
                    if let Err(e) = self.bandwidth.validate() {
                        self.log(&format!(
                            "PERINGATAN limit bandwidth config tidak valid ({e}); limit dimatikan"
                        ));
                    } else if self.bandwidth.is_enabled() {
                        self.log(&format!(
                            "limit bandwidth aktif: per klien {} kbps, total {} kbps, auto-fair {} (per arah)",
                            self.bandwidth.per_client_kbps,
                            self.bandwidth.total_kbps,
                            self.bandwidth.auto_fair
                        ));
                    }
                    r.set_bandwidth_limit(self.bandwidth);
                    self.queue_tree = cfg.queue_tree;
                    if let Err(e) = self.queue_tree.validate() {
                        self.log(&format!(
                            "PERINGATAN queue tree config tidak valid ({e}); queue tree dimatikan"
                        ));
                        self.queue_tree = QueueTree::default();
                    } else if self.queue_tree.enabled {
                        self.log(&format!(
                            "queue tree aktif: total {} kbps per arah, share call/browsing/youtube/download {}/{}/{}/{}%",
                            self.queue_tree.total_kbps,
                            self.queue_tree.call_share_pct,
                            self.queue_tree.browsing_share_pct,
                            self.queue_tree.youtube_share_pct,
                            self.queue_tree.download_share_pct
                        ));
                    }
                    r.set_queue_tree(self.queue_tree);
                    self.ttl_normalize = cfg.ttl_normalize;
                    r.set_ttl_normalize(self.ttl_normalize);
                    self.log(&format!(
                        "normalisasi TTL paket keluar: {}",
                        if self.ttl_normalize { "aktif (TTL 128)" } else { "mati" }
                    ));
                    // Counter NAT runtime baru mulai dari 0:
                    // baseline sesi lama dilupakan supaya delta
                    // riwayat sesi ini dihitung dari nol.
                    self.usage_tracker.reset_baselines();
                    self.router = Some(r);
                    // Tick jadwal: log transisi + pause efektif
                    // ke runtime yang baru hidup (termasuk bila
                    // Start terjadi di tengah jendela malam).
                    self.tick_night_schedules();
                    // Anti-sleep selama Router aktif; gagal hanya
                    // terlog, hotspot tidak ikut gagal.
                    self.anti_sleep = if cfg.anti_sleep {
                        match AntiSleepGuard::acquire() {
                            Ok(g) => { self.log("anti-sleep aktif selama Mode Router"); Some(g) }
                            Err(e) => { self.log(&format!("anti-sleep gagal: {e}")); None }
                        }
                    } else { None };
                    if cfg.wlan_power_saving_off {
                        match disable_wlan_power_saving() {
                            Ok(()) => self.log("WLAN power saving dimatikan (powercfg maksimum)"),
                            Err(e) => self.log(&format!("WLAN power saving gagal dimatikan: {e}")),
                        }
                    }
                }
                Err(e) => {
                    // Gagal keras + rollback radio: jangan tinggalkan
                    // hotspot nyala tanpa DHCP/DNS/NAT.
                    let _ = crate::core::hotspot::WlanHostedNetwork::force_stop(&mut self.wlan);
                    return self.fail("start router runtime", e);
                }
            }
            crate::core::hotspot::StartOutcome { old_ics_indices: router_old_ics }
        } else {
            match start_hotspot(
                &mut self.wlan,
                &mut self.ics,
                cfg,
                upstream.index,
                hotspot_idx,
                &|d| std::thread::sleep(d),
            ) {
                Ok(o) => o,
                Err(e) => return self.fail("start hotspot", e),
            }
        };
        // Mode Router tidak memasang ICS: installed_ics None dan
        // restore lama (bila ada dari sesi ICS sebelumnya)
        // dipertahankan apa adanya, bukan digabung pasangan kita.
        let installed = if cfg.mode == Mode::Router {
            None
        } else {
            Some(self.ics.installed().unwrap_or((upstream.index, hotspot_idx)))
        };
        let previous_old = self.persisted.as_ref().and_then(|s| s.old_ics_indices);
        let state = PersistedState {
            mode: Some(cfg.mode),
            old_ics_indices: match installed {
                Some(pair) => merge_old_ics(previous_old, outcome.old_ics_indices, pair),
                // Router: ICS konflik yang dimatikan saat Start
                // jadi kewajiban restore Stop berikutnya.
                None => outcome.old_ics_indices.or(previous_old),
            },
            installed_ics: installed,
            upstream_name: Some(upstream.name.clone()),
            upstream_idx: Some(upstream.index),
            hotspot_idx: Some(hotspot_idx),
            running: true,
        };
        self.running = true;
        self.upstream_down = false;
        self.hotspot_down = false;
        self.watchdog.reset();
        self.auto_reboot = cfg.auto_reboot;
        self.notify_upstream = cfg.notify_upstream;
        self.set_portal_config(cfg);
        self.upstream_notify.reset();
        self.pending_upstream_notifications.clear();
        self.pending_new_clients.clear();
        self.upstream_ip = self.router.as_ref().map(|r| r.upstream_ip());
        self.capture_wlan_profile();
        self.sharing_active = Some(true);
        self.last_error = None;
        self.info = Some(if cfg.mode == Mode::Router {
            format!("Hotspot aktif: SSID \"{}\", Mode Router NAT dari {} (gateway {}).", cfg.ssid, upstream.name, cfg.net.gateway)
        } else {
            format!("Hotspot aktif: SSID \"{}\", ICS dari {} ke adapter hotspot.", cfg.ssid, upstream.name)
        });
        self.log(&format!(
            "start sukses: SSID {:?}, installed_ics={:?}, old_ics={:?} (untuk restore)",
            cfg.ssid, state.installed_ics, state.old_ics_indices
        ));
        match state.save(&self.paths.state) {
            Ok(()) => {
                self.dirty_state = false;
                self.save_error = None;
                self.last_disk_state = Some(state.clone());
            }
            Err(e) => {
                // Hotspot sudah nyala; kegagalan simpan state tidak
                // mematikannya, tapi state ditandai dirty: reload
                // tidak boleh menimpanya dengan file lama/absen,
                // melainkan mencoba save ulang tiap snapshot dan
                // error ditampilkan sampai tersimpan.
                self.log(&format!("PERINGATAN simpan state gagal: {e}"));
                self.dirty_state = true;
                self.save_error = Some(e.clone());
                self.last_error = Some(format!(
                    "hotspot nyala, tapi state restore belum tersimpan: {e}"
                ));
            }
        }
        self.persisted = Some(state);
        // Verifikasi pasca-start: "start sukses" tidak boleh
        // diklaim dari API yang tidak error saja. Radio harus
        // benar-benar Started dan thread runtime hidup; bila
        // tidak, ini setengah jadi — bersihkan dan gagalkan
        // Start supaya pemulihan/CLI tahu, bukan klien yang
        // menemukan stuck IP/no internet duluan.
        let mut verified = false;
        for _ in 0..6 {
            let radio_ok = self
                .wlan
                .status_info()
                .map(|st| st.state == 2)
                .unwrap_or(false);
            let runtime_ok = cfg.mode != Mode::Router
                || self.router.as_ref().map(|r| r.alive()).unwrap_or(false);
            if radio_ok && runtime_ok {
                verified = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if !verified {
            self.log(
                "start GAGAL verifikasi: radio/runtime tidak terbukti hidup \
                 sesudah Start; membersihkan supaya tidak setengah jadi",
            );
            // Stop pembersihan ini bukan Stop manual: retry
            // pemulihan otomatis tidak boleh ikut dibatalkan.
            let was_recovery = self.in_orphan_recovery;
            self.in_orphan_recovery = true;
            let _ = self.stop();
            self.in_orphan_recovery = was_recovery;
            let err = WinError::new(
                "verifikasi start",
                0,
                "radio/runtime tidak terbukti hidup sesudah Start; \
                 hotspot dibersihkan, coba Start lagi",
            );
            return self.fail("start: verifikasi", err);
        }
        self.log("start terverifikasi: radio Started, runtime hidup");
        Ok(())
    }

    /// Matikan hotspot, matikan sharing kita, restore indeks ICS
    /// lama dari state persisten, lalu hapus state. Kegagalan di
    /// tengah mempertahankan state supaya Stop bisa dicoba lagi.
    pub fn stop(&mut self) -> Result<(), WinError> {
        self.require_admin()?;
        if !self.in_orphan_recovery {
            // Stop manual/Keluar membatalkan retry pemulihan
            // orphan: hotspot yang sengaja dimatikan tidak boleh
            // dinyalakan lagi oleh snapshot berikutnya.
            self.orphan_recovery_pending = false;
            self.orphan_attempts = 0;
            self.orphan_kind = None;
        }
        // Adopsi state terbaru dari disk (CLI bisa saja start/stop
        // saat GUI terbuka); Stop juga jalur cleanup state korup.
        self.reload_persisted();
        self.log("stop diminta");
        self.watchdog.reset();
        self.upstream_notify.reset();
        self.pending_upstream_notifications.clear();
        self.pending_new_clients.clear();
        self.upstream_ip = None;
        let has_router_runtime = self.router.is_some();
        if let Some(r) = &self.router {
            // Sampel terakhir counter NAT sebelum runtime
            // mati + flush: delta sejak flush berkala terakhir
            // tidak hilang karena Stop.
            let stats = r.client_stats();
            self.observe_usage(&stats);
        }
        self.flush_usage("stop");
        self.usage_tracker.reset_baselines();
        if let Some(mut r) = self.router.take() { r.stop(); }
        self.anti_sleep = None;
        self.known_client_macs = None;
        // Mode Router: Stop TIDAK menyentuh COM ICS sama sekali
        // (audit Neon) — runtime Router + force_stop radio saja.
        // Restore ICS lama dari sesi sebelumnya dipertahankan di
        // state untuk Stop jalur ICS berikutnya, bukan dieksekusi
        // diam-diam di sini.
        let router_stop = stop_is_router(
            self.mode,
            self.persisted.as_ref().and_then(|s| s.mode),
            has_router_runtime,
            self.persisted.as_ref().and_then(|s| s.installed_ics)
                .or_else(|| self.ics.installed()),
        );
        let pending_restore = self.persisted.as_ref().and_then(|s| s.old_ics_indices);
        let restore = if router_stop { None } else { pending_restore };
        let known_installed = self.ics.installed().is_some();
        let mut result = if router_stop {
            self.wlan.force_stop()
        } else if known_installed {
            stop_hotspot(&mut self.wlan, &mut self.ics, restore)
        } else {
            self.stop_without_known_installed(restore)
        };
        // Verifikasi radio benar-benar mati: Keluar/Stop tidak
        // boleh mengaku bersih selagi hotspot masih broadcast tanpa
        // runtime. Masih Started -> force_stop sekali lagi,
        // tetap Started -> Stop gagal terlihat, app tidak keluar
        // senyap. Status tidak terbaca tidak menggagalkan Stop
        // yang API-nya sudah sukses, tapi terlog.
        if result.is_ok() {
            match self.wlan.status_info() {
                Ok(st) if st.state == 2 => {
                    self.log(
                        "stop: radio masih Started sesudah force_stop, \
                         mengulang force_stop",
                    );
                    result = self.wlan.force_stop().and_then(|()| {
                        std::thread::sleep(Duration::from_millis(500));
                        match self.wlan.status_info() {
                            Ok(st2) if st2.state == 2 => Err(WinError::new(
                                "verifikasi radio mati",
                                0,
                                "radio Hosted Network masih Started sesudah \
                                 force_stop dua kali; hotspot belum mati bersih",
                            )),
                            Ok(_) => Ok(()),
                            Err(e) => {
                                self.log(&format!(
                                    "stop: verifikasi radio tidak terbaca: {e}"
                                ));
                                Ok(())
                            }
                        }
                    });
                }
                Ok(_) => {}
                Err(e) => {
                    self.log(&format!(
                        "stop: verifikasi radio tidak terbaca: {e}"
                    ));
                }
            }
        }
        match result {
            Ok(()) => {
                self.running = false;
                self.upstream_down = false;
                self.hotspot_down = false;
                self.sharing_active = Some(false);
                self.last_error = None;
                self.info = Some(if router_stop {
                    match pending_restore {
                        Some((public, private)) => format!(
                            "Hotspot berhenti, Mode Router dimatikan. Restore ICS lama \
                             (public {public}, private {private}) masih tersimpan; \
                             tekan Stop lagi untuk menjalankannya."
                        ),
                        None => "Hotspot berhenti, Mode Router dimatikan.".to_string(),
                    }
                } else {
                    match restore {
                        Some((public, private)) => format!(
                            "Hotspot berhenti, sharing ICS lama di-restore \
                             (public {public}, private {private})."
                        ),
                        None => "Hotspot berhenti, sharing ICS kita dimatikan.".to_string(),
                    }
                });
                self.log(&format!("stop sukses, router={router_stop}, restore={restore:?}, pending_restore={pending_restore:?}"));
                // clear() tidak pernah menghapus state.json yang
                // korup: isi file dicek ulang tepat sebelum clear
                // (file korup kedua bisa muncul selagi terblokir,
                // flag karantina lama tidak cukup bukti). Korup ->
                // karantina dulu; clear hanya bila sesudah itu file
                // absen atau valid.
                let preserve_restore = router_stop && pending_restore.is_some();
                let may_clear = self.quarantine_corrupt_state() && !preserve_restore;
                if preserve_restore {
                    // State dipertahankan sebagai kewajiban restore
                    // ICS: mode dibalik ke Ics supaya Stop berikutnya
                    // masuk jalur COM dan benar-benar me-restore.
                    if let Some(state) = self.persisted.as_mut() {
                        state.mode = Some(Mode::Ics);
                        state.running = false;
                        let state = state.clone();
                        match state.save(&self.paths.state) {
                            Ok(()) => {
                                self.last_disk_state = Some(state);
                                self.dirty_state = false;
                                self.save_error = None;
                            }
                            Err(e) => {
                                self.log(&format!("PERINGATAN simpan state restore gagal: {e}"));
                                self.dirty_state = true;
                                self.save_error = Some(e);
                            }
                        }
                    }
                    self.mode = Mode::Ics;
                } else if may_clear {
                    match PersistedState::clear(&self.paths.state) {
                        Ok(()) => {
                            self.last_disk_state = None;
                            self.dirty_state = false;
                            self.save_error = None;
                        }
                        Err(e) => {
                            self.log(&format!("PERINGATAN hapus state gagal: {e}"));
                            self.last_error = Some(format!(
                                "hotspot berhenti, tapi state gagal dihapus: {e}"
                            ));
                        }
                    }
                } else {
                    self.log(
                        "state.json korup belum terkarantina; file dipertahankan",
                    );
                }
                if !preserve_restore {
                    self.persisted = None;
                }
                self.resolve_state_block();
                Ok(())
            }
            Err(e) => self.fail("stop hotspot", e),
        }
    }

    /// Stop tanpa pasangan terpasang yang diketahui (mis. hotspot
    /// dinyalakan versi lama/CLI tanpa state): kenali sharing kita
    /// dari inspeksi aktif, termasuk setengah pasangan private
    /// hosted yang aktif sendirian. Sharing lain tidak disentuh.
    fn stop_without_known_installed(
        &mut self,
        restore: Option<(u32, u32)>,
    ) -> Result<(), WinError> {
        let active = self.ics.active_sharing()?;
        let hosted_idx = hosted_adapter_index()?;
        let ours_private = hosted_idx.filter(|idx| {
            active
                .iter()
                .any(|a| a.index == *idx && a.kind == SharingKind::Private)
        });
        match (self.ics.current_indices()?, ours_private) {
            (Some(pair), Some(private)) if pair.1 == private => {
                self.ics.set_installed(Some(pair));
                stop_hotspot(&mut self.wlan, &mut self.ics, restore)
            }
            (_, Some(private)) => {
                let disable_result = self.ics.disable_active(&[private]);
                let stop_result = stop_hotspot(&mut self.wlan, &mut self.ics, restore);
                match (disable_result, stop_result) {
                    (Ok(_), Ok(())) => Ok(()),
                    (Err(e), Ok(())) => Err(e),
                    (Ok(_), Err(e)) => Err(e),
                    (Err(e), Err(se)) => Err(WinError::new(
                        e.stage,
                        e.code,
                        format!(
                            "{}; force_stop juga gagal ({} kode {}: {})",
                            e.message, se.stage, se.code, se.message
                        ),
                    )),
                }
            }
            _ => stop_hotspot(&mut self.wlan, &mut self.ics, restore),
        }
    }

    /// Lepas runtime saja untuk deploy `update`: DHCP/DNS/NAT
    /// berhenti, radio Hosted Network SENGAJA tetap broadcast
    /// dan state persisten tetap `running=true`, supaya service
    /// versi baru memulihkan orphan (Stop+Start bersih) dan
    /// klien tidak kehilangan SSID selama swap exe. Ini satu-
    /// satunya jalur keluar yang meninggalkan radio menyala;
    /// hanya dipanggil host service sesudah pipe
    /// `prepare-update`, tidak pernah dari Stop/Keluar biasa.
    pub fn release_runtime_for_update(&mut self) {
        self.log(
            "update: runtime dilepas, radio + state running \
             dipertahankan untuk pemulihan service baru",
        );
        if let Some(r) = &self.router {
            let stats = r.client_stats();
            self.observe_usage(&stats);
        }
        self.flush_usage("update");
        self.usage_tracker.reset_baselines();
        if let Some(mut r) = self.router.take() {
            r.stop();
        }
        self.anti_sleep = None;
        self.known_client_macs = None;
        self.watchdog.reset();
        self.upstream_notify.reset();
        self.pending_upstream_notifications.clear();
        self.pending_new_clients.clear();
    }

    /// Autostart master. Tanpa service terpasang: Task
    /// Scheduler logon seperti sebelum fitur 6. Dengan service:
    /// service AUTO saat boot (runtime) + task logon (GUI tray
    /// klien untuk notifikasi); mematikan berarti service
    /// DEMAND + task dihapus, hotspot tidak nyala sendiri
    /// sesudah reboot/logon sampai Start manual.
    pub fn set_autostart(&mut self, enabled: bool) -> Result<(), WinError> {
        self.require_admin()?;
        let service_installed = crate::win::scm::query_service()
            .map(|info| info.is_some())
            .unwrap_or(false);
        let result = if service_installed {
            crate::win::scm::set_service_start_type(enabled).and_then(|()| {
                if enabled {
                    match std::env::current_exe() {
                        Ok(exe) => install_autostart(&exe),
                        Err(e) => Err(WinError::new(
                            "autostart",
                            e.raw_os_error().unwrap_or(0) as u32,
                            format!("gagal membaca path executable: {e}"),
                        )),
                    }
                } else {
                    remove_autostart()
                }
            })
        } else if enabled {
            match std::env::current_exe() {
                Ok(exe) => install_autostart(&exe),
                Err(e) => Err(WinError::new(
                    "autostart",
                    e.raw_os_error().unwrap_or(0) as u32,
                    format!("gagal membaca path executable: {e}"),
                )),
            }
        } else {
            remove_autostart()
        };
        if let Err(e) = result {
            return self.fail("autostart", e);
        }
        self.refresh_autostart_state();
        self.last_error = None;
        self.info = Some(match (service_installed, enabled) {
            (true, true) => "Autostart terpasang (service HotspotRepeater AUTO saat boot + GUI tray saat logon).".to_string(),
            (true, false) => "Autostart dimatikan (service DEMAND, task GUI dihapus).".to_string(),
            (false, true) => "Autostart terpasang (Task Scheduler: HotspotRepeater, logon, hak tertinggi).".to_string(),
            (false, false) => "Autostart dihapus dari Task Scheduler.".to_string(),
        });
        self.log(&format!(
            "autostart {}: terpasang={:?}",
            if enabled { "dipasang" } else { "dihapus" },
            self.autostart_installed
        ));
        Ok(())
    }

    pub fn refresh_autostart_state(&mut self) {
        // Dengan service: terpasang = service AUTO dan task GUI
        // ada. Salah satu hilang -> checkbox mati, mencentang
        // lagi memperbaiki keduanya.
        match crate::win::scm::query_service() {
            Ok(Some(info)) => {
                let auto = info.start_type == 2;
                match autostart_installed() {
                    Ok(task) => {
                        self.autostart_installed = Some(auto && task)
                    }
                    Err(e) => {
                        self.log(&format!("cek autostart gagal: {e}"));
                        self.autostart_installed = None;
                    }
                }
            }
            Ok(None) => match autostart_installed() {
                Ok(installed) => self.autostart_installed = Some(installed),
                Err(e) => {
                    self.log(&format!("cek autostart gagal: {e}"));
                    self.autostart_installed = None;
                }
            },
            Err(e) => {
                self.log(&format!("cek service autostart gagal: {e}"));
                self.autostart_installed = None;
            }
        }
    }


    /// Pin host portal: alamat yang boleh dituju request
    /// portal hanyalah gateway + DNS adapter upstream
    /// (portal MikroTik hidup di gateway/DNS voucher).
    /// Resolusi ke alamat lain (DNS rebinding, redirect
    /// jahat, config salah) ditolak sebelum koneksi.
    fn portal_pin_addrs(&self) -> std::collections::HashSet<std::net::Ipv4Addr> {
        let mut pins = std::collections::HashSet::new();
        if let Ok(adapters) = list_adapters() {
            let choices: Vec<AdapterChoice> = adapters
                .iter()
                .map(|a| AdapterChoice {
                    name: a.name.clone(),
                    description: a.description.clone(),
                    index: a.index,
                    is_up: a.is_up,
                    is_hosted_virtual: a.is_hosted_virtual,
                })
                .collect();
            let upstream_name = self
                .persisted
                .as_ref()
                .and_then(|s| s.upstream_name.as_deref());
            if let Some(up) = pick_upstream(&choices, upstream_name) {
                if let Ok(Some(gw)) = adapter_gateway(up.index) {
                    pins.insert(gw);
                }
                if let Ok(dns) = adapter_dns_servers(up.index) {
                    pins.extend(dns);
                }
            }
        }
        pins
    }

    /// Satu request HTTP portal (tanpa TLS, portal MikroTik
    /// lokal). Timeout pendek: ini jalan di thread service,
    /// pipe snapshot tidak boleh tertahan lama.
    fn portal_http(
        &self,
        method: &str,
        url: &PortalUrl,
        body: Option<&str>,
        cookies: &[String],
    ) -> Result<HttpResponse, String> {
        use std::io::{Read, Write};
        use std::net::ToSocketAddrs;
        let pins = self.portal_pin_addrs();
        if pins.is_empty() {
            return Err(
                "pin host portal tidak tersedia (gateway/DNS upstream tidak terbaca); request ditolak"
                    .into(),
            );
        }
        let addrs: Vec<_> = url
            .authority()
            .to_socket_addrs()
            .map_err(|e| format!("resolusi {} gagal: {e}", url.host))?
            .filter(|addr| match addr.ip() {
                std::net::IpAddr::V4(ip) => {
                    !ip.is_loopback()
                        && !ip.is_link_local()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && pins.contains(&ip)
                }
                std::net::IpAddr::V6(_) => false,
            })
            .collect();
        if addrs.is_empty() {
            return Err(format!(
                "resolusi {} tidak menunjuk gateway/DNS upstream {pins:?}; request portal ditolak (pin host)",
                url.host
            ));
        }
        let timeout = Duration::from_secs(3);
        let mut stream = None;
        let mut last_err = String::new();
        for addr in &addrs {
            match std::net::TcpStream::connect_timeout(addr, timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let mut stream = stream.ok_or_else(|| {
            format!("koneksi {} gagal: {last_err}", url.authority())
        })?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut request = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: HotspotRepeaterRust\r\nAccept: text/html\r\nConnection: close\r\n",
            url.path,
            url.host_header()
        );
        if !cookies.is_empty() {
            request.push_str(&format!("Cookie: {}\r\n", cookies.join("; ")));
        }
        if let Some(body) = body {
            request.push_str(&format!(
                "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        request.push_str("\r\n");
        if let Some(body) = body {
            request.push_str(body);
        }
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("kirim request portal gagal: {e}"))?;
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > 512 * 1024 {
                        return Err("respons portal terlalu besar".into());
                    }
                }
                Err(e) => {
                    if raw.is_empty() {
                        return Err(format!("baca respons portal gagal: {e}"));
                    }
                    break;
                }
            }
        }
        parse_http_response(&raw)
    }

    /// GET mengikuti redirect portal (maks 3), mengumpulkan
    /// cookie sepanjang jalan untuk POST login berikutnya.
    fn portal_get(
        &self,
        url: &PortalUrl,
    ) -> Result<(HttpResponse, PortalUrl, Vec<String>), String> {
        let mut current = url.clone();
        let mut cookies: Vec<String> = Vec::new();
        for _ in 0..=3 {
            let response = self.portal_http("GET", &current, None, &cookies)?;
            for cookie in &response.cookies {
                let name = cookie.split('=').next().unwrap_or_default();
                cookies.retain(|c| c.split('=').next() != Some(name));
                cookies.push(cookie.clone());
            }
            if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = &response.location {
                    current = resolve_redirect(&current, location)?;
                    continue;
                }
            }
            return Ok((response, current, cookies));
        }
        Err("redirect portal terlalu banyak".into())
    }

    fn portal_notify(&mut self, notification: UpstreamNotification) {
        if self.notify_upstream {
            self.queue_upstream_notification(Some(notification));
        }
    }

    /// Terapkan hasil klasifikasi portal (dari probe login
    /// murah atau fetch status penuh). `body` dipakai
    /// mencari challenge CHAP saat logout. Sisa voucher
    /// hanya diperbarui dari fetch status penuh.
    fn handle_portal_status(
        &mut self,
        status: PortalStatus,
        body: &str,
        from_status_fetch: bool,
    ) {
        match status {
            PortalStatus::LoggedIn {
                username,
                remaining_secs,
            } => {
                let was_out = self.portal.state == Some(PortalState::LoggedOut);
                if self.portal.state != Some(PortalState::LoggedIn) {
                    self.log(&format!(
                        "portal voucher: sesi aktif{}",
                        username
                            .as_deref()
                            .map(|u| format!(" (Hi, {})", mask_code(u)))
                            .unwrap_or_default()
                    ));
                }
                self.portal.state = Some(PortalState::LoggedIn);
                if from_status_fetch {
                    self.portal.remaining_secs = remaining_secs;
                    self.portal.remaining_at =
                        remaining_secs.map(|_| std::time::Instant::now());
                }
                self.portal.failed_attempts = 0;
                self.portal.next_login_at = None;
                self.portal.login_failed_notified = false;
                if was_out {
                    self.info = Some("Sesi voucher aktif lagi.".to_string());
                    self.portal_notify(UpstreamNotification::PortalRecovered);
                }
            }
            PortalStatus::LoggedOut => {
                if self.portal.state != Some(PortalState::LoggedOut) {
                    self.log(
                        "portal voucher: sesi LOGOUT terdeteksi (probe halaman login)",
                    );
                    self.info = Some(
                        if self.portal.auto_login {
                            "Sesi voucher logout; login otomatis dicoba."
                        } else {
                            "Sesi voucher logout; login otomatis mati."
                        }
                        .to_string(),
                    );
                    self.portal_notify(UpstreamNotification::PortalLoggedOut);
                }
                self.portal.state = Some(PortalState::LoggedOut);
                self.portal.remaining_secs = None;
                self.portal.remaining_at = None;
                self.try_portal_login(body);
            }
            PortalStatus::Unknown => {
                if self.portal.state != Some(PortalState::Unknown) {
                    self.log(
                        "portal voucher: halaman portal tidak dikenali; login otomatis tidak dicoba",
                    );
                }
                self.portal.state = Some(PortalState::Unknown);
                self.portal.remaining_secs = None;
                self.portal.remaining_at = None;
            }
        }
    }

    /// Fetch halaman status penuh (memuat kode voucher):
    /// hanya untuk sisa voucher / verifikasi, jauh lebih
    /// jarang dari probe. Gagal terlog sekali per episode.
    fn fetch_portal_status_full(&mut self) {
        let status_url = match parse_portal_url(&self.portal.status_url) {
            Ok(url) => url,
            Err(e) => {
                if !self.portal.error_logged {
                    self.portal.error_logged = true;
                    self.log(&format!("portal voucher: URL status tidak valid: {e}"));
                }
                return;
            }
        };
        self.portal.last_status_fetch = Some(std::time::Instant::now());
        match self.portal_get(&status_url) {
            Ok((response, _, _)) => {
                self.portal.error_logged = false;
                let status = parse_status(&response.body);
                self.handle_portal_status(status, &response.body, true);
            }
            Err(e) => {
                if !self.portal.error_logged {
                    self.portal.error_logged = true;
                    self.log(&format!(
                        "portal voucher: cek status {} gagal: {e}",
                        self.portal.status_url
                    ));
                }
            }
        }
    }

    /// Cek portal berkala + login otomatis saat logout.
    /// Probe murah dulu: GET halaman login tiap
    /// PORTAL_CHECK_SECS (isinya "You are logged in" atau
    /// form, TANPA kode voucher). Halaman status penuh yang
    /// memuat kode hanya di-fetch maks tiap
    /// PORTAL_STATUS_FETCH_SECS untuk sisa voucher, atau
    /// saat probe tidak dikenali. Semua log kode tersamar
    /// penuh.
    fn check_portal(&mut self) {
        if !self.portal.enabled {
            return;
        }
        if let Some(last) = self.portal.last_check {
            if last.elapsed() < Duration::from_secs(PORTAL_CHECK_SECS) {
                return;
            }
        }
        self.portal.last_check = Some(std::time::Instant::now());
        let login_url = match parse_portal_url(&self.portal.login_url) {
            Ok(url) => url,
            Err(e) => {
                if !self.portal.error_logged {
                    self.portal.error_logged = true;
                    self.log(&format!("portal voucher: URL login tidak valid: {e}"));
                }
                return;
            }
        };
        let (response, _final_url, _cookies) = match self.portal_get(&login_url) {
            Ok(result) => result,
            Err(e) => {
                if !self.portal.error_logged {
                    self.portal.error_logged = true;
                    self.log(&format!(
                        "portal voucher: probe login {} gagal: {e}",
                        self.portal.login_url
                    ));
                }
                return;
            }
        };
        self.portal.error_logged = false;
        let status = parse_status(&response.body);
        let was_state = self.portal.state;
        match status {
            PortalStatus::LoggedIn { .. } => {
                self.handle_portal_status(status, &response.body, false);
                // Sisa voucher disegarkan jarang-jarang saja.
                let stale = self
                    .portal
                    .last_status_fetch
                    .map(|t| {
                        t.elapsed()
                            >= Duration::from_secs(PORTAL_STATUS_FETCH_SECS)
                    })
                    .unwrap_or(true);
                if stale || was_state != Some(PortalState::LoggedIn) {
                    self.fetch_portal_status_full();
                }
            }
            PortalStatus::LoggedOut => {
                self.handle_portal_status(status, &response.body, false);
            }
            PortalStatus::Unknown => {
                // Probe tidak dikenali (template portal lain):
                // fetch status penuh sebagai penentu, tetap
                // di-throttle supaya halaman berkode tidak
                // diambil tiap probe.
                let stale = self
                    .portal
                    .last_status_fetch
                    .map(|t| {
                        t.elapsed()
                            >= Duration::from_secs(PORTAL_STATUS_FETCH_SECS)
                    })
                    .unwrap_or(true);
                if stale {
                    self.fetch_portal_status_full();
                } else {
                    self.handle_portal_status(status, &response.body, false);
                }
            }
        }
    }

    /// Login otomatis sesudah logout terdeteksi. Username =
    /// password = kode voucher; CHAP MD5 bila halaman login
    /// membawa challenge. Verifikasi selalu lewat halaman
    /// status sesudah POST, bukan percaya respons POST saja.
    fn try_portal_login(&mut self, status_body: &str) {
        if !self.portal.auto_login || self.portal.code_dpapi.is_empty() {
            return;
        }
        // Fail-closed ACL: folder data tidak terkunci =
        // blob DPAPI tidak dibuka sama sekali.
        if !self.portal.acl_locked {
            if !self.portal.error_logged {
                self.portal.error_logged = true;
                self.log(
                    "portal voucher: login otomatis dimatikan, ACL folder data gagal dikunci (fail-closed)",
                );
            }
            return;
        }
        // Batas retry: 10 kegagalan beruntun = berhenti
        // sampai sesi aktif terbaca / setting berubah.
        if self.portal.failed_attempts >= LOGIN_MAX_FAILED_ATTEMPTS {
            return;
        }
        if let Some(next) = self.portal.next_login_at {
            if std::time::Instant::now() < next {
                return;
            }
        }
        let code = match decrypt_voucher_code(&self.portal.code_dpapi) {
            Ok(code) if !code.trim().is_empty() => code,
            Ok(_) => return,
            Err(e) => {
                self.log(&format!(
                    "portal voucher: kode voucher tidak bisa dibuka DPAPI: {e}"
                ));
                self.portal_login_failed();
                return;
            }
        };
        let login_url = match parse_portal_url(&self.portal.login_url) {
            Ok(url) => url,
            Err(e) => {
                self.log(&format!("portal voucher: URL login tidak valid: {e}"));
                self.portal_login_failed();
                return;
            }
        };
        // Challenge CHAP bisa sudah ada di halaman status yang
        // berubah jadi form; kalau tidak, ambil halaman login.
        let mut chap = parse_chap(status_body);
        let mut cookies: Vec<String> = Vec::new();
        let mut post_url = login_url.clone();
        if chap.is_none() {
            match self.portal_get(&login_url) {
                Ok((page, final_url, page_cookies)) => {
                    chap = parse_chap(&page.body);
                    cookies = page_cookies;
                    post_url = final_url;
                    if matches!(
                        parse_status(&page.body),
                        PortalStatus::LoggedIn { .. }
                    ) {
                        // Sudah login di antara cek dan percobaan.
                        self.portal.state = Some(PortalState::LoggedIn);
                        return;
                    }
                }
                Err(e) => {
                    self.log(&format!(
                        "portal voucher: ambil halaman login gagal: {e}"
                    ));
                    self.portal_login_failed();
                    return;
                }
            }
        }
        // Target POST terkunci satu origin dengan URL login
        // config: redirect halaman login ke origin lain
        // tidak boleh menerima kode voucher.
        if !post_url.same_origin(&login_url) {
            self.log(&format!(
                "portal voucher: target POST {} beda origin dari URL login {}, ditolak",
                post_url.authority(),
                login_url.authority()
            ));
            self.portal_login_failed();
            return;
        }
        self.log(&format!(
            "portal voucher: mencoba login otomatis kode {} ({})",
            mask_code(&code),
            if chap.is_some() { "CHAP MD5" } else { "form biasa" }
        ));
        let body = login_body(
            &code,
            chap.as_ref().map(|(id, challenge)| (*id, challenge.as_slice())),
        );
        if let Err(e) = self.portal_http("POST", &post_url, Some(&body), &cookies) {
            self.log(&format!("portal voucher: POST login gagal: {e}"));
            self.portal_login_failed();
            return;
        }
        // Verifikasi lewat probe halaman login (tanpa kode);
        // fetch status penuh sekali sesudah berhasil hanya
        // untuk sisa voucher.
        match self.portal_get(&login_url) {
            Ok((page, _, _)) => match parse_status(&page.body) {
                PortalStatus::LoggedIn { .. } => {
                    self.log(
                        "portal voucher: login otomatis BERHASIL, sesi aktif",
                    );
                    self.portal.state = Some(PortalState::LoggedIn);
                    self.portal.failed_attempts = 0;
                    self.portal.next_login_at = None;
                    self.portal.login_failed_notified = false;
                    self.info =
                        Some("Sesi voucher login otomatis berhasil.".to_string());
                    self.portal_notify(UpstreamNotification::PortalRecovered);
                    self.fetch_portal_status_full();
                }
                _ => {
                    self.log(
                        "portal voucher: login otomatis belum berhasil, sesi masih logout/tidak dikenali",
                    );
                    self.portal_login_failed();
                }
            },
            Err(e) => {
                self.log(&format!(
                    "portal voucher: verifikasi sesudah login gagal: {e}"
                ));
                self.portal_login_failed();
            }
        }
    }

    fn portal_login_failed(&mut self) {
        self.portal.failed_attempts += 1;
        let backoff = login_backoff_secs(self.portal.failed_attempts);
        self.portal.next_login_at = Some(
            std::time::Instant::now() + Duration::from_secs(backoff),
        );
        if self.portal.failed_attempts >= LOGIN_MAX_FAILED_ATTEMPTS {
            self.log(&format!(
                "portal voucher: percobaan login gagal ke-{}; batas {} tercapai, login otomatis berhenti sampai sesi aktif/setting berubah",
                self.portal.failed_attempts, LOGIN_MAX_FAILED_ATTEMPTS
            ));
        } else {
            self.log(&format!(
                "portal voucher: percobaan login gagal ke-{}, dicoba lagi dalam {backoff} detik",
                self.portal.failed_attempts
            ));
        }
        if !self.portal.login_failed_notified {
            self.portal.login_failed_notified = true;
            self.portal_notify(UpstreamNotification::PortalLoginFailed);
        }
    }

    /// Cek berkala (tiap `UPSTREAM_CHECK_SECS` detik saat
    /// running): watchdog upstream probe gateway/DNS. Putus ->
    /// log jelas + status GUI upstream putus, hotspot tetap
    /// nyala. Reconnect HANYA bila asosiasi Wi-Fi benar-benar
    /// putus (adapter down/tidak ada IP), memakai profil
    /// tersimpan yang sama tanpa ganti MAC/identitas dan tanpa
    /// menyentuh captive portal/sesi voucher (syarat Syahril:
    /// watchdog tidak boleh bikin voucher login ulang). Bila
    /// masih terasosiasi tapi gateway/DNS mati, TIDAK ada
    /// disconnect/kick agresif — cukup deteksi+log+status,
    /// pemulihan menunggu upstream kembali sendiri. IP upstream
    /// berubah -> NAT Router diperbarui. Mode ICS: sharing
    /// hilang sesudah upstream sehat dipasang lagi.
    pub fn check_upstream_and_retry(&mut self) {
        // Portal dipantau walau hotspot mati: sesi voucher
        // yang logout sebelum Start tetap terdeteksi/login.
        self.check_portal();
        if !self.running {
            return;
        }
        let hotspot_active = match self.wlan.status_info() {
            Ok(st) => st.state == 2,
            Err(e) => {
                self.log(&format!("cek berkala: status hotspot gagal: {e}"));
                return;
            }
        };
        let adapters = match list_adapters() {
            Ok(a) => a,
            Err(e) => {
                self.log(&format!("cek berkala: daftar adapter gagal: {e}"));
                return;
            }
        };
        let probe = self.probe_upstream(&adapters);
        match self.watchdog.observe(probe.ok) {
            WatchdogAction::DeclaredDown => {
                self.upstream_down = true;
                self.log(&format!(
                    "WATCHDOG upstream PUTUS: {}. Hotspot tetap nyala; {}",
                    probe.detail,
                    if probe.associated {
                        "masih terasosiasi, tidak reconnect agresif demi sesi voucher"
                    } else {
                        "mencoba asosiasi ulang profil tersimpan"
                    }
                ));
                self.info = Some(
                    "Upstream putus. Hotspot tetap nyala, menunggu upstream kembali."
                        .to_string(),
                );
                let notification = self.upstream_notify.on_declared_down(
                    self.notify_clock_start.elapsed().as_secs(),
                    self.notify_upstream,
                    !probe.associated,
                );
                self.queue_upstream_notification(notification);
                if !probe.associated {
                    self.reconnect_wlan();
                }
            }
            WatchdogAction::Reconnect => {
                if probe.associated {
                    self.log(&format!(
                        "WATCHDOG upstream masih putus: {}. Tetap menunggu tanpa disconnect (sesi voucher)",
                        probe.detail
                    ));
                } else {
                    self.log(&format!(
                        "WATCHDOG upstream masih putus: {}. Asosiasi ulang profil tersimpan",
                        probe.detail
                    ));
                    self.reconnect_wlan();
                }
            }
            WatchdogAction::RebootDue => {
                self.upstream_down = true;
                let scheduled = self.escalate_reboot(&probe.detail);
                let notification = self
                    .upstream_notify
                    .on_reboot_escalation(self.notify_upstream, scheduled);
                self.queue_upstream_notification(notification);
            }
            WatchdogAction::Recovered => {
                self.mark_healthy_since_reboot();
                self.upstream_down = false;
                self.log(&format!(
                    "WATCHDOG upstream PULIH: {}",
                    probe.detail
                ));
                self.info = Some("Upstream pulih.".to_string());
                let notification =
                    self.upstream_notify.on_recovered(self.notify_upstream);
                self.queue_upstream_notification(notification);
                self.capture_wlan_profile();
                self.sync_nat_upstream_ip(probe.ip);
            }
            WatchdogAction::None => {
                if probe.ok {
                    self.mark_healthy_since_reboot();
                    self.upstream_down = false;
                    self.capture_wlan_profile();
                    self.sync_nat_upstream_ip(probe.ip);
                } else if self.watchdog.is_down() {
                    self.upstream_down = true;
                }
            }
        }
        if self.mode == Mode::Router {
            // Penegakan berkala DHCP tunggal: ICS yang
            // dinyalakan lagi di luar app (MyPublicWiFi/ncpa)
            // selagi Router jalan dimatikan lagi, allocator
            // 137.x tidak boleh menjawab berdampingan.
            if self.running {
                if let Some(state) = self.persisted.clone() {
                    if let (Some(up), Some(hot)) =
                        (state.upstream_idx, state.hotspot_idx)
                    {
                        if let Err(e) = self.disable_conflicting_ics(up, hot) {
                            self.log(&format!(
                                "cek berkala: matikan ICS konflik gagal: {e}"
                            ));
                        }
                    }
                }
            }
            if self.running && !hotspot_active {
                if !self.hotspot_down {
                    self.log(
                        "hotspot mati di luar aplikasi; tekan Stop lalu Start untuk menyalakan lagi",
                    );
                }
                self.hotspot_down = true;
            } else if hotspot_active {
                self.hotspot_down = false;
            }
            return;
        }
        // Mode ICS: keputusan lama, tapi upstream_up dari probe
        // watchdog (gateway/DNS menjawab), bukan sekadar adapter up.
        let sharing = match self.ics.active_sharing() {
            Ok(active) => {
                let installed = self.ics.installed().or_else(|| {
                    self.persisted.as_ref().and_then(|s| s.installed_ics)
                });
                installed.map(|(public, private)| {
                    active.iter().any(|a| a.index == public && a.kind == SharingKind::Public)
                        && active
                            .iter()
                            .any(|a| a.index == private && a.kind == SharingKind::Private)
                })
            }
            Err(e) => {
                self.log(&format!("cek berkala: status sharing ICS gagal: {e}"));
                None
            }
        };
        self.sharing_active = sharing;
        match decide_retry(self.running, hotspot_active, probe.ok, sharing) {
            RetryDecision::NotRunning | RetryDecision::Ok => {
                self.hotspot_down = false;
            }
            RetryDecision::UpstreamDown => {
                self.hotspot_down = false;
            }
            RetryDecision::HotspotDown => {
                if !self.hotspot_down {
                    self.log(
                        "hotspot mati di luar aplikasi; tekan Stop untuk \
                         restore ICS, atau Start untuk menyalakan lagi",
                    );
                }
                self.hotspot_down = true;
            }
            RetryDecision::ReenableIcs => {
                self.hotspot_down = false;
                let pair = self.ics.installed().or_else(|| {
                    self.persisted.as_ref().and_then(|s| s.installed_ics)
                });
                if let Some((public, private)) = pair {
                    self.log(&format!(
                        "sharing ICS hilang padahal upstream hidup; memasang lagi ({public} -> {private})"
                    ));
                    match self.ics.enable_sharing(public, private) {
                        Ok(()) => {
                            self.sharing_active = Some(true);
                            self.last_error = None;
                            self.info =
                                Some("ICS dipasang lagi sesudah upstream kembali.".to_string());
                            self.log("ICS berhasil dipasang lagi");
                        }
                        Err(e) => {
                            self.sharing_active = Some(false);
                            self.log(&format!(
                                "pasang ulang ICS gagal, dicoba lagi cek berikutnya: {e}"
                            ));
                            self.last_error = Some(format!(
                                "ICS belum terpasang (dicoba lagi berkala): {e}"
                            ));
                        }
                    }
                }
            }
        }
    }

    /// Terapkan opsi reboot otomatis ke watchdog hidup.
    pub fn set_auto_reboot(&mut self, enabled: bool) {
        self.auto_reboot = enabled;
        self.log(&format!("reboot otomatis watchdog: {enabled}"));
    }

    /// Terapkan opsi notifikasi tray upstream ke service
    /// hidup (toggle Pengaturan, tanpa restart hotspot).
    pub fn set_notify_upstream(&mut self, enabled: bool) {
        self.notify_upstream = enabled;
        self.log(&format!("notifikasi tray upstream: {enabled}"));
    }

    fn queue_upstream_notification(
        &mut self,
        notification: Option<UpstreamNotification>,
    ) {
        if let Some(notification) = notification {
            self.log(&format!("notifikasi tray upstream: {notification:?}"));
            self.pending_upstream_notifications.push(notification);
            // GUI bisa tertutup lama di mode service: antrean
            // dibatasi, yang tertua dibuang.
            while self.pending_upstream_notifications.len()
                > PENDING_NOTIFICATION_CAP
            {
                self.pending_upstream_notifications.remove(0);
            }
        }
    }

    fn reboot_marker_path(&self) -> std::path::PathBuf {
        self.paths.dir.join("watchdog-reboot.txt")
    }

    /// Catat upstream pernah sehat sesudah reboot otomatis
    /// terakhir (syarat anti-loop reboot berikutnya).
    fn mark_healthy_since_reboot(&self) {
        let path = self.reboot_marker_path();
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Some((secs, false)) = parse_reboot_marker(&text) {
                let _ = std::fs::write(&path, format_reboot_marker(secs, true));
                self.log("watchdog: upstream sehat sesudah reboot otomatis terakhir");
            }
        }
    }

    /// Eskalasi terakhir: reboot Windows sesudah upstream putus
    /// melewati ambang, bila config mengizinkan dan cooldown
    /// anti-loop lolos. Marker ditulis SEBELUM shutdown supaya
    /// cooldown bertahan lintas boot; autostart + auto-start
    /// memulihkan hotspot sesudah boot. Grace 30 detik bisa
    /// dibatalkan `shutdown /a`. Mengembalikan true hanya bila
    /// `shutdown /r` benar-benar terjadwal (untuk balloon
    /// eskalasi yang membedakan terjadwal vs ditahan/gagal).
    fn escalate_reboot(&mut self, detail: &str) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let marker = std::fs::read_to_string(self.reboot_marker_path())
            .ok()
            .and_then(|t| parse_reboot_marker(&t));
        let secs_since = marker.map(|(secs, _)| now.saturating_sub(secs));
        let healthy_since = marker.map(|(_, h)| h).unwrap_or(false);
        if !reboot_allowed(self.auto_reboot, secs_since, healthy_since) {
            self.log(&format!(
                "WATCHDOG reboot otomatis TIDAK dijalankan: config={}, sejak reboot terakhir {:?} detik (cooldown {} detik), sehat sejak reboot terakhir={}. Upstream: {}",
                self.auto_reboot, secs_since, REBOOT_COOLDOWN_SECS, healthy_since, detail
            ));
            self.info = Some(
                "Upstream putus lama; reboot otomatis ditahan config/cooldown."
                    .to_string(),
            );
            return false;
        }
        let reason = format!(
            "upstream putus {} cek beruntun sesudah dinyatakan putus: {}",
            REBOOT_AFTER_DOWN_CHECKS, detail
        );
        self.log(&format!("WATCHDOG REBOOT OTOMATIS dalam 30 detik: {reason}"));
        self.info = Some(format!(
            "Reboot otomatis dalam 30 detik: {reason}. Batalkan dengan shutdown /a."
        ));
        if let Err(e) = std::fs::write(
            self.reboot_marker_path(),
            format_reboot_marker(now, false),
        ) {
            // Tanpa marker anti-loop tidak terjamin: jangan reboot.
            self.log(&format!(
                "WATCHDOG reboot dibatalkan: marker anti-loop gagal ditulis: {e}"
            ));
            self.info = Some(
                "Reboot otomatis dibatalkan: marker anti-loop gagal ditulis."
                    .to_string(),
            );
            return false;
        }
        match run_quiet(
            "shutdown",
            &[
                "/r",
                "/t",
                "30",
                "/c",
                "Hotspot Repeater Rust: upstream Wi-Fi putus lama, reboot pemulihan otomatis. Batalkan: shutdown /a",
            ],
        ) {
            Ok(out) if out.status.success() => {
                self.log("WATCHDOG shutdown /r /t 30 terjadwal");
                true
            }
            Ok(out) => {
                self.log(&format!(
                    "WATCHDOG shutdown GAGAL: {} {}",
                    String::from_utf8_lossy(&out.stdout).trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
                self.info = Some(
                    "Reboot otomatis gagal dijadwalkan; lihat log.".to_string(),
                );
                false
            }
            Err(e) => {
                self.log(&format!("WATCHDOG shutdown GAGAL dijalankan: {e}"));
                self.info = Some(
                    "Reboot otomatis gagal dijadwalkan; lihat log.".to_string(),
                );
                false
            }
        }
    }

    /// Probe upstream: adapter up + punya IP + (ping gateway
    /// menjawab ATAU DNS publik menjawab). Adapter up/IP lama
    /// saja tidak cukup (kejadian 31 Des: IP menempel, gateway
    /// mati berjam-jam tanpa log).
    fn probe_upstream(&self, adapters: &[AdapterInfo]) -> UpstreamProbe {
        let state = self.persisted.as_ref();
        let idx = state.and_then(|s| s.upstream_idx);
        // Nama dulu: indeks adapter bisa berubah sesudah reboot,
        // nama koneksi stabil.
        let adapter = state
            .and_then(|s| s.upstream_name.as_ref())
            .and_then(|name| {
                adapters.iter().find(|a| a.name.eq_ignore_ascii_case(name))
            })
            .or_else(|| idx.and_then(|i| adapters.iter().find(|a| a.index == i)));
        let Some(adapter) = adapter else {
            return UpstreamProbe {
                ok: false,
                associated: false,
                ip: None,
                detail: "adapter upstream tidak ditemukan".to_string(),
            };
        };
        let ip = adapter_ipv4_address(adapter.index).ok().flatten();
        if !adapter.is_up || ip.is_none() {
            return UpstreamProbe {
                ok: false,
                associated: false,
                ip,
                detail: format!(
                    "adapter {} {} IP {:?}",
                    adapter.name,
                    if adapter.is_up { "up" } else { "down" },
                    ip
                ),
            };
        }
        let ip = ip.unwrap();
        let gateway = adapter_gateway(adapter.index).ok().flatten();
        let ping_ok = gateway.map(ping_gateway);
        if ping_ok == Some(true) {
            return UpstreamProbe {
                ok: true,
                associated: true,
                ip: Some(ip),
                detail: format!("{} IP {ip}, gateway {:?} menjawab ping", adapter.name, gateway),
            };
        }
        let dns_servers = adapter_dns_servers(adapter.index).unwrap_or_default();
        let dns_ok = dns_probe(&dns_servers);
        UpstreamProbe {
            ok: dns_ok,
            associated: true,
            ip: Some(ip),
            detail: format!(
                "{} IP {ip}, gateway {:?} ping {}, DNS upstream {:?}/publik {}",
                adapter.name,
                gateway,
                match ping_ok {
                    Some(true) => "ok",
                    Some(false) => "gagal",
                    None => "tidak diketahui",
                },
                dns_servers,
                if dns_ok { "ok" } else { "gagal" }
            ),
        }
    }

    /// Tangkap profil Wi-Fi tersimpan selagi sehat. Hanya
    /// membaca `netsh wlan show interfaces`; tidak mengubah
    /// asosiasi/sesi apa pun.
    fn capture_wlan_profile(&mut self) {
        if let Ok(out) = run_quiet("netsh", &["wlan", "show", "interfaces"]) {
            if let Some(profile) =
                parse_wlan_profile(&String::from_utf8_lossy(&out.stdout))
            {
                if self.wlan_profile.as_deref() != Some(profile.as_str()) {
                    self.log(&format!("profil Wi-Fi upstream tersimpan: {profile:?}"));
                    self.wlan_profile = Some(profile);
                }
            }
        }
    }

    /// Asosiasi ulang profil tersimpan yang sama. HANYA dipanggil
    /// saat asosiasi benar-benar putus. Tanpa disconnect, tanpa
    /// ganti MAC/identitas, tanpa menyentuh captive portal:
    /// sesi voucher berbasis MAC yang sama tetap berlaku.
    fn reconnect_wlan(&mut self) {
        let Some(profile) = self.wlan_profile.clone() else {
            self.log(
                "WATCHDOG reconnect dilewati: profil Wi-Fi tersimpan belum tertangkap",
            );
            return;
        };
        let interface = self
            .persisted
            .as_ref()
            .and_then(|s| s.upstream_name.clone())
            .unwrap_or_else(|| "Wi-Fi".to_string());
        match run_quiet(
            "netsh",
            &[
                "wlan",
                "connect",
                &format!("name={profile}"),
                &format!("interface={interface}"),
            ],
        ) {
            Ok(out) => self.log(&format!(
                "WATCHDOG netsh wlan connect profil {profile:?} interface {interface:?}: {}",
                String::from_utf8_lossy(&out.stdout).trim()
            )),
            Err(e) => self.log(&format!("WATCHDOG netsh wlan connect GAGAL: {e}")),
        }
    }

    /// IP upstream berubah (DHCP renew/reconnect): NAT Router
    /// mengikuti tanpa restart hotspot/DHCP/DNS.
    fn sync_nat_upstream_ip(&mut self, ip: Option<std::net::Ipv4Addr>) {
        // Kandidat DNS forwarder mengikuti DNS adapter upstream
        // terkini walau IP tidak berubah (renew bisa mengganti
        // DNS saja).
        if let (Some(router), Some(idx)) = (
            self.router.as_ref(),
            self.persisted.as_ref().and_then(|s| s.upstream_idx),
        ) {
            let upstream_dns = adapter_dns_servers(idx).unwrap_or_default();
            router.set_upstream_dns(self.dns_mode, self.dns_shared, &upstream_dns);
        }
        let Some(ip) = ip else { return };
        if self.upstream_ip == Some(ip) {
            return;
        }
        if let Some(router) = self.router.as_mut() {
            match router.set_upstream_ip(ip) {
                Ok(true) => {
                    self.log(&format!("WATCHDOG NAT upstream IP diperbarui ke {ip}"));
                    self.upstream_ip = Some(ip);
                }
                Ok(false) => self.upstream_ip = Some(ip),
                Err(e) => self.log(&format!(
                    "WATCHDOG update NAT upstream IP ke {ip} GAGAL: {e}"
                )),
            }
        } else {
            self.upstream_ip = Some(ip);
        }
    }


    fn upstream_is_up(&self, adapters: &[AdapterInfo]) -> Option<bool> {
        let state = self.persisted.as_ref()?;
        if let Some(idx) = state.upstream_idx {
            if let Some(a) = adapters.iter().find(|a| a.index == idx) {
                return Some(a.is_up);
            }
        }
        let name = state.upstream_name.as_ref()?;
        adapters
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(name))
            .map(|a| a.is_up)
    }

    /// Snapshot segar: status hosted network, adapter, dan klien
    /// ARP (subnet adapter hosted, fallback 192.168.137.0/24).
    /// Kegagalan sebagian dicatat di `last_error`, bukan menggagalkan
    /// seluruh snapshot.
    /// Terapkan blacklist baru ke runtime hidup (tanpa restart).
    pub fn set_blacklist(&mut self, macs: Vec<String>) {
        self.blacklist = macs.iter().filter_map(|m| parse_mac(m)).collect();
        if let Some(r) = &self.router {
            r.set_blacklist(&self.blacklist);
        }
        self.log(&format!("blacklist diterapkan: {} MAC", self.blacklist.len()));
    }

    /// Terapkan pause manual baru ke runtime hidup (tanpa
    /// restart). Yang dikirim ke NAT selalu pause EFEKTIF
    /// (manual OR jadwal jam malam aktif): resume manual di
    /// tengah jendela malam tidak boleh membuka blokir jadwal
    /// walau sesaat sampai tick berikutnya.
    pub fn set_paused(&mut self, macs: Vec<String>) {
        self.paused = macs.iter().filter_map(|m| parse_mac(m)).collect();
        self.apply_effective_paused();
        self.log(&format!("pause diterapkan: {} MAC", self.paused.len()));
    }

    /// Terapkan jadwal jam malam baru ke runtime hidup (tanpa
    /// restart). Entri tidak valid/duplikat dibuang terlog,
    /// bukan menggagalkan apa pun.
    pub fn set_night_schedules(&mut self, schedules: Vec<NightSchedule>) {
        let sanitized = sanitized_schedules(&schedules);
        if sanitized.len() != schedules.len() {
            self.log(&format!(
                "PERINGATAN {} jadwal jam malam tidak valid/duplikat dibuang",
                schedules.len() - sanitized.len()
            ));
        }
        self.night_schedules = sanitized;
        self.log(&format!(
            "jadwal jam malam diterapkan: {} perangkat",
            self.night_schedules.len()
        ));
        self.tick_night_schedules();
    }

    /// Kirim pause efektif (manual OR jadwal aktif menit ini)
    /// ke NAT runtime. Lease DHCP tidak disentuh: MAC yang
    /// baru dapat lease sesudah ini ikut ter-pause lewat
    /// refresh IP di runtime (pola pause manual yang sama).
    fn apply_effective_paused(&self) {
        if let Some(r) = &self.router {
            let mut macs = effective_paused_macs(
                &self.paused,
                &self.night_schedules,
                local_minutes_of_day(),
            );
            for mac in self.yt_limited_macs() {
                if !macs.contains(&mac) {
                    macs.push(mac);
                }
            }
            r.set_paused(&macs);
        }
    }

    fn yt_now_epoch() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn yt_limited_macs(&self) -> Vec<[u8; 6]> {
        let now = Self::yt_now_epoch();
        self.youtube_limits
            .iter()
            .filter(|l| l.enabled)
            .filter_map(|l| l.mac_bytes())
            .filter(|mac| {
                self.yt_tracker
                    .state_for(*mac)
                    .and_then(|s| s.limited_remaining(now))
                    .is_some()
            })
            .collect()
    }

    /// Terapkan limit YouTube baru ke runtime hidup.
    pub fn set_youtube_limits(&mut self, limits: Vec<YoutubeLimit>) {
        let sanitized = sanitized_youtube_limits(&limits);
        if sanitized.len() != limits.len() {
            self.log(&format!(
                "PERINGATAN {} limit YouTube tidak valid/duplikat dibuang",
                limits.len() - sanitized.len()
            ));
        }
        self.youtube_limits = sanitized;
        self.log(&format!(
            "limit YouTube diterapkan: {} perangkat",
            self.youtube_limits.len()
        ));
        self.apply_effective_paused();
    }

    fn save_yt_tracker(&self) {
        if let Ok(text) = serde_json::to_string(&self.yt_tracker) {
            let _ = std::fs::write(self.paths.dir.join("ytlimit.json"), text);
        }
    }

    /// Tick limit YouTube tiap snapshot (~5 detik): deteksi
    /// streaming per MAC ter-limit dari sinyal runtime
    /// (DNS/SNI/googlevideo), majukan timer, terapkan pause
    /// + captive saat limit, pulihkan sesudah jeda/kuota.
    fn tick_youtube_limits(
        &mut self,
        stats: &[([u8; 6], std::net::Ipv4Addr, Option<String>, u64, u64)],
    ) {
        if self.youtube_limits.iter().all(|l| !l.enabled) {
            self.yt_last_tick = std::time::Instant::now();
            return;
        }
        let dt = self.yt_last_tick.elapsed().as_secs().clamp(1, 15);
        self.yt_last_tick = std::time::Instant::now();
        let now = Self::yt_now_epoch();
        let date = local_date().to_string();
        let day_end = now + (1440 - local_minutes_of_day() as i64) * 60;
        let signals = self.router.as_ref().map(|r| r.yt_signals());
        let mut captive: std::collections::HashMap<std::net::Ipv4Addr, u64> =
            std::collections::HashMap::new();
        let mut changed = false;
        for limit in self.youtube_limits.clone() {
            if !limit.enabled {
                continue;
            }
            let Some(mac) = limit.mac_bytes() else { continue };
            let entry = stats.iter().find(|(m, _, _, _, _)| *m == mac);
            let (ip, hostname, download) = match entry {
                Some((_, ip, hostname, _, down)) => {
                    (Some(*ip), hostname.clone(), *down)
                }
                None => (None, None, 0),
            };
            let download_delta = download
                .saturating_sub(self.yt_prev_download.get(&mac).copied().unwrap_or(download));
            self.yt_prev_download.insert(mac, download);
            let mut active = false;
            if let (Some(signals), Some(ip)) = (&signals, ip) {
                let signals = signals.lock().unwrap_or_else(|e| e.into_inner());
                let gv_total = signals.googlevideo_bytes_total(ip);
                let gv_delta = gv_total.saturating_sub(
                    self.yt_prev_googlevideo.get(&mac).copied().unwrap_or(gv_total),
                );
                self.yt_prev_googlevideo.insert(mac, gv_total);
                active = signals.streaming_active(ip, gv_delta, download_delta);
            }
            let device = hostname
                .clone()
                .unwrap_or_else(|| format_mac(mac));
            match self.yt_tracker.observe(&limit, &date, now, day_end, active, dt) {
                Some(YtEvent::BreakStarted { remaining_secs }) => {
                    changed = true;
                    self.log(&format!(
                        "limit YouTube {device} ({}): sesi {} menit penuh, jeda {} menit, internet device di-pause + halaman istirahat",
                        format_mac(mac), limit.session_minutes, limit.break_minutes
                    ));
                    let _ = remaining_secs;
                    self.pending_upstream_notifications.push(
                        UpstreamNotification::YoutubeLimitReached {
                            device: device.clone(),
                            quota: false,
                        },
                    );
                }
                Some(YtEvent::QuotaReached) => {
                    changed = true;
                    self.log(&format!(
                        "limit YouTube {device} ({}): kuota {} menit/hari habis, internet device di-pause sampai besok",
                        format_mac(mac), limit.daily_minutes
                    ));
                    self.pending_upstream_notifications.push(
                        UpstreamNotification::YoutubeLimitReached {
                            device: device.clone(),
                            quota: true,
                        },
                    );
                }
                Some(YtEvent::Recovered) => {
                    changed = true;
                    self.log(&format!(
                        "limit YouTube {device} ({}): jeda/kuota selesai, akses pulih",
                        format_mac(mac)
                    ));
                    self.pending_upstream_notifications.push(
                        UpstreamNotification::YoutubeLimitRecovered {
                            device: device.clone(),
                        },
                    );
                }
                None => {}
            }
            if let (Some(ip), Some(remaining)) = (
                ip,
                self.yt_tracker
                    .state_for(mac)
                    .and_then(|s| s.limited_remaining(now)),
            ) {
                captive.insert(ip, remaining);
            }
            if active {
                changed = true;
            }
        }
        while self.pending_upstream_notifications.len() > PENDING_NOTIFICATION_CAP {
            self.pending_upstream_notifications.remove(0);
        }
        if let Some(router) = &self.router {
            router.set_captive(captive);
        }
        self.apply_effective_paused();
        if changed {
            self.save_yt_tracker();
        }
    }

    /// Tick berkala jadwal jam malam (dipanggil tiap snapshot
    /// 5 detik dari worker GUI, plus saat Start/edit jadwal):
    /// hitung MAC yang masuk/keluar jendela lokal, log
    /// transisinya sekali, lalu terapkan pause efektif.
    /// Penerapan diulang tiap tick (idempoten) supaya Start
    /// di tengah jendela dan lease baru selalu tertangkap.
    fn tick_night_schedules(&mut self) {
        let current = active_schedule_macs(
            &self.night_schedules,
            local_minutes_of_day(),
        );
        let (entered, exited) =
            schedule_transitions(&self.schedule_active_macs, &current);
        for mac in &entered {
            let window = self
                .night_schedules
                .iter()
                .find(|s| s.mac_bytes() == Some(*mac))
                .map(|s| s.window_label())
                .unwrap_or_default();
            if self.router.is_some() {
                self.log(&format!(
                    "jam malam MULAI {} ({window}): trafik NAT di-pause, lease DHCP tetap",
                    format_mac(*mac)
                ));
            } else {
                self.log(&format!(
                    "jam malam MULAI {} ({window}): jadwal aktif, berlaku saat Mode Router jalan",
                    format_mac(*mac)
                ));
            }
        }
        for mac in &exited {
            self.log(&format!(
                "jam malam SELESAI {}: blokir jadwal dilepas (pause manual tetap bila ada)",
                format_mac(*mac)
            ));
        }
        self.schedule_active_macs = current;
        self.apply_effective_paused();
    }

    /// Terapkan limit bandwidth baru ke runtime hidup (tanpa
    /// restart); disimpan juga supaya Start berikutnya dari
    /// config yang sama konsisten. Mode ICS tidak punya NAT
    /// kita, limit hanya berlaku Mode Router.
    pub fn set_bandwidth_limit(&mut self, limit: BandwidthLimit) {
        self.bandwidth = limit;
        if let Some(r) = &self.router {
            r.set_bandwidth_limit(limit);
        }
        self.log(&format!(
            "limit bandwidth diterapkan: per klien {} kbps, total {} kbps, auto-fair {}",
            limit.per_client_kbps, limit.total_kbps, limit.auto_fair
        ));
    }

    /// Terapkan queue tree baru ke runtime hidup (tanpa
    /// restart). Mode ICS tidak punya NAT kita, hanya
    /// berlaku Mode Router.
    pub fn set_queue_tree(&mut self, queue: QueueTree) {
        self.queue_tree = queue;
        if let Some(r) = &self.router {
            r.set_queue_tree(queue);
        }
        self.log(&format!(
            "queue tree diterapkan: {} total {} kbps per arah, share {}/{}/{}/{}%",
            if queue.enabled { "aktif" } else { "mati" },
            queue.total_kbps,
            queue.call_share_pct,
            queue.browsing_share_pct,
            queue.youtube_share_pct,
            queue.download_share_pct
        ));
    }

    /// Terapkan normalisasi TTL baru ke NAT hidup (tanpa
    /// restart). Mode ICS tidak punya NAT kita, hanya
    /// berlaku Mode Router.
    pub fn set_ttl_normalize(&mut self, enabled: bool) {
        self.ttl_normalize = enabled;
        if let Some(r) = &self.router {
            r.set_ttl_normalize(enabled);
        }
        self.log(&format!(
            "normalisasi TTL diterapkan: {}",
            if enabled { "aktif (TTL 128)" } else { "mati" }
        ));
    }

    /// Terapkan mode DNS baru ke forwarder hidup (tanpa
    /// restart); disimpan juga supaya watchdog/Start
    /// berikutnya konsisten. Mode ICS tidak punya forwarder
    /// kita, mode hanya berlaku Mode Router. Query baru
    /// langsung memakai kandidat baru; lease lama
    /// mempertahankan DNS opsi 6 sampai renew/reconnect.
    pub fn set_dns_mode(&mut self, mode: DnsMode, shared_dns: std::net::Ipv4Addr) {
        self.dns_mode = mode;
        self.dns_shared = shared_dns;
        if let Some(r) = &self.router {
            r.set_dns_mode(mode, shared_dns);
        }
        self.log(&format!(
            "DNS mode diterapkan: {mode:?}, DNS dibagikan ke klien {shared_dns}"
        ));
        if matches!(mode, DnsMode::Adblock | DnsMode::Family) {
            self.log(
                "DNS terfilter tanpa DNS voucher: portal login voucher                  mungkin tidak muncul; login dulu dengan mode Upstream                  bila portal tidak terbuka",
            );
        }
    }

    /// Amati counter NAT sesi dari `client_stats` runtime
    /// Router: jadi delta harian pending per MAC, flush
    /// berkala tiap [`FLUSH_INTERVAL_SECS`], dan saat tanggal
    /// lokal berganti flush + prune retensi. Dipanggil tiap
    /// snapshot (5 detik) dan sekali terakhir di Stop.
    fn observe_usage(
        &mut self,
        stats: &[([u8; 6], std::net::Ipv4Addr, Option<String>, u64, u64)],
    ) {
        let today = local_date();
        let date_changed = self.usage_last_date != Some(today);
        self.usage_tracker.observe(
            today,
            stats.iter().map(|(mac, _ip, hostname, up, down)| {
                (*mac, hostname.as_deref(), *up, *down)
            }),
        );
        if date_changed {
            if self.usage_last_date.is_some() {
                self.log(&format!(
                    "tanggal berganti ke {today}: flush + prune riwayat pemakaian"
                ));
                self.flush_usage("ganti tanggal");
                if let Some(store) = &mut self.usage_store {
                    if let Err(e) = store.prune(today, RETENTION_DAYS) {
                        self.log(&format!(
                            "PERINGATAN prune riwayat pemakaian gagal: {e}"
                        ));
                    }
                }
            }
            self.usage_last_date = Some(today);
        } else if self.usage_tracker.has_pending()
            && self.usage_last_flush.elapsed()
                >= Duration::from_secs(FLUSH_INTERVAL_SECS)
        {
            self.flush_usage("berkala");
        }
    }

    /// Tulis delta pending ke SQLite. Gagal = pending
    /// dipertahankan untuk flush berikutnya dan error terlog
    /// sekali (bukan tiap snapshot); hotspot tidak terpengaruh.
    fn flush_usage(&mut self, reason: &str) {
        if !self.usage_tracker.has_pending() {
            self.usage_last_flush = std::time::Instant::now();
            return;
        }
        let deltas = self.usage_tracker.pending_deltas();
        match &mut self.usage_store {
            Some(store) => match store.add_deltas(&deltas) {
                Ok(()) => {
                    self.usage_tracker.clear_pending();
                    self.usage_last_flush = std::time::Instant::now();
                    self.usage_error_logged = false;
                }
                Err(e) => {
                    if !self.usage_error_logged {
                        self.usage_error_logged = true;
                        self.log(&format!(
                            "PERINGATAN flush riwayat pemakaian ({reason}) gagal, dicoba lagi nanti: {e}"
                        ));
                    }
                }
            },
            None => {
                // Database tidak tersedia sejak launch: delta
                // pending tetap di memori untuk kolom hari ini
                // sesi ini, tidak dibuang.
                self.usage_last_flush = std::time::Instant::now();
            }
        }
    }

    /// Isi total hari ini per klien: baris SQLite tanggal
    /// lokal hari ini + delta pending yang belum ter-flush.
    fn fill_today_usage(&mut self, clients: &mut [Client]) {
        let today = local_date();
        // Kunci nama + MAC: device yang MAC acaknya berubah
        // hari ini tetap satu total (baris SQLite sudah
        // digabung per device oleh totals_on).
        let mut by_name: std::collections::HashMap<String, (u64, u64)> =
            std::collections::HashMap::new();
        let mut by_mac: std::collections::HashMap<[u8; 6], (u64, u64)> =
            std::collections::HashMap::new();
        if let Some(store) = &self.usage_store {
            match store.totals_on(today) {
                Ok(rows) => {
                    for row in rows {
                        if let Some(key) =
                            device_name_key(row.hostname.as_deref())
                        {
                            by_name.insert(
                                key,
                                (row.upload_bytes, row.download_bytes),
                            );
                        }
                        for mac_text in &row.macs {
                            if let Some(mac) = parse_mac(mac_text) {
                                by_mac.insert(
                                    mac,
                                    (row.upload_bytes, row.download_bytes),
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    if !self.usage_error_logged {
                        self.usage_error_logged = true;
                        self.log(&format!(
                            "PERINGATAN membaca riwayat hari ini gagal: {e}"
                        ));
                    }
                }
            }
        }
        for (mac, hostname, up, down) in
            self.usage_tracker.pending_totals_on(today)
        {
            // Pending masuk kunci nama bila hostname dikenal
            // supaya ikut total device yang MAC-nya berubah;
            // tanpa nama masuk kunci MAC-nya sendiri.
            let slot = match device_name_key(hostname.as_deref()) {
                Some(key) => by_name.entry(key).or_default(),
                None => by_mac.entry(mac).or_default(),
            };
            slot.0 = slot.0.saturating_add(up);
            slot.1 = slot.1.saturating_add(down);
        }
        for client in clients.iter_mut() {
            let found = device_name_key(client.hostname.as_deref())
                .and_then(|key| by_name.get(&key).copied())
                .or_else(|| by_mac.get(&client.mac).copied());
            if let Some((up, down)) = found {
                client.today_upload_bytes = up;
                client.today_download_bytes = down;
            }
        }
    }

    /// Snapshot untuk GUI: menguras antrean notifikasi tray
    /// (klien baru + upstream) ke snapshot ini.
    pub fn snapshot(&mut self) -> Snapshot {
        self.snapshot_inner(&mut || {}, true)
    }

    /// Tick berkala host service tanpa GUI: denyut jadwal jam
    /// malam/pemulihan/riwayat yang sama, tapi antrean
    /// notifikasi TIDAK dikuras — balloon menunggu GUI dibuka.
    pub fn snapshot_tick(&mut self) -> Snapshot {
        self.snapshot_inner(&mut || {}, false)
    }

    /// Snapshot GUI dengan pemberitahuan tepat sebelum
    /// pemulihan orphan mulai memblokir worker (GUI mengunci
    /// Start/Stop selama pemulihan berjalan).
    pub fn snapshot_with_recovery_notice(
        &mut self,
        on_recovery_start: &mut dyn FnMut(),
    ) -> Snapshot {
        self.snapshot_inner(on_recovery_start, true)
    }

    fn snapshot_inner(
        &mut self,
        on_recovery_start: &mut dyn FnMut(),
        drain_events: bool,
    ) -> Snapshot {
        // Tick jadwal jam malam: snapshot berkala worker (5
        // detik) adalah denyut service; transisi jendela
        // terlog + pause efektif diterapkan di sini.
        self.tick_night_schedules();
        // CLI bisa mengubah state.json saat GUI terbuka; snapshot
        // berkala mengadopsi perubahan itu (running/restore/ICS).
        let adopted_changed = self.reload_persisted();
        if adopted_changed && self.router.is_none() {
            // State baru dari proses lain: arm ulang cek orphan
            // (runtime proses itu bisa mati meninggalkan radio).
            self.orphan_check_done = false;
            self.orphan_recovery_pending = false;
            self.orphan_attempts = 0;
            self.orphan_last_attempt = None;
        }
        // Launch/pemulihan orphan sebelum snapshot dihitung,
        // supaya snapshot pertama sudah keadaan sesudah pulih
        // dan auto-start GUI tidak double Start.
        self.maybe_recover_orphan(on_recovery_start);
        let adapters = list_adapters().unwrap_or_else(|e| {
            self.log(&format!("refresh: daftar adapter gagal: {e}"));
            Vec::new()
        });
        let status = self.wlan.status_info();
        let (hotspot_state, active_ssid, peers, peer_macs) = match &status {
            Ok(st) => (
                Some(st.state),
                st.ssid.clone(),
                st.peers,
                st.peer_macs.clone(),
            ),
            Err(e) => {
                self.log(&format!("refresh: status hotspot gagal: {e}"));
                (None, String::new(), 0, Vec::new())
            }
        };
        // Verifikasi state tersimpan (launch pertama / adopsi state
        // dari disk): bisa basi sesudah reboot (running=true tapi
        // hotspot mati). running diturunkan supaya auto-start bisa
        // jalan; state persisten dipertahankan untuk restore/merge.
        // Kegagalan status_info sesaat (hotspot_state None) TIDAK
        // menurunkan running dan verifikasi dicoba lagi snapshot
        // berikutnya.
        if self.pending_state_verification && hotspot_state.is_some() {
            self.pending_state_verification = false;
            if !self.verified_initial_state {
                self.verified_initial_state = true;
                self.refresh_autostart_state();
            }
            if self.running && hotspot_state != Some(2) {
                self.log(
                    "state tersimpan running=true tapi hotspot tidak aktif \
                     (mis. sesudah reboot); dianggap mati, restore tetap disimpan",
                );
                self.running = false;
            }
        }
        // Rekonsiliasi: hotspot terbukti aktif -> bukan hotspot_down,
        // termasuk restart CLI dengan state byte-identik yang tidak
        // memicu adopsi.
        if self.running && hotspot_state == Some(2) {
            self.hotspot_down = false;
        }
        let mut clients = if hotspot_state == Some(2) {
            let hotspot_idx = self
                .persisted
                .as_ref()
                .and_then(|s| s.hotspot_idx)
                .or_else(|| hosted_adapter_index().ok().flatten());
            match hotspot_idx {
                Some(idx) => {
                    let subnet = hotspot_subnet(
                        adapter_ipv4_subnet(idx).ok().flatten(),
                    );
                    arp_clients(subnet).unwrap_or_else(|e| {
                        self.log(&format!("refresh: daftar klien gagal: {e}"));
                        Vec::new()
                    })
                }
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        // Gabung hostname DHCP + byte NAT + blacklist dari runtime
        // Router; klien lease yang belum muncul di ARP tetap
        // ditampilkan, begitu juga MAC ter-blacklist.
        let router_stats = self
            .router
            .as_ref()
            .map(|r| r.client_stats())
            .unwrap_or_default();
        // Riwayat harian: counter sesi dari lease+NAT jadi
        // delta per MAC per tanggal lokal (flush berkala di
        // dalam observe_usage). Hanya sampel runtime Router:
        // klien ARP tanpa lease ber-counter 0 dan akan
        // mereset baseline jadi hitung ganda.
        self.observe_usage(&router_stats);
        self.tick_youtube_limits(&router_stats);
        if self.router.is_some() {
            for (mac, ip, hostname, up, down) in router_stats {
                if let Some(c) = clients.iter_mut().find(|c| c.mac == mac || c.ip == ip) {
                    c.hostname = hostname;
                    c.upload_bytes = up;
                    c.download_bytes = down;
                } else {
                    clients.push(Client {
                        ip, mac, hostname, connected: false,
                        upload_bytes: up, download_bytes: down,
                        today_upload_bytes: 0, today_download_bytes: 0,
                        blacklisted: false, paused: false,
                        night_schedule: None, schedule_active: false, youtube_limit: None, youtube_limited_remaining_secs: None, youtube_used_today_minutes: None,
                    });
                }
            }
        }
        // Verifikasi komunikasi klien: klien di tabel wajib
        // satu subnet dengan gateway (lease DHCP kita).
        // Entri ARP interface hotspot di subnet asing (lease
        // server lain, mis. ICS 137.x) ditampilkan apa adanya
        // + dipaksa renew (FORCERENEW throttle 60 detik/MAC);
        // REQUEST IP asingnya di-NAK lalu DISCOVER ke pool kita.
        // Pengecualian: entri asing BASI yang MAC-nya sudah
        // punya lease aktif subnet benar ber-hostname
        // disembunyikan dan FORCERENEW-nya dihentikan.
        if self.router.is_some() && hotspot_state == Some(2) {
            if let (Some(idx), Some(router)) = (
                self.persisted.as_ref().and_then(|s| s.hotspot_idx),
                self.router.as_ref(),
            ) {
                if let Some(subnet) = Ipv4Subnet::new(router.gateway(), 24) {
                    match arp_foreign_clients(idx, subnet) {
                        Ok(foreign) => {
                            let foreign =
                                filter_stale_foreign_clients(foreign, &clients, subnet);
                            // MAC yang sudah tidak asing lagi tidak
                            // perlu throttle FORCERENEW tersimpan.
                            let foreign_macs: std::collections::HashSet<[u8; 6]> =
                                foreign.iter().map(|f| f.mac).collect();
                            self.foreign_force_last
                                .retain(|mac, _| foreign_macs.contains(mac));
                            let now = std::time::Instant::now();
                            for f in foreign {
                                let due = self
                                    .foreign_force_last
                                    .get(&f.mac)
                                    .map(|t| now.duration_since(*t).as_secs() >= 60)
                                    .unwrap_or(true);
                                if due {
                                    self.log(&format!(
                                        "klien subnet asing {} IP {} di interface hotspot; paksa renew lease ke DHCP app",
                                        format_mac(f.mac), f.ip
                                    ));
                                    router.force_renew(f.mac, f.ip);
                                    self.foreign_force_last.insert(f.mac, now);
                                }
                                if !clients.iter().any(|c| c.mac == f.mac) {
                                    clients.push(f);
                                }
                            }
                        }
                        Err(e) => self.log(&format!(
                            "refresh: cek klien subnet asing gagal: {e}"
                        )),
                    }
                }
            }
        }
        for mac in &self.blacklist {
            if let Some(c) = clients.iter_mut().find(|c| c.mac == *mac) {
                c.blacklisted = true;
            } else {
                clients.push(Client {
                    ip: std::net::Ipv4Addr::UNSPECIFIED,
                    mac: *mac,
                    hostname: None,
                    connected: false,
                    upload_bytes: 0,
                    download_bytes: 0,
                    today_upload_bytes: 0,
                    today_download_bytes: 0,
                    blacklisted: true,
                    paused: false,
                    night_schedule: None,
                    schedule_active: false,
                    youtube_limit: None,
                    youtube_limited_remaining_secs: None,
                    youtube_used_today_minutes: None,
                });
            }
        }
        for mac in &self.paused {
            if let Some(c) = clients.iter_mut().find(|c| c.mac == *mac) {
                c.paused = true;
            }
        }
        // Tanda jadwal jam malam untuk GUI: jendela yang
        // terkonfigurasi aktif + sedang di dalam jendela atau
        // tidak. Perangkat offline tidak dibuatkan baris palsu;
        // daftar lengkapnya ada di combobox jadwal GUI.
        for schedule in &self.night_schedules {
            if !schedule.enabled {
                continue;
            }
            if let Some(mac) = schedule.mac_bytes() {
                if let Some(c) = clients.iter_mut().find(|c| c.mac == mac) {
                    c.night_schedule = Some(schedule.window_label());
                    c.schedule_active =
                        self.schedule_active_macs.contains(&mac);
                }
            }
        }
        for limit in &self.youtube_limits {
            if !limit.enabled {
                continue;
            }
            if let Some(mac) = limit.mac_bytes() {
                if let Some(c) = clients.iter_mut().find(|c| c.mac == mac) {
                    c.youtube_limit = Some(limit.label());
                    if let Some(state) = self.yt_tracker.state_for(mac) {
                        c.youtube_limited_remaining_secs =
                            state.limited_remaining(Self::yt_now_epoch());
                        c.youtube_used_today_minutes =
                            Some(state.used_today_secs / 60);
                    }
                }
            }
        }
        // Hanya peer radio aktif yang connected; lease DHCP
        // lama device mati tetap di snapshot/API sebagai
        // lease_only, tabel GUI menyembunyikannya.
        mark_connected(&mut clients, &peer_macs);
        self.fill_today_usage(&mut clients);
        clients.sort_by_key(|c| c.ip);
        // Deteksi klien baru untuk notifikasi tray: snapshot
        // pertama jadi baseline (klien lama tidak dinotifikasi),
        // MAC berikutnya yang baru muncul dilaporkan sekali.
        let new_clients = match &mut self.known_client_macs {
            None => {
                self.known_client_macs = Some(
                    clients.iter().filter(|c| c.connected && !c.ip.is_unspecified())
                        .map(|c| c.mac).collect());
                Vec::new()
            }
            Some(known) => {
                let fresh = new_client_macs(known, &clients);
                for mac in &fresh { known.insert(*mac); }
                fresh.iter().map(|mac| {
                    let name = clients.iter().find(|c| c.mac == *mac)
                        .and_then(|c| c.hostname.clone());
                    match name {
                        Some(n) => format!("{n} ({})", format_mac(*mac)),
                        None => format_mac(*mac),
                    }
                }).collect()
            }
        };
        // Masuk antrean dulu; hanya snapshot GUI yang menguras.
        // Tick service/status CLI membiarkannya menunggu GUI.
        self.pending_new_clients.extend(new_clients);
        while self.pending_new_clients.len() > PENDING_NOTIFICATION_CAP {
            self.pending_new_clients.remove(0);
        }
        let (new_clients, upstream_notifications) = if drain_events {
            (
                std::mem::take(&mut self.pending_new_clients),
                std::mem::take(&mut self.pending_upstream_notifications),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        Snapshot {
            owner: self.owner.as_str().to_string(),
            is_admin: is_admin(),
            running: self.running,
            // Radio Started selalu bisa (dan saat Keluar wajib)
            // dimatikan, walau state persisten sudah absen:
            // keluar app tidak boleh meninggalkan hotspot broadcast
            // tanpa runtime/internet.
            can_stop: self.running
                || hotspot_state == Some(2)
                || self.persisted.is_some()
                || self.state_load_error.is_some(),
            hotspot_state,
            active_ssid,
            peers,
            upstream_name: self
                .persisted
                .as_ref()
                .and_then(|s| s.upstream_name.clone()),
            upstream_up: self.upstream_is_up(&adapters),
            sharing_active: self.sharing_active,
            upstream_down: self.upstream_down,
            hotspot_down: self.hotspot_down,
            adapters,
            clients,
            autostart_installed: self.autostart_installed,
            state_blocked: self.state_load_error.is_some(),
            state_dirty: self.dirty_state,
            info: self.info.clone(),
            last_error: self.last_error.clone(),
            new_clients,
            upstream_notifications,
            portal_monitor_enabled: self.portal.enabled,
            portal_logged_in: match self.portal.state {
                Some(PortalState::LoggedIn) => Some(true),
                Some(PortalState::LoggedOut) => Some(false),
                _ => None,
            },
            portal_remaining_secs: match (
                self.portal.remaining_secs,
                self.portal.remaining_at,
            ) {
                (Some(secs), Some(at)) => {
                    Some(secs.saturating_sub(at.elapsed().as_secs()))
                }
                (Some(secs), None) => Some(secs),
                _ => None,
            },
            recovering: self.orphan_recovery_pending,
            runtime_alive: self.router.as_ref().map(|r| r.alive()).unwrap_or(false),
            queue_counters: self
                .router
                .as_ref()
                .map(|r| r.queue_counters())
                .unwrap_or_default(),
        }
    }

    /// JSON status API lokal: snapshot non-menguras (notifikasi
    /// tray tetap menunggu GUI) + kesehatan terklasifikasi.
    pub fn api_status_json(&mut self) -> serde_json::Value {
        let snap = self.snapshot_tick();
        let persisted_running = self
            .persisted
            .as_ref()
            .map(|s| s.running)
            .unwrap_or(false);
        let health = classify_health(
            snap.hotspot_state == Some(2),
            snap.runtime_alive,
            persisted_running,
        );
        serde_json::json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "owner": snap.owner,
            "health": match health {
                Health::Healthy => "healthy",
                Health::Stopped => "stopped",
                Health::HalfBroken => "half_broken",
            },
            "running": snap.running,
            "radio_active": snap.hotspot_state == Some(2),
            "runtime_alive": snap.runtime_alive,
            "ssid": snap.active_ssid,
            "peers": snap.peers,
            "upstream_name": snap.upstream_name,
            "upstream_up": snap.upstream_up,
            "upstream_down": snap.upstream_down,
            "recovering": snap.recovering,
            "clients": snap.clients.iter().map(crate::core::api::client_json).collect::<Vec<_>>(),
            "portal": {
                "monitor_enabled": snap.portal_monitor_enabled,
                "logged_in": snap.portal_logged_in,
                "remaining_secs": snap.portal_remaining_secs,
            },
            "queue_tree_counters": crate::core::api::queue_counters_json(&snap.queue_counters),
            "last_error": snap.last_error,
        })
    }

    pub fn api_clients_json(&mut self) -> serde_json::Value {
        let snap = self.snapshot_tick();
        let connected = snap.clients.iter().filter(|c| c.connected).count();
        serde_json::json!({
            "ok": true,
            "connected_count": connected,
            "lease_only_count": snap.clients.len() - connected,
            "clients": snap.clients.iter().map(crate::core::api::client_json).collect::<Vec<_>>(),
        })
    }

    pub fn api_usage_json(&mut self, days: i64) -> Result<serde_json::Value, String> {
        // Flush delta pending dulu supaya angka API segar.
        let _ = self.snapshot_tick();
        self.flush_usage("api");
        let today = local_date();
        let totals = match &self.usage_store {
            Some(store) => store.totals_since(today, days)?,
            None => Vec::new(),
        };
        Ok(serde_json::json!({
            "ok": true,
            "days": days,
            "devices": totals.iter().map(crate::core::api::usage_total_json).collect::<Vec<_>>(),
        }))
    }

    pub fn api_history_json(
        &mut self,
        days: i64,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let _ = self.snapshot_tick();
        self.flush_usage("api");
        let today = local_date();
        let rows = match &self.usage_store {
            Some(store) => match (from, to) {
                (Some(from), Some(to)) => {
                    let from = LocalDate::parse(from)
                        .ok_or_else(|| format!("from must be YYYY-MM-DD: {from}"))?;
                    let to = LocalDate::parse(to)
                        .ok_or_else(|| format!("to must be YYYY-MM-DD: {to}"))?;
                    if from > to {
                        return Err("from must be <= to".into());
                    }
                    store.history_range(from, to)?
                }
                (None, None) => store.history(today, days)?,
                _ => return Err("from and to must be given together".into()),
            },
            None => Vec::new(),
        };
        Ok(serde_json::json!({
            "ok": true,
            "days": days,
            "rows": rows.iter().map(crate::core::api::history_row_json).collect::<Vec<_>>(),
        }))
    }

    pub fn api_config_json(&self) -> Result<serde_json::Value, String> {
        let cfg = Config::load(&self.paths.config)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "ok": true,
            "config": crate::core::api::safe_config_json(&cfg),
        }))
    }

    /// Mutasi config lewat API: muat config pemilik, ubah satu
    /// bagian, simpan + terapkan live (jalur yang sama dengan
    /// tombol Simpan GUI). Persisten lintas restart service.
    pub fn api_update_config(
        &mut self,
        mutate: impl FnOnce(&mut Config),
    ) -> Result<serde_json::Value, String> {
        let mut cfg = Config::load(&self.paths.config)
            .map_err(|e| e.to_string())?;
        mutate(&mut cfg);
        self.save_and_apply_config(&cfg)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "ok": true,
            "config": crate::core::api::safe_config_json(&cfg),
        }))
    }

    /// Ringkasan status satu blok teks untuk CLI `status`
    /// (lewat pipe kontrol maupun langsung): bukti radio,
    /// runtime, dan state disebut terpisah supaya setengah jadi
    /// terbaca, bukan disembunyikan di balik "Started".
    pub fn status_summary(&mut self) -> (Health, String) {
        // Tick non-menguras: cek status CLI tidak mencuri
        // notifikasi tray yang menunggu GUI.
        let snap = self.snapshot_tick();
        let radio_active = snap.hotspot_state == Some(2);
        let persisted_running = self
            .persisted
            .as_ref()
            .map(|s| s.running)
            .unwrap_or(false);
        let health = classify_health(radio_active, snap.runtime_alive, persisted_running);
        let health_text = match health {
            Health::Healthy => "sehat",
            Health::Stopped => "mati bersih",
            Health::HalfBroken => "SETENGAH JADI (radio/runtime/state tidak sepakat)",
        };
        let mut out = format!(
            "pid={} versi={} owner={}\nkeadaan={health_text}\nradio={} ssid={:?} klien_peer={}\nruntime_router={}\nstate_running={} mode={:?}\nupstream={:?} upstream_down={}\nklien_terdaftar={}",
            std::process::id(),
            env!("CARGO_PKG_VERSION"),
            self.owner.as_str(),
            if radio_active { "Started" } else { "tidak Started" },
            snap.active_ssid,
            snap.peers,
            if snap.runtime_alive { "hidup" } else { "tidak jalan" },
            persisted_running,
            self.mode,
            snap.upstream_name,
            snap.upstream_down,
            snap.clients.len(),
        );
        if snap.recovering {
            out.push_str("\npemulihan_otomatis=berjalan/menunggu retry");
        }
        if snap.portal_monitor_enabled {
            out.push_str(&format!(
                "\nportal_voucher={}",
                match snap.portal_logged_in {
                    Some(true) => "sesi aktif",
                    Some(false) => "sesi logout",
                    None => "belum terbaca",
                }
            ));
            if let Some(secs) = snap.portal_remaining_secs {
                out.push_str(&format!(
                    "\nsisa_voucher={} ({secs} detik)",
                    format_remaining(secs, false)
                ));
            }
        }
        if let Some(e) = &snap.last_error {
            out.push_str(&format!("\nerror_terakhir={e}"));
        }
        (health, out)
    }
}

/// Adapter virtual bisa belum ada sebelum hosted network pertama
/// kali dinyalakan, padahal core butuh indeksnya di muka. Bila
/// belum ada, materialisasi sekali lewat trait yang sama
/// (start -> poll -> stop), lalu start utuh lewat orkestrasi.
/// Sesudah enable, kegagalan apa pun membersihkan dengan force_stop:
/// SSID/key baru tidak boleh ter-broadcast tanpa ICS hanya karena
/// materialisasi gagal di tengah.
fn materialize_hosted_adapter(
    wlan: &mut WinWlan,
    cfg: &Config,
) -> Result<u32, WinError> {
    let mut enabled = false;
    let attempt = (|| -> Result<bool, WinError> {
        wlan.stop_existing()?;
        wlan.open()?;
        wlan.enable()?;
        enabled = true;
        wlan.set_key(&cfg.passphrase)?;
        wlan.set_connection_settings(&cfg.ssid, 100)?;
        wlan.force_start()?;
        for _ in 0..10 {
            if wlan.virtual_adapter_ready()? {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok(false)
    })();
    let ready = match attempt {
        Ok(ready) => ready,
        Err(e) => {
            return Err(if enabled {
                match wlan.force_stop() {
                    Ok(()) => e,
                    Err(ce) => WinError::new(
                        e.stage,
                        e.code,
                        format!(
                            "{}; cleanup force_stop juga gagal ({} kode {}: {})",
                            e.message, ce.stage, ce.code, ce.message
                        ),
                    ),
                }
            } else {
                e
            });
        }
    };
    // Berhasil muncul atau tidak, materialisasi selalu diakhiri
    // force_stop sebelum start utuh; kegagalannya tidak senyap.
    wlan.force_stop()?;
    if !ready {
        return Err(WinError::new(
            "materialisasi adapter virtual",
            0,
            "adapter virtual hosted network tidak muncul dalam 10 detik",
        ));
    }
    hosted_adapter_index()?.ok_or_else(|| {
        WinError::new(
            "materialisasi adapter virtual",
            0,
            "adapter virtual hilang lagi sesudah dimunculkan",
        )
    })
}

/// Hasil satu probe watchdog upstream.
struct UpstreamProbe {
    ok: bool,
    /// Masih terasosiasi (adapter up + punya IP). Reconnect
    /// hanya boleh saat false; associated tapi gateway mati
    /// tidak di-kick demi sesi voucher.
    associated: bool,
    ip: Option<std::net::Ipv4Addr>,
    detail: String,
}

/// Ping gateway sekali; sah hanya bila balasan membawa TTL
/// (ping.exe exit 0 juga untuk destination unreachable).
fn ping_gateway(gateway: std::net::Ipv4Addr) -> bool {
    run_quiet("ping", &["-n", "1", "-w", "1000", &gateway.to_string()])
        .map(|out| String::from_utf8_lossy(&out.stdout).contains("TTL="))
        .unwrap_or(false)
}

/// Query DNS UDP ke DNS upstream adapter dulu lalu 1.1.1.1
/// (portal voucher bisa memblokir DNS publik); sah bila respons
/// id+QR cocok. RCODE apa pun diterima.
fn dns_probe(upstream_dns: &[std::net::Ipv4Addr]) -> bool {
    use std::net::{Ipv4Addr, UdpSocket};
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return false;
    };
    let mut candidates: Vec<Ipv4Addr> = upstream_dns.to_vec();
    if !candidates.contains(&Ipv4Addr::new(1, 1, 1, 1)) {
        candidates.push(Ipv4Addr::new(1, 1, 1, 1));
    }
    for cand in &candidates {
        let _ = sock.send_to(&dns_probe_query(), (*cand, 53));
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1500)));
    let mut buf = [0u8; 512];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) => dns_probe_response_ok(&buf[..n]),
        Err(_) => false,
    }
}
