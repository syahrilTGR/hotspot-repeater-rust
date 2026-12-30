//! Glue Windows bersama CLI dan GUI: memiliki WinWlan/WinIcs,
//! state persisten, dan log; menjalankan start/stop/refresh/retry.
//!
//! Hanya ter-compile di Windows. Keputusan murninya (retry, pilih
//! upstream, merge indeks lama, persistensi) ada di `core::state`
//! dan teruji di Linux. Pemilik struct ini harus satu thread
//! (worker GUI / proses CLI): WinWlan/WinIcs tidak Sync dan COM
//! diinisialisasi di thread pemanggil.

use crate::core::clients::{format_mac, new_client_macs, parse_mac, Client};
use crate::core::config::{Config, Mode};
use crate::core::hotspot::{start_hotspot, start_hotspot_router, stop_hotspot, IcsSharing, WinError, WlanHostedNetwork};
use crate::core::state::{
    block_sync_action, corrupt_quarantine_path, decide_retry, hotspot_subnet, merge_old_ics,
    pick_upstream, reload_action, should_quarantine, stop_is_router, unresolved_quarantine_name, BlockSync,
    ReloadAction,
    AdapterChoice, AppPaths, Logger, PersistedState, RetryDecision,
};
use crate::win::{
    adapter_ipv4_address, adapter_ipv4_subnet, arp_clients, autostart_installed, hosted_adapter_index,
    install_autostart, is_admin, list_adapters, local_timestamp, remove_autostart,
    disable_wlan_power_saving, AdapterInfo, AntiSleepGuard, RouterRuntime, SharingKind,
    WinIcs, WinWlan,
};
use std::time::Duration;

/// Snapshot keadaan untuk ditampilkan GUI (atau dicetak CLI).
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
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
    /// Klien MAC baru sejak snapshot sebelumnya (notifikasi tray).
    pub new_clients: Vec<String>,
}

pub struct Service {
    paths: AppPaths,
    logger: Logger,
    wlan: WinWlan,
    ics: WinIcs,
    router: Option<RouterRuntime>,
    blacklist: Vec<[u8; 6]>,
    paused: Vec<[u8; 6]>,
    anti_sleep: Option<AntiSleepGuard>,
    known_client_macs: Option<std::collections::HashSet<[u8; 6]>>,
    mode: Mode,
    persisted: Option<PersistedState>,
    running: bool,
    upstream_down: bool,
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
        let mut service = Self {
            paths,
            logger,
            wlan: WinWlan::new(),
            ics,
            router: None,
            blacklist: Vec::new(),
            paused: Vec::new(),
            anti_sleep: None,
            known_client_macs: None,
            mode: persisted_mode.unwrap_or(Mode::Router),
            persisted,
            running,
            upstream_down: false,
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
        };
        service.last_disk_state = service.persisted.clone();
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
    pub fn start(&mut self, cfg: &Config) -> Result<(), WinError> {
        self.require_admin()?;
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
            match RouterRuntime::start(&hotspot_name, &upstream.name, hotspot_idx, upstream.index, upstream_ip, cfg.net.clone(), nat_log) {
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
                    r.set_paused(&self.paused);
                    self.router = Some(r);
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
            crate::core::hotspot::StartOutcome { old_ics_indices: None }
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
                None => previous_old,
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
        Ok(())
    }

    /// Matikan hotspot, matikan sharing kita, restore indeks ICS
    /// lama dari state persisten, lalu hapus state. Kegagalan di
    /// tengah mempertahankan state supaya Stop bisa dicoba lagi.
    pub fn stop(&mut self) -> Result<(), WinError> {
        self.require_admin()?;
        // Adopsi state terbaru dari disk (CLI bisa saja start/stop
        // saat GUI terbuka); Stop juga jalur cleanup state korup.
        self.reload_persisted();
        self.log("stop diminta");
        let has_router_runtime = self.router.is_some();
        if let Some(mut r) = self.router.take() { r.stop(); }
        self.anti_sleep = None;
        self.known_client_macs = None;
        // Mode Router: Stop TIDAK menyentuh COM ICS sama sekali
        // (audit) — runtime Router + force_stop radio saja.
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
        let result = if router_stop {
            self.wlan.force_stop()
        } else if known_installed {
            stop_hotspot(&mut self.wlan, &mut self.ics, restore)
        } else {
            self.stop_without_known_installed(restore)
        };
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

    /// Pasang/hapus autostart Task Scheduler, lalu baca ulang
    /// keadaan sebenarnya untuk toggle GUI.
    pub fn set_autostart(&mut self, enabled: bool) -> Result<(), WinError> {
        self.require_admin()?;
        let result = if enabled {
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
        self.info = Some(if enabled {
            "Autostart terpasang (Task Scheduler: HotspotRepeater, logon, hak tertinggi)."
                .to_string()
        } else {
            "Autostart dihapus dari Task Scheduler.".to_string()
        });
        self.log(&format!(
            "autostart {}: terpasang={:?}",
            if enabled { "dipasang" } else { "dihapus" },
            self.autostart_installed
        ));
        Ok(())
    }

    pub fn refresh_autostart_state(&mut self) {
        match autostart_installed() {
            Ok(installed) => self.autostart_installed = Some(installed),
            Err(e) => {
                self.log(&format!("cek autostart gagal: {e}"));
                self.autostart_installed = None;
            }
        }
    }

    /// Cek berkala (tiap `UPSTREAM_CHECK_SECS` detik saat running):
    /// upstream voucher putus -> hotspot tetap nyala, status
    /// menampilkan upstream putus; upstream kembali tapi sharing
    /// hilang -> ICS dipasang lagi. Tidak pernah panic/crash:
    /// semua kegagalan dicatat dan dicoba lagi cek berikutnya.
    pub fn check_upstream_and_retry(&mut self) {
        if self.mode == Mode::Router { return; }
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
        let upstream_up = self.upstream_is_up(&adapters).unwrap_or(false);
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
        match decide_retry(self.running, hotspot_active, upstream_up, sharing) {
            RetryDecision::NotRunning | RetryDecision::Ok => {
                if self.upstream_down && upstream_up {
                    self.log("upstream kembali, sharing ICS aktif");
                    self.info = Some("Upstream kembali, ICS aktif lagi.".to_string());
                }
                self.upstream_down = false;
                self.hotspot_down = false;
            }
            RetryDecision::UpstreamDown => {
                if !self.upstream_down {
                    self.log(
                        "upstream putus: hotspot tetap nyala, ICS dicoba lagi berkala",
                    );
                }
                self.upstream_down = true;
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
                self.upstream_down = false;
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

    /// Terapkan pause baru ke runtime hidup (tanpa restart).
    pub fn set_paused(&mut self, macs: Vec<String>) {
        self.paused = macs.iter().filter_map(|m| parse_mac(m)).collect();
        if let Some(r) = &self.router {
            r.set_paused(&self.paused);
        }
        self.log(&format!("pause diterapkan: {} MAC", self.paused.len()));
    }

    pub fn snapshot(&mut self) -> Snapshot {
        // CLI bisa mengubah state.json saat GUI terbuka; snapshot
        // berkala mengadopsi perubahan itu (running/restore/ICS).
        let _adopted_changed = self.reload_persisted();
        let adapters = list_adapters().unwrap_or_else(|e| {
            self.log(&format!("refresh: daftar adapter gagal: {e}"));
            Vec::new()
        });
        let status = self.wlan.status_info();
        let (hotspot_state, active_ssid, peers) = match &status {
            Ok(st) => (Some(st.state), st.ssid.clone(), st.peers),
            Err(e) => {
                self.log(&format!("refresh: status hotspot gagal: {e}"));
                (None, String::new(), 0)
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
        if let Some(r) = &self.router {
            for (mac, ip, hostname, up, down) in r.client_stats() {
                if let Some(c) = clients.iter_mut().find(|c| c.mac == mac || c.ip == ip) {
                    c.hostname = hostname;
                    c.upload_bytes = up;
                    c.download_bytes = down;
                } else {
                    clients.push(Client {
                        ip, mac, hostname,
                        upload_bytes: up, download_bytes: down,
                        blacklisted: false, paused: false,
                    });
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
                    upload_bytes: 0,
                    download_bytes: 0,
                    blacklisted: true,
                    paused: false,
                });
            }
        }
        for mac in &self.paused {
            if let Some(c) = clients.iter_mut().find(|c| c.mac == *mac) {
                c.paused = true;
            }
        }
        clients.sort_by_key(|c| c.ip);
        // Deteksi klien baru untuk notifikasi tray: snapshot
        // pertama jadi baseline (klien lama tidak dinotifikasi),
        // MAC berikutnya yang baru muncul dilaporkan sekali.
        let new_clients = match &mut self.known_client_macs {
            None => {
                self.known_client_macs = Some(
                    clients.iter().filter(|c| !c.ip.is_unspecified())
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
        Snapshot {
            is_admin: is_admin(),
            running: self.running,
            can_stop: self.running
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
        }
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
