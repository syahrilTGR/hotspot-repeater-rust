//! Orkestrasi start/stop hotspot di balik trait.
//!
//! Urutan perilaku mengikuti dokumentasi perilaku (LAPORAN-PERILAKU.md), kode
//! sendiri (clean-room). Implementasi Windows asli ada di modul `win`
//! (task berikutnya); di sini urutannya diuji dengan mock di Linux.

use super::config::Config;
use super::validate::{validate_passphrase, validate_ssid};
use std::fmt;
use std::time::Duration;

/// Error dari lapisan Windows: selalu membawa tahap + kode error,
/// tidak pernah panic diam-diam. `code` 0 berarti kegagalan logika
/// orkestrasi (bukan kode error Win32), mis. status tidak kunjung active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinError {
    pub stage: &'static str,
    pub code: u32,
    pub message: String,
}

impl WinError {
    pub fn new(stage: &'static str, code: u32, message: impl Into<String>) -> Self {
        Self {
            stage,
            code,
            message: message.into(),
        }
    }

    /// Tempelkan kegagalan susulan (cleanup/rollback) ke pesan error
    /// utama tanpa mengganti tahap+kode error utamanya.
    fn with_secondary(mut self, context: &str, secondary: &WinError) -> Self {
        self.message = format!(
            "{}; {context} juga gagal ({} kode {}: {})",
            self.message, secondary.stage, secondary.code, secondary.message
        );
        self
    }
}

impl fmt::Display for WinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} gagal (kode {}): {}",
            self.stage, self.code, self.message
        )
    }
}

impl std::error::Error for WinError {}

/// Hosted Network lama (WlanHostedNetwork API), bukan Mobile Hotspot.
///
/// Catatan urutan: orkestrasi memanggil `stop_existing` sebelum `open`
/// mengikuti urutan perilaku dokumentasi perilaku. API Windows butuh handle untuk
/// ForceStop, jadi implementasi Windows boleh membuka handle lebih dulu
/// di dalam `stop_existing`; yang dijaga adalah urutan perilaku luar.
///
/// Lifecycle handle milik implementasi: `open` idempoten (handle yang
/// sudah terbuka dipakai ulang, panggilan berulang bukan error), dan
/// `stop_existing`/`force_stop` tidak menginvalidasi handle untuk start
/// berikutnya.
pub trait WlanHostedNetwork {
    fn open(&mut self) -> Result<(), WinError>;
    fn stop_existing(&mut self) -> Result<(), WinError>;
    fn enable(&mut self) -> Result<(), WinError>;
    fn set_key(&mut self, passphrase: &str) -> Result<(), WinError>;
    /// Batas peer yang sedang terpasang di connection settings
    /// (QueryProperty), bahan kandidat fallback orkestrasi.
    fn current_max_peers(&mut self) -> Result<u32, WinError>;
    /// Set SSID + batas peer persis sebesar `max_peers`. Pemilihan
    /// kandidat dan fallback-nya urusan orkestrasi (lihat start_hotspot).
    fn set_connection_settings(&mut self, ssid: &str, max_peers: u32) -> Result<(), WinError>;
    fn force_start(&mut self) -> Result<(), WinError>;
    /// Implementasi memastikan handle tersedia sendiri; pemanggil tidak
    /// wajib `open` dulu (dipakai juga untuk cleanup/stop).
    fn force_stop(&mut self) -> Result<(), WinError>;
    fn status_active(&mut self) -> Result<bool, WinError>;
    /// Adapter virtual hosted network sudah muncul dan siap. Pemulihan
    /// adapter disabled (bila dicoba) adalah urusan implementasi.
    fn virtual_adapter_ready(&mut self) -> Result<bool, WinError>;
}

/// Buffer key untuk `WlanHostedNetworkSetSecondaryKey` mode
/// passphrase: byte passphrase + terminating NUL.
///
/// Dokumentasi Microsoft: untuk passphrase, `dwKeyLength` wajib
/// termasuk terminating NUL dan berada di range 9-64 (passphrase
/// 8-63 karakter + NUL). Mengirim `len(passphrase)` saja ditolak
/// Windows dengan kode 87 (ERROR_INVALID_PARAMETER), fail reason 2
/// — terbukti di lapangan laptop uji 30 Des 2026, passphrase 8 karakter
/// dikirim dwKeyLength=8 gagal 3x. Laporan RE lama yang menulis
/// `dwKeyLength=len(key)` keliru di titik ini (lihat catatan
/// koreksi di LAPORAN-PERILAKU.md). Crate `windows` menurunkan
/// dwKeyLength dari panjang slice, jadi buffer inilah yang
/// menentukan nilai yang terkirim.
pub fn secondary_key_buffer(passphrase: &str) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(passphrase.len() + 1);
    buffer.extend_from_slice(passphrase.as_bytes());
    buffer.push(0);
    buffer
}

/// ICS lewat COM INetSharingManager.
pub trait IcsSharing {
    /// Indeks (public, private) sharing yang sedang terpasang, untuk
    /// rollback/restore. `Some` HANYA bila sharing benar-benar aktif
    /// dengan indeks itu: indeks registry SharedAccess yang tertinggal
    /// tanpa sharing aktif adalah basi dan wajib dilaporkan `None`,
    /// supaya rollback/restore tidak menyalakan sharing yang tadinya
    /// mati.
    fn current_indices(&mut self) -> Result<Option<(u32, u32)>, WinError>;
    /// Matikan sharing lama, tulis indeks public/private, lalu
    /// EnableSharing untuk kedua adapter.
    fn enable_sharing(&mut self, public_idx: u32, private_idx: u32) -> Result<(), WinError>;
    /// Hanya mematikan sharing yang dipasang orkestrasi ini, bukan
    /// sharing lain yang mungkin ada di sistem.
    fn disable_sharing(&mut self) -> Result<(), WinError>;
}

/// Target batas peer hosted network untuk kandidat fallback.
const MAX_PEERS: u32 = 100;
/// Jeda sebelum verifikasi status active kedua (sekali retry).
const STATUS_RETRY_DELAY: Duration = Duration::from_secs(4);
/// Poll adapter virtual: maks 10 kali, jeda 1 detik.
const ADAPTER_POLL_ATTEMPTS: u32 = 10;
const ADAPTER_POLL_DELAY: Duration = Duration::from_secs(1);

/// Hasil start sukses. `old_ics_indices` adalah indeks sharing yang
/// aktif sebelum start ini dan digantikan oleh sharing kita; oper ke
/// `stop_hotspot` sebagai `restore` supaya sharing lama dipasang
/// kembali saat stop. `None` bila sebelumnya tidak ada sharing aktif,
/// atau indeks lama persis sama dengan pasangan kita sendiri (sharing
/// dari run sebelumnya, tidak ada yang perlu di-restore).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartOutcome {
    pub old_ics_indices: Option<(u32, u32)>,
}

/// Nyalakan hotspot + ICS mengikuti urutan dokumentasi perilaku:
/// validasi, stop lama, open, enable, set_key, set_connection_settings
/// (kandidat max_peers dengan fallback, lihat di bawah), force_start,
/// verifikasi active (retry sekali sesudah 4 detik), poll adapter
/// virtual maks 10x1 detik, lalu ICS dengan rollback indeks lama bila
/// enable_sharing gagal.
///
/// Kontrak kegagalan: `Err` berarti hotspot TIDAK menyala. Kegagalan
/// sesudah force_start (verifikasi, poll adapter, maupun ICS) dibersihkan
/// dengan force_stop best-effort sebelum error asli dikembalikan;
/// kegagalan cleanup/rollback ditempel ke pesan error asli.
///
/// Kandidat max_peers: baca `current_max_peers`, coba
/// `max(saat_ini, 100)`, bila gagal coba `min(saat_ini, 100)`; kandidat
/// kedua 0 atau sama dengan pertama dilewati dan error pertama
/// dikembalikan. Bila query nilai saat ini sendiri gagal, langsung coba
/// 100 — start tidak digagalkan hanya karena query gagal.
///
/// `sleeper` diinjeksi supaya tes tidak benar-benar tidur; produksi
/// mengisi `std::thread::sleep`.
pub fn start_hotspot(
    wlan: &mut impl WlanHostedNetwork,
    ics: &mut impl IcsSharing,
    cfg: &Config,
    upstream_idx: u32,
    hotspot_idx: u32,
    sleeper: &dyn Fn(Duration),
) -> Result<StartOutcome, WinError> {
    // Tolak konfigurasi tidak valid sebelum menyentuh API Windows.
    validate_ssid(&cfg.ssid)
        .and_then(|()| validate_passphrase(&cfg.passphrase))
        .map_err(|e| WinError::new("validasi konfigurasi", 0, e.to_string()))?;
    if upstream_idx == hotspot_idx {
        return Err(WinError::new(
            "validasi konfigurasi",
            0,
            "adapter upstream dan adapter hotspot harus berbeda",
        ));
    }

    wlan.stop_existing()?;
    wlan.open()?;
    wlan.enable()?;
    wlan.set_key(&cfg.passphrase)?;
    set_connection_settings_with_fallback(wlan, &cfg.ssid)?;
    wlan.force_start()?;

    // Sesudah force_start, semua kegagalan membersihkan hotspot
    // setengah jalan dengan force_stop (perilaku dokumentasi perilaku saat
    // adapter virtual tidak ketemu), error aslinya tetap kembali.
    if let Err(e) = verify_active(wlan, sleeper) {
        return Err(cleanup(wlan, e));
    }
    if let Err(e) = poll_virtual_adapter(wlan, sleeper) {
        return Err(cleanup(wlan, e));
    }

    // ICS: baca indeks lama dulu untuk rollback/restore. Kegagalan ICS
    // adalah kegagalan start yang bersih: rollback indeks lama bila
    // ada, lalu cleanup force_stop, baru error asli dikembalikan.
    let old_indices = match ics.current_indices() {
        Ok(indices) => indices,
        Err(e) => return Err(cleanup(wlan, e)),
    };
    if let Err(e) = ics.enable_sharing(upstream_idx, hotspot_idx) {
        let e = match old_indices {
            Some((old_public, old_private)) => {
                match ics.enable_sharing(old_public, old_private) {
                    Ok(()) => e,
                    Err(rollback_err) => e.with_secondary("rollback indeks ICS", &rollback_err),
                }
            }
            None => e,
        };
        return Err(cleanup(wlan, e));
    }

    // Indeks lama yang sama persis dengan pasangan kita adalah sharing
    // kita sendiri dari run sebelumnya: tidak ada yang di-restore.
    let old_ics_indices = old_indices.filter(|&pair| pair != (upstream_idx, hotspot_idx));
    Ok(StartOutcome { old_ics_indices })
}

/// Start Mode Router: hotspot saja, tanpa ICS.
pub fn start_hotspot_router(wlan:&mut impl WlanHostedNetwork,cfg:&Config,sleeper:&dyn Fn(Duration))->Result<(),WinError>{
 validate_ssid(&cfg.ssid).and_then(|()|validate_passphrase(&cfg.passphrase)).map_err(|e|WinError::new("validasi konfigurasi",0,e.to_string()))?;
 wlan.stop_existing()?; wlan.open()?; wlan.enable()?; wlan.set_key(&cfg.passphrase)?;
 set_connection_settings_with_fallback(wlan,&cfg.ssid)?; wlan.force_start()?;
 if let Err(e)=verify_active(wlan,sleeper){return Err(cleanup(wlan,e));}
 if let Err(e)=poll_virtual_adapter(wlan,sleeper){return Err(cleanup(wlan,e));}
 Ok(())
}
/// Set connection settings dengan kandidat fallback max_peers
/// (perilaku dokumentasi perilaku): `max(saat_ini, 100)` lalu `min(saat_ini,
/// 100)`. Query nilai saat ini gagal -> langsung 100.
fn set_connection_settings_with_fallback(
    wlan: &mut impl WlanHostedNetwork,
    ssid: &str,
) -> Result<(), WinError> {
    let current = match wlan.current_max_peers() {
        Ok(current) => current,
        Err(_) => return wlan.set_connection_settings(ssid, MAX_PEERS),
    };
    let first = current.max(MAX_PEERS);
    match wlan.set_connection_settings(ssid, first) {
        Ok(()) => Ok(()),
        Err(e) => {
            let second = current.min(MAX_PEERS);
            if second == 0 || second == first {
                Err(e)
            } else {
                wlan.set_connection_settings(ssid, second)
            }
        }
    }
}

/// Verifikasi status active; belum active -> tunggu 4 detik, cek sekali
/// lagi. Tetap belum active adalah error tahap verifikasi (kode 0:
/// bukan kode Win32, ForceStart-nya sendiri sukses).
fn verify_active(
    wlan: &mut impl WlanHostedNetwork,
    sleeper: &dyn Fn(Duration),
) -> Result<(), WinError> {
    if wlan.status_active()? {
        return Ok(());
    }
    sleeper(STATUS_RETRY_DELAY);
    if wlan.status_active()? {
        return Ok(());
    }
    Err(WinError::new(
        "verifikasi status active",
        0,
        "status hosted network belum active sesudah retry 4 detik",
    ))
}

/// Poll adapter virtual maks 10 kali jeda 1 detik; tidak muncul dalam
/// 10 detik adalah error tahap poll (kode 0), bukan gantung selamanya.
fn poll_virtual_adapter(
    wlan: &mut impl WlanHostedNetwork,
    sleeper: &dyn Fn(Duration),
) -> Result<(), WinError> {
    for attempt in 0..ADAPTER_POLL_ATTEMPTS {
        if wlan.virtual_adapter_ready()? {
            return Ok(());
        }
        // Tidur hanya di antara poll, bukan sesudah cek terakhir.
        if attempt + 1 < ADAPTER_POLL_ATTEMPTS {
            sleeper(ADAPTER_POLL_DELAY);
        }
    }
    Err(WinError::new(
        "poll adapter virtual",
        0,
        "adapter virtual hosted network tidak muncul dalam 10 detik",
    ))
}

/// Best-effort force_stop sesudah start gagal di tengah; kegagalan
/// cleanup ditempelkan ke pesan error utama, tidak menggantikannya.
fn cleanup(wlan: &mut impl WlanHostedNetwork, err: WinError) -> WinError {
    match wlan.force_stop() {
        Ok(()) => err,
        Err(cleanup_err) => err.with_secondary("cleanup force_stop", &cleanup_err),
    }
}

/// Matikan sharing kita, pasang kembali sharing lama bila `restore`
/// Some (dari `StartOutcome::old_ics_indices` start yang bersangkutan),
/// lalu force_stop. Semua langkah dicoba walau langkah sebelumnya
/// gagal, supaya tombol Stop tidak meninggalkan hotspot menyala hanya
/// karena ICS gagal dimatikan/di-restore; error pertama dikembalikan,
/// error berikutnya ditempel ke pesannya.
pub fn stop_hotspot(
    wlan: &mut impl WlanHostedNetwork,
    ics: &mut impl IcsSharing,
    restore: Option<(u32, u32)>,
) -> Result<(), WinError> {
    let mut first_err: Option<WinError> = None;
    let mut record = |step: Result<(), WinError>, context: &str| {
        if let Err(e) = step {
            first_err = Some(match first_err.take() {
                None => e,
                Some(first) => first.with_secondary(context, &e),
            });
        }
    };
    record(ics.disable_sharing(), "disable_sharing");
    if let Some((public_idx, private_idx)) = restore {
        record(
            ics.enable_sharing(public_idx, private_idx),
            "restore indeks ICS",
        );
    }
    record(wlan.force_stop(), "force_stop");
    match first_err {
        None => Ok(()),
        Some(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    #[derive(Default)]
    struct MockState {
        calls: Vec<&'static str>,
        sleeps: Vec<Duration>,
        set_key_args: Vec<String>,
        conn_args: Vec<(String, u32)>,
        sharing_args: Vec<(u32, u32)>,
    }

    type Shared = Rc<RefCell<MockState>>;

    struct MockWlan {
        state: Shared,
        fail_at: Option<&'static str>,
        status: VecDeque<bool>,
        adapter: VecDeque<bool>,
        max_peers_current: u32,
        fail_current_max_peers: bool,
        fail_conn_times: usize,
    }

    impl MockWlan {
        fn new(state: Shared) -> Self {
            Self {
                state,
                fail_at: None,
                status: VecDeque::new(),
                adapter: VecDeque::new(),
                max_peers_current: 10,
                fail_current_max_peers: false,
                fail_conn_times: 0,
            }
        }

        fn record(&self, name: &'static str) -> Result<(), WinError> {
            self.state.borrow_mut().calls.push(name);
            if self.fail_at == Some(name) {
                return Err(WinError::new(name, 87, "mock gagal"));
            }
            Ok(())
        }
    }

    impl WlanHostedNetwork for MockWlan {
        fn open(&mut self) -> Result<(), WinError> {
            self.record("open")
        }
        fn stop_existing(&mut self) -> Result<(), WinError> {
            self.record("stop_existing")
        }
        fn enable(&mut self) -> Result<(), WinError> {
            self.record("enable")
        }
        fn set_key(&mut self, passphrase: &str) -> Result<(), WinError> {
            self.state
                .borrow_mut()
                .set_key_args
                .push(passphrase.to_string());
            self.record("set_key")
        }
        fn current_max_peers(&mut self) -> Result<u32, WinError> {
            self.state.borrow_mut().calls.push("current_max_peers");
            if self.fail_current_max_peers {
                return Err(WinError::new("current_max_peers", 87, "mock gagal"));
            }
            Ok(self.max_peers_current)
        }
        fn set_connection_settings(
            &mut self,
            ssid: &str,
            max_peers: u32,
        ) -> Result<(), WinError> {
            self.state
                .borrow_mut()
                .conn_args
                .push((ssid.to_string(), max_peers));
            self.record("set_connection_settings")?;
            if self.fail_conn_times > 0 {
                self.fail_conn_times -= 1;
                return Err(WinError::new(
                    "set_connection_settings",
                    50,
                    "mock gagal",
                ));
            }
            Ok(())
        }
        fn force_start(&mut self) -> Result<(), WinError> {
            self.record("force_start")
        }
        fn force_stop(&mut self) -> Result<(), WinError> {
            self.record("force_stop")
        }
        fn status_active(&mut self) -> Result<bool, WinError> {
            self.record("status_active")?;
            Ok(self.status.pop_front().unwrap_or(true))
        }
        fn virtual_adapter_ready(&mut self) -> Result<bool, WinError> {
            self.record("virtual_adapter_ready")?;
            Ok(self.adapter.pop_front().unwrap_or(true))
        }
    }

    struct MockIcs {
        state: Shared,
        current: Option<(u32, u32)>,
        fail_current: bool,
        fail_enable_times: usize,
        fail_disable: bool,
    }

    impl MockIcs {
        fn new(state: Shared) -> Self {
            Self {
                state,
                current: None,
                fail_current: false,
                fail_enable_times: 0,
                fail_disable: false,
            }
        }
    }

    impl IcsSharing for MockIcs {
        fn current_indices(&mut self) -> Result<Option<(u32, u32)>, WinError> {
            self.state.borrow_mut().calls.push("current_indices");
            if self.fail_current {
                return Err(WinError::new("current_indices", 5, "mock gagal"));
            }
            Ok(self.current)
        }
        fn enable_sharing(
            &mut self,
            public_idx: u32,
            private_idx: u32,
        ) -> Result<(), WinError> {
            let mut state = self.state.borrow_mut();
            state.calls.push("enable_sharing");
            state.sharing_args.push((public_idx, private_idx));
            drop(state);
            if self.fail_enable_times > 0 {
                self.fail_enable_times -= 1;
                return Err(WinError::new("enable_sharing", 5, "mock gagal"));
            }
            Ok(())
        }
        fn disable_sharing(&mut self) -> Result<(), WinError> {
            self.state.borrow_mut().calls.push("disable_sharing");
            if self.fail_disable {
                return Err(WinError::new("disable_sharing", 5, "mock gagal"));
            }
            Ok(())
        }
    }

    fn cfg() -> Config {
        Config {
            ssid: "HotspotKeluarga".into(),
            passphrase: "kata-sandi-123".into(),
            ..Config::default()
        }
    }

    fn sleeper(state: &Shared) -> impl Fn(Duration) {
        let state = Rc::clone(state);
        move |d| state.borrow_mut().sleeps.push(d)
    }

    #[test]
    fn start_order_exact() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        let outcome = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap();

        assert_eq!(outcome.old_ics_indices, None);
        let state = state.borrow();
        // current_max_peers sebelum set_connection_settings (bahan
        // kandidat fallback); current_indices sebelum enable_sharing
        // (indeks lama dibaca dulu untuk rollback/restore).
        assert_eq!(
            state.calls,
            vec![
                "stop_existing",
                "open",
                "enable",
                "set_key",
                "current_max_peers",
                "set_connection_settings",
                "force_start",
                "status_active",
                "virtual_adapter_ready",
                "current_indices",
                "enable_sharing",
            ]
        );
        assert_eq!(state.set_key_args, vec!["kata-sandi-123"]);
        // Nilai saat ini 10 -> kandidat pertama max(10, 100) = 100.
        assert_eq!(
            state.conn_args,
            vec![("HotspotKeluarga".to_string(), 100)]
        );
        assert_eq!(state.sharing_args, vec![(7, 9)]);
        assert!(state.sleeps.is_empty());
        assert!(!state.calls.contains(&"force_stop"));
    }

    #[test]
    fn invalid_config_rejected_before_any_call() {
        for bad in [
            Config {
                ssid: "a".repeat(33),
                ..cfg()
            },
            Config {
                passphrase: "pendek".into(),
                ..cfg()
            },
        ] {
            let state = Shared::default();
            let mut wlan = MockWlan::new(Rc::clone(&state));
            let mut ics = MockIcs::new(Rc::clone(&state));
            let sleep = sleeper(&state);

            let err = start_hotspot(&mut wlan, &mut ics, &bad, 7, 9, &sleep).unwrap_err();

            assert_eq!(err.stage, "validasi konfigurasi");
            assert!(state.borrow().calls.is_empty());
        }
    }

    #[test]
    fn same_adapter_index_rejected_before_any_call() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 7, &sleep).unwrap_err();

        assert_eq!(err.stage, "validasi konfigurasi");
        assert!(state.borrow().calls.is_empty());
    }

    #[test]
    fn set_key_failure_stops_sequence() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.fail_at = Some("set_key");
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "set_key");
        assert_eq!(err.code, 87);
        assert_eq!(
            state.borrow().calls,
            vec!["stop_existing", "open", "enable", "set_key"]
        );
    }

    #[test]
    fn status_retry_once_after_4_seconds() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.status = VecDeque::from([false, true]);
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap();

        let state = state.borrow();
        assert_eq!(state.sleeps, vec![Duration::from_secs(4)]);
        assert_eq!(
            state.calls.iter().filter(|c| **c == "status_active").count(),
            2
        );
    }

    #[test]
    fn status_never_active_fails_and_cleans_up() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.status = VecDeque::from([false, false]);
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "verifikasi status active");
        let state = state.borrow();
        assert_eq!(state.sleeps, vec![Duration::from_secs(4)]);
        assert!(state.calls.contains(&"force_stop"));
        assert!(!state.calls.contains(&"enable_sharing"));
    }

    #[test]
    fn adapter_poll_until_ready() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.adapter = VecDeque::from([false, false, true]);
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap();

        let state = state.borrow();
        assert_eq!(
            state.sleeps,
            vec![Duration::from_secs(1), Duration::from_secs(1)]
        );
        assert_eq!(
            state
                .calls
                .iter()
                .filter(|c| **c == "virtual_adapter_ready")
                .count(),
            3
        );
    }

    #[test]
    fn adapter_never_ready_fails_after_10_polls_and_cleans_up() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.adapter = VecDeque::from([false; 10]);
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "poll adapter virtual");
        let state = state.borrow();
        // Sleep hanya di antara 10 poll: 9x 1 detik, bukan sesudah cek ke-10.
        assert_eq!(state.sleeps, vec![Duration::from_secs(1); 9]);
        assert_eq!(
            state
                .calls
                .iter()
                .filter(|c| **c == "virtual_adapter_ready")
                .count(),
            10
        );
        assert!(state.calls.contains(&"force_stop"));
        assert!(!state.calls.contains(&"enable_sharing"));
    }

    #[test]
    fn ics_failure_rolls_back_old_indices() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        ics.current = Some((3, 4));
        ics.fail_enable_times = 1;
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "enable_sharing");
        assert_eq!(err.code, 5);
        // Percobaan baru (7,9) gagal, indeks lama (3,4) dipasang kembali,
        // lalu hotspot dibersihkan: Err berarti hotspot tidak menyala.
        let state = state.borrow();
        assert_eq!(state.sharing_args, vec![(7, 9), (3, 4)]);
        assert_eq!(state.calls.last(), Some(&"force_stop"));
    }

    #[test]
    fn ics_failure_without_old_indices_has_nothing_to_roll_back() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        ics.current = None;
        ics.fail_enable_times = 1;
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "enable_sharing");
        let state = state.borrow();
        assert_eq!(state.sharing_args, vec![(7, 9)]);
        assert_eq!(state.calls.last(), Some(&"force_stop"));
    }

    #[test]
    fn ics_rollback_failure_is_reported_on_original_error() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        ics.current = Some((3, 4));
        ics.fail_enable_times = 2;
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "enable_sharing");
        assert_eq!(err.code, 5);
        assert!(err.message.contains("rollback"), "pesan: {}", err.message);
        let state = state.borrow();
        assert_eq!(state.sharing_args, vec![(7, 9), (3, 4)]);
        assert_eq!(state.calls.last(), Some(&"force_stop"));
    }

    #[test]
    fn stop_order_sharing_then_force_stop() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));

        stop_hotspot(&mut wlan, &mut ics, None).unwrap();

        // Tanpa restore tidak ada enable_sharing.
        assert_eq!(
            state.borrow().calls,
            vec!["disable_sharing", "force_stop"]
        );
    }

    #[test]
    fn stop_still_force_stops_when_disable_sharing_fails() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        ics.fail_disable = true;

        let err = stop_hotspot(&mut wlan, &mut ics, None).unwrap_err();

        assert_eq!(err.stage, "disable_sharing");
        assert_eq!(
            state.borrow().calls,
            vec!["disable_sharing", "force_stop"]
        );
    }

    #[test]
    fn start_returns_old_ics_indices_for_restore() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        ics.current = Some((3, 4));
        let sleep = sleeper(&state);

        let outcome = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap();

        assert_eq!(outcome.old_ics_indices, Some((3, 4)));
        assert_eq!(state.borrow().sharing_args, vec![(7, 9)]);
    }

    #[test]
    fn start_old_indices_same_as_ours_returns_none() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        // Sharing kita sendiri dari run sebelumnya: tak ada yang di-restore.
        ics.current = Some((7, 9));
        let sleep = sleeper(&state);

        let outcome = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap();

        assert_eq!(outcome.old_ics_indices, None);
    }

    #[test]
    fn current_indices_error_fails_start_and_cleans_up() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        ics.fail_current = true;
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "current_indices");
        let state = state.borrow();
        assert!(!state.calls.contains(&"enable_sharing"));
        assert_eq!(state.calls.last(), Some(&"force_stop"));
    }

    #[test]
    fn stop_with_restore_reenables_old_sharing_before_force_stop() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));

        stop_hotspot(&mut wlan, &mut ics, Some((3, 4))).unwrap();

        let state = state.borrow();
        assert_eq!(
            state.calls,
            vec!["disable_sharing", "enable_sharing", "force_stop"]
        );
        assert_eq!(state.sharing_args, vec![(3, 4)]);
    }

    #[test]
    fn stop_restore_failure_still_force_stops() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        let mut ics = MockIcs::new(Rc::clone(&state));
        ics.fail_enable_times = 1;

        let err = stop_hotspot(&mut wlan, &mut ics, Some((3, 4))).unwrap_err();

        assert_eq!(err.stage, "enable_sharing");
        assert_eq!(
            state.borrow().calls,
            vec!["disable_sharing", "enable_sharing", "force_stop"]
        );
    }

    #[test]
    fn stop_both_steps_fail_reports_first_with_second_appended() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.fail_at = Some("force_stop");
        let mut ics = MockIcs::new(Rc::clone(&state));
        ics.fail_disable = true;

        let err = stop_hotspot(&mut wlan, &mut ics, None).unwrap_err();

        assert_eq!(err.stage, "disable_sharing");
        assert!(err.message.contains("force_stop"), "pesan: {}", err.message);
        assert_eq!(
            state.borrow().calls,
            vec!["disable_sharing", "force_stop"]
        );
    }

    #[test]
    fn cleanup_force_stop_failure_appended_to_original_error() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.status = VecDeque::from([false, false]);
        wlan.fail_at = Some("force_stop");
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "verifikasi status active");
        assert!(err.message.contains("cleanup"), "pesan: {}", err.message);
    }

    #[test]
    fn max_peers_first_candidate_fails_second_is_min() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.max_peers_current = 10;
        wlan.fail_conn_times = 1;
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap();

        // Kandidat pertama max(10,100)=100 gagal, kedua min(10,100)=10.
        assert_eq!(
            state.borrow().conn_args,
            vec![
                ("HotspotKeluarga".to_string(), 100),
                ("HotspotKeluarga".to_string(), 10),
            ]
        );
    }

    #[test]
    fn max_peers_both_candidates_fail_is_error() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.max_peers_current = 10;
        wlan.fail_conn_times = 2;
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        let err = start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

        assert_eq!(err.stage, "set_connection_settings");
        let state = state.borrow();
        assert_eq!(state.conn_args.len(), 2);
        assert!(!state.calls.contains(&"force_start"));
    }

    #[test]
    fn max_peers_current_above_100_is_first_candidate() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.max_peers_current = 200;
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap();

        assert_eq!(
            state.borrow().conn_args,
            vec![("HotspotKeluarga".to_string(), 200)]
        );
    }

    #[test]
    fn max_peers_query_error_falls_back_to_100() {
        let state = Shared::default();
        let mut wlan = MockWlan::new(Rc::clone(&state));
        wlan.fail_current_max_peers = true;
        let mut ics = MockIcs::new(Rc::clone(&state));
        let sleep = sleeper(&state);

        start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap();

        let state = state.borrow();
        assert!(state.calls.contains(&"current_max_peers"));
        assert_eq!(
            state.conn_args,
            vec![("HotspotKeluarga".to_string(), 100)]
        );
    }

    #[test]
    fn max_peers_second_candidate_zero_or_same_is_skipped() {
        // saat_ini 0 -> kandidat kedua 0 dilewati; saat_ini 100 ->
        // kandidat kedua sama dengan pertama, dilewati juga.
        for current in [0, 100] {
            let state = Shared::default();
            let mut wlan = MockWlan::new(Rc::clone(&state));
            wlan.max_peers_current = current;
            wlan.fail_conn_times = 1;
            let mut ics = MockIcs::new(Rc::clone(&state));
            let sleep = sleeper(&state);

            let err =
                start_hotspot(&mut wlan, &mut ics, &cfg(), 7, 9, &sleep).unwrap_err();

            assert_eq!(err.stage, "set_connection_settings");
            assert_eq!(
                state.borrow().conn_args,
                vec![("HotspotKeluarga".to_string(), 100)],
                "saat_ini {current}"
            );
        }
    }

    #[test]
    fn secondary_key_buffer_includes_terminating_nul() {
        // dwKeyLength passphrase wajib termasuk NUL (range 9-64):
        // passphrase minimum 8 karakter -> buffer 9 byte, bukan 8
        // (yang ditolak Windows kode 87 di lapangan laptop uji).
        let buffer = secondary_key_buffer("12345678");
        assert_eq!(buffer.len(), 9);
        assert_eq!(&buffer[..8], b"12345678");
        assert_eq!(buffer[8], 0);

        // Passphrase maksimum 63 karakter -> 64 byte, isi utuh.
        let max = "a".repeat(63);
        let buffer = secondary_key_buffer(&max);
        assert_eq!(buffer.len(), 64);
        assert_eq!(&buffer[..63], max.as_bytes());
        assert_eq!(buffer[63], 0);
    }
}
