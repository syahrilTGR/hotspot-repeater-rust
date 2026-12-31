//! ICS lewat COM INetSharingManager + registry SharedAccess.
//!
//! Attempt primer ala ncpa.cpl (tes lapangan exe e8320e9a:
//! urutan persis 30.1 tetap 0x80040201 dua attempt, ncpa berhasil
//! minimal): tanpa DisableSharing semua/registry/cleanup IP,
//! hanya sharing aktif konflik yang dimatikan, lalu
//! EnableSharing public -> private konfigurasi segar per
//! panggilan. Gagal 0x80040201 -> fallback attempt persis 30.1
//! di bawah + recovery v2. Jalur yang dipakai dicatat log.
//! Attempt fallback persis MyPublicWiFi 30.1 (koreksi bedah Neon
//! pefile+capstone, EnableICS 0x6328CC / EnableSharingOne
//! 0x632698; hipotesis varian A/B private-dulu-tanpa-registry
//! SALAH dan dibatalkan): reset Public/PrivateIndex -1/-1
//! SEBELUM DisableSharing semua, tulis Public/PrivateIndex
//! (KEY_WOW64_64KEY, verifikasi baca ulang), EnableSharing(0
//! public) lalu EnableSharing(1 private), retry 5x enumerasi
//! segar + Sleep 2 detik antar gagal, tanpa jeda wajib
//! public-private bila sukses pertama. Kontrak Task 3 di atas
//! itu: `current_indices` hanya `Some` bila sharing benar-benar aktif
//! (registry basi = `None`), dan `disable_sharing` hanya mematikan
//! pasangan yang dipasang instance ini.
//!
//! Semua panggilan COM HNetCfg (enumerasi, enable/disable sharing)
//! dan WMI HomeNet jalan di thread STA khusus dengan message pump,
//! menyamai MyPublicWiFi 30.1 yang memanggil ICS dari thread GUI STA
//! ber-pump (bedah-ics-30.1-report.md). Sebelumnya worker STA tanpa
//! pump; EnableSharing(public) gagal 0x80040201 berulang dari app
//! padahal ncpa.cpl manual berhasil. Recovery 0x80040201: reset flag
//! WMI + bersihkan PreferredPublicInterface basi + teardown bersih
//! (DisableSharing semua) + restart service SharedAccess, lalu
//! ulangi attempt sekali; restart mentah saat sharing aktif tidak
//! dilakukan.

use super::adapters::{adapter_guids, adapters_raw};
use super::{
    active_from_observations, attempt_failure_should_fallback_or_recover,
    decide_current_indices, disable_targets,
    enable_retry_decision, hresult_err, ics_enable_order, shared_access_registry_access,
    written_ics_indices_match, ICS_INDEX_RESET,
    local_timestamp, ncpa_attempt_plan, normalize_guid,
    preferred_guid_from_registry_value,
    preferred_public_interface_is_stale, recovery_restart_decision,
    service_wait_decision, sharing_verify_mismatch, VERIFY_SHARING_STAGE,
    stale_router_mode_addresses, variant_object_kind, win32_code_from_hresult, win32_err,
    with_secondary, ActiveSharing, AdapterIpv4, EnableRetryDecision,
    RecoveryRestartDecision,
    ServiceWaitDecision, SharingKind,
    SharingObservation, VariantObjectKind,
};
use crate::core::hotspot::{IcsSharing, WinError};
use crate::core::state::Logger;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows::core::{Interface, IUnknown, BSTR, PCWSTR};
use windows::Win32::Foundation::{
    ERROR_BUSY, ERROR_FILE_NOT_FOUND, ERROR_SERVICE_ALREADY_RUNNING, ERROR_TIMEOUT,
};
use windows::Win32::NetworkManagement::IpHelper::{
    DeleteUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetConnection, INetSharingConfiguration, INetSharingManager, NetSharingManager,
    ICSSHARINGTYPE_PRIVATE, ICSSHARINGTYPE_PUBLIC, SHARINGCONNECTIONTYPE,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Com::{
    CoCreateInstance, CoSetProxyBlanket, IDispatch, CLSCTX_INPROC_SERVER, EOAC_NONE,
    RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Ole::{IEnumVARIANT, OleInitialize, OleUninitialize};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_VALUE_TYPE,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW,
    QueryServiceStatusEx, StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
    SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{
    IWbemLocator, WbemLocator, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
    WBEM_GENERIC_FLAG_TYPE, WBEM_INFINITE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
};

const SHARED_ACCESS_KEY: &str =
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedAccess";

/// Kunci registry tempat `PreferredPublicInterface` dikenal:
/// lokasi terdokumentasi publik adalah `icssvc\Settings` (binary
/// GUID, preferensi Mobile Hotspot); kunci SharedAccess ikut
/// diperiksa karena brief recovery menyebutnya dan nilai basi di
/// sana — bila ada — sama-sama hanya dihapus bila GUID-nya menunjuk
/// adapter yang hilang.
const PREFERRED_PUBLIC_INTERFACE_KEYS: [&str; 2] = [
    SHARED_ACCESS_KEY,
    "SYSTEM\\CurrentControlSet\\Services\\icssvc\\Settings",
];

/// Serialisasi operasi STA ICS: satu operasi COM ICS pada satu
/// waktu. Bendera dipegang thread STA selama operasi; operasi
/// kedua yang datang saat operasi pertama masih jalan (termasuk
/// yang pemanggilnya sudah timeout) gagal jelas, bukan balapan COM.
static STA_OP_BUSY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Lepas bendera sibuk saat thread STA selesai (termasuk panic).
struct StaOpGuard;

impl Drop for StaOpGuard {
    fn drop(&mut self) {
        STA_OP_BUSY.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Kuras antrean pesan thread ini (STA pump). Dipanggil sebelum/
/// sesudah panggilan COM dan selama menunggu. Selama panggilan COM
/// keluar yang memblokir kita tidak bisa memompa dari thread ini;
/// COM mungkin memproses sebagian pesan masuk apartment selama itu,
/// tapi tidak dijamin menguras antrean — pump eksplisit di antara
/// panggilan inilah yang menyamai perilaku thread GUI 30.1.
fn pump_messages() {
    unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Tidur sambil memompa pesan (pengganti `thread::sleep` di thread
/// STA, mis. jeda retry EnableSharing ala RE).
fn pump_sleep(duration: Duration) {
    let deadline = Instant::now() + duration;
    loop {
        pump_messages();
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(10)));
    }
}

/// Jalankan `f` di thread STA khusus dengan message pump, menyamai
/// apartment MyPublicWiFi 30.1 (OleInitialize di thread GUI ber-pump).
/// COM diinisialisasi dan dibongkar seimbang di thread itu; objek
/// COM tidak boleh keluar dari `f` (hasilnya data polos). Pemanggil
/// (GUI maupun worker) hanya menunggu di channel dengan timeout —
/// tidak deadlock karena thread STA tidak butuh thread pemanggil.
/// Timeout bukan pembatalan: operasi di thread STA bisa tetap
/// berjalan sampai selesai, dan operasi ICS berikutnya ditolak
/// jelas selama itu, bukan jalan bersamaan. Varian reapable
/// mengembalikan receiver-nya saat timeout supaya hasil akhir
/// operasi tetap bisa direkonsiliasi pemanggil (attempt
/// EnableSharing: pasangan terpasang tidak basi).
enum StaRunError<T> {
    Failed(WinError),
    TimedOut {
        error: WinError,
        pending: mpsc::Receiver<Result<T, WinError>>,
    },
}

fn run_on_sta_pump_thread<T, F>(
    stage: &'static str,
    timeout: Duration,
    f: F,
) -> Result<T, WinError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, WinError> + Send + 'static,
{
    match run_on_sta_pump_thread_reapable(stage, timeout, f) {
        Ok(result) => Ok(result),
        Err(StaRunError::Failed(e)) => Err(e),
        Err(StaRunError::TimedOut { error, .. }) => Err(error),
    }
}

fn run_on_sta_pump_thread_reapable<T, F>(
    stage: &'static str,
    timeout: Duration,
    f: F,
) -> Result<T, StaRunError<T>>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, WinError> + Send + 'static,
{
    if STA_OP_BUSY
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::Acquire,
            std::sync::atomic::Ordering::Relaxed,
        )
        .is_err()
    {
        return Err(StaRunError::Failed(WinError::new(
            stage,
            ERROR_BUSY.0,
            "operasi ICS lain masih berjalan di thread STA; coba lagi sesudah selesai",
        )));
    }
    let guard = StaOpGuard;
    let (tx, rx) = mpsc::channel::<Result<T, WinError>>();
    let spawned = std::thread::Builder::new()
        .name("ics-sta".to_string())
        .spawn(move || {
            // Guard hidup selama operasi, lepas sebelum hasil dikirim
            // supaya pemanggil yang menerima hasil bisa langsung
            // memulai operasi berikutnya.
            let guard = guard;
            let result = match unsafe { OleInitialize(None) } {
                Ok(()) => {
                    // Peek pertama memaksa pembuatan antrean pesan
                    // thread sebelum panggilan COM apa pun.
                    pump_messages();
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
                    pump_messages();
                    // Semua objek COM `f` sudah drop di titik ini
                    // (hasilnya data polos; panic pun meng-unwind
                    // drop-nya), jadi uninitialize seimbang.
                    unsafe { OleUninitialize() };
                    match result {
                        Ok(result) => result,
                        Err(_) => Err(WinError::new(
                            stage,
                            0,
                            "operasi ICS panic di thread STA",
                        )),
                    }
                }
                Err(e) => Err(hresult_err("OleInitialize(thread STA ICS)", &e)),
            };
            drop(guard);
            let _ = tx.send(result);
        });
    if let Err(e) = spawned {
        return Err(StaRunError::Failed(WinError::new(
            stage,
            0,
            format!("gagal membuat thread STA ICS: {e}"),
        )));
    }
    match rx.recv_timeout(timeout) {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(e)) => Err(StaRunError::Failed(e)),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(StaRunError::TimedOut {
            error: WinError::new(
                stage,
                ERROR_TIMEOUT.0,
                format!(
                    "operasi ICS tidak selesai dalam {} detik (thread STA mungkin masih berjalan; operasi tidak dibatalkan)",
                    timeout.as_secs()
                ),
            ),
            pending: rx,
        }),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(StaRunError::Failed(
            WinError::new(stage, 0, "thread STA ICS mati tanpa hasil"),
        )),
    }
}

/// Hanya boleh dipanggil dari dalam `run_on_sta_pump_thread`:
/// COM sudah terinisialisasi STA di thread itu.
fn sharing_manager() -> Result<INetSharingManager, WinError> {
    unsafe { CoCreateInstance(&NetSharingManager, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| hresult_err("CoCreateInstance(INetSharingManager)", &e))
}

struct Conn {
    conn: INetConnection,
    name: String,
    /// ifIndex dari GetAdaptersAddresses yang GUID-nya cocok; `None`
    /// bila koneksi COM tidak punya padanan adapter IPv4 saat ini.
    index: Option<u32>,
}

/// Enumerasi semua koneksi jaringan beserta indeks adapternya.
/// Kegagalan apa pun pada koneksi terenumerasi (variant, cast,
/// properti) adalah error jelas, bukan skip diam-diam: melewati
/// koneksi bisa memalsukan keadaan sharing (koneksi yang dilewati
/// mungkin justru yang sharing-nya aktif).
fn list_connections(mgr: &INetSharingManager) -> Result<Vec<Conn>, WinError> {
    pump_messages();
    let adapters = adapters_raw()?;
    unsafe {
        let coll = mgr
            .EnumEveryConnection()
            .map_err(|e| hresult_err("EnumEveryConnection", &e))?;
        let unknown = coll
            ._NewEnum()
            .map_err(|e| hresult_err("EnumEveryConnection._NewEnum", &e))?;
        let enum_var: IEnumVARIANT = unknown
            .cast()
            .map_err(|e| hresult_err("cast IEnumVARIANT", &e))?;
        let mut out = Vec::new();
        loop {
            let mut vars = [VARIANT::default()];
            let mut fetched = 0u32;
            let hr = enum_var.Next(&mut vars, &mut fetched);
            if hr.is_err() {
                return Err(WinError::new(
                    "IEnumVARIANT.Next",
                    hr.0 as u32,
                    format!("HRESULT 0x{:08X}", hr.0 as u32),
                ));
            }
            if fetched == 0 {
                break;
            }
            // Item enumerasi di lapangan berisi VT_UNKNOWN, bukan
            // VT_DISPATCH: memaksa IDispatch gagal 0x80028CA0
            // (TYPE_E_TYPEMISMATCH). Tangani keduanya, cast langsung
            // ke INetConnection; vt lain error jelas dengan vt-nya.
            let vt = vars[0].vt().0;
            let unknown: IUnknown = match variant_object_kind(vt) {
                VariantObjectKind::Unknown => (&vars[0])
                    .try_into()
                    .map_err(|e| hresult_err("EnumEveryConnection item IUnknown", &e))?,
                VariantObjectKind::Dispatch => {
                    let disp: IDispatch = (&vars[0])
                        .try_into()
                        .map_err(|e| hresult_err("EnumEveryConnection item IDispatch", &e))?;
                    disp.cast()
                        .map_err(|e| hresult_err("EnumEveryConnection item IUnknown", &e))?
                }
                VariantObjectKind::Unsupported => {
                    return Err(WinError::new(
                        "EnumEveryConnection item",
                        0x8002_8CA0,
                        format!(
                            "VARIANT item enumerasi vt={vt}, bukan VT_UNKNOWN/VT_DISPATCH"
                        ),
                    ));
                }
            };
            let conn: INetConnection = unknown
                .cast()
                .map_err(|e| hresult_err("EnumEveryConnection item INetConnection", &e))?;
            let props = mgr
                .get_NetConnectionProps(&conn)
                .map_err(|e| hresult_err("get_NetConnectionProps", &e))?;
            let name = props.Name().map(|b| b.to_string()).unwrap_or_default();
            let guid = props
                .Guid()
                .map(|b| normalize_guid(&b.to_string()))
                .unwrap_or_default();
            let index = adapters
                .iter()
                .find(|a| a.guid == guid)
                .map(|a| a.index);
            out.push(Conn { conn, name, index });
        }
        Ok(out)
    }
}

fn sharing_config(
    mgr: &INetSharingManager,
    conn: &Conn,
) -> Result<INetSharingConfiguration, WinError> {
    unsafe { mgr.get_INetSharingConfigurationForINetConnection(&conn.conn) }.map_err(|e| {
        let mut err = hresult_err("INetSharingConfigurationForINetConnection", &e);
        err.message = format!("koneksi \"{}\": {}", conn.name, err.message);
        err
    })
}

/// Sharing yang benar-benar aktif menurut COM, per indeks adapter.
/// SharingEnabled dicek untuk SETIAP koneksi terenumerasi sebelum
/// pemetaan indeks: koneksi aktif yang tak terpetakan atau jenisnya
/// tak dikenal menjadi error lewat `active_from_observations`
/// (teruji di Linux), bukan dilewati diam-diam. Error COM diteruskan
/// (keadaan tidak diketahui = jangan menebak untuk rollback).
/// Observasi SharingEnabled + jenis tiap koneksi terenumerasi,
/// tanpa memalsukan keadaan: koneksi ghost SharingEnabled=true
/// yang tak terpetakan/jenis tak dikenal tetap terobservasi apa
/// adanya (attempt ncpa mematikannya; `active_sharing` ketat
/// menjadikannya error untuk current/disable).
fn sharing_observations<'a>(
    mgr: &INetSharingManager,
    conns: &'a [Conn],
) -> Result<Vec<SharingObservation<'a>>, WinError> {
    let mut observations = Vec::with_capacity(conns.len());
    for conn in conns {
        pump_messages();
        let cfg = sharing_config(mgr, conn)?;
        let enabled = unsafe { cfg.SharingEnabled() }
            .map_err(|e| hresult_err("SharingEnabled", &e))?
            .as_bool();
        let kind = if enabled {
            let kind_raw = unsafe { cfg.SharingConnectionType() }
                .map_err(|e| hresult_err("SharingConnectionType", &e))?;
            if kind_raw == ICSSHARINGTYPE_PUBLIC {
                Some(SharingKind::Public)
            } else if kind_raw == ICSSHARINGTYPE_PRIVATE {
                Some(SharingKind::Private)
            } else {
                None
            }
        } else {
            None
        };
        observations.push(SharingObservation {
            name: &conn.name,
            index: conn.index,
            enabled,
            kind,
        });
    }
    Ok(observations)
}

fn active_sharing(
    mgr: &INetSharingManager,
    conns: &[Conn],
) -> Result<Vec<ActiveSharing>, WinError> {
    active_from_observations(&sharing_observations(mgr, conns)?)
}

/// Verifikasi get_SharingEnabled kedua sisi sesudah EnableSharing
/// public+private: enumerasi segar, konfigurasi segar, public
/// harus enabled/Public dan private enabled/Private (keputusan
/// murni `sharing_verify_mismatch`). Gagal = error tahap
/// VERIFY_SHARING_STAGE supaya fallback/recovery jalan;
/// pemanggil me-rollback pasangan parsial.
fn verify_sharing_enabled(
    mgr: &INetSharingManager,
    public_idx: u32,
    private_idx: u32,
) -> Result<(), WinError> {
    pump_messages();
    let conns = list_connections(mgr).map_err(|e| {
        WinError::new(
            VERIFY_SHARING_STAGE,
            e.code,
            format!("enumerasi verifikasi gagal ({}: {})", e.stage, e.message),
        )
    })?;
    let observe = |idx: u32, role: &str| -> Result<(bool, Option<SharingKind>), WinError> {
        let conn = conns.iter().find(|c| c.index == Some(idx)).ok_or_else(|| {
            WinError::new(
                VERIFY_SHARING_STAGE,
                0,
                format!("koneksi {role} indeks {idx} tidak ditemukan saat verifikasi"),
            )
        })?;
        let cfg = sharing_config(mgr, conn)
            .map_err(|e| WinError::new(VERIFY_SHARING_STAGE, e.code, e.message))?;
        let enabled = unsafe { cfg.SharingEnabled() }
            .map_err(|e| hresult_err(VERIFY_SHARING_STAGE, &e))?
            .as_bool();
        let kind = if enabled {
            let kind_raw = unsafe { cfg.SharingConnectionType() }
                .map_err(|e| hresult_err(VERIFY_SHARING_STAGE, &e))?;
            if kind_raw == ICSSHARINGTYPE_PUBLIC {
                Some(SharingKind::Public)
            } else if kind_raw == ICSSHARINGTYPE_PRIVATE {
                Some(SharingKind::Private)
            } else {
                None
            }
        } else {
            None
        };
        Ok((enabled, kind))
    };
    let public = observe(public_idx, "public/upstream")?;
    let private = observe(private_idx, "private/hotspot")?;
    match sharing_verify_mismatch(public, private) {
        None => Ok(()),
        Some(mismatch) => Err(WinError::new(
            VERIFY_SHARING_STAGE,
            0,
            format!(
                "EnableSharing mengaku sukses tapi sharing tidak terbukti aktif: {mismatch}"
            ),
        )),
    }
}

/// Rollback parsial: DisableSharing paksa kedua sisi pasangan
/// (sisi yang sukses terpasang tidak ditinggalkan aktif bila
/// sisi lain gagal/verifikasi gagal).
fn rollback_pair(
    mgr: &INetSharingManager,
    public_conn: &Conn,
    private_conn: &Conn,
) -> Result<(), WinError> {
    let mut first_err: Option<WinError> = None;
    for conn in [public_conn, private_conn] {
        pump_messages();
        if let Err(e) = disable_conn_force(mgr, conn) {
            first_err = Some(match first_err {
                None => e,
                Some(first) => {
                    with_secondary(first, "rollback DisableSharing sisi lain", &e)
                }
            });
        }
    }
    match first_err {
        None => Ok(()),
        Some(e) => Err(e),
    }
}

/// Matikan sharing satu koneksi, idempoten: sudah mati = sukses, dan
/// DisableSharing yang error tapi sesudahnya terbukti mati juga
/// sukses (balapan dengan perubahan keadaan di luar kita).
fn disable_conn(mgr: &INetSharingManager, conn: &Conn) -> Result<(), WinError> {
    let cfg = sharing_config(mgr, conn)?;
    let enabled = unsafe { cfg.SharingEnabled() }
        .map_err(|e| hresult_err("SharingEnabled", &e))?
        .as_bool();
    if !enabled {
        return Ok(());
    }
    match unsafe { cfg.DisableSharing() } {
        Ok(()) => Ok(()),
        Err(e) => {
            let still_enabled = unsafe { cfg.SharingEnabled() }
                .map(|v| v.as_bool())
                .unwrap_or(true);
            if still_enabled {
                Err(hresult_err("DisableSharing", &e))
            } else {
                Ok(())
            }
        }
    }
}

/// DisableSharing tanpa syarat SharingEnabled. State ICS basi bisa
/// membuat SharingEnabled terbaca false padahal flag sharing-nya
/// masih terdaftar; KB828807 menyuruh DisableSharing sebelum
/// EnableSharing justru untuk membersihkan itu. Error DisableSharing
/// yang sesudahnya terbukti tidak sharing adalah sukses.
fn disable_conn_force(mgr: &INetSharingManager, conn: &Conn) -> Result<(), WinError> {
    pump_messages();
    let cfg = sharing_config(mgr, conn)?;
    match unsafe { cfg.DisableSharing() } {
        Ok(()) => Ok(()),
        Err(e) => {
            let still_enabled = unsafe { cfg.SharingEnabled() }
                .map(|v| v.as_bool())
                .unwrap_or(true);
            if still_enabled {
                Err(hresult_err("DisableSharing", &e))
            } else {
                Ok(())
            }
        }
    }
}

/// DisableSharing SEMUA koneksi terenumerasi, bukan hanya yang
/// SharingEnabled-nya true. Ini langkah lebar yang memang perilaku
/// RE (enumerasi + DisableSharing sebelum enable) dan syarat
/// KB828807; ICS singleton, jadi sharing pasangan lama memang
/// digantikan. Core sudah membaca indeks lama untuk rollback
/// sebelum memanggil enable_sharing.
fn disable_all_connections(mgr: &INetSharingManager, conns: &[Conn]) -> Result<(), WinError> {
    let mut first_err: Option<WinError> = None;
    for conn in conns {
        if let Err(e) = disable_conn_force(mgr, conn) {
            first_err = Some(match first_err {
                None => e,
                Some(first) => with_secondary(first, "DisableSharing lain", &e),
            });
        }
    }
    match first_err {
        None => Ok(()),
        Some(e) => Err(e),
    }
}

/// Reset flag IsIcsPublic/IsIcsPrivate semua instance (instance
/// ghost TIDAK dihapus — belum terbukti aman/perlu; hanya flag
/// yang direset, itu pun hanya di recovery sesudah kegagalan)
/// HNet_ConnectionProperties di WMI root\Microsoft\HomeNet —
/// workaround KB828807 untuk EnableSharing 0x80040201 karena state
/// ICS basi milik koneksi yang sudah tidak ada. Mengembalikan
/// jumlah instance yang diubah. Hanya dipanggil sebagai recovery
/// sesudah EnableSharing gagal dengan kode itu, bukan rutinitas.
fn reset_ics_flags_wmi() -> Result<usize, WinError> {
    pump_messages();
    unsafe {
        let locator: IWbemLocator =
            CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| hresult_err("CoCreateInstance(WbemLocator)", &e))?;
        let services = locator
            .ConnectServer(
                &BSTR::from("root\\Microsoft\\HomeNet"),
                &BSTR::default(),
                &BSTR::default(),
                &BSTR::default(),
                0,
                &BSTR::default(),
                None,
            )
            .map_err(|e| hresult_err("WMI ConnectServer(root\\Microsoft\\HomeNet)", &e))?;
        // Impersonasi untuk proxy WMI (pola baku dokumentasi WMI):
        // RPC_C_AUTHN_WINNT=10, RPC_C_AUTHZ_NONE=0.
        CoSetProxyBlanket(
            &services,
            10,
            0,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
        .map_err(|e| hresult_err("CoSetProxyBlanket(WMI HomeNet)", &e))?;
        let enumerator = services
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from("SELECT * FROM HNet_ConnectionProperties"),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .map_err(|e| hresult_err("WMI ExecQuery(HNet_ConnectionProperties)", &e))?;
        let mut changed = 0usize;
        loop {
            let mut objects = [None];
            let mut returned = 0u32;
            let hr = enumerator.Next(WBEM_INFINITE, &mut objects, &mut returned);
            if hr.is_err() {
                return Err(WinError::new(
                    "WMI IEnumWbemClassObject.Next",
                    hr.0 as u32,
                    format!("HRESULT 0x{:08X}", hr.0 as u32),
                ));
            }
            if returned == 0 {
                break;
            }
            let Some(object) = objects[0].take() else {
                break;
            };
            let mut object_changed = false;
            for property in ["IsIcsPublic", "IsIcsPrivate"] {
                let property_w = wide(property);
                let mut value = VARIANT::default();
                object
                    .Get(PCWSTR(property_w.as_ptr()), 0, &mut value, None, None)
                    .map_err(|e| hresult_err("WMI Get(IsIcsPublic/IsIcsPrivate)", &e))?;
                if bool::try_from(&value).unwrap_or(false) {
                    let false_value = VARIANT::from(false);
                    object
                        .Put(PCWSTR(property_w.as_ptr()), 0, &false_value, 0)
                        .map_err(|e| hresult_err("WMI Put(IsIcsPublic/IsIcsPrivate)", &e))?;
                    object_changed = true;
                }
            }
            if object_changed {
                // WBEM_FLAG_UPDATE_ONLY = 1 (tipe flag generik di
                // crate windows, nilai dari WBEM_CHANGE_FLAG_TYPE).
                services
                    .PutInstance(&object, WBEM_GENERIC_FLAG_TYPE(1), None, None)
                    .map_err(|e| hresult_err("WMI PutInstance(HNet_ConnectionProperties)", &e))?;
                changed += 1;
            }
        }
        Ok(changed)
    }
}

/// Bersihkan IP statis asing sisa Router Mode (192.168.5.1/24
/// persis, hanya adapter private/hotspot terpilih; keputusan murni
/// `stale_router_mode_addresses` teruji di Linux) lewat
/// DeleteUnicastIpAddressEntry. Dipanggil sesudah DisableSharing
/// semua dan sebelum EnableSharing, jadi ICS tidak sedang memakai
/// alamat itu. Mengembalikan catatan log bila ada yang dibersihkan;
/// kegagalan adalah error jelas ke pemanggil (yang melanjutkan
/// dengan catatan, bukan diam-diam — ncpa.cpl manual terbukti bisa
/// EnableSharing dengan IP itu masih ada, jadi kegagalan cleanup
/// tidak boleh membatalkan attempt yang mungkin berhasil).
fn cleanup_stale_router_mode_ip(private_idx: u32) -> Result<Option<String>, WinError> {
    let addresses: Vec<AdapterIpv4> = adapters_raw()?
        .iter()
        .flat_map(|a| {
            a.ipv4_addresses.iter().map(move |&(addr, prefix_len)| AdapterIpv4 {
                index: a.index,
                addr,
                prefix_len,
            })
        })
        .collect();
    let stale = stale_router_mode_addresses(private_idx, &addresses);
    if stale.is_empty() {
        return Ok(None);
    }
    for target in &stale {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe {
            InitializeUnicastIpAddressEntry(&mut row);
            row.InterfaceIndex = target.index;
            row.Address.Ipv4.sin_family = AF_INET;
            row.Address.Ipv4.sin_addr.S_un.S_addr =
                u32::from(target.addr).to_be();
        }
        let rc = unsafe { DeleteUnicastIpAddressEntry(&row) };
        if rc.is_err() {
            return Err(win32_err(
                "DeleteUnicastIpAddressEntry(192.168.5.1 sisa Router Mode)",
                rc.0,
            ));
        }
    }
    // Verifikasi: alamat yang sama tidak boleh masih terdaftar di
    // adapter private sesudah penghapusan dilaporkan sukses.
    let remaining: Vec<AdapterIpv4> = adapters_raw()?
        .iter()
        .flat_map(|a| {
            a.ipv4_addresses.iter().map(move |&(addr, prefix_len)| AdapterIpv4 {
                index: a.index,
                addr,
                prefix_len,
            })
        })
        .collect();
    if !stale_router_mode_addresses(private_idx, &remaining).is_empty() {
        return Err(WinError::new(
            "cleanup IP sisa Router Mode",
            0,
            format!(
                "192.168.5.1/24 masih terdaftar di adapter private indeks {private_idx} sesudah DeleteUnicastIpAddressEntry"
            ),
        ));
    }
    Ok(Some(format!(
        "IP statis sisa Router Mode 192.168.5.1/24 dibersihkan dari adapter private indeks {private_idx} sebelum EnableSharing"
    )))
}

/// Hasil satu langkah recovery: catatan untuk log + error yang
/// dikumpulkan. Recovery menjalankan semua langkahnya walau satu
/// gagal (mis. PutInstance WMI untuk adapter hilang bisa gagal
/// padahal restart service — langkah kuncinya — masih bisa jalan);
/// error ditempelkan ke error asli bila attempt ulangan pun gagal.
#[derive(Default)]
struct RecoveryOutcome {
    notes: Vec<String>,
    errors: Vec<(&'static str, WinError)>,
}

/// Baca nilai registry mentah (tipe + byte) dari satu kunci.
/// Kunci/nilai tidak ada -> `None`, bukan error.
fn reg_read_value(
    key_path: &str,
    name: &str,
) -> Result<Option<(u32, Vec<u8>)>, WinError> {
    unsafe {
        let key_w = wide(key_path);
        let mut hkey = HKEY::default();
        let rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            Some(0),
            shared_access_access(KEY_READ),
            &mut hkey,
        );
        if rc.is_err() {
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            return Err(win32_err("RegOpenKeyExW(PreferredPublicInterface)", rc.0));
        }
        let name_w = wide(name);
        let mut ty = REG_VALUE_TYPE::default();
        let mut len = 0u32;
        let rc = RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut ty),
            None,
            Some(&mut len),
        );
        if rc.is_err() {
            let _ = RegCloseKey(hkey);
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            return Err(win32_err("RegQueryValueExW(PreferredPublicInterface)", rc.0));
        }
        let mut data = vec![0u8; len as usize];
        let rc = RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut ty),
            Some(data.as_mut_ptr()),
            Some(&mut len),
        );
        let _ = RegCloseKey(hkey);
        if rc.is_err() {
            return Err(win32_err("RegQueryValueExW(PreferredPublicInterface)", rc.0));
        }
        data.truncate(len as usize);
        Ok(Some((ty.0, data)))
    }
}

fn reg_delete_value(key_path: &str, name: &str) -> Result<(), WinError> {
    unsafe {
        let key_w = wide(key_path);
        let mut hkey = HKEY::default();
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_w.as_ptr()),
            Some(0),
            shared_access_access(KEY_SET_VALUE),
            &mut hkey,
        )
        .ok()
        .map_err(|e| hresult_err("RegOpenKeyExW(PreferredPublicInterface)", &e))?;
        let name_w = wide(name);
        let rc = RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr()));
        let _ = RegCloseKey(hkey);
        if rc.is_err() && rc != ERROR_FILE_NOT_FOUND {
            return Err(win32_err("RegDeleteValueW(PreferredPublicInterface)", rc.0));
        }
        Ok(())
    }
}

/// Bersihkan `PreferredPublicInterface` HANYA bila GUID-nya menunjuk
/// adapter yang sudah tidak ada (keputusan murni teruji di Linux).
/// Nilai berformat tak dikenal dibiarkan dengan catatan; enumerasi
/// adapter gagal = tidak menghapus apa pun.
fn cleanup_stale_preferred_public_interface() -> RecoveryOutcome {
    let mut outcome = RecoveryOutcome::default();
    let known_guids = match adapter_guids() {
        Ok(guids) => guids,
        Err(e) => {
            outcome
                .errors
                .push(("enumerasi GUID adapter untuk PreferredPublicInterface", e));
            return outcome;
        }
    };
    for key_path in PREFERRED_PUBLIC_INTERFACE_KEYS {
        let value = match reg_read_value(key_path, "PreferredPublicInterface") {
            Ok(value) => value,
            Err(e) => {
                outcome
                    .errors
                    .push(("baca PreferredPublicInterface", e));
                continue;
            }
        };
        let Some((value_type, data)) = value else {
            continue;
        };
        let Some(guid) = preferred_guid_from_registry_value(value_type, &data) else {
            outcome.notes.push(format!(
                "PreferredPublicInterface di {key_path} berformat tak dikenal (tipe {value_type}, {} byte); dibiarkan",
                data.len()
            ));
            continue;
        };
        if preferred_public_interface_is_stale(&guid, &known_guids) {
            match reg_delete_value(key_path, "PreferredPublicInterface") {
                Ok(()) => outcome.notes.push(format!(
                    "PreferredPublicInterface basi di {key_path} dihapus (menunjuk adapter hilang {{{guid}}})"
                )),
                Err(e) => outcome
                    .errors
                    .push(("hapus PreferredPublicInterface basi", e)),
            }
        } else {
            outcome.notes.push(format!(
                "PreferredPublicInterface di {key_path} menunjuk adapter yang masih ada ({{{guid}}}); dibiarkan"
            ));
        }
    }
    outcome
}

/// Penjaga handle SCM/service: selalu CloseServiceHandle.
struct ServiceHandle(SC_HANDLE);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn service_err(stage: &'static str, err: &windows::core::Error) -> WinError {
    let code = win32_code_from_hresult(err.code().0 as u32);
    WinError::new(
        stage,
        code,
        format!("kode Windows {code} (HRESULT 0x{:08X}): {err}", err.code().0 as u32),
    )
}

fn query_service_status(
    service: &ServiceHandle,
) -> Result<SERVICE_STATUS_PROCESS, WinError> {
    let mut buffer = vec![0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed = 0u32;
    unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            Some(&mut buffer),
            &mut needed,
        )
    }
    .map_err(|e| service_err("QueryServiceStatusEx(SharedAccess)", &e))?;
    // SAFETY: buffer sebesar SERVICE_STATUS_PROCESS dan query sukses
    // mengisinya; baca tak-teralign karena Vec<u8> align 1.
    Ok(unsafe {
        std::ptr::read_unaligned(buffer.as_ptr() as *const SERVICE_STATUS_PROCESS)
    })
}

/// Tunggu service mencapai `target_state` (keputusan murni
/// `service_wait_decision`), polling 250 ms, timeout jelas dengan
/// state + exit code terakhir di pesan error.
fn wait_service_state(
    service: &ServiceHandle,
    target_state: u32,
    target_name: &str,
    timeout: Duration,
) -> Result<SERVICE_STATUS_PROCESS, WinError> {
    let started = Instant::now();
    loop {
        let status = query_service_status(service)?;
        match service_wait_decision(
            status.dwCurrentState.0,
            target_state,
            started.elapsed().as_millis() as u64,
            timeout.as_millis() as u64,
        ) {
            ServiceWaitDecision::Reached => return Ok(status),
            ServiceWaitDecision::Wait => {
                std::thread::sleep(Duration::from_millis(250));
            }
            ServiceWaitDecision::TimedOut => {
                return Err(WinError::new(
                    "restart service SharedAccess",
                    ERROR_TIMEOUT.0,
                    format!(
                        "SharedAccess tidak mencapai {target_name} dalam {} detik (state terakhir {}, Win32ExitCode {}, PID {})",
                        timeout.as_secs(),
                        status.dwCurrentState.0,
                        status.dwWin32ExitCode,
                        status.dwProcessId
                    ),
                ));
            }
        }
    }
}

/// Stop service SharedAccess (allocator DHCP ICS) dan
/// verifikasi Stopped. Dipakai Mode Router sesudah sharing
/// dimatikan: socket allocator 192.168.137.1:67 terbukti
/// tetap bind di svchost walau SharingEnabled sudah false
/// (31 Des 2026), jadi DisableSharing saja tidak cukup
/// membuat DHCP app satu-satunya yang menjawab. `Ok(true)`
/// bila service tadi jalan dan kini berhenti, `Ok(false)`
/// bila memang sudah berhenti. EnableSharing mode ICS
/// menyalakan service ini lagi lewat COM.
fn stop_shared_access_service() -> Result<bool, WinError> {
    const WAIT_TIMEOUT: Duration = Duration::from_secs(30);
    let scm = ServiceHandle(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|e| service_err("OpenSCManagerW", &e))?,
    );
    let name_w = wide("SharedAccess");
    let service = ServiceHandle(
        unsafe {
            OpenServiceW(
                scm.0,
                PCWSTR(name_w.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_STOP,
            )
        }
        .map_err(|e| service_err("OpenServiceW(SharedAccess)", &e))?,
    );
    let before = query_service_status(&service)?;
    if before.dwCurrentState == SERVICE_STOPPED {
        return Ok(false);
    }
    if before.dwCurrentState == SERVICE_START_PENDING {
        wait_service_state(&service, SERVICE_RUNNING.0, "Running", WAIT_TIMEOUT)?;
    }
    if before.dwCurrentState != SERVICE_STOP_PENDING {
        let mut status = SERVICE_STATUS::default();
        unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }
            .map_err(|e| service_err("ControlService(SharedAccess, STOP)", &e))?;
    }
    wait_service_state(&service, SERVICE_STOPPED.0, "Stopped", WAIT_TIMEOUT)?;
    Ok(true)
}

/// Restart service SharedAccess lewat SCM dan verifikasi Running
/// (PID baru dicatat). Hanya dipanggil di jalur recovery
/// 0x80040201, tidak pernah di jalur sukses. Service yang sudah
/// berhenti langsung distart. Bila service dependen yang aktif
/// menghalangi stop, errornya jelas (1051) dan ditempelkan ke
/// error asli oleh pemanggil; dependen tidak dihentikan paksa.
fn restart_shared_access() -> Result<String, WinError> {
    const WAIT_TIMEOUT: Duration = Duration::from_secs(30);
    let scm = ServiceHandle(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|e| service_err("OpenSCManagerW", &e))?,
    );
    let name_w = wide("SharedAccess");
    let service = ServiceHandle(
        unsafe {
            OpenServiceW(
                scm.0,
                PCWSTR(name_w.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP,
            )
        }
        .map_err(|e| service_err("OpenServiceW(SharedAccess)", &e))?,
    );
    let before = query_service_status(&service)?;
    let old_pid = before.dwProcessId;
    if before.dwCurrentState == SERVICE_START_PENDING {
        // Service yang masih start menolak kontrol STOP (1061);
        // tunggu Running dulu, baru stop seperti biasa.
        wait_service_state(&service, SERVICE_RUNNING.0, "Running", WAIT_TIMEOUT)?;
    }
    if before.dwCurrentState != SERVICE_STOPPED {
        if before.dwCurrentState != SERVICE_STOP_PENDING {
            let mut status = SERVICE_STATUS::default();
            unsafe {
                ControlService(service.0, SERVICE_CONTROL_STOP, &mut status)
            }
            .map_err(|e| service_err("ControlService(SharedAccess, STOP)", &e))?;
        }
        wait_service_state(
            &service,
            SERVICE_STOPPED.0,
            "Stopped",
            WAIT_TIMEOUT,
        )?;
    }
    match unsafe { StartServiceW(service.0, None) } {
        Ok(()) => {}
        Err(e) if win32_code_from_hresult(e.code().0 as u32) == ERROR_SERVICE_ALREADY_RUNNING.0 => {}
        Err(e) => return Err(service_err("StartServiceW(SharedAccess)", &e)),
    }
    let after = wait_service_state(
        &service,
        SERVICE_RUNNING.0,
        "Running",
        WAIT_TIMEOUT,
    )?;
    if after.dwProcessId == 0 {
        return Err(WinError::new(
            "restart service SharedAccess",
            0,
            "SharedAccess Running tapi PID 0; restart tidak terverifikasi",
        ));
    }
    Ok(format!(
        "service SharedAccess direstart dan terverifikasi Running (PID {old_pid} -> {}, state awal {})",
        after.dwProcessId, before.dwCurrentState.0
    ))
}

/// Teardown bersih sebelum restart SharedAccess: DisableSharing
/// SEMUA koneksi (enumerasi segar di thread STA+pump), supaya
/// service tidak direstart mentah saat sharing masih aktif
/// (termasuk setengah pasangan public yang terpasang duluan).
fn teardown_sharing_all() -> Result<usize, WinError> {
    run_on_sta_pump_thread(
        "recovery teardown DisableSharing semua",
        Duration::from_secs(60),
        || {
            let mgr = sharing_manager()?;
            let conns = list_connections(&mgr)?;
            let count = conns.len();
            disable_all_connections(&mgr, &conns)?;
            Ok(count)
        },
    )
}

/// Recovery v2 untuk EnableSharing 0x80040201: reset flag WMI (di
/// thread STA+pump) + bersihkan PreferredPublicInterface basi +
/// teardown bersih (DisableSharing semua) + restart SharedAccess
/// hanya bila teardown bersih, lalu pemanggil mengulangi attempt
/// sekali (EnableSharing ulang sesudah restart). Langkah awal
/// tetap dicoba walau satu gagal dan error dikumpulkan; khusus
/// restart digerbangi teardown (keputusan murni
/// `recovery_restart_decision`).
fn recovery_v2() -> RecoveryOutcome {
    let mut outcome = RecoveryOutcome::default();
    match run_on_sta_pump_thread(
        "recovery reset flag ICS via WMI",
        Duration::from_secs(60),
        reset_ics_flags_wmi,
    ) {
        Ok(changed) => outcome.notes.push(format!(
            "recovery 0x80040201: flag IsIcsPublic/IsIcsPrivate WMI direset ({changed} instance diubah)"
        )),
        Err(e) => outcome
            .errors
            .push(("recovery reset flag ICS via WMI", e)),
    }
    let preferred = cleanup_stale_preferred_public_interface();
    outcome.notes.extend(preferred.notes);
    outcome.errors.extend(preferred.errors);
    let teardown_clean = match teardown_sharing_all() {
        Ok(count) => {
            outcome.notes.push(format!(
                "recovery 0x80040201: teardown bersih, DisableSharing semua ({count} koneksi) sebelum restart SharedAccess"
            ));
            true
        }
        Err(e) => {
            outcome
                .errors
                .push(("recovery teardown DisableSharing semua", e));
            false
        }
    };
    match recovery_restart_decision(teardown_clean) {
        RecoveryRestartDecision::RestartAfterCleanTeardown => {
            match restart_shared_access() {
                Ok(note) => {
                    outcome.notes.push(format!("recovery 0x80040201: {note}"))
                }
                Err(e) => outcome
                    .errors
                    .push(("recovery restart service SharedAccess", e)),
            }
        }
        RecoveryRestartDecision::SkipTeardownFailed => {
            outcome.notes.push(
                "recovery 0x80040201: restart SharedAccess DILEWATI karena teardown tidak bersih (tidak restart mentah saat sharing mungkin masih aktif)"
                    .to_string(),
            );
        }
    }
    outcome
}

fn find_conn<'a>(conns: &'a [Conn], index: u32, role: &str) -> Result<&'a Conn, WinError> {
    conns.iter().find(|c| c.index == Some(index)).ok_or_else(|| {
        WinError::new(
            "enable_sharing",
            0,
            format!("koneksi ICS untuk adapter {role} (indeks {index}) tidak ditemukan"),
        )
    })
}

/// Budget satu attempt EnableSharing (DisableSharing semua +
/// cleanup + retry 5x public + 5x private). Retry berhenti
/// sebelum budget habis (keputusan murni `enable_retry_decision`)
/// supaya error EnableSharing terakhir — mis. 0x80040201 — yang
/// kembali ke recovery, bukan timeout thread. Timeout luar lebih
/// besar dari budget sebagai margin panggilan COM terakhir yang
/// sedang berjalan; bila itu pun terlampaui, outcome attempt
/// direkonsiliasi pada operasi berikutnya (pending_attempt).
const ATTEMPT_BUDGET: Duration = Duration::from_secs(150);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(210);

/// Jalur attempt EnableSharing: primer ala ncpa.cpl, fallback
/// persis 30.1 bila primer gagal 0x80040201.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptKind {
    Ncpa,
    ThirtyOne,
}

/// Hasil satu operasi ICS di thread STA: pasangan terpasang
/// sesudah operasi, catatan log, dan hasil operasinya. Data polos,
/// aman menyeberang kembali ke thread pemanggil.
struct IcsOutcome {
    installed: Option<(u32, u32)>,
    notes: Vec<String>,
    result: Result<(), WinError>,
}

/// Implementasi Windows `IcsSharing`. Mengingat pasangan yang ia pasang
/// sendiri supaya `disable_sharing` sempit; GUI yang me-restart proses
/// bisa memulihkannya lewat `with_installed` dari pasangan tersimpan.
pub struct WinIcs {
    installed: Option<(u32, u32)>,
    /// Log file aplikasi untuk catatan cleanup/recovery; tanpa ini
    /// catatan jatuh ke stderr (CLI).
    logger: Option<Logger>,
    /// Outcome attempt EnableSharing yang pemanggilnya timeout
    /// tapi thread STA-nya mungkin masih berjalan. Direkonsiliasi
    /// (installed diperbarui + catatan dilog) pada operasi ICS
    /// berikutnya; selama masih jalan, enable/disable ditolak
    /// busy jelas daripada memakai installed yang basi.
    pending_attempt: Option<mpsc::Receiver<Result<IcsOutcome, WinError>>>,
}

impl Default for WinIcs {
    fn default() -> Self {
        Self::new()
    }
}

impl WinIcs {
    pub fn new() -> Self {
        Self {
            installed: None,
            logger: None,
            pending_attempt: None,
        }
    }

    /// Instance yang tahu pasangan sharing yang dipasang run
    /// sebelumnya (untuk stop sesudah restart app).
    pub fn with_installed(installed: Option<(u32, u32)>) -> Self {
        Self {
            installed,
            logger: None,
            pending_attempt: None,
        }
    }

    /// Pasangan yang sedang terpasang oleh instance ini, untuk
    /// dipersistensikan GUI.
    pub fn installed(&self) -> Option<(u32, u32)> {
        self.installed
    }

    /// Perbarui pasangan tercatat tanpa mengganti instance (logger
    /// dan keadaan lain tetap).
    pub fn set_installed(&mut self, installed: Option<(u32, u32)>) {
        self.installed = installed;
    }

    pub fn set_logger(&mut self, logger: Logger) {
        self.logger = Some(logger);
    }

    fn log_notes(&self, notes: &[String]) {
        for note in notes {
            match &self.logger {
                Some(logger) => {
                    let _ = logger.log_at(&local_timestamp(), note);
                }
                None => eprintln!("{note}"),
            }
        }
    }

    /// Terapkan hasil attempt dari thread STA: pasangan terpasang
    /// diperbarui dan catatan cleanup ditulis ke log, sukses
    /// maupun gagal.
    fn apply_outcome(&mut self, outcome: IcsOutcome) -> Result<(), WinError> {
        self.installed = outcome.installed;
        self.log_notes(&outcome.notes);
        outcome.result
    }

    /// Rekonsiliasi attempt yang sebelumnya timeout bila thread
    /// STA-nya sudah selesai: outcome diterapkan (installed +
    /// log) supaya keadaan tidak basi. Mengembalikan true bila
    /// attempt itu masih berjalan.
    fn reap_pending_attempt(&mut self) -> bool {
        let Some(pending) = &self.pending_attempt else {
            return false;
        };
        match pending.try_recv() {
            Ok(Ok(outcome)) => {
                self.pending_attempt = None;
                match self.apply_outcome(outcome) {
                    Ok(()) => self.log_notes(&[
                        "attempt EnableSharing yang sebelumnya timeout akhirnya selesai: sukses, pasangan terpasang direkonsiliasi"
                            .to_string(),
                    ]),
                    Err(e) => self.log_notes(&[format!(
                        "attempt EnableSharing yang sebelumnya timeout akhirnya selesai: gagal ({} kode {}: {}), keadaan direkonsiliasi",
                        e.stage, e.code, e.message
                    )]),
                }
                false
            }
            Ok(Err(e)) => {
                self.pending_attempt = None;
                self.log_notes(&[format!(
                    "attempt EnableSharing yang sebelumnya timeout berakhir error thread ({} kode {}: {})",
                    e.stage, e.code, e.message
                )]);
                false
            }
            Err(mpsc::TryRecvError::Empty) => true,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending_attempt = None;
                self.log_notes(&[
                    "attempt EnableSharing yang sebelumnya timeout: thread STA mati tanpa hasil"
                        .to_string(),
                ]);
                false
            }
        }
    }

    /// Tolak operasi yang bergantung pada `installed` selama
    /// attempt timeout masih berjalan di thread STA.
    fn ensure_no_pending_attempt(
        &mut self,
        stage: &'static str,
    ) -> Result<(), WinError> {
        if self.reap_pending_attempt() {
            Err(WinError::new(
                stage,
                ERROR_BUSY.0,
                "attempt EnableSharing sebelumnya masih berjalan di thread STA sesudah timeout; tunggu selesai supaya pasangan terpasang tidak basi",
            ))
        } else {
            Ok(())
        }
    }

    /// Jalankan satu attempt EnableSharing di thread STA dengan
    /// budget ATTEMPT_BUDGET dan timeout luar ATTEMPT_TIMEOUT.
    /// Timeout luar menyimpan receiver untuk rekonsiliasi.
    fn run_attempt(
        &mut self,
        stage: &'static str,
        kind: AttemptKind,
        public_idx: u32,
        private_idx: u32,
    ) -> Result<IcsOutcome, WinError> {
        let installed_in = self.installed;
        match run_on_sta_pump_thread_reapable(stage, ATTEMPT_TIMEOUT, move || {
            Ok(match kind {
                AttemptKind::Ncpa => {
                    attempt_ncpa_on_sta(installed_in, public_idx, private_idx)
                }
                AttemptKind::ThirtyOne => attempt_enable_sharing_on_sta(
                    installed_in,
                    public_idx,
                    private_idx,
                    ATTEMPT_BUDGET,
                ),
            })
        }) {
            Ok(outcome) => Ok(outcome),
            Err(StaRunError::Failed(e)) => Err(e),
            Err(StaRunError::TimedOut { error, pending }) => {
                self.pending_attempt = Some(pending);
                self.log_notes(&[format!(
                    "attempt EnableSharing timeout {} detik; hasil akhir akan direkonsiliasi pada operasi ICS berikutnya",
                    ATTEMPT_TIMEOUT.as_secs()
                )]);
                Err(error)
            }
        }
    }
}

impl WinIcs {
    /// Sharing yang benar-benar aktif saat ini menurut COM. Untuk
    /// inspeksi stop: mengenali pasangan kita yang setengah aktif
    /// (private hosted saja) yang tidak terlihat `current_indices`.
    pub fn active_sharing(&mut self) -> Result<Vec<ActiveSharing>, WinError> {
        self.reap_pending_attempt();
        run_on_sta_pump_thread("active_sharing", Duration::from_secs(60), || {
            let mgr = sharing_manager()?;
            let conns = list_connections(&mgr)?;
            active_sharing(&mgr, &conns)
        })
    }

    /// Matikan sharing pada indeks-indeks ini bila masih aktif
    /// (dicek ulang per koneksi; sudah mati = sukses). Mengembalikan
    /// indeks yang benar-benar dimatikan. Pemanggil bertanggung jawab
    /// hanya memberi indeks sharing miliknya sendiri.
    pub fn disable_active(
        &mut self,
        indices: &[u32],
    ) -> Result<Vec<u32>, WinError> {
        self.reap_pending_attempt();
        let indices = indices.to_vec();
        run_on_sta_pump_thread("disable_active", Duration::from_secs(60), move || {
            let mgr = sharing_manager()?;
            let conns = list_connections(&mgr)?;
            let active = active_sharing(&mgr, &conns)?;
            let mut disabled = Vec::new();
            let mut first_err: Option<WinError> = None;
            for &index in &indices {
                if !active.iter().any(|a| a.index == index) {
                    continue;
                }
                if let Some(conn) = conns.iter().find(|c| c.index == Some(index)) {
                    match disable_conn(&mgr, conn) {
                        Ok(()) => disabled.push(index),
                        Err(e) => {
                            first_err = Some(match first_err {
                                None => e,
                                Some(first) => {
                                    with_secondary(first, "DisableSharing lain", &e)
                                }
                            });
                        }
                    }
                }
            }
            match first_err {
                None => Ok(disabled),
                Some(e) => Err(e),
            }
        })
    }
    /// Stop SharedAccess bila pemanggil sudah memastikan
    /// tidak ada sharing aktif: membunuh socket allocator
    /// DHCP ICS basi (137.1:67) yang tetap bind sesudah
    /// DisableSharing.
    pub fn stop_shared_access(&mut self) -> Result<bool, WinError> {
        self.reap_pending_attempt();
        stop_shared_access_service()
    }
}

/// Satu EnableSharing dengan konfigurasi segar: enumerasi
/// EnumEveryConnection segar + INetSharingConfiguration baru per
/// panggilan (attempt ncpa; tanpa retry — cara minimal ncpa,
/// kegagalan 0x80040201 langsung fallback 30.1).
fn enable_one_once(
    mgr: &INetSharingManager,
    idx: u32,
    role: &'static str,
    kind: SHARINGCONNECTIONTYPE,
    stage: &'static str,
) -> Result<(), WinError> {
    pump_messages();
    let conns = list_connections(mgr)?;
    let conn = find_conn(&conns, idx, role)?;
    let cfg = sharing_config(mgr, conn)?;
    let result =
        unsafe { cfg.EnableSharing(kind) }.map_err(|e| hresult_err(stage, &e));
    pump_messages();
    result
}

/// Attempt primer ala ncpa.cpl di thread STA+pump: TANPA
/// DisableSharing semua, TANPA tulis registry, TANPA cleanup IP.
/// Hanya sharing aktif yang konflik (keputusan murni
/// `ncpa_attempt_plan`) yang di-DisableSharing, lalu langsung
/// EnableSharing(public) -> EnableSharing(private) konfigurasi
/// segar per panggilan. Pasangan persis sudah aktif = sukses
/// tanpa EnableSharing ulang. Gagal 0x80040201 ditangani
/// pemanggil dengan fallback attempt 30.1 + recovery v2.
fn attempt_ncpa_on_sta(
    installed_in: Option<(u32, u32)>,
    public_idx: u32,
    private_idx: u32,
) -> IcsOutcome {
    let mut notes = vec![
        "jalur attempt: ncpa (primer, tanpa DisableAll/registry/cleanup IP)"
            .to_string(),
    ];
    let fail_early = |notes: Vec<String>, e: WinError| IcsOutcome {
        installed: installed_in,
        notes,
        result: Err(e),
    };
    let mgr = match sharing_manager() {
        Ok(mgr) => mgr,
        Err(e) => return fail_early(notes, e),
    };
    let conns = match list_connections(&mgr) {
        Ok(conns) => conns,
        Err(e) => return fail_early(notes, e),
    };
    let public_conn = match find_conn(&conns, public_idx, "public/upstream") {
        Ok(conn) => conn,
        Err(e) => return fail_early(notes, e),
    };
    let private_conn = match find_conn(&conns, private_idx, "private/hotspot") {
        Ok(conn) => conn,
        Err(e) => return fail_early(notes, e),
    };
    // Observasi mentah, bukan active_sharing ketat: koneksi lain
    // SharingEnabled=true di luar pasangan target — termasuk
    // ghost tak terpetakan/jenis tak dikenal — tetap harus
    // di-DisableSharing (koreksi wajib audit Neon), bukan jadi
    // error yang memblokir attempt.
    let observations = match sharing_observations(&mgr, &conns) {
        Ok(observations) => observations,
        Err(e) => return fail_early(notes, e),
    };
    let plan = ncpa_attempt_plan(public_idx, private_idx, &observations);
    if plan.already_installed {
        notes.push(format!(
            "jalur ncpa: pasangan public {public_idx} + private {private_idx} sudah aktif persis; EnableSharing tidak diulang"
        ));
        return IcsOutcome {
            installed: Some((public_idx, private_idx)),
            notes,
            result: Ok(()),
        };
    }
    if plan.disable_positions.is_empty() {
        notes.push(
            "jalur ncpa: tidak ada koneksi lain SharingEnabled=true di luar pasangan target; langsung EnableSharing public lalu private"
                .to_string(),
        );
    } else {
        let targets: Vec<String> = plan
            .disable_positions
            .iter()
            .map(|&position| {
                let obs = &observations[position];
                format!("\"{}\" indeks {:?}", obs.name, obs.index)
            })
            .collect();
        notes.push(format!(
            "jalur ncpa: koneksi lain SharingEnabled=true di luar pasangan target [{}]; hanya itu yang di-DisableSharing",
            targets.join(", ")
        ));
        for &position in &plan.disable_positions {
            pump_messages();
            if let Err(e) = disable_conn(&mgr, &conns[position]) {
                return fail_early(notes, e);
            }
        }
    }
    if let Err(e) = enable_one_once(
        &mgr,
        public_idx,
        "public/upstream",
        ICSSHARINGTYPE_PUBLIC,
        "EnableSharing(public)",
    ) {
        return IcsOutcome {
            installed: None,
            notes,
            result: Err(e),
        };
    }
    if let Err(e) = enable_one_once(
        &mgr,
        private_idx,
        "private/hotspot",
        ICSSHARINGTYPE_PRIVATE,
        "EnableSharing(private)",
    ) {
        // Rollback parsial: public sukses, private gagal —
        // DisableSharing paksa sisi yang sukses supaya fallback
        // 30.1 mulai dari keadaan bersih.
        let cleanup = disable_conn_force(&mgr, public_conn);
        return match cleanup {
            Ok(()) => IcsOutcome {
                installed: None,
                notes,
                result: Err(e),
            },
            Err(ce) => IcsOutcome {
                installed: Some((public_idx, private_idx)),
                notes,
                result: Err(with_secondary(
                    e,
                    "cleanup DisableSharing(public)",
                    &ce,
                )),
            },
        };
    }
    // Verifikasi SharingEnabled kedua sisi; gagal = rollback
    // parsial kedua sisi + error tahap verifikasi (memicu
    // fallback 30.1), bukan sukses palsu.
    if let Err(e) = verify_sharing_enabled(&mgr, public_idx, private_idx) {
        let cleanup = rollback_pair(&mgr, public_conn, private_conn);
        return match cleanup {
            Ok(()) => IcsOutcome {
                installed: None,
                notes,
                result: Err(e),
            },
            Err(ce) => IcsOutcome {
                installed: Some((public_idx, private_idx)),
                notes,
                result: Err(with_secondary(
                    e,
                    "rollback DisableSharing pasangan",
                    &ce,
                )),
            },
        };
    }
    notes.push(
        "jalur ncpa: verifikasi SharingEnabled public+private cocok".to_string(),
    );
    IcsOutcome {
        installed: Some((public_idx, private_idx)),
        notes,
        result: Ok(()),
    }
}

/// Satu percobaan pasang ICS di thread STA+pump, urutan persis
/// 30.1 (koreksi bedah Neon EnableICS 0x6328CC): reset
/// Public/PrivateIndex -1/-1 SEBELUM DisableSharing semua,
/// bersihkan IP sisa Router Mode di adapter private, tulis
/// Public/PrivateIndex (KEY_WOW64_64KEY) + verifikasi baca
/// ulang, lalu EnableSharing(0 public) kemudian
/// EnableSharing(1 private) — urutan murni `ics_enable_order`,
/// konfigurasi di-re-query segar tiap panggilan. Indeks lama
/// untuk rollback/restore dibaca pemanggil lewat
/// `current_indices` sebelum attempt.
/// `installed_in` dipertahankan bila attempt gagal sebelum
/// EnableSharing (keadaan lama tidak berubah oleh kita). `budget`
/// adalah deadline attempt sejak fungsi ini mulai di thread STA:
/// retry EnableSharing berhenti sebelum budget habis supaya error
/// terakhir sampai ke pemanggil/recovery, bukan timeout thread
/// luar. Percobaan pertama tiap adapter selalu jalan walau fase
/// sebelumnya (DisableSharing semua dll.) sudah menghabiskan
/// budget — tanpa itu tidak ada EnableSharing yang dicoba sama
/// sekali; timeout luar + rekonsiliasi menampung sisanya.
fn attempt_enable_sharing_on_sta(
    installed_in: Option<(u32, u32)>,
    public_idx: u32,
    private_idx: u32,
    budget: Duration,
) -> IcsOutcome {
    let started = Instant::now();
    let mut notes = Vec::new();
    let fail_early = |notes: Vec<String>, e: WinError| IcsOutcome {
        installed: installed_in,
        notes,
        result: Err(e),
    };
    let mgr = match sharing_manager() {
        Ok(mgr) => mgr,
        Err(e) => return fail_early(notes, e),
    };
    let conns = match list_connections(&mgr) {
        Ok(conns) => conns,
        Err(e) => return fail_early(notes, e),
    };
    // Public dipasang duluan (30.1); koneksinya disimpan untuk
    // cleanup bila EnableSharing(private) sesudahnya gagal
    // setengah jalan.
    let public_conn = match find_conn(&conns, public_idx, "public/upstream") {
        Ok(conn) => conn,
        Err(e) => return fail_early(notes, e),
    };
    // Validasi private ada sebelum reset/DisableSharing (kedua
    // adapter divalidasi dulu, 30.1); binding disimpan untuk
    // rollback verifikasi, enable_one enumerasi segar per
    // percobaan.
    let private_conn = match find_conn(&conns, private_idx, "private/hotspot") {
        Ok(conn) => conn,
        Err(e) => return fail_early(notes, e),
    };

    // Reset Public/PrivateIndex -1/-1 SEBELUM DisableSharing
    // semua (30.1 persis; koreksi bedah Neon). Kegagalan reset
    // membatalkan attempt sebelum sharing lama disentuh.
    if let Err(e) = reg_write_dword("PublicIndex", ICS_INDEX_RESET)
        .and_then(|()| reg_write_dword("PrivateIndex", ICS_INDEX_RESET))
    {
        return fail_early(notes, e);
    }

    // ICS singleton: DisableSharing semua koneksi (enumerasi +
    // DisableSharing; KB828807: wajib sebelum EnableSharing).
    // Kegagalan di sini membatalkan attempt.
    if let Err(e) = disable_all_connections(&mgr, &conns) {
        return fail_early(notes, e);
    }

    // IP statis asing sisa Router Mode di adapter hotspot
    // dibersihkan sebelum EnableSharing. Kegagalan cleanup tidak
    // diam-diam dan tidak membatalkan: dicatat di log, attempt
    // lanjut, dan errornya ditempelkan bila EnableSharing gagal.
    let mut cleanup_err: Option<WinError> = None;
    match cleanup_stale_router_mode_ip(private_idx) {
        Ok(Some(note)) => notes.push(note),
        Ok(None) => {}
        Err(e) => {
            notes.push(format!(
                "PERINGATAN cleanup IP sisa Router Mode di adapter private indeks {private_idx} gagal ({} kode {}: {}); EnableSharing tetap dicoba",
                e.stage, e.code, e.message
            ));
            cleanup_err = Some(e);
        }
    }
    let attach_cleanup = |e: WinError| match &cleanup_err {
        Some(ce) => with_secondary(e, "cleanup IP sisa Router Mode", ce),
        None => e,
    };

    // Tulis Public/PrivateIndex (30.1, KEY_WOW64_64KEY) lalu
    // verifikasi baca ulang persis sama sebelum EnableSharing:
    // tulis yang tidak mendarat di view yang dibaca ICS gagal
    // jelas di sini, bukan EnableSharing dengan indeks basi/-1.
    let write_indices = reg_write_dword("PublicIndex", public_idx)
        .and_then(|()| reg_write_dword("PrivateIndex", private_idx))
        .and_then(|()| {
            let read_public = reg_read_dword("PublicIndex")?;
            let read_private = reg_read_dword("PrivateIndex")?;
            if written_ics_indices_match(
                public_idx,
                private_idx,
                read_public,
                read_private,
            ) {
                Ok(())
            } else {
                Err(WinError::new(
                    "verifikasi PublicIndex/PrivateIndex",
                    0,
                    format!(
                        "baca ulang sesudah tulis tidak cocok: PublicIndex={read_public:?} (ditulis {public_idx}), PrivateIndex={read_private:?} (ditulis {private_idx})"
                    ),
                ))
            }
        });
    if let Err(e) = write_indices {
        return fail_early(notes, attach_cleanup(e));
    }

    // EnableSharing per adapter di-retry ala 30.1
    // (EnableSharingOne 0x632698): sampai 5 percobaan, enumerasi
    // EnumEveryConnection SEGAR tiap percobaan/exception, Sleep
    // 2 detik antar gagal sambil memompa pesan STA, tanpa jeda
    // wajib public-private bila sukses pertama. Retry tunduk
    // deadline attempt: reserve
    // 20 detik (jeda + margin satu percobaan) sebelum budget
    // habis, retry berhenti dan error terakhir dikembalikan.
    let enable_one = |idx: u32,
                      role: &'static str,
                      kind,
                      stage: &'static str|
     -> Result<(), WinError> {
        let mut last_err: Option<WinError> = None;
        for attempt in 0..5 {
            if attempt > 0 {
                let elapsed = started.elapsed();
                match enable_retry_decision(
                    attempt,
                    5,
                    elapsed.as_millis() as u64,
                    budget.as_millis() as u64,
                    20_000,
                ) {
                    EnableRetryDecision::Retry => {
                        pump_sleep(Duration::from_secs(2))
                    }
                    EnableRetryDecision::StopBudgetExhausted => {
                        let mut e = last_err.expect(
                            "retry hanya sesudah percobaan gagal",
                        );
                        e.message = format!(
                            "{}; retry {stage} dihentikan sesudah {attempt} percobaan sebelum budget attempt {} detik habis (elapsed {} detik) supaya error ini sampai ke recovery, bukan timeout thread",
                            e.message,
                            budget.as_secs(),
                            elapsed.as_secs()
                        );
                        return Err(e);
                    }
                    EnableRetryDecision::StopAttemptsExhausted => break,
                }
            }
            pump_messages();
            let attempt_result = (|| -> Result<(), WinError> {
                let conns = list_connections(&mgr)?;
                let conn = find_conn(&conns, idx, role)?;
                let cfg = sharing_config(&mgr, conn)?;
                let result =
                    unsafe { cfg.EnableSharing(kind) }.map_err(|e| hresult_err(stage, &e));
                pump_messages();
                result
            })();
            match attempt_result {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.expect("percobaan pertama selalu menghasilkan error terakhir"))
    };

    for (position, (idx, kind)) in
        ics_enable_order(public_idx, private_idx).into_iter().enumerate()
    {
        let (role, com_kind, stage) = match kind {
            SharingKind::Private => (
                "private/hotspot",
                ICSSHARINGTYPE_PRIVATE,
                "EnableSharing(private)",
            ),
            SharingKind::Public => (
                "public/upstream",
                ICSSHARINGTYPE_PUBLIC,
                "EnableSharing(public)",
            ),
        };
        if let Err(e) = enable_one(idx, role, com_kind, stage) {
            if position == 0 {
                // Public gagal: belum ada yang terpasang.
                return IcsOutcome {
                    installed: None,
                    notes,
                    result: Err(attach_cleanup(e)),
                };
            }
            // Public sudah terpasang setengah jalan, private
            // gagal: coba matikan public lagi supaya kegagalan
            // bersih; core lalu me-rollback indeks lama. Bila
            // cleanup ini pun gagal, catat pasangan sebagai
            // terpasang supaya stop berikutnya mencoba
            // mematikannya.
            let e = attach_cleanup(e);
            let cleanup = disable_conn_force(&mgr, public_conn);
            return match cleanup {
                Ok(()) => IcsOutcome {
                    installed: None,
                    notes,
                    result: Err(e),
                },
                Err(ce) => IcsOutcome {
                    installed: Some((public_idx, private_idx)),
                    notes,
                    result: Err(with_secondary(
                        e,
                        "cleanup DisableSharing(public)",
                        &ce,
                    )),
                },
            };
        }
    }
    // Verifikasi SharingEnabled kedua sisi juga di fallback
    // 30.1; gagal = rollback parsial kedua sisi + error tahap
    // verifikasi (memicu recovery v2), bukan sukses palsu.
    if let Err(e) = verify_sharing_enabled(&mgr, public_idx, private_idx) {
        let e = attach_cleanup(e);
        let cleanup = rollback_pair(&mgr, public_conn, private_conn);
        return match cleanup {
            Ok(()) => IcsOutcome {
                installed: None,
                notes,
                result: Err(e),
            },
            Err(ce) => IcsOutcome {
                installed: Some((public_idx, private_idx)),
                notes,
                result: Err(with_secondary(
                    e,
                    "rollback DisableSharing pasangan",
                    &ce,
                )),
            },
        };
    }
    notes.push(
        "jalur 30.1: verifikasi SharingEnabled public+private cocok".to_string(),
    );
    IcsOutcome {
        installed: Some((public_idx, private_idx)),
        notes,
        result: Ok(()),
    }
}

impl WinIcs {
    /// Recovery v2 sesudah attempt 30.1 gagal 0x80040201: reset
    /// flag WMI + PreferredPublicInterface basi + teardown bersih
    /// + restart SharedAccess (semua langkah dicoba, error
    /// dikumpulkan), lalu ulangi attempt 30.1 sekali di thread
    /// STA segar. Jalur sukses tidak pernah menyentuh recovery.
    fn recovery_and_retry(
        &mut self,
        e: WinError,
        ncpa_err: WinError,
        public_idx: u32,
        private_idx: u32,
    ) -> Result<(), WinError> {
        self.log_notes(&[format!(
            "attempt 30.1 gagal 0x80040201 ({}: {}); menjalankan recovery v2 lalu mengulangi attempt 30.1 sekali",
            e.stage, e.message
        )]);
        let recovery = recovery_v2();
        self.log_notes(&recovery.notes);
        for (context, recovery_err) in &recovery.errors {
            self.log_notes(&[format!(
                "PERINGATAN {context} gagal ({} kode {}: {}); recovery dilanjutkan",
                recovery_err.stage, recovery_err.code, recovery_err.message
            )]);
        }
        // Error ncpa + recovery ditempelkan ke error 30.1 asli
        // pola existing, dipakai di kedua cabang kegagalan attempt
        // ulangan (outcome gagal maupun gagal level thread).
        let mut original = with_secondary(
            e,
            "attempt ncpa sebelum fallback 30.1",
            &ncpa_err,
        );
        for (context, recovery_err) in &recovery.errors {
            original = with_secondary(original, context, recovery_err);
        }
        self.log_notes(&[
            "jalur attempt: 30.1 persis (ulangan sesudah recovery v2)".to_string(),
        ]);
        let retry = self.run_attempt(
            "enable_sharing(recovery)",
            AttemptKind::ThirtyOne,
            public_idx,
            private_idx,
        );
        match retry {
            Ok(outcome) => match self.apply_outcome(outcome) {
                Ok(()) => Ok(()),
                Err(retry_err) => Err(with_secondary(
                    retry_err,
                    "attempt 30.1 sebelum recovery",
                    &original,
                )),
            },
            Err(retry_err) => Err(with_secondary(
                original,
                "attempt ulangan sesudah recovery",
                &retry_err,
            )),
        }
    }
}

impl IcsSharing for WinIcs {
    fn current_indices(&mut self) -> Result<Option<(u32, u32)>, WinError> {
        self.reap_pending_attempt();
        let registry = match (reg_read_dword("PublicIndex")?, reg_read_dword("PrivateIndex")?) {
            (Some(public), Some(private)) => Some((public, private)),
            _ => None,
        };
        run_on_sta_pump_thread("current_indices", Duration::from_secs(60), move || {
            let mgr = sharing_manager()?;
            let conns = list_connections(&mgr)?;
            let active = active_sharing(&mgr, &conns)?;
            // Keputusan murni teruji di Linux
            // (win::decide_current_indices): registry basi tanpa
            // sharing aktif -> None.
            Ok(decide_current_indices(registry, &active))
        })
    }

    fn enable_sharing(
        &mut self,
        public_idx: u32,
        private_idx: u32,
    ) -> Result<(), WinError> {
        if public_idx == private_idx {
            return Err(WinError::new(
                "enable_sharing",
                87,
                "adapter public dan private harus berbeda",
            ));
        }
        self.ensure_no_pending_attempt("enable_sharing")?;
        // Attempt primer ala ncpa.cpl (tes lapangan: urutan 30.1
        // tetap 0x80040201, ncpa minimal berhasil).
        self.log_notes(&[
            "jalur attempt: ncpa (primer, tanpa DisableAll/registry/cleanup IP)"
                .to_string(),
        ]);
        let ncpa = self.run_attempt(
            "enable_sharing(ncpa)",
            AttemptKind::Ncpa,
            public_idx,
            private_idx,
        )?;
        let ncpa_err = match self.apply_outcome(ncpa) {
            Ok(()) => return Ok(()),
            Err(e) if attempt_failure_should_fallback_or_recover(e.code, e.stage) => e,
            Err(e) => return Err(e),
        };
        // Fallback attempt persis 30.1.
        self.log_notes(&[format!(
            "attempt ncpa gagal 0x80040201 ({}: {}); fallback jalur attempt: 30.1 persis (reset -1/-1, DisableAll, cleanup IP, tulis+verifikasi indeks, public lalu private)",
            ncpa_err.stage, ncpa_err.message
        )]);
        let first = self.run_attempt(
            "enable_sharing(30.1)",
            AttemptKind::ThirtyOne,
            public_idx,
            private_idx,
        )?;
        match self.apply_outcome(first) {
            Ok(()) => Ok(()),
            Err(e) if attempt_failure_should_fallback_or_recover(e.code, e.stage) => {
                self.recovery_and_retry(e, ncpa_err, public_idx, private_idx)
            }
            Err(e) => Err(with_secondary(
                e,
                "attempt ncpa sebelum fallback 30.1",
                &ncpa_err,
            )),
        }
    }

    fn disable_sharing(&mut self) -> Result<(), WinError> {
        // Attempt timeout yang masih jalan bisa memasang sharing
        // sesudah kita memutuskan tidak ada yang dimatikan;
        // rekonsiliasi dulu, tolak busy bila masih jalan.
        self.ensure_no_pending_attempt("disable_sharing")?;
        // Sempit sesuai kontrak: hanya pasangan yang dipasang instance
        // ini. Tanpa pasangan tercatat, tidak ada yang dimatikan —
        // sharing lain di sistem bukan urusan kita.
        let Some(installed) = self.installed else {
            return Ok(());
        };
        let outcome = run_on_sta_pump_thread(
            "disable_sharing",
            Duration::from_secs(60),
            move || {
                let result = (|| -> Result<(), WinError> {
                    let mgr = sharing_manager()?;
                    let conns = list_connections(&mgr)?;
                    let active = active_sharing(&mgr, &conns)?;
                    let targets = disable_targets(&active, Some(installed));
                    let mut first_err: Option<WinError> = None;
                    for index in targets {
                        if let Some(conn) =
                            conns.iter().find(|c| c.index == Some(index))
                        {
                            let result = disable_conn(&mgr, conn);
                            if let Err(e) = result {
                                first_err = Some(match first_err {
                                    None => e,
                                    Some(first) => with_secondary(
                                        first,
                                        "DisableSharing lain",
                                        &e,
                                    ),
                                });
                            }
                        }
                    }
                    match first_err {
                        None => Ok(()),
                        Some(e) => Err(e),
                    }
                })();
                Ok(IcsOutcome {
                    // Gagal: tetap catat terpasang supaya stop
                    // berikutnya mencoba lagi.
                    installed: if result.is_ok() { None } else { Some(installed) },
                    notes: Vec::new(),
                    result,
                })
            },
        )?;
        self.apply_outcome(outcome)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Baca DWORD registry SharedAccess. Nilai/kunci tidak ada -> `None`
/// (bukan error); error lain diteruskan dengan tahap + kode.
fn reg_read_dword(name: &str) -> Result<Option<u32>, WinError> {
    unsafe {
        let key_path = wide(SHARED_ACCESS_KEY);
        let mut hkey = HKEY::default();
        let rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_path.as_ptr()),
            Some(0),
            shared_access_access(KEY_READ),
            &mut hkey,
        );
        if rc.is_err() {
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            return Err(win32_err("RegOpenKeyExW(SharedAccess)", rc.0));
        }
        let name_w = wide(name);
        let mut ty = REG_VALUE_TYPE::default();
        let mut data = [0u8; 4];
        let mut len = 4u32;
        let rc = RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut ty),
            Some(data.as_mut_ptr()),
            Some(&mut len),
        );
        let _ = RegCloseKey(hkey);
        if rc.is_err() {
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            return Err(win32_err("RegQueryValueExW(SharedAccess)", rc.0));
        }
        if ty != REG_DWORD || len != 4 {
            return Ok(None);
        }
        Ok(Some(u32::from_ne_bytes(data)))
    }
}


/// Mask akses registry SharedAccess dengan KEY_WOW64_64KEY
/// selalu terpasang (30.1; keputusan murni
/// `shared_access_registry_access`). Dipakai semua akses kunci
/// SharedAccess — dan kunci icssvc di helper generik yang sama,
/// di sana flag-nya tidak berbahaya pada proses 64-bit.
fn shared_access_access(base: REG_SAM_FLAGS) -> REG_SAM_FLAGS {
    REG_SAM_FLAGS(shared_access_registry_access(base.0))
}

/// Tulis DWORD registry SharedAccess dengan KEY_WOW64_64KEY,
/// mask persis 30.1: 0x20106 = READ_CONTROL | KEY_WOW64_64KEY |
/// KEY_CREATE_SUB_KEY | KEY_SET_VALUE.
fn reg_write_dword(name: &str, value: u32) -> Result<(), WinError> {
    unsafe {
        let key_path = wide(SHARED_ACCESS_KEY);
        let mut hkey = HKEY::default();
        // RegCreateKeyExW, bukan Open: kunci SharedAccess bisa
        // belum ada bila ICS belum pernah dikonfigurasi.
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_path.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            REG_SAM_FLAGS(shared_access_registry_access(0x2_0006)),
            None,
            &mut hkey,
            None,
        )
        .ok()
        .map_err(|e| hresult_err("RegCreateKeyExW(SharedAccess)", &e))?;
        let name_w = wide(name);
        let data = value.to_ne_bytes();
        let rc = RegSetValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            Some(0),
            REG_DWORD,
            Some(&data),
        );
        let _ = RegCloseKey(hkey);
        rc.ok()
            .map_err(|e| hresult_err("RegSetValueExW(SharedAccess)", &e))
    }
}
