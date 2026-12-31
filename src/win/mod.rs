//! Implementasi Windows asli di balik trait `core::hotspot`.
//!
//! Submodul `wlan`/`ics`/`adapters`/`admin` hanya ter-compile untuk
//! Windows. Keputusan murni yang bisa diuji di Linux (indeks ICS basi,
//! target disable, heuristik adapter virtual, quoting argumen) tinggal
//! di file ini supaya tesnya jalan di host, bukan hanya di Windows.

#[cfg(windows)]
pub mod adapters;
pub mod autostart;
pub mod tray;
#[cfg(windows)]
pub mod admin;
#[cfg(windows)]
pub mod ics;
#[cfg(windows)]
pub mod wlan;
#[cfg(windows)]
pub mod router;
#[cfg(windows)]
pub mod power;
#[cfg(windows)]
pub mod control;
#[cfg(windows)]
pub mod dpapi;
#[cfg(windows)]
pub mod scm;

// Re-export adalah permukaan API untuk GUI Task 5; sebagian belum
// dipakai CLI sehingga warning unused dimatikan di sini saja.
#[cfg(windows)]
#[allow(unused_imports)]
pub use adapters::{adapter_dns_servers, adapter_gateway, adapter_ipv4_address, adapter_ipv4_subnet, arp_clients, arp_foreign_clients, hosted_adapter_index, list_adapters};
#[cfg(windows)]
#[allow(unused_imports)]
pub use admin::{is_admin, restart_as_admin, restart_as_admin_with_extra_arg};
#[cfg(windows)]
#[allow(unused_imports)]
pub use ics::WinIcs;
#[cfg(windows)]
#[allow(unused_imports)]
pub use wlan::{HostedStatus, WinWlan};
#[cfg(windows)]
#[allow(unused_imports)]
pub use autostart::{autostart_installed, install_autostart, remove_autostart};
#[cfg(windows)]
#[allow(unused_imports)]
pub use tray::{spawn_tray, TrayEvent, TrayHandle};
#[cfg(windows)]
#[allow(unused_imports)]
pub use router::RouterRuntime;
#[cfg(windows)]
pub use dpapi::{decrypt_voucher_code, encrypt_voucher_code};
#[cfg(windows)]
pub use power::{disable_wlan_power_saving, AntiSleepGuard};

#[cfg(windows)]
use crate::core::hotspot::WinError;

/// Jalankan proses eksternal (netsh/powercfg/schtasks/shutdown/
/// ping) TANPA jendela console berkedip di layar keluarga.
/// Semua spawn proses anak wajib lewat sini (atau
/// `creation_flags(CREATE_NO_WINDOW)` sendiri bila butuh spawn
/// async seperti PowerShell di wlan.rs): GUI subsystem tidak
/// punya console, jadi proses console anak tanpa flag ini
/// membuka terminal baru tiap kali — saat Start itu netsh IP
/// statis + forwarding 2 adapter + powercfg 3 kali.
pub fn run_quiet<I, S>(program: &str, args: I) -> std::io::Result<std::process::Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
}

/// Satu adapter jaringan sebagaimana dilihat GUI/CLI.
/// Serialize: ikut snapshot pipe service -> GUI klien (fitur 6).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AdapterInfo {
    /// Nama koneksi (FriendlyName), mis. "Wi-Fi" atau
    /// "Local Area Connection* 2".
    pub name: String,
    /// Deskripsi perangkat, mis. "Intel(R) Centrino(R) Wireless-N 1000"
    /// atau "Microsoft Hosted Network Virtual Adapter".
    pub description: String,
    /// ifIndex IPv4; inilah indeks yang dipakai ICS.
    pub index: u32,
    /// OperStatus == IfOperStatusUp.
    pub is_up: bool,
    /// Adapter virtual hosted network (lihat heuristik di bawah).
    pub is_hosted_virtual: bool,
}

/// Jenis sharing ICS pada satu koneksi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharingKind {
    Public,
    Private,
}

/// Sharing yang benar-benar aktif menurut COM
/// (`SharingEnabled == TRUE`), per indeks adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveSharing {
    pub index: u32,
    pub kind: SharingKind,
}

/// Putuskan indeks ICS saat ini dari dua sumber: indeks registry
/// SharedAccess dan sharing yang benar-benar aktif menurut COM.
///
/// Kontrak Task 3: `Some` HANYA bila sharing benar-benar aktif dengan
/// indeks itu. Indeks registry yang tertinggal sesudah sharing
/// dimatikan adalah basi dan wajib `None`, supaya rollback/restore
/// tidak menyalakan sharing yang tadinya mati. Karena itu COM adalah
/// sumber kebenaran; registry hanya dipakai memilih pasangan bila ada
/// lebih dari satu kandidat aktif:
///
/// - Pasangan registry cocok dengan sharing aktif (public di indeks
///   public, private di indeks private) -> pasangan registry.
/// - Selain itu, tepat satu public dan satu private aktif -> pasangan
///   aktif itu (registry basi/hilang tidak menghalangi restore yang
///   benar).
/// - Selain itu (tidak ada sharing aktif, atau ambigu) -> `None`.
pub fn decide_current_indices(
    registry: Option<(u32, u32)>,
    active: &[ActiveSharing],
) -> Option<(u32, u32)> {
    let publics: Vec<u32> = active
        .iter()
        .filter(|a| a.kind == SharingKind::Public)
        .map(|a| a.index)
        .collect();
    let privates: Vec<u32> = active
        .iter()
        .filter(|a| a.kind == SharingKind::Private)
        .map(|a| a.index)
        .collect();
    if let Some((public, private)) = registry {
        if public != private
            && publics.contains(&public)
            && privates.contains(&private)
        {
            return Some((public, private));
        }
    }
    if publics.len() == 1 && privates.len() == 1 && publics[0] != privates[0] {
        return Some((publics[0], privates[0]));
    }
    None
}


/// Observasi sharing satu koneksi terenumerasi dari COM, bahan
/// keputusan murni `active_from_observations`. `kind` None berarti
/// SharingConnectionType memberi nilai tak dikenal (atau sharing mati
/// sehingga jenisnya tidak dibaca).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharingObservation<'a> {
    pub name: &'a str,
    pub index: Option<u32>,
    pub enabled: bool,
    pub kind: Option<SharingKind>,
}

/// Ubah observasi COM menjadi daftar sharing aktif, tanpa memalsukan
/// keadaan: koneksi sharing-aktif yang tidak terpetakan ke ifIndex,
/// atau jenisnya tak dikenal, adalah error jelas — bukan dilewati
/// diam-diam (melewatinya membuat current_indices/disable mengira
/// sharing tidak ada). Koneksi sharing-mati dilewati apa pun indeksnya.
pub fn active_from_observations(
    observations: &[SharingObservation<'_>],
) -> Result<Vec<ActiveSharing>, crate::core::hotspot::WinError> {
    let mut out = Vec::new();
    for obs in observations {
        if !obs.enabled {
            continue;
        }
        let index = obs.index.ok_or_else(|| {
            crate::core::hotspot::WinError::new(
                "SharingEnabled",
                0,
                format!(
                    "koneksi \"{}\" sharing aktif tapi tidak terpetakan ke indeks adapter",
                    obs.name
                ),
            )
        })?;
        let kind = obs.kind.ok_or_else(|| {
            crate::core::hotspot::WinError::new(
                "SharingConnectionType",
                0,
                format!(
                    "koneksi \"{}\" sharing aktif dengan jenis tidak dikenal",
                    obs.name
                ),
            )
        })?;
        out.push(ActiveSharing { index, kind });
    }
    Ok(out)
}

/// Indeks yang boleh dimatikan `disable_sharing`: hanya pasangan yang
/// dipasang orkestrasi ini (`installed`) dan masih aktif dengan jenis
/// yang sama. Sharing lain di sistem tidak disentuh. `installed`
/// `None` (belum pernah enable lewat instance ini / sudah dimatikan)
/// berarti tidak ada yang dimatikan.
pub fn disable_targets(
    active: &[ActiveSharing],
    installed: Option<(u32, u32)>,
) -> Vec<u32> {
    let Some((public, private)) = installed else {
        return Vec::new();
    };
    let mut targets = Vec::new();
    for (index, kind) in [(public, SharingKind::Public), (private, SharingKind::Private)] {
        if active.iter().any(|a| a.index == index && a.kind == kind)
            && !targets.contains(&index)
        {
            targets.push(index);
        }
    }
    targets
}

/// Heuristik adapter virtual hosted network dari nama + deskripsi.
///
/// Di Windows 10 deskripsinya "Microsoft Hosted Network Virtual
/// Adapter", sedangkan nama koneksinya generik ("Local Area
/// Connection* N"), jadi deskripsi adalah sinyal utama. Sengaja
/// sempit: hanya frasa "hosted network" (atau "hosted" saja) yang
/// cocok. "Microsoft Wi-Fi Direct Virtual Adapter" (Mobile Hotspot)
/// TIDAK boleh cocok — itu teknologi lain yang tidak dipakai aplikasi
/// ini, dan memilihnya sebagai adapter hotspot akan salah alamat ICS.
pub fn is_hosted_virtual_adapter(name: &str, description: &str) -> bool {
    let name = name.to_lowercase();
    let description = description.to_lowercase();
    description.contains("hosted network")
        || name.contains("hosted network")
        || description.contains("hosted")
        || name.contains("hosted")
}

/// Jenis objek COM di dalam VARIANT hasil enumerasi ICS
/// (`EnumEveryConnection` lewat IEnumVARIANT). Di lapangan laptop uji
/// itemnya VT_UNKNOWN, bukan VT_DISPATCH: mengambil IDispatch dari
/// VARIANT itu gagal TYPE_E_TYPEMISMATCH (0x80028CA0) dan Start
/// mati di tahap ICS. Keduanya sah dan sama-sama bisa di-QueryInterface
/// ke INetConnection; vt lain adalah error jelas, bukan skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariantObjectKind {
    /// VT_UNKNOWN (13): ambil IUnknown, cast ke INetConnection.
    Unknown,
    /// VT_DISPATCH (9): ambil IDispatch, cast ke INetConnection.
    Dispatch,
    /// vt lain: bukan objek koneksi.
    Unsupported,
}

pub fn variant_object_kind(vt: u16) -> VariantObjectKind {
    match vt {
        13 => VariantObjectKind::Unknown,  // VT_UNKNOWN
        9 => VariantObjectKind::Dispatch,  // VT_DISPATCH
        _ => VariantObjectKind::Unsupported,
    }
}

/// EnableSharing gagal 0x80040201 (EVENT_E_ALL_SUBSCRIBERS_FAILED):
/// menurut KB828807 Microsoft, penyebabnya state ICS basi untuk
/// koneksi yang sudah tidak ada (flag IsIcsPublic/IsIcsPrivate di
/// WMI root\Microsoft\HomeNet masih true), dan workaround-nya
/// reset flag itu lewat WMI, DisableSharing, lalu ulangi
/// EnableSharing. Hanya kode ini yang memicu recovery itu; error
/// lain diteruskan apa adanya.
pub fn should_reset_ics_flags(code: u32) -> bool {
    code == 0x8004_0201
}

/// Satu alamat IPv4 unicast pada satu adapter, bahan keputusan murni
/// pembersihan IP sisa Router Mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterIpv4 {
    pub index: u32,
    pub addr: std::net::Ipv4Addr,
    pub prefix_len: u8,
}

/// IP statis sisa Router Mode MyPublicWiFi (gateway 192.168.5.1/24)
/// yang tertinggal di adapter hotspot dan bisa menghalangi ICS
/// memasang subnetnya sendiri (192.168.137.1/24).
pub const STALE_ROUTER_MODE_IP: std::net::Ipv4Addr =
    std::net::Ipv4Addr::new(192, 168, 5, 1);

/// Pilih alamat yang boleh dibersihkan sebelum EnableSharing:
/// HANYA 192.168.5.1/24 persis, HANYA pada adapter private/hotspot
/// terpilih. IP yang sama di adapter lain, prefix lain, atau alamat
/// lain di subnet yang sama tidak disentuh — itu bisa konfigurasi
/// sah milik pengguna. Duplikat persis dilipat jadi satu.
pub fn stale_router_mode_addresses(
    private_idx: u32,
    addresses: &[AdapterIpv4],
) -> Vec<AdapterIpv4> {
    let mut out: Vec<AdapterIpv4> = Vec::new();
    for addr in addresses {
        if addr.index == private_idx
            && addr.addr == STALE_ROUTER_MODE_IP
            && addr.prefix_len == 24
            && !out.contains(addr)
        {
            out.push(*addr);
        }
    }
    out
}

/// Decode GUID biner 16 byte sebagaimana disimpan registry
/// `PreferredPublicInterface` (struct GUID Windows: tiga field
/// pertama little-endian, 8 byte terakhir apa adanya) menjadi
/// bentuk ternormalisasi `normalize_guid` (tanpa kurung, huruf
/// kecil) supaya bisa dibandingkan dengan GUID adapter.
pub fn decode_guid_binary(data: &[u8]) -> Option<String> {
    if data.len() != 16 {
        return None;
    }
    let d1 = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let d2 = u16::from_le_bytes(data[4..6].try_into().ok()?);
    let d3 = u16::from_le_bytes(data[6..8].try_into().ok()?);
    let d = &data[8..16];
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    ))
}

/// GUID dari nilai registry `PreferredPublicInterface` mentah.
/// Bentuk yang dikenal: REG_BINARY (3) 16 byte GUID, dan
/// REG_SZ (1)/REG_EXPAND_SZ (2) berisi teks GUID. Bentuk lain
/// `None`: nilai yang tidak kita pahami tidak boleh dihapus
/// berdasarkan tebakan.
pub fn preferred_guid_from_registry_value(
    value_type: u32,
    data: &[u8],
) -> Option<String> {
    match value_type {
        3 => decode_guid_binary(data),
        1 | 2 => {
            let units: Vec<u16> = data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            let text = String::from_utf16(&units).ok()?;
            let guid = normalize_guid(text.trim());
            // Bentuk GUID teks: 36 karakter hex + strip di posisi baku.
            let well_formed = guid.len() == 36
                && guid.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                });
            well_formed.then_some(guid)
        }
        _ => None,
    }
}

/// Apakah `PreferredPublicInterface` menunjuk adapter yang sudah
/// tidak ada: GUID-nya tidak ada di daftar GUID adapter saat ini.
/// Daftar adapter kosong berarti enumerasi gagal/kosong — dalam
/// keadaan tidak tahu itu jangan menghapus apa pun (`false`).
pub fn preferred_public_interface_is_stale(
    value_guid: &str,
    known_adapter_guids: &[String],
) -> bool {
    !known_adapter_guids.is_empty()
        && !known_adapter_guids
            .iter()
            .any(|g| normalize_guid(g) == normalize_guid(value_guid))
}

/// Keputusan menunggu service mencapai state target (recovery
/// restart SharedAccess): sudah sampai, masih menunggu, atau
/// timeout dengan state terakhir untuk dilaporkan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceWaitDecision {
    Reached,
    Wait,
    TimedOut,
}

pub fn service_wait_decision(
    current_state: u32,
    target_state: u32,
    elapsed_ms: u64,
    timeout_ms: u64,
) -> ServiceWaitDecision {
    if current_state == target_state {
        ServiceWaitDecision::Reached
    } else if elapsed_ms >= timeout_ms {
        ServiceWaitDecision::TimedOut
    } else {
        ServiceWaitDecision::Wait
    }
}

/// Keputusan retry EnableSharing di dalam satu attempt terhadap
/// budget waktu attempt. Retry internal kumulatif (5x public +
/// 5x private, enumerasi segar + jeda 2 detik tiap percobaan, di
/// atas DisableSharing semua) tidak boleh menghabiskan timeout
/// thread luar: bila budget hampir habis, retry berhenti dan
/// error EnableSharing terakhir yang dikembalikan — supaya kode
/// aslinya (mis. 0x80040201) sampai ke recovery, bukan tertutup
/// timeout 1460. Percobaan pertama selalu jalan (keputusan ini
/// hanya untuk retry, `attempts_done >= 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnableRetryDecision {
    Retry,
    StopBudgetExhausted,
    StopAttemptsExhausted,
}

pub fn enable_retry_decision(
    attempts_done: u32,
    max_attempts: u32,
    elapsed_ms: u64,
    budget_ms: u64,
    reserve_ms: u64,
) -> EnableRetryDecision {
    if attempts_done >= max_attempts {
        EnableRetryDecision::StopAttemptsExhausted
    } else if elapsed_ms.saturating_add(reserve_ms) >= budget_ms {
        // Sisa budget tidak cukup untuk jeda + satu percobaan lagi
        // dengan margin aman sebelum deadline attempt.
        EnableRetryDecision::StopBudgetExhausted
    } else {
        EnableRetryDecision::Retry
    }
}

/// Urutan EnableSharing attempt persis MyPublicWiFi 30.1
/// (koreksi bedah Neon pefile+capstone, EnableICS 0x6328CC /
/// EnableSharingOne 0x632698): EnableSharing(0=public) dulu, baru
/// EnableSharing(1=private), sesudah reset Public/PrivateIndex
/// -1/-1 sebelum DisableSharing semua dan tulis indeksnya.
/// Hipotesis varian A/B sebelumnya (private dulu tanpa registry,
/// commit 5818311) SALAH dan dibatalkan: 30.1 memang menulis
/// registry, dengan KEY_WOW64_64KEY.
pub fn ics_enable_order(
    public_idx: u32,
    private_idx: u32,
) -> [(u32, SharingKind); 2] {
    [
        (public_idx, SharingKind::Public),
        (private_idx, SharingKind::Private),
    ]
}

/// Nilai reset PublicIndex/PrivateIndex sebelum DisableSharing
/// semua (30.1): -1 sebagai DWORD.
pub const ICS_INDEX_RESET: u32 = u32::MAX; // -1

/// Verifikasi tulis indeks registry: baca ulang PublicIndex dan
/// PrivateIndex harus persis sama dengan yang ditulis; nilai
/// hilang/beda berarti tulis tidak mendarat di tempat yang dibaca
/// ICS (mis. view registry salah) dan attempt harus gagal jelas
/// sebelum EnableSharing, bukan lanjut dengan indeks basi.
pub fn written_ics_indices_match(
    public_idx: u32,
    private_idx: u32,
    read_public: Option<u32>,
    read_private: Option<u32>,
) -> bool {
    read_public == Some(public_idx) && read_private == Some(private_idx)
}

/// Mask akses registry SharedAccess selalu dengan
/// KEY_WOW64_64KEY (0x0100), seperti 30.1 (akses tulisnya
/// 0x20106): indeks dibaca/ditulis di view registry 64-bit,
/// bukan terredirect WOW64.
pub fn shared_access_registry_access(base_access: u32) -> u32 {
    base_access | 0x0100 // KEY_WOW64_64KEY
}

/// Rencana attempt primer ala ncpa.cpl (tes lapangan exe
/// e8320e9a: urutan persis 30.1 + STA pump + cleanup IP +
/// recovery v2 tetap EnableSharing(public) 0x80040201 dua
/// attempt; ncpa berhasil dengan cara minimal — tidak
/// DisableSharing semua, tidak tulis registry, tidak bersihkan
/// IP, pasangan sekaligus). Attempt ncpa: koneksi lain dengan
/// SharingEnabled=true di luar pasangan target tetap
/// di-DisableSharing (koreksi wajib audit Neon), lalu
/// EnableSharing public -> private langsung. Yang dimatikan
/// termasuk koneksi ghost SharingEnabled=true yang tidak
/// terpetakan ke ifIndex atau jenisnya tak dikenal — itu bukan
/// komponen pasangan target. Setengah pasangan yang diinginkan
/// bukan konflik. Pasangan persis sudah aktif = sudah
/// terpasang, EnableSharing tidak diulang.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NcpaAttemptPlan {
    /// Posisi (di daftar koneksi terenumerasi) sharing aktif di
    /// luar pasangan target yang harus di-DisableSharing.
    pub disable_positions: Vec<usize>,
    pub already_installed: bool,
}

pub fn ncpa_attempt_plan(
    public_idx: u32,
    private_idx: u32,
    observations: &[SharingObservation<'_>],
) -> NcpaAttemptPlan {
    let is_desired = |o: &SharingObservation<'_>| {
        o.enabled
            && ((o.index == Some(public_idx)
                && o.kind == Some(SharingKind::Public))
                || (o.index == Some(private_idx)
                    && o.kind == Some(SharingKind::Private)))
    };
    let disable_positions: Vec<usize> = observations
        .iter()
        .enumerate()
        .filter(|(_, o)| o.enabled && !is_desired(o))
        .map(|(position, _)| position)
        .collect();
    let already_installed = disable_positions.is_empty()
        && observations.iter().any(|o| {
            o.enabled
                && o.index == Some(public_idx)
                && o.kind == Some(SharingKind::Public)
        })
        && observations.iter().any(|o| {
            o.enabled
                && o.index == Some(private_idx)
                && o.kind == Some(SharingKind::Private)
        });
    NcpaAttemptPlan {
        disable_positions,
        already_installed,
    }
}

/// Tahap verifikasi SharingEnabled sesudah EnableSharing kedua
/// sisi; kegagalan tahap ini memicu fallback/recovery sama
/// seperti 0x80040201 (EnableSharing mengaku sukses tapi sharing
/// tidak terbukti aktif bukan sukses).
pub const VERIFY_SHARING_STAGE: &str =
    "verifikasi SharingEnabled sesudah EnableSharing";

/// Apakah kegagalan attempt memicu fallback 30.1 (dari ncpa)
/// atau recovery v2 (dari 30.1): 0x80040201, atau verifikasi
/// SharingEnabled sesudah EnableSharing gagal.
pub fn attempt_failure_should_fallback_or_recover(
    code: u32,
    stage: &str,
) -> bool {
    should_reset_ics_flags(code) || stage == VERIFY_SHARING_STAGE
}

/// Ketidakcocokan verifikasi sesudah EnableSharing kedua sisi:
/// public harus SharingEnabled dengan jenis Public, private
/// dengan jenis Private. `None` = cocok. Pesan menyebut sisi
/// yang tidak cocok untuk log/error.
pub fn sharing_verify_mismatch(
    public: (bool, Option<SharingKind>),
    private: (bool, Option<SharingKind>),
) -> Option<String> {
    let mut problems = Vec::new();
    if public != (true, Some(SharingKind::Public)) {
        problems.push(format!(
            "public SharingEnabled={} jenis={:?} (harusnya true/Public)",
            public.0, public.1
        ));
    }
    if private != (true, Some(SharingKind::Private)) {
        problems.push(format!(
            "private SharingEnabled={} jenis={:?} (harusnya true/Private)",
            private.0, private.1
        ));
    }
    if problems.is_empty() {
        None
    } else {
        Some(problems.join("; "))
    }
}

/// Keputusan restart SharedAccess di recovery: hanya sesudah
/// teardown bersih (DisableSharing semua sukses). Restart mentah
/// saat sharing masih aktif tidak dilakukan; teardown gagal =
/// restart dilewati dan error teardown yang dilaporkan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRestartDecision {
    RestartAfterCleanTeardown,
    SkipTeardownFailed,
}

pub fn recovery_restart_decision(
    teardown_clean: bool,
) -> RecoveryRestartDecision {
    if teardown_clean {
        RecoveryRestartDecision::RestartAfterCleanTeardown
    } else {
        RecoveryRestartDecision::SkipTeardownFailed
    }
}

/// Kode Win32 di dalam HRESULT facility WIN32 (0x8007xxxx), mis.
/// error SCM yang dibungkus crate windows. HRESULT lain diteruskan
/// apa adanya supaya kode tahap tidak hilang.
pub fn win32_code_from_hresult(hresult: u32) -> u32 {
    if hresult & 0xFFFF_0000 == 0x8007_0000 {
        hresult & 0xFFFF
    } else {
        hresult
    }
}

/// Normalisasi GUID untuk pencocokan antar-sumber: buang kurung kurawal
/// dan samakan huruf kecil. COM memberi "{...}", GetAdaptersAddresses
/// memberi "{...}" juga, QueryStatus memberi GUID biner yang diformat
/// sendiri; ketiganya harus bertemu di bentuk yang sama.
pub fn normalize_guid(guid: &str) -> String {
    guid.trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_lowercase()
}

/// Quote satu argumen untuk command line Windows (aturan
/// CommandLineToArgvW): tanpa spasi/quote/backslash di akhir tidak
/// perlu quote; selain itu bungkus quote dan escape backslash yang
/// mendahului quote atau akhir argumen.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"')
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                // Backslash sebelum quote harus digandakan, lalu
                // quote-nya sendiri di-escape satu backslash.
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    // Backslash di akhir, tepat sebelum quote penutup: gandakan.
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Gabungkan argumen (tanpa nama program) menjadi satu string parameter
/// untuk ShellExecute.
pub fn build_command_line(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}


/// Versi UTF-16 `quote_arg` untuk argumen non-Unicode (args_os di
/// Windows): aturan sama, bekerja per code unit supaya tidak panic
/// atau merusak argumen yang bukan Unicode valid.
pub fn quote_arg_wide(arg: &[u16]) -> Vec<u16> {
    const SPACE: u16 = b' ' as u16;
    const TAB: u16 = b'\t' as u16;
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    if !arg.is_empty() && !arg.iter().any(|&c| c == SPACE || c == TAB || c == QUOTE) {
        return arg.to_vec();
    }
    let mut out = Vec::with_capacity(arg.len() + 2);
    out.push(QUOTE);
    let mut backslashes = 0usize;
    for &c in arg {
        match c {
            BACKSLASH => backslashes += 1,
            QUOTE => {
                out.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2 + 1));
                out.push(QUOTE);
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n(BACKSLASH, backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    out.push(QUOTE);
    out
}

/// Gabungkan argumen UTF-16 menjadi parameter ShellExecute.
pub fn build_command_line_wide(args: &[Vec<u16>]) -> Vec<u16> {
    let mut out = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(b' ' as u16);
        }
        out.extend(quote_arg_wide(arg));
    }
    out
}

/// Timestamp waktu lokal Windows untuk baris log
/// (`2026-12-30 19:05:07`), format murninya di core::state.
#[cfg(windows)]
pub fn local_timestamp() -> String {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    crate::core::state::format_timestamp(
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond,
    )
}

/// Menit sejak tengah malam waktu lokal Windows (0..1440),
/// untuk jadwal jam malam per perangkat.
#[cfg(windows)]
pub fn local_minutes_of_day() -> u16 {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    t.wHour * 60 + t.wMinute
}

/// Tanggal lokal Windows hari ini, kunci riwayat pemakaian
/// harian. GetLocalTime yang sama dengan timestamp log dan
/// jadwal jam malam, jadi batas hari konsisten di semua fitur.
#[cfg(windows)]
pub fn local_date() -> crate::core::usage::LocalDate {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    crate::core::usage::LocalDate::new(
        t.wYear as i32,
        t.wMonth as u32,
        t.wDay as u32,
    )
    .unwrap_or(crate::core::usage::LocalDate {
        year: 1970,
        month: 1,
        day: 1,
    })
}

/// Penjaga instance tunggal GUI (mutex bernama). Autostart logon +
/// klik manual tidak boleh menjalankan dua GUI/worker yang berebut
/// start hotspot. Handle mutex sengaja dibiarkan hidup selama
/// proses (dilepas OS saat proses mati, termasuk crash).
/// `Ok(true)` = kita instance pertama; `Ok(false)` = sudah ada
/// instance lain yang jalan.
#[cfg(windows)]
/// Probe pasif: GUI lain sedang jalan? (Mutex instance tunggal
/// ada.) Dipakai `service install` supaya migrasi tidak balapan
/// dengan GUI legacy yang pipe-nya sedang sibuk/tidak menjawab.
/// Tidak mengambil mutex, hanya membuka yang sudah ada.
#[cfg(windows)]
pub fn gui_instance_running() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED};
    use windows::Win32::System::Threading::{
        OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
    };
    for name_str in [
        "Global\\HotspotRepeaterSingleInstance",
        "Local\\HotspotRepeaterSingleInstance",
    ] {
        let name: Vec<u16> = name_str.encode_utf16().chain([0]).collect();
        match unsafe {
            OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(name.as_ptr()))
        } {
            Ok(handle) => {
                let _ = unsafe { CloseHandle(handle) };
                return true;
            }
            Err(e) if win32_code_from_hresult(e.code().0 as u32) == ERROR_ACCESS_DENIED.0 => {
                return true;
            }
            Err(_) => {}
        }
    }
    false
}

#[cfg(windows)]
pub fn acquire_single_instance() -> Result<bool, WinError> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
    };
    use windows::Win32::System::Threading::{
        CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
    };
    // Handle penanda disimpan statis eksplisit: kepemilikannya
    // adalah penanda instance selama proses hidup, tidak boleh
    // bergantung pada handle yang "dibiarkan" di stack.
    static HELD: std::sync::Mutex<Vec<isize>> = std::sync::Mutex::new(Vec::new());
    // Dua namespace sekaligus. `Local\` saja tidak terlihat dari
    // sesi Windows lain (task terjadwal vs klik shortcut bisa
    // beda sesi -> dua proses GUI terbukti jalan bersamaan
    // 31 Des). `Global\` menjangkau semua sesi, tapi membuatnya
    // butuh privilege admin/service: peluncuran non-admin pertama
    // gagal di leg Global dan cukup berpegang pada Local; proses
    // admin berikutnya di sesi yang sama tetap tertangkap leg
    // Local. Instance sah hanya bila TIDAK ADA leg yang sudah
    // dimiliki proses lain.
    let mut held: Vec<HANDLE> = Vec::new();
    let mut last_err: Option<WinError> = None;
    for name_str in [
        "Global\\HotspotRepeaterSingleInstance",
        "Local\\HotspotRepeaterSingleInstance",
    ] {
        let name: Vec<u16> = name_str.encode_utf16().chain([0]).collect();
        if name_str.starts_with("Global\\") {
            // Probe dulu: mutex Global milik proses admin yang
            // sudah jalan bisa menolak CreateMutexW non-admin
            // dengan ACCESS_DENIED, yang tanpa probe terbaca
            // sebagai "leg gagal, lanjut Local saja" padahal
            // instance lain JELAS ada. OpenMutex sukses atau
            // ACCESS_DENIED sama-sama berarti sudah ada;
            // FILE_NOT_FOUND berarti belum ada, lanjut buat.
            match unsafe {
                OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(name.as_ptr()))
            } {
                Ok(handle) => {
                    let _ = unsafe { CloseHandle(handle) };
                    for h in held {
                        let _ = unsafe { CloseHandle(h) };
                    }
                    return Ok(false);
                }
                Err(e) if win32_code_from_hresult(e.code().0 as u32) == ERROR_ACCESS_DENIED.0 => {
                    for h in held {
                        let _ = unsafe { CloseHandle(h) };
                    }
                    return Ok(false);
                }
                Err(_) => {}
            }
        }
        match unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) } {
            Ok(handle) => {
                // CreateMutexW sukses juga bila mutex sudah ada;
                // GetLastError yang membedakan, dibaca SEGERA
                // sesudah panggilan sebelum API lain menimpanya.
                let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
                if already {
                    let _ = unsafe { CloseHandle(handle) };
                    for h in held {
                        let _ = unsafe { CloseHandle(h) };
                    }
                    return Ok(false);
                }
                held.push(handle);
            }
            Err(e) => {
                last_err = Some(WinError::new(
                    "instance tunggal",
                    e.code().0 as u32,
                    format!("CreateMutexW {name_str}: {e}"),
                ));
            }
        }
    }
    if held.is_empty() {
        // Kedua leg gagal dibuat: tidak ada penanda sama sekali.
        // Pemanggil wajib fail-closed (keluar), bukan lanjut
        // berisiko proses kedua berebut hotspot/DHCP/NAT.
        return Err(last_err.unwrap_or_else(|| {
            WinError::new("instance tunggal", 0, "CreateMutexW gagal tanpa kode")
        }));
    }
    HELD.lock()
        .unwrap_or_else(|e| e.into_inner())
        .extend(held.iter().map(|h| h.0 as isize));
    Ok(true)
}

/// Akuisisi instance tunggal dengan retry khusus handoff
/// restart-as-admin: proses elevated baru bisa tiba sebelum proses
/// lama melepaskan mutex; tanpa retry ia keluar sebagai "instance
/// kedua" dan tidak ada GUI yang jalan. Retry 40 x 250 ms (10 detik)
/// hanya bila `handoff`; peluncuran manual langsung menyerah.
/// Keputusan retry murni di `core::state::acquire_decision`.
#[cfg(windows)]
pub fn acquire_single_instance_retry(handoff: bool) -> Result<bool, WinError> {
    use crate::core::state::{acquire_decision, AcquireDecision};
    const MAX_ATTEMPTS: u32 = 40;
    for attempt in 0..MAX_ATTEMPTS {
        let acquired = acquire_single_instance()?;
        match acquire_decision(acquired, handoff, attempt, MAX_ATTEMPTS) {
            AcquireDecision::Acquired => return Ok(true),
            AcquireDecision::GiveUp => return Ok(false),
            AcquireDecision::Retry => {
                std::thread::sleep(std::time::Duration::from_millis(250))
            }
        }
    }
    Ok(false)
}

/// MessageBox informasi biasa (mis. daftar riwayat pemakaian).
#[cfg(windows)]
pub fn show_info_message_box(title: &str, message: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONINFORMATION, MB_OK,
    };
    let title_w: Vec<u16> = title.encode_utf16().chain([0]).collect();
    let message_w: Vec<u16> = message.encode_utf16().chain([0]).collect();
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(message_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

/// Kotak pesan error untuk kegagalan GUI yang tidak punya jendela/
/// konsol untuk dilaporkan (mis. jendela utama gagal dibuat
/// sesudah FreeConsole).
#[cfg(windows)]
pub fn show_error_message_box(title: &str, message: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let title_w: Vec<u16> = title.encode_utf16().chain([0]).collect();
    let message_w: Vec<u16> = message.encode_utf16().chain([0]).collect();
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(message_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

/// Best-effort tampilkan jendela instance yang sudah jalan (klik
/// manual kedua). Gagal menemukan jendela bukan error fatal.
#[cfg(windows)]
pub fn focus_existing_window(title: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };
    let title_w: Vec<u16> = title.encode_utf16().chain([0]).collect();
    if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title_w.as_ptr())) } {
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = ShowWindow(hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

/// WinError dari kode Win32 mentah: tahap + kode selalu terbawa,
/// pesan menyebut kode desimal dan heksadesimal.
#[cfg(windows)]
pub(crate) fn win32_err(stage: &'static str, code: u32) -> WinError {
    WinError::new(
        stage,
        code,
        format!("kode Windows {code} (0x{code:08X})"),
    )
}

/// WinError dari HRESULT COM (crate windows). Kode disimpan sebagai
/// u32 bit-pattern HRESULT supaya tahap+kode tetap utuh di laporan.
#[cfg(windows)]
pub(crate) fn hresult_err(stage: &'static str, err: &windows::core::Error) -> WinError {
    WinError::new(
        stage,
        err.code().0 as u32,
        format!("HRESULT 0x{:08X}: {err}", err.code().0 as u32),
    )
}

/// Tempelkan kegagalan susulan ke pesan error utama (pola yang sama
/// dengan core, untuk cleanup di lapisan Windows).
#[cfg(windows)]
pub(crate) fn with_secondary(
    mut err: WinError,
    context: &str,
    secondary: &WinError,
) -> WinError {
    err.message = format!(
        "{}; {context} juga gagal ({} kode {}: {})",
        err.message, secondary.stage, secondary.code, secondary.message
    );
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active(pairs: &[(u32, SharingKind)]) -> Vec<ActiveSharing> {
        pairs
            .iter()
            .map(|&(index, kind)| ActiveSharing { index, kind })
            .collect()
    }

    #[test]
    fn stale_registry_without_active_sharing_is_none() {
        // Acceptance criteria Task 4: indeks registry tertinggal,
        // sharing sudah mati -> None, rollback tidak menyalakan apa pun.
        assert_eq!(decide_current_indices(Some((7, 9)), &[]), None);
        assert_eq!(decide_current_indices(None, &[]), None);
    }

    #[test]
    fn registry_matching_active_sharing_is_some() {
        let act = active(&[(7, SharingKind::Public), (9, SharingKind::Private)]);
        assert_eq!(decide_current_indices(Some((7, 9)), &act), Some((7, 9)));
    }

    #[test]
    fn stale_registry_with_different_active_pair_reports_active() {
        // Registry basi (3,4), yang aktif sebenarnya (7,9): restore
        // harus memasang (7,9), bukan menghidupkan (3,4).
        let act = active(&[(7, SharingKind::Public), (9, SharingKind::Private)]);
        assert_eq!(decide_current_indices(Some((3, 4)), &act), Some((7, 9)));
        assert_eq!(decide_current_indices(None, &act), Some((7, 9)));
    }

    #[test]
    fn half_active_sharing_is_none() {
        // Hanya public atau hanya private aktif: bukan pasangan ICS
        // utuh, jangan di-restore setengah.
        let only_public = active(&[(7, SharingKind::Public)]);
        let only_private = active(&[(9, SharingKind::Private)]);
        assert_eq!(decide_current_indices(Some((7, 9)), &only_public), None);
        assert_eq!(decide_current_indices(Some((7, 9)), &only_private), None);
    }

    #[test]
    fn swapped_kinds_do_not_match_registry() {
        // Indeks sama tapi jenis tertukar bukan pasangan yang sama.
        let act = active(&[(7, SharingKind::Private), (9, SharingKind::Public)]);
        // Pasangan aktif tunggal tetap dilaporkan apa adanya.
        assert_eq!(decide_current_indices(Some((7, 9)), &act), Some((9, 7)));
    }

    #[test]
    fn ambiguous_active_without_registry_match_is_none() {
        let act = active(&[
            (7, SharingKind::Public),
            (9, SharingKind::Private),
            (11, SharingKind::Private),
        ]);
        assert_eq!(decide_current_indices(None, &act), None);
        // Registry memilih salah satu kandidat private yang aktif.
        assert_eq!(decide_current_indices(Some((7, 11)), &act), Some((7, 11)));
    }

    #[test]
    fn disable_targets_only_our_installed_pair() {
        let act = active(&[
            (7, SharingKind::Public),
            (9, SharingKind::Private),
            (11, SharingKind::Private),
        ]);
        assert_eq!(disable_targets(&act, Some((7, 9))), vec![7, 9]);
        // Sharing orang lain (11) tidak ikut dimatikan.
        assert!(!disable_targets(&act, Some((7, 9))).contains(&11));
        // Belum pernah install lewat instance ini: tidak mematikan apa pun.
        assert!(disable_targets(&act, None).is_empty());
        // Pasangan kita sudah mati: tidak ada target.
        assert!(disable_targets(&[], Some((7, 9))).is_empty());
        // Jenis tertukar bukan pasangan kita.
        let swapped = active(&[(7, SharingKind::Private), (9, SharingKind::Public)]);
        assert!(disable_targets(&swapped, Some((7, 9))).is_empty());
    }

    #[test]
    fn hosted_virtual_heuristic() {
        assert!(is_hosted_virtual_adapter(
            "Local Area Connection* 2",
            "Microsoft Hosted Network Virtual Adapter"
        ));
        assert!(!is_hosted_virtual_adapter(
            "Local Area Connection* 1",
            "Microsoft Wi-Fi Direct Virtual Adapter"
        ));
        assert!(!is_hosted_virtual_adapter(
            "Wi-Fi",
            "Intel(R) Centrino(R) Wireless-N 1000"
        ));
        assert!(!is_hosted_virtual_adapter("Ethernet", "Realtek PCIe GbE"));
    }

    #[test]
    fn variant_object_kind_accepts_unknown_and_dispatch() {
        // VT_UNKNOWN dari EnumEveryConnection di lapangan laptop uji:
        // jalur IUnknown, bukan IDispatch (0x80028CA0 bila dipaksa).
        assert_eq!(variant_object_kind(13), VariantObjectKind::Unknown);
        assert_eq!(variant_object_kind(9), VariantObjectKind::Dispatch);
        // VT_EMPTY/VT_BSTR/dll bukan objek koneksi.
        assert_eq!(variant_object_kind(0), VariantObjectKind::Unsupported);
        assert_eq!(variant_object_kind(8), VariantObjectKind::Unsupported);
    }

    #[test]
    fn reset_ics_flags_only_for_event_subscribers_failed() {
        assert!(should_reset_ics_flags(0x8004_0201));
        assert!(!should_reset_ics_flags(0));
        assert!(!should_reset_ics_flags(87));
        assert!(!should_reset_ics_flags(0x8007_0005));
    }

    #[test]
    fn stale_router_mode_ip_only_exact_on_private_adapter() {
        let ip = |index, addr: &str, prefix_len| AdapterIpv4 {
            index,
            addr: addr.parse().unwrap(),
            prefix_len,
        };
        let addrs = [
            ip(9, "192.168.5.1", 24),   // sisa Router Mode di hotspot: bersihkan
            ip(9, "192.168.5.1", 24),   // duplikat: dilipat
            ip(7, "192.168.5.1", 24),   // adapter lain: jangan sentuh
            ip(9, "192.168.5.1", 16),   // prefix lain: bukan sisa persis
            ip(9, "192.168.5.2", 24),   // alamat lain: jangan sentuh
            ip(9, "192.168.137.1", 24), // subnet ICS sendiri: jangan sentuh
        ];
        assert_eq!(
            stale_router_mode_addresses(9, &addrs),
            vec![ip(9, "192.168.5.1", 24)]
        );
        assert!(stale_router_mode_addresses(7, &addrs[2..3]).len() == 1);
        assert!(stale_router_mode_addresses(11, &addrs).is_empty());
        assert!(stale_router_mode_addresses(9, &[]).is_empty());
    }

    #[test]
    fn decode_guid_binary_windows_layout() {
        // GUID {01020304-0506-0708-0910-111213141516} sebagai struct
        // GUID Windows: tiga field pertama little-endian.
        let data = [
            0x04, 0x03, 0x02, 0x01, 0x06, 0x05, 0x08, 0x07, 0x09, 0x10, 0x11,
            0x12, 0x13, 0x14, 0x15, 0x16,
        ];
        assert_eq!(
            decode_guid_binary(&data).unwrap(),
            "01020304-0506-0708-0910-111213141516"
        );
        assert_eq!(decode_guid_binary(&data[..15]), None);
        assert_eq!(decode_guid_binary(&[]), None);
    }

    #[test]
    fn preferred_guid_from_registry_value_forms() {
        let binary = [
            0x04, 0x03, 0x02, 0x01, 0x06, 0x05, 0x08, 0x07, 0x09, 0x10, 0x11,
            0x12, 0x13, 0x14, 0x15, 0x16,
        ];
        assert_eq!(
            preferred_guid_from_registry_value(3, &binary).unwrap(),
            "01020304-0506-0708-0910-111213141516"
        );
        // REG_SZ teks GUID berkurung, UTF-16LE + NUL.
        let text: Vec<u8> = "{01020304-0506-0708-0910-111213141516}"
            .encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(
            preferred_guid_from_registry_value(1, &text).unwrap(),
            "01020304-0506-0708-0910-111213141516"
        );
        // Bentuk tak dikenal tidak ditebak: nama adapter, DWORD, biner pendek.
        let name: Vec<u8> = "Wi-Fi"
            .encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(preferred_guid_from_registry_value(1, &name), None);
        assert_eq!(preferred_guid_from_registry_value(4, &[7, 0, 0, 0]), None);
        assert_eq!(preferred_guid_from_registry_value(3, &[1, 2, 3]), None);
    }

    #[test]
    fn preferred_public_interface_stale_only_when_adapter_missing() {
        let known = vec![
            "aaaaaaaa-1111-2222-3333-444455556666".to_string(),
            "{BBBBBBBB-1111-2222-3333-444455556666}".to_string(),
        ];
        assert!(!preferred_public_interface_is_stale(
            "aaaaaaaa-1111-2222-3333-444455556666",
            &known
        ));
        // Kurung/huruf besar di salah satu sisi tetap cocok.
        assert!(!preferred_public_interface_is_stale(
            "{bbbbbbbb-1111-2222-3333-444455556666}",
            &known
        ));
        assert!(preferred_public_interface_is_stale(
            "cccccccc-1111-2222-3333-444455556666",
            &known
        ));
        // Enumerasi adapter kosong = tidak tahu, jangan hapus.
        assert!(!preferred_public_interface_is_stale(
            "cccccccc-1111-2222-3333-444455556666",
            &[]
        ));
    }

    #[test]
    fn service_wait_decision_states() {
        // SERVICE_RUNNING=4 target, SERVICE_START_PENDING=2 menunggu.
        assert_eq!(service_wait_decision(4, 4, 0, 30_000), ServiceWaitDecision::Reached);
        assert_eq!(service_wait_decision(2, 4, 1_000, 30_000), ServiceWaitDecision::Wait);
        assert_eq!(
            service_wait_decision(2, 4, 30_000, 30_000),
            ServiceWaitDecision::TimedOut
        );
        // Sampai tepat di batas timeout tetap Reached, bukan TimedOut.
        assert_eq!(
            service_wait_decision(1, 1, 30_000, 30_000),
            ServiceWaitDecision::Reached
        );
    }

    #[test]
    fn enable_retry_decision_respects_attempt_budget() {
        // Budget attempt 150 dtk, reserve 20 dtk (jeda + percobaan).
        let decide = |done: u32, elapsed_s: u64| {
            enable_retry_decision(done, 5, elapsed_s * 1_000, 150_000, 20_000)
        };
        // Awal attempt: retry jalan.
        assert_eq!(decide(1, 10), EnableRetryDecision::Retry);
        assert_eq!(decide(4, 100), EnableRetryDecision::Retry);
        // Elapsed + reserve mencapai budget: berhenti, error
        // terakhir dikembalikan sebelum timeout thread luar.
        assert_eq!(decide(2, 130), EnableRetryDecision::StopBudgetExhausted);
        assert_eq!(decide(2, 200), EnableRetryDecision::StopBudgetExhausted);
        // Tepat di bawah batas masih retry.
        assert_eq!(decide(2, 129), EnableRetryDecision::Retry);
        // Percobaan habis menang atas budget, berapa pun elapsed-nya.
        assert_eq!(decide(5, 10), EnableRetryDecision::StopAttemptsExhausted);
        assert_eq!(decide(5, 200), EnableRetryDecision::StopAttemptsExhausted);
    }

    #[test]
    fn ics_enable_order_is_public_then_private_like_30_1() {
        // Koreksi bedah Neon: 30.1 EnableSharing(0 public) dulu,
        // baru EnableSharing(1 private); varian A/B dibatalkan.
        assert_eq!(
            ics_enable_order(7, 9),
            [(7, SharingKind::Public), (9, SharingKind::Private)]
        );
        assert_eq!(ICS_INDEX_RESET, 0xFFFF_FFFF); // -1
    }

    #[test]
    fn written_ics_indices_must_read_back_exactly() {
        assert!(written_ics_indices_match(7, 9, Some(7), Some(9)));
        assert!(!written_ics_indices_match(7, 9, Some(9), Some(7)));
        assert!(!written_ics_indices_match(7, 9, None, Some(9)));
        assert!(!written_ics_indices_match(7, 9, Some(7), None));
        // Sisa reset -1/-1 berarti tulis tidak mendarat.
        assert!(!written_ics_indices_match(
            7,
            9,
            Some(ICS_INDEX_RESET),
            Some(ICS_INDEX_RESET)
        ));
    }

    #[test]
    fn shared_access_access_always_has_wow64_64key() {
        // KEY_SET_VALUE|KEY_CREATE_SUB_KEY|READ_CONTROL|WOW64_64KEY
        // = akses tulis 30.1 0x20106.
        assert_eq!(shared_access_registry_access(0x2_0006), 0x2_0106);
        assert_eq!(shared_access_registry_access(0x2_0106), 0x2_0106);
        assert_eq!(shared_access_registry_access(0) & 0x0100, 0x0100);
    }

    fn obs<'a>(
        name: &'a str,
        index: Option<u32>,
        enabled: bool,
        kind: Option<SharingKind>,
    ) -> SharingObservation<'a> {
        SharingObservation { name, index, enabled, kind }
    }

    #[test]
    fn ncpa_plan_no_conflict_enables_directly() {
        // Tidak ada sharing aktif: tanpa DisableAll, langsung enable.
        assert_eq!(
            ncpa_attempt_plan(7, 9, &[]),
            NcpaAttemptPlan { disable_positions: vec![], already_installed: false }
        );
        // Setengah pasangan yang diinginkan bukan konflik.
        let half = [obs("Wi-Fi", Some(7), true, Some(SharingKind::Public))];
        assert_eq!(
            ncpa_attempt_plan(7, 9, &half),
            NcpaAttemptPlan { disable_positions: vec![], already_installed: false }
        );
        // Koneksi lain yang sharing-nya mati tidak disentuh.
        let disabled_other = [obs("Ethernet", Some(3), false, None)];
        assert!(ncpa_attempt_plan(7, 9, &disabled_other)
            .disable_positions
            .is_empty());
    }

    #[test]
    fn ncpa_plan_exact_pair_already_installed() {
        let exact = [
            obs("Wi-Fi", Some(7), true, Some(SharingKind::Public)),
            obs("Hotspot", Some(9), true, Some(SharingKind::Private)),
        ];
        assert_eq!(
            ncpa_attempt_plan(7, 9, &exact),
            NcpaAttemptPlan { disable_positions: vec![], already_installed: true }
        );
    }

    #[test]
    fn ncpa_plan_disables_only_active_outside_target_pair() {
        // Pasangan orang lain aktif: hanya yang aktif itu dimatikan.
        let other = [
            obs("Ethernet", Some(3), true, Some(SharingKind::Public)),
            obs("LAN", Some(4), true, Some(SharingKind::Private)),
        ];
        assert_eq!(ncpa_attempt_plan(7, 9, &other).disable_positions, vec![0, 1]);
        // Jenis tertukar di indeks kita adalah konflik.
        let swapped = [
            obs("Wi-Fi", Some(7), true, Some(SharingKind::Private)),
            obs("Hotspot", Some(9), true, Some(SharingKind::Public)),
        ];
        assert_eq!(ncpa_attempt_plan(7, 9, &swapped).disable_positions, vec![0, 1]);
        // Pasangan persis + ekstra aktif: hanya ekstra dimatikan,
        // dan tidak dianggap already_installed.
        let extra = [
            obs("Wi-Fi", Some(7), true, Some(SharingKind::Public)),
            obs("Hotspot", Some(9), true, Some(SharingKind::Private)),
            obs("LAN", Some(11), true, Some(SharingKind::Private)),
        ];
        let plan = ncpa_attempt_plan(7, 9, &extra);
        assert_eq!(plan.disable_positions, vec![2]);
        assert!(!plan.already_installed);
    }

    #[test]
    fn ncpa_plan_disables_ghost_sharing_enabled() {
        // Ghost: SharingEnabled=true tapi adapter hilang (indeks
        // tak terpetakan) atau jenis tak dikenal — tetap
        // di-DisableSharing, bukan error yang memblokir attempt.
        let ghost = [
            obs("Koneksi Hilang", None, true, Some(SharingKind::Public)),
            obs("Misterius", Some(12), true, None),
            obs("Wi-Fi", Some(7), true, Some(SharingKind::Public)),
        ];
        assert_eq!(ncpa_attempt_plan(7, 9, &ghost).disable_positions, vec![0, 1]);
    }

    #[test]
    fn sharing_verify_mismatch_both_sides() {
        assert_eq!(
            sharing_verify_mismatch(
                (true, Some(SharingKind::Public)),
                (true, Some(SharingKind::Private))
            ),
            None
        );
        // Satu sisi tidak aktif sesudah EnableSharing mengaku sukses.
        let mismatch = sharing_verify_mismatch(
            (true, Some(SharingKind::Public)),
            (false, None),
        )
        .unwrap();
        assert!(mismatch.contains("private"));
        // Jenis tertukar juga ketidakcocokan.
        assert!(sharing_verify_mismatch(
            (true, Some(SharingKind::Private)),
            (true, Some(SharingKind::Public))
        )
        .is_some());
    }

    #[test]
    fn attempt_failure_fallback_triggers() {
        assert!(attempt_failure_should_fallback_or_recover(
            0x8004_0201,
            "EnableSharing(public)"
        ));
        assert!(attempt_failure_should_fallback_or_recover(
            0,
            VERIFY_SHARING_STAGE
        ));
        assert!(!attempt_failure_should_fallback_or_recover(
            5,
            "EnableSharing(public)"
        ));
        assert!(!attempt_failure_should_fallback_or_recover(0, "attempt ncpa"));
    }

    #[test]
    fn recovery_restart_only_after_clean_teardown() {
        assert_eq!(
            recovery_restart_decision(true),
            RecoveryRestartDecision::RestartAfterCleanTeardown
        );
        assert_eq!(
            recovery_restart_decision(false),
            RecoveryRestartDecision::SkipTeardownFailed
        );
    }

    #[test]
    fn win32_code_from_hresult_unwraps_facility_win32() {
        assert_eq!(win32_code_from_hresult(0x8007_041B), 1051); // dependent services
        assert_eq!(win32_code_from_hresult(0x8004_0201), 0x8004_0201);
        assert_eq!(win32_code_from_hresult(5), 5);
    }

    #[test]
    fn win32_code_from_hresult_maps_service_install_codes() {
        // Regresi lapangan 31 Des: `service install` di mesin
        // tanpa service gagal OpenServiceW 0x80070424 karena
        // guard membandingkan HRESULT mentah ke 1060. Semua kode
        // yang diguard di scm/control/win_service wajib terpetakan.
        let cases = [
            (0x8007_0424, 1060), // ERROR_SERVICE_DOES_NOT_EXIST
            (0x8007_0431, 1073), // ERROR_SERVICE_EXISTS
            (0x8007_0430, 1072), // ERROR_SERVICE_MARKED_FOR_DELETE
            (0x8007_0420, 1056), // ERROR_SERVICE_ALREADY_RUNNING
            (0x8007_0426, 1062), // ERROR_SERVICE_NOT_ACTIVE
            (0x8007_0427, 1063), // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
            (0x8007_0005, 5),    // ERROR_ACCESS_DENIED
            (0x8007_0002, 2),    // ERROR_FILE_NOT_FOUND (pipe)
            (0x8007_00E7, 231),  // ERROR_PIPE_BUSY
        ];
        for (hresult, win32) in cases {
            assert_eq!(
                win32_code_from_hresult(hresult),
                win32,
                "HRESULT 0x{hresult:08X}"
            );
        }
    }

    #[test]
    fn normalize_guid_strips_braces_and_case() {
        assert_eq!(
            normalize_guid("{A1B2C3D4-1111-2222-3333-444455556666}"),
            "a1b2c3d4-1111-2222-3333-444455556666"
        );
        assert_eq!(normalize_guid("a1b2c3d4-1111"), "a1b2c3d4-1111");
    }

    #[test]
    fn quote_arg_rules() {
        assert_eq!(quote_arg("start"), "start");
        assert_eq!(quote_arg("--ssid"), "--ssid");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("Hotspot Keluarga"), "\"Hotspot Keluarga\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_arg("C:\\path with space\\"), "\"C:\\path with space\\\\\"");
        assert_eq!(
            build_command_line(&["start".into(), "--ssid".into(), "Rumah Saya".into()]),
            "start --ssid \"Rumah Saya\""
        );
    }
    #[test]
    fn same_index_pair_is_never_current() {
        let act = active(&[(7, SharingKind::Public), (7, SharingKind::Private)]);
        assert_eq!(decide_current_indices(Some((7, 7)), &act), None);
        assert_eq!(decide_current_indices(None, &act), None);
    }

    #[test]
    fn enabled_unmapped_connection_is_error_not_skipped() {
        let obs = [SharingObservation {
            name: "Koneksi Misterius",
            index: None,
            enabled: true,
            kind: Some(SharingKind::Public),
        }];
        let err = active_from_observations(&obs).unwrap_err();
        assert_eq!(err.stage, "SharingEnabled");
        assert!(err.message.contains("Koneksi Misterius"));
    }

    #[test]
    fn disabled_unmapped_connection_is_skipped() {
        let obs = [
            SharingObservation {
                name: "Mati",
                index: None,
                enabled: false,
                kind: None,
            },
            SharingObservation {
                name: "Wi-Fi",
                index: Some(7),
                enabled: true,
                kind: Some(SharingKind::Public),
            },
        ];
        assert_eq!(
            active_from_observations(&obs).unwrap(),
            vec![ActiveSharing { index: 7, kind: SharingKind::Public }]
        );
    }

    #[test]
    fn enabled_unknown_kind_is_error() {
        let obs = [SharingObservation {
            name: "Wi-Fi",
            index: Some(7),
            enabled: true,
            kind: None,
        }];
        assert_eq!(
            active_from_observations(&obs).unwrap_err().stage,
            "SharingConnectionType"
        );
    }

    #[test]
    fn quote_arg_wide_matches_str_rules() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(quote_arg_wide(&w("start")), w("start"));
        assert_eq!(quote_arg_wide(&w("Rumah Saya")), w("\"Rumah Saya\""));
        assert_eq!(
            build_command_line_wide(&[w("start"), w("--ssid"), w("A B")]),
            w("start --ssid \"A B\"")
        );
        // Code unit non-Unicode (surrogate yatim) lewat utuh.
        assert_eq!(quote_arg_wide(&[0xD800, b'x' as u16]), vec![0xD800, b'x' as u16]);
    }
}
