//! State persisten, path app-data, log, dan keputusan murni GUI.
//!
//! Semua di file ini bebas API Windows supaya bisa diuji di Linux:
//! persistensi indeks ICS lama (restore selamat restart app/reboot),
//! keputusan retry ICS saat upstream voucher putus, pemilihan adapter
//! upstream, dan format timestamp log.

use super::clients::Ipv4Subnet;
use super::config::Mode;
use super::validate::{validate_passphrase, validate_ssid};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Folder app-data aplikasi di bawah `%APPDATA%` (Windows) atau
/// `$HOME/.local/share` (fallback non-Windows untuk tes/dev).
/// Murni: env diteruskan pemanggil, bukan dibaca di sini.
pub fn app_data_dir(appdata: Option<&str>, home: Option<&str>) -> PathBuf {
    if let Some(appdata) = appdata.filter(|s| !s.is_empty()) {
        return PathBuf::from(appdata).join("HotspotRepeater");
    }
    if let Some(home) = home.filter(|s| !s.is_empty()) {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("HotspotRepeater");
    }
    // Terakhir: folder kerja saat ini, supaya aplikasi tetap jalan
    // (dan log tetap tertulis) walau env tidak terbaca.
    PathBuf::from("HotspotRepeater")
}

/// Folder data bersama di bawah `%ProgramData%` (fitur 6).
/// Service LocalSystem tidak bisa membaca `%APPDATA%` user,
/// jadi sesudah `service install` config/state/log/riwayat
/// tinggal di sini; GUI/CLI Administrator membaca folder yang
/// sama. Fallback `C:\ProgramData` bila env hilang (service
/// selalu punya env ini, ini hanya jaring pengaman).
pub fn program_data_dir(programdata: Option<&str>) -> PathBuf {
    match programdata.filter(|s| !s.is_empty()) {
        Some(programdata) => PathBuf::from(programdata).join("HotspotRepeater"),
        None => PathBuf::from(r"C:\ProgramData").join("HotspotRepeater"),
    }
}

/// Folder data efektif untuk GUI/CLI: ProgramData bila config
/// hasil migrasi sudah ada di sana (service terpasang), selain
/// itu AppData legacy persis seperti sebelum fitur 6. Penanda
/// keberadaan config membuat semua proses sepakat tanpa perlu
/// query SCM di jalur path ini; proses service sendiri selalu
/// ProgramData lewat `AppPaths::for_service`.
pub fn resolve_data_dir(
    programdata: Option<&str>,
    appdata: Option<&str>,
    home: Option<&str>,
    programdata_config_exists: bool,
) -> PathBuf {
    if programdata_config_exists {
        program_data_dir(programdata)
    } else {
        app_data_dir(appdata, home)
    }
}

/// Path file-file aplikasi: config, state persisten, dan log, semua
/// di folder app-data yang sama.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub dir: PathBuf,
    pub config: PathBuf,
    pub state: PathBuf,
    pub log: PathBuf,
    /// Database SQLite riwayat pemakaian harian per perangkat.
    pub usage: PathBuf,
}

impl AppPaths {
    pub fn in_dir(dir: PathBuf) -> Self {
        Self {
            config: dir.join("config.json"),
            state: dir.join("state.json"),
            log: dir.join("hotspot.log"),
            usage: dir.join("usage.db"),
            dir,
        }
    }

    /// Dari env proses saat ini. GUI/CLI: ProgramData bila
    /// config migrasi service sudah ada di sana, selain itu
    /// AppData legacy (lihat `resolve_data_dir`).
    pub fn from_env() -> Self {
        let programdata = std::env::var("ProgramData").ok();
        let appdata = std::env::var("APPDATA").ok();
        let home = std::env::var("HOME").ok();
        let migrated = Self::in_dir(program_data_dir(programdata.as_deref()))
            .config
            .exists();
        Self::in_dir(resolve_data_dir(
            programdata.as_deref(),
            appdata.as_deref(),
            home.as_deref(),
            migrated,
        ))
    }

    /// Path proses service: selalu ProgramData, tanpa syarat
    /// config sudah ada (service pertama start sesudah install
    /// yang memigrasi, atau config default dibuat di sana).
    pub fn for_service() -> Self {
        let programdata = std::env::var("ProgramData").ok();
        Self::in_dir(program_data_dir(programdata.as_deref()))
    }

    /// Path AppData user proses ini (sumber migrasi saat
    /// `service install` dijalankan Administrator dari sesi
    /// user yang config-nya mau dipindah).
    pub fn legacy_user() -> Self {
        let appdata = std::env::var("APPDATA").ok();
        let home = std::env::var("HOME").ok();
        Self::in_dir(app_data_dir(appdata.as_deref(), home.as_deref()))
    }
}

/// State yang harus selamat restart app/reboot: indeks ICS lama untuk
/// di-restore saat stop, pasangan sharing yang kita pasang (supaya
/// `disable_sharing` tetap sempit sesudah restart), dan adapter yang
/// dipakai start terakhir.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    /// Mode start yang sedang jalan. `None` pada state lama
    /// sebelum field ini ada; Stop menebaknya dari
    /// `installed_ics` (lihat `stop_is_router`).
    pub mode: Option<Mode>,
    /// `StartOutcome::old_ics_indices` dari start yang sedang jalan;
    /// diteruskan sebagai `restore` ke `stop_hotspot`.
    pub old_ics_indices: Option<(u32, u32)>,
    /// Pasangan (upstream, hotspot) yang dipasang start terakhir
    /// (`WinIcs::installed()`), untuk `WinIcs::with_installed`.
    pub installed_ics: Option<(u32, u32)>,
    pub upstream_name: Option<String>,
    pub upstream_idx: Option<u32>,
    pub hotspot_idx: Option<u32>,
    /// Hotspot dinyalakan oleh aplikasi ini dan belum di-stop lewat
    /// aplikasi. Sesudah reboot ini bisa basi (hotspot mati sendiri);
    /// pemanggil wajib memverifikasi status asli sebelum percaya.
    pub running: bool,
}

impl PersistedState {
    /// File tidak ada -> `None` (belum pernah start / sudah di-stop
    /// bersih). JSON rusak -> error, tidak diam-diam dianggap kosong:
    /// indeks restore yang hilang harus terlihat, bukan senyap.
    pub fn load(path: &Path) -> Result<Option<PersistedState>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("gagal membaca state {}: {e}", path.display())),
        };
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| format!("state {} bukan JSON valid: {e}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("gagal membuat folder {}: {e}", parent.display()))?;
            }
        }
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| format!("gagal serialisasi state: {e}"))?;
        // Tulis ke file sementara lalu rename: mati listrik/reboot di
        // tengah tulis tidak meninggalkan state.json setengah jadi.
        let tmp = path.with_extension("json.tmp");
        {
            let mut file = std::fs::File::create(&tmp)
                .map_err(|e| format!("gagal menulis state {}: {e}", tmp.display()))?;
            file.write_all(text.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("gagal menulis state {}: {e}", tmp.display()))?;
        }
        std::fs::rename(&tmp, path)
            .map_err(|e| format!("gagal memasang state {}: {e}", path.display()))
    }

    /// Hapus file state (sesudah stop/restore sukses). File yang
    /// sudah tidak ada bukan error.
    pub fn clear(path: &Path) -> Result<(), String> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("gagal menghapus state {}: {e}", path.display())),
        }
    }
}

/// Stop jalur Router (tanpa COM ICS sama sekali) atau jalur ICS?
/// Runtime Router hidup di proses ini selalu Router. Mode
/// persisten dari start terakhir adalah otoritas lintas restart.
/// State lama tanpa mode: hanya Router bila tidak ada pasangan
/// ICS terpasang tercatat — state lama Router memang menulis
/// installed_ics, jadi kasus ambigu itu tetap dibersihkan jalur
/// ICS sekali, bukan ditinggalkan.
pub fn stop_is_router(
    mode: Mode,
    persisted_mode: Option<Mode>,
    has_router_runtime: bool,
    installed_ics: Option<(u32, u32)>,
) -> bool {
    if has_router_runtime {
        return true;
    }
    match persisted_mode {
        Some(m) => m == Mode::Router,
        None => mode == Mode::Router && installed_ics.is_none(),
    }
}

/// Hotspot nyangkut tanpa internet sesudah app restart/pindah
/// lokasi: radio Hosted Network masih Started, tapi runtime
/// Router (DHCP/DNS/NAT) milik proses lama sudah mati, jadi
/// klien tersambung tanpa internet dan GUI mengira masih aktif.
/// Pulihkan otomatis Stop+Start bersih HANYA bila ada bukti itu
/// hotspot kita: state persisten `running=true` mode Router.
/// Radio aktif tanpa bukti itu (mis. MyPublicWiFi ori) tidak
/// disentuh. Mode ICS tidak orphan: sharing hidup di service
/// Windows, selamat restart app. Runtime Router yang hidup di
/// proses ini juga bukan orphan.
pub fn orphan_recovery_needed(
    hotspot_active: bool,
    persisted_running: bool,
    persisted_mode: Option<Mode>,
    has_router_runtime: bool,
) -> bool {
    hotspot_active
        && persisted_running
        && persisted_mode == Some(Mode::Router)
        && !has_router_runtime
}

/// Jenis pemulihan otomatis saat launch. Dua pola setengah jadi
/// dari lapangan 31 Des, keduanya bukti state kita menuntut
/// hotspot nyala tapi runtime proses ini tidak memilikinya:
/// radio Started tanpa runtime (orphan, klien stuck IP), dan
/// radio mati padahal state `running=true` (deploy membunuh
/// proses + `netsh stop`, reboot, crash: GUI launch idle dan
/// hotspot tidak pernah nyala sampai klik Start manual).
/// Radio mati hanya dipulihkan bila config `auto_start_hotspot`
/// meminta; Stop/Keluar bersih menghapus state running, jadi
/// hotspot yang sengaja dimatikan tidak dinyalakan lagi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryKind {
    /// Radio Started, runtime mati: Stop+Start bersih.
    OrphanRadio,
    /// Radio mati, state running, auto_start: Start bersih.
    RadioOff,
}

pub fn recovery_needed(
    hotspot_active: bool,
    persisted_running: bool,
    persisted_mode: Option<Mode>,
    has_router_runtime: bool,
    auto_start_hotspot: bool,
) -> Option<RecoveryKind> {
    if has_router_runtime
        || !persisted_running
        || persisted_mode != Some(Mode::Router)
    {
        return None;
    }
    if hotspot_active {
        Some(RecoveryKind::OrphanRadio)
    } else if auto_start_hotspot {
        Some(RecoveryKind::RadioOff)
    } else {
        None
    }
}

/// Tombol Start/Stop terkunci selama ada orkestrasi yang belum
/// selesai: snapshot pertama belum datang (pemulihan orphan
/// launch bisa sedang berjalan di worker sebelum snapshot
/// pertama terkirim), perintah Start/Stop manual sedang jalan
/// (busy), atau pemulihan orphan otomatis berjalan/menunggu
/// retry. Klik di tengah jalan hanya mengantre perintah yang
/// bertabrakan dengan pemulihan (double Start, Stop membatalkan
/// pemulihan), jadi kedua tombol nonaktif sampai selesai.
pub fn start_stop_locked(
    have_snapshot: bool,
    command_busy: bool,
    recovering: bool,
) -> bool {
    !have_snapshot || command_busy || recovering
}

/// Format timestamp log dari komponen waktu lokal:
/// `2026-12-30 19:05:07`. Murni, diuji di Linux; komponen lokal
/// diambil pemanggil Windows lewat GetLocalTime.
pub fn format_timestamp(year: u16, month: u16, day: u16, hour: u16, min: u16, sec: u16) -> String {
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
}

/// Label waktu di kanan field log homepage GUI: timestamp log
/// `2027-01-01 10:16:10` dipecah dua baris tanggal/jam supaya
/// muat di kolom sempit kanan field. Format tak dikenal
/// dikembalikan apa adanya. Murni, diuji di Linux.
pub fn message_time_label(timestamp: &str) -> String {
    match timestamp.split_once(' ') {
        Some((date, time)) if !date.is_empty() && !time.is_empty() => {
            format!("{date}\r\n{time}")
        }
        _ => timestamp.to_string(),
    }
}

/// Timestamp UTC dari detik Unix (fallback non-Windows). Konversi
/// sipil Howard Hinnant, tanpa crate tanggal.
pub fn format_timestamp_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    let (hour, min, sec) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // days sejak 1970-01-01 -> tanggal sipil.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{}Z",
        format_timestamp(
            year as u16, m as u16, d as u16, hour as u16, min as u16, sec as u16
        )
    )
}

/// Path karantina untuk state.json yang rusak: `state.json.corrupt`,
/// atau `.corrupt.1`, `.corrupt.2`, ... bila sudah ada karantina
/// sebelumnya. File korup tidak pernah ditimpa/dihapus diam-diam:
/// isinya mungkin satu-satunya catatan indeks restore keluarga.
/// `exists` diinjeksi supaya murni dan teruji.
pub fn corrupt_quarantine_path(
    state_path: &Path,
    exists: impl Fn(&Path) -> bool,
) -> PathBuf {
    let base = state_path.with_extension("json.corrupt");
    if !exists(&base) {
        return base;
    }
    for n in 1.. {
        let candidate = state_path.with_extension(format!("json.corrupt.{n}"));
        if !exists(&candidate) {
            return candidate;
        }
    }
    unreachable!("loop karantina selalu menemukan nama bebas")
}

/// Nama file karantina yang belum terselesaikan di folder app-data
/// (`state.json.corrupt`, `state.json.corrupt.1`, ...), bila ada.
/// Blokir Start karena state korup harus selamat restart proses
/// (termasuk restart-as-admin): file korup yang sudah terkarantina
/// tapi belum dibersihkan lewat Stop tetap memblokir. Sesudah
/// cleanup, karantina di-rename berakhiran `.resolved` dan tidak
/// lagi memblokir. Murni: daftar nama diteruskan pemanggil.
pub fn unresolved_quarantine_name(names: &[String]) -> Option<String> {
    names
        .iter()
        .filter(|n| {
            n.starts_with("state.json.corrupt") && !n.contains(".resolved")
        })
        .min()
        .cloned()
}

/// Aksi reload state persisten dari disk. Inti interaksinya:
/// state in-memory yang belum tersimpan (dirty, save gagal) tidak
/// boleh ditimpa adopsi file lama/absen di disk — itu membuang
/// restore dan membuat Quit menutup tanpa stop padahal hotspot
/// menyala. Selama dirty, reload mencoba menyimpan ulang; adopsi
/// perubahan eksternal hanya bila tidak dirty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadAction {
    /// Disk sama dengan memori: tidak ada yang dilakukan.
    KeepMemory,
    /// Perubahan eksternal (CLI/proses lain): adopsi dari disk.
    AdoptDisk,
    /// Dirty dan disk masih keadaan terakhir yang kita kenal:
    /// coba simpan ulang state in-memory.
    RetrySave,
    /// Dirty tapi disk berubah dari luar sejak terakhir dikenal:
    /// simpan state kita (hotspot yang jalan adalah milik kita)
    /// dengan peringatan keras di log.
    RetrySaveOverExternal,
    /// Dirty dan file di disk korup: karantina file korup dulu,
    /// baru simpan state kita.
    QuarantineThenRetrySave,
    /// Tidak dirty dan file di disk korup: karantina + blokir Start.
    QuarantineCorrupt,
}

pub fn reload_action(
    dirty: bool,
    disk_corrupt: bool,
    disk_equals_memory: bool,
    disk_equals_last_known: bool,
    blocked: bool,
    disk_absent: bool,
) -> ReloadAction {
    if disk_corrupt {
        return if dirty {
            ReloadAction::QuarantineThenRetrySave
        } else {
            ReloadAction::QuarantineCorrupt
        };
    }
    if dirty {
        if disk_equals_memory {
            // Isi disk sudah persis state kita (mis. save ternyata
            // sampai): dirty selesai tanpa tulis ulang.
            ReloadAction::KeepMemory
        } else if disk_equals_last_known {
            ReloadAction::RetrySave
        } else {
            ReloadAction::RetrySaveOverExternal
        }
    } else if disk_equals_memory {
        ReloadAction::KeepMemory
    } else if blocked && disk_absent {
        // Korupsi/karantina eksternal saat hotspot menyala: file
        // state hilang karena dikarantina, BUKAN karena hotspot
        // di-stop. Mengadopsi ketiadaan itu menimpa running/
        // persisted in-memory dan membuang indeks restore lama.
        // State disk yang valid tetap diadopsi; ketiadaan hanya
        // diadopsi saat tidak terblokir (unblock/keep-unblocked,
        // mis. CLI stop cleanup selesai).
        ReloadAction::KeepMemory
    } else {
        ReloadAction::AdoptDisk
    }
}

/// Sinkronisasi blokir state korup dari disk setiap reload, dua
/// arah: CLI bisa mengarantina (GUI harus ikut memblokir) atau
/// menyelesaikan + start valid (GUI tidak boleh mempertahankan
/// blokir basi yang banner-nya membunuh hotspot CLI yang sah).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSync {
    Block,
    Unblock,
    KeepBlocked,
    KeepUnblocked,
}

pub fn block_sync_action(
    unresolved_quarantine_exists: bool,
    currently_blocked: bool,
    state_file_corrupt: bool,
) -> BlockSync {
    match (currently_blocked, unresolved_quarantine_exists, state_file_corrupt) {
        (false, true, _) => BlockSync::Block,
        (false, false, true) => BlockSync::Block,
        (true, false, false) => BlockSync::Unblock,
        (true, _, _) => BlockSync::KeepBlocked,
        (false, false, false) => BlockSync::KeepUnblocked,
    }
}

/// Karantina hanya file state yang benar-benar korup saat ini,
/// terlepas dari karantina sebelumnya: file korup kedua yang
/// muncul saat sudah terblokir tetap harus dikarantina, dan
/// clear() tidak pernah boleh menghapusnya.
pub fn should_quarantine(state_exists: bool, state_corrupt: bool) -> bool {
    state_exists && state_corrupt
}

/// Keputusan akuisisi mutex instance tunggal. Jalur handoff
/// restart-as-admin: proses elevated baru bisa mengecek mutex saat
/// proses lama belum keluar, jadi ia retry beberapa detik sebelum
/// menyerah sebagai instance kedua. Peluncuran manual biasa tidak
/// retry (langsung fokus ke jendela yang sudah jalan).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireDecision {
    Acquired,
    Retry,
    GiveUp,
}

pub fn acquire_decision(acquired: bool, handoff: bool, attempt: u32, max_attempts: u32) -> AcquireDecision {
    if acquired {
        AcquireDecision::Acquired
    } else if handoff && attempt + 1 < max_attempts {
        AcquireDecision::Retry
    } else {
        AcquireDecision::GiveUp
    }
}

/// Batas ukuran log sebelum dirotasi ke `hotspot.log.old` (satu
/// generasi). Aplikasi autostart jalan berbulan-bulan; log tidak
/// boleh tumbuh tanpa batas di disk laptop uji.
pub const LOG_MAX_BYTES: u64 = 1_000_000;

/// Penulis log file append-only dengan timestamp + PID per baris.
/// Kegagalan menulis log tidak pernah menggagalkan operasi hotspot:
/// pemanggil menerima `Err` untuk ditampilkan, bukan panic.
///
/// Baris ditulis sebagai SATU `write_all` di bawah kunci bersama
/// antar-clone: sebelumnya `writeln!` tanpa kunci dari thread
/// worker/DHCP/NAT (dan kadang dua proses) saling menyela di
/// tengah baris — log lapangan 31 Des penuh baris garbled
/// `[[[2026-...` dan baris kunci (GUI mulai instance kedua)
/// hilang, sehingga proses ganda tidak bisa dibuktikan dari log.
/// Tag PID membuat dua proses/runtime langsung terlihat.
#[derive(Debug, Clone)]
pub struct Logger {
    path: PathBuf,
    lock: std::sync::Arc<std::sync::Mutex<()>>,
}

impl Logger {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: std::sync::Arc::new(std::sync::Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn log_at(&self, timestamp: &str, message: &str) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("gagal membuat folder log: {e}"))?;
            }
        }
        // Kunci selama rotasi + tulis: rotasi thread lain tidak
        // boleh me-rename file di tengah penulisan baris ini.
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.rotate_if_needed();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("gagal membuka log {}: {e}", self.path.display()))?;
        let line = format!("[{timestamp}] [pid {}] {message}\n", std::process::id());
        file.write_all(line.as_bytes())
            .map_err(|e| format!("gagal menulis log: {e}"))
    }

    /// Log dengan timestamp UTC saat ini (jalur non-Windows/tes).
    pub fn log(&self, message: &str) -> Result<(), String> {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.log_at(&format_timestamp_utc(secs), message)
    }

    fn rotate_if_needed(&self) {
        let too_big = std::fs::metadata(&self.path)
            .map(|m| m.len() >= LOG_MAX_BYTES)
            .unwrap_or(false);
        if too_big {
            let old = self.path.with_extension("log.old");
            let _ = std::fs::rename(&self.path, old);
        }
    }
}

/// Gabungkan indeks ICS lama dari start baru dengan yang sudah
/// tersimpan. Skenario: start pertama menggantikan sharing keluarga
/// (old = keluarga), app/reboot mati sebelum stop, start kedua
/// membaca sharing kita sendiri sebagai "lama" sehingga outcome-nya
/// None — restore ke keluarga tidak boleh hilang karenanya.
/// Hasil yang sama persis dengan pasangan terpasang kita sendiri
/// bukan restore yang valid dan dibuang.
pub fn merge_old_ics(
    previous: Option<(u32, u32)>,
    outcome_old: Option<(u32, u32)>,
    installed_pair: (u32, u32),
) -> Option<(u32, u32)> {
    outcome_old
        .or(previous)
        .filter(|&pair| pair != installed_pair)
}

/// Interval cek upstream/ICS berkala saat hotspot jalan (detik).
/// Upstream voucher putus tidak mematikan hotspot; ICS dicoba lagi
/// dengan interval ini sampai upstream kembali.
pub const UPSTREAM_CHECK_SECS: u64 = 30;
/// Interval refresh status/klien di GUI (detik).
pub const REFRESH_SECS: u64 = 5;

/// Keputusan cek berkala upstream/ICS. Murni supaya bisa diuji
/// tanpa Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// Hotspot tidak jalan: tidak ada yang dicek.
    NotRunning,
    /// Semua sehat.
    Ok,
    /// Upstream putus: hotspot tetap nyala, status menampilkan
    /// upstream putus, jangan sentuh ICS (tidak ada yang di-share).
    UpstreamDown,
    /// Upstream hidup tapi sharing ICS kita hilang: pasang lagi.
    ReenableIcs,
    /// Hotspot mati di luar aplikasi (mis. dimatikan Windows/user
    /// lain): laporkan, jangan start ulang diam-diam.
    HotspotDown,
}

/// `sharing_active`: `None` bila status sharing tidak terbaca
/// (error COM) — jangan menebak, jangan memasang ulang membabi buta.
pub fn decide_retry(
    running: bool,
    hotspot_active: bool,
    upstream_up: bool,
    sharing_active: Option<bool>,
) -> RetryDecision {
    if !running {
        return RetryDecision::NotRunning;
    }
    if !hotspot_active {
        return RetryDecision::HotspotDown;
    }
    if !upstream_up {
        return RetryDecision::UpstreamDown;
    }
    match sharing_active {
        Some(true) => RetryDecision::Ok,
        Some(false) => RetryDecision::ReenableIcs,
        None => RetryDecision::Ok,
    }
}

/// Adapter kandidat upstream sebagaimana dilihat pemilih GUI.
/// (Cerminan minimal `win::AdapterInfo` supaya keputusan murni ini
/// tidak bergantung modul Windows.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterChoice {
    pub name: String,
    pub description: String,
    pub index: u32,
    pub is_up: bool,
    pub is_hosted_virtual: bool,
}

fn looks_like_wifi(a: &AdapterChoice) -> bool {
    let name = a.name.to_lowercase();
    let desc = a.description.to_lowercase();
    name.contains("wi-fi")
        || name.contains("wifi")
        || name.contains("wireless")
        || desc.contains("wireless")
        || desc.contains("wi-fi")
        || desc.contains("centrino")
}

/// Pilih upstream: nama konfigurasi bila ada dan ditemukan (dan
/// bukan adapter virtual hosted); bila tidak ada nama, utamakan
/// Wi-Fi yang up, lalu adapter non-virtual apa pun yang up, lalu
/// Wi-Fi yang down (start akan gagal jelas di ICS, tapi pilihan
/// tampilannya benar). Adapter virtual hosted tidak pernah dipilih.
pub fn pick_upstream<'a>(
    adapters: &'a [AdapterChoice],
    configured_name: Option<&str>,
) -> Option<&'a AdapterChoice> {
    let candidates: Vec<&AdapterChoice> =
        adapters.iter().filter(|a| !a.is_hosted_virtual).collect();
    if let Some(name) = configured_name.filter(|n| !n.is_empty()) {
        if let Some(found) = candidates
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(name))
        {
            return Some(found);
        }
        // Nama konfigurasi tidak ditemukan: jangan diam-diam memilih
        // adapter lain (bisa jadi Ethernet keluarga yang salah).
        return None;
    }
    candidates
        .iter()
        .find(|a| a.is_up && looks_like_wifi(a))
        .or_else(|| candidates.iter().find(|a| a.is_up))
        .or_else(|| candidates.iter().find(|a| looks_like_wifi(a)))
        .or_else(|| candidates.first())
        .copied()
}

/// Validasi form GUI sebelum menyentuh API Windows: pesan error
/// inline per field. `Ok(())` berarti boleh Start.
pub fn validate_form(ssid: &str, passphrase: &str) -> Result<(), String> {
    validate_ssid(ssid).map_err(|e| e.to_string())?;
    validate_passphrase(passphrase).map_err(|e| e.to_string())
}

/// Subnet hotspot untuk menyaring ARP: dari alamat adapter hosted
/// bila terbaca, selain itu subnet ICS bawaan Windows
/// 192.168.137.0/24.
pub fn hotspot_subnet(adapter_subnet: Option<Ipv4Subnet>) -> Ipv4Subnet {
    adapter_subnet.unwrap_or_else(|| {
        Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 0), 24)
            .expect("subnet ICS bawaan selalu valid")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("hotspot-repeater-state-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn message_time_label_splits_date_and_time() {
        assert_eq!(
            message_time_label("2027-01-01 10:16:10"),
            "2027-01-01\r\n10:16:10"
        );
        assert_eq!(message_time_label(""), "");
        assert_eq!(message_time_label("tanpa-spasi"), "tanpa-spasi");
    }

    #[test]
    fn app_data_dir_prefers_appdata() {
        assert_eq!(
            app_data_dir(Some(r"C:\Users\Syahril\AppData\Roaming"), Some("/home/x")),
            PathBuf::from(r"C:\Users\Syahril\AppData\Roaming").join("HotspotRepeater")
        );
        assert_eq!(
            app_data_dir(None, Some("/home/x")),
            PathBuf::from("/home/x/.local/share/HotspotRepeater")
        );
        assert_eq!(app_data_dir(Some(""), None), PathBuf::from("HotspotRepeater"));
    }

    #[test]
    fn resolve_data_dir_prefers_programdata_after_migration() {
        // Belum migrasi: AppData legacy, perilaku lama utuh.
        assert_eq!(
            resolve_data_dir(
                Some(r"C:\ProgramData"),
                Some(r"C:\Users\Syahril\AppData\Roaming"),
                None,
                false,
            ),
            PathBuf::from(r"C:\Users\Syahril\AppData\Roaming")
                .join("HotspotRepeater")
        );
        // Sesudah service install memigrasi config: semua proses
        // (GUI/CLI/service) sepakat di ProgramData.
        assert_eq!(
            resolve_data_dir(
                Some(r"C:\ProgramData"),
                Some(r"C:\Users\Syahril\AppData\Roaming"),
                None,
                true,
            ),
            PathBuf::from(r"C:\ProgramData").join("HotspotRepeater")
        );
        assert_eq!(
            program_data_dir(None),
            PathBuf::from(r"C:\ProgramData").join("HotspotRepeater")
        );
    }

    #[test]
    fn persisted_state_round_trip_and_clear() {
        let dir = temp_dir("round-trip");
        let path = dir.join("state.json");
        assert_eq!(PersistedState::load(&path).unwrap(), None);
        let state = PersistedState {
            mode: Some(Mode::Ics),
            old_ics_indices: Some((7, 9)),
            installed_ics: Some((3, 12)),
            upstream_name: Some("Wi-Fi".into()),
            upstream_idx: Some(3),
            hotspot_idx: Some(12),
            running: true,
        };
        state.save(&path).unwrap();
        assert_eq!(PersistedState::load(&path).unwrap(), Some(state));
        PersistedState::clear(&path).unwrap();
        assert_eq!(PersistedState::load(&path).unwrap(), None);
        // Clear kedua kali bukan error.
        PersistedState::clear(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_is_router_decision() {
        // Runtime Router hidup: selalu Router, apa pun state.
        assert!(stop_is_router(Mode::Ics, Some(Mode::Ics), true, Some((1, 2))));
        // Mode persisten otoritas lintas restart.
        assert!(stop_is_router(Mode::Ics, Some(Mode::Router), false, Some((1, 2))));
        assert!(!stop_is_router(Mode::Router, Some(Mode::Ics), false, None));
        // State lama tanpa mode.
        assert!(stop_is_router(Mode::Router, None, false, None));
        assert!(!stop_is_router(Mode::Router, None, false, Some((1, 2))));
        assert!(!stop_is_router(Mode::Ics, None, false, None));
    }

    #[test]
    fn orphan_recovery_decision() {
        // Kasus nyangkut: radio Started, state kita running
        // Router, runtime proses ini tidak ada -> pulihkan.
        assert!(orphan_recovery_needed(true, true, Some(Mode::Router), false));
        // Runtime hidup di proses ini: sehat, jangan restart.
        assert!(!orphan_recovery_needed(true, true, Some(Mode::Router), true));
        // Radio mati: bukan nyangkut (auto-start yang menangani).
        assert!(!orphan_recovery_needed(false, true, Some(Mode::Router), false));
        // Tanpa bukti state kita (mis. MyPublicWiFi ori): jangan sentuh.
        assert!(!orphan_recovery_needed(true, false, Some(Mode::Router), false));
        assert!(!orphan_recovery_needed(true, true, None, false));
        // ICS selamat restart app lewat service Windows.
        assert!(!orphan_recovery_needed(true, true, Some(Mode::Ics), false));
    }

    #[test]
    fn recovery_decision_covers_radio_off() {
        use RecoveryKind::*;
        // Radio nyangkut: pulihkan walau auto_start mati.
        assert_eq!(
            recovery_needed(true, true, Some(Mode::Router), false, false),
            Some(OrphanRadio)
        );
        // Radio mati + state running + auto_start: Start bersih
        // (pola deploy/reboot, GUI tidak boleh idle).
        assert_eq!(
            recovery_needed(false, true, Some(Mode::Router), false, true),
            Some(RadioOff)
        );
        // Radio mati tanpa auto_start: hormati config.
        assert_eq!(
            recovery_needed(false, true, Some(Mode::Router), false, false),
            None
        );
        // Stop bersih menghapus running: tidak dinyalakan lagi.
        assert_eq!(
            recovery_needed(false, false, Some(Mode::Router), false, true),
            None
        );
        // Runtime hidup / mode ICS / tanpa bukti state: jangan sentuh.
        assert_eq!(
            recovery_needed(true, true, Some(Mode::Router), true, true),
            None
        );
        assert_eq!(
            recovery_needed(false, true, Some(Mode::Ics), false, true),
            None
        );
        assert_eq!(recovery_needed(false, true, None, false, true), None);
    }

    #[test]
    fn start_stop_locked_during_recovery() {
        // Snapshot pertama belum datang: pemulihan orphan launch
        // bisa sedang berjalan di worker, tombol harus terkunci.
        assert!(start_stop_locked(false, false, false));
        // Perintah Start/Stop manual sedang jalan (busy).
        assert!(start_stop_locked(true, true, false));
        // Pemulihan orphan otomatis berjalan/menunggu retry.
        assert!(start_stop_locked(true, false, true));
        // Keadaan normal sesudah snapshot: tombol bebas.
        assert!(!start_stop_locked(true, false, false));
    }

    #[test]
    fn persisted_state_corrupt_is_error() {
        let dir = temp_dir("corrupt");
        let path = dir.join("state.json");
        std::fs::write(&path, "{rusak").unwrap();
        assert!(PersistedState::load(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_state_partial_json_defaults() {
        let dir = temp_dir("partial");
        let path = dir.join("state.json");
        std::fs::write(&path, r#"{"old_ics_indices":[7,9]}"#).unwrap();
        let state = PersistedState::load(&path).unwrap().unwrap();
        assert_eq!(state.old_ics_indices, Some((7, 9)));
        assert!(!state.running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_quarantine_path_avoids_existing() {
        let state = PathBuf::from("/data/HotspotRepeater/state.json");
        assert_eq!(
            corrupt_quarantine_path(&state, |_| false),
            PathBuf::from("/data/HotspotRepeater/state.json.corrupt")
        );
        let existing = [
            PathBuf::from("/data/HotspotRepeater/state.json.corrupt"),
            PathBuf::from("/data/HotspotRepeater/state.json.corrupt.1"),
        ];
        assert_eq!(
            corrupt_quarantine_path(&state, |p| existing.iter().any(|e| e == p)),
            PathBuf::from("/data/HotspotRepeater/state.json.corrupt.2")
        );
    }

    #[test]
    fn unresolved_quarantine_detected_until_resolved() {
        let names = vec![
            "config.json".to_string(),
            "state.json.corrupt.resolved".to_string(),
        ];
        assert_eq!(unresolved_quarantine_name(&names), None);
        let names = vec![
            "state.json".to_string(),
            "state.json.corrupt.1".to_string(),
            "state.json.corrupt".to_string(),
        ];
        assert_eq!(
            unresolved_quarantine_name(&names),
            Some("state.json.corrupt".to_string())
        );
    }

    #[test]
    fn reload_action_dirty_never_adopts_disk() {
        use ReloadAction::*;
        // Save gagal, disk absen/lama: retry save, bukan adopsi.
        assert_eq!(reload_action(true, false, false, true, false, false), RetrySave);
        // Disk berubah eksternal selagi dirty: simpan kita + warning.
        assert_eq!(reload_action(true, false, false, false, false, false), RetrySaveOverExternal);
        // Disk sudah sama dengan memori: dirty selesai.
        assert_eq!(reload_action(true, false, true, false, false, false), KeepMemory);
        // Korup selagi dirty: karantina dulu, baru simpan.
        assert_eq!(reload_action(true, true, false, false, true, false), QuarantineThenRetrySave);
        // Tidak dirty: adopsi perubahan eksternal, korup dikarantina.
        assert_eq!(reload_action(false, false, false, true, false, false), AdoptDisk);
        assert_eq!(reload_action(false, false, true, true, false, false), KeepMemory);
        assert_eq!(reload_action(false, true, false, false, false, false), QuarantineCorrupt);
        // Terblokir karantina + disk absen (file dikarantina saat
        // hotspot menyala): jangan adopsi ketiadaan menimpa
        // running/restore in-memory.
        assert_eq!(reload_action(false, false, false, false, true, true), KeepMemory);
        // Terblokir tapi disk berisi state valid: tetap adopsi.
        assert_eq!(reload_action(false, false, false, false, true, false), AdoptDisk);
        // Tidak terblokir + disk absen (CLI stop selesai): adopsi.
        assert_eq!(reload_action(false, false, false, false, false, true), AdoptDisk);
    }

    #[test]
    fn block_sync_both_directions() {
        use BlockSync::*;
        // CLI mengarantina saat GUI terbuka: GUI ikut memblokir.
        assert_eq!(block_sync_action(true, false, false), Block);
        assert_eq!(block_sync_action(false, false, true), Block);
        // CLI menyelesaikan + start valid: blokir basi dibuka.
        assert_eq!(block_sync_action(false, true, false), Unblock);
        // Masih ada karantina / file masih korup: tetap blokir.
        assert_eq!(block_sync_action(true, true, false), KeepBlocked);
        assert_eq!(block_sync_action(false, true, true), KeepBlocked);
        assert_eq!(block_sync_action(false, false, false), KeepUnblocked);
    }

    #[test]
    fn should_quarantine_only_current_corrupt_file() {
        assert!(should_quarantine(true, true));
        assert!(!should_quarantine(true, false));
        assert!(!should_quarantine(false, true));
    }

    #[test]
    fn acquire_decision_retries_only_for_handoff() {
        use AcquireDecision::*;
        assert_eq!(acquire_decision(true, false, 0, 40), Acquired);
        assert_eq!(acquire_decision(true, true, 39, 40), Acquired);
        // Manual: instance kedua langsung menyerah/fokus.
        assert_eq!(acquire_decision(false, false, 0, 40), GiveUp);
        // Handoff restart-as-admin: retry sampai batas.
        assert_eq!(acquire_decision(false, true, 0, 40), Retry);
        assert_eq!(acquire_decision(false, true, 38, 40), Retry);
        assert_eq!(acquire_decision(false, true, 39, 40), GiveUp);
    }

    #[test]
    fn timestamp_formats() {
        assert_eq!(format_timestamp(2026, 12, 30, 19, 5, 7), "2026-12-30 19:05:07");
        assert_eq!(format_timestamp_utc(0), "1970-01-01 00:00:00Z");
        // 2026-12-30 12:05:07 UTC.
        assert_eq!(format_timestamp_utc(1_798_632_307), "2026-12-30 12:05:07Z");
        // Tahun kabisat: 2024-02-29 23:59:59 UTC.
        assert_eq!(format_timestamp_utc(1_709_251_199), "2024-02-29 23:59:59Z");
    }

    #[test]
    fn logger_appends_with_timestamp() {
        let dir = temp_dir("log");
        let logger = Logger::new(dir.join("sub").join("hotspot.log"));
        logger.log_at("2026-12-30 19:05:07", "start mulai").unwrap();
        logger.log_at("2026-12-30 19:05:12", "start sukses").unwrap();
        let text = std::fs::read_to_string(logger.path()).unwrap();
        let pid = std::process::id();
        assert_eq!(
            text,
            format!(
                "[2026-12-30 19:05:07] [pid {pid}] start mulai\n\
                 [2026-12-30 19:05:12] [pid {pid}] start sukses\n"
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logger_concurrent_lines_stay_intact() {
        // Thread worker/DHCP/NAT menulis bersamaan: tiap baris
        // harus utuh, tidak saling menyela di tengah (log garbled
        // lapangan 31 Des menghilangkan bukti proses ganda).
        let dir = temp_dir("log-concurrent");
        let logger = Logger::new(dir.join("hotspot.log"));
        let mut handles = Vec::new();
        for t in 0..8 {
            let logger = logger.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..50 {
                    logger
                        .log_at("2026-12-31 06:00:00", &format!("thread-{t} baris-{i}"))
                        .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let text = std::fs::read_to_string(logger.path()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 400);
        for line in lines {
            assert!(
                line.starts_with("[2026-12-31 06:00:00] [pid ")
                    && line.contains("] thread-")
                    && line.contains(" baris-"),
                "baris garbled: {line}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_old_ics_keeps_family_restore_across_restart() {
        // Start kedua sesudah crash: outcome None, restore lama utuh.
        assert_eq!(merge_old_ics(Some((7, 9)), None, (3, 12)), Some((7, 9)));
        // Start baru menggantikan sharing lain: outcome menang.
        assert_eq!(merge_old_ics(Some((7, 9)), Some((5, 6)), (3, 12)), Some((5, 6)));
        // Restore yang sama dengan pasangan kita sendiri dibuang.
        assert_eq!(merge_old_ics(Some((3, 12)), None, (3, 12)), None);
        assert_eq!(merge_old_ics(None, None, (3, 12)), None);
    }

    #[test]
    fn retry_decisions() {
        use RetryDecision::*;
        assert_eq!(decide_retry(false, false, false, None), NotRunning);
        assert_eq!(decide_retry(true, false, true, Some(true)), HotspotDown);
        assert_eq!(decide_retry(true, true, false, Some(true)), UpstreamDown);
        assert_eq!(decide_retry(true, true, false, Some(false)), UpstreamDown);
        assert_eq!(decide_retry(true, true, true, Some(false)), ReenableIcs);
        assert_eq!(decide_retry(true, true, true, Some(true)), Ok);
        // Sharing tak terbaca: jangan pasang ulang membabi buta.
        assert_eq!(decide_retry(true, true, true, None), Ok);
    }

    fn adapter(name: &str, desc: &str, index: u32, up: bool, hosted: bool) -> AdapterChoice {
        AdapterChoice {
            name: name.into(),
            description: desc.into(),
            index,
            is_up: up,
            is_hosted_virtual: hosted,
        }
    }

    #[test]
    fn pick_upstream_prefers_wifi_up_and_excludes_hosted() {
        let adapters = vec![
            adapter("Ethernet", "Realtek PCIe", 5, true, false),
            adapter("Local Area Connection* 2", "Microsoft Hosted Network Virtual Adapter", 12, true, true),
            adapter("Wi-Fi", "Intel(R) Centrino(R) Wireless-N 1000", 3, true, false),
        ];
        assert_eq!(pick_upstream(&adapters, None).unwrap().index, 3);
        // Nama konfigurasi menang walau bukan Wi-Fi.
        assert_eq!(pick_upstream(&adapters, Some("ethernet")).unwrap().index, 5);
        // Nama konfigurasi hilang: None, bukan pilih diam-diam.
        assert_eq!(pick_upstream(&adapters, Some("Wi-Fi 2")), None);
        // Nama konfigurasi menunjuk adapter hosted: ditolak.
        assert_eq!(pick_upstream(&adapters, Some("Local Area Connection* 2")), None);
    }

    #[test]
    fn pick_upstream_fallbacks() {
        // Wi-Fi down, Ethernet up: Ethernet.
        let adapters = vec![
            adapter("Wi-Fi", "Centrino Wireless", 3, false, false),
            adapter("Ethernet", "Realtek", 5, true, false),
        ];
        assert_eq!(pick_upstream(&adapters, None).unwrap().index, 5);
        // Semua down: Wi-Fi tetap ditampilkan sebagai pilihan.
        let adapters = vec![
            adapter("Ethernet", "Realtek", 5, false, false),
            adapter("Wi-Fi", "Centrino Wireless", 3, false, false),
        ];
        assert_eq!(pick_upstream(&adapters, None).unwrap().index, 3);
        // Hanya adapter hosted: tidak ada pilihan.
        let adapters = vec![adapter("LAC* 2", "Hosted", 12, true, true)];
        assert_eq!(pick_upstream(&adapters, None), None);
    }

    #[test]
    fn validate_form_rejects_before_windows() {
        assert!(validate_form("Rumah", "password123").is_ok());
        assert!(validate_form(&"a".repeat(33), "password123").is_err());
        assert!(validate_form("Rumah", "pendek").is_err());
        assert!(validate_form("", "password123").is_err());
    }

    #[test]
    fn hotspot_subnet_fallback_is_ics_default() {
        let subnet = hotspot_subnet(None);
        assert_eq!(subnet.network(), Ipv4Addr::new(192, 168, 137, 0));
        assert_eq!(subnet.prefix(), 24);
        let known = Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 1), 24).unwrap();
        assert_eq!(hotspot_subnet(Some(known)), known);
    }
}
