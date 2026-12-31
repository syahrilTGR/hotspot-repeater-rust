//! Keputusan murni mode Windows Service (fitur 6): nama service,
//! parsing subcommand `service`, rencana migrasi config
//! AppData -> ProgramData, rencana deploy `update`, dan semantik
//! kepemilikan runtime (GUI legacy vs service).
//!
//! Eksekusi SCM-nya di `win::scm` dan host runtime-nya di
//! `win_service`; semua yang bisa diputuskan tanpa Windows ada
//! di sini supaya teruji di Linux.
//!
//! Arsitektur singkat: satu exe yang sama punya tiga peran.
//! `--service` = proses Windows Service (LocalSystem, autostart
//! boot) yang memiliki `Service`/runtime/watchdog + named pipe
//! kontrol. GUI = klien pipe bila service terpasang (menutup GUI
//! tidak mematikan hotspot), pemilik runtime legacy bila service
//! tidak terpasang (perilaku lama tidak berubah). CLI bicara ke
//! pemilik runtime lewat pipe yang sama seperti sebelumnya.

use std::path::{Path, PathBuf};

/// Nama service di SCM. Sama dengan nama task autostart lama
/// (`win::autostart::TASK_NAME`) supaya admin yang mencari
/// "HotspotRepeater" di services.msc / Task Scheduler menemukan
/// keduanya; keduanya memang sengaja hidup berdampingan sesudah
/// migrasi (service = runtime, task = GUI tray saat logon).
pub const SERVICE_NAME: &str = "HotspotRepeater";
pub const SERVICE_DISPLAY_NAME: &str = "Hotspot Repeater";
pub const SERVICE_DESCRIPTION: &str =
    "Hotspot repeater (Hosted Network + Router NAT/DHCP/DNS). \
     Runtime berjalan tanpa GUI; GUI adalah klien kontrol.";

/// Akun service: LocalSystem. Hosted Network, WinDivert, IP
/// statis, dan forwarding butuh hak penuh; akun virtual service
/// tidak terbukti bisa untuk ketiganya di laptop uji.
pub const SERVICE_ACCOUNT: &str = "LocalSystem";

/// Argumen yang membedakan proses service dari GUI/CLI.
pub const SERVICE_ARG: &str = "--service";

/// Nilai `lpBinaryPathName` untuk CreateService: path exe
/// dikutip (bisa mengandung spasi, mis. `D:\Program Files\...`)
/// lalu `--service`. Path Windows tidak boleh mengandung tanda
/// kutip, jadi pengutipan sederhana ini cukup dan persis.
pub fn service_binary_path(exe: &Path) -> String {
    format!("\"{}\" {SERVICE_ARG}", exe.display())
}

/// Kebalikan `service_binary_path`: ambil path exe dari
/// `lpBinaryPathName` hasil QueryServiceConfig (untuk `update`,
/// target swap adalah exe yang ditunjuk SCM, bukan exe CLI yang
/// kebetulan sedang jalan). Menerima bentuk dikutip maupun
/// tidak; argumen sesudah path dibuang.
pub fn parse_service_binary_path(binary_path: &str) -> Option<PathBuf> {
    let text = binary_path.trim();
    if let Some(rest) = text.strip_prefix('"') {
        let end = rest.find('"')?;
        let exe = &rest[..end];
        if exe.is_empty() {
            return None;
        }
        return Some(PathBuf::from(exe));
    }
    // Tanpa kutip: path berakhir di argumen pertama yang diawali
    // '-' atau di akhir string. Path tanpa kutip yang mengandung
    // spasi memang ambigu di SCM; bentuk itu tidak pernah kita
    // tulis, ini hanya toleransi baca.
    let exe = match text.find(" -") {
        Some(idx) => &text[..idx],
        None => text,
    }
    .trim();
    if exe.is_empty() {
        None
    } else {
        Some(PathBuf::from(exe))
    }
}

/// Subcommand `hotspot-repeater service <aksi>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    Install,
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
}

impl ServiceAction {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "install" => Some(Self::Install),
            "uninstall" => Some(Self::Uninstall),
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            "status" => Some(Self::Status),
            _ => None,
        }
    }

    #[allow(dead_code)] // dipakai tes + laporan
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Uninstall => "uninstall",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Status => "status",
        }
    }
}

/// Keadaan service dari `SERVICE_STATUS_PROCESS.dwCurrentState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    Unknown(u32),
}

impl ScmState {
    pub fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Stopped,
            2 => Self::StartPending,
            3 => Self::StopPending,
            4 => Self::Running,
            5 => Self::ContinuePending,
            6 => Self::PausePending,
            7 => Self::Paused,
            other => Self::Unknown(other),
        }
    }

    pub fn name(self) -> String {
        match self {
            Self::Stopped => "STOPPED".into(),
            Self::StartPending => "START_PENDING".into(),
            Self::StopPending => "STOP_PENDING".into(),
            Self::Running => "RUNNING".into(),
            Self::ContinuePending => "CONTINUE_PENDING".into(),
            Self::PausePending => "PAUSE_PENDING".into(),
            Self::Paused => "PAUSED".into(),
            Self::Unknown(code) => format!("UNKNOWN({code})"),
        }
    }

    /// Proses service ada (termasuk transisi): exe terkunci dan
    /// pipe seharusnya menjawab; cleanup langsung dari CLI dalam
    /// keadaan ini bisa berebut runtime.
    pub fn process_alive(self) -> bool {
        !matches!(self, Self::Stopped)
    }
}

/// Nama tipe start SCM (`dwStartType`) untuk laporan CLI.
pub fn start_type_name(code: u32) -> String {
    match code {
        0 => "BOOT".into(),
        1 => "SYSTEM".into(),
        2 => "AUTO".into(),
        3 => "DEMAND".into(),
        4 => "DISABLED".into(),
        other => format!("UNKNOWN({other})"),
    }
}

/// Pemilik runtime yang menjawab pipe kontrol. GUI memakai ini
/// untuk memutuskan jadi klien atau pemilik legacy; CLI `quit`
/// memakai ini untuk memutuskan siapa yang harus keluar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeOwner {
    Gui,
    Service,
}

impl RuntimeOwner {
    #[allow(dead_code)] // dipakai tes + laporan
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gui => "gui",
            Self::Service => "service",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "gui" => Some(Self::Gui),
            "service" => Some(Self::Service),
            _ => None,
        }
    }
}

/// Ambil `owner=...` dari badan balasan status pipe. Tokennya
/// TIDAK di awal baris: baris pertama ringkasan status bentuknya
/// `pid=<pid> versi=<versi> owner=<owner>` (lihat
/// `Service::status_summary`). Probe lama mencari baris yang
/// diawali `owner=`, tidak pernah cocok, lalu menyimpulkan
/// pemiliknya GUI: GUI launch 31 Des masuk mode legacy di
/// samping service sehat dan Start-nya membuat runtime kedua
/// (DHCP/NAT dobel). Token pertama yang cocok yang menang,
/// supaya teks error bebas di baris terakhir tidak menimpa.
pub fn parse_status_owner(body: &str) -> Option<RuntimeOwner> {
    body.split_whitespace()
        .find_map(|token| token.strip_prefix("owner="))
        .and_then(RuntimeOwner::parse)
}

/// Pemilik pipe dari balasan status yang ADA (pipe menjawab).
/// Balasan error / tanpa token owner yang dikenal = pemilik
/// versi lama sebelum token owner ada, yaitu GUI legacy;
/// service saat ini selalu menulis `owner=service`.
pub fn pipe_owner_from_status(ok: bool, body: &str) -> RuntimeOwner {
    if ok {
        parse_status_owner(body).unwrap_or(RuntimeOwner::Gui)
    } else {
        RuntimeOwner::Gui
    }
}

/// GUI jadi klien pipe (tidak memiliki runtime) bila service
/// terpasang, apa pun kata probe pipe, ATAU pipe dijawab
/// service walau SCM bilang tidak terpasang. Service terpasang
/// tidak pernah legacy: GUI legacy yang memiliki runtime akan
/// berebut dengan service yang sedang jalan / nanti start
/// (runtime DHCP/NAT kedua), sedangkan tombol Start GUI klien
/// menyalakan service lewat SCM. Pipe dijawab GUI padahal
/// service terpasang berarti GUI legacy basi / probe meleset;
/// mutex instance tunggal sudah menangani GUI kedua yang
/// sah, jadi di sini klien tetap pilihan aman: perintah GUI
/// masuk ke pemilik pipe yang ada, bukan runtime baru.
pub fn gui_is_remote_client(
    pipe_owner: Option<RuntimeOwner>,
    service_installed: bool,
) -> bool {
    service_installed || pipe_owner == Some(RuntimeOwner::Service)
}

/// File yang dimigrasi AppData user -> ProgramData saat
/// `service install`. Service LocalSystem tidak bisa membaca
/// profil user, jadi config/state/riwayat harus pindah ke
/// ProgramData sebelum service pertama start. Log sengaja tidak
/// dimigrasi: service mulai log baru di ProgramData, log lama
/// tetap di AppData untuk riwayat.
pub const MIGRATION_FILES: &[&str] = &[
    "config.json",
    "config.json.bak",
    "config.json.bak.1",
    "config.json.bak.2",
    "config.json.bak.3",
    "config.json.bak.4",
    "state.json",
    "usage.db",
    "usage.db-wal",
    "usage.db-shm",
    "watchdog-reboot.txt",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationAction {
    /// Sumber ada, target belum: salin.
    Copy,
    /// Target sudah ada: ProgramData adalah otoritas sesudah
    /// migrasi pertama, jangan timpa dengan AppData basi.
    SkipTargetExists,
    /// Sumber tidak ada: tidak ada yang dimigrasi.
    SkipSourceMissing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationItem {
    pub file: &'static str,
    pub action: MigrationAction,
}

/// Rencana migrasi murni dari keberadaan file di kedua folder.
/// `source_exists`/`target_exists` sejajar `MIGRATION_FILES`.
pub fn plan_migration(
    source_exists: &[bool],
    target_exists: &[bool],
) -> Vec<MigrationItem> {
    MIGRATION_FILES
        .iter()
        .enumerate()
        .map(|(i, file)| {
            let source = source_exists.get(i).copied().unwrap_or(false);
            let target = target_exists.get(i).copied().unwrap_or(false);
            let action = if target {
                MigrationAction::SkipTargetExists
            } else if source {
                MigrationAction::Copy
            } else {
                MigrationAction::SkipSourceMissing
            };
            MigrationItem { file, action }
        })
        .collect()
}

/// Rangkaian argumen `icacls` untuk mengunci folder data
/// ProgramData, dijalankan berurutan. Default ProgramData
/// memberi Users hak baca; config.json mengandung passphrase
/// plaintext, jadi pewarisan dicabut dan hanya SYSTEM +
/// Administrators yang full. GUI/CLI memang selalu
/// Administrator (manifest), service SYSTEM: tidak ada pemakai
/// sah lain yang kehilangan akses.
///
/// Dua pass, keduanya SID (bukan nama grup: nama terlokalisasi
/// dan grant nama gagal di lapangan 31 Des, grant SID
/// per file berhasil):
/// 1. Folder saja: `(OI)(CI)F` supaya file BARU mewarisi.
/// 2. Isi yang SUDAH ada (`dir\*`, `/T`): grant `:F` eksplisit
///    tanpa flag pewarisan. Satu pass lama `folder /T` dengan
///    `(OI)(CI)F` mencabut pewarisan file existing tapi grant
///    berflag pewarisan tidak menempel sebagai hak file itu
///    sendiri: config.json hasil migrasi ACL-nya kosong dan
///    Administrator ditolak. Pass 2 dilewati bila folder kosong
///    (wildcard tanpa padanan membuat icacls gagal).
pub fn icacls_lock_arg_sets(
    dir: &Path,
    has_existing_entries: bool,
) -> Vec<Vec<String>> {
    let mut sets = vec![vec![
        dir.display().to_string(),
        "/inheritance:r".into(),
        "/grant:r".into(),
        "*S-1-5-18:(OI)(CI)F".into(),
        "*S-1-5-32-544:(OI)(CI)F".into(),
        "/C".into(),
        "/Q".into(),
    ]];
    if has_existing_entries {
        sets.push(vec![
            format!("{}\\*", dir.display()),
            "/inheritance:r".into(),
            "/grant:r".into(),
            "*S-1-5-18:F".into(),
            "*S-1-5-32-544:F".into(),
            "/T".into(),
            "/C".into(),
            "/Q".into(),
        ]);
    }
    sets
}

/// Langkah deploy `update <exe-baru>` minim jeda. Urutan ini
/// adalah kontraknya: semua yang bisa gagal (salin staging,
/// validasi exe baru) terjadi SEBELUM service disentuh; jeda
/// hanya dari StopService sampai runtime baru sehat. Radio
/// tetap broadcast selama service berhenti (host melepas
/// runtime tanpa force_stop pada jalur prepare-update), lalu
/// pemulihan orphan service baru melakukan Stop+Start bersih,
/// jadi klien sempat reassociate dan NAT mapping lama hilang:
/// jeda nol mustahil dengan satu runtime, ini jeda minimumnya.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // rencana teruji; eksekusi di cli_service::update
pub enum UpdateStep {
    /// Salin exe baru (+ WinDivert bila diminta) ke staging
    /// `.new` di folder target yang sama (rename sevolume).
    StageNewBinary,
    /// Jalankan exe staging `--help`: exe rusak/arsitektur salah
    /// ketahuan sebelum service disentuh.
    ValidateNewBinary,
    /// Pipe `prepare-update`: host menandai exit berikutnya
    /// mempertahankan radio + state running.
    PrepareUpdate,
    StopService,
    /// Rename exe lama -> `.old`, staging -> exe (backup untuk
    /// rollback otomatis bila verifikasi gagal).
    SwapBinary,
    StartService,
    /// Pipe Start (no-op bila pemulihan orphan sudah sehat).
    StartHotspot,
    /// Status harus sehat (atau sama seperti sebelum update).
    VerifyHealthy,
    /// Verifikasi gagal: swap balik `.old`, start lagi.
    Rollback,
}

#[allow(dead_code)]
pub fn update_steps() -> Vec<UpdateStep> {
    use UpdateStep::*;
    vec![
        StageNewBinary,
        ValidateNewBinary,
        PrepareUpdate,
        StopService,
        SwapBinary,
        StartService,
        StartHotspot,
        VerifyHealthy,
        Rollback,
    ]
}

/// Nama staging/backup di samping file target deploy.
pub fn staging_path(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_os_string();
    name.push(".new");
    PathBuf::from(name)
}

pub fn backup_path(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_os_string();
    name.push(".old");
    PathBuf::from(name)
}

/// File WinDivert yang ikut ditukar bila `update --windivert-dir`
/// diberikan. Keduanya wajib sepasang di samping exe.
pub const WINDIVERT_FILES: &[&str] = &["WinDivert.dll", "WinDivert64.sys"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_path_quotes_spaces_and_roundtrips() {
        let exe = Path::new(r"D:\Program Files\Hotspot Repeater\hotspot-repeater.exe");
        let binary = service_binary_path(exe);
        assert_eq!(
            binary,
            r#""D:\Program Files\Hotspot Repeater\hotspot-repeater.exe" --service"#
        );
        assert_eq!(parse_service_binary_path(&binary).unwrap(), exe);
        // Bentuk tanpa kutip / tanpa argumen tetap terbaca.
        assert_eq!(
            parse_service_binary_path(r"C:\Hotspot\hotspot-repeater.exe --service")
                .unwrap(),
            Path::new(r"C:\Hotspot\hotspot-repeater.exe")
        );
        assert_eq!(
            parse_service_binary_path(r"C:\Hotspot\hotspot-repeater.exe").unwrap(),
            Path::new(r"C:\Hotspot\hotspot-repeater.exe")
        );
        assert_eq!(parse_service_binary_path(""), None);
        assert_eq!(parse_service_binary_path("\"\" --service"), None);
    }

    #[test]
    fn service_action_parse() {
        for (text, action) in [
            ("install", ServiceAction::Install),
            ("uninstall", ServiceAction::Uninstall),
            ("start", ServiceAction::Start),
            ("stop", ServiceAction::Stop),
            ("restart", ServiceAction::Restart),
            ("status", ServiceAction::Status),
        ] {
            assert_eq!(ServiceAction::parse(text), Some(action));
            assert_eq!(action.as_str(), text);
        }
        assert_eq!(ServiceAction::parse("pasang"), None);
        assert_eq!(ServiceAction::parse(""), None);
    }

    #[test]
    fn scm_state_codes() {
        assert_eq!(ScmState::from_code(1), ScmState::Stopped);
        assert_eq!(ScmState::from_code(4), ScmState::Running);
        assert_eq!(ScmState::from_code(99), ScmState::Unknown(99));
        assert!(!ScmState::Stopped.process_alive());
        assert!(ScmState::Running.process_alive());
        assert!(ScmState::StopPending.process_alive());
        assert_eq!(start_type_name(2), "AUTO");
        assert_eq!(start_type_name(3), "DEMAND");
    }

    #[test]
    fn status_owner_token_is_mid_line() {
        use RuntimeOwner::*;
        // Bentuk persis baris pertama status_summary di
        // lapangan 31 Des: owner= sesudah pid/versi, bukan di
        // awal baris. Probe lama (strip_prefix per baris)
        // membaca ini sebagai GUI dan GUI jadi legacy di
        // samping service sehat.
        let service_body = "pid=5320 versi=0.1.2 owner=service\n\
                            keadaan=sehat\nradio=Started";
        assert_eq!(parse_status_owner(service_body), Some(Service));
        assert_eq!(pipe_owner_from_status(true, service_body), Service);
        let gui_body = "pid=4660 versi=0.1.2 owner=gui\nkeadaan=sehat";
        assert_eq!(parse_status_owner(gui_body), Some(Gui));
        assert_eq!(pipe_owner_from_status(true, gui_body), Gui);
        // Token di awal baris (format masa depan) tetap terbaca.
        assert_eq!(
            parse_status_owner("owner=service\nkeadaan=sehat"),
            Some(Service)
        );
        // Tanpa token / token asing: tidak dikenal, fallback
        // pemilik lama = GUI.
        assert_eq!(parse_status_owner("keadaan=sehat"), None);
        assert_eq!(parse_status_owner("pid=1 owner=asing"), None);
        assert_eq!(pipe_owner_from_status(true, "keadaan=sehat"), Gui);
        assert_eq!(pipe_owner_from_status(false, service_body), Gui);
        // Teks error bebas sesudah token asli tidak menimpa.
        let with_error = "pid=5320 versi=0.1.2 owner=service\n\
                          error_terakhir=owner=gui disebut di sini";
        assert_eq!(parse_status_owner(with_error), Some(Service));
    }

    #[test]
    fn gui_remote_decision() {
        use RuntimeOwner::*;
        // Service menjawab pipe: GUI klien.
        assert!(gui_is_remote_client(Some(Service), true));
        assert!(gui_is_remote_client(Some(Service), false));
        // Service terpasang tapi berhenti / pipe diam: tetap
        // klien, jangan rebut runtime sebagai GUI legacy.
        assert!(gui_is_remote_client(None, true));
        // Service terpasang tapi probe bilang GUI (GUI legacy
        // basi atau probe meleset, kasus lapangan 31 Des):
        // tetap klien, tidak pernah legacy.
        assert!(gui_is_remote_client(Some(Gui), true));
        // Tanpa service: legacy persis seperti sebelum fitur 6.
        assert!(!gui_is_remote_client(None, false));
        assert!(!gui_is_remote_client(Some(Gui), false));
    }

    #[test]
    fn migration_never_overwrites_programdata() {
        let n = MIGRATION_FILES.len();
        // Migrasi pertama: semua sumber ada, target kosong.
        let plan = plan_migration(&vec![true; n], &vec![false; n]);
        assert!(plan.iter().all(|i| i.action == MigrationAction::Copy));
        // Install ulang: target sudah ada, tidak ditimpa walau
        // AppData masih punya salinan lama.
        let plan = plan_migration(&vec![true; n], &vec![true; n]);
        assert!(plan
            .iter()
            .all(|i| i.action == MigrationAction::SkipTargetExists));
        // Instalasi bersih tanpa AppData: tidak ada yang disalin,
        // service mulai dari config default.
        let plan = plan_migration(&vec![false; n], &vec![false; n]);
        assert!(plan
            .iter()
            .all(|i| i.action == MigrationAction::SkipSourceMissing));
        assert!(MIGRATION_FILES.contains(&"config.json"));
        assert!(MIGRATION_FILES.contains(&"usage.db"));
        assert!(!MIGRATION_FILES.contains(&"hotspot.log"));
    }

    #[test]
    fn icacls_args_lock_to_system_and_admins_by_sid() {
        let dir = Path::new(r"C:\ProgramData\HotspotRepeater");
        let sets = icacls_lock_arg_sets(dir, true);
        assert_eq!(sets.len(), 2);
        // Pass 1 folder: SID + flag pewarisan untuk file baru,
        // tanpa /T (itu yang mengosongkan ACL file existing).
        let folder = &sets[0];
        assert_eq!(folder[0], r"C:\ProgramData\HotspotRepeater");
        assert!(folder.contains(&"/inheritance:r".to_string()));
        assert!(folder.contains(&"*S-1-5-18:(OI)(CI)F".to_string()));
        assert!(folder.contains(&"*S-1-5-32-544:(OI)(CI)F".to_string()));
        assert!(!folder.contains(&"/T".to_string()));
        // Pass 2 isi existing: grant eksplisit :F rekursif,
        // tanpa flag pewarisan.
        let existing = &sets[1];
        assert_eq!(existing[0], r"C:\ProgramData\HotspotRepeater\*");
        assert!(existing.contains(&"/inheritance:r".to_string()));
        assert!(existing.contains(&"*S-1-5-18:F".to_string()));
        assert!(existing.contains(&"*S-1-5-32-544:F".to_string()));
        assert!(existing.contains(&"/T".to_string()));
        assert!(!existing.iter().any(|a| a.contains("(OI)")));
        // Nama grup tidak boleh muncul lagi di pass mana pun.
        for args in &sets {
            assert!(!args.iter().any(|a| a.starts_with("SYSTEM:")));
            assert!(!args.iter().any(|a| a.starts_with("Administrators:")));
            assert!(!args.iter().any(|a| a.contains("Users")));
        }
        // Folder kosong: pass wildcard dilewati.
        assert_eq!(icacls_lock_arg_sets(dir, false).len(), 1);
    }

    #[test]
    fn update_plan_stages_before_touching_service() {
        let steps = update_steps();
        let pos = |s: UpdateStep| steps.iter().position(|x| *x == s).unwrap();
        // Semua persiapan sebelum jeda dimulai.
        assert!(pos(UpdateStep::StageNewBinary) < pos(UpdateStep::StopService));
        assert!(pos(UpdateStep::ValidateNewBinary) < pos(UpdateStep::StopService));
        assert!(pos(UpdateStep::PrepareUpdate) < pos(UpdateStep::StopService));
        assert!(pos(UpdateStep::SwapBinary) > pos(UpdateStep::StopService));
        assert!(pos(UpdateStep::VerifyHealthy) > pos(UpdateStep::StartService));
        assert_eq!(steps.last(), Some(&UpdateStep::Rollback));
        assert_eq!(
            staging_path(Path::new(r"D:\Program Files\hotspot-repeater.exe")),
            PathBuf::from(r"D:\Program Files\hotspot-repeater.exe.new")
        );
        assert_eq!(
            backup_path(Path::new("hotspot-repeater.exe")),
            PathBuf::from("hotspot-repeater.exe.old")
        );
    }
}
