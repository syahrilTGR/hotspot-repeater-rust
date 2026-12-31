//! Perintah CLI `service ...` dan `update <exe-baru>` (fitur 6):
//! migrasi AppData -> ProgramData, pasang/hapus/start/stop
//! Windows Service, dan deploy swap exe minim jeda.
//!
//! Deploy `update` jujur soal jeda: staging + validasi exe baru
//! terjadi sebelum service disentuh, radio tetap broadcast
//! selama service berhenti (prepare-update), lalu service baru
//! memulihkan orphan dengan Stop+Start bersih. Klien sempat
//! reassociate dan mapping NAT lama hilang; jeda nol mustahil
//! dengan satu runtime, ini jeda minimumnya. Verifikasi gagal
//! sesudah swap = rollback otomatis ke exe `.old`.

use crate::core::config::Config;
use crate::core::control::{ControlRequest, ControlResponse};
use crate::core::hotspot::WinError;
use crate::core::service_mode::{
    backup_path, icacls_lock_arg_sets, parse_service_binary_path,
    pipe_owner_from_status, plan_migration,
    staging_path, MigrationAction, RuntimeOwner, ServiceAction,
    MIGRATION_FILES, WINDIVERT_FILES,
};
use crate::core::state::AppPaths;
use crate::win::control::send_control;
use crate::win::{autostart_installed, install_autostart, remove_autostart, run_quiet};
use std::path::{Path, PathBuf};
use std::time::Duration;

const CONTROL_TIMEOUT: Duration = Duration::from_secs(120);

fn control(request: ControlRequest) -> Result<Option<ControlResponse>, WinError> {
    send_control(request, CONTROL_TIMEOUT)
}

fn pipe_owner() -> Option<RuntimeOwner> {
    match control(ControlRequest::Status) {
        Ok(Some(response)) => Some(pipe_owner_from_status(
            response.ok,
            &response.body,
        )),
        _ => None,
    }
}

fn wait_for_pipe(seconds: u64) -> bool {
    for _ in 0..seconds {
        if matches!(control(ControlRequest::Status), Ok(Some(_))) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

fn wait_pipe_gone(seconds: u64) -> bool {
    for _ in 0..seconds {
        if matches!(control(ControlRequest::Status), Ok(None)) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

/// Kunci ACL folder data ProgramData; error diteruskan di
/// jalur install (config passphrase tidak boleh tertinggal
/// terbaca Users karena icacls gagal senyap).
fn lock_data_dir(dir: &Path) -> Result<(), WinError> {
    std::fs::create_dir_all(dir).map_err(|e| {
        WinError::new("folder data service", 0, e.to_string())
    })?;
    // Dua pass (folder, lalu isi existing): keduanya wajib
    // sukses, pass kedua yang memberi hak eksplisit ke file
    // hasil migrasi yang sudah ada.
    let has_entries = std::fs::read_dir(dir)
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false);
    for args in icacls_lock_arg_sets(dir, has_entries) {
        let output = run_quiet("icacls.exe", args.iter())
            .map_err(|e| WinError::new("icacls folder data", 0, e.to_string()))?;
        if !output.status.success() {
            return Err(WinError::new(
                "icacls folder data",
                output.status.code().unwrap_or(0) as u32,
                format!(
                    "mengunci ACL {} gagal: {} {}",
                    args.first().map(String::as_str).unwrap_or(""),
                    String::from_utf8_lossy(&output.stdout).trim(),
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
    }
    Ok(())
}

/// Migrasi file AppData user -> ProgramData. Target yang sudah
/// ada tidak pernah ditimpa (ProgramData otoritas sesudah
/// migrasi pertama). Mengembalikan baris laporan per file.
fn migrate_data() -> Result<Vec<String>, WinError> {
    let source = AppPaths::legacy_user();
    let target = AppPaths::for_service();
    let mut report = Vec::new();
    if source.dir == target.dir {
        report.push(format!(
            "data sudah di {} (tidak ada migrasi)",
            target.dir.display()
        ));
        return Ok(report);
    }
    lock_data_dir(&target.dir)?;
    let source_exists: Vec<bool> = MIGRATION_FILES
        .iter()
        .map(|file| source.dir.join(file).exists())
        .collect();
    let target_exists: Vec<bool> = MIGRATION_FILES
        .iter()
        .map(|file| target.dir.join(file).exists())
        .collect();
    let usage_target_exists = target.usage.exists();
    for item in plan_migration(&source_exists, &target_exists) {
        // WAL/SHM hanya bermakna bersama usage.db sumbernya;
        // menempelkannya ke database target yang sudah ada bisa
        // merusak riwayat.
        let wal_of_existing = usage_target_exists
            && (item.file == "usage.db-wal" || item.file == "usage.db-shm");
        match item.action {
            MigrationAction::Copy if !wal_of_existing => {
                let from = source.dir.join(item.file);
                let to = target.dir.join(item.file);
                std::fs::copy(&from, &to).map_err(|e| {
                    WinError::new(
                        "migrasi data service",
                        0,
                        format!(
                            "salin {} -> {} gagal: {e}",
                            from.display(),
                            to.display()
                        ),
                    )
                })?;
                report.push(format!("migrasi {} -> ProgramData", item.file));
            }
            MigrationAction::Copy => {
                report.push(format!(
                    "lewati {} (usage.db ProgramData sudah ada)",
                    item.file
                ));
            }
            MigrationAction::SkipTargetExists => {
                report.push(format!(
                    "lewati {} (sudah ada di ProgramData, tidak ditimpa)",
                    item.file
                ));
            }
            MigrationAction::SkipSourceMissing => {}
        }
    }
    // File hasil salin mewarisi ACL folder yang sudah dikunci;
    // kunci ulang rekursif untuk memastikan.
    lock_data_dir(&target.dir)?;
    report.push(format!(
        "data service: {} (ACL SYSTEM+Administrators saja)",
        target.dir.display()
    ));
    Ok(report)
}

fn install() -> Result<(), WinError> {
    let exe = std::env::current_exe()
        .map_err(|e| WinError::new("service install", 0, e.to_string()))?;
    if let Some(dir) = exe.parent() {
        for file in WINDIVERT_FILES {
            if !dir.join(file).exists() {
                println!(
                    "PERINGATAN: {file} tidak ada di samping exe ({}); \
                     Mode Router akan gagal start sampai file itu ada.",
                    dir.display()
                );
            }
        }
    }
    match pipe_owner() {
        Some(RuntimeOwner::Gui) => {
            println!(
                "GUI legacy pemilik runtime terdeteksi; quit dulu \
                 (hotspot berhenti sesaat) untuk migrasi ke service..."
            );
            match control(ControlRequest::Quit)? {
                Some(response) if response.ok => {}
                Some(response) => {
                    return Err(WinError::new(
                        "service install",
                        0,
                        format!("quit GUI legacy gagal: {}", response.body),
                    ))
                }
                None => {}
            }
            if !wait_pipe_gone(30) {
                return Err(WinError::new(
                    "service install",
                    0,
                    "GUI legacy tidak keluar dalam 30 detik; tutup \
                     GUI manual lalu ulangi service install",
                ));
            }
        }
        Some(RuntimeOwner::Service) => {
            println!("Service sudah jalan; memperbarui config service...");
        }
        None => {
            if crate::win::gui_instance_running() {
                return Err(WinError::new(
                    "service install",
                    0,
                    "GUI sedang jalan tapi pipe tidak menjawab;                      tutup GUI manual (Keluar dari tray) lalu                      ulangi service install, supaya migrasi tidak                      balapan dengan GUI legacy",
                ));
            }
        }
    }
    for line in migrate_data()? {
        println!("{line}");
    }
    let existing = crate::win::scm::query_service()?;
    let relocated = existing
        .as_ref()
        .and_then(|info| parse_service_binary_path(&info.binary_path))
        .map(|old| {
            !old.to_string_lossy()
                .eq_ignore_ascii_case(&exe.to_string_lossy())
        })
        .unwrap_or(false);
    let was_alive = existing
        .as_ref()
        .map(|info| info.state.process_alive())
        .unwrap_or(false);
    crate::win::scm::install_service(&exe)?;
    println!(
        "Service HotspotRepeater terpasang: AUTO, LocalSystem, \
         binary \"{}\" --service",
        exe.display()
    );
    // Task logon lama dipertahankan sebagai GUI tray klien
    // (notifikasi), diarahkan ke exe ini. Belum pernah ada task
    // = tidak dibuatkan; `autostart on` yang membuatnya.
    if autostart_installed().unwrap_or(false) {
        install_autostart(&exe)?;
        println!(
            "Task logon HotspotRepeater dipertahankan untuk GUI \
             tray klien (runtime sekarang milik service)."
        );
    } else {
        println!(
            "Task GUI tray tidak ada; GUI dibuka manual, atau \
             `autostart on` untuk service AUTO + GUI tray logon."
        );
    }
    if relocated && was_alive {
        // Binary path berubah selagi proses lama jalan: restart
        // dengan radio dipertahankan supaya exe baru yang
        // benar-benar jalan, bukan proses lama.
        println!(
            "Binary path service berubah; restart service ke exe ini..."
        );
        let _ = control(ControlRequest::PrepareUpdate);
        crate::win::scm::stop_service()?;
    }
    crate::win::scm::start_service()?;
    if !wait_for_pipe(30) {
        return Err(WinError::new(
            "service install",
            0,
            "service start tapi pipe kontrol tidak menjawab dalam \
             30 detik; periksa log di ProgramData\\HotspotRepeater",
        ));
    }
    let paths = AppPaths::for_service();
    let cfg = Config::load(&paths.config).unwrap_or_default();
    if cfg.auto_start_hotspot {
        match control(ControlRequest::Start)? {
            Some(response) if response.ok => {
                println!("Hotspot sehat lewat service:\n{}", response.body);
            }
            Some(response) => {
                return Err(WinError::new(
                    "service install",
                    0,
                    format!(
                        "service terpasang dan jalan, tapi start \
                         hotspot gagal: {}",
                        response.body
                    ),
                ))
            }
            None => {
                return Err(WinError::new(
                    "service install",
                    0,
                    "pipe service hilang sesudah start",
                ))
            }
        }
    } else {
        println!(
            "Service jalan; auto_start_hotspot mati, hotspot \
             menunggu Start manual (GUI/CLI start)."
        );
        if let Some(response) = control(ControlRequest::Status)? {
            println!("{}", response.body);
        }
    }
    println!(
        "Selesai. GUI sekarang klien: menutup GUI tidak \
         mematikan hotspot. Deploy berikutnya: \
         `hotspot-repeater update <exe-baru>`."
    );
    Ok(())
}

fn uninstall() -> Result<(), WinError> {
    if crate::win::scm::query_service()?.is_none() {
        println!("Service HotspotRepeater memang tidak terpasang.");
    } else {
        crate::win::scm::uninstall_service()?;
        println!("Service HotspotRepeater dihentikan dan dihapus.");
    }
    remove_autostart()?;
    println!(
        "Task logon GUI dihapus. Data di ProgramData\\HotspotRepeater \
         dipertahankan (config/state/log/riwayat); GUI manual \
         berikutnya kembali mode legacy membaca config itu."
    );
    Ok(())
}

fn status() -> Result<u8, WinError> {
    match crate::win::scm::query_service()? {
        None => {
            println!("Service HotspotRepeater: tidak terpasang (mode GUI legacy).");
            Ok(1)
        }
        Some(info) => {
            println!(
                "Service HotspotRepeater: {} start={} pid={} akun={}\nbinary={}",
                info.state.name(),
                crate::core::service_mode::start_type_name(info.start_type),
                info.pid,
                info.account,
                info.binary_path
            );
            match control(ControlRequest::Status)? {
                Some(response) => println!("{}", response.body),
                None => println!("pipe kontrol: tidak menjawab"),
            }
            Ok(0)
        }
    }
}

pub fn service_action(action: ServiceAction) -> Result<u8, WinError> {
    match action {
        ServiceAction::Install => install().map(|()| 0),
        ServiceAction::Uninstall => uninstall().map(|()| 0),
        ServiceAction::Start => {
            crate::win::scm::start_service()?;
            if wait_for_pipe(30) {
                if let Some(response) = control(ControlRequest::Status)? {
                    println!("{}", response.body);
                }
            } else {
                println!(
                    "Service RUNNING tapi pipe belum menjawab; \
                     periksa log ProgramData."
                );
            }
            Ok(0)
        }
        ServiceAction::Stop => {
            crate::win::scm::stop_service()?;
            println!(
                "Service berhenti; hotspot dimatikan bersih \
                 (kecuali sesudah prepare-update)."
            );
            Ok(0)
        }
        ServiceAction::Restart => {
            crate::win::scm::stop_service()?;
            crate::win::scm::start_service()?;
            if wait_for_pipe(30) {
                if let Some(response) = control(ControlRequest::Status)? {
                    println!("{}", response.body);
                }
            }
            Ok(0)
        }
        ServiceAction::Status => status(),
    }
}

/// Satu file yang ditukar saat update: staging -> target,
/// target lama -> backup.
struct SwapFile {
    target: PathBuf,
    staging: PathBuf,
    backup: PathBuf,
}

fn swap_in(files: &[SwapFile]) -> Result<(), WinError> {
    for file in files {
        let _ = std::fs::remove_file(&file.backup);
        if file.target.exists() {
            std::fs::rename(&file.target, &file.backup).map_err(|e| {
                WinError::new(
                    "update swap",
                    0,
                    format!(
                        "rename {} -> {} gagal: {e}",
                        file.target.display(),
                        file.backup.display()
                    ),
                )
            })?;
        }
        std::fs::rename(&file.staging, &file.target).map_err(|e| {
            WinError::new(
                "update swap",
                0,
                format!(
                    "rename {} -> {} gagal: {e}",
                    file.staging.display(),
                    file.target.display()
                ),
            )
        })?;
    }
    Ok(())
}

/// Kembalikan backup ke target (rollback). File gagal yang
/// sedang terpasang disimpan sebagai `.failed` untuk diagnosis.
fn swap_back(files: &[SwapFile]) -> Result<(), WinError> {
    for file in files {
        if file.backup.exists() {
            let mut failed = file.target.as_os_str().to_os_string();
            failed.push(".failed");
            let failed = PathBuf::from(failed);
            let _ = std::fs::remove_file(&failed);
            if file.target.exists() {
                let _ = std::fs::rename(&file.target, &failed);
            }
            std::fs::rename(&file.backup, &file.target).map_err(|e| {
                WinError::new(
                    "update rollback",
                    0,
                    format!(
                        "rename {} -> {} gagal: {e}",
                        file.backup.display(),
                        file.target.display()
                    ),
                )
            })?;
        }
    }
    Ok(())
}

pub fn update(
    source: &Path,
    windivert_dir: Option<&Path>,
) -> Result<(), WinError> {
    if !source.is_file() {
        return Err(WinError::new(
            "update",
            0,
            format!("exe baru tidak ditemukan: {}", source.display()),
        ));
    }
    let info = crate::win::scm::query_service()?.ok_or_else(|| {
        WinError::new(
            "update",
            0,
            "service belum terpasang; jalankan `service install` \
             dari exe baru dulu (migrasi pertama), update untuk \
             deploy berikutnya",
        )
    })?;
    let target = parse_service_binary_path(&info.binary_path).ok_or_else(|| {
        WinError::new(
            "update",
            0,
            format!("binary path service tidak terbaca: {}", info.binary_path),
        )
    })?;
    if source
        .to_string_lossy()
        .eq_ignore_ascii_case(&target.to_string_lossy())
    {
        return Err(WinError::new(
            "update",
            0,
            "sumber update sama dengan exe service yang sedang \
             terpasang; salin exe baru ke nama/folder lain dulu",
        ));
    }
    let target_dir = target.parent().ok_or_else(|| {
        WinError::new("update", 0, "folder exe service tidak terbaca")
    })?;
    // Rencana file: exe + WinDivert sepasang bila diminta.
    let mut sources: Vec<(PathBuf, PathBuf)> =
        vec![(source.to_path_buf(), target.clone())];
    if let Some(dir) = windivert_dir {
        for file in WINDIVERT_FILES {
            let from = dir.join(file);
            if !from.is_file() {
                return Err(WinError::new(
                    "update",
                    0,
                    format!("{file} tidak ada di {}", dir.display()),
                ));
            }
            sources.push((from, target_dir.join(file)));
        }
    }
    let files: Vec<SwapFile> = sources
        .iter()
        .map(|(_, target)| SwapFile {
            staging: staging_path(target),
            backup: backup_path(target),
            target: target.clone(),
        })
        .collect();
    // 1) Staging di folder target (rename sevolume saat swap).
    for ((from, _), file) in sources.iter().zip(files.iter()) {
        std::fs::copy(from, &file.staging).map_err(|e| {
            WinError::new(
                "update staging",
                0,
                format!(
                    "salin {} -> {} gagal: {e}",
                    from.display(),
                    file.staging.display()
                ),
            )
        })?;
        println!("staging {}", file.staging.display());
    }
    // 2) Validasi exe baru sebelum service disentuh. Dijalankan
    // dari salinan berekstensi .exe: CreateProcess atas file
    // `.new` tidak dijamin di semua konfigurasi Windows.
    let staging_exe = &files[0].staging;
    let mut validate_name = staging_exe.as_os_str().to_os_string();
    validate_name.push(".validate.exe");
    let validate_exe = PathBuf::from(validate_name);
    std::fs::copy(staging_exe, &validate_exe).map_err(|e| {
        WinError::new("update validasi", 0, e.to_string())
    })?;
    let output = run_quiet(&validate_exe.to_string_lossy(), ["--help"].iter());
    let _ = std::fs::remove_file(&validate_exe);
    let output = output.map_err(|e| {
        WinError::new(
            "update validasi",
            0,
            format!("exe baru tidak bisa dijalankan: {e}"),
        )
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || !stdout.contains("hotspot-repeater") {
        return Err(WinError::new(
            "update validasi",
            output.status.code().unwrap_or(0) as u32,
            "exe baru gagal `--help`; service tidak disentuh",
        ));
    }
    println!("exe baru lolos validasi --help");
    // Keadaan sebelum: verifikasi sesudah wajib selevel ini.
    let before = control(ControlRequest::Status)?;
    let before_healthy = before
        .as_ref()
        .map(|r| r.ok && r.body.contains("keadaan=sehat"))
        .unwrap_or(false);
    if pipe_owner() != Some(RuntimeOwner::Service) {
        return Err(WinError::new(
            "update",
            0,
            "pipe tidak dijawab service (GUI legacy/berhenti?); \
             start service dulu, update tidak menyentuh apa pun",
        ));
    }
    // 3) Jeda mulai di sini: prepare-update, stop, swap, start.
    match control(ControlRequest::PrepareUpdate)? {
        Some(response) if response.ok => println!("{}", response.body),
        Some(response) => {
            return Err(WinError::new(
                "update",
                0,
                format!("prepare-update ditolak: {}", response.body),
            ))
        }
        None => {
            return Err(WinError::new(
                "update",
                0,
                "pipe service hilang sebelum prepare-update",
            ))
        }
    }
    let attempt = (|| -> Result<(), WinError> {
        crate::win::scm::stop_service()?;
        swap_in(&files)?;
        crate::win::scm::start_service()?;
        if !wait_for_pipe(30) {
            return Err(WinError::new(
                "update verifikasi",
                0,
                "service baru start tapi pipe tidak menjawab 30 detik",
            ));
        }
        if !before_healthy {
            // Hotspot memang mati sebelum update: jangan
            // dinyalakan diam-diam oleh deploy. Service baru
            // cukup terbukti menjawab status. (Auto-start
            // config/orphan recovery host tetap berlaku seperti
            // start service biasa.)
            return match control(ControlRequest::Status)? {
                Some(response) => {
                    println!(
                        "service baru jalan; hotspot dibiarkan \
                         seperti sebelum update:\n{}",
                        response.body
                    );
                    Ok(())
                }
                None => Err(WinError::new(
                    "update verifikasi",
                    0,
                    "pipe service baru hilang saat status",
                )),
            };
        }
        match control(ControlRequest::Start)? {
            Some(response) if response.ok => {
                println!("hotspot sehat sesudah update:\n{}", response.body);
                Ok(())
            }
            Some(response) => Err(WinError::new(
                "update verifikasi",
                0,
                format!(
                    "hotspot tidak sehat sesudah update: {}",
                    response.body
                ),
            )),
            None => Err(WinError::new(
                "update verifikasi",
                0,
                "pipe service baru hilang saat Start",
            )),
        }
    })();
    match attempt {
        Ok(()) => {
            println!(
                "Update selesai. Backup exe lama: {} (hapus manual \
                 sesudah yakin). Jeda tadi hanya restart service + \
                 pemulihan radio; SSID tetap broadcast selama swap.",
                files[0].backup.display()
            );
            Ok(())
        }
        Err(e) => {
            println!("Update gagal ({e}); rollback ke exe lama...");
            // Rollback jalur yang sama: prepare-update bila pipe
            // hidup, stop, swap balik, start, start hotspot.
            let _ = control(ControlRequest::PrepareUpdate);
            let rollback = (|| -> Result<(), WinError> {
                crate::win::scm::stop_service()?;
                swap_back(&files)?;
                crate::win::scm::start_service()?;
                if !wait_for_pipe(30) {
                    return Err(WinError::new(
                        "update rollback",
                        0,
                        "service lama start tapi pipe tidak menjawab",
                    ));
                }
                if !before_healthy {
                    return match control(ControlRequest::Status)? {
                        Some(_) => Ok(()),
                        None => Err(WinError::new(
                            "update rollback",
                            0,
                            "pipe hilang saat status rollback",
                        )),
                    };
                }
                match control(ControlRequest::Start)? {
                    Some(response) if response.ok => Ok(()),
                    Some(response) => Err(WinError::new(
                        "update rollback",
                        0,
                        response.body,
                    )),
                    None => Err(WinError::new(
                        "update rollback",
                        0,
                        "pipe hilang saat Start rollback",
                    )),
                }
            })();
            match rollback {
                Ok(()) => Err(WinError::new(
                    "update",
                    0,
                    format!(
                        "update gagal dan sudah rollback ke exe lama \
                         yang sehat: {e}"
                    ),
                )),
                Err(re) => Err(WinError::new(
                    "update",
                    0,
                    format!(
                        "update gagal ({e}) DAN rollback gagal ({re}); \
                         periksa log ProgramData dan status service \
                         manual sekarang"
                    ),
                )),
            }
        }
    }
}
