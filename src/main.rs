//! hotspot-repeater: pengganti MyPublicWiFi untuk repeater voucher.
//!
//! Implementasi sendiri berdasarkan perilaku teramati (clean-room):
//! Hosted Network API untuk hotspot, ICS Windows untuk NAT+DHCP,
//! tabel ARP untuk daftar klien. Tanpa driver kernel.
//!
//! Tanpa argumen: GUI native Win32 + tray. `--autostart` (dari Task
//! Scheduler): GUI ke tray (+ nyalakan hotspot bila konfigurasi
//! meminta, mode legacy). `--service`: proses Windows Service
//! LocalSystem pemilik runtime (fitur 6); GUI jadi klien pipe
//! dan menutup GUI tidak mematikan hotspot. Tanpa service
//! terpasang GUI tetap pemilik runtime legacy. Subcommand CLI
//! start/stop/restart/status/quit bicara ke pemilik runtime
//! lewat named pipe kontrol (lihat `core::control`): CLI tidak
//! pernah membuat runtime kedua di prosesnya sendiri. Manifest
//! requireAdministrator tertanam di exe; centang Compatibility
//! tidak perlu.

use std::process::ExitCode;

mod core;
// Implementasi Windows + keputusan murni teruji di Linux.
#[allow(dead_code)]
mod win;
#[cfg(windows)]
mod app;
#[cfg(windows)]
mod cli_service;
#[cfg(windows)]
mod host_control;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod win_service;

#[derive(Debug, PartialEq)]
enum Command {
    Gui { autostart: bool, handoff: bool },
    /// Start dari config tersimpan; --ssid/--key/--upstream
    /// opsional memperbarui config dulu sebelum start.
    Start {
        ssid: Option<String>,
        key: Option<String>,
        upstream: Option<String>,
    },
    Stop,
    Restart,
    Status,
    Quit,
    Clients,
    Autostart { enabled: Option<bool> },
    /// Proses Windows Service (hanya dijalankan SCM).
    ServiceRun,
    Service(core::service_mode::ServiceAction),
    /// API HTTP lokal: token / rotate-token / url.
    Api(core::api::ApiCli),
    /// Deploy swap exe minim jeda lewat service.
    Update {
        source: std::path::PathBuf,
        windivert_dir: Option<std::path::PathBuf>,
    },
    Help,
}

fn usage() -> &'static str {
    "hotspot-repeater - Hotspot Repeater Rust (Hosted Network + Router NAT)\n\
     \n\
     Pemakaian (exe requireAdministrator: UAC dari shortcut/terminal,\n\
     tanpa prompt dari Task Scheduler Highest):\n\
     \x20 hotspot-repeater                 GUI + tray (klien bila service terpasang)\n\
     \x20 hotspot-repeater --autostart     GUI ke tray (legacy: + start bila config meminta)\n\
     \x20 hotspot-repeater start [--ssid <SSID> --key <passphrase>] [--upstream <adapter>]\n\
     \x20 hotspot-repeater stop            Stop hotspot (service/GUI tetap jalan)\n\
     \x20 hotspot-repeater restart         Stop + Start bersih\n\
     \x20 hotspot-repeater status          Keadaan radio/runtime/state\n\
     \x20 hotspot-repeater quit            Stop + keluar pemilik runtime (exe bebas diganti)\n\
     \x20 hotspot-repeater clients\n\
     \x20 hotspot-repeater autostart on|off|status\n\
     \x20 hotspot-repeater service install|uninstall|start|stop|restart|status\n\
     \x20 hotspot-repeater update <exe-baru> [--windivert-dir <folder>]\n\
     \x20 hotspot-repeater api token|rotate-token|url\n\
     \n\
     Service (disarankan): `service install` memigrasi config ke\n\
     %ProgramData%\\HotspotRepeater, memasang service AUTO\n\
     LocalSystem pemilik runtime, GUI jadi klien (tutup GUI =\n\
     hotspot tetap jalan). Deploy: `update <exe-baru>` staging +\n\
     validasi dulu, swap saat service berhenti sebentar (radio\n\
     tetap broadcast), rollback otomatis bila tidak sehat.\n\
     Tanpa service: start/stop/restart/status/quit masuk ke GUI\n\
     pemilik runtime lewat named pipe; start meluncurkan GUI dulu\n\
     bila belum jalan. Hanya sukses bila hotspot terbukti sehat.\n\
     Exit code status: 0 sehat, 1 mati bersih, 2 setengah jadi.\n\
     SSID maks 32 byte. Passphrase WPA2 8-63 karakter.\n\
     Config/state/log: %ProgramData%\\HotspotRepeater\\ sesudah\n\
     service install, selain itu %APPDATA%\\HotspotRepeater\\"
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let mut it = args.iter();
    match it.next().map(|s| s.as_str()) {
        None => Ok(Command::Gui { autostart: false, handoff: false }),
        Some("--autostart" | "--handoff") => {
            // Flag GUI bisa berkombinasi: --autostart --handoff
            // (handoff ditambahkan restart-as-admin ke argumen asal).
            let mut autostart = args.iter().any(|a| a == "--autostart");
            let mut handoff = args.iter().any(|a| a == "--handoff");
            for a in args {
                match a.as_str() {
                    "--autostart" => autostart = true,
                    "--handoff" => handoff = true,
                    other => return Err(format!("argumen tidak dikenal: {other}")),
                }
            }
            Ok(Command::Gui { autostart, handoff })
        }
        Some("--help" | "-h" | "help") => Ok(Command::Help),
        Some("stop") => Ok(Command::Stop),
        Some("restart") => Ok(Command::Restart),
        Some("status") => Ok(Command::Status),
        Some("quit") => Ok(Command::Quit),
        Some("clients") => Ok(Command::Clients),
        Some("--service") => {
            if it.next().is_some() {
                Err("--service tidak menerima argumen lain".into())
            } else {
                Ok(Command::ServiceRun)
            }
        }
        Some("service") => match it.next().map(|s| s.as_str()) {
            Some(action) => core::service_mode::ServiceAction::parse(action)
                .map(Command::Service)
                .ok_or_else(|| {
                    format!(
                        "service: aksi tidak dikenal: {action}                          (install|uninstall|start|stop|restart|status)"
                    )
                }),
            None => Err(
                "service butuh aksi: install|uninstall|start|stop|restart|status"
                    .into(),
            ),
        },
        Some("api") => match it.next().map(|s| s.as_str()) {
            Some(action) => core::api::ApiCli::parse(action)
                .map(Command::Api)
                .ok_or_else(|| {
                    format!("api: aksi tidak dikenal: {action} (token|rotate-token|url)")
                }),
            None => Err("api butuh aksi: token|rotate-token|url".into()),
        },
        Some("update") => {
            let source = it
                .next()
                .cloned()
                .ok_or_else(|| "update butuh path exe baru".to_string())?;
            let mut windivert_dir = None;
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--windivert-dir" => {
                        windivert_dir = Some(
                            it.next()
                                .cloned()
                                .ok_or_else(|| {
                                    "--windivert-dir butuh nilai".to_string()
                                })?,
                        );
                    }
                    other => {
                        return Err(format!(
                            "update: argumen tidak dikenal: {other}"
                        ))
                    }
                }
            }
            Ok(Command::Update {
                source: std::path::PathBuf::from(source),
                windivert_dir: windivert_dir.map(std::path::PathBuf::from),
            })
        }
        Some("autostart") => match it.next().map(|s| s.as_str()) {
            Some("on") => Ok(Command::Autostart { enabled: Some(true) }),
            Some("off") => Ok(Command::Autostart { enabled: Some(false) }),
            Some("status") | None => Ok(Command::Autostart { enabled: None }),
            Some(other) => Err(format!("autostart: argumen tidak dikenal: {other}")),
        },
        Some("start") => {
            let (mut ssid, mut key, mut upstream) = (None, None, None);
            while let Some(a) = it.next() {
                let mut take = |name: &str| -> Result<String, String> {
                    it.next().cloned().ok_or_else(|| format!("{name} butuh nilai"))
                };
                match a.as_str() {
                    "--ssid" => ssid = Some(take("--ssid")?),
                    "--key" => key = Some(take("--key")?),
                    "--upstream" => upstream = Some(take("--upstream")?),
                    other => return Err(format!("argumen tidak dikenal: {other}")),
                }
            }
            // --ssid/--key opsional berpasangan: tanpa keduanya
            // start memakai config tersimpan apa adanya.
            match (&ssid, &key) {
                (Some(ssid), Some(key)) => {
                    core::validate::validate_ssid(ssid).map_err(|e| e.to_string())?;
                    core::validate::validate_passphrase(key)
                        .map_err(|e| e.to_string())?;
                }
                (None, None) => {}
                _ => return Err("--ssid dan --key harus berpasangan".into()),
            }
            Ok(Command::Start { ssid, key, upstream })
        }
        _ => Err(usage().into()),
    }
}

fn main() -> ExitCode {
    install_panic_hook();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if cmd == Command::Help {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }
    #[cfg(windows)]
    {
        match cli::run(cmd) {
            Ok(code) => ExitCode::from(code),
            Err(e) => {
                eprintln!("GAGAL: {e}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
        eprintln!("hotspot-repeater hanya jalan di Windows (Hosted Network + ICS).");
        ExitCode::FAILURE
    }
}

/// Panic tidak boleh hilang senyap: GUI melepas konsol
/// (FreeConsole) sehingga stderr panic tidak terlihat, dan
/// proses yang "tertutup sendiri" sesudah Start tidak
/// meninggalkan bukti apa pun di log (lapangan 31 Des). Hook ini
/// menulis panic + thread + lokasi ke log app yang sama.
fn install_panic_hook() {
    // Proses service menulis log ProgramData yang sama dengan
    // host-nya, bukan AppData profil SYSTEM.
    let paths = if std::env::args().any(|a| a == "--service") {
        core::state::AppPaths::for_service()
    } else {
        core::state::AppPaths::from_env()
    };
    let logger = core::state::Logger::new(paths.log);
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<tanpa nama>");
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<payload panic tidak terbaca>".to_string());
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<lokasi tidak diketahui>".to_string());
        #[cfg(windows)]
        let ts = crate::win::local_timestamp();
        #[cfg(not(windows))]
        let ts = "panic".to_string();
        let _ = logger.log_at(
            &ts,
            &format!("PANIC thread {name} di {location}: {payload}"),
        );
        eprintln!("PANIC thread {name} di {location}: {payload}");
    }));
}

/// CLI kontrol lewat named pipe ke pemilik runtime (service
/// bila terpasang, GUI legacy bila tidak). Start/stop tidak
/// pernah membuat runtime kedua di proses CLI: proses CLI yang
/// keluar akan membunuh runtime-nya sendiri dan meninggalkan
/// radio Started tanpa DHCP/NAT.
#[cfg(windows)]
mod cli {
    use super::Command;
    use crate::core::config::Config;
    use crate::core::control::{health_exit_code, ControlRequest, Health};
    use crate::core::hotspot::WinError;
    use crate::core::service_mode::{pipe_owner_from_status, RuntimeOwner};
    use crate::core::state::{hotspot_subnet, AppPaths};
    use crate::service::Service;
    use crate::win::control::send_control;
    use crate::win::{
        adapter_ipv4_subnet, arp_clients, autostart_installed,
        hosted_adapter_index, WinWlan,
    };
    use std::time::Duration;

    /// Timeout balasan pipe: start/stop bisa belasan detik
    /// (poll adapter, pemulihan), deploy tidak boleh menggantung
    /// selamanya bila worker macet.
    const CONTROL_TIMEOUT: Duration = Duration::from_secs(120);

    pub fn run(cmd: Command) -> Result<u8, WinError> {
        match cmd {
            Command::Gui { autostart, handoff } => {
                crate::app::run_gui(autostart, handoff)
                    .map(|()| 0)
                    .map_err(|e| WinError::new("GUI", 0, e))
            }
            Command::Start { ssid, key, upstream } => {
                start(ssid, key, upstream).map(|()| 0)
            }
            Command::Stop => control_or_cleanup(ControlRequest::Stop).map(|()| 0),
            Command::Restart => restart().map(|()| 0),
            Command::Status => status(),
            Command::Quit => quit().map(|()| 0),
            Command::Clients => clients().map(|()| 0),
            Command::Autostart { enabled } => autostart(enabled).map(|()| 0),
            Command::ServiceRun => {
                crate::win_service::run_service_dispatcher().map(|()| 0)
            }
            Command::Service(action) => {
                crate::cli_service::service_action(action)
            }
            Command::Api(action) => api(action).map(|()| 0),
            Command::Update { source, windivert_dir } => {
                crate::cli_service::update(&source, windivert_dir.as_deref())
                    .map(|()| 0)
            }
            Command::Help => Ok(0),
        }
    }

    /// Path data yang dibaca pemilik runtime: ProgramData bila
    /// service terpasang (walau config migrasi belum ada),
    /// selain itu resolusi env biasa.
    fn effective_paths() -> AppPaths {
        if crate::win::scm::service_installed() {
            AppPaths::for_service()
        } else {
            AppPaths::from_env()
        }
    }

    /// Kirim perintah ke pemilik runtime; `Ok(None)` bila tidak
    /// ada yang mendengarkan pipe.
    fn control(
        request: ControlRequest,
    ) -> Result<Option<crate::core::control::ControlResponse>, WinError> {
        send_control(request, CONTROL_TIMEOUT)
    }

    fn print_response(
        response: crate::core::control::ControlResponse,
    ) -> Result<(), WinError> {
        if response.ok {
            println!("{}", response.body);
            Ok(())
        } else {
            Err(WinError::new("kontrol CLI", 0, response.body))
        }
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

    /// Luncurkan GUI terpisah (autostart ke tray) dari exe yang
    /// sama, jalur legacy tanpa service.
    fn launch_gui() -> Result<(), WinError> {
        let exe = std::env::current_exe()
            .map_err(|e| WinError::new("luncurkan GUI", 0, e.to_string()))?;
        std::process::Command::new(exe)
            .arg("--autostart")
            .spawn()
            .map(|_| ())
            .map_err(|e| WinError::new("luncurkan GUI", 0, e.to_string()))
    }

    /// Tunggu pipe kontrol menjawab status, maks ~60 detik.
    fn wait_for_instance() -> Result<bool, WinError> {
        for _ in 0..60 {
            if control(ControlRequest::Status)?.is_some() {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok(false)
    }

    /// Pastikan pemilik runtime hidup: service terpasang ->
    /// start service; legacy -> luncurkan GUI.
    fn ensure_owner() -> Result<(), WinError> {
        if control(ControlRequest::Status)?.is_some() {
            return Ok(());
        }
        if crate::win::scm::service_installed() {
            println!("Service belum jalan; start service...");
            crate::win::scm::start_service()?;
        } else {
            println!("Instance GUI belum jalan; meluncurkan GUI...");
            launch_gui()?;
        }
        if wait_for_instance()? {
            Ok(())
        } else {
            Err(WinError::new(
                "start CLI",
                0,
                "pemilik runtime diluncurkan tapi pipe kontrol \
                 tidak menjawab dalam 60 detik; periksa log di \
                 folder data HotspotRepeater",
            ))
        }
    }

    fn start(
        ssid: Option<String>,
        key: Option<String>,
        upstream: Option<String>,
    ) -> Result<(), WinError> {
        let paths = effective_paths();
        if ssid.is_some() || upstream.is_some() {
            // Perbarui config pemilik runtime dulu (ProgramData
            // untuk service); pemilik membaca config yang sama
            // saat Start.
            let mut cfg = Config::load(&paths.config).unwrap_or_default();
            if let (Some(ssid), Some(key)) = (ssid, key) {
                cfg.ssid = ssid;
                cfg.passphrase = key;
            }
            if upstream.is_some() {
                cfg.upstream_adapter = upstream;
            }
            cfg.save(&paths.config).map_err(|e| {
                WinError::new("simpan config CLI", 0, e.to_string())
            })?;
        }
        if let Some(response) = control(ControlRequest::Start)? {
            return print_response(response);
        }
        ensure_owner()?;
        // Auto-start pemilik + pemulihan launch mungkin sudah
        // menyalakan hotspot sendiri; Start kedua aman (sehat =
        // no-op OK, belum sehat = start bersih).
        match control(ControlRequest::Start)? {
            Some(response) => print_response(response),
            None => Err(WinError::new(
                "start CLI",
                0,
                "pemilik runtime hilang lagi sebelum Start terkirim",
            )),
        }
    }

    fn restart() -> Result<(), WinError> {
        if let Some(response) = control(ControlRequest::Restart)? {
            return print_response(response);
        }
        // Tidak ada pemilik: restart = start bersih dari config
        // (ensure_owner menyalakan service/GUI dulu).
        start(None, None, None)
    }

    /// Stop tanpa pemilik: cleanup langsung radio/state yatim.
    /// Satu-satunya jalur CLI yang menyentuh Service langsung,
    /// hanya untuk mematikan. Service yang prosesnya hidup tapi
    /// pipe-nya mati TIDAK di-cleanup dari sini (berebut
    /// runtime); error jelas lebih aman.
    fn control_or_cleanup(request: ControlRequest) -> Result<(), WinError> {
        if let Some(response) = control(request)? {
            return print_response(response);
        }
        if let Ok(Some(info)) = crate::win::scm::query_service() {
            if info.state.process_alive() {
                return Err(WinError::new(
                    "kontrol CLI",
                    0,
                    format!(
                        "service {} tapi pipe tidak menjawab; \
                         tidak cleanup langsung supaya tidak berebut \
                         runtime. Periksa log ProgramData, atau \
                         `service restart`.",
                        info.state.name()
                    ),
                ));
            }
        }
        println!("Pemilik runtime tidak jalan; cleanup radio/state langsung...");
        let mut service = Service::new(effective_paths());
        service.stop()?;
        let (_, summary) = service.status_summary();
        println!("{summary}");
        Ok(())
    }

    fn quit() -> Result<(), WinError> {
        match pipe_owner() {
            Some(RuntimeOwner::Service) => {
                // Stop hotspot lewat pipe, lalu hentikan proses
                // service lewat SCM: exe bebas diganti, sama
                // seperti quit legacy. Deploy normal sekarang
                // `update`, quit tetap jalan untuk skrip lama.
                if let Some(response) = control(ControlRequest::Quit)? {
                    print_response(response)?;
                }
                crate::win::scm::stop_service()?;
                println!("Service sudah berhenti; exe bebas diganti.");
                Ok(())
            }
            Some(RuntimeOwner::Gui) => {
                if let Some(response) = control(ControlRequest::Quit)? {
                    print_response(response)?;
                    // Tunggu GUI benar-benar keluar (pipe hilang)
                    // supaya deploy bisa menukar exe.
                    for _ in 0..30 {
                        match control(ControlRequest::Status)? {
                            None => {
                                println!("App sudah keluar; exe bebas diganti.");
                                return Ok(());
                            }
                            Some(r)
                                if !r.ok
                                    && r.body
                                        .contains("worker GUI tidak jalan") =>
                            {
                                println!(
                                    "App sedang keluar; exe bebas diganti."
                                );
                                return Ok(());
                            }
                            Some(_) => {}
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                    return Err(WinError::new(
                        "quit CLI",
                        0,
                        "GUI menjawab quit tapi pipe masih hidup \
                         sesudah 30 detik",
                    ));
                }
                control_or_cleanup(ControlRequest::Quit)
            }
            None => {
                // Pipe mati tapi service hidup: hentikan lewat
                // SCM (host mematikan hotspot bersih).
                if let Ok(Some(info)) = crate::win::scm::query_service() {
                    if info.state.process_alive() {
                        crate::win::scm::stop_service()?;
                        println!(
                            "Service sudah berhenti; exe bebas diganti."
                        );
                        return Ok(());
                    }
                }
                control_or_cleanup(ControlRequest::Quit)
            }
        }
    }

    fn status() -> Result<u8, WinError> {
        if let Some(response) = control(ControlRequest::Status)? {
            if !response.ok {
                return Err(WinError::new("status CLI", 0, response.body));
            }
            println!("{}", response.body);
            let health = if response.body.contains("keadaan=sehat") {
                Health::Healthy
            } else if response.body.contains("keadaan=mati bersih") {
                Health::Stopped
            } else {
                Health::HalfBroken
            };
            return Ok(health_exit_code(health));
        }
        let service_info = crate::win::scm::query_service().ok().flatten();
        match &service_info {
            Some(info) => println!(
                "Pipe kontrol tidak menjawab. Service: {} start={} pid={}",
                info.state.name(),
                crate::core::service_mode::start_type_name(info.start_type),
                info.pid
            ),
            None => println!(
                "Pemilik runtime tidak jalan (pipe kontrol tidak \
                 menjawab, service tidak terpasang)."
            ),
        }
        let mut service = Service::new(effective_paths());
        let (health, summary) = service.status_summary();
        println!("{summary}");
        // Service hidup tapi pipe mati selalu setengah jadi,
        // apa pun kata radio/state.
        if service_info
            .as_ref()
            .map(|info| info.state.process_alive())
            .unwrap_or(false)
        {
            return Ok(health_exit_code(Health::HalfBroken));
        }
        Ok(health_exit_code(health))
    }

    fn autostart(enabled: Option<bool>) -> Result<(), WinError> {
        match enabled {
            None => {
                match crate::win::scm::query_service()? {
                    Some(info) => println!(
                        "Autostart service HotspotRepeater: {} (start={})",
                        info.state.name(),
                        crate::core::service_mode::start_type_name(
                            info.start_type
                        )
                    ),
                    None => println!(
                        "Service HotspotRepeater: tidak terpasang \
                         (mode GUI legacy)"
                    ),
                }
                let installed = autostart_installed()?;
                println!(
                    "Autostart GUI tray (Task Scheduler HotspotRepeater): {}",
                    if installed { "terpasang" } else { "tidak terpasang" }
                );
                Ok(())
            }
            Some(enabled) => {
                // Lewat pipe bila pemilik jalan (cache snapshot
                // GUI ikut segar); langsung bila tidak.
                if let Some(response) =
                    control(ControlRequest::SetAutostart(enabled))?
                {
                    return print_response(response);
                }
                let mut service = Service::new(effective_paths());
                service.set_autostart(enabled)?;
                if let Some(info) = service.snapshot().info {
                    println!("{info}");
                }
                Ok(())
            }
        }
    }

    fn api(action: crate::core::api::ApiCli) -> Result<(), WinError> {
        use crate::core::api::{API_PORT, API_TOKEN_FILE};
        let paths = effective_paths();
        let token_path = paths.dir.join(API_TOKEN_FILE);
        match action {
            crate::core::api::ApiCli::Url => {
                println!("http://127.0.0.1:{API_PORT}/api/v1");
                Ok(())
            }
            crate::core::api::ApiCli::Token => {
                let token = std::fs::read_to_string(&token_path).map_err(|e| {
                    WinError::new(
                        "api token",
                        0,
                        format!(
                            "token belum ada di {} ({e}); token dibuat service saat start, jalankan `service install`/`service start` dulu",
                            token_path.display()
                        ),
                    )
                })?;
                println!("{}", token.trim());
                Ok(())
            }
            crate::core::api::ApiCli::RotateToken => {
                let mut bytes = [0u8; 32];
                let status = unsafe {
                    windows::Win32::Security::Cryptography::BCryptGenRandom(
                        None,
                        &mut bytes,
                        windows::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                    )
                };
                if status.is_err() {
                    return Err(WinError::new("api rotate-token", 0, "BCryptGenRandom gagal"));
                }
                let token: String =
                    bytes.iter().map(|b| format!("{b:02x}")).collect();
                std::fs::create_dir_all(&paths.dir).map_err(|e| {
                    WinError::new("api rotate-token", 0, e.to_string())
                })?;
                // Tulis atomik-ish: file sementara lalu rename,
                // server membaca token tiap request.
                let tmp = paths.dir.join("api-token.txt.tmp");
                std::fs::write(&tmp, format!("{token}\n")).map_err(|e| {
                    WinError::new("api rotate-token", 0, e.to_string())
                })?;
                std::fs::rename(&tmp, &token_path).map_err(|e| {
                    WinError::new("api rotate-token", 0, e.to_string())
                })?;
                println!("Token API diganti; token lama langsung tidak berlaku.");
                println!("{token}");
                Ok(())
            }
        }
    }

    fn clients() -> Result<(), WinError> {
        let mut wlan = WinWlan::new();
        let st = wlan.status_info()?;
        if st.state != 2 {
            println!("Hotspot tidak aktif (state={}).", st.state);
            return Ok(());
        }
        let hotspot_idx = hosted_adapter_index()?.ok_or_else(|| {
            WinError::new("daftar klien", 0, "adapter hotspot tidak ditemukan")
        })?;
        let subnet = hotspot_subnet(adapter_ipv4_subnet(hotspot_idx)?);
        let clients = arp_clients(subnet)?;
        if clients.is_empty() {
            println!("Belum ada klien di tabel ARP subnet hotspot.");
        }
        for c in clients {
            let mac = c
                .mac
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join("-");
            println!("{}  {}", c.ip, mac);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_no_args_is_gui() {
        assert_eq!(
            parse_args(&args(&[])).unwrap(),
            Command::Gui { autostart: false, handoff: false }
        );
        assert_eq!(
            parse_args(&args(&["--autostart"])).unwrap(),
            Command::Gui { autostart: true, handoff: false }
        );
        assert_eq!(
            parse_args(&args(&["--autostart", "--handoff"])).unwrap(),
            Command::Gui { autostart: true, handoff: true }
        );
        assert!(parse_args(&args(&["--autostart", "--aneh"])).is_err());
        assert_eq!(parse_args(&args(&["--help"])).unwrap(), Command::Help);
    }

    #[test]
    fn parse_autostart_subcommand() {
        assert_eq!(
            parse_args(&args(&["autostart", "on"])).unwrap(),
            Command::Autostart { enabled: Some(true) }
        );
        assert_eq!(
            parse_args(&args(&["autostart", "off"])).unwrap(),
            Command::Autostart { enabled: Some(false) }
        );
        assert_eq!(
            parse_args(&args(&["autostart", "status"])).unwrap(),
            Command::Autostart { enabled: None }
        );
        assert!(parse_args(&args(&["autostart", "mungkin"])).is_err());
    }

    #[test]
    fn parse_start_ok() {
        let c = parse_args(&args(&["start", "--ssid", "Rumah", "--key", "password123"])).unwrap();
        assert_eq!(
            c,
            Command::Start {
                ssid: Some("Rumah".into()),
                key: Some("password123".into()),
                upstream: None
            }
        );
    }

    #[test]
    fn parse_start_upstream() {
        let c = parse_args(&args(&[
            "start", "--ssid", "R", "--key", "12345678", "--upstream", "Wi-Fi",
        ]))
        .unwrap();
        assert!(matches!(c, Command::Start { upstream: Some(_), .. }));
    }

    #[test]
    fn parse_start_invalid_ssid_or_key_rejected() {
        // Validasi rinci diuji di core::validate; di sini cukup bukti
        // parse_args benar-benar memanggilnya.
        let long_ssid = "a".repeat(33);
        assert!(parse_args(&args(&[
            "start", "--ssid", &long_ssid, "--key", "password123",
        ]))
        .is_err());
        assert!(parse_args(&args(&[
            "start", "--ssid", "Rumah", "--key", "pendek",
        ]))
        .is_err());
    }

    #[test]
    fn parse_start_from_config_and_control_commands() {
        // Start tanpa argumen = config tersimpan (jalur deploy).
        assert_eq!(
            parse_args(&args(&["start"])).unwrap(),
            Command::Start { ssid: None, key: None, upstream: None }
        );
        assert_eq!(parse_args(&args(&["stop"])).unwrap(), Command::Stop);
        assert_eq!(parse_args(&args(&["restart"])).unwrap(), Command::Restart);
        assert_eq!(parse_args(&args(&["status"])).unwrap(), Command::Status);
        assert_eq!(parse_args(&args(&["quit"])).unwrap(), Command::Quit);
        // --ssid tanpa --key tetap ditolak.
        assert!(parse_args(&args(&["start", "--ssid", "X"])).is_err());
        assert!(parse_args(&args(&["start", "--key", "password123"])).is_err());
    }

    #[test]
    fn parse_service_and_update_commands() {
        use crate::core::service_mode::ServiceAction;
        assert_eq!(parse_args(&args(&["--service"])).unwrap(), Command::ServiceRun);
        assert!(parse_args(&args(&["--service", "extra"])).is_err());
        assert_eq!(
            parse_args(&args(&["service", "install"])).unwrap(),
            Command::Service(ServiceAction::Install)
        );
        assert_eq!(
            parse_args(&args(&["service", "status"])).unwrap(),
            Command::Service(ServiceAction::Status)
        );
        assert!(parse_args(&args(&["service"])).is_err());
        assert!(parse_args(&args(&["service", "pasang"])).is_err());
        assert_eq!(
            parse_args(&args(&["update", r"D:\baru\hotspot-repeater.exe"]))
                .unwrap(),
            Command::Update {
                source: std::path::PathBuf::from(
                    r"D:\baru\hotspot-repeater.exe"
                ),
                windivert_dir: None,
            }
        );
        assert_eq!(
            parse_args(&args(&[
                "update",
                "baru.exe",
                "--windivert-dir",
                r"D:\baru",
            ]))
            .unwrap(),
            Command::Update {
                source: std::path::PathBuf::from("baru.exe"),
                windivert_dir: Some(std::path::PathBuf::from(r"D:\baru")),
            }
        );
        assert!(parse_args(&args(&["update"])).is_err());
        assert!(parse_args(&args(&["update", "baru.exe", "--aneh"])).is_err());
    }

    #[test]
    fn unknown_command_rejected() {
        assert!(parse_args(&args(&["mulai"])).is_err());
    }
}
