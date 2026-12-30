//! hotspot-repeater: pengganti MyPublicWiFi untuk repeater voucher.
//!
//! Implementasi sendiri berdasarkan perilaku teramati (clean-room):
//! Hosted Network API untuk hotspot, ICS Windows untuk NAT+DHCP,
//! tabel ARP untuk daftar klien. Tanpa driver kernel.
//!
//! Tanpa argumen: GUI native Win32 + tray. `--autostart` (dari Task
//! Scheduler): GUI ke tray + nyalakan hotspot bila konfigurasi
//! meminta. Subcommand CLI start/stop/restart/status/quit bicara
//! ke instance GUI pemilik runtime lewat named pipe kontrol
//! (lihat `core::control`): CLI tidak pernah membuat runtime
//! kedua di prosesnya sendiri. Manifest requireAdministrator
//! tertanam di exe; centang Compatibility tidak perlu.

use std::process::ExitCode;

mod core;
// Implementasi Windows + keputusan murni teruji di Linux.
#[allow(dead_code)]
mod win;
#[cfg(windows)]
mod app;
#[cfg(windows)]
mod service;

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
    Help,
}

fn usage() -> &'static str {
    "hotspot-repeater - Hotspot Repeater Rust (Hosted Network + Router NAT)\n\
     \n\
     Pemakaian (exe requireAdministrator: UAC dari shortcut/terminal,\n\
     tanpa prompt dari Task Scheduler Highest):\n\
     \x20 hotspot-repeater                 GUI + tray\n\
     \x20 hotspot-repeater --autostart     GUI ke tray + start bila config meminta\n\
     \x20 hotspot-repeater start [--ssid <SSID> --key <passphrase>] [--upstream <adapter>]\n\
     \x20 hotspot-repeater stop            Stop hotspot (GUI tetap jalan)\n\
     \x20 hotspot-repeater restart         Stop + Start bersih\n\
     \x20 hotspot-repeater status          Keadaan radio/runtime/state\n\
     \x20 hotspot-repeater quit            Stop + keluar app (untuk deploy tukar exe)\n\
     \x20 hotspot-repeater clients\n\
     \x20 hotspot-repeater autostart on|off|status\n\
     \n\
     start/stop/restart/status/quit masuk ke instance GUI pemilik\n\
     runtime lewat named pipe; start meluncurkan GUI dulu bila\n\
     belum jalan dan hanya sukses bila hotspot terbukti sehat.\n\
     Exit code status: 0 sehat, 1 mati bersih, 2 setengah jadi.\n\
     SSID maks 32 byte. Passphrase WPA2 8-63 karakter.\n\
     Config/state/log: %APPDATA%\\HotspotRepeater\\"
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
    let paths = core::state::AppPaths::from_env();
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

/// CLI kontrol lewat named pipe ke instance GUI pemilik runtime.
/// Start/stop tidak pernah membuat runtime kedua di proses CLI:
/// proses CLI yang keluar akan membunuh runtime-nya sendiri dan
/// meninggalkan radio Started tanpa DHCP/NAT.
#[cfg(windows)]
mod cli {
    use super::Command;
    use crate::core::config::Config;
    use crate::core::control::{health_exit_code, ControlRequest, Health};
    use crate::core::hotspot::WinError;
    use crate::core::state::{hotspot_subnet, AppPaths};
    use crate::service::Service;
    use crate::win::control::send_control;
    use crate::win::{
        adapter_ipv4_subnet, arp_clients, autostart_installed, hosted_adapter_index,
        WinWlan,
    };
    use std::time::Duration;

    /// Timeout balasan pipe: start/stop bisa belasan detik
    /// (poll adapter, pemulihan), deploy tidak boleh menggantung
    /// selamanya bila worker macet.
    const CONTROL_TIMEOUT: Duration = Duration::from_secs(120);

    pub fn run(cmd: Command) -> Result<u8, WinError> {
        match cmd {
            Command::Gui { autostart, handoff } => crate::app::run_gui(autostart, handoff)
                .map(|()| 0)
                .map_err(|e| WinError::new("GUI", 0, e)),
            Command::Start { ssid, key, upstream } => {
                start(ssid, key, upstream).map(|()| 0)
            }
            Command::Stop => control_or_cleanup(ControlRequest::Stop).map(|()| 0),
            Command::Restart => restart().map(|()| 0),
            Command::Status => status(),
            Command::Quit => quit().map(|()| 0),
            Command::Clients => clients().map(|()| 0),
            Command::Autostart { enabled } => autostart(enabled).map(|()| 0),
            Command::Help => Ok(0),
        }
    }

    /// Kirim perintah ke instance GUI; `Ok(None)` bila tidak ada
    /// instance yang mendengarkan pipe.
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

    /// Luncurkan GUI terpisah (autostart ke tray) dari exe yang
    /// sama. Manifest requireAdministrator: dari terminal admin/
    /// Task Scheduler Highest tidak ada prompt; dari terminal
    /// biasa Windows memunculkan UAC untuk proses GUI ini.
    fn launch_gui() -> Result<(), WinError> {
        let exe = std::env::current_exe()
            .map_err(|e| WinError::new("luncurkan GUI", 0, e.to_string()))?;
        std::process::Command::new(exe)
            .arg("--autostart")
            .spawn()
            .map(|_| ())
            .map_err(|e| WinError::new("luncurkan GUI", 0, e.to_string()))
    }

    /// Tunggu pipe kontrol menjawab status (GUI baru selesai
    /// launch + pemulihan awal), maks ~60 detik.
    fn wait_for_instance() -> Result<bool, WinError> {
        for _ in 0..60 {
            if control(ControlRequest::Status)?.is_some() {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok(false)
    }

    fn start(
        ssid: Option<String>,
        key: Option<String>,
        upstream: Option<String>,
    ) -> Result<(), WinError> {
        let paths = AppPaths::from_env();
        if ssid.is_some() || upstream.is_some() {
            // Perbarui config tersimpan dulu; GUI/worker membaca
            // config yang sama saat Start.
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
        // Tidak ada instance: luncurkan GUI, tunggu pipe hidup,
        // lalu Start lewat pipe yang sama. CLI tidak membuat
        // runtime sendiri yang mati saat proses ini keluar.
        println!("Instance GUI belum jalan; meluncurkan GUI...");
        launch_gui()?;
        if !wait_for_instance()? {
            return Err(WinError::new(
                "start CLI",
                0,
                "GUI diluncurkan tapi pipe kontrol tidak menjawab dalam 60 detik; \
                 periksa log %APPDATA%\\HotspotRepeater\\hotspot.log",
            ));
        }
        // GUI autostart + pemulihan launch mungkin sudah
        // menyalakan hotspot sendiri; Start kedua dari worker
        // yang sama aman (state running terbukti sehat = OK,
        // belum sehat = start bersih dijalankan).
        match control(ControlRequest::Start)? {
            Some(response) => print_response(response),
            None => Err(WinError::new(
                "start CLI",
                0,
                "instance GUI hilang lagi sebelum Start terkirim",
            )),
        }
    }

    fn restart() -> Result<(), WinError> {
        if let Some(response) = control(ControlRequest::Restart)? {
            return print_response(response);
        }
        // Tidak ada instance: restart = start bersih dari config.
        start(None, None, None)
    }

    /// Stop/Quit tanpa instance: cleanup langsung radio/state
    /// yatim (orphan sesudah proses mati). Ini satu-satunya
    /// jalur CLI yang menyentuh Service langsung, dan hanya
    /// untuk mematikan, tidak pernah menyalakan runtime.
    fn control_or_cleanup(request: ControlRequest) -> Result<(), WinError> {
        if let Some(response) = control(request)? {
            return print_response(response);
        }
        println!("Instance GUI tidak jalan; cleanup radio/state langsung...");
        let mut service = Service::new(AppPaths::from_env());
        service.stop()?;
        let (_, summary) = service.status_summary();
        println!("{summary}");
        Ok(())
    }

    fn quit() -> Result<(), WinError> {
        if let Some(response) = control(ControlRequest::Quit)? {
            print_response(response)?;
            // Tunggu proses GUI benar-benar keluar (pipe hilang)
            // supaya deploy bisa menukar exe tanpa file terkunci.
            for _ in 0..30 {
                match control(ControlRequest::Status)? {
                    None => {
                        println!("App sudah keluar; exe bebas diganti.");
                        return Ok(());
                    }
                    // Worker sudah berhenti, GUI sedang menutup:
                    // pipe menjawab error sampai proses benar-benar
                    // keluar. Itu bukti quit berjalan, bukan macet.
                    Some(r) if !r.ok && r.body.contains("worker GUI tidak jalan") => {
                        println!("App sedang keluar; exe bebas diganti.");
                        return Ok(());
                    }
                    Some(_) => {}
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            return Err(WinError::new(
                "quit CLI",
                0,
                "GUI menjawab quit tapi pipe masih hidup sesudah 30 detik",
            ));
        }
        control_or_cleanup(ControlRequest::Quit)
    }

    fn status() -> Result<u8, WinError> {
        if let Some(response) = control(ControlRequest::Status)? {
            if !response.ok {
                return Err(WinError::new("status CLI", 0, response.body));
            }
            println!("{}", response.body);
            // Exit code dari baris keadaan di badan balasan.
            let health = if response.body.contains("keadaan=sehat") {
                Health::Healthy
            } else if response.body.contains("keadaan=mati bersih") {
                Health::Stopped
            } else {
                Health::HalfBroken
            };
            return Ok(health_exit_code(health));
        }
        // Tanpa instance GUI runtime pasti tidak jalan; radio
        // Started dalam keadaan ini adalah orphan setengah jadi.
        println!("Instance GUI tidak jalan (pipe kontrol tidak menjawab).");
        let mut service = Service::new(AppPaths::from_env());
        let (health, summary) = service.status_summary();
        println!("{summary}");
        Ok(health_exit_code(health))
    }

    fn autostart(enabled: Option<bool>) -> Result<(), WinError> {
        match enabled {
            None => {
                let installed = autostart_installed()?;
                println!(
                    "Autostart (Task Scheduler HotspotRepeater): {}",
                    if installed { "terpasang" } else { "tidak terpasang" }
                );
                Ok(())
            }
            Some(enabled) => {
                let mut service = Service::new(AppPaths::from_env());
                service.set_autostart(enabled)?;
                if let Some(info) = service.snapshot().info {
                    println!("{info}");
                }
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
    fn unknown_command_rejected() {
        assert!(parse_args(&args(&["mulai"])).is_err());
    }
}
