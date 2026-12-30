//! hotspot-repeater: repeater WiFi voucher untuk Windows.
//!
//! Implementasi sendiri berdasarkan perilaku teramati (clean-room):
//! Hosted Network API untuk hotspot, ICS Windows untuk NAT+DHCP,
//! tabel ARP untuk daftar klien. Tanpa driver kernel.
//!
//! Tanpa argumen: GUI native Win32 + tray. `--autostart` (dari Task
//! Scheduler): GUI ke tray + nyalakan hotspot bila konfigurasi
//! meminta. Subcommand CLI tetap ada untuk pengujian/diagnosis.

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
    Start { ssid: String, key: String, upstream: Option<String> },
    Stop,
    Status,
    Clients,
    Autostart { enabled: Option<bool> },
    Help,
}

fn usage() -> &'static str {
    "hotspot-repeater - hotspot Hosted Network + ICS\n\
     \n\
     Pemakaian (jalankan sebagai Administrator):\n\
     \x20 hotspot-repeater                 GUI + tray\n\
     \x20 hotspot-repeater --autostart     GUI ke tray, nyalakan hotspot\n\
     \x20                                  bila konfigurasi meminta\n\
     \x20 hotspot-repeater start --ssid <SSID> --key <passphrase> [--upstream <nama adapter>]\n\
     \x20 hotspot-repeater stop\n\
     \x20 hotspot-repeater status\n\
     \x20 hotspot-repeater clients\n\
     \x20 hotspot-repeater autostart on|off|status\n\
     \n\
     SSID maks 32 byte. Passphrase WPA2 8-63 karakter.\n\
     --upstream: nama koneksi upstream (mis. \"Wi-Fi\"). Bila kosong,\n\
     dipilih otomatis koneksi Wi-Fi pertama yang bukan adapter hotspot.\n\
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
        Some("status") => Ok(Command::Status),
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
            let ssid = ssid.ok_or("--ssid wajib")?;
            let key = key.ok_or("--key wajib")?;
            core::validate::validate_ssid(&ssid).map_err(|e| e.to_string())?;
            core::validate::validate_passphrase(&key).map_err(|e| e.to_string())?;
            Ok(Command::Start { ssid, key, upstream })
        }
        _ => Err(usage().into()),
    }
}

fn main() -> ExitCode {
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
            Ok(()) => ExitCode::SUCCESS,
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

/// CLI tipis di atas service + win. Start/stop lewat `Service` yang
/// sama dengan GUI, jadi state persisten/restore ICS konsisten
/// antar CLI dan GUI.
#[cfg(windows)]
mod cli {
    use super::Command;
    use crate::core::config::Config;
    use crate::core::hotspot::WinError;
    use crate::core::state::{hotspot_subnet, AppPaths};
    use crate::service::Service;
    use crate::win::{
        adapter_ipv4_subnet, arp_clients, autostart_installed, hosted_adapter_index,
        WinWlan,
    };

    pub fn run(cmd: Command) -> Result<(), WinError> {
        match cmd {
            Command::Gui { autostart, handoff } => crate::app::run_gui(autostart, handoff)
                .map_err(|e| WinError::new("GUI", 0, e)),
            Command::Start { ssid, key, upstream } => start(&ssid, &key, upstream),
            Command::Stop => stop(),
            Command::Status => status(),
            Command::Clients => clients(),
            Command::Autostart { enabled } => autostart(enabled),
            Command::Help => Ok(()),
        }
    }

    fn start(ssid: &str, key: &str, upstream: Option<String>) -> Result<(), WinError> {
        let paths = AppPaths::from_env();
        // Pertahankan toggle autostart/auto-start dari config yang
        // ada; CLI start hanya mengganti SSID/key/upstream.
        let mut cfg = Config::load(&paths.config).unwrap_or_default();
        cfg.ssid = ssid.to_string();
        cfg.passphrase = key.to_string();
        cfg.upstream_adapter = upstream;
        let mut service = Service::new(paths.clone());
        service.start(&cfg)?;
        if let Err(e) = cfg.save(&paths.config) {
            eprintln!("Peringatan: hotspot nyala, konfigurasi gagal disimpan: {e}");
        }
        let snapshot = service.snapshot();
        if let Some(info) = snapshot.info {
            println!("{info}");
        }
        println!(
            "State restore tersimpan di {}; stop akan me-restore ICS lama.",
            paths.state.display()
        );
        Ok(())
    }

    fn stop() -> Result<(), WinError> {
        let mut service = Service::new(AppPaths::from_env());
        service.stop()?;
        if let Some(info) = service.snapshot().info {
            println!("{info}");
        }
        Ok(())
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

    fn status() -> Result<(), WinError> {
        let mut wlan = WinWlan::new();
        let st = wlan.status_info()?;
        let state = match st.state {
            0 => "unavailable",
            1 => "idle",
            2 => "active",
            _ => "unknown",
        };
        println!("State   : {state} ({})", st.state);
        println!("SSID    : {}", st.ssid);
        println!("Adapter : {{{}}}", st.adapter_guid);
        println!("Channel : {:.0} MHz", st.channel_freq_khz as f64 / 1000.0);
        println!("Peer    : {}", st.peers);
        Ok(())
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
        // Subnet dari alamat adapter hotspot; fallback subnet ICS
        // bawaan Windows bila alamatnya belum terbaca.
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
            Command::Start { ssid: "Rumah".into(), key: "password123".into(), upstream: None }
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
    fn unknown_command_rejected() {
        assert!(parse_args(&args(&["mulai"])).is_err());
        assert!(parse_args(&args(&["start", "--ssid", "X"])).is_err());
    }
}
