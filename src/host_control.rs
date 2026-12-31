//! Eksekusi perintah pipe kontrol di proses pemilik runtime,
//! dipakai bersama worker GUI legacy dan host Windows Service.
//! Satu implementasi supaya semantik start/stop/status/setting
//! tidak bercabang antara dua pemilik.

use crate::core::config::Config;
use crate::core::control::{ControlRequest, ControlResponse, Health};
use crate::core::service_mode::RuntimeOwner;
use crate::service::Service;
use std::sync::atomic::{AtomicBool, Ordering};

/// Jalankan satu perintah kontrol. Balasan OK hanya bila
/// keadaan akhir terbukti sesuai perintah (start = sehat,
/// stop/quit = radio tidak sehat jalan), bukan sekadar API
/// tidak error.
///
/// `preserve_radio_on_exit` hanya bermakna untuk host service:
/// verb `prepare-update` menyalakannya supaya stop SCM
/// berikutnya melepas runtime tanpa mematikan radio (deploy
/// swap exe). GUI legacy menolak verb itu.
pub fn run_control(
    service: &mut Service,
    request: ControlRequest,
    preserve_radio_on_exit: &AtomicBool,
) -> ControlResponse {
    match request {
        ControlRequest::Snapshot => {
            let snapshot = service.snapshot();
            match serde_json::to_string(&snapshot) {
                Ok(json) => ControlResponse::ok(json),
                Err(e) => {
                    ControlResponse::err(format!("snapshot gagal diserialisasi: {e}"))
                }
            }
        }
        ControlRequest::PrepareUpdate => {
            if service.owner() != RuntimeOwner::Service {
                return ControlResponse::err(
                    "prepare-update hanya untuk Windows Service; \
                     pemilik runtime saat ini GUI legacy (pakai quit \
                     lalu tukar exe, atau service install dulu)",
                );
            }
            preserve_radio_on_exit.store(true, Ordering::SeqCst);
            let (_, summary) = service.status_summary();
            ControlResponse::ok(format!(
                "siap update: stop service berikutnya mempertahankan \
                 radio + state running\n{summary}"
            ))
        }
        ControlRequest::ApplyConfig(cfg) => {
            match service.save_and_apply_config(&cfg) {
                Ok(()) => {
                    let (_, summary) = service.status_summary();
                    ControlResponse::ok(format!("config diterapkan\n{summary}"))
                }
                Err(e) => ControlResponse::err(e.to_string()),
            }
        }
        ControlRequest::SetAutostart(enabled) => {
            let result = service.set_autostart(enabled);
            reply(service, result)
        }
        ControlRequest::SetBlacklist(macs) => {
            service.set_blacklist(macs);
            summary_reply(service)
        }
        ControlRequest::SetPaused(macs) => {
            service.set_paused(macs);
            summary_reply(service)
        }
        ControlRequest::SetAutoReboot(enabled) => {
            service.set_auto_reboot(enabled);
            summary_reply(service)
        }
        ControlRequest::SetNotifyUpstream(enabled) => {
            service.set_notify_upstream(enabled);
            summary_reply(service)
        }
        ControlRequest::SetBandwidth(limit) => {
            service.set_bandwidth_limit(limit);
            summary_reply(service)
        }
        ControlRequest::SetDnsMode(mode, shared_dns) => {
            service.set_dns_mode(mode, shared_dns);
            summary_reply(service)
        }
        ControlRequest::SetNightSchedules(schedules) => {
            service.set_night_schedules(schedules);
            summary_reply(service)
        }
        ControlRequest::SetYoutubeLimits(limits) => {
            service.set_youtube_limits(limits);
            summary_reply(service)
        }
        ControlRequest::StartConfig(cfg) => {
            if let Err(e) = cfg.validate_portal() {
                return ControlResponse::err(format!(
                    "validasi portal gagal: {e}"
                ));
            }
            // Config GUI klien disimpan pemilik dulu (ProgramData
            // untuk service) supaya start berikutnya/boot
            // memakai setting yang sama.
            if let Err(e) = cfg.save(&service.paths().config) {
                return ControlResponse::err(format!(
                    "simpan config gagal: {e}"
                ));
            }
            start_verified(service, &cfg)
        }
        ControlRequest::Start => {
            let cfg = match Config::load(&service.paths().config) {
                Ok(cfg) => cfg,
                Err(e) => {
                    return ControlResponse::err(format!(
                        "config tidak terbaca: {e}"
                    ))
                }
            };
            start_verified(service, &cfg)
        }
        ControlRequest::Restart => {
            let cfg = match Config::load(&service.paths().config) {
                Ok(cfg) => cfg,
                Err(e) => {
                    return ControlResponse::err(format!(
                        "config tidak terbaca: {e}"
                    ))
                }
            };
            let result = service
                .stop()
                .map_err(|e| e.to_string())
                .and_then(|()| service.start(&cfg).map_err(|e| e.to_string()));
            verify(service, result, true)
        }
        ControlRequest::Stop | ControlRequest::Quit => {
            // Quit di service = stop hotspot saja; proses service
            // tetap hidup (CLI menghentikannya lewat SCM bila
            // memang mau). Quit di GUI legacy = worker menutup
            // GUI sesudah balasan ini.
            let result = service.stop().map_err(|e| e.to_string());
            verify(service, result, false)
        }
        ControlRequest::Status => summary_reply(service),
    }
}

/// Start yang idempoten: sudah sehat = no-op sukses (start
/// kedua membuat runtime baru selagi runtime lama belum
/// di-drop, DHCP/NAT ganda sesaat). Setting hidup dari config
/// baru tetap diterapkan.
fn start_verified(service: &mut Service, cfg: &Config) -> ControlResponse {
    let (health, summary) = service.status_summary();
    if health == Health::Healthy {
        service.apply_config_live(cfg);
        return ControlResponse::ok(summary);
    }
    let result = service.start(cfg).map_err(|e| e.to_string());
    verify(service, result, true)
}

fn verify(
    service: &mut Service,
    result: Result<(), String>,
    want_healthy: bool,
) -> ControlResponse {
    let (health, summary) = service.status_summary();
    match result {
        Err(e) => ControlResponse::err(format!("{e} | {summary}")),
        Ok(()) if want_healthy && health != Health::Healthy => {
            ControlResponse::err(format!(
                "start selesai tapi hotspot tidak sehat | {summary}"
            ))
        }
        Ok(()) if !want_healthy && health == Health::Healthy => {
            ControlResponse::err(format!(
                "stop selesai tapi hotspot masih sehat jalan | {summary}"
            ))
        }
        Ok(()) => ControlResponse::ok(summary),
    }
}

fn reply(
    service: &mut Service,
    result: Result<(), crate::core::hotspot::WinError>,
) -> ControlResponse {
    match result {
        Ok(()) => summary_reply(service),
        Err(e) => {
            let (_, summary) = service.status_summary();
            ControlResponse::err(format!("{e} | {summary}"))
        }
    }
}

fn summary_reply(service: &mut Service) -> ControlResponse {
    let (_, summary) = service.status_summary();
    ControlResponse::ok(summary)
}
