//! Eksekusi perintah pipe kontrol di proses pemilik runtime,
//! dipakai bersama worker GUI legacy dan host Windows Service.
//! Satu implementasi supaya semantik start/stop/status/setting
//! tidak bercabang antara dua pemilik.

use crate::core::api::ApiAction;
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

/// Eksekusi satu aksi API lokal di thread pemilik runtime.
/// Mengembalikan (status HTTP, JSON). Start/stop/restart
/// memakai `run_control` yang sama dengan pipe/GUI; mutasi
/// per-device mengubah config pemilik lalu simpan+terapkan
/// live, jadi persisten dan terlihat GUI.
pub fn run_api(
    service: &mut Service,
    action: ApiAction,
    preserve_radio_on_exit: &AtomicBool,
) -> (u16, serde_json::Value) {
    fn from_result(
        result: Result<serde_json::Value, String>,
    ) -> (u16, serde_json::Value) {
        match result {
            Ok(value) => (200, value),
            Err(e) => (400, serde_json::json!({ "ok": false, "error": e })),
        }
    }
    fn upsert_mac(list: &mut Vec<String>, mac: &str, present: bool) {
        list.retain(|m| !m.eq_ignore_ascii_case(mac));
        if present {
            list.push(mac.to_string());
        }
    }
    match action {
        ApiAction::Status => (200, service.api_status_json()),
        ApiAction::Clients => (200, service.api_clients_json()),
        ApiAction::Usage { days } => from_result(service.api_usage_json(days)),
        ApiAction::History { days, from, to } => from_result(
            service.api_history_json(days, from.as_deref(), to.as_deref()),
        ),
        ApiAction::Config => from_result(service.api_config_json()),
        ApiAction::Start => control_reply(
            service,
            ControlRequest::Start,
            preserve_radio_on_exit,
        ),
        ApiAction::Stop => control_reply(
            service,
            ControlRequest::Stop,
            preserve_radio_on_exit,
        ),
        ApiAction::Restart => control_reply(
            service,
            ControlRequest::Restart,
            preserve_radio_on_exit,
        ),
        ApiAction::Pause { mac } => from_result(
            service.api_update_config(|cfg| upsert_mac(&mut cfg.paused, &mac, true)),
        ),
        ApiAction::Resume { mac } => from_result(
            service.api_update_config(|cfg| upsert_mac(&mut cfg.paused, &mac, false)),
        ),
        ApiAction::Blacklist { mac, blacklisted } => from_result(
            service.api_update_config(|cfg| {
                upsert_mac(&mut cfg.blacklist, &mac, blacklisted)
            }),
        ),
        ApiAction::Bandwidth(limit) => from_result(
            service.api_update_config(|cfg| {
                cfg.bandwidth_per_client_kbps = limit.per_client_kbps;
                cfg.bandwidth_total_kbps = limit.total_kbps;
                cfg.bandwidth_auto_fair = limit.auto_fair;
            }),
        ),
        ApiAction::QueueTree(queue) => from_result(
            service.api_update_config(|cfg| {
                cfg.queue_tree = queue;
            }),
        ),
        ApiAction::Night { schedule, remove } => from_result(
            service.api_update_config(|cfg| {
                cfg.night_schedules
                    .retain(|s| !s.mac.eq_ignore_ascii_case(&schedule.mac));
                if !remove {
                    cfg.night_schedules.push(schedule);
                }
            }),
        ),
        ApiAction::Youtube { limit, remove } => from_result(
            service.api_update_config(|cfg| {
                cfg.youtube_limits
                    .retain(|l| !l.mac.eq_ignore_ascii_case(&limit.mac));
                if !remove {
                    cfg.youtube_limits.push(limit);
                }
            }),
        ),
    }
}

fn control_reply(
    service: &mut Service,
    request: ControlRequest,
    preserve_radio_on_exit: &AtomicBool,
) -> (u16, serde_json::Value) {
    let response = run_control(service, request, preserve_radio_on_exit);
    if response.ok {
        (
            200,
            serde_json::json!({
                "ok": true,
                "summary": response.body,
                "status": service.api_status_json(),
            }),
        )
    } else {
        (
            409,
            serde_json::json!({ "ok": false, "error": response.body }),
        )
    }
}
