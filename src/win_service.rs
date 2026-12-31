//! Host Windows Service (fitur 6): proses `--service` yang
//! dijalankan SCM sebagai LocalSystem. Memiliki `Service`
//! (runtime Router/watchdog/riwayat) + named pipe kontrol;
//! GUI dan CLI adalah klien pipe. Menutup GUI tidak menyentuh
//! proses ini, jadi hotspot tetap jalan tanpa logon.
//!
//! Siklus SCM: StartServiceCtrlDispatcher -> service_main ->
//! RegisterServiceCtrlHandler -> START_PENDING -> pipe hidup ->
//! RUNNING -> handler STOP/SHUTDOWN -> STOP_PENDING -> hotspot
//! dimatikan bersih (atau runtime saja dilepas pada jalur
//! prepare-update) -> STOPPED.
//!
//! Auto-start hotspot: config `auto_start_hotspot` membuat
//! service menyalakan hotspot saat start (boot) dan mencoba
//! lagi berkala bila upstream belum siap; Stop manual lewat
//! pipe/GUI mematikan keinginan itu sampai Start manual
//! berikutnya. `service stop` (SCM) selalu mematikan hotspot
//! bersih kecuali sesudah `prepare-update`.

use crate::core::api::{
    bearer_authorized, parse_http_request, route, ApiAction, API_PORT,
    API_TOKEN_FILE,
};
use crate::core::config::Config;
use crate::core::control::{ControlRequest, ControlResponse, Health};
use crate::core::hotspot::WinError;
use crate::core::service_mode::{
    icacls_lock_arg_sets, RuntimeOwner, SERVICE_NAME,
};
use crate::core::state::{AppPaths, Logger, REFRESH_SECS, UPSTREAM_CHECK_SECS};
use crate::host_control::{run_api, run_control};
use crate::service::Service;
use crate::win::{local_timestamp, run_quiet};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SetServiceStatus,
    StartServiceCtrlDispatcherW, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

/// Handle status SCM (isize supaya bisa statis; kepemilikan
/// tetap proses service selama hidup).
static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static CURRENT_STATE: AtomicU32 = AtomicU32::new(0);
static CHECKPOINT: AtomicU32 = AtomicU32::new(0);
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

fn report_status(state: SERVICE_STATUS_CURRENT_STATE, wait_hint_ms: u32) {
    report_status_exit(state, wait_hint_ms, 0);
}

fn report_status_exit(
    state: SERVICE_STATUS_CURRENT_STATE,
    wait_hint_ms: u32,
    exit_code: u32,
) {
    CURRENT_STATE.store(state.0, Ordering::SeqCst);
    let handle = STATUS_HANDLE.load(Ordering::SeqCst);
    if handle == 0 {
        return;
    }
    let controls_accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            | SERVICE_ACCEPT_PRESHUTDOWN
    } else {
        0
    };
    let checkpoint = if state == SERVICE_RUNNING || state == SERVICE_STOPPED {
        0
    } else {
        CHECKPOINT.fetch_add(1, Ordering::SeqCst) + 1
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint_ms,
    };
    unsafe {
        let _ = SetServiceStatus(
            SERVICE_STATUS_HANDLE(handle as *mut core::ffi::c_void),
            &status,
        );
    }
}

/// Handler kontrol SCM: tidak boleh memblokir. STOP/SHUTDOWN
/// hanya menandai + melaporkan STOP_PENDING; host loop yang
/// mematikan hotspot dan melaporkan STOPPED.
unsafe extern "system" fn control_handler(control: u32) {
    match control {
        SERVICE_CONTROL_STOP
        | SERVICE_CONTROL_SHUTDOWN
        | SERVICE_CONTROL_PRESHUTDOWN => {
            STOP_REQUESTED.store(true, Ordering::SeqCst);
            report_status(SERVICE_STOP_PENDING, 60_000);
        }
        SERVICE_CONTROL_INTERROGATE => {
            let state = SERVICE_STATUS_CURRENT_STATE(
                CURRENT_STATE.load(Ordering::SeqCst),
            );
            report_status(state, 0);
        }
        _ => {}
    }
}

enum HostMessage {
    Control(ControlRequest, Sender<ControlResponse>),
    Api(ApiAction, Sender<(u16, serde_json::Value)>),
}

/// Token API lokal: file di folder data service. Dibuat
/// sekali (32 byte acak kriptografis, hex) sebelum ACL
/// folder dikunci supaya ikut terkunci SYSTEM+Administrators.
/// Token tidak pernah terlog. `api rotate-token` menulis
/// token baru; server membaca file tiap request jadi rotasi
/// berlaku tanpa restart service.
fn ensure_api_token(paths: &AppPaths, logger: &Logger) {
    let path = paths.dir.join(API_TOKEN_FILE);
    if let Ok(existing) = std::fs::read_to_string(&path) {
        if existing.trim().len() >= 32 {
            return;
        }
    }
    let mut bytes = [0u8; 32];
    let status = unsafe {
        windows::Win32::Security::Cryptography::BCryptGenRandom(
            None,
            &mut bytes,
            windows::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status.is_err() {
        let _ = logger.log_at(
            &local_timestamp(),
            "PERINGATAN token API gagal dibuat (BCryptGenRandom); API lokal mati",
        );
        return;
    }
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let _ = std::fs::create_dir_all(&paths.dir);
    match std::fs::write(&path, format!("{token}\n")) {
        Ok(()) => {
            let _ = logger.log_at(
                &local_timestamp(),
                "token API lokal dibuat di folder data (ambil dengan `api token`)",
            );
        }
        Err(e) => {
            let _ = logger.log_at(
                &local_timestamp(),
                &format!("PERINGATAN token API gagal ditulis: {e}; API lokal mati"),
            );
        }
    }
}

/// Server HTTP API lokal: bind 127.0.0.1 saja, bearer token
/// wajib, aksi diteruskan ke thread host pemilik runtime.
/// Kegagalan bind (port dipakai app lain) hanya mematikan
/// API, hotspot tidak terpengaruh.
fn spawn_api_server(
    paths: AppPaths,
    logger: Logger,
    msg_tx: Sender<HostMessage>,
) {
    std::thread::spawn(move || {
        let log = |message: &str| {
            let _ = logger.log_at(&local_timestamp(), message);
        };
        let listener =
            match std::net::TcpListener::bind(("127.0.0.1", API_PORT)) {
                Ok(listener) => listener,
                Err(e) => {
                    log(&format!(
                        "PERINGATAN API lokal gagal bind 127.0.0.1:{API_PORT}: {e}; API mati, hotspot tetap jalan"
                    ));
                    return;
                }
            };
        log(&format!(
            "API lokal hidup di http://127.0.0.1:{API_PORT}/api/v1 (bearer token, localhost saja)"
        ));
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let paths = paths.clone();
            let msg_tx = msg_tx.clone();
            std::thread::spawn(move || {
                handle_api_connection(stream, &paths, &msg_tx);
            });
        }
    });
}

fn handle_api_connection(
    mut stream: std::net::TcpStream,
    paths: &AppPaths,
    msg_tx: &Sender<HostMessage>,
) {
    use std::io::Read;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            break pos + 4;
        }
        if buf.len() > 16 * 1024 {
            return respond(&mut stream, 431, &serde_json::json!({"ok": false, "error": "headers too large"}));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return,
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    if content_length > 64 * 1024 {
        return respond(&mut stream, 413, &serde_json::json!({"ok": false, "error": "body too large"}));
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let body_text = String::from_utf8_lossy(&body).into_owned();
    let request = match parse_http_request(&head, &body_text) {
        Ok(request) => request,
        Err(e) => return respond(&mut stream, e.status, &e.body_json()),
    };
    // Token dibaca tiap request: rotasi CLI berlaku langsung,
    // file hilang/rusak = semua ditolak (fail-closed).
    let token = std::fs::read_to_string(paths.dir.join(API_TOKEN_FILE))
        .unwrap_or_default();
    if !bearer_authorized(request.authorization.as_deref(), &token) {
        return respond(
            &mut stream,
            401,
            &serde_json::json!({"ok": false, "error": "missing or invalid bearer token"}),
        );
    }
    let action = match route(&request) {
        Ok(action) => action,
        Err(e) => return respond(&mut stream, e.status, &e.body_json()),
    };
    let (reply_tx, reply_rx) = channel::<(u16, serde_json::Value)>();
    if msg_tx.send(HostMessage::Api(action, reply_tx)).is_err() {
        return respond(
            &mut stream,
            503,
            &serde_json::json!({"ok": false, "error": "service host is not running"}),
        );
    }
    match reply_rx.recv_timeout(Duration::from_secs(120)) {
        Ok((status, value)) => respond(&mut stream, status, &value),
        Err(_) => respond(
            &mut stream,
            504,
            &serde_json::json!({"ok": false, "error": "service host did not answer in 120 seconds"}),
        ),
    }
}

fn respond(stream: &mut std::net::TcpStream, status: u16, value: &serde_json::Value) {
    use std::io::Write;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let body = value.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}

/// Titik masuk yang dipanggil SCM di thread dispatcher.
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let name: Vec<u16> = SERVICE_NAME.encode_utf16().chain([0]).collect();
    let handle = match RegisterServiceCtrlHandlerW(
        PCWSTR(name.as_ptr()),
        Some(control_handler),
    ) {
        Ok(handle) => handle,
        Err(_) => return,
    };
    STATUS_HANDLE.store(handle.0 as isize, Ordering::SeqCst);
    report_status(SERVICE_START_PENDING, 30_000);
    let exit_code = host_loop();
    report_status_exit(SERVICE_STOPPED, 0, exit_code);
}

/// Jalankan dispatcher SCM. Memblokir sampai service berhenti.
/// Dipanggil manual dari konsol (bukan SCM) gagal dengan kode
/// 1063 ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: itu memang
/// bukan cara menjalankan service.
pub fn run_service_dispatcher() -> Result<(), WinError> {
    let mut name: Vec<u16> = SERVICE_NAME.encode_utf16().chain([0]).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR::null(),
            lpServiceProc: None,
        },
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|e| {
        let code =
            crate::win::win32_code_from_hresult(e.code().0 as u32);
        let hint = if code == 1063 {
            "proses --service hanya boleh dijalankan SCM; pasang \
             dengan `service install` lalu `service start`"
        } else {
            "dispatcher SCM gagal"
        };
        WinError::new("service dispatcher", code, format!("{hint}: {e}"))
    })
}

/// Kunci ACL folder ProgramData (SYSTEM+Administrators saja):
/// config mengandung passphrase plaintext dan default
/// ProgramData memberi Users hak baca. Mengembalikan true
/// hanya bila SEMUA pass icacls sukses; false membuat
/// login otomatis portal fail-closed (blob DPAPI tidak
/// dibuka), hotspot sendiri tetap jalan.
fn lock_data_dir(paths: &AppPaths, logger: &Logger) -> bool {
    if let Err(e) = std::fs::create_dir_all(&paths.dir) {
        let _ = logger.log_at(
            &local_timestamp(),
            &format!("PERINGATAN folder data service gagal dibuat: {e}"),
        );
        return false;
    }
    let mut locked = true;
    // Dua pass (folder, lalu isi existing eksplisit): pass
    // kedua yang memperbaiki file ber-ACL kosong warisan bug
    // grant nama grup + (OI)(CI) /T. Keduanya dicoba walau
    // satu gagal, kegagalan terlog.
    let has_entries = std::fs::read_dir(&paths.dir)
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false);
    for args in icacls_lock_arg_sets(&paths.dir, has_entries) {
        match run_quiet("icacls.exe", args.iter()) {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                locked = false;
                let _ = logger.log_at(
                    &local_timestamp(),
                    &format!(
                        "PERINGATAN icacls {} gagal ({}): {} {}",
                        args.first().map(String::as_str).unwrap_or(""),
                        output.status,
                        String::from_utf8_lossy(&output.stdout).trim(),
                        String::from_utf8_lossy(&output.stderr).trim()
                    ),
                );
            }
            Err(e) => {
                locked = false;
                let _ = logger.log_at(
                    &local_timestamp(),
                    &format!("PERINGATAN icacls tidak bisa dijalankan: {e}"),
                );
            }
        }
    }
    locked
}

/// Loop host runtime. Mengembalikan exit code service
/// (0 bersih, 1 pipe tidak bisa dibuat).
fn host_loop() -> u32 {
    let paths = AppPaths::for_service();
    let logger = Logger::new(paths.log.clone());
    let log = |message: &str| {
        let _ = logger.log_at(&local_timestamp(), message);
    };
    // CWD service bawaan System32; WinDivert.dll dimuat dari
    // folder exe (search order) dan path relatif fallback
    // harus menunjuk folder exe yang sama, bukan System32.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let _ = std::env::set_current_dir(dir);
        }
        log(&format!(
            "service mulai versi {} exe={} data={}",
            env!("CARGO_PKG_VERSION"),
            exe.display(),
            paths.dir.display()
        ));
    }
    ensure_api_token(&paths, &logger);
    let acl_locked = lock_data_dir(&paths, &logger);

    let mut service = Service::new(paths.clone());
    service.set_owner(RuntimeOwner::Service);
    service.set_data_acl_locked(acl_locked);
    let preserve_radio = Arc::new(AtomicBool::new(false));

    let (msg_tx, msg_rx) = channel::<HostMessage>();
    let api_tx = msg_tx.clone();
    let handler: Arc<dyn Fn(ControlRequest) -> ControlResponse + Send + Sync> =
        Arc::new(move |request| {
            let (reply_tx, reply_rx) = channel::<ControlResponse>();
            if msg_tx.send(HostMessage::Control(request, reply_tx)).is_err() {
                return ControlResponse::err(
                    "host service tidak jalan; perintah kontrol tidak terkirim",
                );
            }
            reply_rx
                .recv_timeout(Duration::from_secs(120))
                .unwrap_or_else(|_| {
                    ControlResponse::err(
                        "host service tidak menjawab perintah kontrol dalam 120 detik",
                    )
                })
        });
    if let Err(e) = crate::win::control::spawn_control_server(handler) {
        // Pipe dimiliki proses lain (GUI legacy/asing): dua
        // pemilik runtime tidak boleh jalan bersamaan. Keluar
        // terlihat; failure actions SCM akan mencoba lagi dan
        // log ini menjelaskan sebabnya.
        log(&format!(
            "pipe kontrol service GAGAL dibuat, service keluar: {e}"
        ));
        return 1;
    }
    log("pipe kontrol service hidup; GUI/CLI adalah klien");
    // API lokal hanya bila ACL folder data (tempat token)
    // terbukti terkunci; gagal kunci = fail-closed, sama
    // seperti login otomatis portal.
    if acl_locked {
        spawn_api_server(paths.clone(), Logger::new(paths.log.clone()), api_tx);
    } else {
        log("API lokal DIMATIKAN: ACL folder data gagal dikunci (fail-closed)");
    }
    report_status(SERVICE_RUNNING, 0);

    // Keinginan hotspot nyala: dari config saat boot, diubah
    // Start/Stop manual lewat pipe. Retry berkala hanya selama
    // keinginan ini hidup dan hotspot belum sehat.
    let mut desired_running = Config::load(&paths.config)
        .map(|cfg| cfg.auto_start_hotspot)
        .unwrap_or(false);
    let mut last_tick = Instant::now() - Duration::from_secs(REFRESH_SECS);
    let mut last_check = Instant::now();
    let mut last_auto_attempt: Option<Instant> = None;

    loop {
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            report_status(SERVICE_STOP_PENDING, 60_000);
            // Checkpoint berkala selama stop hotspot yang bisa
            // belasan detik, supaya SCM tidak mengira macet.
            let stop_done = Arc::new(AtomicBool::new(false));
            let ticker_done = stop_done.clone();
            let ticker = std::thread::spawn(move || {
                let mut waited = Duration::ZERO;
                while !ticker_done.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(250));
                    waited += Duration::from_millis(250);
                    if waited >= Duration::from_secs(10)
                        && !ticker_done.load(Ordering::SeqCst)
                    {
                        waited = Duration::ZERO;
                        report_status(SERVICE_STOP_PENDING, 60_000);
                    }
                }
            });
            if preserve_radio.load(Ordering::SeqCst) {
                service.release_runtime_for_update();
            } else {
                log("service stop: mematikan hotspot bersih");
                if let Err(e) = service.stop() {
                    log(&format!("service stop: stop hotspot GAGAL: {e}"));
                }
            }
            stop_done.store(true, Ordering::SeqCst);
            let _ = ticker.join();
            log("service berhenti");
            return 0;
        }
        match msg_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(HostMessage::Control(request, reply)) => {
                match &request {
                    ControlRequest::Start
                    | ControlRequest::Restart => {
                        desired_running = Config::load(&paths.config)
                            .map(|cfg| cfg.auto_start_hotspot)
                            .unwrap_or(false);
                    }
                    ControlRequest::StartConfig(cfg) => {
                        desired_running = cfg.auto_start_hotspot;
                    }
                    ControlRequest::Stop | ControlRequest::Quit => {
                        desired_running = false;
                    }
                    ControlRequest::ApplyConfig(cfg)
                        if !cfg.auto_start_hotspot =>
                    {
                        desired_running = false;
                    }
                    _ => {}
                }
                let response =
                    run_control(&mut service, request, &preserve_radio);
                let _ = reply.send(response);
                last_tick = Instant::now();
            }
            Ok(HostMessage::Api(action, reply)) => {
                match &action {
                    ApiAction::Start | ApiAction::Restart => {
                        desired_running = Config::load(&paths.config)
                            .map(|cfg| cfg.auto_start_hotspot)
                            .unwrap_or(false);
                    }
                    ApiAction::Stop => desired_running = false,
                    _ => {}
                }
                let response = run_api(&mut service, action, &preserve_radio);
                let _ = reply.send(response);
                last_tick = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                // Channel hanya putus bila pipe server mati;
                // tanpa kontrol service tidak berguna, keluar
                // terlihat (exit terlaporkan, SCM tidak
                // me-restart otomatis jalur bersih ini).
                log("channel kontrol service putus; service keluar");
                return 1;
            }
        }
        if last_check.elapsed() >= Duration::from_secs(UPSTREAM_CHECK_SECS) {
            last_check = Instant::now();
            service.check_upstream_and_retry();
            let _ = service.snapshot_tick();
            last_tick = Instant::now();
        } else if last_tick.elapsed() >= Duration::from_secs(REFRESH_SECS) {
            last_tick = Instant::now();
            // Denyut jadwal jam malam + pemulihan orphan +
            // riwayat, tanpa menguras notifikasi GUI.
            let _ = service.snapshot_tick();
        }
        // Auto-start boot + retry upstream belum siap. Percobaan
        // pertama segera (last_auto_attempt None), berikutnya
        // tiap 60 detik selama diinginkan dan belum sehat.
        let auto_due = desired_running
            && last_auto_attempt
                .map(|t| t.elapsed() >= Duration::from_secs(60))
                .unwrap_or(true);
        if auto_due && !STOP_REQUESTED.load(Ordering::SeqCst) {
            let (health, _) = service.status_summary();
            if health != Health::Healthy {
                last_auto_attempt = Some(Instant::now());
                match Config::load(&paths.config) {
                    Ok(cfg) if cfg.auto_start_hotspot => {
                        log("auto-start service: menyalakan hotspot dari config");
                        if let Err(e) = service.start(&cfg) {
                            log(&format!(
                                "auto-start service gagal, dicoba lagi \
                                 berkala: {e}"
                            ));
                        }
                    }
                    Ok(_) => desired_running = false,
                    Err(e) => {
                        log(&format!(
                            "auto-start service: config tidak terbaca: {e}"
                        ));
                    }
                }
                last_tick = Instant::now();
            } else {
                // Sehat: jangan cek status tiap putaran loop.
                last_auto_attempt = Some(Instant::now());
            }
        }
    }
}
