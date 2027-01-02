//! GUI native Win32 + tray + worker thread (hanya Windows).
//!
//! Kontrol Windows asli (static/edit/button/checkbox/combobox/
//! listbox) yang dirender GDI: tidak butuh OpenGL sama sekali.
//! Ini pengganti GUI berbasis OpenGL sebelumnya, yang atlas
//! font-nya tampil sebagai kotak-kotak di Intel HD Graphics
//! generasi pertama laptop uji (OpenGL 2.1 driver tua). Perilaku
//! dipertahankan persis dari versi sebelumnya.
//!
//! UI tidak pernah memanggil API hotspot langsung: semua operasi
//! (start/stop/refresh/retry/autostart) jalan di worker thread
//! pemilik `Service`, UI hanya mengirim perintah dan menampilkan
//! snapshot. Start/stop bisa memblokir belasan detik (poll adapter,
//! jeda ICS), UI tidak boleh ikut membeku karenanya. Worker dan
//! tray membangunkan UI dengan `PostMessageW(WM_APP_WAKE)`.

use crate::core::config::{
    external_config_changes, BandwidthLimit, Config, DnsMode, Language, Mode, RouterNet,
};
use crate::core::control::{ControlRequest, ControlResponse};
use crate::core::clients::{format_bytes, format_mac, parse_mac};
use crate::core::schedule::{
    format_hhmm, parse_hhmm, schedule_editor_label, NightSchedule, DEFAULT_NIGHT_END,
    DEFAULT_NIGHT_START,
};
use crate::core::i18n::{strings, Strings};
use crate::core::portal::{voucher_code_mask, voucher_field_replacement};
use crate::core::queuetree::{QueueTree, TrafficClass};
use crate::core::traffic::{
    format_rate, sort_class_order, sort_client_rates, sort_clients, SortState,
    TrafficSampler,
};
use crate::core::ytlimit::YoutubeLimit;
use crate::core::state::{
    message_time_label, start_stop_locked, validate_form, AppPaths, Logger, REFRESH_SECS,
    UPSTREAM_CHECK_SECS,
};
use crate::service::{Service, Snapshot};
use crate::core::usage::{LocalDate, UsageStore};
use crate::core::watchdog::UpstreamNotification;
use crate::win::{
    acquire_single_instance_retry, decrypt_voucher_code,
    encrypt_voucher_code, focus_existing_window, is_admin, local_date,
    local_timestamp, restart_as_admin_with_extra_arg, show_error_message_box,
    spawn_tray, TrayEvent, TrayHandle,
};
use std::cell::Cell;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    COLORREF, GetLastError, HWND, LPARAM, LRESULT, RECT, SYSTEMTIME, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreatePen, DeleteObject, DrawTextW, EndPaint, FillRect, GetDC,
    GetSysColor, GetSysColorBrush, InvalidateRect, LineTo, MoveToEx, RedrawWindow, ReleaseDC,
    SelectObject, SetBkMode, SetTextColor, CLEARTYPE_QUALITY, PAINTSTRUCT, PS_SOLID,
    CLIP_DEFAULT_PRECIS, COLOR_BTNFACE, COLOR_GRAYTEXT, COLOR_WINDOW, COLOR_WINDOWTEXT,
    DEFAULT_CHARSET, DT_CALCRECT, DT_NOPREFIX, DT_WORDBREAK, HFONT, OUT_DEFAULT_PRECIS,
    RDW_ALLCHILDREN, RDW_ERASE, RDW_INVALIDATE, RDW_UPDATENOW, TRANSPARENT,
};
use windows::Win32::UI::Controls::{
    LIST_VIEW_ITEM_STATE_FLAGS,
    InitCommonControlsEx, LVCOLUMNW, LVITEMW, LVCFMT_LEFT, LVCFMT_RIGHT, LVCF_FMT, LVCF_TEXT,
    LVIF_TEXT, LVM_DELETEALLITEMS, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW,
    LVM_INSERTITEMW, LVM_SETCOLUMNW, LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE,
    LVM_SETITEMSTATE, LVM_SETITEMTEXTW, LVIS_FOCUSED, LVIS_SELECTED, LVNI_SELECTED,
    DTM_GETSYSTEMTIME, DTM_SETSYSTEMTIME, ICC_DATE_CLASSES,
    LVN_COLUMNCLICK, LVN_ITEMCHANGED, LVM_GETHEADER, LVS_EX_FULLROWSELECT, NMLISTVIEW,
    LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL, NMHDR, ICC_LISTVIEW_CLASSES,
    INITCOMMONCONTROLSEX,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
    GetDlgCtrlID, GetMessageW, GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW,
    IsDialogMessageW, IsIconic, LoadCursorW, LoadIconW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SendMessageW, SetForegroundWindow, SetProcessDPIAware, SetTimer,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, SystemParametersInfoW,
    TranslateMessage, BS_AUTOCHECKBOX, BS_MULTILINE, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, CBS_DROPDOWNLIST,
    CBS_HASSTRINGS, CB_ADDSTRING, CREATESTRUCTW, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CBN_SELCHANGE,
    CS_HREDRAW, CS_VREDRAW, EN_CHANGE, ES_AUTOHSCROLL, ES_MULTILINE, ES_NUMBER, ES_PASSWORD, ES_READONLY,
    ES_WANTRETURN, GWLP_USERDATA, HCURSOR, HICON, HMENU, IDC_ARROW, IDI_APPLICATION,
    MINMAXINFO, MSG, SPI_GETWORKAREA, SWP_NOACTIVATE, SWP_NOCOPYBITS,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SWP_NOZORDER,
    SW_HIDE, SW_RESTORE, SW_SHOW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CREATE, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_GETMINMAXINFO,
    WM_NOTIFY,
    WM_NCCREATE, WM_SETFONT, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN,
    WS_CAPTION, WS_OVERLAPPED, WS_OVERLAPPEDWINDOW, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
    WS_VSCROLL,
};

pub const WINDOW_TITLE: &str = "Hotspot Repeater Rust";
const CLASS_NAME: &str = "HotspotRepeaterMainWindow";
const SETTINGS_CLASS_NAME: &str = "HotspotRepeaterSettingsWindow";
const HISTORY_CLASS_NAME: &str = "HotspotRepeaterHistoryWindow";
const TRAFFIC_CLASS_NAME: &str = "HotspotRepeaterTrafficWindow";
const TRAFFIC_GRAPH_CLASS_NAME: &str = "HotspotRepeaterTrafficGraph";

/// Worker/tray -> UI: ada snapshot/kejadian tray di channel.
const WM_APP_WAKE: u32 = WM_APP + 10;
/// Minta jendela dihancurkan dan `App` dilepas (jalur keluar satu-
/// satunya, supaya kepemilikan Box tidak pernah dilepas bersarang
/// di tengah handler lain).
const WM_APP_DESTROY: u32 = WM_APP + 11;
const TIMER_ID: usize = 1;

// Konstanta kontrol yang tidak diekspor crate `windows` tanpa
// feature tambahan (Win32_UI_Controls / SystemServices); nilainya
// dari winuser.h.
const SS_NOPREFIX: u32 = 0x0000_0080;
const SS_RIGHT: u32 = 0x0000_0002;
const SS_ETCHEDHORZ: u32 = 0x0000_0010;
const EM_SETPASSWORDCHAR: u32 = 0x00CC;
const EM_SETSEL: u32 = 0x00B1;
const EN_SETFOCUS: u32 = 0x0100;
const BST_CHECKED: usize = 1;
const BST_UNCHECKED: usize = 0;

// ID kontrol.
const IDC_HEADING: i32 = 1000;
const IDC_SUBTITLE: i32 = 1001;
const IDC_BANNER: i32 = 1002;
const IDC_RESTART: i32 = 1003;
const IDC_STATUS: i32 = 1004;
const IDC_MESSAGE: i32 = 1005;
const IDC_SSID: i32 = 1006;
const IDC_PASSWORD: i32 = 1007;
const IDC_SHOW_PASSWORD: i32 = 1008;
const IDC_VALIDATION: i32 = 1009;
const IDC_UPSTREAM: i32 = 1010;
const IDC_SAVE: i32 = 1011;
const IDC_START: i32 = 1012;
const IDC_STOP: i32 = 1013;
const IDC_AUTOSTART: i32 = 1014;
const IDC_AUTOSTART_UNKNOWN: i32 = 1015;
const IDC_AUTO_START: i32 = 1016;
const IDC_CLIENTS_LABEL: i32 = 1017;
const IDC_CLIENTS: i32 = 1018;
const IDC_FOOTER: i32 = 1019;
const IDC_LANGUAGE: i32 = 1020;
const IDC_BLACKLIST: i32 = 1021;
const IDC_GATEWAY: i32 = 1022;
const IDC_POOL_START: i32 = 1023;
const IDC_POOL_END: i32 = 1024;
const IDC_LEASE: i32 = 1025;
const IDC_DNS: i32 = 1026;
const IDC_QR: i32 = 1027;
const IDC_ANTI_SLEEP: i32 = 1028;
const IDC_WLAN_PS: i32 = 1029;
const IDC_NOTIFY: i32 = 1030;
const IDC_AUTO_REBOOT: i32 = 1130;
const IDC_PAUSE: i32 = 1031;
const IDC_SETTINGS: i32 = 1032;
const IDC_SETTINGS_CLOSE: i32 = 1033;
const IDC_BANDWIDTH_LABEL: i32 = 1034;
const IDC_BANDWIDTH_PER_CLIENT: i32 = 1035;
const IDC_BANDWIDTH_PER_CLIENT_UNIT: i32 = 1036;
const IDC_BANDWIDTH_TOTAL: i32 = 1037;
const IDC_BANDWIDTH_TOTAL_UNIT: i32 = 1038;
const IDC_AUTO_FAIR: i32 = 1039;
const IDC_SCHEDULE_LABEL: i32 = 1040;
const IDC_SCHEDULE_ENABLED: i32 = 1041;
const IDC_SCHEDULE_START: i32 = 1042;
const IDC_SCHEDULE_DASH: i32 = 1043;
const IDC_SCHEDULE_END: i32 = 1044;
const IDC_SCHEDULE_SET: i32 = 1045;
const IDC_SCHEDULE_REMOVE: i32 = 1046;
const IDC_SCHEDULE_LIST_LABEL: i32 = 1047;
const IDC_SCHEDULE_LIST: i32 = 1048;
const IDC_YT_LABEL: i32 = 1070;
const IDC_YT_ENABLED: i32 = 1071;
const IDC_YT_SESSION: i32 = 1072;
const IDC_YT_BREAK: i32 = 1073;
const IDC_YT_DAILY: i32 = 1074;
const IDC_YT_SET: i32 = 1075;
const IDC_YT_REMOVE: i32 = 1076;
const IDC_DNS_MODE: i32 = 1049;
const IDC_DNS_NOTE: i32 = 1050;
const IDC_HISTORY: i32 = 1051;
const IDC_NOTIFY_UPSTREAM: i32 = 1052;
const IDC_TTL_NORMALIZE: i32 = 1053;
const IDC_PORTAL_CODE: i32 = 1054;
const IDC_PORTAL_MONITOR: i32 = 1055;
const IDC_PORTAL_STATUS_URL: i32 = 1056;
const IDC_PORTAL_LOGIN_URL: i32 = 1057;
const IDC_PORTAL_AUTO_LOGIN: i32 = 1058;
const IDC_HISTORY_CLOSE: i32 = 1059;
const IDC_HISTORY_DEVICES: i32 = 1060;
const IDC_HISTORY_DAILY: i32 = 1061;
const IDC_HISTORY_RANGE_DAY: i32 = 1062;
const IDC_HISTORY_RANGE_WEEK: i32 = 1063;
const IDC_HISTORY_RANGE_MONTH: i32 = 1064;
const IDC_HISTORY_RANGE_CUSTOM: i32 = 1065;
const IDC_HISTORY_FROM: i32 = 1066;
const IDC_HISTORY_TO: i32 = 1067;
const IDC_HISTORY_APPLY: i32 = 1068;
const IDC_QUEUE_TREE: i32 = 1077;
const IDC_QUEUE_TOTAL: i32 = 1078;
const IDC_QUEUE_TOTAL_UNIT: i32 = 1079;
const IDC_QUEUE_SHARES_LABEL: i32 = 1080;
const IDC_QUEUE_SHARE_CALL: i32 = 1081;
const IDC_QUEUE_SHARE_GAME: i32 = 1082;
const IDC_QUEUE_SHARE_BROWSE: i32 = 1083;
const IDC_QUEUE_SHARE_YT: i32 = 1084;
const IDC_QUEUE_SHARE_DL: i32 = 1085;
const IDC_MESSAGE_TIME: i32 = 1086;
const IDC_TRAFFIC: i32 = 1087;
const IDC_TRAFFIC_CLOSE: i32 = 1088;
const IDC_TRAFFIC_CLASSES: i32 = 1089;
const IDC_TRAFFIC_CLIENTS: i32 = 1090;
const IDC_QUEUE_PCQ: i32 = 1091;
const IDC_SEPARATOR: i32 = -1;

thread_local! {
    /// True selagi UI mengisi kontrol secara programatik
    /// (SetWindowText memicu EN_CHANGE). Handler notifikasi
    /// memeriksa ini sebelum menyentuh `App`, supaya tidak ada
    /// peminjaman `&mut App` bersarang dari dalam refresh.
    static UPDATING: Cell<bool> = const { Cell::new(false) };
}

struct UpdateGuard(bool);

impl UpdateGuard {
    fn new() -> Self {
        Self(UPDATING.with(|u| u.replace(true)))
    }
}

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        UPDATING.with(|u| u.set(self.0));
    }
}

fn is_updating() -> bool {
    UPDATING.with(|u| u.get())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn null_hwnd() -> HWND {
    HWND(std::ptr::null_mut())
}

/// Skala satuan logis (96 DPI) ke piksel fisik pada DPI jendela.
/// Layar target 1280x800 scaling 125% (120 DPI).
fn scale(value: i32, dpi: u32) -> i32 {
    (value * dpi as i32 + 48) / 96
}

fn make_font(point_size: i32, bold: bool, dpi: u32) -> HFONT {
    let face = wide("Segoe UI");
    unsafe {
        CreateFontW(
            -(point_size * dpi as i32) / 72,
            0,
            0,
            0,
            if bold { 700 } else { 400 },
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            0, // DEFAULT_PITCH | FF_DONTCARE
            PCWSTR(face.as_ptr()),
        )
    }
}

enum Command {
    Start(Config),
    Stop,
    /// Perintah CLI lewat named pipe kontrol: dijalankan worker
    /// pemilik runtime yang sama dengan tombol GUI, balasan
    /// dikirim sesudah selesai (bukan fire-and-forget).
    Control(ControlRequest, Sender<ControlResponse>),
    /// Config hasil Simpan GUI: worker legacy menerapkan ke
    /// runtime lokal, worker klien mengirimnya ke service
    /// (simpan ProgramData + terapkan hidup).
    ApplyConfig(Config),
    SetAutostart(bool),
    SetBlacklist(Vec<String>),
    SetPaused(Vec<String>),
    SetAutoReboot(bool),
    SetNotifyUpstream(bool),
    SetBandwidth(BandwidthLimit),
    SetDnsMode(DnsMode, std::net::Ipv4Addr),
    SetNightSchedules(Vec<NightSchedule>),
    SetYoutubeLimits(Vec<YoutubeLimit>),
    /// Minta snapshot sekarang (dialog Traffic terbuka:
    /// refresh 1 detik, bukan berkala 5 detik).
    RefreshSnapshot,
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandKind {
    Start,
    Stop,
    SetAutostart,
}

/// Kejadian worker -> UI. `CommandDone` eksplisit: busy/pending_quit
/// HANYA selesai oleh ini, bukan oleh snapshot refresh berkala atau
/// snapshot basi yang sudah antre sebelum perintah dikirim (itu
/// pernah bisa mengosongkan busy di tengah orkestrasi, membuka
/// double Start/Stop, dan membatalkan/menjalankan Keluar senyap).
enum WorkerEvent {
    Snapshot(Snapshot),
    CommandDone(CommandKind),
    /// Pemulihan orphan otomatis mulai berjalan di worker
    /// (sebelum Stop+Start memblokir): GUI mengunci Start/Stop
    /// sampai snapshot berikutnya menyatakan pemulihan selesai.
    Recovering,
    /// CLI `quit`: worker sudah Stop bersih, GUI tutup sekarang
    /// (deploy bisa menukar exe sesudah proses benar-benar keluar).
    QuitRequested,
}

type Wake = Arc<dyn Fn() + Send + Sync>;

fn make_wake(hwnd_slot: Arc<AtomicIsize>) -> Wake {
    Arc::new(move || {
        let hwnd = hwnd_slot.load(Ordering::Relaxed);
        if hwnd != 0 {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(hwnd as *mut core::ffi::c_void)),
                    WM_APP_WAKE,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    })
}

/// Worker GUI legacy: pemilik runtime di proses GUI (service
/// tidak terpasang). Perilaku persis sebelum fitur 6.
fn worker_loop(
    paths: AppPaths,
    cmd_rx: Receiver<Command>,
    snap_tx: Sender<WorkerEvent>,
    wake: Wake,
) {
    let mut service = Service::new(paths);
    let preserve_radio = std::sync::atomic::AtomicBool::new(false);
    let send_snapshot = |service: &mut Service| {
        let snap_tx_notice = snap_tx.clone();
        let wake_notice = wake.clone();
        let snapshot = service.snapshot_with_recovery_notice(&mut || {
            let _ = snap_tx_notice.send(WorkerEvent::Recovering);
            wake_notice();
        });
        let _ = snap_tx.send(WorkerEvent::Snapshot(snapshot));
        wake();
    };
    let send_done = |kind: CommandKind| {
        let _ = snap_tx.send(WorkerEvent::CommandDone(kind));
        wake();
    };
    send_snapshot(&mut service);
    let mut last_refresh = Instant::now();
    let mut last_check = Instant::now();
    loop {
        match cmd_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(Command::Start(cfg)) => {
                let _ = service.start(&cfg);
                last_check = Instant::now();
                send_snapshot(&mut service);
                send_done(CommandKind::Start);
            }
            Ok(Command::Stop) => {
                let _ = service.stop();
                send_snapshot(&mut service);
                send_done(CommandKind::Stop);
            }
            Ok(Command::Control(request, reply)) => {
                let quit = request == ControlRequest::Quit;
                let response = crate::host_control::run_control(
                    &mut service,
                    request,
                    &preserve_radio,
                );
                let quit = quit && response.ok;
                send_snapshot(&mut service);
                let _ = reply.send(response);
                if quit {
                    let _ = snap_tx.send(WorkerEvent::QuitRequested);
                    wake();
                    break;
                }
            }
            Ok(Command::ApplyConfig(cfg)) => {
                service.apply_config_live(&cfg);
                send_snapshot(&mut service);
            }
            Ok(Command::SetAutostart(enabled)) => {
                let _ = service.set_autostart(enabled);
                send_snapshot(&mut service);
                send_done(CommandKind::SetAutostart);
            }
            Ok(Command::SetBlacklist(macs)) => {
                service.set_blacklist(macs);
                send_snapshot(&mut service);
            }
            Ok(Command::SetPaused(macs)) => {
                service.set_paused(macs);
                send_snapshot(&mut service);
            }
            Ok(Command::SetAutoReboot(enabled)) => {
                service.set_auto_reboot(enabled);
                send_snapshot(&mut service);
            }
            Ok(Command::SetNotifyUpstream(enabled)) => {
                service.set_notify_upstream(enabled);
                send_snapshot(&mut service);
            }
            Ok(Command::SetBandwidth(limit)) => {
                service.set_bandwidth_limit(limit);
                send_snapshot(&mut service);
            }
            Ok(Command::SetDnsMode(mode, shared_dns)) => {
                service.set_dns_mode(mode, shared_dns);
                send_snapshot(&mut service);
            }
            Ok(Command::SetNightSchedules(schedules)) => {
                service.set_night_schedules(schedules);
                send_snapshot(&mut service);
            }
            Ok(Command::SetYoutubeLimits(limits)) => {
                service.set_youtube_limits(limits);
                send_snapshot(&mut service);
            }
            Ok(Command::RefreshSnapshot) => {
                send_snapshot(&mut service);
                last_refresh = Instant::now();
            }
            Ok(Command::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if last_check.elapsed() >= Duration::from_secs(UPSTREAM_CHECK_SECS) {
            last_check = Instant::now();
            service.check_upstream_and_retry();
            send_snapshot(&mut service);
            last_refresh = Instant::now();
        } else if last_refresh.elapsed() >= Duration::from_secs(REFRESH_SECS) {
            last_refresh = Instant::now();
            send_snapshot(&mut service);
        }
    }
}

/// Snapshot pengganti saat service tidak menjawab pipe: GUI
/// tetap bisa Start (menyalakan service lewat SCM), errornya
/// menjelaskan keadaan SCM apa adanya.
fn disconnected_snapshot(message: String) -> Snapshot {
    // Autostart tetap terbaca dari SCM+task walau service
    // berhenti, supaya checkbox tidak terkunci "tidak diketahui"
    // justru saat user mau mengubahnya.
    let autostart_installed = match crate::win::scm::query_service() {
        Ok(Some(info)) => crate::win::autostart_installed()
            .ok()
            .map(|task| info.start_type == 2 && task),
        _ => None,
    };
    Snapshot {
        owner: "service".to_string(),
        is_admin: is_admin(),
        autostart_installed,
        last_error: Some(message),
        ..Snapshot::default()
    }
}

fn remote_snapshot() -> Snapshot {
    use crate::win::control::send_control;
    match send_control(ControlRequest::Snapshot, Duration::from_secs(60)) {
        Ok(Some(response)) if response.ok => {
            match serde_json::from_str::<Snapshot>(&response.body) {
                Ok(snapshot) => snapshot,
                Err(e) => disconnected_snapshot(format!(
                    "snapshot service tidak terbaca: {e}"
                )),
            }
        }
        Ok(Some(response)) => disconnected_snapshot(format!(
            "service menolak snapshot: {}",
            response.body
        )),
        Ok(None) => {
            let message = match crate::win::scm::query_service() {
                Ok(Some(info)) if info.state.process_alive() => format!(
                    "Service HotspotRepeater {} tapi pipe kontrol \
                     tidak menjawab; periksa log ProgramData.",
                    info.state.name()
                ),
                Ok(Some(_)) => "Service HotspotRepeater berhenti. \
                     Tekan Start untuk menyalakan service + hotspot."
                    .to_string(),
                Ok(None) => "Service HotspotRepeater tidak terpasang \
                     lagi; tutup dan jalankan ulang GUI untuk mode \
                     legacy."
                    .to_string(),
                Err(e) => format!("keadaan service tidak terbaca: {e}"),
            };
            disconnected_snapshot(message)
        }
        Err(e) => disconnected_snapshot(format!(
            "service tidak menjawab snapshot: {e}"
        )),
    }
}

/// Pastikan proses service jalan (Start GUI saat service
/// berhenti), lalu tunggu pipe menjawab.
fn ensure_service_running() -> Result<(), String> {
    use crate::win::control::send_control;
    if matches!(
        send_control(ControlRequest::Status, Duration::from_secs(5)),
        Ok(Some(_))
    ) {
        return Ok(());
    }
    crate::win::scm::start_service().map_err(|e| e.to_string())?;
    for _ in 0..30 {
        if matches!(
            send_control(ControlRequest::Status, Duration::from_secs(5)),
            Ok(Some(_))
        ) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err("service start tapi pipe kontrol tidak menjawab dalam 30 detik".into())
}

/// Kirim satu perintah ke service; balasan error pipe diubah
/// jadi pesan untuk snapshot GUI.
fn remote_command(request: ControlRequest) -> Result<ControlResponse, String> {
    use crate::win::control::send_control;
    match send_control(request, Duration::from_secs(120)) {
        Ok(Some(response)) => Ok(response),
        Ok(None) => Err(
            "service tidak menjawab pipe kontrol (berhenti?)".to_string(),
        ),
        Err(e) => Err(e.to_string()),
    }
}

/// Worker GUI klien service (fitur 6): tidak memiliki runtime,
/// semua perintah diterjemahkan ke pipe service dan snapshot
/// dipoll berkala (termasuk notifikasi tray yang mengantre di
/// service selagi GUI tertutup). Menutup GUI hanya menghentikan
/// worker ini; hotspot di service tidak tersentuh.
fn remote_worker_loop(
    cmd_rx: Receiver<Command>,
    snap_tx: Sender<WorkerEvent>,
    wake: Wake,
) {
    let send_snapshot = |error: Option<String>| {
        let mut snapshot = remote_snapshot();
        if let Some(error) = error {
            // Error perintah terakhir menang atas snapshot
            // sesudahnya, supaya kegagalan Start/Stop terlihat
            // walau snapshot berikutnya bersih.
            if snapshot.last_error.is_none() {
                snapshot.last_error = Some(error);
            }
        }
        let _ = snap_tx.send(WorkerEvent::Snapshot(snapshot));
        wake();
    };
    let send_done = |kind: CommandKind| {
        let _ = snap_tx.send(WorkerEvent::CommandDone(kind));
        wake();
    };
    send_snapshot(None);
    let mut last_refresh = Instant::now();
    loop {
        match cmd_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(Command::Start(cfg)) => {
                let error = ensure_service_running()
                    .and_then(|()| {
                        remote_command(ControlRequest::StartConfig(cfg))
                    })
                    .and_then(|response| {
                        if response.ok {
                            Ok(())
                        } else {
                            Err(response.body)
                        }
                    })
                    .err();
                send_snapshot(error);
                send_done(CommandKind::Start);
                last_refresh = Instant::now();
            }
            Ok(Command::Stop) => {
                let error = remote_command(ControlRequest::Stop)
                    .and_then(|response| {
                        if response.ok {
                            Ok(())
                        } else {
                            Err(response.body)
                        }
                    })
                    .err();
                send_snapshot(error);
                send_done(CommandKind::Stop);
                last_refresh = Instant::now();
            }
            Ok(Command::Control(request, reply)) => {
                // GUI klien tidak punya pipe server sendiri; ini
                // hanya jaga-jaga jalur internal, diteruskan apa
                // adanya ke service (Quit = stop hotspot saja).
                let response = remote_command(request)
                    .unwrap_or_else(ControlResponse::err);
                send_snapshot(None);
                let _ = reply.send(response);
                last_refresh = Instant::now();
            }
            Ok(Command::ApplyConfig(cfg)) => {
                let error = match remote_command(
                    ControlRequest::ApplyConfig(cfg.clone()),
                ) {
                    Ok(response) if response.ok => None,
                    Ok(response) => Some(response.body),
                    // Service berhenti: tulis langsung config
                    // ProgramData yang akan dibacanya saat start
                    // (GUI Administrator punya akses ACL-nya).
                    Err(_) => cfg
                        .save(&AppPaths::for_service().config)
                        .err()
                        .map(|e| format!("simpan config service gagal: {e}")),
                };
                send_snapshot(error);
                last_refresh = Instant::now();
            }
            Ok(Command::SetAutostart(enabled)) => {
                // Lewat pipe bila service jalan (host memperbarui
                // cache snapshot-nya); langsung SCM+task bila
                // service berhenti.
                let error = match remote_command(
                    ControlRequest::SetAutostart(enabled),
                ) {
                    Ok(response) if response.ok => None,
                    Ok(response) => Some(response.body),
                    Err(_) => {
                        let direct = crate::win::scm::set_service_start_type(
                            enabled,
                        )
                        .and_then(|()| {
                            if enabled {
                                let exe = std::env::current_exe().map_err(
                                    |e| {
                                        crate::core::hotspot::WinError::new(
                                            "autostart",
                                            0,
                                            e.to_string(),
                                        )
                                    },
                                )?;
                                crate::win::install_autostart(&exe)
                            } else {
                                crate::win::remove_autostart()
                            }
                        });
                        direct.err().map(|e| e.to_string())
                    }
                };
                send_snapshot(error);
                send_done(CommandKind::SetAutostart);
                last_refresh = Instant::now();
            }
            Ok(Command::SetBlacklist(macs)) => {
                let _ = remote_command(ControlRequest::SetBlacklist(macs));
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::SetPaused(macs)) => {
                let _ = remote_command(ControlRequest::SetPaused(macs));
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::SetAutoReboot(enabled)) => {
                let _ = remote_command(ControlRequest::SetAutoReboot(enabled));
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::SetNotifyUpstream(enabled)) => {
                let _ =
                    remote_command(ControlRequest::SetNotifyUpstream(enabled));
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::SetBandwidth(limit)) => {
                let _ = remote_command(ControlRequest::SetBandwidth(limit));
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::SetDnsMode(mode, shared_dns)) => {
                let _ = remote_command(ControlRequest::SetDnsMode(
                    mode, shared_dns,
                ));
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::SetNightSchedules(schedules)) => {
                let _ = remote_command(ControlRequest::SetNightSchedules(
                    schedules,
                ));
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::SetYoutubeLimits(limits)) => {
                let _ = remote_command(ControlRequest::SetYoutubeLimits(
                    limits,
                ));
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::RefreshSnapshot) => {
                send_snapshot(None);
                last_refresh = Instant::now();
            }
            Ok(Command::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if last_refresh.elapsed() >= Duration::from_secs(REFRESH_SECS) {
            last_refresh = Instant::now();
            send_snapshot(None);
        }
    }
}

/// Handle kontrol anak + font; diisi di WM_CREATE.
#[derive(Clone, Copy)]
struct Controls {
    heading: HWND,
    subtitle: HWND,
    separator_top: HWND,
    banner: HWND,
    restart: HWND,
    status: HWND,
    message: HWND,
    message_time: HWND,
    separator_form: HWND,
    ssid_label: HWND,
    ssid: HWND,
    password_label: HWND,
    password: HWND,
    show_password: HWND,
    validation: HWND,
    upstream_label: HWND,
    upstream: HWND,
    language_label: HWND,
    language: HWND,
    gateway_label: HWND,
    gateway: HWND,
    pool_label: HWND,
    pool_start: HWND,
    pool_end: HWND,
    lease_label: HWND,
    lease: HWND,
    dns_label: HWND,
    dns_mode: HWND,
    dns: HWND,
    dns_note: HWND,
    save: HWND,
    start: HWND,
    stop: HWND,
    separator_autostart: HWND,
    autostart: HWND,
    autostart_unknown: HWND,
    auto_start: HWND,
    separator_clients: HWND,
    clients_label: HWND,
    clients: HWND,
    blacklist_btn: HWND,
    pause_btn: HWND,
    qr_btn: HWND,
    history_btn: HWND,
    settings_btn: HWND,
    settings_close: HWND,
    anti_sleep: HWND,
    wlan_ps: HWND,
    notify: HWND,
    notify_upstream: HWND,
    auto_reboot: HWND,
    bandwidth_label: HWND,
    bandwidth_per_client: HWND,
    bandwidth_per_client_unit: HWND,
    bandwidth_total: HWND,
    bandwidth_total_unit: HWND,
    auto_fair: HWND,
    queue_tree: HWND,
    queue_total: HWND,
    queue_total_unit: HWND,
    queue_shares_label: HWND,
    queue_share_call: HWND,
    queue_share_game: HWND,
    queue_share_browse: HWND,
    queue_share_yt: HWND,
    queue_share_dl: HWND,
    queue_pcq: HWND,
    ttl_normalize: HWND,
    portal_code_label: HWND,
    portal_code: HWND,
    portal_monitor: HWND,
    portal_auto_login: HWND,
    portal_status_label: HWND,
    portal_status_url: HWND,
    portal_login_label: HWND,
    portal_login_url: HWND,
    schedule_label: HWND,
    schedule_enabled: HWND,
    schedule_start: HWND,
    schedule_dash: HWND,
    schedule_end: HWND,
    schedule_set: HWND,
    schedule_remove: HWND,
    schedule_list_label: HWND,
    schedule_list: HWND,
    yt_label: HWND,
    yt_enabled: HWND,
    yt_session: HWND,
    yt_break: HWND,
    yt_daily: HWND,
    yt_set: HWND,
    yt_remove: HWND,
    history_range_day: HWND,
    history_range_week: HWND,
    history_range_month: HWND,
    history_range_custom: HWND,
    history_from_label: HWND,
    history_from: HWND,
    history_to_label: HWND,
    history_to: HWND,
    history_apply: HWND,
    history_devices_label: HWND,
    history_devices_list: HWND,
    history_daily_label: HWND,
    history_daily_list: HWND,
    history_close: HWND,
    traffic_btn: HWND,
    traffic_total: HWND,
    traffic_graph: HWND,
    traffic_classes_label: HWND,
    traffic_classes_list: HWND,
    traffic_clients_label: HWND,
    traffic_clients_list: HWND,
    traffic_close: HWND,
    footer: HWND,
}

impl Controls {
    fn new() -> Self {
        let n = null_hwnd();
        Self {
            heading: n,
            subtitle: n,
            separator_top: n,
            banner: n,
            restart: n,
            status: n,
            message: n,
            message_time: n,
            separator_form: n,
            ssid_label: n,
            ssid: n,
            password_label: n,
            password: n,
            show_password: n,
            validation: n,
            upstream_label: n,
            upstream: n,
            language_label: n,
            language: n,
            gateway_label: n,
            gateway: n,
            pool_label: n,
            pool_start: n,
            pool_end: n,
            lease_label: n,
            lease: n,
            dns_label: n,
            dns_mode: n,
            dns: n,
            dns_note: n,
            save: n,
            start: n,
            stop: n,
            separator_autostart: n,
            autostart: n,
            autostart_unknown: n,
            auto_start: n,
            separator_clients: n,
            clients_label: n,
            clients: n,
            blacklist_btn: n,
            pause_btn: n,
            qr_btn: n,
            history_btn: n,
            settings_btn: n,
            settings_close: n,
            anti_sleep: n,
            wlan_ps: n,
            notify: n,
            notify_upstream: n,
            auto_reboot: n,
            bandwidth_label: n,
            bandwidth_per_client: n,
            bandwidth_per_client_unit: n,
            bandwidth_total: n,
            bandwidth_total_unit: n,
            auto_fair: n,
            queue_tree: n,
            queue_total: n,
            queue_total_unit: n,
            queue_shares_label: n,
            queue_share_call: n,
            queue_share_game: n,
            queue_share_browse: n,
            queue_share_yt: n,
            queue_share_dl: n,
            queue_pcq: n,
            ttl_normalize: n,
            portal_code_label: n,
            portal_code: n,
            portal_monitor: n,
            portal_auto_login: n,
            portal_status_label: n,
            portal_status_url: n,
            portal_login_label: n,
            portal_login_url: n,
            schedule_label: n,
            schedule_enabled: n,
            schedule_start: n,
            schedule_dash: n,
            schedule_end: n,
            schedule_set: n,
            schedule_remove: n,
            schedule_list_label: n,
            schedule_list: n,
            yt_label: n,
            yt_enabled: n,
            yt_session: n,
            yt_break: n,
            yt_daily: n,
            yt_set: n,
            yt_remove: n,
            history_range_day: n,
            history_range_week: n,
            history_range_month: n,
            history_range_custom: n,
            history_from_label: n,
            history_from: n,
            history_to_label: n,
            history_to: n,
            history_apply: n,
            history_devices_label: n,
            history_devices_list: n,
            history_daily_label: n,
            history_daily_list: n,
            history_close: n,
            traffic_btn: n,
            traffic_total: n,
            traffic_graph: n,
            traffic_classes_label: n,
            traffic_classes_list: n,
            traffic_clients_label: n,
            traffic_clients_list: n,
            traffic_close: n,
            footer: n,
        }
    }

    fn all(&self) -> [HWND; 115] {
        [
            self.heading,
            self.subtitle,
            self.separator_top,
            self.banner,
            self.restart,
            self.status,
            self.message,
            self.message_time,
            self.separator_form,
            self.ssid_label,
            self.ssid,
            self.password_label,
            self.password,
            self.show_password,
            self.validation,
            self.upstream_label,
            self.upstream,
            self.language_label,
            self.language,
            self.gateway_label,
            self.gateway,
            self.pool_label,
            self.pool_start,
            self.pool_end,
            self.lease_label,
            self.lease,
            self.dns_label,
            self.dns_mode,
            self.dns,
            self.dns_note,
            self.save,
            self.start,
            self.stop,
            self.separator_autostart,
            self.autostart,
            self.autostart_unknown,
            self.auto_start,
            self.separator_clients,
            self.clients_label,
            self.clients,
            self.blacklist_btn,
            self.pause_btn,
            self.qr_btn,
            self.history_btn,
            self.settings_btn,
            self.settings_close,
            self.anti_sleep,
            self.wlan_ps,
            self.notify,
            self.notify_upstream,
            self.auto_reboot,
            self.bandwidth_label,
            self.bandwidth_per_client,
            self.bandwidth_per_client_unit,
            self.bandwidth_total,
            self.bandwidth_total_unit,
            self.auto_fair,
            self.queue_tree,
            self.queue_total,
            self.queue_total_unit,
            self.queue_shares_label,
            self.queue_share_call,
            self.queue_share_game,
            self.queue_share_browse,
            self.queue_share_yt,
            self.queue_share_dl,
            self.queue_pcq,
            self.ttl_normalize,
            self.portal_code_label,
            self.portal_code,
            self.portal_monitor,
            self.portal_auto_login,
            self.portal_status_label,
            self.portal_status_url,
            self.portal_login_label,
            self.portal_login_url,
            self.schedule_label,
            self.schedule_enabled,
            self.schedule_start,
            self.schedule_dash,
            self.schedule_end,
            self.schedule_set,
            self.schedule_remove,
            self.schedule_list_label,
            self.schedule_list,
            self.yt_label,
            self.yt_enabled,
            self.yt_session,
            self.yt_break,
            self.yt_daily,
            self.yt_set,
            self.yt_remove,
            self.history_range_day,
            self.history_range_week,
            self.history_range_month,
            self.history_range_custom,
            self.history_from_label,
            self.history_from,
            self.history_to_label,
            self.history_to,
            self.history_apply,
            self.history_devices_label,
            self.history_devices_list,
            self.history_daily_label,
            self.history_daily_list,
            self.history_close,
            self.traffic_btn,
            self.traffic_total,
            self.traffic_graph,
            self.traffic_classes_label,
            self.traffic_classes_list,
            self.traffic_clients_label,
            self.traffic_clients_list,
            self.traffic_close,
            self.footer,
        ]
    }
}

struct App {
    paths: AppPaths,
    /// GUI klien Windows Service (fitur 6): runtime milik
    /// service, Keluar hanya menutup GUI.
    remote: bool,
    // Form (dimuat dari config, disimpan saat Simpan/Start/toggle).
    mode: Mode,
    language: Language,
    ssid: String,
    passphrase: String,
    upstream_name: Option<String>,
    auto_start_hotspot: bool,
    blacklist: Vec<String>,
    paused: Vec<String>,
    anti_sleep: bool,
    wlan_power_saving_off: bool,
    notify_new_client: bool,
    notify_upstream: bool,
    auto_reboot: bool,
    bandwidth_per_client_kbps: u32,
    bandwidth_total_kbps: u32,
    bandwidth_auto_fair: bool,
    queue_tree: QueueTree,
    ttl_normalize: bool,
    /// Pantau + login otomatis portal voucher MikroTik.
    portal_monitor_enabled: bool,
    portal_auto_login_enabled: bool,
    /// Isi field kode voucher Pengaturan. Belum diubah =
    /// bintang sejumlah karakter kode tersimpan
    /// (`voucher_code_mask`); sudah diubah = kode pengganti,
    /// atau kosong bila user sengaja mengosongkannya.
    voucher_code: String,
    /// Bintang mask kode tersimpan saat field terakhir
    /// dimuat/disimpan. Pembanding untuk membedakan mask
    /// utuh (pertahankan blob) dari edit/pengosongan.
    voucher_code_mask: String,
    /// Field sudah diubah user sejak mask dimuat. Hanya
    /// keadaan ini yang boleh mengganti/menghapus blob
    /// tersimpan saat Simpan.
    voucher_code_dirty: bool,
    voucher_code_dpapi: String,
    portal_status_url: String,
    portal_login_url: String,
    night_schedules: Vec<NightSchedule>,
    youtube_limits: Vec<YoutubeLimit>,
    /// Mode DNS efektif yang ditampilkan combobox (config lama
    /// DNS eksplisit tampil Custom) + IP kustom yang
    /// dipertahankan selagi mode lain dipilih, supaya ganti
    /// mode bolak-balik tidak menghapus ketikan user.
    dns_mode: DnsMode,
    custom_dns: String,
    /// (mode, DNS dibagikan) terakhir dikirim ke runtime;
    /// Simpan berulang tanpa perubahan tidak spam log service.
    dns_applied: (DnsMode, String),
    /// MAC yang sedang diedit editor jam malam: klien terpilih
    /// di tabel, atau entri yang dipilih di daftar jadwal
    /// (perangkat offline tetap bisa diedit/dihapus).
    schedule_target: Option<String>,
    /// MAC klien terpilih terakhir; perubahan pilihan memuat
    /// ulang editor, refresh berkala tidak menimpa ketikan.
    last_selected_client_mac: Option<String>,
    schedule_list_labels: Vec<String>,
    schedule_label_shown: String,
    yt_label_shown: String,
    net: RouterNet,
    show_password: bool,
    config_error: Option<String>,
    local_error: Option<String>,
    local_info: Option<String>,
    snapshot: Snapshot,
    /// Bacaan config terakhir yang sudah diadopsi GUI;
    /// polling snapshot membandingkan file config service
    /// terhadap ini supaya perubahan eksternal (API lokal)
    /// tampil real-time tanpa menimpa edit lokal belum simpan.
    last_service_config: Config,
    have_snapshot: bool,
    /// Pemulihan orphan otomatis berjalan/menunggu retry:
    /// Start/Stop terkunci sampai snapshot menyatakan selesai.
    recovering: bool,
    busy: Option<(CommandKind, &'static str)>,
    /// Worker gagal dibuat atau berhenti (channel putus): perintah
    /// Start/Stop/autostart dinonaktifkan, busy tidak boleh macet
    /// menunggu CommandDone yang tidak akan datang.
    worker_failed: bool,
    /// Kematian worker sudah ditampilkan ke user (sekali saja;
    /// channel putus terbaca tiap polling, jendela tidak boleh
    /// dipaksa tampil berulang sesudah user menyembunyikannya).
    worker_death_reported: bool,
    cmd_tx: Sender<Command>,
    snap_rx: Receiver<WorkerEvent>,
    tray_rx: Receiver<TrayEvent>,
    tray: Option<TrayHandle>,
    /// `--autostart` + config meminta: start sesudah snapshot
    /// pertama membuktikan hotspot belum jalan dan kita admin.
    pending_auto_start: bool,
    /// Keluar sesudah Stop yang sedang jalan selesai.
    pending_quit: bool,
    quitting: bool,
    destroy_posted: bool,
    // Keadaan jendela native.
    hwnd: HWND,
    settings_hwnd: HWND,
    history_hwnd: HWND,
    /// Rentang dialog Riwayat: 0 Hari, 1 Minggu, 2 Bulan,
    /// 3 Custom (tanggal Dari/Sampai).
    traffic_hwnd: HWND,
    /// Dialog Traffic sedang tampil: snapshot diminta tiap
    /// detik (timer GUI) selama ini true.
    traffic_open: bool,
    traffic_sampler: TrafficSampler,
    traffic_epoch: Instant,
    traffic_rows_shown: Vec<Vec<String>>,
    /// Sort klik header: tabel klien utama, kelas traffic,
    /// klien traffic. Default tanpa sort (urutan snapshot /
    /// prioritas kelas / laju terbesar).
    clients_sort: SortState,
    traffic_classes_sort: SortState,
    traffic_clients_sort: SortState,
    history_range: i32,
    /// Picker tanggal Custom sudah diberi default sekali.
    history_dates_set: bool,
    controls: Controls,
    controls_created: bool,
    dpi: u32,
    font: HFONT,
    font_bold: HFONT,
    font_small: HFONT,
    /// Item combobox upstream sejajar dengan isinya; indeks 0 =
    /// otomatis (None).
    upstream_items: Vec<Option<String>>,
    upstream_labels: Vec<String>,
    /// Baris tabel klien yang sedang tampil: [nama, IP, upload,
    /// download, status] per baris.
    clients_shown: Vec<[String; 6]>,
    status_shown: String,
    message_shown: String,
    /// Keterangan waktu pesan log homepage yang sedang tampil
    /// (di kanan field pesan); diperbarui hanya saat isi pesan
    /// berubah, jadi menunjukkan kapan log itu terjadi.
    message_time_shown: String,
    message_color: COLORREF,
    validation_shown: String,
    clients_label_shown: String,
    banner_shown: Option<bool>,
    autostart_unknown_shown: Option<bool>,
    /// Slot HWND untuk wake worker/tray; dikosongkan saat destroy
    /// supaya wake tidak mem-post ke HWND basi yang bisa dipakai ulang.
    hwnd_slot: Arc<AtomicIsize>,
}

impl Drop for App {
    fn drop(&mut self) {
        for font in [self.font, self.font_bold, self.font_small] {
            if !font.0.is_null() {
                unsafe {
                    let _ = DeleteObject(font.into());
                }
            }
        }
    }
}

impl App {
    fn new(
        paths: AppPaths,
        autostart_flag: bool,
        remote: bool,
        wake: Wake,
        tray_rx: Receiver<TrayEvent>,
        hwnd_slot: Arc<AtomicIsize>,
    ) -> Self {
        let (cfg, config_error) = match Config::load(&paths.config) {
            Ok(cfg) => (cfg, None),
            Err(e) => (Config::default(), Some(e.to_string())),
        };
        let (cmd_tx, cmd_rx) = channel::<Command>();
        let (snap_tx, snap_rx) = channel::<WorkerEvent>();
        let worker_paths = paths.clone();
        let worker_error = std::thread::Builder::new()
            .name("hotspot-worker".into())
            .spawn(move || {
                if remote {
                    remote_worker_loop(cmd_rx, snap_tx, wake)
                } else {
                    worker_loop(worker_paths, cmd_rx, snap_tx, wake)
                }
            })
            .err()
            .map(|e| format!("worker thread gagal dibuat: {e}"));
        let worker_failed = worker_error.is_some();
        // Mode efektif untuk combobox: config lama DNS
        // eksplisit tampil Custom (perilakunya memang itu),
        // IP-nya dipertahankan sebagai IP kustom.
        let dns_mode = cfg.effective_dns_mode();
        let custom_dns = if cfg.net.dns != cfg.net.gateway {
            cfg.net.dns.clone()
        } else {
            String::new()
        };
        let dns_applied = (dns_mode, cfg.router_net_for_runtime().dns);
        // Field kode voucher menampilkan bintang sejumlah
        // karakter kode tersimpan. Plaintext hanya dibuka
        // sesaat untuk menghitung panjangnya, lalu dibuang;
        // yang hidup di GUI hanya mask-nya. Blob yang gagal
        // dibuka = mask kosong tetapi tidak dirty, jadi
        // Simpan tanpa edit tidak menghapus blob itu.
        let voucher_code_mask = if cfg.voucher_code_dpapi.trim().is_empty() {
            String::new()
        } else {
            decrypt_voucher_code(&cfg.voucher_code_dpapi)
                .map(|mut code| {
                    let mask = voucher_code_mask(code.chars().count());
                    code.clear();
                    mask
                })
                .unwrap_or_default()
        };
        let voucher_code = voucher_code_mask.clone();
        let last_service_config = cfg.sanitized_for_polling();
        Self {
            // Service memiliki auto-start boot; GUI klien yang
            // dibuka task logon tidak menyalakan hotspot sendiri
            // (itu akan mengalahkan autostart mati).
            pending_auto_start: !remote
                && autostart_flag
                && cfg.auto_start_hotspot,
            mode: cfg.mode,
            language: cfg.language,
            ssid: cfg.ssid,
            passphrase: cfg.passphrase,
            upstream_name: cfg.upstream_adapter,
            auto_start_hotspot: cfg.auto_start_hotspot,
            blacklist: cfg.blacklist,
            paused: cfg.paused,
            anti_sleep: cfg.anti_sleep,
            wlan_power_saving_off: cfg.wlan_power_saving_off,
            notify_new_client: cfg.notify_new_client,
            notify_upstream: cfg.notify_upstream,
            auto_reboot: cfg.auto_reboot,
            bandwidth_per_client_kbps: cfg.bandwidth_per_client_kbps,
            bandwidth_total_kbps: cfg.bandwidth_total_kbps,
            bandwidth_auto_fair: cfg.bandwidth_auto_fair,
            queue_tree: cfg.queue_tree,
            ttl_normalize: cfg.ttl_normalize,
            portal_monitor_enabled: cfg.portal_monitor_enabled,
            portal_auto_login_enabled: cfg.portal_auto_login_enabled,
            voucher_code,
            voucher_code_mask,
            voucher_code_dirty: false,
            voucher_code_dpapi: cfg.voucher_code_dpapi,
            portal_status_url: cfg.portal_status_url,
            portal_login_url: cfg.portal_login_url,
            night_schedules: cfg.night_schedules,
            youtube_limits: cfg.youtube_limits,
            dns_mode,
            custom_dns,
            dns_applied,
            schedule_target: None,
            last_selected_client_mac: None,
            schedule_list_labels: Vec::new(),
            schedule_label_shown: String::new(),
            yt_label_shown: String::new(),
            net: cfg.net,
            show_password: false,
            config_error,
            local_error: worker_error,
            local_info: None,
            snapshot: Snapshot {
                is_admin: is_admin(),
                ..Snapshot::default()
            },
            last_service_config,
            have_snapshot: false,
            recovering: false,
            busy: None,
            worker_failed,
            worker_death_reported: false,
            cmd_tx,
            snap_rx,
            tray_rx,
            tray: None,
            paths,
            remote,
            pending_quit: false,
            quitting: false,
            destroy_posted: false,
            hwnd: null_hwnd(),
            settings_hwnd: null_hwnd(),
            history_hwnd: null_hwnd(),
            traffic_hwnd: null_hwnd(),
            traffic_open: false,
            traffic_sampler: TrafficSampler::new(),
            traffic_epoch: Instant::now(),
            traffic_rows_shown: Vec::new(),
            clients_sort: SortState::default(),
            traffic_classes_sort: SortState::default(),
            traffic_clients_sort: SortState::default(),
            history_range: 1,
            history_dates_set: false,
            controls: Controls::new(),
            controls_created: false,
            dpi: 96,
            font: HFONT(std::ptr::null_mut()),
            font_bold: HFONT(std::ptr::null_mut()),
            font_small: HFONT(std::ptr::null_mut()),
            upstream_items: Vec::new(),
            upstream_labels: Vec::new(),
            clients_shown: Vec::new(),
            status_shown: String::new(),
            message_shown: String::new(),
            message_time_shown: String::new(),
            message_color: COLORREF(0),
            validation_shown: String::new(),
            clients_label_shown: String::new(),
            banner_shown: None,
            autostart_unknown_shown: None,
            hwnd_slot,
        }
    }

    fn t(&self) -> Strings {
        strings(self.language)
    }

    /// Start/Stop terkunci: snapshot pertama belum datang
    /// (pemulihan orphan launch bisa berjalan), perintah manual
    /// sedang jalan, atau pemulihan orphan belum selesai.
    fn start_stop_locked(&self) -> bool {
        start_stop_locked(self.have_snapshot, self.busy.is_some(), self.recovering)
    }

    fn form_config(&self, autostart: bool) -> Config {
        Config {
            mode: self.mode,
            language: self.language,
            ssid: self.ssid.clone(),
            passphrase: self.passphrase.clone(),
            upstream_adapter: self.upstream_name.clone(),
            autostart,
            auto_start_hotspot: self.auto_start_hotspot,
            blacklist: self.blacklist.clone(),
            paused: self.paused.clone(),
            anti_sleep: self.anti_sleep,
            wlan_power_saving_off: self.wlan_power_saving_off,
            notify_new_client: self.notify_new_client,
            notify_upstream: self.notify_upstream,
            auto_reboot: self.auto_reboot,
            bandwidth_per_client_kbps: self.bandwidth_per_client_kbps,
            bandwidth_total_kbps: self.bandwidth_total_kbps,
            bandwidth_auto_fair: self.bandwidth_auto_fair,
            queue_tree: self.queue_tree,
            ttl_normalize: self.ttl_normalize,
            portal_monitor_enabled: self.portal_monitor_enabled,
            portal_auto_login_enabled: self.portal_auto_login_enabled,
            voucher_code_dpapi: self.voucher_code_dpapi.clone(),
            portal_status_url: self.portal_status_url.clone(),
            portal_login_url: self.portal_login_url.clone(),
            night_schedules: self.night_schedules.clone(),
            youtube_limits: self.youtube_limits.clone(),
            dns_mode: self.dns_mode,
            net: self.net.clone(),
        }
    }

    fn bandwidth_limit(&self) -> BandwidthLimit {
        BandwidthLimit {
            per_client_kbps: self.bandwidth_per_client_kbps,
            total_kbps: self.bandwidth_total_kbps,
            auto_fair: self.bandwidth_auto_fair,
        }
    }

    /// Baca+validasi field bandwidth dari kontrol Pengaturan.
    /// Kosong = 0 (mati). Bukan angka / di luar rentang /
    /// Auto-Fair tanpa total = error yang ditampilkan, config
    /// tidak disimpan (pola yang sama dengan setting jaringan).
    fn bandwidth_from_controls(&self) -> Result<BandwidthLimit, String> {
        if !self.controls_created {
            let limit = self.bandwidth_limit();
            limit.validate()?;
            return Ok(limit);
        }
        let parse = |hwnd: HWND, label: &str| -> Result<u32, String> {
            let text = get_text(hwnd);
            let text = text.trim();
            if text.is_empty() {
                return Ok(0);
            }
            text.parse::<u32>()
                .map_err(|_| format!("{label} harus angka kbps, bukan \"{text}\""))
        };
        let limit = BandwidthLimit {
            per_client_kbps: parse(
                self.controls.bandwidth_per_client,
                "bandwidth per klien",
            )?,
            total_kbps: parse(self.controls.bandwidth_total, "bandwidth total")?,
            auto_fair: is_checked(self.controls.auto_fair),
        };
        limit.validate()?;
        Ok(limit)
    }

    /// Terapkan limit bandwidth tersimpan ke runtime hidup
    /// (tanpa restart hotspot), pola SetAutoReboot/SetPaused.
    fn apply_bandwidth_runtime(&self) {
        let _ = self.cmd_tx.send(Command::SetBandwidth(self.bandwidth_limit()));
    }

    /// Terapkan mode DNS tersimpan ke forwarder hidup (tanpa
    /// restart hotspot), pola apply_bandwidth_runtime. Hanya
    /// dikirim bila berubah dari yang terakhir diterapkan;
    /// Start berikutnya membaca mode yang sama dari config.
    fn apply_dns_runtime(&mut self) {
        let shared = self.net.dns.clone();
        if self.dns_applied == (self.dns_mode, shared.clone()) {
            return;
        }
        let gateway: std::net::Ipv4Addr = self
            .net
            .gateway
            .parse()
            .unwrap_or(std::net::Ipv4Addr::new(192, 168, 50, 1));
        let shared_ip = shared.parse().unwrap_or(gateway);
        self.dns_applied = (self.dns_mode, shared);
        let _ = self
            .cmd_tx
            .send(Command::SetDnsMode(self.dns_mode, shared_ip));
    }

    /// Isi ulang combobox mode DNS dalam bahasa aktif,
    /// pilihan mengikuti `dns_mode` (urutan DnsMode::ALL).
    fn fill_dns_mode_combo(&self) {
        if !self.controls_created {
            return;
        }
        let t = self.t();
        let labels = [
            t.dns_mode_upstream,
            t.dns_mode_adblock,
            t.dns_mode_family,
            t.dns_mode_custom,
        ];
        let _guard = UpdateGuard::new();
        unsafe {
            SendMessageW(self.controls.dns_mode, CB_RESETCONTENT, None, None);
            for label in labels {
                let label_w = wide(label);
                SendMessageW(
                    self.controls.dns_mode,
                    CB_ADDSTRING,
                    None,
                    Some(LPARAM(label_w.as_ptr() as isize)),
                );
            }
            let sel = DnsMode::ALL
                .iter()
                .position(|m| *m == self.dns_mode)
                .unwrap_or(0);
            SendMessageW(
                self.controls.dns_mode,
                CB_SETCURSEL,
                Some(WPARAM(sel)),
                None,
            );
        }
    }


    /// Adopsi perubahan config dari luar GUI (API lokal /
    /// proses lain) yang menulis file config service. Dipanggil
    /// tiap snapshot polling (5 detik) dan saat buka dari tray,
    /// jadi GUI real-time tanpa tutup-buka. Hanya kelompok yang
    /// berubah sejak bacaan terakhir yang diadopsi; kelompok
    /// yang kontrolnya sedang fokus (user mengetik) dilewati
    /// dan dicoba lagi polling berikutnya, edit tidak tertimpa.
    fn adopt_external_config(&mut self) {
        if !self.controls_created {
            return;
        }
        let Ok(cfg) = Config::load(&self.paths.config) else {
            return;
        };
        let cfg = cfg.sanitized_for_polling();
        if cfg == self.last_service_config {
            return;
        }
        let old = self.last_service_config.clone();
        let changes = external_config_changes(&old, &cfg);
        let mut new_last = cfg.clone();
        let c = self.controls;
        let focused = |hwnds: &[HWND]| {
            let focus = unsafe { GetFocus() };
            !focus.0.is_null() && hwnds.contains(&focus)
        };
        let mut language_changed = false;
        {
            let _guard = UpdateGuard::new();
            if changes.youtube_limits {
                if focused(&[c.yt_enabled, c.yt_session, c.yt_break, c.yt_daily]) {
                    new_last.youtube_limits = old.youtube_limits.clone();
                } else {
                    self.youtube_limits = cfg.youtube_limits.clone();
                    if let Some(target) = self.schedule_target.clone() {
                        self.load_yt_editor(&target);
                    }
                }
            }
            if changes.night_schedules {
                if focused(&[
                    c.schedule_enabled,
                    c.schedule_start,
                    c.schedule_end,
                ]) {
                    new_last.night_schedules = old.night_schedules.clone();
                } else {
                    self.night_schedules = cfg.night_schedules.clone();
                    self.schedule_list_labels.clear();
                    if let Some(target) = self.schedule_target.clone() {
                        let entry = self
                            .night_schedules
                            .iter()
                            .find(|e| same_schedule_mac(&e.mac, &target));
                        match entry {
                            Some(entry) => {
                                set_checked(c.schedule_enabled, entry.enabled);
                                set_text(c.schedule_start, &entry.start.clone());
                                set_text(c.schedule_end, &entry.end.clone());
                            }
                            None => {
                                set_checked(c.schedule_enabled, false);
                                set_text(c.schedule_start, DEFAULT_NIGHT_START);
                                set_text(c.schedule_end, DEFAULT_NIGHT_END);
                            }
                        }
                    }
                }
            }
            if changes.queue_tree {
                if focused(&[
                    c.queue_tree,
                    c.queue_total,
                    c.queue_share_call,
                    c.queue_share_game,
                    c.queue_share_browse,
                    c.queue_share_yt,
                    c.queue_share_dl,
                    c.queue_pcq,
                ]) {
                    new_last.queue_tree = old.queue_tree;
                } else {
                    self.queue_tree = cfg.queue_tree;
                    set_checked(c.queue_tree, self.queue_tree.enabled);
                    set_checked(c.queue_pcq, self.queue_tree.pcq_enabled);
                    set_text(c.queue_total, &self.queue_tree.total_kbps.to_string());
                    for (hwnd, v) in [
                        (c.queue_share_call, self.queue_tree.call_share_pct),
                        (c.queue_share_game, self.queue_tree.game_share_pct),
                        (c.queue_share_browse, self.queue_tree.browsing_share_pct),
                        (c.queue_share_yt, self.queue_tree.youtube_share_pct),
                        (c.queue_share_dl, self.queue_tree.download_share_pct),
                    ] {
                        set_text(hwnd, &v.to_string());
                    }
                }
            }
            if changes.bandwidth {
                if focused(&[c.bandwidth_per_client, c.bandwidth_total, c.auto_fair]) {
                    new_last.bandwidth_per_client_kbps = old.bandwidth_per_client_kbps;
                    new_last.bandwidth_total_kbps = old.bandwidth_total_kbps;
                    new_last.bandwidth_auto_fair = old.bandwidth_auto_fair;
                } else {
                    self.bandwidth_per_client_kbps = cfg.bandwidth_per_client_kbps;
                    self.bandwidth_total_kbps = cfg.bandwidth_total_kbps;
                    self.bandwidth_auto_fair = cfg.bandwidth_auto_fair;
                    set_text(
                        c.bandwidth_per_client,
                        &self.bandwidth_per_client_kbps.to_string(),
                    );
                    set_text(c.bandwidth_total, &self.bandwidth_total_kbps.to_string());
                    set_checked(c.auto_fair, self.bandwidth_auto_fair);
                }
            }
            if changes.portal {
                if focused(&[
                    c.portal_monitor,
                    c.portal_auto_login,
                    c.portal_status_url,
                    c.portal_login_url,
                ]) {
                    new_last.portal_monitor_enabled = old.portal_monitor_enabled;
                    new_last.portal_auto_login_enabled = old.portal_auto_login_enabled;
                    new_last.portal_status_url = old.portal_status_url.clone();
                    new_last.portal_login_url = old.portal_login_url.clone();
                } else {
                    self.portal_monitor_enabled = cfg.portal_monitor_enabled;
                    self.portal_auto_login_enabled = cfg.portal_auto_login_enabled;
                    self.portal_status_url = cfg.portal_status_url.clone();
                    self.portal_login_url = cfg.portal_login_url.clone();
                    set_checked(c.portal_monitor, self.portal_monitor_enabled);
                    set_checked(c.portal_auto_login, self.portal_auto_login_enabled);
                    set_text(c.portal_status_url, &self.portal_status_url.clone());
                    set_text(c.portal_login_url, &self.portal_login_url.clone());
                }
            }
            if changes.network {
                if focused(&[c.gateway, c.pool_start, c.pool_end, c.lease, c.dns, c.dns_mode, c.upstream]) {
                    new_last.net = old.net.clone();
                    new_last.dns_mode = old.dns_mode;
                    new_last.upstream_adapter = old.upstream_adapter.clone();
                    new_last.mode = old.mode;
                } else {
                    self.net = cfg.net.clone();
                    self.dns_mode = cfg.effective_dns_mode();
                    self.custom_dns = if cfg.net.dns != cfg.net.gateway {
                        cfg.net.dns.clone()
                    } else {
                        String::new()
                    };
                    self.upstream_name = cfg.upstream_adapter.clone();
                    self.mode = cfg.mode;
                    set_text(c.gateway, &self.net.gateway.clone());
                    set_text(c.pool_start, &self.net.pool_start.clone());
                    set_text(c.pool_end, &self.net.pool_end.clone());
                    set_text(c.lease, &(self.net.lease_secs / 3600).to_string());
                    set_text(c.dns, &self.custom_dns.clone());
                    self.upstream_labels.clear();
                }
            }
            if changes.identity {
                if focused(&[c.ssid, c.language]) {
                    new_last.ssid = old.ssid.clone();
                    new_last.language = old.language;
                } else {
                    self.ssid = cfg.ssid.clone();
                    set_text(c.ssid, &self.ssid.clone());
                    if self.language != cfg.language {
                        self.language = cfg.language;
                        language_changed = true;
                        unsafe {
                            SendMessageW(
                                c.language,
                                CB_SETCURSEL,
                                Some(WPARAM(match self.language {
                                    Language::Id => 0,
                                    Language::En => 1,
                                })),
                                None,
                            );
                        }
                    }
                }
            }
            if changes.toggles {
                if focused(&[
                    c.anti_sleep,
                    c.wlan_ps,
                    c.notify,
                    c.notify_upstream,
                    c.auto_reboot,
                    c.auto_start,
                    c.ttl_normalize,
                ]) {
                    new_last.anti_sleep = old.anti_sleep;
                    new_last.wlan_power_saving_off = old.wlan_power_saving_off;
                    new_last.notify_new_client = old.notify_new_client;
                    new_last.notify_upstream = old.notify_upstream;
                    new_last.auto_reboot = old.auto_reboot;
                    new_last.auto_start_hotspot = old.auto_start_hotspot;
                    new_last.ttl_normalize = old.ttl_normalize;
                } else {
                    self.anti_sleep = cfg.anti_sleep;
                    self.wlan_power_saving_off = cfg.wlan_power_saving_off;
                    self.notify_new_client = cfg.notify_new_client;
                    self.notify_upstream = cfg.notify_upstream;
                    self.auto_reboot = cfg.auto_reboot;
                    self.auto_start_hotspot = cfg.auto_start_hotspot;
                    self.ttl_normalize = cfg.ttl_normalize;
                    set_checked(c.anti_sleep, self.anti_sleep);
                    set_checked(c.wlan_ps, self.wlan_power_saving_off);
                    set_checked(c.notify, self.notify_new_client);
                    set_checked(c.notify_upstream, self.notify_upstream);
                    set_checked(c.auto_reboot, self.auto_reboot);
                    set_checked(c.auto_start, self.auto_start_hotspot);
                    set_checked(c.ttl_normalize, self.ttl_normalize);
                }
            }
            if changes.lists {
                self.blacklist = cfg.blacklist.clone();
                self.paused = cfg.paused.clone();
            }
        }
        self.last_service_config = new_last;
        if changes.network {
            self.fill_dns_mode_combo();
        }
        if language_changed {
            self.apply_language();
        }
    }

    /// Muat jadwal MAC ini ke editor jam malam (atau default
    /// 22:00-06:00 belum aktif bila belum ada jadwalnya) dan
    /// jadikan MAC itu target Terapkan/Hapus.
    fn load_schedule_editor(&mut self, mac: &str) {
        // Target ternormalisasi "AA-BB-.." bila MAC-nya sah,
        // supaya label/upsert konsisten dari jalur mana pun.
        self.schedule_target = Some(match parse_mac(mac) {
            Some(bytes) => format_mac(bytes),
            None => mac.to_string(),
        });
        if !self.controls_created {
            return;
        }
        self.load_yt_editor(mac);
        let entry = self
            .night_schedules
            .iter()
            .find(|s| same_schedule_mac(&s.mac, mac));
        let _guard = UpdateGuard::new();
        match entry {
            Some(entry) => {
                set_checked(self.controls.schedule_enabled, entry.enabled);
                set_text(self.controls.schedule_start, &entry.start.clone());
                set_text(self.controls.schedule_end, &entry.end.clone());
            }
            None => {
                set_checked(self.controls.schedule_enabled, false);
                set_text(self.controls.schedule_start, DEFAULT_NIGHT_START);
                set_text(self.controls.schedule_end, DEFAULT_NIGHT_END);
            }
        }
    }

    /// Label daftar jadwal (combobox): MAC, jendela, aktif/mati,
    /// hostname bila perangkatnya sedang dikenal snapshot.
    fn schedule_labels(&self) -> Vec<String> {
        let t = self.t();
        if self.night_schedules.is_empty() {
            return vec![t.schedule_none.to_string()];
        }
        self.night_schedules
            .iter()
            .map(|s| {
                let hostname = parse_mac(&s.mac).and_then(|mac| {
                    self.snapshot
                        .clients
                        .iter()
                        .find(|c| c.mac == mac)
                        .and_then(|c| c.hostname.clone())
                });
                match hostname {
                    Some(name) => format!(
                        "{}  {}  {} ({name})",
                        s.mac,
                        s.window_label(),
                        if s.enabled { t.schedule_on } else { t.schedule_off }
                    ),
                    None => format!(
                        "{}  {}  {}",
                        s.mac,
                        s.window_label(),
                        if s.enabled { t.schedule_on } else { t.schedule_off }
                    ),
                }
            })
            .collect()
    }

    /// Simpan daftar jadwal sesudah Terapkan/Hapus dan kirim ke
    /// runtime hidup. Simpan gagal (mis. setting bandwidth
    /// tidak valid) = daftar dikembalikan seperti semula,
    /// runtime tidak disentuh: disk dan runtime tidak boleh
    /// diam-diam berbeda.
    fn persist_schedules(&mut self, backup: Vec<NightSchedule>) {
        self.sync_form_from_controls();
        self.local_error = None;
        self.save_config();
        if self.local_error.is_some() {
            self.night_schedules = backup;
            return;
        }
        let _ = self
            .cmd_tx
            .send(Command::SetNightSchedules(self.night_schedules.clone()));
        self.local_info = Some(self.t().saved.to_string());
    }

    fn load_yt_editor(&mut self, mac: &str) {
        if !self.controls_created {
            return;
        }
        let entry = self
            .youtube_limits
            .iter()
            .find(|l| same_schedule_mac(&l.mac, mac));
        let _guard = UpdateGuard::new();
        match entry {
            Some(entry) => {
                set_checked(self.controls.yt_enabled, entry.enabled);
                set_text(self.controls.yt_session, &entry.session_minutes.to_string());
                set_text(self.controls.yt_break, &entry.break_minutes.to_string());
                set_text(self.controls.yt_daily, &entry.daily_minutes.to_string());
            }
            None => {
                set_checked(self.controls.yt_enabled, false);
                set_text(self.controls.yt_session, "30");
                set_text(self.controls.yt_break, "15");
                set_text(self.controls.yt_daily, "240");
            }
        }
    }

    fn persist_yt_limits(&mut self, backup: Vec<YoutubeLimit>) {
        self.sync_form_from_controls();
        self.local_error = None;
        self.save_config();
        if self.local_error.is_some() {
            self.youtube_limits = backup;
            return;
        }
        let _ = self
            .cmd_tx
            .send(Command::SetYoutubeLimits(self.youtube_limits.clone()));
        self.local_info = Some(self.t().saved.to_string());
    }

    /// Tombol Riwayat: daftar pemakaian rentang terpilih dari
    /// SQLite (koneksi baca terpisah; WAL membuat ini tidak
    /// terhalang flush worker). Angka hari ini di sini adalah
    /// yang sudah ter-flush (maks 60 detik tertinggal dari
    /// kolom Hari ini di tabel, yang ikut menghitung pending).
    fn show_usage_history(&mut self) {
        // Tanggal Custom default seminggu terakhir; picker
        // kalender selalu punya nilai, jadi tetapkan sekali
        // saat dialog pertama dibuka (pilihan user sesudahnya
        // dipertahankan).
        if !self.history_dates_set {
            let today = local_date();
            set_picker_date(self.controls.history_from, today.add_days(-6));
            set_picker_date(self.controls.history_to, today);
            self.history_dates_set = true;
        }
        self.fill_usage_history();
        let t = self.t();
        set_text(
            self.history_hwnd,
            &format!("{} \u{2014} {}", t.history_title, WINDOW_TITLE),
        );
        self.layout_history();
        unsafe {
            let _ = ShowWindow(self.history_hwnd, SW_SHOW);
            let _ = SetForegroundWindow(self.history_hwnd);
        }
        repaint_all(self.history_hwnd);
    }

    /// Isi tabel dialog Riwayat sesuai rentang terpilih:
    /// Hari (hari ini), Minggu (7 hari), Bulan (30 hari),
    /// Custom (tanggal Dari/Sampai inklusif, bisa melihat
    /// hari kemarin-kemarin). Data per device digabung
    /// berdasarkan nama (MAC acak berubah tetap satu baris).
    fn fill_usage_history(&mut self) {
        let t = self.t();
        let decimal = match self.language {
            Language::Id => ',',
            Language::En => '.',
        };
        let today = local_date();
        let (from, to) = match self.history_range {
            0 => (today, today),
            2 => (today.add_days(-29), today),
            3 => {
                let from = picker_date(self.controls.history_from);
                let to = picker_date(self.controls.history_to);
                match (from, to) {
                    (Some(from), Some(to)) if from <= to => (from, to),
                    _ => {
                        show_error_message_box(
                            t.history_title,
                            t.history_date_invalid,
                        );
                        return;
                    }
                }
            }
            _ => (today.add_days(-6), today),
        };
        let result = UsageStore::open(&self.paths.usage).and_then(|store| {
            Ok((
                store.totals_range(from, to)?,
                store.history_range(from, to)?,
            ))
        });
        let (devices, daily) = match result {
            Ok(pair) => pair,
            Err(e) => {
                show_error_message_box(t.history_title, &e);
                return;
            }
        };
        let c = self.controls;
        set_text(
            c.history_devices_label,
            &format!("{} {} \u{2013} {}", t.history_devices, from, to),
        );
        for list in [c.history_devices_list, c.history_daily_list] {
            unsafe {
                SendMessageW(list, LVM_DELETEALLITEMS, None, None);
            }
        }
        if devices.is_empty() {
            insert_list_row(
                c.history_devices_list,
                0,
                &[t.history_empty.to_string(), String::new(), String::new(), String::new(), String::new()],
            );
        }
        for (row, d) in devices.iter().enumerate() {
            let name = d.hostname.as_deref().unwrap_or(&d.mac);
            insert_list_row(
                c.history_devices_list,
                row as i32,
                &[
                    name.to_string(),
                    if d.macs.len() > 1 {
                        format!("{} (+{})", d.mac, d.macs.len() - 1)
                    } else {
                        d.mac.clone()
                    },
                    format_bytes(d.upload_bytes, decimal),
                    format_bytes(d.download_bytes, decimal),
                    format_bytes(d.total_bytes(), decimal),
                ],
            );
        }
        for (row, r) in daily.iter().enumerate() {
            let name = r.hostname.as_deref().unwrap_or(&r.mac);
            insert_list_row(
                c.history_daily_list,
                row as i32,
                &[
                    r.date.to_string(),
                    name.to_string(),
                    format_bytes(r.upload_bytes, decimal),
                    format_bytes(r.download_bytes, decimal),
                    format_bytes(r.total_bytes(), decimal),
                ],
            );
        }
        self.layout_history();
        repaint_all(self.history_hwnd);
    }

    /// Tombol Traffic: tampilkan dialog, mulai refresh
    /// snapshot 1 detik selama terbuka.
    fn show_traffic(&mut self) {
        let t = self.t();
        set_text(
            self.traffic_hwnd,
            &format!("{} \u{2014} {}", t.traffic_title, WINDOW_TITLE),
        );
        self.traffic_open = true;
        self.traffic_rows_shown.clear();
        self.layout_traffic();
        self.fill_traffic();
        unsafe {
            let _ = ShowWindow(self.traffic_hwnd, SW_SHOW);
            let _ = SetForegroundWindow(self.traffic_hwnd);
        }
        let _ = self.cmd_tx.send(Command::RefreshSnapshot);
        repaint_all(self.traffic_hwnd);
    }

    fn hide_traffic(&mut self) {
        self.traffic_open = false;
        unsafe {
            let _ = ShowWindow(self.traffic_hwnd, SW_HIDE);
        }
    }

    /// Isi dialog Traffic dari sampel terakhir sampler:
    /// total, grafik (invalidate), tabel per kelas queue
    /// (laju + byte ditahan kumulatif), tabel per klien.
    fn fill_traffic(&mut self) {
        if !self.controls_created || self.traffic_hwnd.0.is_null() {
            return;
        }
        let decimal = match self.language {
            Language::Id => ',',
            Language::En => '.',
        };
        let sample = self.traffic_sampler.last().clone();
        let counters = self.snapshot.queue_counters;
        let c = self.controls;
        set_text(
            c.traffic_total,
            &format!(
                "\u{2193} {}   \u{2191} {}",
                format_rate(sample.total.down_bps, decimal),
                format_rate(sample.total.up_bps, decimal),
            ),
        );
        let class_name = |class: TrafficClass| match (class, self.language) {
            (TrafficClass::Call, _) => "Call",
            (TrafficClass::Game, _) => "Game",
            (TrafficClass::Browsing, _) => "Browsing",
            (TrafficClass::Youtube, _) => "YouTube",
            (TrafficClass::Download, Language::Id) => "Unduhan",
            (TrafficClass::Download, Language::En) => "Download",
        };
        let mut rows: Vec<Vec<String>> = Vec::new();
        for i in sort_class_order(&sample, &counters, self.traffic_classes_sort) {
            let class = TrafficClass::ALL[i];
            let held = counters.upload[i].held_bytes
                + counters.download[i].held_bytes;
            rows.push(vec![
                class_name(class).to_string(),
                format_rate(sample.classes[i].down_bps, decimal),
                format_rate(sample.classes[i].up_bps, decimal),
                format_bytes(held, decimal),
            ]);
        }
        let mut client_rates = sample.clients.clone();
        sort_client_rates(&mut client_rates, self.traffic_clients_sort);
        for client in &client_rates {
            rows.push(vec![
                client.name.clone(),
                client.ip.clone(),
                format_rate(client.rate.down_bps, decimal),
                format_rate(client.rate.up_bps, decimal),
            ]);
        }
        if rows != self.traffic_rows_shown {
            self.traffic_rows_shown = rows.clone();
            for list in [c.traffic_classes_list, c.traffic_clients_list] {
                unsafe {
                    SendMessageW(list, LVM_DELETEALLITEMS, None, None);
                }
            }
            for (row, cells) in rows.iter().take(5).enumerate() {
                insert_list_row(c.traffic_classes_list, row as i32, cells);
            }
            for (row, cells) in rows.iter().skip(5).enumerate() {
                insert_list_row(c.traffic_clients_list, row as i32, cells);
            }
        }
        unsafe {
            let _ = InvalidateRect(Some(c.traffic_graph), None, true);
        }
    }

    /// Tata letak dialog Traffic: total, grafik, tabel kelas,
    /// tabel klien menyerap sisa, tombol Tutup kanan bawah.
    fn layout_traffic(&mut self) {
        if !self.controls_created || self.traffic_hwnd.0.is_null() {
            return;
        }
        let mut rect = RECT::default();
        if unsafe { GetClientRect(self.traffic_hwnd, &mut rect) }.is_err() {
            return;
        }
        let dpi = self.dpi;
        let s = |v: i32| scale(v, dpi);
        let c = self.controls;
        let margin = s(12);
        let x = margin;
        let w = (rect.right - rect.left - margin * 2).max(s(200));
        let client_h = rect.bottom - rect.top;
        let mut y = s(12);
        move_window(c.traffic_total, x, y, w, s(22), true);
        y += s(22) + s(6);
        move_window(c.traffic_graph, x, y, w, s(110), true);
        y += s(110) + s(10);
        move_window(c.traffic_classes_label, x, y, w, s(18), true);
        y += s(18) + s(4);
        move_window(c.traffic_classes_list, x, y, w, s(118), true);
        y += s(118) + s(10);
        move_window(c.traffic_clients_label, x, y, w, s(18), true);
        y += s(18) + s(4);
        let close_h = s(30);
        let clients_h = (client_h - y - close_h - s(20)).max(s(60));
        move_window(c.traffic_clients_list, x, y, w, clients_h, true);
        y += clients_h + s(8);
        move_window(c.traffic_close, x + w - s(110), y, s(110), close_h, true);
        size_traffic_columns(c.traffic_classes_list, c.traffic_clients_list, w, dpi);
    }

    fn save_config(&mut self) {
        let autostart = self.snapshot.autostart_installed.unwrap_or(false);
        self.save_config_with_autostart(autostart);
    }

    fn save_config_with_autostart(&mut self, autostart: bool) {
        match self.bandwidth_from_controls() {
            Ok(limit) => {
                self.bandwidth_per_client_kbps = limit.per_client_kbps;
                self.bandwidth_total_kbps = limit.total_kbps;
                self.bandwidth_auto_fair = limit.auto_fair;
            }
            Err(e) => {
                self.local_error = Some(format!("Setting bandwidth tidak valid: {e}"));
                return;
            }
        }
        if let Err(e) = self.queue_tree.validate() {
            self.local_error = Some(format!("Setting queue tree tidak valid: {e}"));
            return;
        }
        // Custom wajib IP eksplisit selain gateway: kosong/
        // gateway berarti tidak ada resolver kustom, dan
        // diam-diam jatuh ke upstream mengkhianati pilihan.
        if self.dns_mode == DnsMode::Custom {
            let gateway_ip = self.net.gateway.trim().parse::<std::net::Ipv4Addr>();
            let custom_ok = self
                .custom_dns
                .trim()
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|ip| gateway_ip.map_or(true, |gw| ip != gw));
            if !custom_ok {
                self.local_error = Some(self.t().dns_custom_invalid.to_string());
                return;
            }
        }
        if let Err(e) = self.net.validate() {
            self.local_error = Some(format!("Setting jaringan tidak valid: {e}"));
            return;
        }
        // Kode voucher hanya diganti/dihapus bila field
        // memang diubah user. Mask bintang utuh = blob
        // tersimpan dipertahankan. Edit = kode pengganti
        // dienkripsi DPAPI (plaintext tidak pernah masuk
        // config.json), lalu field kembali jadi bintang
        // sejumlah karakter kode baru. Dikosongkan sesudah
        // diubah = blob dihapus. Gagal enkripsi = save
        // batal terlihat, bukan plaintext.
        if self.voucher_code_dirty {
            if self.voucher_code.trim().is_empty() {
                self.voucher_code_dpapi.clear();
                self.voucher_code_mask.clear();
                self.voucher_code.clear();
                self.voucher_code_dirty = false;
                if self.controls_created {
                    let _guard = UpdateGuard::new();
                    set_text(self.controls.portal_code, "");
                }
            } else {
                match encrypt_voucher_code(&self.voucher_code) {
                    Ok(blob) => {
                        self.voucher_code_dpapi = blob;
                        self.voucher_code_mask = voucher_code_mask(
                            self.voucher_code.trim().chars().count(),
                        );
                        self.voucher_code = self.voucher_code_mask.clone();
                        self.voucher_code_dirty = false;
                        if self.controls_created {
                            let _guard = UpdateGuard::new();
                            set_text(
                                self.controls.portal_code,
                                &self.voucher_code_mask.clone(),
                            );
                        }
                    }
                    Err(e) => {
                        self.local_error = Some(format!(
                            "Kode voucher gagal dienkripsi DPAPI: {e}"
                        ));
                        return;
                    }
                }
            }
        }
        let cfg = self.form_config(autostart);
        if let Err(e) = cfg.validate_portal() {
            self.local_error = Some(format!("Setting portal voucher tidak valid: {e}"));
            return;
        }
        if let Err(e) = cfg.save(&self.paths.config) {
            self.local_error = Some(format!("gagal menyimpan konfigurasi: {e}"));
        } else {
            self.config_error = None;
            // GUI klien: config yang sama didorong ke service
            // (simpan ProgramData + terapkan hidup) supaya tidak
            // split-brain dengan file yang dibaca service.
            // Worker legacy cukup menerapkan hidupnya.
            self.last_service_config = cfg.sanitized_for_polling();
            let _ = self.cmd_tx.send(Command::ApplyConfig(cfg));
        }
    }

    /// Baca form dari kontrol edit/combobox ke field. Kontrol
    /// adalah sumber kebenaran sesudah jendela dibuat; field hanya
    /// cermin untuk validasi/simpan/start.
    fn sync_form_from_controls(&mut self) {
        if !self.controls_created {
            return;
        }
        self.ssid = get_text(self.controls.ssid);
        self.passphrase = get_text(self.controls.password);
        self.net.gateway = get_text(self.controls.gateway);
        self.net.pool_start = get_text(self.controls.pool_start);
        self.net.pool_end = get_text(self.controls.pool_end);
        // Mode DNS dari combobox; edit IP hanya bermakna
        // Custom. Kecuali Custom, DNS dibagikan = gateway
        // (forwarder menerapkan mode), IP kustom dipertahankan
        // di custom_dns untuk ganti mode bolak-balik.
        let dns_sel = unsafe {
            SendMessageW(self.controls.dns_mode, CB_GETCURSEL, None, None).0
        };
        if dns_sel >= 0 {
            if let Some(mode) = DnsMode::ALL.get(dns_sel as usize) {
                self.dns_mode = *mode;
            }
        }
        self.custom_dns = get_text(self.controls.dns).trim().to_string();
        self.net.dns = if self.dns_mode == DnsMode::Custom {
            self.custom_dns.clone()
        } else {
            self.net.gateway.clone()
        };
        if let Ok(hours) = get_text(self.controls.lease).trim().parse::<u32>() {
            self.net.lease_secs = hours.saturating_mul(3600);
        }
        // Angka bandwidth yang sah dicerminkan ke field; yang
        // tidak sah dibiarkan, gerbang save_config yang menolak
        // dengan pesan (field lama tidak tertimpa sampah).
        let parse_kbps = |hwnd: HWND| -> Option<u32> {
            let text = get_text(hwnd);
            let text = text.trim();
            if text.is_empty() { Some(0) } else { text.parse::<u32>().ok() }
        };
        if let Some(v) = parse_kbps(self.controls.bandwidth_per_client) {
            self.bandwidth_per_client_kbps = v;
        }
        if let Some(v) = parse_kbps(self.controls.bandwidth_total) {
            self.bandwidth_total_kbps = v;
        }
        self.bandwidth_auto_fair = is_checked(self.controls.auto_fair);
        self.queue_tree.enabled = is_checked(self.controls.queue_tree);
        self.queue_tree.pcq_enabled = is_checked(self.controls.queue_pcq);
        if let Some(v) = parse_kbps(self.controls.queue_total) {
            self.queue_tree.total_kbps = v;
        }
        for (hwnd, slot) in [
            (self.controls.queue_share_call, &mut self.queue_tree.call_share_pct),
            (self.controls.queue_share_game, &mut self.queue_tree.game_share_pct),
            (self.controls.queue_share_browse, &mut self.queue_tree.browsing_share_pct),
            (self.controls.queue_share_yt, &mut self.queue_tree.youtube_share_pct),
            (self.controls.queue_share_dl, &mut self.queue_tree.download_share_pct),
        ] {
            if let Some(v) = parse_kbps(hwnd) {
                *slot = v;
            }
        }
        self.ttl_normalize = is_checked(self.controls.ttl_normalize);
        self.portal_monitor_enabled =
            is_checked(self.controls.portal_monitor);
        self.portal_auto_login_enabled =
            is_checked(self.controls.portal_auto_login);
        // Field kode voucher: mask utuh tidak disentuh.
        // Edit pertama menandai dirty dan menafsirkan
        // ketikan sebagai kode pengganti (bintang mask
        // tidak ikut); sesudah dirty isi field adalah
        // ketikan user apa adanya, termasuk kosong =
        // hapus kode tersimpan saat Simpan.
        let portal_code_text = get_text(self.controls.portal_code);
        if self.voucher_code_dirty {
            self.voucher_code = portal_code_text;
        } else if let Some(replacement) = voucher_field_replacement(
            &portal_code_text,
            &self.voucher_code_mask,
        ) {
            self.voucher_code_dirty = true;
            if replacement != portal_code_text {
                let _guard = UpdateGuard::new();
                set_text(self.controls.portal_code, &replacement);
                // Kursor ke akhir kode baru supaya ketikan
                // berikutnya melanjutkan, bukan menyisip di
                // depan sesudah field dinormalkan.
                let end = replacement.encode_utf16().count();
                unsafe {
                    SendMessageW(
                        self.controls.portal_code,
                        EM_SETSEL,
                        Some(WPARAM(end)),
                        Some(LPARAM(end as isize)),
                    );
                }
            }
            self.voucher_code = replacement;
        } else {
            self.voucher_code = self.voucher_code_mask.clone();
        }
        self.portal_status_url =
            get_text(self.controls.portal_status_url).trim().to_string();
        self.portal_login_url =
            get_text(self.controls.portal_login_url).trim().to_string();
        let sel = unsafe {
            SendMessageW(self.controls.upstream, CB_GETCURSEL, None, None).0
        };
        if sel >= 0 {
            if let Some(item) = self.upstream_items.get(sel as usize) {
                self.upstream_name = item.clone();
            }
        }
    }

    /// Kirim perintah ke worker dan tandai busy. Bila channel putus
    /// (worker gagal dibuat/panic), busy TIDAK ditinggal macet:
    /// dikosongkan, worker ditandai mati, error jelas ditampilkan.
    /// Mengembalikan true bila perintah benar-benar terkirim.
    fn send_command(
        &mut self,
        command: Command,
        kind: CommandKind,
        busy_label: &'static str,
    ) -> bool {
        self.busy = Some((kind, busy_label));
        match self.cmd_tx.send(command) {
            Ok(()) => true,
            Err(_) => {
                self.busy = None;
                self.worker_failed = true;
                self.worker_death_reported = true;
                self.local_error = Some(
                    "Worker thread tidak jalan (gagal dibuat atau \
                     berhenti); perintah tidak terkirim. Tutup dan \
                     jalankan ulang aplikasi."
                        .to_string(),
                );
                if self.pending_quit {
                    // Stop untuk Keluar tidak pernah jalan: jangan
                    // keluar senyap; Keluar berikutnya menutup lewat
                    // jalur worker_failed sesudah error ini terlihat.
                    self.pending_quit = false;
                }
                self.show_window();
                false
            }
        }
    }

    /// Start dari tombol/menu tray/auto-start. Validasi form dan
    /// cek admin di sini supaya error terlihat sebelum API Windows
    /// disentuh; worker mengulang cek admin sebagai pertahanan.
    fn request_start(&mut self) {
        if self.worker_failed {
            self.local_error = Some(
                "Worker thread tidak jalan; Start tidak bisa dikirim. \
                 Tutup dan jalankan ulang aplikasi."
                    .to_string(),
            );
            self.show_window();
            self.refresh_ui();
            return;
        }
        self.sync_form_from_controls();
        // Running tapi hotspot mati di luar aplikasi: Start adalah
        // jalur pemulihan, jadi tetap diizinkan.
        if self.start_stop_locked()
            || (self.snapshot.running && !self.snapshot.hotspot_down)
        {
            return;
        }
        if self.snapshot.state_blocked {
            self.local_error = Some(
                "state.json rusak/terkarantina; Start diblokir supaya \
                 indeks restore tidak tertimpa. Tekan Stop untuk cleanup."
                    .to_string(),
            );
            self.show_window();
            self.refresh_ui();
            return;
        }
        if let Err(e) = validate_form(&self.ssid, &self.passphrase) {
            self.local_error = Some(e);
            self.show_window();
            self.refresh_ui();
            return;
        }
        if !self.snapshot.is_admin {
            self.local_error = Some(
                "Tidak berjalan sebagai Administrator; hotspot tidak bisa \
                 dinyalakan. Gunakan tombol Restart as Administrator."
                    .to_string(),
            );
            self.show_window();
            self.refresh_ui();
            return;
        }
        self.local_error = None;
        self.save_config();
        if self.local_error.is_some() {
            self.show_window();
            self.refresh_ui();
            return;
        }
        let autostart = self.snapshot.autostart_installed.unwrap_or(false);
        let config = self.form_config(autostart);
        self.send_command(
            Command::Start(config),
            CommandKind::Start,
            match self.language { Language::Id => "Menyalakan hotspot...", Language::En => "Starting hotspot..." },
        );
        self.refresh_ui();
    }

    fn request_stop(&mut self) {
        if self.start_stop_locked()
            || self.worker_failed
            || !self.snapshot.can_stop
            || !self.snapshot.is_admin
        {
            return;
        }
        self.local_error = None;
        self.send_command(Command::Stop, CommandKind::Stop, match self.language { Language::Id => "Menghentikan hotspot...", Language::En => "Stopping hotspot..." });
        self.refresh_ui();
    }

    fn request_quit(&mut self) {
        if self.remote {
            // GUI klien service: Keluar hanya menutup GUI.
            // Runtime/hotspot milik service dan tetap jalan;
            // Stop adalah tombol terpisah yang eksplisit.
            self.close_now();
            return;
        }
        // Keluar legacy = stop hotspot + restore ICS dulu, baru tutup.
        // Hotspot yang ditinggal menyala tanpa aplikasi membuat
        // sharing keluarga tidak pernah di-restore.
        if self.worker_failed {
            // Worker mati: Stop tidak mungkin dikirim, aplikasi
            // tidak boleh jadi tidak bisa ditutup. Error worker
            // sudah ditampilkan sebelumnya.
            self.close_now();
            return;
        }
        if self.busy.is_some() || self.recovering || !self.have_snapshot {
            // Antre di belakang perintah/pemulihan yang sedang
            // jalan (mis. Keluar saat Start atau pemulihan
            // orphan): selesainya yang melanjutkan ke
            // Stop+restore+close. Tidak membunuh orkestrasi di
            // tengah dan tidak batal senyap.
            self.pending_quit = true;
            return;
        }
        if self.snapshot.can_stop && self.snapshot.is_admin {
            self.pending_quit = true;
            self.request_stop();
        } else if self.snapshot.can_stop {
            // Radio/state masih ada tapi bukan Administrator:
            // jangan keluar senyap meninggalkan hotspot broadcast
            // tanpa runtime. Tampilkan jendela + banner restart
            // as Administrator; Keluar sesudah itu mematikan
            // radio bersih dulu.
            self.local_error = Some(match self.language {
                Language::Id => "Hotspot masih aktif. Restart as Administrator \
                                 supaya Keluar bisa mematikan radio bersih."
                    .to_string(),
                Language::En => "Hotspot is still active. Restart as \
                                 Administrator so Quit can turn the radio \
                                 off cleanly."
                    .to_string(),
            });
            self.show_window();
            self.refresh_ui();
        } else {
            self.close_now();
        }
    }

    fn close_now(&mut self) {
        if self.destroy_posted {
            return;
        }
        self.destroy_posted = true;
        self.quitting = true;
        let _ = self.cmd_tx.send(Command::Shutdown);
        if !self.hwnd.0.is_null() {
            unsafe {
                let _ = PostMessageW(Some(self.hwnd), WM_APP_DESTROY, WPARAM(0), LPARAM(0));
            }
        }
    }

    /// Satu perintah worker selesai (CommandDone eksplisit, bukan
    /// snapshot refresh): busy dikosongkan dan pending_quit
    /// dilanjutkan dari sini saja.
    fn on_command_done(&mut self, kind: CommandKind) {
        if self.busy.map(|(k, _)| k) != Some(kind) {
            return;
        }
        self.busy = None;
        if !self.pending_quit {
            self.refresh_ui();
            return;
        }
        if kind == CommandKind::Stop {
            self.pending_quit = false;
            if self.snapshot.last_error.is_none() && !self.snapshot.can_stop {
                self.close_now();
            } else {
                // Stop gagal: jangan keluar diam-diam, tampilkan.
                self.show_window();
                self.refresh_ui();
            }
        } else if self.snapshot.can_stop && self.snapshot.is_admin {
            // Perintah sebelumnya (Start/autostart) selesai dan ada
            // yang harus di-stop: lanjutkan antrean Keluar.
            self.request_stop();
            if self.busy.is_none() {
                self.pending_quit = false;
                self.show_window();
                self.refresh_ui();
            }
        } else if self.snapshot.can_stop {
            // Masih ada radio/state tapi bukan Administrator:
            // jangan keluar senyap (lihat request_quit).
            self.pending_quit = false;
            self.show_window();
            self.refresh_ui();
        } else {
            // Tidak ada yang perlu di-stop (mis. Start gagal bersih).
            self.pending_quit = false;
            self.close_now();
        }
    }

    fn show_window(&self) {
        if self.hwnd.0.is_null() {
            return;
        }
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_SHOW);
            if IsIconic(self.hwnd).as_bool() {
                let _ = ShowWindow(self.hwnd, SW_RESTORE);
            }
            let _ = SetForegroundWindow(self.hwnd);
        }
    }

    fn handle_tray(&mut self, event: TrayEvent) {
        match event {
            TrayEvent::Open => {
                // Buka dari tray: config bisa berubah lewat API
                // selagi jendela tersembunyi; adopsi dulu supaya
                // yang tampil bukan nilai basi.
                self.adopt_external_config();
                self.show_window();
                self.refresh_ui();
            }
            TrayEvent::Start => self.request_start(),
            TrayEvent::Stop => {
                if self.worker_failed {
                    self.local_error = Some(
                        "Worker thread tidak jalan; Stop tidak bisa \
                         dikirim dan ICS tidak ter-restore. Tutup dan \
                         jalankan ulang aplikasi, lalu tekan Stop."
                            .to_string(),
                    );
                    self.show_window();
                    self.refresh_ui();
                } else if self.snapshot.can_stop && self.snapshot.is_admin {
                    self.request_stop();
                } else {
                    self.show_window();
                }
            }
            TrayEvent::Quit => self.request_quit(),
        }
    }

    fn poll_channels(&mut self) {
        let mut changed = false;
        loop {
            let event = match self.snap_rx.try_recv() {
                Ok(event) => event,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    // Worker berhenti (panic / gagal dibuat) di luar
                    // jalur keluar normal. Dilaporkan sekali, tanpa
                    // syarat busy: kematian saat idle pun harus
                    // terlihat, karena sesudah ini Start/Stop/Keluar
                    // tidak bisa me-restore ICS — Keluar yang senyap
                    // tanpa peringatan itu yang dicegah di sini.
                    if !self.quitting && !self.worker_death_reported {
                        self.worker_death_reported = true;
                        self.worker_failed = true;
                        changed = true;
                        self.recovering = false;
                        let was_busy = self.busy.take().is_some();
                        let already_worker_error = self
                            .local_error
                            .as_deref()
                            .map(|e| e.to_lowercase().contains("worker"))
                            .unwrap_or(false);
                        if was_busy {
                            self.local_error = Some(
                                "Worker thread berhenti di tengah \
                                 perintah; keadaan hotspot tidak \
                                 terkonfirmasi. Tutup dan jalankan \
                                 ulang aplikasi, lalu periksa status."
                                    .to_string(),
                            );
                        } else if !already_worker_error {
                            self.local_error = Some(
                                "Worker thread berhenti; Start/Stop \
                                 tidak bisa dikirim dan ICS tidak \
                                 ter-restore dari aplikasi ini. Tutup \
                                 dan jalankan ulang aplikasi, lalu \
                                 periksa status."
                                    .to_string(),
                            );
                        }
                        if self.pending_quit {
                            self.pending_quit = false;
                        }
                        self.show_window();
                    }
                    break;
                }
            };
            changed = true;
            match event {
                WorkerEvent::Snapshot(snapshot) => {
                    if self.notify_new_client {
                        if let Some(tray) = &self.tray {
                            for name in &snapshot.new_clients {
                                tray.notify(self.t().new_client, name);
                            }
                        }
                    }
                    // Balloon upstream: transisi watchdog yang
                    // sudah disaring tracker service (sekali per
                    // putus/pulih, debounce flap, eskalasi
                    // reboot terpisah). Flag GUI diperiksa lagi
                    // di sini supaya config mati tidak pernah
                    // memballoon walau service belum tahu.
                    if self.notify_upstream {
                        if let Some(tray) = &self.tray {
                            let t = self.t();
                            for notification in &snapshot.upstream_notifications {
                                let (title, body): (String, String) = match notification {
                                    UpstreamNotification::Down {
                                        reconnecting: true,
                                    } => (
                                        t.upstream_notify_down.to_string(),
                                        t.upstream_notify_down_reconnect.to_string(),
                                    ),
                                    UpstreamNotification::Down {
                                        reconnecting: false,
                                    } => (
                                        t.upstream_notify_down.to_string(),
                                        t.upstream_notify_down_waiting.to_string(),
                                    ),
                                    UpstreamNotification::Recovered => (
                                        t.upstream_notify_recovered.to_string(),
                                        t.upstream_notify_recovered_body.to_string(),
                                    ),
                                    UpstreamNotification::RebootScheduled => (
                                        t.upstream_notify_reboot.to_string(),
                                        t.upstream_notify_reboot_scheduled.to_string(),
                                    ),
                                    UpstreamNotification::RebootHeld => (
                                        t.upstream_notify_reboot.to_string(),
                                        t.upstream_notify_reboot_held.to_string(),
                                    ),
                                    UpstreamNotification::PortalLoggedOut => (
                                        t.portal_notify_logged_out.to_string(),
                                        t.portal_notify_logged_out_body.to_string(),
                                    ),
                                    UpstreamNotification::PortalRecovered => (
                                        t.portal_notify_recovered.to_string(),
                                        t.portal_notify_recovered_body.to_string(),
                                    ),
                                    UpstreamNotification::PortalLoginFailed => (
                                        t.portal_notify_failed.to_string(),
                                        t.portal_notify_failed_body.to_string(),
                                    ),
                                    UpstreamNotification::YoutubeLimitReached {
                                        device,
                                        quota,
                                    } => (
                                        t.yt_notify_reached.to_string(),
                                        if *quota {
                                            format!("{device}: kuota YouTube hari ini habis, internet di-pause sampai besok.")
                                        } else {
                                            format!("{device}: sesi YouTube penuh, jeda istirahat dimulai.")
                                        },
                                    ),
                                    UpstreamNotification::YoutubeLimitRecovered {
                                        device,
                                    } => (
                                        t.yt_notify_recovered.to_string(),
                                        format!("{device}: jeda selesai, internet pulih."),
                                    ),
                                };
                                tray.notify(&title, &body);
                            }
                        }
                    }
                    self.adopt_external_config();
                    let first = !self.have_snapshot;
                    self.have_snapshot = true;
                    self.recovering = snapshot.recovering;
                    let now = self.traffic_epoch.elapsed().as_secs_f64();
                    self.traffic_sampler.sample(
                        now,
                        &snapshot.queue_counters,
                        &snapshot.clients,
                    );
                    self.snapshot = snapshot;
                    if first && self.pending_auto_start {
                        self.pending_auto_start = false;
                        if !self.snapshot.running {
                            self.request_start();
                        }
                    }
                    if self.pending_quit
                        && self.busy.is_none()
                        && !self.recovering
                    {
                        // Keluar yang diantrekan selama pemulihan
                        // orphan: lanjutkan sekarang pemulihan
                        // selesai (Stop+restore, atau tutup bila
                        // tidak ada yang perlu di-stop).
                        self.pending_quit = false;
                        self.request_quit();
                    }
                }
                WorkerEvent::Recovering => {
                    self.recovering = true;
                }
                WorkerEvent::CommandDone(kind) => self.on_command_done(kind),
                WorkerEvent::QuitRequested => {
                    // Worker sudah Stop bersih untuk CLI quit;
                    // tutup tanpa Stop kedua.
                    self.pending_quit = false;
                    self.close_now();
                }
            }
        }
        while let Ok(event) = self.tray_rx.try_recv() {
            changed = true;
            self.handle_tray(event);
        }
        if changed {
            self.refresh_ui();
        }
    }

    fn on_close(&mut self) {
        if self.quitting {
            // WM_APP_DESTROY sudah antre; jangan apa-apakan.
            return;
        }
        // Tutup jendela = meminimalkan ke tray (bila tray ada).
        // Tanpa tray, tutup = keluar (dengan stop+restore dulu).
        if self.tray.is_some() {
            unsafe {
                let _ = ShowWindow(self.settings_hwnd, SW_HIDE);
                let _ = ShowWindow(self.history_hwnd, SW_HIDE);
                self.traffic_open = false;
                let _ = ShowWindow(self.traffic_hwnd, SW_HIDE);
                let _ = ShowWindow(self.hwnd, SW_HIDE);
            }
        } else {
            self.request_quit();
        }
    }
}

fn get_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize + 1];
        let copied = GetWindowTextW(hwnd, &mut buf);
        if copied <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..copied as usize])
    }
}

fn set_text(hwnd: HWND, text: &str) {
    let text_w = wide(text);
    unsafe {
        let _ = SetWindowTextW(hwnd, PCWSTR(text_w.as_ptr()));
    }
}

/// Baca tanggal DateTimePicker dialog Riwayat (pop-up
/// kalender, bukan ketikan manual). None bila kontrol
/// belum terbuat / nilai tidak sah.
fn picker_date(hwnd: HWND) -> Option<LocalDate> {
    if hwnd.0.is_null() {
        return None;
    }
    let mut st = SYSTEMTIME::default();
    let ok = unsafe {
        SendMessageW(
            hwnd,
            DTM_GETSYSTEMTIME,
            None,
            Some(LPARAM(&mut st as *mut SYSTEMTIME as isize)),
        )
    };
    // GDT_VALID = 0.
    if ok.0 != 0 {
        return None;
    }
    LocalDate::new(st.wYear as i32, st.wMonth as u32, st.wDay as u32)
}

/// Tetapkan tanggal DateTimePicker dialog Riwayat.
fn set_picker_date(hwnd: HWND, date: LocalDate) {
    if hwnd.0.is_null() {
        return;
    }
    let st = SYSTEMTIME {
        wYear: date.year as u16,
        wMonth: date.month as u16,
        wDay: date.day as u16,
        ..Default::default()
    };
    unsafe {
        // GDT_VALID = 0 di wParam.
        SendMessageW(
            hwnd,
            DTM_SETSYSTEMTIME,
            Some(WPARAM(0)),
            Some(LPARAM(&st as *const SYSTEMTIME as isize)),
        );
    }
}

/// Set teks hanya bila berubah: refresh berkala tidak boleh
/// berkedip atau menggeser caret di kotak pesan.
fn set_text_if_changed(hwnd: HWND, cache: &mut String, text: &str) {
    if cache != text {
        set_text(hwnd, text);
        cache.clear();
        cache.push_str(text);
    }
}

fn set_checked(hwnd: HWND, checked: bool) {
    unsafe {
        SendMessageW(
            hwnd,
            BM_SETCHECK,
            Some(WPARAM(if checked { BST_CHECKED } else { BST_UNCHECKED })),
            None,
        );
    }
}

fn is_checked(hwnd: HWND) -> bool {
    unsafe {
        SendMessageW(
            hwnd,
            BM_GETCHECK,
            None,
            None,
        )
        .0 as usize
            == BST_CHECKED
    }
}

fn set_enabled(hwnd: HWND, enabled: bool) {
    unsafe {
        let _ = EnableWindow(hwnd, enabled);
    }
}

fn move_window(hwnd: HWND, x: i32, y: i32, w: i32, h: i32, visible: bool) {
    if hwnd.0.is_null() {
        return;
    }
    unsafe {
        // SWP_NOCOPYBITS wajib: tanpa itu Windows menyalin bit
        // render lama kontrol ke posisi baru, dan kontrol static/
        // edit yang hanya bergeser beberapa piksel (status jadi
        // 2 baris sesudah Start) tampil bertumpuk sisa render lama
        // / field kosong, karena daerah invalid-nya hanya strip
        // yang baru terekspos.
        let _ = SetWindowPos(
            hwnd,
            None,
            x,
            y,
            w.max(0),
            h.max(0),
            SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOCOPYBITS,
        );
        let _ = ShowWindow(hwnd, if visible { SW_SHOW } else { SW_HIDE });
    }
}

/// Invalidate + gambar ulang seluruh client area beserta semua
/// kontrol anak. Dipanggil sesudah relayout karena status
/// berubah (tinggi status menggeser semua kontrol di bawahnya):
/// tanpa ini sisa render posisi lama tertinggal di latar induk
/// (WS_CLIPCHILDREN membuat induk tidak mengecat di bawah anak).
fn repaint_all(hwnd: HWND) {
    if hwnd.0.is_null() {
        return;
    }
    unsafe {
        let _ = RedrawWindow(
            Some(hwnd),
            None,
            None,
            RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW,
        );
    }
}

/// Dua string MAC menunjuk perangkat yang sama? String sama
/// persis, atau hasil parse sama (config manual bisa beda
/// huruf besar/kecil atau pemisah).
fn same_schedule_mac(a: &str, b: &str) -> bool {
    a == b
        || match (parse_mac(a), parse_mac(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        }
}

/// Indeks baris terpilih di tabel klien (ListView), -1 bila tidak
/// ada.
fn clients_selected(hwnd: HWND) -> isize {
    unsafe {
        SendMessageW(
            hwnd,
            LVM_GETNEXTITEM,
            Some(WPARAM(usize::MAX)), // mulai dari -1
            Some(LPARAM(LVNI_SELECTED as isize)),
        )
        .0
    }
}

/// Pasang header kolom tabel klien. Dipanggil saat kontrol dibuat
/// dan saat bahasa berubah (LVM_SETCOLUMNW menimpa teksnya).
fn set_client_columns(hwnd: HWND, t: &Strings, sort: SortState) {
    // Upload/Download = sesi Start berjalan; Hari ini =
    // total tanggal lokal lintas sesi dari riwayat SQLite.
    let labels: Vec<String> = [
        t.col_name.to_string(),
        "IP".to_string(),
        "Upload".to_string(),
        "Download".to_string(),
        t.col_today.to_string(),
        t.col_status.to_string(),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, label)| format!("{label}{}", sort.arrow(i)))
    .collect();
    let headers: Vec<(&str, bool)> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| (label.as_str(), matches!(i, 2 | 3 | 4)))
        .collect();
    set_list_columns(hwnd, &headers);
}

/// Header kolom dialog Riwayat: per perangkat + per hari,
/// angka rata kanan supaya lurus dibaca.
fn set_history_columns(devices: HWND, daily: HWND, t: &Strings) {
    set_list_columns(
        devices,
        &[
            (t.history_col_device, false),
            ("MAC", false),
            ("Upload", true),
            ("Download", true),
            (t.history_col_total, true),
        ],
    );
    set_list_columns(
        daily,
        &[
            (t.history_col_date, false),
            (t.history_col_device, false),
            ("Upload", true),
            ("Download", true),
            (t.history_col_total, true),
        ],
    );
}

/// Header kolom dialog Traffic: per kelas + per klien,
/// laju rata kanan.
fn set_traffic_columns(
    classes: HWND,
    clients: HWND,
    t: &Strings,
    class_sort: SortState,
    client_sort: SortState,
) {
    let class_labels: Vec<String> = [
        t.traffic_col_class.to_string(),
        "\u{2193} Download".to_string(),
        "\u{2191} Upload".to_string(),
        t.traffic_held.to_string(),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, label)| format!("{label}{}", class_sort.arrow(i)))
    .collect();
    let class_headers: Vec<(&str, bool)> = class_labels
        .iter()
        .enumerate()
        .map(|(i, label)| (label.as_str(), i > 0))
        .collect();
    set_list_columns(classes, &class_headers);
    let client_labels: Vec<String> = [
        t.col_name.to_string(),
        "IP".to_string(),
        "\u{2193} Download".to_string(),
        "\u{2191} Upload".to_string(),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, label)| format!("{label}{}", client_sort.arrow(i)))
    .collect();
    let client_headers: Vec<(&str, bool)> = client_labels
        .iter()
        .enumerate()
        .map(|(i, label)| (label.as_str(), i > 1))
        .collect();
    set_list_columns(clients, &client_headers);
}

fn size_traffic_columns(classes: HWND, clients: HWND, total_w: i32, dpi: u32) {
    let s = |v: i32| scale(v, dpi);
    let num = s(110);
    let class_name = (total_w - num * 3 - s(4)).max(s(90));
    let ip = s(98);
    let client_name = (total_w - ip - num * 2 - s(4)).max(s(90));
    for (hwnd, widths) in [
        (classes, [class_name, num, num, num]),
        (clients, [client_name, ip, num, num]),
    ] {
        for (i, cx) in widths.iter().enumerate() {
            unsafe {
                SendMessageW(
                    hwnd,
                    LVM_SETCOLUMNWIDTH,
                    Some(WPARAM(i)),
                    Some(LPARAM(*cx as isize)),
                );
            }
        }
    }
}

fn set_list_columns(hwnd: HWND, headers: &[(&str, bool)]) {
    for (i, (text, right)) in headers.iter().enumerate() {
        let mut text_w = wide(text);
        let mut col: LVCOLUMNW = unsafe { std::mem::zeroed() };
        col.mask = LVCF_TEXT | LVCF_FMT;
        col.fmt = if *right { LVCFMT_RIGHT } else { LVCFMT_LEFT };
        col.pszText = windows::core::PWSTR(text_w.as_mut_ptr());
        unsafe {
            // Kolom yang sudah ada ditimpa teks/formatnya saja:
            // LVM_INSERTCOLUMNW pada indeks terisi menyisipkan
            // kolom baru dan menggeser sisanya (header sort
            // dipasang ulang tiap klik, kolom membengkak).
            // HDM_GETITEMCOUNT = 0x1200 pada header ListView.
            let header = SendMessageW(hwnd, LVM_GETHEADER, None, None).0;
            let count = if header != 0 {
                SendMessageW(
                    HWND(header as *mut core::ffi::c_void),
                    0x1200,
                    None,
                    None,
                )
                .0
            } else {
                0
            };
            if (i as isize) < count {
                SendMessageW(
                    hwnd,
                    LVM_SETCOLUMNW,
                    Some(WPARAM(i)),
                    Some(LPARAM(&mut col as *mut LVCOLUMNW as isize)),
                );
            } else {
                SendMessageW(
                    hwnd,
                    LVM_INSERTCOLUMNW,
                    Some(WPARAM(i)),
                    Some(LPARAM(&mut col as *mut LVCOLUMNW as isize)),
                );
            }
        }
    }
}

fn set_client_cell(hwnd: HWND, row: i32, col: i32, text: &str) {
    let mut text_w = wide(text);
    let mut item: LVITEMW = unsafe { std::mem::zeroed() };
    item.iItem = row;
    item.iSubItem = col;
    item.pszText = windows::core::PWSTR(text_w.as_mut_ptr());
    unsafe {
        SendMessageW(
            hwnd,
            LVM_SETITEMTEXTW,
            Some(WPARAM(row as usize)),
            Some(LPARAM(&mut item as *mut LVITEMW as isize)),
        );
    }
}

fn insert_client_row(hwnd: HWND, row: i32, cells: &[String; 6]) {
    insert_list_row(hwnd, row, cells);
}

fn insert_list_row(hwnd: HWND, row: i32, cells: &[String]) {
    let mut text_w = wide(&cells[0]);
    let mut item: LVITEMW = unsafe { std::mem::zeroed() };
    item.mask = LVIF_TEXT;
    item.iItem = row;
    item.pszText = windows::core::PWSTR(text_w.as_mut_ptr());
    unsafe {
        SendMessageW(
            hwnd,
            LVM_INSERTITEMW,
            None,
            Some(LPARAM(&mut item as *mut LVITEMW as isize)),
        );
    }
    for (col, cell) in cells.iter().enumerate().skip(1) {
        set_client_cell(hwnd, row, col as i32, cell);
    }
}

fn select_client_row(hwnd: HWND, row: i32) {
    let mut item: LVITEMW = unsafe { std::mem::zeroed() };
    item.state = LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0);
    item.stateMask = LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0);
    unsafe {
        SendMessageW(
            hwnd,
            LVM_SETITEMSTATE,
            Some(WPARAM(row as usize)),
            Some(LPARAM(&mut item as *mut LVITEMW as isize)),
        );
    }
}

/// Lebar kolom tabel klien mengikuti lebar kontrol: Nama menyerap
/// sisa, kolom lain tetap. Dipanggil dari layout.
fn size_client_columns(hwnd: HWND, total_w: i32, dpi: u32) {
    let s = |v: i32| scale(v, dpi);
    let ip = s(98);
    let up = s(70);
    let down = s(70);
    let today = s(74);
    // Status memuat tanda jam malam + jendelanya
    // ("jam malam 22:00-06:00"), bukan cuma blacklist/pause.
    let status = s(124);
    let name = (total_w - ip - up - down - today - status - s(4)).max(s(80));
    for (i, cx) in [name, ip, up, down, today, status].iter().enumerate() {
        unsafe {
            SendMessageW(
                hwnd,
                LVM_SETCOLUMNWIDTH,
                Some(WPARAM(i)),
                Some(LPARAM(*cx as isize)),
            );
        }
    }
}

/// Lebar kolom dialog Riwayat: nama perangkat menyerap sisa,
/// MAC/tanggal + angka tetap.
fn size_history_columns(devices: HWND, daily: HWND, total_w: i32, dpi: u32) {
    let s = |v: i32| scale(v, dpi);
    let mac = s(152);
    let date = s(86);
    let num = s(86);
    let dev_name = (total_w - mac - num * 3 - s(4)).max(s(90));
    let day_name = (total_w - date - num * 3 - s(4)).max(s(90));
    for (hwnd, widths) in [
        (devices, [dev_name, mac, num, num, num]),
        (daily, [date, day_name, num, num, num]),
    ] {
        for (i, cx) in widths.iter().enumerate() {
            unsafe {
                SendMessageW(
                    hwnd,
                    LVM_SETCOLUMNWIDTH,
                    Some(WPARAM(i)),
                    Some(LPARAM(*cx as isize)),
                );
            }
        }
    }
}

impl App {
    /// Buat satu kontrol anak. `style` adalah gabungan WS_* dan
    /// style kelas kontrol (ES_*/BS_*/CBS_*/LBS_*/SS_*).
    fn create_control(
        &self,
        class: &str,
        text: &str,
        style: u32,
        id: i32,
        font: HFONT,
    ) -> Result<HWND, String> {
        self.create_control_in(self.hwnd, class, text, style, id, font)
    }

    /// Kontrol di dialog Pengaturan (jendela terpisah, bukan main
    /// page, supaya halaman utama bersih: status + klien + tombol
    /// utama saja).
    fn create_setting(
        &self,
        class: &str,
        text: &str,
        style: u32,
        id: i32,
        font: HFONT,
    ) -> Result<HWND, String> {
        self.create_control_in(self.settings_hwnd, class, text, style, id, font)
    }

    /// Kontrol di dialog Riwayat (jendela terpisah berisi dua
    /// tabel ListView: per perangkat + per hari).
    fn create_history(
        &self,
        class: &str,
        text: &str,
        style: u32,
        id: i32,
        font: HFONT,
    ) -> Result<HWND, String> {
        self.create_control_in(self.history_hwnd, class, text, style, id, font)
    }

    /// Kontrol di dialog Traffic real-time.
    fn create_traffic(
        &self,
        class: &str,
        text: &str,
        style: u32,
        id: i32,
        font: HFONT,
    ) -> Result<HWND, String> {
        self.create_control_in(self.traffic_hwnd, class, text, style, id, font)
    }

    fn create_control_in(
        &self,
        parent: HWND,
        class: &str,
        text: &str,
        style: u32,
        id: i32,
        font: HFONT,
    ) -> Result<HWND, String> {
        let class_w = wide(class);
        let text_w = wide(text);
        let hinstance = unsafe { GetModuleHandleW(None) }
            .map(|m| windows::Win32::Foundation::HINSTANCE(m.0))
            .map_err(|e| format!("GetModuleHandleW: {e}"))?;
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_w.as_ptr()),
                PCWSTR(text_w.as_ptr()),
                WINDOW_STYLE(style),
                0,
                0,
                10,
                10,
                Some(parent),
                Some(HMENU(id as isize as *mut core::ffi::c_void)),
                Some(hinstance),
                None,
            )
        }
        .map_err(|e| {
            format!(
                "CreateWindowExW kontrol {class} id {id} gagal (kode {}): {e}",
                e.code().0 as u32
            )
        })?;
        unsafe {
            SendMessageW(
                hwnd,
                WM_SETFONT,
                Some(WPARAM(font.0 as usize)),
                Some(LPARAM(1)),
            );
        }
        Ok(hwnd)
    }

    fn apply_fonts(&self) {
        let c = &self.controls;
        for hwnd in [c.heading] {
            unsafe {
                SendMessageW(
                    hwnd,
                    WM_SETFONT,
                    Some(WPARAM(self.font_bold.0 as usize)),
                    Some(LPARAM(1)),
                );
            }
        }
        for hwnd in [c.subtitle, c.footer, c.dns_note, c.message_time] {
            unsafe {
                SendMessageW(
                    hwnd,
                    WM_SETFONT,
                    Some(WPARAM(self.font_small.0 as usize)),
                    Some(LPARAM(1)),
                );
            }
        }
        for hwnd in c.all() {
            if hwnd != c.heading && hwnd != c.subtitle && hwnd != c.footer
                && hwnd != c.dns_note && hwnd != c.message_time
            {
                unsafe {
                    SendMessageW(
                        hwnd,
                        WM_SETFONT,
                        Some(WPARAM(self.font.0 as usize)),
                        Some(LPARAM(1)),
                    );
                }
            }
        }
    }

    fn recreate_fonts(&mut self) {
        let old = [self.font, self.font_bold, self.font_small];
        self.font = make_font(9, false, self.dpi);
        self.font_bold = make_font(14, true, self.dpi);
        self.font_small = make_font(8, false, self.dpi);
        if self.controls_created {
            self.apply_fonts();
        }
        for font in old {
            if !font.0.is_null() {
                unsafe {
                    let _ = DeleteObject(font.into());
                }
            }
        }
    }

    /// Jendela dialog Pengaturan: owned main, tersembunyi sampai
    /// tombol Pengaturan ditekan. Semua kontrol form/setting
    /// tinggal di sini, main page hanya status + klien + tombol
    /// utama.
    fn create_settings_window(&mut self, owner: HWND) -> Result<HWND, String> {
        let hmodule = unsafe { GetModuleHandleW(None) }
            .map_err(|e| format!("GetModuleHandleW: {e}"))?;
        let hinstance = windows::Win32::Foundation::HINSTANCE(hmodule.0);
        let class_name = wide(SETTINGS_CLASS_NAME);
        let icon = unsafe {
            LoadIconW(Some(hinstance), PCWSTR(1usize as *const u16))
                .or_else(|_| LoadIconW(None, IDI_APPLICATION))
        }
        .unwrap_or(HICON(std::ptr::null_mut()));
        let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }
            .unwrap_or(HCURSOR(std::ptr::null_mut()));
        let class = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(settings_wnd_proc),
            hInstance: hinstance,
            hIcon: icon,
            hCursor: cursor,
            hbrBackground: unsafe { GetSysColorBrush(COLOR_BTNFACE) },
            lpszClassName: PCWSTR(class_name.as_ptr()),
            hIconSm: icon,
            ..Default::default()
        };
        if unsafe { RegisterClassExW(&class) } == 0 {
            let code = unsafe { GetLastError() }.0;
            if code != 1410 {
                return Err(format!(
                    "RegisterClassExW dialog Pengaturan gagal, kode Windows {code}"
                ));
            }
        }
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: scale(560, self.dpi),
            bottom: scale(656, self.dpi),
        };
        unsafe {
            let _ =
                AdjustWindowRectExForDpi(&mut rect, style, false, WINDOW_EX_STYLE(0), self.dpi);
        }
        let title = wide(&format!("{} — {}", self.t().settings, WINDOW_TITLE));
        let app_ptr = self as *mut App as *const core::ffi::c_void;
        unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(title.as_ptr()),
                style,
                140,
                40,
                rect.right - rect.left,
                rect.bottom - rect.top,
                Some(owner),
                None,
                Some(hinstance),
                Some(app_ptr),
            )
        }
        .map_err(|e| format!("CreateWindowExW dialog Pengaturan gagal: {e}"))
    }

    /// Jendela dialog Riwayat: owned main, tersembunyi sampai
    /// tombol Riwayat ditekan. Isi tabel diisi ulang tiap
    /// dibuka (show_usage_history).
    fn create_history_window(&mut self, owner: HWND) -> Result<HWND, String> {
        let hmodule = unsafe { GetModuleHandleW(None) }
            .map_err(|e| format!("GetModuleHandleW: {e}"))?;
        let hinstance = windows::Win32::Foundation::HINSTANCE(hmodule.0);
        let class_name = wide(HISTORY_CLASS_NAME);
        let icon = unsafe {
            LoadIconW(Some(hinstance), PCWSTR(1usize as *const u16))
                .or_else(|_| LoadIconW(None, IDI_APPLICATION))
        }
        .unwrap_or(HICON(std::ptr::null_mut()));
        let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }
            .unwrap_or(HCURSOR(std::ptr::null_mut()));
        let class = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(history_wnd_proc),
            hInstance: hinstance,
            hIcon: icon,
            hCursor: cursor,
            hbrBackground: unsafe { GetSysColorBrush(COLOR_BTNFACE) },
            lpszClassName: PCWSTR(class_name.as_ptr()),
            hIconSm: icon,
            ..Default::default()
        };
        if unsafe { RegisterClassExW(&class) } == 0 {
            let code = unsafe { GetLastError() }.0;
            if code != 1410 {
                return Err(format!(
                    "RegisterClassExW dialog Riwayat gagal, kode Windows {code}"
                ));
            }
        }
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: scale(770, self.dpi),
            bottom: scale(560, self.dpi),
        };
        unsafe {
            let _ =
                AdjustWindowRectExForDpi(&mut rect, style, false, WINDOW_EX_STYLE(0), self.dpi);
        }
        let title = wide(&format!("{} \u{2014} {}", self.t().history_title, WINDOW_TITLE));
        let app_ptr = self as *mut App as *const core::ffi::c_void;
        unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(title.as_ptr()),
                style,
                120,
                60,
                rect.right - rect.left,
                rect.bottom - rect.top,
                Some(owner),
                None,
                Some(hinstance),
                Some(app_ptr),
            )
        }
        .map_err(|e| format!("CreateWindowExW dialog Riwayat gagal: {e}"))
    }

    /// Jendela dialog Traffic real-time: owned main,
    /// tersembunyi sampai tombol Traffic ditekan. Isinya
    /// diperbarui tiap snapshot (1 detik selama terbuka).
    fn create_traffic_window(&mut self, owner: HWND) -> Result<HWND, String> {
        let hmodule = unsafe { GetModuleHandleW(None) }
            .map_err(|e| format!("GetModuleHandleW: {e}"))?;
        let hinstance = windows::Win32::Foundation::HINSTANCE(hmodule.0);
        let icon = unsafe {
            LoadIconW(Some(hinstance), PCWSTR(1usize as *const u16))
                .or_else(|_| LoadIconW(None, IDI_APPLICATION))
        }
        .unwrap_or(HICON(std::ptr::null_mut()));
        let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }
            .unwrap_or(HCURSOR(std::ptr::null_mut()));
        for (name, proc) in [
            (TRAFFIC_CLASS_NAME, traffic_wnd_proc as unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT),
            (TRAFFIC_GRAPH_CLASS_NAME, traffic_graph_wnd_proc as unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT),
        ] {
            let class_name = wide(name);
            let class = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(proc),
                hInstance: hinstance,
                hIcon: icon,
                hCursor: cursor,
                hbrBackground: unsafe { GetSysColorBrush(COLOR_BTNFACE) },
                lpszClassName: PCWSTR(class_name.as_ptr()),
                hIconSm: icon,
                ..Default::default()
            };
            if unsafe { RegisterClassExW(&class) } == 0 {
                let code = unsafe { GetLastError() }.0;
                if code != 1410 {
                    return Err(format!(
                        "RegisterClassExW dialog Traffic gagal, kode Windows {code}"
                    ));
                }
            }
        }
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: scale(640, self.dpi),
            bottom: scale(560, self.dpi),
        };
        unsafe {
            let _ =
                AdjustWindowRectExForDpi(&mut rect, style, false, WINDOW_EX_STYLE(0), self.dpi);
        }
        let title = wide(&format!("{} \u{2014} {}", self.t().traffic_title, WINDOW_TITLE));
        let class_name = wide(TRAFFIC_CLASS_NAME);
        let app_ptr = self as *mut App as *const core::ffi::c_void;
        unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(title.as_ptr()),
                style,
                160,
                40,
                rect.right - rect.left,
                rect.bottom - rect.top,
                Some(owner),
                None,
                Some(hinstance),
                Some(app_ptr),
            )
        }
        .map_err(|e| format!("CreateWindowExW dialog Traffic gagal: {e}"))
    }

    /// WM_CREATE: buat semua kontrol, isi nilai awal dari config,
    /// layout, timer jaring pengaman, lalu proses channel yang
    /// mungkin sudah terisi sebelum jendela ada.
    fn on_create(&mut self, hwnd: HWND) -> Result<(), String> {
        self.hwnd = hwnd;
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        self.dpi = if dpi == 0 { 96 } else { dpi };
        self.recreate_fonts();
        self.settings_hwnd = self.create_settings_window(hwnd)?;
        self.history_hwnd = self.create_history_window(hwnd)?;
        self.traffic_hwnd = self.create_traffic_window(hwnd)?;

        let child = (WS_CHILD | WS_VISIBLE).0;
        let tab = WS_TABSTOP.0;
        let border = WS_BORDER.0;
        let vscroll = WS_VSCROLL.0;
        let f = self.font;
        let mut c = Controls::new();
        c.heading = self.create_control(
            "STATIC",
            WINDOW_TITLE,
            child | SS_NOPREFIX,
            IDC_HEADING,
            self.font_bold,
        )?;
        let t = self.t();
        c.subtitle = self.create_control(
            "STATIC",
            if self.mode == Mode::Router { t.subtitle_router } else { t.subtitle_ics },
            child | SS_NOPREFIX,
            IDC_SUBTITLE,
            self.font_small,
        )?;
        c.separator_top = self.create_control(
            "STATIC",
            "",
            child | SS_ETCHEDHORZ,
            IDC_SEPARATOR,
            f,
        )?;
        c.banner = self.create_control(
            "STATIC",
            t.banner,
            child | SS_NOPREFIX,
            IDC_BANNER,
            f,
        )?;
        c.restart = self.create_control(
            "BUTTON",
            t.restart_admin,
            child | tab,
            IDC_RESTART,
            f,
        )?;
        c.status = self.create_control("STATIC", "", child | SS_NOPREFIX, IDC_STATUS, f)?;
        c.message = self.create_control(
            "EDIT",
            "",
            child | tab | border | vscroll | ES_MULTILINE as u32 | ES_READONLY as u32
                | ES_WANTRETURN as u32,
            IDC_MESSAGE,
            f,
        )?;
        c.message_time = self.create_control(
            "STATIC",
            "",
            child | SS_NOPREFIX | SS_RIGHT,
            IDC_MESSAGE_TIME,
            self.font_small,
        )?;
        c.separator_form = self.create_setting(
            "STATIC",
            "",
            child | SS_ETCHEDHORZ,
            IDC_SEPARATOR,
            f,
        )?;
        c.ssid_label =
            self.create_setting("STATIC", "SSID:", child | SS_NOPREFIX, -1, f)?;
        c.ssid = self.create_setting(
            "EDIT",
            "",
            child | tab | border | ES_AUTOHSCROLL as u32,
            IDC_SSID,
            f,
        )?;
        c.password_label = self.create_setting(
            "STATIC",
            t.password,
            child | SS_NOPREFIX,
            -1,
            f,
        )?;
        c.password = self.create_setting(
            "EDIT",
            "",
            child | tab | border | ES_AUTOHSCROLL as u32 | ES_PASSWORD as u32,
            IDC_PASSWORD,
            f,
        )?;
        c.show_password = self.create_setting(
            "BUTTON",
            t.show,
            child | tab | BS_AUTOCHECKBOX as u32,
            IDC_SHOW_PASSWORD,
            f,
        )?;
        c.validation =
            self.create_setting("STATIC", "", child | SS_NOPREFIX, IDC_VALIDATION, f)?;
        c.upstream_label = self.create_setting(
            "STATIC",
            "Upstream:",
            child | SS_NOPREFIX,
            -1,
            f,
        )?;
        c.upstream = self.create_setting(
            "COMBOBOX",
            "",
            child | tab | vscroll | CBS_DROPDOWNLIST as u32 | CBS_HASSTRINGS as u32,
            IDC_UPSTREAM,
            f,
        )?;
        c.language_label = self.create_setting(
            "STATIC",
            t.language,
            child | SS_NOPREFIX,
            -1,
            f,
        )?;
        c.language = self.create_setting(
            "COMBOBOX",
            "",
            child | tab | vscroll | CBS_DROPDOWNLIST as u32 | CBS_HASSTRINGS as u32,
            IDC_LANGUAGE,
            f,
        )?;
        let net_label = |app: &Self, text: &str| {
            app.create_setting("STATIC", text, child | SS_NOPREFIX, -1, f)
        };
        c.gateway_label = net_label(self, "Gateway:")?;
        c.gateway = self.create_setting("EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32, IDC_GATEWAY, f)?;
        c.pool_label = net_label(self, "DHCP pool:")?;
        c.pool_start = self.create_setting("EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32, IDC_POOL_START, f)?;
        c.pool_end = self.create_setting("EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32, IDC_POOL_END, f)?;
        c.lease_label = net_label(self, "Lease (jam):")?;
        c.lease = self.create_setting("EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32, IDC_LEASE, f)?;
        c.dns_label = net_label(self, t.dns_label)?;
        // Mode DNS forwarder (combobox) + IP kustom di kanannya
        // (hanya aktif mode Custom) + catatan captive portal.
        c.dns_mode = self.create_setting(
            "COMBOBOX", "",
            child | tab | vscroll | CBS_DROPDOWNLIST as u32 | CBS_HASSTRINGS as u32,
            IDC_DNS_MODE, f)?;
        c.dns = self.create_setting("EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32, IDC_DNS, f)?;
        c.dns_note = self.create_setting(
            "STATIC", t.dns_note, child | SS_NOPREFIX, IDC_DNS_NOTE, self.font_small)?;
        // Limit bandwidth: dua edit angka (kbps, 0 = mati) +
        // checkbox Auto-Fair di deretan checkbox bawah.
        // ES_NUMBER menolak huruf di ketikan; validasi rentang
        // tetap di bandwidth_from_controls saat Simpan/Tutup.
        c.bandwidth_label = self.create_setting(
            "STATIC", t.bandwidth_label, child | SS_NOPREFIX, IDC_BANDWIDTH_LABEL, f)?;
        c.bandwidth_per_client = self.create_setting(
            "EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32 | ES_NUMBER as u32,
            IDC_BANDWIDTH_PER_CLIENT, f)?;
        c.bandwidth_per_client_unit = self.create_setting(
            "STATIC", t.bandwidth_per_client, child | SS_NOPREFIX,
            IDC_BANDWIDTH_PER_CLIENT_UNIT, f)?;
        c.bandwidth_total = self.create_setting(
            "EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32 | ES_NUMBER as u32,
            IDC_BANDWIDTH_TOTAL, f)?;
        c.bandwidth_total_unit = self.create_setting(
            "STATIC", t.bandwidth_total, child | SS_NOPREFIX,
            IDC_BANDWIDTH_TOTAL_UNIT, f)?;
        c.queue_tree = self.create_setting(
            "BUTTON", t.queue_tree,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_QUEUE_TREE, f)?;
        c.queue_total = self.create_setting(
            "EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32 | ES_NUMBER as u32,
            IDC_QUEUE_TOTAL, f)?;
        c.queue_total_unit = self.create_setting(
            "STATIC", t.bandwidth_total, child | SS_NOPREFIX,
            IDC_QUEUE_TOTAL_UNIT, f)?;
        c.queue_shares_label = self.create_setting(
            "STATIC", t.queue_shares, child | SS_NOPREFIX,
            IDC_QUEUE_SHARES_LABEL, f)?;
        for (slot, id) in [
            (&mut c.queue_share_call, IDC_QUEUE_SHARE_CALL),
            (&mut c.queue_share_game, IDC_QUEUE_SHARE_GAME),
            (&mut c.queue_share_browse, IDC_QUEUE_SHARE_BROWSE),
            (&mut c.queue_share_yt, IDC_QUEUE_SHARE_YT),
            (&mut c.queue_share_dl, IDC_QUEUE_SHARE_DL),
        ] {
            *slot = self.create_setting(
                "EDIT", "", child | tab | border
                    | ES_AUTOHSCROLL as u32 | ES_NUMBER as u32,
                id, f)?;
        }
        c.queue_pcq = self.create_setting(
            "BUTTON", t.queue_pcq,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_QUEUE_PCQ, f)?;
        // Portal voucher MikroTik: kode (password edit, DPAPI
        // saat Simpan) + checkbox pantau/login otomatis, lalu
        // URL cek status dan URL login yang bisa diubah.
        c.portal_code_label = self.create_setting(
            "STATIC", t.portal_code, child | SS_NOPREFIX, -1, f)?;
        c.portal_code = self.create_setting(
            "EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32
                | ES_PASSWORD as u32,
            IDC_PORTAL_CODE, f)?;
        c.portal_monitor = self.create_setting(
            "BUTTON", t.portal_monitor,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_PORTAL_MONITOR, f)?;
        c.portal_auto_login = self.create_setting(
            "BUTTON", t.portal_auto_login,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_PORTAL_AUTO_LOGIN, f)?;
        c.portal_status_label = self.create_setting(
            "STATIC", t.portal_status_url, child | SS_NOPREFIX, -1, f)?;
        c.portal_status_url = self.create_setting(
            "EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32,
            IDC_PORTAL_STATUS_URL, f)?;
        c.portal_login_label = self.create_setting(
            "STATIC", t.portal_login_url, child | SS_NOPREFIX, -1, f)?;
        c.portal_login_url = self.create_setting(
            "EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32,
            IDC_PORTAL_LOGIN_URL, f)?;
        c.save = self.create_setting("BUTTON", t.save, child | tab, IDC_SAVE, f)?;
        c.start = self.create_control("BUTTON", "&Start", child | tab, IDC_START, f)?;
        c.stop = self.create_control("BUTTON", "S&top", child | tab, IDC_STOP, f)?;
        c.qr_btn = self.create_control("BUTTON", t.qr_button, child | tab, IDC_QR, f)?;
        c.history_btn = self.create_control(
            "BUTTON", t.history_button, child | tab, IDC_HISTORY, f)?;
        c.traffic_btn = self.create_control(
            "BUTTON", t.traffic_button, child | tab, IDC_TRAFFIC, f)?;
        c.settings_btn =
            self.create_control("BUTTON", t.settings, child | tab, IDC_SETTINGS, f)?;
        c.settings_close =
            self.create_setting("BUTTON", t.close, child | tab, IDC_SETTINGS_CLOSE, f)?;
        c.separator_autostart = self.create_setting(
            "STATIC",
            "",
            child | SS_ETCHEDHORZ,
            IDC_SEPARATOR,
            f,
        )?;
        c.autostart = self.create_setting(
            "BUTTON",
            t.autostart,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_AUTOSTART,
            f,
        )?;
        c.autostart_unknown = self.create_setting(
            "STATIC",
            t.autostart_unknown,
            child | SS_NOPREFIX,
            IDC_AUTOSTART_UNKNOWN,
            f,
        )?;
        c.auto_start = self.create_setting(
            "BUTTON",
            t.auto_start,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_AUTO_START,
            f,
        )?;
        c.anti_sleep = self.create_setting(
            "BUTTON", t.anti_sleep,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_ANTI_SLEEP, f)?;
        c.wlan_ps = self.create_setting(
            "BUTTON", t.wlan_power_saving_off,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_WLAN_PS, f)?;
        c.notify = self.create_setting(
            "BUTTON", t.notify_new_client,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_NOTIFY, f)?;
        c.notify_upstream = self.create_setting(
            "BUTTON", t.notify_upstream,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_NOTIFY_UPSTREAM, f)?;
        c.auto_reboot = self.create_setting(
            "BUTTON", t.auto_reboot,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_AUTO_REBOOT, f)?;
        c.auto_fair = self.create_setting(
            "BUTTON", t.auto_fair,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_AUTO_FAIR, f)?;
        c.ttl_normalize = self.create_setting(
            "BUTTON", t.ttl_normalize,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_TTL_NORMALIZE, f)?;
        c.separator_clients = self.create_control(
            "STATIC",
            "",
            child | SS_ETCHEDHORZ,
            IDC_SEPARATOR,
            f,
        )?;
        c.clients_label =
            self.create_control("STATIC", "", child | SS_NOPREFIX, IDC_CLIENTS_LABEL, f)?;
        // Tabel klien: ListView report-mode supaya nama/IP/
        // upload/download/status lurus per kolom. Kelasnya dari
        // comctl32, wajib InitCommonControlsEx dulu.
        unsafe {
            let icc = INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_LISTVIEW_CLASSES,
            };
            let _ = InitCommonControlsEx(&icc);
        }
        c.clients = self.create_control(
            "SysListView32",
            "",
            child
                | tab
                | border
                | vscroll
                | LVS_REPORT
                | LVS_SINGLESEL
                | LVS_SHOWSELALWAYS,
            IDC_CLIENTS,
            f,
        )?;
        unsafe {
            SendMessageW(
                c.clients,
                LVM_SETEXTENDEDLISTVIEWSTYLE,
                Some(WPARAM(LVS_EX_FULLROWSELECT as usize)),
                Some(LPARAM(LVS_EX_FULLROWSELECT as isize)),
            );
        }
        set_client_columns(c.clients, &self.t(), self.clients_sort);
        c.blacklist_btn = self.create_control(
            "BUTTON",
            "Blacklist",
            child | tab,
            IDC_BLACKLIST,
            f,
        )?;
        c.pause_btn = self.create_control(
            "BUTTON", "Pause", child | tab, IDC_PAUSE, f)?;
        c.footer = self.create_control(
            "STATIC",
            &self.footer_text(),
            child | SS_NOPREFIX,
            IDC_FOOTER,
            self.font_small,
        )?;
        // Editor + daftar jadwal jam malam per perangkat, di
        // bawah tombol blacklist/pause. Dibuat sesudah footer
        // supaya dropdown daftar jadwal tidak tertutup footer.
        // Pilih klien di tabel (atau entri di daftar) -> atur
        // jam + Aktif -> Terapkan. Mode Router saja yang
        // menegakkan (pause NAT); daftar/Hapus tetap bisa di ICS.
        c.schedule_label = self.create_control(
            "STATIC", t.schedule_label, child | SS_NOPREFIX,
            IDC_SCHEDULE_LABEL, self.font_small)?;
        c.schedule_enabled = self.create_control(
            "BUTTON", t.schedule_enabled,
            child | tab | BS_AUTOCHECKBOX as u32,
            IDC_SCHEDULE_ENABLED, f)?;
        c.schedule_start = self.create_control(
            "EDIT", DEFAULT_NIGHT_START,
            child | tab | border | ES_AUTOHSCROLL as u32,
            IDC_SCHEDULE_START, f)?;
        c.schedule_dash = self.create_control(
            "STATIC", "-", child | SS_NOPREFIX, IDC_SCHEDULE_DASH, f)?;
        c.schedule_end = self.create_control(
            "EDIT", DEFAULT_NIGHT_END,
            child | tab | border | ES_AUTOHSCROLL as u32,
            IDC_SCHEDULE_END, f)?;
        c.schedule_set = self.create_control(
            "BUTTON", t.schedule_set, child | tab, IDC_SCHEDULE_SET, f)?;
        c.schedule_remove = self.create_control(
            "BUTTON", t.schedule_remove, child | tab,
            IDC_SCHEDULE_REMOVE, f)?;
        c.schedule_list_label = self.create_control(
            "STATIC", t.schedule_list_label, child | SS_NOPREFIX,
            IDC_SCHEDULE_LIST_LABEL, f)?;
        c.schedule_list = self.create_control(
            "COMBOBOX", "",
            child | tab | vscroll | CBS_DROPDOWNLIST as u32
                | CBS_HASSTRINGS as u32,
            IDC_SCHEDULE_LIST, f)?;
        // Editor limit YouTube per perangkat terpilih:
        // Aktif + menit sesi/jeda/kuota harian.
        c.yt_label = self.create_control(
            "STATIC", t.yt_label, child | SS_NOPREFIX,
            IDC_YT_LABEL, self.font_small)?;
        c.yt_enabled = self.create_control(
            "BUTTON", t.schedule_enabled,
            child | tab | BS_AUTOCHECKBOX as u32,
            IDC_YT_ENABLED, f)?;
        c.yt_session = self.create_control(
            "EDIT", "30",
            child | tab | border | ES_AUTOHSCROLL as u32 | ES_NUMBER as u32,
            IDC_YT_SESSION, f)?;
        c.yt_break = self.create_control(
            "EDIT", "15",
            child | tab | border | ES_AUTOHSCROLL as u32 | ES_NUMBER as u32,
            IDC_YT_BREAK, f)?;
        c.yt_daily = self.create_control(
            "EDIT", "240",
            child | tab | border | ES_AUTOHSCROLL as u32 | ES_NUMBER as u32,
            IDC_YT_DAILY, f)?;
        c.yt_set = self.create_control(
            "BUTTON", t.schedule_set, child | tab, IDC_YT_SET, f)?;
        c.yt_remove = self.create_control(
            "BUTTON", t.schedule_remove, child | tab,
            IDC_YT_REMOVE, f)?;
        // Dialog Riwayat: dua tabel ListView report-mode,
        // menggantikan MessageBox teks yang membungkus acak.
        // ICC_DATE_CLASSES untuk DateTimePicker kalender
        // pop-up tanggal Custom.
        unsafe {
            let icc = INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_LISTVIEW_CLASSES | ICC_DATE_CLASSES,
            };
            let _ = InitCommonControlsEx(&icc);
        }
        c.history_range_day = self.create_history(
            "BUTTON", t.history_range_day, child | tab, IDC_HISTORY_RANGE_DAY, f)?;
        c.history_range_week = self.create_history(
            "BUTTON", t.history_range_week, child | tab, IDC_HISTORY_RANGE_WEEK, f)?;
        c.history_range_month = self.create_history(
            "BUTTON", t.history_range_month, child | tab, IDC_HISTORY_RANGE_MONTH, f)?;
        c.history_range_custom = self.create_history(
            "BUTTON", t.history_range_custom, child | tab, IDC_HISTORY_RANGE_CUSTOM, f)?;
        c.history_from_label = self.create_history(
            "STATIC", t.history_from, child | SS_NOPREFIX, -1, f)?;
        c.history_from = self.create_history(
            "SysDateTimePick32", "", child | tab,
            IDC_HISTORY_FROM, f)?;
        c.history_to_label = self.create_history(
            "STATIC", t.history_to, child | SS_NOPREFIX, -1, f)?;
        c.history_to = self.create_history(
            "SysDateTimePick32", "", child | tab,
            IDC_HISTORY_TO, f)?;
        c.history_apply = self.create_history(
            "BUTTON", t.schedule_set, child | tab, IDC_HISTORY_APPLY, f)?;
        c.history_devices_label = self.create_history(
            "STATIC", t.history_devices, child | SS_NOPREFIX, -1, f)?;
        c.history_devices_list = self.create_history(
            "SysListView32", "",
            child | tab | border | vscroll | LVS_REPORT
                | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            IDC_HISTORY_DEVICES, f)?;
        c.history_daily_label = self.create_history(
            "STATIC", t.history_daily, child | SS_NOPREFIX, -1, f)?;
        c.history_daily_list = self.create_history(
            "SysListView32", "",
            child | tab | border | vscroll | LVS_REPORT
                | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            IDC_HISTORY_DAILY, f)?;
        for list in [c.history_devices_list, c.history_daily_list] {
            unsafe {
                SendMessageW(
                    list,
                    LVM_SETEXTENDEDLISTVIEWSTYLE,
                    Some(WPARAM(LVS_EX_FULLROWSELECT as usize)),
                    Some(LPARAM(LVS_EX_FULLROWSELECT as isize)),
                );
            }
        }
        set_history_columns(c.history_devices_list, c.history_daily_list, &t);
        c.history_close = self.create_history(
            "BUTTON", t.close, child | tab, IDC_HISTORY_CLOSE, f)?;
        // Dialog Traffic: label total, grafik GDI 60 detik,
        // tabel per kelas queue, tabel per klien.
        c.traffic_total = self.create_traffic(
            "STATIC", "", child | SS_NOPREFIX, -1, self.font_bold)?;
        c.traffic_graph = self.create_traffic(
            TRAFFIC_GRAPH_CLASS_NAME, "", child | border, -1, f)?;
        c.traffic_classes_label = self.create_traffic(
            "STATIC", t.traffic_classes, child | SS_NOPREFIX, -1, f)?;
        c.traffic_classes_list = self.create_traffic(
            "SysListView32", "",
            child | tab | border | vscroll | LVS_REPORT
                | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            IDC_TRAFFIC_CLASSES, f)?;
        c.traffic_clients_label = self.create_traffic(
            "STATIC", t.traffic_clients, child | SS_NOPREFIX, -1, f)?;
        c.traffic_clients_list = self.create_traffic(
            "SysListView32", "",
            child | tab | border | vscroll | LVS_REPORT
                | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            IDC_TRAFFIC_CLIENTS, f)?;
        for list in [c.traffic_classes_list, c.traffic_clients_list] {
            unsafe {
                SendMessageW(
                    list,
                    LVM_SETEXTENDEDLISTVIEWSTYLE,
                    Some(WPARAM(LVS_EX_FULLROWSELECT as usize)),
                    Some(LPARAM(LVS_EX_FULLROWSELECT as isize)),
                );
            }
        }
        set_traffic_columns(c.traffic_classes_list, c.traffic_clients_list, &t, self.traffic_classes_sort, self.traffic_clients_sort);
        c.traffic_close = self.create_traffic(
            "BUTTON", t.close, child | tab, IDC_TRAFFIC_CLOSE, f)?;
        self.controls = c;
        self.controls_created = true;

        {
            let _guard = UpdateGuard::new();
            set_text(self.controls.ssid, &self.ssid.clone());
            set_text(self.controls.password, &self.passphrase.clone());
            set_text(self.controls.gateway, &self.net.gateway.clone());
            set_text(self.controls.pool_start, &self.net.pool_start.clone());
            set_text(self.controls.pool_end, &self.net.pool_end.clone());
            set_text(self.controls.lease, &(self.net.lease_secs / 3600).to_string());
            set_text(self.controls.dns, &self.custom_dns.clone());
            set_checked(self.controls.auto_start, self.auto_start_hotspot);
            set_checked(self.controls.anti_sleep, self.anti_sleep);
            set_checked(self.controls.wlan_ps, self.wlan_power_saving_off);
            set_checked(self.controls.notify, self.notify_new_client);
            set_checked(self.controls.notify_upstream, self.notify_upstream);
            set_checked(self.controls.auto_reboot, self.auto_reboot);
            set_text(self.controls.bandwidth_per_client,
                &self.bandwidth_per_client_kbps.to_string());
            set_text(self.controls.bandwidth_total,
                &self.bandwidth_total_kbps.to_string());
            set_checked(self.controls.auto_fair, self.bandwidth_auto_fair);
            set_checked(self.controls.queue_tree, self.queue_tree.enabled);
            set_checked(self.controls.queue_pcq, self.queue_tree.pcq_enabled);
            set_text(self.controls.queue_total,
                &self.queue_tree.total_kbps.to_string());
            for (hwnd, v) in [
                (self.controls.queue_share_call, self.queue_tree.call_share_pct),
                (self.controls.queue_share_game, self.queue_tree.game_share_pct),
                (self.controls.queue_share_browse, self.queue_tree.browsing_share_pct),
                (self.controls.queue_share_yt, self.queue_tree.youtube_share_pct),
                (self.controls.queue_share_dl, self.queue_tree.download_share_pct),
            ] {
                set_text(hwnd, &v.to_string());
            }
            set_checked(self.controls.ttl_normalize, self.ttl_normalize);
            set_text(self.controls.portal_code, &self.voucher_code.clone());
            set_checked(
                self.controls.portal_monitor,
                self.portal_monitor_enabled,
            );
            set_checked(
                self.controls.portal_auto_login,
                self.portal_auto_login_enabled,
            );
            set_text(
                self.controls.portal_status_url,
                &self.portal_status_url.clone(),
            );
            set_text(
                self.controls.portal_login_url,
                &self.portal_login_url.clone(),
            );
            set_checked(self.controls.show_password, self.show_password);
            for label in ["Bahasa Indonesia", "English"] {
                let label_w = wide(label);
                unsafe {
                    SendMessageW(
                        self.controls.language,
                        CB_ADDSTRING,
                        None,
                        Some(LPARAM(label_w.as_ptr() as isize)),
                    );
                    SendMessageW(
                        self.controls.language,
                        CB_SETCURSEL,
                        Some(WPARAM(match self.language {
                            Language::Id => 0,
                            Language::En => 1,
                        })),
                        None,
                    );
                }
            }
        }
        self.fill_dns_mode_combo();
        self.layout();
        self.layout_settings();
        self.refresh_ui();
        unsafe {
            // Jaring pengaman polling channel walau wake hilang.
            SetTimer(Some(hwnd), TIMER_ID, 1000, None);
            let _ = SetFocus(Some(self.controls.start));
        }
        self.poll_channels();
        if self.destroy_posted {
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_APP_DESTROY, WPARAM(0), LPARAM(0));
            }
        }
        Ok(())
    }

    /// Tata letak main page: status + tombol utama + tabel
    /// klien saja. Semua form/setting di dialog Pengaturan
    /// (layout_settings), supaya halaman utama bersih.
    fn layout(&mut self) {
        if !self.controls_created || self.hwnd.0.is_null() {
            return;
        }
        let mut rect = RECT::default();
        if unsafe { GetClientRect(self.hwnd, &mut rect) }.is_err() {
            return;
        }
        let dpi = self.dpi;
        let s = |v: i32| scale(v, dpi);
        let c = self.controls;
        let margin = s(12);
        let x = margin;
        let w = (rect.right - rect.left - margin * 2).max(s(200));
        let client_h = rect.bottom - rect.top;
        let mut y = s(10);

        move_window(c.heading, x, y, w, s(24), true);
        y += s(24);
        move_window(c.subtitle, x, y, w, s(16), true);
        y += s(16);
        move_window(c.separator_top, x, y + s(4), w, s(2), true);
        y += s(10);

        let show_banner = !self.snapshot.is_admin;
        let banner_h = self.measure_text_h(self.t().banner, self.font, w).max(s(18));
        move_window(c.banner, x, y, w, banner_h, show_banner);
        if show_banner {
            y += banner_h;
        }
        move_window(c.restart, x, y, s(210), s(26), show_banner);
        if show_banner {
            y += s(26) + s(6);
        }

        let status_h = self
            .measure_text_h(&self.status_text(), self.font, w)
            .max(s(15));
        move_window(c.status, x, y, w, status_h, true);
        y += status_h + s(4);
        // Keterangan waktu di kanan field log: kolom sempit
        // tanggal/jam dua baris, field pesan menyerap sisanya.
        let message_time_w = s(76);
        move_window(
            c.message,
            x,
            y,
            (w - message_time_w - s(8)).max(s(120)),
            s(42),
            true,
        );
        move_window(
            c.message_time,
            x + w - message_time_w,
            y + s(4),
            message_time_w,
            s(34),
            true,
        );
        y += s(42) + s(8);

        let gap = s(6);
        let button_w = ((w - gap * 5) / 6).max(s(64));
        for (i, btn) in [c.start, c.stop, c.qr_btn, c.history_btn, c.traffic_btn, c.settings_btn]
            .into_iter().enumerate() {
            move_window(btn, x + (button_w + gap) * i as i32, y, button_w, s(30), true);
        }
        y += s(30);
        move_window(c.separator_clients, x, y + s(4), w, s(2), true);
        y += s(10);

        move_window(c.clients_label, x, y, w, s(18), true);
        y += s(18) + s(2);
        // Footer dijangkar ke bawah; tabel klien menyerap sisa.
        let footer_h = self
            .measure_text_h(&self.footer_text(), self.font_small, w)
            .max(s(13))
            + s(4);
        let footer_y = (client_h - s(8) - footer_h).max(y);
        // Di bawah tabel: blacklist/pause, editor jam malam,
        // daftar jadwal. Tabel menyerap sisanya.
        let clients_h = (footer_y - s(140) - y).max(0);
        move_window(c.clients, x, y, w, clients_h, true);
        size_client_columns(c.clients, w, dpi);
        let row1 = y + clients_h + s(6);
        move_window(c.blacklist_btn, x, row1, s(220), s(28), true);
        move_window(c.pause_btn, x + s(228), row1, s(220), s(28), true);
        let row2 = row1 + s(34);
        let mut sx = x;
        // Label memuat nama perangkat/MAC penuh: pakai slack
        // baris di jendela lebar, menyusut di jendela minimum
        // supaya kontrol sesudahnya tidak keluar area client.
        let schedule_label_w = (w - s(370)).clamp(s(120), s(166));
        move_window(
            c.schedule_label,
            sx,
            row2 + s(5),
            schedule_label_w,
            s(18),
            true,
        );
        sx += schedule_label_w + s(4);
        move_window(c.schedule_enabled, sx, row2, s(62), s(28), true);
        sx += s(66);
        move_window(c.schedule_start, sx, row2, s(54), s(28), true);
        sx += s(56);
        move_window(c.schedule_dash, sx, row2 + s(5), s(12), s(18), true);
        sx += s(14);
        move_window(c.schedule_end, sx, row2, s(54), s(28), true);
        sx += s(58);
        move_window(c.schedule_set, sx, row2, s(84), s(28), true);
        sx += s(88);
        move_window(c.schedule_remove, sx, row2, s(84), s(28), true);
        let row_yt = row2 + s(34);
        let mut yx = x;
        let yt_label_w = (w - s(370)).clamp(s(120), s(166));
        move_window(c.yt_label, yx, row_yt + s(5), yt_label_w, s(18), true);
        yx += yt_label_w + s(4);
        move_window(c.yt_enabled, yx, row_yt, s(62), s(28), true);
        yx += s(66);
        move_window(c.yt_session, yx, row_yt, s(44), s(28), true);
        yx += s(48);
        move_window(c.yt_break, yx, row_yt, s(44), s(28), true);
        yx += s(48);
        move_window(c.yt_daily, yx, row_yt, s(54), s(28), true);
        yx += s(58);
        move_window(c.yt_set, yx, row_yt, s(84), s(28), true);
        yx += s(88);
        move_window(c.yt_remove, yx, row_yt, s(84), s(28), true);
        let row3 = row_yt + s(34);
        move_window(c.schedule_list_label, x, row3 + s(5), s(120), s(18), true);
        // Tinggi combobox = tinggi dropdown-nya; tampilan
        // tertutup hanya sebaris, dropdown membuka ke bawah
        // menimpa footer sesaat (pola upstream/bahasa).
        move_window(
            c.schedule_list, x + s(124), row3, (w - s(124)).max(s(120)),
            s(140), true,
        );
        move_window(c.footer, x, footer_y, w, footer_h, true);
    }

    /// Tata letak dialog Pengaturan: form SSID/password/upstream/
    /// bahasa/jaringan + checkbox + Simpan/Tutup.
    fn layout_settings(&mut self) {
        if !self.controls_created || self.settings_hwnd.0.is_null() {
            return;
        }
        let mut rect = RECT::default();
        if unsafe { GetClientRect(self.settings_hwnd, &mut rect) }.is_err() {
            return;
        }
        let dpi = self.dpi;
        let s = |v: i32| scale(v, dpi);
        let c = self.controls;
        let margin = s(12);
        let x = margin;
        let w = (rect.right - rect.left - margin * 2).max(s(200));
        let mut y = s(12);

        let label_w = s(88);
        let field_x = x + label_w;
        let field_w = w - label_w;
        move_window(c.ssid_label, x, y + s(5), label_w, s(18), true);
        move_window(c.ssid, field_x, y, field_w, s(26), true);
        y += s(26) + s(6);
        move_window(c.password_label, x, y + s(5), label_w, s(18), true);
        move_window(c.password, field_x, y, field_w - s(76), s(26), true);
        move_window(c.show_password, field_x + field_w - s(72), y, s(72), s(26), true);
        y += s(26) + s(2);
        move_window(c.validation, field_x, y, field_w, s(18), true);
        y += s(18) + s(2);
        // Upstream + bahasa satu baris: ruang dialog dipakai
        // baris portal voucher di bawah tanpa menambah tinggi
        // melewati layar 1280x800 scaling 125%.
        move_window(c.upstream_label, x, y + s(5), label_w, s(18), true);
        move_window(c.upstream, field_x, y, s(196), s(120), true);
        move_window(
            c.language_label, field_x + s(204), y + s(5), s(64), s(18), true,
        );
        move_window(c.language, field_x + s(272), y, s(156), s(80), true);
        y += s(26) + s(6);
        move_window(c.gateway_label, x, y + s(5), label_w, s(18), true);
        move_window(c.gateway, field_x, y, s(150), s(26), true);
        y += s(26) + s(6);
        // Baris DNS: label + combobox mode + IP kustom, lalu
        // catatan captive portal selebar dialog di bawahnya.
        // Tinggi combobox = tinggi dropdown (pola upstream).
        move_window(c.dns_label, x, y + s(5), label_w, s(18), true);
        move_window(c.dns_mode, field_x, y, s(300), s(120), true);
        move_window(c.dns, field_x + s(308), y, s(136), s(26), true);
        y += s(26) + s(4);
        let dns_note_h = self
            .measure_text_h(self.t().dns_note, self.font_small, w)
            .max(s(16));
        move_window(c.dns_note, x, y, w, dns_note_h, true);
        y += dns_note_h + s(6);
        move_window(c.pool_label, x, y + s(5), label_w, s(18), true);
        move_window(c.pool_start, field_x, y, s(150), s(26), true);
        move_window(c.pool_end, field_x + s(158), y, s(150), s(26), true);
        move_window(c.lease_label, field_x + s(316), y + s(5), s(76), s(18), true);
        move_window(c.lease, field_x + s(394), y, s(50), s(26), true);
        y += s(26) + s(6);
        move_window(c.bandwidth_label, x, y + s(5), label_w, s(18), true);
        move_window(c.bandwidth_per_client, field_x, y, s(96), s(26), true);
        move_window(c.bandwidth_per_client_unit, field_x + s(100), y + s(5), s(104), s(18), true);
        move_window(c.bandwidth_total, field_x + s(208), y, s(96), s(26), true);
        move_window(c.bandwidth_total_unit, field_x + s(308), y + s(5), s(120), s(18), true);
        y += s(26) + s(6);
        move_window(c.queue_tree, x, y + s(3), label_w + s(196), s(24), true);
        move_window(c.queue_total, field_x + s(208), y, s(96), s(26), true);
        move_window(c.queue_total_unit, field_x + s(308), y + s(5), s(120), s(18), true);
        y += s(26) + s(6);
        move_window(c.queue_shares_label, x, y + s(5), label_w + s(196), s(18), true);
        for (i, hwnd) in [c.queue_share_call, c.queue_share_game,
            c.queue_share_browse, c.queue_share_yt, c.queue_share_dl]
            .into_iter().enumerate() {
            move_window(hwnd, field_x + s(208) + s(i as i32 * 52), y, s(46), s(26), true);
        }
        y += s(26) + s(6);
        move_window(c.queue_pcq, x, y + s(3), w, s(24), true);
        y += s(26) + s(6);
        move_window(c.portal_code_label, x, y + s(5), label_w, s(18), true);
        move_window(c.portal_code, field_x, y, s(170), s(26), true);
        move_window(
            c.portal_monitor, field_x + s(178), y, s(110), s(26), true,
        );
        move_window(
            c.portal_auto_login, field_x + s(292), y,
            field_w - s(292), s(26), true,
        );
        y += s(26) + s(6);
        move_window(c.portal_status_label, x, y + s(5), label_w, s(18), true);
        move_window(c.portal_status_url, field_x, y, field_w, s(26), true);
        y += s(26) + s(6);
        move_window(c.portal_login_label, x, y + s(5), label_w, s(18), true);
        move_window(c.portal_login_url, field_x, y, field_w, s(26), true);
        y += s(26) + s(8);
        move_window(c.separator_form, x, y + s(4), w, s(2), true);
        y += s(10);

        let t = self.t();
        let autostart_h = self
            .measure_text_h(t.autostart, self.font, w - s(22))
            .max(s(24));
        move_window(c.autostart, x, y, w, autostart_h, true);
        y += autostart_h;
        let show_unknown = self.snapshot.autostart_installed.is_none();
        move_window(c.autostart_unknown, x, y, w, s(16), show_unknown);
        if show_unknown {
            y += s(16);
        }
        let auto_start_h = self
            .measure_text_h(t.auto_start, self.font, w - s(22))
            .max(s(24));
        move_window(c.auto_start, x, y, w, auto_start_h, true);
        y += auto_start_h;
        for (hwnd, text) in [
            (c.anti_sleep, t.anti_sleep),
            (c.wlan_ps, t.wlan_power_saving_off),
        ] {
            let h = self.measure_text_h(text, self.font, w - s(22)).max(s(24));
            move_window(hwnd, x, y, w, h, true);
            y += h;
        }
        // Dua checkbox notifikasi berdampingan separuh lebar:
        // dialog Pengaturan tidak bertambah tinggi (layar
        // target 1280x800 scaling 125% sudah ketat), label
        // yang wrap menaikkan baris ini saja.
        let notify_w = (w - s(8)) / 2;
        let notify_h = self
            .measure_text_h(t.notify_new_client, self.font, notify_w - s(22))
            .max(self.measure_text_h(
                t.notify_upstream,
                self.font,
                w - notify_w - s(8) - s(22),
            ))
            .max(s(24));
        move_window(c.notify, x, y, notify_w, notify_h, true);
        move_window(
            c.notify_upstream,
            x + notify_w + s(8),
            y,
            w - notify_w - s(8),
            notify_h,
            true,
        );
        y += notify_h;
        // Auto-reboot + normalisasi TTL berdampingan separuh
        // lebar (pola dua notifikasi di atas): dialog tidak
        // bertambah tinggi di layar 1280x800 scaling 125%.
        let pair_w = (w - s(8)) / 2;
        let pair_h = self
            .measure_text_h(t.auto_reboot, self.font, pair_w - s(22))
            .max(self.measure_text_h(
                t.ttl_normalize,
                self.font,
                w - pair_w - s(8) - s(22),
            ))
            .max(s(24));
        move_window(c.auto_reboot, x, y, pair_w, pair_h, true);
        move_window(
            c.ttl_normalize,
            x + pair_w + s(8),
            y,
            w - pair_w - s(8),
            pair_h,
            true,
        );
        y += pair_h;
        let auto_fair_h = self
            .measure_text_h(t.auto_fair, self.font, w - s(22))
            .max(s(24));
        move_window(c.auto_fair, x, y, w, auto_fair_h, true);
        y += auto_fair_h;
        move_window(c.separator_autostart, x, y + s(4), w, s(2), true);
        y += s(12);
        move_window(c.save, x, y, s(110), s(30), true);
        move_window(c.settings_close, x + s(118), y, s(110), s(30), true);
    }
}

impl App {
    fn footer_text(&self) -> String {
        let t = self.t();
        format!(
            "Config: {}\nLog: {}\n{}",
            self.paths.config.display(),
            self.paths.log.display(),
            // Klien service: Keluar hanya menutup GUI, hotspot
            // tetap jalan; legacy: Keluar menghentikan hotspot.
            if self.remote {
                t.footer_close_service
            } else {
                t.footer_close
            }
        )
    }

    /// Teks status lengkap (status + upstream + busy). Dipakai
    /// refresh untuk menampilkan dan layout untuk mengukur
    /// tingginya, supaya keduanya tidak pernah berbeda.
    fn status_text(&self) -> String {
        let t = self.t();
        let mut status_lines: Vec<String> = Vec::new();
        if !self.have_snapshot {
            status_lines.push(t.loading.to_string());
        } else if self.snapshot.running && self.snapshot.hotspot_state == Some(2) {
            status_lines.push(match self.language {
                Language::Id => format!(
                    "{}: SSID \"{}\", {} klien terhubung (peer).",
                    t.active, self.snapshot.active_ssid, self.snapshot.peers
                ),
                Language::En => format!(
                    "{}: SSID \"{}\", {} clients connected (peers).",
                    t.active, self.snapshot.active_ssid, self.snapshot.peers
                ),
            });
        } else if self.snapshot.hotspot_down {
            status_lines.push(t.hotspot_down.to_string());
        } else if self.snapshot.can_stop {
            status_lines.push(t.can_stop.to_string());
        } else {
            status_lines.push(t.hotspot_off.to_string());
        }
        if self.snapshot.running {
            let upstream = self
                .snapshot
                .upstream_name
                .clone()
                .unwrap_or_else(|| "-".to_string());
            if self.snapshot.upstream_down || self.snapshot.upstream_up == Some(false) {
                status_lines.push(format!(
                    "Upstream {upstream} {} {} {}.",
                    t.upstream_down,
                    UPSTREAM_CHECK_SECS,
                    match self.language {
                        Language::Id => "detik",
                        Language::En => "seconds",
                    }
                ));
            } else {
                let sharing = match (self.mode, self.snapshot.sharing_active) {
                    (Mode::Router, Some(true)) => t.sharing_router_active,
                    (Mode::Router, Some(false)) => t.sharing_router_inactive,
                    (Mode::Router, None) => t.sharing_router_unknown,
                    (Mode::Ics, Some(true)) => t.sharing_ics_active,
                    (Mode::Ics, Some(false)) => t.sharing_ics_inactive,
                    (Mode::Ics, None) => t.sharing_ics_unknown,
                };
                status_lines.push(format!("Upstream: {upstream}, {sharing}."));
            }
        }
        if self.snapshot.portal_monitor_enabled {
            let t = self.t();
            let line = match self.snapshot.portal_logged_in {
                Some(true) => match self.snapshot.portal_remaining_secs {
                    Some(secs) => format!(
                        "{}, {} {}.",
                        t.portal_status_active.trim_end_matches('.'),
                        t.portal_remaining,
                        crate::core::portal::format_remaining(
                            secs,
                            self.language == Language::En,
                        )
                    ),
                    None => t.portal_status_active.to_string(),
                },
                Some(false) => t.portal_status_logged_out.to_string(),
                None => t.portal_status_unknown.to_string(),
            };
            status_lines.push(line);
        }
        // Ringkasan counter queue tree per kelas (total dua
        // arah + ditahan): bukti klasifikasi/prioritas di
        // GUI, detail per arah ada di API status.
        if self.snapshot.running && self.snapshot.queue_counters.enabled {
            let counters = &self.snapshot.queue_counters;
            let decimal = match self.language {
                Language::Id => ',',
                Language::En => '.',
            };
            let per_class: Vec<String> =
                crate::core::queuetree::TrafficClass::ALL
                    .iter()
                    .map(|class| {
                        let (up, down) = counters.class(*class);
                        format!(
                            "{} {}",
                            class.name(),
                            format_bytes(up.bytes + down.bytes, decimal)
                        )
                    })
                    .collect();
            status_lines.push(format!(
                "Queue: {} · {} {}.",
                per_class.join(" · "),
                match self.language {
                    Language::Id => "ditahan",
                    Language::En => "held",
                },
                format_bytes(counters.total_held_bytes(), decimal)
            ));
        }
        if let Some((_, busy)) = self.busy {
            status_lines.push(busy.to_string());
        }
        if self.recovering {
            status_lines.push(match self.language {
                Language::Id => {
                    "Memulihkan hotspot otomatis, tunggu selesai...".to_string()
                }
                Language::En => {
                    "Recovering hotspot automatically, please wait...".to_string()
                }
            });
        }
        status_lines.join("\r\n")
    }

    /// Tinggi teks terukur (piksel fisik) pada lebar tertentu,
    /// dengan font kontrolnya. Tinggi tetap hasil tebakan pernah
    /// memotong baris terakhir status/footer; DrawText DT_CALCRECT
    /// mengukur persis seperti static control menggambarnya.
    fn measure_text_h(&self, text: &str, font: HFONT, width: i32) -> i32 {
        if text.is_empty() || width <= 0 {
            return 0;
        }
        let mut text_w: Vec<u16> = text.encode_utf16().collect();
        unsafe {
            let hdc = GetDC(Some(self.hwnd));
            if hdc.0.is_null() {
                return scale(15, self.dpi);
            }
            let old_font = SelectObject(hdc, font.into());
            let mut rect = RECT {
                left: 0,
                top: 0,
                right: width,
                bottom: 0,
            };
            let height = DrawTextW(
                hdc,
                &mut text_w,
                &mut rect,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(hdc, old_font);
            ReleaseDC(Some(self.hwnd), hdc);
            if height > 0 {
                height
            } else {
                scale(15, self.dpi)
            }
        }
    }

    /// Tampilkan keadaan terkini ke kontrol. Teks hanya ditulis
    /// ulang bila berubah; form edit tidak pernah ditimpa di sini
    /// (ketikan user adalah sumber kebenaran).
    /// Klien yang tampil di tabel: hanya peer radio aktif.
    /// Lease lama device mati disembunyikan (API tetap
    /// menampilkannya sebagai lease_only).
    fn visible_clients(&self) -> Vec<crate::core::clients::Client> {
        let mut clients: Vec<crate::core::clients::Client> = self
            .snapshot
            .clients
            .iter()
            .filter(|client| client.connected)
            .cloned()
            .collect();
        sort_clients(&mut clients, self.clients_sort);
        clients
    }

    /// Klik header kolom: balik arah bila kolom sama, selain
    /// itu ascending. Berlaku tabel klien utama + dua tabel
    /// traffic; panah arah tampil di header kolom aktif.
    fn on_column_click(&mut self, table_id: i32, column: i32) {
        if column < 0 {
            return;
        }
        let column = column as usize;
        match table_id {
            IDC_CLIENTS => {
                // Pilihan dipertahankan per MAC sesudah urutan
                // berubah, bukan per nomor baris.
                let selected_mac = {
                    let sel = clients_selected(self.controls.clients);
                    if sel >= 0 {
                        self.visible_clients()
                            .get(sel as usize)
                            .map(|c| c.mac)
                    } else {
                        None
                    }
                };
                self.clients_sort.toggle(column);
                set_client_columns(
                    self.controls.clients,
                    &self.t(),
                    self.clients_sort,
                );
                self.refresh_ui();
                if let Some(mac) = selected_mac {
                    if let Some(row) = self
                        .visible_clients()
                        .iter()
                        .position(|c| c.mac == mac)
                    {
                        select_client_row(self.controls.clients, row as i32);
                    }
                }
            }
            IDC_TRAFFIC_CLASSES => {
                self.traffic_classes_sort.toggle(column);
                set_traffic_columns(
                    self.controls.traffic_classes_list,
                    self.controls.traffic_clients_list,
                    &self.t(),
                    self.traffic_classes_sort,
                    self.traffic_clients_sort,
                );
                self.traffic_rows_shown.clear();
                self.fill_traffic();
            }
            IDC_TRAFFIC_CLIENTS => {
                self.traffic_clients_sort.toggle(column);
                set_traffic_columns(
                    self.controls.traffic_classes_list,
                    self.controls.traffic_clients_list,
                    &self.t(),
                    self.traffic_classes_sort,
                    self.traffic_clients_sort,
                );
                self.traffic_rows_shown.clear();
                self.fill_traffic();
            }
            _ => {}
        }
    }

    fn refresh_ui(&mut self) {
        if !self.controls_created {
            return;
        }
        // Anti-rekursi: menulis sel ListView (LVM_SETITEMTEXT)
        // memicu LVN_ITEMCHANGED SINKRON, yang handler-nya
        // memanggil refresh_ui lagi selagi clients_shown belum
        // diperbarui -> sel yang sama ditulis ulang tanpa henti
        // -> stack overflow c00000fd, app tertutup sendiri
        // beberapa detik sesudah klien terhubung + traffic
        // berubah (WER T410i 31 Des 06:24, ntdll). EN_CHANGE/
        // CBN_SELCHANGE sudah dijaga is_updating; refresh
        // bersarang sekarang ditolak di pintu yang sama.
        if is_updating() {
            return;
        }
        let _guard = UpdateGuard::new();
        let c = self.controls;

        // Banner non-admin, label autostart belum terbaca, dan
        // jumlah baris status mengubah tinggi susunan; layout ulang
        // hanya saat salah satunya berubah (tinggi status diukur
        // di layout, jadi teks berubah = ukur ulang).
        let show_banner = !self.snapshot.is_admin;
        let show_unknown = self.snapshot.autostart_installed.is_none();
        let status_text = self.status_text();
        let status_changed = status_text != self.status_shown;
        let relayout = self.banner_shown != Some(show_banner)
            || self.autostart_unknown_shown != Some(show_unknown)
            || status_changed;
        if relayout {
            self.banner_shown = Some(show_banner);
            self.autostart_unknown_shown = Some(show_unknown);
            self.layout();
            self.layout_settings();
        }

        // Status.
        set_text_if_changed(c.status, &mut self.status_shown, &status_text);

        // Pesan: peringatan state, info, lalu error (tahap + kode
        // sudah terbawa di teks error dari service/core). Kotak
        // read-only bisa di-scroll dan disalin, error panjang tidak
        // terpotong senyap.
        let mut message_lines: Vec<String> = Vec::new();
        let mut has_error = false;
        if self.snapshot.state_dirty {
            has_error = true;
            message_lines.push(
                "State restore belum tersimpan ke disk (save gagal, \
                 dicoba lagi berkala). Hotspot tetap jalan dan Stop/\
                 Keluar tetap me-restore dari memori; jangan matikan \
                 paksa aplikasi sebelum tersimpan."
                    .to_string(),
            );
        }
        if self.snapshot.state_blocked {
            has_error = true;
            message_lines.push(
                "state.json rusak dan sudah dikarantina. Start \
                 diblokir agar indeks restore lama tidak tertimpa. \
                 Tekan Stop untuk cleanup (mematikan sharing kita \
                 yang terdeteksi), sesudah itu Start dibuka lagi."
                    .to_string(),
            );
        }
        if let Some(info) = &self.snapshot.info {
            message_lines.push(info.clone());
        }
        if let Some(info) = &self.local_info {
            message_lines.push(info.clone());
        }
        for error in [
            self.config_error.as_ref(),
            self.local_error.as_ref(),
            self.snapshot.last_error.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            has_error = true;
            message_lines.push(error.clone());
        }
        let message_text = message_lines.join("\r\n");
        // COLORREF format 0x00BBGGRR.
        let color = if has_error {
            COLORREF(0x0000_00C0) // merah tua (192,0,0)
        } else if !message_lines.is_empty() {
            COLORREF(0x0000_6400) // hijau tua (0,100,0)
        } else {
            COLORREF(unsafe { GetSysColor(COLOR_WINDOWTEXT) })
        };
        if color != self.message_color {
            self.message_color = color;
            unsafe {
                let _ = InvalidateRect(Some(c.message), None, true);
            }
        }
        // Validasi form: labelnya di dialog Pengaturan, tapi
        // alasannya juga masuk kotak pesan main page supaya Start
        // nonaktif tidak membingungkan dari halaman utama.
        let validation = match validate_form(&self.ssid, &self.passphrase) {
            Ok(()) => String::new(),
            Err(e) => e,
        };
        let message_text = if validation.is_empty() {
            message_text
        } else if message_text.is_empty() {
            validation.clone()
        } else {
            format!("{message_text}\r\n{validation}")
        };
        if message_text != self.message_shown {
            // Isi log berubah = kejadian baru; keterangan waktu
            // di kanan field menunjukkan kapan itu terjadi.
            // Pesan kosong mengosongkan keterangan juga.
            let label = if message_text.is_empty() {
                String::new()
            } else {
                message_time_label(&local_timestamp())
            };
            set_text_if_changed(
                c.message_time,
                &mut self.message_time_shown,
                &label,
            );
        }
        set_text_if_changed(c.message, &mut self.message_shown, &message_text);
        let form_valid = validation.is_empty();
        set_text_if_changed(c.validation, &mut self.validation_shown, &validation);
        // Start/Stop terkunci selama snapshot pertama belum
        // datang, perintah manual jalan, atau pemulihan orphan
        // otomatis belum selesai.
        let locked = self.start_stop_locked();
        let can_start = !self.worker_failed
            && self.snapshot.is_admin
            && (!self.snapshot.running || self.snapshot.hotspot_down)
            && !self.snapshot.state_blocked
            && !locked
            && form_valid;
        set_enabled(c.start, can_start);
        let can_stop = !self.worker_failed
            && self.snapshot.is_admin
            && self.snapshot.can_stop
            && !locked;
        set_enabled(c.stop, can_stop);

        // Upstream combobox: otomatis + adapter non-virtual.
        // Nama konfigurasi yang adapternya hilang tetap ditampilkan
        // sebagai item "(tidak ditemukan)" supaya pilihan user tidak
        // diam-diam berpindah; Start akan gagal jelas di service.
        let mut items: Vec<Option<String>> = vec![None];
        let mut labels: Vec<String> = vec![self.t().upstream_auto.to_string()];
        for adapter in self
            .snapshot
            .adapters
            .iter()
            .filter(|a| !a.is_hosted_virtual)
        {
            labels.push(format!(
                "{} — {}{}",
                adapter.name,
                adapter.description,
                if adapter.is_up { "" } else { self.t().adapter_down }
            ));
            items.push(Some(adapter.name.clone()));
        }
        if let Some(name) = &self.upstream_name {
            if !items.iter().any(|i| i.as_deref() == Some(name.as_str())) {
                labels.push(format!("{name} — {}", self.t().adapter_missing));
                items.push(Some(name.clone()));
            }
        }
        if labels != self.upstream_labels {
            unsafe {
                SendMessageW(c.upstream, CB_RESETCONTENT, None, None);
                for label in &labels {
                    let label_w = wide(label);
                    SendMessageW(
                        c.upstream,
                        CB_ADDSTRING,
                        None,
                        Some(LPARAM(label_w.as_ptr() as isize)),
                    );
                }
            }
            self.upstream_items = items;
            self.upstream_labels = labels;
        }
        let desired_sel = self
            .upstream_items
            .iter()
            .position(|i| i == &self.upstream_name)
            .unwrap_or(0);
        let current_sel =
            unsafe { SendMessageW(c.upstream, CB_GETCURSEL, None, None).0 };
        if current_sel != desired_sel as isize {
            unsafe {
                SendMessageW(
                    c.upstream,
                    CB_SETCURSEL,
                    Some(WPARAM(desired_sel)),
                    None,
                );
            }
        }

        // Autostart: toggle mencerminkan task yang sebenarnya
        // terpasang, bukan sekadar field konfigurasi.
        set_checked(
            c.autostart,
            self.snapshot.autostart_installed.unwrap_or(false),
        );
        let autostart_enabled = !self.worker_failed
            && self.snapshot.is_admin
            && self.snapshot.autostart_installed.is_some()
            && self.busy.is_none();
        set_enabled(c.autostart, autostart_enabled);
        set_checked(c.auto_start, self.auto_start_hotspot);
        set_checked(c.show_password, self.show_password);

        // Daftar klien: nama perangkat (hostname DHCP) atau MAC,
        // IP, total upload/download NAT, tanda blacklist.
        let visible_clients = self.visible_clients();
        let clients_label = format!("{}: {}", self.t().clients_label, visible_clients.len());
        set_text_if_changed(
            c.clients_label,
            &mut self.clients_label_shown,
            &clients_label,
        );
        let decimal = match self.language { Language::Id => ',', Language::En => '.' };
        // Baris tabel: kolom nama/IP/upload/download/status lurus
        // masing-masing (ListView report-mode).
        let mut client_rows: Vec<[String; 6]> = visible_clients
            .iter()
            .map(|client| {
                [
                    client
                        .hostname
                        .clone()
                        .unwrap_or_else(|| format_mac(client.mac)),
                    if client.ip.is_unspecified() {
                        "-".to_string()
                    } else {
                        client.ip.to_string()
                    },
                    format_bytes(client.upload_bytes, decimal),
                    format_bytes(client.download_bytes, decimal),
                    format_bytes(
                        client.today_upload_bytes
                            .saturating_add(client.today_download_bytes),
                        decimal,
                    ),
                    {
                        let mut parts: Vec<String> = Vec::new();
                        if client.blacklisted {
                            parts.push("blacklist".to_string());
                        }
                        if client.paused {
                            parts.push("pause".to_string());
                        }
                        if let Some(label) = &client.youtube_limit {
                            match client.youtube_limited_remaining_secs {
                                Some(remaining) => parts.push(format!(
                                    "{} istirahat {}m",
                                    self.t().yt_status,
                                    remaining.div_ceil(60)
                                )),
                                None => parts.push(format!(
                                    "{} {label} ({}m)",
                                    self.t().yt_status,
                                    client.youtube_used_today_minutes.unwrap_or(0)
                                )),
                            }
                        }
                        if let Some(window) = &client.night_schedule {
                            parts.push(format!(
                                "{} {window}{}",
                                self.t().schedule_status,
                                if client.schedule_active { "*" } else { "" }
                            ));
                        }
                        parts.join(", ")
                    },
                ]
            })
            .collect();
        if client_rows.is_empty() {
            client_rows.push([
                self.t().no_clients.to_string(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ]);
        }
        if client_rows != self.clients_shown {
            // Jumlah baris sama: perbarui sel yang berubah saja
            // (byte berubah tiap refresh; bangun ulang penuh
            // membuat tabel berkedip dan pilihan/scroll hilang).
            let same_len = client_rows.len() == self.clients_shown.len();
            if same_len {
                for (row, (new, old)) in client_rows
                    .iter()
                    .zip(self.clients_shown.iter())
                    .enumerate()
                {
                    for (col, (new_cell, old_cell)) in
                        new.iter().zip(old.iter()).enumerate()
                    {
                        if new_cell != old_cell {
                            set_client_cell(c.clients, row as i32, col as i32, new_cell);
                        }
                    }
                }
            } else {
                let prev_sel = clients_selected(c.clients);
                unsafe {
                    SendMessageW(c.clients, LVM_DELETEALLITEMS, None, None);
                }
                for (row, cells) in client_rows.iter().enumerate() {
                    insert_client_row(c.clients, row as i32, cells);
                }
                if prev_sel >= 0 && (prev_sel as usize) < visible_clients.len() {
                    select_client_row(c.clients, prev_sel as i32);
                }
            }
            self.clients_shown = client_rows;
        }
        // Label tombol mengikuti klien terpilih.
        let sel = clients_selected(c.clients);
        let selected = if sel >= 0 {
            visible_clients.get(sel as usize)
        } else {
            None
        };
        let btn_text = match (selected, self.language) {
            (Some(client), Language::Id) if client.blacklisted => "Unblacklist klien terpilih",
            (Some(_), Language::Id) => "Blacklist klien terpilih",
            (Some(client), Language::En) if client.blacklisted => "Unblacklist selected client",
            (Some(_), Language::En) => "Blacklist selected client",
            (None, Language::Id) => "Blacklist klien terpilih",
            (None, Language::En) => "Blacklist selected client",
        };
        set_text(c.blacklist_btn, btn_text);
        set_enabled(c.blacklist_btn, selected.is_some());
        let pause_text = match (selected, self.language) {
            (Some(client), Language::Id) if client.paused => "Resume klien terpilih",
            (Some(_), Language::Id) => "Pause klien terpilih",
            (Some(client), Language::En) if client.paused => "Resume selected client",
            (Some(_), Language::En) => "Pause selected client",
            (None, Language::Id) => "Pause klien terpilih",
            (None, Language::En) => "Pause selected client",
        };
        set_text(c.pause_btn, pause_text);
        set_enabled(c.pause_btn, selected.is_some());
        // Pilihan klien berubah -> editor jam malam memuat
        // jadwal klien itu. Pilihan sama (refresh berkala)
        // tidak menyentuh editor: ketikan user aman, dan
        // target dari daftar jadwal (offline) tidak ditimpa.
        let selected_mac = selected.map(|client| format_mac(client.mac));
        if selected_mac != self.last_selected_client_mac {
            self.last_selected_client_mac = selected_mac.clone();
            if let Some(mac) = &selected_mac {
                self.load_schedule_editor(mac);
            }
        }
        // Label editor menunjukkan nama HP target dari snapshot
        // (hostname DHCP), fallback MAC penuh bila belum dikenal.
        // Lookup berdasarkan MAC target, bukan baris tabel yang
        // sedang terpilih: target bisa berasal dari daftar jadwal.
        let schedule_label = match &self.schedule_target {
            Some(mac) => {
                let hostname = parse_mac(mac).and_then(|target| {
                    self.snapshot
                        .clients
                        .iter()
                        .find(|client| client.mac == target)
                        .and_then(|client| client.hostname.as_deref())
                });
                schedule_editor_label(self.t().schedule_label, mac, hostname)
            }
            None => self.t().schedule_label.to_string(),
        };
        set_text_if_changed(
            c.schedule_label,
            &mut self.schedule_label_shown,
            &schedule_label,
        );
        let yt_label = match &self.schedule_target {
            Some(mac) => {
                let hostname = parse_mac(mac).and_then(|target| {
                    self.snapshot
                        .clients
                        .iter()
                        .find(|client| client.mac == target)
                        .and_then(|client| client.hostname.as_deref())
                });
                schedule_editor_label(self.t().yt_label, mac, hostname)
            }
            None => self.t().yt_label.to_string(),
        };
        set_text_if_changed(c.yt_label, &mut self.yt_label_shown, &yt_label);
        // Daftar jadwal: bangun ulang hanya bila label berubah
        // (hostname bisa muncul belakangan), pilihan mengikuti
        // target editor.
        let labels = self.schedule_labels();
        if labels != self.schedule_list_labels {
            unsafe {
                SendMessageW(c.schedule_list, CB_RESETCONTENT, None, None);
                for label in &labels {
                    let label_w = wide(label);
                    SendMessageW(
                        c.schedule_list,
                        CB_ADDSTRING,
                        None,
                        Some(LPARAM(label_w.as_ptr() as isize)),
                    );
                }
            }
            self.schedule_list_labels = labels;
        }
        let desired_list_sel = self.schedule_target.as_ref().and_then(|target| {
            self.night_schedules
                .iter()
                .position(|s| same_schedule_mac(&s.mac, target))
        });
        let current_list_sel =
            unsafe { SendMessageW(c.schedule_list, CB_GETCURSEL, None, None).0 };
        // Daftar kosong: item "(belum ada jadwal)" tetap
        // terpilih supaya kotak tertutup tidak blank.
        let desired_list_sel = if self.night_schedules.is_empty() {
            0
        } else {
            desired_list_sel.map(|i| i as isize).unwrap_or(-1)
        };
        if current_list_sel != desired_list_sel {
            unsafe {
                SendMessageW(
                    c.schedule_list,
                    CB_SETCURSEL,
                    Some(WPARAM(desired_list_sel as usize)),
                    None,
                );
            }
        }
        // Editor hanya ditegakkan NAT Mode Router (pola
        // bandwidth); daftar + Hapus tetap hidup di ICS supaya
        // jadwal lama selalu bisa dibersihkan.
        let schedule_editable = self.mode == Mode::Router
            && self.schedule_target.is_some();
        set_enabled(c.schedule_enabled, schedule_editable);
        set_enabled(c.schedule_start, schedule_editable);
        set_enabled(c.schedule_end, schedule_editable);
        set_enabled(c.schedule_set, schedule_editable);
        let target_has_schedule = self.schedule_target.as_ref().is_some_and(|target| {
            self.night_schedules
                .iter()
                .any(|s| same_schedule_mac(&s.mac, target))
        });
        set_enabled(c.schedule_remove, target_has_schedule);
        set_enabled(c.yt_enabled, schedule_editable);
        set_enabled(c.yt_session, schedule_editable);
        set_enabled(c.yt_break, schedule_editable);
        set_enabled(c.yt_daily, schedule_editable);
        set_enabled(c.yt_set, schedule_editable);
        let target_has_yt = self.schedule_target.as_ref().is_some_and(|target| {
            self.youtube_limits
                .iter()
                .any(|l| same_schedule_mac(&l.mac, target))
        });
        set_enabled(c.yt_remove, target_has_yt);
        set_checked(c.anti_sleep, self.anti_sleep);
        set_checked(c.wlan_ps, self.wlan_power_saving_off);
        set_checked(c.notify, self.notify_new_client);
        set_checked(c.notify_upstream, self.notify_upstream);
        set_checked(c.auto_reboot, self.auto_reboot);
        set_checked(c.auto_fair, self.bandwidth_auto_fair);
        set_checked(c.queue_tree, self.queue_tree.enabled);
        set_checked(c.queue_pcq, self.queue_tree.pcq_enabled);
        set_checked(c.ttl_normalize, self.ttl_normalize);
        set_checked(c.portal_monitor, self.portal_monitor_enabled);
        set_checked(c.portal_auto_login, self.portal_auto_login_enabled);
        // Login otomatis hanya bermakna selagi pantau nyala.
        set_enabled(c.portal_auto_login, self.portal_monitor_enabled);
        // Limit hanya ditegakkan NAT Mode Router; di Mode ICS
        // kontrolnya mati supaya tidak menjanjikan limit palsu.
        let bandwidth_enabled = self.mode == Mode::Router;
        set_enabled(c.bandwidth_per_client, bandwidth_enabled);
        set_enabled(c.bandwidth_total, bandwidth_enabled);
        set_enabled(c.auto_fair, bandwidth_enabled);
        set_enabled(c.queue_tree, bandwidth_enabled);
        set_enabled(c.queue_pcq, bandwidth_enabled);
        set_enabled(c.queue_total, bandwidth_enabled);
        for hwnd in [c.queue_share_call, c.queue_share_game,
            c.queue_share_browse, c.queue_share_yt, c.queue_share_dl] {
            set_enabled(hwnd, bandwidth_enabled);
        }
        set_enabled(c.ttl_normalize, bandwidth_enabled);
        // DNS forwarder hanya Mode Router; IP kustom hanya
        // mode Custom. Pilihan combobox mengikuti dns_mode
        // (selchange menyinkronkannya lebih dulu).
        set_enabled(c.dns_mode, bandwidth_enabled);
        set_enabled(
            c.dns,
            bandwidth_enabled && self.dns_mode == DnsMode::Custom,
        );
        let dns_desired_sel = DnsMode::ALL
            .iter()
            .position(|m| *m == self.dns_mode)
            .unwrap_or(0) as isize;
        let dns_current_sel =
            unsafe { SendMessageW(c.dns_mode, CB_GETCURSEL, None, None).0 };
        if dns_current_sel != dns_desired_sel {
            unsafe {
                SendMessageW(
                    c.dns_mode,
                    CB_SETCURSEL,
                    Some(WPARAM(dns_desired_sel as usize)),
                    None,
                );
            }
        }

        // Status berubah = semua kontrol di bawahnya bergeser:
        // gambar ulang penuh supaya tidak ada sisa render lama
        // bertumpuk (glitch sesudah Start) dan field password
        // tidak tampil kosong.
        if relayout {
            repaint_all(self.hwnd);
            repaint_all(self.settings_hwnd);
        }
        if self.traffic_open {
            self.fill_traffic();
        }
    }

    /// Tata letak dialog Riwayat: label + tabel per perangkat,
    /// label + tabel per hari, tombol Tutup kanan bawah. Tabel
    /// per hari menyerap sisa tinggi.
    fn layout_history(&mut self) {
        if !self.controls_created || self.history_hwnd.0.is_null() {
            return;
        }
        let mut rect = RECT::default();
        if unsafe { GetClientRect(self.history_hwnd, &mut rect) }.is_err() {
            return;
        }
        let dpi = self.dpi;
        let s = |v: i32| scale(v, dpi);
        let c = self.controls;
        let margin = s(12);
        let x = margin;
        let w = (rect.right - rect.left - margin * 2).max(s(200));
        let client_h = rect.bottom - rect.top;
        let mut y = s(12);
        // Baris rentang ala GlassWire: Hari/Minggu/Bulan/Custom
        // + tanggal Dari/Sampai untuk Custom.
        let range_w = s(70);
        let gap = s(6);
        move_window(c.history_range_day, x, y, range_w, s(28), true);
        move_window(c.history_range_week, x + (range_w + gap), y, range_w, s(28), true);
        move_window(c.history_range_month, x + (range_w + gap) * 2, y, range_w, s(28), true);
        move_window(c.history_range_custom, x + (range_w + gap) * 3, y, range_w, s(28), true);
        let custom = self.history_range == 3;
        let mut fx = x + (range_w + gap) * 4 + s(6);
        move_window(c.history_from_label, fx, y + s(5), s(44), s(18), custom);
        fx += s(46);
        move_window(c.history_from, fx, y, s(104), s(28), custom);
        fx += s(108);
        move_window(c.history_to_label, fx, y + s(5), s(52), s(18), custom);
        fx += s(54);
        move_window(c.history_to, fx, y, s(104), s(28), custom);
        fx += s(108);
        move_window(c.history_apply, fx, y, s(76), s(28), custom);
        y += s(28) + s(10);
        move_window(c.history_devices_label, x, y, w, s(18), true);
        y += s(18) + s(4);
        let devices_h = s(150);
        move_window(c.history_devices_list, x, y, w, devices_h, true);
        y += devices_h + s(10);
        move_window(c.history_daily_label, x, y, w, s(18), true);
        y += s(18) + s(4);
        let close_h = s(30);
        let daily_h = (client_h - y - close_h - s(20)).max(s(60));
        move_window(c.history_daily_list, x, y, w, daily_h, true);
        y += daily_h + s(8);
        move_window(
            c.history_close,
            x + w - s(110),
            y,
            s(110),
            close_h,
            true,
        );
        size_history_columns(c.history_devices_list, c.history_daily_list, w, dpi);
    }

    /// Pasang ulang semua label GUI sesudah bahasa berubah, tanpa
    /// restart. Daftar upstream/klien dikosongkan cache-nya supaya
    /// refresh membangun ulang labelnya dalam bahasa baru.
    fn apply_language(&mut self) {
        if !self.controls_created {
            return;
        }
        let t = self.t();
        let c = self.controls;
        let _guard = UpdateGuard::new();
        set_text(c.subtitle, if self.mode == Mode::Router { t.subtitle_router } else { t.subtitle_ics });
        set_text(c.banner, t.banner);
        set_text(c.restart, t.restart_admin);
        set_text(c.password_label, t.password);
        set_text(c.show_password, t.show);
        set_text(c.language_label, t.language);
        set_text(c.save, t.save);
        set_text(c.autostart, t.autostart);
        set_text(c.autostart_unknown, t.autostart_unknown);
        set_text(c.auto_start, t.auto_start);
        set_text(c.anti_sleep, t.anti_sleep);
        set_text(c.wlan_ps, t.wlan_power_saving_off);
        set_text(c.notify, t.notify_new_client);
        set_text(c.notify_upstream, t.notify_upstream);
        set_text(c.auto_reboot, t.auto_reboot);
        set_text(c.bandwidth_label, t.bandwidth_label);
        set_text(c.bandwidth_per_client_unit, t.bandwidth_per_client);
        set_text(c.bandwidth_total_unit, t.bandwidth_total);
        set_text(c.auto_fair, t.auto_fair);
        set_text(c.queue_tree, t.queue_tree);
        set_text(c.queue_total_unit, t.bandwidth_total);
        set_text(c.queue_shares_label, t.queue_shares);
        set_text(c.queue_pcq, t.queue_pcq);
        set_text(c.ttl_normalize, t.ttl_normalize);
        set_text(c.portal_code_label, t.portal_code);
        set_text(c.portal_monitor, t.portal_monitor);
        set_text(c.portal_auto_login, t.portal_auto_login);
        set_text(c.portal_status_label, t.portal_status_url);
        set_text(c.portal_login_label, t.portal_login_url);
        set_text(c.dns_label, t.dns_label);
        set_text(c.dns_note, t.dns_note);
        set_text(c.schedule_enabled, t.schedule_enabled);
        set_text(c.schedule_set, t.schedule_set);
        set_text(c.schedule_remove, t.schedule_remove);
        set_text(c.schedule_list_label, t.schedule_list_label);
        set_text(c.yt_enabled, t.schedule_enabled);
        set_text(c.yt_set, t.schedule_set);
        set_text(c.yt_remove, t.schedule_remove);
        self.yt_label_shown.clear();
        self.schedule_list_labels.clear();
        self.schedule_label_shown.clear();
        set_text(c.qr_btn, t.qr_button);
        set_text(c.history_btn, t.history_button);
        set_text(c.history_range_day, t.history_range_day);
        set_text(c.history_range_week, t.history_range_week);
        set_text(c.history_range_month, t.history_range_month);
        set_text(c.history_range_custom, t.history_range_custom);
        set_text(c.history_from_label, t.history_from);
        set_text(c.history_to_label, t.history_to);
        set_text(c.history_apply, t.schedule_set);
        set_text(c.history_devices_label, t.history_devices);
        set_text(c.history_daily_label, t.history_daily);
        set_text(c.history_close, t.close);
        set_text(c.traffic_btn, t.traffic_button);
        set_text(c.traffic_classes_label, t.traffic_classes);
        set_text(c.traffic_clients_label, t.traffic_clients);
        set_text(c.traffic_close, t.close);
        set_traffic_columns(c.traffic_classes_list, c.traffic_clients_list, &t, self.traffic_classes_sort, self.traffic_clients_sort);
        set_text(
            self.traffic_hwnd,
            &format!("{} \u{2014} {}", t.traffic_title, WINDOW_TITLE),
        );
        self.traffic_rows_shown.clear();
        set_history_columns(c.history_devices_list, c.history_daily_list, &t);
        set_text(
            self.history_hwnd,
            &format!("{} \u{2014} {}", t.history_title, WINDOW_TITLE),
        );
        set_text(c.footer, &self.footer_text());
        set_client_columns(c.clients, &t, self.clients_sort);
        self.upstream_labels.clear();
        self.clients_shown.clear();
        self.clients_label_shown.clear();
        self.status_shown.clear();
        set_text(c.settings_btn, t.settings);
        set_text(c.settings_close, t.close);
        set_text(
            self.settings_hwnd,
            &format!("{} \u{2014} {}", t.settings, WINDOW_TITLE),
        );
        drop(_guard);
        self.fill_dns_mode_combo();
        self.layout();
        self.layout_settings();
        self.layout_history();
        self.layout_traffic();
        self.refresh_ui();
        repaint_all(self.hwnd);
        repaint_all(self.settings_hwnd);
        repaint_all(self.history_hwnd);
        repaint_all(self.traffic_hwnd);
    }

    /// WM_COMMAND dari kontrol anak.
    fn on_command(&mut self, id: i32, code: u32) {
        match (id, code) {
            (IDC_SSID, EN_CHANGE) | (IDC_PASSWORD, EN_CHANGE) => {
                if is_updating() {
                    return;
                }
                self.sync_form_from_controls();
                self.refresh_ui();
            }
            (IDC_PORTAL_CODE, EN_SETFOCUS) => {
                // Mask bintang terpilih seluruhnya saat field
                // difokuskan: ketik = ganti kode, hapus =
                // kosongkan. Tanpa edit, mask utuh tetap
                // mempertahankan kode tersimpan.
                if !self.voucher_code_dirty
                    && !self.voucher_code_mask.is_empty()
                {
                    unsafe {
                        SendMessageW(
                            self.controls.portal_code,
                            EM_SETSEL,
                            Some(WPARAM(0)),
                            Some(LPARAM(-1)),
                        );
                    }
                }
            }
            (IDC_PORTAL_CODE, EN_CHANGE) => {
                if is_updating() {
                    return;
                }
                self.sync_form_from_controls();
            }
            (IDC_UPSTREAM, CBN_SELCHANGE) => {
                if is_updating() {
                    return;
                }
                self.sync_form_from_controls();
                self.refresh_ui();
            }
            (IDC_DNS_MODE, CBN_SELCHANGE) => {
                if is_updating() {
                    return;
                }
                // Belum disimpan/diterapkan: Simpan/Tutup yang
                // menyimpan + menerapkan live (pola field
                // jaringan lain), refresh hanya mengaktifkan/
                // mematikan edit IP kustom.
                self.sync_form_from_controls();
                self.refresh_ui();
            }
            (IDC_SHOW_PASSWORD, BN_CLICKED) => {
                self.show_password = is_checked(self.controls.show_password);
                unsafe {
                    SendMessageW(
                        self.controls.password,
                        EM_SETPASSWORDCHAR,
                        Some(WPARAM(if self.show_password {
                            0
                        } else {
                            '●' as usize
                        })),
                        None,
                    );
                    let _ = InvalidateRect(
                        Some(self.controls.password),
                        None,
                        true,
                    );
                }
            }
            (IDC_LANGUAGE, CBN_SELCHANGE) => {
                if is_updating() {
                    return;
                }
                let sel = unsafe {
                    SendMessageW(self.controls.language, CB_GETCURSEL, None, None).0
                };
                self.language = if sel == 1 { Language::En } else { Language::Id };
                self.sync_form_from_controls();
                self.save_config();
                if let Some(tray) = &self.tray {
                    tray.set_language(self.language);
                }
                self.apply_language();
            }
            (IDC_BLACKLIST, BN_CLICKED) => {
                let sel = clients_selected(self.controls.clients);
                if sel >= 0 {
                    if let Some(client) = self.visible_clients().get(sel as usize) {
                        let mac = format_mac(client.mac);
                        if client.blacklisted {
                            self.blacklist.retain(|m| m != &mac);
                        } else if !self.blacklist.contains(&mac) {
                            self.blacklist.push(mac);
                        }
                        self.sync_form_from_controls();
                        self.save_config();
                        let _ = self.cmd_tx.send(
                            Command::SetBlacklist(self.blacklist.clone()),
                        );
                    }
                }
                self.refresh_ui();
            }
            (IDC_PAUSE, BN_CLICKED) => {
                let sel = clients_selected(self.controls.clients);
                if sel >= 0 {
                    if let Some(client) = self.visible_clients().get(sel as usize) {
                        let mac = format_mac(client.mac);
                        if client.paused {
                            self.paused.retain(|m| m != &mac);
                        } else if !self.paused.contains(&mac) {
                            self.paused.push(mac);
                        }
                        self.sync_form_from_controls();
                        self.save_config();
                        let _ = self.cmd_tx.send(
                            Command::SetPaused(self.paused.clone()),
                        );
                    }
                }
                self.refresh_ui();
            }
            (IDC_SCHEDULE_LIST, CBN_SELCHANGE) => {
                if is_updating() {
                    return;
                }
                // Entri daftar dipilih: editor menargetkan
                // perangkat itu walau sedang offline.
                let sel = unsafe {
                    SendMessageW(self.controls.schedule_list, CB_GETCURSEL, None, None).0
                };
                if sel >= 0 {
                    if let Some(entry) =
                        self.night_schedules.get(sel as usize).cloned()
                    {
                        self.load_schedule_editor(&entry.mac);
                    }
                }
                self.refresh_ui();
            }
            (IDC_SCHEDULE_SET, BN_CLICKED) => {
                let Some(target) = self.schedule_target.clone() else {
                    self.local_error =
                        Some(self.t().schedule_pick_client.to_string());
                    self.refresh_ui();
                    return;
                };
                let start = parse_hhmm(&get_text(self.controls.schedule_start));
                let end = parse_hhmm(&get_text(self.controls.schedule_end));
                let (Some(start), Some(end)) = (start, end) else {
                    self.local_error =
                        Some(self.t().schedule_invalid.to_string());
                    self.refresh_ui();
                    return;
                };
                if start == end || parse_mac(&target).is_none() {
                    self.local_error =
                        Some(self.t().schedule_invalid.to_string());
                    self.refresh_ui();
                    return;
                }
                let backup = self.night_schedules.clone();
                self.night_schedules
                    .retain(|s| !same_schedule_mac(&s.mac, &target));
                self.night_schedules.push(NightSchedule {
                    mac: target,
                    enabled: is_checked(self.controls.schedule_enabled),
                    start: format_hhmm(start),
                    end: format_hhmm(end),
                });
                self.night_schedules.sort_by(|a, b| a.mac.cmp(&b.mac));
                self.persist_schedules(backup);
                self.refresh_ui();
            }
            (IDC_SCHEDULE_REMOVE, BN_CLICKED) => {
                if let Some(target) = self.schedule_target.clone() {
                    let backup = self.night_schedules.clone();
                    self.night_schedules
                        .retain(|s| !same_schedule_mac(&s.mac, &target));
                    if self.night_schedules.len() != backup.len() {
                        self.persist_schedules(backup);
                        // Editor kembali ke default belum aktif;
                        // target tetap supaya Terapkan bisa
                        // membuat jadwal baru untuk MAC yang sama.
                        set_checked(self.controls.schedule_enabled, false);
                    }
                }
                self.refresh_ui();
            }
            (IDC_YT_SET, BN_CLICKED) => {
                let Some(target) = self.schedule_target.clone() else {
                    self.local_error =
                        Some(self.t().schedule_pick_client.to_string());
                    self.refresh_ui();
                    return;
                };
                let parse = |hwnd: HWND| {
                    get_text(hwnd).trim().parse::<u32>().ok()
                };
                let limit = YoutubeLimit {
                    mac: target.clone(),
                    enabled: is_checked(self.controls.yt_enabled),
                    session_minutes: parse(self.controls.yt_session).unwrap_or(0),
                    break_minutes: parse(self.controls.yt_break).unwrap_or(0),
                    daily_minutes: parse(self.controls.yt_daily).unwrap_or(0),
                };
                if limit.validate().is_err() {
                    self.local_error = Some(self.t().yt_invalid.to_string());
                    self.refresh_ui();
                    return;
                }
                let backup = self.youtube_limits.clone();
                self.youtube_limits
                    .retain(|l| !same_schedule_mac(&l.mac, &target));
                self.youtube_limits.push(limit);
                self.youtube_limits.sort_by(|a, b| a.mac.cmp(&b.mac));
                self.persist_yt_limits(backup);
                self.refresh_ui();
            }
            (IDC_YT_REMOVE, BN_CLICKED) => {
                if let Some(target) = self.schedule_target.clone() {
                    let backup = self.youtube_limits.clone();
                    self.youtube_limits
                        .retain(|l| !same_schedule_mac(&l.mac, &target));
                    if self.youtube_limits.len() != backup.len() {
                        self.persist_yt_limits(backup);
                        set_checked(self.controls.yt_enabled, false);
                    }
                }
                self.refresh_ui();
            }
            (IDC_SETTINGS, BN_CLICKED) => {
                self.layout_settings();
                unsafe {
                    let _ = ShowWindow(self.settings_hwnd, SW_SHOW);
                    let _ = SetForegroundWindow(self.settings_hwnd);
                }
                repaint_all(self.settings_hwnd);
            }
            (IDC_SETTINGS_CLOSE, BN_CLICKED) => {
                self.sync_form_from_controls();
                self.local_error = None;
                self.save_config();
                if self.local_error.is_some() {
                    // Setting tidak valid: dialog tetap terbuka
                    // supaya field yang salah bisa diperbaiki,
                    // error tampil di jendela utama.
                    self.refresh_ui();
                    return;
                }
                self.apply_bandwidth_runtime();
                self.apply_dns_runtime();
                unsafe {
                    let _ = ShowWindow(self.settings_hwnd, SW_HIDE);
                }
                self.refresh_ui();
            }
            (IDC_QR, BN_CLICKED) => {
                self.sync_form_from_controls();
                show_qr_window(self.hwnd, &self.ssid, &self.passphrase, self.t().qr_title, self.dpi);
            }
            (IDC_HISTORY, BN_CLICKED) => self.show_usage_history(),
            (IDC_TRAFFIC, BN_CLICKED) => self.show_traffic(),
            (IDC_TRAFFIC_CLOSE, BN_CLICKED) => self.hide_traffic(),
            (IDC_HISTORY_RANGE_DAY, BN_CLICKED) => {
                self.history_range = 0;
                self.fill_usage_history();
            }
            (IDC_HISTORY_RANGE_WEEK, BN_CLICKED) => {
                self.history_range = 1;
                self.fill_usage_history();
            }
            (IDC_HISTORY_RANGE_MONTH, BN_CLICKED) => {
                self.history_range = 2;
                self.fill_usage_history();
            }
            (IDC_HISTORY_RANGE_CUSTOM, BN_CLICKED) => {
                self.history_range = 3;
                self.layout_history();
                self.fill_usage_history();
            }
            (IDC_HISTORY_APPLY, BN_CLICKED) => self.fill_usage_history(),
            (IDC_HISTORY_CLOSE, BN_CLICKED) => unsafe {
                let _ = ShowWindow(self.history_hwnd, SW_HIDE);
            },
            (IDC_ANTI_SLEEP, BN_CLICKED) => {
                self.anti_sleep = is_checked(self.controls.anti_sleep);
                self.sync_form_from_controls();
                self.save_config();
                self.refresh_ui();
            }
            (IDC_WLAN_PS, BN_CLICKED) => {
                self.wlan_power_saving_off = is_checked(self.controls.wlan_ps);
                self.sync_form_from_controls();
                self.save_config();
                self.refresh_ui();
            }
            (IDC_NOTIFY, BN_CLICKED) => {
                self.notify_new_client = is_checked(self.controls.notify);
                self.sync_form_from_controls();
                self.save_config();
                self.refresh_ui();
            }
            (IDC_NOTIFY_UPSTREAM, BN_CLICKED) => {
                self.notify_upstream = is_checked(self.controls.notify_upstream);
                self.sync_form_from_controls();
                self.save_config();
                // Berlaku ke episode berjalan juga, bukan
                // menunggu Start berikutnya (pola auto_reboot).
                let _ = self
                    .cmd_tx
                    .send(Command::SetNotifyUpstream(self.notify_upstream));
                self.refresh_ui();
            }
            (IDC_AUTO_REBOOT, BN_CLICKED) => {
                self.auto_reboot = is_checked(self.controls.auto_reboot);
                self.sync_form_from_controls();
                self.save_config();
                let _ = self.cmd_tx.send(Command::SetAutoReboot(self.auto_reboot));
                self.refresh_ui();
            }
            (IDC_AUTO_FAIR, BN_CLICKED) => {
                self.bandwidth_auto_fair = is_checked(self.controls.auto_fair);
                self.sync_form_from_controls();
                self.local_error = None;
                self.save_config();
                if self.local_error.is_none() {
                    self.apply_bandwidth_runtime();
                }
                self.refresh_ui();
            }
            (IDC_QUEUE_TREE, BN_CLICKED) => {
                self.queue_tree.enabled = is_checked(self.controls.queue_tree);
                self.sync_form_from_controls();
                self.local_error = None;
                // ApplyConfig menerapkan queue tree ke NAT hidup.
                self.save_config();
                self.refresh_ui();
            }
            (IDC_QUEUE_PCQ, BN_CLICKED) => {
                self.queue_tree.pcq_enabled = is_checked(self.controls.queue_pcq);
                self.sync_form_from_controls();
                self.local_error = None;
                self.save_config();
                self.refresh_ui();
            }
            (IDC_TTL_NORMALIZE, BN_CLICKED) => {
                self.ttl_normalize = is_checked(self.controls.ttl_normalize);
                self.sync_form_from_controls();
                self.local_error = None;
                // save_config mengirim ApplyConfig: service/
                // legacy menerapkan TTL ke NAT hidup seketika.
                self.save_config();
                self.refresh_ui();
            }
            (IDC_PORTAL_MONITOR, BN_CLICKED)
            | (IDC_PORTAL_AUTO_LOGIN, BN_CLICKED) => {
                self.portal_monitor_enabled =
                    is_checked(self.controls.portal_monitor);
                self.portal_auto_login_enabled =
                    is_checked(self.controls.portal_auto_login);
                self.sync_form_from_controls();
                self.local_error = None;
                // ApplyConfig dari save_config menerapkan portal
                // ke service hidup + cek pertama tick berikutnya.
                self.save_config();
                self.refresh_ui();
            }
            (IDC_SAVE, BN_CLICKED) => {
                self.sync_form_from_controls();
                self.local_error = None;
                self.save_config();
                if self.local_error.is_none() {
                    self.local_info = Some(self.t().saved.to_string());
                    // Edit kbps + mode DNS berlaku ke runtime
                    // hidup juga, bukan menunggu Start berikutnya.
                    self.apply_bandwidth_runtime();
                    self.apply_dns_runtime();
                }
                self.refresh_ui();
            }
            (IDC_START, BN_CLICKED) => self.request_start(),
            (IDC_STOP, BN_CLICKED) => self.request_stop(),
            (IDC_RESTART, BN_CLICKED) => {
                match restart_as_admin_with_extra_arg(Some("--handoff")) {
                    Ok(()) => self.close_now(),
                    Err(e) => {
                        self.local_error = Some(e.to_string());
                        self.refresh_ui();
                    }
                }
            }
            (IDC_AUTOSTART, BN_CLICKED) => {
                // BS_AUTOCHECKBOX sudah membalik centangnya; baca
                // nilai baru. Kontrol nonaktif saat busy/non-admin/
                // belum terbaca, jadi klik hanya sampai sini bila
                // memang boleh diubah.
                let enabled = is_checked(self.controls.autostart);
                if self.busy.is_some()
                    || self.worker_failed
                    || !self.snapshot.is_admin
                    || self.snapshot.autostart_installed.is_none()
                {
                    self.refresh_ui();
                    return;
                }
                self.sync_form_from_controls();
                if self.send_command(
                    Command::SetAutostart(enabled),
                    CommandKind::SetAutostart,
                    match self.language { Language::Id => "Mengubah autostart...", Language::En => "Changing autostart..." },
                ) {
                    self.save_config_with_autostart(enabled);
                }
                self.refresh_ui();
            }
            (IDC_AUTO_START, BN_CLICKED) => {
                self.auto_start_hotspot = is_checked(self.controls.auto_start);
                self.sync_form_from_controls();
                self.save_config();
                self.refresh_ui();
            }
            _ => {}
        }
    }
}

/// Warna teks kontrol static/edit read-only. Banner dan validasi
/// merah, footer/subtitle abu-abu, kotak pesan mengikuti keadaan
/// (merah bila ada error, hijau bila info), sisanya warna sistem.
fn control_text_color(app: &App, id: i32) -> COLORREF {
    match id {
        IDC_BANNER | IDC_VALIDATION => COLORREF(0x0000_00C0),
        IDC_SUBTITLE | IDC_FOOTER => COLORREF(unsafe { GetSysColor(COLOR_GRAYTEXT) }),
        IDC_MESSAGE => app.message_color,
        _ => COLORREF(unsafe { GetSysColor(COLOR_WINDOWTEXT) }),
    }
}

/// Wndproc dialog Pengaturan. App yang sama (userdata), tapi
/// tutup hanya menyembunyikan dialog, tidak pernah keluar app.
unsafe extern "system" fn history_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = lparam.0 as *const CREATESTRUCTW;
        if !create.is_null() {
            let app_ptr = unsafe { (*create).lpCreateParams };
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
            }
        }
        return LRESULT(1);
    }
    let app_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if app_ptr == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let app = unsafe { &mut *(app_ptr as *mut App) };
    match msg {
        WM_CLOSE => {
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            LRESULT(0)
        }
        WM_SIZE => {
            app.layout_history();
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xffff) as i32;
            let code = ((wparam.0 >> 16) & 0xffff) as u32;
            if id != 1 && id != 2 {
                app.on_command(id, code);
            }
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => {
            let hdc = windows::Win32::Graphics::Gdi::HDC(wparam.0 as *mut core::ffi::c_void);
            unsafe {
                SetBkMode(hdc, TRANSPARENT);
                LRESULT(GetSysColorBrush(COLOR_BTNFACE).0 as isize)
            }
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Wndproc dialog Traffic: tutup hanya menyembunyikan dan
/// menghentikan refresh 1 detik.
unsafe extern "system" fn traffic_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = lparam.0 as *const CREATESTRUCTW;
        if !create.is_null() {
            let app_ptr = unsafe { (*create).lpCreateParams };
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
            }
        }
        return LRESULT(1);
    }
    let app_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if app_ptr == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let app = unsafe { &mut *(app_ptr as *mut App) };
    match msg {
        WM_CLOSE => {
            app.hide_traffic();
            LRESULT(0)
        }
        WM_SIZE => {
            app.layout_traffic();
            LRESULT(0)
        }
        WM_NOTIFY => {
            let hdr = lparam.0 as *const NMHDR;
            if !hdr.is_null() {
                let hdr = unsafe { &*hdr };
                if hdr.code == LVN_COLUMNCLICK {
                    let list = unsafe { &*(lparam.0 as *const NMLISTVIEW) };
                    app.on_column_click(hdr.idFrom as i32, list.iSubItem);
                }
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xffff) as i32;
            let code = ((wparam.0 >> 16) & 0xffff) as u32;
            if id != 1 && id != 2 {
                app.on_command(id, code);
            }
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => {
            let hdc = windows::Win32::Graphics::Gdi::HDC(wparam.0 as *mut core::ffi::c_void);
            unsafe {
                SetBkMode(hdc, TRANSPARENT);
                LRESULT(GetSysColorBrush(COLOR_BTNFACE).0 as isize)
            }
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Grafik traffic 60 detik: garis download (biru) dan upload
/// (hijau) dari riwayat sampler, skala otomatis ke puncak
/// jendela. Digambar GDI, tanpa OpenGL (driver tua target).
unsafe extern "system" fn traffic_graph_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    const WM_PAINT: u32 = 0x000F;
    if msg != WM_PAINT {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    // App diambil dari userdata dialog induknya.
    let parent = unsafe {
        windows::Win32::UI::WindowsAndMessaging::GetParent(hwnd)
    };
    let app_ptr = parent
        .map(|p| unsafe { GetWindowLongPtrW(p, GWLP_USERDATA) })
        .unwrap_or(0);
    let mut ps = PAINTSTRUCT::default();
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    let mut rect = RECT::default();
    let _ = unsafe { GetClientRect(hwnd, &mut rect) };
    unsafe {
        let _ = FillRect(hdc, &rect, GetSysColorBrush(COLOR_WINDOW));
    }
    if app_ptr != 0 && rect.right > rect.left + 4 && rect.bottom > rect.top + 4 {
        let app = unsafe { &*(app_ptr as *const App) };
        let history = app.traffic_sampler.history();
        let peak = history
            .iter()
            .map(|r| r.down_bps.max(r.up_bps))
            .fold(0.0_f64, f64::max)
            .max(1_000.0);
        let w = (rect.right - rect.left) as f64;
        let h = (rect.bottom - rect.top) as f64;
        for (down, color) in [(true, COLORREF(0x00C0_6000)), (false, COLORREF(0x0000_8000))] {
            let pen = unsafe { CreatePen(PS_SOLID, 2, color) };
            let old = unsafe { SelectObject(hdc, pen.into()) };
            let n = history.len().max(1);
            for (i, rate) in history.iter().enumerate() {
                let bps = if down { rate.down_bps } else { rate.up_bps };
                let x = rect.left + ((i as f64 + 1.0) / 60.0 * w) as i32;
                let y = rect.bottom - 2 - ((bps / peak) * (h - 6.0)) as i32;
                unsafe {
                    if i == 0 {
                        let _ = MoveToEx(hdc, x, y, None);
                    } else {
                        let _ = LineTo(hdc, x, y);
                    }
                }
            }
            let _ = n;
            unsafe {
                SelectObject(hdc, old);
                let _ = DeleteObject(pen.into());
            }
        }
    }
    unsafe {
        let _ = EndPaint(hwnd, &ps);
    }
    LRESULT(0)
}

unsafe extern "system" fn settings_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = lparam.0 as *const CREATESTRUCTW;
        if !create.is_null() {
            let app_ptr = unsafe { (*create).lpCreateParams };
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
            }
        }
        return LRESULT(1);
    }
    let app_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if app_ptr == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let app = unsafe { &mut *(app_ptr as *mut App) };
    match msg {
        WM_CLOSE => {
            app.sync_form_from_controls();
            app.save_config();
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            app.refresh_ui();
            LRESULT(0)
        }
        WM_SIZE => {
            app.layout_settings();
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xffff) as i32;
            let code = ((wparam.0 >> 16) & 0xffff) as u32;
            if id != 1 && id != 2 {
                app.on_command(id, code);
            }
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
            let control = HWND(lparam.0 as *mut core::ffi::c_void);
            let id = unsafe { GetDlgCtrlID(control) };
            let hdc = windows::Win32::Graphics::Gdi::HDC(wparam.0 as *mut core::ffi::c_void);
            unsafe {
                SetTextColor(hdc, control_text_color(app, id));
                SetBkMode(hdc, TRANSPARENT);
                let brush = if msg == WM_CTLCOLOREDIT {
                    GetSysColorBrush(COLOR_WINDOW)
                } else {
                    GetSysColorBrush(COLOR_BTNFACE)
                };
                LRESULT(brush.0 as isize)
            }
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_NCCREATE => {
            let create = lparam.0 as *const CREATESTRUCTW;
            if !create.is_null() {
                let app_ptr = unsafe { (*create).lpCreateParams };
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
                }
            }
            return LRESULT(1);
        }
        WM_APP_DESTROY => {
            // Satu-satunya jalur melepas Box<App>: ambil kepemilikan
            // dari userdata, hancurkan jendela (WM_DESTROY hanya
            // PostQuitMessage), baru drop (tray berhenti, font
            // dilepas, channel worker tertutup).
            let app_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            if app_ptr != 0 {
                let app = unsafe { Box::from_raw(app_ptr as *mut App) };
                // Kosongkan slot wake sebelum jendela hilang: worker/
                // tray tidak boleh mem-post ke HWND basi yang bisa
                // dipakai ulang jendela lain.
                app.hwnd_slot.store(0, Ordering::Relaxed);
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                drop(app);
            } else {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            return LRESULT(0);
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            return LRESULT(0);
        }
        _ => {}
    }

    let app_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if app_ptr == 0 {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let app = unsafe { &mut *(app_ptr as *mut App) };

    match msg {
        WM_CREATE => match app.on_create(hwnd) {
            Ok(()) => LRESULT(0),
            Err(e) => {
                let logger = Logger::new(app.paths.log.clone());
                let _ = logger.log_at(
                    &local_timestamp(),
                    &format!("GUI gagal membuat kontrol: {e}"),
                );
                LRESULT(-1)
            }
        },
        WM_COMMAND => {
            let id = (wparam.0 & 0xffff) as i32;
            let code = ((wparam.0 >> 16) & 0xffff) as u32;
            // IDOK/IDCANCEL dari IsDialogMessage (Enter/Esc) sengaja
            // diabaikan: tidak ada tombol default, Esc tidak menutup.
            if id != 1 && id != 2 {
                app.on_command(id, code);
            }
            LRESULT(0)
        }
        WM_NOTIFY => {
            // Pilihan baris tabel klien berubah: label/enable
            // tombol blacklist/pause mengikuti tanpa menunggu
            // refresh berkala.
            let hdr = lparam.0 as *const NMHDR;
            if !hdr.is_null() {
                let hdr = unsafe { &*hdr };
                if hdr.idFrom == IDC_CLIENTS as usize && hdr.code == LVN_ITEMCHANGED
                    && !is_updating()
                {
                    app.refresh_ui();
                }
                if hdr.idFrom == IDC_CLIENTS as usize
                    && hdr.code == LVN_COLUMNCLICK
                {
                    let list = unsafe { &*(lparam.0 as *const NMLISTVIEW) };
                    app.on_column_click(IDC_CLIENTS, list.iSubItem);
                }
            }
            LRESULT(0)
        }
        WM_TIMER => {
            app.poll_channels();
            if app.traffic_open {
                let _ = app.cmd_tx.send(Command::RefreshSnapshot);
            }
            LRESULT(0)
        }
        WM_APP_WAKE => {
            app.poll_channels();
            LRESULT(0)
        }
        WM_CLOSE => {
            app.on_close();
            LRESULT(0)
        }
        WM_SIZE => {
            app.layout();
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            let info = lparam.0 as *mut MINMAXINFO;
            if !info.is_null() {
                let dpi = unsafe { GetDpiForWindow(hwnd) };
                let dpi = if dpi == 0 { 96 } else { dpi };
                unsafe {
                    (*info).ptMinTrackSize.x = scale(520, dpi);
                    (*info).ptMinTrackSize.y = scale(480, dpi);
                }
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam.0 & 0xffff) as u32;
            if new_dpi != 0 && new_dpi != app.dpi {
                app.dpi = new_dpi;
                app.recreate_fonts();
            }
            // Rect saran dari Windows untuk DPI baru.
            let suggested = lparam.0 as *const RECT;
            if !suggested.is_null() {
                let rect = unsafe { *suggested };
                unsafe {
                    let _ = SetWindowPos(
                        hwnd,
                        None,
                        rect.left,
                        rect.top,
                        rect.right - rect.left,
                        rect.bottom - rect.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            app.layout();
            app.layout_settings();
            repaint_all(app.hwnd);
            repaint_all(app.settings_hwnd);
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
            let control = HWND(lparam.0 as *mut core::ffi::c_void);
            let id = unsafe { GetDlgCtrlID(control) };
            let hdc = windows::Win32::Graphics::Gdi::HDC(wparam.0 as *mut core::ffi::c_void);
            unsafe {
                SetTextColor(hdc, control_text_color(app, id));
                SetBkMode(hdc, TRANSPARENT);
                let brush = if msg == WM_CTLCOLOREDIT || id == IDC_MESSAGE {
                    GetSysColorBrush(COLOR_WINDOW)
                } else {
                    GetSysColorBrush(COLOR_BTNFACE)
                };
                LRESULT(brush.0 as isize)
            }
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Jalankan GUI. `autostart_flag` = argumen `--autostart` dari Task
/// Scheduler: mulai tersembunyi ke tray, nyalakan hotspot bila
/// konfigurasi `auto_start_hotspot` meminta.
pub fn run_gui(autostart_flag: bool, handoff: bool) -> Result<(), String> {
    let paths = AppPaths::from_env();
    let logger = Logger::new(paths.log.clone());
    let _ = logger.log_at(
        &local_timestamp(),
        &format!(
            "GUI mulai versi {} (autostart={autostart_flag}, handoff={handoff}, admin={})",
            env!("CARGO_PKG_VERSION"),
            is_admin()
        ),
    );
    match acquire_single_instance_retry(handoff) {
        Ok(true) => {}
        Ok(false) => {
            let _ = logger.log_at(
                &local_timestamp(),
                "instance lain sudah jalan; instance ini keluar (jendela instance lama ditampilkan)",
            );
            focus_existing_window(WINDOW_TITLE);
            return Ok(());
        }
        Err(e) => {
            // Fail-closed: tanpa penanda mutex sama sekali,
            // lanjut berarti risiko dua GUI/worker berebut
            // hotspot, DHCP, dan NAT (terbukti dua proses jalan
            // bersamaan 31 Des). Keluar terlihat, bukan diam.
            let _ = logger.log_at(
                &local_timestamp(),
                &format!("cek instance tunggal gagal total, keluar: {e}"),
            );
            return Err(format!(
                "cek instance tunggal gagal, aplikasi tidak dijalankan \
                 supaya tidak dobel: {e}"
            ));
        }
    }
    // Mode GUI (fitur 6): klien service bila service terpasang
    // (apa pun kata probe pipe) atau pipe dijawab service;
    // pemilik runtime legacy hanya bila service benar-benar
    // tidak ada. Probe memakai status (tidak menguras
    // notifikasi), bukan snapshot. Token owner= ada di tengah
    // baris pid/versi, parsingnya terpusat di
    // `pipe_owner_from_status` (probe per-baris lama membaca
    // service sehat sebagai GUI, 31 Des).
    let pipe_owner = match crate::win::control::send_control(
        ControlRequest::Status,
        Duration::from_secs(5),
    ) {
        Ok(Some(response)) => Some(
            crate::core::service_mode::pipe_owner_from_status(
                response.ok,
                &response.body,
            ),
        ),
        _ => None,
    };
    let service_installed = crate::win::scm::service_installed();
    let remote = crate::core::service_mode::gui_is_remote_client(
        pipe_owner,
        service_installed,
    );
    let _ = logger.log_at(
        &local_timestamp(),
        &format!(
            "GUI mode {} (pipe_owner={pipe_owner:?}, \
             service_installed={service_installed})",
            if remote { "klien service" } else { "legacy pemilik runtime" }
        ),
    );
    // Lepas konsol: binary ini subsystem console supaya CLI tetap
    // punya stdout; mode GUI tidak boleh meninggalkan jendela
    // konsol, terutama dari autostart logon.
    unsafe {
        let _ = windows::Win32::System::Console::FreeConsole();
    }
    // DPI-aware per-monitor: di scaling 125% teks dirender GDI pada
    // resolusi asli, bukan di-bitmap-scale Windows. Gagal (sudah
    // diset / OS lama) bukan fatal, fallback ke DPI-aware sistem.
    unsafe {
        if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2).is_err() {
            let _ = SetProcessDPIAware();
        }
    }

    let hwnd_slot = Arc::new(AtomicIsize::new(0));
    let (tray_tx, tray_rx) = channel::<TrayEvent>();
    let tray_language = Config::load(&paths.config)
        .map(|c| c.language)
        .unwrap_or_default();
    let tray = match spawn_tray(tray_tx, make_wake(hwnd_slot.clone()), tray_language) {
        Ok(handle) => Some(handle),
        Err(e) => {
            // Tanpa tray tidak ada minimize-to-tray; jendela wajib
            // terlihat supaya aplikasi tidak hilang tak terlihat.
            let _ = logger.log_at(
                &local_timestamp(),
                &format!("tray gagal, jalan tanpa tray: {e}"),
            );
            None
        }
    };
    let start_visible = !autostart_flag || tray.is_none();
    let mut app = Box::new(App::new(
        paths,
        autostart_flag,
        remote,
        make_wake(hwnd_slot.clone()),
        tray_rx,
        hwnd_slot.clone(),
    ));
    app.tray = tray;

    // Server pipe kontrol CLI: hanya GUI legacy pemilik
    // runtime. GUI klien tidak membuat pipe; pipe milik
    // service. Gagal membuat pipe = pemilik runtime lain
    // sudah ada (service/GUI lain, mis. kode 231 di lapangan
    // 31 Des): GUI legacy keluar fail-closed seperti host
    // service, bukan lanjut dan membuat runtime kedua
    // (DHCP/NAT dobel lewat Start/pemulihan orphan).
    if !remote {
        let cmd_tx = app.cmd_tx.clone();
        let handler: Arc<dyn Fn(ControlRequest) -> ControlResponse + Send + Sync> =
            Arc::new(move |request| {
                let (reply_tx, reply_rx) = channel::<ControlResponse>();
                if cmd_tx.send(Command::Control(request, reply_tx)).is_err() {
                    return ControlResponse::err(
                        "worker GUI tidak jalan; perintah kontrol tidak terkirim",
                    );
                }
                reply_rx
                    .recv_timeout(Duration::from_secs(120))
                    .unwrap_or_else(|_| {
                        ControlResponse::err(
                            "worker GUI tidak menjawab perintah kontrol dalam 120 detik",
                        )
                    })
            });
        match crate::win::control::spawn_control_server(handler) {
            Ok(()) => {
                let _ = logger.log_at(
                    &local_timestamp(),
                    "pipe kontrol CLI hidup (start/stop/restart/status/quit)",
                );
            }
            Err(e) => {
                let message = format!(
                    "pipe kontrol sudah dimiliki pemilik runtime \
                     lain, GUI legacy tidak dijalankan supaya \
                     tidak ada runtime kedua: {e}"
                );
                let _ = logger.log_at(&local_timestamp(), &message);
                show_error_message_box(
                    WINDOW_TITLE,
                    &format!(
                        "{message}\n\nDetail di log: {}",
                        logger.path().display()
                    ),
                );
                // app (worker + tray) dilepas di sini; proses
                // keluar, worker legacy ikut mati.
                return Err(message);
            }
        }
    }

    let result = create_main_window(&mut app);
    let hwnd = match result {
        Ok(hwnd) => hwnd,
        Err(message) => {
            // Konsol sudah dilepas (FreeConsole): kegagalan GUI wajib
            // masuk log DAN terlihat user, tidak hilang senyap.
            let message = format!("GUI gagal jalan: {message}");
            let _ = logger.log_at(&local_timestamp(), &message);
            show_error_message_box(
                WINDOW_TITLE,
                &format!("{message}\n\nDetail di log: {}", logger.path().display()),
            );
            // app (worker + tray) dilepas di sini.
            return Err(message);
        }
    };
    // Kepemilikan App pindah ke jendela (userdata); dilepas di
    // WM_APP_DESTROY.
    std::mem::forget(app);
    hwnd_slot.store(hwnd.0 as isize, Ordering::Relaxed);
    // Kejadian yang masuk sebelum hwnd_slot terisi tidak membangunkan
    // UI; paksa satu putaran polling sekarang.
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_APP_WAKE, WPARAM(0), LPARAM(0));
        if start_visible {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
        }
    }

    // Message loop. IsDialogMessage memberi navigasi Tab/mnemonic
    // antar kontrol seperti dialog Windows biasa.
    let mut loop_error: Option<u32> = None;
    unsafe {
        let mut msg = MSG::default();
        loop {
            let ret = GetMessageW(&mut msg, None, 0, 0);
            if ret.0 == 0 {
                break; // WM_QUIT
            }
            if ret.0 == -1 {
                loop_error = Some(GetLastError().0);
                break;
            }
            // Navigasi Tab/mnemonic untuk jendela yang sedang
            // aktif: dialog Pengaturan bila terlihat, selain itu
            // jendela utama.
            let settings_hwnd = {
                let app_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
                if app_ptr != 0 {
                    (*(app_ptr as *const App)).settings_hwnd
                } else {
                    null_hwnd()
                }
            };
            let dialog_hwnd = if !settings_hwnd.0.is_null()
                && windows::Win32::UI::WindowsAndMessaging::IsWindowVisible(settings_hwnd)
                    .as_bool()
            {
                settings_hwnd
            } else {
                hwnd
            };
            if !IsDialogMessageW(dialog_hwnd, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    if let Some(code) = loop_error {
        let message = format!(
            "GUI berhenti karena error message loop, kode Windows {code} (0x{code:08X})"
        );
        let _ = logger.log_at(&local_timestamp(), &message);
        show_error_message_box(
            WINDOW_TITLE,
            &format!("{message}\n\nDetail di log: {}", logger.path().display()),
        );
        return Err(message);
    }
    let _ = logger.log_at(&local_timestamp(), "GUI keluar normal");
    Ok(())
}

/// Daftarkan class + buat jendela utama. Ukuran awal client
/// 520x640 logis, dijepit ke area kerja layar (1280x800 scaling
/// 125% di T410i: tinggi client yang muat lebih kecil, daftar
/// klien menyusut lewat layout).
fn create_main_window(app: &mut App) -> Result<HWND, String> {
    let hmodule = unsafe { GetModuleHandleW(None) }
        .map_err(|e| format!("GetModuleHandleW (kode {}): {e}", e.code().0 as u32))?;
    let hinstance = windows::Win32::Foundation::HINSTANCE(hmodule.0);
    let class_name = wide(CLASS_NAME);
    // Ikon app dari resource exe (id 1, assets/icon.ico via
    // build.rs); fallback ikon generik bila resource absen.
    let icon = unsafe {
        LoadIconW(
            Some(hinstance),
            PCWSTR(1usize as *const u16),
        )
        .or_else(|_| LoadIconW(None, IDI_APPLICATION))
    }
    .unwrap_or(HICON(std::ptr::null_mut()));
    let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }
        .unwrap_or(HCURSOR(std::ptr::null_mut()));
    let class = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinstance,
        hIcon: icon,
        hCursor: cursor,
        hbrBackground: unsafe { GetSysColorBrush(COLOR_BTNFACE) },
        lpszClassName: PCWSTR(class_name.as_ptr()),
        hIconSm: icon,
        ..Default::default()
    };
    if unsafe { RegisterClassExW(&class) } == 0 {
        let code = unsafe { GetLastError() }.0;
        // Class sudah terdaftar bukan fatal; CreateWindowExW di
        // bawah yang menentukan.
        if code != 1410 {
            // ERROR_CLASS_ALREADY_EXISTS
            return Err(format!(
                "RegisterClassExW jendela utama gagal, kode Windows {code} (0x{code:08X})"
            ));
        }
    }

    let dpi = unsafe { GetDpiForSystem() };
    let dpi = if dpi == 0 { 96 } else { dpi };
    let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: scale(560, dpi),
        bottom: scale(600, dpi),
    };
    unsafe {
        let _ = AdjustWindowRectExForDpi(&mut rect, style, false, WINDOW_EX_STYLE(0), dpi);
    }
    let mut width = rect.right - rect.left;
    let mut height = rect.bottom - rect.top;

    // Area kerja (layar minus taskbar) untuk menjepit + menengahkan.
    let mut work = RECT::default();
    let have_work = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut work as *mut RECT as *mut core::ffi::c_void),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .is_ok()
    };
    let (mut x, mut y) = (100, 60);
    if have_work {
        width = width.min(work.right - work.left);
        height = height.min(work.bottom - work.top);
        x = work.left + ((work.right - work.left) - width) / 2;
        y = work.top + ((work.bottom - work.top) - height) / 2;
    }

    let title = wide(WINDOW_TITLE);
    let app_ptr = app as *mut App as *const core::ffi::c_void;
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title.as_ptr()),
            style,
            x,
            y,
            width,
            height,
            None,
            None,
            Some(hinstance),
            Some(app_ptr),
        )
    }
    .map_err(|e| {
        format!(
            "CreateWindowExW jendela utama gagal (kode {}): {e}",
            e.code().0 as u32
        )
    })?;
    Ok(hwnd)
}

// ---- Jendela QR WiFi (GDI, tanpa OpenGL) ----
const QR_CLASS_NAME: &str = "HotspotRepeaterQrWindow";
static QR_STATE: std::sync::Mutex<Option<(String, String, u32)>> =
    std::sync::Mutex::new(None);

fn show_qr_window(parent: HWND, ssid: &str, passphrase: &str, title: &str, dpi: u32) {
    use windows::Win32::UI::WindowsAndMessaging::{
        CS_HREDRAW as QR_CS_H, CS_VREDRAW as QR_CS_V, WNDCLASSW, WS_OVERLAPPED,
        WS_SYSMENU, WS_CAPTION,
    };
    if let Ok(mut state) = QR_STATE.lock() {
        *state = Some((ssid.to_string(), passphrase.to_string(), dpi));
    }
    unsafe {
        let hmodule = match GetModuleHandleW(None) {
            Ok(m) => m,
            Err(_) => return,
        };
        let hinstance = windows::Win32::Foundation::HINSTANCE(hmodule.0);
        let class_name = wide(QR_CLASS_NAME);
        let class = WNDCLASSW {
            style: QR_CS_H | QR_CS_V,
            lpfnWndProc: Some(qr_wnd_proc),
            hInstance: hinstance,
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        // Sudah terdaftar (klik kedua) bukan fatal.
        let _ = windows::Win32::UI::WindowsAndMessaging::RegisterClassW(&class);
        let size = scale(380, dpi);
        let title_w = wide(title);
        if let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            120,
            80,
            size,
            size + scale(56, dpi),
            Some(parent),
            None,
            Some(hinstance),
            None,
        ) {
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

unsafe extern "system" fn qr_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    use windows::Win32::Graphics::Gdi::{
        BeginPaint, CreateSolidBrush, EndPaint, FillRect, SetBkColor, TextOutW,
        PAINTSTRUCT,
    };
    const WM_PAINT: u32 = 0x000F;
    match msg {
        WM_PAINT => {
            let state = QR_STATE.lock().ok().and_then(|s| s.clone());
            let mut ps = PAINTSTRUCT::default();
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            if let Some((ssid, passphrase, dpi)) = state {
                let payload = crate::core::qr::wifi_payload(&ssid, &passphrase);
                if let Some((width, cells)) = crate::core::qr::qr_matrix(&payload) {
                    let mut rect = RECT::default();
                    let _ = unsafe { GetClientRect(hwnd, &mut rect) };
                    let quiet = 4i32;
                    let total = width as i32 + quiet * 2;
                    let avail = (rect.right - rect.left).min(rect.bottom - rect.top - scale(48, dpi));
                    let cell = (avail / total).max(1);
                    let drawn = cell * total;
                    let ox = (rect.right - rect.left - drawn) / 2;
                    let oy = scale(8, dpi);
                    let white = unsafe { CreateSolidBrush(COLORREF(0x00FF_FFFF)) };
                    let black = unsafe { CreateSolidBrush(COLORREF(0)) };
                    let bg = RECT { left: ox, top: oy, right: ox + drawn, bottom: oy + drawn };
                    unsafe { FillRect(hdc, &bg, white) };
                    for (i, dark) in cells.iter().enumerate() {
                        if !dark { continue; }
                        let cx = (i % width) as i32 + quiet;
                        let cy = (i / width) as i32 + quiet;
                        let r = RECT {
                            left: ox + cx * cell,
                            top: oy + cy * cell,
                            right: ox + (cx + 1) * cell,
                            bottom: oy + (cy + 1) * cell,
                        };
                        unsafe { FillRect(hdc, &r, black) };
                    }
                    unsafe {
                        let _ = DeleteObject(white.into());
                        let _ = DeleteObject(black.into());
                        SetBkColor(hdc, COLORREF(0x00FF_FFFF));
                        SetTextColor(hdc, COLORREF(0));
                        let label = wide(&format!("SSID: {ssid}"));
                        let _ = TextOutW(hdc, ox, oy + drawn + scale(8, dpi), &label[..label.len() - 1]);
                    }
                }
            }
            unsafe { let _ = EndPaint(hwnd, &ps); };
            LRESULT(0)
        }
        WM_CLOSE => {
            unsafe { let _ = DestroyWindow(hwnd); };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}
