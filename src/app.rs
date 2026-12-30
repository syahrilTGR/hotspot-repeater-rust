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

use crate::core::config::{Config, Language, Mode, RouterNet};
use crate::core::control::{ControlRequest, ControlResponse, Health};
use crate::core::clients::{format_bytes, format_mac};
use crate::core::i18n::{strings, Strings};
use crate::core::state::{
    start_stop_locked, validate_form, AppPaths, Logger, REFRESH_SECS, UPSTREAM_CHECK_SECS,
};
use crate::service::{Service, Snapshot};
use crate::win::{
    acquire_single_instance_retry, focus_existing_window, is_admin, local_timestamp,
    restart_as_admin_with_extra_arg, show_error_message_box, spawn_tray, TrayEvent, TrayHandle,
};
use std::cell::Cell;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, GetLastError, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateFontW, DeleteObject, DrawTextW, GetDC, GetSysColor, GetSysColorBrush, InvalidateRect,
    RedrawWindow, ReleaseDC, SelectObject, SetBkMode, SetTextColor, CLEARTYPE_QUALITY,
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
    LVN_ITEMCHANGED, LVS_EX_FULLROWSELECT,
    LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL, NMHDR, ICC_LISTVIEW_CLASSES,
    INITCOMMONCONTROLSEX,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
    GetDlgCtrlID, GetMessageW, GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW,
    IsDialogMessageW, IsIconic, LoadCursorW, LoadIconW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SendMessageW, SetForegroundWindow, SetProcessDPIAware, SetTimer,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, SystemParametersInfoW,
    TranslateMessage, BS_AUTOCHECKBOX, BS_MULTILINE, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, CBS_DROPDOWNLIST,
    CBS_HASSTRINGS, CB_ADDSTRING, CREATESTRUCTW, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CBN_SELCHANGE,
    CS_HREDRAW, CS_VREDRAW, EN_CHANGE, ES_AUTOHSCROLL, ES_MULTILINE, ES_PASSWORD, ES_READONLY,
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
const SS_ETCHEDHORZ: u32 = 0x0000_0010;
const EM_SETPASSWORDCHAR: u32 = 0x00CC;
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
    SetAutostart(bool),
    SetBlacklist(Vec<String>),
    SetPaused(Vec<String>),
    SetAutoReboot(bool),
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

/// Jalankan satu perintah kontrol CLI di worker. Start/Restart
/// memakai config tersimpan (CLI boleh memperbaruinya dulu);
/// balasan OK hanya bila keadaan akhir terbukti sesuai perintah
/// (start = sehat, stop/quit = radio mati), bukan sekadar API
/// tidak error.
fn run_control(
    service: &mut Service,
    config_path: &std::path::Path,
    request: ControlRequest,
) -> ControlResponse {
    let start_from_config = |service: &mut Service| -> Result<(), String> {
        let cfg = Config::load(config_path).map_err(|e| e.to_string())?;
        service.start(&cfg).map_err(|e| e.to_string())
    };
    // Start saat sudah sehat adalah no-op sukses: start kedua
    // membuat runtime baru selagi runtime lama belum di-drop
    // (DHCP/NAT ganda sesaat, pola setengah jadi yang dicegah).
    if request == ControlRequest::Start {
        let (health, summary) = service.status_summary();
        if health == Health::Healthy {
            return ControlResponse::ok(summary);
        }
    }
    let result: Result<(), String> = match request {
        ControlRequest::Start => start_from_config(service),
        ControlRequest::Stop | ControlRequest::Quit => {
            service.stop().map_err(|e| e.to_string())
        }
        ControlRequest::Restart => service
            .stop()
            .map_err(|e| e.to_string())
            .and_then(|()| start_from_config(service)),
        ControlRequest::Status => Ok(()),
    };
    let (health, summary) = service.status_summary();
    match result {
        Err(e) => ControlResponse::err(format!("{e} | {summary}")),
        Ok(()) => match request {
            ControlRequest::Start | ControlRequest::Restart
                if health != Health::Healthy =>
            {
                ControlResponse::err(format!(
                    "start selesai tapi hotspot tidak sehat | {summary}"
                ))
            }
            ControlRequest::Stop | ControlRequest::Quit
                if health == Health::Healthy =>
            {
                ControlResponse::err(format!(
                    "stop selesai tapi hotspot masih sehat jalan | {summary}"
                ))
            }
            _ => ControlResponse::ok(summary),
        },
    }
}

fn worker_loop(
    paths: AppPaths,
    cmd_rx: Receiver<Command>,
    snap_tx: Sender<WorkerEvent>,
    wake: Wake,
) {
    let config_path = paths.config.clone();
    let mut service = Service::new(paths);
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
                let response = run_control(&mut service, &config_path, request);
                let quit = request == ControlRequest::Quit && response.ok;
                send_snapshot(&mut service);
                let _ = reply.send(response);
                if quit {
                    let _ = snap_tx.send(WorkerEvent::QuitRequested);
                    wake();
                    break;
                }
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
    dns: HWND,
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
    settings_btn: HWND,
    settings_close: HWND,
    anti_sleep: HWND,
    wlan_ps: HWND,
    notify: HWND,
    auto_reboot: HWND,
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
            dns: n,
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
            settings_btn: n,
            settings_close: n,
            anti_sleep: n,
            wlan_ps: n,
            notify: n,
            auto_reboot: n,
            footer: n,
        }
    }

    fn all(&self) -> [HWND; 47] {
        [
            self.heading,
            self.subtitle,
            self.separator_top,
            self.banner,
            self.restart,
            self.status,
            self.message,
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
            self.dns,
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
            self.settings_btn,
            self.settings_close,
            self.anti_sleep,
            self.wlan_ps,
            self.notify,
            self.auto_reboot,
            self.footer,
        ]
    }
}

struct App {
    paths: AppPaths,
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
    auto_reboot: bool,
    net: RouterNet,
    show_password: bool,
    config_error: Option<String>,
    local_error: Option<String>,
    local_info: Option<String>,
    snapshot: Snapshot,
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
    clients_shown: Vec<[String; 5]>,
    status_shown: String,
    message_shown: String,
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
            .spawn(move || worker_loop(worker_paths, cmd_rx, snap_tx, wake))
            .err()
            .map(|e| format!("worker thread gagal dibuat: {e}"));
        let worker_failed = worker_error.is_some();
        Self {
            pending_auto_start: autostart_flag && cfg.auto_start_hotspot,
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
            auto_reboot: cfg.auto_reboot,
            net: cfg.net,
            show_password: false,
            config_error,
            local_error: worker_error,
            local_info: None,
            snapshot: Snapshot {
                is_admin: is_admin(),
                ..Snapshot::default()
            },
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
            pending_quit: false,
            quitting: false,
            destroy_posted: false,
            hwnd: null_hwnd(),
            settings_hwnd: null_hwnd(),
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
            auto_reboot: self.auto_reboot,
            net: self.net.clone(),
        }
    }

    fn save_config(&mut self) {
        let autostart = self.snapshot.autostart_installed.unwrap_or(false);
        self.save_config_with_autostart(autostart);
    }

    fn save_config_with_autostart(&mut self, autostart: bool) {
        if let Err(e) = self.net.validate() {
            self.local_error = Some(format!("Setting jaringan tidak valid: {e}"));
            return;
        }
        if let Err(e) = self.form_config(autostart).save(&self.paths.config) {
            self.local_error = Some(format!("gagal menyimpan konfigurasi: {e}"));
        } else {
            self.config_error = None;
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
        self.net.dns = get_text(self.controls.dns);
        if let Ok(hours) = get_text(self.controls.lease).trim().parse::<u32>() {
            self.net.lease_secs = hours.saturating_mul(3600);
        }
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
        // Keluar = stop hotspot + restore ICS dulu, baru tutup.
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
            TrayEvent::Open => self.show_window(),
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
                    let first = !self.have_snapshot;
                    self.have_snapshot = true;
                    self.recovering = snapshot.recovering;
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
fn set_client_columns(hwnd: HWND, t: &Strings) {
    let headers: [(&str, bool); 5] = [
        (t.col_name, false),
        ("IP", false),
        ("Upload", true),
        ("Download", true),
        (t.col_status, false),
    ];
    for (i, (text, right)) in headers.iter().enumerate() {
        let mut text_w = wide(text);
        let mut col: LVCOLUMNW = unsafe { std::mem::zeroed() };
        col.mask = LVCF_TEXT | LVCF_FMT;
        col.fmt = if *right { LVCFMT_RIGHT } else { LVCFMT_LEFT };
        col.pszText = windows::core::PWSTR(text_w.as_mut_ptr());
        unsafe {
            // Insert gagal (sudah ada) -> timpa teks/format saja.
            let inserted = SendMessageW(
                hwnd,
                LVM_INSERTCOLUMNW,
                Some(WPARAM(i)),
                Some(LPARAM(&mut col as *mut LVCOLUMNW as isize)),
            )
            .0;
            if inserted < 0 {
                SendMessageW(
                    hwnd,
                    LVM_SETCOLUMNW,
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

fn insert_client_row(hwnd: HWND, row: i32, cells: &[String; 5]) {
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
    let ip = s(118);
    let up = s(92);
    let down = s(92);
    let status = s(104);
    let name = (total_w - ip - up - down - status - s(4)).max(s(90));
    for (i, cx) in [name, ip, up, down, status].iter().enumerate() {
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
        for hwnd in [c.subtitle, c.footer] {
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
            if hwnd != c.heading && hwnd != c.subtitle && hwnd != c.footer {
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
            bottom: scale(620, self.dpi),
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
                80,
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

    /// WM_CREATE: buat semua kontrol, isi nilai awal dari config,
    /// layout, timer jaring pengaman, lalu proses channel yang
    /// mungkin sudah terisi sebelum jendela ada.
    fn on_create(&mut self, hwnd: HWND) -> Result<(), String> {
        self.hwnd = hwnd;
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        self.dpi = if dpi == 0 { 96 } else { dpi };
        self.recreate_fonts();
        self.settings_hwnd = self.create_settings_window(hwnd)?;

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
        c.dns_label = net_label(self, "DNS:")?;
        c.dns = self.create_setting("EDIT", "", child | tab | border | ES_AUTOHSCROLL as u32, IDC_DNS, f)?;
        c.save = self.create_setting("BUTTON", t.save, child | tab, IDC_SAVE, f)?;
        c.start = self.create_control("BUTTON", "&Start", child | tab, IDC_START, f)?;
        c.stop = self.create_control("BUTTON", "S&top", child | tab, IDC_STOP, f)?;
        c.qr_btn = self.create_control("BUTTON", t.qr_button, child | tab, IDC_QR, f)?;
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
        c.auto_reboot = self.create_setting(
            "BUTTON", t.auto_reboot,
            child | tab | BS_AUTOCHECKBOX as u32 | BS_MULTILINE as u32,
            IDC_AUTO_REBOOT, f)?;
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
        set_client_columns(c.clients, &self.t());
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
            set_text(self.controls.dns, &self.net.dns.clone());
            set_checked(self.controls.auto_start, self.auto_start_hotspot);
            set_checked(self.controls.anti_sleep, self.anti_sleep);
            set_checked(self.controls.wlan_ps, self.wlan_power_saving_off);
            set_checked(self.controls.notify, self.notify_new_client);
            set_checked(self.controls.auto_reboot, self.auto_reboot);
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
        move_window(c.message, x, y, w, s(42), true);
        y += s(42) + s(8);

        let button_w = s(110);
        let gap = s(8);
        move_window(c.start, x, y, button_w, s(30), true);
        move_window(c.stop, x + button_w + gap, y, button_w, s(30), true);
        move_window(c.qr_btn, x + (button_w + gap) * 2, y, button_w, s(30), true);
        move_window(c.settings_btn, x + (button_w + gap) * 3, y, button_w, s(30), true);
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
        let clients_h = (footer_y - s(6) - s(34) - y).max(0);
        move_window(c.clients, x, y, w, clients_h, true);
        size_client_columns(c.clients, w, dpi);
        move_window(c.blacklist_btn, x, y + clients_h + s(6), s(220), s(28), true);
        move_window(c.pause_btn, x + s(228), y + clients_h + s(6), s(220), s(28), true);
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
        move_window(c.upstream_label, x, y + s(5), label_w, s(18), true);
        move_window(c.upstream, field_x, y, field_w, s(120), true);
        y += s(26) + s(6);
        move_window(c.language_label, x, y + s(5), label_w, s(18), true);
        move_window(c.language, field_x, y, s(200), s(80), true);
        y += s(26) + s(6);
        move_window(c.gateway_label, x, y + s(5), label_w, s(18), true);
        move_window(c.gateway, field_x, y, s(150), s(26), true);
        move_window(c.dns_label, field_x + s(162), y + s(5), s(40), s(18), true);
        move_window(c.dns, field_x + s(204), y, s(150), s(26), true);
        y += s(26) + s(6);
        move_window(c.pool_label, x, y + s(5), label_w, s(18), true);
        move_window(c.pool_start, field_x, y, s(150), s(26), true);
        move_window(c.pool_end, field_x + s(158), y, s(150), s(26), true);
        move_window(c.lease_label, field_x + s(316), y + s(5), s(76), s(18), true);
        move_window(c.lease, field_x + s(394), y, s(50), s(26), true);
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
            (c.notify, t.notify_new_client),
            (c.auto_reboot, t.auto_reboot),
        ] {
            let h = self.measure_text_h(text, self.font, w - s(22)).max(s(24));
            move_window(hwnd, x, y, w, h, true);
            y += h;
        }
        move_window(c.separator_autostart, x, y + s(4), w, s(2), true);
        y += s(12);
        move_window(c.save, x, y, s(110), s(30), true);
        move_window(c.settings_close, x + s(118), y, s(110), s(30), true);
    }
}

impl App {
    fn footer_text(&self) -> String {
        format!(
            "Config: {}\nLog: {}\n{}",
            self.paths.config.display(),
            self.paths.log.display(),
            self.t().footer_close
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
        // berubah (WER laptop uji 31 Des 06:24, ntdll). EN_CHANGE/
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
        let clients_label = format!("{}: {}", self.t().clients_label, self.snapshot.clients.len());
        set_text_if_changed(
            c.clients_label,
            &mut self.clients_label_shown,
            &clients_label,
        );
        let decimal = match self.language { Language::Id => ',', Language::En => '.' };
        // Baris tabel: kolom nama/IP/upload/download/status lurus
        // masing-masing (ListView report-mode).
        let mut client_rows: Vec<[String; 5]> = self
            .snapshot
            .clients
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
                    match (client.blacklisted, client.paused) {
                        (true, true) => "blacklist, pause".to_string(),
                        (true, false) => "blacklist".to_string(),
                        (false, true) => "pause".to_string(),
                        (false, false) => String::new(),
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
                if prev_sel >= 0 && (prev_sel as usize) < self.snapshot.clients.len() {
                    select_client_row(c.clients, prev_sel as i32);
                }
            }
            self.clients_shown = client_rows;
        }
        // Label tombol mengikuti klien terpilih.
        let sel = clients_selected(c.clients);
        let selected = if sel >= 0 {
            self.snapshot.clients.get(sel as usize)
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
        set_checked(c.anti_sleep, self.anti_sleep);
        set_checked(c.wlan_ps, self.wlan_power_saving_off);
        set_checked(c.notify, self.notify_new_client);
        set_checked(c.auto_reboot, self.auto_reboot);

        // Status berubah = semua kontrol di bawahnya bergeser:
        // gambar ulang penuh supaya tidak ada sisa render lama
        // bertumpuk (glitch sesudah Start) dan field password
        // tidak tampil kosong.
        if relayout {
            repaint_all(self.hwnd);
            repaint_all(self.settings_hwnd);
        }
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
        set_text(c.auto_reboot, t.auto_reboot);
        set_text(c.qr_btn, t.qr_button);
        set_text(c.footer, &self.footer_text());
        set_client_columns(c.clients, &t);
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
        self.layout();
        self.layout_settings();
        self.refresh_ui();
        repaint_all(self.hwnd);
        repaint_all(self.settings_hwnd);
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
            (IDC_UPSTREAM, CBN_SELCHANGE) => {
                if is_updating() {
                    return;
                }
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
                    if let Some(client) = self.snapshot.clients.get(sel as usize) {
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
                    if let Some(client) = self.snapshot.clients.get(sel as usize) {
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
                self.save_config();
                unsafe {
                    let _ = ShowWindow(self.settings_hwnd, SW_HIDE);
                }
                self.refresh_ui();
            }
            (IDC_QR, BN_CLICKED) => {
                self.sync_form_from_controls();
                show_qr_window(self.hwnd, &self.ssid, &self.passphrase, self.t().qr_title, self.dpi);
            }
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
            (IDC_AUTO_REBOOT, BN_CLICKED) => {
                self.auto_reboot = is_checked(self.controls.auto_reboot);
                self.sync_form_from_controls();
                self.save_config();
                let _ = self.cmd_tx.send(Command::SetAutoReboot(self.auto_reboot));
                self.refresh_ui();
            }
            (IDC_SAVE, BN_CLICKED) => {
                self.sync_form_from_controls();
                self.local_error = None;
                self.save_config();
                if self.local_error.is_none() {
                    self.local_info = Some(self.t().saved.to_string());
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
            }
            LRESULT(0)
        }
        WM_TIMER => {
            app.poll_channels();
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
        make_wake(hwnd_slot.clone()),
        tray_rx,
        hwnd_slot.clone(),
    ));
    app.tray = tray;

    // Server pipe kontrol CLI: hanya instance pemenang mutex
    // yang sampai sini, jadi pipe selalu milik pemilik runtime.
    // Gagal membuat pipe (dimiliki proses lain) terlog jelas;
    // GUI tetap jalan, CLI akan melaporkan tidak ada jawaban.
    {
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
                let _ = logger.log_at(
                    &local_timestamp(),
                    &format!("pipe kontrol CLI GAGAL dibuat: {e}"),
                );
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
/// 125% di laptop uji: tinggi client yang muat lebih kecil, daftar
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
