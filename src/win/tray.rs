//! Ikon tray manual lewat Shell_NotifyIcon, di thread sendiri
//! dengan message loop sendiri.
//!
//! Sengaja bukan crate `tray-icon`: di sini tray punya jendela
//! tersembunyi + message loop-nya sendiri, dan kejadian menu
//! dikirim ke aplikasi lewat channel; jendela utama tetap pemilik
//! satu-satunya message loop GUI. Tanpa dependensi baru.
//!
//! Pemetaan id menu -> kejadian murni dan teruji di Linux;
//! implementasi Windows-nya cfg-gated.

/// Kejadian dari ikon tray ke aplikasi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    /// Buka/tampilkan jendela (menu Buka atau klik ganda ikon).
    Open,
    Start,
    Stop,
    Quit,
}

pub const MENU_ID_OPEN: usize = 1;
pub const MENU_ID_START: usize = 2;
pub const MENU_ID_STOP: usize = 3;
pub const MENU_ID_QUIT: usize = 4;

/// Item menu tray berurutan per bahasa: (label, id).
pub fn menu_items(lang: crate::core::config::Language) -> [(Option<&'static str>, usize); 5] {
    let t = crate::core::i18n::strings(lang);
    [
        (Some(t.tray_open), MENU_ID_OPEN),
        (Some("Start"), MENU_ID_START),
        (Some("Stop"), MENU_ID_STOP),
        (None, 0),
        (Some(t.tray_quit), MENU_ID_QUIT),
    ]
}

pub fn event_for_menu_id(id: usize) -> Option<TrayEvent> {
    match id {
        MENU_ID_OPEN => Some(TrayEvent::Open),
        MENU_ID_START => Some(TrayEvent::Start),
        MENU_ID_STOP => Some(TrayEvent::Stop),
        MENU_ID_QUIT => Some(TrayEvent::Quit),
        _ => None,
    }
}

#[cfg(windows)]
mod imp {
    use super::{event_for_menu_id, menu_items, TrayEvent};
    use crate::core::hotspot::WinError;
    use std::sync::atomic::{AtomicIsize, AtomicU32, AtomicU8, Ordering};
    use std::sync::mpsc::{channel, Sender};
    use std::sync::{Arc, Mutex, OnceLock};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIM_ADD,
        NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW,
        PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
        SetForegroundWindow,
        TrackPopupMenu, TranslateMessage, HICON, IDI_APPLICATION, MF_SEPARATOR,
        MF_STRING, MSG, TPM_RETURNCMD, TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WINDOW_STYLE,
        WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NULL, WM_RBUTTONUP,
        WNDCLASSW,
    };

    /// Pesan callback ikon tray (lParam = pesan mouse).
    const WM_TRAY: u32 = WM_APP + 1;
    /// Minta thread tray menutup jendelanya (dari TrayHandle::shutdown).
    const WM_TRAY_SHUTDOWN: u32 = WM_APP + 2;
    /// Tampilkan balloon notifikasi dari antrean PENDING_NOTIFY.
    const WM_TRAY_NOTIFY: u32 = WM_APP + 3;
    const NIIF_INFO: u32 = 0x0000_0001;
    const TRAY_ICON_ID: u32 = 1;
    const CLASS_NAME: &str = "HotspotRepeaterTrayWindow";

    type EventSink = (Sender<TrayEvent>, Arc<dyn Fn() + Send + Sync>);
    static SINK: OnceLock<Mutex<Option<EventSink>>> = OnceLock::new();
    /// Id pesan "TaskbarCreated" (Explorer restart): ikon tray harus
    /// dipasang ulang, kalau tidak ikon hilang sampai app restart.
    static TASKBAR_CREATED_MSG: AtomicU32 = AtomicU32::new(0);
    static TRAY_ICON: AtomicIsize = AtomicIsize::new(0);
    static TRAY_LANGUAGE: AtomicU8 = AtomicU8::new(0);
    static PENDING_NOTIFY: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

    fn send_event(event: TrayEvent) {
        if let Some(sink) = SINK.get() {
            if let Ok(guard) = sink.lock() {
                if let Some((tx, wake)) = guard.as_ref() {
                    let _ = tx.send(event);
                    wake();
                }
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn notify_data(hwnd: HWND, icon: Option<HICON>) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_ID,
            uFlags: NIF_MESSAGE | NIF_TIP,
            uCallbackMessage: WM_TRAY,
            ..Default::default()
        };
        if let Some(icon) = icon {
            data.uFlags |= NIF_ICON;
            data.hIcon = icon;
        }
        let tip = wide("Hotspot Repeater Rust");
        let n = tip.len().min(data.szTip.len());
        data.szTip[..n].copy_from_slice(&tip[..n]);
        data
    }

    unsafe fn show_menu(hwnd: HWND) {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };
        for (label, id) in menu_items(if TRAY_LANGUAGE.load(Ordering::Relaxed) == 1 { crate::core::config::Language::En } else { crate::core::config::Language::Id }) {
            match label {
                Some(text) => {
                    let text_w = wide(text);
                    let _ = AppendMenuW(menu, MF_STRING, id, PCWSTR(text_w.as_ptr()));
                }
                None => {
                    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                }
            }
        }
        let mut point = POINT::default();
        let _ = GetCursorPos(&mut point);
        // Menu popup tray butuh jendela foreground supaya tertutup
        // saat klik di luar menu; jendela tray kita tersembunyi
        // tapi nyata (bukan message-only) supaya ini bekerja.
        let _ = SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            None,
            hwnd,
            None,
        );
        let _ = DestroyMenu(menu);
        // Pola baku menu tray: WM_NULL sesudah TrackPopupMenu supaya
        // menu benar-benar hilang di semua versi Windows.
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        if let Some(event) = event_for_menu_id(chosen.0 as usize) {
            send_event(event);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let taskbar_created = TASKBAR_CREATED_MSG.load(Ordering::Relaxed);
        if taskbar_created != 0 && msg == taskbar_created {
            // Explorer baru saja restart: pasang ulang ikon tray.
            let icon = HICON(TRAY_ICON.load(Ordering::Relaxed) as *mut core::ffi::c_void);
            let data = notify_data(hwnd, Some(icon));
            let _ = Shell_NotifyIconW(NIM_ADD, &data);
            return LRESULT(0);
        }
        match msg {
            WM_TRAY => {
                // lParam berisi pesan mouse pada word bawah.
                match (lparam.0 as u32) & 0xffff {
                    WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd),
                    WM_LBUTTONDBLCLK => send_event(TrayEvent::Open),
                    _ => {}
                }
                LRESULT(0)
            }
            WM_TRAY_NOTIFY => {
                let pending: Vec<(String, String)> = PENDING_NOTIFY
                    .lock()
                    .map(|mut q| std::mem::take(&mut *q))
                    .unwrap_or_default();
                for (title, body) in pending {
                    let mut data = notify_data(hwnd, None);
                    data.uFlags = NIF_INFO;
                    data.dwInfoFlags = windows::Win32::UI::Shell::NOTIFY_ICON_INFOTIP_FLAGS(NIIF_INFO);
                    let title_w = wide(&title);
                    let n = title_w.len().min(data.szInfoTitle.len());
                    data.szInfoTitle[..n].copy_from_slice(&title_w[..n]);
                    let body_w = wide(&body);
                    let n = body_w.len().min(data.szInfo.len());
                    data.szInfo[..n].copy_from_slice(&body_w[..n]);
                    let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
                }
                LRESULT(0)
            }
            WM_TRAY_SHUTDOWN => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                let data = notify_data(hwnd, None);
                let _ = Shell_NotifyIconW(NIM_DELETE, &data);
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    /// Pegangan ikon tray yang hidup. Drop = ikon dihapus dan
    /// thread tray berhenti.
    pub struct TrayHandle {
        hwnd: isize,
    }

    impl TrayHandle {
        pub fn set_language(&self, lang: crate::core::config::Language) {
            TRAY_LANGUAGE.store(
                match lang {
                    crate::core::config::Language::Id => 0,
                    crate::core::config::Language::En => 1,
                },
                Ordering::Relaxed,
            );
        }

        /// Balloon notifikasi tray (klien baru/upstream). Antrean statis +
        /// PostMessage: aman dipanggil dari thread GUI mana pun.
        pub fn notify(&self, title: &str, body: &str) {
            if let Ok(mut q) = PENDING_NOTIFY.lock() {
                q.push((title.to_string(), body.to_string()));
            }
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(self.hwnd as *mut core::ffi::c_void)),
                    WM_TRAY_NOTIFY,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }

        pub fn shutdown(&self) {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(self.hwnd as *mut core::ffi::c_void)),
                    WM_TRAY_SHUTDOWN,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }

    impl Drop for TrayHandle {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    /// Nyalakan ikon tray di thread sendiri. `wake` dipanggil
    /// sesudah tiap kejadian terkirim (untuk membangunkan message
    /// loop GUI, supaya kejadian diproses walau jendela tersembunyi).
    /// Kembali sesudah ikon benar-benar terpasang atau gagal jelas.
    pub fn spawn_tray(
        tx: Sender<TrayEvent>,
        wake: Arc<dyn Fn() + Send + Sync>,
        language: crate::core::config::Language,
    ) -> Result<TrayHandle, WinError> {
        TRAY_LANGUAGE.store(
            match language {
                crate::core::config::Language::Id => 0,
                crate::core::config::Language::En => 1,
            },
            Ordering::Relaxed,
        );
        let sink = SINK.get_or_init(|| Mutex::new(None));
        {
            let mut guard = sink.lock().map_err(|_| {
                WinError::new("tray", 0, "sink kejadian tray terkunci rusak")
            })?;
            *guard = Some((tx, wake));
        }
        let (ready_tx, ready_rx) = channel::<Result<isize, WinError>>();
        std::thread::Builder::new()
            .name("tray".into())
            .spawn(move || {
                let result = unsafe { run_tray_thread() };
                match result {
                    Ok(hwnd) => {
                        let _ = ready_tx.send(Ok(hwnd.0 as isize));
                        unsafe {
                            let mut msg = MSG::default();
                            loop {
                                let ret = GetMessageW(&mut msg, None, 0, 0);
                                // 0 = WM_QUIT, -1 = error: keduanya
                                // menghentikan loop (as_bool saja
                                // menganggap -1 sebagai true dan
                                // berputar selamanya).
                                if ret.0 == 0 || ret.0 == -1 {
                                    break;
                                }
                                let _ = TranslateMessage(&msg);
                                DispatchMessageW(&msg);
                            }
                        }
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                    }
                }
            })
            .map_err(|e| WinError::new("tray", 0, format!("gagal membuat thread tray: {e}")))?;
        ready_rx
            .recv()
            .map_err(|_| WinError::new("tray", 0, "thread tray mati sebelum siap"))?
            .map(|hwnd| TrayHandle { hwnd })
    }

    /// Daftarkan class, buat jendela tersembunyi, pasang ikon.
    /// Mengembalikan HWND jendela tray.
    unsafe fn run_tray_thread() -> Result<HWND, WinError> {
        let hmodule = GetModuleHandleW(None).map_err(|e| {
            WinError::new("tray", e.code().0 as u32, format!("GetModuleHandleW: {e}"))
        })?;
        let hinstance = windows::Win32::Foundation::HINSTANCE(hmodule.0);
        let class_name = wide(CLASS_NAME);
        let class = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            let code = GetLastError().0;
            // Class sudah terdaftar (mis. spawn kedua) bukan fatal:
            // CreateWindowExW di bawah yang menentukan.
            if code != 1410 {
                // ERROR_CLASS_ALREADY_EXISTS
                return Err(WinError::new(
                    "tray",
                    code,
                    "RegisterClassW jendela tray gagal",
                ));
            }
        }
        // Jendela popup tersembunyi (tidak pernah ditampilkan):
        // menerima callback tray dan jadi foreground untuk menu.
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(wide("Hotspot Repeater Rust Tray").as_ptr()),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            None,
            None,
            Some(hinstance),
            None,
        )
        .map_err(|e| {
            WinError::new("tray", e.code().0 as u32, format!("CreateWindowExW tray: {e}"))
        })?;
        // Ikon app dari resource exe id 1; fallback generik.
        let icon = LoadIconW(Some(hinstance), PCWSTR(1usize as *const u16))
            .or_else(|_| LoadIconW(None, IDI_APPLICATION))
            .map_err(|e| {
                WinError::new("tray", e.code().0 as u32, format!("LoadIconW: {e}"))
            })?;
        TRAY_ICON.store(icon.0 as isize, Ordering::Relaxed);
        let taskbar_created_name = wide("TaskbarCreated");
        let taskbar_created =
            RegisterWindowMessageW(PCWSTR(taskbar_created_name.as_ptr()));
        TASKBAR_CREATED_MSG.store(taskbar_created, Ordering::Relaxed);
        let data = notify_data(hwnd, Some(icon));
        if !Shell_NotifyIconW(NIM_ADD, &data).as_bool() {
            let code = GetLastError().0;
            let _ = DestroyWindow(hwnd);
            return Err(WinError::new(
                "tray",
                code,
                "Shell_NotifyIconW(NIM_ADD) gagal memasang ikon tray",
            ));
        }
        Ok(hwnd)
    }
}

#[cfg(windows)]
pub use imp::{spawn_tray, TrayHandle};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_ids_map_to_events() {
        assert_eq!(event_for_menu_id(MENU_ID_OPEN), Some(TrayEvent::Open));
        assert_eq!(event_for_menu_id(MENU_ID_START), Some(TrayEvent::Start));
        assert_eq!(event_for_menu_id(MENU_ID_STOP), Some(TrayEvent::Stop));
        assert_eq!(event_for_menu_id(MENU_ID_QUIT), Some(TrayEvent::Quit));
        assert_eq!(event_for_menu_id(0), None);
        assert_eq!(event_for_menu_id(99), None);
    }

    #[test]
    fn menu_labels_in_order() {
        let labels: Vec<Option<&str>> =
            menu_items(crate::core::config::Language::Id).iter().map(|(l, _)| *l).collect();
        assert_eq!(
            labels,
            vec![Some("Buka"), Some("Start"), Some("Stop"), None, Some("Keluar")]
        );
        let labels_en: Vec<Option<&str>> =
            menu_items(crate::core::config::Language::En).iter().map(|(l, _)| *l).collect();
        assert_eq!(labels_en[0], Some("Open"));
        assert_eq!(labels_en[4], Some("Quit"));
    }
}
