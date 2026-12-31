//! Klien Service Control Manager (SCM) Windows: pasang/hapus/
//! start/stop/query service `HotspotRepeater` lewat WinAPI
//! langsung (bukan sc.exe, supaya error code dan tunggu keadaan
//! persis, bukan parsing output terlokalisasi).
//!
//! Service: WIN32_OWN_PROCESS, AUTO start, LocalSystem,
//! dependensi WlanSvc (Hosted Network butuh WLAN AutoConfig),
//! failure actions restart 5/15/60 detik. Binary path
//! `"<exe>" --service` dari `core::service_mode`.
//!
//! Host proses service-nya sendiri (dispatcher + handler) ada
//! di `crate::win_service`; file ini hanya sisi pengendali
//! (CLI/GUI/service yang mengubah start type-nya sendiri).

use crate::core::hotspot::WinError;
use crate::core::service_mode::{
    service_binary_path, ScmState, SERVICE_ACCOUNT, SERVICE_DESCRIPTION,
    SERVICE_DISPLAY_NAME, SERVICE_NAME,
};
use crate::win::win32_code_from_hresult;
use std::path::Path;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_EXISTS, ERROR_SERVICE_MARKED_FOR_DELETE,
    ERROR_SERVICE_NOT_ACTIVE,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle,
    ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx, StartServiceW,
    QUERY_SERVICE_CONFIGW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_DEMAND_START,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_WIN32_OWN_PROCESS,
};

/// Hak DELETE standar (winnt.h), tidak diekspor crate windows
/// di modul Services.
const DELETE_ACCESS: u32 = 0x0001_0000;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn win_err(context: &'static str, e: windows::core::Error) -> WinError {
    // Crate `windows` membungkus kode Win32 SCM sebagai HRESULT
    // facility WIN32 (mis. ERROR_SERVICE_DOES_NOT_EXIST 1060
    // datang sebagai 0x80070424). `WinError.code` kontraknya kode
    // Win32, jadi unwrap di sini; HRESULT mentah tetap di pesan.
    WinError::new(
        context,
        win32_code_from_hresult(e.code().0 as u32),
        format!("{context} gagal (HRESULT 0x{:08X}): {e}", e.code().0 as u32),
    )
}

/// Error crate `windows` ini kode Win32 `code`? Perbandingan
/// mentah `e.code() == 1060` tidak pernah cocok karena yang
/// datang HRESULT 0x80070424 (bug lapangan `service install`
/// 31 Des: service belum ada terbaca error fatal, bukan
/// Ok(None), sehingga CreateServiceW tidak pernah dicoba).
fn error_is(e: &windows::core::Error, code: u32) -> bool {
    win32_code_from_hresult(e.code().0 as u32) == code
}

/// Handle SCM/service dengan Drop: CloseServiceHandle selalu,
/// termasuk jalur error di tengah install.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn open_manager(access: u32) -> Result<ScHandle, WinError> {
    let handle = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map_err(|e| win_err("OpenSCManagerW", e))?;
    Ok(ScHandle(handle))
}

/// Buka service; `Ok(None)` bila memang tidak terpasang
/// (ERROR_SERVICE_DOES_NOT_EXIST), error lain diteruskan.
fn open_service(access: u32) -> Result<Option<ScHandle>, WinError> {
    let manager = open_manager(SC_MANAGER_CONNECT)?;
    let name = wide(SERVICE_NAME);
    match unsafe { OpenServiceW(manager.0, PCWSTR(name.as_ptr()), access) } {
        Ok(handle) => Ok(Some(ScHandle(handle))),
        Err(e) if error_is(&e, ERROR_SERVICE_DOES_NOT_EXIST.0) => {
            Ok(None)
        }
        Err(e) => Err(win_err("OpenServiceW", e)),
    }
}

/// Keadaan service terpasang, untuk CLI `service status`,
/// keputusan GUI klien, dan semantik autostart.
#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub state: ScmState,
    /// dwStartType mentah: 2 AUTO, 3 DEMAND, 4 DISABLED.
    pub start_type: u32,
    pub binary_path: String,
    pub account: String,
    pub pid: u32,
}

fn query_status(handle: SC_HANDLE) -> Result<SERVICE_STATUS_PROCESS, WinError> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    let buffer = unsafe {
        std::slice::from_raw_parts_mut(
            &mut status as *mut SERVICE_STATUS_PROCESS as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    unsafe {
        QueryServiceStatusEx(
            handle,
            SC_STATUS_PROCESS_INFO,
            Some(buffer),
            &mut needed,
        )
    }
    .map_err(|e| win_err("QueryServiceStatusEx", e))?;
    Ok(status)
}

fn pwstr_to_string(ptr: windows::core::PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { ptr.to_string().unwrap_or_default() }
}

fn query_config(handle: SC_HANDLE) -> Result<(u32, String, String), WinError> {
    let mut needed = 0u32;
    // Panggilan pertama tanpa buffer untuk ukuran; error
    // ERROR_INSUFFICIENT_BUFFER di sini memang diharapkan.
    let _ = unsafe {
        QueryServiceConfigW(handle, None, 0, &mut needed)
    };
    if needed == 0 {
        return Err(WinError::new(
            "QueryServiceConfigW",
            0,
            "ukuran config service tidak terbaca",
        ));
    }
    let mut buffer = vec![0u8; needed as usize];
    let config_ptr = buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
    unsafe {
        QueryServiceConfigW(handle, Some(config_ptr), needed, &mut needed)
    }
    .map_err(|e| win_err("QueryServiceConfigW", e))?;
    let config = unsafe { &*config_ptr };
    Ok((
        config.dwStartType.0,
        pwstr_to_string(config.lpBinaryPathName),
        pwstr_to_string(config.lpServiceStartName),
    ))
}

/// `Ok(None)` = service tidak terpasang (mode legacy).
pub fn query_service() -> Result<Option<ServiceInfo>, WinError> {
    let Some(service) =
        open_service(SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)?
    else {
        return Ok(None);
    };
    let status = query_status(service.0)?;
    let (start_type, binary_path, account) = query_config(service.0)?;
    Ok(Some(ServiceInfo {
        state: ScmState::from_code(status.dwCurrentState.0),
        start_type,
        binary_path,
        account,
        pid: status.dwProcessId,
    }))
}

/// Service terpasang? Cukup OpenService: query status/config
/// yang gagal tidak boleh membalik jawaban jadi "tidak
/// terpasang" (GUI lalu legacy dan berebut runtime dengan
/// service). Hanya ERROR_SERVICE_DOES_NOT_EXIST yang berarti
/// tidak terpasang; error SCM lain fail-closed = dianggap
/// terpasang, jalur klien/SCM akan menampilkan errornya
/// terlihat, bukan diam-diam membuat runtime kedua.
pub fn service_installed() -> bool {
    !matches!(open_service(SERVICE_QUERY_STATUS), Ok(None))
}

/// Pasang service, atau perbarui config-nya bila sudah ada
/// (binary path/start type/akun/deskripsi/failure actions
/// ditulis ulang, idempoten). Tidak men-start service:
/// pemanggil memutuskan urutan migrasi/start.
pub fn install_service(exe: &Path) -> Result<(), WinError> {
    let manager = open_manager(SC_MANAGER_ALL_ACCESS)?;
    let name = wide(SERVICE_NAME);
    let display = wide(SERVICE_DISPLAY_NAME);
    let binary = wide(&service_binary_path(exe));
    // Dependensi multi-string: "WlanSvc\0\0".
    let dependencies: Vec<u16> =
        "WlanSvc\0".encode_utf16().chain([0]).collect();
    let account = wide(SERVICE_ACCOUNT);
    let service = match unsafe {
        CreateServiceW(
            manager.0,
            PCWSTR(name.as_ptr()),
            PCWSTR(display.as_ptr()),
            SERVICE_ALL_ACCESS_FOR_INSTALL,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(binary.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR(dependencies.as_ptr()),
            PCWSTR(account.as_ptr()),
            PCWSTR::null(),
        )
    } {
        Ok(handle) => ScHandle(handle),
        Err(e) if error_is(&e, ERROR_SERVICE_EXISTS.0) => {
            // Sudah terpasang: perbarui config ke exe ini.
            let existing = open_service(
                SERVICE_CHANGE_CONFIG
                    | SERVICE_QUERY_STATUS
                    | SERVICE_QUERY_CONFIG,
            )?
            .ok_or_else(|| {
                WinError::new(
                    "install service",
                    ERROR_SERVICE_DOES_NOT_EXIST.0,
                    "service dilaporkan ada lalu hilang; coba lagi",
                )
            })?;
            unsafe {
                ChangeServiceConfigW(
                    existing.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(binary.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR(dependencies.as_ptr()),
                    PCWSTR(account.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR(display.as_ptr()),
                )
            }
            .map_err(|e| win_err("ChangeServiceConfigW", e))?;
            existing
        }
        Err(e) if error_is(&e, ERROR_SERVICE_MARKED_FOR_DELETE.0) => {
            return Err(WinError::new(
                "install service",
                ERROR_SERVICE_MARKED_FOR_DELETE.0,
                "service lama ditandai hapus tapi handle-nya masih \
                 terbuka (services.msc?); tutup jendela Services \
                 lalu coba lagi, atau reboot",
            ));
        }
        Err(e) => return Err(win_err("CreateServiceW", e)),
    };
    set_description(service.0)?;
    set_failure_actions(service.0)?;
    Ok(())
}

const SERVICE_ALL_ACCESS_FOR_INSTALL: u32 =
    SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG
        | SERVICE_START | SERVICE_STOP | DELETE_ACCESS;

fn set_description(handle: SC_HANDLE) -> Result<(), WinError> {
    let mut description = wide(SERVICE_DESCRIPTION);
    let info = SERVICE_DESCRIPTIONW {
        lpDescription: windows::core::PWSTR(description.as_mut_ptr()),
    };
    unsafe {
        ChangeServiceConfig2W(
            handle,
            SERVICE_CONFIG_DESCRIPTION,
            Some(&info as *const SERVICE_DESCRIPTIONW as *const core::ffi::c_void),
        )
    }
    .map_err(|e| win_err("ChangeServiceConfig2W deskripsi", e))
}

fn set_failure_actions(handle: SC_HANDLE) -> Result<(), WinError> {
    // Crash/keluar tak terduga: restart 5 dtk, 15 dtk, lalu
    // 60 dtk; hitungan gagal direset sesudah sehari sehat.
    // Stop bersih lewat SCM tidak memicu ini.
    let mut actions = [
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5_000 },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 15_000 },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: 60_000 },
    ];
    let info = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: windows::core::PWSTR::null(),
        lpCommand: windows::core::PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    unsafe {
        ChangeServiceConfig2W(
            handle,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some(
                &info as *const SERVICE_FAILURE_ACTIONSW
                    as *const core::ffi::c_void,
            ),
        )
    }
    .map_err(|e| win_err("ChangeServiceConfig2W failure actions", e))
}

/// Ubah tipe start: AUTO (autostart boot) atau DEMAND.
/// Dipakai toggle autostart GUI/CLI; service tidak dihapus.
pub fn set_service_start_type(auto: bool) -> Result<(), WinError> {
    let service = open_service(SERVICE_CHANGE_CONFIG)?.ok_or_else(|| {
        WinError::new(
            "set start type service",
            ERROR_SERVICE_DOES_NOT_EXIST.0,
            "service HotspotRepeater tidak terpasang",
        )
    })?;
    let start_type = if auto {
        SERVICE_AUTO_START
    } else {
        SERVICE_DEMAND_START
    };
    // ENUM_SERVICE_TYPE(0)/SERVICE_ERROR(0) = SERVICE_NO_CHANGE
    // untuk field yang tidak diubah.
    unsafe {
        ChangeServiceConfigW(
            service.0,
            windows::Win32::System::Services::ENUM_SERVICE_TYPE(0),
            start_type,
            windows::Win32::System::Services::SERVICE_ERROR(0),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| win_err("ChangeServiceConfigW start type", e))
}

fn wait_for_state(
    handle: SC_HANDLE,
    wanted: ScmState,
    timeout: Duration,
    context: &'static str,
) -> Result<ScmState, WinError> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = query_status(handle)?;
        let state = ScmState::from_code(status.dwCurrentState.0);
        if state == wanted {
            return Ok(state);
        }
        if Instant::now() >= deadline {
            return Err(WinError::new(
                context,
                0,
                format!(
                    "service tidak mencapai {} dalam {} detik (keadaan {})",
                    wanted.name(),
                    timeout.as_secs(),
                    state.name()
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Start service dan tunggu RUNNING. Sudah jalan = sukses.
/// RUNNING berarti host sudah melaporkan siap (pipe hidup);
/// hotspot sendiri bisa masih pemulihan/start sesudahnya.
pub fn start_service() -> Result<(), WinError> {
    let service =
        open_service(SERVICE_START | SERVICE_QUERY_STATUS)?.ok_or_else(|| {
            WinError::new(
                "start service",
                ERROR_SERVICE_DOES_NOT_EXIST.0,
                "service HotspotRepeater tidak terpasang; \
                 jalankan `service install` dulu",
            )
        })?;
    match unsafe { StartServiceW(service.0, None) } {
        Ok(()) => {}
        Err(e) if error_is(&e, ERROR_SERVICE_ALREADY_RUNNING.0) => {}
        Err(e) => return Err(win_err("StartServiceW", e)),
    }
    wait_for_state(
        service.0,
        ScmState::Running,
        Duration::from_secs(60),
        "start service",
    )?;
    Ok(())
}

/// Stop service dan tunggu STOPPED. Host menghentikan hotspot
/// bersih (radio mati) kecuali jalur prepare-update yang
/// mempertahankan radio untuk swap exe.
pub fn stop_service() -> Result<(), WinError> {
    let service =
        open_service(SERVICE_STOP | SERVICE_QUERY_STATUS)?.ok_or_else(|| {
            WinError::new(
                "stop service",
                ERROR_SERVICE_DOES_NOT_EXIST.0,
                "service HotspotRepeater tidak terpasang",
            )
        })?;
    let mut status = SERVICE_STATUS::default();
    match unsafe {
        ControlService(
            service.0,
            windows::Win32::System::Services::SERVICE_CONTROL_STOP,
            &mut status,
        )
    } {
        Ok(()) => {}
        Err(e) if error_is(&e, ERROR_SERVICE_NOT_ACTIVE.0) => {}
        Err(e) => return Err(win_err("ControlService STOP", e)),
    }
    wait_for_state(
        service.0,
        ScmState::Stopped,
        Duration::from_secs(90),
        "stop service",
    )?;
    Ok(())
}

/// Hapus service (stop dulu bila jalan). Data ProgramData dan
/// config tidak disentuh pemanggil di sini.
pub fn uninstall_service() -> Result<(), WinError> {
    if query_service()?.is_none() {
        return Ok(());
    }
    stop_service()?;
    let service = open_service(DELETE_ACCESS)?.ok_or_else(|| {
        WinError::new(
            "uninstall service",
            ERROR_SERVICE_DOES_NOT_EXIST.0,
            "service hilang sebelum dihapus",
        )
    })?;
    unsafe { DeleteService(service.0) }
        .map_err(|e| win_err("DeleteService", e))
}
