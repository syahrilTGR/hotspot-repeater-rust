//! Deteksi hak Administrator dan restart ter-elevasi.

use super::build_command_line_wide;
use crate::core::hotspot::WinError;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// True bila proses berjalan dengan token ter-elevasi (Administrator).
/// Kegagalan API apa pun berarti "tidak terbukti admin" -> false,
/// supaya GUI menawarkan restart as admin, bukan gagal diam-diam di
/// tengah start.
pub fn is_admin() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut std::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        let _ = CloseHandle(token);
        result.is_ok() && elevation.TokenIsElevated != 0
    }
}

/// Jalankan ulang executable saat ini dengan verb "runas" (prompt UAC)
/// dan argumen yang sama persis. Proses saat ini TIDAK keluar sendiri;
/// pemanggil memutuskan keluar sesudah ini sukses.
pub fn restart_as_admin() -> Result<(), WinError> {
    restart_as_admin_with_extra_arg(None)
}

/// Seperti `restart_as_admin`, dengan satu argumen tambahan untuk
/// proses elevated. GUI memakainya untuk `--handoff`: proses baru
/// tahu ia harus retry mutex instance tunggal selagi proses lama
/// keluar, bukan menyerah sebagai instance kedua.
pub fn restart_as_admin_with_extra_arg(extra_arg: Option<&str>) -> Result<(), WinError> {
    let exe = std::env::current_exe().map_err(|e| {
        WinError::new(
            "restart_as_admin",
            e.raw_os_error().unwrap_or(0) as u32,
            format!("gagal membaca path executable saat ini: {e}"),
        )
    })?;
    // args_os + encode_wide: argumen non-Unicode tidak panic dan
    // tidak rusak seperti lewat env::args()/to_string_lossy.
    use std::os::windows::ffi::OsStrExt;
    let mut args: Vec<Vec<u16>> = std::env::args_os()
        .skip(1)
        .map(|a| a.encode_wide().collect())
        .collect();
    if let Some(extra) = extra_arg {
        args.push(extra.encode_utf16().collect());
    }
    let mut params_w = build_command_line_wide(&args);
    params_w.push(0);
    let verb: Vec<u16> = "runas".encode_utf16().chain([0]).collect();
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            None,
            SW_SHOWNORMAL,
        )
    };
    // ShellExecute mengembalikan HINSTANCE; nilai <= 32 adalah kode
    // error (SE_ERR_*), termasuk user membatalkan prompt UAC (1223
    // terbungkus sebagai SE_ERR_ACCESSDENIED=5 di jalur ini).
    let code = result.0 as isize;
    if code <= 32 {
        return Err(WinError::new(
            "restart_as_admin",
            code as u32,
            format!(
                "ShellExecute(runas) gagal, kode {code}; prompt UAC \
                 mungkin dibatalkan"
            ),
        ));
    }
    Ok(())
}
