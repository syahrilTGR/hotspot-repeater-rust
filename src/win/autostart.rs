//! Autostart lewat Task Scheduler: logon task dengan highest
//! privileges, supaya aplikasi langsung admin tanpa prompt UAC
//! tiap login (syarat Hosted Network + ICS).
//!
//! Dipakai `schtasks.exe` (bukan COM Task Scheduler): lebih sederhana,
//! dan pembangunan argumennya murni sehingga teruji di Linux.
//! Eksekusi prosesnya hanya di Windows.

use std::path::Path;

/// Nama task di Task Scheduler (terlihat di Task Scheduler GUI,
/// bisa dihapus manual dari sana bila aplikasi sudah tidak ada).
pub const TASK_NAME: &str = "HotspotRepeater";

/// Argumen `schtasks /Create`: jalan saat logon user ini, hak
/// tertinggi, timpa task lama (`/F`) supaya install ulang idempoten.
/// Path exe dikutip di dalam nilai `/TR` karena path bisa mengandung
/// spasi; `--autostart` membuat aplikasi mulai ke tray dan
/// menyalakan hotspot bila konfigurasi memintanya.
pub fn build_create_args(exe_path: &Path) -> Vec<String> {
    vec![
        "/Create".into(),
        "/TN".into(),
        TASK_NAME.into(),
        "/TR".into(),
        format!("\"{}\" --autostart", exe_path.display()),
        "/SC".into(),
        "ONLOGON".into(),
        "/RL".into(),
        "HIGHEST".into(),
        "/F".into(),
    ]
}

pub fn build_delete_args() -> Vec<String> {
    vec!["/Delete".into(), "/TN".into(), TASK_NAME.into(), "/F".into()]
}

pub fn build_query_args() -> Vec<String> {
    vec!["/Query".into(), "/TN".into(), TASK_NAME.into()]
}

#[cfg(windows)]
mod imp {
    use super::{build_create_args, build_delete_args, build_query_args};
    use crate::core::hotspot::WinError;
    use std::path::Path;
    use std::process::Command;

    struct SchtasksOutput {
        success: bool,
        code: u32,
        text: String,
    }

    /// Error hanya bila schtasks.exe sendiri gagal dijalankan;
    /// exit code non-nol dikembalikan sebagai data, karena untuk
    /// /Query itu berarti "task tidak ada", bukan kegagalan.
    fn run_schtasks(args: &[String]) -> Result<SchtasksOutput, WinError> {
        let output = Command::new("schtasks.exe")
            .args(args)
            .output()
            .map_err(|e| {
                WinError::new(
                    "autostart (schtasks)",
                    e.raw_os_error().unwrap_or(0) as u32,
                    format!("gagal menjalankan schtasks.exe: {e}"),
                )
            })?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Ok(SchtasksOutput {
            success: output.status.success(),
            code: output.status.code().unwrap_or(0) as u32,
            text: if stderr.is_empty() { stdout } else { stderr },
        })
    }

    fn require_success(args: &[String]) -> Result<(), WinError> {
        let out = run_schtasks(args)?;
        if out.success {
            Ok(())
        } else {
            Err(WinError::new(
                "autostart (schtasks)",
                out.code,
                format!(
                    "schtasks {} gagal: {}",
                    args.first().map(|s| s.as_str()).unwrap_or(""),
                    out.text
                ),
            ))
        }
    }

    /// Pasang (atau perbarui) logon task untuk exe ini.
    pub fn install_autostart(exe_path: &Path) -> Result<(), WinError> {
        require_success(&build_create_args(exe_path))
    }

    /// Hapus logon task. Idempoten: task yang memang tidak ada
    /// bukan error.
    pub fn remove_autostart() -> Result<(), WinError> {
        if !autostart_installed()? {
            return Ok(());
        }
        require_success(&build_delete_args())
    }

    /// True bila task `HotspotRepeater` ada di Task Scheduler.
    /// Toggle GUI membaca ini, bukan sekadar field konfigurasi,
    /// supaya tampilannya mencerminkan keadaan sebenarnya.
    pub fn autostart_installed() -> Result<bool, WinError> {
        Ok(run_schtasks(&build_query_args())?.success)
    }

}

#[cfg(windows)]
pub use imp::{autostart_installed, install_autostart, remove_autostart};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn create_args_quote_exe_path_and_request_highest_logon() {
        let args = build_create_args(&PathBuf::from(
            r"C:\Program Files\Hotspot Repeater\hotspot-repeater.exe",
        ));
        assert_eq!(
            args,
            vec![
                "/Create",
                "/TN",
                "HotspotRepeater",
                "/TR",
                r#""C:\Program Files\Hotspot Repeater\hotspot-repeater.exe" --autostart"#,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ]
        );
    }

    #[test]
    fn delete_and_query_args_use_same_task_name() {
        assert_eq!(build_delete_args(), vec!["/Delete", "/TN", TASK_NAME, "/F"]);
        assert_eq!(build_query_args(), vec!["/Query", "/TN", TASK_NAME]);
    }
}
