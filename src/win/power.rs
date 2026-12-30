//! Anti-sleep + WLAN power saving (Gelombang 1).
//!
//! SetThreadExecutionState bersifat per-thread: guard dibuat dan
//! di-drop di thread worker pemilik Service yang sama dengan
//! start/stop Router. WLAN power saving dimatikan lewat powercfg
//! skema aktif (wireless adapter = Maximum Performance, AC+DC);
//! kegagalan tidak menggagalkan Start, hanya terlog.

use crate::core::hotspot::WinError;

/// Selama guard hidup, Windows tidak sleep otomatis
/// (ES_CONTINUOUS | ES_SYSTEM_REQUIRED). Drop mengembalikan
/// keadaan normal (ES_CONTINUOUS saja).
pub struct AntiSleepGuard;

impl AntiSleepGuard {
    pub fn acquire() -> Result<Self, WinError> {
        use windows::Win32::System::Power::{
            SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
        };
        let prev = unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
        if prev.0 == 0 {
            let code = unsafe { windows::Win32::Foundation::GetLastError().0 };
            return Err(WinError::new(
                "anti-sleep",
                code,
                "SetThreadExecutionState gagal",
            ));
        }
        Ok(Self)
    }
}

impl Drop for AntiSleepGuard {
    fn drop(&mut self) {
        use windows::Win32::System::Power::{SetThreadExecutionState, ES_CONTINUOUS};
        unsafe {
            let _ = SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
}

/// GUID subgroup Wireless Adapter Settings + setting Power
/// Saving Mode; nilai 0 = Maximum Performance (power saving off).
const WLAN_SUBGROUP: &str = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1";
const WLAN_POWER_SAVING: &str = "12bbebe6-58d6-4636-95bb-3217ef867c1a";

/// Matikan WLAN power saving skema daya aktif (AC dan DC).
pub fn disable_wlan_power_saving() -> Result<(), WinError> {
    for kind in ["/setacvalueindex", "/setdcvalueindex"] {
        run_powercfg(&[kind, "SCHEME_CURRENT", WLAN_SUBGROUP, WLAN_POWER_SAVING, "0"])?;
    }
    run_powercfg(&["/setactive", "SCHEME_CURRENT"])
}

fn run_powercfg(args: &[&str]) -> Result<(), WinError> {
    let out = std::process::Command::new("powercfg")
        .args(args)
        .output()
        .map_err(|e| WinError::new("WLAN power saving", 0, e.to_string()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(WinError::new(
            "WLAN power saving",
            out.status.code().unwrap_or(0) as u32,
            format!(
                "powercfg {}: {}{}",
                args.join(" "),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        ))
    }
}
