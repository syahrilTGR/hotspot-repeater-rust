//! Hosted Network lama lewat wlanapi (WlanHostedNetwork*).
//!
//! Urutan dan nilai mengikuti LAPORAN-PERILAKU.md: enable (property 3)
//! -> secondary key passphrase persisten -> connection settings
//! (property 0) -> ForceStart. Security settings (property 1) TIDAK
//! pernah ditulis; auth/cipher bawaan Windows.

use super::adapters::adapters_raw;
use super::{normalize_guid, win32_err};
use crate::core::hotspot::{secondary_key_buffer, WinError, WlanHostedNetwork};
use std::ffi::c_void;
use std::time::{Duration, Instant};
use windows::core::GUID;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WiFi::*;

/// Snapshot status hosted network untuk tampilan status GUI/CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedStatus {
    /// 0 = unavailable, 1 = idle, 2 = active.
    pub state: i32,
    /// SSID dari connection settings (tidak ada di struct status).
    pub ssid: String,
    /// GUID adapter virtual (bentuk ternormalisasi, tanpa kurung).
    pub adapter_guid: String,
    pub channel_freq_khz: u32,
    pub peers: u32,
    /// MAC peer radio yang sedang terhubung (PeerList).
    pub peer_macs: Vec<[u8; 6]>,
}

/// Implementasi Windows `WlanHostedNetwork`. Handle WLAN dibuka malas
/// dan dipakai ulang; `open` idempoten, handle ditutup di Drop.
pub struct WinWlan {
    handle: Option<HANDLE>,
    /// Poll adapter virtual yang belum siap berturut-turut; pemulihan
    /// adapter disabled dicoba sekali sesudah beberapa poll (lihat
    /// `virtual_adapter_ready`).
    not_ready_polls: u32,
    recovery_attempted: bool,
}

impl Default for WinWlan {
    fn default() -> Self {
        Self::new()
    }
}

impl WinWlan {
    pub fn new() -> Self {
        Self {
            handle: None,
            not_ready_polls: 0,
            recovery_attempted: false,
        }
    }

    /// Buka handle bila belum ada; handle yang sudah terbuka dipakai
    /// ulang (tidak bocor per siklus start/stop).
    fn ensure_open(&mut self) -> Result<HANDLE, WinError> {
        if let Some(handle) = self.handle {
            return Ok(handle);
        }
        let mut negotiated = 0u32;
        let mut handle = HANDLE::default();
        // Client version 2, sama seperti perilaku teramati.
        let rc = unsafe { WlanOpenHandle(2, None, &mut negotiated, &mut handle) };
        if rc != 0 {
            return Err(win32_err("WlanOpenHandle", rc));
        }
        self.handle = Some(handle);
        Ok(handle)
    }

    /// QueryProperty connection settings dengan pembebasan memori di
    /// semua jalur dan cek ukuran sebelum dereference.
    fn connection_settings(
        &mut self,
    ) -> Result<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS, WinError> {
        let handle = self.ensure_open()?;
        let mut size = 0u32;
        let mut data: *mut c_void = std::ptr::null_mut();
        let mut value_type = WLAN_OPCODE_VALUE_TYPE::default();
        let rc = unsafe {
            WlanHostedNetworkQueryProperty(
                handle,
                wlan_hosted_network_opcode_connection_settings,
                &mut size,
                &mut data,
                &mut value_type,
                None,
            )
        };
        if rc != 0 {
            if !data.is_null() {
                unsafe { WlanFreeMemory(data as *const c_void) };
            }
            return Err(win32_err("WlanHostedNetworkQueryProperty", rc));
        }
        if data.is_null() {
            return Err(WinError::new(
                "WlanHostedNetworkQueryProperty",
                0,
                "sukses tapi data null",
            ));
        }
        let need = std::mem::size_of::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>();
        if (size as usize) < need {
            unsafe { WlanFreeMemory(data as *const c_void) };
            return Err(WinError::new(
                "WlanHostedNetworkQueryProperty",
                0,
                format!("ukuran data {size} byte, perlu minimal {need} byte"),
            ));
        }
        // SAFETY: ukuran terverifikasi >= ukuran struct; salin keluar
        // sebelum memori dibebaskan.
        let settings =
            unsafe { *(data as *const WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS) };
        unsafe { WlanFreeMemory(data as *const c_void) };
        Ok(settings)
    }

    /// QueryStatus mentah: (state, guid ternormalisasi, freq kHz,
    /// peer). Dipisah dari connection settings supaya poll adapter
    /// tidak ikut gagal hanya karena query SSID gagal.
    fn query_status_raw(&mut self) -> Result<(i32, String, u32, u32, Vec<[u8; 6]>), WinError> {
        let handle = self.ensure_open()?;
        let mut p: *mut WLAN_HOSTED_NETWORK_STATUS = std::ptr::null_mut();
        let rc = unsafe { WlanHostedNetworkQueryStatus(handle, &mut p, None) };
        if rc != 0 {
            if !p.is_null() {
                unsafe { WlanFreeMemory(p as *const c_void) };
            }
            return Err(win32_err("WlanHostedNetworkQueryStatus", rc));
        }
        if p.is_null() {
            return Err(WinError::new(
                "WlanHostedNetworkQueryStatus",
                0,
                "sukses tapi data null",
            ));
        }
        // SAFETY: pointer status dari API; salin field yang dibutuhkan
        // sebelum WlanFreeMemory. PeerList adalah array variabel
        // dwNumberOfPeers entri di ekor struct; dibatasi 256.
        let (state, guid, freq_khz, peers, peer_macs) = unsafe {
            let s = &*p;
            let count = (s.dwNumberOfPeers as usize).min(256);
            let peer_macs = std::slice::from_raw_parts(s.PeerList.as_ptr(), count)
                .iter()
                .map(|peer| peer.PeerMacAddress)
                .collect::<Vec<[u8; 6]>>();
            (
                s.HostedNetworkState.0,
                s.IPDeviceID,
                s.ulChannelFrequency,
                s.dwNumberOfPeers,
                peer_macs,
            )
        };
        unsafe { WlanFreeMemory(p as *const c_void) };
        Ok((
            state,
            normalize_guid(&guid_string(&guid)),
            freq_khz,
            peers,
            peer_macs,
        ))
    }

    /// Status lengkap untuk tampilan; `status_active` adalah versi
    /// boolean-nya untuk orkestrasi.
    pub fn status_info(&mut self) -> Result<HostedStatus, WinError> {
        let (state, adapter_guid, channel_freq_khz, peers, peer_macs) =
            self.query_status_raw()?;
        let settings = self.connection_settings()?;
        Ok(HostedStatus {
            state,
            ssid: ssid_string(&settings.hostedNetworkSSID),
            adapter_guid,
            channel_freq_khz,
            peers,
            peer_macs,
        })
    }

    fn force_stop_inner(&mut self) -> Result<(), WinError> {
        let handle = self.ensure_open()?;
        let mut reason = WLAN_HOSTED_NETWORK_REASON::default();
        let rc = unsafe { WlanHostedNetworkForceStop(handle, Some(&mut reason), None) };
        if rc != 0 {
            return Err(with_reason(
                win32_err("WlanHostedNetworkForceStop", rc),
                reason,
            ));
        }
        Ok(())
    }
}

impl Drop for WinWlan {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            unsafe { WlanCloseHandle(handle, None) };
        }
    }
}

fn with_reason(mut err: WinError, reason: WLAN_HOSTED_NETWORK_REASON) -> WinError {
    err.message = format!("{} (fail reason {})", err.message, reason.0);
    err
}

fn ssid_string(s: &DOT11_SSID) -> String {
    let n = (s.uSSIDLength as usize).min(32);
    String::from_utf8_lossy(&s.ucSSID[..n]).into_owned()
}

fn guid_string(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3],
        g.data4[4], g.data4[5], g.data4[6], g.data4[7]
    )
}

impl WlanHostedNetwork for WinWlan {
    fn open(&mut self) -> Result<(), WinError> {
        self.ensure_open().map(|_| ())
    }

    fn stop_existing(&mut self) -> Result<(), WinError> {
        // Orkestrasi memanggil ini sebelum open; handle dibuka di sini
        // bila perlu, urutan perilaku luar tetap stop-dulu.
        self.force_stop_inner()
    }

    fn enable(&mut self) -> Result<(), WinError> {
        let handle = self.ensure_open()?;
        // BOOL TRUE sebagai -1, persis nilai teramati di laporan RE.
        let enable: i32 = -1;
        let mut reason = WLAN_HOSTED_NETWORK_REASON::default();
        let rc = unsafe {
            WlanHostedNetworkSetProperty(
                handle,
                wlan_hosted_network_opcode_enable,
                4,
                &enable as *const i32 as *const c_void,
                Some(&mut reason),
                None,
            )
        };
        if rc != 0 {
            return Err(with_reason(
                win32_err("WlanHostedNetworkSetProperty(enable)", rc),
                reason,
            ));
        }
        Ok(())
    }

    fn set_key(&mut self, passphrase: &str) -> Result<(), WinError> {
        let handle = self.ensure_open()?;
        let mut reason = WLAN_HOSTED_NETWORK_REASON::default();
        // bIsPassPhrase=TRUE, bPersistent=TRUE (laporan RE): passphrase
        // tersimpan di profil hosted network Windows. Buffer wajib
        // passphrase + terminating NUL supaya dwKeyLength (diturunkan
        // crate windows dari panjang slice) = len+1 di range 9-64;
        // len saja ditolak kode 87 (bukti lapangan laptop uji 30 Des 2026,
        // lihat secondary_key_buffer di core).
        let key_buffer = secondary_key_buffer(passphrase);
        let rc = unsafe {
            WlanHostedNetworkSetSecondaryKey(
                handle,
                &key_buffer,
                true,
                true,
                Some(&mut reason),
                None,
            )
        };
        if rc != 0 {
            return Err(with_reason(
                win32_err("WlanHostedNetworkSetSecondaryKey", rc),
                reason,
            ));
        }
        Ok(())
    }

    fn current_max_peers(&mut self) -> Result<u32, WinError> {
        Ok(self.connection_settings()?.dwMaxNumberOfPeers)
    }

    fn set_connection_settings(
        &mut self,
        ssid: &str,
        max_peers: u32,
    ) -> Result<(), WinError> {
        let bytes = ssid.as_bytes();
        if bytes.len() > 32 {
            // 87 = ERROR_INVALID_PARAMETER; core sudah memvalidasi,
            // ini pertahanan kedua supaya tidak menulis melewati
            // buffer SSID 32 byte.
            return Err(WinError::new(
                "WlanHostedNetworkSetProperty(connection settings)",
                87,
                format!("SSID {} byte, maks 32 byte", bytes.len()),
            ));
        }
        let handle = self.ensure_open()?;
        let mut settings = WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS::default();
        settings.hostedNetworkSSID.uSSIDLength = bytes.len() as u32;
        settings.hostedNetworkSSID.ucSSID[..bytes.len()].copy_from_slice(bytes);
        settings.dwMaxNumberOfPeers = max_peers;
        let mut reason = WLAN_HOSTED_NETWORK_REASON::default();
        let rc = unsafe {
            WlanHostedNetworkSetProperty(
                handle,
                wlan_hosted_network_opcode_connection_settings,
                std::mem::size_of::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>() as u32,
                &settings as *const _ as *const c_void,
                Some(&mut reason),
                None,
            )
        };
        if rc != 0 {
            return Err(with_reason(
                win32_err(
                    "WlanHostedNetworkSetProperty(connection settings)",
                    rc,
                ),
                reason,
            ));
        }
        Ok(())
    }

    fn force_start(&mut self) -> Result<(), WinError> {
        let handle = self.ensure_open()?;
        // Siklus start baru: pemulihan adapter boleh dicoba lagi.
        self.not_ready_polls = 0;
        self.recovery_attempted = false;
        let mut reason = WLAN_HOSTED_NETWORK_REASON::default();
        let rc = unsafe { WlanHostedNetworkForceStart(handle, Some(&mut reason), None) };
        if rc != 0 {
            return Err(with_reason(
                win32_err("WlanHostedNetworkForceStart", rc),
                reason,
            ));
        }
        Ok(())
    }

    fn force_stop(&mut self) -> Result<(), WinError> {
        // Pemanggil tidak wajib open dulu (cleanup/stop).
        self.force_stop_inner()
    }

    fn status_active(&mut self) -> Result<bool, WinError> {
        let (state, _, _, _, _) = self.query_status_raw()?;
        Ok(state == wlan_hosted_network_active.0)
    }

    fn virtual_adapter_ready(&mut self) -> Result<bool, WinError> {
        // Ready = adapter virtual HADIR di enumerasi (poll perilaku
        // RE), dicocokkan lewat GUID QueryStatus. OperStatus Up tidak
        // dituntut: adapter yang baru muncul bisa belum up sesaat, dan
        // ICS yang memasang alamatnya. Pemulihan PowerShell hanya bila
        // adapter ABSEN dari enumerasi (disabled/hidden), sesudah
        // beberapa poll memberi kesempatan muncul sendiri.
        let (_, adapter_guid, _, _, _) = self.query_status_raw()?;
        if self.hosted_adapter_present(&adapter_guid)? {
            self.not_ready_polls = 0;
            return Ok(true);
        }
        self.not_ready_polls += 1;
        if self.not_ready_polls >= 3 && !self.recovery_attempted {
            self.recovery_attempted = true;
            enable_hosted_adapter(&adapter_guid)?;
            // Sesudah pemulihan, cek kehadiran lagi saat itu juga.
            if self.hosted_adapter_present(&adapter_guid)? {
                self.not_ready_polls = 0;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl WinWlan {
    fn hosted_adapter_present(&self, adapter_guid: &str) -> Result<bool, WinError> {
        Ok(adapters_raw()?.iter().any(|a| a.guid == adapter_guid))
    }
}

/// Pemulihan adapter virtual yang absen dari enumerasi (disabled/
/// hidden) lewat PowerShell
/// `Enable-NetAdapter` (jalur laporan RE; tidak ada API user-space
/// langsung yang setara tanpa SetupAPI/INetCfg yang jauh lebih rumit).
/// Dicocokkan per GUID adapter dari QueryStatus, fallback deskripsi
/// "Hosted" untuk adapter hidden yang belum terenumerasi
/// GetAdaptersAddresses. Timeout 10 detik, proses dibunuh bila lewat.
fn enable_hosted_adapter(guid_normalized: &str) -> Result<(), WinError> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // $ErrorActionPreference='Stop' + cek count eksplisit: pipeline
    // yang cocok nol adapter dan error non-terminating sama-sama
    // keluar exit 0 di PowerShell, jadi tanpa ini pemulihan bisa
    // mengaku sukses padahal tidak meng-enable apa pun.
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object {{ \
         $_.InterfaceGuid -eq '{{{guid_normalized}}}' -or \
         $_.InterfaceDescription -match 'Hosted' }}); \
         if ($adapters.Count -eq 0) {{ \
         throw 'adapter virtual hosted network tidak ditemukan' }}; \
         $adapters | Enable-NetAdapter -Confirm:$false"
    );
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| {
            WinError::new(
                "pemulihan adapter virtual",
                e.raw_os_error().unwrap_or(0) as u32,
                format!("gagal menjalankan PowerShell Enable-NetAdapter: {e}"),
            )
        })?;
    // Baca stderr di thread terpisah sejak awal: pipe yang tidak
    // dibaca sampai proses keluar bisa deadlock bila stderr >64KB.
    let stderr_thread = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });
    let collect_stderr = |thread: Option<std::thread::JoinHandle<String>>| -> String {
        thread
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    };
    let mut stderr_thread = stderr_thread;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let stderr = collect_stderr(stderr_thread.take());
                let detail = stderr.trim();
                return Err(WinError::new(
                    "pemulihan adapter virtual",
                    status.code().unwrap_or(0) as u32,
                    format!(
                        "Enable-NetAdapter gagal (adapter virtual hosted \
                         network mungkin disabled){}",
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(": {detail}")
                        }
                    ),
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = collect_stderr(stderr_thread.take());
                    return Err(WinError::new(
                        "pemulihan adapter virtual",
                        0,
                        "Enable-NetAdapter tidak selesai dalam 10 detik; \
                         cek adapter \"Microsoft Hosted Network Virtual \
                         Adapter\" di Device Manager (mungkin disabled)",
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                return Err(WinError::new(
                    "pemulihan adapter virtual",
                    e.raw_os_error().unwrap_or(0) as u32,
                    format!("gagal menunggu PowerShell Enable-NetAdapter: {e}"),
                ));
            }
        }
    }
}
