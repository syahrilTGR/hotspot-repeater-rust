//! Transport named pipe kontrol CLI <-> GUI (protokol di
//! `core::control`). Server hidup di proses GUI pemilik runtime
//! Router; CLI mengirim satu perintah dan menunggu balasan,
//! bukan membuat runtime kedua di prosesnya sendiri.
//!
//! Keamanan: DACL pipe eksplisit SYSTEM + Administrators
//! saja (SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`), bukan DACL
//! bawaan yang memberi Everyone read. Proses non-admin
//! tidak bisa membuka pipe sama sekali, apalagi memerintah
//! start/stop/quit atau membaca snapshot config. Manifest
//! requireAdministrator membuat CLI resmi selalu ter-elevasi.

use crate::core::control::{ControlRequest, ControlResponse, PIPE_NAME};
use crate::core::hotspot::WinError;
use std::sync::Arc;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_NONE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW,
    PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};

fn pipe_path_wide() -> Vec<u16> {
    format!(r"\\.\pipe\{PIPE_NAME}")
        .encode_utf16()
        .chain([0])
        .collect()
}

fn read_all(handle: HANDLE) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut read = 0u32;
        match unsafe { ReadFile(handle, Some(&mut buf), Some(&mut read), None) } {
            Ok(()) if read > 0 => {
                out.extend_from_slice(&buf[..read as usize]);
                if out.len() > 1024 * 1024 {
                    break;
                }
            }
            _ => break,
        }
    }
    out
}

/// Baca sampai newline pertama (perintah kontrol satu baris).
fn read_line(handle: HANDLE) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let mut read = 0u32;
        match unsafe { ReadFile(handle, Some(&mut buf), Some(&mut read), None) } {
            Ok(()) if read > 0 => {
                out.extend_from_slice(&buf[..read as usize]);
                if out.contains(&b'\n') || out.len() > 256 * 1024 {
                    break;
                }
            }
            _ => break,
        }
    }
    out
}

fn write_all(handle: HANDLE, data: &[u8]) -> Result<(), WinError> {
    let mut written_total = 0usize;
    while written_total < data.len() {
        let mut written = 0u32;
        unsafe {
            WriteFile(
                handle,
                Some(&data[written_total..]),
                Some(&mut written),
                None,
            )
        }
        .map_err(|e| {
            WinError::new(
                "pipe kontrol tulis",
                e.code().0 as u32,
                format!("WriteFile pipe gagal: {e}"),
            )
        })?;
        if written == 0 {
            return Err(WinError::new(
                "pipe kontrol tulis",
                0,
                "WriteFile pipe menulis 0 byte",
            ));
        }
        written_total += written as usize;
    }
    Ok(())
}

/// Jalankan server pipe di thread sendiri. `handler` dipanggil
/// bergantian satu klien sekali waktu (start/stop memang harus
/// serial di worker GUI). Kegagalan membuat pipe pertama
/// (instance lain sudah memilikinya) dikembalikan sebagai error
/// supaya pemanggil mencatatnya; loop sesudah itu tidak pernah
/// keluar selama proses hidup.
pub fn spawn_control_server(
    handler: Arc<dyn Fn(ControlRequest) -> ControlResponse + Send + Sync>,
) -> Result<(), WinError> {
    // Buat instance pertama di thread pemanggil supaya kegagalan
    // (pipe sudah dimiliki proses lain) terlihat seketika, bukan
    // hilang di thread latar.
    let first = create_pipe_instance(true)?;
    // HANDLE tidak Send; pindahkan sebagai isize, kepemilikan
    // tetap satu thread server selama proses hidup.
    let first = first.0 as isize;
    std::thread::Builder::new()
        .name("hotspot-control-pipe".into())
        .spawn(move || {
            let mut handle = HANDLE(first as *mut core::ffi::c_void);
            loop {
                // ConnectNamedPipe blocking; error ERROR_PIPE_CONNECTED
                // (client sudah menyambung duluan) tetap berarti
                // ada klien yang harus dilayani.
                let _ = unsafe { ConnectNamedPipe(handle, None) };
                // Baca SATU baris perintah saja: client menunggu
                // balasan sebelum disconnect, membaca sampai EOF
                // di sini akan deadlock.
                let raw = read_line(handle);
                let text = String::from_utf8_lossy(&raw);
                let response = match ControlRequest::parse(&text) {
                    Some(req) => handler(req),
                    None => ControlResponse::err(format!(
                        "perintah kontrol tidak dikenal: {}",
                        text.trim()
                    )),
                };
                let _ = write_all(handle, response.encode().as_bytes());
                // Tunggu client membaca habis sebelum disconnect:
                // DisconnectNamedPipe membuang data yang masih di
                // buffer pipe, snapshot >4096 byte (counter queue
                // tree) terpotong di GUI tanpa flush ini.
                unsafe {
                    let _ = FlushFileBuffers(handle);
                    let _ = DisconnectNamedPipe(handle);
                    let _ = CloseHandle(handle);
                }
                match create_pipe_instance(false) {
                    Ok(next) => handle = next,
                    Err(_) => {
                        // Gagal sesaat (mis. client lama belum
                        // melepas): coba lagi berkala, server
                        // kontrol tidak boleh mati senyap.
                        loop {
                            std::thread::sleep(std::time::Duration::from_millis(500));
                            if let Ok(next) = create_pipe_instance(false) {
                                handle = next;
                                break;
                            }
                        }
                    }
                }
            }
        })
        .map_err(|e| {
            WinError::new("pipe kontrol", 0, format!("thread pipe gagal dibuat: {e}"))
        })?;
    Ok(())
}

/// Security descriptor DACL pipe: SYSTEM + Administrators
/// full, tidak ada ACE lain (Everyone tidak dapat apa-apa).
/// Gagal membuat descriptor = gagal membuat pipe
/// (fail-closed, bukan fallback DACL bawaan).
fn pipe_security_attributes() -> Result<(SECURITY_ATTRIBUTES, PSECURITY_DESCRIPTOR), WinError> {
    let sddl: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .map_err(|e| {
        WinError::new(
            "pipe kontrol DACL",
            e.code().0 as u32,
            format!("security descriptor pipe gagal dibuat: {e}"),
        )
    })?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    Ok((attrs, descriptor))
}

fn create_pipe_instance(first: bool) -> Result<HANDLE, WinError> {
    let path = pipe_path_wide();
    let (attrs, descriptor) = pipe_security_attributes()?;
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first {
        // Instance pertama wajib benar-benar pertama: pipe yang
        // sudah dimiliki proses lain berarti GUI lain yang jadi
        // pemilik runtime, bukan kita.
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(path.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            65536,
            65536,
            0,
            Some(&attrs),
        )
    };
    // Descriptor hanya dibutuhkan saat CreateNamedPipeW;
    // DACL sudah menempel di objek pipe.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    if handle.is_invalid() {
        let code = unsafe { GetLastError().0 };
        return Err(WinError::new(
            "pipe kontrol buat",
            code,
            format!("CreateNamedPipeW gagal kode {code}"),
        ));
    }
    Ok(handle)
}

/// Kirim satu perintah ke instance GUI yang jalan dan tunggu
/// balasannya. `Ok(None)` = tidak ada instance yang mendengarkan
/// (pipe tidak ada), pemanggil memutuskan launch GUI atau
/// cleanup langsung. Timeout membatasi tunggu balasan supaya
/// CLI deploy tidak menggantung selamanya bila worker macet.
pub fn send_control(
    request: ControlRequest,
    timeout: std::time::Duration,
) -> Result<Option<ControlResponse>, WinError> {
    let verb = request.verb();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(send_control_blocking(request));
    });
    match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(_) => Err(WinError::new(
            "pipe kontrol",
            0,
            format!(
                "pemilik runtime tidak menjawab perintah {} dalam {} detik",
                verb,
                timeout.as_secs()
            ),
        )),
    }
}

fn send_control_blocking(
    request: ControlRequest,
) -> Result<Option<ControlResponse>, WinError> {
    let path = pipe_path_wide();
    // Pipe ada tapi sibuk melayani klien lain: tunggu sebentar,
    // bukan langsung menyimpulkan tidak ada instance.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let handle = loop {
        let result = unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                0x8000_0000 | 0x4000_0000, // GENERIC_READ | GENERIC_WRITE
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        match result {
            Ok(handle) => break handle,
            Err(e) => {
                // HRESULT facility WIN32 (0x80070002/0x800700E7), bukan kode mentah 2/231.
                let code =
                    crate::win::win32_code_from_hresult(e.code().0 as u32);
                // ERROR_FILE_NOT_FOUND (2): tidak ada server pipe.
                if code == 2 {
                    return Ok(None);
                }
                // ERROR_PIPE_BUSY (231): server ada, sedang sibuk.
                if code == 231 && std::time::Instant::now() < deadline {
                    unsafe {
                        let _ = WaitNamedPipeW(PCWSTR(path.as_ptr()), 1000);
                    }
                    continue;
                }
                return Err(WinError::new(
                    "pipe kontrol sambung",
                    code,
                    format!("CreateFileW pipe gagal kode {code}: {e}"),
                ));
            }
        }
    };
    let result = (|| {
        write_all(handle, format!("{}\n", request.as_line()).as_bytes())?;
        // Tutup sisi tulis tidak tersedia di pipe byte mode tanpa
        // overlapped; server membaca sampai baris lengkap lalu
        // membalas dan disconnect, yang mengakhiri read di sini.
        let raw = read_all(handle);
        Ok(Some(ControlResponse::decode(&String::from_utf8_lossy(&raw))))
    })();
    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}
