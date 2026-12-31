//! Enkripsi kode voucher dengan DPAPI Windows.
//!
//! Machine scope (`CRYPTPROTECT_LOCAL_MACHINE`): GUI berjalan
//! sebagai user admin, service sebagai LocalSystem; scope user
//! membuat blob GUI tidak bisa dibuka service. Konsekuensinya
//! proses lokal lain secara teori bisa membuka blob yang sama,
//! jadi perlindungannya adalah ACL config ProgramData
//! (SYSTEM+Administrators) + entropy aplikasi ini, bukan
//! kerahasiaan mutlak. Tetap jauh lebih baik daripada plaintext
//! yang ikut backup config berputar dan terbaca siapa pun yang
//! membuka config.json.

use crate::core::hotspot::WinError;
use crate::core::portal::{hex_decode, hex_encode};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
    CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
};

const ENTROPY: &[u8] = b"HotspotRepeater voucher code v1";
const DESCRIPTION: &str = "Hotspot Repeater Rust voucher code";

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

fn take_blob(blob: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
    if blob.pbData.is_null() || blob.cbData == 0 {
        return Vec::new();
    }
    let bytes = unsafe {
        std::slice::from_raw_parts(blob.pbData, blob.cbData as usize)
    }
    .to_vec();
    unsafe {
        let _ = LocalFree(Some(HLOCAL(blob.pbData as *mut core::ffi::c_void)));
    }
    bytes
}

/// Enkripsi kode voucher -> hex untuk `voucher_code_dpapi`.
/// Kode kosong menghasilkan string kosong (tanpa blob).
pub fn encrypt_voucher_code(code: &str) -> Result<String, WinError> {
    let code = code.trim();
    if code.is_empty() {
        return Ok(String::new());
    }
    let input = blob(code.as_bytes());
    let entropy = blob(ENTROPY);
    let description: Vec<u16> = DESCRIPTION
        .encode_utf16()
        .chain([0])
        .collect();
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR(description.as_ptr()),
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    }
    .map_err(|e| {
        WinError::new(
            "enkripsi kode voucher DPAPI",
            e.code().0 as u32,
            e.to_string(),
        )
    })?;
    Ok(hex_encode(&take_blob(&output)))
}

/// Buka blob hex `voucher_code_dpapi`. Kosong -> kode kosong.
pub fn decrypt_voucher_code(hex: &str) -> Result<String, WinError> {
    if hex.trim().is_empty() {
        return Ok(String::new());
    }
    let encrypted = hex_decode(hex).ok_or_else(|| {
        WinError::new(
            "dekripsi kode voucher DPAPI",
            0,
            "blob kode voucher di config bukan hex sah",
        )
    })?;
    let input = blob(&encrypted);
    let entropy = blob(ENTROPY);
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    }
    .map_err(|e| {
        WinError::new(
            "dekripsi kode voucher DPAPI",
            e.code().0 as u32,
            e.to_string(),
        )
    })?;
    String::from_utf8(take_blob(&output)).map_err(|e| {
        WinError::new(
            "dekripsi kode voucher DPAPI",
            0,
            format!("kode voucher hasil dekripsi bukan UTF-8: {e}"),
        )
    })
}
