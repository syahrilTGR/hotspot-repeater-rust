//! Validasi SSID dan passphrase sebelum menyentuh API Windows.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    SsidEmpty,
    SsidTooLong { bytes: usize },
    SsidContainsNul,
    PassphraseTooShort { len: usize },
    PassphraseTooLong { len: usize },
    PassphraseNonPrintable,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SsidEmpty => write!(f, "SSID tidak boleh kosong"),
            Self::SsidTooLong { bytes } => {
                write!(f, "SSID {bytes} byte, maks 32 byte")
            }
            Self::SsidContainsNul => write!(f, "SSID tidak boleh mengandung NUL"),
            Self::PassphraseTooShort { len } => {
                write!(f, "passphrase {len} karakter, harus 8-63 karakter")
            }
            Self::PassphraseTooLong { len } => {
                write!(f, "passphrase {len} karakter, harus 8-63 karakter")
            }
            Self::PassphraseNonPrintable => {
                write!(f, "passphrase harus ASCII printable (spasi s.d. ~)")
            }
        }
    }
}

impl std::error::Error for ValidationError {}

/// SSID 1-32 byte (dihitung byte UTF-8, bukan karakter), tanpa NUL.
pub fn validate_ssid(ssid: &str) -> Result<(), ValidationError> {
    if ssid.is_empty() {
        return Err(ValidationError::SsidEmpty);
    }
    if ssid.contains('\0') {
        return Err(ValidationError::SsidContainsNul);
    }
    let bytes = ssid.len();
    if bytes > 32 {
        return Err(ValidationError::SsidTooLong { bytes });
    }
    Ok(())
}

/// Passphrase WPA 8-63 karakter ASCII printable (0x20 spasi s.d. 0x7E ~).
pub fn validate_passphrase(passphrase: &str) -> Result<(), ValidationError> {
    if !passphrase.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(ValidationError::PassphraseNonPrintable);
    }
    // Semua byte ASCII printable, jadi byte == karakter.
    let len = passphrase.len();
    if len < 8 {
        return Err(ValidationError::PassphraseTooShort { len });
    }
    if len > 63 {
        return Err(ValidationError::PassphraseTooLong { len });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssid_empty_rejected() {
        assert_eq!(validate_ssid(""), Err(ValidationError::SsidEmpty));
    }

    #[test]
    fn ssid_32_bytes_accepted_33_rejected() {
        assert!(validate_ssid(&"a".repeat(32)).is_ok());
        assert_eq!(
            validate_ssid(&"a".repeat(33)),
            Err(ValidationError::SsidTooLong { bytes: 33 })
        );
    }

    #[test]
    fn ssid_multibyte_counted_as_bytes() {
        // 'é' = 2 byte UTF-8: 16 karakter = 32 byte (ok), 17 = 34 byte (tolak).
        assert!(validate_ssid(&"é".repeat(16)).is_ok());
        assert_eq!(
            validate_ssid(&"é".repeat(17)),
            Err(ValidationError::SsidTooLong { bytes: 34 })
        );
    }

    #[test]
    fn ssid_nul_rejected() {
        assert_eq!(
            validate_ssid("Rumah\0Keluarga"),
            Err(ValidationError::SsidContainsNul)
        );
    }

    #[test]
    fn passphrase_bounds() {
        assert_eq!(
            validate_passphrase("1234567"),
            Err(ValidationError::PassphraseTooShort { len: 7 })
        );
        assert!(validate_passphrase("12345678").is_ok());
        assert!(validate_passphrase(&"a".repeat(63)).is_ok());
        assert_eq!(
            validate_passphrase(&"a".repeat(64)),
            Err(ValidationError::PassphraseTooLong { len: 64 })
        );
    }

    #[test]
    fn passphrase_must_be_ascii_printable() {
        // 8 karakter tapi non-ASCII.
        assert_eq!(
            validate_passphrase("pässword"),
            Err(ValidationError::PassphraseNonPrintable)
        );
        // Karakter kontrol (tab) bukan printable.
        assert_eq!(
            validate_passphrase("pass\tword"),
            Err(ValidationError::PassphraseNonPrintable)
        );
        // Spasi dan simbol printable boleh.
        assert!(validate_passphrase("kata sandi! #1").is_ok());
    }
}
