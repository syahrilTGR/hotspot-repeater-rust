//! QR code WiFi: payload standar `WIFI:T:WPA;S:...;P:...;;`
//! dan matriks modul murni (crate qrcode, tanpa image/OpenGL)
//! yang digambar GUI lewat GDI.

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Payload QR WiFi standar. Password kosong = jaringan terbuka.
pub fn wifi_payload(ssid: &str, passphrase: &str) -> String {
    if passphrase.is_empty() {
        format!("WIFI:T:nopass;S:{};;", escape(ssid))
    } else {
        format!("WIFI:T:WPA;S:{};P:{};;", escape(ssid), escape(passphrase))
    }
}

/// Matriks modul QR: (lebar, sel gelap row-major). `None` bila
/// payload terlalu panjang untuk QR.
pub fn qr_matrix(payload: &str) -> Option<(usize, Vec<bool>)> {
    let code = qrcode::QrCode::new(payload.as_bytes()).ok()?;
    let width = code.width();
    let cells = code
        .to_colors()
        .into_iter()
        .map(|c| c == qrcode::Color::Dark)
        .collect();
    Some((width, cells))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_escapes_specials() {
        assert_eq!(
            wifi_payload("ContohWiFi", "qqqqqqqq"),
            "WIFI:T:WPA;S:ContohWiFi;P:qqqqqqqq;;"
        );
        assert_eq!(
            wifi_payload("a;b:c", "p,\"x\\y"),
            "WIFI:T:WPA;S:a\\;b\\:c;P:p\\,\\\"x\\\\y;;"
        );
        assert_eq!(wifi_payload("Terbuka", ""), "WIFI:T:nopass;S:Terbuka;;");
    }

    #[test]
    fn matrix_is_square_with_finder_patterns() {
        let (width, cells) = qr_matrix(&wifi_payload("ContohWiFi", "qqqqqqqq")).unwrap();
        assert!(width >= 21);
        assert_eq!(cells.len(), width * width);
        // Sudut finder pattern kiri-atas selalu gelap di (0,0).
        assert!(cells[0]);
        assert!(cells.iter().any(|c| *c));
        assert!(cells.iter().any(|c| !*c));
    }
}
