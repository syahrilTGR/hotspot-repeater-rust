//! Pantau + login otomatis portal voucher MikroTik Hotspot.
//!
//! Logika murni (parse halaman status/login, CHAP MD5, HTTP
//! request/response) teruji di Linux; socket + DPAPI ada di
//! lapisan Windows/service. Kode voucher TIDAK pernah masuk
//! log/repo: yang boleh tampil hanya [`mask_code`].

/// Jarak probe portal murah (halaman login, TANPA kode
/// voucher di isinya). Logout terdeteksi maks semenit.
pub const PORTAL_CHECK_SECS: u64 = 60;
/// Jarak fetch halaman status penuh yang memuat kode
/// voucher ("Hi, <kode>") + sisa waktu: jauh lebih jarang
/// dari probe, hanya untuk menyegarkan sisa voucher.
/// Fetch status juga terjadi sekali sesudah login berhasil
/// dan saat probe tidak dikenali.
pub const PORTAL_STATUS_FETCH_SECS: u64 = 600;
/// Batas percobaan login otomatis gagal beruntun. Sesudah
/// ini berhenti mencoba (kode salah/portal berubah tidak
/// boleh dihajar selamanya); reset oleh sesi aktif terbaca
/// atau perubahan setting portal.
pub const LOGIN_MAX_FAILED_ATTEMPTS: u32 = 10;
/// Backoff percobaan login gagal: 60, 120, 240, lalu mentok
/// 300 detik. Portal yang menolak kode tidak boleh dihajar
/// tiap cek, tapi sesi yang pulih sendiri tetap cepat login.
pub const LOGIN_BACKOFF_MAX_SECS: u64 = 300;

pub fn login_backoff_secs(failed_attempts: u32) -> u64 {
    if failed_attempts == 0 {
        return 0;
    }
    let shift = (failed_attempts - 1).min(3);
    (60u64 << shift).min(LOGIN_BACKOFF_MAX_SECS)
}

/// Samarkan kode voucher untuk log/status: TIDAK ada
/// karakter kode yang tampil sama sekali (mask ketat,
/// Keberadaan kode cukup dibuktikan
/// log "kode terisi (DPAPI)".
pub fn mask_code(code: &str) -> String {
    if code.trim().is_empty() {
        "(kosong)".to_string()
    } else {
        "***".to_string()
    }
}

/// Bintang field Pengaturan untuk kode tersimpan: jumlahnya
/// sama dengan jumlah karakter kode, isinya tidak tampil.
pub fn voucher_code_mask(code_len: usize) -> String {
    "*".repeat(code_len)
}

/// Tafsirkan isi field kode voucher yang awalnya berisi
/// bintang mask kode tersimpan.
///
/// `None` = mask tidak disentuh, kode tersimpan dipertahankan.
/// `Some("")` = user sengaja mengosongkan/menghapus mask,
/// kode tersimpan dihapus saat Simpan. `Some(kode)` = kode
/// pengganti. Ketikan pertama pada mask adalah awal kode baru,
/// bukan tambahan pada kode lama yang tidak diketahui user:
/// teks yang disisipkan di antara/sesudah bintang diekstrak,
/// sedangkan penggantian seluruh mask dipakai apa adanya.
pub fn voucher_field_replacement(
    current: &str,
    mask: &str,
) -> Option<String> {
    if current == mask {
        return None;
    }
    if mask.is_empty() {
        return Some(current.to_string());
    }
    if current.is_empty() {
        return Some(String::new());
    }
    let current_chars: Vec<char> = current.chars().collect();
    let mask_len = mask.chars().count();
    // Menghapus sebagian bintang saja tidak bisa berarti
    // mengedit sebagian kode lama (isinya tidak tampil):
    // itu pengosongan yang disengaja.
    if current_chars.iter().all(|c| *c == '*') {
        return if current_chars.len() < mask_len {
            Some(String::new())
        } else {
            // Bintang tambahan yang diketik user adalah kode
            // pengganti yang memang berisi bintang.
            Some("*".repeat(current_chars.len() - mask_len))
        };
    }
    // Sisa bintang mask di awal/akhir menandai sisipan atau
    // penggantian sebagian mask; ambil teks barunya saja.
    // Tanpa sisa bintang yang berarti, seluruh isi field
    // adalah kode pengganti (mis. select-all lalu ketik).
    let prefix = current_chars
        .iter()
        .take_while(|c| **c == '*')
        .count()
        .min(mask_len);
    let suffix = current_chars
        .iter()
        .rev()
        .take_while(|c| **c == '*')
        .count()
        .min(mask_len)
        .min(current_chars.len().saturating_sub(prefix));
    if prefix + suffix >= 2 || prefix == mask_len || suffix == mask_len {
        let inserted: String = current_chars
            [prefix..current_chars.len() - suffix]
            .iter()
            .collect();
        return Some(inserted);
    }
    Some(current.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortalStatus {
    /// Sesi aktif. Username dari sapaan "Hi, <kode>" halaman
    /// status MikroTik bila terbaca.
    LoggedIn {
        username: Option<String>,
        /// Sisa waktu voucher dari halaman status
        /// (`SisaWaktu`/`session-time-left`), bila terbaca.
        remaining_secs: Option<u64>,
    },
    /// Halaman login / form username-password tampil.
    LoggedOut,
    /// Halaman tidak dikenali (portal lain, error, kosong).
    Unknown,
}

/// Buang tag HTML + decode entitas dasar, rapikan whitespace.
/// Parser penuh tidak perlu: yang dicari sapaan + penanda form.
fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    let mut chars = html.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            '&' if !in_tag => {
                let mut entity = String::new();
                for next in chars.by_ref() {
                    if next == ';' || entity.len() > 8 {
                        break;
                    }
                    entity.push(next);
                }
                out.push(match entity.as_str() {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "nbsp" => ' ',
                    _ => ' ',
                });
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Username dari sapaan status MikroTik: "Hi, <kode>!" (kode
/// voucher user ada persis sesudah kata Hi). Token pertama
/// sesudah Hi yang bukan kata umum halaman status.
fn parse_hi_username(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let mut search_from = 0;
    while let Some(pos) = lower[search_from..].find("hi") {
        let start = search_from + pos;
        // "hi" harus kata utuh, bukan potongan kata lain.
        let before_ok = start == 0
            || !lower.as_bytes()[start - 1].is_ascii_alphanumeric();
        let after = start + 2;
        let after_ok = after >= lower.len()
            || !lower.as_bytes()[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            let rest = text[after..].trim_start_matches([',', ':', ' ']);
            if let Some(token) = rest.split_whitespace().next() {
                let token = token.trim_matches(|c: char| {
                    matches!(c, '!' | '.' | ',' | ':' | ';' | '(' | ')')
                });
                let generic = [
                    "there", "user", "guest", "welcome", "you", "your",
                ];
                if !token.is_empty()
                    && !generic.contains(&token.to_lowercase().as_str())
                {
                    return Some(token.to_string());
                }
            }
        }
        search_from = after;
    }
    None
}


/// Durasi gaya MikroTik: `6d12h41m13s`, `8m36s`, `1w2d`,
/// atau `12:41:13` / `41:13`. Mengembalikan total detik.
pub fn parse_mikrotik_duration(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if text.contains(':') {
        let parts: Vec<&str> = text.split(':').collect();
        if !(2..=3).contains(&parts.len()) {
            return None;
        }
        let mut total: u64 = 0;
        for part in &parts {
            let value: u64 = part.trim().parse().ok()?;
            total = total.checked_mul(60)?.checked_add(value)?;
        }
        return Some(total);
    }
    let mut total: u64 = 0;
    let mut number: Option<u64> = None;
    let mut seen = false;
    for c in text.chars() {
        if c.is_ascii_digit() {
            number = Some(
                number
                    .unwrap_or(0)
                    .checked_mul(10)?
                    .checked_add(c as u64 - '0' as u64)?,
            );
        } else if c.is_whitespace() {
            continue;
        } else {
            let multiplier = match c.to_ascii_lowercase() {
                'w' => 7 * 24 * 3600,
                'd' => 24 * 3600,
                'h' => 3600,
                'm' => 60,
                's' => 1,
                _ => return None,
            };
            total = total.checked_add(number.take()?.checked_mul(multiplier)?)?;
            seen = true;
        }
    }
    if seen && number.is_none() {
        Some(total)
    } else {
        None
    }
}

/// Token durasi pertama di teks sesudah posisi `from`
/// (mis. `6d12h41m13s` atau `12:41:13`).
fn duration_token_after(text: &str, from: usize) -> Option<u64> {
    let rest = &text[from.min(text.len())..];
    for token in rest.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == ':')
    }) {
        if token.is_empty() {
            continue;
        }
        if let Some(secs) = parse_mikrotik_duration(token) {
            return Some(secs);
        }
        // Token pertama yang bukan durasi berarti penanda ini
        // tidak membawa nilai; jangan melompat ke angka jauh
        // (uptime/bytes) yang bukan sisa voucher.
        return None;
    }
    None
}

/// Sisa waktu voucher dari halaman status MikroTik.
///
/// Template RANS (dan banyak template MikroTik kustom)
/// menulis dua `var time="..."`: pertama uptime sesi yang
/// diisi ke elemen `Connected`, kedua sisa voucher yang
/// diisi ke elemen `SisaWaktu`. Yang diambil adalah
/// assignment terakhir SEBELUM penyebutan `SisaWaktu`,
/// bukan yang pertama. Fallback template standar:
/// `session-time-left` / "time left" diikuti durasi.
pub fn parse_remaining_secs(html: &str) -> Option<u64> {
    let lower = html.to_lowercase();
    // Semua penyebutan SisaWaktu, dari yang terakhir: elemen
    // tabel `<td id="SisaWaktu">` muncul SEBELUM script yang
    // mengisinya, jadi kemunculan pertama tidak membawa nilai;
    // yang membawa adalah getElementById("SisaWaktu") di akhir
    // script, dengan var time sisa tepat sebelumnya.
    let mut positions: Vec<usize> = Vec::new();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("sisawaktu") {
        positions.push(from + pos);
        from += pos + "sisawaktu".len();
    }
    for pos in positions.iter().rev() {
        let before = &html[..*pos];
        // Cari var time="..." terakhir sebelum penyebutan ini.
        let mut search = before;
        loop {
            let Some(var_pos) = search.rfind("var time") else {
                break;
            };
            let rest = &search[var_pos + "var time".len()..];
            if let Some(eq) = rest.find('=') {
                let value = rest[eq + 1..].trim_start();
                if let Some(quote) = value.chars().next() {
                    if quote == '"' || quote == '\'' {
                        if let Some(end) = value[1..].find(quote) {
                            if let Some(secs) =
                                parse_mikrotik_duration(&value[1..1 + end])
                            {
                                return Some(secs);
                            }
                        }
                    }
                }
            }
            search = &search[..var_pos];
        }
        // Elemen SisaWaktu berisi durasi langsung.
        if let Some(secs) =
            duration_token_after(html, pos + "sisawaktu".len())
        {
            return Some(secs);
        }
    }
    for marker in ["session-time-left", "session time left", "time left"] {
        if let Some(pos) = lower.find(marker) {
            if let Some(secs) = duration_token_after(html, pos + marker.len()) {
                return Some(secs);
            }
        }
    }
    None
}

/// Format sisa voucher untuk status GUI: hari/jam/menit
/// (detik hanya bila di bawah semenit).
pub fn format_remaining(secs: u64, english: bool) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    let unit = |value: u64, id: &str, en_one: &str, en_many: &str| {
        if english {
            format!("{value} {}", if value == 1 { en_one } else { en_many })
        } else {
            format!("{value} {id}")
        }
    };
    if days > 0 {
        format!(
            "{} {} {}",
            unit(days, "hari", "day", "days"),
            unit(hours, "jam", "hour", "hours"),
            unit(minutes, "menit", "minute", "minutes")
        )
    } else if hours > 0 {
        format!(
            "{} {}",
            unit(hours, "jam", "hour", "hours"),
            unit(minutes, "menit", "minute", "minutes")
        )
    } else if minutes > 0 {
        unit(minutes, "menit", "minute", "minutes")
    } else {
        unit(seconds, "detik", "second", "seconds")
    }
}

/// Klasifikasi halaman status/login MikroTik. Urutan penting:
/// sapaan Hi menang (status aktif), form login sesudahnya
/// (logout), penanda "logged in"/logout+uptime terakhir.
pub fn parse_status(html: &str) -> PortalStatus {
    let text = strip_tags(html);
    let lower = text.to_lowercase();
    let html_lower = html.to_lowercase();
    if let Some(username) = parse_hi_username(&text) {
        // Sapaan saja belum cukup bila halaman yang sama adalah
        // form login (mis. teks sambutan "Hi, guest" sudah
        // disaring generic); form + sapaan kode = status aktif
        // MikroTik memang tidak memuat form password.
        let has_password_field = html_lower.contains("type=\"password\"")
            || html_lower.contains("type='password'")
            || html_lower.contains("name=\"password\"")
            || html_lower.contains("name='password'");
        if !has_password_field {
            return PortalStatus::LoggedIn {
                username: Some(username),
                remaining_secs: parse_remaining_secs(html),
            };
        }
    }
    let has_login_form = (html_lower.contains("name=\"username\"")
        || html_lower.contains("name='username'"))
        && (html_lower.contains("name=\"password\"")
            || html_lower.contains("name='password'"));
    if has_login_form
        || lower.contains("please log in")
        || lower.contains("please login")
        || lower.contains("you are not logged in")
    {
        return PortalStatus::LoggedOut;
    }
    if lower.contains("you are logged in")
        || (lower.contains("uptime")
            && (html_lower.contains("logout") || lower.contains("log out")))
    {
        return PortalStatus::LoggedIn {
            username: None,
            remaining_secs: parse_remaining_secs(html),
        };
    }
    PortalStatus::Unknown
}

/// Challenge CHAP MikroTik dari halaman login: JS
/// `hexMD5('\xNN...' + document.login.password.value + '\xNN...')`
/// dengan byte pertama = chap-id, sisanya challenge; atau
/// variabel `chapId`/`chapChallenge` gaya baru. Mengembalikan
/// (chap_id, challenge).
pub fn parse_chap(html: &str) -> Option<(u8, Vec<u8>)> {
    if let Some(pos) = html.find("hexMD5(") {
        let rest = &html[pos + "hexMD5(".len()..];
        let (first, consumed) = parse_js_string(rest.trim_start())?;
        if first.is_empty() {
            return None;
        }
        // String kedua sesudah password.value adalah challenge
        // bila chap-id dan challenge dipisah (gaya lama MikroTik
        // menggabungkan: id di string pertama sebelum password,
        // challenge di string kedua sesudahnya).
        let after = &rest.trim_start()[consumed..];
        if let Some(second_pos) = after.find(['\'', '"']) {
            if let Some((second, _)) = parse_js_string(&after[second_pos..]) {
                if !second.is_empty() && first.len() <= 2 {
                    return Some((first[0], second));
                }
            }
        }
        if first.len() > 1 {
            return Some((first[0], first[1..].to_vec()));
        }
        return None;
    }
    let id = js_var_string(html, "chapId")?;
    let challenge = js_var_string(html, "chapChallenge")?;
    if id.is_empty() || challenge.is_empty() {
        return None;
    }
    Some((id[0], challenge))
}

fn js_var_string(html: &str, name: &str) -> Option<Vec<u8>> {
    let pos = html.find(name)?;
    let rest = &html[pos + name.len()..];
    let eq = rest.find('=')?;
    let rest = rest[eq + 1..].trim_start();
    parse_js_string(rest).map(|(bytes, _)| bytes)
}

/// Parse literal string JS ('...' atau "...") dengan escape
/// oktal `\ooo`, hex `\xhh`, dan escape satu karakter.
/// Mengembalikan byte mentah + panjang literal yang dikonsumsi.
fn parse_js_string(s: &str) -> Option<(Vec<u8>, usize)> {
    let bytes = s.as_bytes();
    let quote = *bytes.first()?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b if b == quote => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                let esc = *bytes.get(i)?;
                match esc {
                    b'x' | b'X' => {
                        let hex = s.get(i + 1..i + 3)?;
                        out.push(u8::from_str_radix(hex, 16).ok()?);
                        i += 3;
                    }
                    b'0'..=b'7' => {
                        let mut value = (esc - b'0') as u32;
                        let mut digits = 1;
                        while digits < 3 {
                            match bytes.get(i + digits) {
                                Some(d @ b'0'..=b'7') => {
                                    value = value * 8 + (*d - b'0') as u32;
                                    digits += 1;
                                }
                                _ => break,
                            }
                        }
                        out.push(value as u8);
                        i += digits;
                    }
                    b'n' => {
                        out.push(b'\n');
                        i += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        i += 1;
                    }
                    other => {
                        out.push(other);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    None
}

/// MD5 murni (RFC 1321) untuk CHAP MikroTik. Dependensi kripto
/// penuh tidak sepadan untuk satu hash warisan portal.
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

/// Password CHAP MikroTik: hexMD5(chap-id || password || challenge).
pub fn chap_password(chap_id: u8, password: &str, challenge: &[u8]) -> String {
    let mut data = Vec::with_capacity(1 + password.len() + challenge.len());
    data.push(chap_id);
    data.extend_from_slice(password.as_bytes());
    data.extend_from_slice(challenge);
    md5_hex(&data)
}

pub fn form_urlencode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'
            | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Body POST login MikroTik. Username = password = kode
/// voucher (pola voucher member); CHAP mengganti password
/// dengan hash bila challenge ada di halaman login.
pub fn login_body(code: &str, chap: Option<(u8, &[u8])>) -> String {
    let password = match chap {
        Some((id, challenge)) => chap_password(id, code, challenge),
        None => code.to_string(),
    };
    format!(
        "username={}&password={}&dst=&popup=true",
        form_urlencode(code),
        form_urlencode(&password)
    )
}

/// URL HTTP portal yang sudah diurai. HTTPS sengaja ditolak:
/// portal MikroTik lokal HTTP, dan klien TLS penuh tidak
/// sepadan; URL https akan gagal jelas di validasi, bukan
/// diam-diam downgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl PortalUrl {
    pub fn host_header(&self) -> String {
        if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
    /// Origin sama = host (case-insensitive) + port sama.
    /// Redirect + target POST login dikunci ke satu origin:
    /// portal yang membelokkan ke host lain tidak boleh
    /// menerima kode voucher.
    pub fn same_origin(&self, other: &PortalUrl) -> bool {
        self.port == other.port
            && self.host.eq_ignore_ascii_case(&other.host)
    }
}

/// Host portal terlarang di level URL: localhost dan
/// IP loopback/link-local/unspecified/multicast tidak
/// pernah portal voucher sah (SSRF ke layanan lokal).
/// Pin resolusi ke gateway/DNS upstream ada di service.
pub fn portal_host_forbidden(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast();
    }
    false
}

pub fn parse_portal_url(url: &str) -> Result<PortalUrl, String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("URL portal harus http://, bukan {url}"))?;
    if rest.contains('@') || rest.contains('#') {
        return Err(format!("URL portal tidak boleh memuat kredensial/fragment: {url}"));
    }
    let (authority, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(format!("URL portal tanpa host: {url}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => {
            let port: u16 = port
                .parse()
                .map_err(|_| format!("port URL portal tidak valid: {url}"))?;
            (host.to_string(), port)
        }
        _ => (authority.to_string(), 80),
    };
    if host.chars().any(|c| c.is_whitespace()) {
        return Err(format!("host URL portal tidak valid: {url}"));
    }
    if portal_host_forbidden(&host) {
        return Err(format!(
            "host URL portal terlarang (localhost/link-local): {url}"
        ));
    }
    Ok(PortalUrl {
        host,
        port,
        path: if path.is_empty() { "/".into() } else { path.into() },
    })
}

/// Selesaikan Location redirect relatif terhadap URL asal,
/// terkunci satu origin: redirect absolut ke host/port lain
/// ditolak (kode voucher tidak boleh menyeberang origin).
pub fn resolve_redirect(base: &PortalUrl, location: &str) -> Result<PortalUrl, String> {
    let location = location.trim();
    if location.starts_with("http://") {
        let target = parse_portal_url(location)?;
        if !base.same_origin(&target) {
            return Err(format!(
                "redirect portal menyeberang origin ({} -> {}), ditolak",
                base.authority(),
                target.authority()
            ));
        }
        return Ok(target);
    }
    if location.starts_with("//") {
        return Err("redirect portal protocol-relative ditolak".into());
    }
    if let Some(path) = location.strip_prefix('/') {
        return Ok(PortalUrl {
            host: base.host.clone(),
            port: base.port,
            path: format!("/{path}"),
        });
    }
    // Relatif terhadap folder path asal.
    let dir = match base.path.rfind('/') {
        Some(pos) => &base.path[..=pos],
        None => "/",
    };
    Ok(PortalUrl {
        host: base.host.clone(),
        port: base.port,
        path: format!("{dir}{location}"),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub location: Option<String>,
    pub cookies: Vec<String>,
    pub body: String,
}

/// Parse respons HTTP/1.x mentah (dibaca sampai EOF, request
/// memakai Connection: close). Body chunked didecode; charset
/// dianggap UTF-8 lossy (halaman MikroTik ASCII).
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let split = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| "respons HTTP tanpa akhir header".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("status HTTP tidak terbaca: {status_line}"))?;
    let mut location = None;
    let mut cookies = Vec::new();
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_lowercase().as_str() {
            "location" => location = Some(value.to_string()),
            "set-cookie" => {
                if let Some(pair) = value.split(';').next() {
                    let pair = pair.trim();
                    if pair.contains('=') {
                        cookies.push(pair.to_string());
                    }
                }
            }
            "transfer-encoding" => {
                chunked = value.to_lowercase().contains("chunked");
            }
            _ => {}
        }
    }
    let body_bytes = &raw[split + 4..];
    let decoded = if chunked {
        decode_chunked(body_bytes)
    } else {
        body_bytes.to_vec()
    };
    Ok(HttpResponse {
        status,
        location,
        cookies,
        body: String::from_utf8_lossy(&decoded).into_owned(),
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let Some(line_end) = find_subslice(rest, b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(
            size_text.split(';').next().unwrap_or("").trim(),
            16,
        )
        .unwrap_or(0);
        rest = &rest[line_end + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

/// Hex untuk blob DPAPI di config.json (tanpa dependensi base64).
pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_never_shows_full_code() {
        assert_eq!(mask_code(""), "(kosong)");
        assert_eq!(mask_code("abcd"), "***");
        assert_eq!(mask_code("abcdef"), "***");
        assert!(!mask_code("rahasia123").contains("rahasia"));
    }

    #[test]
    fn voucher_field_mask_stars_match_code_length() {
        assert_eq!(voucher_code_mask(0), "");
        assert_eq!(voucher_code_mask(9), "*********");
    }

    #[test]
    fn voucher_field_untouched_mask_keeps_stored_code() {
        // Bintang utuh = tidak diubah, bukan kode baru dan
        // bukan penghapusan.
        assert_eq!(voucher_field_replacement("*********", "*********"), None);
        assert_eq!(voucher_field_replacement("", ""), None);
    }

    #[test]
    fn voucher_field_edit_replaces_and_clear_deletes() {
        let mask = "*********";
        // Select-all lalu ketik kode baru.
        assert_eq!(
            voucher_field_replacement("kodebaru1", mask),
            Some("kodebaru1".into())
        );
        // Ketikan pertama sesudah/di tengah mask memulai kode
        // baru; bintang mask tidak ikut tersimpan.
        assert_eq!(
            voucher_field_replacement("*********x", mask),
            Some("x".into())
        );
        assert_eq!(
            voucher_field_replacement("****x*****", mask),
            Some("x".into())
        );
        assert_eq!(
            voucher_field_replacement("abc******", mask),
            Some("abc".into())
        );
        // Kosongkan / hapus sebagian bintang = hapus kode
        // tersimpan saat Simpan.
        assert_eq!(voucher_field_replacement("", mask), Some(String::new()));
        assert_eq!(
            voucher_field_replacement("********", mask),
            Some(String::new())
        );
        // Tanpa kode tersimpan, ketikan adalah kode baru.
        assert_eq!(
            voucher_field_replacement("kodebaru1", ""),
            Some("kodebaru1".into())
        );
    }

    #[test]
    fn status_hi_username_logged_in() {
        let html = "<html><body><h1>Hi, voucher42!</h1>\
            <p>Uptime: 1h</p><a href=\"logout\">log out</a></body></html>";
        assert_eq!(
            parse_status(html),
            PortalStatus::LoggedIn {
                username: Some("voucher42".into()),
                remaining_secs: None,
            }
        );
        // Sapaan generik + form = logout, bukan kode.
        let html = "<p>Hi, guest</p><form><input name=\"username\">\
            <input name=\"password\" type=\"password\"></form>";
        assert_eq!(parse_status(html), PortalStatus::LoggedOut);
    }

    #[test]
    fn status_login_form_and_redirect_page() {
        let form = "<form name=\"login\" action=\"login\" method=\"post\">\
            <input name=\"username\"><input name=\"password\" type=\"password\"></form>";
        assert_eq!(parse_status(form), PortalStatus::LoggedOut);
        let logged = "<h1>You are logged in</h1><a href=\"status\">here</a>";
        assert_eq!(
            parse_status(logged),
            PortalStatus::LoggedIn {
                username: None,
                remaining_secs: None,
            }
        );
        assert_eq!(parse_status("<p>halo</p>"), PortalStatus::Unknown);
        assert_eq!(parse_status(""), PortalStatus::Unknown);
    }

    #[test]
    fn remaining_from_sisawaktu_not_connected_uptime() {
        // Persis pola template portal: var time pertama uptime
        // (Connected), kedua sisa voucher (SisaWaktu).
        let html = r#"<h1>Hi, voucher42!</h1><td>Connected</td>
            <td id="Connected" align="right"></td><td>Left</td>
            <td id="SisaWaktu" align="right"></td>
            <script>
            var time="8m36s";sisawaktu=time;document.getElementById("Connected").innerHTML=sisawaktu;
            var time="6d12h41m13s";sisawaktu=time;document.getElementById("SisaWaktu").innerHTML=sisawaktu;
            </script>"#;
        assert_eq!(
            parse_remaining_secs(html),
            Some(6 * 86400 + 12 * 3600 + 41 * 60 + 13)
        );
        assert_eq!(
            parse_status(html),
            PortalStatus::LoggedIn {
                username: Some("voucher42".into()),
                remaining_secs: Some(6 * 86400 + 12 * 3600 + 41 * 60 + 13),
            }
        );
        // Template standar MikroTik.
        assert_eq!(
            parse_remaining_secs("<p>session time left 1d2h3m</p>"),
            Some(86400 + 2 * 3600 + 3 * 60)
        );
        assert_eq!(parse_remaining_secs("<p>Hi, x!</p>"), None);
    }

    #[test]
    fn duration_and_format_remaining() {
        assert_eq!(parse_mikrotik_duration("1w2d"), Some(9 * 86400));
        assert_eq!(parse_mikrotik_duration("12:41:13"), Some(12 * 3600 + 41 * 60 + 13));
        assert_eq!(parse_mikrotik_duration("41:13"), Some(41 * 60 + 13));
        assert_eq!(parse_mikrotik_duration("abc"), None);
        assert_eq!(parse_mikrotik_duration("6x"), None);
        assert_eq!(parse_mikrotik_duration(""), None);
        let secs = 6 * 86400 + 12 * 3600 + 41 * 60 + 13;
        assert_eq!(format_remaining(secs, false), "6 hari 12 jam 41 menit");
        assert_eq!(format_remaining(secs, true), "6 days 12 hours 41 minutes");
        assert_eq!(format_remaining(3600 + 60, false), "1 jam 1 menit");
        assert_eq!(format_remaining(3600 + 60, true), "1 hour 1 minute");
        assert_eq!(format_remaining(45, false), "45 detik");
        assert_eq!(format_remaining(45, true), "45 seconds");
    }

    #[test]
    fn chap_octal_and_hex_escapes() {
        // Gaya MikroTik lama: id + challenge terpisah string.
        let html = r"document.sendin.password.value = hexMD5('\001' + document.login.password.value + '\002\003\004');";
        assert_eq!(parse_chap(html), Some((1, vec![2, 3, 4])));
        // Gabungan satu string sebelum password.
        let html = r"hexMD5('\x05\x06\x07' + document.login.password.value + '')";
        assert_eq!(parse_chap(html), Some((5, vec![6, 7])));
        // Variabel gaya baru.
        let html = r"var chapId = '\x09'; var chapChallenge = '\x0a\x0b';";
        assert_eq!(parse_chap(html), Some((9, vec![10, 11])));
        assert_eq!(parse_chap("<p>tanpa chap</p>"), None);
    }

    #[test]
    fn md5_rfc_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        // Lintas blok 64 byte.
        assert_eq!(
            md5_hex(&[b'a'; 100]),
            "36a92cc94a9e0fa21f625f8bfb007adf"
        );
    }

    #[test]
    fn login_body_plain_and_chap() {
        assert_eq!(
            login_body("kode 1", None),
            "username=kode+1&password=kode+1&dst=&popup=true"
        );
        let body = login_body("kode", Some((1, &[2, 3])));
        assert!(body.starts_with("username=kode&password="));
        assert!(!body.contains("password=kode&"));
        assert_eq!(
            chap_password(1, "kode", &[2, 3]),
            md5_hex(&[1, b'k', b'o', b'd', b'e', 2, 3])
        );
    }

    #[test]
    fn redirect_locked_to_one_origin_and_host_forbidden() {
        let base = parse_portal_url("http://portal.local/login").unwrap();
        assert!(resolve_redirect(&base, "http://portal.local/status").is_ok());
        assert!(resolve_redirect(&base, "http://evil.local/status").is_err());
        assert!(resolve_redirect(&base, "http://portal.local:8080/status").is_err());
        assert!(resolve_redirect(&base, "//evil.local/status").is_err());
        assert!(parse_portal_url("http://localhost/status").is_err());
        assert!(parse_portal_url("http://127.0.0.1/status").is_err());
        assert!(parse_portal_url("http://169.254.1.1/status").is_err());
        assert!(parse_portal_url("http://10.10.0.1/status").is_ok());
    }

    #[test]
    fn url_parse_and_redirect() {
        let url = parse_portal_url("http://portal.example/status").unwrap();
        assert_eq!(url.host, "portal.example");
        assert_eq!(url.port, 80);
        assert_eq!(url.path, "/status");
        assert_eq!(url.host_header(), "portal.example");
        let url = parse_portal_url("http://10.10.0.1:8080/login?x=1").unwrap();
        assert_eq!(url.authority(), "10.10.0.1:8080");
        assert!(parse_portal_url("https://portal.example/status").is_err());
        assert!(parse_portal_url("http://user@portal.example/").is_err());
        assert!(parse_portal_url("portal.example/status").is_err());
        let base = parse_portal_url("http://portal.example/login").unwrap();
        assert_eq!(
            resolve_redirect(&base, "/status").unwrap().path,
            "/status"
        );
        assert_eq!(
            resolve_redirect(&base, "status").unwrap().path,
            "/status"
        );
        assert_eq!(
            resolve_redirect(&base, "http://PORTAL.EXAMPLE/status")
                .unwrap()
                .host,
            "PORTAL.EXAMPLE"
        );
    }

    #[test]
    fn http_response_chunked_cookies_location() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: /status\r\n\
            Set-Cookie: session=abc; Path=/\r\n\
            Transfer-Encoding: chunked\r\n\r\n\
            5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 302);
        assert_eq!(resp.location.as_deref(), Some("/status"));
        assert_eq!(resp.cookies, vec!["session=abc"]);
        assert_eq!(resp.body, "hello world");
        assert!(parse_http_response(b"bukan http").is_err());
    }

    #[test]
    fn hex_round_trip_and_backoff() {
        assert_eq!(hex_encode(&[0xde, 0xad]), "dead");
        assert_eq!(hex_decode("dead"), Some(vec![0xde, 0xad]));
        assert_eq!(hex_decode("dea"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(login_backoff_secs(0), 0);
        assert_eq!(login_backoff_secs(1), 60);
        assert_eq!(login_backoff_secs(2), 120);
        assert_eq!(login_backoff_secs(9), LOGIN_BACKOFF_MAX_SECS);
    }
}
