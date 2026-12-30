//! Watchdog upstream murni: keputusan dari hasil probe berkala.
//! Probe (ping gateway / DNS) dan reconnect Wi-Fi ada di lapisan
//! Windows; ambang + backoff di sini teruji di Linux.
//!
//! Latar lapangan 31 Des 2026: upstream voucher putus 04:16,
//! NAT berhenti diam sampai reboot 05:09. Adapter tetap "up"
//! dan IP lama masih menempel, jadi status adapter saja tidak
//! cukup — yang diuji adalah gateway/DNS benar-benar menjawab.

/// Probe gagal beruntun sebelum upstream dinyatakan putus.
/// Cek tiap 30 detik => deklarasi sesudah ~90 detik putus,
/// cukup untuk melewati gangguan sesaat tanpa reconnect sia-sia.
pub const FAIL_THRESHOLD: u32 = 3;
/// Jarak antar percobaan reconnect selama putus, dalam satuan
/// cek (30 detik): percobaan pertama saat deklarasi, lalu tiap
/// 2 cek (~60 detik) supaya radio tidak di-kick terus-menerus.
pub const RECONNECT_EVERY_CHECKS: u32 = 2;
/// Eskalasi terakhir (izin Syahril): reboot otomatis sesudah
/// upstream dinyatakan putus selama sekian cek beruntun tanpa
/// pulih (20 cek x 30 detik = 10 menit, ~10 percobaan
/// reconnect/asosiasi ulang gagal). Kejadian 31 Des membuktikan
/// reboot memulihkan driver Wi-Fi yang menggantung.
pub const REBOOT_AFTER_DOWN_CHECKS: u32 = 20;
/// Cooldown anti-loop: minimal jarak antar reboot otomatis.
/// Upstream yang memang mati (voucher habis) tidak boleh
/// membuat laptop reboot berulang-ulang.
pub const REBOOT_COOLDOWN_SECS: u64 = 6 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    /// Tidak ada yang perlu dilakukan/log.
    None,
    /// Baru saja dinyatakan putus (log + status GUI + reconnect
    /// pertama).
    DeclaredDown,
    /// Masih putus dan waktunya mencoba reconnect lagi.
    Reconnect,
    /// Baru saja pulih sesudah dinyatakan putus.
    Recovered,
    /// Putus sudah melewati ambang eskalasi: reboot otomatis
    /// jatuh tempo (sekali per episode putus; keputusan akhir
    /// tetap melewati cek config + cooldown di service).
    RebootDue,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Watchdog {
    consecutive_failures: u32,
    down: bool,
    checks_since_reconnect: u32,
    down_checks: u32,
}

impl Watchdog {
    pub fn is_down(&self) -> bool {
        self.down
    }

    /// Satu hasil probe. `ok` = gateway menjawab ping ATAU DNS
    /// menjawab (salah satu cukup: gateway voucher bisa memblokir
    /// ICMP, dan sebelum login voucher DNS publik bisa gagal
    /// padahal link sehat).
    pub fn observe(&mut self, ok: bool) -> WatchdogAction {
        if ok {
            let was_down = self.down;
            self.consecutive_failures = 0;
            self.down = false;
            self.checks_since_reconnect = 0;
            self.down_checks = 0;
            return if was_down {
                WatchdogAction::Recovered
            } else {
                WatchdogAction::None
            };
        }
        self.consecutive_failures += 1;
        if !self.down {
            if self.consecutive_failures >= FAIL_THRESHOLD {
                self.down = true;
                self.checks_since_reconnect = 0;
                return WatchdogAction::DeclaredDown;
            }
            return WatchdogAction::None;
        }
        self.down_checks += 1;
        if self.down_checks == REBOOT_AFTER_DOWN_CHECKS {
            return WatchdogAction::RebootDue;
        }
        self.checks_since_reconnect += 1;
        if self.checks_since_reconnect >= RECONNECT_EVERY_CHECKS {
            self.checks_since_reconnect = 0;
            return WatchdogAction::Reconnect;
        }
        WatchdogAction::None
    }

    /// Reset saat Start/Stop: riwayat probe sesi lama tidak boleh
    /// menyatakan sesi baru putus.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Query DNS minimal (A example.com) untuk probe; id tetap supaya
/// respons bisa divalidasi tanpa parser penuh.
pub fn dns_probe_query() -> [u8; 29] {
    let mut q = [0u8; 29];
    q[0] = 0x48;
    q[1] = 0x52; // id "HR"
    q[2] = 0x01; // RD
    q[5] = 1; // QDCOUNT=1
    q[12] = 7;
    q[13..20].copy_from_slice(b"example");
    q[20] = 3;
    q[21..24].copy_from_slice(b"com");
    // q[24] root label 0; QTYPE A di 25..27, QCLASS IN di 27..29.
    q[26] = 1;
    q[28] = 1;
    q
}

/// Respons probe sah: id cocok, bit QR (respons) terpasang, dan
/// minimal header penuh. RCODE apa pun diterima — yang diuji
/// adalah jalur UDP/DNS menjawab, bukan isi jawabannya (portal
/// voucher bisa menjawab NXDOMAIN/redirect sebelum login).
pub fn dns_probe_response_ok(resp: &[u8]) -> bool {
    resp.len() >= 12 && resp[0] == 0x48 && resp[1] == 0x52 && resp[2] & 0x80 != 0
}

/// Parse profil Wi-Fi tersimpan dari output `netsh wlan show
/// interfaces` (label "Profile" di locale EN maupun ID sama).
/// Profil inilah yang dipakai `netsh wlan connect name=...`
/// saat reconnect; ditangkap selagi upstream sehat.
pub fn parse_wlan_profile(netsh_output: &str) -> Option<String> {
    for line in netsh_output.lines() {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        if label.trim().eq_ignore_ascii_case("Profile") {
            let profile = value.trim();
            if !profile.is_empty() {
                return Some(profile.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declares_down_after_threshold_and_recovers() {
        let mut w = Watchdog::default();
        assert_eq!(w.observe(false), WatchdogAction::None);
        assert_eq!(w.observe(false), WatchdogAction::None);
        assert!(!w.is_down());
        assert_eq!(w.observe(false), WatchdogAction::DeclaredDown);
        assert!(w.is_down());
        assert_eq!(w.observe(true), WatchdogAction::Recovered);
        assert!(!w.is_down());
        // Sehat terus tidak menghasilkan aksi.
        assert_eq!(w.observe(true), WatchdogAction::None);
    }

    #[test]
    fn single_success_resets_failure_streak() {
        let mut w = Watchdog::default();
        w.observe(false);
        w.observe(false);
        w.observe(true);
        assert_eq!(w.observe(false), WatchdogAction::None);
        assert_eq!(w.observe(false), WatchdogAction::None);
        assert!(!w.is_down());
    }

    #[test]
    fn reconnect_backoff_while_down() {
        let mut w = Watchdog::default();
        for _ in 0..FAIL_THRESHOLD {
            w.observe(false);
        }
        // Deklarasi sudah termasuk reconnect pertama; berikutnya
        // tiap RECONNECT_EVERY_CHECKS cek gagal.
        assert_eq!(w.observe(false), WatchdogAction::None);
        assert_eq!(w.observe(false), WatchdogAction::Reconnect);
        assert_eq!(w.observe(false), WatchdogAction::None);
        assert_eq!(w.observe(false), WatchdogAction::Reconnect);
    }

    #[test]
    fn reset_clears_state() {
        let mut w = Watchdog::default();
        for _ in 0..FAIL_THRESHOLD {
            w.observe(false);
        }
        assert!(w.is_down());
        w.reset();
        assert!(!w.is_down());
        assert_eq!(w.observe(false), WatchdogAction::None);
    }

    #[test]
    fn dns_probe_query_and_response() {
        let q = dns_probe_query();
        assert_eq!(q.len(), 29);
        assert_eq!(&q[13..20], b"example");
        assert_eq!(u16::from_be_bytes([q[25], q[26]]), 1); // QTYPE A
        assert_eq!(u16::from_be_bytes([q[27], q[28]]), 1); // QCLASS IN
        let mut resp = q.to_vec();
        assert!(!dns_probe_response_ok(&resp)); // QR belum terpasang
        resp[2] |= 0x80;
        assert!(dns_probe_response_ok(&resp));
        resp[0] = 0;
        assert!(!dns_probe_response_ok(&resp)); // id beda
        assert!(!dns_probe_response_ok(&resp[..8]));
    }

    #[test]
    fn parse_profile_from_netsh() {
        let out = "    Name                   : Wi-Fi\n    SSID                   : HOME WIFI\n    Profile                : HOME WIFI\n    State                  : connected\n";
        assert_eq!(parse_wlan_profile(out).as_deref(), Some("HOME WIFI"));
        assert_eq!(parse_wlan_profile("    State : disconnected\n"), None);
        assert_eq!(parse_wlan_profile("    Profile : \n"), None);
    }

    #[test]
    fn reboot_due_once_after_down_threshold() {
        let mut w = Watchdog::default();
        for _ in 0..FAIL_THRESHOLD {
            w.observe(false);
        }
        let mut actions = Vec::new();
        for _ in 0..(REBOOT_AFTER_DOWN_CHECKS + 5) {
            actions.push(w.observe(false));
        }
        assert_eq!(
            actions.iter().filter(|a| **a == WatchdogAction::RebootDue).count(),
            1
        );
        assert_eq!(
            actions[(REBOOT_AFTER_DOWN_CHECKS - 1) as usize],
            WatchdogAction::RebootDue
        );
        // Pulih lalu putus lagi: eskalasi bisa jatuh tempo lagi.
        assert_eq!(w.observe(true), WatchdogAction::Recovered);
        for _ in 0..FAIL_THRESHOLD {
            w.observe(false);
        }
        let mut again = WatchdogAction::None;
        for _ in 0..REBOOT_AFTER_DOWN_CHECKS {
            again = w.observe(false);
        }
        assert_eq!(again, WatchdogAction::RebootDue);
    }

    #[test]
    fn reboot_cooldown_and_healthy_gate() {
        assert!(reboot_allowed(true, None, false));
        assert!(!reboot_allowed(false, None, true));
        // Dalam cooldown: tidak, walau pernah sehat.
        assert!(!reboot_allowed(true, Some(REBOOT_COOLDOWN_SECS - 1), true));
        // Cooldown lewat tapi belum pernah sehat sejak reboot
        // terakhir: reboot sebelumnya tidak memulihkan, jangan ulangi.
        assert!(!reboot_allowed(true, Some(REBOOT_COOLDOWN_SECS), false));
        assert!(reboot_allowed(true, Some(REBOOT_COOLDOWN_SECS), true));
        assert_eq!(parse_reboot_marker(&format_reboot_marker(123, true)), Some((123, true)));
        assert_eq!(parse_reboot_marker("456 0"), Some((456, false)));
        assert_eq!(parse_reboot_marker("rusak"), None);
    }
}

/// Keputusan reboot otomatis sesudah ambang tercapai. Anti-loop
/// dua lapis: cooldown waktu, dan wajib pernah sehat lagi
/// sesudah reboot terakhir (reboot yang tidak memulihkan
/// upstream tidak diulang untuk episode yang sama persis).
pub fn reboot_allowed(
    enabled: bool,
    secs_since_last_reboot: Option<u64>,
    healthy_since_last_reboot: bool,
) -> bool {
    if !enabled {
        return false;
    }
    match secs_since_last_reboot {
        None => true,
        Some(secs) => secs >= REBOOT_COOLDOWN_SECS && healthy_since_last_reboot,
    }
}

/// Marker reboot terakhir di disk: "<unix_secs> <0|1 sehat>".
/// Bertahan lintas reboot supaya cooldown/anti-loop bekerja.
pub fn format_reboot_marker(unix_secs: u64, healthy_since: bool) -> String {
    format!("{unix_secs} {}", u8::from(healthy_since))
}
pub fn parse_reboot_marker(text: &str) -> Option<(u64, bool)> {
    let mut parts = text.split_whitespace();
    let secs: u64 = parts.next()?.parse().ok()?;
    let healthy = parts.next()? == "1";
    Some((secs, healthy))

}
