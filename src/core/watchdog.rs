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
/// pulih. Ambang total
/// ~3 menit putus: deklarasi ~90 detik (FAIL_THRESHOLD)
/// + 3 cek x 30 detik di sini, lalu hitung mundur shutdown
/// 30 detik. Reboot memulihkan
/// driver Wi-Fi yang menggantung.
pub const REBOOT_AFTER_DOWN_CHECKS: u32 = 3;
/// Cooldown anti-loop: minimal jarak antar reboot otomatis.
/// Upstream yang memang mati (voucher habis) tidak boleh
/// membuat laptop reboot berulang-ulang.
pub const REBOOT_COOLDOWN_SECS: u64 = 6 * 60 * 60;
/// Debounce notifikasi tray anti-flap: deklarasi putus baru
/// yang muncul <5 menit sesudah deklarasi putus sebelumnya
/// tidak diballoon lagi dan memperpanjang jendela debounce
/// (link yang bolak-balik putus-pulih tiap beberapa menit
/// cukup dilaporkan sekali sampai stabil >5 menit), dan
/// pulihnya
/// episode yang ditekan itu juga tidak diballoon supaya tidak
/// ada "pulih" tanpa "putus" sebelumnya. Watchdog sendiri
/// sudah menahan deklarasi ~90 detik (3 probe gagal), jadi
/// jendela ini hanya memotong pengulangan antar-episode.
pub const NOTIFY_FLAP_COOLDOWN_SECS: u64 = 5 * 60;

/// Satu balloon tray upstream yang layak ditampilkan GUI.
/// Dibuat [`UpstreamNotifyTracker`] dari transisi watchdog;
/// GUI hanya memilih teks i18n per varian. Serialize: notifikasi
/// ikut snapshot pipe service -> GUI klien (fitur 6).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UpstreamNotification {
    /// Baru dinyatakan putus. `reconnecting` = asosiasi Wi-Fi
    /// ikut putus dan profil tersimpan dicoba disambung ulang;
    /// false = masih terasosiasi, menunggu gateway/DNS tanpa
    /// disconnect agresif (sesi voucher).
    Down { reconnecting: bool },
    /// Pulih sesudah episode yang dinotifikasi.
    Recovered,
    /// Eskalasi reboot otomatis terjadwal (30 detik, bisa
    /// dibatalkan `shutdown /a`).
    RebootScheduled,
    /// Eskalasi reboot jatuh tempo tapi ditahan config
    /// `auto_reboot` mati / cooldown anti-loop.
    RebootHeld,
    /// Sesi portal voucher terdeteksi logout (halaman status
    /// berubah jadi form login). Login otomatis dicoba
    /// sesudahnya bila kode voucher terisi.
    PortalLoggedOut,
    /// Login otomatis portal berhasil / sesi aktif lagi
    /// sesudah episode logout yang dinotifikasi.
    PortalRecovered,
    /// Login otomatis portal gagal (kode ditolak / portal
    /// tidak menjawab); dicoba lagi dengan backoff.
    PortalLoginFailed,
    /// Limit durasi YouTube satu perangkat tercapai: sesi
    /// penuh masuk jeda, atau kuota harian habis. Seluruh
    /// internet device di-pause + halaman istirahat.
    YoutubeLimitReached { device: String, quota: bool },
    /// Jeda/kuota limit YouTube selesai, akses pulih.
    YoutubeLimitRecovered { device: String },
}

/// Penentu murni balloon tray upstream: sekali per transisi,
/// tanpa spam reconnect berkala, dengan debounce flap.
/// `enabled` = config `notify_upstream`; `now_secs` jam
/// monotonik pemanggil (detik sejak service hidup), disuntik
/// supaya teruji tanpa tidur.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamNotifyTracker {
    /// Jangkar debounce: deklarasi putus terakhir yang
    /// dinotifikasi ATAU ditekan debounce.
    flap_anchor_secs: Option<u64>,
    episode_down_notified: bool,
    episode_reboot_notified: bool,
}

impl UpstreamNotifyTracker {
    /// Transisi dinyatakan putus (`WatchdogAction::DeclaredDown`).
    pub fn on_declared_down(
        &mut self,
        now_secs: u64,
        enabled: bool,
        reconnecting: bool,
    ) -> Option<UpstreamNotification> {
        self.episode_down_notified = false;
        self.episode_reboot_notified = false;
        if !enabled {
            return None;
        }
        if let Some(anchor) = self.flap_anchor_secs {
            if now_secs.saturating_sub(anchor) < NOTIFY_FLAP_COOLDOWN_SECS {
                // Flap berlanjut: jendela debounce diperpanjang
                // dari deklarasi ini, bukan dari notifikasi
                // pertama, supaya pasangan balloon tidak muncul
                // lagi tiap jendela lewat selagi link belum stabil.
                self.flap_anchor_secs = Some(now_secs);
                return None;
            }
        }
        self.flap_anchor_secs = Some(now_secs);
        self.episode_down_notified = true;
        Some(UpstreamNotification::Down { reconnecting })
    }

    /// Transisi pulih (`WatchdogAction::Recovered`). Hanya
    /// diballoon bila episode ini memang pernah dinotifikasi
    /// (putus atau eskalasi reboot), dan notifikasi masih
    /// aktif saat pulih.
    pub fn on_recovered(&mut self, enabled: bool) -> Option<UpstreamNotification> {
        let notified = self.episode_down_notified || self.episode_reboot_notified;
        self.episode_down_notified = false;
        self.episode_reboot_notified = false;
        if enabled && notified {
            Some(UpstreamNotification::Recovered)
        } else {
            None
        }
    }

    /// Eskalasi reboot (`WatchdogAction::RebootDue` sesudah
    /// keputusan config/cooldown service). Sekali per episode
    /// dan menembus debounce flap: reboot yang benar-benar
    /// terjadwal tidak boleh senyap hanya karena link sempat
    /// flap beberapa menit sebelumnya, dan ambangnya sendiri
    /// (~3 menit putus beruntun) sudah anti-spam.
    pub fn on_reboot_escalation(
        &mut self,
        enabled: bool,
        scheduled: bool,
    ) -> Option<UpstreamNotification> {
        if !enabled || self.episode_reboot_notified {
            return None;
        }
        self.episode_reboot_notified = true;
        Some(if scheduled {
            UpstreamNotification::RebootScheduled
        } else {
            UpstreamNotification::RebootHeld
        })
    }

    /// Episode berakhir tanpa pulih (Stop/adopsi state luar):
    /// lupakan tanda episode, tapi ingatan debounce flap
    /// dipertahankan.
    pub fn clear_episode(&mut self) {
        self.episode_down_notified = false;
        self.episode_reboot_notified = false;
    }

    /// Reset penuh saat Start/Stop: sesi hotspot baru mulai
    /// bersih, termasuk ingatan debounce.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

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
        // Cek ke-3 sesudah deklarasi = ambang reboot ~3 menit
        // total putus; eskalasi mendahului reconnect berikutnya.
        assert_eq!(w.observe(false), WatchdogAction::RebootDue);
        assert_eq!(w.observe(false), WatchdogAction::None);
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
        let out = "    Name                   : Wi-Fi\n    SSID                   : RANS VOUCHER\n    Profile                : RANS VOUCHER\n    State                  : connected\n";
        assert_eq!(parse_wlan_profile(out).as_deref(), Some("RANS VOUCHER"));
        assert_eq!(parse_wlan_profile("    State : disconnected\n"), None);
        assert_eq!(parse_wlan_profile("    Profile : \n"), None);
    }

    #[test]
    fn reboot_due_once_after_down_threshold() {
        // Ambang Syahril: total ~3 menit putus (deklarasi
        // FAIL_THRESHOLD cek + REBOOT_AFTER_DOWN_CHECKS cek,
        // cek tiap 30 detik, + shutdown 30 detik).
        assert_eq!(REBOOT_AFTER_DOWN_CHECKS, 3);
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
    fn notify_down_once_then_recovered_once() {
        let mut t = UpstreamNotifyTracker::default();
        assert_eq!(
            t.on_declared_down(1_000, true, true),
            Some(UpstreamNotification::Down { reconnecting: true })
        );
        // Reconnect berkala selama putus bukan notifikasi:
        // tidak ada API untuk itu, dan pulih hanya sekali.
        assert_eq!(t.on_recovered(true), Some(UpstreamNotification::Recovered));
        assert_eq!(t.on_recovered(true), None);
    }

    #[test]
    fn notify_flap_suppresses_repeat_pair_within_cooldown() {
        let mut t = UpstreamNotifyTracker::default();
        assert!(t.on_declared_down(0, true, false).is_some());
        assert_eq!(t.on_recovered(true), Some(UpstreamNotification::Recovered));
        // Putus lagi 2 menit kemudian: pasangan putus+pulih
        // ditekan seluruhnya, bukan pulih yatim.
        assert_eq!(t.on_declared_down(120, true, false), None);
        assert_eq!(t.on_recovered(true), None);
        // Deklarasi yang ditekan memperpanjang debounce: 5
        // menit sesudah notifikasi pertama tapi baru 3 menit
        // sesudah flap terakhir tetap ditekan.
        assert_eq!(
            t.on_declared_down(NOTIFY_FLAP_COOLDOWN_SECS, true, false),
            None
        );
        assert_eq!(t.on_recovered(true), None);
        // Stabil melewati cooldown dari flap terakhir:
        // episode baru dilaporkan lagi.
        assert_eq!(
            t.on_declared_down(
                NOTIFY_FLAP_COOLDOWN_SECS * 2,
                true,
                false
            ),
            Some(UpstreamNotification::Down { reconnecting: false })
        );
        assert_eq!(t.on_recovered(true), Some(UpstreamNotification::Recovered));
    }

    #[test]
    fn notify_disabled_never_emits_and_no_orphan_recovery() {
        let mut t = UpstreamNotifyTracker::default();
        assert_eq!(t.on_declared_down(0, false, true), None);
        // Diaktifkan di tengah episode: pulihnya tetap senyap
        // karena putusnya tidak pernah dinotifikasi.
        assert_eq!(t.on_recovered(true), None);
        // Dimatikan sebelum pulih: pulih juga senyap.
        assert!(t.on_declared_down(10_000, true, true).is_some());
        assert_eq!(t.on_recovered(false), None);
        assert_eq!(t.on_reboot_escalation(false, true), None);
    }

    #[test]
    fn notify_reboot_escalation_distinct_once_and_bypasses_flap() {
        let mut t = UpstreamNotifyTracker::default();
        assert!(t.on_declared_down(0, true, false).is_some());
        assert_eq!(t.on_recovered(true), Some(UpstreamNotification::Recovered));
        // Episode flap: putus ditekan, tapi eskalasi reboot
        // Eskalasi reboot kemudian tetap dilaporkan, sekali saja.
        assert_eq!(t.on_declared_down(120, true, false), None);
        assert_eq!(
            t.on_reboot_escalation(true, false),
            Some(UpstreamNotification::RebootHeld)
        );
        assert_eq!(t.on_reboot_escalation(true, true), None);
        // Pulih sesudah eskalasi tetap menutup episode walau
        // putusnya ditekan debounce.
        assert_eq!(t.on_recovered(true), Some(UpstreamNotification::Recovered));
        // Episode berikutnya boleh eskalasi terjadwal lagi.
        assert!(t.on_declared_down(10_000, true, true).is_some());
        assert_eq!(
            t.on_reboot_escalation(true, true),
            Some(UpstreamNotification::RebootScheduled)
        );
    }

    #[test]
    fn notify_reset_and_clear_episode() {
        let mut t = UpstreamNotifyTracker::default();
        assert!(t.on_declared_down(0, true, true).is_some());
        // Stop di tengah episode: tidak ada pulih yatim, tapi
        // debounce flap masih ingat notifikasi terakhir.
        t.clear_episode();
        assert_eq!(t.on_recovered(true), None);
        assert_eq!(t.on_declared_down(60, true, true), None);
        // Reset penuh (Start sesi baru) membersihkan debounce.
        t.reset();
        assert!(t.on_declared_down(60, true, true).is_some());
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
