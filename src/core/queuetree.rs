//! Queue tree ala MikroTik HTB: kelas trafik berprioritas
//! (video call > browsing > YouTube > unduhan) berbagi total
//! bandwidth per arah. Tiap kelas punya jaminan (share % dari
//! total) dan boleh meminjam sisa total; peminjaman kelas
//! rendah dibatasi cadangan token untuk kelas lebih tinggi,
//! jadi unduhan yang membanjir tidak menghabiskan jatah call.
//! Saat sepi satu kelas boleh memakai seluruh total.
//! Default mati: perilaku lama tidak berubah.

use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficClass {
    Call,
    Browsing,
    Youtube,
    Download,
}

impl TrafficClass {
    pub const ALL: [TrafficClass; 4] = [
        TrafficClass::Call,
        TrafficClass::Browsing,
        TrafficClass::Youtube,
        TrafficClass::Download,
    ];
    pub fn index(self) -> usize {
        match self {
            TrafficClass::Call => 0,
            TrafficClass::Browsing => 1,
            TrafficClass::Youtube => 2,
            TrafficClass::Download => 3,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            TrafficClass::Call => "call",
            TrafficClass::Browsing => "browsing",
            TrafficClass::Youtube => "youtube",
            TrafficClass::Download => "download",
        }
    }
    /// Fraksi kapasitas parent yang dicadangkan untuk kelas
    /// lebih tinggi saat kelas ini meminjam di atas jaminannya.
    fn borrow_reserve(self) -> f64 {
        match self {
            TrafficClass::Call => 0.0,
            TrafficClass::Browsing => 0.10,
            TrafficClass::Youtube => 0.25,
            TrafficClass::Download => 0.40,
        }
    }
}

/// Domain video call / real-time yang dikenal.
fn is_call_domain(host: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "meet.google.com",
        "zoom.us",
        "teams.microsoft.com",
        "skype.com",
        "whatsapp.net",
        "whatsapp.com",
        "telegram.org",
        "discord.com",
        "discord.gg",
        "webex.com",
        "gotomeeting.com",
    ];
    SUFFIXES
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

/// Domain unduhan/update besar yang dikenal.
fn is_download_domain(host: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "download.",
        "downloads.",
        "update.",
        "updates.",
        "windowsupdate.com",
        "steamcontent.com",
        "steampowered.com",
        "epicgames.com",
        "play.googleapis.com",
        "dl.google.com",
        "android.clients.google.com",
    ];
    NEEDLES.iter().any(|n| host.contains(n))
}

/// Klasifikasi dari nama domain (DNS query / SNI TLS).
/// `None` = tidak dikenal, pemanggil jatuh ke port/flow.
pub fn classify_domain(host: &str) -> Option<TrafficClass> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if super::ytlimit::is_youtube_domain(&host) {
        return Some(TrafficClass::Youtube);
    }
    if is_call_domain(&host) {
        return Some(TrafficClass::Call);
    }
    if is_download_domain(&host) {
        return Some(TrafficClass::Download);
    }
    None
}

/// Klasifikasi dari protokol + port remote (server).
/// UDP 3478/5349 STUN/TURN, 5060 SIP, rentang RTP WebRTC
/// 16384-32767 = call; torrent 6881-6889 = unduhan;
/// sisanya browsing (default TCP 80/443 dan lain-lain).
pub fn classify_port(proto: u8, remote_port: u16) -> TrafficClass {
    if proto == 17 {
        match remote_port {
            3478 | 5349 | 5060 | 5061 => return TrafficClass::Call,
            16384..=32767 => return TrafficClass::Call,
            6881..=6889 => return TrafficClass::Download,
            _ => {}
        }
    }
    if proto == 6 && (6881..=6889).contains(&remote_port) {
        return TrafficClass::Download;
    }
    TrafficClass::Browsing
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueTree {
    pub enabled: bool,
    /// Total bandwidth per arah (kbps) yang dibagi kelas.
    pub total_kbps: u32,
    /// Jaminan share % total per kelas; jumlah <= 100.
    pub call_share_pct: u32,
    pub browsing_share_pct: u32,
    pub youtube_share_pct: u32,
    pub download_share_pct: u32,
}

impl Default for QueueTree {
    fn default() -> Self {
        Self {
            enabled: false,
            total_kbps: 10000,
            call_share_pct: 30,
            browsing_share_pct: 30,
            youtube_share_pct: 25,
            download_share_pct: 15,
        }
    }
}

impl QueueTree {
    pub fn share_pct(&self, class: TrafficClass) -> u32 {
        match class {
            TrafficClass::Call => self.call_share_pct,
            TrafficClass::Browsing => self.browsing_share_pct,
            TrafficClass::Youtube => self.youtube_share_pct,
            TrafficClass::Download => self.download_share_pct,
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled
            && !(super::config::BANDWIDTH_MIN_KBPS..=super::config::BANDWIDTH_MAX_KBPS)
                .contains(&self.total_kbps)
        {
            return Err(format!(
                "queue tree total harus {}..{} kbps, bukan {}",
                super::config::BANDWIDTH_MIN_KBPS,
                super::config::BANDWIDTH_MAX_KBPS,
                self.total_kbps
            ));
        }
        let sum = self.call_share_pct
            + self.browsing_share_pct
            + self.youtube_share_pct
            + self.download_share_pct;
        if sum > 100 {
            return Err(format!(
                "queue tree share call+browsing+youtube+download harus <= 100%, bukan {sum}%"
            ));
        }
        for class in TrafficClass::ALL {
            if self.share_pct(class) > 100 {
                return Err(format!("queue tree share {} > 100%", class.name()));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Self { tokens: capacity, last: now }
    }
    fn refill(&mut self, rate_bytes: f64, capacity: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * rate_bytes).min(capacity);
    }
}

/// HTB satu arah: parent total + bucket jaminan per kelas.
pub struct QueueTreeLimiter {
    config: QueueTree,
    parent: Option<Bucket>,
    classes: [Option<Bucket>; 4],
}

impl Default for QueueTreeLimiter {
    fn default() -> Self {
        Self::new(QueueTree::default())
    }
}

impl QueueTreeLimiter {
    pub fn new(config: QueueTree) -> Self {
        Self { config, parent: None, classes: [None; 4] }
    }
    pub fn set_config(&mut self, config: QueueTree) {
        self.config = if config.validate().is_ok() {
            config
        } else {
            QueueTree::default()
        };
        self.parent = None;
        self.classes = [None; 4];
    }
    #[cfg(test)]
    pub fn config(&self) -> QueueTree {
        self.config
    }
    fn capacity(rate_bytes: f64) -> f64 {
        (rate_bytes * 0.25).clamp(4096.0, 262144.0)
    }
    /// Paket `len` byte kelas `class` boleh lewat?
    /// Jaminan kelas selalu boleh (parent boleh utang),
    /// pinjaman di atas jaminan hanya dari surplus parent
    /// di atas cadangan kelas lebih tinggi.
    pub fn allow(&mut self, class: TrafficClass, len: usize, now: Instant) -> bool {
        if !self.config.enabled {
            return true;
        }
        let total_bytes = self.config.total_kbps as f64 * 1000.0 / 8.0;
        let parent_cap = Self::capacity(total_bytes);
        let parent = self.parent.get_or_insert_with(|| Bucket::new(parent_cap, now));
        parent.refill(total_bytes, parent_cap, now);
        let share = self.config.share_pct(class) as f64 / 100.0;
        let class_rate = total_bytes * share;
        let class_cap = Self::capacity(class_rate.max(1.0));
        let bucket = self.classes[class.index()]
            .get_or_insert_with(|| Bucket::new(class_cap, now));
        bucket.refill(class_rate, class_cap, now);
        let len = len as f64;
        if bucket.tokens >= len || bucket.tokens >= class_cap {
            bucket.tokens -= len;
            self.parent.as_mut().unwrap().tokens -= len;
            return true;
        }
        // Pinjam surplus: parent harus tetap menyisakan
        // cadangan untuk kelas berprioritas lebih tinggi.
        let reserve = parent_cap * class.borrow_reserve();
        let parent = self.parent.as_mut().unwrap();
        if parent.tokens - len >= reserve {
            parent.tokens -= len;
            bucket.tokens -= len;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn enabled(total_kbps: u32) -> QueueTree {
        QueueTree { enabled: true, total_kbps, ..QueueTree::default() }
    }

    #[test]
    fn default_off_and_validation() {
        let mut q = QueueTreeLimiter::default();
        let now = Instant::now();
        for _ in 0..1000 {
            assert!(q.allow(TrafficClass::Download, 1500, now));
        }
        assert!(enabled(10000).validate().is_ok());
        assert!(QueueTree { enabled: true, total_kbps: 10, ..Default::default() }
            .validate()
            .is_err());
        assert!(QueueTree { call_share_pct: 90, ..enabled(10000) }
            .validate()
            .is_err());
    }

    #[test]
    fn classify_domain_and_port() {
        assert_eq!(classify_domain("rr1---sn.googlevideo.com"), Some(TrafficClass::Youtube));
        assert_eq!(classify_domain("meet.google.com"), Some(TrafficClass::Call));
        assert_eq!(classify_domain("call.whatsapp.net"), Some(TrafficClass::Call));
        assert_eq!(classify_domain("download.microsoft.com"), Some(TrafficClass::Download));
        assert_eq!(classify_domain("example.com"), None);
        assert_eq!(classify_port(17, 3478), TrafficClass::Call);
        assert_eq!(classify_port(17, 20000), TrafficClass::Call);
        assert_eq!(classify_port(6, 6881), TrafficClass::Download);
        assert_eq!(classify_port(6, 443), TrafficClass::Browsing);
    }

    #[test]
    fn download_flood_leaves_reserve_for_call() {
        // Total 800 kbps = 100_000 B/s, parent cap 25_000.
        let mut q = QueueTreeLimiter::new(enabled(800));
        let t0 = Instant::now();
        // Banjiri unduhan sampai ditolak.
        let mut passed = 0usize;
        for _ in 0..200 {
            if q.allow(TrafficClass::Download, 1500, t0) {
                passed += 1500;
            }
        }
        assert!(passed > 0 && passed < 200 * 1500);
        // Cadangan + jaminan call: paket call tetap lewat
        // walau unduhan baru saja membanjir.
        assert!(q.allow(TrafficClass::Call, 1500, t0));
        assert!(q.allow(TrafficClass::Browsing, 1500, t0));
        // Unduhan tetap ditolak pada saat yang sama.
        assert!(!q.allow(TrafficClass::Download, 1500, t0));
    }

    #[test]
    fn single_class_borrows_full_total() {
        // Sendirian, unduhan meminjam di atas jaminan 15%:
        // sesudah 1 detik refill parent penuh lagi.
        let mut q = QueueTreeLimiter::new(enabled(800));
        let t0 = Instant::now();
        let mut first = 0usize;
        for _ in 0..200 {
            if q.allow(TrafficClass::Download, 1000, t0) {
                first += 1000;
            }
        }
        // Burst awal jauh di atas jaminan sesaat (15% cap).
        assert!(first >= 15000, "first={first}");
        let t1 = t0 + Duration::from_secs(1);
        let mut second = 0usize;
        for _ in 0..200 {
            if q.allow(TrafficClass::Download, 1000, t1) {
                second += 1000;
            }
        }
        assert!(second >= 15000, "second={second}");
    }

    #[test]
    fn guarantee_rate_refills() {
        let mut q = QueueTreeLimiter::new(enabled(800));
        let t0 = Instant::now();
        // Habiskan jaminan youtube (25% dari 100kB/s = 25kB/s,
        // cap 6250) + pinjaman sampai ditolak.
        for _ in 0..100 {
            let _ = q.allow(TrafficClass::Youtube, 1500, t0);
        }
        assert!(!q.allow(TrafficClass::Youtube, 1500, t0));
        // 200 ms kemudian jaminan terisi 5000 byte: lewat lagi.
        assert!(q.allow(
            TrafficClass::Youtube,
            1500,
            t0 + Duration::from_millis(200)
        ));
    }
}
