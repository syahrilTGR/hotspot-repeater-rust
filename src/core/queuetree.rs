//! Queue tree ala MikroTik HTB: kelas trafik berprioritas
//! (video call > game > browsing > YouTube > unduhan) berbagi total
//! bandwidth per arah. Tiap kelas punya jaminan (share % dari
//! total) dan boleh meminjam sisa total; peminjaman kelas
//! rendah dibatasi cadangan token untuk kelas lebih tinggi,
//! jadi unduhan yang membanjir tidak menghabiskan jatah call.
//! Saat sepi satu kelas boleh memakai seluruh total.
//! Default mati: perilaku lama tidak berubah.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficClass {
    Call,
    Game,
    Browsing,
    Youtube,
    Download,
}

impl TrafficClass {
    pub const ALL: [TrafficClass; 5] = [
        TrafficClass::Call,
        TrafficClass::Game,
        TrafficClass::Browsing,
        TrafficClass::Youtube,
        TrafficClass::Download,
    ];
    pub fn index(self) -> usize {
        match self {
            TrafficClass::Call => 0,
            TrafficClass::Game => 1,
            TrafficClass::Browsing => 2,
            TrafficClass::Youtube => 3,
            TrafficClass::Download => 4,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            TrafficClass::Call => "call",
            TrafficClass::Game => "game",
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
            TrafficClass::Game => 0.05,
            TrafficClass::Browsing => 0.15,
            TrafficClass::Youtube => 0.40,
            TrafficClass::Download => 0.60,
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

/// Domain game online yang dikenal (Mobile Legends,
/// PUBG, Free Fire, Valorant, dan sejenisnya).
fn is_game_domain(host: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "mobilelegends", "moonton", "pubg", "garena",
        "freefire", "riotgames", "valorant", "levelinfinite",
        "tencentgames", "hoyoverse", "mihoyo", "roblox.com",
        "minecraft.net", "battle.net", "blizzard.com",
        "callofduty.com", "ea.com", "ubisoft.com",
    ];
    NEEDLES.iter().any(|n| host.contains(n))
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
    if is_game_domain(&host) {
        return Some(TrafficClass::Game);
    }
    if is_download_domain(&host) {
        return Some(TrafficClass::Download);
    }
    None
}

/// Klasifikasi dari protokol + port remote (server).
/// UDP 3478/5349 STUN/TURN, 5060 SIP, rentang RTP WebRTC
/// 16384-32767 = call; port game dikenal (Valorant/PUBG
/// 7000-8000, Steam/Source 27015-27036, Unreal 7777-7787,
/// CoD/Xbox 3074, Battle.net 6112-6119, Minecraft Bedrock
/// 19132-19133) = game, dicek sebelum rentang RTP;
/// torrent 6881-6889 = unduhan; sisanya browsing.
pub fn classify_port(proto: u8, remote_port: u16) -> TrafficClass {
    // ICMP (ping) dan DNS eksternal: prioritas call agar
    // ping/resolusi tidak antre di belakang trafik bulk.
    if proto == 1 || remote_port == 53 {
        return TrafficClass::Call;
    }
    // Port call eksplisit sebelum rentang game ML
    // (5060/5061 SIP di tengah rentang 5000-5700).
    if proto == 17 && matches!(remote_port, 3478 | 5349 | 5060 | 5061) {
        return TrafficClass::Call;
    }
    // Mobile Legends (daftar komunitas, belum resmi):
    // TCP+UDP 5000-5059, 5062-5700, 9000-9010, 10003;
    // UDP 4001-4009, 8001, 8130, 9120, 9992; TCP 9443.
    // Rentang 30000-30900 sengaja tidak ditambah: menelan
    // RTP WebRTC (tetap Call di bawah).
    if matches!(remote_port,
        5000..=5059 | 5062..=5700 | 9000..=9010 | 10003)
        && matches!(proto, 6 | 17)
    {
        return TrafficClass::Game;
    }
    if proto == 17 {
        match remote_port {
            3074 | 3724 | 4001..=4009 | 6112..=6119
            | 7000..=8000 | 8001 | 8130 | 9120 | 9992
            | 19132..=19133 | 25565
            | 27015..=27036 => return TrafficClass::Game,
            16384..=32767 => return TrafficClass::Call,
            6881..=6889 => return TrafficClass::Download,
            _ => {}
        }
    }
    if proto == 6 {
        match remote_port {
            3724 | 6112..=6119 | 9443 | 25565
            | 27015..=27036 => return TrafficClass::Game,
            6881..=6889 => return TrafficClass::Download,
            _ => {}
        }
    }
    TrafficClass::Browsing
}

fn default_true() -> bool { true }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueTree {
    pub enabled: bool,
    /// Total bandwidth per arah (kbps) yang dibagi kelas.
    pub total_kbps: u32,
    /// Jaminan share % total per kelas; jumlah <= 100.
    pub call_share_pct: u32,
    /// Config lama tanpa field ini = 0 (tetap sah, jumlah
    /// share lama tidak berubah); migrasi config file lama
    /// menyeimbangkan ulang ke default baru.
    #[serde(default)]
    pub game_share_pct: u32,
    pub browsing_share_pct: u32,
    pub youtube_share_pct: u32,
    pub download_share_pct: u32,
    /// PCQ ala MikroTik: bagi rata jaminan kelas bulk
    /// (browsing/YouTube/unduhan) antar klien aktif.
    /// Config lama tanpa field ini = nyala.
    #[serde(default = "default_true")]
    pub pcq_enabled: bool,
}

impl Default for QueueTree {
    fn default() -> Self {
        Self {
            enabled: false,
            total_kbps: 10000,
            call_share_pct: 25,
            game_share_pct: 15,
            browsing_share_pct: 25,
            youtube_share_pct: 20,
            download_share_pct: 15,
            pcq_enabled: true,
        }
    }
}

impl QueueTree {
    pub fn share_pct(&self, class: TrafficClass) -> u32 {
        match class {
            TrafficClass::Call => self.call_share_pct,
            TrafficClass::Game => self.game_share_pct,
            TrafficClass::Browsing => self.browsing_share_pct,
            TrafficClass::Youtube => self.youtube_share_pct,
            TrafficClass::Download => self.download_share_pct,
        }
    }
    /// Config file lama (sebelum kelas game): seimbangkan
    /// ulang share ke default baru, enabled/total tetap.
    pub fn migrate_legacy_shares(&mut self) {
        let d = QueueTree::default();
        self.call_share_pct = d.call_share_pct;
        self.game_share_pct = d.game_share_pct;
        self.browsing_share_pct = d.browsing_share_pct;
        self.youtube_share_pct = d.youtube_share_pct;
        self.download_share_pct = d.download_share_pct;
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
            + self.game_share_pct
            + self.browsing_share_pct
            + self.youtube_share_pct
            + self.download_share_pct;
        if sum > 100 {
            return Err(format!(
                "queue tree share call+game+browsing+youtube+download harus <= 100%, bukan {sum}%"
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

/// Counter kumulatif satu kelas satu arah sejak runtime
/// mulai: paket/byte yang lolos queue tree dan yang
/// ditahan (dibuang policer). Dihitung juga saat queue
/// tree mati (semua lolos, ditahan 0) supaya klasifikasi
/// trafik tetap terbukti dari angka, bukan cuma config.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassCounter {
    pub packets: u64,
    pub bytes: u64,
    pub held_packets: u64,
    pub held_bytes: u64,
}

/// Counter queue tree dua arah untuk API status + GUI.
/// Kumulatif sejak runtime Router mulai; ganti config
/// queue tree tidak meresetnya.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueCounters {
    pub enabled: bool,
    pub upload: [ClassCounter; 5],
    pub download: [ClassCounter; 5],
}

impl QueueCounters {
    pub fn class(&self, class: TrafficClass) -> (ClassCounter, ClassCounter) {
        (
            self.upload[class.index()],
            self.download[class.index()],
        )
    }
    /// Total byte lolos + ditahan semua kelas dua arah.
    pub fn total_held_bytes(&self) -> u64 {
        self.upload
            .iter()
            .chain(self.download.iter())
            .map(|c| c.held_bytes)
            .sum()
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

struct SubBucket {
    bucket: Bucket,
    last_seen: Instant,
}

/// HTB satu arah: parent total + bucket jaminan per kelas.
pub struct QueueTreeLimiter {
    config: QueueTree,
    parent: Option<Bucket>,
    classes: [Option<Bucket>; 5],
    counters: [ClassCounter; 5],
    /// PCQ: sub-bucket per (kelas bulk, IP klien).
    sub: HashMap<(usize, Ipv4Addr), SubBucket>,
}

impl Default for QueueTreeLimiter {
    fn default() -> Self {
        Self::new(QueueTree::default())
    }
}

impl QueueTreeLimiter {
    pub fn new(config: QueueTree) -> Self {
        Self {
            config,
            parent: None,
            classes: [None; 5],
            counters: [ClassCounter::default(); 5],
            sub: HashMap::new(),
        }
    }
    pub fn counters(&self) -> [ClassCounter; 5] {
        self.counters
    }
    pub fn enabled(&self) -> bool {
        self.config.enabled
    }
    pub fn set_config(&mut self, config: QueueTree) {
        self.config = if config.validate().is_ok() {
            config
        } else {
            QueueTree::default()
        };
        self.parent = None;
        self.classes = [None; 5];
        self.sub.clear();
    }
    #[cfg(test)]
    pub fn config(&self) -> QueueTree {
        self.config
    }
    fn capacity(rate_bytes: f64) -> f64 {
        // Burst 50 ms (di bawah default MikroTik HTB 100 ms):
        // bottleneck radio tunggal + upstream voucher, burst
        // besar mengisi buffer radio dan paket game kecil
        // antre di belakangnya. Lantai 6 KiB >= 4 paket MTU.
        (rate_bytes * 0.05).clamp(6144.0, 65536.0)
    }
    /// Paket `len` byte kelas `class` boleh lewat?
    /// Jaminan kelas selalu boleh (parent boleh utang),
    /// pinjaman di atas jaminan hanya dari surplus parent
    /// di atas cadangan kelas lebih tinggi.
    pub fn allow(&mut self, class: TrafficClass, len: usize, now: Instant) -> bool {
        self.allow_client(class, len, now, None)
    }
    /// Seperti `allow`, plus PCQ per klien untuk kelas
    /// bulk bila `client` diketahui: jaminan kelas dibagi
    /// rata antar klien aktif (terlihat <=5 dtk) di kelas
    /// itu. Sendirian / pcq mati / call-game / client
    /// None = perilaku lama persis. Token sub-bucket
    /// dibebankan hanya bila paket lolos akhir.
    pub fn allow_client(
        &mut self,
        class: TrafficClass,
        len: usize,
        now: Instant,
        client: Option<Ipv4Addr>,
    ) -> bool {
        let pcq_key = if self.config.enabled
            && self.config.pcq_enabled
            && matches!(class,
                TrafficClass::Browsing
                | TrafficClass::Youtube
                | TrafficClass::Download)
        {
            client.map(|ip| (class.index(), ip))
        } else {
            None
        };
        let mut pcq_rate_cap: Option<(f64, f64)> = None;
        if let Some(key) = pcq_key {
            self.sub.retain(|_, v| {
                now.saturating_duration_since(v.last_seen).as_secs() <= 60
            });
            let total_bytes = self.config.total_kbps as f64 * 1000.0 / 8.0;
            let guarantee = total_bytes
                * self.config.share_pct(class) as f64 / 100.0;
            let cap0 = Self::capacity(guarantee.max(1.0));
            let entry = self.sub.entry(key).or_insert_with(|| SubBucket {
                bucket: Bucket::new(cap0, now),
                last_seen: now,
            });
            entry.last_seen = now;
            let active = self.sub.iter()
                .filter(|((idx, _), v)| *idx == key.0
                    && now.saturating_duration_since(v.last_seen)
                        .as_secs() <= 5)
                .count();
            if active >= 2 {
                let rate = guarantee / active as f64;
                let cap = Self::capacity(rate.max(1.0));
                let entry = self.sub.get_mut(&key).unwrap();
                entry.bucket.refill(rate, cap, now);
                if entry.bucket.tokens < len as f64
                    && entry.bucket.tokens < cap
                {
                    let counter = &mut self.counters[class.index()];
                    counter.held_packets += 1;
                    counter.held_bytes += len as u64;
                    return false;
                }
                pcq_rate_cap = Some((rate, cap));
            }
        }
        let allowed = self.allow_inner(class, len, now);
        if allowed {
            if let (Some(key), Some(_)) = (pcq_key, pcq_rate_cap) {
                if let Some(entry) = self.sub.get_mut(&key) {
                    entry.bucket.tokens -= len as f64;
                }
            }
        }
        let counter = &mut self.counters[class.index()];
        if allowed {
            counter.packets += 1;
            counter.bytes += len as u64;
        } else {
            counter.held_packets += 1;
            counter.held_bytes += len as u64;
        }
        allowed
    }
    fn allow_inner(&mut self, class: TrafficClass, len: usize, now: Instant) -> bool {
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
        // Prioritas paket kecil call/game: selalu lolos
        // selama utang parent belum sedalam satu bucket
        // parent penuh. Paket besar kelas yang sama tetap
        // jalur normal di bawah.
        if matches!(class, TrafficClass::Call | TrafficClass::Game) && len <= 512.0 {
            let parent = self.parent.as_mut().unwrap();
            if parent.tokens - len >= -parent_cap {
                parent.tokens -= len;
                bucket.tokens -= len;
                return true;
            }
            return false;
        }
        // Pinjam surplus: parent harus tetap menyisakan
        // cadangan untuk kelas berprioritas lebih tinggi.
        // Paket download kecil (ACK) boleh sampai cadangan
        // lama 0,45 agar TCP tidak kolaps; paket penuh
        // ditolak lebih awal (cadangan 0,60).
        let reserve_frac = if class == TrafficClass::Download && len <= 200.0 {
            0.45
        } else {
            class.borrow_reserve()
        };
        let reserve = parent_cap * reserve_frac;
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
        // Config lama tanpa game_share_pct tetap sah.
        let legacy: QueueTree = serde_json::from_str(
            r#"{"enabled":true,"total_kbps":10000,"call_share_pct":30,"browsing_share_pct":30,"youtube_share_pct":25,"download_share_pct":15}"#,
        ).unwrap();
        assert_eq!(legacy.game_share_pct, 0);
        assert!(legacy.validate().is_ok());
        let mut migrated = legacy;
        migrated.migrate_legacy_shares();
        assert!(migrated.enabled && migrated.total_kbps == 10000);
        assert_eq!(migrated.game_share_pct, 15);
        assert!(migrated.validate().is_ok());
    }

    #[test]
    fn classify_domain_and_port() {
        assert_eq!(classify_domain("rr1---sn.googlevideo.com"), Some(TrafficClass::Youtube));
        assert_eq!(classify_domain("meet.google.com"), Some(TrafficClass::Call));
        assert_eq!(classify_domain("call.whatsapp.net"), Some(TrafficClass::Call));
        assert_eq!(classify_domain("download.microsoft.com"), Some(TrafficClass::Download));
        assert_eq!(classify_domain("example.com"), None);
        assert_eq!(classify_domain("sg.mobilelegends.com"), Some(TrafficClass::Game));
        assert_eq!(classify_domain("api.pubgmobile.com"), Some(TrafficClass::Game));
        assert_eq!(classify_domain("freefiremobile.com"), Some(TrafficClass::Game));
        assert_eq!(classify_domain("auth.riotgames.com"), Some(TrafficClass::Game));
        assert_eq!(classify_port(17, 7500), TrafficClass::Game);
        assert_eq!(classify_port(17, 27015), TrafficClass::Game);
        assert_eq!(classify_port(17, 3074), TrafficClass::Game);
        assert_eq!(classify_port(17, 3478), TrafficClass::Call);
        assert_eq!(classify_port(17, 20000), TrafficClass::Call);
        assert_eq!(classify_port(6, 6881), TrafficClass::Download);
        assert_eq!(classify_port(6, 443), TrafficClass::Browsing);
        // Port ML sempit + ICMP/DNS prioritas (plan PCQ).
        assert_eq!(classify_port(17, 5100), TrafficClass::Game);
        assert_eq!(classify_port(6, 5100), TrafficClass::Game);
        assert_eq!(classify_port(17, 5060), TrafficClass::Call);
        assert_eq!(classify_port(17, 9010), TrafficClass::Game);
        assert_eq!(classify_port(6, 9443), TrafficClass::Game);
        assert_eq!(classify_port(17, 53), TrafficClass::Call);
        assert_eq!(classify_port(6, 53), TrafficClass::Call);
        assert_eq!(classify_port(1, 0), TrafficClass::Call);
        assert_eq!(classify_port(17, 30000), TrafficClass::Call);
    }

    #[test]
    fn pcq_bulk_fair_between_clients() {
        use std::net::Ipv4Addr;
        let a = Ipv4Addr::new(192,168,50,10);
        let b = Ipv4Addr::new(192,168,50,11);
        let t0 = Instant::now();
        // Config lama tanpa pcq_enabled = true.
        let legacy: QueueTree = serde_json::from_str(
            r#"{"enabled":true,"total_kbps":8000,"call_share_pct":25,"game_share_pct":25,"browsing_share_pct":20,"youtube_share_pct":20,"download_share_pct":10}"#).unwrap();
        assert!(legacy.pcq_enabled);
        // Dua klien youtube: A banjir sampai ditahan, B tetap lolos.
        let mut q = QueueTreeLimiter::new(shares_25_25_20_20_10(8000));
        assert!(q.allow_client(TrafficClass::Youtube, 1500, t0, Some(b)));
        let mut a_held = false;
        for _ in 0..200 {
            if !q.allow_client(TrafficClass::Youtube, 1500, t0, Some(a)) { a_held = true; }
        }
        assert!(a_held);
        assert!(q.allow_client(TrafficClass::Youtube, 1500, t0, Some(b)));
        // Sendirian pinjam di atas jaminan: burst > cap PCQ.
        let mut solo = QueueTreeLimiter::new(shares_25_25_20_20_10(8000));
        let mut passed = 0usize;
        for _ in 0..200 {
            if solo.allow_client(TrafficClass::Youtube, 1500, t0, Some(a)) { passed += 1500; }
        }
        assert!(passed > 6144, "passed={passed}");
        // Game dua klien bebas PCQ: paket kecil prioritas lolos.
        let mut g = QueueTreeLimiter::new(shares_25_25_20_20_10(8000));
        for _ in 0..50 {
            assert!(g.allow_client(TrafficClass::Game, 300, t0, Some(a)));
            assert!(g.allow_client(TrafficClass::Game, 300, t0, Some(b)));
        }
        // pcq_enabled=false: perilaku lama, A banjir tidak
        // menahan B lewat sub-bucket (B lolos jaminan kelas
        // sesudah refill singkat sama seperti tanpa PCQ).
        let mut off_cfg = shares_25_25_20_20_10(8000);
        off_cfg.pcq_enabled = false;
        let mut off = QueueTreeLimiter::new(off_cfg);
        assert!(off.allow_client(TrafficClass::Youtube, 1500, t0, Some(b)));
        for _ in 0..200 { let _ = off.allow_client(TrafficClass::Youtube, 1500, t0, Some(a)); }
        assert!(off.allow_client(TrafficClass::Youtube, 1500,
            t0 + Duration::from_millis(500), Some(b)));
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
        assert!(q.allow(TrafficClass::Game, 500, t0));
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
        // Burst awal = bucket jaminan lantai 6 KiB (burst
        // 50 ms sejak desain policer 2 Jan 2027, sebelumnya
        // 0,25 detik); pinjaman sesudahnya dibatasi
        // cadangan download 0,60 parent.
        assert!(first >= 6000, "first={first}");
        let t1 = t0 + Duration::from_secs(1);
        let mut second = 0usize;
        for _ in 0..200 {
            if q.allow(TrafficClass::Download, 1000, t1) {
                second += 1000;
            }
        }
        assert!(second >= 6000, "second={second}");
    }

    #[test]
    fn counters_track_passed_and_held_per_class() {
        // Mati: semua lolos terhitung, ditahan 0.
        let mut off = QueueTreeLimiter::default();
        let t0 = Instant::now();
        assert!(off.allow(TrafficClass::Game, 500, t0));
        assert!(off.allow(TrafficClass::Game, 300, t0));
        let game = off.counters()[TrafficClass::Game.index()];
        assert_eq!((game.packets, game.bytes), (2, 800));
        assert_eq!((game.held_packets, game.held_bytes), (0, 0));
        assert!(!off.enabled());

        // Nyala: banjir unduhan sebagian ditahan, call lolos;
        // counter per kelas terpisah dan tidak reset oleh
        // set_config.
        let mut q = QueueTreeLimiter::new(enabled(800));
        let mut passed = 0u64;
        let mut held = 0u64;
        for _ in 0..200 {
            if q.allow(TrafficClass::Download, 1500, t0) {
                passed += 1;
            } else {
                held += 1;
            }
        }
        assert!(passed > 0 && held > 0);
        assert!(q.allow(TrafficClass::Call, 1500, t0));
        let dl = q.counters()[TrafficClass::Download.index()];
        assert_eq!(dl.packets, passed);
        assert_eq!(dl.bytes, passed * 1500);
        assert_eq!(dl.held_packets, held);
        assert_eq!(dl.held_bytes, held * 1500);
        let call = q.counters()[TrafficClass::Call.index()];
        assert_eq!((call.packets, call.bytes, call.held_packets), (1, 1500, 0));
        q.set_config(enabled(10000));
        assert_eq!(q.counters()[TrafficClass::Download.index()], dl);
        assert!(q.enabled());
    }

    fn shares_25_25_20_20_10(total_kbps: u32) -> QueueTree {
        QueueTree {
            enabled: true,
            total_kbps,
            call_share_pct: 25,
            game_share_pct: 25,
            browsing_share_pct: 20,
            youtube_share_pct: 20,
            download_share_pct: 10,
            pcq_enabled: true,
        }
    }

    #[test]
    fn burst_parent_50ms_at_8000kbps() {
        // Bucket parent 50 ms dari 8000 kbps = 50 KB, bukan
        // 250 KB (0,25 detik) seperti sebelumnya.
        assert_eq!(QueueTreeLimiter::capacity(1_000_000.0), 50_000.0);
        assert_eq!(QueueTreeLimiter::capacity(1.0), 6144.0);
        assert_eq!(QueueTreeLimiter::capacity(100_000_000.0), 65536.0);
        let mut q = QueueTreeLimiter::new(shares_25_25_20_20_10(8000));
        let t0 = Instant::now();
        let mut passed = 0usize;
        for _ in 0..200 {
            if q.allow(TrafficClass::Download, 1500, t0) {
                passed += 1500;
            }
        }
        assert!(passed > 0 && passed <= 50_000 + 1500, "passed={passed}");
    }

    #[test]
    fn small_game_packet_priority_over_parent_debt() {
        let mut q = QueueTreeLimiter::new(shares_25_25_20_20_10(8000));
        let t0 = Instant::now();
        assert!(q.allow(TrafficClass::Game, 100, t0));
        assert!(q.allow(TrafficClass::Call, 100, t0));
        assert!(q.allow(TrafficClass::Browsing, 100, t0));
        // Parent utang dalam, bucket kelas kosong: paket game
        // kecil tetap lolos, paket game besar tidak prioritas.
        q.parent.as_mut().unwrap().tokens = -40_000.0;
        for class in [TrafficClass::Game, TrafficClass::Call, TrafficClass::Browsing] {
            q.classes[class.index()].as_mut().unwrap().tokens = 0.0;
        }
        assert!(q.allow(TrafficClass::Game, 300, t0));
        assert!(!q.allow(TrafficClass::Game, 1500, t0));
        assert!(q.allow(TrafficClass::Call, 512, t0));
        assert!(!q.allow(TrafficClass::Browsing, 300, t0));
    }

    #[test]
    fn small_game_flood_held_at_parent_debt_floor() {
        let mut q = QueueTreeLimiter::new(shares_25_25_20_20_10(8000));
        let t0 = Instant::now();
        assert!(q.allow(TrafficClass::Game, 100, t0));
        q.parent.as_mut().unwrap().tokens = -49_000.0;
        q.classes[TrafficClass::Game.index()].as_mut().unwrap().tokens = 0.0;
        // Lantai utang = -parent_cap (-50_000): satu paket
        // 512 lolos, berikutnya ditahan.
        assert!(q.allow(TrafficClass::Game, 512, t0));
        assert!(!q.allow(TrafficClass::Game, 512, t0));
    }

    #[test]
    fn download_full_packet_early_drop_small_ack_passes() {
        assert_eq!(TrafficClass::Youtube.borrow_reserve(), 0.40);
        assert_eq!(TrafficClass::Download.borrow_reserve(), 0.60);
        let mut q = QueueTreeLimiter::new(shares_25_25_20_20_10(8000));
        let t0 = Instant::now();
        assert!(q.allow(TrafficClass::Download, 100, t0));
        // Token parent sama: paket penuh ditolak lebih awal
        // (cadangan 0,60), ACK kecil boleh sampai 0,45.
        q.parent.as_mut().unwrap().tokens = 31_000.0;
        q.classes[TrafficClass::Download.index()].as_mut().unwrap().tokens = 0.0;
        assert!(!q.allow(TrafficClass::Download, 1500, t0));
        assert!(q.allow(TrafficClass::Download, 100, t0));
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
