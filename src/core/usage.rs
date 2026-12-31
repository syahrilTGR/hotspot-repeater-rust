//! Riwayat pemakaian harian per perangkat (SQLite).
//!
//! Sumber angka: counter NAT per IP sesi berjalan
//! (`Nat::traffic_snapshot`), dipetakan ke MAC+hostname lewat
//! lease DHCP (`RouterRuntime::client_stats`). Counter sesi
//! kumulatif sejak runtime Start; modul ini mengubahnya jadi
//! delta per MAC per tanggal lokal lalu mengakumulasikannya ke
//! SQLite (`usage.db` di folder app-data, sebelah config.json).
//!
//! SQLite lewat rusqlite `bundled` (amalgamasi resmi
//! dikompilasi statis): tidak bergantung DLL sistem
//! (winsqlite3.dll tidak dijamin ada di semua edisi Windows)
//! dan tes Linux memakai SQLite asli yang sama. Satu baris
//! per (tanggal, MAC): 90 hari x belasan perangkat = ribuan
//! baris, jauh di bawah ukuran yang butuh indeks rumit.
//! Retensi dibatasi [`RETENTION_DAYS`] hari, di-prune saat
//! store dibuka service dan saat tanggal berganti.

use super::clients::format_mac;
use rusqlite::{params, Connection};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

/// Hari riwayat yang dipertahankan (termasuk hari ini).
pub const RETENTION_DAYS: i64 = 90;
/// Jeda flush delta pending ke SQLite selama hotspot jalan.
/// Snapshot service berjalan tiap 5 detik; menulis tiap
/// snapshot tidak perlu — 60 detik membatasi kehilangan data
/// saat proses mati mendadak tanpa membebani disk. Stop selalu
/// flush terakhir.
pub const FLUSH_INTERVAL_SECS: u64 = 60;

/// Tanggal lokal (tanpa jam/zona): kunci baris harian.
/// Aritmetika hari murni (algoritma civil Howard Hinnant)
/// supaya retensi/rollover teruji tanpa crate tanggal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalDate {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl LocalDate {
    pub fn new(year: i32, month: u32, day: u32) -> Option<Self> {
        if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// Parse "YYYY-MM-DD" (format kolom `date` di SQLite).
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('-');
        let year: i32 = parts.next()?.parse().ok()?;
        let month: u32 = parts.next()?.parse().ok()?;
        let day: u32 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Self::new(year, month, day)
    }

    /// Hari sejak 1970-01-01 (boleh negatif).
    pub fn to_days(self) -> i64 {
        let y = if self.month <= 2 { self.year - 1 } else { self.year } as i64;
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = ((self.month + 9) % 12) as i64;
        let doy = (153 * mp + 2) / 5 + self.day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146097 + doe - 719468
    }

    pub fn from_days(days: i64) -> Self {
        let z = days + 719468;
        let era = if z >= 0 { z } else { z - 146096 } / 146097;
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let year = if month <= 2 { y + 1 } else { y } as i32;
        Self { year, month, day }
    }

    pub fn add_days(self, days: i64) -> Self {
        Self::from_days(self.to_days() + days)
    }
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

impl fmt::Display for LocalDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Satu baris riwayat: total satu perangkat satu tanggal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyUsage {
    pub date: LocalDate,
    /// MAC format "AA-BB-CC-DD-EE-FF".
    pub mac: String,
    /// Snapshot hostname DHCP terakhir yang diketahui hari itu.
    pub hostname: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl DailyUsage {
    // Dipakai tes + pemanggil masa depan; GUI menampilkan
    // upload/download terpisah untuk baris harian.
    #[allow(dead_code)]
    pub fn total_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }
}

/// Total satu perangkat selama rentang hari (untuk tampilan
/// riwayat 7/30 hari): hostname snapshot terbaru di rentang.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceUsageTotal {
    pub mac: String,
    pub hostname: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl DeviceUsageTotal {
    pub fn total_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }
}

/// Delta byte satu perangkat satu tanggal, siap diakumulasi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageDelta {
    pub date: LocalDate,
    pub mac: [u8; 6],
    pub hostname: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Store SQLite riwayat. Satu koneksi, dimiliki thread service;
/// GUI membuka koneksi baca terpisah saat tombol Riwayat
/// diklik (WAL membuat baca tidak terhalang penulis).
pub struct UsageStore {
    conn: Connection,
}

impl UsageStore {
    /// Buka (buat bila belum ada) database di `path`, pasang
    /// skema. WAL + synchronous NORMAL: flush berkala murah,
    /// dan proses mati mendadak paling kehilangan flush
    /// terakhir, bukan merusak database.
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("gagal membuat folder {}: {e}", parent.display())
                })?;
            }
        }
        let conn = Connection::open(path).map_err(|e| {
            format!("gagal membuka database riwayat {}: {e}", path.display())
        })?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| format!("gagal mengatur busy_timeout riwayat: {e}"))?;
        // journal_mode mengembalikan baris hasil; execute_batch
        // menelan hasilnya. Database in-memory (tes) tetap
        // "memory", itu bukan error.
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS daily_usage (
                 date TEXT NOT NULL,
                 mac TEXT NOT NULL,
                 hostname TEXT,
                 upload_bytes INTEGER NOT NULL DEFAULT 0,
                 download_bytes INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (date, mac)
             );
             CREATE INDEX IF NOT EXISTS idx_daily_usage_date
                 ON daily_usage(date);",
        )
        .map_err(|e| format!("gagal menyiapkan skema riwayat: {e}"))?;
        Ok(Self { conn })
    }

    /// Akumulasikan delta dalam satu transaksi. Hostname
    /// snapshot hanya ditimpa bila delta membawa hostname
    /// non-kosong, supaya lease tanpa hostname tidak
    /// menghapus nama yang sudah dikenal hari itu.
    pub fn add_deltas(&mut self, deltas: &[UsageDelta]) -> Result<(), String> {
        if deltas.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("gagal memulai transaksi riwayat: {e}"))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO daily_usage
                         (date, mac, hostname, upload_bytes, download_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(date, mac) DO UPDATE SET
                         hostname = COALESCE(
                             NULLIF(excluded.hostname, ''),
                             daily_usage.hostname),
                         upload_bytes =
                             daily_usage.upload_bytes + excluded.upload_bytes,
                         download_bytes =
                             daily_usage.download_bytes + excluded.download_bytes",
                )
                .map_err(|e| format!("gagal menyiapkan upsert riwayat: {e}"))?;
            for d in deltas {
                stmt.execute(params![
                    d.date.to_string(),
                    format_mac(d.mac),
                    d.hostname.as_deref().unwrap_or(""),
                    d.upload_bytes as i64,
                    d.download_bytes as i64,
                ])
                .map_err(|e| format!("gagal menulis riwayat: {e}"))?;
            }
        }
        tx.commit()
            .map_err(|e| format!("gagal commit riwayat: {e}"))
    }

    /// Total semua perangkat pada satu tanggal, terbesar dulu.
    pub fn totals_on(&self, date: LocalDate) -> Result<Vec<DailyUsage>, String> {
        self.query_rows(
            "SELECT date, mac, hostname, upload_bytes, download_bytes
             FROM daily_usage WHERE date = ?1
             ORDER BY upload_bytes + download_bytes DESC, mac",
            params![date.to_string()],
        )
    }

    /// Baris harian `days` hari terakhir termasuk `today`
    /// (days=7 -> hari ini + 6 hari sebelumnya), tanggal
    /// terbaru dulu lalu total terbesar.
    pub fn history(
        &self,
        today: LocalDate,
        days: i64,
    ) -> Result<Vec<DailyUsage>, String> {
        let from = today.add_days(-(days.max(1) - 1));
        self.query_rows(
            "SELECT date, mac, hostname, upload_bytes, download_bytes
             FROM daily_usage WHERE date >= ?1 AND date <= ?2
             ORDER BY date DESC, upload_bytes + download_bytes DESC, mac",
            params![from.to_string(), today.to_string()],
        )
    }

    /// Total per perangkat selama `days` hari terakhir
    /// termasuk `today`, terbesar dulu. Hostname diambil dari
    /// baris terbaru perangkat itu di rentang.
    pub fn totals_since(
        &self,
        today: LocalDate,
        days: i64,
    ) -> Result<Vec<DeviceUsageTotal>, String> {
        let from = today.add_days(-(days.max(1) - 1));
        let mut stmt = self
            .conn
            .prepare(
                "SELECT mac,
                        (SELECT hostname FROM daily_usage d2
                          WHERE d2.mac = d.mac
                            AND d2.date >= ?1 AND d2.date <= ?2
                            AND d2.hostname IS NOT NULL
                            AND d2.hostname <> ''
                          ORDER BY d2.date DESC LIMIT 1),
                        SUM(upload_bytes), SUM(download_bytes)
                 FROM daily_usage d
                 WHERE date >= ?1 AND date <= ?2
                 GROUP BY mac
                 ORDER BY SUM(upload_bytes) + SUM(download_bytes) DESC, mac",
            )
            .map_err(|e| format!("gagal menyiapkan query riwayat: {e}"))?;
        let rows = stmt
            .query_map(
                params![from.to_string(), today.to_string()],
                |row| {
                    Ok(DeviceUsageTotal {
                        mac: row.get(0)?,
                        hostname: row.get(1)?,
                        upload_bytes: row.get::<_, i64>(2)?.max(0) as u64,
                        download_bytes: row.get::<_, i64>(3)?.max(0) as u64,
                    })
                },
            )
            .map_err(|e| format!("gagal membaca riwayat: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("gagal membaca riwayat: {e}"))
    }

    /// Hapus baris lebih tua dari retensi: yang dipertahankan
    /// `retention_days` hari termasuk `today`. Mengembalikan
    /// jumlah baris terhapus.
    pub fn prune(
        &mut self,
        today: LocalDate,
        retention_days: i64,
    ) -> Result<usize, String> {
        let cutoff = today.add_days(-(retention_days.max(1) - 1));
        self.conn
            .execute(
                "DELETE FROM daily_usage WHERE date < ?1",
                params![cutoff.to_string()],
            )
            .map_err(|e| format!("gagal prune riwayat: {e}"))
    }

    fn query_rows(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<DailyUsage>, String> {
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("gagal menyiapkan query riwayat: {e}"))?;
        let rows = stmt
            .query_map(params, |row| {
                let date_text: String = row.get(0)?;
                Ok((
                    date_text,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| format!("gagal membaca riwayat: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            let (date_text, mac, hostname, up, down) =
                row.map_err(|e| format!("gagal membaca riwayat: {e}"))?;
            let Some(date) = LocalDate::parse(&date_text) else {
                continue; // baris rusak manual: lewati, bukan gagal total
            };
            out.push(DailyUsage {
                date,
                mac,
                hostname: hostname.filter(|h| !h.is_empty()),
                upload_bytes: up.max(0) as u64,
                download_bytes: down.max(0) as u64,
            });
        }
        Ok(out)
    }
}

/// Pengubah counter sesi kumulatif -> delta harian pending.
///
/// Baseline per MAC adalah counter terakhir yang terlihat.
/// Counter turun (runtime restart, sesi baru mulai dari 0)
/// berarti seluruh counter sekarang adalah delta sesi baru.
/// MAC yang hilang lalu muncul lagi dengan counter sama tidak
/// menghasilkan delta ganda; IP boleh berganti karena kunci
/// MAC, bukan IP.
///
/// Atribusi tanggal: delta dihitung saat `observe` dan masuk
/// tanggal observasi itu. Snapshot berjalan tiap 5 detik,
/// jadi trafik yang menyeberangi tengah malam paling salah
/// atribusi sebesar trafik <5 detik terakhir sebelum tengah
/// malam — diterima, bukan diinterpolasi.
#[derive(Debug, Default)]
pub struct UsageTracker {
    baseline: HashMap<[u8; 6], (u64, u64)>,
    pending: HashMap<(LocalDate, [u8; 6]), PendingEntry>,
}

#[derive(Debug, Clone)]
struct PendingEntry {
    hostname: Option<String>,
    upload_bytes: u64,
    download_bytes: u64,
}

impl UsageTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Amati counter sesi kumulatif semua klien yang terlihat
    /// sekarang: `(mac, hostname, upload_total, download_total)`.
    pub fn observe<'a>(
        &mut self,
        date: LocalDate,
        samples: impl IntoIterator<Item = ([u8; 6], Option<&'a str>, u64, u64)>,
    ) {
        for (mac, hostname, up_total, down_total) in samples {
            let (base_up, base_down) =
                self.baseline.get(&mac).copied().unwrap_or((0, 0));
            // Counter turun = sesi baru: delta adalah counter
            // sekarang utuh, bukan selisih negatif.
            let up_delta = if up_total >= base_up {
                up_total - base_up
            } else {
                up_total
            };
            let down_delta = if down_total >= base_down {
                down_total - base_down
            } else {
                down_total
            };
            self.baseline.insert(mac, (up_total, down_total));
            if up_delta == 0 && down_delta == 0 {
                continue;
            }
            let entry = self
                .pending
                .entry((date, mac))
                .or_insert(PendingEntry {
                    hostname: None,
                    upload_bytes: 0,
                    download_bytes: 0,
                });
            if let Some(name) = hostname.filter(|h| !h.trim().is_empty()) {
                entry.hostname = Some(name.to_string());
            }
            entry.upload_bytes = entry.upload_bytes.saturating_add(up_delta);
            entry.download_bytes =
                entry.download_bytes.saturating_add(down_delta);
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Delta pending saat ini (kloning): pemanggil menulis ke
    /// store dulu, baru `clear_pending` sesudah sukses,
    /// supaya kegagalan tulis tidak menghilangkan delta.
    pub fn pending_deltas(&self) -> Vec<UsageDelta> {
        let mut deltas: Vec<UsageDelta> = self
            .pending
            .iter()
            .map(|((date, mac), e)| UsageDelta {
                date: *date,
                mac: *mac,
                hostname: e.hostname.clone(),
                upload_bytes: e.upload_bytes,
                download_bytes: e.download_bytes,
            })
            .collect();
        deltas.sort_by(|a, b| (a.date, a.mac).cmp(&(b.date, b.mac)));
        deltas
    }

    pub fn clear_pending(&mut self) {
        self.pending.clear();
    }

    /// Total pending satu tanggal per MAC: ditambahkan ke
    /// total database untuk tampilan "hari ini" yang mutakhir
    /// di antara flush berkala.
    pub fn pending_totals_on(
        &self,
        date: LocalDate,
    ) -> HashMap<[u8; 6], (u64, u64)> {
        let mut out: HashMap<[u8; 6], (u64, u64)> = HashMap::new();
        for ((d, mac), e) in &self.pending {
            if *d == date {
                let slot = out.entry(*mac).or_default();
                slot.0 = slot.0.saturating_add(e.upload_bytes);
                slot.1 = slot.1.saturating_add(e.download_bytes);
            }
        }
        out
    }

    /// Lupakan baseline semua MAC (runtime berhenti): sesi
    /// berikutnya mulai dari counter 0, dan baseline lama yang
    /// lebih besar akan terbaca sebagai counter turun — yang
    /// memang ditangani — tapi MAC yang tidak muncul lagi di
    /// sesi baru tidak perlu diingat selamanya. Pending TIDAK
    /// dibuang di sini; flush adalah urusan pemanggil.
    pub fn reset_baselines(&mut self) {
        self.baseline.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const MAC_A: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
    const MAC_B: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02];

    fn date(y: i32, m: u32, d: u32) -> LocalDate {
        LocalDate::new(y, m, d).unwrap()
    }

    fn temp_db(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hotspot-repeater-usage-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("usage.db")
    }

    fn cleanup(path: &PathBuf) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    fn delta(
        date: LocalDate,
        mac: [u8; 6],
        hostname: Option<&str>,
        up: u64,
        down: u64,
    ) -> UsageDelta {
        UsageDelta {
            date,
            mac,
            hostname: hostname.map(str::to_string),
            upload_bytes: up,
            download_bytes: down,
        }
    }

    #[test]
    fn local_date_arithmetic_and_parse() {
        assert_eq!(date(1970, 1, 1).to_days(), 0);
        assert_eq!(LocalDate::from_days(0), date(1970, 1, 1));
        // Rollover bulan/tahun/kabisat.
        assert_eq!(date(2026, 12, 31).add_days(1), date(2027, 1, 1));
        assert_eq!(date(2027, 1, 1).add_days(-1), date(2026, 12, 31));
        assert_eq!(date(2024, 2, 28).add_days(1), date(2024, 2, 29));
        assert_eq!(date(2026, 2, 28).add_days(1), date(2026, 3, 1));
        assert_eq!(date(2026, 3, 1).add_days(-90), date(2025, 12, 1));
        for d in [date(2026, 12, 31), date(2024, 2, 29), date(1999, 1, 1)] {
            assert_eq!(LocalDate::from_days(d.to_days()), d);
            assert_eq!(LocalDate::parse(&d.to_string()), Some(d));
        }
        assert_eq!(date(2026, 1, 5).to_string(), "2026-01-05");
        assert_eq!(LocalDate::new(2026, 2, 30), None);
        assert_eq!(LocalDate::new(2026, 13, 1), None);
        assert_eq!(LocalDate::parse("2026-13-01"), None);
        assert_eq!(LocalDate::parse("bukan-tanggal"), None);
    }

    #[test]
    fn store_accumulates_per_day_and_mac() {
        let path = temp_db("accumulate");
        let mut store = UsageStore::open(&path).unwrap();
        let today = date(2026, 12, 31);
        store
            .add_deltas(&[
                delta(today, MAC_A, Some("HP-A"), 100, 1000),
                delta(today, MAC_B, None, 50, 500),
            ])
            .unwrap();
        // Flush kedua hari sama: akumulasi, hostname lama
        // tidak terhapus delta tanpa hostname.
        store
            .add_deltas(&[delta(today, MAC_A, None, 25, 250)])
            .unwrap();
        // Hari lain baris terpisah.
        store
            .add_deltas(&[delta(today.add_days(-1), MAC_A, Some("HP-A"), 10, 20)])
            .unwrap();

        let rows = store.totals_on(today).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].mac, format_mac(MAC_A));
        assert_eq!(rows[0].hostname.as_deref(), Some("HP-A"));
        assert_eq!((rows[0].upload_bytes, rows[0].download_bytes), (125, 1250));
        assert_eq!(rows[1].mac, format_mac(MAC_B));
        assert_eq!(rows[1].hostname, None);

        // Buka ulang: data persisten di file.
        drop(store);
        let store = UsageStore::open(&path).unwrap();
        assert_eq!(store.totals_on(today).unwrap().len(), 2);
        cleanup(&path);
    }

    #[test]
    fn store_history_and_totals_since() {
        let path = temp_db("history");
        let mut store = UsageStore::open(&path).unwrap();
        let today = date(2026, 12, 31);
        store
            .add_deltas(&[
                delta(today, MAC_A, Some("HP-A-baru"), 100, 900),
                delta(today.add_days(-3), MAC_A, Some("HP-A-lama"), 100, 900),
                delta(today.add_days(-6), MAC_B, Some("HP-B"), 10, 90),
                // Di luar jendela 7 hari: tidak ikut.
                delta(today.add_days(-7), MAC_A, Some("HP-A"), 9999, 9999),
            ])
            .unwrap();

        let history = store.history(today, 7).unwrap();
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].date, today);
        assert_eq!(history[2].date, today.add_days(-6));

        let totals = store.totals_since(today, 7).unwrap();
        assert_eq!(totals.len(), 2);
        assert_eq!(totals[0].mac, format_mac(MAC_A));
        assert_eq!(totals[0].total_bytes(), 2000);
        // Hostname snapshot terbaru di rentang.
        assert_eq!(totals[0].hostname.as_deref(), Some("HP-A-baru"));
        assert_eq!(totals[1].total_bytes(), 100);
        cleanup(&path);
    }

    #[test]
    fn store_prune_keeps_retention_window() {
        let path = temp_db("prune");
        let mut store = UsageStore::open(&path).unwrap();
        let today = date(2026, 12, 31);
        store
            .add_deltas(&[
                delta(today, MAC_A, None, 1, 1),
                // Tepat batas 90 hari termasuk hari ini: simpan.
                delta(today.add_days(-(RETENTION_DAYS - 1)), MAC_A, None, 1, 1),
                // Sehari lebih tua: hapus.
                delta(today.add_days(-RETENTION_DAYS), MAC_A, None, 1, 1),
                delta(today.add_days(-365), MAC_B, None, 1, 1),
            ])
            .unwrap();
        let deleted = store.prune(today, RETENTION_DAYS).unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(store.history(today, RETENTION_DAYS).unwrap().len(), 2);
        // Prune kedua tidak menghapus apa-apa lagi.
        assert_eq!(store.prune(today, RETENTION_DAYS).unwrap(), 0);
        cleanup(&path);
    }

    #[test]
    fn tracker_deltas_rollover_and_counter_reset() {
        let mut tracker = UsageTracker::new();
        let day1 = date(2026, 12, 31);
        let day2 = day1.add_days(1);
        // Observasi pertama: counter sesi utuh jadi delta.
        tracker.observe(day1, [(MAC_A, Some("HP-A"), 100, 1000)]);
        // Observasi berikutnya: hanya selisih.
        tracker.observe(day1, [(MAC_A, Some("HP-A"), 150, 1600)]);
        // Counter sama: tidak ada delta baru.
        tracker.observe(day1, [(MAC_A, None, 150, 1600)]);
        // Lewat tengah malam: selisih sejak observasi terakhir
        // masuk tanggal baru.
        tracker.observe(day2, [(MAC_A, Some("HP-A"), 200, 2000)]);
        // Runtime restart: counter turun ke sesi baru, counter
        // sekarang utuh jadi delta tanggal itu.
        tracker.observe(day2, [(MAC_A, Some("HP-A"), 10, 40)]);

        let deltas = tracker.pending_deltas();
        assert_eq!(
            deltas,
            vec![
                delta(day1, MAC_A, Some("HP-A"), 150, 1600),
                delta(day2, MAC_A, Some("HP-A"), 60, 440),
            ]
        );
        assert_eq!(
            tracker.pending_totals_on(day2).get(&MAC_A),
            Some(&(60, 440))
        );
        tracker.clear_pending();
        assert!(!tracker.has_pending());
    }

    #[test]
    fn tracker_flush_round_trip_through_store() {
        let path = temp_db("tracker-flush");
        let mut store = UsageStore::open(&path).unwrap();
        let mut tracker = UsageTracker::new();
        let today = date(2026, 12, 31);
        tracker.observe(
            today,
            [
                (MAC_A, Some("HP-A"), 100, 1000),
                (MAC_B, None, 0, 0),
            ],
        );
        store.add_deltas(&tracker.pending_deltas()).unwrap();
        tracker.clear_pending();
        // MAC_B nol byte tidak membuat baris.
        let rows = store.totals_on(today).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].total_bytes(), 1100);
        cleanup(&path);
    }
}
