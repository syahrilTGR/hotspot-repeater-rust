//! Sampler traffic real-time GUI: mengubah counter kumulatif
//! queue tree (per kelas) dan NAT per klien menjadi laju
//! bit/detik antar snapshot, plus riwayat total 60 sampel
//! terakhir untuk grafik. Murni, teruji di Linux; GUI hanya
//! memberi timestamp monoton dan menggambar hasilnya.

use super::clients::Client;
use super::queuetree::{QueueCounters, TrafficClass};
use std::collections::HashMap;

/// Sampel riwayat grafik yang dipertahankan (1 sampel/detik
/// saat dialog Traffic terbuka = jendela 60 detik).
pub const HISTORY_LEN: usize = 60;

/// Laju dua arah dalam bit/detik.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Rate {
    pub up_bps: f64,
    pub down_bps: f64,
}

impl Rate {
    pub fn total_bps(&self) -> f64 {
        self.up_bps + self.down_bps
    }
}

/// Laju satu klien terhubung pada sampel terakhir.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientRate {
    pub mac: [u8; 6],
    pub name: String,
    pub ip: String,
    pub rate: Rate,
}

/// Hasil satu sampel: total, per kelas queue (urutan
/// `TrafficClass::ALL`), dan per klien terhubung.
#[derive(Debug, Clone, PartialEq)]
pub struct TrafficSample {
    pub total: Rate,
    pub classes: [Rate; 5],
    pub clients: Vec<ClientRate>,
}

impl Default for TrafficSample {
    fn default() -> Self {
        Self {
            total: Rate::default(),
            classes: [Rate::default(); 5],
            clients: Vec::new(),
        }
    }
}

struct Prev {
    at_secs: f64,
    counters: QueueCounters,
    clients: HashMap<[u8; 6], (u64, u64)>,
}

/// Keadaan sampler antar snapshot. Counter yang mundur
/// (runtime restart) menghasilkan laju 0, bukan angka negatif
/// atau lonjakan palsu.
#[derive(Default)]
pub struct TrafficSampler {
    prev: Option<Prev>,
    history: Vec<Rate>,
    last: TrafficSample,
}

fn rate_bps(now: u64, before: u64, dt: f64) -> f64 {
    if dt <= 0.0 {
        return 0.0;
    }
    now.saturating_sub(before) as f64 * 8.0 / dt
}

impl TrafficSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Riwayat laju total, tertua dulu, maks `HISTORY_LEN`.
    pub fn history(&self) -> &[Rate] {
        &self.history
    }

    pub fn last(&self) -> &TrafficSample {
        &self.last
    }

    /// Ambil sampel pada `now_secs` (monoton, detik). Sampel
    /// pertama hanya memasang baseline: laju 0.
    pub fn sample(
        &mut self,
        now_secs: f64,
        counters: &QueueCounters,
        clients: &[Client],
    ) -> TrafficSample {
        let connected: Vec<&Client> =
            clients.iter().filter(|c| c.connected).collect();
        let mut sample = TrafficSample::default();
        if let Some(prev) = &self.prev {
            let dt = now_secs - prev.at_secs;
            if dt > 0.0 {
                for class in TrafficClass::ALL {
                    let i = class.index();
                    let rate = Rate {
                        up_bps: rate_bps(
                            counters.upload[i].bytes,
                            prev.counters.upload[i].bytes,
                            dt,
                        ),
                        down_bps: rate_bps(
                            counters.download[i].bytes,
                            prev.counters.download[i].bytes,
                            dt,
                        ),
                    };
                    sample.classes[i] = rate;
                    sample.total.up_bps += rate.up_bps;
                    sample.total.down_bps += rate.down_bps;
                }
                for client in &connected {
                    let (prev_up, prev_down) = prev
                        .clients
                        .get(&client.mac)
                        .copied()
                        .unwrap_or((client.upload_bytes, client.download_bytes));
                    sample.clients.push(ClientRate {
                        mac: client.mac,
                        name: client
                            .hostname
                            .clone()
                            .unwrap_or_else(|| super::clients::format_mac(client.mac)),
                        ip: client.ip.to_string(),
                        rate: Rate {
                            up_bps: rate_bps(client.upload_bytes, prev_up, dt),
                            down_bps: rate_bps(
                                client.download_bytes,
                                prev_down,
                                dt,
                            ),
                        },
                    });
                }
                self.history.push(sample.total);
                if self.history.len() > HISTORY_LEN {
                    let excess = self.history.len() - HISTORY_LEN;
                    self.history.drain(..excess);
                }
            }
        }
        if sample.clients.is_empty() {
            // Sampel pertama / dt tidak sah: baris klien tetap
            // tampil dengan laju 0 supaya tabel tidak kosong.
            for client in &connected {
                sample.clients.push(ClientRate {
                    mac: client.mac,
                    name: client
                        .hostname
                        .clone()
                        .unwrap_or_else(|| super::clients::format_mac(client.mac)),
                    ip: client.ip.to_string(),
                    rate: Rate::default(),
                });
            }
        }
        sample
            .clients
            .sort_by(|a, b| b.rate.total_bps().total_cmp(&a.rate.total_bps()));
        self.prev = Some(Prev {
            at_secs: now_secs,
            counters: *counters,
            clients: connected
                .iter()
                .map(|c| (c.mac, (c.upload_bytes, c.download_bytes)))
                .collect(),
        });
        self.last = sample.clone();
        sample
    }
}

/// Format laju ringkas: bps/kbps/Mbps, 1 desimal untuk Mbps,
/// pemisah desimal mengikuti bahasa (`decimal`).
pub fn format_rate(bps: f64, decimal: char) -> String {
    if bps >= 1_000_000.0 {
        format!("{:.1} Mbps", bps / 1_000_000.0).replace('.', &decimal.to_string())
    } else if bps >= 1_000.0 {
        format!("{:.0} kbps", bps / 1_000.0)
    } else {
        format!("{:.0} bps", bps.max(0.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::queuetree::ClassCounter;
    use std::net::Ipv4Addr;

    fn counters(game_down: u64, yt_up: u64) -> QueueCounters {
        let mut c = QueueCounters {
            enabled: true,
            ..Default::default()
        };
        c.download[TrafficClass::Game.index()] = ClassCounter {
            bytes: game_down,
            ..Default::default()
        };
        c.upload[TrafficClass::Youtube.index()] = ClassCounter {
            bytes: yt_up,
            ..Default::default()
        };
        c
    }

    fn client(mac: [u8; 6], up: u64, down: u64, connected: bool) -> Client {
        Client {
            ip: Ipv4Addr::new(192, 168, 50, 10),
            mac,
            hostname: Some("HP".into()),
            connected,
            upload_bytes: up,
            download_bytes: down,
            ..Default::default()
        }
    }

    #[test]
    fn first_sample_is_baseline_zero() {
        let mut s = TrafficSampler::new();
        let sample = s.sample(100.0, &counters(8000, 0), &[client([1; 6], 0, 8000, true)]);
        assert_eq!(sample.total, Rate::default());
        assert_eq!(sample.clients.len(), 1);
        assert!(s.history().is_empty());
    }

    #[test]
    fn delta_becomes_rate_per_class_and_client() {
        let mut s = TrafficSampler::new();
        s.sample(0.0, &counters(0, 0), &[client([1; 6], 0, 0, true)]);
        // 2 detik: game download +250_000 byte = 1 Mbps,
        // youtube upload +125_000 byte = 500 kbps.
        let sample = s.sample(
            2.0,
            &counters(250_000, 125_000),
            &[client([1; 6], 125_000, 250_000, true)],
        );
        assert_eq!(sample.classes[TrafficClass::Game.index()].down_bps, 1_000_000.0);
        assert_eq!(sample.classes[TrafficClass::Youtube.index()].up_bps, 500_000.0);
        assert_eq!(sample.total.down_bps, 1_000_000.0);
        assert_eq!(sample.clients[0].rate.down_bps, 1_000_000.0);
        assert_eq!(s.history().len(), 1);
    }

    #[test]
    fn counter_reset_and_disconnected_clients_are_safe() {
        let mut s = TrafficSampler::new();
        s.sample(0.0, &counters(1_000_000, 0), &[client([1; 6], 0, 1_000_000, true)]);
        // Runtime restart: counter mundur ke kecil, klien pergi.
        let sample = s.sample(1.0, &counters(10, 0), &[client([2; 6], 0, 0, false)]);
        assert_eq!(sample.total, Rate::default());
        assert!(sample.clients.is_empty());
    }

    #[test]
    fn history_is_capped() {
        let mut s = TrafficSampler::new();
        for i in 0..(HISTORY_LEN + 10) {
            s.sample(i as f64, &counters(i as u64 * 1000, 0), &[]);
        }
        assert_eq!(s.history().len(), HISTORY_LEN);
    }

    #[test]
    fn sort_toggle_and_arrow() {
        let mut sort = SortState::default();
        sort.toggle(2);
        assert_eq!((sort.column, sort.ascending), (Some(2), true));
        assert_eq!(sort.arrow(2), " \u{25b2}");
        sort.toggle(2);
        assert!(!sort.ascending);
        assert_eq!(sort.arrow(2), " \u{25bc}");
        sort.toggle(0);
        assert_eq!((sort.column, sort.ascending), (Some(0), true));
        assert_eq!(sort.arrow(2), "");
    }

    #[test]
    fn sort_clients_by_download_descending() {
        let mut clients = vec![
            client([1; 6], 0, 100, true),
            client([2; 6], 0, 900, true),
            client([3; 6], 0, 500, true),
        ];
        let mut sort = SortState::default();
        sort.toggle(3);
        sort.toggle(3);
        sort_clients(&mut clients, sort);
        let downs: Vec<u64> = clients.iter().map(|c| c.download_bytes).collect();
        assert_eq!(downs, vec![900, 500, 100]);
    }

    #[test]
    fn sort_traffic_rows_and_classes() {
        let mut rates = vec![
            ClientRate { mac: [1; 6], name: "b".into(), ip: "192.168.50.11".into(), rate: Rate { up_bps: 0.0, down_bps: 10.0 } },
            ClientRate { mac: [2; 6], name: "a".into(), ip: "192.168.50.10".into(), rate: Rate { up_bps: 0.0, down_bps: 99.0 } },
        ];
        let mut sort = SortState::default();
        sort.toggle(2);
        sort_client_rates(&mut rates, sort);
        assert_eq!(rates[0].name, "b");
        sort.toggle(2);
        sort_client_rates(&mut rates, sort);
        assert_eq!(rates[0].name, "a");

        let mut sample = TrafficSample::default();
        sample.classes[TrafficClass::Game.index()].down_bps = 500.0;
        sample.classes[TrafficClass::Call.index()].down_bps = 50.0;
        let mut class_sort = SortState::default();
        class_sort.toggle(1);
        class_sort.toggle(1);
        let order = sort_class_order(&sample, &QueueCounters::default(), class_sort);
        assert_eq!(order[0], TrafficClass::Game.index());
    }

    #[test]
    fn format_rate_units_and_decimal() {
        assert_eq!(format_rate(0.0, ','), "0 bps");
        assert_eq!(format_rate(42_000.0, ','), "42 kbps");
        assert_eq!(format_rate(1_500_000.0, ','), "1,5 Mbps");
        assert_eq!(format_rate(1_500_000.0, '.'), "1.5 Mbps");
    }
}

/// Keadaan sort tabel GUI: kolom terpilih + arah. Klik kolom
/// sama membalik arah, klik kolom lain mulai ascending.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SortState {
    pub column: Option<usize>,
    pub ascending: bool,
}

impl SortState {
    pub fn toggle(&mut self, column: usize) {
        if self.column == Some(column) {
            self.ascending = !self.ascending;
        } else {
            self.column = Some(column);
            self.ascending = true;
        }
    }

    /// Panah indikator header kolom ini ("" bila bukan kolom sort).
    pub fn arrow(&self, column: usize) -> &'static str {
        if self.column != Some(column) {
            ""
        } else if self.ascending {
            " \u{25b2}"
        } else {
            " \u{25bc}"
        }
    }

    fn apply<T: PartialOrd>(&self, a: &T, b: &T) -> std::cmp::Ordering {
        let ord = a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal);
        if self.ascending { ord } else { ord.reverse() }
    }
}

/// Sort klien tabel utama: 0 nama, 1 IP, 2 upload, 3 download,
/// 4 hari ini, 5 status (blacklist/pause/jadwal/limit kasar).
pub fn sort_clients(clients: &mut [Client], sort: SortState) {
    let Some(col) = sort.column else { return };
    clients.sort_by(|a, b| {
        let name = |c: &Client| {
            c.hostname.clone().unwrap_or_else(|| super::clients::format_mac(c.mac))
        };
        match col {
            1 => sort.apply(&a.ip, &b.ip),
            2 => sort.apply(&a.upload_bytes, &b.upload_bytes),
            3 => sort.apply(&a.download_bytes, &b.download_bytes),
            4 => sort.apply(
                &(a.today_upload_bytes + a.today_download_bytes),
                &(b.today_upload_bytes + b.today_download_bytes),
            ),
            5 => sort.apply(
                &(a.blacklisted, a.paused, a.schedule_active),
                &(b.blacklisted, b.paused, b.schedule_active),
            ),
            _ => sort.apply(&name(a).to_lowercase(), &name(b).to_lowercase()),
        }
    });
}

/// Sort baris klien traffic: 0 nama, 1 IP, 2 download, 3 upload.
pub fn sort_client_rates(clients: &mut [ClientRate], sort: SortState) {
    let Some(col) = sort.column else { return };
    clients.sort_by(|a, b| match col {
        1 => sort.apply(&a.ip, &b.ip),
        2 => sort.apply(&a.rate.down_bps, &b.rate.down_bps),
        3 => sort.apply(&a.rate.up_bps, &b.rate.up_bps),
        _ => sort.apply(&a.name.to_lowercase(), &b.name.to_lowercase()),
    });
}

/// Urutan indeks kelas traffic: 0 nama/prioritas, 1 download,
/// 2 upload, 3 byte ditahan.
pub fn sort_class_order(
    sample: &TrafficSample,
    counters: &QueueCounters,
    sort: SortState,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..5).collect();
    let Some(col) = sort.column else { return order };
    let held = |i: usize| counters.upload[i].held_bytes + counters.download[i].held_bytes;
    order.sort_by(|&a, &b| match col {
        1 => sort.apply(&sample.classes[a].down_bps, &sample.classes[b].down_bps),
        2 => sort.apply(&sample.classes[a].up_bps, &sample.classes[b].up_bps),
        3 => sort.apply(&held(a), &held(b)),
        _ => sort.apply(&a, &b),
    });
    order
}
