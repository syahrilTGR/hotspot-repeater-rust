//! Parsing tabel ARP menjadi daftar klien hotspot.

use std::net::Ipv4Addr;

/// Subnet IPv4 (pengganti Ipv4Net yang tidak ada di std).
///
/// Field privat: konstruksi hanya lewat [`Ipv4Subnet::new`] yang
/// memvalidasi prefix dan me-mask host bit, jadi invarian
/// `prefix <= 32` dan network termask tidak bisa dilanggar pemanggil
/// (prefix > 32 akan membuat perhitungan mask panic/salah).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Subnet {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Subnet {
    /// `None` bila prefix > 32. Host bit pada `network` dinormalisasi
    /// (di-mask), jadi 192.168.137.99/24 menjadi 192.168.137.0/24.
    pub fn new(network: Ipv4Addr, prefix: u8) -> Option<Self> {
        if prefix > 32 {
            return None;
        }
        let masked = u32::from(network) & Self::mask(prefix);
        Some(Self { network: Ipv4Addr::from(masked), prefix })
    }

    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.prefix) == u32::from(self.network)
    }

    fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !Self::mask(self.prefix))
    }
}

pub fn format_mac(mac: [u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join("-")
}

/// Parse MAC "AA-BB-.." / "AA:BB:.." / 12 hex polos.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let hex: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 { return None; }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex[i*2..i*2+2], 16).ok()?;
    }
    Some(mac)
}

/// Serialize/Deserialize: snapshot GUI dikirim lewat named pipe
/// dari service ke GUI klien (fitur 6).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Client {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub hostname: Option<String>,
    /// Peer radio Hosted Network aktif saat snapshot diambil.
    /// False = lease DHCP/ARP lama device yang sudah mati/
    /// pergi; tabel GUI menyembunyikannya, API menandainya
    /// lease_only. Default true untuk snapshot service lama
    /// yang belum mengirim field ini.
    #[serde(default = "default_connected")]
    pub connected: bool,
    /// Byte upload (klien -> internet) terhitung NAT SNAT.
    pub upload_bytes: u64,
    /// Byte download (internet -> klien) terhitung NAT DNAT.
    pub download_bytes: u64,
    /// Total upload perangkat ini hari ini (tanggal lokal,
    /// lintas sesi Start/Stop) dari riwayat SQLite + delta
    /// pending yang belum ter-flush. Diisi service; 0 bila
    /// riwayat tidak tersedia.
    pub today_upload_bytes: u64,
    /// Total download perangkat ini hari ini, pasangan
    /// `today_upload_bytes`.
    pub today_download_bytes: u64,
    pub blacklisted: bool,
    /// Pause manual saja (tombol Pause/Resume). Blokir jadwal
    /// jam malam terpisah di bawah, supaya Resume manual tidak
    /// dikira membuka blokir jadwal.
    pub paused: bool,
    /// Jendela jadwal jam malam aktif-terkonfigurasi untuk MAC
    /// ini ("22:00-06:00"), `None` bila tidak ada/mati.
    pub night_schedule: Option<String>,
    /// Jadwal sedang di dalam jendelanya sekarang: trafik NAT
    /// didrop walau `paused` manual false.
    pub schedule_active: bool,
    /// Limit YouTube terkonfigurasi aktif ("30/15/240m").
    pub youtube_limit: Option<String>,
    /// Sedang jeda/kuota limit YouTube: sisa detik pause.
    pub youtube_limited_remaining_secs: Option<u64>,
    /// Menit YouTube terpakai hari ini (limit aktif saja).
    pub youtube_used_today_minutes: Option<u64>,
}

fn default_connected() -> bool {
    true
}

/// Tandai klien yang MAC-nya peer radio aktif. Murni.
pub fn mark_connected(clients: &mut [Client], peer_macs: &[[u8; 6]]) {
    for client in clients.iter_mut() {
        client.connected = peer_macs.contains(&client.mac);
    }
}

impl Default for Client {
    fn default() -> Self {
        Self {
            ip: Ipv4Addr::UNSPECIFIED,
            mac: [0; 6],
            hostname: None,
            connected: true,
            upload_bytes: 0,
            download_bytes: 0,
            today_upload_bytes: 0,
            today_download_bytes: 0,
            blacklisted: false,
            paused: false,
            night_schedule: None,
            schedule_active: false,
            youtube_limit: None,
            youtube_limited_remaining_secs: None,
            youtube_used_today_minutes: None,
        }
    }
}

/// Format byte ringkas untuk daftar klien: B/KB/MB/GB, 1 desimal
/// koma (ID) / titik (EN) diserahkan pemanggil lewat `decimal`.
pub fn format_bytes(bytes: u64, decimal: char) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.1} {}", value, UNITS[unit]).replace('.', &decimal.to_string())
    }
}

/// Saring entri ARP mentah menjadi klien di subnet hotspot, urut IP.
///
/// Tiap entri `(addr, mac, arp_type)`:
/// - `addr`: alamat IPv4 sebagai u32 host order, yaitu
///   `u32::from(Ipv4Addr)` (192.168.137.5 = 0xC0A8_8905). Pemanggil
///   Windows harus mengonversi `MIB_IPNETROW.dwAddr` yang tersimpan
///   network byte order, mis. `u32::from_be(row.dwAddr)`.
/// - `arp_type`: `dwType` MIB_IPNETROW (2 = invalid, 3 = dynamic,
///   4 = static). Entri invalid dibuang.
///
/// Dibuang juga: di luar subnet, alamat network/broadcast subnet,
/// IP multicast, MAC broadcast/multicast/nol. IP duplikat
/// dideduplikasi (entri pertama dipertahankan).
pub fn parse_arp_entries(raw: &[(u32, [u8; 6], u32)], subnet: Ipv4Subnet) -> Vec<Client> {
    const ARP_TYPE_INVALID: u32 = 2;
    let mut clients: Vec<Client> = raw
        .iter()
        .filter_map(|&(addr, mac, arp_type)| {
            let ip = Ipv4Addr::from(addr);
            if arp_type == ARP_TYPE_INVALID
                || !subnet.contains(ip)
                || ip.is_multicast()
                || ip.is_unspecified()
                || (subnet.prefix <= 30 && (ip == subnet.network || ip == subnet.broadcast()))
                || mac == [0xFF; 6]
                || mac == [0; 6]
                || mac[0] & 0x01 != 0
            {
                return None;
            }
            Some(Client { ip, mac, hostname: None, connected: false, upload_bytes: 0, download_bytes: 0, today_upload_bytes: 0, today_download_bytes: 0, blacklisted: false, paused: false, night_schedule: None, schedule_active: false, youtube_limit: None, youtube_limited_remaining_secs: None, youtube_used_today_minutes: None })
        })
        .collect();
    clients.sort_by_key(|c| c.ip);
    clients.dedup_by_key(|c| c.ip);
    clients
}

/// Klien subnet ASING di interface hotspot: entri ARP pada
/// `hotspot_idx` yang IP-nya di luar subnet gateway kita
/// (mis. lease 192.168.137.x dari DHCP allocator ICS Windows
/// yang masih menjawab berdampingan DHCP app). Klien seperti
/// ini tidak bisa komunikasi dengan gateway/NAT kita, jadi
/// pemanggil menampilkannya di tabel + memaksa renew lease
/// (FORCERENEW; REQUEST IP asingnya lalu di-NAK server kita
/// dan klien DISCOVER ulang ke pool kita).
/// Entri `(if_index, addr, mac, arp_type)`; saringan MAC/IP
/// sama seperti `parse_arp_entries`, dedup per MAC.
pub fn parse_foreign_arp_entries(
    raw: &[(u32, u32, [u8; 6], u32)],
    hotspot_idx: u32,
    subnet: Ipv4Subnet,
) -> Vec<Client> {
    const ARP_TYPE_INVALID: u32 = 2;
    let mut clients: Vec<Client> = raw
        .iter()
        .filter_map(|&(idx, addr, mac, arp_type)| {
            let ip = Ipv4Addr::from(addr);
            if idx != hotspot_idx
                || arp_type == ARP_TYPE_INVALID
                || subnet.contains(ip)
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_loopback()
                || mac == [0xFF; 6]
                || mac == [0; 6]
                || mac[0] & 0x01 != 0
            {
                return None;
            }
            Some(Client { ip, mac, hostname: None, connected: false, upload_bytes: 0, download_bytes: 0, today_upload_bytes: 0, today_download_bytes: 0, blacklisted: false, paused: false, night_schedule: None, schedule_active: false, youtube_limit: None, youtube_limited_remaining_secs: None, youtube_used_today_minutes: None })
        })
        .collect();
    clients.sort_by_key(|c| c.ip);
    clients.dedup_by_key(|c| c.mac);
    clients
}

/// Buang entri ARP subnet asing yang BASI: MAC yang sama sudah
/// punya lease aktif di subnet benar (IP di dalam `subnet`)
/// dengan hostname DHCP terbaca di `clients`. Entri asing
/// seperti itu sisa ARP lama (mis. 137.x masa ICS) sesudah
/// device pindah ke pool kita; menampilkannya membuat tabel
/// berisi baris MAC tanpa nama, dan FORCERENEW ke sana tidak
/// pernah dijawab. Entri asing sungguhan (belum ada lease
/// benar ber-hostname untuk MAC itu) dipertahankan apa adanya
/// supaya tetap tampil + dipaksa renew.
pub fn filter_stale_foreign_clients(
    foreign: Vec<Client>,
    clients: &[Client],
    subnet: Ipv4Subnet,
) -> Vec<Client> {
    foreign
        .into_iter()
        .filter(|f| {
            !clients.iter().any(|c| {
                c.mac == f.mac
                    && subnet.contains(c.ip)
                    && c.hostname.as_deref().is_some_and(|h| !h.trim().is_empty())
            })
        })
        .collect()
}

/// MAC klien yang belum dikenal (untuk notifikasi tray).
/// Klien blacklist/pause tanpa IP tidak dihitung klien baru.
pub fn new_client_macs(
    known: &std::collections::HashSet<[u8; 6]>,
    clients: &[Client],
) -> Vec<[u8; 6]> {
    clients
        .iter()
        .filter(|c| c.connected && !c.ip.is_unspecified() && !known.contains(&c.mac))
        .map(|c| c.mac)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> u32 {
        u32::from(s.parse::<Ipv4Addr>().unwrap())
    }

    fn hotspot_subnet() -> Ipv4Subnet {
        Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 0), 24).unwrap()
    }

    const MAC_A: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
    const MAC_B: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02];
    // dwType MIB_IPNETROW: 3 = dynamic, 4 = static, 2 = invalid.
    const DYNAMIC: u32 = 3;

    #[test]
    fn valid_entries_kept_sorted_by_ip() {
        let raw = vec![
            (ip("192.168.137.20"), MAC_B, DYNAMIC),
            (ip("192.168.137.5"), MAC_A, DYNAMIC),
        ];
        let clients = parse_arp_entries(&raw, hotspot_subnet());
        assert_eq!(
            clients,
            vec![
                Client { ip: Ipv4Addr::new(192, 168, 137, 5), mac: MAC_A, hostname: None, connected: false, upload_bytes: 0, download_bytes: 0, today_upload_bytes: 0, today_download_bytes: 0, blacklisted: false, paused: false, night_schedule: None, schedule_active: false, youtube_limit: None, youtube_limited_remaining_secs: None, youtube_used_today_minutes: None },
                Client { ip: Ipv4Addr::new(192, 168, 137, 20), mac: MAC_B, hostname: None, connected: false, upload_bytes: 0, download_bytes: 0, today_upload_bytes: 0, today_download_bytes: 0, blacklisted: false, paused: false, night_schedule: None, schedule_active: false, youtube_limit: None, youtube_limited_remaining_secs: None, youtube_used_today_minutes: None },
            ]
        );
    }

    #[test]
    fn outside_subnet_dropped() {
        let raw = vec![
            (ip("192.168.1.5"), MAC_A, DYNAMIC),
            (ip("10.0.0.5"), MAC_B, DYNAMIC),
        ];
        assert!(parse_arp_entries(&raw, hotspot_subnet()).is_empty());
    }

    #[test]
    fn broadcast_and_multicast_mac_dropped() {
        let raw = vec![
            (ip("192.168.137.255"), [0xFF; 6], DYNAMIC),
            (ip("192.168.137.6"), [0xFF; 6], DYNAMIC),
            (ip("192.168.137.7"), [0x01, 0x00, 0x5E, 0x00, 0x00, 0x01], DYNAMIC),
        ];
        assert!(parse_arp_entries(&raw, hotspot_subnet()).is_empty());
    }

    #[test]
    fn network_broadcast_and_invalid_entries_dropped() {
        let raw = vec![
            (ip("192.168.137.0"), MAC_A, DYNAMIC),
            (ip("192.168.137.255"), MAC_A, DYNAMIC),
            (ip("192.168.137.8"), MAC_A, 2), // dwType invalid
            (ip("192.168.137.9"), [0; 6], DYNAMIC),
        ];
        assert!(parse_arp_entries(&raw, hotspot_subnet()).is_empty());
    }

    #[test]
    fn duplicate_ip_deduped_first_entry_wins() {
        let raw = vec![
            (ip("192.168.137.5"), MAC_A, DYNAMIC),
            (ip("192.168.137.5"), MAC_B, 4), // static duplikat, MAC beda
        ];
        let clients = parse_arp_entries(&raw, hotspot_subnet());
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].mac, MAC_A);
    }

    #[test]
    fn new_clients_detected_once() {
        let mut clients = parse_arp_entries(
            &[(ip("192.168.137.5"), MAC_A, DYNAMIC), (ip("192.168.137.6"), MAC_B, DYNAMIC)],
            hotspot_subnet(),
        );
        mark_connected(&mut clients, &[MAC_A, MAC_B]);
        let mut known = std::collections::HashSet::new();
        assert_eq!(new_client_macs(&known, &clients), vec![MAC_A, MAC_B]);
        known.insert(MAC_A);
        assert_eq!(new_client_macs(&known, &clients), vec![MAC_B]);
        known.insert(MAC_B);
        assert!(new_client_macs(&known, &clients).is_empty());
    }

    #[test]
    fn invalid_prefix_rejected_valid_subnet_contains() {
        assert!(Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 0), 33).is_none());
        assert!(Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 0), 255).is_none());
        let s = Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 0), 24).unwrap();
        assert_eq!(s.network(), Ipv4Addr::new(192, 168, 137, 0));
        assert_eq!(s.prefix(), 24);
        assert!(s.contains(Ipv4Addr::new(192, 168, 137, 42)));
        assert!(!s.contains(Ipv4Addr::new(192, 168, 138, 42)));
    }

    #[test]
    fn subnet_contains_and_prefix_validation() {
        let s = hotspot_subnet();
        assert!(s.contains(Ipv4Addr::new(192, 168, 137, 200)));
        assert!(!s.contains(Ipv4Addr::new(192, 168, 138, 1)));
        assert!(Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 0), 33).is_none());
        // Host bit di alamat network dinormalisasi.
        let s2 = Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 99), 24).unwrap();
        assert_eq!(s2.network(), Ipv4Addr::new(192, 168, 137, 0));
        // /32 hanya dirinya; /0 semua.
        let host = Ipv4Subnet::new(Ipv4Addr::new(192, 168, 137, 5), 32).unwrap();
        assert!(host.contains(Ipv4Addr::new(192, 168, 137, 5)));
        assert!(!host.contains(Ipv4Addr::new(192, 168, 137, 6)));
        let all = Ipv4Subnet::new(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap();
        assert!(all.contains(Ipv4Addr::new(8, 8, 8, 8)));
    }
    #[test]
    fn mark_connected_only_peer_macs() {
        let mut clients = vec![
            Client { mac: MAC_A, ..Client::default() },
            Client { mac: MAC_B, ..Client::default() },
        ];
        mark_connected(&mut clients, &[MAC_A]);
        assert!(clients[0].connected);
        assert!(!clients[1].connected);
        // Snapshot lama tanpa field connected = tampil.
        let old: Client = serde_json::from_str(
            r#"{"ip":"192.168.50.10","mac":[1,2,3,4,5,6]}"#,
        )
        .unwrap();
        assert!(old.connected);
    }

    #[test]
    fn foreign_arp_clients_only_hotspot_idx_outside_subnet() {
        let subnet = Ipv4Subnet::new(Ipv4Addr::new(192, 168, 50, 0), 24).unwrap();
        let raw = vec![
            (16, ip("192.168.137.50"), MAC_A, DYNAMIC),
            (16, ip("192.168.50.100"), MAC_B, DYNAMIC),
            (12, ip("10.10.0.1"), MAC_B, DYNAMIC),
            (16, ip("192.168.137.51"), MAC_A, DYNAMIC),
            (16, ip("192.168.137.52"), MAC_B, 2),
        ];
        let foreign = parse_foreign_arp_entries(&raw, 16, subnet);
        assert_eq!(foreign.len(), 1);
        assert_eq!(foreign[0].ip, Ipv4Addr::new(192, 168, 137, 50));
        assert_eq!(foreign[0].mac, MAC_A);
    }

    #[test]
    fn stale_foreign_hidden_when_mac_has_named_lease_on_subnet() {
        let subnet = Ipv4Subnet::new(Ipv4Addr::new(192, 168, 50, 0), 24).unwrap();
        let foreign = vec![
            Client { ip: Ipv4Addr::new(192, 168, 137, 84), mac: MAC_A, ..Client::default() },
            Client { ip: Ipv4Addr::new(192, 168, 137, 190), mac: MAC_B, ..Client::default() },
        ];
        // MAC_A sudah lease 50.x ber-hostname: entri 137.x-nya
        // basi, disembunyikan. MAC_B belum: asing sungguhan,
        // tetap tampil untuk FORCERENEW.
        let clients = vec![Client {
            ip: Ipv4Addr::new(192, 168, 50, 10),
            mac: MAC_A,
            hostname: Some("Device-1".to_string()),
            ..Client::default()
        }];
        let kept = filter_stale_foreign_clients(foreign, &clients, subnet);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].mac, MAC_B);
        assert_eq!(kept[0].ip, Ipv4Addr::new(192, 168, 137, 190));
    }

    #[test]
    fn foreign_kept_without_named_lease_on_subnet() {
        let subnet = Ipv4Subnet::new(Ipv4Addr::new(192, 168, 50, 0), 24).unwrap();
        let foreign = || {
            vec![Client { ip: Ipv4Addr::new(192, 168, 137, 84), mac: MAC_A, ..Client::default() }]
        };
        // IP benar tapi hostname belum terbaca: belum terbukti
        // lease aktif, entri asing dipertahankan.
        let no_name = vec![Client {
            ip: Ipv4Addr::new(192, 168, 50, 10),
            mac: MAC_A,
            ..Client::default()
        }];
        assert_eq!(filter_stale_foreign_clients(foreign(), &no_name, subnet).len(), 1);
        // Hostname ada tapi IP masih asing: bukan lease benar.
        let wrong_subnet = vec![Client {
            ip: Ipv4Addr::new(192, 168, 137, 84),
            mac: MAC_A,
            hostname: Some("Device-1".to_string()),
            ..Client::default()
        }];
        assert_eq!(filter_stale_foreign_clients(foreign(), &wrong_subnet, subnet).len(), 1);
    }

}
