//! Daftar adapter (GetAdaptersAddresses), subnet adapter, dan klien
//! hotspot dari tabel ARP (GetIpNetTable).

use super::{is_hosted_virtual_adapter, normalize_guid, win32_err, AdapterInfo};
use crate::core::clients::{
    parse_arp_entries, parse_foreign_arp_entries, Client, Ipv4Subnet,
};
use crate::core::hotspot::WinError;
use std::net::Ipv4Addr;
use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetIpNetTable, GAA_FLAG_INCLUDE_GATEWAYS,
    IP_ADAPTER_ADDRESSES_LH, MIB_IPNETROW_LH, MIB_IPNETTABLE,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

/// Adapter mentah termasuk GUID (untuk pencocokan COM/QueryStatus);
/// `AdapterInfo` publik sengaja tanpa GUID sesuai kontrak brief.
#[derive(Debug, Clone)]
pub(crate) struct RawAdapter {
    pub guid: String,
    pub name: String,
    pub description: String,
    pub index: u32,
    pub is_up: bool,
    pub is_hosted_virtual: bool,
    /// Subnet IPv4 unicast pertama adapter ini, bila ada.
    pub ipv4_subnet: Option<Ipv4Subnet>,
    /// Semua alamat IPv4 unicast adapter ini (alamat + prefix
    /// on-link), termasuk APIPA; untuk pembersihan IP sisa persis.
    pub ipv4_addresses: Vec<(Ipv4Addr, u8)>,
    /// Gateway IPv4 pertama adapter (watchdog upstream ping ini).
    pub gateway: Option<Ipv4Addr>,
    /// Server DNS IPv4 adapter (DHCP voucher memberi 10.10.0.1):
    /// forwarder lokal meneruskan ke sini dulu sebelum publik.
    pub dns_servers: Vec<Ipv4Addr>,
}

impl From<&RawAdapter> for AdapterInfo {
    fn from(a: &RawAdapter) -> Self {
        AdapterInfo {
            name: a.name.clone(),
            description: a.description.clone(),
            index: a.index,
            is_up: a.is_up,
            is_hosted_virtual: a.is_hosted_virtual,
        }
    }
}

/// Buffer byte dengan backing ter-align 8 byte. API IpHelper menulis
/// struct berpointer ke buffer ini; Vec<u8> biasa hanya menjamin
/// align 1, jadi cast-nya UB formal. Vec<usize> menjamin align
/// pointer pada target 64-bit.
struct AlignedBuf {
    words: Vec<usize>,
    byte_len: usize,
}

impl AlignedBuf {
    fn new(byte_len: usize) -> Self {
        Self {
            words: vec![0; byte_len.div_ceil(std::mem::size_of::<usize>())],
            byte_len,
        }
    }
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr() as *mut u8
    }
    fn as_ptr(&self) -> *const u8 {
        self.words.as_ptr() as *const u8
    }
    fn len(&self) -> usize {
        self.byte_len
    }
}

/// Panggil API berbuffer-gaya-Win32 (tanya ukuran, isi buffer) dengan
/// retry terbatas bila ukuran yang dibutuhkan tumbuh di antara dua
/// panggilan (ERROR_BUFFER_OVERFLOW). `call` menerima buffer dan
/// ukuran; mengembalikan kode Win32 dan menulis ukuran terpakai/
/// dibutuhkan ke `size`.
fn call_with_growing_buffer(
    stage: &'static str,
    mut call: impl FnMut(Option<*mut u8>, &mut u32) -> u32,
) -> Result<AlignedBuf, WinError> {
    let mut size = 0u32;
    // Panggilan pertama tanpa buffer untuk menanyakan ukuran; kode
    // baliknya memang ERROR_BUFFER_OVERFLOW, bukan kegagalan.
    call(None, &mut size);
    for _ in 0..4 {
        if size == 0 {
            return Err(WinError::new(
                stage,
                0,
                "API melaporkan ukuran buffer 0",
            ));
        }
        let mut buf = AlignedBuf::new(size as usize);
        let mut used = size;
        let rc = call(Some(buf.as_mut_ptr()), &mut used);
        if rc == 0 {
            return Ok(buf);
        }
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            // Ukuran tumbuh; `used` kini ukuran yang dibutuhkan.
            size = used;
            continue;
        }
        return Err(win32_err(stage, rc));
    }
    Err(WinError::new(
        stage,
        ERROR_BUFFER_OVERFLOW.0,
        "ukuran buffer terus tumbuh sesudah 4 percobaan",
    ))
}

/// Semua adapter IPv4 yang dikenal Windows saat ini.
pub(crate) fn adapters_raw() -> Result<Vec<RawAdapter>, WinError> {
    let buf = call_with_growing_buffer("GetAdaptersAddresses", |ptr, size| unsafe {
        GetAdaptersAddresses(
            AF_INET.0 as u32,
            GAA_FLAG_INCLUDE_GATEWAYS,
            None,
            ptr.map(|p| p as *mut IP_ADAPTER_ADDRESSES_LH),
            size,
        )
    })?;
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        // SAFETY: linked list di dalam `buf` yang masih hidup selama
        // loop ini; pointer Next menunjuk ke dalam buffer yang sama.
        let a = unsafe { &*cur };
        let guid = unsafe { a.AdapterName.to_string() }.unwrap_or_default();
        let name = unsafe { a.FriendlyName.to_string() }.unwrap_or_default();
        let description = unsafe { a.Description.to_string() }.unwrap_or_default();
        let index = unsafe { a.Anonymous1.Anonymous.IfIndex };
        let is_hosted_virtual = is_hosted_virtual_adapter(&name, &description);
        let ipv4_addresses = all_ipv4_addresses(a);
        let gateway = first_gateway(a);
        let dns_servers = all_dns_servers(a);
        out.push(RawAdapter {
            guid: normalize_guid(&guid),
            is_up: a.OperStatus == IfOperStatusUp,
            ipv4_subnet: first_ipv4_subnet(&ipv4_addresses),
            ipv4_addresses,
            gateway,
            dns_servers,
            name,
            description,
            index,
            is_hosted_virtual,
        });
        cur = a.Next;
    }
    Ok(out)
}

/// Semua alamat unicast IPv4 adapter (alamat + prefix on-link),
/// urutan apa adanya dari Windows.
fn all_ipv4_addresses(a: &IP_ADAPTER_ADDRESSES_LH) -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    let mut cur = a.FirstUnicastAddress;
    while !cur.is_null() {
        // SAFETY: rantai unicast di dalam buffer GetAdaptersAddresses
        // yang masih hidup selama pemanggilan ini.
        let entry = unsafe { &*cur };
        let sockaddr = entry.Address.lpSockaddr;
        if !sockaddr.is_null() && entry.Address.iSockaddrLength >= 16 {
            let sin = unsafe { &*(sockaddr as *const SOCKADDR_IN) };
            if sin.sin_family == AF_INET {
                // S_addr tersimpan network byte order; from_be
                // mengubahnya ke host order untuk Ipv4Addr::from.
                let addr = Ipv4Addr::from(u32::from_be(unsafe {
                    sin.sin_addr.S_un.S_addr
                }));
                out.push((addr, entry.OnLinkPrefixLength));
            }
        }
        cur = entry.Next;
    }
    out
}

/// Subnet dari alamat unicast IPv4 pertama yang layak. `None` bila
/// adapter belum punya alamat IPv4.
fn first_ipv4_subnet(addresses: &[(Ipv4Addr, u8)]) -> Option<Ipv4Subnet> {
    for &(addr, prefix_len) in addresses {
        // Lewati alamat kosong dan APIPA (169.254/16, tanda DHCP
        // gagal): subnet ICS sungguhan bukan itu. Prefix tak valid
        // juga dilewati ke alamat berikutnya, bukan menggagalkan
        // seluruh pencarian.
        if !addr.is_unspecified() && !addr.is_link_local() {
            if let Some(subnet) = Ipv4Subnet::new(addr, prefix_len) {
                return Some(subnet);
            }
        }
    }
    None
}

/// GUID semua adapter yang dikenal Windows saat ini (AF_UNSPEC,
/// termasuk adapter tanpa IPv4/down), ternormalisasi. Untuk
/// memutuskan apakah `PreferredPublicInterface` menunjuk adapter
/// yang benar-benar hilang; daftar AF_INET saja bisa memalsukan
/// "hilang" untuk adapter yang sedang tidak punya alamat IPv4.
pub(crate) fn adapter_guids() -> Result<Vec<String>, WinError> {
    let buf = call_with_growing_buffer("GetAdaptersAddresses(AF_UNSPEC)", |ptr, size| unsafe {
        GetAdaptersAddresses(
            0, // AF_UNSPEC
            GAA_FLAG_INCLUDE_GATEWAYS,
            None,
            ptr.map(|p| p as *mut IP_ADAPTER_ADDRESSES_LH),
            size,
        )
    })?;
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        // SAFETY: linked list di dalam `buf` yang masih hidup selama
        // loop ini; pointer Next menunjuk ke dalam buffer yang sama.
        let a = unsafe { &*cur };
        let guid = unsafe { a.AdapterName.to_string() }.unwrap_or_default();
        if !guid.is_empty() {
            out.push(normalize_guid(&guid));
        }
        cur = a.Next;
    }
    Ok(out)
}

/// Daftar adapter untuk pemilih upstream di GUI/CLI.
pub fn list_adapters() -> Result<Vec<AdapterInfo>, WinError> {
    Ok(adapters_raw()?.iter().map(AdapterInfo::from).collect())
}

/// Indeks adapter virtual hosted network bila sudah ada di sistem
/// (muncul sesudah hosted network pertama kali dinyalakan; sebelum itu
/// bisa belum ada sama sekali). `None` bukan error.
pub fn hosted_adapter_index() -> Result<Option<u32>, WinError> {
    Ok(adapters_raw()?
        .into_iter()
        .find(|a| a.is_hosted_virtual)
        .map(|a| a.index))
}

/// Subnet IPv4 adapter berindeks `index` (mis. subnet ICS adapter
/// hotspot untuk menyaring tabel ARP). `None` bila adapter tidak ada
/// atau belum punya alamat IPv4.
pub fn adapter_ipv4_subnet(index: u32) -> Result<Option<Ipv4Subnet>, WinError> {
    Ok(adapters_raw()?
        .into_iter()
        .find(|a| a.index == index)
        .and_then(|a| a.ipv4_subnet))
}

/// Alamat IPv4 unicast pertama yang layak pada adapter berindeks
/// `index` (bukan tebakan dari route default: upstream_ip NAT
/// wajib milik adapter upstream yang dipilih). `None` bila
/// adapter tidak ada / belum punya IPv4 non-APIPA.
pub fn adapter_ipv4_address(index: u32) -> Result<Option<Ipv4Addr>, WinError> {
    Ok(adapters_raw()?
        .into_iter()
        .find(|a| a.index == index)
        .and_then(|a| {
            a.ipv4_addresses
                .into_iter()
                .map(|(addr, _)| addr)
                .find(|addr| !addr.is_unspecified() && !addr.is_link_local())
        }))
}

/// Klien hotspot dari tabel ARP Windows, disaring ke `subnet`
/// (biasanya subnet ICS adapter hotspot, mis. 192.168.137.0/24).
/// Penyaringan/rincian entri invalid ada di
/// `core::clients::parse_arp_entries` yang teruji di Linux.
pub fn arp_clients(subnet: Ipv4Subnet) -> Result<Vec<Client>, WinError> {
    let raw = arp_raw()?;
    let raw: Vec<(u32, [u8; 6], u32)> = raw
        .into_iter()
        .map(|(_, addr, mac, ty)| (addr, mac, ty))
        .collect();
    Ok(parse_arp_entries(&raw, subnet))
}

/// Klien subnet asing di interface hotspot (lease DHCP server
/// lain, mis. allocator ICS 192.168.137.x): untuk ditampilkan
/// di tabel + dipaksa renew. Saringan murni di
/// `core::clients::parse_foreign_arp_entries`.
pub fn arp_foreign_clients(
    hotspot_idx: u32,
    subnet: Ipv4Subnet,
) -> Result<Vec<Client>, WinError> {
    Ok(parse_foreign_arp_entries(&arp_raw()?, hotspot_idx, subnet))
}

/// Baris ARP mentah `(dwIndex, addr host-order, mac, dwType)`.
fn arp_raw() -> Result<Vec<(u32, u32, [u8; 6], u32)>, WinError> {
    let buf = call_with_growing_buffer("GetIpNetTable", |ptr, size| unsafe {
        GetIpNetTable(ptr.map(|p| p as *mut MIB_IPNETTABLE), size, false)
    })?;
    // Batasi dwNumEntries terhadap kapasitas buffer sebelum membuat
    // slice baris: header + baris harus muat di buffer ter-align.
    let rows_offset = std::mem::offset_of!(MIB_IPNETTABLE, table);
    if buf.len() < rows_offset {
        return Err(WinError::new(
            "GetIpNetTable",
            0,
            format!("buffer {} byte lebih kecil dari header tabel ARP", buf.len()),
        ));
    }
    let capacity =
        (buf.len() - rows_offset) / std::mem::size_of::<MIB_IPNETROW_LH>();
    // SAFETY: buffer ter-align hasil GetIpNetTable sukses dan cukup
    // besar untuk header.
    let table = unsafe { &*(buf.as_ptr() as *const MIB_IPNETTABLE) };
    if table.dwNumEntries as usize > capacity {
        return Err(WinError::new(
            "GetIpNetTable",
            0,
            format!(
                "dwNumEntries {} melebihi kapasitas buffer {capacity} baris",
                table.dwNumEntries
            ),
        ));
    }
    // SAFETY: jumlah baris terverifikasi muat di buffer yang masih hidup.
    let rows = unsafe {
        std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
    };
    let raw: Vec<(u32, u32, [u8; 6], u32)> = rows
        .iter()
        .map(|r| {
            let mut mac = [0u8; 6];
            let n = (r.dwPhysAddrLen as usize).min(6);
            mac[..n].copy_from_slice(&r.bPhysAddr[..n]);
            // dwAddr network byte order; kontrak parser core
            // meminta host order (u32::from(Ipv4Addr)).
            // dwType: 2 = invalid, 3 = dynamic, 4 = static.
            (
                r.dwIndex,
                u32::from_be(r.dwAddr),
                mac,
                unsafe { r.Anonymous.dwType },
            )
        })
        .collect();
    Ok(raw)
}

/// Gateway IPv4 pertama dari rantai FirstGatewayAddress (butuh
/// GAA_FLAG_INCLUDE_GATEWAYS saat GetAdaptersAddresses).
fn first_gateway(a: &IP_ADAPTER_ADDRESSES_LH) -> Option<Ipv4Addr> {
    let mut cur = a.FirstGatewayAddress;
    while !cur.is_null() {
        // SAFETY: rantai gateway di dalam buffer
        // GetAdaptersAddresses yang masih hidup selama panggilan.
        let entry = unsafe { &*cur };
        let sockaddr = entry.Address.lpSockaddr;
        if !sockaddr.is_null() && entry.Address.iSockaddrLength >= 16 {
            let sin = unsafe { &*(sockaddr as *const SOCKADDR_IN) };
            if sin.sin_family == AF_INET {
                let addr = Ipv4Addr::from(u32::from_be(unsafe {
                    sin.sin_addr.S_un.S_addr
                }));
                if !addr.is_unspecified() {
                    return Some(addr);
                }
            }
        }
        cur = entry.Next;
    }
    None
}

/// Gateway IPv4 adapter berindeks `index` untuk probe watchdog.
pub fn adapter_gateway(index: u32) -> Result<Option<Ipv4Addr>, WinError> {
    Ok(adapters_raw()?
        .into_iter()
        .find(|a| a.index == index)
        .and_then(|a| a.gateway))
}

/// Semua server DNS IPv4 adapter dari rantai
/// FirstDnsServerAddress (termasuk tanpa flag khusus; yang
/// mematikannya hanya GAA_FLAG_SKIP_DNS_SERVER).
fn all_dns_servers(a: &IP_ADAPTER_ADDRESSES_LH) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut cur = a.FirstDnsServerAddress;
    while !cur.is_null() {
        // SAFETY: rantai DNS di dalam buffer GetAdaptersAddresses
        // yang masih hidup selama panggilan ini.
        let entry = unsafe { &*cur };
        let sockaddr = entry.Address.lpSockaddr;
        if !sockaddr.is_null() && entry.Address.iSockaddrLength >= 16 {
            let sin = unsafe { &*(sockaddr as *const SOCKADDR_IN) };
            if sin.sin_family == AF_INET {
                let addr = Ipv4Addr::from(u32::from_be(unsafe {
                    sin.sin_addr.S_un.S_addr
                }));
                if !addr.is_unspecified() && !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        cur = entry.Next;
    }
    out
}

/// Server DNS IPv4 adapter berindeks `index` untuk forwarder
/// lokal + probe watchdog.
pub fn adapter_dns_servers(index: u32) -> Result<Vec<Ipv4Addr>, WinError> {
    Ok(adapters_raw()?
        .into_iter()
        .find(|a| a.index == index)
        .map(|a| a.dns_servers)
        .unwrap_or_default())
}
