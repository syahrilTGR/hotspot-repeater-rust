//! Mode Router murni: DHCP, DNS forwarder decision, NAT IPv4.
//! Socket/WinDivert di lapisan Windows; logika paket di sini teruji Linux.
use std::collections::{HashMap, HashSet};
use crate::core::config::{BandwidthLimit, DnsMode, RouterNet};
use crate::core::queuetree::{classify_port, QueueCounters, QueueTree, QueueTreeLimiter, TrafficClass};
use std::time::{Duration, Instant};
use std::net::Ipv4Addr;

pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(192,168,50,1);
pub const POOL_START: u8 = 100;
pub const POOL_END: u8 = 200;
/// Rentang port/identifier hasil SNAT. Filter NETWORK wajib
/// memakai rentang yang sama persis (lihat nat_filter_network).
pub const NAT_PORT_START: u16 = 30000;
pub const NAT_PORT_END: u16 = 44999;

pub struct DhcpServer {
    leases: HashMap<[u8;6], (Ipv4Addr, Option<String>)>,
    blacklist: HashSet<[u8;6]>,
    /// IP yang di-DECLINE klien (konflik di jaringan): jangan
    /// ditawarkan lagi selama runtime ini hidup.
    declined: HashSet<Ipv4Addr>,
    net: RouterNet,
}
impl DhcpServer {
    pub fn with_net(net: RouterNet) -> Self {
        Self { leases: HashMap::new(), blacklist: HashSet::new(), declined: HashSet::new(), net }
    }
}
impl Default for DhcpServer {
    fn default() -> Self { Self::with_net(RouterNet::default()) }
}
impl DhcpServer {
    pub fn handle(&mut self, pkt:&[u8]) -> Option<Vec<u8>> {
        if pkt.len()<240 || pkt[0]!=1 || &pkt[236..240]!=&[99,130,83,99] { return None; }
        let mut msg=None; let mut hostname=None;
        let mut requested=None; let mut server_id=None;
        let mut i=240;
        while i<pkt.len() { let c=pkt[i]; if c==255 {break;} if c==0 {i+=1;continue;} let l=*pkt.get(i+1)? as usize;
            let val=pkt.get(i+2..i+2+l)?;
            match c {
                53 if l>=1 => msg=Some(val[0]),
                // Option 12: nama perangkat dari klien (bila dikirim).
                12 if l>=1 => {
                    let name: String = val.iter().map(|&b| b as char)
                        .filter(|ch| ch.is_ascii_graphic() || *ch==' ')
                        .collect::<String>().trim().chars().take(32).collect();
                    if !name.is_empty() { hostname=Some(name); }
                }
                // Option 50: IP yang diminta klien (SELECTING /
                // INIT-REBOOT). Option 54: server yang dipilih.
                50 if l==4 => requested=Some(Ipv4Addr::new(val[0],val[1],val[2],val[3])),
                54 if l==4 => server_id=Some(Ipv4Addr::new(val[0],val[1],val[2],val[3])),
                _ => {}
            }
            i+=2+l; }
        let mac:[u8;6]=pkt[28..34].try_into().ok()?;
        let gateway=self.net.gateway_ip().unwrap_or(GATEWAY);
        let pool_start: Ipv4Addr=self.net.pool_start.parse().unwrap_or(Ipv4Addr::new(192,168,50,POOL_START));
        let pool_end: Ipv4Addr=self.net.pool_end.parse().unwrap_or(Ipv4Addr::new(192,168,50,POOL_END));
        let ciaddr=Ipv4Addr::new(pkt[12],pkt[13],pkt[14],pkt[15]);
        let msg=msg?;
        // RELEASE/DECLINE tidak pernah dibalas, tapi wajib
        // membersihkan lease (dulu keduanya ikut membuat lease).
        match msg {
            7 => { self.leases.remove(&mac); return None; }
            4 => {
                if let Some((ip,_))=self.leases.remove(&mac) { self.declined.insert(ip); }
                if let Some(ip)=requested { self.declined.insert(ip); }
                return None;
            }
            1|3|8 => {}
            _ => return None,
        }
        if self.blacklist.contains(&mac) { return None; }
        let in_pool=|ip:Ipv4Addr| ip.octets()[..3]==gateway.octets()[..3]
            && ip.octets()[3]>=pool_start.octets()[3]
            && ip.octets()[3]<=pool_end.octets()[3];
        let taken_by_other=|leases:&HashMap<[u8;6],(Ipv4Addr,Option<String>)>,ip:Ipv4Addr|
            leases.iter().any(|(m,v)| *m!=mac && v.0==ip);
        // INFORM: klien sudah punya IP, hanya minta opsi jaringan.
        // Balas ACK yiaddr=0 tanpa lease/lease-time, tanpa alokasi
        // (Windows mengirim ini untuk WPAD; dulu di-drop + lease
        // sampah tercipta).
        if msg==8 {
            return Some(self.reply(pkt,5,Ipv4Addr::UNSPECIFIED,gateway,false));
        }
        if msg==3 {
            // REQUEST memilih server lain: diam (RFC 2131).
            if let Some(sid)=server_id { if sid!=gateway { return None; } }
            let want=requested.or(if ciaddr.is_unspecified() {None} else {Some(ciaddr)});
            if let Some(want)=want {
                // Klien minta IP lama yang bukan miliknya di subnet
                // ini (lease jaringan sebelumnya / pool berubah /
                // IP dipakai MAC lain): NAK supaya klien SEGERA
                // DISCOVER ulang dan dapat IP sah di koneksi yang
                // sama. Dulu server ACK IP berbeda diam-diam;
                // Android menolak/menunggu timeout, user harus
                // konek ulang manual (konek 2x baru internet).
                let mine=self.leases.get(&mac).map(|v|v.0);
                if !in_pool(want) || taken_by_other(&self.leases,want)
                    || self.declined.contains(&want)
                    || mine.is_some_and(|ip| ip!=want) {
                    self.leases.remove(&mac);
                    return Some(self.reply(pkt,6,Ipv4Addr::UNSPECIFIED,gateway,false));
                }
                self.insert_lease(mac,want,hostname);
                return Some(self.reply(pkt,5,want,gateway,true));
            }
            // REQUEST tanpa IP diminta: ACK lease yang ada/alokasi.
            let Some(ip)=self.allocate(mac,None,pool_start,pool_end,gateway) else {
                return Some(self.reply(pkt,6,Ipv4Addr::UNSPECIFIED,gateway,false));
            };
            self.insert_lease(mac,ip,hostname);
            return Some(self.reply(pkt,5,ip,gateway,true));
        }
        // DISCOVER -> OFFER. Hint option 50 dihormati bila bebas
        // di pool: klien dapat IP yang sama sejak koneksi pertama.
        let hint=requested.filter(|ip| in_pool(*ip)
            && !taken_by_other(&self.leases,*ip) && !self.declined.contains(ip));
        let ip=self.allocate(mac,hint,pool_start,pool_end,gateway)?;
        self.insert_lease(mac,ip,hostname);
        Some(self.reply(pkt,2,ip,gateway,true))
    }
    fn insert_lease(&mut self, mac:[u8;6], ip:Ipv4Addr, hostname:Option<String>) {
        // Hostname terbaru menang; lease lama tanpa nama tidak
        // menghapus nama yang sudah diketahui.
        let known=self.leases.get(&mac).and_then(|v|v.1.clone());
        self.leases.insert(mac,(ip,hostname.or(known)));
    }
    fn allocate(&self, mac:[u8;6], hint:Option<Ipv4Addr>,
                pool_start:Ipv4Addr, pool_end:Ipv4Addr, gateway:Ipv4Addr) -> Option<Ipv4Addr> {
        // Lease lama di luar pool baru (setting pool diganti)
        // tidak ditawarkan lagi: REQUEST-nya akan di-NAK, jadi
        // OFFER harus IP pool sah sejak awal.
        if let Some(v)=self.leases.get(&mac) {
            let o=v.0.octets();
            if o[..3]==gateway.octets()[..3]
                && o[3]>=pool_start.octets()[3] && o[3]<=pool_end.octets()[3] {
                return Some(v.0);
            }
        }
        if let Some(ip)=hint { return Some(ip); }
        let used:Vec<u8>=self.leases.values().map(|v|v.0.octets()[3]).collect();
        // Pool penuh = tidak ada OFFER. Dulu fallback pool_start
        // memberi IP duplikat ke klien berikutnya.
        let host=(pool_start.octets()[3]..=pool_end.octets()[3])
            .find(|h|!used.contains(h) && {
                let mut o=gateway.octets(); o[3]=*h;
                !self.declined.contains(&Ipv4Addr::from(o))
            })?;
        let mut octets=gateway.octets(); octets[3]=host; Some(Ipv4Addr::from(octets))
    }
    fn reply(&self, pkt:&[u8], reply_type:u8, yiaddr:Ipv4Addr,
             gateway:Ipv4Addr, with_lease:bool) -> Vec<u8> {
        let mac:&[u8]=&pkt[28..34];
        let mut r=vec![0u8;300]; r[0]=2; r[1]=1; r[2]=6; r[4..8].copy_from_slice(&pkt[4..8]);
        // Flags (broadcast) + giaddr disalin dari permintaan.
        r[10..12].copy_from_slice(&pkt[10..12]);
        r[16..20].copy_from_slice(&yiaddr.octets());
        r[20..24].copy_from_slice(&gateway.octets());
        r[24..28].copy_from_slice(&pkt[24..28]);
        r[28..34].copy_from_slice(mac); r[236..240].copy_from_slice(&[99,130,83,99]);
        let mut o=240; let mut opt=|r:&mut Vec<u8>,c:u8,v:&[u8]|{r[o]=c;r[o+1]=v.len() as u8;r[o+2..o+2+v.len()].copy_from_slice(v);o+=2+v.len();};
        opt(&mut r,53,&[reply_type]); opt(&mut r,54,&gateway.octets());
        if reply_type!=6 {
            let dns: Ipv4Addr=self.net.dns.parse().unwrap_or(gateway);
            let mut bcast=gateway.octets(); bcast[3]=255;
            if with_lease {
                let lease=self.net.lease_secs;
                opt(&mut r,51,&lease.to_be_bytes());
                // T1/T2 eksplisit: klien renew unicast ke gateway
                // sebelum lease habis, bukan broadcast DISCOVER
                // baru yang terasa putus sesaat.
                opt(&mut r,58,&(lease/2).to_be_bytes());
                opt(&mut r,59,&(lease/8*7).to_be_bytes());
            }
            opt(&mut r,1,&[255,255,255,0]);
            opt(&mut r,28,&bcast);
            opt(&mut r,3,&gateway.octets());
            opt(&mut r,6,&dns.octets());
        }
        r[o]=255; r.truncate(o+1); r
    }
}

impl DhcpServer {
    /// Ganti DNS opsi 6 untuk lease baru/renew berikutnya
    /// (mode DNS diganti live). Lease yang sudah jalan
    /// mempertahankan DNS lamanya sampai renew/reconnect.
    pub fn set_dns(&mut self, dns: Ipv4Addr) {
        self.net.dns = dns.to_string();
    }
    pub fn set_blacklist(&mut self, macs: &[[u8;6]]) {
        self.blacklist = macs.iter().copied().collect();
    }
    /// Snapshot lease: (MAC, IP, hostname option 12 bila ada).
    pub fn leases_snapshot(&self) -> Vec<([u8;6], Ipv4Addr, Option<String>)> {
        let mut v: Vec<_> = self.leases.iter()
            .map(|(mac,(ip,name))| (*mac,*ip,name.clone())).collect();
        v.sort_by_key(|(_,ip,_)| *ip);
        v
    }
}

/// Paket DHCPFORCERENEW (RFC 3203, tipe 9) untuk memaksa
/// klien subnet asing memperbarui lease: ciaddr = IP asing
/// klien, chaddr = MAC-nya, server identifier = gateway
/// kita, flag broadcast supaya sampai walau subnet klien
/// beda dari gateway. Klien yang menghormatinya masuk
/// RENEWING; REQUEST IP asingnya di-NAK `DhcpServer::handle`
/// lalu DISCOVER ulang dan dapat lease pool kita. Klien
/// yang mengabaikan FORCERENEW tanpa autentikasi tetap
/// ter-NAK saat renew terjadwalnya.
pub fn dhcp_forcerenew(mac: [u8; 6], client_ip: Ipv4Addr, gateway: Ipv4Addr) -> Vec<u8> {
    let mut r = vec![0u8; 300];
    r[0] = 2; r[1] = 1; r[2] = 6;
    // xid tetap dari MAC+IP: cukup unik per klien untuk log.
    r[4..8].copy_from_slice(&u32::from(client_ip).to_be_bytes());
    r[10] = 0x80; // broadcast flag
    r[12..16].copy_from_slice(&client_ip.octets());
    r[20..24].copy_from_slice(&gateway.octets());
    r[28..34].copy_from_slice(&mac);
    r[236..240].copy_from_slice(&[99, 130, 83, 99]);
    let mut o = 240;
    let mut opt = |r: &mut Vec<u8>, c: u8, v: &[u8]| {
        r[o] = c; r[o + 1] = v.len() as u8;
        r[o + 2..o + 2 + v.len()].copy_from_slice(v); o += 2 + v.len();
    };
    opt(&mut r, 53, &[9]);
    opt(&mut r, 54, &gateway.octets());
    r[o] = 255; r.truncate(o + 1); r
}

/// Tipe pesan DHCP (opsi 53) untuk log lapangan.
pub fn dhcp_msg_type(pkt:&[u8])->Option<u8>{
    if pkt.len()<240 || &pkt[236..240]!=&[99,130,83,99] { return None; }
    let mut i=240;
    while i<pkt.len() { let c=pkt[i]; if c==255 {break;} if c==0 {i+=1;continue;}
        let l=*pkt.get(i+1)? as usize; if c==53 && l>=1 {return Some(*pkt.get(i+2)?);} i+=2+l; }
    None
}
pub fn dhcp_msg_name(t:u8)->&'static str{match t{1=>"DISCOVER",2=>"OFFER",3=>"REQUEST",4=>"DECLINE",5=>"ACK",6=>"NAK",7=>"RELEASE",8=>"INFORM",9=>"FORCERENEW",_=>"LAIN"}}

/// Kode WinSock kirim DHCP yang layak dicoba ulang sebentar:
/// 10049 WSAEADDRNOTAVAIL (alamat sumber gateway belum terpasang/
/// masih tentative di adapter hotspot — persis saat orphan
/// recovery Stop+Start: thread DHCP hidup sebelum IP statis
/// selesai dipasang, ACK pertama gagal 10049), 10050 WSAENETDOWN,
/// 10051 WSAENETUNREACH, 10065 WSAEHOSTUNREACH (interface baru
/// naik). Kode lain (filter/socket rusak) tidak akan sembuh
/// dengan retry, langsung gagal terlihat di log.
pub fn dhcp_send_retryable(code:i32)->bool{ matches!(code,10049|10050|10051|10065) }

/// Resolver Adblock: AdGuard DNS (blokir iklan/tracker).
pub const DNS_ADBLOCK: [Ipv4Addr; 2] =
    [Ipv4Addr::new(94,140,14,14), Ipv4Addr::new(94,140,15,15)];
/// Resolver Family: Cloudflare for Families malware+dewasa.
/// Pasangannya 1.0.0.3 (se-policy), BUKAN 1.1.1.2 yang hanya
/// memblokir malware: race melawan resolver yang lebih longgar
/// membypass filter dewasa tiap jawaban longgar menang.
pub const DNS_FAMILY: [Ipv4Addr; 2] =
    [Ipv4Addr::new(1,1,1,3), Ipv4Addr::new(1,0,0,3)];

/// Kandidat DNS untuk forwarder lokal menurut mode Pengaturan.
///
/// - Adblock/Family: HANYA pasangan resolver terfilter itu,
///   di-race sesamanya. DNS upstream voucher dan fallback
///   publik TIDAK ikut: jawaban tak-terfilter yang menang race
///   membuat filter tidak berlaku. Harga yang disadari:
///   captive portal voucher yang hanya menjawab lewat DNS-nya
///   sendiri bisa tidak muncul (login dulu mode Upstream).
/// - Custom: IP eksplisit `shared_dns` sendirian. Custom =
///   gateway tidak masuk akal sebagai resolver (loop), jadi
///   jatuh ke race Upstream di bawah.
/// - Upstream (bawaan): DNS adapter upstream Wi-Fi dulu
///   (voucher: 10.10.0.1 — portal sering hanya mengizinkan
///   DNS-nya sendiri / membelokkan DNS publik, jadi query
///   pertama klien ke 1.1.1.1 bisa timeout dan captive check
///   Android membaca "no internet" di koneksi pertama), lalu
///   fallback publik 1.1.1.1/8.8.8.8. Config lama tanpa
///   dns_mode tapi DNS eksplisit bukan gateway dibaca Custom
///   (DnsMode::effective), jadi perilaku lamanya utuh.
/// Kandidat race Upstream di subnet hotspot/gateway/
/// unspecified dibuang supaya tidak loop.
pub fn dns_candidates(mode:DnsMode, shared_dns:Ipv4Addr, gateway:Ipv4Addr,
                      upstream_dns:&[Ipv4Addr]) -> Vec<Ipv4Addr> {
    match mode.effective(shared_dns, gateway) {
        DnsMode::Adblock => return DNS_ADBLOCK.to_vec(),
        DnsMode::Family => return DNS_FAMILY.to_vec(),
        DnsMode::Custom if shared_dns != gateway => return vec![shared_dns],
        // Custom = gateway / Upstream: race di bawah.
        DnsMode::Custom | DnsMode::Upstream => {}
    }
    let mut out:Vec<Ipv4Addr>=Vec::new();
    for ip in upstream_dns.iter().copied()
        .chain([Ipv4Addr::new(1,1,1,1),Ipv4Addr::new(8,8,8,8)]) {
        if ip.is_unspecified() || ip==gateway
            || ip.octets()[..3]==gateway.octets()[..3] { continue; }
        if !out.contains(&ip) { out.push(ip); }
    }
    out
}

/// Respons DNS sah untuk diteruskan ke klien: QR terpasang dan
/// ID sama dengan query. Tanpa ini balasan basi/acak dari
/// kandidat yang kalah race bisa sampai ke klien.
pub fn dns_response_matches(query:&[u8], resp:&[u8]) -> bool {
    query.len()>=12 && resp.len()>=12
        && resp[0..2]==query[0..2] && resp[2]&0x80!=0
}

/// Filter WinDivert NAT. Paket klien tiba INBOUND di adapter
/// hotspot (bukan outbound: outbound hanya paket yang sudah
/// di-route Windows keluar, dan tanpa IP forwarding paket klien
/// tidak pernah sampai sana — akar kegagalan lapangan 20:41).
/// Balasan tiba inbound di upstream menuju IP publik, dibatasi
/// rentang port mapping NAT_PORT_START..=NAT_PORT_END (+ICMP)
/// supaya trafik host
/// sendiri seminimal mungkin ikut tertangkap.
pub fn nat_filter_forward(gateway:Ipv4Addr)->String{
    // Cabang klien SAJA, dibuka di layer NETWORK_FORWARD (1):
    // paket unicast klien ke internet "passing through" mesin,
    // BUKAN ke/dari mesin lokal, jadi layer NETWORK (0) tidak
    // pernah melihatnya (lapangan 23:34 recv=243 snat=0, semua
    // dari cabang upstream; broadcast .255 dulu tertangkap
    // karena local delivery). Grammar: `not` hanya sebelum test
    // tunggal; pengecualian DHCP De Morgan per-test.
    // Audit Neon: TANPA ifIdx di filter forward — nilai ifIdx
    // paket forward tidak bisa diandalkan sebagai gerbang
    // capture (paket klien bisa tidak tertangkap sama sekali);
    // src subnet hotspot + classify() adalah penjaganya.
    // Hanya tcp/udp/icmp yang di-NAT; protokol lain tidak
    // ditangkap supaya tidak di-reinject tanpa terjemahan.
    let o=gateway.octets();
    format!("ip and (tcp or udp or icmp) and ip.SrcAddr >= {0}.{1}.{2}.2 and ip.SrcAddr <= {0}.{1}.{2}.254 and ip.DstAddr != {gateway} and ip.DstAddr != {0}.{1}.{2}.255 and ip.DstAddr < 224.0.0.0 and (not udp or (udp.SrcPort != 68 and udp.DstPort != 67))", o[0], o[1], o[2])
}
/// Cabang balasan SAJA, layer NETWORK (0): dst IP publik lokal.
pub fn nat_filter_network(upstream_idx:u32, upstream_ip:Ipv4Addr)->String{
    format!("ip and inbound and ifIdx == {upstream_idx} and ip.DstAddr == {upstream_ip} and (icmp or (tcp.DstPort >= {NAT_PORT_START} and tcp.DstPort <= {NAT_PORT_END}) or (udp.DstPort >= {NAT_PORT_START} and udp.DstPort <= {NAT_PORT_END}))")
}

/// WINDIVERT_ADDRESS (80 byte): bitfield u32 di offset 8
/// (Layer 0-7, Event 8-15, Sniffed 16, Outbound 17, ...),
/// Network.IfIdx u32 offset 16, SubIfIdx offset 20.
pub fn addr_outbound(addr:&[u8;80])->bool{
    u32::from_le_bytes(addr[8..12].try_into().unwrap()) & (1<<17) != 0
}
pub fn addr_ifidx(addr:&[u8;80])->u32{
    u32::from_le_bytes(addr[16..20].try_into().unwrap())
}
/// Layer handle pada WINDIVERT_ADDRESS (bit 0-7 bitfield offset 8).
pub fn addr_layer(addr:&[u8;80])->u8{
    (u32::from_le_bytes(addr[8..12].try_into().unwrap()) & 0xff) as u8
}
/// Siapkan alamat reinject silang handle: Layer diganti ke layer
/// handle tujuan (0 NETWORK / 1 NETWORK_FORWARD), IfIdx tujuan,
/// SubIfIdx 0, checksum flag valid. Outbound=1 hanya bermakna di
/// layer NETWORK (SNAT keluar upstream); di NETWORK_FORWARD
/// (DNAT ke hotspot) bit itu diabaikan WinDivert, jadi
/// dibersihkan supaya tidak membawa arah basi dari capture.
pub fn addr_redirect_cross(addr:&mut [u8;80], layer:u8, ifidx:u32){
    let mut bits=u32::from_le_bytes(addr[8..12].try_into().unwrap());
    bits = (bits & !0xff) | layer as u32;
    bits |= (1<<21)|(1<<22)|(1<<23); // IP/TCP/UDPChecksum valid
    if layer==0 { bits |= 1<<17; } else { bits &= !(1<<17); }
    addr[8..12].copy_from_slice(&bits.to_le_bytes());
    addr[16..20].copy_from_slice(&ifidx.to_le_bytes());
    addr[20..24].copy_from_slice(&0u32.to_le_bytes());
}

/// Kelas paket NAT. Keputusan utama dari alamat paket, BUKAN
/// metadata WinDivert: lapangan 23:18 filter inbound ifIdx
/// hotspot menangkap 97 paket klien, tapi klasifikasi berbasis
/// inbound+ifIdx menggolongkan semuanya no_map (metadata tidak
/// cocok dengan yang diasumsikan). Filter sudah membatasi
/// capture ke dua cabang sempit, jadi src subnet hotspot pasti
/// paket klien dan dst IP publik pasti kandidat balasan.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum NatClass { Snat, DnatCandidate, NoMap, Drop }
pub fn classify(p:&[u8], public:Ipv4Addr, gateway:Ipv4Addr)->NatClass{
    if p.len()<20 || p[0]>>4!=4 { return NatClass::Drop; }
    // Guard header: IHL minimal 20 byte, hanya ICMP/TCP/UDP
    // yang di-NAT, ICMP wajib header penuh 8 byte (identifier
    // di offset ihl+4) sebelum boleh diterjemahkan.
    let ihl=(p[0]&15) as usize*4;
    if ihl<20 || p.len()<ihl { return NatClass::Drop; }
    match p[9] {
        1 => if p.len()<ihl+8 { return NatClass::Drop; },
        6|17 => if p.len()<ihl+4 { return NatClass::Drop; },
        _ => return NatClass::Drop,
    }
    let frag_off=u16::from_be_bytes([p[6],p[7]]) & 0x1fff;
    if frag_off!=0 { return NatClass::Drop; }
    let src=Ipv4Addr::new(p[12],p[13],p[14],p[15]);
    let dst=Ipv4Addr::new(p[16],p[17],p[18],p[19]);
    let subnet=gateway.octets();
    if dst.octets()==[subnet[0],subnet[1],subnet[2],255] { return NatClass::NoMap; }
    if src.octets()[..3]==subnet[..3] && src!=gateway && dst!=gateway {
        return NatClass::Snat;
    }
    if dst==public { return NatClass::DnatCandidate; }
    NatClass::NoMap
}

#[derive(Default,Debug,Clone,Copy,PartialEq,Eq)]
pub struct NatCounters{pub recv:u64,pub fwd_recv:u64,pub net_recv:u64,pub snat:u64,pub dnat:u64,pub no_map:u64,pub drop:u64,pub rate_limited:u64,pub send_ok:u64,pub send_fail:u64}
impl NatCounters{
    pub fn summary(&self)->String{
        format!("NAT counter: recv={} fwd={} net={} snat={} dnat={} no_map={} drop={} rate_limited={} send_ok={} send_fail={}",
            self.recv,self.fwd_recv,self.net_recv,self.snat,self.dnat,self.no_map,self.drop,self.rate_limited,self.send_ok,self.send_fail)
    }
}

#[derive(Clone,Copy,PartialEq,Eq,Hash)]
struct Key{proto:u8,ip:Ipv4Addr,port:u16}
/// Jendela klien dianggap aktif untuk pembagian Auto-Fair:
/// IP yang mencoba trafik NAT (lolos atau kena limit) dalam
/// jendela ini ikut membagi total; yang diam lebih lama
/// jatahnya kembali ke klien lain.
pub const BANDWIDTH_ACTIVE_WINDOW: Duration = Duration::from_secs(10);

/// Hasil terjemahan NAT. `NoMap` (balasan bukan mapping kita,
/// trafik host sendiri) wajib di-reinject apa adanya oleh
/// lapisan WinDivert, sedangkan `Drop`/`RateLimited` wajib
/// dibuang: paket download ter-limit/ter-pause yang di-reinject
/// tanpa DNAT akan mendarat di stack host sendiri (dst IP
/// publik, port NAT) dan bisa memicu RST ke server.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum NatOutcome { Translated, NoMap, Drop, RateLimited }

/// Token bucket per IP per arah. Token boleh negatif (utang)
/// sesudah paket lebih besar dari kapasitas burst lolos dari
/// bucket penuh, supaya paket jumbo tidak macet selamanya di
/// rate rendah; utang dibayar refill berikutnya.
#[derive(Clone,Copy)]
struct TokenBucket { tokens: f64, last: Instant }

pub struct Nat { out:HashMap<Key,u16>, back:HashMap<(u8,u16),Key>, next:u16, traffic:HashMap<Ipv4Addr,(u64,u64)>, blocked_ips:HashSet<Ipv4Addr>, paused_ips:HashSet<Ipv4Addr>, bandwidth: BandwidthLimit, bandwidth_up: HashMap<Ipv4Addr,TokenBucket>, bandwidth_down: HashMap<Ipv4Addr,TokenBucket>, bandwidth_seen: HashMap<Ipv4Addr,Instant>, ttl_normalize: bool, queue_up: QueueTreeLimiter, queue_down: QueueTreeLimiter, flow_class: HashMap<Key,TrafficClass>, flow_down_bytes: HashMap<Key,u64>, flow_udp_small: HashMap<Key,(u32,Instant)> }
impl Default for Nat {
    fn default() -> Self {
        Self {
            out: HashMap::new(), back: HashMap::new(), next: 0,
            traffic: HashMap::new(), blocked_ips: HashSet::new(),
            paused_ips: HashSet::new(), bandwidth: BandwidthLimit::default(),
            bandwidth_up: HashMap::new(), bandwidth_down: HashMap::new(),
            bandwidth_seen: HashMap::new(),
            // Default nyala, selaras Config::default; service
            // menimpanya dari config saat Start/apply live.
            ttl_normalize: true,
            queue_up: QueueTreeLimiter::default(),
            queue_down: QueueTreeLimiter::default(),
            flow_class: HashMap::new(),
            flow_down_bytes: HashMap::new(),
            flow_udp_small: HashMap::new(),
        }
    }
}
/// TTL paket NAT keluar sesudah normalisasi: nilai bawaan
/// Windows host sendiri.
pub const TTL_NORMALIZED: u8 = 128;
fn csum(data:&[u8])->u16{let mut s=0u32;let mut i=0;while i+1<data.len(){s+=u16::from_be_bytes([data[i],data[i+1]]) as u32;i+=2;}if i<data.len(){s+=(data[i] as u32)<<8;}while s>>16!=0{s=(s&0xffff)+(s>>16);}!(s as u16)}
fn fix_checksums(p:&mut [u8]){let ihl=(p[0]&15) as usize*4;p[10]=0;p[11]=0;let c=csum(&p[..ihl]);p[10..12].copy_from_slice(&c.to_be_bytes());
 let proto=p[9]; if proto==6||proto==17 {let off=ihl;let coff=if proto==6{16}else{6};if p.len()>=off+coff+2{p[off+coff]=0;p[off+coff+1]=0;
  let mut pseudo=Vec::new();pseudo.extend_from_slice(&p[12..20]);pseudo.push(0);pseudo.push(proto);pseudo.extend_from_slice(&((p.len()-ihl) as u16).to_be_bytes());pseudo.extend_from_slice(&p[ihl..]);
  let mut c=csum(&pseudo); if proto==17&&c==0{c=0xffff;} p[off+coff..off+coff+2].copy_from_slice(&c.to_be_bytes());}}
 if proto==1 && p.len()>=ihl+4 {p[ihl+2]=0;p[ihl+3]=0;let c=csum(&p[ihl..]);p[ihl+2..ihl+4].copy_from_slice(&c.to_be_bytes());}}
impl Nat {
    pub fn set_blocked_ips(&mut self, ips: &[Ipv4Addr]) {
        self.blocked_ips = ips.iter().copied().collect();
    }
    /// Buang semua mapping NAT (IP upstream berubah: balasan ke
    /// IP lama tidak akan datang, port mapping lama tidak boleh
    /// bertabrakan dengan socket host di IP baru). Traffic,
    /// blacklist, pause dipertahankan.
    pub fn clear_mappings(&mut self) {
        self.out.clear();
        self.back.clear();
        self.flow_class.clear();
        self.flow_down_bytes.clear();
        self.flow_udp_small.clear();
    }
    /// Pause per IP lease: SNAT+DNAT didrop, lease DHCP utuh.
    pub fn set_paused_ips(&mut self, ips: &[Ipv4Addr]) {
        self.paused_ips = ips.iter().copied().collect();
    }
    /// Terapkan limit bandwidth baru ke runtime hidup. Bucket
    /// dan daftar klien aktif dibuang: rate baru mulai dari
    /// burst penuh, bukan mewarisi utang/token rate lama.
    /// Limit tidak valid (config edit tangan) fail-open jadi
    /// mati, bukan mengunci internet semua klien; service
    /// mencatat peringatannya di log.
    pub fn set_bandwidth_limit(&mut self, limit: BandwidthLimit) {
        self.bandwidth = if limit.validate().is_ok() {
            limit
        } else {
            BandwidthLimit::default()
        };
        self.bandwidth_up.clear();
        self.bandwidth_down.clear();
        self.bandwidth_seen.clear();
    }
    #[cfg(test)]
    pub fn bandwidth_limit(&self) -> BandwidthLimit { self.bandwidth }
    /// Terapkan queue tree baru ke runtime hidup (per arah
    /// bucket terpisah). Tidak valid fail-open jadi mati.
    pub fn set_queue_tree(&mut self, queue: QueueTree) {
        self.queue_up.set_config(queue);
        self.queue_down.set_config(queue);
    }
    #[cfg(test)]
    pub fn queue_tree(&self) -> QueueTree { self.queue_up.config() }
    /// Counter queue tree per kelas dua arah (upload =
    /// SNAT keluar, download = DNAT masuk), kumulatif
    /// sejak runtime mulai.
    pub fn queue_counters(&self) -> QueueCounters {
        QueueCounters {
            enabled: self.queue_up.enabled(),
            upload: self.queue_up.counters(),
            download: self.queue_down.counters(),
        }
    }
    /// Normalisasi TTL SNAT hidup (tanpa restart): paket
    /// klien berikutnya keluar dengan TTL 128, atau TTL asli
    /// klien bila dimatikan. DNAT tidak disentuh: TTL balasan
    /// adalah urusan server/hop di perjalanan pulang.
    pub fn set_ttl_normalize(&mut self, enabled: bool) {
        self.ttl_normalize = enabled;
    }
    #[cfg(test)]
    pub fn ttl_normalize(&self) -> bool { self.ttl_normalize }

    /// Token bucket satu paket. Burst = 250 ms rate efektif,
    /// dijepit 4 KiB..256 KiB: cukup untuk beberapa paket MTU
    /// di rate terendah, tidak jadi ledakan panjang di rate
    /// tinggi. Paket yang tidak lolos dibuang (bukan diantre):
    /// TCP/QUIC klien menurunkan rate sendiri dari drop ini,
    /// sama seperti policer router pada umumnya.
    fn rate_allow(&mut self, ip: Ipv4Addr, download: bool, len: usize, now: Instant) -> bool {
        if !self.bandwidth.is_enabled() { return true; }
        let active = if self.bandwidth.auto_fair {
            self.bandwidth_seen.insert(ip, now);
            self.bandwidth_seen.retain(|_, seen| {
                now.saturating_duration_since(*seen) <= BANDWIDTH_ACTIVE_WINDOW
            });
            self.bandwidth_seen.len()
        } else { 1 };
        let Some(rate_bps) = self.bandwidth.effective_rate_bps(active) else {
            return true;
        };
        let rate_bytes = rate_bps as f64 / 8.0;
        let capacity = (rate_bytes * 0.25).clamp(4096.0, 262144.0);
        let buckets = if download { &mut self.bandwidth_down } else { &mut self.bandwidth_up };
        let bucket = buckets.entry(ip)
            .or_insert(TokenBucket { tokens: capacity, last: now });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.last = now;
        bucket.tokens = (bucket.tokens + elapsed * rate_bytes).min(capacity);
        if bucket.tokens >= len as f64 || bucket.tokens >= capacity {
            bucket.tokens -= len as f64;
            true
        } else {
            false
        }
    }

    /// Total byte per IP klien: (upload SNAT, download DNAT).
    pub fn traffic_snapshot(&self) -> Vec<(Ipv4Addr,u64,u64)> {
        let mut v: Vec<_> = self.traffic.iter()
            .map(|(ip,(up,down))| (*ip,*up,*down)).collect();
        v.sort_by_key(|(ip,_,_)| *ip);
        v
    }
    #[cfg(test)]
    pub fn outbound(&mut self,p:&mut [u8],public:Ipv4Addr)->bool{
        self.outbound_at(p,public,Instant::now())==NatOutcome::Translated
    }
    #[cfg(test)]
    pub fn outbound_at(&mut self,p:&mut [u8],public:Ipv4Addr,now:Instant)->NatOutcome{
        self.outbound_classified(p,public,now,None)
    }
    /// Pola game: aliran UDP paket kecil berkelanjutan
    /// (>=24 paket <=600 byte dalam 10 dtk, bukan DNS/NTP/
    /// QUIC) naik kelas browsing -> game. Hint domain/port
    /// yang sudah dikenal tidak ditimpa.
    fn note_udp_pattern(&mut self,key:Key,proto:u8,remote_port:u16,len:usize,now:Instant,class:TrafficClass)->TrafficClass{
        if proto!=17||len>600||matches!(remote_port,53|123|443){return class;}
        let e=self.flow_udp_small.entry(key).or_insert((0,now));
        if now.saturating_duration_since(e.1).as_secs()>=10{*e=(0,now);}
        e.0+=1;
        if class==TrafficClass::Browsing&&e.0>=24{TrafficClass::Game}else{class}
    }
    pub fn outbound_classified(&mut self,p:&mut [u8],public:Ipv4Addr,now:Instant,hint:Option<TrafficClass>)->NatOutcome{
        if p.len()<20||p[0]>>4!=4{return NatOutcome::Drop;} let ihl=(p[0]&15) as usize*4;
        if ihl<20||p.len()<ihl{return NatOutcome::Drop;}
        let proto=p[9];
        match proto { 1=>if p.len()<ihl+8{return NatOutcome::Drop;}, 6|17=>if p.len()<ihl+4{return NatOutcome::Drop;}, _=>return NatOutcome::Drop } let src=Ipv4Addr::new(p[12],p[13],p[14],p[15]);
        if self.blocked_ips.contains(&src) || self.paused_ips.contains(&src) { return NatOutcome::Drop; }
        if !self.rate_allow(src,false,p.len(),now) { return NatOutcome::RateLimited; }
        let sport=if proto==1{u16::from_be_bytes([p[ihl+4],p[ihl+5]])}else{u16::from_be_bytes([p[ihl],p[ihl+1]])};
        let dport=if proto==1{0}else{u16::from_be_bytes([p[ihl+2],p[ihl+3]])};
        let flow=Key{proto,ip:src,port:sport};
        let class=hint.or_else(||self.flow_class.get(&flow).copied()).unwrap_or_else(||classify_port(proto,dport));
        let class=self.note_udp_pattern(flow,proto,dport,p.len(),now,class);
        self.flow_class.insert(flow,class);
        if !self.queue_up.allow_client(class,p.len(),now,Some(src)) { return NatOutcome::RateLimited; }
        let key=Key{proto,ip:src,port:sport};
        let span=(NAT_PORT_END-NAT_PORT_START+1) as u16;
        let mapped=*self.out.entry(key).or_insert_with(||{self.next=self.next.wrapping_add(1);NAT_PORT_START+(self.next%span)});
        self.back.insert((proto,mapped),key);
        self.traffic.entry(src).or_default().0 += p.len() as u64;
        if self.ttl_normalize { p[8] = TTL_NORMALIZED; }
        p[12..16].copy_from_slice(&public.octets());
        if proto==1{p[ihl+4..ihl+6].copy_from_slice(&mapped.to_be_bytes());}else{p[ihl..ihl+2].copy_from_slice(&mapped.to_be_bytes());}
        fix_checksums(p); NatOutcome::Translated
    }
    #[cfg(test)]
    pub fn inbound(&mut self,p:&mut [u8])->bool{
        self.inbound_at(p,Instant::now())==NatOutcome::Translated
    }
    #[cfg(test)]
    pub fn inbound_at(&mut self,p:&mut [u8],now:Instant)->NatOutcome{
        self.inbound_classified(p,now,None)
    }
    pub fn inbound_classified(&mut self,p:&mut [u8],now:Instant,hint:Option<TrafficClass>)->NatOutcome{
        if p.len()<20||p[0]>>4!=4{return NatOutcome::Drop;} let ihl=(p[0]&15) as usize*4;
        if ihl<20||p.len()<ihl{return NatOutcome::Drop;}
        let proto=p[9];
        match proto { 1=>if p.len()<ihl+8{return NatOutcome::Drop;}, 6|17=>if p.len()<ihl+4{return NatOutcome::Drop;}, _=>return NatOutcome::Drop } let dport=if proto==1{u16::from_be_bytes([p[ihl+4],p[ihl+5]])}else{u16::from_be_bytes([p[ihl+2],p[ihl+3]])};
        let Some(key)=self.back.get(&(proto,dport)).copied() else{return NatOutcome::NoMap};
        if self.blocked_ips.contains(&key.ip) || self.paused_ips.contains(&key.ip) { return NatOutcome::Drop; }
        if !self.rate_allow(key.ip,true,p.len(),now) { return NatOutcome::RateLimited; }
        let sport=if proto==1{0}else{u16::from_be_bytes([p[ihl],p[ihl+1]])};
        let mut class=hint.or_else(||self.flow_class.get(&key).copied()).unwrap_or_else(||classify_port(proto,sport));
        // Flow browsing yang sudah mengunduh >4 MiB adalah
        // unduhan besar: turunkan kelasnya supaya tidak
        // menghabiskan jaminan browsing/call.
        let down_total=self.flow_down_bytes.entry(key).or_default();
        *down_total+=p.len() as u64;
        if class==TrafficClass::Browsing && *down_total>4*1024*1024 {
            class=TrafficClass::Download;
        }
        class=self.note_udp_pattern(key,proto,sport,p.len(),now,class);
        self.flow_class.insert(key,class);
        if !self.queue_down.allow_client(class,p.len(),now,Some(key.ip)) { return NatOutcome::RateLimited; }
        self.traffic.entry(key.ip).or_default().1 += p.len() as u64;
        p[16..20].copy_from_slice(&key.ip.octets());
        if proto==1{p[ihl+4..ihl+6].copy_from_slice(&key.port.to_be_bytes());}else{p[ihl+2..ihl+4].copy_from_slice(&key.port.to_be_bytes());}
        fix_checksums(p); NatOutcome::Translated
    }
}
#[cfg(test)] mod tests{use super::*;
 fn dhcp(t:u8)->Vec<u8>{let mut p=vec![0u8;300];p[0]=1;p[28..34].copy_from_slice(&[1,2,3,4,5,6]);p[236..240].copy_from_slice(&[99,130,83,99]);p[240]=53;p[241]=1;p[242]=t;p[243]=255;p}
 #[test]fn dhcp_offer_ack(){let mut s=DhcpServer::default();let o=s.handle(&dhcp(1)).unwrap();assert_eq!(o[16..20],[192,168,50,100]);let a=s.handle(&dhcp(3)).unwrap();assert!(a.windows(3).any(|w|w==[53,1,5]));}
 #[test]fn dhcp_msg_type_log(){assert_eq!(dhcp_msg_type(&dhcp(1)),Some(1));assert_eq!(dhcp_msg_name(3),"REQUEST");}

 #[test]fn forcerenew_packet_shape(){
  let p=dhcp_forcerenew([0xAA,0xBB,0xCC,0xDD,0xEE,1],Ipv4Addr::new(192,168,137,50),GATEWAY);
  assert_eq!(dhcp_msg_type(&p),Some(9));
  assert_eq!(&p[12..16],&[192,168,137,50]);
  assert_eq!(&p[28..34],&[0xAA,0xBB,0xCC,0xDD,0xEE,1]);
  assert_eq!(p[10],0x80);
 }
 #[test]fn dhcp_send_retryable_codes(){
   // 10049: gateway belum terpasang saat orphan recovery.
   for c in [10049,10050,10051,10065] { assert!(dhcp_send_retryable(c),"{c}"); }
   for c in [0,10013,10022,10035,10054] { assert!(!dhcp_send_retryable(c),"{c}"); }
 }
 #[test]fn nat_roundtrip(){let mut n=Nat::default();let mut p=vec![0u8;28];p[0]=0x45;p[2..4].copy_from_slice(&28u16.to_be_bytes());p[8]=64;p[9]=17;p[12..16].copy_from_slice(&[192,168,50,100]);p[16..20].copy_from_slice(&[8,8,8,8]);p[20..22].copy_from_slice(&1234u16.to_be_bytes());p[22..24].copy_from_slice(&53u16.to_be_bytes());p[24..26].copy_from_slice(&8u16.to_be_bytes());
  assert!(n.outbound(&mut p,Ipv4Addr::new(10,0,0,5)));assert_eq!(&p[12..16],&[10,0,0,5]);
  let mut q=p.clone();q[12..16].copy_from_slice(&[8,8,8,8]);q[16..20].copy_from_slice(&[10,0,0,5]);q[20..22].copy_from_slice(&53u16.to_be_bytes());q[22..24].copy_from_slice(&p[20..22]);
  assert!(n.inbound(&mut q));assert_eq!(&q[16..20],&[192,168,50,100]);assert_eq!(&q[22..24],&[0x04,0xd2]);}
 #[test]fn dhcp_hostname_option12(){
  let mut s=DhcpServer::default();
  let mut p=dhcp(1); p[243]=12; p[244]=6; p[245..251].copy_from_slice(b"HP-Ani"); p[251]=255;
  // dhcp() helper menaruh 255 di 243; susun ulang opsi manual:
  p[240]=53;p[241]=1;p[242]=1;
  assert!(s.handle(&p).is_some());
  let leases=s.leases_snapshot();
  assert_eq!(leases.len(),1);
  assert_eq!(leases[0].1,Ipv4Addr::new(192,168,50,100));
  assert_eq!(leases[0].2.as_deref(),Some("HP-Ani"));
  // REQUEST tanpa hostname tidak menghapus nama.
  assert!(s.handle(&dhcp(3)).is_some());
  assert_eq!(s.leases_snapshot()[0].2.as_deref(),Some("HP-Ani"));
 }
 #[test]fn nat_ttl_normalize_default_on_checksum_sah(){
  // Default nyala: TTL Android 64 keluar jadi 128 (Windows),
  // checksum IP + UDP dihitung ulang dan sah (jumlah
  // komplemen satu header/pseudo-header = 0).
  let mut n=Nat::default(); assert!(n.ttl_normalize());
  let mut p=vec![0u8;28];p[0]=0x45;p[2..4].copy_from_slice(&28u16.to_be_bytes());p[8]=64;p[9]=17;p[12..16].copy_from_slice(&[192,168,50,100]);p[16..20].copy_from_slice(&[8,8,8,8]);p[20..22].copy_from_slice(&1234u16.to_be_bytes());p[22..24].copy_from_slice(&53u16.to_be_bytes());p[24..26].copy_from_slice(&8u16.to_be_bytes());
  assert!(n.outbound(&mut p,Ipv4Addr::new(10,0,0,5)));
  assert_eq!(p[8],128);
  assert_eq!(csum(&p[..20]),0);
  let mut pseudo=Vec::new();pseudo.extend_from_slice(&p[12..20]);pseudo.push(0);pseudo.push(17);pseudo.extend_from_slice(&8u16.to_be_bytes());pseudo.extend_from_slice(&p[20..]);
  assert_eq!(csum(&pseudo),0);
  // Dimatikan live: TTL asli klien dipertahankan.
  n.set_ttl_normalize(false); assert!(!n.ttl_normalize());
  let mut q=vec![0u8;28];q[0]=0x45;q[8]=63;q[9]=17;q[12..16].copy_from_slice(&[192,168,50,100]);q[16..20].copy_from_slice(&[8,8,8,8]);q[20..22].copy_from_slice(&1235u16.to_be_bytes());q[22..24].copy_from_slice(&53u16.to_be_bytes());
  assert!(n.outbound(&mut q,Ipv4Addr::new(10,0,0,5)));
  assert_eq!(q[8],63);
  assert_eq!(csum(&q[..20]),0);
  // Dinyalakan lagi: paket berikutnya ternormalisasi lagi,
  // TTL Windows yang sudah 128 tetap 128.
  n.set_ttl_normalize(true);
  let mut r=q.clone();r[8]=127;r[20..22].copy_from_slice(&1236u16.to_be_bytes());
  assert!(n.outbound(&mut r,Ipv4Addr::new(10,0,0,5)));
  assert_eq!(r[8],128);
 }
 #[test]fn nat_traffic_counts(){
  let mut n=Nat::default(); let mut p=vec![0u8;100];
  p[0]=0x45;p[9]=17;p[12..16].copy_from_slice(&[192,168,50,101]);p[16..20].copy_from_slice(&[8,8,8,8]);
  p[20..22].copy_from_slice(&1234u16.to_be_bytes());p[22..24].copy_from_slice(&53u16.to_be_bytes());
  assert!(n.outbound(&mut p,Ipv4Addr::new(10,0,0,5)));
  let mut q=vec![0u8;200]; q[0]=0x45;q[9]=17;
  q[12..16].copy_from_slice(&[8,8,8,8]);q[16..20].copy_from_slice(&[10,0,0,5]);
  q[20..22].copy_from_slice(&53u16.to_be_bytes());q[22..24].copy_from_slice(&p[20..22]);
  assert!(n.inbound(&mut q));
  assert_eq!(n.traffic_snapshot(),vec![(Ipv4Addr::new(192,168,50,101),100,200)]);
 }
 #[test]fn blacklist_dhcp_and_nat(){
  let mut s=DhcpServer::default();
  s.set_blacklist(&[[1,2,3,4,5,6]]);
  assert!(s.handle(&dhcp(1)).is_none());
  assert!(s.leases_snapshot().is_empty());
  s.set_blacklist(&[]);
  assert!(s.handle(&dhcp(1)).is_some());
  let mut n=Nat::default();
  n.set_blocked_ips(&[Ipv4Addr::new(192,168,50,101)]);
  let mut p=vec![0u8;28]; p[0]=0x45;p[9]=17;
  p[12..16].copy_from_slice(&[192,168,50,101]);p[16..20].copy_from_slice(&[8,8,8,8]);
  p[20..22].copy_from_slice(&1234u16.to_be_bytes());p[22..24].copy_from_slice(&53u16.to_be_bytes());
  assert!(!n.outbound(&mut p,Ipv4Addr::new(10,0,0,5)));
 }
 #[test]fn pause_nat_both_directions(){
  let mut n=Nat::default();
  let mut p=vec![0u8;28]; p[0]=0x45;p[9]=17;
  p[12..16].copy_from_slice(&[192,168,50,101]);p[16..20].copy_from_slice(&[8,8,8,8]);
  p[20..22].copy_from_slice(&1234u16.to_be_bytes());p[22..24].copy_from_slice(&53u16.to_be_bytes());
  assert!(n.outbound(&mut p.clone(),Ipv4Addr::new(10,0,0,5)));
  n.set_paused_ips(&[Ipv4Addr::new(192,168,50,101)]);
  assert!(!n.outbound(&mut p.clone(),Ipv4Addr::new(10,0,0,5)));
  let mut q=vec![0u8;28]; q[0]=0x45;q[9]=17;
  q[12..16].copy_from_slice(&[8,8,8,8]);q[16..20].copy_from_slice(&[10,0,0,5]);
  q[20..22].copy_from_slice(&53u16.to_be_bytes());
  // mapping dari outbound pertama: port NAT pertama 30001
  q[22..24].copy_from_slice(&30001u16.to_be_bytes());
  assert!(!n.inbound(&mut q.clone()));
  n.set_paused_ips(&[]);
  assert!(n.inbound(&mut q));
 }
 fn dhcp_opts(t:u8, mac:[u8;6], opts:&[(u8,&[u8])])->Vec<u8>{
  let mut p=vec![0u8;300];p[0]=1;p[28..34].copy_from_slice(&mac);
  p[236..240].copy_from_slice(&[99,130,83,99]);
  let mut o=240; p[o]=53;p[o+1]=1;p[o+2]=t;o+=3;
  for (c,v) in opts { p[o]=*c;p[o+1]=v.len() as u8;p[o+2..o+2+v.len()].copy_from_slice(v);o+=2+v.len(); }
  p[o]=255;p
 }
 fn reply_type(r:&[u8])->u8{
  let mut i=240; while i<r.len() { let c=r[i]; if c==255 {break;}
   let l=r[i+1] as usize; if c==53 {return r[i+2];} i+=2+l; } 0
 }
 fn has_opt(r:&[u8], want:u8)->bool{
  let mut i=240; while i<r.len() { let c=r[i]; if c==255 {break;}
   let l=r[i+1] as usize; if c==want {return true;} i+=2+l; } false
 }
 #[test]fn dhcp_request_ip_lama_di_nak_bukan_ack_beda(){
  // Klien INIT-REBOOT minta lease jaringan lama 192.168.5.100:
  // NAK -> DISCOVER ulang di koneksi yang sama, bukan ACK IP
  // berbeda yang ditolak Android (konek 2x).
  let mut s=DhcpServer::default();
  let r=s.handle(&dhcp_opts(3,[1,2,3,4,5,6],&[(50,&[192,168,5,100])])).unwrap();
  assert_eq!(reply_type(&r),6);
  assert_eq!(&r[16..20],&[0,0,0,0]);
  assert!(s.leases_snapshot().is_empty());
  // Sesudah NAK, DISCOVER langsung dapat OFFER sah.
  let o=s.handle(&dhcp_opts(1,[1,2,3,4,5,6],&[])).unwrap();
  assert_eq!(reply_type(&o),2);
 }
 #[test]fn dhcp_request_ip_pool_bebas_di_ack(){
  let mut s=DhcpServer::default();
  let r=s.handle(&dhcp_opts(3,[1,2,3,4,5,6],&[(50,&[192,168,50,150])])).unwrap();
  assert_eq!(reply_type(&r),5);
  assert_eq!(&r[16..20],&[192,168,50,150]);
  // MAC lain minta IP yang sama -> NAK.
  let r=s.handle(&dhcp_opts(3,[9,9,9,9,9,9],&[(50,&[192,168,50,150])])).unwrap();
  assert_eq!(reply_type(&r),6);
  // Server-id lain -> diam.
  assert!(s.handle(&dhcp_opts(3,[1,2,3,4,5,6],
   &[(50,&[192,168,50,150]),(54,&[192,168,50,2])])).is_none());
 }
 #[test]fn dhcp_inform_release_decline(){
  let mut s=DhcpServer::default();
  // INFORM: ACK opsi tanpa lease/alokasi.
  let r=s.handle(&dhcp_opts(8,[1,2,3,4,5,6],&[])).unwrap();
  assert_eq!(reply_type(&r),5);
  assert!(has_opt(&r,6) && has_opt(&r,3) && !has_opt(&r,51));
  assert!(s.leases_snapshot().is_empty());
  // RELEASE membersihkan lease tanpa balasan.
  assert!(s.handle(&dhcp_opts(1,[1,2,3,4,5,6],&[])).is_some());
  assert_eq!(s.leases_snapshot().len(),1);
  assert!(s.handle(&dhcp_opts(7,[1,2,3,4,5,6],&[])).is_none());
  assert!(s.leases_snapshot().is_empty());
  // DECLINE: IP tidak ditawarkan lagi ke klien berikutnya.
  let o=s.handle(&dhcp_opts(1,[1,2,3,4,5,6],&[])).unwrap();
  let declined=[o[16],o[17],o[18],o[19]];
  assert!(s.handle(&dhcp_opts(4,[1,2,3,4,5,6],&[(50,&declined)])).is_none());
  let o2=s.handle(&dhcp_opts(1,[9,9,9,9,9,9],&[])).unwrap();
  assert_ne!(&o2[16..20],&declined);
 }
 #[test]fn dhcp_offer_opsi_lengkap_dan_hint(){
  let mut s=DhcpServer::default();
  // Hint option 50 bebas di pool dihormati.
  let o=s.handle(&dhcp_opts(1,[1,2,3,4,5,6],&[(50,&[192,168,50,123])])).unwrap();
  assert_eq!(&o[16..20],&[192,168,50,123]);
  for opt in [1u8,3,6,28,51,54,58,59] { assert!(has_opt(&o,opt),"opsi {opt}"); }
 }
 #[test]fn dns_kandidat_upstream_dulu_fallback_publik(){
  let gw=Ipv4Addr::new(192,168,50,1);
  // Mode bawaan: DNS voucher 10.10.0.1 pertama, publik
  // fallback, duplikat dan alamat subnet hotspot dibuang.
  assert_eq!(
   dns_candidates(DnsMode::Upstream,gw,gw,&[Ipv4Addr::new(10,10,0,1),
    Ipv4Addr::new(192,168,50,1),Ipv4Addr::new(1,1,1,1)]),
   vec![Ipv4Addr::new(10,10,0,1),Ipv4Addr::new(1,1,1,1),Ipv4Addr::new(8,8,8,8)]);
  // Tanpa DNS upstream: publik saja.
  assert_eq!(dns_candidates(DnsMode::Upstream,gw,gw,&[]),
   vec![Ipv4Addr::new(1,1,1,1),Ipv4Addr::new(8,8,8,8)]);
  // Config lama tanpa dns_mode tapi DNS eksplisit: tetap
  // sendirian (efektif Custom), bukan race upstream.
  assert_eq!(dns_candidates(DnsMode::Upstream,Ipv4Addr::new(94,140,14,14),gw,
    &[Ipv4Addr::new(10,10,0,1)]),
   vec![Ipv4Addr::new(94,140,14,14)]);
 }
 #[test]fn dns_kandidat_adblock_family_hanya_terfilter(){
  let gw=Ipv4Addr::new(192,168,50,1);
  let voucher=[Ipv4Addr::new(10,10,0,1)];
  // Adblock: hanya pasangan AdGuard. DNS voucher + publik
  // tak-terfilter tidak boleh ikut race, dan sisa IP
  // eksplisit lama tidak membypass mode terpilih.
  for shared in [gw,Ipv4Addr::new(8,8,8,8)] {
   assert_eq!(dns_candidates(DnsMode::Adblock,shared,gw,&voucher),
    vec![Ipv4Addr::new(94,140,14,14),Ipv4Addr::new(94,140,15,15)]);
   // Family: hanya pasangan Cloudflare malware+dewasa
   // se-policy (1.1.1.3/1.0.0.3), bukan 1.1.1.2.
   assert_eq!(dns_candidates(DnsMode::Family,shared,gw,&voucher),
    vec![Ipv4Addr::new(1,1,1,3),Ipv4Addr::new(1,0,0,3)]);
  }
 }
 #[test]fn dns_kandidat_custom_sendirian(){
  let gw=Ipv4Addr::new(192,168,50,1);
  let voucher=[Ipv4Addr::new(10,10,0,1)];
  assert_eq!(dns_candidates(DnsMode::Custom,Ipv4Addr::new(9,9,9,9),gw,&voucher),
   vec![Ipv4Addr::new(9,9,9,9)]);
  // Custom = gateway adalah loop; jatuh ke race upstream.
  assert_eq!(dns_candidates(DnsMode::Custom,gw,gw,&voucher),
   vec![Ipv4Addr::new(10,10,0,1),Ipv4Addr::new(1,1,1,1),Ipv4Addr::new(8,8,8,8)]);
 }
 #[test]fn dhcp_set_dns_mengganti_opsi6_lease_berikutnya(){
  let mut s=DhcpServer::default();
  s.set_dns(Ipv4Addr::new(94,140,14,14));
  let o=s.handle(&dhcp(1)).unwrap();
  // Opsi 6 (DNS) 4 byte berisi IP kustom persis.
  assert!(o.windows(6).any(|w|w==[6,4,94,140,14,14]));
  s.set_dns(Ipv4Addr::new(192,168,50,1));
  let o=s.handle(&dhcp(1)).unwrap();
  assert!(o.windows(6).any(|w|w==[6,4,192,168,50,1]));
 }
 #[test]fn dns_respons_harus_id_dan_qr_cocok(){
  let q=[0x12,0x34,0x01,0x00,0,1,0,0,0,0,0,0];
  let mut r=q; r[2]=0x81;
  assert!(dns_response_matches(&q,&r));
  r[0]=0x99; assert!(!dns_response_matches(&q,&r));
  r=q; assert!(!dns_response_matches(&q,&r)); // QR belum terpasang
 }
 #[test]fn filter_inbound_per_interface(){
  let f=nat_filter_forward(GATEWAY);
  // Layer NETWORK_FORWARD: inbound/outbound tidak sah (kode 87
  // lapangan); audit Neon: ifIdx juga dibuang dari filter
  // forward, capture dibatasi tcp/udp/icmp + src subnet.
  assert!(!f.contains("ifIdx"),"{f}");
  assert!(f.contains("ip and (tcp or udp or icmp)"),"{f}");
  assert!(!f.contains("inbound"),"{f}");
  assert!(!f.contains("outbound"),"{f}");
  assert!(f.contains("ip.DstAddr != 192.168.50.1"),"{f}");
  assert!(f.contains("(not udp or (udp.SrcPort != 68 and udp.DstPort != 67))"),"{f}");
  assert!(!f.contains("not ("),"{f}");
  let n=nat_filter_network(12,Ipv4Addr::new(10,10,0,104));
  assert!(n.contains("inbound and ifIdx == 12"),"{n}");
  assert!(n.contains("ip.DstAddr == 10.10.0.104"),"{n}");
  // Rentang port filter NETWORK selaras persis port SNAT.
  assert!(n.contains("tcp.DstPort >= 30000 and tcp.DstPort <= 44999"),"{n}");
  assert!(n.contains("udp.DstPort >= 30000 and udp.DstPort <= 44999"),"{n}");
  assert!(!n.contains("40000"),"{n}");
 }
 #[test]fn classify_hotspot_vs_upstream(){
  let public=Ipv4Addr::new(10,10,0,104);
  let mut p=vec![0u8;28]; p[0]=0x45; p[9]=1;
  // Paket klien: src subnet hotspot -> internet = SNAT,
  // apa pun metadata ifIdx/outbound-nya.
  p[12..16].copy_from_slice(&[192,168,50,101]);
  p[16..20].copy_from_slice(&[1,1,1,1]);
  assert_eq!(classify(&p,public,GATEWAY),NatClass::Snat);
  // Balasan: dst IP publik = kandidat DNAT.
  p[12..16].copy_from_slice(&[1,1,1,1]);
  p[16..20].copy_from_slice(&[10,10,0,104]);
  assert_eq!(classify(&p,public,GATEWAY),NatClass::DnatCandidate);
  // Ke gateway sendiri bukan NAT.
  p[12..16].copy_from_slice(&[192,168,50,101]);
  p[16..20].copy_from_slice(&[192,168,50,1]);
  assert_eq!(classify(&p,public,GATEWAY),NatClass::NoMap);
  // Broadcast subnet bukan NAT (lapangan 23:22 snat broadcast).
  p[16..20].copy_from_slice(&[192,168,50,255]);
  assert_eq!(classify(&p,public,GATEWAY),NatClass::NoMap);
  // Trafik lain no_map, fragmen lanjutan drop.
  p[12..16].copy_from_slice(&[10,10,0,1]);
  p[16..20].copy_from_slice(&[10,10,0,2]);
  assert_eq!(classify(&p,public,GATEWAY),NatClass::NoMap);
  p[7]=1;
  assert_eq!(classify(&p,public,GATEWAY),NatClass::Drop);
 }
 #[test]fn icmp_nat_roundtrip(){
  let mut n=Nat::default(); let mut p=vec![0u8;28];
  p[0]=0x45;p[8]=64;p[9]=1;
  p[12..16].copy_from_slice(&[192,168,50,101]);p[16..20].copy_from_slice(&[1,1,1,1]);
  p[20]=8;p[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
  assert!(n.outbound(&mut p,Ipv4Addr::new(10,10,0,104)));
  assert_eq!(&p[12..16],&[10,10,0,104]);
  let mapped=u16::from_be_bytes([p[24],p[25]]); assert!((NAT_PORT_START..=NAT_PORT_END).contains(&mapped));
  let mut q=p.clone();q[12..16].copy_from_slice(&[1,1,1,1]);q[16..20].copy_from_slice(&[10,10,0,104]);q[20]=0;
  assert!(n.inbound(&mut q));
  assert_eq!(&q[16..20],&[192,168,50,101]);
  assert_eq!(&q[24..26],&[0x12,0x34]);
 }

 #[test]fn addr_redirect_cross_sets_layer_ifidx_outbound(){
  // SNAT: capture FORWARD (layer 1) -> reinject NETWORK (0)
  // outbound upstream.
  let mut a=[0u8;80]; a[8]=1; a[16..20].copy_from_slice(&16u32.to_le_bytes());
  addr_redirect_cross(&mut a,0,12);
  assert_eq!(addr_layer(&a),0); assert!(addr_outbound(&a)); assert_eq!(addr_ifidx(&a),12);
  // DNAT: capture NETWORK (0) -> reinject FORWARD (1) IfIdx
  // hotspot, outbound dibersihkan.
  let mut b=[0u8;80]; b[16..20].copy_from_slice(&12u32.to_le_bytes());
  addr_redirect_cross(&mut b,1,16);
  assert_eq!(addr_layer(&b),1); assert!(!addr_outbound(&b)); assert_eq!(addr_ifidx(&b),16);
 }
 #[test]fn nat_guards_ihl_proto_icmp_len(){
  let public=Ipv4Addr::new(10,10,0,104);
  let mut p=vec![0u8;28]; p[0]=0x44; p[9]=17; // IHL 16 < 20
  p[12..16].copy_from_slice(&[192,168,50,101]); p[16..20].copy_from_slice(&[1,1,1,1]);
  assert_eq!(classify(&p,public,GATEWAY),NatClass::Drop);
  let mut n=Nat::default(); assert!(!n.outbound(&mut p,public));
  p[0]=0x45; p[9]=47; // GRE: bukan ICMP/TCP/UDP
  assert_eq!(classify(&p,public,GATEWAY),NatClass::Drop);
  assert!(!n.outbound(&mut p,public)); assert!(!n.inbound(&mut p));
  p[9]=1; p.truncate(24); // ICMP len < ihl+8
  assert_eq!(classify(&p,public,GATEWAY),NatClass::Drop);
  assert!(!n.outbound(&mut p,public)); assert!(!n.inbound(&mut p));
  p.resize(28,0); // ICMP penuh lolos guard
  assert_eq!(classify(&p,public,GATEWAY),NatClass::Snat);
 }

 fn udp_up(src_last:u8,len:usize)->Vec<u8>{
  let mut p=vec![0u8;len]; p[0]=0x45;p[9]=17;
  p[12..16].copy_from_slice(&[192,168,50,src_last]);p[16..20].copy_from_slice(&[8,8,8,8]);
  p[20..22].copy_from_slice(&1234u16.to_be_bytes());p[22..24].copy_from_slice(&53u16.to_be_bytes());
  p
 }
 fn udp_down(mapped:u16,len:usize)->Vec<u8>{
  let mut q=vec![0u8;len]; q[0]=0x45;q[9]=17;
  q[12..16].copy_from_slice(&[8,8,8,8]);q[16..20].copy_from_slice(&[10,0,0,5]);
  q[20..22].copy_from_slice(&53u16.to_be_bytes());q[22..24].copy_from_slice(&mapped.to_be_bytes());
  q
 }
 #[test]fn bandwidth_off_default_tidak_membatasi(){
  let mut n=Nat::default(); let t0=Instant::now();
  for _ in 0..20 {
   assert_eq!(n.outbound_at(&mut udp_up(101,10000),Ipv4Addr::new(10,0,0,5),t0),
    NatOutcome::Translated);
  }
 }
 #[test]fn queue_tree_download_flood_call_tetap_lewat(){
  let mut n=Nat::default();
  assert!(!n.queue_tree().enabled);
  n.set_queue_tree(QueueTree{enabled:true,total_kbps:800,..QueueTree::default()});
  let t0=Instant::now(); let public=Ipv4Addr::new(10,0,0,5);
  let mut limited=false;
  for _ in 0..100 {
   if n.outbound_classified(&mut udp_up(101,1500),public,t0,Some(TrafficClass::Download))==NatOutcome::RateLimited { limited=true; }
  }
  assert!(limited);
  assert_eq!(n.outbound_classified(&mut udp_up(102,1500),public,t0,Some(TrafficClass::Call)),NatOutcome::Translated);
  assert_eq!(n.outbound_classified(&mut udp_up(101,1500),public,t0,Some(TrafficClass::Download)),NatOutcome::RateLimited);
 }
 #[test]fn bandwidth_per_klien_burst_lalu_drop_lalu_refill(){
  // 800 kbps = 100_000 B/s, burst 250 ms = 25_000 byte.
  let mut n=Nat::default();
  n.set_bandwidth_limit(BandwidthLimit{per_client_kbps:800,total_kbps:0,auto_fair:false});
  let t0=Instant::now(); let public=Ipv4Addr::new(10,0,0,5);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  // Sisa token 5_000 < paket 10_000: drop, tidak dihitung traffic.
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::RateLimited);
  assert_eq!(n.traffic_snapshot(),vec![(Ipv4Addr::new(192,168,50,101),20000,0)]);
  // Klien lain bucket-nya sendiri, tidak ikut habis.
  assert_eq!(n.outbound_at(&mut udp_up(102,10000),public,t0),NatOutcome::Translated);
  // 100 ms kemudian refill 10_000: satu paket lagi lolos.
  let t1=t0+Duration::from_millis(100);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t1),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t1),NatOutcome::RateLimited);
 }
 #[test]fn bandwidth_arah_terpisah_dan_outcome_download(){
  let mut n=Nat::default();
  n.set_bandwidth_limit(BandwidthLimit{per_client_kbps:800,total_kbps:0,auto_fair:false});
  let t0=Instant::now(); let public=Ipv4Addr::new(10,0,0,5);
  // Habiskan bucket upload (mapping pertama port 30001).
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::RateLimited);
  // Download bucket sendiri: burst penuh walau upload habis,
  // lalu RateLimited (bukan NoMap: WinDivert wajib membuang,
  // bukan reinject tanpa DNAT ke stack host).
  assert_eq!(n.inbound_at(&mut udp_down(30001,10000),t0),NatOutcome::Translated);
  assert_eq!(n.inbound_at(&mut udp_down(30001,10000),t0),NatOutcome::Translated);
  assert_eq!(n.inbound_at(&mut udp_down(30001,10000),t0),NatOutcome::RateLimited);
  // Port tanpa mapping tetap NoMap (trafik host, reinject).
  assert_eq!(n.inbound_at(&mut udp_down(31000,100),t0),NatOutcome::NoMap);
  // Pause download = Drop, bukan NoMap/reinject.
  n.set_paused_ips(&[Ipv4Addr::new(192,168,50,101)]);
  assert_eq!(n.inbound_at(&mut udp_down(30001,100),t0),NatOutcome::Drop);
 }
 #[test]fn bandwidth_auto_fair_bagi_rata_dan_redistribusi(){
  // Total 800 kbps = 100_000 B/s dibagi klien aktif.
  let mut n=Nat::default();
  n.set_bandwidth_limit(BandwidthLimit{per_client_kbps:0,total_kbps:800,auto_fair:true});
  let t0=Instant::now(); let public=Ipv4Addr::new(10,0,0,5);
  // A sendirian: rate penuh, burst 25_000.
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  // B gabung: sekarang 2 aktif, rate tiap klien 50_000 B/s,
  // burst B 12_500 -> satu paket 10_000 lolos, berikutnya drop.
  assert_eq!(n.outbound_at(&mut udp_up(102,10000),public,t0),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(102,10000),public,t0),NatOutcome::RateLimited);
  // A ikut menyusut: tokennya dijepit kapasitas baru 12_500
  // (sisa 5_000), paket 10_000 belum lolos.
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::RateLimited);
  // B diam melewati jendela aktif: jatahnya kembali ke A
  // (burst penuh 25_000 lagi, dua paket lolos).
  let t1=t0+BANDWIDTH_ACTIVE_WINDOW+Duration::from_secs(1);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t1),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t1),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t1),NatOutcome::RateLimited);
 }
 #[test]fn bandwidth_paket_lebih_besar_dari_burst(){
  // 64 kbps = 8_000 B/s, burst dijepit minimum 4_096 byte.
  // Paket 9_000 dari bucket penuh tetap lolos (utang token),
  // berikutnya menunggu utang terbayar.
  let mut n=Nat::default();
  n.set_bandwidth_limit(BandwidthLimit{per_client_kbps:64,total_kbps:0,auto_fair:false});
  let t0=Instant::now(); let public=Ipv4Addr::new(10,0,0,5);
  assert_eq!(n.outbound_at(&mut udp_up(101,9000),public,t0),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,9000),public,t0),NatOutcome::RateLimited);
  let t1=t0+Duration::from_secs(2);
  assert_eq!(n.outbound_at(&mut udp_up(101,9000),public,t1),NatOutcome::Translated);
 }
 #[test]fn bandwidth_limit_invalid_fail_open_dan_reset_bucket(){
  let mut n=Nat::default(); let t0=Instant::now(); let public=Ipv4Addr::new(10,0,0,5);
  // Auto-Fair tanpa total (config edit tangan): mati, bukan kunci.
  n.set_bandwidth_limit(BandwidthLimit{per_client_kbps:0,total_kbps:0,auto_fair:true});
  assert_eq!(n.bandwidth_limit(),BandwidthLimit::default());
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  // Terapkan ulang limit yang sama membuang bucket lama:
  // burst mulai penuh lagi.
  let limit=BandwidthLimit{per_client_kbps:800,total_kbps:0,auto_fair:false};
  n.set_bandwidth_limit(limit);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::RateLimited);
  n.set_bandwidth_limit(limit);
  assert_eq!(n.outbound_at(&mut udp_up(101,10000),public,t0),NatOutcome::Translated);
 }
 #[test]fn nat_port_range_30000_44999(){
  let mut n=Nat::default();
  for i in 0..64u16 {
   let mut p=vec![0u8;28]; p[0]=0x45;p[9]=17;
   p[12..16].copy_from_slice(&[192,168,50,101]);p[16..20].copy_from_slice(&[8,8,8,8]);
   p[20..22].copy_from_slice(&(1000+i).to_be_bytes());p[22..24].copy_from_slice(&53u16.to_be_bytes());
   assert!(n.outbound(&mut p,Ipv4Addr::new(10,10,0,104)));
   let mapped=u16::from_be_bytes([p[20],p[21]]);
   assert!((30000..=44999).contains(&mapped),"{mapped}");
  }
 }
}
