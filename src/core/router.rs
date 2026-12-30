//! Mode Router murni: DHCP, DNS forwarder decision, NAT IPv4.
//! Socket/WinDivert di lapisan Windows; logika paket di sini teruji Linux.
use std::collections::{HashMap, HashSet};
use crate::core::config::RouterNet;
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
    net: RouterNet,
}
impl DhcpServer {
    pub fn with_net(net: RouterNet) -> Self {
        Self { leases: HashMap::new(), blacklist: HashSet::new(), net }
    }
}
impl Default for DhcpServer {
    fn default() -> Self { Self::with_net(RouterNet::default()) }
}
impl DhcpServer {
    pub fn handle(&mut self, pkt:&[u8]) -> Option<Vec<u8>> {
        if pkt.len()<240 || pkt[0]!=1 || &pkt[236..240]!=&[99,130,83,99] { return None; }
        let mut msg=None; let mut hostname=None; let mut i=240;
        while i<pkt.len() { let c=pkt[i]; if c==255 {break;} if c==0 {i+=1;continue;} let l=*pkt.get(i+1)? as usize;
            if c==53 && l>=1 {msg=Some(*pkt.get(i+2)?);}
            // Option 12: nama perangkat dari klien (bila dikirim).
            if c==12 && l>=1 { if let Some(raw)=pkt.get(i+2..i+2+l) {
                let name: String = raw.iter().map(|&b| b as char)
                    .filter(|ch| ch.is_ascii_graphic() || *ch==' ')
                    .collect::<String>().trim().chars().take(32).collect();
                if !name.is_empty() { hostname=Some(name); }
            } }
            i+=2+l; }
        let mac:[u8;6]=pkt[28..34].try_into().ok()?;
        if self.blacklist.contains(&mac) { return None; }
        let gateway=self.net.gateway_ip().unwrap_or(GATEWAY);
        let pool_start: Ipv4Addr=self.net.pool_start.parse().unwrap_or(Ipv4Addr::new(192,168,50,POOL_START));
        let pool_end: Ipv4Addr=self.net.pool_end.parse().unwrap_or(Ipv4Addr::new(192,168,50,POOL_END));
        let ip=if let Some(v)=self.leases.get(&mac){v.0}else{
            let used:Vec<u8>=self.leases.values().map(|v|v.0.octets()[3]).collect();
            let host=(pool_start.octets()[3]..=pool_end.octets()[3])
                .find(|h|!used.contains(h)).unwrap_or(pool_start.octets()[3]);
            let mut octets=gateway.octets(); octets[3]=host; Ipv4Addr::from(octets)};
        // Hostname terbaru menang; lease lama tanpa nama tidak
        // menghapus nama yang sudah diketahui.
        let known=self.leases.get(&mac).and_then(|v|v.1.clone());
        self.leases.insert(mac,(ip,hostname.or(known)));
        let reply_type=match msg? {1=>2,3=>5,_=>return None};
        let mut r=vec![0u8;300]; r[0]=2; r[1]=1; r[2]=6; r[4..8].copy_from_slice(&pkt[4..8]);
        r[16..20].copy_from_slice(&ip.octets()); r[20..24].copy_from_slice(&gateway.octets());
        r[28..34].copy_from_slice(&mac); r[236..240].copy_from_slice(&[99,130,83,99]);
        let mut o=240; let mut opt=|r:&mut Vec<u8>,c:u8,v:&[u8]|{r[o]=c;r[o+1]=v.len() as u8;r[o+2..o+2+v.len()].copy_from_slice(v);o+=2+v.len();};
        let dns: Ipv4Addr=self.net.dns.parse().unwrap_or(gateway);
        opt(&mut r,53,&[reply_type]); opt(&mut r,54,&gateway.octets());
        opt(&mut r,51,&self.net.lease_secs.to_be_bytes()); opt(&mut r,1,&[255,255,255,0]);
        opt(&mut r,3,&gateway.octets()); opt(&mut r,6,&dns.octets()); r[o]=255; r.truncate(o+1); Some(r)
    }
}

impl DhcpServer {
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

/// Tipe pesan DHCP (opsi 53) untuk log lapangan.
pub fn dhcp_msg_type(pkt:&[u8])->Option<u8>{
    if pkt.len()<240 || &pkt[236..240]!=&[99,130,83,99] { return None; }
    let mut i=240;
    while i<pkt.len() { let c=pkt[i]; if c==255 {break;} if c==0 {i+=1;continue;}
        let l=*pkt.get(i+1)? as usize; if c==53 && l>=1 {return Some(*pkt.get(i+2)?);} i+=2+l; }
    None
}
pub fn dhcp_msg_name(t:u8)->&'static str{match t{1=>"DISCOVER",2=>"OFFER",3=>"REQUEST",4=>"DECLINE",5=>"ACK",6=>"NAK",7=>"RELEASE",8=>"INFORM",_=>"LAIN"}}

pub fn dns_upstream(query:&[u8], upstream:Ipv4Addr) -> Option<(Ipv4Addr,Vec<u8>)> {
    if query.len()<12 {return None;} Some((upstream, query.to_vec()))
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
    // Audit: TANPA ifIdx di filter forward — nilai ifIdx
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
pub struct NatCounters{pub recv:u64,pub fwd_recv:u64,pub net_recv:u64,pub snat:u64,pub dnat:u64,pub no_map:u64,pub drop:u64,pub send_ok:u64,pub send_fail:u64}
impl NatCounters{
    pub fn summary(&self)->String{
        format!("NAT counter: recv={} fwd={} net={} snat={} dnat={} no_map={} drop={} send_ok={} send_fail={}",
            self.recv,self.fwd_recv,self.net_recv,self.snat,self.dnat,self.no_map,self.drop,self.send_ok,self.send_fail)
    }
}

#[derive(Clone,Copy,PartialEq,Eq,Hash)]
struct Key{proto:u8,ip:Ipv4Addr,port:u16}
#[derive(Default)]
pub struct Nat { out:HashMap<Key,u16>, back:HashMap<(u8,u16),Key>, next:u16, traffic:HashMap<Ipv4Addr,(u64,u64)>, blocked_ips:HashSet<Ipv4Addr>, paused_ips:HashSet<Ipv4Addr> }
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
    /// Pause per IP lease: SNAT+DNAT didrop, lease DHCP utuh.
    pub fn set_paused_ips(&mut self, ips: &[Ipv4Addr]) {
        self.paused_ips = ips.iter().copied().collect();
    }
    /// Total byte per IP klien: (upload SNAT, download DNAT).
    pub fn traffic_snapshot(&self) -> Vec<(Ipv4Addr,u64,u64)> {
        let mut v: Vec<_> = self.traffic.iter()
            .map(|(ip,(up,down))| (*ip,*up,*down)).collect();
        v.sort_by_key(|(ip,_,_)| *ip);
        v
    }
    pub fn outbound(&mut self,p:&mut [u8],public:Ipv4Addr)->bool{
        if p.len()<20||p[0]>>4!=4{return false;} let ihl=(p[0]&15) as usize*4;
        if ihl<20||p.len()<ihl{return false;}
        let proto=p[9];
        match proto { 1=>if p.len()<ihl+8{return false;}, 6|17=>if p.len()<ihl+4{return false;}, _=>return false } let src=Ipv4Addr::new(p[12],p[13],p[14],p[15]);
        if self.blocked_ips.contains(&src) || self.paused_ips.contains(&src) { return false; }
        let sport=if proto==1{u16::from_be_bytes([p[ihl+4],p[ihl+5]])}else{u16::from_be_bytes([p[ihl],p[ihl+1]])};
        let key=Key{proto,ip:src,port:sport};
        let span=(NAT_PORT_END-NAT_PORT_START+1) as u16;
        let mapped=*self.out.entry(key).or_insert_with(||{self.next=self.next.wrapping_add(1);NAT_PORT_START+(self.next%span)});
        self.back.insert((proto,mapped),key);
        self.traffic.entry(src).or_default().0 += p.len() as u64;
        p[12..16].copy_from_slice(&public.octets());
        if proto==1{p[ihl+4..ihl+6].copy_from_slice(&mapped.to_be_bytes());}else{p[ihl..ihl+2].copy_from_slice(&mapped.to_be_bytes());}
        fix_checksums(p); true
    }
    pub fn inbound(&mut self,p:&mut [u8])->bool{
        if p.len()<20||p[0]>>4!=4{return false;} let ihl=(p[0]&15) as usize*4;
        if ihl<20||p.len()<ihl{return false;}
        let proto=p[9];
        match proto { 1=>if p.len()<ihl+8{return false;}, 6|17=>if p.len()<ihl+4{return false;}, _=>return false } let dport=if proto==1{u16::from_be_bytes([p[ihl+4],p[ihl+5]])}else{u16::from_be_bytes([p[ihl+2],p[ihl+3]])};
        let Some(key)=self.back.get(&(proto,dport)).copied() else{return false};
        if self.blocked_ips.contains(&key.ip) || self.paused_ips.contains(&key.ip) { return false; }
        self.traffic.entry(key.ip).or_default().1 += p.len() as u64;
        p[16..20].copy_from_slice(&key.ip.octets());
        if proto==1{p[ihl+4..ihl+6].copy_from_slice(&key.port.to_be_bytes());}else{p[ihl+2..ihl+4].copy_from_slice(&key.port.to_be_bytes());}
        fix_checksums(p); true
    }
}
#[cfg(test)] mod tests{use super::*;
 fn dhcp(t:u8)->Vec<u8>{let mut p=vec![0u8;300];p[0]=1;p[28..34].copy_from_slice(&[1,2,3,4,5,6]);p[236..240].copy_from_slice(&[99,130,83,99]);p[240]=53;p[241]=1;p[242]=t;p[243]=255;p}
 #[test]fn dhcp_offer_ack(){let mut s=DhcpServer::default();let o=s.handle(&dhcp(1)).unwrap();assert_eq!(o[16..20],[192,168,50,100]);let a=s.handle(&dhcp(3)).unwrap();assert!(a.windows(3).any(|w|w==[53,1,5]));}
 #[test]fn dhcp_msg_type_log(){assert_eq!(dhcp_msg_type(&dhcp(1)),Some(1));assert_eq!(dhcp_msg_name(3),"REQUEST");}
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
 #[test]fn dns_forward(){assert!(dns_upstream(&[0u8;12],Ipv4Addr::new(1,1,1,1)).is_some());}
 #[test]fn filter_inbound_per_interface(){
  let f=nat_filter_forward(GATEWAY);
  // Layer NETWORK_FORWARD: inbound/outbound tidak sah (kode 87
  // lapangan); audit: ifIdx juga dibuang dari filter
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
