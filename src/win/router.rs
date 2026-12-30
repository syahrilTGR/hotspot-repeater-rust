//! Runtime Mode Router Windows: IP statis, DHCP/DNS UDP, NAT WinDivert.
//! Semua bind/open dilakukan synchronous di start(): kegagalan
//! runtime adalah kegagalan Start, bukan thread mati diam-diam.
use crate::core::config::RouterNet;
use crate::core::hotspot::WinError;
use crate::core::router::{
    addr_ifidx, addr_layer, addr_outbound, addr_redirect_cross, classify, dhcp_msg_name, dhcp_msg_type, dns_upstream, nat_filter_forward, nat_filter_network, DhcpServer, Nat, NatClass, GATEWAY,
    NatCounters,
};
use std::ffi::CString;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Guard WSAStartup/WSACleanup seimbang. bind_udp memakai
/// socket() mentah WinSock: tanpa WSAStartup lebih dulu,
/// socket() gagal WSANOTINITIALISED (10093). Dulu WSAStartup
/// terpicu implisit oleh UdpSocket::connect penebak upstream_ip;
/// jalur itu dihapus (audit) sehingga Start gagal 10093.
/// Guard dipegang RouterRuntime dan di-drop paling akhir
/// (field terakhir), sesudah thread DHCP/DNS di-join di stop().
struct WsaGuard;
impl WsaGuard {
    fn acquire() -> Result<Self, WinError> {
        use windows::Win32::Networking::WinSock::{WSAStartup, WSADATA};
        unsafe {
            let mut data = WSADATA::default();
            // MAKEWORD(2,2)
            let r = WSAStartup(0x0202, &mut data);
            if r != 0 {
                return Err(WinError::new("WSAStartup router", r as u32, "inisialisasi WinSock gagal"));
            }
        }
        Ok(Self)
    }
}
impl Drop for WsaGuard {
    fn drop(&mut self) {
        unsafe { windows::Win32::Networking::WinSock::WSACleanup(); }
    }
}

pub struct RouterRuntime {
    dhcp_server: Arc<std::sync::Mutex<DhcpServer>>,
    paused_macs: Arc<std::sync::Mutex<std::collections::HashSet<[u8;6]>>>,
    nat: Arc<std::sync::Mutex<Nat>>,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    divert: Vec<(Divert, Handle)>,
    pub dhcp_addr: std::net::SocketAddr,
    pub dns_addr: std::net::SocketAddr,
    // Field terakhir: WSACleanup sesudah socket/thread mati.
    _wsa: WsaGuard,
}
impl RouterRuntime {
    pub fn start(
        hotspot_name: &str,
        upstream_name: &str,
        hotspot_idx: u32,
        upstream_idx: u32,
        upstream_ip: Ipv4Addr,
        net: RouterNet,
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<Self, WinError> {
        if upstream_ip.is_unspecified() {
            return Err(WinError::new("router NAT", 0, "IP upstream tidak diketahui"));
        }
        // WSAStartup eksplisit SEBELUM socket DHCP/DNS mentah.
        // Pada jalur gagal di bawah, guard lokal ter-drop sesudah
        // thread di-join (return), jadi cleanup tetap seimbang.
        let wsa = WsaGuard::acquire()?;
        // Bind + thread DHCP DULU sebelum IP statis/WinDivert:
        // radio sudah menyala sebelum runtime start, klien bisa
        // DISCOVER seketika; socket yang sudah bind mengantrekan
        // datagram, thread langsung melayani.
        let dhcp = bind_udp(67).map_err(|e| {
            WinError::new("DHCP router bind UDP 67", e.raw_os_error().unwrap_or(0) as u32, e.to_string())
        })?;
        let dhcp_addr = dhcp.local_addr().map_err(|e| WinError::new("DHCP router local_addr", 0, e.to_string()))?;
        enable_pktinfo(&dhcp).map_err(|e| WinError::new("DHCP router IP_PKTINFO", e as u32, "setsockopt gagal"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        let gateway = net.gateway_ip().unwrap_or(GATEWAY);
        let dhcp_server = Arc::new(std::sync::Mutex::new(DhcpServer::with_net(net.clone())));
        { let stop = stop.clone(); let log = log.clone(); let dhcp_server = dhcp_server.clone();
          threads.push(std::thread::spawn(move || {
            let _ = dhcp.set_broadcast(true);
            let _ = dhcp.set_read_timeout(Some(std::time::Duration::from_millis(500)));
            let mut buf = [0u8; 2048];
            log(format!("DHCP thread hidup: wildcard 0.0.0.0:67, filter ifIdx={hotspot_idx}"));
            while !stop.load(Ordering::Relaxed) {
                match recv_on_interface(&dhcp, &mut buf, hotspot_idx) {
                    Recv::Packet(n) => {
                        let t = dhcp_msg_type(&buf[..n]);
                        let mac = if n >= 34 { format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", buf[28],buf[29],buf[30],buf[31],buf[32],buf[33]) } else { "?".into() };
                        log(format!("DHCP terima {} dari MAC {mac} ({n} byte)", t.map(dhcp_msg_name).unwrap_or("BUKAN-DHCP")));
                        match dhcp_server.lock().unwrap_or_else(|e| e.into_inner()).handle(&buf[..n]) {
                            Some(r) => {
                                let rt = dhcp_msg_type(&r).map(dhcp_msg_name).unwrap_or("?");
                                let yi = if r.len() >= 20 { Ipv4Addr::new(r[16],r[17],r[18],r[19]) } else { Ipv4Addr::UNSPECIFIED };
                                // Balasan broadcast WAJIB keluar interface
                                // hotspot: send_to 255.255.255.255 dari
                                // socket wildcard membiarkan Windows memilih
                                // egress (bisa upstream) -> OFFER hilang,
                                // klien stuck obtaining IP (intermiten).
                                match send_on_interface(&dhcp, &r, hotspot_idx, gateway) {
                                    Ok(sent) => log(format!("DHCP kirim {rt} yiaddr={yi} via ifIdx={hotspot_idx} ({sent} byte)")),
                                    Err(e) => log(format!("DHCP kirim {rt} yiaddr={yi} GAGAL kode {e}")),
                                }
                            }
                            None => log(format!("DHCP drop: handle menolak {} MAC {mac}", t.map(dhcp_msg_name).unwrap_or("BUKAN-DHCP"))),
                        }
                    }
                    Recv::Drop(why) => log(format!("DHCP drop filter: {why}")),
                    Recv::Timeout => {}
                }
            }
            log("DHCP thread berhenti".into());
        })); }
        // IP statis sesudah DHCP hidup; kegagalan di bawah ini
        // menghentikan thread lewat stop flag + join manual.
        if let Err(e) = set_static_ip(hotspot_name, gateway) {
            stop.store(true, Ordering::Relaxed);
            for t in threads { let _ = t.join(); }
            return Err(e);
        }
        // IPv4 forwarding kedua adapter WAJIB aktif supaya paket
        // klien masuk layer NETWORK_FORWARD dan balasan DNAT
        // bisa diteruskan ke subnet hotspot. Tanpa ini capture
        // forward kosong walau filter benar (audit).
        for name in [hotspot_name, upstream_name] {
            if let Err(e) = enable_ipv4_forwarding(name) {
                stop.store(true, Ordering::Relaxed);
                for t in threads { let _ = t.join(); }
                return Err(e);
            }
            log(format!("IPv4 forwarding aktif: {name}"));
        }
        let dns = match bind_udp(53) {
            Ok(d) => d,
            Err(e) => {
                stop.store(true, Ordering::Relaxed);
                for t in threads { let _ = t.join(); }
                return Err(WinError::new("DNS router bind UDP 53", e.raw_os_error().unwrap_or(0) as u32, e.to_string()));
            }
        };
        let dns_addr = match dns.local_addr() {
            Ok(a) => a,
            Err(e) => {
                stop.store(true, Ordering::Relaxed);
                for t in threads { let _ = t.join(); }
                return Err(WinError::new("DNS router local_addr", 0, e.to_string()));
            }
        };
        // NAT: muat + buka WinDivert synchronous, gagal keras.
        let div = match load_divert() {
            Some(d) => d,
            None => {
                stop.store(true, Ordering::Relaxed);
                for t in threads { let _ = t.join(); }
                return Err(WinError::new("NAT router WinDivert", 0, "WinDivert.dll tidak termuat dari folder exe"));
            }
        };
        // Dua handle: FORWARD (layer 1) menangkap unicast klien
        // passing-through untuk SNAT; NETWORK (layer 0) menangkap
        // balasan dst IP publik lokal untuk DNAT. Satu handle
        // NETWORK saja tidak pernah melihat paket klien ke
        // internet (lapangan 23:34 snat=0).
        let mut handles: Vec<Handle> = Vec::new();
        for (layer, filter_str) in [
            (1i32, nat_filter_forward(gateway)),
            (0i32, nat_filter_network(upstream_idx, upstream_ip)),
        ] {
            log(format!("NAT filter WinDivert layer={layer}: {filter_str}"));
            let filter = CString::new(filter_str).unwrap();
            let handle = unsafe { (div.open)(filter.as_ptr(), layer, 0, 0) };
            if handle == -1 {
                let code = unsafe { windows::Win32::Foundation::GetLastError().0 };
                for h in handles { unsafe { (div.close)(h); } }
                stop.store(true, Ordering::Relaxed);
                for t in threads { let _ = t.join(); }
                let sebab = match code {
                    87 => "string filter NAT tidak sah (bug aplikasi, bukan file driver)",
                    2 => "WinDivert64.sys tidak ditemukan di samping exe",
                    5 => "butuh hak administrator",
                    577 => "tanda tangan WinDivert64.sys tidak sah",
                    _ => "driver/filter ditolak; jalankan sebagai administrator dan pastikan WinDivert64.sys di samping exe",
                };
                return Err(WinError::new("NAT router WinDivertOpen", code, format!("layer={layer}: {sebab}")));
            }
            handles.push(handle);
        }
        let (fwd_handle, net_handle) = (handles[0], handles[1]);
        { let stop = stop.clone(); let dns_net = net.clone();
          threads.push(std::thread::spawn(move || {
            let _ = dns.set_read_timeout(Some(std::time::Duration::from_millis(500)));
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = dns.recv_from(&mut buf) {
                    // Hanya layani subnet hotspot.
                    let gw = dns_net.gateway_ip().unwrap_or(GATEWAY);
                    let from_hotspot = matches!(peer.ip(), std::net::IpAddr::V4(v) if v.octets()[..3] == gw.octets()[..3]);
                    if !from_hotspot { continue; }
                    let shared_dns: Ipv4Addr = dns_net.dns.parse().unwrap_or(gw);
                    // DNS dibagikan = gateway berarti forwarder
                    // lokal ini; upstream-nya publik supaya tidak loop.
                    let upstream_dns = if shared_dns == gw { Ipv4Addr::new(1,1,1,1) } else { shared_dns };
                    if let Some((up, q)) = dns_upstream(&buf[..n], upstream_dns) {
                        if let Ok(out) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
                            let _ = out.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                            if out.send_to(&q, (up, 53)).is_ok() {
                                let mut rb = [0u8; 2048];
                                if let Ok((m, _)) = out.recv_from(&mut rb) {
                                    let _ = dns.send_to(&rb[..m], peer);
                                }
                            }
                        }
                    }
                }
            }
        })); }
        let nat = Arc::new(std::sync::Mutex::new(Nat::default()));
        let counters = Arc::new(std::sync::Mutex::new(NatCounters::default()));
        // Reinject SILANG handle (audit): SNAT yang
        // tertangkap FORWARD dikirim keluar lewat handle NETWORK
        // outbound; DNAT yang tertangkap NETWORK dikirim lewat
        // handle FORWARD IfIdx hotspot. NoMap tetap handle asal.
        for (branch, handle, cross_handle) in [
            ("fwd", fwd_handle, net_handle),
            ("net", net_handle, fwd_handle),
        ] {
            let stop = stop.clone(); let log = log.clone();
            let nat = nat.clone(); let counters = counters.clone();
            threads.push(std::thread::spawn(move || {
                nat_loop(branch, stop, hotspot_idx, upstream_idx, upstream_ip, gateway, div, handle, cross_handle, nat, counters, log)
            }));
        }
        let divert = vec![(div, fwd_handle), (div, net_handle)];
        Ok(Self { dhcp_server, paused_macs: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())), nat, stop, threads, divert, dhcp_addr, dns_addr, _wsa: wsa })
    }
    /// Statistik per klien: (MAC, IP, hostname, upload, download).
    pub fn client_stats(&self) -> Vec<([u8;6], Ipv4Addr, Option<String>, u64, u64)> {
        // Lease baru milik MAC ter-pause ikut didrop NAT.
        self.refresh_paused_ips();
        let leases = self.dhcp_server.lock()
            .unwrap_or_else(|e| e.into_inner()).leases_snapshot();
        let traffic = self.nat.lock()
            .unwrap_or_else(|e| e.into_inner()).traffic_snapshot();
        leases.into_iter().map(|(mac, ip, name)| {
            let (up, down) = traffic.iter()
                .find(|(tip, _, _)| *tip == ip)
                .map(|(_, up, down)| (*up, *down))
                .unwrap_or((0, 0));
            (mac, ip, name, up, down)
        }).collect()
    }

    /// Terapkan blacklist MAC: DHCP menolak lease, NAT mendrop
    /// trafik IP lease klien itu (bila sudah terlanjur dapat IP).
    pub fn set_blacklist(&self, macs: &[[u8;6]]) {
        let blocked_ips: Vec<Ipv4Addr> = {
            let mut srv = self.dhcp_server.lock().unwrap_or_else(|e| e.into_inner());
            srv.set_blacklist(macs);
            srv.leases_snapshot().into_iter()
                .filter(|(mac, _, _)| macs.contains(mac))
                .map(|(_, ip, _)| ip).collect()
        };
        self.nat.lock().unwrap_or_else(|e| e.into_inner())
            .set_blocked_ips(&blocked_ips);
    }

    /// Terapkan pause MAC: lease DHCP utuh, NAT mendrop trafik
    /// IP lease-nya. MAC disimpan supaya lease yang baru muncul
    /// sesudah pause ikut ter-pause (refresh di client_stats).
    pub fn set_paused(&self, macs: &[[u8;6]]) {
        *self.paused_macs.lock().unwrap_or_else(|e| e.into_inner()) =
            macs.iter().copied().collect();
        self.refresh_paused_ips();
    }
    fn refresh_paused_ips(&self) {
        let macs = self.paused_macs.lock()
            .unwrap_or_else(|e| e.into_inner()).clone();
        let ips: Vec<Ipv4Addr> = self.dhcp_server.lock()
            .unwrap_or_else(|e| e.into_inner()).leases_snapshot().into_iter()
            .filter(|(mac, _, _)| macs.contains(mac))
            .map(|(_, ip, _)| ip).collect();
        self.nat.lock().unwrap_or_else(|e| e.into_inner())
            .set_paused_ips(&ips);
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for (div, handle) in &self.divert {
            unsafe { (div.shutdown)(*handle, 3); }
        }
        for t in self.threads.drain(..) { let _ = t.join(); }
        for (div, handle) in self.divert.drain(..) {
            unsafe { (div.close)(handle); }
        }
    }
}
impl Drop for RouterRuntime {
    fn drop(&mut self) { if !self.threads.is_empty() { self.stop(); } }
}

/// Bind UDP wildcard dengan SO_REUSEADDR supaya coexist dengan
/// socket spesifik SharedAccess (192.168.137.1:67/:53).
fn bind_udp(port: u16) -> std::io::Result<UdpSocket> {
    use std::os::windows::io::FromRawSocket;
    use windows::Win32::Networking::WinSock::*;
    unsafe {
        let s = socket(AF_INET.0 as i32, SOCK_DGRAM, IPPROTO_UDP.0 as i32)
            .map_err(|_| std::io::Error::from_raw_os_error(WSAGetLastError().0))?;
        let one: i32 = 1;
        let _ = setsockopt(s, SOL_SOCKET, SO_REUSEADDR, Some(&one.to_ne_bytes()));
        let mut addr = SOCKADDR_IN::default();
        addr.sin_family = AF_INET;
        addr.sin_port = port.to_be();
        addr.sin_addr.S_un.S_addr = 0; // INADDR_ANY
        let r = bind(s, &addr as *const SOCKADDR_IN as *const SOCKADDR, std::mem::size_of::<SOCKADDR_IN>() as i32);
        if r != 0 {
            let e = WSAGetLastError().0;
            let _ = closesocket(s);
            return Err(std::io::Error::from_raw_os_error(e));
        }
        Ok(UdpSocket::from_raw_socket(s.0 as _))
    }
}
fn set_static_ip(name: &str, gateway: Ipv4Addr) -> Result<(), WinError> {
    let gw = gateway.to_string();
    let out = std::process::Command::new("netsh").args(["interface","ip","set","address",(&format!("name={name}")).as_str(),"static",gw.as_str(),"255.255.255.0"]).output()
        .map_err(|e| WinError::new("IP statis router", 0, e.to_string()))?;
    if out.status.success() { Ok(()) } else {
        Err(WinError::new("IP statis router", out.status.code().unwrap_or(0) as u32,
            format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))))
    }
}
fn enable_ipv4_forwarding(name: &str) -> Result<(), WinError> {
    let out = std::process::Command::new("netsh")
        .args(["interface", "ipv4", "set", "interface", name, "forwarding=enabled"])
        .output()
        .map_err(|e| WinError::new("IPv4 forwarding router", 0, e.to_string()))?;
    if out.status.success() { Ok(()) } else {
        Err(WinError::new("IPv4 forwarding router", out.status.code().unwrap_or(0) as u32,
            format!("{name}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))))
    }
}
type Handle = isize;
type OpenFn = unsafe extern "system" fn(*const i8, i32, i16, u64) -> Handle;
type RecvFn = unsafe extern "system" fn(Handle, *mut u8, u32, *mut u32, *mut u8) -> i32;
type SendFn = unsafe extern "system" fn(Handle, *const u8, u32, *mut u32, *const u8) -> i32;
type CloseFn = unsafe extern "system" fn(Handle) -> i32;
type ShutdownFn = unsafe extern "system" fn(Handle, i32) -> i32;
#[derive(Clone, Copy)]
struct Divert { open: OpenFn, recv: RecvFn, send: SendFn, close: CloseFn, shutdown: ShutdownFn }
// Handle WinDivert aman dipakai dari thread NAT + shutdown dari stop.
unsafe impl Send for Divert {}
fn load_divert() -> Option<Divert> {
    use windows::core::{s, PCSTR};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
    unsafe {
        let lib = LoadLibraryA(s!("WinDivert.dll")).ok()?;
        macro_rules! sym { ($n:literal, $t:ty) => { std::mem::transmute::<_, $t>(GetProcAddress(lib, PCSTR($n.as_ptr()))?) } }
        Some(Divert {
            open: sym!(b"WinDivertOpen\0", OpenFn),
            recv: sym!(b"WinDivertRecv\0", RecvFn),
            send: sym!(b"WinDivertSend\0", SendFn),
            close: sym!(b"WinDivertClose\0", CloseFn),
            shutdown: sym!(b"WinDivertShutdown\0", ShutdownFn),
        })
    }
}
fn nat_loop(
    branch: &'static str,
    stop: Arc<AtomicBool>,
    hotspot_idx: u32,
    upstream_idx: u32,
    public: Ipv4Addr,
    gateway: Ipv4Addr,
    div: Divert,
    h: Handle,
    cross_h: Handle,
    nat: Arc<std::sync::Mutex<Nat>>,
    counters: Arc<std::sync::Mutex<NatCounters>>,
    log: Arc<dyn Fn(String) + Send + Sync>,
) {
    let mut buf = [0u8; 65535];
    let mut branch_recv: u64 = 0;
    let mut last_log = std::time::Instant::now();
    let (mut seen_snat, mut seen_dnat, mut seen_no_map, mut seen_drop) = (false, false, false, false);
    log(format!(
        "NAT loop {branch} mulai: hotspot ifIdx={hotspot_idx} upstream ifIdx={upstream_idx} public={public}"
    ));
    while !stop.load(Ordering::Relaxed) {
        let mut addr = [0u8; 80];
        let mut len = 0u32;
        let ok = unsafe { (div.recv)(h, buf.as_mut_ptr(), buf.len() as u32, &mut len, addr.as_mut_ptr()) };
        if ok == 0 {
            let code = unsafe { windows::Win32::Foundation::GetLastError().0 };
            log(format!("NAT {branch} WinDivertRecv GAGAL kode {code} (stop={})", stop.load(Ordering::Relaxed)));
            break;
        }
        branch_recv += 1;
        { let mut c = counters.lock().unwrap();
          c.recv += 1;
          if branch == "fwd" { c.fwd_recv += 1; } else { c.net_recv += 1; } }
        let inbound = !addr_outbound(&addr);
        let ifidx = addr_ifidx(&addr);
        let mut drop_pkt = false;
        let mut cross = false;
        {
            let p = &mut buf[..len as usize];
            let class = classify(p, public, gateway);
            // Sampel pertama tiap kelas: bukti metadata asli
            // WinDivert vs alamat paket untuk diagnosis lapangan.
            let seen = match class {
                NatClass::Snat => &mut seen_snat,
                NatClass::DnatCandidate => &mut seen_dnat,
                NatClass::NoMap => &mut seen_no_map,
                NatClass::Drop => &mut seen_drop,
            };
            if !*seen || branch_recv % 100 == 0 {
                *seen = true;
                if p.len() >= 20 {
                    log(format!(
                        "NAT sampel {branch} {:?}: layer={} inbound={} ifIdx={} src={} dst={} proto={} len={}",
                        class, addr_layer(&addr), inbound, ifidx,
                        Ipv4Addr::new(p[12], p[13], p[14], p[15]),
                        Ipv4Addr::new(p[16], p[17], p[18], p[19]),
                        p[9], p.len()
                    ));
                } else {
                    log(format!("NAT sampel {:?}: inbound={} ifIdx={} len={}", class, inbound, ifidx, p.len()));
                }
            }
            match class {
                NatClass::Snat => {
                    if nat.lock().unwrap().outbound(p, public) {
                        counters.lock().unwrap().snat += 1;
                        // SNAT via handle NETWORK outbound upstream.
                        addr_redirect_cross(&mut addr, 0, upstream_idx);
                        cross = true;
                    } else { counters.lock().unwrap().drop += 1; drop_pkt = true; }
                }
                NatClass::DnatCandidate => {
                    if nat.lock().unwrap().inbound(p) {
                        counters.lock().unwrap().dnat += 1;
                        // DNAT via handle FORWARD IfIdx hotspot.
                        addr_redirect_cross(&mut addr, 1, hotspot_idx);
                        cross = true;
                    } else {
                        // Bukan balasan mapping kita (trafik host
                        // sendiri): reinject persis seperti datang.
                        counters.lock().unwrap().no_map += 1;
                    }
                }
                NatClass::NoMap => { counters.lock().unwrap().no_map += 1; }
                NatClass::Drop => { counters.lock().unwrap().drop += 1; drop_pkt = true; }
            }
        }
        if !drop_pkt {
            let mut sent = 0u32;
            let send_h = if cross { cross_h } else { h };
            let ok = unsafe { (div.send)(send_h, buf.as_ptr(), len, &mut sent, addr.as_ptr()) };
            if ok != 0 && sent == len {
                counters.lock().unwrap().send_ok += 1;
            } else {
                let code = unsafe { windows::Win32::Foundation::GetLastError().0 };
                let fails = { let mut c = counters.lock().unwrap(); c.send_fail += 1; c.send_fail };
                // Log sebab gagal kirim (dibatasi supaya tidak
                // membanjiri log saat semua paket gagal).
                if fails <= 20 || fails % 100 == 0 {
                    log(format!("NAT {branch} WinDivertSend GAGAL kode {code} cross={cross} sent={sent}/{len} (gagal ke-{fails})"));
                }
            }
        }
        if last_log.elapsed() >= std::time::Duration::from_secs(5) {
            log(counters.lock().unwrap().summary());
            last_log = std::time::Instant::now();
        }
    }
    log(format!("NAT loop {branch} berhenti. {}", counters.lock().unwrap().summary()));
}

enum Recv { Packet(usize), Drop(String), Timeout }

fn enable_pktinfo(sock: &UdpSocket) -> Result<(), i32> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::*;
    unsafe {
        let s = SOCKET(sock.as_raw_socket() as usize);
        let one: i32 = 1;
        if setsockopt(s, IPPROTO_IP.0, IP_PKTINFO, Some(&one.to_ne_bytes())) != 0 {
            return Err(WSAGetLastError().0);
        }
        Ok(())
    }
}

/// Terima satu datagram hanya bila masuk lewat interface hotspot
/// (IP_PKTINFO), supaya socket wildcard DHCP tidak menjawab
/// broadcast DHCP jaringan upstream/voucher. Alasan drop
/// dikembalikan untuk log (timeout recv bukan drop).
fn recv_on_interface(sock: &UdpSocket, buf: &mut [u8], want_ifindex: u32) -> Recv {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::*;
    unsafe {
        let s = SOCKET(sock.as_raw_socket() as usize);
        let guid = WSAID_WSARECVMSG;
        let mut recvmsg: LPFN_WSARECVMSG = None;
        let mut returned = 0u32;
        let r = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER,
            Some(&guid as *const _ as *const core::ffi::c_void), std::mem::size_of_val(&guid) as u32,
            Some(&mut recvmsg as *mut _ as *mut core::ffi::c_void), std::mem::size_of_val(&recvmsg) as u32,
            &mut returned, None, None);
        if r != 0 { return Recv::Drop(format!("WSAIoctl WSARecvMsg gagal kode {}", WSAGetLastError().0)); }
        let Some(recvmsg) = recvmsg else { return Recv::Drop("WSARecvMsg tidak tersedia".into()) };
        let mut wsabuf = WSABUF { len: buf.len() as u32, buf: windows::core::PSTR(buf.as_mut_ptr()) };
        let mut control = [0u8; 64];
        let mut name = SOCKADDR_IN::default();
        let mut msg = WSAMSG {
            name: &mut name as *mut SOCKADDR_IN as *mut SOCKADDR,
            namelen: std::mem::size_of::<SOCKADDR_IN>() as i32,
            lpBuffers: &mut wsabuf, dwBufferCount: 1,
            Control: WSABUF { len: control.len() as u32, buf: windows::core::PSTR(control.as_mut_ptr()) },
            dwFlags: 0,
        };
        let mut n = 0u32;
        if recvmsg(s, &mut msg, &mut n, std::ptr::null_mut(), None) != 0 {
            let e = WSAGetLastError().0;
            // 10060 WSAETIMEDOUT dari SO_RCVTIMEO 500 ms: normal.
            return if e == 10060 { Recv::Timeout } else { Recv::Drop(format!("WSARecvMsg gagal kode {e}")) };
        }
        let mut off = 0usize;
        while off + std::mem::size_of::<CMSGHDR>() <= msg.Control.len as usize {
            let hdr = &*(control.as_ptr().add(off) as *const CMSGHDR);
            if hdr.cmsg_len < std::mem::size_of::<CMSGHDR>() { break; }
            if hdr.cmsg_level == IPPROTO_IP.0 && hdr.cmsg_type == IP_PKTINFO {
                let info = &*(control.as_ptr().add(off + std::mem::size_of::<CMSGHDR>()) as *const IN_PKTINFO);
                return if info.ipi_ifindex == want_ifindex {
                    Recv::Packet(n as usize)
                } else {
                    Recv::Drop(format!("datagram {n} byte masuk ifIdx={} bukan hotspot ifIdx={want_ifindex}", info.ipi_ifindex))
                };
            }
            off += (hdr.cmsg_len + std::mem::size_of::<usize>() - 1) & !(std::mem::size_of::<usize>() - 1);
        }
        Recv::Drop(format!("datagram {n} byte tanpa IP_PKTINFO (control len {})", msg.Control.len))
    }
}

/// Kirim balasan DHCP broadcast terkunci interface hotspot +
/// alamat sumber gateway lewat IP_PKTINFO pada WSASendMsg.
/// Tanpa ini Windows memilih egress sendiri untuk broadcast
/// dari socket wildcard dan OFFER bisa keluar upstream.
fn send_on_interface(sock: &UdpSocket, data: &[u8], ifindex: u32, gateway: Ipv4Addr) -> Result<u32, i32> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::*;
    unsafe {
        let s = SOCKET(sock.as_raw_socket() as usize);
        let guid = WSAID_WSASENDMSG;
        let mut sendmsg: LPFN_WSASENDMSG = None;
        let mut returned = 0u32;
        let r = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER,
            Some(&guid as *const _ as *const core::ffi::c_void), std::mem::size_of_val(&guid) as u32,
            Some(&mut sendmsg as *mut _ as *mut core::ffi::c_void), std::mem::size_of_val(&sendmsg) as u32,
            &mut returned, None, None);
        if r != 0 { return Err(WSAGetLastError().0); }
        let sendmsg = sendmsg.ok_or(0)?;
        let mut name = SOCKADDR_IN::default();
        name.sin_family = AF_INET;
        name.sin_port = 68u16.to_be();
        name.sin_addr.S_un.S_addr = u32::from_ne_bytes([255,255,255,255]);
        let mut wsabuf = WSABUF { len: data.len() as u32, buf: windows::core::PSTR(data.as_ptr() as *mut u8) };
        let cmsg_len = std::mem::size_of::<CMSGHDR>() + std::mem::size_of::<IN_PKTINFO>();
        let mut control = [0u8; 64];
        let hdr = &mut *(control.as_mut_ptr() as *mut CMSGHDR);
        hdr.cmsg_len = cmsg_len;
        hdr.cmsg_level = IPPROTO_IP.0;
        hdr.cmsg_type = IP_PKTINFO;
        let info = &mut *(control.as_mut_ptr().add(std::mem::size_of::<CMSGHDR>()) as *mut IN_PKTINFO);
        info.ipi_addr.S_un.S_addr = u32::from_ne_bytes(gateway.octets());
        info.ipi_ifindex = ifindex;
        let msg = WSAMSG {
            name: &mut name as *mut SOCKADDR_IN as *mut SOCKADDR,
            namelen: std::mem::size_of::<SOCKADDR_IN>() as i32,
            lpBuffers: &mut wsabuf, dwBufferCount: 1,
            Control: WSABUF { len: cmsg_len as u32, buf: windows::core::PSTR(control.as_mut_ptr()) },
            dwFlags: 0,
        };
        let mut sent = 0u32;
        if sendmsg(s, &msg, 0, &mut sent, std::ptr::null_mut(), None) != 0 {
            return Err(WSAGetLastError().0);
        }
        Ok(sent)
    }
}
