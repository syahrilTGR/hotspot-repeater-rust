# Changelog

Semua perubahan penting dicatat di sini. Format mengikuti
[Keep a Changelog](https://keepachangelog.com/id/1.1.0/), versi mengikuti
[Semantic Versioning](https://semver.org/lang/id/).

## [0.1.0] - 2026-12-31

Rilis pertama.

### Ditambahkan

- Mode Router NAT sebagai mode utama: IP statis gateway
  (default `192.168.50.1/24`), server DHCP sendiri, forwarder DNS, dan
  NAT IPv4 user-space lewat WinDivert.
- Mode ICS (Internet Connection Sharing) sebagai fallback manual.
- GUI native Win32 (tanpa OpenGL) dengan tray, autostart Task Scheduler,
  dan halaman Pengaturan terpisah dari halaman utama.
- Tabel klien: nama perangkat (DHCP hostname), IP, upload, download,
  dan status per klien.
- Blacklist dan pause/resume internet per klien berdasarkan MAC.
- QR code WiFi untuk gabung tanpa mengetik password.
- Bahasa antarmuka Indonesia dan English, berlaku tanpa restart.
- Setting gateway, pool DHCP, lease, dan DNS yang dibagikan.
- Anti-sleep selama hotspot aktif, opsi mematikan WLAN power saving,
  dan notifikasi tray saat klien baru terhubung.
- CLI untuk diagnosis: `start`, `stop`, `status`, `clients`,
  `autostart on|off|status`.
- Log berotasi 1 MB dengan tahap dan kode error Windows.

### Diketahui

- Password hotspot tersimpan plaintext di `config.json` (lihat README,
  bagian Keamanan).
- IPv4 saja; belum ada IPv6, UPnP, limit bandwidth, captive portal,
  atau log URL.
