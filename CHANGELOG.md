# Changelog

Semua perubahan penting dicatat di sini. Format mengikuti
[Keep a Changelog](https://keepachangelog.com/id/1.1.0/), versi mengikuti
[Semantic Versioning](https://semver.org/lang/id/).

## [0.3.0] - 2026-12-31

- Mode Router kini server DHCP tunggal: Start mematikan sharing ICS
  Windows yang konflik dan menghentikan allocator SharedAccess basi
  yang tetap menjawab di 192.168.137.1 (klien bisa nyasar ke 137.x).
  Klien subnet asing tampil di tabel dan dipaksa renew
  (DHCP FORCERENEW) kembali ke pool hotspot.
- Pengerasan keamanan portal: probe halaman login murah tiap 60
  detik, halaman status berkode diambil maks tiap 10 menit,
  redirect/POST terkunci origin config, host portal di-pin ke
  gateway/DNS upstream (localhost/link-local diblokir), DACL pipe
  hanya SYSTEM+Administrators, validasi portal di service, login
  otomatis DPAPI fail-closed bila ACL folder data gagal dikunci, GUI
  tidak pernah memprefill kode voucher, login otomatis berhenti
  sesudah 10 kegagalan, kode voucher tidak pernah masuk log.

## [0.2.5] - 2026-12-31

### Diubah

- Ambang reboot otomatis watchdog upstream turun dari
  ~10 menit menjadi total ~3 menit putus (deklarasi
  ~90 detik + 3 cek 30 detik + hitung mundur shutdown
  30 detik). Cooldown anti-loop 6 jam tidak berubah.

## [0.2.4] - 2026-12-31

### Diubah

- Input tanggal Dari/Sampai rentang Custom dialog Riwayat
  memakai DateTimePicker Windows (pop-up kalender), bukan
  ketikan manual. Default seminggu terakhir, pilihan user
  dipertahankan selama dialog hidup.

## [0.2.3] - 2026-12-31

### Diubah

- Field URL status/login portal voucher tidak lagi punya nilai
  default; keduanya kosong dan diisi sendiri di Pengaturan.
  Config lama yang sudah terisi tidak diubah. Pantau aktif
  tanpa URL ditolak saat Simpan dengan pesan wajib isi.
- Dialog Riwayat pemakaian jadi dua tabel (per perangkat
  dan per hari: Upload/Download/Total rata kanan, MAC kolom
  sendiri), menggantikan MessageBox teks yang membungkus acak.
- Rentang dialog Riwayat Hari/Minggu/Bulan/Custom tanggal
  Dari/Sampai, bisa melihat hari kemarin-kemarin.
- Device yang MAC acaknya berubah digabung berdasarkan nama
  (hostname) di riwayat dan kolom Hari ini, tampil satu baris
  per device dengan penanda jumlah MAC.
- Retensi riwayat pemakaian 90 hari menjadi maksimal 1 tahun
  (365 hari).

## [0.2.2] - 2026-12-31

### Ditambahkan

- Sisa waktu voucher di baris status utama GUI: parser portal
  membaca `SisaWaktu` / session-time-left dari halaman status
  MikroTik (bukan uptime `Connected`), format hari/jam/menit
  ID/EN, dihitung mundur lokal antar cek portal 60 detik.
  Status CLI ikut menampilkan `sisa_voucher`.

## [0.2.1] - 2026-12-31

### Ditambahkan

- Pantau portal voucher MikroTik dari service tiap 60 detik:
  field kode voucher + URL cek status + URL login di
  Pengaturan, toggle Pantau dan Login
  otomatis terpisah. Logout terdeteksi dari halaman status
  ("Hi, <kode>" = sesi aktif), notifikasi tray + log tersamar,
  login otomatis POST MikroTik CHAP MD5 bila challenge ada
  (username = password = kode voucher), verifikasi ulang ke
  halaman status, retry backoff 60-300 detik. Kode voucher
  tersimpan terenkripsi DPAPI machine scope, tidak pernah
  plaintext di config/log.
- Normalisasi TTL paket NAT keluar ke 128 (nilai bawaan host
  Windows), opsi Pengaturan bawaan nyala, Mode Router, berlaku
  live tanpa restart.

## [0.2.0] - 2026-12-31

### Ditambahkan

- Service Windows terpisah pemilik runtime: `service install`
  memasang service start-otomatis (LocalSystem), memigrasi
  config/state/log/riwayat ke `%ProgramData%\HotspotRepeater\`
  (ACL SYSTEM + Administrators). GUI/CLI jadi klien named pipe;
  menutup/crash GUI tidak memutus hotspot, dan
  `update <exe-baru>` menukar exe dengan jeda minim selagi radio
  tetap broadcast.
- Limit bandwidth per klien (token bucket, kbps per arah, bawaan
  mati) dan Auto-Fair membagi anggaran total rata ke klien aktif
  10 detik terakhir; berlaku live dari Pengaturan.
- Jadwal jam malam per perangkat: pause NAT terjadwal per MAC
  (default 22:00–06:00, melewati tengah malam), lease DHCP utuh.
- Mode DNS Upstream/Adblock (AdGuard)/Family (Cloudflare for
  Families 1.1.1.3)/Custom; mode terfilter tidak di-race melawan
  DNS upstream/voucher.
- Riwayat pemakaian harian per perangkat di SQLite (`usage.db`,
  retensi 90 hari), kolom Hari ini + riwayat 7 hari, backup config
  5 generasi berputar.
- Notifikasi tray upstream putus/pulih (sekali per transisi,
  debounce flap) dan pemberitahuan eskalasi reboot watchdog.

## [0.1.2] - 2026-12-31

### Diperbaiki

- Klien dapat internet di koneksi pertama: DHCP NAK untuk lease basi
  dari jaringan lain (klien DISCOVER ulang di koneksi yang sama),
  INFORM/RELEASE/DECLINE ditangani benar, pool penuh tidak memberi IP
  duplikat.
- DNS forwarder me-race DNS upstream WiFi melawan fallback publik
  1.1.1.1/8.8.8.8 dan mendukung TCP DNS, supaya captive check pertama
  tidak timeout di belakang portal voucher.
- Crash stack overflow saat tabel klien ter-update (refresh ListView
  bersarang) diperbaiki dengan guard refresh.

## [0.1.1] - 2026-12-31

### Ditambahkan

- Watchdog upstream: probe gateway/DNS, reconnect profil WiFi yang
  sama tanpa menyentuh sesi voucher, NAT diperbarui bila IP upstream
  berubah, reboot otomatis anti-loop sebagai jalan terakhir.
- Pemulihan otomatis radio yatim / runtime mati (Stop+Start bersih),
  Start/Stop terkunci selama pemulihan.
- CLI kontrol named pipe ke GUI: `start`, `stop`, `restart`,
  `status`, `quit`.
- Manifest `requireAdministrator` tertanam di exe.
- DHCP retry saat gateway belum siap dan single-instance
  Global/Local fail-closed.
- Spawn perintah eksternal tanpa jendela terminal; Keluar dari tray
  memastikan radio benar-benar mati.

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
