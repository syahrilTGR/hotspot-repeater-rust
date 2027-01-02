<div align="center">

<img src="assets/icon.png" alt="Ikon Hotspot Repeater Rust" width="128" height="128">

# Hotspot Repeater Rust

**Ubah laptop Windows jadi repeater WiFi dengan router sendiri.**
Bagikan satu koneksi WiFi upstream (misalnya login voucher bulanan)
sebagai hotspot sendiri — lengkap dengan DHCP, DNS, NAT, tabel klien,
dan autostart.

[![Lisensi: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6.svg)](#syarat)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Rilis](https://img.shields.io/badge/release-v0.11.0-green.svg)](CHANGELOG.md)

[English](README.md) · **Bahasa Indonesia**

<img src="docs/screenshot.png" alt="Jendela utama Hotspot Repeater Rust" width="560">

*Jendela utama dengan tiga klien terhubung (SSID dan nama perangkat disamarkan).*

</div>

---

## Kenapa

Sebagian akses internet datang sebagai satu login voucher WiFi di satu
laptop. Hotspot Repeater Rust menyiarkan ulang koneksi itu sebagai SSID
sendiri supaya seisi rumah bisa memakainya, dan tahan reboot: service
Windows pemilik runtime menghidupkan hotspot lagi saat boot, sebelum
ada yang login atau menyentuh terminal.

Aplikasi desktop native Win32 satu binary, ditulis dalam Rust. Tanpa
Electron, tanpa OpenGL — GUI memakai kontrol Windows asli dan GDI,
jadi jalan baik di hardware lama dengan driver GPU tua.

## Fitur

- **Mode Router NAT (default)** — aplikasi jadi router: IP gateway
  statis (default `192.168.50.1/24`), server DHCP sendiri, forwarder
  DNS, dan NAT IPv4 user-space lewat
  [WinDivert](https://reqrypt.org/windivert.html).
- **Mode ICS sebagai fallback** — Internet Connection Sharing Windows
  klasik, dipilih manual bila Mode Router tidak cocok di mesinmu.
- **Tabel klien** — hanya perangkat yang sedang terhubung sebagai
  peer radio Hosted Network: nama (dari hostname DHCP), IP, byte
  upload dan download, dan status, dalam kolom yang lurus. Lease
  DHCP lama perangkat yang mati tidak masuk tabel; API lokal
  menandainya `lease_only`, bukan `connected`. Field pesan/log di
  jendela utama menampilkan tanggal dan jam pesan itu terjadi di
  sisi kanannya, dan GUI mengadopsi perubahan config lewat API
  lokal secara real-time (polling 5 detik dan saat dibuka lagi
  dari tray) tanpa menimpa field yang sedang diketik.
- **Kontrol per klien** — blacklist MAC (tanpa lease, tanpa NAT) atau
  pause/resume internetnya selagi tetap tersambung WiFi.
- **QR code WiFi** — tamu gabung dengan memindai, tanpa mengetik
  password.
- **Runtime service Windows** — `service install` memasang service
  start-otomatis (LocalSystem) pemilik DHCP/DNS/NAT. GUI hanya klien
  kontrol: menutup atau crash-nya tidak memutus hotspot, dan
  `update <exe-baru>` menukar exe dengan jeda minim selagi radio tetap
  broadcast.
- **Limit bandwidth + Auto-Fair** — token bucket per klien (kbps per
  arah, bawaan mati), atau Auto-Fair membagi anggaran total rata ke
  klien aktif 10 detik terakhir. Berlaku live.
- **Queue tree (HTB)** — kelas trafik ala MikroTik
  (video call > game > browsing > YouTube > unduhan) berbagi total yang
  dapat diatur per arah, bawaan mati. Tiap kelas punya jaminan share
  (default 25/15/25/20/15%, dapat diubah di Pengaturan) dan boleh meminjam surplus yang menganggur;
  kelas rendah tidak bisa meminjam cadangan kelas lebih tinggi, jadi
  banjir unduhan tidak menghabiskan jatah call. Klasifikasi memakai
  jawaban DNS, SNI TLS, port (STUN/TURN/RTP, port game dikenal seperti
  Valorant/PUBG 7000-8000 dan Steam 27015-27036, torrent), domain game
  (Mobile Legends, PUBG, Free Fire, Valorant, ...), pola flow UDP paket
  kecil berkelanjutan, dan ukuran
  flow (flow browsing lewat 4 MiB menjadi unduhan). PCQ membagi rata
  jaminan browsing/YouTube/unduhan antar klien aktif di kelas itu
  (toggle Pengaturan/API, bawaan nyala). Checkbox Pengaturan +
  total kbps, atau API lokal; berlaku live.
- **Normalisasi TTL** — paket NAT keluar ber-TTL 128, nilai bawaan
  host Windows sendiri, bukan TTL asli tiap klien (Android/Linux 64,
  Windows 128). Opsi di Pengaturan, bawaan nyala, Mode Router,
  berlaku live.
- **Jadwal jam malam per perangkat** — pause internet MAC pada jendela
  harian (default 22:00–06:00, melewati tengah malam) selagi koneksi
  WiFi dan lease DHCP-nya tetap utuh.
- **Limit durasi YouTube per perangkat** — deteksi streaming YouTube
  (domain DNS, SNI TLS, trafik googlevideo), timer hanya jalan saat
  menonton aktif: durasi sesi, jeda wajib, kuota harian, semua dapat
  diatur per perangkat (default 30 menit / 15 menit / 4 jam). Limit
  tercapai = seluruh internet perangkat di-pause dan halaman lokal
  "waktunya istirahat" menampilkan sisa jeda; pulih otomatis, ada
  notifikasi tray. Timer persisten melewati restart.
- **Mode DNS** — Upstream (race DNS voucher melawan fallback publik),
  Adblock (AdGuard DNS), Family (Cloudflare for Families 1.1.1.3),
  atau Custom. Mode terfilter tidak pernah di-race melawan DNS
  upstream/voucher, jadi penyaringan tidak bocor.
- **Tampilan traffic real-time** — tombol Traffic membuka dialog
  berisi grafik download/upload 60 detik, laju langsung per kelas
  queue (call/game/browsing/YouTube/unduhan, plus byte ditahan)
  dan per klien terhubung, diperbarui tiap detik selama terbuka.
  Klik header kolom untuk sort ascending/descending (tabel
  klien dan kedua tabel traffic, panah tampil di header).
- **Riwayat pemakaian harian (SQLite)** — upload/download per
  perangkat per hari, retensi 365 hari, kolom "Hari ini" di tabel
  klien dan dialog riwayat rentang Hari/Minggu/Bulan/Custom
  bertabel per perangkat dan per hari (device digabung
  berdasarkan nama bila MAC acaknya berubah). Config dibackup 5 generasi
  berputar.
- **Notifikasi upstream** — balloon tray saat upstream putus dan saat
  pulih (sekali per transisi, debounce flap), plus pemberitahuan
  terpisah bila watchdog menjadwalkan reboot.
- **Autostart** — service mulai saat boot; task Task Scheduler saat
  login (hak tertinggi) opsional membuka GUI/tray.
- **Aplikasi tray** — menutup jendela meminimalkan ke tray; hotspot
  tetap jalan di service. Notifikasi klien baru (bisa dimatikan).
- **Halaman Pengaturan** — SSID, password, adapter upstream, bahasa
  (English / Bahasa Indonesia, berlaku tanpa restart), gateway, pool
  DHCP, lease, dan DNS yang dibagikan ke klien.
- **Anti-sleep + WLAN power saving mati** selama hotspot aktif
  (keduanya opsional).
- **Pantau portal voucher + login otomatis (MikroTik)** — service
  mem-probe halaman login portal tiap 60 detik (URL status dan login
  diisi di Pengaturan; kedua field kosong secara default dan wajib
  satu origin). Logout terdeteksi dari probe, dinotifikasi ke tray,
  dan — bila toggle **Login otomatis** yang terpisah nyala — login
  ulang otomatis (username = password = kode voucher, CHAP MD5 bila
  portal mengirim challenge, diverifikasi lewat probe, retry dengan
  backoff, berhenti sesudah 10 kegagalan). Halaman status yang memuat
  kode hanya diambil maks tiap 10 menit, hanya untuk sisa waktu
  voucher di baris status utama. Request portal di-pin ke alamat
  gateway/DNS upstream dan redirect/POST terkunci satu origin. Kode
  voucher disimpan terenkripsi DPAPI (machine scope), tidak pernah
  plaintext dan tidak pernah masuk log. Pengaturan menampilkan satu
  bintang per karakter kode tersimpan; edit mengganti kode, dan
  mengosongkan field sesudah diubah menghapusnya saat Simpan. Bila
  ACL folder data gagal dikunci, login otomatis fail-closed.
- **Watchdog upstream** — probe gateway/DNS tiap 30 detik, putus
  dinyatakan sesudah ~90 detik, reconnect profil WiFi tersimpan yang
  sama (tidak menyentuh sesi voucher/captive portal), NAT diperbarui
  bila IP upstream berubah, dan reboot sebagai jalan terakhir sesudah
  ~3 menit dengan cooldown anti-loop.
- **DHCP tunggal di Mode Router** — Start Mode Router mematikan
  sharing ICS Windows yang konflik (dan menghentikan allocator
  SharedAccess basi yang tetap menjawab di 192.168.137.1), jadi DHCP
  app ini satu-satunya yang menjawab. Klien di subnet asing tampil di
  tabel dan dipaksa memperbarui lease (DHCP FORCERENEW) kembali ke
  pool hotspot.
- **Pemulihan otomatis** — radio yatim (Started tanpa runtime) atau
  thread runtime mati dipulihkan Stop+Start bersih; Start/Stop
  terkunci selama pemulihan berjalan.
- **CLI** kontrol via named pipe ke service (atau GUI mode legacy):
  `start`, `stop`, `restart`, `status`, `quit`, `clients`,
  `service install|uninstall|start|stop|restart|status`,
  `update <exe-baru>`, `autostart on|off|status`.
- **Error dan log jelas** — tiap tahap melaporkan kegagalan dengan kode
  error Windows; log berotasi 1 MB.

## Syarat

- Windows 10 atau 11, 64-bit.
- Adapter WiFi dan driver yang masih mendukung **Hosted Network** lama
  Windows (`netsh wlan show drivers` → "Hosted network supported:
  Yes"). Ini *bukan* Mobile Hotspot / Wi-Fi Direct. Banyak driver baru
  sudah membuang dukungan Hosted Network.
- **Hak Administrator.** Exe menanam manifest
  `requireAdministrator`, jadi menjalankannya memunculkan UAC; task
  autostart (hak tertinggi) menjalankannya tanpa prompt.
- Untuk Mode Router: `WinDivert.dll` dan `WinDivert64.sys` **di samping
  exe** (termasuk dalam paket rilis). Tanpa keduanya Mode Router gagal
  dengan error yang jelas; Mode ICS tidak membutuhkannya.
- Koneksi WiFi upstream yang sudah punya internet di laptop itu sendiri,
  termasuk login voucher/captive portal bila ada. Aplikasi membagikan
  koneksi itu; ia tidak login portal untukmu.

## Instalasi

1. Unduh paket rilis dan ekstrak ke folder tetap, misalnya
   `C:\HotspotRepeater\`. Jaga `hotspot-repeater.exe`,
   `WinDivert.dll`, dan `WinDivert64.sys` tetap bersama di folder itu.
   Jangan pindahkan exe sesudah autostart diaktifkan — Task Scheduler
   menunjuk path itu persis. Bila terpaksa pindah, matikan lalu
   nyalakan lagi autostart dari lokasi baru.
2. Jalankan `hotspot-repeater.exe` dan setujui UAC (exe meminta
   Administrator lewat manifest tertanam).
3. Buka **Pengaturan**: isi **SSID** (1–32 byte) dan **Password**
   (8–63 karakter; bawaan kosong, jadi langkah ini wajib), pilih
   adapter **Upstream** (atau biarkan otomatis Wi-Fi), lalu **Simpan**.
4. Klik **Start**. Gabung ke SSID baru dari HP; HP harus dapat alamat
   `192.168.50.x` dengan gateway `192.168.50.1` dan internet jalan.
5. Untuk operasi tanpa sentuh, pasang service dari prompt elevated:
   `hotspot-repeater.exe service install`. Ia memigrasi config ke
   `%ProgramData%\HotspotRepeater\`, memasang service start-otomatis,
   dan hotspot menyala saat boot tanpa login. GUI jadi klien kontrol
   murni.

## Cara pakai

- **Start / Stop** di halaman utama. Start juga menyimpan pengaturan
  saat ini.
- **Pengaturan** membuka halaman pengaturan terpisah (SSID, password,
  upstream, bahasa, gateway/DHCP/DNS, autostart, anti-sleep, WLAN
  power saving, notifikasi klien baru). Setting jaringan berlaku pada
  Start berikutnya.
- **QR WiFi** menampilkan QR code SSID/password saat ini.
- **Tabel klien**: pilih baris, lalu **Blacklist klien terpilih** atau
  **Pause klien terpilih**. Keduanya berlaku langsung, tanpa restart.
  Blacklist menolak lease dan mendrop NAT MAC itu; pause menjaga
  koneksi WiFi dan lease tapi mendrop trafik internetnya.
- **Tray**: tutup (X) meminimalkan ke tray dan hotspot tetap jalan di
  service. Klik kanan ikon tray untuk Buka / Start / Stop / Keluar;
  klik ganda membuka jendela. **Keluar** hanya menutup GUI bila service
  pemilik runtime (mode legacy GUI: menghentikan hotspot dan
  memulihkan pengaturan sharing sebelumnya dulu).
- Bila upstream putus saat hotspot jalan, hotspot tetap nyala dan
  sharing dicoba lagi berkala; klien pulih sendiri saat upstream
  kembali.

### CLI

Tanpa argumen aplikasi membuka GUI. CLI untuk diagnosis dan otomasi;
jalankan dari Command Prompt/PowerShell **elevated**:

```text
hotspot-repeater                 GUI + tray
hotspot-repeater --autostart     GUI ke tray, nyalakan hotspot bila dikonfigurasi
hotspot-repeater start [--ssid <SSID> --key <passphrase>] [--upstream <nama adapter>]
hotspot-repeater stop
hotspot-repeater restart
hotspot-repeater status          exit 0 sehat / 1 mati bersih / 2 setengah jadi
hotspot-repeater quit            stop hotspot, keluar GUI (untuk tukar exe)
hotspot-repeater clients
hotspot-repeater service install|uninstall|start|stop|restart|status
hotspot-repeater update <exe-baru> [--windivert-dir <folder>]
hotspot-repeater autostart on|off|status
hotspot-repeater --help
```

CLI `start`/`stop`/`restart`/`status`/`quit` berbicara ke pemilik
runtime (service Windows, atau GUI mode legacy) lewat named pipe
(`\\.\pipe\HotspotRepeaterControl`). `start` tanpa flag memakai
config tersimpan dan menjalankan GUI dulu bila perlu; sukses hanya
dilaporkan sesudah hotspot terbukti sehat. Flag opsional
`--ssid`/`--key`/`--upstream` memperbarui config tersimpan.

### API lokal

Dengan Windows service terpasang, API HTTP JSON mendengarkan di
**`http://127.0.0.1:47831/api/v1`** — hanya localhost, tidak pernah
ke jaringan hotspot/upstream. Semua endpoint wajib bearer token.
Token dibuat saat service pertama start dan tersimpan di
`%ProgramData%\HotspotRepeater\api-token.txt` (ACL SYSTEM +
Administrators); tampilkan dengan `hotspot-repeater api token` dari
prompt elevated, ganti dengan `api rotate-token` (token lama langsung
tidak berlaku, tanpa restart). Bila ACL folder data gagal dikunci,
API fail-closed dan tidak start.

Endpoint: `GET /status` (termasuk `queue_tree_counters`: paket +
byte lolos dan ditahan per kelas call/game/browsing/YouTube/unduhan,
upload dan download, kumulatif sejak runtime Router mulai),
`/clients`, `/usage?days=7`,
`/history?days=7` (atau `from`+`to`), `/config` (tanpa passphrase
hotspot dan tanpa kode voucher), serta `POST /start`, `/stop`,
`/restart`, `/clients/pause`, `/clients/resume`,
`/clients/blacklist`, `/limits/bandwidth`, `/limits/queue-tree`, `/limits/night`, dan
`/limits/youtube` (body JSON berisi `mac` untuk kontrol per device;
`"remove":true` menghapus limit). Mutasi tersimpan ke config service
dan berlaku live, sama seperti Simpan di GUI. Dokumentasi tabel
lengkap ada di [README English](README.md#local-api).

### File konfigurasi, state, dan log

Di `%ProgramData%\HotspotRepeater\` sesudah `service install` (ACL:
SYSTEM + Administrators), selain itu `%APPDATA%\HotspotRepeater\`
(path persisnya juga tampil di bawah jendela GUI):

| File | Isi |
|---|---|
| `config.json` | SSID, password, upstream, bahasa, mode, setting jaringan, daftar blacklist/pause, toggle. **Password tersimpan plaintext** — lihat Keamanan. |
| `state.json` | Indeks sharing ICS sebelumnya untuk dipulihkan saat Stop; selamat restart/reboot. Jangan edit/hapus manual saat hotspot jalan. |
| `usage.db` | Riwayat harian upload/download per perangkat (SQLite, retensi 365 hari). |
| `hotspot.log` | Log bertimestamp tiap tahap start/stop/autostart/retry plus tahap/kode error. Berotasi 1 MB ke `hotspot.log.old`. File pertama yang dicek bila ada yang gagal. |

## Cara kerja

```mermaid
flowchart TB
    Up["WiFi upstream<br/>(login voucher di laptop ini)"]
    subgraph Laptop["Laptop — Hotspot Repeater Rust"]
        subgraph Svc["Service Windows (pemilik runtime, mulai saat boot)"]
            Radio["Radio Hosted Network<br/>SSID kamu, WPA2-PSK AES"]
            DHCP["Server DHCP<br/>UDP 67"]
            DNS["Forwarder DNS<br/>UDP/TCP 53 · Upstream/Adblock/Family/Custom"]
            NAT["NAT IPv4 via WinDivert<br/>SNAT / DNAT · limit bandwidth + Auto-Fair<br/>pause jadwal jam malam"]
            WD["Watchdog + pemulihan<br/>probe · reconnect · reboot"]
            DB[("usage.db<br/>riwayat harian SQLite")]
        end
        GUI["GUI + tray + CLI<br/>klien kontrol saja"]
    end
    HP["HP"]
    PC["Laptop"]
    TV["TV"]

    Up <--> NAT
    NAT <--> Radio
    Radio <--> HP
    Radio <--> PC
    Radio <--> TV
    HP -. "lease 192.168.50.x" .-> DHCP
    HP -. "DNS via gateway" .-> DNS
    DNS -->|"mode Upstream: race DNS upstream + 1.1.1.1 / 8.8.8.8"| Up
    WD -. "memantau" .-> Up
    WD -. "memulihkan" .-> Radio
    NAT -. "counter byte" .-> DB
    GUI -. "kontrol named pipe" .-> Svc
```

Klien mendapat `192.168.50.100`–`192.168.50.200` secara default,
gateway `192.168.50.1` (pool dan gateway bisa diatur).

- **Radio**: Hosted Network lama Windows (API `WlanHostedNetwork*`)
  dengan SSID/passphrase persisten. Aplikasi tidak menulis security
  settings WLAN, jadi auth/cipher bawaan Windows (WPA2-PSK AES) dan
  channel mengikuti Windows/upstream.
- **Mode Router**: adapter hotspot mendapat IP gateway statis (default
  `192.168.50.1/24`, bisa diatur). Server DHCP bawaan (UDP 67)
  menyewakan dari pool terkonfigurasi (default
  `192.168.50.100`–`192.168.50.200`, lease 24 jam); klien yang minta
  lease basi dari jaringan lain di-NAK supaya DISCOVER ulang di
  koneksi yang sama dan dapat internet di koneksi pertama. Forwarder
  DNS (UDP/TCP 53) menjawab klien bila DNS yang dibagikan adalah
  gateway, me-race DNS adapter upstream melawan fallback publik
  (1.1.1.1 / 8.8.8.8) supaya portal voucher yang memblokir DNS publik
  tidak merusak captive check pertama. NAT
  IPv4 jalan di user space: WinDivert menangkap paket klien, aplikasi
  menulis ulang source/destination (SNAT/DNAT, port 30000–44999)
  dengan checksum yang benar, lalu menginjeksi kembali. Counter byte
  per klien berasal dari jalur NAT ini.
- **Mode ICS**: Internet Connection Sharing Windows lewat COM
  (`INetSharingManager`), gateway `192.168.137.1`, dengan rollback dan
  pemulihan konfigurasi sharing sebelumnya saat Stop.
- **Service + autostart**: `service install` memasang service Windows
  start-otomatis (LocalSystem) pemilik runtime dan memigrasi
  config/state/log/usage ke `%ProgramData%\HotspotRepeater\` (ACL
  SYSTEM + Administrators). GUI/CLI adalah klien named pipe. Tanpa
  service, task Task Scheduler (`HotspotRepeater`, ONLOGON, hak
  tertinggi) menjalankan `"<exe>" --autostart` sebagai fallback legacy.

## Batasan (daftar jujur)

- **Hosted Network saja.** Bila drivermu membuang dukungan Hosted
  Network, aplikasi ini tidak bisa membuat hotspot. Channel, auth, dan
  cipher bawaan Windows; aplikasi tidak bisa memaksa channel. Sebagian
  klien (misalnya stack WiFi Mac tertentu) bisa gagal gabung ke SoftAP
  tertentu apa pun pengaturannya.
- **Satu radio mengerjakan dua tugas.** Upstream dan hotspot berbagi
  adapter 2,4 GHz yang sama, jadi kecepatan klien berbagi airtime
  dengan upstream. Itu bawaan repeater satu adapter.
- **IPv4 saja.** Tanpa IPv6, tanpa UPnP/port forwarding (percuma di
  belakang NAT voucher/ISP), tanpa captive
  portal, tanpa log URL, tanpa file sharing — memang disengaja.
- **NAT user-space.** Tiap paket klien melewati aplikasi via
  WinDivert; di CPU sangat tua ini memakan sebagian throughput dan
  CPU. Trafik terfragmentasi dan error ICMP ditangani konservatif.
- **Perubahan IP upstream** (DHCP renew/reconnect) ditangani watchdog
  dengan me-restart cabang NAT memakai alamat baru; mapping sebelum
  perubahan dibuang.
- **Antivirus** bisa menandai driver WinDivert atau exe yang tidak
  ditandatangani. WinDivert adalah driver open-source bertanda tangan
  yang dipakai luas; exe-nya tidak code-signed.
- Teruji terutama di satu laptop tua (Windows 10 LTSC, Intel Centrino
  Wireless-N 1000). Adapter/driver lain bisa berperilaku berbeda.

## Keamanan

- **Password hotspot tersimpan plaintext** di `config.json`
  (`%ProgramData%\HotspotRepeater\` dengan service, ACL SYSTEM +
  Administrators; selain itu `%APPDATA%\HotspotRepeater\`). Ini trade-off sadar untuk
  laptop keluarga yang harus autostart tanpa pengawasan, tapi artinya
  siapa pun yang bisa membaca file itu (atau profil usermu) tahu
  password WiFi-nya. Jangan bagikan `config.json`, dan jangan pakai
  ulang password penting sebagai password hotspot.
- QR code mengkodekan password yang sama; siapa pun yang memindainya
  bisa gabung.
- Aplikasi berjalan elevated dan memuat driver kernel (WinDivert) di
  Mode Router. Jalankan hanya paket rilis yang kamu percaya, dan jaga
  foldernya hanya bisa ditulis administrator bila mesin dipakai user
  lain.
- Blacklist/pause mengenali klien dari alamat MAC, yang bisa
  dipalsukan; anggap kontrol rumah tangga, bukan batas keamanan.

## Uninstall

1. Stop hotspot (tombol Stop) supaya pengaturan sharing sebelumnya
   terpulihkan, lalu `hotspot-repeater.exe service uninstall` dari
   prompt elevated bila service terpasang.
2. Hilangkan centang autostart di GUI (sebagai administrator), atau
   jalankan `hotspot-repeater.exe autostart off` dari prompt elevated,
   atau `schtasks /Delete /TN HotspotRepeater /F`.
3. Hapus folder berisi exe dan file WinDivert. Opsional hapus
   `%ProgramData%\HotspotRepeater\` dan `%APPDATA%\HotspotRepeater\`
   (config/state/log/usage).

## Build dari source

Syarat: Rust stable dan toolchain Windows GNU (target
`x86_64-pc-windows-gnu` + mingw-w64, termasuk `windres` untuk resource
ikon/manifest).

```bash
# Tes logika murni di host
cargo test

# Build rilis Windows x86_64
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
# -> target/x86_64-pc-windows-gnu/release/hotspot-repeater.exe
```

Taruh `WinDivert.dll` dan `WinDivert64.sys` (x64, dari rilis resmi
WinDivert) di samping exe untuk memakai Mode Router.

## FAQ

**Klien tersambung tapi tidak dapat IP ("obtaining IP" terus).**
Server DHCP Mode Router gagal bind atau ada server DHCP lain yang
melawannya. Cek `hotspot.log`; pastikan tidak ada aplikasi
hotspot/sharing lain yang jalan, lalu Stop dan Start lagi.

**Klien dapat IP tapi tidak ada internet.**
Pastikan laptop sendiri punya internet di WiFi upstream (termasuk
login voucher), `WinDivert.dll`/`WinDivert64.sys` di samping exe, dan
aplikasi berjalan sebagai administrator. Counter NAT di log
menunjukkan apakah paket diterjemahkan.

**Start gagal dengan error WinDivert.**
Kode 2 biasanya berarti `WinDivert64.sys` absen di samping exe, kode 5
berarti tidak berjalan sebagai administrator, kode 577 berarti tanda
tangan driver ditolak. Pesan error menyebut sebab yang mungkin.

**SSID tidak muncul / perangkat tidak bisa gabung.**
Channel Hosted Network mengikuti Windows/upstream dan tidak bisa
dipaksa. Bila upstream di channel 12/13, sebagian klien tidak bisa
melihat SSID. Pastikan juga adapter memang mendukung Hosted Network.

**Kenapa gateway-nya `192.168.50.1`, bukan `192.168.137.1`?**
`192.168.137.1` adalah ICS Windows. Mode Router memakai subnet sendiri
(default `192.168.50.1/24`, bisa diatur di Pengaturan) supaya DHCP,
DNS, dan NAT sepenuhnya dalam kendali aplikasi.

**Jalan sesudah reboot tanpa login?**
Ya dengan service terpasang (`service install`): mulai saat boot
sebagai LocalSystem dan menghidupkan hotspot sebelum login. Tanpa
service, autostart jalan saat login, jadi user harus login.

**Trafikku dilog?**
Tanpa log URL/domain. File log mencatat tahap aplikasi, lease DHCP,
dan counter NAT untuk diagnosis; `usage.db` menyimpan total byte
harian per perangkat. Keduanya tinggal di mesinmu.

## Inspirasi dan afiliasi

Proyek ini terinspirasi oleh MyPublicWiFi, tetapi merupakan implementasi
clean-room yang independen: ditulis dari nol di Rust berdasarkan
dokumentasi publik Windows dan WinDivert, tanpa materi reverse
engineering, tanpa kode, dan tanpa binary dari MyPublicWiFi. Proyek ini
tidak berafiliasi dengan, dan tidak di-endorse oleh, MyPublicWiFi atau
pembuatnya. MyPublicWiFi adalah merek pemiliknya masing-masing.

## Lisensi

Hotspot Repeater Rust berlisensi [MIT](LICENSE).

Mode Router memakai [WinDivert](https://reqrypt.org/windivert.html),
berlisensi ganda LGPLv3 atau GPLv2; proyek ini memakainya di bawah
**LGPLv3**. Binary WinDivert dalam paket rilis tetap di bawah lisensi
mereka sendiri — lihat
[licenses/WinDivert-LICENSE.txt](licenses/WinDivert-LICENSE.txt).
WinDivert dimuat dinamis (`WinDivert.dll` di samping exe) dan bisa
diganti build sendiri.
