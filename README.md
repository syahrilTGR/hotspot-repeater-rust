<div align="center">

<img src="assets/icon.png" alt="Hotspot Repeater Rust icon" width="128" height="128">

# Hotspot Repeater Rust

**Turn a Windows laptop into a WiFi repeater with its own router.**
Share one upstream WiFi connection (for example a monthly voucher login)
as your own hotspot — with DHCP, DNS, NAT, a client table, and autostart.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6.svg)](#requirements)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Release](https://img.shields.io/badge/release-v0.10.1-green.svg)](CHANGELOG.md)

**English** · [Bahasa Indonesia](README.id.md)

<img src="docs/screenshot.png" alt="Hotspot Repeater Rust main window" width="560">

*Main window with three connected clients (SSID and device names anonymized).*

</div>

---

## Why

Some internet access arrives as a single WiFi voucher login on one laptop.
Hotspot Repeater Rust rebroadcasts that connection as your own SSID so the
whole household can use it, and it survives reboots: a Windows service
owns the runtime and brings the hotspot back at boot, before anyone
logs in or touches a terminal.

It is a single native Win32 desktop app written in Rust. No Electron, no
OpenGL — the GUI uses real Windows controls and GDI, so it runs fine on
old hardware with old GPU drivers.

## Features

- **Router NAT mode (default)** — the app is the router: static gateway IP
  (default `192.168.50.1/24`), its own DHCP server, a DNS forwarder, and
  user-space IPv4 NAT via [WinDivert](https://reqrypt.org/windivert.html).
- **ICS fallback mode** — classic Windows Internet Connection Sharing,
  selectable manually if Router mode does not suit your machine.
- **Client table** — only devices currently connected as Hosted
  Network radio peers: name (from DHCP hostname), IP, upload and
  download bytes, and status, in aligned columns. Stale DHCP leases
  of devices that are off stay out of the table; the local API marks
  them `lease_only` instead of `connected`. The message/log field on
  the main window shows the date and time the message occurred at
  its right side, and the GUI adopts config changes made through
  the local API in real time (polling every 5 seconds and when
  reopened from the tray) without overwriting a field being typed.
- **Per-client controls** — blacklist a MAC (no lease, no NAT) or
  pause/resume its internet while it stays connected to WiFi.
- **WiFi QR code** — guests join by scanning, no password typing.
- **Windows service runtime** — `service install` registers an
  automatic-start service (LocalSystem) that owns DHCP/DNS/NAT. The GUI
  is only a control client: closing or crashing it never drops the
  hotspot, and `update <new-exe>` swaps the exe with a minimal gap
  while the radio keeps broadcasting.
- **Bandwidth limit + Auto-Fair** — per-client token bucket (kbps per
  direction, off by default), or Auto-Fair sharing a total budget
  evenly across clients active in the last 10 seconds. Applies live.
- **Queue tree (HTB)** — MikroTik-style traffic classes
  (video call > game > browsing > YouTube > downloads) sharing a configurable
  total per direction, off by default. Each class has a guaranteed
  share (25/15/25/20/15% by default, editable in Settings) and may borrow the idle surplus;
  lower classes cannot borrow the reserve kept for higher ones, so a
  download flood does not starve a call. Classification uses DNS
  answers, TLS SNI, ports (STUN/TURN/RTP, known game ports such as
  Valorant/PUBG 7000-8000 and Steam 27015-27036, torrent), game domains
  (Mobile Legends, PUBG, Free Fire, Valorant, ...), sustained small-packet
  UDP flow patterns, and flow size
  (a browsing flow past 4 MiB becomes a download). Settings checkbox
  + total kbps, or the local API; applies live.
- **Real-time traffic view** — the Traffic button opens a dialog
  with a 60-second download/upload graph, live rates per queue
  class (call/game/browsing/YouTube/download, plus held bytes)
  and per connected client, refreshed every second while open.
  Clicking a column header sorts ascending/descending (client
  table and both traffic tables, arrow shown in the header).
- **TTL normalization** — outbound NAT packets leave with TTL 128,
  the Windows host's own default, instead of each client's original
  TTL (Android/Linux 64, Windows 128). Option in Settings, on by
  default, Router mode, applies live.
- **Night schedule per device** — pause a MAC's internet on a daily
  window (default 22:00–06:00, wraps midnight) while its WiFi
  connection and DHCP lease stay intact.
- **YouTube duration limit per device** — detects YouTube streaming
  (DNS domains, TLS SNI, googlevideo traffic) and times only active
  watching: session length, mandatory break, and a daily quota, all
  configurable per device (default 30 min / 15 min / 4 h). When a
  limit hits, the device's whole internet pauses and a local
  "time to rest" page shows the remaining break; access returns
  automatically, with tray notifications. Timers persist across
  restarts.
- **DNS modes** — Upstream (race the voucher DNS against public
  fallbacks), Adblock (AdGuard DNS), Family (Cloudflare for Families
  1.1.1.3), or Custom. Filtered modes are never raced against the
  upstream/voucher DNS, so filtering cannot leak.
- **Daily usage history (SQLite)** — per-device upload/download per
  day, 365-day retention, "Today" column in the client table and a
  history dialog with Day/Week/Month/Custom date ranges and
  per-device and per-day tables (devices merged by name when
  their randomized MAC changes). Config is backed up in 5 rotating generations.
- **Upstream notifications** — tray balloon when the upstream drops
  and when it recovers (once per transition, flap-debounced), plus a
  separate notice if the watchdog schedules a reboot.
- **Autostart** — the service starts at boot; a Task Scheduler task at
  logon (highest privileges) optionally opens the GUI/tray.
- **Tray app** — closing the window minimizes to tray; the hotspot keeps
  running in the service. New-client balloon notifications (can be muted).
- **Settings page** — SSID, password, upstream adapter, language
  (English / Bahasa Indonesia, applied without restart), gateway, DHCP
  pool, lease time, and the DNS handed to clients.
- **Anti-sleep + WLAN power saving off** while the hotspot is active
  (both optional).
- **Voucher portal monitor + auto login (MikroTik)** — the service
  probes the portal login page every 60 s (status and login URLs are
  filled in Settings; both fields are empty by default and must share
  one origin). A logout is detected from the probe, notified in the
  tray, and — with the separate **Auto login** toggle on — logged back
  in automatically (username = password = voucher code, CHAP MD5 when
  the portal sends a challenge, verified by probe, retry with backoff,
  stops after 10 failures). The status page that contains the code is
  fetched at most every 10 minutes, only for the voucher time
  remaining shown on the main status line. Portal requests are pinned
  to the upstream gateway/DNS addresses and redirects/POST stay on
  the configured origin. The voucher code is stored DPAPI-encrypted
  (machine scope), never plaintext and never logged. Settings shows
  one asterisk per stored-code character; editing replaces the code,
  and clearing the field after editing deletes it on Save. if the data-folder ACL cannot be locked, auto login
  fails closed.
- **Upstream watchdog** — probes the gateway/DNS every 30 s, declares
  an outage after ~90 s, reconnects the same saved WiFi profile (never
  touches the voucher/captive-portal session), updates NAT if the
  upstream IP changes, and can reboot as a last resort after ~3 min
  with anti-loop cooldown.
- **Sole DHCP server in Router mode** — starting Router mode turns off
  conflicting Windows ICS sharing (and stops the stale SharedAccess
  allocator that keeps answering on 192.168.137.1), so this app's DHCP
  is the only one answering. Clients found on a foreign subnet are
  shown in the table and forced to renew their lease
  (DHCP FORCERENEW) back into the hotspot pool.
- **Self-recovery** — an orphaned radio (Started with no runtime) or a
  dead runtime thread is recovered automatically with a clean
  Stop+Start; Start/Stop stay locked while recovery runs.
- **CLI** control via named pipe to the service (or GUI in legacy
  mode): `start`, `stop`, `restart`, `status`, `quit`, `clients`,
  `service install|uninstall|start|stop|restart|status`,
  `update <new-exe>`, `autostart on|off|status`, `api token`.
- **Local HTTP API** — the service serves a JSON API on
  `http://127.0.0.1:47831/api/v1` (localhost only, bearer token) so
  scripts and agents on the same machine can read status/clients/
  usage/history and control the hotspot without clicking the GUI.
  See [Local API](#local-api).
- **Clear errors and logs** — every stage reports what failed with the
  Windows error code; log rotates at 1 MB.

## Requirements

- Windows 10 or 11, 64-bit.
- A WiFi adapter and driver that still support the legacy Windows
  **Hosted Network** (`netsh wlan show drivers` →
  "Hosted network supported: Yes"). This is *not* Mobile Hotspot /
  Wi-Fi Direct. Many newer drivers dropped Hosted Network support.
- **Administrator rights.** The exe embeds a `requireAdministrator`
  manifest, so launching it shows a UAC prompt; the autostart task
  (highest privileges) starts it without a prompt.
- For Router mode: `WinDivert.dll` and `WinDivert64.sys` **next to the
  exe** (included in release packages). Without them, Router mode fails
  with a clear error; ICS mode does not need them.
- An upstream WiFi connection that already has internet on the laptop
  itself, including any voucher/captive-portal login. The app shares
  that connection; it does not log in to portals for you.

## Installation

1. Download the release package and extract it to a permanent folder,
   for example `C:\HotspotRepeater\`. Keep `hotspot-repeater.exe`,
   `WinDivert.dll`, and `WinDivert64.sys` together in that folder.
   Do not move the exe after enabling autostart — Task Scheduler points
   at that exact path. If you must move it, toggle autostart off and on
   again from the new location.
2. Run `hotspot-repeater.exe` and accept the UAC prompt (the exe
   requests Administrator via its embedded manifest).
3. Open **Settings**: set **SSID** (1–32 bytes) and **Password**
   (8–63 characters; empty by default, so this step is required), pick
   the **Upstream** adapter (or leave automatic Wi-Fi), then **Save**.
4. Click **Start**. Join the new SSID from a phone; it should receive a
   `192.168.50.x` address with gateway `192.168.50.1` and working
   internet.
5. For hands-free operation, install the service from an elevated
   prompt: `hotspot-repeater.exe service install`. It migrates the
   config to `%ProgramData%\HotspotRepeater\`, registers an
   automatic-start service, and the hotspot then comes up at boot
   without login. The GUI becomes a pure control client.

## Usage

- **Start / Stop** on the main page. Start also saves the current
  settings.
- **Settings** opens the separate settings page (SSID, password,
  upstream, language, gateway/DHCP/DNS, autostart, anti-sleep, WLAN
  power saving, new-client notifications). Network settings apply on
  the next Start.
- **QR WiFi** shows a QR code for the current SSID/password.
- **Client table**: select a row, then **Blacklist selected client** or
  **Pause selected client**. Both apply immediately, no restart.
  Blacklist refuses the lease and drops NAT for that MAC; pause keeps
  the WiFi connection and lease but drops its internet traffic.
- **Tray**: close (X) minimizes to tray and the hotspot keeps running
  in the service. Right-click the tray icon for Open / Start / Stop /
  Exit; double-click opens the window. **Exit** only closes the GUI
  when the service owns the runtime (in legacy GUI mode it stops the
  hotspot and restores previous sharing settings first).
- If the upstream drops while the hotspot runs, the hotspot stays up
  and sharing is retried periodically; clients recover on their own
  when the upstream returns.

### CLI

Without arguments the app opens the GUI. The CLI is for diagnosis and
automation; run it from an **elevated** Command Prompt/PowerShell:

```text
hotspot-repeater                 GUI + tray
hotspot-repeater --autostart     GUI to tray, start hotspot if configured
hotspot-repeater start [--ssid <SSID> --key <passphrase>] [--upstream <adapter name>]
hotspot-repeater stop
hotspot-repeater restart
hotspot-repeater status          exit 0 healthy / 1 cleanly off / 2 half-broken
hotspot-repeater quit            stop hotspot, exit GUI (for swapping the exe)
hotspot-repeater clients
hotspot-repeater service install|uninstall|start|stop|restart|status
hotspot-repeater update <new-exe> [--windivert-dir <folder>]
hotspot-repeater autostart on|off|status
hotspot-repeater api token|rotate-token|url
hotspot-repeater --help
```

CLI `start`/`stop`/`restart`/`status`/`quit` talk to the runtime owner
(the Windows service, or the GUI in legacy mode) over a named pipe
(`\\.\pipe\HotspotRepeaterControl`). `start` with no flags uses the
saved config and launches the GUI first if needed; it only reports
success once the hotspot is proven healthy. Optional
`--ssid`/`--key`/`--upstream` update the saved config.

### Local API

With the Windows service installed, a JSON HTTP API listens on
**`http://127.0.0.1:47831/api/v1`** — bound to localhost only, never
to the hotspot or upstream network. Every endpoint requires a bearer
token. The token is generated on first service start and stored in
`%ProgramData%\HotspotRepeater\api-token.txt` (ACL SYSTEM +
Administrators); print it with `hotspot-repeater api token` from an
elevated prompt, and rotate it with `api rotate-token` (the old token
stops working immediately, no restart needed). If the data-folder ACL
cannot be locked, the API fails closed and does not start.

```powershell
$token = (hotspot-repeater api token)
Invoke-RestMethod http://127.0.0.1:47831/api/v1/status -Headers @{Authorization="Bearer $token"}
```

| Method | Endpoint | Body / query | Returns |
|---|---|---|---|
| GET | `/api/v1/status` | — | health, radio/runtime, peers, clients, portal session + voucher time left, `queue_tree_counters` (per-class call/game/browsing/YouTube/download packets + bytes passed and held, upload and download, cumulative since the Router runtime started) |
| GET | `/api/v1/clients` | — | client table with `connected` (active radio peer) vs `lease_only` (stale lease) per client plus `connected_count`/`lease_only_count` |
| GET | `/api/v1/usage?days=7` | `days` 1–365 | per-device upload/download totals for the range |
| GET | `/api/v1/history?days=7` | `days`, or `from`+`to` (`YYYY-MM-DD`) | per-device per-day rows |
| GET | `/api/v1/config` | — | saved config **without** the hotspot passphrase or voucher code (only `passphrase_set` / `voucher_code_set` booleans) |
| POST | `/api/v1/start` \| `/stop` \| `/restart` | — | verified result + status |
| POST | `/api/v1/clients/pause` \| `/clients/resume` | `{"mac":"AA-BB-CC-DD-EE-FF"}` | updated config |
| POST | `/api/v1/clients/blacklist` | `{"mac":"…","blacklisted":true}` | updated config |
| POST | `/api/v1/limits/bandwidth` | `{"per_client_kbps":0,"total_kbps":10000,"auto_fair":true}` | updated config |
| POST | `/api/v1/limits/queue-tree` | `{"enabled":true,"total_kbps":10000,"call_share_pct":25,"game_share_pct":15,"browsing_share_pct":25,"youtube_share_pct":20,"download_share_pct":15}` | updated config |
| POST | `/api/v1/limits/night` | `{"mac":"…","enabled":true,"start":"22:00","end":"06:00"}` (`"remove":true` deletes) | updated config |
| POST | `/api/v1/limits/youtube` | `{"mac":"…","enabled":true,"session_minutes":30,"break_minutes":15,"daily_minutes":240}` (`"remove":true` deletes) | updated config |

Mutations persist to the service config and apply live, exactly like
saving in the GUI. Responses are JSON with `"ok": true/false`;
errors use HTTP 400/401/404/405/409 with an `"error"` message.

### Configuration, state, and log files

In `%ProgramData%\HotspotRepeater\` after `service install`
(ACL: SYSTEM + Administrators), otherwise `%APPDATA%\HotspotRepeater\`
(exact paths are also shown at the bottom of the GUI):

| File | Contents |
|---|---|
| `config.json` | SSID, password, upstream, language, mode, network settings, blacklist/pause lists, toggles. **Password is stored in plaintext** — see Security. |
| `state.json` | Previous ICS sharing indexes to restore on Stop; survives restart/reboot. Do not edit or delete it while the hotspot runs. |
| `usage.db` | SQLite daily per-device upload/download history (365-day retention). |
| `api-token.txt` | Bearer token for the [Local API](#local-api). Created by the service, ACL SYSTEM + Administrators. Rotate with `api rotate-token`. |
| `hotspot.log` | Timestamped log of every start/stop/autostart/retry stage plus error stage/code. Rotates at 1 MB to `hotspot.log.old`. First file to check when something fails. |

## How it works

```mermaid
flowchart TB
    Up["Upstream WiFi<br/>(voucher login on this laptop)"]
    subgraph Laptop["Laptop — Hotspot Repeater Rust"]
        subgraph Svc["Windows service (runtime owner, starts at boot)"]
            Radio["Hosted Network radio<br/>your SSID, WPA2-PSK AES"]
            DHCP["DHCP server<br/>UDP 67"]
            DNS["DNS forwarder<br/>UDP/TCP 53 · Upstream/Adblock/Family/Custom"]
            NAT["IPv4 NAT via WinDivert<br/>SNAT / DNAT · bandwidth limit + Auto-Fair<br/>night schedule pause"]
            WD["Watchdog + self-recovery<br/>probe · reconnect · reboot"]
            DB[("usage.db<br/>SQLite daily history")]
        end
        GUI["GUI + tray + CLI<br/>control client only"]
    end
    Phone["Phone"]
    PC["Laptop"]
    TV["TV"]

    Up <--> NAT
    NAT <--> Radio
    Radio <--> Phone
    Radio <--> PC
    Radio <--> TV
    Phone -. "lease 192.168.50.x" .-> DHCP
    Phone -. "DNS via gateway" .-> DNS
    DNS -->|"Upstream mode: race upstream DNS + 1.1.1.1 / 8.8.8.8"| Up
    WD -. "monitors" .-> Up
    WD -. "recovers" .-> Radio
    NAT -. "byte counters" .-> DB
    GUI -. "named pipe control" .-> Svc
```

Clients get `192.168.50.100`–`192.168.50.200` by default, gateway
`192.168.50.1` (pool and gateway are configurable).

- **Radio**: legacy Windows Hosted Network (`WlanHostedNetwork*` APIs)
  with a persistent SSID/passphrase. The app does not write WLAN
  security settings, so auth/cipher are Windows defaults (WPA2-PSK AES)
  and the channel follows Windows/upstream.
- **Router mode**: the hotspot adapter gets a static gateway IP
  (default `192.168.50.1/24`, configurable). A built-in DHCP server
  (UDP 67) leases from the configured pool (default
  `192.168.50.100`–`192.168.50.200`, 24 h lease); a client asking for
  a stale lease from another network gets a NAK so it re-discovers on
  the same connection and gets internet on the first connect. A DNS
  forwarder (UDP/TCP 53) answers clients when the advertised DNS is
  the gateway, racing the upstream adapter's DNS against public
  fallbacks (1.1.1.1 / 8.8.8.8) so voucher portals that block public
  DNS do not break the first captive-portal check.
  IPv4 NAT runs in user space: WinDivert captures client packets,
  the app rewrites source/destination (SNAT/DNAT, ports 30000–44999)
  with correct checksums, and reinjects them. Per-client byte counters
  come from this NAT path.
- **ICS mode**: Windows Internet Connection Sharing via COM
  (`INetSharingManager`), gateway `192.168.137.1`, with rollback and
  restore of the previous sharing configuration on Stop.
- **Autostart**: a Task Scheduler task (`HotspotRepeater`, ONLOGON,
  highest privileges) running `"<exe>" --autostart`.

## Limitations (honest list)

- **Hosted Network only.** If your driver dropped Hosted Network
  support, this app cannot create a hotspot. Channel, auth, and cipher
  are Windows defaults; the app cannot force a channel. Some clients
  (for example certain Mac WiFi stacks) may fail to join some SoftAPs
  regardless of settings.
- **One radio does both jobs.** Upstream and hotspot share the same
  2.4 GHz adapter, so client speed shares airtime with the upstream.
  That is inherent to single-adapter repeating.
- **IPv4 only.** No IPv6, no UPnP/port forwarding (pointless behind a
  voucher/ISP NAT anyway), no captive portal,
  no URL logging, no file sharing — by design.
- **NAT is user-space.** Every client packet passes through the app via
  WinDivert; on very old CPUs this costs some throughput and CPU.
  Fragmented traffic and ICMP errors are handled conservatively.
- **Upstream IP changes** (DHCP renew/reconnect) are handled by the
  watchdog restarting the NAT branch with the new address; mappings
  from before the change are dropped.
- **Antivirus** may flag the WinDivert driver or the unsigned exe.
  WinDivert is a signed, widely used open-source driver; the exe is
  not code-signed.
- Tested primarily on one old laptop (Windows 10 LTSC, Intel Centrino
  Wireless-N 1000). Other adapters/drivers may behave differently.

## Security

- **The hotspot password is stored in plaintext** in `config.json`
  (`%ProgramData%\HotspotRepeater\` with the service, ACL SYSTEM +
  Administrators; otherwise `%APPDATA%\HotspotRepeater\`). This is a deliberate
  trade-off for a family laptop that must autostart unattended, but it
  means anyone who can read that file (or your user profile) knows the
  WiFi password. Do not share `config.json`, and do not reuse an
  important password as the hotspot password.
- The QR code encodes the same password; anyone who scans it can join.
- The app runs elevated and loads a kernel driver (WinDivert) in Router
  mode. Only run release packages you trust, and keep the folder
  writable only by administrators if other users share the machine.
- Blacklist/pause identify clients by MAC address, which can be
  spoofed; treat them as household controls, not security boundaries.
- The [Local API](#local-api) binds 127.0.0.1 only and requires the
  bearer token from `api-token.txt`; anyone who can read that file
  (administrators) can control the hotspot. Rotate the token if it
  may have leaked. The API never returns the hotspot passphrase or
  the voucher code.

## Uninstall

1. Stop the hotspot (Stop button) so previous sharing settings are
   restored, then `hotspot-repeater.exe service uninstall` from an
   elevated prompt if the service is installed.
2. Uncheck autostart in the GUI (as administrator), or run
   `hotspot-repeater.exe autostart off` from an elevated prompt, or
   `schtasks /Delete /TN HotspotRepeater /F`.
3. Delete the folder with the exe and WinDivert files. Optionally
   delete `%ProgramData%\HotspotRepeater\` and
   `%APPDATA%\HotspotRepeater\` (config/state/log/usage).

## Build from source

Requirements: Rust stable and a Windows GNU toolchain
(`x86_64-pc-windows-gnu` target + mingw-w64, including `windres` for
the icon/manifest resource).

```bash
# Pure-logic tests on the host
cargo test

# Windows x86_64 release build
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
# -> target/x86_64-pc-windows-gnu/release/hotspot-repeater.exe
```

Place `WinDivert.dll` and `WinDivert64.sys` (x64, from the official
WinDivert release) next to the exe to use Router mode.

## FAQ

**Clients connect but get no IP address ("obtaining IP" forever).**
Router mode's DHCP server could not bind or another DHCP server is
fighting it. Check `hotspot.log`; make sure no other hotspot/sharing
app is running, then Stop and Start again.

**Clients get an IP but no internet.**
Check that the laptop itself has internet on the upstream WiFi
(voucher login included), that `WinDivert.dll`/`WinDivert64.sys` sit
next to the exe, and that the app runs as administrator. The log's NAT
counters show whether packets are being translated.

**Start fails with a WinDivert error.**
Code 2 usually means `WinDivert64.sys` is missing next to the exe,
code 5 means not running as administrator, code 577 means the driver
signature was rejected. The error message names the likely cause.

**The SSID does not appear / a device cannot join.**
Hosted Network channel follows Windows/upstream and cannot be forced.
If the upstream is on channel 12/13, some clients cannot see the SSID.
Also confirm the adapter supports Hosted Network at all.

**Why is the gateway `192.168.50.1`, not `192.168.137.1`?**
`192.168.137.1` is Windows ICS. Router mode uses its own subnet
(default `192.168.50.1/24`, configurable in Settings) so DHCP, DNS,
and NAT are fully under the app's control.

**Does it work after reboot without logging in?**
Yes with the service installed (`service install`): it starts at boot
as LocalSystem and brings the hotspot up before logon. Without the
service, autostart runs at logon, so a user must log in.

**Is my traffic logged?**
No URL/domain logging. The log file records app stages, DHCP leases,
and NAT counters for diagnosis; `usage.db` keeps per-device daily byte
totals. Both stay on your machine.

## Inspiration and affiliation

This project was inspired by MyPublicWiFi, but it is an independent
clean-room implementation: written from scratch in Rust based on public
Windows and WinDivert documentation, with no reverse-engineering
material, no code, and no binaries from MyPublicWiFi. This project is
not affiliated with, and not endorsed by, MyPublicWiFi or its makers.
MyPublicWiFi is a trademark of its respective owner.

## License

Hotspot Repeater Rust is licensed under the [MIT License](LICENSE).

Router mode uses [WinDivert](https://reqrypt.org/windivert.html),
dual-licensed under LGPLv3 or GPLv2; this project uses it under the
**LGPLv3**. WinDivert binaries in release packages remain under their
own license — see [licenses/WinDivert-LICENSE.txt](licenses/WinDivert-LICENSE.txt).
WinDivert is loaded dynamically (`WinDivert.dll` next to the exe) and
can be replaced with your own build.
