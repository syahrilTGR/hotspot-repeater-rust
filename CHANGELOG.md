# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.11.0] - 2027-01-02

### Added

- PCQ-style fairness inside bulk queue classes: browsing,
  YouTube, and download guarantees are split equally among
  active clients in that class (toggle in Settings and the
  local API, on by default for existing configs; call/game
  are exempt, a lone client still borrows the full total).
- Mobile Legends game ports (community list) join the game
  class; ICMP and external DNS get call priority.

## [0.10.1] - 2027-01-02

### Changed

- Queue tree policer refined for game ping under load: token
  bucket burst shrinks from 250 ms to 50 ms of rate (clamped
  6-64 KiB), small call/game packets (<= 512 bytes) always pass
  while parent debt stays within one full parent bucket, and
  bulk classes drop earlier when borrowing (YouTube reserve
  0.30 -> 0.40, download 0.45 -> 0.60; small download ACKs
  keep the old 0.45 reserve so TCP does not collapse).

## [0.10.2] - 2027-01-02

### Fixed

- Re-applying list headers for the sort arrow no longer
  inserts extra columns into the client/traffic tables.

## [0.10.0] - 2027-01-02

### Added

- Clicking a column header sorts ascending/descending in the
  main client table and both real-time traffic tables (per
  queue class and per client), with a direction arrow in the
  active header. Numeric columns sort by value, not by their
  formatted text; the selected client stays selected.

## [0.9.1] - 2027-01-02

### Fixed

- The traffic dialog's per-class table header now reads
  "Class"/"Kelas" instead of the device label.

## [0.9.0] - 2027-01-02

### Added

- Real-time traffic view: a Traffic button on the main window
  opens a dialog with a 60-second download/upload graph, live
  rates per queue class (call/game/browsing/YouTube/download,
  with cumulative held bytes) and per connected client. While
  the dialog is open the GUI refreshes its snapshot every
  second instead of every five.

## [0.8.0] - 2027-01-01

### Added

- Timestamp at the right side of the main-window message/log
  field showing when the displayed message occurred.
- The GUI adopts config changes made outside it (local API)
  in real time: it polls the service config every snapshot
  (5 seconds) and when reopened from the tray, updating
  limit/schedule/queue and other fields without overwriting
  a field the user is currently typing in.
- `GET /api/v1/clients` distinguishes active radio peers
  (`connected`, plus `connected_count`) from stale DHCP
  leases of devices that are off (`lease_only`, plus
  `lease_only_count`).

### Changed

- The client table now shows only devices currently
  connected as Hosted Network radio peers; stale leases of
  powered-off devices no longer appear as connected clients.

## [0.7.3] - 2027-01-01

### Fixed

- Stale foreign-subnet ARP entries (e.g. an old 192.168.137.x
  ICS lease) no longer show in the client table as nameless
  MAC rows, and FORCERENEW stops being sent to them, once the
  same MAC already holds an active lease on the hotspot subnet
  with a readable DHCP hostname. Genuinely foreign clients
  without such a lease still show and are still force-renewed.

## [0.7.2] - 2026-12-31

### Fixed

- GUI snapshot over the control pipe was truncated once it grew
  past 4096 bytes (queue tree counters): the pipe server now
  flushes before disconnecting, and pipe buffers are 64 KiB.

## [0.7.1] - 2026-12-31

### Added

- Queue tree counters per traffic class in `GET /api/v1/status`
  (`queue_tree_counters`): packets and bytes passed and held
  (policer-dropped) for call, game, browsing, YouTube, and
  downloads, separately for upload and download, cumulative since
  the Router runtime started. Passed traffic is counted per class
  even while the queue tree is off (held stays 0), so classification
  is visible in numbers, not just config. The GUI status area shows
  a one-line summary while the queue tree is on.

## [0.7.0] - 2026-12-31

### Added

- Game traffic class in the queue tree, below video call and above
  browsing: call > game > browsing > YouTube > downloads, guaranteed
  shares 25/15/25/20/15% by default and now editable per class in
  Settings and via the local API. Game traffic is detected from DNS/SNI
  domains (Mobile Legends, PUBG, Free Fire, Valorant, ...), known game
  ports, and sustained small-packet UDP flow patterns. Existing config
  files keep working: a queue tree that was on stays on, with shares
  rebalanced to the new defaults.

## [0.6.1] - 2026-12-31

### Changed

- The Settings voucher-code field now shows one asterisk per
  character of the stored code instead of starting blank. Leaving
  the asterisks untouched keeps the stored code, editing replaces
  it, and clearing the field after editing deletes it on Save.

## [0.6.0] - 2026-12-31

### Added

- Queue tree (HTB) traffic classes, MikroTik-style: video call >
  browsing > YouTube > downloads share a configurable total bandwidth
  per direction (off by default, so existing behavior is unchanged).
  Each class has a guaranteed share (30/30/25/15% by default) and may
  borrow idle surplus, but lower classes cannot borrow the reserve
  kept for higher ones. Classification uses DNS answers, TLS SNI,
  ports (STUN/TURN/RTP for calls, torrent for downloads), and flow
  size (browsing flows past 4 MiB are demoted to downloads).
  Configurable in Settings (checkbox + total kbps) and via
  `POST /api/v1/limits/queue-tree`; applies live.
- Settings dialog is taller so the queue-tree row does not push
  Save/Close off the dialog.

## [0.5.0] - 2026-12-31

### Added

- Local HTTP API for programmatic control: the service serves JSON on
  `http://127.0.0.1:47831/api/v1` (localhost only, bearer token stored
  in `api-token.txt` under the ACL-locked data folder, fail-closed if
  the ACL cannot be locked). Endpoints: `GET status/clients/usage/
  history/config` (config never exposes the hotspot passphrase or the
  voucher code) and `POST start/stop/restart`, per-device
  pause/resume/blacklist, and bandwidth/night-schedule/YouTube limits.
  Mutations persist and apply live like saving in the GUI. New CLI:
  `api token|rotate-token|url`.

## [0.4.0] - 2026-12-31

### Added

- Per-device YouTube duration limit: streaming detection via DNS
  domains, TLS SNI, and googlevideo traffic; the timer runs only
  while watching is active. Session length, mandatory break, and
  daily quota are configurable per device (default 30/15/240
  minutes). On limit, the device's whole internet pauses, DNS is
  redirected to a local "time to rest" page showing the remaining
  break, access returns automatically, and tray notifications fire
  on limit and recovery. Timer state persists across restarts so
  the daily quota cannot be reset by restarting the service.

## [0.3.0] - 2026-12-31

- Router Mode is now the sole DHCP server: Start turns off conflicting
  Windows ICS sharing and stops the stale SharedAccess allocator that
  kept answering on 192.168.137.1 (clients could stray onto 137.x).
  Clients on a foreign subnet show in the table and are force-renewed
  (DHCP FORCERENEW) back into the hotspot pool.
- Portal security hardening: a cheap login-page probe every 60
  seconds, the code-bearing status page fetched at most every 10
  minutes, redirects/POST locked to the configured origin, the portal
  host pinned to the upstream gateway/DNS (localhost/link-local
  blocked), pipe DACL restricted to SYSTEM+Administrators, portal
  validation in the service, DPAPI auto-login fail-closed when the
  data-folder ACL cannot be locked, the GUI never prefills the voucher
  code, auto-login stops after 10 failures, and the voucher code never
  enters the log.

## [0.2.5] - 2026-12-31

### Changed

- The upstream watchdog auto-reboot threshold drops from
  ~10 minutes to ~3 minutes total outage (declaration
  ~90 seconds + 3 checks at 30 seconds + a 30-second
  shutdown countdown). The 6-hour anti-loop cooldown is unchanged.

## [0.2.4] - 2026-12-31

### Changed

- The From/To date inputs of the Custom range in the History dialog
  now use the Windows DateTimePicker (calendar pop-up) instead of
  manual typing. Defaults to the last week, and the user's selection
  is kept while the dialog is open.

## [0.2.3] - 2026-12-31

### Changed

- The voucher portal status/login URL fields no longer have default
  values; both start empty and are filled in Settings. Existing
  configs that already have them set are untouched. Monitoring
  enabled without URLs is rejected on Save with a required-field
  message.
- The usage History dialog is now two tables (per device
  and per day: right-aligned Upload/Download/Total, MAC in its own
  column), replacing the randomly wrapping text MessageBox.
- History dialog ranges Day/Week/Month/Custom with From/To dates,
  so previous days can be viewed.
- Devices whose random MAC changes are merged by name
  (hostname) in the history and the Today column, shown as one row
  per device with a MAC-count marker.
- Usage history retention goes from 90 days to a maximum of 1 year
  (365 days).

## [0.2.2] - 2026-12-31

### Added

- Remaining voucher time on the main GUI status line: the portal
  parser reads `SisaWaktu` / session-time-left from the MikroTik
  status page (not the `Connected` uptime), formatted as
  days/hours/minutes in ID/EN, counted down locally between the
  60-second portal checks. CLI status also shows `sisa_voucher`.

## [0.2.1] - 2026-12-31

### Added

- MikroTik voucher portal monitoring from the service every 60
  seconds: voucher code + status-check URL + login URL fields in
  Settings, with separate Monitor and Auto-login toggles. Logout is
  detected from the status page ("Hi, <code>" = active session),
  with tray notification + masked log, automatic MikroTik POST login
  with CHAP MD5 when a challenge is present
  (username = password = voucher code), re-verification against the
  status page, and retry backoff of 60-300 seconds. The voucher code
  is stored encrypted with DPAPI machine scope, never plaintext in
  config/log.
- Normalization of outbound NAT packet TTL to 128 (the Windows host
  default), a Settings option on by default, Router Mode, applied
  live without a restart.

## [0.2.0] - 2026-12-31

### Added

- A separate Windows service owning the runtime: `service install`
  installs an auto-start service (LocalSystem) and migrates
  config/state/log/history to `%ProgramData%\HotspotRepeater\`
  (ACL SYSTEM + Administrators). GUI/CLI become named-pipe clients;
  closing/crashing the GUI does not cut the hotspot, and
  `update <new-exe>` swaps the exe with minimal downtime while the
  radio keeps broadcasting.
- Per-client bandwidth limits (token bucket, kbps per direction, off
  by default) and Auto-Fair splitting the total budget evenly across
  clients active in the last 10 seconds; applied live from Settings.
- Per-device night schedule: scheduled NAT pause per MAC
  (default 22:00–06:00, crossing midnight), DHCP lease intact.
- DNS modes Upstream/Adblock (AdGuard)/Family (Cloudflare for
  Families 1.1.1.3)/Custom; filtered modes are not raced against the
  upstream/voucher DNS.
- Daily per-device usage history in SQLite (`usage.db`,
  90-day retention), a Today column + 7-day history, and 5 rotating
  config backup generations.
- Tray notifications for upstream loss/recovery (once per transition,
  flap debounce) and watchdog reboot-escalation notices.

## [0.1.2] - 2026-12-31

### Fixed

- Clients get internet on the first connection: DHCP NAK for stale
  leases from other networks (the client re-DISCOVERs on the same
  connection), INFORM/RELEASE/DECLINE handled correctly, and a full
  pool never hands out duplicate IPs.
- The DNS forwarder races the upstream WiFi DNS against the public
  1.1.1.1/8.8.8.8 fallbacks and supports TCP DNS, so the first captive
  check does not time out behind the voucher portal.
- Stack-overflow crash when the client table updated (nested ListView
  refresh) fixed with a refresh guard.

## [0.1.1] - 2026-12-31

### Added

- Upstream watchdog: gateway/DNS probing, reconnecting the same WiFi
  profile without touching the voucher session, NAT updated when the
  upstream IP changes, and anti-loop auto-reboot as a last resort.
- Automatic recovery of an orphaned radio / dead runtime (clean
  Stop+Start), with Start/Stop locked during recovery.
- Named-pipe control CLI to the GUI: `start`, `stop`, `restart`,
  `status`, `quit`.
- `requireAdministrator` manifest embedded in the exe.
- DHCP retry while the gateway is not ready yet, and fail-closed
  Global/Local single-instance.
- External commands spawned without a terminal window; tray Quit
  makes sure the radio really turns off.

## [0.1.0] - 2026-12-31

First release.

### Added

- Router NAT Mode as the main mode: static gateway IP
  (default `192.168.50.1/24`), its own DHCP server, DNS forwarder,
  and user-space IPv4 NAT via WinDivert.
- ICS (Internet Connection Sharing) Mode as a manual fallback.
- Native Win32 GUI (no OpenGL) with tray, Task Scheduler autostart,
  and a Settings page separate from the main page.
- Client table: device name (DHCP hostname), IP, upload, download,
  and per-client status.
- Blacklist and per-client internet pause/resume by MAC.
- WiFi QR code to join without typing the password.
- Indonesian and English interface languages, applied without a
  restart.
- Gateway, DHCP pool, lease, and shared DNS settings.
- Anti-sleep while the hotspot is active, an option to disable WLAN
  power saving, and a tray notification when a new client connects.
- CLI for diagnostics: `start`, `stop`, `status`, `clients`,
  `autostart on|off|status`.
- 1 MB rotating log with stages and Windows error codes.

### Known

- The hotspot password is stored plaintext in `config.json` (see the
  README, Security section).
- IPv4 only; no IPv6, UPnP, bandwidth limits, captive portal,
  or URL logging yet.
