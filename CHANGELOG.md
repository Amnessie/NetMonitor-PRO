# Changelog

All notable changes to NetMonitor PRO are documented here.

---

## Unreleased

### Added
- **Device names from the devices themselves** — background mDNS (Cast, AirPlay, RAOP, IPP, HomeKit, device-info, Spotify Connect, ESPHome, workstation) and UPnP/SSDP discovery fills in a friendly name and model per device; "Find names" button; shown in the table, search, CSV and Telegram
- **Security score** — 0-100 with grade and a prioritized to-do list (default password, Wi-Fi encryption, ARP, evil twins, honeypot, unknown devices, risky ports, router SMB/UPnP, alerts not set up); Security tab, dashboard card, `/security`, summary line, MQTT sensor. VNC (5900) added to the port probe
- **House empty / occupied** messages and Home Assistant presence: a `device_tracker` per watched device, "Home Occupied" and "People Home" sensors
- **Schedules** — up to 8 rules (days + time) to wake a device, scan, send the summary or mute alerts
- Unit tests for the new parsers and rules (326 checks)
- **Known vs. unknown devices** — new devices stay UNKNOWN until you approve them (row menu, bulk bar or `/approve` in Telegram); dashboard card, "unknown only" filter, daily-summary line, MQTT sensor, CSV column. Devices from before this update count as approved
- **Telegram bot commands** — `/status`, `/who`, `/unknown`, `/approve`, `/scan`, `/net`, `/mute`, `/unmute`, `/help`; only your chat id is obeyed; old commands sent while the monitor was offline are ignored
- **Mute** — pause routine Telegram alerts for a while (Telegram `/mute 2h`, System tab, or click the header pill to unmute); ARP, evil-twin and honeypot alerts always get through
- **Internet history** — 24 h latency and uptime chart on the dashboard, outage list with durations, uptime in the daily summary and `/net`, latency sensor in Home Assistant; saved hourly so it survives reboots
- **Remove single entries** — forget one device (or several at once), remove one monitored service, forget one network from the Wi-Fi log. Every delete shows an Undo toast for 6 s
- **Multi-select on the Devices tab** — tick devices, then Watch / Unwatch / Forget them together; select-all applies to the rows the filter shows
- **Sortable device columns** (name, IP, MAC, vendor, status) and a per-row `···` action menu: probe, inline rename, Wake-on-LAN, weekly pattern, copy IP/MAC, forget
- **Toast notifications** for every action, click-to-copy IPs and MACs, empty-state hints, a busy state on Scan Network
- **Light / dark / auto theme** and **keyboard shortcuts** (`1`–`8`, `/`, `R`, `T`, `?`, `Esc`); theme, sort, filter and hide-offline are remembered in the browser
- **CI** — GitHub Actions compiles the sketch for every feature-flag combination and runs PC unit tests (`tests/run_tests.sh`) on each pull request
- `ENABLE_OLED` flag to build without a display; all feature flags can be overridden with `-D` at build time

### Changed
- **Vendor table rebuilt from the IEEE's own public list** (it came via Nmap before): 15,360 prefixes instead of 14,219, and 26 wrong matches removed (e.g. Vivotek cameras shown as vivo phones)
- **All state-changing endpoints are now POST + `X-NM` header** (was only the newest ones), closing the CSRF gap for reboot, forget-all, settings, Telegram test, etc. Read-only endpoints stay GET
- "Rogue AP" tab is now "Security"
- Home Assistant discovery messages are built from flash (saves ~1 KB RAM)
- New delete endpoints (`/api/dev/delete`, `/api/svc/delete`, `/api/wifi/delete`) accept only POST with an `X-NM: 1` header, so other websites can't trigger them with your saved login
- "Clear all" services and "Clear" event log now ask for confirmation
- Tables scroll sideways inside their box on phones instead of widening the page

### Fixed
- Sorting by name ignored names found by discovery
- **Daily summary sent up to 4 times** (00, 05, 10, 15 past the hour): Telegram echoes the message back and the summary's reply was too big for the small TLS buffer, so a delivered summary looked failed and was retried. Now a retry only happens when the message provably didn't go out. This also makes the summary counters reset properly each day
- Event log is loaded back at boot (it was written to flash but never read) and rolls over at 32 KB instead of growing until the flash is full; entries now include the date
- Internet down/up: no more Telegram attempt while the internet is down; one message on recovery with the outage length. A single lost check no longer counts as an outage
- A fresh install's first scan is treated as the baseline (one summary message instead of one alert per device)
- README OLED wiring now matches the sketch (SDA → D6/GPIO12, SCL → D5/GPIO14)
- Honeypot uses `WiFiServer::accept()` (the deprecated `available()` was the only compiler warning)

---

## v18 — October 2026

### Added
- **Behavior learning** — 7-day × 24-hour activity pattern per device stored in flash; unusual-hour and always-on-device-offline alerts after the learning period
- **Port-change detection** — re-probes every 6 h, alerts on new or closed services; false-alarm guard re-verifies changes before alerting
- **Wi-Fi environment log** — background passive scan; channel crowding heatmap by hour; network history (first/last seen); quietest-channel recommendation
- **Evil-twin detection** — real-time alert when your network name appears on an unknown radio; Trust button for mesh nodes
- **Daily Telegram summary** — one configurable message per day: new devices, presence time, unusual activity, port changes, Wi-Fi news, honeypot hits; preview + send-now in dashboard
- **Three-state device status** — 🟢 online / 🟠 idle (sleeping phone) / 🔴 offline, prevents false offline flicker between scans
- **14,219-prefix vendor table** in PROGMEM — 167 brands, binary-searched, zero RAM cost
- **Behavior heatmap modal** — click any device name to see its 7×24 weekly pattern
- **Web dashboard login** — HTTP Basic Auth on every endpoint and API route
- **OTA always password-locked** — uses the web password if no separate OTA password is set
- **Background enrichment** — name lookup and fingerprinting run from `loop()` so scans return instantly
- **Incremental Telegram** — all alerts batched into one post-scan message; no TLS during scanning
- **Baseline-scan quiet mode** — Forget All + rescan sends one summary instead of N individual alerts
- **Names and capabilities persisted** — device name, host, caps, ports, watch flag all saved to flash; survive reboots

### Changed
- Online count, OLED, MQTT and dashboard all use the same `devState()` rule (was inconsistent)
- Router lease fetch now streams line by line (no big String allocation on fragmented heap)
- `[RLINK]` debug lines show URL, HTTP status, sample lines, and applied count

### Fixed
- Names disappearing after Forget All + reboot (save now includes all fields)
- Telegram flood after Forget All (baseline-scan mode)
- Auto-watch input showing 0 while a scan interval was active

---

## v17 and earlier

Closed-source / personal development. v18 is the first public release.
