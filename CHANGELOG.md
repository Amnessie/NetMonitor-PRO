# Changelog

All notable changes to NetMonitor PRO are documented here.

---

## Unreleased

### Added
- **Remove single entries** — forget one device (or several at once), remove one monitored service, forget one network from the Wi-Fi log. Every delete shows an Undo toast for 6 s
- **Multi-select on the Devices tab** — tick devices, then Watch / Unwatch / Forget them together; select-all applies to the rows the filter shows
- **Sortable device columns** (name, IP, MAC, vendor, status) and a per-row `···` action menu: probe, inline rename, Wake-on-LAN, weekly pattern, copy IP/MAC, forget
- **Toast notifications** for every action, click-to-copy IPs and MACs, empty-state hints, a busy state on Scan Network
- **Light / dark / auto theme** and **keyboard shortcuts** (`1`–`8`, `/`, `R`, `T`, `?`, `Esc`); theme, sort, filter and hide-offline are remembered in the browser
- **CI** — GitHub Actions compiles the sketch for every feature-flag combination and runs PC unit tests (`tests/run_tests.sh`) on each pull request
- `ENABLE_OLED` flag to build without a display; all feature flags can be overridden with `-D` at build time

### Changed
- New delete endpoints (`/api/dev/delete`, `/api/svc/delete`, `/api/wifi/delete`) accept only POST with an `X-NM: 1` header, so other websites can't trigger them with your saved login
- "Clear all" services and "Clear" event log now ask for confirmation
- Tables scroll sideways inside their box on phones instead of widening the page

### Fixed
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
