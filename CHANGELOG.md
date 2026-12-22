# Changelog

All notable changes to NetMonitor PRO are documented here.

---

## 2026-12-22 — the Discord version is now the public version

### Changed
- This version replaces the October Telegram version. **If you run that one, please update:** its dashboard could run code hidden in the name of a nearby Wi-Fi network (fixed here, see *Security* below).
- **Vendor table rebuilt from the IEEE's own public list** (it came via Nmap before): 15,360 prefixes instead of 14,219, and 26 wrong matches removed (e.g. Vivotek cameras shown as vivo phones).

### Fixed
- **Honeypot could make the board freeze or slow down**: probes are answered without waiting for the other side, and repeats are grouped (one log line a minute, one Discord alert per 10 min).
- Honeypot alerts that couldn't be delivered are sent again later instead of being lost.
- The honeypot stays on after a restart. It no longer says "running" when the port couldn't be opened, and port 80 (the dashboard) is refused.
- Alerts give up within about 4 s when Discord can't be reached, instead of blocking the board for 15 s or more.

### Added
- Automated tests for the vendor table, settings limits, webhook check and honeypot (including a flood of probes), plus a dashboard test that feeds hostile names into every screen.

### Not in this version
- These October features are only in the [Telegram version](https://github.com/Amnessie/NetMonitor-PRO/tree/c6f4fbd): security score, device approval, schedules, mute, 24 h internet history, names over mDNS/UPnP, Home Assistant.

---

## 2026-11-25 — Discord, security hardening, stability

### Changed
- **Alerts now go to a Discord webhook** (Telegram removed). Test / remove buttons in the dashboard; `@everyone`-style pings from device or Wi-Fi names are blocked.
- **Secrets moved to `secrets.h`** (git-ignored). `secrets.example.h` is the template; the build stops with a clear message if WiFi or the web password is missing.
- Sketch moved to `NetMonitor_PRO/` (Arduino folder layout); dashboard HTML moved to `webpage.h`.
- Defaults: auto-sweep every 5 min, "away" after 15 min, port fingerprinting on, Router Link on port 8081. Sweep is never faster than 3 min and "away" is always at least 3 sweeps.

### Removed
- MQTT / Home Assistant, "send text to OLED", Telegram.

### Security
- Dashboard: fixed stored XSS via Wi-Fi network names and device hostnames.
- Dashboard API requires a header only the dashboard sends (blocks CSRF from other websites).
- Requests for unknown host names are rejected (blocks DNS rebinding).
- Empty web password now locks the dashboard instead of opening it.
- Webhook URL must be a real Discord webhook URL.
- Honeypot alerts rate-limited (one Discord message per 10 min, "+N more").
- Router Link documented as a locked-down page that only answers the NetMonitor board.

### Fixed
- **Crashes after a few hours**: device list, events and CSV are streamed instead of built as one big string (heap fragmentation); event log file capped; alerts skipped when no large-enough free block.
- **WiFi**: shows the real failure reason (not visible on 2.4 GHz / wrong password / rejected), retries every 30 s without reboot. Troubleshooting for WiFi 6/7 routers in the README.
- Discord TLS uses a 4 KB receive buffer, falling back to 16 KB only if needed and RAM allows.
- Control characters in Wi-Fi names no longer break the dashboard JSON.
- Names containing `|` or line breaks no longer corrupt `devices.txt`.
- Internet outages are reported when the connection returns ("down for 12 min"), instead of a "down" alert that could never be sent.
- No false "internet down" while the board's own WiFi is disconnected.
- Service checks run one per second instead of all at once (dashboard no longer freezes).
- Arduino IDE prototype bug with the inline HTML/JS (moved to `webpage.h`).

### Added
- `[MEM]` Serial line every minute (free heap, largest block, fragmentation); largest block also shown on the dashboard.
- WiFi password sanity check on Serial (length / spaces / special characters, never the password itself).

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
