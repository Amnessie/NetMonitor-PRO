# 🔐 NetMonitor PRO v18

> A full-featured LAN security monitor and presence detector running on a single **ESP8266** (~€3).  
> Scans your network, names every device, watches who's home, learns what's normal, and alerts you on Telegram.

**Defensive only:** made for monitoring your own home network. It doesn't attack, block or intercept other devices.

![Platform](https://img.shields.io/badge/platform-ESP8266-blue)
![Version](https://img.shields.io/badge/version-18-green)
![License](https://img.shields.io/badge/license-MIT-orange)
![RAM](https://img.shields.io/badge/free%20RAM-~25KB-yellow)

---

## ✨ Features

### 🔍 Device Discovery
- ARP sweep finds every device on your subnet, including silent ones
- Automatic fingerprinting: open ports, service detection (SSH, HTTP, SMB, MQTT, Chromecast, etc.)
- **15,360-prefix vendor table** stored in flash — Apple, Samsung, Google, Raspberry Pi and 160+ more, zero RAM cost
- Reverse-DNS + router DHCP lease lookup for real device names (works with OpenWrt on port 8080)
- **Names devices announce themselves**: TVs, Chromecasts, AirPlay speakers, printers, HomeKit and ESPHome gear, Macs and NAS boxes are asked over mDNS (Bonjour) and UPnP for their friendly name and model, e.g. "Living Room TV · Chromecast Ultra". Runs in the background after each manual scan and every 6 h, or with **Find names**
- Three-state display: 🟢 online / 🟠 idle (sleeping phone) / 🔴 offline

### ✅ Known vs. Unknown Devices
- Every device you haven't approved is flagged **UNKNOWN**: a dashboard card counts them, the daily summary lists them, and new-device alerts include a one-tap `/approve <ip>`
- Approve from the row menu, several at once with the bulk bar, or from Telegram (`/approve all`)
- The first scan after install (or after Forget All) is your baseline and is approved automatically

### 🛡️ Security Score
- A score out of 100 (grade A–F) with a to-do list, worst first, each with a one-line fix
- Checks: default dashboard password, your Wi-Fi's encryption (open / WEP / old WPA), ARP spoofing, evil twins, honeypot hits, unknown devices, Telnet / FTP / RDP / VNC / camera / MQTT ports, file sharing on the router, UPnP on the router, and whether alerts can reach you
- Dashboard card, **Security** tab, `/security` in Telegram, a line in the daily summary, and a Home Assistant sensor

### 🌐 Internet Uptime & Latency
- Checks the internet every 30 s and keeps **24 hours of history** (5-minute buckets) of latency and failed checks, kept across reboots
- Dashboard chart: bar height = latency, red = failed checks; hover for details
- Outage log with start time and duration. While the internet is down nothing is sent; one Telegram message on recovery says how long it was down
- Two failed checks in a row count as an outage, so a single lost packet doesn't alert
- Uptime % and average latency in the daily summary and in Home Assistant (MQTT)

### 👥 Presence Detection
- **WATCH** any device to get Telegram alerts when it leaves or arrives
- *Home / Away* panel on the dashboard and OLED
- Idle state prevents false alerts when a phone's screen turns off between scans
- "Who was home and for how long" in the daily summary
- **House empty / occupied**: one Telegram message when the last watched device leaves ("House is EMPTY - last: Alex's phone, 08:12") and when someone comes back ("... arrived, house was empty for 3 h 10 min")
- **Home Assistant**: every watched device becomes a `device_tracker` (home / not_home), plus "Home Occupied" and "People Home" sensors, for automations like lights off when everyone is out

### 🧠 Behavior Learning
- Each device builds a **7-day × 24-hour activity pattern** stored in flash
- After 7 days, alerts on unusual activity: desktop online at 3 AM, always-on device suddenly offline
- **Port-change detection**: alerted when a device opens or closes a service (e.g. Telnet appears on a router)
- False-alert guard: changed ports are re-verified with a patient timeout before alerting
- Click any device name to see its weekly heatmap

### 📡 Wi-Fi Environment Log
- Background passive scan every N minutes (non-blocking, keeps the web UI responsive)
- Remembers every network around you: first seen, last seen, signal, channel, vendor
- **Channel crowding heatmap** by hour of day → recommends the quietest of channels 1/6/11
- **Evil-twin detection**: instant Telegram alert if your network name appears on an unknown radio
- Trust button for legitimate mesh nodes / multiple APs with the same SSID

### 📊 Daily Telegram Summary
- One message per day at a configurable hour (default 08:00)
- Contents: new devices, unapproved devices, who was home + minutes, internet uptime and outages, unusual activity, port changes, Wi-Fi news, honeypot hits
- Preview button in the dashboard, "Send now" resets the 24 h period
- Automatic retry (3×, 5 min apart) if Telegram is unreachable

### 🛡️ Security Features
- **Intrusion tripwire (honeypot)** — a decoy port that alerts you when something on your network probes it. It never reads or stores what's typed, and it's off by default
- **ARP spoofing detection** — flags IP/MAC conflicts that signal a MITM attack
- **Fake Wi-Fi detector (rogue AP / evil twin)** — warns you if an unknown access point copies your network name. It only scans, and never creates or attacks a network
- **Web dashboard login** (HTTP Basic Auth) — every endpoint protected
- **CSRF-safe**: everything that changes something (reboot, forget, settings...) only accepts POST with a custom header, so another website can't trigger it through your saved login
- **OTA firmware updates always password-locked** — can never be left open
- All secrets stored only in flash (`config.txt`), never compiled into the binary

### 🖥️ Dashboard & Display
- Responsive web UI (works on desktop and phone) with dark, light and auto (follow the system) themes
- Tabs: Dashboard · Devices · WiFi · Security · Services · Honeypot · Events · System
- Dashboard: Internet status, online count, who's home, alerts, recent activity feed
- Devices table: sortable columns, filter, hide-offline toggle, summary line; your sort, filter and theme are remembered
- Select several devices to watch, unwatch or forget them at once; a ··· menu on each row has probe, rename (inline), Wake-on-LAN, copy IP/MAC and forget
- Remove single entries everywhere: devices, monitored services and Wi-Fi log networks. Deletes show an **Undo** toast for 6 s before they are applied
- Click any IP or MAC to copy it; keyboard shortcuts (`1`–`8` tabs, `/` search, `R` refresh, `T` theme, `?` help)
- 128×64 OLED with 4 rotating pages: clock/network · device counts · internet status · who's home
- MQTT publishing for Home Assistant / Node-RED integration
- **Schedules** (System tab): up to 8 rules like "weekdays 07:00 wake the PC", "every day 03:00 scan the network", "Sunday 20:00 send the summary" or "22:00 mute alerts for 9 h"

### ⚡ Performance (ESP8266 NodeMCU)
- ~25 KB free RAM at runtime
- All scans and name lookups run in the background — web UI stays responsive
- Names, capabilities, behavior history, and Wi-Fi log persist across reboots
- 15K-entry vendor table stored in PROGMEM (flash), not RAM
- Post-scan Telegram sends one batched message after all work finishes (no TLS during scanning)

---

## 🔧 Hardware

| Part | Notes |
|------|-------|
| ESP8266 NodeMCU v3 (or v2) | Any 4 MB flash variant works |
| 128×64 OLED (SSD1306, I²C) | Optional but recommended |
| USB cable + 5V supply | |

Wiring the OLED:
```
OLED SDA → D6 (GPIO12)
OLED SCL → D5 (GPIO14)
OLED VCC → 3.3V
OLED GND → GND
```
Wired differently? Change `OLED_SDA` / `OLED_SCL` near the top of the sketch (they take GPIO numbers, not D-labels).

No OLED? Set `#define ENABLE_OLED 0` at the top of the sketch. All display code is then left out and the two Adafruit libraries are not needed.

---

## 🚀 Installation

### 1. Install Arduino IDE and board support

1. Download [Arduino IDE 2.x](https://www.arduino.cc/en/software)
2. Go to **File → Preferences**, paste into *Additional Boards Manager URLs*:
   ```
   https://arduino.esp8266.com/stable/package_esp8266com_index.json
   ```
3. **Tools → Board → Boards Manager** → search `esp8266` → install

### 2. Install libraries

Go to **Tools → Manage Libraries** and install:

| Library | Author |
|---------|--------|
| Adafruit SSD1306 | Adafruit |
| Adafruit GFX Library | Adafruit |
| PubSubClient | Nick O'Leary |

### 3. Configure the sketch

Open `NetMonitor_PRO_v18.ino` and fill in the top section:

```cpp
// ── Wi-Fi ──────────────────────────────────────────────────
const char* ssid     = "YOUR_WIFI_SSID";
const char* password = "YOUR_WIFI_PASSWORD";

// ── Web dashboard login ─────────────────────────────────────
const char* WEB_USER = "admin";
const char* WEB_PASS = "change-me";      // ← change this

// ── OTA firmware update password ───────────────────────────
const char* OTA_PASSWORD = "";           // empty = use WEB_PASS

// ── Telegram alerts (optional) ──────────────────────────────
#define TG_TOKEN_HARDCODED   ""          // from @BotFather
#define TG_CHATID_HARDCODED  ""          // from @userinfobot
```

> **Security note:** only `ssid`, `password`, `WEB_PASS`, and the Telegram fields are secrets.  
> Everything else (Telegram token, MQTT, router link) can also be entered through the web UI and is saved to flash — it never needs to be in the source code.

### 4. Flash

1. Select board: **Tools → Board → ESP8266 → NodeMCU 1.0 (ESP-12E)**
2. Set **Flash Size: 4MB (FS:2MB OTA:~1019KB)**
3. Upload speed: **115200**
4. Click **Upload**

### 5. Open the dashboard

After the first boot, watch Serial Monitor (115200 baud) for:
```
NetMonitor PRO online.
IP: 192.168.1.x
```
Then open `http://192.168.1.x` or `http://netmonitor.local` in your browser.  
Log in with your `WEB_USER` / `WEB_PASS`.

---

## ⚙️ First-time setup (in the web UI)

1. **Devices tab** → Scan Network → wait ~30 s for names and capabilities to fill in
2. **Security tab** → "Set current" to enable fake Wi-Fi (evil-twin) detection
3. **Devices tab** → press **WATCH** on phones you want to track for presence
4. **System tab** → enter your Telegram bot token and chat ID (or fill in `TG_TOKEN_HARDCODED` in the sketch)
5. **System tab** → configure the daily summary time and Router Link (DHCP lease path) for real device names
6. **WiFi tab** → scroll down to Wi-Fi Environment Log → set scan interval (e.g. 10 min)

---

## 📱 Telegram Setup

1. Message [@BotFather](https://t.me/BotFather) on Telegram → `/newbot` → copy the token
2. Message [@userinfobot](https://t.me/userinfobot) → copy your chat ID
3. Enter both in the System tab of the dashboard (or in the defines at the top of the sketch)

### Bot commands

Message your bot (only your own chat id is obeyed; Telegram shows the command menu automatically):

| Command | What it does |
|---------|--------------|
| `/status` | Internet, devices online, unknown devices, who's home, alerts |
| `/who` | Watched devices: home since / away for how long |
| `/unknown` | Devices you haven't approved yet |
| `/approve <ip \| name \| mac \| all>` | Mark devices as yours |
| `/security` | Security score and the top things to fix |
| `/scan` | Scan the network now and report when done |
| `/net` | Internet uptime, latency and recent outages (24 h) |
| `/mute [30m \| 2h]` | Pause routine alerts (default 1 h, max 24 h). ARP spoofing, evil twin and honeypot alerts still come through |
| `/unmute` | Alerts back on |

The bot checks for commands every 30 s (every 5 s for two minutes after a command). Each check briefly opens a secure connection, so the web page may pause for a second now and then. Switch commands off in the System tab if you don't use them.

You'll receive alerts for:
- New devices joining the network
- Watched devices leaving or arriving
- Unusual device activity (after 7-day learning period)
- Port changes on any device
- Evil-twin access points
- Honeypot hits
- One daily summary at your chosen time

---

## 🗂️ What's stored on the ESP

| File | Contents |
|------|----------|
| `/config.txt` | All settings (Wi-Fi, Telegram, MQTT, thresholds) |
| `/devices.txt` | Device list: MAC, IP, name, capabilities, ports |
| `/behav.bin` | 7-day behavior patterns per device |
| `/aps.txt` | Wi-Fi network history |
| `/net.bin` | 24 h internet latency/uptime history and the last 8 outages |
| `/sched.txt` | Your schedules |
| `/chheat.bin` | Channel crowding heatmap |
| `/events.log`, `/events.old` | Event log (honeypot, ARP, alerts, presence). Rolls over at 32 KB, so it never fills the flash |

All files survive reboots and OTA updates. Pressing **Forget All** clears devices.txt and behav.bin.

---

## 🔄 OTA Updates

Once the sketch is running, you can update wirelessly:

1. Arduino IDE → **Sketch → Upload** (choose the network port that appears)
2. Enter your OTA password when prompted

Or use `espota.py` from the command line:
```bash
python3 espota.py -i 192.168.1.x -p 8266 -a YOUR_OTA_PASSWORD -f firmware.bin
```

---

## 🏠 Home Assistant / MQTT

Enable MQTT in the System tab and point it at your broker. NetMonitor publishes to:

| Topic | Value |
|-------|-------|
| `netmonitor/online` | Number of online devices |
| `netmonitor/internet` | `UP` or `DOWN` |
| `netmonitor/alarm` | `1` when an alert is active |
| `netmonitor/rssi` | Wi-Fi signal in dBm |
| `netmonitor/heap` | Free RAM in bytes |

---

## 🛠️ Upgrading from an Earlier Version

Flash the new sketch normally. On first boot:
- Old `devices.txt` files load fine (the parser handles both old and new formats)
- `behav.bin` and `aps.txt` are new — they start empty and fill in over the coming days
- All settings in `config.txt` carry over

---

<img width="2173" height="1165" alt="NetMonitor PRO dashboard" src="docs/dashboard.png" />

---

## ❓ FAQ

**Device names show "(unnamed)" after a scan.**  
The router lease lookup needs a path like `/cgi-bin/leases` on port 8080. Set this up in System → Router Link. OpenWrt and GL.iNet routers support this out of the box.

**Telegram messages stop after a few days.**  
Low free RAM causes TLS connection drops. This is mitigated by batching all alerts into one post-scan message, but if it persists, try reducing the auto-scan range (e.g. 1–50 instead of 1–254) or disabling auto-fingerprint.

**A device keeps showing "UNUSUAL" even though it's normal.**  
Behavior learning takes 7 days to settle. During that period no unusual-activity alerts fire. After 7 days, the `UNUSUAL` badge clears after 2 hours. If a device's pattern genuinely changed (e.g. a NAS that now runs 24/7), press Forget for that device (Forget All resets everything) and let it re-learn.

**The OLED shows garbage or nothing.**  
Check your SDA/SCL wiring and the I²C address in the sketch (`0x3C` for most 128×64 panels, `0x3D` for some). You can disable the OLED entirely with `#define ENABLE_OLED 0`.

**Can I use this on an ESP32?**  
The sketch is ESP8266-specific. An ESP32 port would unlock Wi-Fi monitor mode (attack detection), Bluetooth proximity, and dual-core operation for much more headroom. The ESP32-S3 with its 8 MB PSRAM is the recommended upgrade path.

---

## 🧪 Development

Every pull request is checked by GitHub Actions (`.github/workflows/ci.yml`):

- **Compile matrix**: the sketch is built for the NodeMCU with the default settings and with each feature flag switched (`ENABLE_OLED=0`, Telegram + MQTT off, `USE_ARP=0`, `RESOLVE_NAMES=0`, `ENABLE_ONLINE_OUI=1`).
- **Unit tests**: `tests/run_tests.sh` builds the sketch's pure-logic block (device online/idle/offline state, behavior scoring, MAC vendor parsing) with `g++` and tests it on a normal PC. Run it locally the same way.

Feature flags can be overridden at build time without editing the sketch:

```
arduino-cli compile --fqbn esp8266:esp8266:nodemcuv2 --build-property "compiler.cpp.extra_flags=-DENABLE_OLED=0" NetMonitor_PRO_v18
```

---

## 📄 License

MIT — see [LICENSE](LICENSE).  
Do whatever you want with it. A star ⭐ is appreciated if it's useful.

---

## 🙏 Credits

- [ESP8266 Arduino Core](https://github.com/esp8266/Arduino)
- [Adafruit SSD1306](https://github.com/adafruit/Adafruit_SSD1306)
- [PubSubClient](https://github.com/knolleary/pubsubclient) by Nick O'Leary
- Device maker data from the [IEEE Registration Authority](https://standards-oui.ieee.org/)'s public list
