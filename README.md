# 🔐 NetMonitor PRO

> A LAN security monitor and presence detector running on a single **ESP8266** (~€3) with a small OLED.
> Scans your network, names every device, watches who's home, learns what's normal, and alerts you on **Discord**.

**Defensive only:** made for monitoring your own home network. It doesn't attack, block or intercept other devices.

![Platform](https://img.shields.io/badge/platform-ESP8266-blue)
![License](https://img.shields.io/badge/license-MIT-orange)

---

## ✨ Features

### 🔍 Device discovery
- ARP sweep finds every device on your subnet, including silent ones
- Port fingerprinting: SSH, web UIs, SMB, printers, cameras, Chromecast, Plex, …
- **15,360-prefix vendor table** stored in flash (Apple, Samsung, Google, Raspberry Pi, …), zero RAM cost
- Real device names from your router's DHCP leases (optional *Router Link*, see below) or reverse DNS
- Three-state status: 🟢 online / 🟠 idle (sleeping phone) / 🔴 offline

### 👥 Presence detection
- **WATCH** a device to get Discord alerts when it leaves or arrives
- *Who's home* panel on the dashboard and OLED
- Idle state prevents false alerts when a phone's screen turns off between scans

### 🧠 Behavior learning
- Each device builds a **7-day × 24-hour activity pattern** stored in flash
- After 7 days: alerts on unusual activity (desktop online at 3 AM, always-on device suddenly offline)
- **Port-change detection**: alerted when a device opens or closes a service

### 📡 Wi-Fi environment
- Background scan log: every nearby network, first/last seen, signal, channel, vendor
- **Channel crowding heatmap** by hour of day, recommends the quietest of channels 1/6/11
- **Fake Wi-Fi detector (rogue AP / evil twin)**: warns you if an unknown access point copies your network name (Trust button for mesh nodes). It only scans, and never creates or attacks a network

### 🛡️ Security
- **Intrusion tripwire (honeypot)**: a decoy port that alerts you when something on your network probes it (rate-limited). It never reads or stores what's typed. Off by default; once started it stays on after a restart
- **ARP spoofing detection**: flags gateway MAC changes that signal a man-in-the-middle
- **Internet monitor**: reports outages ("down for 12 min") once the connection is back
- Hardened web dashboard (see [SECURITY.md](SECURITY.md))

### 📊 Discord alerts + daily summary
- Alerts for new devices, arrivals/departures, unusual activity, port changes, evil twins, honeypot hits
- One **daily summary** at a configurable hour
- Test / remove webhook buttons in the dashboard

### 🖥️ Dashboard & display
- Responsive dark web UI: Dashboard · Devices · WiFi · Rogue AP · Services · Honeypot · Events · System
- 128×64 OLED with rotating pages: IP/clock · device counts · internet · who's home
- OTA (wireless) firmware updates, password-protected

---

## 🔧 Hardware

| Part | Notes |
|------|-------|
| ESP8266 NodeMCU v2/v3 | Any 4 MB flash variant |
| 128×64 OLED (SSD1306, I²C) | |
| USB cable + 5 V supply | |

Wiring the OLED:
```
OLED SDA → D6 (GPIO12)
OLED SCL → D5 (GPIO14)
OLED VCC → 3.3V
OLED GND → GND
```

---

## 🚀 Installation

### 1. Arduino IDE + board support
1. Install [Arduino IDE 2.x](https://www.arduino.cc/en/software)
2. **File → Preferences** → *Additional Boards Manager URLs*:
   ```
   https://arduino.esp8266.com/stable/package_esp8266com_index.json
   ```
3. **Tools → Board → Boards Manager** → install **esp8266**

### 2. Libraries
**Tools → Manage Libraries** → install **Adafruit SSD1306** and **Adafruit GFX Library**.

### 3. Your settings (`secrets.h`)
1. Open the `NetMonitor_PRO` folder.
2. Copy `secrets.example.h` to **`secrets.h`** (same folder).
3. Fill in `secrets.h`:

```cpp
#define WIFI_SSID        "your-2.4GHz-network"
#define WIFI_PASS        "your-wifi-password"
#define WEB_LOGIN_USER   "admin"
#define WEB_LOGIN_PASS   "a-unique-password"
#define OTA_PASS         ""                    // "" = same as web password
#define DISCORD_WEBHOOK  "https://discord.com/api/webhooks/..."   // or set it in the dashboard
```

`secrets.h` is in `.gitignore` and is never committed. The build stops with a clear message if WiFi or the web password is missing.

**Discord webhook:** in Discord, open your channel → *Edit Channel* → *Integrations* → *Webhooks* → *New Webhook* → *Copy Webhook URL*.

### 4. Flash
1. Open `NetMonitor_PRO/NetMonitor_PRO.ino`
2. **Tools → Board → ESP8266 → NodeMCU 1.0 (ESP-12E)**
3. **Flash Size: 4MB (FS:2MB OTA:~1019KB)**
4. **Upload**, then open the Serial Monitor at **115200** baud

### 5. Open the dashboard
The OLED shows the IP address. Open `http://<that IP>` or `http://netmonitor.local` and log in.

---

## ⚙️ First-time setup (web UI)

1. **Devices** → *Scan Network*. Names and ports fill in over ~30 s.
2. **Rogue AP** → *Set current* (saves your own network, so fake copies of it can be spotted).
3. **Devices** → *WATCH* the phones you want presence alerts for.
4. **System** → *Discord Alerts* → *Send test message*.
5. **System** → daily summary hour, timezone, optional Router Link.

Defaults: sweep every 5 min, "away" after 15 min, port fingerprinting on.
The sweep can't go below 3 min, and "away" is always at least 3 sweeps, to avoid false left/arrived alerts.

---

## 📶 WiFi troubleshooting

The Serial Monitor shows every network the board can see and **why** it couldn't connect.

| OLED / Serial says | Fix |
|---|---|
| `SSID not on 2.4GHz` | 2.4 GHz band off, or the name in `secrets.h` doesn't match exactly (case, spaces) |
| `wrong password` but the password is right | Router uses settings the ESP8266 can't handle. Set 2.4 GHz to **WPA2-PSK**, **20 MHz bandwidth**, PMF *optional/off*. On WiFi 6/7 routers (e.g. GL.iNet), 40 MHz on 2.4 GHz is a common culprit. |
| `rejected by router` | WPA3-only or PMF *required*: switch to WPA2-PSK or WPA2/WPA3 mixed |

The board retries every 30 s, so router changes take effect without re-flashing.

---

## 🏷️ Router Link (optional): real device names from your router

NetMonitor can read your router's DHCP leases to name devices. On **OpenWrt / GL.iNet** this is a tiny,
locked-down web page on the router that **only answers the NetMonitor board** and takes no input.

SSH into the router, set `BOARD_MAC` to your board's MAC (shown on the dashboard), and paste:

```sh
BOARD_MAC="AA:BB:CC:DD:EE:FF"     # <-- your NetMonitor board's MAC
LAN_IP="192.168.1.1"              # <-- your router's LAN IP (GL.iNet default: 192.168.8.1)

mkdir -p /www-leases/cgi-bin
cat > /www-leases/cgi-bin/leases <<'EOF'
#!/bin/sh
# NetMonitor Router Link. Takes no input. Answers ONLY the NetMonitor board.
ALLOW_MAC="__MAC__"
CLIENT_MAC=$(awk -v ip="$REMOTE_ADDR" '$1==ip {print tolower($4)}' /proc/net/arp)
if [ -z "$CLIENT_MAC" ] || [ "$CLIENT_MAC" != "$ALLOW_MAC" ]; then
  echo "Status: 403 Forbidden"; echo "Content-Type: text/plain"; echo; echo "forbidden"; exit 0
fi
echo "Content-Type: text/plain"; echo
awk '{print $1, $2, $3, $4}' /tmp/dhcp.leases
EOF
sed -i "s/__MAC__/$(echo "$BOARD_MAC" | tr 'A-F' 'a-f')/" /www-leases/cgi-bin/leases
chmod 755 /www-leases/cgi-bin/leases

uci -q delete uhttpd.leases
uci set uhttpd.leases=uhttpd
uci add_list uhttpd.leases.listen_http="$LAN_IP:8081"
uci set uhttpd.leases.home='/www-leases'
uci set uhttpd.leases.cgi_prefix='/cgi-bin'
uci set uhttpd.leases.no_dirlists='1'
uci set uhttpd.leases.max_requests='2'
uci set uhttpd.leases.script_timeout='5'
uci set uhttpd.leases.network_timeout='10'
uci commit uhttpd && /etc/init.d/uhttpd restart
grep -q '^/www-leases/' /etc/sysupgrade.conf || echo '/www-leases/' >> /etc/sysupgrade.conf
```

Check from your PC: `curl http://<router-ip>:8081/cgi-bin/leases` must answer **`forbidden`**.
Then in the dashboard: **System → Router Link** → host = router IP, port `8081`, path `/cgi-bin/leases` → *Enable & Save*.

Prefer not to touch your router? Leave Router Link off and use **Rename** on the Devices tab. Names are saved on the board.

---

## 🧰 Serial Monitor cheat-sheet (115200 baud)

| Prefix | Meaning |
|---|---|
| `[WiFi]` | Networks seen, connection result and reason, retries |
| `[DC]` | Discord sends (`204 No Content` = delivered) |
| `[RLINK]` | Router Link fetches |
| `[MEM]` | Every minute: free RAM, **largest free block**, fragmentation. A steady largest block = stable. |
| `[WEB]` | Blocked dashboard requests (wrong host name) |

---

## 🗂️ What's stored on the board

| File | Contents |
|------|----------|
| `/config.txt` | Settings (incl. a webhook entered in the dashboard) |
| `/devices.txt` | Devices: MAC, IP, name, ports, watch flag |
| `/behav.bin` | 7-day behavior patterns |
| `/aps.txt`, `/chheat.bin` | Wi-Fi history and channel heatmap |
| `/events.log` | Event log (capped at ~24 KB, one older copy kept) |

---

## ❓ FAQ

**The board crashes / Discord stops after a while.**
Watch the `[MEM]` lines. If *largest block* keeps shrinking over hours, open an issue with a few `[MEM]` lines. Discord needs ~7 KB in one block.

**Buttons stopped working after a firmware update.**
Hard-refresh the dashboard (**Ctrl+F5**). An old cached page is rejected by the new firmware.

**Can I use this on an ESP32?**
Not as-is. The sketch is ESP8266-specific. An ESP32-C6 would add WiFi 6 support.

---

## 📄 License
MIT. See [LICENSE](LICENSE).

## 🙏 Credits
- [ESP8266 Arduino Core](https://github.com/esp8266/Arduino)
- [Adafruit SSD1306](https://github.com/adafruit/Adafruit_SSD1306) / [Adafruit GFX](https://github.com/adafruit/Adafruit-GFX-Library)
- Device maker data from the [IEEE Registration Authority](https://standards-oui.ieee.org/)'s public list
