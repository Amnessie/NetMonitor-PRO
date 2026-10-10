# Security Policy

## Scope

NetMonitor PRO is a **local network monitoring tool**. It runs inside your home network and is not designed to be exposed to the internet. The security considerations below apply to that context.

## Secrets — what to keep out of your source code

| Secret | Where to set it |
|--------|----------------|
| Wi-Fi password | Top of sketch (`password`) — do not commit |
| Web dashboard password | `WEB_PASS` — do not commit |
| Telegram bot token | System tab in the web UI (saved to flash, not in the binary) |
| Telegram chat ID | System tab in the web UI |
| MQTT credentials | System tab in the web UI |

The recommended workflow is to fill in only `ssid`, `password`, and `WEB_PASS` in the sketch, and enter everything else through the dashboard. That way you only have three secrets in your source code, and you can share the sketch file safely after blanking those three lines.

## What is and isn't protected

| Attack surface | Status |
|----------------|--------|
| Web dashboard from the internet | ✅ Not reachable (device is behind NAT) |
| Web dashboard from inside the network | ✅ HTTP Basic Auth on every endpoint |
| OTA firmware update | ✅ Always requires a password |
| Telegram API communication | ✅ Outbound HTTPS only (the ESP never accepts inbound connections) |
| Web traffic (dashboard ↔ browser) | ⚠️ Plain HTTP — do not reuse important passwords |
| Physical access to the ESP | ❌ Flash can be read via serial if someone has physical access |

## Responsible disclosure

If you find a security issue, please open a GitHub issue marked **[SECURITY]** or contact the maintainer directly before disclosing publicly. This is a hobbyist project — there is no bug bounty, but all reports are appreciated.
