# Security Policy

## Scope

NetMonitor PRO is a **local network monitoring tool**. It runs inside your home network and is not designed to be exposed to the internet. **Never port-forward it.**

## Secrets — what to keep out of git

All secrets live in `NetMonitor_PRO/secrets.h`, which is in `.gitignore`. Only `secrets.example.h` (empty template) is committed.

| Secret | Where |
|--------|-------|
| Wi-Fi name + password | `secrets.h` |
| Web dashboard password | `secrets.h` (the dashboard stays locked while it's empty) |
| OTA update password | `secrets.h` (empty = same as web password) |
| Discord webhook URL | `secrets.h` (recommended) or dashboard → System (stored in the board's flash) |

Also keep these out of the repo, issues and screenshots, since they describe your home network:
- Exported `devices.csv` / `events.log`, and Serial Monitor output with real MACs, IPs, device names or nearby network names
- Your router's lease page details (board MAC) if you set up Router Link

## What is and isn't protected

| Attack surface | Status |
|----------------|--------|
| Dashboard from the internet | ✅ Not reachable (behind NAT, never port-forward) |
| Dashboard from your LAN | ✅ HTTP Basic Auth on every page and API call; empty password = locked |
| Other websites using your logged-in browser (CSRF) | ✅ API calls require a header only the dashboard sends |
| DNS-rebinding attacks | ✅ Only requests for the board's IP, `netmonitor`, `.local` or `.lan` name are answered |
| Malicious Wi-Fi names / device hostnames (XSS) | ✅ Everything from the network is escaped before display |
| `@everyone` pings via device or network names | ✅ Discord mentions disabled in every message |
| Honeypot flooding | ✅ Max one Discord alert per 10 minutes |
| OTA firmware update | ✅ Always password-protected |
| Discord communication | ✅ Outbound HTTPS only; webhook must be a `discord.com` URL |
| Router Link lease page | ✅ Listens on the router's LAN IP only, answers only the board's MAC, takes no input |
| Dashboard traffic (browser ↔ board) | ⚠️ Plain HTTP (ESP8266 can't afford HTTPS). Use a unique password. |
| Discord TLS certificate | ⚠️ Not verified (ESP8266 RAM limits). A LAN attacker able to intercept could read alert texts. |
| Physical access to the board | ❌ Flash (incl. Wi-Fi password and webhook) can be read over USB |

## Responsible disclosure

If you find a security issue, please open a GitHub issue marked **[SECURITY]** (without exploit details) or contact the maintainer directly before disclosing publicly. This is a hobby project — no bug bounty, but all reports are appreciated.
