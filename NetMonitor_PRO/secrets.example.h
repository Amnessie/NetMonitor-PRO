// secrets.example.h - template. Safe to commit.
//
// 1. Copy this file to "secrets.h" in the same folder.
// 2. Fill in your own values in secrets.h.
// secrets.h is listed in .gitignore, so it never ends up on GitHub.
#pragma once

// WiFi - must be a 2.4 GHz network with WPA2 (the ESP8266 can't do 5 GHz or WPA3-only).
// Use \\ for a backslash and \" for a quote inside the password.
#define WIFI_SSID        ""
#define WIFI_PASS        ""

// Web dashboard login. The dashboard stays LOCKED while the password is empty.
// Use a password you don't use anywhere else (the dashboard is plain HTTP on your LAN).
#define WEB_LOGIN_USER   "admin"
#define WEB_LOGIN_PASS   ""

// Over-the-air (OTA) update password. "" = use the web password above.
#define OTA_PASS         ""

// Discord webhook URL for alerts. "" = set it in the dashboard (System tab) instead.
// Discord: channel -> Edit Channel -> Integrations -> Webhooks -> New Webhook -> Copy Webhook URL
// Treat this URL like a password: anyone who has it can post in your channel.
#define DISCORD_WEBHOOK  ""
