/*
 * ================================================================
 *  NetMonitor PRO v3  -  ESP8266 Security Toolkit (RECON edition)
 * ================================================================
 *  Defensive / diagnostic only. Scan YOUR OWN network.
 *
 *  NEW IN v3:
 *    - DEVICES tab: full LAN inventory via ARP (finds ALL devices,
 *      even silent ones) -> IP + MAC + manufacturer
 *    - Per-device PROBE: fingerprints open ports -> inferred
 *      capabilities (web UI, camera, printer, SMB share, IoT, etc.)
 *    - New-device detection + alerting, persisted across reboots
 *    - AP manufacturer shown in the WiFi scan (from BSSID)
 *    - everything from v2: persistence, mDNS, OTA, alarms, charts
 *
 *  >>> If you get a compile error mentioning etharp / netif / lwip,
 *      set  USE_ARP  to 0 below (you lose MAC discovery but it builds).
 *
 *  BOARD: NodeMCU 1.0 (ESP-12E)  |  Flash: 4MB (FS:2MB OTA:~1019KB)
 *  LIBS : Adafruit GFX, Adafruit SSD1306 (only with ENABLE_OLED 1)
 *  OLED : SDA GPIO12 (D6), SCL GPIO14 (D5)
 * ================================================================
 */

// Feature flags. Edit the values here, or override any of them at build time
// (e.g. arduino-cli --build-property "compiler.cpp.extra_flags=-DENABLE_OLED=0").
#ifndef USE_ARP
#define USE_ARP 1        // <-- set to 0 if ARP/lwIP code won't compile on your core
#endif
#ifndef RESOLVE_NAMES
#define RESOLVE_NAMES 1  // <-- set to 0 if reverse-DNS name lookups cause any instability
#endif
#ifndef ENABLE_TELEGRAM
#define ENABLE_TELEGRAM 1 // <-- set to 0 if the build runs out of IRAM/flash (removes TLS)
#endif
#ifndef ENABLE_ONLINE_OUI
#define ENABLE_ONLINE_OUI 0 // <-- online vendor lookup disabled to keep RAM free for Telegram/MQTT (built-in 15360-prefix vendor table still works)
#endif
#ifndef ENABLE_MQTT
#define ENABLE_MQTT 1       // <-- set to 0 if you don't install the "PubSubClient" library
#endif
#ifndef ENABLE_OLED
#define ENABLE_OLED 1       // <-- set to 0 if you have no SSD1306 display (removes all OLED code and the Adafruit libraries)
#endif

#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <ESP8266mDNS.h>
#include <ArduinoOTA.h>
#include <LittleFS.h>
#include <WiFiUdp.h>
#if ENABLE_TELEGRAM || ENABLE_ONLINE_OUI
#include <WiFiClientSecure.h>
#endif
#if ENABLE_MQTT
#include <PubSubClient.h>   // Library Manager: "PubSubClient" by Nick O'Leary
#endif
#if ENABLE_OLED
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#endif
#include <time.h>
extern "C" {
  #include "user_interface.h"
#if USE_ARP
  #include "lwip/etharp.h"
  #include "lwip/netif.h"
#endif
}

// Types for the pure-logic block further down. They sit up here because the Arduino IDE puts
// its generated function prototypes above the first function, and those must see these types.
// @hosttest-begin
#include <stdint.h>
struct NlNetBucket { uint16_t ms; uint8_t ok; uint8_t n; };
#define NL_NET_BUCKETS 288
#define NL_NET_PERIOD  300UL
// @hosttest-end

// ---------------- CONFIG ----------------
const char* ssid     = "YOUR_WIFI_SSID";
const char* password = "YOUR_WIFI_PASSWORD";
const char* HOSTNAME = "netmonitor";
// ---- Access protection ----
// Web dashboard login (browser asks once, then remembers it). CHANGE THE PASSWORD before flashing.
const char* WEB_USER     = "admin";
const char* WEB_PASS     = "netmonitor";   // <-- change this
// Wireless (OTA) firmware updates. Empty = use the web password above, so OTA is never left open.
const char* OTA_PASSWORD = "";

// Hardcode your Telegram credentials here (leave "" to use the System-tab fields instead).
// These win over anything saved from the web UI.
#define TG_TOKEN_HARDCODED   ""   // e.g. "123456789:AAhd..."
#define TG_CHATID_HARDCODED  ""   // e.g. "87654321"

#define OLED_SDA 12
#define OLED_SCL 14
#define LED_PIN  2
#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 64

#if ENABLE_OLED
Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, -1);
#endif

// Forward declarations (these are defined after setup(); declare them so setup() can call them)
void bootSplash();
void renderOledView();
void oledHeader(const String& t);
int  onlineCount();
int  idleCount();
void drawBars(int x, int y, int rssi);
ESP8266WebServer server(80);

// ---------------- Persisted settings ----------------
String homeSSID = "", homeBSSID = "";
long   tzOffset = 0;
int    honeypotPort = 2323;

String tgToken = "";     // from @BotFather   e.g. 123456789:AAhd...
String tgChatId = "";    // from @userinfobot e.g. 87654321
bool   tgEnabled = true;
bool   tgCmdOn = true;           // answer bot commands (/status, /who, ...) from your own chat
unsigned long muteUntil = 0;     // epoch: routine Telegram alerts are muted until then (critical ones still go out)
bool   scanRequested = false, tgScanReply = false;   // /scan from Telegram: run a sweep, then report back
int    autoScanMin = 0;   // minutes between automatic device sweeps (0 = off)
int    autoScanStart = 1; // first host octet for auto-sweep
int    autoScanEnd = 254; // last host octet for auto-sweep
unsigned long lastAutoScan = 0;
unsigned long lastDeviceScanEpoch = 0;   // epoch time of the most recent device scan (persisted)
bool autoProbe = false;
int  awayMin = 15;           // presence: a watched device is "away" after this many minutes unseen
String tgQueue = "";          // presence messages waiting to go out with the next post-scan Telegram
bool baselineScan = false;   // true after Forget All: don't fire 10+ Telegram alerts, send one summary instead
int  baselineNew = 0;   // auto-fingerprint each device during a scan
// Internet (WAN) reachability monitor
bool netUp = true;
unsigned long lastNetCheck = 0;
// ARP / MITM detection
String gatewayMAC = "";        // trusted baseline MAC of the gateway (persisted)
bool arpAlert = false; String arpMsg = "";
// Router Link: fetch device names from the router's lease endpoint
bool   routerLink = false;
String routerHost = "192.168.1.1";
int    routerPort = 8080;
String routerPath = "/cgi-bin/leases";
// MQTT / Home Assistant
bool   mqttEnabled = false;
String mqttHost = "", mqttUser = "", mqttPass = "", mqttPrefix = "netmonitor";
int    mqttPort = 1883;
unsigned long lastMqttPub = 0, lastMqttTry = 0;
#if ENABLE_MQTT
WiFiClient mqttWC;
PubSubClient mqtt(mqttWC);
#endif

// ---------------- Honeypot ----------------
WiFiServer honeypot(2323);
bool honeypotEnabled = false;
unsigned long honeypotHits = 0;

// ---------------- Services ----------------
#define MAX_SVC 16
struct Service { bool used; String host; int port; int state; long ms; };
Service services[MAX_SVC];
unsigned long lastSvcCheck = 0;

// ---------------- Devices ----------------
#define MAX_DEV 32   // plenty for a home network; each slot costs ~160 bytes of RAM
struct Dev { bool used; String mac; String ip; String vendor; String name; String host; String caps; String ports; bool onlineTried; unsigned long first; unsigned long last; bool isNew; bool alertPending; bool watch; bool away; unsigned long since; bool known; String disc; String model; };   // disc/model: name + model the device announces (mDNS / UPnP)
Dev devices[MAX_DEV];

// ---------------- Behavior learning (per device, by MAC slot) ----------------
#define LEARN_DAYS 7
#define REPROBE_SEC (6UL * 3600UL)
uint8_t behav[MAX_DEV][42];          // 7 days x 24 h = 168 slots, 2-bit score 0..3: how reliably online in that hour
unsigned long learnFrom[MAX_DEV];    // when learning started for this device
unsigned long unusualAt[MAX_DEV];    // last unusual event (badge + 6 h rate limit)
unsigned long probedAt[MAX_DEV];     // last port probe (re-checked every REPROBE_SEC)
uint16_t onMin[MAX_DEV];             // minutes online since the last daily summary
bool seenHour[MAX_DEV], wasOn[MAX_DEV];
int  curSlot = -1; bool scannedThisHour = false;
unsigned long lastIntelScan = 0, lastIntelTick = 0;

// ---------------- Wi-Fi environment log ----------------
#define MAX_AP 24
struct Ap { bool used; uint8_t b[6]; String ssid; int8_t rssi; uint8_t ch; uint8_t enc; unsigned long first, last; };
Ap aps[MAX_AP];
uint8_t chHeat[24][13];              // average networks per channel for each hour of the day (x4)
int envMin = 10; unsigned long lastEnvScan = 0; bool envBusy = false, envHaveBase = false, apsDirty = false;
String trustB = "";                  // BSSIDs you trust that share your network name (e.g. a mesh node)
String twinAlerted = "";

// ---------------- Daily summary ----------------
bool sumOn = true; int sumHour = 8; int sumDay = -1;
int dNew = 0, dUnusual = 0, dPorts = 0, dWifiNew = 0, dTwin = 0; unsigned long hpAtSum = 0;
String digest = "";
int sumRetry = 0; unsigned long sumRetryAt = 0;
void addDigest(const String& s) { if (digest.length() < 600) digest += "\n- " + s; }
void portDiff(int i, const String& oldP, const String& newP);
void afterScanIntel();
void resetBehav(int i);
int  learnDaysLeft(int i);
String verifyPorts(const String& ip, const String& oldP, const String& newP); String capsFromPorts(const String& ports);
void saveBehav(); void loadBehav(); void saveAps(); void loadAps();
void envProcess(int n); void envFinishPending(); void envLoop(); void intelTick(); bool sendSummary();
int unknownCount(); String unknownNames(int maxN); int devCountUsed(); int approveDevices(const String& macList, bool on);
extern int enrichIdx;   // background enrichment cursor (defined with the discovery code)
String bssStr(const uint8_t* b);
String hhmm(time_t t); String fmtDur(uint32_t sec);
bool sendWol(const String& mac);
int8_t houseState = -1;        // house occupancy: -1 unknown (or nothing watched), 0 empty, 1 occupied
unsigned long houseSince = 0;  // epoch of the last change

// ---------------- Events ----------------
#define EVLOG 24
String evLog[EVLOG]; int evHead = 0;

// ---------------- Alarm ----------------
bool alarmActive = false;
unsigned long alarmUntil = 0;
String lastAlert = "";

unsigned long lastOled = 0; int oledPage = 0;
String currentView = "dash";       // last web tab the browser reported
unsigned long lastViewMs = 0;      // when the browser last polled
int lastWifiNets = 0, lastBestCh = 0, lastImpostors = -1;   // cached for the OLED

// ================================================================
//  PURE LOGIC  - plain C++ only (no String, no Arduino calls).
//  tests/run_tests.sh copies everything between the @hosttest markers
//  and unit-tests it on a PC, so keep this block self-contained.
// ================================================================
// @hosttest-begin
// Device display state from epoch timestamps: 2 = online (seen in the last sweep, one missed
// sweep allowed), 1 = idle (missed recent sweeps but inside the "away after" window, e.g. a
// sleeping phone), 0 = offline/away. state > 0 drives presence alerts and behavior learning.
static int nlDevState(unsigned long last, unsigned long lastScan, int awayMin, int autoScanMin) {
    if (last < 100000) return 0;                    // never seen with a valid clock
    if (lastScan <= last) return 2;
    unsigned long gone = lastScan - last;
    if (gone >= (unsigned long)awayMin * 60UL) return 0;
    if (autoScanMin <= 0) return 2;
    return gone <= (unsigned long)autoScanMin * 120UL + 30UL ? 2 : 1;
}
// Behavior pattern: 168 hourly slots per device, 2-bit score 0..3 packed four to a byte
static int  nlBehavGet(const uint8_t* row, int s) { return (row[s >> 2] >> ((s & 3) * 2)) & 3; }
static void nlBehavSet(uint8_t* row, int s, int v) { int sh = (s & 3) * 2; row[s >> 2] = (row[s >> 2] & ~(3 << sh)) | ((v & 3) << sh); }
// Hourly update: seen this hour -> +2 (max 3), not seen -> -1 (min 0)
static int  nlBehavStep(int v, bool seen) { if (seen) return v + 2 > 3 ? 3 : v + 2; return v > 0 ? v - 1 : 0; }
static int  nlLearnDaysLeft(unsigned long learnFrom, unsigned long now, int days) {
    if (learnFrom < 100000 || now < 100000) return days;
    unsigned long el = now - learnFrom;
    return el >= (unsigned long)days * 86400UL ? 0 : days - (int)(el / 86400UL);
}
// OUI (first 3 bytes) of "AA:BB:CC:..." in any case/separator. -1 = malformed,
// -2 = locally administered (randomized, e.g. phone private Wi-Fi address).
static long nlMacOui(const char* mac) {
    uint32_t oui = 0; int got = 0;
    for (int i = 0; i < 8 && mac[i] && got < 6; i++) { char ch = mac[i]; int v = -1;
        if (ch >= '0' && ch <= '9') v = ch - '0'; else if (ch >= 'a' && ch <= 'f') v = ch - 'a' + 10; else if (ch >= 'A' && ch <= 'F') v = ch - 'A' + 10;
        if (v >= 0) { oui = (oui << 4) | v; got++; } }
    if (got < 6) return -1;
    if ((oui >> 16) & 0x02) return -2;
    return (long)oui;
}
// Internet history: a ring of 5-minute buckets covering 24 h. Each holds the average check
// latency of the successful checks, how many succeeded and how many ran.
// Move the ring forward to period p (= epoch / NL_NET_PERIOD), clearing every bucket skipped
// since lastP (device off, no clock). A jump backwards or of a day or more clears everything.
static void nlNetAdvance(NlNetBucket* r, uint32_t& lastP, uint32_t p) {
    if (p == lastP) return;
    if (lastP == 0 || p < lastP || p - lastP >= NL_NET_BUCKETS) { for (int i = 0; i < NL_NET_BUCKETS; i++) r[i] = NlNetBucket{0, 0, 0}; }
    else for (uint32_t q = lastP + 1; q <= p; q++) r[q % NL_NET_BUCKETS] = NlNetBucket{0, 0, 0};
    lastP = p;
}
static void nlNetRecord(NlNetBucket* r, uint32_t& lastP, uint32_t now, bool ok, uint16_t ms) {
    uint32_t p = now / NL_NET_PERIOD; nlNetAdvance(r, lastP, p);
    NlNetBucket& b = r[p % NL_NET_BUCKETS];
    if (b.n == 255) return;                        // bucket full (can't happen at one check per 30 s)
    b.n++;
    if (ok) { b.ok++; b.ms = (uint16_t)(((uint32_t)b.ms * (b.ok - 1) + ms) / b.ok); }
}
// Uptime in per mille (-1 = no data) and average latency in ms (-1 = no successful check)
static void nlNetStats(const NlNetBucket* r, int* upPermille, int* avgMs) {
    uint32_t n = 0, ok = 0, sum = 0;
    for (int i = 0; i < NL_NET_BUCKETS; i++) { n += r[i].n; ok += r[i].ok; sum += (uint32_t)r[i].ms * r[i].ok; }
    *upPermille = n ? (int)(ok * 1000UL / n) : -1;
    *avgMs = ok ? (int)(sum / ok) : -1;
}
// --- Tiny JSON readers for Telegram replies (no JSON library: it would cost RAM we don't have) ---
// Signed 64-bit integer (Telegram chat ids for groups are like -1001234567890)
static bool nlParseI64(const char* p, long long* out) {
    bool neg = false; if (*p == '-') { neg = true; p++; }
    if (*p < '0' || *p > '9') return false;
    long long v = 0; while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; }
    *out = neg ? -v : v; return true;
}
static const char* nlFind(const char* js, const char* pat, bool last) {
    const char* hit = 0; size_t pl = 0; while (pat[pl]) pl++;
    for (const char* q = js; *q; q++) { size_t k = 0; while (k < pl && q[k] == pat[k]) k++; if (k == pl) { hit = q; if (!last) break; } }
    return hit;
}
// Number right after pat, e.g. pat = "\"update_id\":" (first occurrence)
static bool nlJsonNum(const char* js, const char* pat, long long* out) {
    const char* h = nlFind(js, pat, false); if (!h) return false;
    while (*pat) { pat++; h++; }
    return nlParseI64(h, out);
}
// String value right after pat (which ends with the opening quote), unescaped into out as UTF-8.
// last = use the last occurrence (the message text comes after any quoted reply_to_message).
// Returns the length, or -1 if not found / not terminated.
static int nlJsonStr(const char* js, const char* pat, bool last, char* out, int outLen) {
    const char* h = nlFind(js, pat, last); if (!h || outLen < 1) return -1;
    while (*pat) { pat++; h++; }
    int n = 0;
    while (*h && *h != '"') {
        unsigned c = (unsigned char)*h++;
        if (c == '\\') {
            char e = *h++; if (!e) return -1;
            if (e == 'n') c = '\n'; else if (e == 't') c = '\t'; else if (e == 'r') c = '\r'; else if (e == 'b' || e == 'f') c = ' ';
            else if (e == 'u') {
                c = 0; for (int i = 0; i < 4; i++) { char x = *h++; int v = (x >= '0' && x <= '9') ? x - '0' : (x >= 'a' && x <= 'f') ? x - 'a' + 10 : (x >= 'A' && x <= 'F') ? x - 'A' + 10 : -1; if (v < 0) return -1; c = (c << 4) | v; }
                if (c >= 0xD800 && c <= 0xDFFF) { c = '?'; if (h[0] == '\\' && h[1] == 'u') h += 6; }   // emoji (surrogate pair): not needed for commands
            } else c = (unsigned char)e;
        }
        char buf[3]; int bl;
        if (c < 0x80) { buf[0] = (char)c; bl = 1; }
        else if (c < 0x800) { buf[0] = (char)(0xC0 | (c >> 6)); buf[1] = (char)(0x80 | (c & 0x3F)); bl = 2; }
        else { buf[0] = (char)(0xE0 | (c >> 12)); buf[1] = (char)(0x80 | ((c >> 6) & 0x3F)); buf[2] = (char)(0x80 | (c & 0x3F)); bl = 3; }
        if (n + bl >= outLen) break;                   // truncate long text
        for (int i = 0; i < bl; i++) out[n++] = buf[i];
    }
    if (*h != '"' && n + 1 < outLen) return -1;        // ran off the end of a cut-off reply
    out[n] = 0; return n;
}
// "/mute" argument -> minutes: "" = 60, "90" or "90m" = 90, "2h" = 120, "1d" = 1440. -1 = invalid. Capped at 24 h.
static int nlParseMinutes(const char* s) {
    while (*s == ' ') s++;
    if (!*s) return 60;
    long v = 0; bool any = false; while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; any = true; if (v > 100000) return -1; }
    if (!any) return -1;
    while (*s == ' ') s++;
    char u = *s; if (u >= 'A' && u <= 'Z') u += 32;
    if (u == 'h') v *= 60; else if (u == 'd') v *= 1440; else if (u != 'm' && u != 0) return -1;
    if (u) { s++; while (*s >= 'a' && *s <= 'z') s++; }   // allow "2hours", "30min"
    while (*s == ' ') s++;
    if (*s || v <= 0) return -1;
    return v > 1440 ? 1440 : (int)v;
}
// --- Device-name discovery parsers (mDNS / SSDP / UPnP) ---
static char nlLower(char c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
static void nlCopy(char* out, int outLen, const char* from, int n) {   // copy n chars, trimmed, always terminated
    while (n > 0 && (*from == ' ' || *from == '\t')) { from++; n--; }
    while (n > 0 && (from[n - 1] == ' ' || from[n - 1] == '\t' || from[n - 1] == '\r')) n--;
    if (n > outLen - 1) n = outLen - 1;
    for (int i = 0; i < n; i++) out[i] = (from[i] == '|') ? '/' : from[i];   // '|' is our file separator
    out[n < 0 ? 0 : n] = 0;
}
// Value of an HTTP-style header line ("LOCATION: http://..."), case-insensitive name. Returns length or -1.
static int nlHeader(const char* resp, const char* name, char* out, int outLen) {
    const char* line = resp;
    while (*line) {
        int k = 0; while (name[k] && nlLower(line[k]) == nlLower(name[k])) k++;
        if (!name[k] && line[k] == ':') {
            const char* v = line + k + 1; int n = 0; while (v[n] && v[n] != '\r' && v[n] != '\n') n++;
            nlCopy(out, outLen, v, n); return (int)__builtin_strlen(out);
        }
        while (*line && *line != '\n') line++;
        if (*line) line++;
    }
    return -1;
}
// Text inside <tag>...</tag> (first match, tag without namespace), XML entities decoded. Returns length or -1.
static int nlXmlTag(const char* xml, const char* tag, char* out, int outLen) {
    int tl = 0; while (tag[tl]) tl++;
    for (const char* q = xml; *q; q++) {
        if (*q != '<') continue;
        int k = 0; while (k < tl && q[1 + k] == tag[k]) k++;
        if (k < tl || (q[1 + tl] != '>' && q[1 + tl] != ' ')) continue;
        const char* v = q + 1 + tl; while (*v && *v != '>') v++; if (!*v) return -1; v++;
        const char* e = v; while (*e && *e != '<') e++;
        if (!*e) return -1;
        char raw[96]; nlCopy(raw, sizeof(raw), v, (int)(e - v));
        int n = 0;
        for (const char* r = raw; *r && n < outLen - 1; ) {
            if (*r == '&') {
                const char* ents[] = { "&amp;", "&lt;", "&gt;", "&quot;", "&apos;", "&#39;" }; const char rep[] = { '&', '<', '>', '"', '\'', '\'' };
                bool hit = false;
                for (int j = 0; j < 6 && !hit; j++) { int m = 0; while (ents[j][m] && r[m] == ents[j][m]) m++; if (!ents[j][m]) { out[n++] = rep[j]; r += m; hit = true; } }
                if (hit) continue;
            }
            out[n++] = *r++;
        }
        out[n] = 0; return n;
    }
    return -1;
}
// TXT record value from LEAmDNS's "key=value;key=value" string
static int nlTxt(const char* txts, const char* key, char* out, int outLen) {
    if (!txts) return -1;
    const char* p = txts;
    while (*p) {
        int k = 0; while (key[k] && p[k] == key[k]) k++;
        if (!key[k] && p[k] == '=') { const char* v = p + k + 1; int n = 0; while (v[n] && v[n] != ';') n++; nlCopy(out, outLen, v, n); return (int)__builtin_strlen(out); }
        while (*p && *p != ';') p++;
        if (*p) p++;
    }
    return -1;
}
// Friendly name + model from one mDNS service answer. instance = the service instance label
// ("Living Room._airplay._tcp.local" -> "Living Room"). Returns true if a name was found.
static bool nlMdnsName(const char* service, const char* instance, const char* txts, char* name, int nameLen, char* model, int modelLen) {
    name[0] = 0; model[0] = 0;
    char inst[64] = ""; int il = 0;
    if (instance) { while (instance[il] && !(instance[il] == '.' && instance[il + 1] == '_')) il++; nlCopy(inst, sizeof(inst), instance, il); }
    #define NL_IS(x) (__builtin_strcmp(service, x) == 0)
    if (NL_IS("googlecast")) { nlTxt(txts, "fn", name, nameLen); nlTxt(txts, "md", model, modelLen); }
    else if (NL_IS("raop")) { const char* at = inst; while (*at && *at != '@') at++; if (*at) nlCopy(name, nameLen, at + 1, (int)__builtin_strlen(at + 1)); else nlCopy(name, nameLen, inst, il); nlTxt(txts, "am", model, modelLen); }
    else if (NL_IS("workstation")) { int n = 0; while (inst[n] && !(inst[n] == ' ' && inst[n + 1] == '[')) n++; nlCopy(name, nameLen, inst, n); }
    else {
        nlCopy(name, nameLen, inst, (int)__builtin_strlen(inst));
        if (NL_IS("ipp") || NL_IS("printer")) nlTxt(txts, "ty", model, modelLen);
        else if (NL_IS("airplay") || NL_IS("device-info")) nlTxt(txts, "model", model, modelLen);
        else if (NL_IS("hap")) nlTxt(txts, "md", model, modelLen);
        else if (NL_IS("esphomelib")) { char fn[48]; if (nlTxt(txts, "friendly_name", fn, sizeof(fn)) > 0) nlCopy(name, nameLen, fn, (int)__builtin_strlen(fn)); nlTxt(txts, "board", model, modelLen); }
    }
    #undef NL_IS
    return name[0] != 0;
}
// --- Security score ---
// Severity of an open port: -1 = fine, 0 low, 1 medium, 2 high, 3 critical. The router gets
// stricter rules for file sharing and plain-HTTP admin pages.
static int nlPortRisk(int port, bool gateway) {
    switch (port) {
        case 23: return 2;                          // Telnet: passwords in plain text, favourite of IoT malware
        case 21: return 1;                          // FTP: passwords in plain text
        case 3389: case 5900: return 1;             // remote desktop / VNC
        case 139: case 445: return gateway ? 2 : 0; // file sharing (normal on PCs/NAS, odd on a router)
        case 554: case 37777: return 0;             // cameras: fine if the default password is changed
        case 1883: return 0;                        // MQTT broker: should require a login
        default: return -1;
    }
}
static const int NL_SEV_WEIGHT[4] = { 3, 8, 15, 30 };
static int nlSecScore(const uint8_t* sev, int n) {
    int s = 100; for (int i = 0; i < n; i++) s -= NL_SEV_WEIGHT[sev[i] > 3 ? 3 : sev[i]];
    return s < 0 ? 0 : s;
}
static char nlGrade(int score) { return score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'; }
// --- Schedules ---
// days: bit 0 = Sunday ... bit 6 = Saturday (same as tm_wday). Due when today's bit is set and the
// clock shows exactly hh:mm (the caller runs this once per minute).
static bool nlSchedDue(uint8_t days, int hh, int mm, int wday, int curH, int curM) {
    return wday >= 0 && wday <= 6 && (days & (1 << wday)) && hh == curH && mm == curM;
}
// Minutes from now (wday, curH:curM) until the next run, 0 if it runs this minute, -1 if no day selected
static int nlSchedNextMin(uint8_t days, int hh, int mm, int wday, int curH, int curM) {
    if (!(days & 0x7F)) return -1;
    int now = curH * 60 + curM, at = hh * 60 + mm;
    for (int d = 0; d < 8; d++) {
        int wd = (wday + d) % 7;
        if (!(days & (1 << wd))) continue;
        int diff = d * 1440 + at - now;
        if (diff >= 0) return diff;
    }
    return -1;   // unreachable while at least one day is set
}
// @hosttest-end

// Internet history state (types from the block above)
NlNetBucket netHist[NL_NET_BUCKETS]; uint32_t netLastP = 0;   // 24 h latency/uptime history
struct Outage { uint32_t start, dur; };
#define MAX_OUTAGE 8
Outage outages[MAX_OUTAGE];          // newest first, start = epoch, dur = seconds
uint32_t netDownSince = 0;           // epoch the current outage began (0 = up, or clock unknown)
int netLastMs = -1;                  // latency of the last successful check

// ================================================================
//  OUI VENDOR TABLE  - 15360 MAC prefixes, 167 brands (generated from the IEEE's public MA-L list,
//  https://standards-oui.ieee.org/oui/oui.csv, December 2026)
//  Stored in flash (PROGMEM), so it costs no RAM. Binary-searched on lookup.
// ================================================================
const char OUI_NAMES[] PROGMEM = 
  "AMPAK\0ASRock\0ASUS\0AVM Fritz!Box\0Acer\0Allwinner\0Amazfit\0Amazon\0Amlogic\0Apple\0"
  "Arcadyan (ISP router)\0Arduino\0Arlo\0Arris\0Askey\0AzureWave\0B&O\0Beken\0Blackmagic\0Blink\0Bosch\0Bose\0"
  "Bouffalo\0Broadcom\0Brother\0Canon\0Cisco\0CommScope\0Compal (ISP modem)\0Corsair\0Cypress\0D-Link\0Dahua\0"
  "Daikin\0Dell\0Denon/Marantz\0Dyson\0EZVIZ\0Edimax\0Electrolux/AEG\0Epson\0Espressif\0Fairphone\0Fitbit\0"
  "Fortinet\0Foxconn\0Fugui (Foxconn)\0Fujitsu\0GL.iNet\0Garmin\0Genexis\0Gigabyte\0Google\0Google Nest\0"
  "Gree\0HP\0HTC\0Haier\0Harman/JBL\0Hikvision\0Hisense\0Honeywell\0Honor\0Huawei\0Humax\0IKEA\0InPro Comm\0"
  "Infineon\0Intel\0Juniper\0Kaon\0LG\0Laird\0Lenovo/Motorola\0Linksys/Belkin\0Lite-On\0Logitech\0MSI\0"
  "MediaTek\0Mercusys\0Meta/Oculus\0Microchip\0Microsoft\0Midea\0Miele\0MikroTik\0Mitsubishi\0Motorola\0"
  "Murata\0NXP\0Nanoleaf\0Netatmo\0Netgear\0Nintendo\0Nokia\0Nordic Semi\0Nuki\0Nvidia\0OPPO\0OnePlus\0Onkyo\0"
  "Panasonic\0Particle\0Pegatron\0Peloton\0Philips\0Plume\0Prusa\0QNAP\0Qualcomm\0Quanta\0Raspberry Pi\0"
  "Razer\0Realtek\0Renesas\0Reolink\0Ring\0Roborock\0Roku\0Ruckus\0STMicro\0Sagemcom (ISP router)\0Samsung\0"
  "Seeed\0Sercomm\0Sharp\0Siemens\0Silicon Labs\0Somfy\0Sonos\0Sony\0SteelSeries\0Supermicro\0Synology\0TCL\0"
  "TP-Link\0Technicolor (ISP router)\0Tenda\0Tesla\0Texas Instruments\0Toshiba\0Tuya\0USI\0Ubiquiti\0Unisoc\0"
  "VMware\0Valve\0Vantiva (ISP router)\0Virtual machine\0Vizio\0WIZnet\0Wanshih\0Whirlpool\0Wistron\0"
  "Withings\0Wyze\0Xiaomi\0Yamaha\0ZTE\0Zyxel\0devolo\0ecobee\0eero\0iRobot\0realme\0tado\0vivo\0";
const uint16_t OUI_NAME_OFS[] PROGMEM = {
  0,6,13,18,32,37,47,55,62,70,76,98,106,111,117,123,133,137,143,154,
  160,166,171,180,189,197,203,209,219,238,246,254,261,267,274,279,293,299,305,312,
  327,333,343,353,360,369,377,393,401,409,416,424,433,440,452,457,460,464,470,481,
  491,499,509,515,522,528,533,544,553,559,567,572,575,581,597,612,620,629,633,642,
  651,663,673,683,689,695,704,715,724,731,735,744,752,760,769,775,787,792,799,804,
  812,818,828,837,846,854,862,868,874,879,888,895,908,914,922,930,938,943,952,957,
  964,972,994,1002,1008,1016,1022,1030,1043,1049,1055,1060,1072,1083,1092,1096,1104,1129,1135,1141,
  1159,1167,1172,1176,1185,1192,1199,1205,1226,1242,1248,1255,1263,1273,1281,1290,1295,1302,1309,1313,
  1319,1326,1333,1338,1345,1352,1357,
};
// each entry: (24-bit OUI << 8) | brand index, sorted by OUI
const uint32_t OUI_TAB[] PROGMEM = {
  0x00000C1A,0x00000E2F,0x0000398C,0x00004828,0x00008519,0x00009582,0x00009722,0x0000B426,0x0000C51B,0x0000CA1B,
  0x0000E204,0x0000F07A,0x00012404,0x00013114,0x0001421A,0x0001431A,0x00014422,0x00014A82,0x0001631A,0x0001641A,
  0x00016C2D,0x0001961A,0x0001971A,0x0001C71A,0x0001C91A,0x0001E37E,0x0001E637,0x0001E737,0x0002161A,0x0002171A,
  0x00022019,0x00023D1A,0x00024A1A,0x00024B1A,0x00026C69,0x0002787A,0x00027D1A,0x00027E1A,0x0002A537,0x0002B344,
  0x0002B91A,0x0002BA1A,0x0002E34B,0x0002EE5E,0x0002FC1A,0x0002FD1A,0x00031943,0x0003311A,0x0003321A,0x00034744,
  0x00036B1A,0x00036C1A,0x00037840,0x00039309,0x00039F1A,0x0003A01A,0x0003E01B,0x0003E31A,0x0003E41A,0x0003FD1A,
  0x0003FE1A,0x0003FF52,0x00040E03,0x00040F02,0x00041F82,0x00042344,0x0004271A,0x0004281A,0x00044B61,0x00044D1A,
  0x00044E1A,0x00045A4A,0x00046314,0x00046D1A,0x00046E1A,0x00047D57,0x00049A1A,0x00049B1A,0x0004A351,0x0004BD1B,
  0x0004C01A,0x0004C11A,0x0004C69D,0x0004DD1A,0x0004DE1A,0x0004EA37,0x0005001A,0x0005011A,0x00050209,0x0005197E,
  0x0005311A,0x0005321A,0x00054E69,0x00054F31,0x00055D1F,0x00055E1A,0x00055F1A,0x00056991,0x0005731A,0x0005741A,
  0x00058545,0x00059A1A,0x00059B1A,0x0005B517,0x0005C947,0x0005CD23,0x0005DC1A,0x0005DD1A,0x0006008C,0x00061B49,
  0x0006254A,0x0006281A,0x00062A1A,0x00064A3D,0x0006521A,0x0006531A,0x00065B22,0x00067823,0x00067C1A,0x0006C11A,
  0x0006D61A,0x0006D71A,0x0006F61A,0x00070D1A,0x00070E1A,0x00074F1A,0x0007501A,0x00077D1A,0x0007841A,0x0007851A,
  0x0007A839,0x0007AB7A,0x0007B31A,0x0007B41A,0x0007E944,0x0007EB1A,0x0007EC1A,0x00080237,0x00080D8C,0x00080E1B,
  0x0008201A,0x0008211A,0x00082242,0x00082F1A,0x0008301A,0x0008311A,0x0008321A,0x00087422,0x00087C1A,0x00087D1A,
  0x00088337,0x00088C6E,0x0008A31A,0x0008A41A,0x0008B946,0x0008C21A,0x0008C669,0x0008C737,0x0008DC96,0x0008E21A,
  0x0008E31A,0x00090F2C,0x0009111A,0x0009121A,0x0009187A,0x00092D38,0x0009431A,0x0009441A,0x00095B5C,0x00095C69,
  0x00097B1A,0x00097C1A,0x0009A710,0x0009B064,0x0009B61A,0x0009B71A,0x0009BF5D,0x0009E81A,0x0009E91A,0x0009FB69,
  0x000A004E,0x000A133D,0x000A2709,0x000A2857,0x000A411A,0x000A421A,0x000A5737,0x000A6656,0x000A8A1A,0x000A8B1A,
  0x000A9509,0x000AB71A,0x000AB81A,0x000AD982,0x000AE02F,0x000AE499,0x000AEB87,0x000AF31A,0x000AF41A,0x000AF717,
  0x000B061B,0x000B0F14,0x000B237E,0x000B3BA0,0x000B451A,0x000B461A,0x000B577F,0x000B5D2F,0x000B5F1A,0x000B601A,
  0x000B851A,0x000B8637,0x000BA37E,0x000BBE1A,0x000BBF1A,0x000BCD37,0x000BDB22,0x000BE15E,0x000BFC1A,0x000BFD1A,
  0x000C2991,0x000C301A,0x000C311A,0x000C411A,0x000C4255,0x000C434E,0x000C6E02,0x000C764D,0x000C851A,0x000C861A,
  0x000C8A15,0x000CCE1A,0x000CCF1A,0x000CE51B,0x000CE62C,0x000CE74E,0x000CF144,0x000D281A,0x000D291A,0x000D3A52,
  0x000D417E,0x000D444C,0x000D4B76,0x000D5622,0x000D572F,0x000D5C14,0x000D6133,0x000D651A,0x000D661A,0x000D881F,
  0x000D9309,0x000D9D37,0x000DAE7A,0x000DB617,0x000DBC1A,0x000DBD1A,0x000DE57A,0x000DEC1A,0x000DED1A,0x000E0782,
  0x000E081A,0x000E0C44,0x000E1F86,0x000E2E26,0x000E3544,0x000E381A,0x000E391A,0x000E5881,0x000E5979,0x000E5C1B,
  0x000E6D58,0x000E7B8C,0x000E7F37,0x000E831A,0x000E841A,0x000E8C7E,0x000E8F7C,0x000EA602,0x000EB337,0x000EC757,
  0x000ED61A,0x000ED71A,0x000EED5E,0x000F1265,0x000F1F22,0x000F2037,0x000F231A,0x000F241A,0x000F341A,0x000F351A,
  0x000F3D1F,0x000F4F94,0x000F5D32,0x000F6137,0x000F661A,0x000F8F1A,0x000F901A,0x000F9432,0x000F9F1B,0x000FA019,
  0x000FB55C,0x000FBB5E,0x000FCC1B,0x000FD73A,0x000FDE82,0x000FEA33,0x000FF71A,0x000FF81A,0x0010071A,0x00100B1A,
  0x00100D1A,0x0010111A,0x0010141A,0x00101714,0x00101817,0x00101F1A,0x0010291A,0x00102F1A,0x0010541A,0x0010552F,
  0x0010791A,0x00107B1A,0x00108337,0x00108C2F,0x0010A61A,0x0010B35E,0x0010C68E,0x0010C956,0x0010DB45,0x0010DC4D,
  0x0010E337,0x0010F61A,0x0010FA09,0x0010FF1A,0x0011067E,0x0011094D,0x00110A37,0x00111144,0x0011123D,0x00111A1B,
  0x0011201A,0x0011211A,0x00112409,0x00112F02,0x00113285,0x0011337E,0x00114322,0x0011504A,0x00115C1A,0x00115D1A,
  0x00117544,0x0011801B,0x00118537,0x0011921A,0x0011931A,0x0011951F,0x00119F5E,0x0011AE1B,0x0011BB1A,0x0011BC1A,
  0x0011D802,0x0011F50E,0x0012001A,0x0012011A,0x0012171A,0x00121E45,0x0012251B,0x0012378B,0x00123F22,0x0012431A,
  0x0012441A,0x0012477A,0x00124822,0x00124B8B,0x00125647,0x00125A52,0x0012625E,0x00126765,0x00127937,0x00127F1A,
  0x0012801A,0x00128A1B,0x0012BF0A,0x0012C91B,0x0012D18B,0x0012D28B,0x0012D91A,0x0012DA1A,0x0012EE82,0x0012F044,
  0x0012FB7A,0x0012FE49,0x00130244,0x0013101A,0x0013111B,0x00131582,0x0013191A,0x00131A1A,0x00132044,0x00132137,
  0x0013461F,0x0013499F,0x00135F1A,0x0013601A,0x0013705E,0x0013711B,0x00137222,0x0013777A,0x00137F1A,0x0013801A,
  0x00139277,0x0013A37E,0x0013A982,0x0013C31A,0x0013C41A,0x0013CE44,0x0013D34D,0x0013D402,0x0013E058,0x0013E844,
  0x0013F333,0x0013FD5E,0x0014041B,0x00141B1A,0x00141C1A,0x00142222,0x00143837,0x00145109,0x0014691A,0x00146A1A,
  0x00146C5C,0x00147887,0x00148533,0x0014924B,0x00149A1B,0x0014A42D,0x0014A75E,0x0014A81A,0x0014A91A,0x0014BF1A,
  0x0014C237,0x0014E81B,0x0014F11A,0x0014F21A,0x0014F645,0x00150044,0x00150C03,0x00151744,0x00152A5E,0x00152B1A,
  0x00152C1A,0x00152F1B,0x00153022,0x00154A97,0x00155679,0x0015582D,0x00155D52,0x00156037,0x0015621A,0x0015631A,
  0x00156D8F,0x0015961B,0x0015997A,0x00159A1B,0x0015A05E,0x0015A21B,0x0015A31B,0x0015A41B,0x0015A81B,0x0015AF0F,
  0x0015B78C,0x0015B97A,0x0015C182,0x0015C522,0x0015C61A,0x0015C71A,0x0015CE1B,0x0015CF1B,0x0015D01B,0x0015D11B,
  0x0015DE5E,0x0015E91F,0x0015EB9E,0x0015F202,0x0015F91A,0x0015FA1A,0x0016174D,0x00162082,0x0016261B,0x0016327A,
  0x00163537,0x0016366E,0x00163E94,0x0016418E,0x0016444B,0x0016461A,0x0016471A,0x00164E5E,0x0016565D,0x00165A3A,
  0x00166B7A,0x00166C7A,0x00166F44,0x0016751B,0x00167644,0x00169C1A,0x00169D1A,0x0016A448,0x0016B51B,0x0016B61A,
  0x0016B882,0x0016B937,0x0016BC5E,0x0016C71A,0x0016C81A,0x0016CB09,0x0016CE2D,0x0016CF2D,0x0016D399,0x0016DB7A,
  0x0016E30E,0x0016E633,0x0016EA44,0x0016EB44,0x0016F022,0x0017001B,0x00170837,0x00170E1A,0x00170F1A,0x00173102,
  0x00173544,0x00173B1A,0x00173F4A,0x0017422F,0x00174B5E,0x0017591A,0x00175A1A,0x00175C7D,0x0017838B,0x0017841B,
  0x00178869,0x0017941A,0x0017951A,0x00179A1F,0x0017A437,0x0017A54E,0x0017AB5D,0x0017B05E,0x0017C46E,0x0017C97A,
  0x0017CB45,0x0017D57A,0x0017DF1A,0x0017E01A,0x0017E21B,0x0017E38B,0x0017E48B,0x0017E58B,0x0017E68B,0x0017E78B,
  0x0017E88B,0x0017E98B,0x0017EA8B,0x0017EB8B,0x0017EC8B,0x0017EE1B,0x0017F209,0x0017FA52,0x00180A1A,0x00180F5E,
  0x00181382,0x0018181A,0x0018191A,0x00182F8B,0x0018308B,0x0018318B,0x0018328B,0x0018338B,0x0018348B,0x0018391A,
  0x0018425E,0x00184D5C,0x0018657E,0x0018681A,0x00187137,0x0018731A,0x0018741A,0x0018823F,0x00188557,0x00188B22,
  0x00188D5E,0x0018A41B,0x0018AF7A,0x0018B91A,0x0018BA1A,0x0018C01B,0x0018C55E,0x0018D17E,0x0018DE44,0x0018F302,
  0x0018F81A,0x0018FE37,0x0019061A,0x0019071A,0x00191D5D,0x0019287E,0x00192C1B,0x00192D5E,0x00192F1A,0x0019301A,
  0x0019471A,0x00194B79,0x00194F5E,0x0019503A,0x0019551A,0x0019561A,0x00195B1F,0x00195E1B,0x00196382,0x0019795E,
  0x00197D2D,0x00197E2D,0x00198765,0x00198F5E,0x0019992F,0x00199D95,0x0019A147,0x0019A61B,0x0019A91A,0x0019AA1A,
  0x0019B75E,0x0019B922,0x0019BB37,0x0019C01B,0x0019C582,0x0019C69E,0x0019CB9F,0x0019D144,0x0019D244,0x0019DB4D,
  0x0019E087,0x0019E245,0x0019E309,0x0019E71A,0x0019E81A,0x0019FD5D,0x001A1134,0x001A165E,0x001A1B1B,0x001A1E37,
  0x001A2A0A,0x001A2F1A,0x001A301A,0x001A4B37,0x001A4D33,0x001A4F03,0x001A661B,0x001A6B8E,0x001A6C1A,0x001A6D1A,
  0x001A701A,0x001A7582,0x001A771B,0x001A8082,0x001A895E,0x001A8A7A,0x001A9202,0x001A953C,0x001AA022,0x001AA11A,
  0x001AA21A,0x001AAD1B,0x001AB68B,0x001ADB1B,0x001ADC5E,0x001ADE1B,0x001AE21A,0x001AE31A,0x001AE95D,0x001B0C1A,
  0x001B0D1A,0x001B111F,0x001B1B7E,0x001B2144,0x001B246E,0x001B2A1A,0x001B2B1A,0x001B2F5C,0x001B335E,0x001B3F37,
  0x001B521B,0x001B531A,0x001B541A,0x001B5982,0x001B6309,0x001B671A,0x001B7744,0x001B7837,0x001B7A5D,0x001B8614,
  0x001B8F1A,0x001B901A,0x001B987A,0x001B9E0E,0x001BA918,0x001BAF5E,0x001BBF79,0x001BC045,0x001BD365,0x001BD41A,
  0x001BD51A,0x001BD71A,0x001BDD1B,0x001BE917,0x001BEA5D,0x001BEE5E,0x001BFC02,0x001C067E,0x001C0E1A,0x001C0F1A,
  0x001C101A,0x001C111B,0x001C121B,0x001C1491,0x001C2322,0x001C252D,0x001C262D,0x001C355E,0x001C4294,0x001C437A,
  0x001C4A03,0x001C5086,0x001C571A,0x001C581A,0x001C6247,0x001C7E8C,0x001C9A5E,0x001CA482,0x001CB01A,0x001CB11A,
  0x001CB309,0x001CBE5D,0x001CBF44,0x001CC044,0x001CC11B,0x001CC31B,0x001CC437,0x001CD45E,0x001CD65E,0x001CD73A,
  0x001CDF4A,0x001CEE7D,0x001CF01F,0x001CF61A,0x001CF91A,0x001CFB1B,0x001D0922,0x001D0D82,0x001D0F87,0x001D190A,
  0x001D257A,0x001D2882,0x001D2E77,0x001D3B5E,0x001D4044,0x001D451A,0x001D461A,0x001D4F09,0x001D6002,0x001D6354,
  0x001D6B1B,0x001D6E5E,0x001D701A,0x001D711A,0x001D7299,0x001D7D33,0x001D7E1A,0x001D924D,0x001D985E,0x001DA11A,
  0x001DA21A,0x001DB545,0x001DBA82,0x001DBC5D,0x001DBE1B,0x001DCD1B,0x001DCE1B,0x001DCF1B,0x001DD01B,0x001DD11B,
  0x001DD21B,0x001DD31B,0x001DD41B,0x001DD51B,0x001DD61B,0x001DD852,0x001DD92D,0x001DE044,0x001DE144,0x001DE51A,
  0x001DE61A,0x001DE95E,0x001DF67A,0x001DFD5E,0x001E0172,0x001E0B37,0x001E103F,0x001E131A,0x001E141A,0x001E1E3D,
  0x001E2A5C,0x001E355D,0x001E378E,0x001E3A5E,0x001E3B5E,0x001E4582,0x001E461B,0x001E491A,0x001E4A1A,0x001E4C2D,
  0x001E4F22,0x001E5209,0x001E581F,0x001E5A1B,0x001E6444,0x001E6544,0x001E6744,0x001E686E,0x001E6B1A,0x001E739E,
  0x001E7479,0x001E7547,0x001E791A,0x001E7A1A,0x001E7D7A,0x001E8C02,0x001E8D1B,0x001E8F19,0x001EA35E,0x001EA45E,
  0x001EA95D,0x001EB247,0x001EBD1A,0x001EBE1A,0x001EC051,0x001EC209,0x001EC922,0x001ECF69,0x001ED956,0x001EDC82,
  0x001EE17A,0x001EE27A,0x001EE51A,0x001EF61A,0x001EF71A,0x001F005E,0x001F015E,0x001F1245,0x001F1699,0x001F1F26,
  0x001F204C,0x001F261A,0x001F271A,0x001F2937,0x001F325D,0x001F335C,0x001F3A2D,0x001F3B44,0x001F3C44,0x001F3F03,
  0x001F4177,0x001F553D,0x001F5B09,0x001F5C5E,0x001F5D5E,0x001F6B47,0x001F6C1A,0x001F6D1A,0x001F7E1B,0x001F9257,
  0x001F9579,0x001F9D1A,0x001F9E1A,0x001FA782,0x001FC41B,0x001FC55D,0x001FC602,0x001FC91A,0x001FCA1A,0x001FCC7A,
  0x001FCD7A,0x001FCF4D,0x001FD033,0x001FDE5E,0x001FDF5E,0x001FE12D,0x001FE22D,0x001FE347,0x001FE482,0x001FF309,
  0x001FF87E,0x00203D3D,0x0020401B,0x00207557,0x00207B44,0x0020D965,0x0020ED33,0x0021085E,0x0021095E,0x0021197A,
  0x00211B1A,0x00211C1A,0x00211E1B,0x00212787,0x0021291A,0x0021361B,0x0021431B,0x0021475D,0x00214C7A,0x0021551A,
  0x0021561A,0x00215945,0x00215A37,0x00215C44,0x00215D44,0x0021630E,0x00216A44,0x00216B44,0x00217022,0x0021801B,
  0x0021854D,0x0021868E,0x0021911F,0x00219B22,0x00219E82,0x0021A01A,0x0021A11A,0x0021AA5E,0x0021AB5E,0x0021BA8B,
  0x0021BD5D,0x0021BE1A,0x0021D17A,0x0021D27A,0x0021D71A,0x0021D81A,0x0021E858,0x0021E909,0x0021FB47,0x0021FC5E,
  0x0021FE5E,0x00220C1A,0x00220D1A,0x0022101B,0x00221502,0x00221922,0x00223A1A,0x00223F5C,0x00224109,0x0022430F,
  0x00224852,0x00224C5D,0x0022551A,0x0022561A,0x00225F4B,0x00226437,0x0022655E,0x0022665E,0x0022682D,0x0022692D,
  0x00226A3D,0x00226B1A,0x0022754A,0x00227F77,0x00228345,0x0022901A,0x0022911A,0x0022939E,0x00229882,0x0022A13F,
  0x0022A58B,0x0022A682,0x0022A947,0x0022AA5D,0x0022B01F,0x0022B41B,0x0022BD1A,0x0022BE1A,0x0022CE1A,0x0022D75D,
  0x0022DE62,0x0022F37D,0x0022F400,0x0022FA44,0x0022FB44,0x0022FC5E,0x0022FD5E,0x0023034B,0x0023041A,0x0023051A,
  0x0023080A,0x00230B1B,0x00231209,0x00231444,0x00231544,0x0023188C,0x0023262F,0x0023315D,0x00233209,0x0023331A,
  0x0023341A,0x0023397A,0x00233A7A,0x00233D48,0x00234582,0x00234737,0x00234879,0x00234D2D,0x00234E2D,0x00235402,
  0x00235D1A,0x00235E1A,0x0023691A,0x00236C09,0x0023741B,0x0023751B,0x00237638,0x00237D37,0x00238B6E,0x0023951B,
  0x0023997A,0x00239C45,0x0023A21B,0x0023A31B,0x0023AB1A,0x0023AC1A,0x0023AE22,0x0023AF1B,0x0023B45E,0x0023BE1A,
  0x0023C27A,0x0023CC5D,0x0023CD87,0x0023D48B,0x0023D67A,0x0023D77A,0x0023DF09,0x0023EA1A,0x0023EB1A,0x0023ED1B,
  0x0023EE1B,0x0023F182,0x0023F89F,0x0024011F,0x0024035E,0x0024045E,0x0024131A,0x0024141A,0x00241D33,0x00241E5D,
  0x0024214D,0x0024230F,0x00242B2D,0x00242C2D,0x00243609,0x00243757,0x0024445D,0x0024501A,0x0024511A,0x0024547A,
  0x00246C37,0x00247C5E,0x00247D5E,0x00247E8E,0x00248137,0x00248277,0x00248347,0x00248C02,0x00248D82,0x0024907A,
  0x0024917A,0x00249257,0x0024931B,0x0024951B,0x0024971A,0x0024981A,0x0024A01B,0x0024A11B,0x0024A837,0x0024B25C,
  0x0024BA8B,0x0024BE82,0x0024C11B,0x0024C31A,0x0024C41A,0x0024D20E,0x0024D644,0x0024D744,0x0024DC45,0x0024E49A,
  0x0024E822,0x0024E97A,0x0024EF82,0x0024F35D,0x0024F71A,0x0024F91A,0x0024FE03,0x00250009,0x0025129E,0x00251B69,
  0x00252201,0x00252E1A,0x0025387A,0x0025451A,0x0025461A,0x0025475E,0x0025485E,0x00254B09,0x0025562D,0x00256137,
  0x00256422,0x0025667A,0x0025677A,0x0025683F,0x00256979,0x0025831A,0x0025841A,0x00258687,0x00258D39,0x00259084,
  0x00259C1A,0x00259E3F,0x0025A05D,0x0025AE52,0x0025B337,0x0025B41A,0x0025B51A,0x0025BC09,0x0025C477,0x0025CA48,
  0x0025CF5E,0x0025D05E,0x0025D30F,0x0025E547,0x0025E782,0x0025F11B,0x0025F21B,0x00260809,0x00260A1A,0x00260B1A,
  0x00261802,0x00262D99,0x0026361B,0x0026377A,0x0026411B,0x0026421B,0x00264A09,0x00264D0A,0x0026511A,0x0026521A,
  0x00265537,0x0026595D,0x00265A1F,0x00265C2D,0x00265D7A,0x00265E2D,0x00265F7A,0x0026685E,0x0026695E,0x00268845,
  0x00269179,0x00269256,0x0026981A,0x0026991A,0x00269E6E,0x0026AB28,0x0026B009,0x0026B60E,0x0026B922,0x0026BA1B,
  0x0026BB09,0x0026C644,0x0026C744,0x0026CA1A,0x0026CB1A,0x0026CC5E,0x0026D91B,0x0026E247,0x0026E858,0x0026ED9E,
  0x0026F137,0x0026F25C,0x0027095D,0x00270C1A,0x00270D1A,0x00270E44,0x00271044,0x0027138E,0x00271987,0x0027228F,
  0x0027901A,0x0027E31A,0x0028F844,0x0029C21A,0x002A101A,0x002A6A1A,0x002B707A,0x002CC81A,0x002DB300,0x002EC73F,
  0x002F5C1A,0x0030052F,0x0030191A,0x0030241A,0x0030401A,0x00304884,0x00305572,0x00306509,0x00306E37,0x0030711A,
  0x0030781A,0x00307B1A,0x0030801A,0x0030851A,0x0030941A,0x0030961A,0x0030A31A,0x0030AF3D,0x0030B61A,0x0030BD4A,
  0x0030C137,0x0030C419,0x0030F21A,0x0031265E,0x00314645,0x00319287,0x0032171A,0x00335877,0x00337A8D,0x0034DA47,
  0x0034FE3F,0x00351A1A,0x0035A945,0x0035FF8B,0x0036761B,0x00376D58,0x0037B779,0x0038DF1A,0x003A7D1A,0x003A981A,
  0x003A991A,0x003A9A1A,0x003A9B1A,0x003A9C1A,0x003C101A,0x003C847F,0x003CB70F,0x003DE13F,0x003DE847,0x003EC43F,
  0x003EE109,0x00400B1A,0x0040201B,0x0040435E,0x0040843D,0x0040961A,0x00410E2D,0x0041D21A,0x00423844,0x00425A1A,
  0x0042681A,0x00451D1A,0x00464B3F,0x004A779E,0x004B0D3F,0x004B1229,0x004E0122,0x004E3537,0x004F1A3F,0x0050077E,
  0x00500969,0x00500B1A,0x00500F1A,0x0050141A,0x00502A1A,0x00503E1A,0x00504065,0x0050501A,0x0050531A,0x0050541A,
  0x00505691,0x0050731A,0x0050801A,0x00508B37,0x0050941B,0x0050A21A,0x0050A71A,0x0050BA1F,0x0050BD1A,0x0050D11A,
  0x0050E21A,0x0050E31B,0x0050E409,0x0050F01A,0x0050F252,0x0050FC26,0x0051ED47,0x00562B1A,0x00566D3F,0x0056CD09,
  0x0056F19E,0x0057C147,0x0057D21A,0x00590749,0x00596C1A,0x0059DC1A,0x005A133F,0x005B9409,0x005D731A,0x005E0C5E,
  0x005F6787,0x005F861A,0x005FBF8C,0x0060091A,0x00602F1A,0x00603414,0x00603759,0x00603E1A,0x0060471A,0x00604822,
  0x00604C79,0x00605758,0x00605C1A,0x00606704,0x00606A56,0x0060701A,0x0060831A,0x0060B037,0x0061513F,0x0061685E,
  0x00617109,0x00620149,0x00620B17,0x0062EC1A,0x0064401A,0x0066193F,0x00664B3F,0x0066DC09,0x00682B3F,0x0068EB37,
  0x006B6F3F,0x006B9E95,0x006BF11A,0x006CBC1A,0x006D5209,0x006F647A,0x00700729,0x00714707,0x0071C267,0x0071CC2D,
  0x0072047A,0x0072305F,0x0072781A,0x0072EE44,0x0073E07A,0x0076861A,0x0076B180,0x00778D1A,0x0077E45E,0x0078395E,
  0x0078881A,0x00789E79,0x007C2D7A,0x007D3B7A,0x007D6009,0x007E951A,0x00804F21,0x00805F37,0x00807718,0x0080A037,
  0x0080A73D,0x0080C81F,0x0080E178,0x0080F065,0x00812A09,0x0081C41A,0x0081F98B,0x0083203F,0x00841E1A,0x00862107,
  0x00866747,0x0087017A,0x0087311A,0x0087641A,0x00886509,0x008A553F,0x008A7609,0x008A8F7E,0x008A961A,0x008E731A,
  0x008EF25C,0x00900C1A,0x00902069,0x0090211A,0x00902744,0x00902B1A,0x0090303D,0x00903E69,0x0090407E,0x00905F1A,
  0x00906945,0x00906D1A,0x00906F1A,0x0090861A,0x0090921A,0x0090960E,0x00909C1B,0x0090A61A,0x0090AB1A,0x0090B11A,
  0x0090BF1A,0x0090D91A,0x0090DF56,0x0090F21A,0x00919E44,0x0091EB72,0x00923509,0x0092A547,0x00933744,0x0094EC3F,
  0x0097F109,0x00991D3F,0x009ACD3F,0x009AD21A,0x009C0237,0x009CC0A6,0x009D6B58,0x009E1E1A,0x009EC89C,0x00A0037E,
  0x00A04009,0x00A0501E,0x00A06004,0x00A0772F,0x00A0BF57,0x00A0C59F,0x00A0C66D,0x00A0C944,0x00A0CA2F,0x00A0CC4B,
  0x00A0DE9D,0x00A15947,0x00A2891A,0x00A2EE1A,0x00A3073E,0x00A38E1A,0x00A3D11A,0x00A45F3F,0x00A55444,0x00A5BF1A,
  0x00A6CA1A,0x00A7421A,0x00A91D3F,0x00AA0044,0x00AA0144,0x00AA0244,0x00AA6E1A,0x00AA7047,0x00AAFD8B,0x00AB48A2,
  0x00ACE01B,0x00AD241F,0x00ADD53F,0x00AEFA58,0x00AF1F1A,0x00B04A1A,0x00B0641A,0x00B08E1A,0x00B0C21A,0x00B0D022,
  0x00B0E11A,0x00B1E31A,0x00B36209,0x00B46374,0x00B5D07A,0x00B6701A,0x00B7711A,0x00B8B31A,0x00B8B649,0x00BB1C3F,
  0x00BB3A07,0x00BB6044,0x00BBC119,0x00BC601A,0x00BC993B,0x00BD3A5E,0x00BD3E95,0x00BE3B3F,0x00BE4322,0x00BE447F,
  0x00BE751A,0x00BF617A,0x00BF771A,0x00C0027C,0x00C04F22,0x00C08F65,0x00C09F6E,0x00C0E47E,0x00C1641A,0x00C1B11A,
  0x00C2C644,0x00C30A9C,0x00C3F47A,0x00C52C45,0x00C58509,0x00C61009,0x00C84E37,0x00C88B1A,0x00CAE062,0x00CAE51A,
  0x00CB5179,0x00CB7A93,0x00CC053F,0x00CC3445,0x00CCFC1A,0x00CDE545,0x00CDFE09,0x00D0061A,0x00D0371B,0x00D0581A,
  0x00D06065,0x00D0631A,0x00D0791A,0x00D0881B,0x00D0901A,0x00D0971A,0x00D0AC1B,0x00D0B744,0x00D0BA1A,0x00D0BB1A,
  0x00D0BC1A,0x00D0C01A,0x00D0D31A,0x00D0DE69,0x00D0E41A,0x00D0F65E,0x00D0FF1A,0x00D49E44,0x00D6FE1A,0x00D76D44,
  0x00D78F1A,0x00D8614D,0x00D8A23F,0x00D9D182,0x00DA551A,0x00DB7009,0x00DBDF44,0x00DEFB1A,0x00DF1D1A,0x00E0002F,
  0x00E0035E,0x00E00C57,0x00E0141A,0x00E01802,0x00E01E1A,0x00E0341A,0x00E04C71,0x00E04F1A,0x00E0647A,0x00E06F1B,
  0x00E08F1A,0x00E09147,0x00E0A31A,0x00E0B01A,0x00E0F71A,0x00E0F91A,0x00E0FC3F,0x00E0FE1A,0x00E12F3F,0x00E16D1A,
  0x00E18C44,0x00E3B27A,0x00E4063F,0x00E42182,0x00E63A77,0x00E7E39E,0x00E93A0F,0x00EABD1A,0x00EB2D82,0x00EBD51A,
  0x00EBD84F,0x00EC0A9C,0x00EEAB1A,0x00EEBD38,0x00F28B1A,0x00F36107,0x00F39F09,0x00F46F7A,0x00F48D4B,0x00F4B909,
  0x00F5FD3F,0x00F62034,0x00F6631A,0x00F76F09,0x00F7AD3F,0x00F81C3F,0x00F82C1A,0x00F8CC79,0x00F9523F,0x00FA217A,
  0x00FADE49,0x00FB4A29,0x00FC8B07,0x00FCBA1A,0x00FD057F,0x00FD221A,0x00FD4537,0x00FEC81A,0x04006E34,0x0401A12C,
  0x04021F3F,0x0403123B,0x0403D65D,0x04097337,0x0409860A,0x040CCE09,0x040D847F,0x040E3C37,0x040F6687,0x04106B9C,
  0x04137A09,0x0414713F,0x04155209,0x04180F7A,0x0418923F,0x0418D68F,0x041B6D47,0x041BBA7A,0x041C6C44,0x041DC79E,
  0x041E6409,0x041FB8A6,0x0420849E,0x04209A65,0x0423228B,0x0423369F,0x04240562,0x0425C53F,0x0425E88B,0x0425F05E,
  0x04260514,0x04266509,0x04272852,0x0427583F,0x04292E7A,0x042AE21A,0x042EC109,0x0430FA1A,0x04320117,0x04331F3F,
  0x0433893F,0x0433C244,0x0434CF09,0x0434F657,0x043D6E5E,0x0441A509,0x04421A02,0x04466558,0x0447078B,0x0447CA36,
  0x04489A09,0x04495D3F,0x044A6C3F,0x044BB13F,0x044BED09,0x044E5A1B,0x044EAF47,0x044F1740,0x044F4C3F,0x044FAA77,
  0x0452C715,0x0452F309,0x04545309,0x0455B83F,0x0456655E,0x0456E544,0x045A955E,0x045C6C45,0x045D4B82,0x045FB91A,
  0x0462731A,0x0463D03F,0x0464FA22,0x0467619C,0x04686509,0x0468742D,0x04698F45,0x0469F809,0x046C5944,0x046C9D1A,
  0x046ECB9E,0x046F0047,0x0470560A,0x04717937,0x04729509,0x0472EF09,0x04749E3F,0x0475033F,0x0476B01A,0x0479703F,
  0x0479753E,0x0479B78B,0x047A0B9C,0x047AAE3F,0x047BCB8E,0x047C164D,0x047D7B6E,0x04801A3F,0x04830829,0x0487277F,
  0x04885F3F,0x0488E209,0x048C163F,0x048C9A3F,0x04916251,0x04922602,0x0495739E,0x04958E3F,0x0495E689,0x0499B909,
  0x0499BB09,0x049D0509,0x049FCA3F,0x04A1515C,0x04A2220A,0x04A3168B,0x04A5265E,0x04A6C844,0x04A7411A,0x04A81C3F,
  0x04A82A5E,0x04AE479C,0x04B0E73F,0x04B1679C,0x04B1A17A,0x04B24729,0x04B4297A,0x04B4FE03,0x04B5B209,0x04B9E37A,
  0x04BA1C3F,0x04BA8D7A,0x04BAD61F,0x04BC6D09,0x04BD703F,0x04BD8837,0x04BD971A,0x04BDBF7A,0x04BE583F,0x04BF1B22,
  0x04BF6D9F,0x04BFD509,0x04C06F3F,0x04C1D83F,0x04C23E38,0x04C2415E,0x04C46158,0x04C5A41A,0x04C8079C,0x04C84587,
  0x04C8B034,0x04CAED3F,0x04CB017A,0x04CCBC3F,0x04CD157F,0x04CE7E59,0x04CED859,0x04CF4B44,0x04CF8C9C,0x04D13A9C,
  0x04D19046,0x04D39549,0x04D3B044,0x04D3B53F,0x04D3CF09,0x04D4C402,0x04D5902C,0x04D6AA7A,0x04D6F453,0x04D9C82D,
  0x04D9F502,0x04DAD21A,0x04DB5609,0x04DBD962,0x04E22939,0x04E31A79,0x04E3871A,0x04E3E57F,0x04E4518B,0x04E4B67A,
  0x04E53609,0x04E5989C,0x04E67600,0x04E7953F,0x04E8B944,0x04EA5644,0x04EB401A,0x04ECD844,0x04ED3344,0x04ED6221,
  0x04EE038B,0x04EECD3B,0x04EF6122,0x04F03E3F,0x04F0EE44,0x04F1285E,0x04F13E09,0x04F1693F,0x04F3523F,0x04F41C55,
  0x04F77882,0x04F7E409,0x04F9383F,0x04F9F887,0x04FA8339,0x04FE317A,0x04FE7F1A,0x04FE8D3F,0x04FF083F,0x0800067E,
  0x08000709,0x08000937,0x08001B22,0x08001F7D,0x08002365,0x08002794,0x0800288B,0x08004682,0x08006F69,0x08007056,
  0x0802053F,0x08023C7A,0x08028E5C,0x0804B48B,0x08058176,0x0805E245,0x0808C27A,0x080FE51A,0x0810937A,0x08119644,
  0x0812A507,0x08152F7A,0x0816E33F,0x0817351A,0x08181437,0x08181A9E,0x0819A63F,0x081AFD3F,0x081C6E9C,0x081F7187,
  0x081FF31A,0x0821EF7A,0x0823B2A6,0x0823C63F,0x08240B09,0x0825259C,0x08257309,0x0826979F,0x08276B3F,0x0827A80A,
  0x08299E5E,0x082CB609,0x082E363F,0x082E5F37,0x082FE93F,0x08318B3F,0x0831A43F,0x0833ED0E,0x08357D52,0x0836C95C,
  0x08373D7A,0x0838E657,0x083A888E,0x083A8D29,0x083AF229,0x083BC13B,0x083D887A,0x083E0C1B,0x083E5D79,0x083E8E2D,
  0x083F2149,0x083FBC9E,0x0840F389,0x0844739E,0x0845D11A,0x08474C5E,0x0847D05E,0x084ACF62,0x084B4414,0x084F0A3F,
  0x084FA91A,0x084FF91A,0x0851043F,0x0851F279,0x0853B125,0x0854113B,0x08553155,0x08570087,0x0857FB07,0x085A111F,
  0x085B0E2C,0x085BD644,0x085C1B3F,0x085D5309,0x08606E02,0x0860839E,0x08620209,0x08626602,0x0863613F,0x08638A1A,
  0x08651809,0x08669809,0x08674E3C,0x086A0A0E,0x086A0B1A,0x086AC544,0x086AE507,0x086BD77F,0x086D4109,0x086E9C3F,
  0x08704509,0x0870733F,0x08711C1A,0x08719044,0x08740209,0x08767145,0x0878087A,0x08798C3F,0x087A4C3F,0x087B0F07,
  0x087B1279,0x087B871A,0x087C3907,0x087C433F,0x087E6493,0x087F98A6,0x0880391A,0x0881B24C,0x0881F445,0x08849D07,
  0x0884FB3E,0x08863B4A,0x0887C709,0x088AF14F,0x088BC834,0x088C2C7A,0x088E9044,0x088EDC09,0x08911507,0x0891A307,
  0x08920422,0x08927229,0x0893563F,0x0894EC3F,0x0894EF99,0x08952A93,0x08954209,0x0896AD1A,0x0896D703,0x0897071A,
  0x08973437,0x089AC79E,0x089BB95E,0x089BF1A2,0x089C865E,0x089DF444,0x089E016E,0x089E0834,0x089E843F,0x08A1362D,
  0x08A1893B,0x08A5DF7A,0x08A6BC07,0x08A6F729,0x08A7C093,0x08A7E91A,0x08A8423F,0x08A95A0F,0x08AA5549,0x08AA899E,
  0x08AD0A29,0x08AED67A,0x08B0550E,0x08B25845,0x08B3399C,0x08B3AFA6,0x08B3D63F,0x08B4B134,0x08B4D244,0x08B61F29,
  0x08B65703,0x08B7384B,0x08B95F7F,0x08BA5F3C,0x08BD435C,0x08BEAC26,0x08BFA07A,0x08BFB802,0x08C0213F,0x08C06C3F,
  0x08C22407,0x08C3B386,0x08C5E17A,0x08C72909,0x08C7B509,0x08C7F593,0x08CC2749,0x08CC681A,0x08CC813B,0x08CCA71A,
  0x08D01E45,0x08D09F1A,0x08D0B73C,0x08D1F929,0x08D23E44,0x08D40C44,0x08D42B7A,0x08D46A47,0x08D5938B,0x08D59D79,
  0x08D9453F,0x08DD0362,0x08DD823F,0x08DDEB7F,0x08DF1F15,0x08E0213E,0x08E5DA2F,0x08E63B9E,0x08E64B09,0x08E68909,
  0x08E7E53F,0x08E84F3F,0x08E9F600,0x08EB2144,0x08EB7440,0x08EBF63F,0x08ECA97A,0x08ECF51A,0x08EDB92D,0x08EDED20,
  0x08EE8B7A,0x08F01EA2,0x08F1B31A,0x08F1EA37,0x08F3FB1A,0x08F4583F,0x08F4AB09,0x08F4F01A,0x08F6069E,0x08F6793F,
  0x08F69C09,0x08F78C5D,0x08F8BC09,0x08F97E2D,0x08F9E029,0x08FA283F,0x08FA79A6,0x08FBEA00,0x08FC887A,0x08FD0E7A,
  0x08FD527F,0x08FD583F,0x08FF4409,0x0C014B9E,0x0C01A59E,0x0C022793,0x0C025B51,0x0C02BD7A,0x0C07DF9C,0x0C07F33F,
  0x0C08B440,0x0C0ADF8B,0x0C0E761F,0x0C0ECB3F,0x0C11671A,0x0C12629E,0x0C12AD37,0x0C14207A,0x0C153909,0x0C156309,
  0x0C17733F,0x0C184E3F,0x0C19F809,0x0C1B7B52,0x0C1C1AA2,0x0C1C314F,0x0C1C578B,0x0C1DAF9C,0x0C20D3A6,0x0C23693D,
  0x0C238D3F,0x0C26431A,0x0C27241A,0x0C298F8A,0x0C29EF22,0x0C2A6F7F,0x0C2C543F,0x0C2D7109,0x0C2E573F,0x0C2FB07A,
  0x0C2FD13F,0x0C302109,0x0C31DC3F,0x0C323A7A,0x0C352652,0x0C354F5E,0x0C36235E,0x0C37479E,0x0C37DC3F,0x0C37F737,
  0x0C393DA2,0x0C3B5009,0x0C3CCD8E,0x0C3E9F09,0x0C413E52,0x0C41E93F,0x0C43147F,0x0C43F907,0x0C44C09E,0x0C45BA3F,
  0x0C47C907,0x0C488547,0x0C4B485E,0x0C4B5487,0x0C4BEE8B,0x0C4DE909,0x0C4EA029,0x0C4F9B3F,0x0C510109,0x0C514159,
  0x0C517E09,0x0C53B709,0x0C541544,0x0C54A567,0x0C54B95E,0x0C599C45,0x0C6046A6,0x0C60762D,0x0C61CF8B,0x0C659A65,
  0x0C67433F,0x0C68031A,0x0C6AC409,0x0C6F8B09,0x0C704382,0x0C704A3F,0x0C715D7A,0x0C716549,0x0C722C87,0x0C727403,
  0x0C72D99E,0x0C72FB1A,0x0C73297C,0x0C74C209,0x0C75BD1A,0x0C75D23B,0x0C771A09,0x0C7A1544,0x0C7BC81A,0x0C7C285E,
  0x0C7DB049,0x0C7E2431,0x0C7FB21B,0x0C802F58,0x0C806387,0x0C812645,0x0C826887,0x0C83063F,0x0C839A3F,0x0C84083F,
  0x0C847316,0x0C84DC2D,0x0C850989,0x0C85251A,0x0C85E109,0x0C861045,0x0C88325E,0x0C89107A,0x0C8B7D95,0x0C8B9529,
  0x0C8BA23F,0x0C8BFD44,0x0C8DCA7A,0x0C8DDB1A,0x0C8E290A,0x0C8FFF3F,0x0C9043A4,0x0C919244,0x0C938F62,0x0C93A5A2,
  0x0C93FD07,0x0C96BF3F,0x0C96E62D,0x0C975F37,0x0C98389C,0x0C9A3C44,0x0C9AAC1A,0x0C9D9202,0x0CA3B209,0x0CA64C25,
  0x0CA8A77A,0x0CAC8A79,0x0CAE3944,0x0CAE5F7F,0x0CAE7D8B,0x0CAF311A,0x0CB2B78B,0x0CB3197A,0x0CB5273F,0x0CB5B33F,
  0x0CB6D21F,0x0CB7711B,0x0CB7873F,0x0CB7893E,0x0CB78E3F,0x0CB7EC3F,0x0CB81529,0x0CB8E872,0x0CB9833E,0x0CBC9F09,
  0x0CBD7562,0x0CBEF13F,0x0CC41334,0x0CC47A84,0x0CC56C09,0x0CC66A5E,0x0CC6CC3F,0x0CC6FD9C,0x0CC763A2,0x0CC98A44,
  0x0CCB8549,0x0CCC5D09,0x0CCE6B09,0x0CD0F81A,0x0CD29244,0x0CD5D31A,0x0CD6BD3F,0x0CD74609,0x0CD9961A,0x0CDBEA09,
  0x0CDC7E29,0x0CDC9107,0x0CDD2444,0x0CDDEF5E,0x0CDFA47A,0x0CE0DC7A,0x0CE44109,0x0CE4A03F,0x0CE5A109,0x0CE5B53F,
  0x0CE6233F,0x0CE67CA4,0x0CE72552,0x0CEA148F,0x0CEAC91B,0x0CEC808B,0x0CEC8D49,0x0CEDC89C,0x0CEE9907,0x0CEEE62D,
  0x0CEF1587,0x0CEFF67F,0x0CF3469C,0x0CF4D577,0x0CF5A41A,0x0CF8931B,0x0CFBCF09,0x0CFC183F,0x0CFE4582,0x0CFE7B93,
  0x0CFEE58B,0x10002009,0x10003B29,0x1001773F,0x10018C9C,0x1002B544,0x10050167,0x1005B11B,0x1005CA1A,0x1005E15E,
  0x10061C29,0x10064579,0x1006ED1A,0x1007B67A,0x10082C8B,0x1008B12D,0x1009F907,0x100BA944,0x100C6B5C,0x100D7F5C,
  0x100D8C3F,0x100E7E45,0x1010819E,0x1012D09E,0x1012FB3B,0x10133193,0x1016B162,0x101B543F,0x101C0C09,0x101D6E37,
  0x101DC07A,0x101F7437,0x1020BA29,0x1024073F,0x10251347,0x1027F587,0x10295909,0x1029AB7A,0x102AB39C,0x102B1C49,
  0x102B417A,0x102BAA79,0x102C6B00,0x102C8D53,0x102E0044,0x102EAF8B,0x102F6B52,0x102FCA09,0x10302509,0x1030477A,
  0x10321D3F,0x10322C58,0x10327E3F,0x1033BF93,0x1036AA93,0x1039177A,0x10394E3C,0x1039E945,0x103B543F,0x103B597A,
  0x103C599E,0x103D1C44,0x103F449C,0x1040F309,0x10417F09,0x10421009,0x1044003F,0x1047385E,0x1047803F,0x10490E3F,
  0x104A7D44,0x104B4656,0x104E8931,0x104F5837,0x104FA882,0x1050727C,0x10510744,0x1051723F,0x1051DB29,0x10521C29,
  0x1052BD3F,0x1056111B,0x1057251A,0x10593276,0x105A178D,0x105A9587,0x105DDC3F,0x105F491A,0x105FAD44,0x10604B37,
  0x1062D093,0x1062E537,0x1062EB1F,0x1063C84B,0x10653022,0x10665014,0x1067A33F,0x1068380F,0x10683F47,0x106FD92D,
  0x1071003F,0x1071B39F,0x1071FA62,0x10746F57,0x1077B17A,0x107A2A52,0x107B4402,0x107BCE5E,0x107BEF9F,0x107C6102,
  0x107D1A22,0x107DC809,0x1082D7A4,0x10868C1B,0x1086F43F,0x1088D33F,0x1089FB7A,0x108A7B5E,0x108CCF1A,0x108EE07A,
  0x108FFE3F,0x1091A829,0x1091D144,0x1092667A,0x10932733,0x1093971B,0x1093E909,0x1094974C,0x1094BB09,0x1094EF3F,
  0x10961D59,0x10969307,0x1096C61A,0x1097BD29,0x10981922,0x1098265E,0x10983622,0x1098C358,0x109ABA44,0x109ADD09,
  0x109C706B,0x109D7A3F,0x109E6B09,0x109F4109,0x10A1DA09,0x10A2D309,0x10A30F3F,0x10A4C909,0x10A4DA3F,0x10A51D44,
  0x10A5D058,0x10A79393,0x10A8291A,0x10A85B29,0x10A87944,0x10ABC97A,0x10AC643F,0x10AE6007,0x10B1DF2D,0x10B1F83F,
  0x10B3C61A,0x10B3D51A,0x10B3D61A,0x10B41D29,0x10B58809,0x10B67637,0x10B9C409,0x10BC363F,0x10BC97A6,0x10BD181A,
  0x10BD3A09,0x10BD4314,0x10BDA329,0x10BEF51F,0x10BF4802,0x10BF6707,0x10C1723F,0x10C1979C,0x10C25A93,0x10C37B02,
  0x10C3AB3F,0x10C4CA40,0x10C59549,0x10C5FA9F,0x10C61F3F,0x10C6FC31,0x10C73552,0x10CABF8B,0x10CB3359,0x10CD543F,
  0x10CE0207,0x10CEA98B,0x10CEE909,0x10CF0F09,0x10D07A00,0x10D0AB9E,0x10D38A7A,0x10D5427A,0x10D5618D,0x10D6577E,
  0x10D7B079,0x10D9A234,0x10DA435C,0x10DA493F,0x10DA6309,0x10DBA28B,0x10DDB109,0x10DFFC7E,0x10E1771B,0x10E18E8E,
  0x10E2C909,0x10E3761A,0x10E4C27A,0x10E66B46,0x10E6761A,0x10E77A78,0x10E7C637,0x10E8785E,0x10E9533F,0x10EA591A,
  0x10EC817A,0x10EDC859,0x10F00544,0x10F06877,0x10F1F247,0x10F3111A,0x10F605A4,0x10F60A44,0x10F681A6,0x10F9201A,
  0x10F96F47,0x10F9EE5E,0x10FC333F,0x10FEED87,0x10FFE033,0x14007D9E,0x1401527A,0x1402EC37,0x1403383F,0x14049809,
  0x14058949,0x14080829,0x1409B49E,0x1409DC3F,0x140AC507,0x140B9E7A,0x140F425E,0x140FA672,0x14109F09,0x14130B31,
  0x1413330F,0x1413FB3F,0x14147D09,0x14169D1A,0x1418265E,0x14187722,0x1418C344,0x1419231A,0x141A9709,0x141AA349,
  0x141BA009,0x141F787A,0x1420049E,0x14205E09,0x14223B34,0x1422DBA2,0x14230A3F,0x1423F217,0x1423F317,0x14272014,
  0x14287609,0x142B2F29,0x142D272D,0x142D417F,0x142D4D09,0x142E433C,0x142E5E7C,0x1430043F,0x1430C649,0x1432D17A,
  0x14335C29,0x1433759F,0x1435B709,0x1436055E,0x14360E9F,0x1436C649,0x1438FA49,0x143A9A2D,0x143B513F,0x143CC33F,
  0x143E605E,0x143EBF9E,0x143EC244,0x143FA682,0x1441463D,0x1442FC8B,0x1446583F,0x14472D62,0x1449203F,0x1449C53F,
  0x1449D49C,0x1449E07A,0x144F8A44,0x144FF059,0x1450517D,0x1451203F,0x1455943F,0x1455B95E,0x14563A3F,0x14568E7A,
  0x14579039,0x14579F3F,0x1458D037,0x1459C05C,0x145A0509,0x145A412D,0x145AFC4B,0x145BD11B,0x145CDA62,0x145E6962,
  0x145EBC3F,0x145F943F,0x1460809E,0x1460CB09,0x1461A43E,0x14639329,0x14656A3F,0x146B9A9E,0x14755B44,0x14759087,
  0x14764937,0x1477403F,0x14783061,0x147AE409,0x147BAC5E,0x147D057C,0x147DC558,0x147DDA09,0x147E1937,0x147F0F8B,
  0x147F6747,0x147FCE09,0x1484731A,0x14850909,0x14857F44,0x14869287,0x14876A09,0x1488E609,0x1489CB3F,0x1489FD7A,
  0x148C4A3F,0x148F2131,0x148F7909,0x148FC609,0x14907A9C,0x14913807,0x1491824A,0x14946C09,0x1495CE09,0x1496E57A,
  0x14987709,0x14987D93,0x14993E9C,0x1499E209,0x149A1052,0x149AA33F,0x149BF362,0x149CEF8B,0x149D093F,0x149D9909,
  0x149DB02D,0x149ECF22,0x149F3C7A,0x149F431A,0x149FE849,0x14A07D51,0x14A0F83F,0x14A2A01A,0x14A32F3F,0x14A3647A,
  0x14A3B43F,0x14A51A3F,0x14A6B97A,0x14A78B20,0x14AB023F,0x14ABC544,0x14ABEC37,0x14ABF01B,0x14AC602D,0x14B31F22,
  0x14B3A145,0x14B4577F,0x14B4847A,0x14B5CD4B,0x14B65309,0x14B7F893,0x14B9033F,0x14B9683F,0x14BB6E7A,0x14BBCC8B,
  0x14BC681A,0x14BD6109,0x14C03E1B,0x14C1265E,0x14C14E34,0x14C19F29,0x14C21309,0x14C67D95,0x14C69762,0x14C7C49F,
  0x14C88B09,0x14C91347,0x14CA569E,0x14CB1937,0x14CB6552,0x14CC2087,0x14CCE795,0x14CF9287,0x14CFE21B,0x14D00D09,
  0x14D11F3F,0x14D1693F,0x14D19E09,0x14D1D43F,0x14D4240F,0x14D4FE1B,0x14D55C09,0x14D64D1F,0x14D86487,0x14D8819C,
  0x14DAB93F,0x14DAE902,0x14DD9CA6,0x14DDA902,0x14DE393F,0x14E01D7A,0x14E1C97F,0x14E22A1A,0x14E6E487,0x14EB083F,
  0x14EBB687,0x14F28709,0x14F42A7A,0x14F65A9C,0x14F6D844,0x14FB703F,0x14FEB522,0x18002D82,0x1800DB2B,0x1801F19C,
  0x18022D3F,0x1802AEA6,0x18037322,0x180403A6,0x1804ED8B,0x1806FF04,0x180B1B07,0x180BD03F,0x180C7A79,0x180CAC19,
  0x180DF97F,0x180F761F,0x18132D9E,0x1814565E,0x1814AE5E,0x1814F48B,0x1816C97A,0x1819D67A,0x181DEA44,0x181E7879,
  0x181EB07A,0x18203209,0x1820D51B,0x1821957A,0x18227E7A,0x18264944,0x1826547A,0x1826667A,0x182A573F,0x182A7B5D,
  0x182AD345,0x182C658B,0x18300C3C,0x1831BF02,0x1832DE09,0x1833863F,0x18339D1A,0x18345109,0x1834AF46,0x1835D11B,
  0x183A2D7A,0x183CB73F,0x183D5E3F,0x183DA244,0x183EEF09,0x183F477A,0x183F7009,0x1841C353,0x1844E69E,0x1845168B,
  0x1846177A,0x18473D2E,0x1848BE07,0x1848CA58,0x184A5309,0x184B0D77,0x184E035E,0x184E167A,0x184ECB7A,0x184F322D,
  0x1853455E,0x1854CF7A,0x18550F1A,0x1855E309,0x1856443F,0x18568044,0x1856C309,0x1858800A,0x1859331A,0x1859369C,
  0x1859F51A,0x185A5822,0x185B005E,0x185BB37A,0x185E0B9E,0x185E0F44,0x185F2749,0x18602437,0x1860410A,0x18622C79,
  0x1862E48B,0x18647237,0x18659009,0x1866DA22,0x1867B07A,0x18686A9E,0x1868CB3B,0x18690A7F,0x18694587,0x1869D47A,
  0x1869D88D,0x186A8179,0x186FA789,0x18703B3F,0x18742E07,0x18797C2F,0x1879FD9E,0x187A3B37,0x187A3E7F,0x187C0B77,
  0x187EB909,0x187F8874,0x1880253B,0x1880901A,0x18810E09,0x18828C0A,0x1883317A,0x1883BF0A,0x1886AC5E,0x1886C35E,
  0x1887409C,0x18879638,0x1889473C,0x18895B7A,0x188B0E29,0x188B451A,0x188B9D1A,0x189088A2,0x1890D879,0x18934144,
  0x18937F00,0x1893D78B,0x1894A399,0x189C271B,0x189C5D1A,0x189E2C3F,0x189E2D05,0x189EFC09,0x18A08409,0x18A5FF0A,
  0x18A6F787,0x18A7F139,0x18A90537,0x18A99B22,0x18A9EDA2,0x18AA0F3F,0x18AB1D7A,0x18ACC286,0x18AEBB7E,0x18AF6109,
  0x18AF8F09,0x18B0A49E,0x18B43035,0x18B6573F,0x18B81F1B,0x18B83D7A,0x18B84209,0x18B90516,0x18BB1C3F,0x18BB413F,
  0x18BFB37A,0x18C0073F,0x18C04D33,0x18C08617,0x18C29348,0x18C3005E,0x18C58A3F,0x18CAA79E,0x18CC1844,0x18CE947A,
  0x18CF243F,0x18CF5E4B,0x18D0C562,0x18D2763F,0x18D3CF37,0x18D6C787,0x18D6DD3F,0x18D71762,0x18D98F3F,0x18DB8837,
  0x18DBF222,0x18DC127F,0x18DE508D,0x18DED73F,0x18E2155E,0x18E29FA6,0x18E2C27A,0x18E4F31A,0x18E67109,0x18E7281A,
  0x18E777A6,0x18E7B009,0x18E7F409,0x18E8298F,0x18E8EC78,0x18E91D3F,0x18EE6909,0x18EF631A,0x18EFC07C,0x18F0E49C,
  0x18F1D809,0x18F22C87,0x18F46A2D,0x18F64309,0x18F9351A,0x18FAB709,0x18FB7B22,0x18FD7455,0x18FE3429,0x18FF0F44,
  0x1C021962,0x1C046059,0x1C08C147,0x1C0B8B8F,0x1C0D7D09,0x1C0EAF3F,0x1C0EC209,0x1C112FA6,0x1C12B007,0x1C13863F,
  0x1C13FA3F,0x1C14481B,0x1C151F3F,0x1C17D31A,0x1C1AC009,0x1C1ADF52,0x1C1B0D33,0x1C1B681B,0x1C1BB544,0x1C1D673F,
  0x1C1D861A,0x1C1DD309,0x1C1FF13F,0x1C20DB3F,0x1C22261A,0x1C232C7A,0x1C24CD0E,0x1C25759C,0x1C27049E,0x1C28AF37,
  0x1C290429,0x1C2A8B5E,0x1C2AB09C,0x1C300337,0x1C32AC3F,0x1C34F17F,0x1C35767A,0x1C36BB09,0x1C3A6077,0x1C3ADE7A,
  0x1C3B625E,0x1C3BF387,0x1C3C7809,0x1C3CD43F,0x1C3D2F3F,0x1C3E842D,0x1C402422,0x1C427D62,0x1C42C23F,0x1C43633F,
  0x1C441987,0x1C45865D,0x1C45938B,0x1C472F3F,0x1C48CE62,0x1C4BD60F,0x1C4D6607,0x1C4D7044,0x1C53F934,0x1C56FE49,
  0x1C57DC09,0x1C599B3F,0x1C5A3E7A,0x1C5A6B69,0x1C5CF209,0x1C5F2B1F,0x1C61B487,0x1C61BF09,0x1C627E3F,0x1C62B87A,
  0x1C63498B,0x1C646529,0x1C64F049,0x1C659D4B,0x1C666D2D,0x1C66AA7A,0x1C674A9E,0x1C67583F,0x1C692029,0x1C69323C,
  0x1C6A1B8F,0x1C6A7609,0x1C6A7A1A,0x1C6F6533,0x1C702258,0x1C70553F,0x1C712509,0x1C721D22,0x1C73E23F,0x1C740D9F,
  0x1C76F27A,0x1C775409,0x1C77F662,0x1C784B16,0x1C7A43A6,0x1C7ACFA6,0x1C7B2182,0x1C7B233C,0x1C7EE51F,0x1C7F2C3F,
  0x1C84A61A,0x1C868209,0x1C869A7A,0x1C872C02,0x1C8B8429,0x1C8BEF9C,0x1C8E2A09,0x1C8E5C3F,0x1C8F0C52,0x1C8F5729,
  0x1C90FF8D,0x1C914809,0x1C918009,0x1C937C1B,0x1C93C407,0x1C98C12D,0x1C98EC37,0x1C994C58,0x1C995744,0x1C99DB3F,
  0x1C9C8C45,0x1C9D7293,0x1C9DC229,0x1C9E4609,0x1C9ECC93,0x1CA0B82D,0x1CA41008,0x1CA6813F,0x1CAA071A,0x1CABA709,
  0x1CAECB3F,0x1CAF057A,0x1CAF4A7A,0x1CAFF71F,0x1CB0440E,0x1CB09438,0x1CB3C909,0x1CB46C3F,0x1CB72C02,0x1CB7963F,
  0x1CB9C477,0x1CBA8C8B,0x1CBAB8A6,0x1CBDB91F,0x1CBFC02E,0x1CC0897F,0x1CC10C44,0x1CC1DE37,0x1CC2122C,0x1CC3AB29,
  0x1CC3EB62,0x1CC63C0A,0x1CC9923E,0x1CCCD69C,0x1CCE510F,0x1CD107A4,0x1CD11A2C,0x1CD1E01A,0x1CD21E45,0x1CD3AF47,
  0x1CDA27A6,0x1CDBD429,0x1CDDEA62,0x1CDEA71A,0x1CDF0F1A,0x1CDF528B,0x1CE20909,0x1CE2CC8B,0x1CE4CB29,0x1CE4DD88,
  0x1CE5043F,0x1CE57F7A,0x1CE5871A,0x1CE61D7A,0x1CE62B09,0x1CE6393F,0x1CE6AD3F,0x1CE6C71A,0x1CE85D1A,0x1CEA1B5E,
  0x1CEAAC9C,0x1CED6F03,0x1CF29A34,0x1CF3A387,0x1CF42B3F,0x1CF43F0A,0x1CF64C09,0x1CF8D07A,0x1CF9D509,0x1CFA6887,
  0x1CFC171A,0x1CFC2A3F,0x1CFE2B07,0x1CFFAD3F,0x2002AF58,0x20040F22,0x20048409,0x2004F33E,0x2008899E,0x2008ED3F,
  0x200B168B,0x200B740F,0x200BC51A,0x200BC73F,0x200BCF5D,0x200CC85C,0x200E0F65,0x200E2B09,0x20108A9E,0x2010B107,
  0x2013E07A,0x2014C43F,0x20158209,0x2015DE7A,0x20164252,0x2016B944,0x2016D84B,0x20174247,0x201A9409,0x201BA595,
  0x201BC945,0x201C3A5D,0x201E1D3F,0x201E8844,0x201F3B34,0x2020519E,0x2021A547,0x20235187,0x20256467,0x20256529,
  0x2025CC9C,0x2026807A,0x20283E3F,0x202B202D,0x202BC13F,0x202C0520,0x202D077A,0x202DF609,0x20311CA6,0x20326C7A,
  0x2032C609,0x20338934,0x2034629C,0x2034FB9C,0x20354379,0x20362687,0x2036D049,0x2037061A,0x2037A509,0x2037F00A,
  0x2039565E,0x203A071A,0x203A0CA2,0x203A4344,0x203AEB9E,0x203B349C,0x203B677A,0x203B69A6,0x203CAE09,0x203D661B,
  0x203DB23F,0x203DBD47,0x203F11A2,0x20406A00,0x2043A829,0x20463A09,0x20474722,0x2047B579,0x2047DA9C,0x204C0337,
  0x204C9E1A,0x204E7145,0x204E7F5C,0x204EF60F,0x20500D29,0x2050E700,0x20521D09,0x2053833F,0x20538D2D,0x20547682,
  0x2054FA3F,0x2055317A,0x20586977,0x205A1D9E,0x205D47A6,0x205E643F,0x205E975E,0x205EF77A,0x20627452,0x2064327A,
  0x2064CB62,0x20658E3F,0x20677C37,0x20689D4B,0x20698009,0x206A8A99,0x206BD5A6,0x206BE787,0x206BF43F,0x206D9A62,
  0x206E9C7A,0x206EF129,0x2072A99C,0x2073551B,0x207454A6,0x2074DDA2,0x20768F09,0x20769349,0x2078525E,0x2078CD09,
  0x2078F009,0x20791844,0x207C8F6E,0x207D7409,0x20826A62,0x2082C09C,0x20845F09,0x2087567E,0x2087EC3F,0x20881022,
  0x2089869E,0x208BD159,0x208C0A09,0x208C863F,0x2091488B,0x2091DF09,0x20933945,0x2099529C,0x209A7D79,0x209BA929,
  0x209BCD09,0x209BDD3F,0x209CB437,0x20A17107,0x20A2003F,0x20A2E409,0x20A366A6,0x20A5CB09,0x20A60C9C,0x20A6803F,
  0x20A6CD37,0x20A7167F,0x20A7663F,0x20A8B97E,0x20A8BF3F,0x20A99B52,0x20AA4B1A,0x20AB3709,0x20AB483F,0x20AB5349,
  0x20AD72A2,0x20AEB63F,0x20AF1B83,0x20B00193,0x20B7808C,0x20B82B79,0x20B86849,0x20BBBC25,0x20BBC01A,0x20BD1D44,
  0x20BEB43C,0x20BEB807,0x20BECDA2,0x20C19B44,0x20C2B03F,0x20C38F8B,0x20C6EB65,0x20C9D009,0x20CC271A,0x20CC737A,
  0x20CD398B,0x20CD6EA4,0x20CF3002,0x20CFAE1A,0x20D3907A,0x20D47607,0x20D5BF7A,0x20D5C229,0x20D6075E,0x20D7788B,
  0x20D80B45,0x20DA223F,0x20DBAB7A,0x20DBEA1A,0x20DCE687,0x20DCFD3F,0x20DE1E5E,0x20DF733F,0x20DFB934,0x20E09C5E,
  0x20E15D87,0x20E2A809,0x20E46FA6,0x20E5253F,0x20E52A5C,0x20E5641B,0x20E59B65,0x20E5A429,0x20E6DFA2,0x20E7917E,
  0x20E7C829,0x20E87409,0x20E8829E,0x20ED4745,0x20EE2809,0x20EFBD76,0x20F09434,0x20F1201A,0x20F17C3F,0x20F19E1B,
  0x20F1B28D,0x20F3079E,0x20F3751B,0x20F3A33F,0x20F44F5E,0x20F4789C,0x20F4D409,0x20F77CA6,0x20FA8509,0x20FE0007,
  0x20FF0C3F,0x2400BA3F,0x24016F3F,0x2401C71A,0x2404627E,0x24058834,0x2406AA62,0x2409357A,0x2409953F,0x240A3F7A,
  0x240A631B,0x240A640F,0x240AC429,0x240E1F3C,0x240F9B3B,0x2411459C,0x2411537A,0x2415513F,0x24161B1A,0x24166D3F,
  0x24169D1A,0x24181D7A,0x241AE63F,0x241B7A09,0x241EEB09,0x241F3A7F,0x241F4959,0x241FA03F,0x241FBE9C,0x2420C779,
  0x2421245E,0x2421AB82,0x242361A6,0x24240E09,0x2424B77A,0x2426427D,0x2426D63F,0x24273053,0x2427E53F,0x2428FD3B,
  0x24293434,0x2429B03F,0x242A041A,0x242AEA09,0x242BD674,0x242D6CA2,0x242E023F,0x242FD087,0x242FFA8C,0x2430F83F,
  0x2431543F,0x2431847D,0x2432AE3B,0x24367200,0x2436DA1A,0x24374C1A,0x243FAA3F,0x24418C44,0x2444273F,0x24456B3F,
  0x2446C849,0x2446E43F,0x24475079,0x2448453B,0x2448853F,0x244AF87F,0x244B037A,0x244B817A,0x244BF13F,0x244BFE02,
  0x244C073F,0x244CAB29,0x244CE307,0x244ECD79,0x24526A20,0x2453ED22,0x24559A09,0x24586E9E,0x24587C29,0x2459E553,
  0x245A4C8F,0x245A5F87,0x245AB57A,0x245B8372,0x245BA709,0x245BF04B,0x245CC53F,0x245D5B16,0x245D9245,0x245E4809,
  0x245EBE6C,0x245F9F3F,0x2460783F,0x2460B37A,0x2462AB29,0x2462C63F,0x2462CE37,0x2464779C,0x24649F3F,0x24651103,
  0x2468007A,0x2468B07A,0x24696887,0x2469A53F,0x246A0E37,0x246C603F,0x246C841A,0x246D1009,0x246E9622,0x246F2829,
  0x246F8C3F,0x2471211A,0x24715222,0x2471898B,0x24753A62,0x2475B362,0x2475FC9E,0x2476258B,0x2476453F,0x24767D1A,
  0x24770344,0x2477553F,0x24782365,0x2478EF5E,0x24792A77,0x2479F362,0x247D4D8B,0x247E121A,0x247E519E,0x247F2079,
  0x247F3C3F,0x24813B1A,0x2481C73F,0x2482CAA6,0x24860216,0x2491BB3F,0x24920E7A,0x24949416,0x2494CB1B,0x24952F34,
  0x2497453F,0x249E7D75,0x249EAB3F,0x249F898B,0x24A07409,0x24A16029,0x24A1861B,0x24A2E109,0x24A43C8F,0x24A4527A,
  0x24A4873F,0x24A52C3F,0x24A65E9E,0x24A7993F,0x24A87D65,0x24AB8109,0x24AECC3E,0x24B1053B,0x24B2B94B,0x24B2DE29,
  0x24B33909,0x24B5B949,0x24B6571A,0x24B6FD22,0x24BA231A,0x24BCF83F,0x24BE0537,0x24C0139E,0x24C42F69,0x24C44A9E,
  0x24C6137A,0x24C6967A,0x24C9A177,0x24CD8D58,0x24CE3307,0x24CF249C,0x24D0DF09,0x24D3379C,0x24D3F29E,0x24D53B49,
  0x24D5E41A,0x24D6607F,0x24D79C1A,0x24D7EB29,0x24D97655,0x24DA333F,0x24DA9B49,0x24DB9445,0x24DBAC3F,0x24DBED7A,
  0x24DCC329,0x24DE8A5E,0x24DEC637,0x24DEEB3F,0x24DF6A3F,0x24E2713C,0x24E29D3F,0x24E31409,0x24E4CE46,0x24E50F34,
  0x24E5AA69,0x24E85347,0x24E8CE39,0x24E9B31A,0x24E9CA3F,0x24EA9B3F,0x24EB1644,0x24EBED3F,0x24EC4A29,0x24EC990E,
  0x24EDFD7E,0x24EE5D95,0x24EE9A44,0x24F09409,0x24F0D37A,0x24F27F37,0x24F3E3A2,0x24F40A7A,0x24F5A24A,0x24F5AA7A,
  0x24F6033F,0x24F67709,0x24F68D5E,0x24FB653F,0x24FBE337,0x24FC4E45,0x24FCE57A,0x24FD524B,0x2800AF22,0x28011C9E,
  0x28022E09,0x28024409,0x2802D87A,0x2803E65E,0x2805A529,0x2807087A,0x280AEE72,0x280B5C09,0x280C5044,0x280DFC82,
  0x280FEB47,0x28107B1F,0x2811A515,0x2811A844,0x2811EC3F,0x2812933E,0x2812D049,0x28167F9C,0x2816A852,0x2816AD44,
  0x2817093F,0x28187852,0x281DFB3F,0x28221E3F,0x2824C907,0x28255F40,0x2827BF7A,0x28285D9F,0x282B963F,0x282CB287,
  0x282CC43F,0x282D0600,0x282D7F09,0x2831523F,0x283166A6,0x2831F83F,0x2832C540,0x2833343F,0x2834A21A,0x2834FF09,
  0x28353A3F,0x2836F03F,0x28372F29,0x28373709,0x28395E7A,0x283A4D2D,0x283B821F,0x283C908B,0x283CE43F,0x283DC27A,
  0x283F6982,0x2840DD82,0x2841C63F,0x2841EC3F,0x2844F43E,0x2845AC3F,0x2847AA5E,0x2848E73F,0x2849E909,0x284B5409,
  0x284D7D9E,0x284E443F,0x2852611A,0x28534E3F,0x2854713F,0x28562F29,0x28565A2D,0x2856C13A,0x28575D09,0x2857BE3B,
  0x2859239C,0x285AEB09,0x285FDB3F,0x2863367E,0x2864B03F,0x2866E30F,0x2868477F,0x2868D23F,0x286AB809,0x286ABA09,
  0x286B3544,0x286B5C1A,0x286C079C,0x286ED43F,0x286F7F1A,0x286FB95E,0x28704E8F,0x2872C67A,0x2873F607,0x2874F55E,
  0x2876817F,0x2877779E,0x2877F109,0x287AB43F,0x287AEE1B,0x287B099E,0x287FCF44,0x28802337,0x2880885C,0x28808A3F,
  0x28826A29,0x28827C14,0x2883357A,0x2883C909,0x28848529,0x2884FA7D,0x28876147,0x2887BA87,0x288A1C45,0x288CB89E,
  0x288EEC09,0x288FF609,0x28910487,0x28920044,0x28924A37,0x2893FE1A,0x2894015C,0x28940F1A,0x28952944,0x2896B03F,
  0x28987B7A,0x289A4B83,0x289E1E8B,0x289E973F,0x289EFC79,0x289F047A,0x28A02B09,0x28A06B44,0x28A24B45,0x28A44A44,
  0x28A53FA6,0x28A6DB3F,0x28A9AE3F,0x28AC9E1A,0x28AF219E,0x28AF427A,0x28AFFD1A,0x28B20B59,0x28B2BD44,0x28B37177,
  0x28B4483F,0x28B5911A,0x28B5E88B,0x28B82945,0x28BAB57A,0x28BBED16,0x28BD8934,0x28BE43A6,0x28BE9B93,0x28C0393F,
  0x28C0DA45,0x28C13C2D,0x28C1A009,0x28C21F7A,0x28C2DD0F,0x28C53809,0x28C5C837,0x28C5D244,0x28C63F44,0x28C68E5C,
  0x28C70909,0x28C7CE1A,0x28C87A1B,0x28C87C9E,0x28CC017A,0x28CDC16F,0x28CDC42E,0x28CF515D,0x28CFDA09,0x28CFE909,
  0x28D0430F,0x28D0EA44,0x28D1279C,0x28D1AF5E,0x28D3EA3F,0x28D555A6,0x28D5B109,0x28D6EC3F,0x28DB029E,0x28DBA77F,
  0x28DCC33F,0x28DE1C7A,0x28DE6537,0x28DEA89E,0x28DEE53F,0x28DFEB44,0x28E02C09,0x28E14C09,0x28E31F9C,0x28E3474B,
  0x28E34E3F,0x28E5B03F,0x28E6A97A,0x28E7CF09,0x28E98E56,0x28EA0B52,0x28EA2D09,0x28EC22A2,0x28EC9509,0x28EC9A8B,
  0x28ED6A09,0x28EDE000,0x28EE5287,0x28EF0107,0x28F03309,0x28F07609,0x28F10E22,0x28F5D11B,0x28FAA0A6,0x28FBAE3F,
  0x28FF3C09,0x28FF3E9E,0x28FFB28C,0x2C00AB1B,0x2C01B51A,0x2C07863F,0x2C08237C,0x2C088C40,0x2C08B43F,0x2C0B979C,
  0x2C0BAB3F,0x2C0BE91A,0x2C0C887F,0x2C0D273F,0x2C0DA744,0x2C0DCF9C,0x2C0E3D7A,0x2C10C15D,0x2C11657F,0x2C15BF7A,
  0x2C15D93F,0x2C171949,0x2C180909,0x2C195C9C,0x2C1A013F,0x2C1A051A,0x2C1CF709,0x2C1DB81B,0x2C1DBB8D,0x2C1F2309,
  0x2C200B09,0x2C20803F,0x2C213145,0x2C217245,0x2C233A37,0x2C261750,0x2C26C59E,0x2C27683F,0x2C27D737,0x2C299752,
  0x2C2B8679,0x2C2BDBA2,0x2C2BF947,0x2C2FF4A2,0x2C301A88,0x2C30335C,0x2C31241A,0x2C326A09,0x2C33111A,0x2C335844,
  0x2C336109,0x2C337A2D,0x2C36F23F,0x2C36F81A,0x2C37C539,0x2C399679,0x2C3A913F,0x2C3AB13F,0x2C3AE829,0x2C3AFD03,
  0x2C3B700F,0x2C3ECF1A,0x2C3F0B1A,0x2C3F381A,0x2C40537A,0x2C413837,0x2C41A115,0x2C44017A,0x2C44FD37,0x2C4881A6,
  0x2C4C1545,0x2C4CC658,0x2C4D5402,0x2C4F521A,0x2C52AF3F,0x2C539D07,0x2C542D1A,0x2C549152,0x2C54CF47,0x2C55D33F,
  0x2C56DC02,0x2C572C05,0x2C57411A,0x2C57CE09,0x2C584F1B,0x2C58B937,0x2C58E83F,0x2C59170A,0x2C598A47,0x2C59E537,
  0x2C5A055E,0x2C5A0F1A,0x2C5BB862,0x2C5D3462,0x2C5D9377,0x2C600C6E,0x2C61F609,0x2C63A13F,0x2C641F95,0x2C658D1A,
  0x2C693E3F,0x2C6B7D8B,0x2C6BF545,0x2C6DC144,0x2C6E8544,0x2C6F375E,0x2C6FC92D,0x2C704F9E,0x2C71FF07,0x2C73A01A,
  0x2C760009,0x2C768A37,0x2C780E3F,0x2C79BE87,0x2C79D779,0x2C7BA044,0x2C7CF209,0x2C7E811B,0x2C81582D,0x2C81BF09,
  0x2C821709,0x2C86D21A,0x2C8A7238,0x2C8DB144,0x2C91AB03,0x2C93FB7C,0x2C94523F,0x2C952009,0x2C95691B,0x2C957F9E,
  0x2C97B13F,0x2C97ED82,0x2C98112D,0x2C99241B,0x2C99757A,0x2C9C582D,0x2C9D1E3F,0x2C9D65A6,0x2C9E0082,0x2C9E5F1B,
  0x2C9EFC19,0x2CA0423F,0x2CA17D1B,0x2CA2E51A,0x2CA59C3B,0x2CA7748B,0x2CA7973F,0x2CA79E3F,0x2CA7EF63,0x2CA9F062,
  0x2CAA8E9B,0x2CAB003F,0x2CAB338B,0x2CAB4677,0x2CABA41A,0x2CABEB1A,0x2CAE2B7A,0x2CAE462D,0x2CB05D5C,0x2CB3013E,
  0x2CB43A09,0x2CB4718D,0x2CB68F3F,0x2CB6C29E,0x2CB7A13F,0x2CBABA7A,0x2CBC8709,0x2CBCBB29,0x2CBE0809,0x2CC1F45E,
  0x2CC25309,0x2CC5463F,0x2CC5D377,0x2CC81B55,0x2CC8F53F,0x2CCA1609,0x2CCA7514,0x2CCC155E,0x2CCC4482,0x2CCF583F,
  0x2CCF676F,0x2CD02D1A,0x2CD05A4B,0x2CD0669C,0x2CD1C658,0x2CD2E75E,0x2CD3AD8B,0x2CD4442F,0x2CDA467A,0x2CDB0744,
  0x2CDCD70F,0x2CDF6809,0x2CE03286,0x2CE2D93F,0x2CE38E1A,0x2CE41279,0x2CE5BD8F,0x2CE64D53,0x2CE6CC77,0x2CE847A2,
  0x2CEA7F22,0x2CEADC0E,0x2CEAFC44,0x2CEB663F,0x2CECA63F,0x2CED893F,0x2CEDB03F,0x2CF05D4D,0x2CF06A3F,0x2CF0A209,
  0x2CF0EE09,0x2CF1BB9E,0x2CF2953F,0x2CF2A579,0x2CF43229,0x2CF7F17B,0x2CF8141A,0x2CF89B1A,0x2CFB0F79,0x2CFBD23F,
  0x2CFC8B62,0x2CFDA102,0x2CFDAB57,0x2CFE4F9C,0x2CFE8B51,0x2CFEE23C,0x2CFFEEA6,0x3000FC5E,0x3001AF1A,0x3003C82D,
  0x30050544,0x30055C18,0x3005C83F,0x30074D7A,0x3007EB9C,0x30091609,0x3009C049,0x300C239E,0x300D4352,0x300E4309,
  0x300EB847,0x300ED52D,0x3010B34B,0x3010E409,0x3013897E,0x30138B37,0x3015779F,0x30169D4F,0x3017C882,0x3019667A,
  0x3019843F,0x301ABA62,0x301C2237,0x301F489E,0x3023034A,0x3023645E,0x30243244,0x30247879,0x3024A937,0x30292BA2,
  0x30294B3F,0x302F1E7E,0x3030D08B,0x3030F929,0x303422A2,0x3034DB47,0x3034F693,0x3035AD09,0x3035C53F,0x3037A61A,
  0x3037B33F,0x3038555E,0x30392682,0x303A4AA2,0x303A6444,0x303B491A,0x303B7C09,0x303EA744,0x303FBB37,0x3040749E,
  0x3041DBA6,0x3042409E,0x3045118B,0x3045963F,0x30469A5C,0x30487D8D,0x30499E3F,0x304B0749,0x304C7E65,0x304D1F07,
  0x304E1B3F,0x304F0062,0x3050CE9C,0x30522353,0x3052CB4B,0x30560F33,0x30571409,0x30578EA2,0x3058EB9E,0x3059B752,
  0x305A3A02,0x3060231B,0x3061A23F,0x3062227A,0x30636B09,0x3063EA45,0x3065EC99,0x3066D03F,0x3067A179,0x30689387,
  0x306A4F76,0x306A857A,0x306DF962,0x3074677A,0x3074963F,0x30751282,0x30766F47,0x3076F529,0x307A053F,0x307AD209,
  0x307C4A3F,0x307C5E45,0x307F1062,0x30821609,0x30839829,0x3083D249,0x30845462,0x3085A902,0x3087303F,0x3087D977,
  0x30894A44,0x3089A63F,0x3089EC5D,0x308AF73F,0x308BB21A,0x308D9937,0x308DD43F,0x308ECF3F,0x30904809,0x3090AB09,
  0x30918F93,0x3093BC79,0x309435A6,0x3096103F,0x30963B3F,0x3096FB7A,0x3099359E,0x309C234D,0x309E623F,0x30A03309,
  0x30A1FA3F,0x30A2C23F,0x30A30F3F,0x30A7F509,0x30A8DB82,0x30A9983F,0x30A9DE47,0x30AAE43F,0x30AB6A7A,0x30AEA429,
  0x30AF7E8B,0x30AFCEA6,0x30B1B50A,0x30B23753,0x30B49E87,0x30B4B847,0x30B5C287,0x30B64F45,0x30B8517E,0x30B9309E,
  0x30BB7D63,0x30BD139F,0x30BE3B56,0x30C0AE09,0x30C50F3F,0x30C59902,0x30C6AB9E,0x30C6F729,0x30C7AE7A,0x30C92229,
  0x30C9AB2D,0x30C9CC7A,0x30CBF87A,0x30CC219E,0x30CDA77A,0x30D04222,0x30D16B4B,0x30D17E3F,0x30D32DA0,0x30D3869E,
  0x30D4E23F,0x30D53E09,0x30D5877A,0x30D6C97A,0x30D7A109,0x30D87509,0x30D9D909,0x30DCE79E,0x30DDAA20,0x30DE4B87,
  0x30DE527A,0x30E04434,0x30E04F09,0x30E17137,0x30E22609,0x30E2838B,0x30E37A44,0x30E3963F,0x30E3A444,0x30E4D83F,
  0x30E4DB1A,0x30E7BC62,0x30E8B929,0x30E98E3F,0x30EB153F,0x30EDA029,0x30F02814,0x30F31D9E,0x30F3353F,0x30F60079,
  0x30F65D37,0x30F6EF44,0x30F70D1A,0x30F7722D,0x30F7C509,0x30F9ED82,0x30FB107F,0x30FBB83F,0x30FC6887,0x30FC8C93,
  0x30FCEB47,0x30FD3834,0x30FD653F,0x30FE315E,0x30FE6C09,0x30FEFA1A,0x30FFFD3F,0x3400A33F,0x34028644,0x34029C1F,
  0x34033D37,0x3403DE8B,0x340557A6,0x3408041F,0x3408BC09,0x3408E18B,0x3409623B,0x3409E93A,0x340A331F,0x340A983F,
  0x340AFF3C,0x340E2209,0x34105D8B,0x3410BE09,0x3410D03F,0x3410F47F,0x34129809,0x3412F93F,0x3413E844,0x34145F7A,
  0x3414B58B,0x3415138B,0x341530A6,0x34159377,0x34159E09,0x3417DD7C,0x3417EB22,0x34194D0A,0x341B2D1A,0x341CF09C,
  0x341E643F,0x341E6B3F,0x341FE41B,0x3420E377,0x3423872D,0x34238EA2,0x3423BA7A,0x34243E9E,0x3425B47F,0x3425BE07,
  0x3426013F,0x34284009,0x34286545,0x3429123F,0x3429EF39,0x342AF18B,0x342B6E09,0x342B700D,0x342CC41C,0x342D0D7A,
  0x342D0F9E,0x342EB63F,0x342EB744,0x342FBD5D,0x3431117A,0x34317F65,0x34318F09,0x3431C403,0x3432E665,0x3436383F,
  0x34363B09,0x3436549E,0x3437599E,0x3438B740,0x34391634,0x3439329C,0x343A2037,0x343C3059,0x343DA93F,0x343EA474,
  0x3440867F,0x34415D44,0x34426209,0x3446EC3F,0x34479A62,0x3448ED22,0x34495B79,0x344A1B9E,0x344A863E,0x344B509E,
  0x344DEA9E,0x344DF747,0x344EE23F,0x34518086,0x3451843F,0x3451C909,0x3453D279,0x3454EF1A,0x3456FE1A,0x3458403F,
  0x34588A1A,0x345A067D,0x345A604D,0x345BBB53,0x345D9E79,0x345DA81A,0x345E0876,0x345F4529,0x3460F987,0x3462881A,
  0x3462B472,0x3464A937,0x3466793F,0x34669109,0x3468952D,0x3468B58B,0x3469879E,0x346AC23F,0x346B4679,0x346BD33F,
  0x346E683F,0x346F240F,0x346F3F2D,0x346F901A,0x3470691A,0x3471463F,0x34732D1A,0x34735A22,0x3478399E,0x3479163F,
  0x3479DF22,0x347A601B,0x347C2509,0x347D5345,0x347DF644,0x347E003F,0x347E395E,0x347E5C81,0x3480B39C,0x3481C403,
  0x34829609,0x3482C57A,0x3483D53F,0x3484E48B,0x34851829,0x34865D29,0x3486DA3E,0x3488181A,0x34885D4C,0x348A1237,
  0x348A3B3F,0x348A7B7A,0x348AAE79,0x348C5E09,0x348D137F,0x348F2777,0x3490EA58,0x34936F45,0x34945429,0x3496713F,
  0x34967287,0x3496779E,0x3497F602,0x34987A29,0x3498B55C,0x3499716E,0x349F7B19,0x34A1373F,0x34A2A23F,0x34A39509,
  0x34A84E1A,0x34A8A03F,0x34A8EB09,0x34AA8B7A,0x34AA995E,0x34AB3709,0x34AB9529,0x34AC2F9E,0x34AF2C5D,0x34AFB307,
  0x34B12687,0x34B1EB09,0x34B1F78B,0x34B20A3F,0x34B3543F,0x34B47229,0x34B7DA29,0x34B8831A,0x34B98D9C,0x34BB2649,
  0x34BC5EA2,0x34BCC387,0x34BDC81A,0x34BDFA1A,0x34BE007A,0x34C05909,0x34C2327A,0x34C38609,0x34C3AC7A,0x34C3FD1A,
  0x34C4598B,0x34C51537,0x34C6DD25,0x34C7E934,0x34C8035E,0x34C93429,0x34C93D44,0x34CDB029,0x34CDBE3F,0x34CE009C,
  0x34CE695E,0x34CFF644,0x34D27007,0x34D50932,0x34D6933F,0x34D86817,0x34DAA109,0x34DAB79E,0x34DB9C79,0x34DBFD1A,
  0x34DDCC34,0x34DE1A44,0x34DE349E,0x34E0CF9E,0x34E12D44,0x34E1A903,0x34E1D759,0x34E2FD09,0x34E38032,0x34E3FB7A,
  0x34E6AD44,0x34E6D722,0x34E6E647,0x34E89487,0x34E8CB09,0x34E911A6,0x34ED1B1A,0x34EE1609,0x34EFD73F,0x34F0159C,
  0x34F0437A,0x34F0847A,0x34F39A44,0x34F5D73F,0x34F62D7D,0x34F64B44,0x34F68D09,0x34F6D265,0x34F71687,0x34F8DD09,
  0x34F8E71A,0x34FA1C9C,0x34FA9F77,0x34FCB937,0x34FCEF47,0x34FD6A09,0x34FD7044,0x34FE7709,0x34FE9E2F,0x34FFF33F,
  0x38002544,0x3801957A,0x3802DE7C,0x38048409,0x3806E60A,0x3809FB09,0x380A947A,0x380B3C8B,0x380B407A,0x380E4D1A,
  0x380F4A09,0x380FAD3F,0x3810D503,0x3810F037,0x38142822,0x3814A147,0x38165A9E,0x3816B337,0x3816D17A,0x3817B179,
  0x3817C337,0x3817E193,0x38182B29,0x38184C82,0x38186844,0x38192F5E,0x381A5228,0x381C1A1A,0x381F8D8D,0x3820283F,
  0x3820561A,0x38218753,0x3821C737,0x3822E237,0x3822F43F,0x38256B52,0x38265686,0x3828359E,0x38295A62,0x382C4A02,
  0x382CE58D,0x382DD17A,0x382DE87A,0x382FB053,0x3830F947,0x38327A55,0x3833C552,0x3835FB79,0x38378B3F,0x38384BA6,
  0x38396C3F,0x38398F7F,0x3839CDA6,0x3839DD5E,0x383E5129,0x383FB393,0x383FE83F,0x38420B81,0x38437D1C,0x3844BE29,
  0x38453B77,0x3845543A,0x3846089E,0x3847BC3F,0x38484C09,0x384A807A,0x384B247E,0x384C4F3F,0x384C901B,0x384DD23F,
  0x384E568B,0x384F4945,0x384FF00F,0x38521A5E,0x3852473F,0x38539C09,0x38549B9E,0x38563D52,0x3859F92D,0x385B447F,
  0x385CFB7F,0x385F661A,0x38607767,0x38623309,0x3863BB37,0x3865043E,0x3865B209,0x3866F009,0x38689344,0x3868A47A,
  0x386A777A,0x386BBB1B,0x386DED45,0x386E889E,0x386EA2A6,0x386EB23F,0x386F6B62,0x386FF407,0x38700C1B,0x3870355D,
  0x3870F23F,0x3871DE09,0x38736E3F,0x38786282,0x387A0E44,0x387C768E,0x387F8B09,0x3880DF49,0x3881D78B,0x38834587,
  0x3884791A,0x3886F734,0x3887D544,0x38881E3F,0x3888710E,0x3888A409,0x38892C09,0x388A067A,0x388ABE62,0x388B5934,
  0x388C5047,0x388CEF7A,0x388F307A,0x3890523F,0x3890A51A,0x3890AF9E,0x3891489E,0x3891B71A,0x38946172,0x3894967A,
  0x3894ED5C,0x3898E93F,0x389AF67A,0x389CB209,0x389D9228,0x389E4C37,0x389E809E,0x38A0675E,0x38A44B3F,0x38A4ED9C,
  0x38A5C98D,0x38A65979,0x38AA091A,0x38AA209E,0x38AA3C7A,0x38AB418B,0x38AF2920,0x38AFD72F,0x38B1DB2D,0x38B3F73F,
  0x38B4D314,0x38B54D09,0x38B72599,0x38B9AF59,0x38B9B253,0x38BAB017,0x38BAF844,0x38BC013F,0x38BD7A37,0x38C0EA2C,
  0x38C1ED9C,0x38C43A09,0x38C6BD9C,0x38C6CE5D,0x38C85C1A,0x38C98609,0x38C9B19E,0x38CA8437,0x38CADA09,0x38D09C3F,
  0x38D2698B,0x38D40B7A,0x38D54702,0x38D57A2D,0x38D82F9E,0x38DEAD44,0x38E08E56,0x38E13D09,0x38E1AA9E,0x38E1F479,
  0x38E2C48B,0x38E2DD9E,0x38E39F49,0x38E56362,0x38E60A9C,0x38E7D838,0x38EAA737,0x38EADD45,0x38EB473F,0x38EC0749,
  0x38EC0D09,0x38ECE47A,0x38ED181A,0x38EEC434,0x38F0C84C,0x38F18F88,0x38F1953F,0x38F20D45,0x38F23E52,0x38F25D25,
  0x38F5543C,0x38F6CF9E,0x38F73D07,0x38F7F13F,0x38F85E40,0x38F8893F,0x38F9D309,0x38F9F531,0x38FB143F,0x38FC343F,
  0x38FC9844,0x38FDF572,0x38FDF81A,0x38FF3677,0x38FF5922,0x3C01EF82,0x3C04611B,0x3C05187A,0x3C058E3F,0x3C063009,
  0x3C06A787,0x3C075409,0x3C077182,0x3C07D709,0x3C08CD45,0x3C08F61A,0x3C0A7A7A,0x3C0AF32D,0x3C0B598D,0x3C0D0D29,
  0x3C0E231A,0x3C0F0229,0x3C135A9C,0x3C13BB3F,0x3C13CC1A,0x3C155A5E,0x3C15C209,0x3C15FB3F,0x3C164039,0x3C171079,
  0x3C189F5E,0x3C195E7A,0x3C1A655E,0x3C1BF83B,0x3C1E041F,0x3C1EB509,0x3C1F52A2,0x3C209353,0x3C20F67A,0x3C219C44,
  0x3C22FB09,0x3C240A3F,0x3C25D75E,0x3C25F822,0x3C26E41A,0x3C286D34,0x3C29837A,0x3C2AF418,0x3C2C3022,0x3C2CA69C,
  0x3C2CCD09,0x3C2D9E93,0x3C2DB78B,0x3C2EF57F,0x3C2EF909,0x3C2EFF09,0x3C306F3F,0x3C317434,0x3C318A7A,0x3C32B962,
  0x3C33321F,0x3C346409,0x3C35582D,0x3C363D5E,0x3C366A3F,0x3C36E41B,0x3C370C1A,0x3C371203,0x3C37865C,0x3C381F3F,
  0x3C38249C,0x3C38F482,0x3C39C809,0x3C3B7709,0x3C410E1A,0x3C438E1B,0x3C46A177,0x3C46D887,0x3C47113F,0x3C4A9237,
  0x3C4AC93F,0x3C4DBE09,0x3C500209,0x3C510E1A,0x3C528237,0x3C52A187,0x3C54473F,0x3C55762D,0x3C57311A,0x3C576C7A,
  0x3C583679,0x3C585D79,0x3C58C244,0x3C591E86,0x3C59C03F,0x3C5A377A,0x3C5AB434,0x3C5CC407,0x3C5CF1A2,0x3C5EC31A,
  0x3C610445,0x3C610529,0x3C62007A,0x3C62F07C,0x3C64CF87,0x3C65D13F,0x3C678C3F,0x3C6A4887,0x3C6AA744,0x3C6AD287,
  0x3C6D6661,0x3C6D8909,0x3C6F7545,0x3C6F9B9E,0x3C6FEA65,0x3C714B40,0x3C71BF29,0x3C754A1B,0x3C75DE62,0x3C76259E,
  0x3C77873F,0x3C77E62D,0x3C78433F,0x3C789587,0x3C7A8A1B,0x3C7C3F02,0x3C7D0A09,0x3C7DB18B,0x3C7F6E9C,0x3C81D879,
  0x3C82C093,0x3C837552,0x3C842729,0x3C846A87,0x3C869A3F,0x3C86D1A6,0x3C87CF6E,0x3C8A1F29,0x3C8AB045,0x3C8B7F1A,
  0x3C8BFE7A,0x3C8C9345,0x3C8D2034,0x3C90E03F,0x3C91804B,0x3C93F43F,0x3C94D545,0x3C95094B,0x3C970E99,0x3C98727C,
  0x3C9A7793,0x3C9BC63F,0x3C9BD695,0x3C9C0F44,0x3C9D563F,0x3CA0674B,0x3CA07013,0x3CA10D7A,0x3CA1613F,0x3CA2C3A6,
  0x3CA3088B,0x3CA348A6,0x3CA37E3F,0x3CA581A6,0x3CA616A6,0x3CA62F03,0x3CA6F609,0x3CA7AE9E,0x3CA80AA6,0x3CA82A37,
  0x3CA9163F,0x3CA9AB5D,0x3CA9F444,0x3CAB8E09,0x3CAFB79C,0x3CB2333F,0x3CB6B7A6,0x3CB74B93,0x3CB9223F,0x3CBBFD7A,
  0x3CBCD09E,0x3CBD3E9C,0x3CBD695E,0x3CBDC50A,0x3CBDD847,0x3CBF6009,0x3CBFD709,0x3CC03E3F,0x3CC2435E,0x3CC5C73F,
  0x3CCD3609,0x3CCD4009,0x3CCD579C,0x3CCD5D3F,0x3CCD9347,0x3CCE731A,0x3CD0F809,0x3CD92B37,0x3CDA2A9E,0x3CDC7529,
  0x3CDCBC7A,0x3CDD5709,0x3CDF1E1A,0x3CDFA91B,0x3CDFBD3F,0x3CE0028B,0x3CE0648B,0x3CE07209,0x3CE1A18E,0x3CE25529,
  0x3CE36B20,0x3CE44107,0x3CE4B08B,0x3CE62447,0x3CE8243F,0x3CE86E37,0x3CE90E29,0x3CE9F744,0x3CECEF84,0x3CEF113F,
  0x3CEF599C,0x3CEF8C20,0x3CEFA52D,0x3CF01144,0x3CF0830A,0x3CF59162,0x3CF6529E,0x3CF6923F,0x3CF72A5E,0x3CF75D9F,
  0x3CF7A47A,0x3CF8083F,0x3CF86244,0x3CF9F09E,0x3CFA0652,0x3CFA433F,0x3CFA803F,0x3CFB0209,0x3CFDFE44,0x3CFEAC1A,
  0x3CFFD83F,0x3CFFDDA6,0x3CFFE47E,0x40017A1A,0x40032659,0x4006343F,0x4006A08B,0x4006D51A,0x4008779C,0x40090C3F,
  0x4009991A,0x400AE714,0x400D101B,0x400E857A,0x400EB93F,0x400EF39E,0x400FC193,0x4011C37A,0x40123320,0x40127752,
  0x4014821A,0x4014AD3F,0x40163B7A,0x40167E02,0x40169F87,0x401C8344,0x401CD43F,0x4022D829,0x4023432E,0x4024D23F,
  0x4025C244,0x40261909,0x4026413F,0x4027A81A,0x402B501B,0x402BA182,0x402BD629,0x402CF48E,0x402E718B,0x402F5309,
  0x402F8647,0x40300409,0x4030597F,0x40313C9C,0x40331A09,0x4035E67A,0x4036B745,0x4038027F,0x403B7B3F,0x403CFC09,
  0x403DEC40,0x403F8C87,0x4040A782,0x40410D3F,0x4042441A,0x4044CE3F,0x4044F75D,0x4044FDA4,0x4045A0A6,0x4045C43F,
  0x4045DA90,0x40475EA2,0x40486E5E,0x40490F2D,0x40497CA2,0x404A039F,0x404C771B,0x404CCA29,0x404D7F09,0x404D8E3F,
  0x404E3638,0x404E9E09,0x404F423F,0x40538C47,0x4054939E,0x4055391A,0x4055825E,0x405846A6,0x4058994C,0x40592546,
  0x405B7F17,0x405BD82E,0x405CFD22,0x405D825C,0x405EF67A,0x405FC28B,0x4061864D,0x4065A379,0x4067683F,0x4067921A,
  0x406C8F09,0x406F273F,0x4070091B,0x4070F509,0x40718345,0x4074E044,0x4075C393,0x4076A93F,0x40786A49,0x40791109,
  0x4079128B,0x407A805E,0x407AA420,0x407C7D5E,0x407D0F3F,0x407F5F45,0x40827B78,0x40831D09,0x40843251,0x4086CB1F,
  0x40880549,0x4089C209,0x4089C607,0x408BF686,0x408C1F62,0x408D5C33,0x408E2C52,0x408EDF3F,0x408F9D45,0x40915129,
  0x40921A09,0x40959587,0x40984E8B,0x4098AD09,0x4099220F,0x409B215E,0x409BCD1F,0x409C2809,0x409EA445,0x409F380F,
  0x40A10857,0x40A2DB07,0x40A3CC44,0x40A44A34,0x40A53B5E,0x40A6543F,0x40A67745,0x40A6B744,0x40A6D909,0x40A6E81A,
  0x40A74617,0x40A8F037,0x40A9CF07,0x40ACBF3B,0x40AE3087,0x40B02F54,0x40B03437,0x40B07602,0x40B0FA47,0x40B15C3F,
  0x40B39509,0x40B3FA09,0x40B4CD07,0x40B4F045,0x40B5703B,0x40B5C11A,0x40B60762,0x40B6E73F,0x40B70E3F,0x40B7F31B,
  0x40B82D77,0x40B83782,0x40B89A2D,0x40B93C37,0x40BA0922,0x40BC6009,0x40BD328B,0x40C03A87,0x40C3BC3F,0x40C71109,
  0x40C72979,0x40C73C44,0x40CBA83F,0x40CBC009,0x40CD7A3C,0x40CE241A,0x40D13344,0x40D16009,0x40D28A5D,0x40D32D09,
  0x40D3AE7A,0x40D4F63E,0x40D52147,0x40D95A00,0x40DA5C09,0x40DCA53F,0x40DE247A,0x40DEAD45,0x40E1E45E,0x40E2300F,
  0x40E3D637,0x40E4C65E,0x40E64B09,0x40E99B7A,0x40EB213F,0x40EC9944,0x40ECBD44,0x40ECF87E,0x40ED0087,0x40EDCF09,
  0x40EE6D3F,0x40EEBE59,0x40EEDD3F,0x40F02F4B,0x40F0781A,0x40F20179,0x40F30858,0x40F3B08B,0x40F4075D,0x40F49F1A,
  0x40F4EC1A,0x40F52029,0x40F6BC07,0x40F8DF19,0x40F94609,0x40FAFE49,0x40FC891B,0x40FDF300,0x44001009,0x44004907,
  0x44004D3F,0x44032C44,0x4403A71A,0x44044462,0x44053F79,0x4405B83F,0x44070B34,0x4409C63F,0x4409DA09,0x440C4B3F,
  0x440CEE14,0x44103034,0x44124437,0x4413D09E,0x441404A2,0x44152479,0x44162252,0x4416FA7A,0x44179329,0x4418FD09,
  0x4419B63B,0x441A5C1A,0x441B8809,0x441BF629,0x441C1293,0x441C7F49,0x441CA82D,0x441D6429,0x441E9877,0x441EA137,
  0x441EB009,0x44227C3F,0x4422AA5E,0x44237C9C,0x4425F409,0x44272E3F,0x44274547,0x442A6009,0x442B031A,0x442C0500,
  0x44303F3F,0x44319237,0x44321D3F,0x4432629E,0x4432C893,0x4434A71B,0x44358309,0x4435D353,0x44365914,0x4437E62D,
  0x4438E844,0x4439C48E,0x443D5407,0x443E0727,0x443E8A8B,0x4440AB02,0x4441F09E,0x44420107,0x4446482D,0x444687A4,
  0x4447CC3B,0x4448C137,0x4448FF39,0x44498844,0x4449C061,0x444A379C,0x444A4CA6,0x444ADB09,0x444C0C09,0x444E1A7A,
  0x444E6D03,0x44552B7A,0x4455B13F,0x4455C43F,0x44579F9C,0x4458291A,0x4458E449,0x4459439E,0x4459E33F,0x445BED37,
  0x445CE97A,0x445E829F,0x445ECD70,0x446132A1,0x4463B609,0x4463C29F,0x44643C1A,0x44650D07,0x44669087,0x4466FC62,
  0x4467473F,0x44675299,0x446A2E3F,0x446AB71B,0x446B1F8B,0x446D574B,0x446D6C7A,0x446D7F07,0x446EE53F,0x446FF824,
  0x4471479C,0x4471B34C,0x4473D64C,0x44746C82,0x4476543F,0x4478313F,0x44783E7A,0x447B3029,0x447B4507,0x4480EB49,
  0x4482E53F,0x4483468B,0x44850044,0x4486C17E,0x4488161A,0x4488BE8B,0x448A5B4D,0x448A7F58,0x448C00A4,0x448DD51A,
  0x448F177A,0x4490463E,0x4490BB09,0x44916058,0x44917C5E,0x4494FC5C,0x449A529E,0x449BC13F,0x449D7609,0x449E8B09,
  0x449EF9A6,0x449F463F,0x449FDA7F,0x44A0383F,0x44A10E09,0x44A1913F,0x44A3BB44,0x44A3C79E,0x44A56E5C,0x44A6423B,
  0x44A7CF58,0x44A7F409,0x44A84222,0x44A8FC09,0x44AA5045,0x44AAF51B,0x44AC85A2,0x44ADB179,0x44ADD91A,0x44AE251A,
  0x44AE443F,0x44AEAB62,0x44AF2844,0x44B17629,0x44B32D87,0x44B3C53F,0x44B4B207,0x44B6BE1A,0x44B7D051,0x44BB3B34,
  0x44BD8D29,0x44BDC89C,0x44BE0B3F,0x44BE2367,0x44C15C8B,0x44C20C1A,0x44C3463F,0x44C3B63F,0x44C5323F,0x44C63C7A,
  0x44C65D09,0x44C7FC3F,0x44CB8B47,0x44CBAD9C,0x44CE1D5E,0x44D24428,0x44D3CA1A,0x44D45379,0x44D45479,0x44D46559,
  0x44D4E082,0x44D5CC07,0x44D77E14,0x44D7913F,0x44D7B7A2,0x44D8320F,0x44D88409,0x44D9E78F,0x44DA3009,0x44DBBE3F,
  0x44DF659C,0x44E08E1A,0x44E1371B,0x44E2139C,0x44E2F87F,0x44E4D91A,0x44E51744,0x44E59B3F,0x44E66E09,0x44E85309,
  0x44E9683F,0x44E9DD79,0x44EA307A,0x44EAD88B,0x44ECCE45,0x44EE148B,0x44F03446,0x44F09E09,0x44F21B09,0x44F4369E,
  0x44F4597A,0x44F47745,0x44F7709C,0x44F79F2D,0x44FA662D,0x44FB4209,0x44FB5A9E,0x44FB76A6,0x44FE3B0A,0x44FEEF62,
  0x44FFBA9E,0x48002037,0x4800313F,0x48003393,0x4800B31A,0x4801C563,0x4802343F,0x480286A4,0x48056050,0x4805E23F,
  0x480A2809,0x480EEC87,0x480FCF37,0x4812583F,0x48128F3F,0x4813189E,0x48137E7A,0x481B4093,0x481BA41A,0x481D701A,
  0x48210B67,0x48221D15,0x48225487,0x4825F33F,0x48262C09,0x48264C14,0x4827C53F,0x4827E229,0x4827EA7A,0x48282F9E,
  0x48295279,0x4829D662,0x482AE399,0x482B7509,0x482CA09C,0x482CD03F,0x482CEA57,0x482E721A,0x482F6B37,0x482FD73F,
  0x48310661,0x48313314,0x4831775D,0x4831B729,0x4831DB3F,0x48352B09,0x48354362,0x4835843F,0x4835AB09,0x4835B67F,
  0x4838713F,0x483A022C,0x483B3809,0x483C0C3F,0x483F727A,0x483FDA29,0x483FE93F,0x4840D544,0x48417B5E,0x48435A3F,
  0x48437C09,0x4843DD07,0x4844871A,0x4844F77A,0x48452044,0x4845E62D,0x4846FB3F,0x48474B3F,0x4849823F,0x4849963F,
  0x4849C77A,0x484AE937,0x484BAA09,0x484BD493,0x484C293F,0x484C863F,0x484D7E22,0x484EFC1B,0x48507352,0x4851697A,
  0x4851B744,0x4851C544,0x48551929,0x4857023F,0x4857D217,0x4857DD50,0x48592947,0x4859A49E,0x485A0D45,0x485AB62D,
  0x485B3902,0x485C549E,0x485D3503,0x485D600F,0x485F0887,0x485F2D07,0x485F8545,0x485F992D,0x485FDF9E,0x48605F47,
  0x4860BC09,0x4861EE7A,0x4862640C,0x4862763F,0x4863453F,0x48684A44,0x4868C659,0x48701E8B,0x48706F3F,0x4870D41A,
  0x48731045,0x4874101A,0x48741263,0x48746E09,0x48770659,0x4877BD62,0x48785B3B,0x48785E07,0x48794D7A,0x487B2F52,
  0x487B6B3F,0x487D2E87,0x4880021A,0x4882DF3F,0x4883B462,0x4883C779,0x48849D8B,0x4886E852,0x4887599C,0x488764A6,
  0x4887B886,0x4888CA57,0x4889E744,0x488AE8A6,0x488B0A1A,0x488C633F,0x488D360A,0x488EEF3F,0x488F5A55,0x48902F47,
  0x4890F022,0x4891D51A,0x48950762,0x4896D99E,0x4898AB99,0x489A587A,0x489BE0A4,0x489D3129,0x489DD17A,0x489EBD37,
  0x489ECB37,0x48A1701A,0x48A19509,0x48A3BD8B,0x48A47244,0x48A5163F,0x48A5E75D,0x48A6B881,0x48A74E9E,0x48A91C09,
  0x48A98A55,0x48AABB79,0x48AD083F,0x48AD9A44,0x48AFF329,0x48B02D61,0x48B25D3F,0x48B42307,0x48B424A2,0x48B4C337,
  0x48B8A309,0x48BA4E37,0x48BCE17A,0x48BD0E6E,0x48BD4A3F,0x48BDA73E,0x48BDCE93,0x48BF6B09,0x48C1EE3E,0x48C35A49,
  0x48C38187,0x48C46162,0x48C7967A,0x48CA4329,0x48CA6809,0x48CDD33F,0x48CFA93F,0x48D2244B,0x48D24F79,0x48D3431B,
  0x48D5393F,0x48D6829E,0x48D6D534,0x48D70509,0x48DB503F,0x48DC2D3F,0x48DCFB5E,0x48DD0CA2,0x48DF3737,0x48E15044,
  0x48E15C09,0x48E1CA09,0x48E2442D,0x48E27E79,0x48E2AD40,0x48E72929,0x48E7DA0F,0x48E9F109,0x48EA6237,0x48EB6258,
  0x48EC5B5E,0x48EDE69F,0x48EE0C1F,0x48EF1C7A,0x48EF613F,0x48F17F44,0x48F1EB5D,0x48F6EE29,0x48F7BC3F,0x48F7C093,
  0x48F7F15E,0x48F8B31A,0x48F8DB3F,0x48F8E15E,0x48FAE83E,0x48FC073F,0x48FD8E3F,0x48FDA39C,0x4C00821A,0x4C0143A2,
  0x4C01F71A,0x4C02209C,0x4C034F44,0x4C091B09,0x4C09B49E,0x4C09D40A,0x4C0BBE52,0x4C0F3E44,0x4C0F6E2D,0x4C10D587,
  0x4C11AE29,0x4C11BF20,0x4C12651B,0x4C14A386,0x4C16F19E,0x4C16FC45,0x4C174407,0x4C17EB79,0x4C189A62,0x4C195D79,
  0x4C1A3D62,0x4C1B860A,0x4C1D9644,0x4C1F863B,0x4C1FCC3F,0x4C20B809,0x4C21135E,0x4C218C65,0x4C21D082,0x4C22C99E,
  0x4C22F30A,0x4C23382D,0x4C24988B,0x4C25785E,0x4C2B3B3F,0x4C2E5E7A,0x4C2EB409,0x4C2FD73F,0x4C306A5D,0x4C327509,
  0x4C348844,0x4C364E65,0x4C38D81B,0x4C39467A,0x4C3BDF52,0x4C3C167A,0x4C3CE23F,0x4C3FD38B,0x4C421E1A,0x4C445B44,
  0x4C45537F,0x4C48D43F,0x4C492986,0x4C494F9E,0x4C496C44,0x4C49E39C,0x4C4AB445,0x4C4B1F2D,0x4C4CD89E,0x4C4E351A,
  0x4C4FEE63,0x4C50773F,0x4C50F162,0x4C52622F,0x4C53FD07,0x4C54993F,0x4C55B29C,0x4C569D09,0x4C57397A,0x4C57CA09,
  0x4C580359,0x4C5BB37F,0x4C5D3C1A,0x4C5D6A09,0x4C5E0C55,0x4C5F7044,0x4C60AD07,0x4C60DE5C,0x4C617E3F,0x4C62CD5E,
  0x4C62DF3B,0x4C631B3F,0x4C63719C,0x4C63AD3F,0x4C64C93F,0x4C66417A,0x4C66A67A,0x4C6AF65E,0x4C6BE809,0x4C6D5845,
  0x4C6F9C62,0x4C710C1A,0x4C710D1A,0x4C72B967,0x4C734F45,0x4C74BF09,0x4C752529,0x4C762522,0x4C771372,0x4C776D1A,
  0x4C77CB44,0x4C796E44,0x4C797509,0x4C79BA44,0x4C7A881A,0x4C7C5F09,0x4C7CD909,0x4C7F625E,0x4C809344,0x4C80FB34,
  0x4C820C09,0x4C82A92D,0x4C83DE1A,0x4C842129,0x4C86CB0F,0x4C875D15,0x4C889E3F,0x4C8BEF3F,0x4C8D533F,0x4C8D7909,
  0x4C8E199C,0x4C92D262,0x4C961445,0x4C97A17F,0x4C97CC09,0x4C9992A6,0x4C99E820,0x4C9B6347,0x4C9EFF9F,0x4C9FF109,
  0x4CA03D16,0x4CA56D7A,0x4CA6373C,0x4CA64D1A,0x4CA9198D,0x4CA95444,0x4CAA160F,0x4CAB4F09,0x4CABF80E,0x4CABFC9E,
  0x4CAC0A9E,0x4CAD3509,0x4CAE133F,0x4CAEA337,0x4CAF8E3F,0x4CB04A44,0x4CB0873F,0x4CB16C3F,0x4CB19909,0x4CB1CD77,
  0x4CB91009,0x4CB9EAA3,0x4CBAD747,0x4CBB4761,0x4CBC481A,0x4CBCA57A,0x4CBCE947,0x4CBD8F3B,0x4CC00AA6,0x4CC20680,
  0x4CC38229,0x4CC53E9F,0x4CC5D922,0x4CC64C9C,0x4CC8A11A,0x4CC94F5E,0x4CC95E7A,0x4CCA953F,0x4CCBEA3F,0x4CCBF59E,
  0x4CCC3457,0x4CCC6A4D,0x4CCDB609,0x4CCF7C37,0x4CD01209,0x4CD08A40,0x4CD0CB3F,0x4CD0DD3F,0x4CD0F91A,0x4CD1A13F,
  0x4CD3AF5E,0x4CD4B159,0x4CD54637,0x4CD5772E,0x4CD58737,0x4CD6293F,0x4CD71722,0x4CD74A93,0x4CD98F22,0x4CDA388B,
  0x4CDD317A,0x4CDE483F,0x4CE0DB9C,0x4CE1751A,0x4CE1761A,0x4CE20F9C,0x4CE4B649,0x4CE65009,0x4CE65E3F,0x4CE6C009,
  0x4CE7057E,0x4CEAAE62,0x4CEB4244,0x4CEBB07A,0x4CEBBD2E,0x4CEBD629,0x4CEC0F1A,0x4CECEE7A,0x4CEDDE0E,0x4CEDFB02,
  0x4CEFC007,0x4CF2029C,0x4CF4753F,0x4CF55B3F,0x4CF5DC3B,0x4CF95D3F,0x4CFB453F,0x4CFBFE7C,0x4CFCAA8A,0x5000847E,
  0x5000E01A,0x50016B3F,0x5001BB7A,0x5001D93F,0x5002385E,0x50029129,0x5003CF19,0x5004B83F,0x50056E62,0x5006041A,
  0x5006AB1A,0x5006F576,0x5007C307,0x50095993,0x500B233F,0x500B263F,0x500F5978,0x500F801A,0x500FF589,0x50125C82,
  0x50131D49,0x501479A3,0x5014BD3F,0x5014C13F,0x5016F449,0x5017FF1A,0x501AC552,0x501CB01A,0x501CBF1A,0x501D933F,
  0x501FC609,0x5021EC3F,0x50236D5D,0x5023A209,0x5025FE3F,0x5026902F,0x5026EF58,0x5027A9A2,0x50284A44,0x5028733F,
  0x5029F562,0x502B7389,0x502CC636,0x502D1D5E,0x502DA244,0x502DBB53,0x502E5C38,0x502E662D,0x502E910F,0x502F9B44,
  0x502FA81A,0x502FBB49,0x50323709,0x50325F7F,0x5032757A,0x50338B8B,0x5039551A,0x503B7009,0x503CC449,0x503CEA62,
  0x503D7F5E,0x503DA17A,0x503DC69C,0x503DD187,0x503DE51A,0x503EAA87,0x503F503F,0x50403593,0x5040615E,0x50411C00,
  0x5041723F,0x5042899E,0x50447249,0x50464A3F,0x50465D02,0x5048773E,0x5049211A,0x5049B07A,0x504A6E5C,0x504B9E3F,
  0x504F3B9C,0x5050A47A,0x5051A98B,0x50523B5E,0x50552747,0x5056638B,0x5056BF7A,0x50578A09,0x50579C28,0x5057A81A,
  0x50586F3F,0x505A650F,0x505BC24B,0x505C881A,0x505D7A9E,0x505DAC3F,0x505E249E,0x505E3A53,0x505FB50E,0x50613FA2,
  0x5061BF1A,0x5063132D,0x5063823F,0x5063913F,0x50642B9C,0x5065838B,0x5065F337,0x5066E53F,0x5067AE1A,0x5067F09F,
  0x50680A3F,0x5068AC3F,0x506A035C,0x506F0C79,0x506F773F,0x5071641A,0x5072248B,0x5075F11B,0x5076AF44,0x5077057A,
  0x50787D29,0x5078B03F,0x5078B39E,0x507A5509,0x507AC509,0x507C6F44,0x507C9006,0x507E5D0A,0x50811409,0x50814037,
  0x5082D509,0x50849244,0x5085697A,0x50857CA2,0x50874D62,0x5087891A,0x5088119C,0x5089D13F,0x508A068D,0x508A7F3F,
  0x508BB98D,0x508CB18B,0x508CC99E,0x508D623F,0x508D9E3F,0x508E499C,0x508F4C9C,0x5091E387,0x50926A9C,0x5092B97A,
  0x5093CE3F,0x5095463F,0x5095511B,0x5098399C,0x5098938B,0x50990350,0x50995A07,0x509A4C22,0x509A883F,0x509EA77A,
  0x509F273F,0x50A0099C,0x50A0A45E,0x50A1F33F,0x50A3D551,0x50A4C87A,0x50A5DC1B,0x50A67F09,0x50A6D809,0x50A72B3F,
  0x50A73377,0x50A75B3F,0x50ACB93F,0x50AF4D9E,0x50B03B82,0x50B12709,0x50B7C37A,0x50BA841A,0x50BB9F93,0x50BBB50F,
  0x50BC9609,0x50BD5F87,0x50C1F059,0x50C2E82D,0x50C58D45,0x50C70945,0x50C7BF87,0x50C8E57A,0x50CCF87A,0x50D2F59C,
  0x50D45C07,0x50D4F787,0x50DA9E89,0x50DAD69C,0x50DCE707,0x50DDAB7A,0x50DE0609,0x50E0399F,0x50E08544,0x50E0EF5E,
  0x50E24E9E,0x50E46774,0x50E4E037,0x50E5383B,0x50E54933,0x50E63603,0x50E7A072,0x50E7B7A6,0x50EAD609,0x50EB7144,
  0x50EBF602,0x50EC509C,0x50ED3C09,0x50EE322D,0x50EEB58B,0x50EEF89C,0x50F0D37A,0x50F14A8B,0x50F26509,0x50F35109,
  0x50F4EB09,0x50F5207A,0x50F5DA07,0x50F7221A,0x50F7ED3F,0x50F9583F,0x50FA8487,0x50FC9F7A,0x50FE0C0F,0x50FE399C,
  0x5402953F,0x5404A602,0x5407643F,0x54077D5C,0x54085339,0x54091009,0x5409559E,0x540DF93F,0x540E2DA6,0x540E303F,
  0x540E5862,0x540F577F,0x54102E3F,0x54104F7A,0x5410EC51,0x541149A6,0x5412CB3F,0x5413103F,0x5413792D,0x5414F344,
  0x5416A529,0x5419C8A6,0x541E5645,0x541F8D9E,0x541FCD62,0x54211D3F,0x54219D7A,0x5422593F,0x5422F89E,0x5423693F,
  0x5425EA3F,0x5426183F,0x54263D82,0x54269609,0x54271E0F,0x54275857,0x54278D59,0x54290609,0x542A1B81,0x542A4309,
  0x542B1C07,0x542B769E,0x542B8829,0x542B8D09,0x542F2B3F,0x54320429,0x5432C709,0x5433CB09,0x5434EF3F,0x5435302D,
  0x54363144,0x5439DF3F,0x543AD67A,0x543CED79,0x543D3777,0x543D600A,0x5440AD7A,0x54424982,0x5443873F,0x5443B229,
  0x5444085E,0x54443B3F,0x5444A37A,0x5445388B,0x5446179E,0x5447CC79,0x54481022,0x5448E69C,0x5449DF68,0x544A001A,
  0x544A168B,0x544B8C45,0x544C8A52,0x544E9009,0x544EF076,0x54511B3F,0x5451DE1A,0x5452843F,0x5453ED82,0x5455D53F,
  0x5456183F,0x5459253F,0x545AA629,0x545B8665,0x54600934,0x54606D3F,0x5462E209,0x5464BC62,0x5464D979,0x5465DE1B,
  0x54670662,0x54674934,0x5467511C,0x5469903F,0x546C0E8B,0x546CEB44,0x5471DD3F,0x54724F09,0x54735A3F,0x54759587,
  0x5475D01A,0x54778A37,0x54781A1A,0x5478C900,0x5478F09E,0x5479755E,0x547AF416,0x547C691A,0x547DCD8B,0x547E1A46,
  0x547FEE1A,0x54802837,0x54833A9F,0x5484DC9E,0x5486BC1A,0x54880E7A,0x5488D59E,0x5488DE1A,0x5489983F,0x548ABA1A,
  0x548C813B,0x548CA04B,0x548D5A44,0x5492093F,0x54926A53,0x5492BE7A,0x5496CB00,0x54996309,0x549A8FA4,0x549B127A,
  0x549DEA29,0x549F065E,0x549F1309,0x549F3522,0x549FC61A,0x54A05002,0x54A2741A,0x54A51B3F,0x54A6373F,0x54A65C93,
  0x54A6DB3F,0x54A70387,0x54AB3A6E,0x54AE2709,0x54AF9787,0x54B1213F,0x54B20367,0x54B27E79,0x54B7BD0A,0x54B8027A,
  0x54B80A1F,0x54B87453,0x54B8DB09,0x54BAD63F,0x54BD797A,0x54BE539E,0x54BEF767,0x54BF5545,0x54BF6422,0x54C4153B,
  0x54C45B0A,0x54C4803F,0x54C71E9C,0x54C80F87,0x54CD1065,0x54CE829E,0x54CF8D3F,0x54D17D7A,0x54D27260,0x54D29987,
  0x54D46F1A,0x54D60D25,0x54D7E337,0x54D9C63F,0x54DCE97F,0x54DD213F,0x54DD4F7A,0x54DED39E,0x54E01974,0x54E03245,
  0x54E15B3F,0x54E1B672,0x54E2E01B,0x54E43A09,0x54E4ED44,0x54E61B09,0x54E6FC87,0x54E6FD82,0x54EAA809,0x54EAE13E,
  0x54EB0687,0x54EBE909,0x54EC2F77,0x54ECB07C,0x54EE7599,0x54EF433F,0x54F0B137,0x54F2017A,0x54F2837F,0x54F2943F,
  0x54F6073F,0x54F6E23F,0x54F8F08A,0x54FA3E7A,0x54FA965E,0x54FB6601,0x54FCF07A,0x54FEEB8B,0x58003232,0x5800BB45,
  0x5800E34B,0x5802050F,0x5803FB3B,0x58044F87,0x5805D928,0x5807F85E,0x58098707,0x580A201A,0x580AD409,0x580D0D36,
  0x580E8579,0x580FA509,0x5810312D,0x58112202,0x58170C82,0x58186282,0x5819F81B,0x581CF844,0x581DD879,0x581F283F,
  0x581F8E3F,0x581FAA09,0x5820599C,0x5820717A,0x5820B137,0x58238C93,0x58242934,0x5825753F,0x58263A7F,0x582A9309,
  0x582ABD29,0x582AF73F,0x582B0A8B,0x582BD329,0x582F405D,0x582FF779,0x58306E5E,0x58355D3F,0x5835D91A,0x58365309,
  0x5838DC89,0x583BC27F,0x583F5447,0x58404E09,0x58412087,0x5843AB62,0x5844989C,0x58482282,0x584BBC9E,0x58501645,
  0x58509F2D,0x5850ED3B,0x5851A309,0x58528A56,0x58559509,0x5855CA09,0x58569F1A,0x5856AA09,0x5856C23F,0x5856E81B,
  0x585FF69E,0x58605F3F,0x5860D81B,0x5864C409,0x58666D09,0x58687A79,0x586B1409,0x586B457F,0x586C2544,0x586D0C37,
  0x586D6744,0x586D8F1A,0x5872C99E,0x5873D13F,0x5873D809,0x58796152,0x5879E07A,0x587A628B,0x587A6A62,0x587E613C,
  0x587F5709,0x587F663F,0x5882A852,0x5883363F,0x5885A2A4,0x5885E9A4,0x58867045,0x58874C4B,0x58879F3F,0x588A5A22,
  0x588B1C1A,0x588BF39F,0x588C8129,0x588CCF7F,0x588D091A,0x588D3956,0x588E817F,0x588FA747,0x588FCF25,0x58904379,
  0x5891CF44,0x5892049E,0x5893513F,0x58939677,0x5893D88B,0x5893E809,0x58946B44,0x5894AE3F,0x58957E3F,0x58960A47,
  0x58961D44,0x58963093,0x58971E1A,0x5897BD1A,0x58983593,0x589A3E07,0x58A02344,0x58A15F8B,0x58A2B547,0x58A6397A,
  0x58A83944,0x58A87B2B,0x58A8E807,0x58ABFB3F,0x58AC781A,0x58AD1209,0x58AE2B3F,0x58AEA83F,0x58B03509,0x58B03E5D,
  0x58B10F7A,0x58B14529,0x58B18F3F,0x58B6239C,0x58B63377,0x58B96509,0x58BAD43F,0x58BC271A,0x58BDA35D,0x58BE723F,
  0x58BF2529,0x58BFEA1A,0x58C38B7A,0x58C5CB7A,0x58C6F062,0x58CB5234,0x58CDC92D,0x58CE2A44,0x58CF7929,0x58D0613F,
  0x58D15A8B,0x58D3129E,0x58D34909,0x58D50A58,0x58D56E1F,0x58D61F8F,0x58D69762,0x58D7593F,0x58D81287,0x58D9C349,
  0x58D9D589,0x58DF591A,0x58E28F09,0x58E43445,0x58E48807,0x58E6BA09,0x58E6C529,0x58EA1F9C,0x58ED999E,0x58EF684A,
  0x58F2FC3F,0x58F39C1A,0x58F8D73F,0x58F9873F,0x58FB3E3F,0x58FB8444,0x58FB9677,0x58FCC83D,0x58FDB147,0x58FE7E9E,
  0x58FFA19E,0x5C013B29,0x5C02149C,0x5C02727F,0x5C03393F,0x5C06101A,0x5C07A63F,0x5C094709,0x5C09793F,0x5C0A5B7A,
  0x5C0B3B3F,0x5C0CE65D,0x5C101E9E,0x5C10C57A,0x5C13AC09,0x5C13CC09,0x5C164862,0x5C167D3F,0x5C17203F,0x5C17CF63,
  0x5C1B1714,0x5C1BF409,0x5C1CB9A6,0x5C1DD909,0x5C22DA93,0x5C23C209,0x5C241F39,0x5C260A22,0x5C2D4A4D,0x5C2E597A,
  0x5C313E8B,0x5C31921A,0x5C337B34,0x5C34003C,0x5C345B3B,0x5C353B1C,0x5C36B886,0x5C397745,0x5C3A3D9E,0x5C3A452E,
  0x5C3AA27F,0x5C3C277A,0x5C3E061A,0x5C3E1B09,0x5C40719C,0x5C415A07,0x5C452745,0x5C475E74,0x5C48793F,0x5C497903,
  0x5C497D7A,0x5C4CA93F,0x5C4DBF9E,0x5C50151A,0x5C50D909,0x5C51367A,0x5C514F44,0x5C51817A,0x5C518849,0x5C51DFA2,
  0x5C521E5D,0x5C523009,0x5C528409,0x5C546D3F,0x5C571A1B,0x5C579B1A,0x5C57C85E,0x5C594809,0x5C5A35A2,0x5C5AC71A,
  0x5C5E0A7A,0x5C5EAB45,0x5C5EBB3F,0x5C5F6744,0x5C60BA37,0x5C61173F,0x5C615259,0x5C61992D,0x5C625A19,0x5C628B87,
  0x5C636C1A,0x5C63B02C,0x5C63BF87,0x5C647A3F,0x5C648E9F,0x5C64F11A,0x5C666C62,0x5C678344,0x5C6A809F,0x5C6B328B,
  0x5C6D202D,0x5C6F6917,0x5C701709,0x5C70753F,0x5C70A347,0x5C710D1A,0x5C75AF2B,0x5C769593,0x5C76D55E,0x5C78F83F,
  0x5C7D5E3F,0x5C7D7D93,0x5C7DAE9E,0x5C80B644,0x5C836C77,0x5C83825E,0x5C838F1A,0x5C843C82,0x5C85053F,0x5C865C7A,
  0x5C873009,0x5C879C44,0x5C899A87,0x5C89BC09,0x5C8A3837,0x5C8B6B07,0x5C8D4E09,0x5C8FE01B,0x5C91573F,0x5C917509,
  0x5C93A24B,0x5C95AE09,0x5C96560F,0x5C966682,0x5C969D09,0x5C97F309,0x5C99607A,0x5C997709,0x5C9AA13F,0x5C9AD82F,
  0x5C9BA609,0x5CA06CA4,0x5CA12E09,0x5CA2A28B,0x5CA39D7A,0x5CA47D37,0x5CA48A1A,0x5CA4F49E,0x5CA5BCA2,0x5CA62D1A,
  0x5CA64F87,0x5CA6E687,0x5CA86A3F,0x5CAAFD81,0x5CAC3D7A,0x5CAC4C2D,0x5CAD7686,0x5CADBA09,0x5CADCF09,0x5CAF0647,
  0x5CB00A3F,0x5CB0661B,0x5CB12E1A,0x5CB13E79,0x5CB26D44,0x5CB3953F,0x5CB43E3F,0x5CB47E44,0x5CB52482,0x5CB8B709,
  0x5CB90137,0x5CBA2C37,0x5CBA3752,0x5CBAEF2E,0x5CBBEE9E,0x5CBD9A3F,0x5CC0A03F,0x5CC1D77A,0x5CC1F23F,0x5CC3073F,
  0x5CC5D444,0x5CC7873F,0x5CC7C17F,0x5CC9C072,0x5CCA1A52,0x5CCB997A,0x5CCD5B44,0x5CCF7F29,0x5CD06E9C,0x5CD2E444,
  0x5CD33D7A,0x5CD89E3F,0x5CD9981F,0x5CDAD458,0x5CDC497A,0x5CDC960A,0x5CDDCB7F,0x5CDF8977,0x5CE0C544,0x5CE1761A,
  0x5CE28C9F,0x5CE30E1B,0x5CE42A44,0x5CE50C9C,0x5CE67459,0x5CE7473F,0x5CE7A05E,0x5CE8833F,0x5CE8EB7A,0x5CE91E09,
  0x5CE93187,0x5CEA1D2D,0x5CEB529E,0x5CED8C37,0x5CEDF47A,0x5CF4AB9F,0x5CF51A20,0x5CF5DA09,0x5CF6DC7A,0x5CF7E609,
  0x5CF8218B,0x5CF8A158,0x5CF92B2D,0x5CF93809,0x5CF96A3F,0x5CF9DD22,0x5CFA2579,0x5CFB3A2E,0x5CFC661A,0x5CFF3599,
  0x5CFFA99E,0x60019429,0x6001B13F,0x60029267,0x60030809,0x60045C59,0x6006E309,0x6007C462,0x6008103F,0x600F6B09,
  0x60109E3F,0x60123C3F,0x60128B19,0x6014669E,0x60156F87,0x60180321,0x60183A3F,0x6018889E,0x60189522,0x6019711B,
  0x601AC75D,0x601D9149,0x601F563F,0x60210162,0x6021C058,0x6022328F,0x6025ED37,0x6026028B,0x6026AA1A,0x6026EF37,
  0x60292B87,0x602AD01A,0x602E203F,0x602ED509,0x6030B33F,0x6030D409,0x6031979F,0x6032B187,0x60334B09,0x6036DD44,
  0x6038E04A,0x603A7C87,0x603AAF7A,0x603C6831,0x603CEE47,0x603D2693,0x603D293F,0x603E5F09,0x60415A34,0x60452E44,
  0x6045BD52,0x6045CB02,0x6045CD79,0x6045E80A,0x6046D48B,0x604DE13F,0x604F5B3F,0x6053553F,0x6053753F,0x6055F929,
  0x6056B13F,0x60571844,0x60577DA2,0x6057C809,0x605B3022,0x605BB40F,0x605E4F3F,0x605F8DA2,0x605FAA3F,0x60629A45,
  0x60634C1F,0x6064058B,0x60652509,0x60672044,0x60684E7A,0x60694409,0x606BB39E,0x606BBD7A,0x606BFF5D,0x606C6644,
  0x606DC72D,0x606EE89C,0x60706C34,0x6070C009,0x60735C1A,0x6073BC9E,0x60756C47,0x6077718B,0x6077E27A,0x6079C93F,
  0x607AD853,0x607EC909,0x607ECD3F,0x607EDD52,0x607FCB7A,0x60811009,0x60824609,0x6083063F,0x6083343F,0x60837309,
  0x6083DA7F,0x6083E787,0x608A1051,0x608B0E09,0x608C4A09,0x608CE61B,0x608D260A,0x608D2849,0x608E087A,0x608F5C7A,
  0x608FA45E,0x6091473F,0x6091F3A6,0x60921709,0x6092C876,0x6092F51B,0x60931609,0x6095787A,0x6095BD09,0x6095F80A,
  0x6096A43F,0x6098495E,0x6098668B,0x609AC109,0x609BB43F,0x60A10A7A,0x60A2C63F,0x60A37D09,0x60A3E387,0x60A4237F,
  0x60A44C02,0x60A4B787,0x60A4D07A,0x60A5E244,0x60A6C53F,0x60A7513F,0x60A8FE5E,0x60A9541A,0x60AAEF3F,0x60AB1447,
  0x60AB679C,0x60ABD215,0x60AF6D7A,0x60B02B39,0x60B0E83F,0x60B4A27A,0x60B4F76A,0x60B58D03,0x60B6477F,0x60B6E18B,
  0x60B7637F,0x60B76E34,0x60B9C01A,0x60BBEB3F,0x60BD833F,0x60BEB549,0x60BEC409,0x60C22A05,0x60C54709,0x60C5AD7A,
  0x60C78D45,0x60C7BEA4,0x60C80709,0x60C9AA5E,0x60CA3A09,0x60CE413F,0x60CE867C,0x60CF8402,0x60D02C77,0x60D03909,
  0x60D0A97A,0x60D1781A,0x60D1D87F,0x60D2481B,0x60D4AF3E,0x60D4E962,0x60D51B2F,0x60D7553F,0x60D8192D,0x60D89C5E,
  0x60D8A493,0x60D9A049,0x60D9C709,0x60DD7009,0x60DD8E44,0x60DE1809,0x60DE443F,0x60DE943F,0x60DEF33F,0x60E32787,
  0x60E32B44,0x60E3AC47,0x60E5D89E,0x60E7013F,0x60E85B8B,0x60E9AA2D,0x60EB696E,0x60EFAB7F,0x60F04D3E,0x60F18958,
  0x60F18A3F,0x60F26244,0x60F419A2,0x60F44509,0x60F4942D,0x60F54909,0x60F62081,0x60F67744,0x60F7239C,0x60F81D09,
  0x60FA9D3F,0x60FACD09,0x60FB4209,0x60FDA609,0x60FEC509,0x60FF127A,0x60FF9E0F,0x64006A22,0x6400F11A,0x64028F7F,
  0x6402CB1B,0x64037F7A,0x64078C3F,0x6407F67A,0x6408641A,0x6409809C,0x640BD709,0x640C9109,0x640D2247,0x6411A449,
  0x6412251A,0x64123693,0x6412691B,0x64133114,0x64136C9E,0x6413AB3F,0x64166635,0x64168D1A,0x6416F03F,0x6417CD7A,
  0x6418DF79,0x641B2F7A,0x641B8593,0x641C108B,0x641C8D9E,0x641CAE7A,0x641CB07A,0x64200C09,0x6423153F,0x64244D25,
  0x6427372D,0x6427533F,0x6429431F,0x6429FF3F,0x642C0FA6,0x642CAC3F,0x642E413F,0x642F1C3F,0x642F4F52,0x64313509,
  0x64315037,0x6432A844,0x6433DB8B,0x643AEA1A,0x643E0A3F,0x643E8C3F,0x6441E609,0x64447BA6,0x64484209,0x64497D44,
  0x644A7D44,0x644C3644,0x644ED737,0x644EEB21,0x64510637,0x6451F43F,0x6453E03F,0x6455B11B,0x64560187,0x6456475E,
  0x6456B57A,0x6457BA44,0x645A3609,0x645AED09,0x645D8644,0x645DF47A,0x645E103F,0x6461403F,0x6463069C,0x64644A9C,
  0x64649B45,0x64662479,0x6466B387,0x6466D87A,0x6467727C,0x6467CD3F,0x64694E8B,0x646C802E,0x646CB27A,0x646D2F09,
  0x646D4E3F,0x646D6C3F,0x646E609E,0x646E694B,0x646E9787,0x646EE044,0x64700287,0x64703309,0x6470608B,0x6475209E,
  0x6475DA0A,0x6476BA09,0x6477917A,0x6479243F,0x64799979,0x6479F044,0x647B1E79,0x647BCE7A,0x647BD48B,0x647D4D0A,
  0x64809944,0x6485059E,0x64876C3F,0x64878845,0x64891429,0x64899A47,0x6489F17A,0x648CBB8B,0x648F3E1A,0x6490C19C,
  0x64956C47,0x649714A2,0x6497460F,0x649A6374,0x649ABE09,0x649B8F8B,0x649C816D,0x649C8E8B,0x649D3834,0x649E319C,
  0x649EF18B,0x649EF31A,0x64A0E71A,0x64A1983F,0x64A2009C,0x64A28A3F,0x64A2F963,0x64A33731,0x64A3CB09,0x64A5C309,
  0x64A6513F,0x64A76938,0x64A9633F,0x64AC2B45,0x64ACE07A,0x64AE0C1A,0x64AEF13C,0x64B0A609,0x64B0E83F,0x64B3107A,
  0x64B4739C,0x64B5C65D,0x64B5F27A,0x64B64016,0x64B70829,0x64B8537A,0x64B94E22,0x64B9E809,0x64BAA49E,0x64BC0C47,
  0x64BC433F,0x64BC5844,0x64BD6D09,0x64BF6B3F,0x64C04509,0x64C269A2,0x64C2DE47,0x64C3943F,0x64C3D645,0x64C6D228,
  0x64C75309,0x64C90509,0x64C9F107,0x64CA80A4,0x64CBE947,0x64CC220A,0x64CC2E9C,0x64CDC207,0x64CFD98B,0x64D0D67A,
  0x64D15455,0x64D2C409,0x64D3155E,0x64D4DA44,0x64D5623F,0x64D69A44,0x64D7C03F,0x64D8141A,0x64D9891A,0x64D9C2A2,
  0x64DAA014,0x64DAEDA2,0x64DB389E,0x64DB4357,0x64DB8B3B,0x64DBF75E,0x64DD689F,0x64DDE99C,0x64DE6D44,0x64E4A547,
  0x64E68209,0x64E7D87A,0x64E83329,0x64E88137,0x64E9501A,0x64EB8C28,0x64EB949E,0x64EC65A6,0x64ED571B,0x64F2FB25,
  0x64F69D1A,0x64F7053F,0x64F81C3F,0x64FA2B79,0x64FD2920,0x64FD9679,0x64FF061A,0x68012507,0x6802B81C,0x6804891A,
  0x6805717A,0x6805CA44,0x68071544,0x68092709,0x68094729,0x680AE27F,0x6813243F,0x6813F307,0x6814012D,0x68159079,
  0x6815E41A,0x68172944,0x681A4709,0x681AB29E,0x681BEF3F,0x681C521A,0x681FD87E,0x68228E45,0x6822E53F,0x6823B08B,
  0x6825DD29,0x68271951,0x6827377A,0x68275F9E,0x68286C82,0x6828CF37,0x682ADD9E,0x682C7B1A,0x682E3C8F,0x682F6709,
  0x68303609,0x6830453F,0x6833EE1B,0x68342144,0x6837E907,0x683A1E1A,0x683B0909,0x683B781A,0x683E027E,0x683E2644,
  0x683EC009,0x6844068B,0x68446509,0x6845713F,0x6845CC09,0x6845F18C,0x6847498B,0x6847C544,0x6848987A,0x6849833F,
  0x6849921A,0x684A5F09,0x684A76A2,0x684AAE3F,0x684AE97A,0x684C253F,0x684DB69C,0x684F6422,0x68513437,0x68537716,
  0x68545A44,0x6854FD07,0x6855D428,0x68572D8D,0x68589259,0x6858A03E,0x685ACF7A,0x685B3509,0x685D4344,0x685E1C8B,
  0x685EDD09,0x685EDF59,0x68628AA6,0x6863723F,0x68644B09,0x68672529,0x6867C779,0x686CE652,0x686DBC3B,0x68709E7F,
  0x6871611A,0x6872518F,0x6872C37A,0x68764F82,0x68772487,0x6877DA9E,0x6879091A,0x6879ED7D,0x687A6444,0x687BDC45,
  0x687D6B7A,0x687DAC7A,0x687DB41A,0x687F741A,0x687FF087,0x6881E03F,0x6883CB09,0x68847E2F,0x6885A462,0x6886A71A,
  0x6886E059,0x68871C49,0x6887BD9E,0x6887C61A,0x6889C13F,0x688AF09E,0x688F843F,0x68923477,0x68926849,0x6894232D,
  0x68944A9E,0x68951B3F,0x68962E3F,0x68967B09,0x6899CD1A,0x689A8707,0x689B433F,0x689C7009,0x689CE21A,0x689DD229,
  0x689E0B1A,0x689E198B,0x689E299E,0x689E6A3F,0x689FD407,0x689FF09E,0x68A03E3F,0x68A0F63F,0x68A34F5E,0x68A3C44B,
  0x68A40E14,0x68A46A3F,0x68A59309,0x68A72909,0x68A7B43E,0x68A8283F,0x68A86D09,0x68AB095E,0x68AB1E09,0x68ABA979,
  0x68ABBC9C,0x68AE2009,0x68B59937,0x68B5E33F,0x68B69107,0x68B6B329,0x68B8BB9C,0x68BAE687,0x68BC0C1A,0x68BDAB1A,
  0x68BFC47A,0x68C44C9C,0x68C44D49,0x68C63A29,0x68C6AC44,0x68C90B8B,0x68CAC409,0x68CAE41A,0x68CC6E3F,0x68CCAE2C,
  0x68D79A8F,0x68D9273F,0x68D93C09,0x68D9721A,0x68DBCA09,0x68DBF507,0x68DDB787,0x68DDD95E,0x68DFDD9C,0x68DFE47A,
  0x68E2093F,0x68E47839,0x68E58009,0x68E59E1A,0x68E74A8B,0x68E7C27A,0x68EBAE7A,0x68EC8A41,0x68ECC544,0x68ED5745,
  0x68EE8F29,0x68EE961A,0x68EF4309,0x68EFBD1A,0x68EFDC09,0x68F01734,0x68F0B53E,0x68F21F15,0x68F38E45,0x68F5433F,
  0x68F63B07,0x68F7D852,0x68F90F44,0x68FB7E09,0x68FCB662,0x68FCCA7A,0x68FDE877,0x68FE7129,0x68FEF709,0x68FF7B87,
  0x6C006B7A,0x6C028C3F,0x6C02E037,0x6C03091A,0x6C03B51A,0x6C047A3F,0x6C06999C,0x6C06D63F,0x6C0B5E37,0x6C0B848E,
  0x6C0C9A07,0x6C0D345E,0x6C0DC49C,0x6C0E0D82,0x6C11BA9E,0x6C127009,0x6C13D51A,0x6C146E3F,0x6C154452,0x6C15DB0A,
  0x6C16323F,0x6C198F1F,0x6C19C009,0x6C1A753F,0x6C1AEA8B,0x6C1C7120,0x6C1D2C3F,0x6C1ED7A6,0x6C1F8A09,0x6C20561A,
  0x6C21A200,0x6C22F75E,0x6C23B982,0x6C248352,0x6C24A6A6,0x6C26363F,0x6C277952,0x6C299544,0x6C29D21A,0x6C2B5922,
  0x6C2E8579,0x6C2F2C7A,0x6C2F8044,0x6C2F8A7A,0x6C2FA029,0x6C302A8B,0x6C310E1A,0x6C34913F,0x6C3AFF09,0x6C3B6B55,
  0x6C3BE537,0x6C3C7C19,0x6C3C8C22,0x6C3D7D93,0x6C3DD829,0x6C3E6D09,0x6C400809,0x6C40E8A6,0x6C410E1A,0x6C416A1A,
  0x6C41DE3F,0x6C442A3F,0x6C483F9C,0x6C4A8509,0x6C4B904B,0x6C4BB440,0x6C4CBC87,0x6C4CE244,0x6C4D7309,0x6C4EF61A,
  0x6C4F899F,0x6C4FA11A,0x6C504D1A,0x6C51BF3F,0x6C51E43F,0x6C55637A,0x6C558D3F,0x6C55B107,0x6C55E893,0x6C55F6A2,
  0x6C569707,0x6C5AB087,0x6C5AB586,0x6C5C1462,0x6C5CB17F,0x6C5D3A52,0x6C5E3B1A,0x6C5F1C49,0x6C601663,0x6C60D03F,
  0x6C626D4D,0x6C62865E,0x6C62FE45,0x6C639C1B,0x6C63F88F,0x6C67EF3F,0x6C688A07,0x6C6A7744,0x6C6C0F3F,0x6C6CD31A,
  0x6C709F09,0x6C70CB7A,0x6C710D1A,0x6C71D23F,0x6C71D90F,0x6C72201F,0x6C724A64,0x6C72E709,0x6C76373F,0x6C77429E,
  0x6C77F03F,0x6C78C145,0x6C79B88B,0x6C7CFDA2,0x6C7DB71A,0x6C7E6709,0x6C7F0C1A,0x6C7F493F,0x6C82433F,0x6C83367A,
  0x6C837517,0x6C881444,0x6C8B2F9E,0x6C8BD31A,0x6C8D771A,0x6C8DC109,0x6C8FB552,0x6C91885E,0x6C92CF17,0x6C946644,
  0x6C94F809,0x6C96CF09,0x6C976D49,0x6C996179,0x6C99891A,0x6C999D07,0x6C9B025E,0x6C9CED1A,0x6CA0427F,0x6CA10044,
  0x6CA6041B,0x6CA75F9E,0x6CA7805E,0x6CA9285E,0x6CAAB377,0x6CAB051A,0x6CAB3109,0x6CACC27A,0x6CADAD2E,0x6CADF80F,
  0x6CAEE35E,0x6CAEF6A2,0x6CB0CE5C,0x6CB13309,0x6CB15887,0x6CB22782,0x6CB2AE1A,0x6CB2FD8B,0x6CB45629,0x6CB4FD3F,
  0x6CB56B40,0x6CB7493F,0x6CB7E23F,0x6CB7F47A,0x6CB8819E,0x6CBAB879,0x6CBF2FA2,0x6CC1D21B,0x6CC21737,0x6CC26B09,
  0x6CC36AA6,0x6CC3748B,0x6CC3B21A,0x6CC49F37,0x6CC4AF29,0x6CC4D55E,0x6CC7EC7A,0x6CC84029,0x6CCA081B,0x6CCB7F53,
  0x6CCDD65C,0x6CD0089E,0x6CD03247,0x6CD199A6,0x6CD1E53F,0x6CD2BA9E,0x6CD63F3F,0x6CD68A47,0x6CD6E31A,0x6CD7043F,
  0x6CD71F62,0x6CD94CA6,0x6CDD301A,0x6CDDBC7A,0x6CDEA91A,0x6CE21029,0x6CE4A47F,0x6CE5C909,0x6CE85C09,0x6CE87387,
  0x6CE8743F,0x6CE9075E,0x6CEBB63F,0x6CEC5A2D,0x6CECEB8B,0x6CEFBD1A,0x6CF04933,0x6CF2D819,0x6CF3737A,0x6CF37F37,
  0x6CF6DA44,0x6CF7125E,0x6CF7849C,0x6CFA891A,0x6CFAA700,0x6CFD227F,0x6CFE5444,0x6CFFCE79,0x7001B51A,0x70037E93,
  0x70039F29,0x70041D29,0x70051447,0x70081044,0x7008944B,0x7009717A,0x700B0179,0x700B4F1A,0x700F6A1A,0x70105C1A,
  0x70106F37,0x70110E9E,0x70112409,0x70130193,0x70138409,0x7014A609,0x7015FB44,0x70188B2D,0x7018A71A,0x70192F3F,
  0x701A044B,0x701AB844,0x701CE744,0x701F3C7A,0x701F531A,0x7020842D,0x70217F9C,0x7022FE09,0x7025265E,0x70260582,
  0x7026618E,0x702804A4,0x70287D34,0x70288B7A,0x702AD57A,0x702C095D,0x702E229E,0x702F353F,0x70317F09,0x70320C77,
  0x70321744,0x7035091A,0x70357BA6,0x7038117E,0x703A0E37,0x703A519C,0x703ACB34,0x703C6909,0x703E760A,0x703EAC09,
  0x7040FF3F,0x7046983F,0x70477777,0x7047E9A6,0x70480F09,0x7048F75D,0x7049A29F,0x704A0E00,0x704BCA29,0x704CA209,
  0x704CA52C,0x704D7B02,0x704E6B3F,0x704EE07A,0x704F5787,0x704FB81B,0x7054251B,0x7054647F,0x7054D267,0x7054F53F,
  0x70568109,0x70581265,0x705A0F37,0x705A9E93,0x705AAC7A,0x705E55A4,0x705FA39C,0x70617B1A,0x7062B81F,0x7062CB09,
  0x70662A82,0x7066550F,0x7066B93F,0x70695A1A,0x706AC99E,0x706BB91A,0x706D151A,0x706E103F,0x706E6D1A,0x70700D09,
  0x7070133F,0x70708B1A,0x7070AA07,0x7070D53F,0x7071BC67,0x70720D49,0x70723C3F,0x7072FE09,0x7073623F,0x7073CB09,
  0x70741458,0x7076301B,0x7077812D,0x70788BA6,0x7079903F,0x7079B31A,0x707BE83F,0x707CE33F,0x707DA179,0x707DB91A,
  0x707E431B,0x7081051A,0x7081EB09,0x7085360A,0x7085C201,0x7085C61B,0x7086C18B,0x7086CE53,0x70879E11,0x7087A758,
  0x7089768D,0x708A093F,0x708BCD02,0x708CB63F,0x708CF209,0x708D095E,0x708F47A6,0x7090B73F,0x7093C1A2,0x70962037,
  0x70968409,0x7097410A,0x7097519C,0x709AC43F,0x709C453F,0x709CD144,0x709E2982,0x709F2D9E,0x70A04B44,0x70A2B309,
  0x70A6BD3E,0x70A6CC44,0x70A7033E,0x70A7418F,0x70A8A552,0x70A8D344,0x70A8E33F,0x70A9831A,0x70AC087F,0x70AD4313,
  0x70AE2A09,0x70AED509,0x70AF0929,0x70B13D7A,0x70B14E1B,0x70B25877,0x70B30609,0x70B3171A,0x70B51A3F,0x70B5E822,
  0x70B7AAA6,0x70B7E417,0x70B8F629,0x70B9508B,0x70BB5B09,0x70BBE99C,0x70BC1052,0x70BC481A,0x70BD961A,0x70BE8E3F,
  0x70C28844,0x70C59C7F,0x70C6AC14,0x70C7F23F,0x70C94E4B,0x70C9C61A,0x70CA9777,0x70CA9B1A,0x70CD0D44,0x70CD6009,
  0x70CE8C7A,0x70CF4944,0x70D07E7F,0x70D3133F,0x70D3791A,0x70D82344,0x70D8C244,0x70D923A6,0x70DA481A,0x70DB981A,
  0x70DDA862,0x70DDEF3F,0x70DEE209,0x70DF2F1A,0x70DFF71B,0x70E28499,0x70E4221A,0x70E56E8B,0x70E72C09,0x70E9973F,
  0x70EA1A1A,0x70EA5A09,0x70EBA53F,0x70ECE409,0x70EE505B,0x70EE86A2,0x70EF0009,0x70F08709,0x70F0885D,0x70F0961A,
  0x70F1A14B,0x70F35A1A,0x70F3958E,0x70F74F14,0x70F75400,0x70F8AE52,0x70F9277A,0x70F94A09,0x70FD453F,0x70FD467A,
  0x70FF768B,0x7400E83F,0x7402E18B,0x74042B49,0x7404F144,0x7405A587,0x740AE13F,0x740B127F,0x740C2E1A,0x740CEE3F,
  0x740EA409,0x7410E017,0x7411A05E,0x7411B21A,0x7412134A,0x7412B32E,0x74134813,0x74136A49,0x7413EA44,0x7414D009,
  0x7415759C,0x7415F509,0x74190A7A,0x741BB209,0x741EB17A,0x7422BB3F,0x7423449C,0x74238D9E,0x7424353F,0x74255461,
  0x7426AC1A,0x7426FF9E,0x7428693F,0x74291709,0x74295909,0x74297245,0x7429818B,0x7429AF2D,0x742B622F,0x742F680F,
  0x7431700A,0x74317409,0x74317E77,0x743357A6,0x7433E99E,0x74342B3F,0x74367545,0x74375F7C,0x7438229C,0x7438B719,
  0x74398987,0x743AEF46,0x743AF444,0x743C243F,0x743CDE37,0x743E2B77,0x743EEA9E,0x743F8E09,0x743FC23B,0x7440BB2D,
  0x7440BE47,0x74421809,0x74427F03,0x74428B09,0x7444015C,0x74452D3F,0x74458A7A,0x74460D37,0x7446A037,0x7446B38B,
  0x744AA49E,0x744CA14B,0x744D2855,0x744D6D3F,0x744DBD29,0x7450CD3F,0x7451BA9C,0x74547D1A,0x7456121B,0x74563C33,
  0x7458F307,0x7459093F,0x745AAA3F,0x745C2E3E,0x745D4314,0x745F007A,0x7460FA3F,0x7463C23F,0x74650C09,0x746A848B,
  0x746DFA7A,0x746F889E,0x7470693F,0x7470FD44,0x74718B09,0x7473B409,0x74744634,0x74754807,0x74761F52,0x74778609,
  0x74782722,0x7478A62C,0x7478DEA6,0x747A9058,0x74803F72,0x74811409,0x7483C28F,0x7484695D,0x74852A67,0x74860B1A,
  0x74866962,0x74866F9E,0x74867A22,0x7486E222,0x74872E3F,0x74882A3F,0x7488A816,0x7488BB1A,0x74892729,0x748A0D1B,
  0x748A285E,0x748B237A,0x748D0809,0x748DAA3F,0x748F3C09,0x748FBF62,0x748FC21A,0x74905072,0x7490BC0A,0x74911A77,
  0x7493DA0E,0x7497792D,0x7497819E,0x749B893F,0x749D797C,0x749D8F3F,0x749E7537,0x749EAF09,0x749EF57A,0x74A02F1A,
  0x74A0633F,0x74A2E61A,0x74A5283F,0x74A57E65,0x74A58C8B,0x74A5E33F,0x74A6CD09,0x74A72247,0x74A78E9E,0x74A7EA07,
  0x74A9813F,0x74AB9313,0x74ACB98F,0x74AD981A,0x74B05949,0x74B57E9E,0x74B58709,0x74B6B6A2,0x74B7253F,0x74B8398B,
  0x74B8A83F,0x74BC6B44,0x74BEF349,0x74BFC019,0x74C14F3F,0x74C17E47,0x74C24607,0x74C41252,0x74C530A6,0x74C63B0F,
  0x74C90F51,0x74C92920,0x74CA6081,0x74CC4009,0x74D02B02,0x74D0823C,0x74D21D3F,0x74D2858B,0x74D42307,0x74D43533,
  0x74D4DD6E,0x74D55862,0x74D5C651,0x74D5E809,0x74D63707,0x74D6E53F,0x74D6EA8B,0x74D7CA65,0x74D80952,0x74D83E44,
  0x74DA3826,0x74DA7837,0x74DA8887,0x74DADA1F,0x74DAEA8B,0x74DDF089,0x74DE2B4B,0x74DFB91A,0x74DFBF4B,0x74E14762,
  0x74E1828B,0x74E1B609,0x74E20C07,0x74E28C52,0x74E2E71A,0x74E2F509,0x74E50B44,0x74E51752,0x74E5434B,0x74E5F944,
  0x74E6B847,0x74E6E222,0x74E79845,0x74E7C61B,0x74E98709,0x74E9BF3F,0x74EA3A87,0x74EAE81B,0x74EB807A,0x74ECB207,
  0x74EF4B62,0x74F06D0F,0x74F2FA9C,0x74F4417A,0x74F6121B,0x74F61C38,0x74F67A7A,0x74F90F3F,0x74F92C8F,0x74F9CA5D,
  0x74FA298F,0x74FC457E,0x74FC773F,0x74FECE87,0x78009E7A,0x78028B09,0x7802B11A,0x7802F89C,0x78034F5E,0x7804738B,
  0x7804E33F,0x7806C93F,0x78078F3F,0x78084D3F,0x780CB844,0x780CF01A,0x780E3E3F,0x780F811A,0x78119D1A,0x7811DC9C,
  0x7816993F,0x7817355E,0x7817BE3F,0x7818810F,0x7818A83F,0x7818EC2C,0x7819F745,0x781A323F,0x781C3C29,0x781C5A7D,
  0x781C9D7F,0x781D4A9E,0x781DBA3F,0x781F7C5E,0x781FDB7A,0x78205187,0x7820A55D,0x78218429,0x7823277A,0x7823AE1B,
  0x7824AF02,0x7824BE1A,0x7825993F,0x7825AD7A,0x7826A69E,0x7828CA81,0x7829ED0E,0x782B4644,0x782B603F,0x782B6415,
  0x782BCB22,0x782DAD3F,0x782EEF5E,0x782F023E,0x78305D9E,0x78312B9E,0x7831C109,0x78321B1F,0x7833C67A,0x7834093F,
  0x7834865E,0x7834B43F,0x7834FDA6,0x7836CC62,0x7837167A,0x783A8409,0x783EA15E,0x783F4D09,0x7840E47A,0x78421C29,
  0x7844FD87,0x7845588F,0x7845B33F,0x7845C422,0x7845DC3F,0x78465C2D,0x7846D47A,0x78471D7A,0x78485937,0x7849D77A,
  0x784B8758,0x784F4309,0x784F9B45,0x78507C45,0x78521A7A,0x7852379E,0x7853339C,0x78542E1F,0x7857733F,0x7858603F,
  0x78595E7A,0x7859682D,0x785B643F,0x785C5E3F,0x785DC847,0x785ECC09,0x78605B87,0x7860897A,0x7862563F,0x7864A01A,
  0x7864C009,0x78655979,0x7867D709,0x786829A2,0x786A1F1B,0x786A893F,0x786C1C09,0x786C8407,0x786CAB62,0x78719C1B,
  0x7871BA7F,0x78725D1A,0x78736B59,0x78746244,0x78753E09,0x787689A2,0x7878263F,0x7878718B,0x78798409,0x787B8A09,
  0x787E429E,0x787E6109,0x7881027C,0x78818C5D,0x7883713F,0x78843C82,0x7885171A,0x7885F43F,0x78862E52,0x78886D09,
  0x788A208F,0x788CB587,0x788DAF79,0x7890A29E,0x78923E5E,0x78929C44,0x7894B47C,0x78960D09,0x78966E3F,0x7896829E,
  0x7896841B,0x7898E81F,0x7899879C,0x789A1855,0x789ED07A,0x789F5B3F,0x789F6A77,0x789F7009,0x789F877E,0x789FAA3F,
  0x78A03F07,0x78A10687,0x78A2A05D,0x78A3E409,0x78A5048B,0x78A6A025,0x78A7C709,0x78A8737A,0x78ABBB7A,0x78AC4422,
  0x78ACC037,0x78AF0844,0x78B46A3F,0x78B5543F,0x78B5F23F,0x78B6FE7A,0x78BAF91A,0x78BB5C5E,0x78BC1A1A,0x78BDBC7A,
  0x78C05A87,0x78C11D7A,0x78C1A79E,0x78C1AE25,0x78C21379,0x78C3E97A,0x78C4FA50,0x78C57D9F,0x78C5E58B,0x78C5F83F,
  0x78C88182,0x78C8843F,0x78CA045E,0x78CA3909,0x78CD558B,0x78CF2F3F,0x78CFF93F,0x78D16209,0x78D2945C,0x78D6B28C,
  0x78D6D6A2,0x78D6DC57,0x78D6F07A,0x78D7523F,0x78D75F09,0x78D8409C,0x78DA6E1A,0x78DAAF3F,0x78DB2F8B,0x78DC873F,
  0x78DD082D,0x78DD120A,0x78DD333F,0x78DEE48B,0x78E04D82,0x78E0C57A,0x78E10307,0x78E22C3F,0x78E36D29,0x78E3B537,
  0x78E3DE09,0x78E4002D,0x78E61C3E,0x78E7D137,0x78E8B69E,0x78EB463F,0x78EDBC63,0x78EE4C29,0x78F09B3F,0x78F1C61A,
  0x78F2387A,0x78F29E67,0x78F50558,0x78F5573F,0x78F5FD3F,0x78F7BE7A,0x78F88247,0x78F9B45E,0x78FBD809,0x78FD9409,
  0x78FE3D45,0x78FF5744,0x7C004D3F,0x7C010A8B,0x7C019109,0x7C034C79,0x7C035E9C,0x7C03AB9C,0x7C03D879,0x7C04D009,
  0x7C050767,0x7C0A3F7A,0x7C0BC67A,0x7C0C5F29,0x7C0CF19C,0x7C0CFA3F,0x7C0ECE1A,0x7C10C902,0x7C11BE09,0x7C11CB3F,
  0x7C152D72,0x7C162A3F,0x7C168979,0x7C19603F,0x7C19E334,0x7C1AC03F,0x7C1B933F,0x7C1C4E47,0x7C1C687A,0x7C1CF13F,
  0x7C1DD99C,0x7C1E5252,0x7C210D1A,0x7C210E1A,0x7C214A44,0x7C23027A,0x7C249909,0x7C258645,0x7C25A32C,0x7C26341B,
  0x7C266479,0x7C296F09,0x7C2A3144,0x7C2ACA09,0x7C2ADB9C,0x7C2C6729,0x7C2E0D12,0x7C2EBD34,0x7C2EDD7A,0x7C310E1A,
  0x7C31FA7F,0x7C33F93F,0x7C36263F,0x7C38668B,0x7C38AD7A,0x7C39539E,0x7C39853F,0x7C3B2D09,0x7C3D2B3F,0x7C3E743F,
  0x7C3E8216,0x7C41A25E,0x7C468557,0x7C49CFA2,0x7C49EB9C,0x7C4B2609,0x7C4D8F37,0x7C4FAD29,0x7C4FB50A,0x7C4FCD09,
  0x7C504909,0x7C507944,0x7C573C37,0x7C575837,0x7C59B109,0x7C5CF844,0x7C5E98A2,0x7C60973F,0x7C60DB9E,0x7C613009,
  0x7C616607,0x7C619338,0x7C62E71A,0x7C630507,0x7C64567A,0x7C646C47,0x7C669A3F,0x7C669D8B,0x7C66EF2D,0x7C67A244,
  0x7C67AB76,0x7C68B93F,0x7C692B3F,0x7C69F61A,0x7C6B9C62,0x7C6D1252,0x7C6D6209,0x7C6DF809,0x7C70DB44,0x7C72E78B,
  0x7C739829,0x7C73EB3F,0x7C752D7A,0x7C763544,0x7C76683F,0x7C77169F,0x7C787E7A,0x7C78B29B,0x7C7A9144,0x7C7B1C49,
  0x7C7BBF7A,0x7C7D219E,0x7C7D3D3F,0x7C7EF9A2,0x7C852F3F,0x7C85305E,0x7C86F39E,0x7C87671A,0x7C87CE29,0x7C89313F,
  0x7C89567A,0x7C8BB57A,0x7C8BCA87,0x7C8EE48B,0x7C90E962,0x7C91227A,0x7C942A3F,0x7C94B269,0x7C95F31A,0x7C97E13F,
  0x7C982479,0x7C9A1D09,0x7C9A5493,0x7C9EBD29,0x7CA05E49,0x7CA1773F,0x7CA1AE09,0x7CA23E3F,0x7CA4499C,0x7CA53E49,
  0x7CA62A37,0x7CA8EC37,0x7CAB6009,0x7CACB214,0x7CAD4F1A,0x7CAD741A,0x7CAF775E,0x7CB073A4,0x7CB0C244,0x7CB15D3F,
  0x7CB21B1A,0x7CB27D44,0x7CB30A9E,0x7CB3531A,0x7CB56644,0x7CB59B87,0x7CB59F3F,0x7CB7330E,0x7CB8DA58,0x7CB8E636,
  0x7CB94C16,0x7CBB8A5D,0x7CBFAE72,0x7CBFB11B,0x7CC06F09,0x7CC0AA52,0x7CC18009,0x7CC2257A,0x7CC25584,0x7CC2949C,
  0x7CC2C687,0x7CC3853F,0x7CC3A109,0x7CC518A6,0x7CC53709,0x7CC6B67F,0x7CC8823F,0x7CC8DF09,0x7CC95A22,0x7CCCB844,
  0x7CD1AD09,0x7CD1C309,0x7CD2DA09,0x7CD3E53F,0x7CD4A879,0x7CD54429,0x7CD56607,0x7CD62C09,0x7CD6619C,0x7CD95C34,
  0x7CD9A03F,0x7CDB980E,0x7CDC733F,0x7CDFA129,0x7CE2698B,0x7CE2CA45,0x7CE53F3F,0x7CE87F79,0x7CE8B129,0x7CE9D32D,
  0x7CEC798B,0x7CECB109,0x7CED8D52,0x7CEDC607,0x7CF05F09,0x7CF0E563,0x7CF17E87,0x7CF31B47,0x7CF34D09,0x7CF6668D,
  0x7CF8547A,0x7CF8801A,0x7CF90E7A,0x7CFAD6A4,0x7CFADF09,0x7CFC1609,0x7CFD6B9C,0x7CFF4D03,0x80000B44,0x80006E09,
  0x80018438,0x80030D19,0x80038477,0x80045F09,0x8005183F,0x80051F95,0x8006D99E,0x8007947A,0x800C6709,0x800CF907,
  0x800D3F7A,0x800EA986,0x80124209,0x80131644,0x8013823F,0x8013BE45,0x80184422,0x8018A77A,0x80193444,0x8019707A,
  0x801D3909,0x801F0226,0x801F1251,0x8020DA79,0x8020FD7A,0x80239503,0x80248F1A,0x8025D23F,0x8026891F,0x80276C1A,
  0x80299493,0x802A13A4,0x802AA88F,0x802AF63E,0x802BF92D,0x802D1A9E,0x802DBF1A,0x802EC33F,0x802EDE3F,0x8030494B,
  0x8030DC8B,0x8030E037,0x8031F07A,0x80325344,0x80342851,0x8035C19C,0x8037735C,0x8038967D,0x8038BC3F,0x8038FB44,
  0x80398C7A,0x803C0487,0x803C203F,0x803E4F53,0x803FD409,0x8041263F,0x80433F45,0x80456B29,0x8045DD44,0x80471509,
  0x8047867A,0x80482C9B,0x80489F3B,0x80497109,0x804A1409,0x804AF281,0x804B507F,0x804C5D59,0x804DCB3F,0x804E707A,
  0x804E817A,0x80501B5E,0x8053E029,0x80542D7A,0x80549C7A,0x8054D93F,0x8054E309,0x8056F22D,0x8057197A,0x8058F849,
  0x805A0447,0x805A702C,0x805B6547,0x805FC509,0x8060363F,0x8060B72D,0x8061321A,0x80646F29,0x80647C8D,0x80656D7A,
  0x80657C09,0x80659929,0x80691A4A,0x8069333F,0x806A001A,0x806A3416,0x806C1B49,0x806D7107,0x806DDE11,0x806F1C3F,
  0x806FB08B,0x8070393F,0x80711F45,0x80717A3F,0x8072643F,0x8075BF7A,0x8076C253,0x8078710E,0x807ABF38,0x807B1E1D,
  0x807B3E7A,0x807C0A9E,0x807C623B,0x807D143F,0x807D3A29,0x807FF845,0x80802C2C,0x80822309,0x8082F578,0x8082FE0A,
  0x8083F609,0x8084263F,0x80848944,0x8086D97A,0x8086F244,0x80878F9C,0x8088009E,0x80891787,0x8089437A,0x808A8BA6,
  0x808ABD7A,0x808AF75A,0x808C9746,0x808DB737,0x808F1D87,0x808F979C,0x8091330F,0x80929F09,0x80953A09,0x80962149,
  0x80969809,0x8096B11B,0x8096CA2D,0x80999B58,0x8099CF8B,0x8099E782,0x809B2044,0x809FE489,0x809FF57A,0x80A2FC0F,
  0x80A5890F,0x80A63C07,0x80A99709,0x80AB4D5E,0x80ACAC45,0x80AD169C,0x80AE5487,0x80AF1909,0x80AF9FA2,0x80B03D09,
  0x80B07B9E,0x80B23493,0x80B54E29,0x80B5753F,0x80B65544,0x80B6863F,0x80B82AA4,0x80B9465E,0x80B97AA2,0x80B98909,
  0x80BC3777,0x80BE0509,0x80BEAF3B,0x80BF21A6,0x80C01E44,0x80C16E37,0x80C32709,0x80C41B8B,0x80C42972,0x80C5E652,
  0x80C5F20F,0x80C6AB93,0x80C75565,0x80CA5299,0x80CC123F,0x80CC9C5C,0x80CE6237,0x80CEB97A,0x80CF4149,0x80CFA23F,
  0x80D04A93,0x80D09B3F,0x80D1CE09,0x80D21D0F,0x80D2E55D,0x80D4A53F,0x80D60509,0x80DA13A2,0x80DAC293,0x80DACE3F,
  0x80DB1745,0x80E01D1A,0x80E1BF3F,0x80E4BA44,0x80E5401B,0x80E63C9C,0x80E65009,0x80E769A4,0x80E82C37,0x80E86F1A,
  0x80E8A49E,0x80EA0787,0x80EA0B9F,0x80EA9609,0x80EB7799,0x80ED2C09,0x80F0CF77,0x80F1A43F,0x80F1B229,0x80F3DA29,
  0x80F3EF50,0x80F5031B,0x80F5AE3B,0x80F5B58B,0x80FB063F,0x80FF603F,0x84002D67,0x8400D282,0x84011246,0x84016E3E,
  0x84028340,0x84032845,0x84051109,0x84083A44,0x840B2D7A,0x840C6D1A,0x840D8E29,0x840F4C09,0x84100D49,0x84119E7A,
  0x84139F9E,0x84144D44,0x8415D33F,0x84160C17,0x8416239E,0x8416F987,0x8417EF93,0x84183A77,0x84188845,0x8419857A,
  0x841B5E5C,0x841B7744,0x841C709E,0x841EA379,0x841FE829,0x8421F13F,0x8422897A,0x84238877,0x8425197A,0x8425DB7A,
  0x84262B5E,0x8427127F,0x84278909,0x84285907,0x84299909,0x842AFD37,0x842B2B22,0x842E147F,0x842E277A,0x842F5709,
  0x8430952D,0x84349737,0x8437D57A,0x84383509,0x8438387A,0x84398F2C,0x8439FC5E,0x843A4B44,0x843C4C14,0x843C999E,
  0x843CFC3F,0x843DC61A,0x843E0379,0x843E923F,0x84416709,0x8446939C,0x8446FE3F,0x8447653F,0x84488007,0x844BF52D,
  0x8450753F,0x8451817A,0x84523445,0x8454DF3F,0x8455A57A,0x84573352,0x8457EB49,0x8457F750,0x845A3E1A,0x845B123F,
  0x845C3122,0x845CF344,0x845F047A,0x8461A01B,0x8463D652,0x8464DD3F,0x8467E83F,0x84683E44,0x84687809,0x8469915E,
  0x84699337,0x846EBC5E,0x846FCE62,0x8470D7A2,0x8471277F,0x84716A3F,0x8472938B,0x84742A9E,0x8474609E,0x8476373F,
  0x8478488F,0x84788B09,0x8478AC1A,0x847A8838,0x847B5744,0x847BEB22,0x847C9B53,0x847CEE1A,0x847D7E1A,0x847E408B,
  0x84802D1A,0x84850609,0x8488E109,0x8489AD09,0x848A8D1A,0x848C8D09,0x848DC71A,0x848E0C09,0x848EDF82,0x848F6922,
  0x84900A0A,0x84926544,0x8492E53F,0x8493A03F,0x8493B29E,0x84943709,0x8494593B,0x84969058,0x8496D81B,0x8498667A,
  0x8498A78B,0x849A403B,0x849CA60A,0x849E562D,0x849FB53F,0x84A06E79,0x84A13409,0x84A1B73E,0x84A1D179,0x84A3290A,
  0x84A42379,0x84A4667A,0x84A6C844,0x84A82434,0x84A8E43F,0x84A93E37,0x84A9C43F,0x84AB1A09,0x84AC1609,0x84AD583F,
  0x84AD8D09,0x84AEDE9C,0x84B15309,0x84B1E252,0x84B1E409,0x84B2611A,0x84B4DB7F,0x84B5171A,0x84B5417A,0x84B59C45,
  0x84B8021A,0x84B89087,0x84B8B857,0x84BA207F,0x84BA3B19,0x84BA5999,0x84BB268B,0x84BB691B,0x84BE523F,0x84C0655D,
  0x84C0EF7A,0x84C1C145,0x84C5A644,0x84C6928B,0x84C7BB29,0x84C7EA82,0x84C9B21F,0x84CC1147,0x84CC633F,0x84CCA829,
  0x84CFBF2A,0x84D1C144,0x84D32809,0x84D3D53F,0x84D47E37,0x84D6D007,0x84D7DE3F,0x84D81B87,0x84D9E0A2,0x84DB643F,
  0x84DBA43F,0x84DBAC3F,0x84DBFC5E,0x84DD208B,0x84DD841A,0x84E0581B,0x84E3428D,0x84E65782,0x84E9863F,0x84E9C1A4,
  0x84EAED76,0x84EB188B,0x84EBEF1A,0x84EE7F3F,0x84EEE47A,0x84EF1844,0x84F03B29,0x84F1471A,0x84F1F759,0x84F2C19E,
  0x84F3EB29,0x84F5EB9E,0x84F70329,0x84FCAC09,0x84FCE629,0x84FCFE09,0x84FD277F,0x84FDD144,0x84FE403F,0x84FFC21A,
  0x8801F98B,0x8803487C,0x8803550A,0x88039E09,0x8803E962,0x88074B47,0x880AA345,0x880CE08B,0x880F1006,0x880F627F,
  0x880FA279,0x88103209,0x88108F3F,0x8811963F,0x88124E6D,0x8813BF29,0x8815441A,0x8815663F,0x8815C53F,0x8817A809,
  0x8818F15E,0x88190809,0x881A147F,0x881DFC1A,0x881E5A09,0x881EC816,0x881FA109,0x88200D09,0x88225B37,0x88250850,
  0x88251037,0x88252C0A,0x88259387,0x8828B33F,0x8828FB45,0x88294972,0x88299C7A,0x8829BF07,0x882C3109,0x882F929C,
  0x88303745,0x88308A58,0x88329B7A,0x8833148B,0x8833740E,0x8834FE14,0x88365F47,0x8836CF3F,0x883A3037,0x883D2434,
  0x883F273F,0x883F4A8B,0x883F997E,0x883FD33F,0x8840333F,0x88403B3F,0x8843E11A,0x8844773F,0x8844F65E,0x8846049C,
  0x884AEA8B,0x884B397E,0x884D7C09,0x884F591A,0x88517A5E,0x8851F209,0x8851FB37,0x8852EB9C,0x88532E44,0x88539509,
  0x8853D43F,0x88541F34,0x88546B8B,0x88548EA6,0x8854E09C,0x8856A629,0x88572129,0x885A0662,0x885A921A,0x885DFB9E,
  0x885E547A,0x8863C53F,0x8863DF09,0x88644009,0x8866393F,0x88665A09,0x8866A509,0x886746A2,0x8867DC3F,0x88684B62,
  0x88693D3F,0x886AB1A6,0x886B6E09,0x886BDB09,0x886C609C,0x886D2D3F,0x886EEB3F,0x886FD422,0x88701509,0x88708C49,
  0x8871B11B,0x8871E507,0x8873848C,0x8874603F,0x8874773F,0x8875561A,0x8875987A,0x8876B91F,0x88787344,0x88797E49,
  0x887ABC1A,0x887B2C9E,0x887E9B09,0x887FD59E,0x8881B93F,0x8883227A,0x8886033F,0x88871719,0x88892F3F,0x888AF544,
  0x888E683F,0x888FA43F,0x88900945,0x88908D1A,0x88964E1B,0x88998687,0x889B397A,0x889B749E,0x889CAD1A,0x889E6893,
  0x889E969E,0x889F6F7A,0x889FFA2D,0x88A0BE3F,0x88A25E45,0x88A29E6F,0x88A2D73F,0x88A3037A,0x88A47909,0x88A6C679,
  0x88A9B709,0x88ACC09F,0x88AD4367,0x88ADD27A,0x88AE0709,0x88AE35A4,0x88B11144,0x88B29109,0x88B3625E,0x88B4A649,
  0x88B4BE3F,0x88B7EB09,0x88B8633C,0x88B8993F,0x88B8F761,0x88B94509,0x88B9519C,0x88B9B859,0x88BA747F,0x88BCC13F,
  0x88BD457A,0x88BFE43F,0x88C08B09,0x88C1749E,0x88C2273F,0x88C2558B,0x88C34434,0x88C3979C,0x88C6264C,0x88C66309,
  0x88C6E83F,0x88C78F9E,0x88C9D047,0x88C9E882,0x88CB8709,0x88CE3F3F,0x88CEFA3F,0x88CF983F,0x88CFCD8B,0x88D2749E,
  0x88D50C62,0x88D54609,0x88D7F602,0x88D82E44,0x88D98F45,0x88DA043F,0x88DDB83F,0x88DE393B,0x88DE7C0E,0x88DEA976,
  0x88E0563F,0x88E0F345,0x88E3AB3F,0x88E64B45,0x88E71298,0x88E87F09,0x88E9A437,0x88E9FE09,0x88EF161B,0x88F0311A,
  0x88F0771A,0x88F15529,0x88F2BD53,0x88F2CE09,0x88F3D59F,0x88F4DA44,0x88F56E3F,0x88F6DC3F,0x88F7BFA6,0x88F7C793,
  0x88F8723F,0x88FC5D1A,0x88FCA6A0,0x88FEB60E,0x8C006D09,0x8C04BA22,0x8C04FF93,0x8C052889,0x8C054D3F,0x8C05723F,
  0x8C08798B,0x8C08AA09,0x8C09F41B,0x8C0C875E,0x8C0C9077,0x8C0D763F,0x8C0EE362,0x8C0F6F67,0x8C0F7E86,0x8C0FC93F,
  0x8C10D479,0x8C142A1A,0x8C14B49E,0x8C15C73F,0x8C175944,0x8C17B63F,0x8C18019E,0x8C195207,0x8C19B50A,0x8C1A474B,
  0x8C1ABF7A,0x8C1D9644,0x8C1E801A,0x8C210A87,0x8C21143F,0x8C22D23B,0x8C25053F,0x8C26AA09,0x8C293709,0x8C2A8507,
  0x8C2DAA09,0x8C2E727A,0x8C30668F,0x8C339609,0x8C340162,0x8C34463F,0x8C34FD3F,0x8C3AE347,0x8C3B4A8E,0x8C3BAD5C,
  0x8C3F4453,0x8C426D3F,0x8C444F40,0x8C44A51A,0x8C44BB89,0x8C450058,0x8C459829,0x8C47BE22,0x8C496276,0x8C49B6A6,
  0x8C4B1429,0x8C4E4649,0x8C4EBB07,0x8C4F0029,0x8C52197D,0x8C53C39C,0x8C554A44,0x8C564647,0x8C56C55D,0x8C587709,
  0x8C59739F,0x8C5A251B,0x8C5AC13F,0x8C5AF89C,0x8C5BF01B,0x8C5C2093,0x8C5EBD3F,0x8C604F1A,0x8C61A31B,0x8C642282,
  0x8C64A263,0x8C65A37F,0x8C6794A6,0x8C683A3F,0x8C68C89E,0x8C6A3B7A,0x8C6A8D93,0x8C6BDB3F,0x8C6D773F,0x8C6FB97F,
  0x8C705A44,0x8C711251,0x8C71F87A,0x8C736E2F,0x8C73DA7F,0x8C763F1B,0x8C77127A,0x8C77790A,0x8C790937,0x8C79679E,
  0x8C79F57A,0x8C7A005E,0x8C7A1577,0x8C7A3D9C,0x8C7AAA09,0x8C7B9D09,0x8C7C9209,0x8C7CB52D,0x8C7F3B1B,0x8C828309,
  0x8C83940A,0x8C83DF5E,0x8C83E17A,0x8C83E83F,0x8C84421A,0x8C847417,0x8C859009,0x8C85C137,0x8C861E09,0x8C862A3F,
  0x8C86DD87,0x8C88811A,0x8C89A54D,0x8C8ACD3F,0x8C8B487F,0x8C8B838B,0x8C8C2929,0x8C8D2844,0x8C8E0D9E,0x8C8EF209,
  0x8C8FE909,0x8C902D87,0x8C90D35E,0x8C91A409,0x8C938BA4,0x8C941F1A,0x8C94611A,0x8C94DF29,0x8C986B09,0x8C98857A,
  0x8C9A8F79,0x8C9F3B3C,0x8CA02C0A,0x8CA2293F,0x8CA2F53F,0x8CA3EC7A,0x8CA5CF3F,0x8CA6DF87,0x8CA96D3F,0x8CA96F23,
  0x8CA98244,0x8CAAB529,0x8CAACE9C,0x8CB0E97A,0x8CB50E1A,0x8CB64F1A,0x8CB84A7A,0x8CB87E44,0x8CBEBE9C,0x8CBFA67A,
  0x8CBFEA29,0x8CC12165,0x8CC24609,0x8CC5B479,0x8CC5D07A,0x8CC68144,0x8CC84B2E,0x8CC8CD7A,0x8CC9E93F,0x8CCB4945,
  0x8CCBDF2D,0x8CCDE85D,0x8CCDFE00,0x8CCE4E29,0x8CCF0922,0x8CD0668B,0x8CD0B29C,0x8CD12145,0x8CD1A6A2,0x8CD68979,
  0x8CD9D69C,0x8CDC029E,0x8CDCD437,0x8CDD0BA2,0x8CDEE67A,0x8CDEF99C,0x8CDF2CA6,0x8CE042A6,0x8CE0819E,0x8CE1179E,
  0x8CE5C07A,0x8CE5EF3F,0x8CE7483B,0x8CE80716,0x8CE9B420,0x8CE9EE44,0x8CE9FF22,0x8CEA487A,0x8CEBC63F,0x8CEC4B22,
  0x8CEC7B09,0x8CEDE18F,0x8CEEFD9E,0x8CF11249,0x8CF3197E,0x8CF4F509,0x8CF5A37A,0x8CF67D5C,0x8CF6817F,0x8CF71000,
  0x8CF7735E,0x8CF8C544,0x8CFABA09,0x8CFADD3F,0x8CFD183F,0x8CFD4929,0x8CFDDE79,0x8CFDF06D,0x8CFE5709,0x8CFE7477,
  0x90004E2D,0x9000DB7A,0x9001173F,0x90013B79,0x9002A920,0x9003253F,0x9006287A,0x9006DB3F,0x9006F28B,0x9009D085,
  0x9009DF44,0x900A487A,0x900CC834,0x900DCB1B,0x900E84A2,0x900F0C2D,0x90105744,0x90119507,0x90150629,0x9016BA3F,
  0x90173F3F,0x9017AC3F,0x9017C83F,0x90187C7A,0x901ACA1B,0x901B0E2F,0x901C233F,0x901D279E,0x901F097F,0x901F9487,
  0x9020C237,0x9020D752,0x90215538,0x90235B07,0x9025F23F,0x9027E409,0x902AEE9C,0x902B3433,0x902BD23F,0x902C0909,
  0x902E1C44,0x902F469F,0x90324B2D,0x9034FC2D,0x9035A209,0x9035EA7F,0x90380C29,0x90395E7F,0x90395F07,0x903A7277,
  0x903AA05E,0x903C1D3C,0x903C9209,0x903EAB1B,0x903FC33F,0x903FEA3F,0x9041B28F,0x9045285D,0x90474882,0x9047C244,
  0x9048468B,0x90486C74,0x90489A2D,0x9049FA44,0x904C02A6,0x904C8137,0x904CC509,0x904CE52D,0x904D4A79,0x904DE209,
  0x904E2B3F,0x9051F837,0x9056711A,0x90585193,0x9059AF8B,0x905A0884,0x905C441C,0x905E443F,0x905F7A09,0x9060F109,
  0x9061AE44,0x90623F09,0x90633B7A,0x90649B29,0x9064AD3F,0x90658444,0x90671C3F,0x9068C349,0x9069897A,0x906AEB52,
  0x906CAC2C,0x906EBB2D,0x9070658B,0x90706929,0x90724009,0x90728279,0x90735A49,0x9074AE0F,0x9074F23F,0x9075BC5E,
  0x9077EE1A,0x90784144,0x9078B29C,0x9079CF9E,0x907BC68B,0x907E439E,0x90808F3F,0x90812A09,0x90815809,0x9081757A,
  0x9082C36E,0x90840D09,0x9085931A,0x90869B9E,0x9088551A,0x908A801A,0x908C4309,0x908D6C09,0x908D6E22,0x908D781F,
  0x90935A1B,0x90941262,0x9094973F,0x9094E41F,0x9095073F,0x90972E1A,0x9097D529,0x9097F37A,0x9098383F,0x909A4A87,
  0x909A778B,0x909B6F09,0x909C4A09,0x909D7D1B,0x909F229F,0x90A25B09,0x90A3655E,0x90A57D3F,0x90A5AF3F,0x90A82207,
  0x90AB967F,0x90AC6D09,0x90ADF7A6,0x90AE1B87,0x90B02144,0x90B0ED09,0x90B11C22,0x90B1341B,0x90B14149,0x90B1447A,
  0x90B17644,0x90B21F09,0x90B33929,0x90B6227A,0x90B68658,0x90B79009,0x90B93109,0x90B9429E,0x90B9F949,0x90BA093F,
  0x90C0462D,0x90C11582,0x90C1195E,0x90C1C609,0x90C54AA6,0x90C7109E,0x90C7921B,0x90C7D89E,0x90C97E3F,0x90CAFA34,
  0x90CC7A3F,0x90CCDF44,0x90CDB62D,0x90CDE809,0x90CEB88B,0x90CF155E,0x90CF7D3C,0x90D09240,0x90D20B5E,0x90D3CF0E,
  0x90D4329E,0x90D473A6,0x90D7333F,0x90D7EB8B,0x90D8F39E,0x90DA7229,0x90DAF97E,0x90DD5D09,0x90DF7DA4,0x90E17B09,
  0x90E2028B,0x90E2BA44,0x90E4B07D,0x90E5B129,0x90E6438A,0x90E6BA02,0x90E7C438,0x90E8680F,0x90E95E1A,0x90EB501A,
  0x90ECE35E,0x90ECEA09,0x90EEC77A,0x90EF689F,0x90F04C5E,0x90F15731,0x90F1AA7A,0x90F30540,0x90F6443F,0x90F65287,
  0x90F80C7A,0x90F82E07,0x90F89146,0x90F9703F,0x90F9B73F,0x90FB5D9C,0x90FB9372,0x90FBA62D,0x90FD6109,0x90FD739E,
  0x90FD9F7F,0x90FFD63E,0x9400705E,0x9400B03F,0x9401C27A,0x9402304C,0x94049C3F,0x9404E393,0x9408534B,0x9408C73F,
  0x94093740,0x940B193F,0x940B839E,0x940BCD09,0x940C6D87,0x940C9809,0x940D4B1A,0x940E2A59,0x940E5F09,0x940E6B3F,
  0x940EE73F,0x940F3B0E,0x94103E4A,0x94105A22,0x94147AA6,0x9415B23F,0x94162509,0x9417009C,0x9417875E,0x9418655C,
  0x94188237,0x941DD434,0x9420535E,0x94215709,0x94224C39,0x9424533F,0x9424B836,0x9425333F,0x94261D3F,0x94270E44,
  0x94277014,0x94286F9E,0x942A6F8F,0x942AD68B,0x942B6809,0x942CB340,0x942DDC7A,0x9431CBA6,0x9432510E,0x9432C13E,
  0x9433D81A,0x9434697F,0x94350A7A,0x9435893F,0x94368B53,0x9437F73F,0x94390E44,0x9439E52D,0x943A9107,0x943AF05E,
  0x943B225C,0x943BB146,0x943C9679,0x943CC629,0x943F0C32,0x943FC237,0x943FD609,0x9440C937,0x9440F33F,0x94444447,
  0x9444524A,0x94456034,0x9446671A,0x9447883F,0x9449F63F,0x944A0C7C,0x944F4C23,0x944FDB5E,0x9450448B,0x9451037A,
  0x9451DC29,0x9452447A,0x9453302D,0x9453FF44,0x9454C529,0x9454CE62,0x9457A537,0x9458CB5D,0x94591507,0x945AEA3F,
  0x945AFC07,0x945C9A09,0x945DBF5E,0x945F3472,0x9460103F,0x9460D537,0x9462691B,0x94626D9C,0x946372A6,0x9463D17A,
  0x94642437,0x94652D63,0x94659C44,0x946A7793,0x946A7C63,0x946AB00A,0x94742E4F,0x9476B77A,0x94772B3F,0x947AF43F,
  0x947BAE9C,0x947BE77A,0x947D773F,0x9483C430,0x94858007,0x94877C1B,0x9487E09C,0x9488548B,0x94897809,0x948AC6A4,
  0x948B939C,0x948BC17A,0x948E6D5D,0x948FCF1B,0x9490103F,0x94917F0E,0x94942609,0x94944A66,0x9495A034,0x9497220F,
  0x94974F4B,0x9497AE62,0x9498699E,0x94988F79,0x949AA952,0x949CBE3F,0x949D5765,0x949F3E81,0x949F8B9E,0x94A07D3F,
  0x94A0817F,0x94A1A200,0x94A25D3F,0x94A4B556,0x94A4F93F,0x94A67E5C,0x94A7B79E,0x94A99029,0x94A9A88B,0x94AA075E,
  0x94ABFE5E,0x94AD053F,0x94AD2309,0x94AEF01A,0x94B01F09,0x94B10A7A,0x94B2167F,0x94B2713F,0x94B2EC61,0x94B34F77,
  0x94B40F37,0x94B43A7A,0x94B55529,0x94B60944,0x94B8195E,0x94B86D44,0x94B97E29,0x94BB430F,0x94BE4657,0x94BF2D09,
  0x94BF809E,0x94BF9445,0x94BFC477,0x94C2EF0E,0x94C9F316,0x94CA0F3D,0x94CBCD9E,0x94CCB91B,0x94CDFDA2,0x94CE0F3F,
  0x94CE2C82,0x94CFB03F,0x94D00D3F,0x94D02962,0x94D2BC3F,0x94D3319C,0x94D4691A,0x94D54D3F,0x94D7717A,0x94D9B387,
  0x94DB5682,0x94DBC90F,0x94DBDA3F,0x94DDF818,0x94DE8033,0x94DEB87F,0x94DF343F,0x94DF4E99,0x94E1297A,0x94E1AC3B,
  0x94E23C44,0x94E3003F,0x94E36D8B,0x94E3EE9E,0x94E4BA3F,0x94E68629,0x94E6BA7A,0x94E6F744,0x94E70B44,0x94E7EA3F,
  0x94E7F33F,0x94E8C51B,0x94E96A09,0x94E9794B,0x94E98C5E,0x94E9EE3F,0x94EA3209,0x94EB2C34,0x94EC1325,0x94EC327F,
  0x94EE9F5E,0x94EF5087,0x94F12837,0x94F3922C,0x94F66577,0x94F6A309,0x94F6D609,0x94F6F23E,0x94F7AD45,0x94F7BE7C,
  0x94F92950,0x94FC9A34,0x94FE223F,0x94FEF479,0x94FF0637,0x94FF3C2C,0x98006A9E,0x9800C609,0x9801A709,0x98038A8B,
  0x98038E87,0x9803D809,0x98045F3F,0x98063C7A,0x9807093F,0x98072D8B,0x98076A09,0x9809CF63,0x980A4B5E,0x980C337F,
  0x980C827A,0x980CA557,0x980D2E38,0x980D513F,0x980D679F,0x980D6F7A,0x980DAF09,0x9810E809,0x9812E09C,0x9813339E,
  0x98171A9C,0x9817F19E,0x9818881A,0x981A353F,0x981CA209,0x981DFA7A,0x981E1979,0x98226E07,0x9822EF4B,0x98247B3F,
  0x98254A87,0x982AC37F,0x982AFD3F,0x982BA649,0x982CBC44,0x982D687A,0x982F86A6,0x982FF83F,0x9832687F,0x9835ED3F,
  0x98391046,0x98398E7A,0x983A1F34,0x983B1600,0x983B8F44,0x983C8C09,0x983DAE29,0x983F603F,0x983FA49E,0x983FE87A,
  0x9840BB22,0x9840D493,0x98415C5D,0x98426579,0x9842F509,0x9843FA44,0x9844CE3F,0x98460A09,0x98482787,0x9848743F,
  0x98492545,0x984B063F,0x984B4A1B,0x984BE137,0x984E8A7A,0x984FEE44,0x98502E09,0x9851FC3F,0x9852073F,0x98524A93,
  0x9852B17A,0x98535F3F,0x98541B44,0x9857D32D,0x9859458B,0x98597A44,0x985A983F,0x985AEB09,0x985B7693,0x985DAD8B,
  0x985F4144,0x985FD352,0x9860CA09,0x9861103F,0x9866109E,0x98698A09,0x986B3D1B,0x986CF59E,0x986DC88C,0x986F6062,
  0x98751A3F,0x9875529C,0x9877E746,0x987A1452,0x987A9B86,0x987BF38B,0x987EB53F,0x987EE3A6,0x9880EE7A,0x98818A3F,
  0x9883897A,0x9884E38B,0x98865D5E,0x98868B45,0x98876C3F,0x98886C3F,0x9888E029,0x9889248B,0x988B0A3B,0x988B5D79,
  0x988D4644,0x988F0037,0x98909622,0x9893CC47,0x9897CC87,0x9898919E,0x9898FB34,0x989AB99E,0x989BCB03,0x989C573F,
  0x989D5D93,0x989DE53B,0x989E6309,0x989E853E,0x989F1E3F,0x98A2C01A,0x98A31629,0x98A3753F,0x98A5F909,0x98A96503,
  0x98ACEFA4,0x98AD1D3F,0x98AF6544,0x98B0395E,0x98B08B7A,0x98B37909,0x98B3EF3F,0x98B6E95D,0x98B8BA47,0x98B8BC7A,
  0x98B8E309,0x98BA5F87,0x98BD8044,0x98BEDC3E,0x98C0633F,0x98C08A3F,0x98C37729,0x98C4001A,0x98C8B8A6,0x98CA3309,
  0x98CAB509,0x98CCF307,0x98CDAC29,0x98CF7D09,0x98D29334,0x98D3D73F,0x98D6BB09,0x98D6F747,0x98D7427A,0x98D7E11A,
  0x98DAC487,0x98DD6009,0x98DED087,0x98DF823B,0x98E0819C,0x98E0D909,0x98E2555D,0x98E74322,0x98E79A2D,0x98E7D559,
  0x98E7F437,0x98E7F53F,0x98E85909,0x98E8FA5D,0x98ED5C8A,0x98ED7EA2,0x98EE8C9E,0x98EE949C,0x98EECB99,0x98F04C1A,
  0x98F07B8B,0x98F0833F,0x98F0AB09,0x98F1123B,0x98F17058,0x98F2B337,0x98F3F63F,0x98F4289E,0x98F4878B,0x98F4AB29,
  0x98F5379E,0x98F6219C,0x98F7811B,0x98F7D71B,0x98F9CC20,0x98FA2E82,0x98FAE39C,0x98FB277A,0x98FC111A,0x98FE3E44,
  0x98FE546F,0x98FE9409,0x98FEE109,0x98FFD049,0x9C021359,0x9C02987A,0x9C03513F,0x9C04EB09,0x9C05673E,0x9C05D68F,
  0x9C098B1A,0x9C09CA3F,0x9C0AB393,0x9C0B05A2,0x9C0CDF62,0x9C139E29,0x9C146320,0x9C18745E,0x9C1A2509,0x9C1C1237,
  0x9C1D363F,0x9C1D588B,0x9C1EA472,0x9C207B09,0x9C216A87,0x9C218317,0x9C241016,0x9C247279,0x9C25957A,0x9C28B309,
  0x9C28EF3F,0x9C28F79C,0x9C293F09,0x9C297644,0x9C2A702D,0x9C2A837A,0x9C2E7A7A,0x9C2EA19C,0x9C2F4E9E,0x9C2F9D4B,
  0x9C305B2D,0x9C32CE19,0x9C34261B,0x9C35EB09,0x9C370837,0x9C37CB82,0x9C37F43F,0x9C38181A,0x9C39287A,0x9C3AAF7A,
  0x9C3DCF5C,0x9C3E5309,0x9C478287,0x9C47F45E,0x9C49293F,0x9C4A7B5E,0x9C4DC21A,0x9C4E201A,0x9C4E3644,0x9C4F5F34,
  0x9C4FAC9E,0x9C4FDA09,0x9C50D158,0x9C52F83F,0x9C532287,0x9C54161A,0x9C54675E,0x9C56363F,0x9C57663F,0x9C57AD1A,
  0x9C57BCA2,0x9C583C09,0x9C588409,0x9C5A8045,0x9C5A819C,0x9C5C8E02,0x9C5CF982,0x9C5F5A62,0x9C5FB07A,0x9C607609,
  0x9C611D65,0x9C61D73F,0x9C635B9E,0x9C63ED9E,0x9C645E3A,0x9C648B09,0x9C64A17F,0x9C65B07A,0x9C65EB44,0x9C66971A,
  0x9C67D644,0x9C69D13F,0x9C6B0001,0x9C6B3772,0x9C6B72A4,0x9C6C1552,0x9C6F529E,0x9C713A3F,0x9C73703F,0x9C73B17A,
  0x9C740362,0x9C741A3F,0x9C746F3F,0x9C760E09,0x9C761374,0x9C79E309,0x9C7BEF37,0x9C7C1E2D,0x9C7DA33F,0x9C80DF0A,
  0x9C823F3F,0x9C8281A6,0x9C83067A,0x9C84BF09,0x9C862B57,0x9C8ACB45,0x9C8BA009,0x9C8C6E7A,0x9C8CD837,0x9C8E9937,
  0x9C8E9C3F,0x9C8FA932,0x9C924F09,0x9C95673F,0x9C956E51,0x9C961349,0x9C96D529,0x9C971B44,0x9C972693,0x9C97743F,
  0x9C97933F,0x9C99A09C,0x9C9C1F29,0x9C9D7E9C,0x9C9E6E29,0x9C9E713F,0x9C9ED59C,0x9CA1183F,0x9CA2F487,0x9CA3895E,
  0x9CA5137A,0x9CA570A2,0x9CA5C0A6,0x9CA61587,0x9CA9B81A,0x9CA9C509,0x9CA9E49E,0x9CAA1B52,0x9CAA5D62,0x9CAD972D,
  0x9CADE044,0x9CAED328,0x9CAFCA1A,0x9CB15044,0x9CB2B23F,0x9CB2E83F,0x9CB4009E,0x9CB65437,0x9CB70D4B,0x9CB8B400,
  0x9CBCA637,0x9CBCF09C,0x9CBFCD3F,0x9CC12D53,0x9CC1723F,0x9CC39409,0x9CC7A603,0x9CC7D17D,0x9CC7D30F,0x9CC89345,
  0x9CC8E907,0x9CC8FC1B,0x9CC9EB5C,0x9CCAD95E,0x9CCC0129,0x9CCC8345,0x9CCF613F,0x9CD21E2D,0x9CD24B9E,0x9CD35B7A,
  0x9CD36D5C,0x9CD57D1A,0x9CD6431F,0x9CD91749,0x9CDA3E44,0x9CDAA809,0x9CDAB737,0x9CDBAF3F,0x9CDC7137,0x9CDF033A,
  0x9CDF8A3F,0x9CDFB359,0x9CE0415E,0x9CE0637A,0x9CE08729,0x9CE1761A,0x9CE3301A,0x9CE33F09,0x9CE3743F,0x9CE6355D,
  0x9CE65E09,0x9CE6E77A,0x9CE82BA6,0x9CE91C9E,0x9CEA973E,0x9CEC613F,0x9CF1555E,0x9CF1D476,0x9CF27E7A,0x9CF38709,
  0x9CF3AC09,0x9CF48E09,0x9CF53162,0x9CF55F3A,0x9CF9A145,0x9CFA7609,0x9CFB7762,0x9CFBD5A6,0x9CFC0109,0x9CFC2809,
  0x9CFCE844,0xA0004C3C,0xA002A544,0xA002DC07,0xA0036314,0xA004605C,0xA007987A,0xA0086F3F,0xA0092E9E,0xA00A9A3F,
  0xA00BBA7A,0xA00E983F,0xA00F371A,0xA010779E,0xA010817A,0xA0121762,0xA017F105,0xA0182809,0xA01B2979,0xA01B9E7A,
  0xA01C8D3F,0xA01D4837,0xA020A629,0xA021957A,0xA021B75C,0xA022DEA6,0xA0239F1A,0xA025D737,0xA027B67A,0xA0288431,
  0xA028ED5E,0xA0291922,0xA0294244,0xA02BB837,0xA02DDB79,0xA031DB3F,0xA0329949,0xA0334F1A,0xA036793F,0xA0369F44,
  0xA036BC02,0xA039EE79,0xA039F747,0xA039F979,0xA03BE309,0xA03C2079,0xA03D6E1A,0xA03D6F1A,0xA0406F3F,0xA040A05C,
  0xA041473F,0xA042D13F,0xA0445C3F,0xA0465A49,0xA0481C37,0xA048393F,0xA04A5E52,0xA04E045E,0xA04E8D1A,0xA04EA709,
  0xA04ECF09,0xA04F5244,0xA04F8547,0xA0510B44,0xA0527209,0xA0551F79,0xA0552E9E,0xA0554F1A,0xA055DE1B,0xA0562C7A,
  0xA056B23A,0xA056F309,0xA057E33F,0xA059111A,0xA0595044,0xA0602529,0xA060907A,0xA062FB3C,0xA063915C,0xA0648F0E,
  0xA066102F,0xA067D65E,0xA0681C53,0xA0687E1B,0xA069743E,0xA06A4495,0xA06C658B,0xA06FAA47,0xA070B73F,0xA071A95E,
  0xA0722C40,0xA075917A,0xA0764E29,0xA0781709,0xA0782D09,0xA07CE43F,0xA07D9C7A,0xA07F8A79,0xA0806944,0xA0821F7A,
  0xA0822239,0xA0852744,0xA085E329,0xA085FC52,0xA086C69C,0xA087BE09,0xA0886944,0xA0889D3F,0xA088B444,0xA08A060E,
  0xA08CF83F,0xA08CFD37,0xA08D163F,0xA08E24A2,0xA08E7879,0xA0916947,0xA091A263,0xA091C89E,0xA091CA5E,0xA092088D,
  0xA0934762,0xA093511A,0xA0941A62,0xA0992153,0xA0999B09,0xA09A0C3E,0xA09A8E09,0xA09CC25E,0xA09D2209,0xA09F7A1F,
  0xA0A00137,0xA0A0DC3F,0xA0A30909,0xA0A33B3F,0xA0A3B329,0xA0A3F01F,0xA0A47F1A,0xA0A4C544,0xA0A8CD44,0xA0AB1B1F,
  0xA0AC697A,0xA0AD623F,0xA0AD9F02,0xA0AF123F,0xA0AFBD44,0xA0B0BD7A,0xA0B15C34,0xA0B33944,0xA0B3CC37,0xA0B40F09,
  0xA0B4391A,0xA0B4A57A,0xA0B53C93,0xA0B5490A,0xA0B76529,0xA0BC6F1A,0xA0BD1D20,0xA0BD716D,0xA0C1C509,0xA0C20D3F,
  0xA0C5621B,0xA0C58944,0xA0C7D21A,0xA0C9263F,0xA0C98B5E,0xA0C9A058,0xA0CBFD7A,0xA0CC2B58,0xA0CDF358,0xA0CF5B1A,
  0xA0CFF59E,0xA0D05B7A,0xA0D0DC07,0xA0D1B309,0xA0D2B107,0xA0D36544,0xA0D37A44,0xA0D3C137,0xA0D7227A,0xA0D79509,
  0xA0D7A03F,0xA0D7F37A,0xA0D8073F,0xA0D91A8B,0xA0DD6C29,0xA0DDE57D,0xA0DE0F3F,0xA0DF153F,0xA0E0AF1A,0xA0E39009,
  0xA0E45382,0xA0E4CB9F,0xA0E6F88B,0xA0E70B44,0xA0E7AE1B,0xA0EC809E,0xA0ECF91A,0xA0EDCD09,0xA0EE1A09,0xA0F26229,
  0xA0F3C187,0xA0F4195E,0xA0F45038,0xA0F4793F,0xA0F6FD8B,0xA0F8491A,0xA0FAC83F,0xA0FB833E,0xA0FBC509,0xA0FF0C3B,
  0xA0FF7093,0xA0FFFD5E,0xA4004E1A,0xA400E23F,0xA401DE7C,0xA402B707,0xA402B944,0xA405D61B,0xA405FD16,0xA406E98B,
  0xA407B67A,0xA4080107,0xA408535E,0xA408EA58,0xA408F579,0xA4098709,0xA409B33F,0xA40CC31A,0xA40E2B50,0xA40E7537,
  0xA40F25A2,0xA40F9862,0xA410B61A,0xA4111514,0xA411620C,0xA4119449,0xA411BB1A,0xA4123262,0xA414373B,0xA415881B,
  0xA416C009,0xA416E73F,0xA417312D,0xA4178B3F,0xA418751A,0xA41A3A87,0xA41A6E9E,0xA41F7222,0xA4224979,0xA422B649,
  0xA426CA44,0xA429023B,0xA42A2653,0xA42A951F,0xA42B8C5C,0xA42BB087,0xA42DF149,0xA4307A7A,0xA4313509,0xA434D944,
  0xA434F18B,0xA436C747,0xA436FE3F,0xA4373E3F,0xA437E658,0xA438283F,0xA438CC5D,0xA439B39C,0xA43B0E3F,0xA43CD43A,
  0xA43D7862,0xA43FA737,0xA440279E,0xA4423B44,0xA4428009,0xA443433F,0xA443803F,0xA4438C1B,0xA445199C,0xA446B43F,
  0xA44BD59C,0xA44BD93B,0xA44C111A,0xA44CC822,0xA44E3144,0xA450469C,0xA4515E45,0xA4516F52,0xA4530E1A,0xA455909C,
  0xA456301A,0xA456CC93,0xA459BF7F,0xA45C258B,0xA45C275D,0xA45D3637,0xA45E6009,0xA4670609,0xA46B1FA2,0xA46BB644,
  0xA46C243F,0xA46C2A1A,0xA46CF17A,0xA46DA43F,0xA46DD47F,0xA46E171A,0xA470D649,0xA471743F,0xA475B97A,0xA4773334,
  0xA477605E,0xA477F309,0xA478061A,0xA479523F,0xA47AA41B,0xA47AEB3F,0xA47B1A3F,0xA47B2C5E,0xA47B9D29,0xA47CC93F,
  0xA47E399E,0xA47EFA9A,0xA47F1B45,0xA481EE5E,0xA483E709,0xA484317A,0xA488731A,0xA48CDB49,0xA48D3B95,0xA490CEA6,
  0xA491B193,0xA492CB5E,0xA4933F3F,0xA4934C1A,0xA493AD3F,0xA493FE3F,0xA497001A,0xA497330E,0xA497B12E,0xA498131B,
  0xA499473F,0xA499A8A2,0xA49A587A,0xA49B4F3F,0xA49BCD1A,0xA49DDD7A,0xA49E697F,0xA49FE77A,0xA4A24A1A,0xA4A4593B,
  0xA4A46B3F,0xA4A4907A,0xA4A5841A,0xA4A9309C,0xA4AAFE3F,0xA4AC0F3F,0xA4AE112D,0xA4AE122D,0xA4B0F58B,0xA4B19709,
  0xA4B1C144,0xA4B1E993,0xA4B2391A,0xA4B4391A,0xA4B61E3F,0xA4B80509,0xA4BA709C,0xA4BA763F,0xA4BADB22,0xA4BB6D22,
  0xA4BD7E5E,0xA4BDC43F,0xA4BE2B3F,0xA4BF0144,0xA4C0E15D,0xA4C1E85D,0xA4C33709,0xA4C34E8B,0xA4C36109,0xA4C3BE9C,
  0xA4C3F044,0xA4C49444,0xA4C54E3F,0xA4C64F3F,0xA4C69A7A,0xA4C6F009,0xA4C74B3F,0xA4C7889C,0xA4C93962,0xA4CAA03F,
  0xA4CB8F29,0xA4CBF63F,0xA4CC377F,0xA4CCB39C,0xA4CCB9A4,0xA4CEDA0A,0xA4CF03A4,0xA4CF1229,0xA4CF9909,0xA4D18C09,
  0xA4D1D209,0xA4D23E09,0xA4D5788B,0xA4D5C23B,0xA4D73C28,0xA4D93109,0xA4D9907A,0xA4DA328B,0xA4DB304B,0xA4DCBE3F,
  0xA4DCD51A,0xA4DD583F,0xA4E04177,0xA4E11A45,0xA4E2879C,0xA4E31B5E,0xA4E57C29,0xA4E7315E,0xA4E97229,0xA4E97509,
  0xA4EBD37A,0xA4ED4E1B,0xA4EE5728,0xA4F00F29,0xA4F01F19,0xA4F05E62,0xA4F1E809,0xA4F33B9E,0xA4F6E609,0xA4F6E809,
  0xA4F84109,0xA4F8FF8F,0xA4F92109,0xA4F93344,0xA4FC1409,0xA4FCA15E,0xA4FCE73F,0xA4FF955E,0xA4FF9F9C,0xA802DB9E,
  0xA8032A29,0xA803CC7A,0xA80556A6,0xA806007A,0xA809B13F,0xA80BFB77,0xA80C0D1A,0xA80C633F,0xA80DE13F,0xA80FCA45,
  0xA810878B,0xA811FC1B,0xA81306A6,0xA8130BA2,0xA8137465,0xA813785E,0xA8154D87,0xA816B247,0xA816D07A,0xA8171016,
  0xA81AF109,0xA81B5A62,0xA81B6A8B,0xA81D160F,0xA81E846E,0xA8206609,0xA823165E,0xA823FE47,0xA824B85E,0xA826D938,
  0xA8294887,0xA829DC87,0xA82BB97A,0xA82BCD3F,0xA82BD59C,0xA82C8909,0xA830BC7A,0xA8346A7A,0xA835123F,0xA837593F,
  0xA83B5C3F,0xA83B762D,0xA83CA522,0xA83E0E5E,0xA83ED33F,0xA840219E,0xA8407D53,0xA840F840,0xA841F40F,0xA842A187,
  0xA842E329,0xA844815E,0xA846163F,0xA8467429,0xA8469D1A,0xA8474A2D,0xA848FA29,0xA8494D3F,0xA84A2809,0xA84B4D7A,
  0xA84FB11A,0xA850813F,0xA8515B7A,0xA851AB09,0xA852D437,0xA8574E87,0xA8595F44,0xA85AE03F,0xA85B6C14,0xA85B7809,
  0xA85BB709,0xA85BF737,0xA85C2C09,0xA85E4502,0xA85F6109,0xA860B609,0xA8610A0B,0xA861EC8B,0xA8637D1F,0xA863F28B,
  0xA864F144,0xA8667F09,0xA86A869C,0xA86ABB79,0xA86BAD2D,0xA86D047E,0xA86DAA44,0xA86E4E3F,0xA86E8487,0xA86F36A6,
  0xA8705D1B,0xA8724D44,0xA874849E,0xA8756A45,0xA876507A,0xA879713F,0xA8798D7A,0xA87B395E,0xA87C017A,0xA87C453F,
  0xA87CF809,0xA87D123F,0xA87E335E,0xA87EEA44,0xA880558D,0xA8817E09,0xA881957A,0xA882003C,0xA886DD09,0xA887B37A,
  0xA8880809,0xA888CE62,0xA889403F,0xA88C3E52,0xA88E2409,0xA88FD909,0xA8913D09,0xA8922C47,0xA8934A2E,0xA8967549,
  0xA8968A09,0xA897CD1B,0xA8989262,0xA8996922,0xA89A8C9E,0xA89A9379,0xA89AD75E,0xA89C6C8F,0xA89C7809,0xA89CED9C,
  0xA89D211A,0xA89FBA7A,0xA89FEC1B,0xA8A15901,0xA8A2370A,0xA8A6483C,0xA8A6689E,0xA8A7952D,0xA8AA7C3F,0xA8AB188D,
  0xA8ABB509,0xA8B088A2,0xA8B13B37,0xA8B1D41A,0xA8B2713F,0xA8B2DA2F,0xA8B4561A,0xA8B57C76,0xA8B86E47,0xA8BA2537,
  0xA8BA697A,0xA8BB5609,0xA8BBCF09,0xA8BD2737,0xA8BE2709,0xA8C0923F,0xA8C2523F,0xA8C26640,0xA8C4073F,0xA8C56F62,
  0xA8C83A3F,0xA8CA7707,0xA8CA7B3F,0xA8CA8720,0xA8CAB97A,0xA8CC6F5E,0xA8D0813F,0xA8D0E545,0xA8D1627A,0xA8D3F70A,
  0xA8D4E03F,0xA8D6013F,0xA8D6D92D,0xA8D88D49,0xA8DB037A,0xA8DDBC8D,0xA8E0185E,0xA8E2910F,0xA8E2C18B,0xA8E3EE82,
  0xA8E5443F,0xA8E5EC5E,0xA8E62107,0xA8E77D8B,0xA8E9783F,0xA8ED693E,0xA8EE677A,0xA8EF5FA4,0xA8F0593F,0xA8F07C3F,
  0xA8F1B205,0xA8F2663F,0xA8F2747A,0xA8F5AC3F,0xA8F5DD1B,0xA8F8C959,0xA8FAD809,0xA8FB405E,0xA8FB4534,0xA8FD0729,
  0xA8FE9D09,0xA8FFBA3F,0xAC007A09,0xAC00D09E,0xAC040B68,0xAC04169E,0xAC05C744,0xAC075F3F,0xAC077509,0xAC0BFB29,
  0xAC0D1B47,0xAC0EAB29,0xAC10070A,0xAC120344,0xAC151829,0xAC15A287,0xAC15F409,0xAC161509,0xAC162D37,0xAC16DE44,
  0xAC17C81A,0xAC182628,0xAC198E44,0xAC1A3D22,0xAC1C2625,0xAC1D0609,0xAC1E927A,0xAC1E9E9C,0xAC1F0F8B,0xAC1F6B84,
  0xAC1F7409,0xAC22051C,0xAC220B02,0xAC22413F,0xAC276E29,0xAC293A09,0xAC2AA11A,0xAC2B6E44,0xAC2FE519,0xAC31843F,
  0xAC33283F,0xAC36137A,0xAC361B2D,0xAC374338,0xAC387049,0xAC393DA2,0xAC3971A4,0xAC3A671A,0xAC3A7A76,0xAC3AE261,
  0xAC3B7779,0xAC3B9659,0xAC3C0B09,0xAC3DCB44,0xAC3EB134,0xAC401EA6,0xAC416A07,0xAC44F29D,0xAC450009,0xAC45CA62,
  0xAC45EF44,0xAC46A77C,0xAC471B3F,0xAC49DB09,0xAC4A561A,0xAC4A671A,0xAC4AFE3C,0xAC4BC845,0xAC4CA593,0xAC4D168B,
  0xAC4E7489,0xAC4E913F,0xAC50DE2D,0xAC51AB3F,0xAC53227A,0xAC57755E,0xAC5A147A,0xAC5AF047,0xAC5AFC44,0xAC5C2C09,
  0xAC5E143F,0xAC5F3E7A,0xAC5FEA63,0xAC606F5E,0xAC60893F,0xAC61753F,0xAC61EA09,0xAC62FF93,0xAC63BE07,0xAC64177E,
  0xAC64605E,0xAC64629E,0xAC64903F,0xAC670677,0xAC675D44,0xAC678434,0xAC67B229,0xAC69CF1A,0xAC6C907A,0xAC6F739C,
  0xAC712E2C,0xAC728944,0xAC72DD53,0xAC735262,0xAC74B144,0xAC751D3F,0xAC764C62,0xAC77133D,0xAC78D145,0xAC7A561A,
  0xAC7A9462,0xAC7BA144,0xAC7E013F,0xAC7E8A1A,0xAC7F3E09,0xAC800A82,0xAC80FB7A,0xAC81F35E,0xAC822639,0xAC824744,
  0xAC82F009,0xAC83F300,0xAC84C687,0xAC84C979,0xAC853D3F,0xAC86A309,0xAC873F16,0xAC87A309,0xAC88FD09,0xAC89950F,
  0xAC8AC73F,0xAC8B323F,0xAC8BA98F,0xAC8C469C,0xAC8D343F,0xAC8EBD52,0xAC8FA95E,0xAC8FF85E,0xAC90733F,0xAC908509,
  0xAC91A122,0xAC92323F,0xAC932F5E,0xAC936A3F,0xAC93C453,0xAC973809,0xAC99293F,0xAC9A2259,0xAC9A3F8B,0xAC9B0A82,
  0xAC9E1702,0xAC9FC374,0xACA0161A,0xACA09D45,0xACA26A29,0xACA31E37,0xACA70429,0xACA7F187,0xACA88E7D,0xACA8998B,
  0xACAD4B9E,0xACAE1976,0xACAFB97A,0xACB3131B,0xACB3B53F,0xACB48022,0xACB56672,0xACB57D4B,0xACB6870A,0xACB72239,
  0xACB92F3B,0xACBC3209,0xACBCB509,0xACBCD91A,0xACBD703F,0xACBDF71A,0xACBF7115,0xACC04863,0xACC1EE9C,0xACC33A7A,
  0xACC3E51A,0xACC4BD62,0xACC5B43F,0xACC90609,0xACC9FFA4,0xACCB513B,0xACCCFC07,0xACCF5C09,0xACCF853F,0xACD07429,
  0xACD1B82D,0xACD31D1A,0xACD4001A,0xACD5642E,0xACD61863,0xACD75B79,0xACD82916,0xACDB481B,0xACDCCA3F,0xACDE0177,
  0xACDF9F0A,0xACDFA109,0xACE0104B,0xACE0113F,0xACE2153F,0xACE2D337,0xACE3423F,0xACE4B509,0xACE4D89C,0xACE6063E,
  0xACE6BB34,0xACE6FB09,0xACE87B3F,0xACEAEA3F,0xACEBE629,0xACEC801B,0xACEC85A2,0xACED5C44,0xACEE9E7A,0xACF10847,
  0xACF1DF1F,0xACF23C2D,0xACF2C51A,0xACF46637,0xACF473A3,0xACF5E61A,0xACF6F747,0xACF7F39C,0xACF8788D,0xACF896A2,
  0xACF8CC1B,0xACF93259,0xACF9703F,0xACFAE45D,0xACFDCE44,0xACFDEC09,0xACFF6B3F,0xB000B41A,0xB0024700,0xB005944B,
  0xB008753F,0xB00AD59E,0xB00B223F,0xB00BE29C,0xB00CD137,0xB00DA879,0xB010412D,0xB010A08B,0xB016563F,0xB0183109,
  0xB0192187,0xB019C609,0xB01BFC1A,0xB01F8C37,0xB01FF479,0xB0216F3F,0xB0227A37,0xB024913F,0xB0262817,0xB026801A,
  0xB02A4334,0xB02B641A,0xB02EE03F,0xB03366A6,0xB033A645,0xB0349509,0xB0358D5E,0xB0359F44,0xB035B509,0xB0379547,
  0xB039565C,0xB03ACE3F,0xB03CDC44,0xB03F6409,0xB03FD329,0xB042B73F,0xB045023F,0xB0469262,0xB047BF7A,0xB047E944,
  0xB0481A09,0xB0487A87,0xB04A3975,0xB04A6A7A,0xB04AB449,0xB04E2687,0xB04F1322,0xB052162D,0xB0521F24,0xB0524659,
  0xB054767A,0xB055083F,0xB05A7B3F,0xB05ADA37,0xB05B673F,0xB05B9979,0xB05CDA37,0xB05CE55E,0xB05DD41B,0xB0608844,
  0xB061EB7F,0xB064E07A,0xB0653A58,0xB065BD09,0xB067B509,0xB068E62E,0xB06A4134,0xB06E72A4,0xB06EBF02,0xB06FE07A,
  0xB0700D5E,0xB0702D09,0xB0721909,0xB072BF58,0xB0735D3F,0xB0739C07,0xB0754D5E,0xB075D59E,0xB0761B3F,0xB077AC1B,
  0xB0783953,0xB0799449,0xB07ADF3F,0xB07B2522,0xB07C5177,0xB07C8E18,0xB07D471A,0xB07D6444,0xB07E118B,0xB07FB95C,
  0xB081013E,0xB0818429,0xB082E202,0xB083D61B,0xB083FE22,0xB089003F,0xB08B929E,0xB08BA807,0xB08BCF1A,0xB08BD01A,
  0xB08C7509,0xB08D571A,0xB0907E1A,0xB091228B,0xB0920009,0xB0924A79,0xB0935B1B,0xB0957587,0xB0958E87,0xB0964893,
  0xB096EA53,0xB0982B79,0xB098BC3F,0xB099282F,0xB0995A3F,0xB099D77A,0xB09C639C,0xB09CB234,0xB09FBA09,0xB0A187A4,
  0xB0A37E39,0xB0A46044,0xB0A4F03F,0xB0A5B337,0xB0A60429,0xB0A6511A,0xB0A73229,0xB0A73776,0xB0A7B987,0xB0A86E45,
  0xB0AA3662,0xB0AA771A,0xB0ACD29E,0xB0ACFA2F,0xB0B0A12D,0xB0B1138B,0xB0B1949E,0xB0B21C29,0xB0B28F79,0xB0B2DC9F,
  0xB0B3AD40,0xB0B4488B,0xB0B5C362,0xB0B86737,0xB0B98A5C,0xB0BBA909,0xB0BBE579,0xB0BC7A3A,0xB0BE7687,0xB0BE8309,
  0xB0C19E9E,0xB0C28793,0xB0C2C749,0xB0C38E3F,0xB0C4E77A,0xB0C53C1A,0xB0C5541F,0xB0C5597A,0xB0C61C3F,0xB0C69A45,
  0xB0C7873F,0xB0C7DE7F,0xB0C95262,0xB0CA6809,0xB0CAE73F,0xB0CBD829,0xB0CCFE3F,0xB0CFCB07,0xB0D09C7A,0xB0D1D65E,
  0xB0D2788B,0xB0D4E687,0xB0D57609,0xB0D5CC8B,0xB0D5FB34,0xB0D61684,0xB0D77E3F,0xB0D88865,0xB0DAF91B,0xB0DCEF44,
  0xB0DE2809,0xB0DE317A,0xB0DF3A7A,0xB0DFC189,0xB0E17E3F,0xB0E2359C,0xB0E45C7A,0xB0E4D534,0xB0E5ED3F,0xB0E5EF09,
  0xB0E5F909,0xB0E89228,0xB0E8E87F,0xB0EABC0E,0xB0EB573F,0xB0EB7F45,0xB0EC6909,0xB0EC717A,0xB0ECDD3F,0xB0EE450F,
  0xB0EE7B76,0xB0F07962,0xB0F1AEA2,0xB0F1D809,0xB0F1EC00,0xB0F20803,0xB0F2F67A,0xB0F5C800,0xB0F7C407,0xB0FA8B3F,
  0xB0FAEB1A,0xB0FB1548,0xB0FC0D07,0xB0FC8879,0xB0FEE53F,0xB0FF0D3B,0xB402161A,0xB404219E,0xB405A19C,0xB407F97A,
  0xB409313F,0xB40AD882,0xB40B1D7A,0xB40ECF16,0xB40EDE44,0xB40F3B89,0xB40FB3A6,0xB4107A07,0xB4107B8B,0xB4132434,
  0xB414891A,0xB414E63F,0xB415133F,0xB415847A,0xB4167845,0xB417A850,0xB4186858,0xB418D109,0xB4197409,0xB41A1D7A,
  0xB41BB009,0xB41C309E,0xB41D625E,0xB41DC43F,0xB41F4D82,0xB42046A2,0xB4205B62,0xB4220018,0xB423A234,0xB4279B9C,
  0xB4280244,0xB42A0E93,0xB42BB93F,0xB42E9933,0xB430523F,0xB43161A4,0xB435227F,0xB436D172,0xB437D81F,0xB438363F,
  0xB4394C3F,0xB439D637,0xB43A287A,0xB43A317F,0xB43A4529,0xB43AE23F,0xB43B5279,0xB43D6B59,0xB440A409,0xB440DC7A,
  0xB4411629,0xB443263F,0xB443893F,0xB4450622,0xB4473529,0xB44BD209,0xB44C3B20,0xB44C901A,0xB4527D82,0xB4527E82,
  0xB452A98B,0xB454F23F,0xB4557509,0xB456E309,0xB457E662,0xB4597609,0xB45BD187,0xB45D5037,0xB45F849E,0xB460ED9C,
  0xB461423F,0xB462937A,0xB4636F5E,0xB4692144,0xB46BFC44,0xB46C4765,0xB46D8344,0xB46E083F,0xB46E10A6,0xB470647A,
  0xB4717E3B,0xB472D49E,0xB474437A,0xB4749F0E,0xB4750E4A,0xB476A43F,0xB479A77A,0xB479C877,0xB47AF137,0xB47B1A3F,
  0xB47C9C07,0xB47CA69E,0xB47E9F9C,0xB482FE0E,0xB4835144,0xB485E109,0xB486553F,0xB489013F,0xB489317F,0xB48A0A29,
  0xB48A5F45,0xB48B1909,0xB48C9D0F,0xB490E553,0xB491073F,0xB4969144,0xB496A509,0xB498429E,0xB4994C8B,0xB499BA37,
  0xB49A7D62,0xB49CDF09,0xB49D027A,0xB49D6BA6,0xB4A10A3F,0xB4A3823B,0xB4A4E31A,0xB4A5AC62,0xB4A5EF7C,0xB4A64A29,
  0xB4A8983F,0xB4A8B91A,0xB4A9FC6E,0xB4AC9D8B,0xB4AE2B52,0xB4AEC109,0xB4B02487,0xB4B0553F,0xB4B15A7E,0xB4B29147,
  0xB4B2E92C,0xB4B3629E,0xB4B52F37,0xB4B5B62E,0xB4B650A4,0xB4B67644,0xB4B68637,0xB4B74207,0xB4B8533E,0xB4B9E6A2,
  0xB4BC7C8B,0xB4BFE929,0xB4BFF67A,0xB4C0C387,0xB4C26A31,0xB4C2E016,0xB4C2F73F,0xB4C3D93F,0xB4C4FC9C,0xB4CADD1A,
  0xB4CB5762,0xB4CD273F,0xB4CE407A,0xB4CEF638,0xB4D1F63F,0xB4D5BD44,0xB4D5E57A,0xB4DE311A,0xB4DEDF9E,0xB4DF911A,
  0xB4E10F22,0xB4E1C452,0xB4E25B37,0xB4E3D047,0xB4E3F97F,0xB4E45407,0xB4E53E77,0xB4E5C53F,0xB4E62A47,0xB4E62D29,
  0xB4E84216,0xB4E9B01A,0xB4E9B822,0xB4EEB40E,0xB4EED48B,0xB4EF397A,0xB4F0AB09,0xB4F18C3F,0xB4F1DA47,0xB4F2671C,
  0xB4F2E81B,0xB4F49B3F,0xB4F58E3F,0xB4F61C09,0xB4F7A147,0xB4F95D45,0xB4FA4809,0xB4FBE48F,0xB4FBF93F,0xB4FC7D03,
  0xB4FEB529,0xB4FF983F,0xB8005B3F,0xB8011F09,0xB8030544,0xB8053309,0xB805AB9E,0xB8060D8D,0xB80716A6,0xB807561A,
  0xB808CF44,0xB808D73F,0xB8098A09,0xB80B9A3F,0xB80BDA53,0xB80C683E,0xB8114B1A,0xB8133200,0xB8144D09,0xB8145C3F,
  0xB816191B,0xB8165F47,0xB817C209,0xB819045E,0xB81D1F3F,0xB81DAA47,0xB81E9E3F,0xB81EA44B,0xB81F3F29,0xB8208E65,
  0xB8211C09,0xB8220C09,0xB822278B,0xB827C53F,0xB827EB6F,0xB82A7222,0xB82AA909,0xB82B683F,0xB82D2800,0xB8318437,
  0xB831B552,0xB8328FA2,0xB8344649,0xB8374A09,0xB8374B37,0xB8376562,0xB837B237,0xB838611A,0xB8386537,0xB83A0889,
  0xB83A5A37,0xB83BAB0A,0xB83BCC9C,0xB83C203F,0xB83C2809,0xB83DF68B,0xB83DFB16,0xB83E5976,0xB841A409,0xB844D909,
  0xB845EB09,0xB8496D09,0xB84DEE3C,0xB84FA709,0xB84FD552,0xB850D89C,0xB851A95E,0xB852139E,0xB852E09C,0xB853849C,
  0xB853AC09,0xB856003F,0xB857D61A,0xB857D87A,0xB85A737A,0xB85C5C52,0xB85D0A09,0xB85DC33F,0xB85E7193,0xB85E7B7A,
  0xB85F9807,0xB85FB03F,0xB861FC45,0xB8621F1A,0xB8634D09,0xB8668579,0xB868705D,0xB869F455,0xB86AF179,0xB86B238C,
  0xB86CE037,0xB86CE87A,0xB8752E3F,0xB8763F2D,0xB878265D,0xB8782E09,0xB87AC97E,0xB87B4D29,0xB87BC509,0xB87BD434,
  0xB87C6F59,0xB87CD03F,0xB87E3949,0xB87E403F,0xB8804F8B,0xB8819844,0xB881FA09,0xB8830337,0xB8857B3F,0xB8858422,
  0xB886874B,0xB8878837,0xB88A6044,0xB88A7272,0xB88AEC5D,0xB88C2953,0xB88C2B79,0xB88D1209,0xB88E823F,0xB88F27A4,
  0xB8904709,0xB894363F,0xB894D98B,0xB894E79C,0xB897347F,0xB8977A5E,0xB898AD49,0xB89A2A44,0xB89FCC3F,0xB8A0B87A,
  0xB8A17576,0xB8A25D49,0xB8A3771A,0xB8A3861F,0xB8A53593,0xB8A8257A,0xB8AB611A,0xB8AC6F22,0xB8AE6E5D,0xB8AF6737,
  0xB8B1EA3E,0xB8B2F809,0xB8B4097A,0xB8B4C91A,0xB8B81E44,0xB8BA6652,0xB8BB1129,0xB8BBAF7A,0xB8BC1B3F,0xB8BC5B7A,
  0xB8BEBF1A,0xB8BEF4A0,0xB8BF8344,0xB8C11109,0xB8C25345,0xB8C3853F,0xB8C68E7A,0xB8C74A62,0xB8C75D09,0xB8C9241A,
  0xB8C9B562,0xB8CA3A22,0xB8CB2922,0xB8CD2BA2,0xB8CEED17,0xB8D43EA6,0xB8D4BC9E,0xB8D4C33F,0xB8D4E737,0xB8D5269F,
  0xB8D5AD5E,0xB8D61A29,0xB8D6F63F,0xB8D7AF58,0xB8D94D79,0xB8D9CE7A,0xB8DA5E8B,0xB8DAE83F,0xB8DB3834,0xB8DD719E,
  0xB8E28C57,0xB8E3B13F,0xB8E3BF9E,0xB8E60C09,0xB8E85609,0xB8E93781,0xB8EA989C,0xB8ECA39F,0xB8EE0E79,0xB8EE654B,
  0xB8F00929,0xB8F01545,0xB8F0B99E,0xB8F12A09,0xB8F4A434,0xB8F6B109,0xB8F77544,0xB8F8530A,0xB8F86229,0xB8F88387,
  0xB8F93482,0xB8FBB387,0xB8FE901A,0xB8FE9607,0xB8FF6109,0xB8FFFE8B,0xBC00233E,0xBC024A5E,0xBC026E7F,0xBC035844,
  0xBC043553,0xBC054303,0xBC071D87,0xBC091B44,0xBC096309,0xBC0DA58B,0xBC0EAB7A,0xBC0F6444,0xBC0F9A1F,0xBC0FF337,
  0xBC0FFE45,0xBC107B7A,0xBC14857A,0xBC15415E,0xBC16651A,0xBC16959E,0xBC16F51A,0xBC17B844,0xBC182709,0xBC18963F,
  0xBC192629,0xBC192F8B,0xBC1AE43F,0xBC1D8949,0xBC1E853F,0xBC20A47A,0xBC22281F,0xBC239FA6,0xBC25E03F,0xBC26C71A,
  0xBC277A7A,0xBC29783B,0xBC2A5109,0xBC2CE61A,0xBC2DEFA4,0xBC2E481B,0xBC2EF63F,0xBC2F3DA6,0xBC305B22,0xBC30D90A,
  0xBC325F20,0xBC32B27A,0xBC332982,0xBC33401A,0xBC33AC7F,0xBC33DB79,0xBC351E8D,0xBC36F73F,0xBC37D309,0xBC389844,
  0xBC3AEA62,0xBC3BAF09,0xBC3D853F,0xBC3E0B65,0xBC3ECBA6,0xBC3F8F3F,0xBC41A09E,0xBC44867A,0xBC45299E,0xBC455B7A,
  0xBC469987,0xBC47607A,0xBC47D679,0xBC4A561A,0xBC4C783F,0xBC4CA03F,0xBC4CC409,0xBC4F2D09,0xBC515F5E,0xBC52747A,
  0xBC52B45E,0xBC52B709,0xBC542F44,0xBC543609,0xBC54517A,0xBC5A561A,0xBC5BD51B,0xBC5E333B,0xBC5E913E,0xBC5FF401,
  0xBC60103C,0xBC60A782,0xBC61939C,0xBC620E3F,0xBC629C9E,0xBC62D232,0xBC644B1B,0xBC64D962,0xBC671C1A,0xBC677809,
  0xBC68C33F,0xBC69CB65,0xBC6A298B,0xBC6AD19C,0xBC6B4D5E,0xBC6C2109,0xBC6C9689,0xBC6E6482,0xBC6EE244,0xBC72B17A,
  0xBC744B5D,0xBC74EA09,0xBC75743F,0xBC765E7A,0xBC76703F,0xBC76C53F,0xBC773744,0xBC79AD7A,0xBC7ABF7A,0xBC7B723F,
  0xBC7E8B7A,0xBC7EC39F,0xBC7F7B3F,0xBC7FA49C,0xBC804E09,0xBC838552,0xBC851F7A,0xBC85562D,0xBC87FA15,0xBC89A65D,
  0xBC89A709,0xBC89B63F,0xBC89C109,0xBC89F853,0xBC8AE839,0xBC8CCD7A,0xBC8D0E5E,0xBC8D1F1A,0xBC8D7E7F,0xBC901C3F,
  0xBC903A14,0xBC926B09,0xBC93077A,0xBC932A7F,0xBC93885E,0xBC96E57C,0xBC97893F,0xBC97E117,0xBC9829A6,0xBC98DF49,
  0xBC99119F,0xBC99303F,0xBC9A533F,0xBC9A8E40,0xBC9B5E3B,0xBC9B6893,0xBC9C313F,0xBC9C8D77,0xBC9EBB5D,0xBC9F5809,
  0xBC9FE437,0xBC9FEF09,0xBCA0807A,0xBCA0B93F,0xBCA2313F,0xBCA5115C,0xBCA58B7A,0xBCA5A909,0xBCA8A644,0xBCA92009,
  0xBCABF51A,0xBCAD283B,0xBCAEC502,0xBCAF6E0A,0xBCB0E73F,0xBCB1817D,0xBCB1D31A,0xBCB1F37A,0xBCB2CC7A,0xBCB30E1A,
  0xBCB4FD59,0xBCB86309,0xBCBAC23B,0xBCBB5809,0xBCBCCA3F,0xBCBD849E,0xBCBF2E02,0xBCC34265,0xBCC4273F,0xBCC4365E,
  0xBCC4931A,0xBCC6DB5E,0xBCC7462D,0xBCC8101A,0xBCC8CC28,0xBCCAB51B,0xBCCD7F3F,0xBCCD9944,0xBCCE255D,0xBCCF4F9F,
  0xBCCFCC38,0xBCD07409,0xBCD11F7A,0xBCD1651A,0xBCD17787,0xBCD2063F,0xBCD22C44,0xBCD2951A,0xBCD5ED79,0xBCD7A537,
  0xBCD7D476,0xBCD81007,0xBCD84987,0xBCDB091A,0xBCDDC229,0xBCDF5834,0xBCE14309,0xBCE2653F,0xBCE63F7A,0xBCE7121A,
  0xBCE8FA62,0xBCE92F37,0xBCEAFA37,0xBCEBE87A,0xBCEC5D09,0xBCEE7B02,0xBCF10544,0xBCF17144,0xBCF1F21A,0xBCF2AFA0,
  0xBCF45F9E,0xBCF4D42D,0xBCF5AC47,0xBCF6851F,0xBCF7307A,0xBCF87E0A,0xBCF88B9E,0xBCFAEB1A,0xBCFCE702,0xBCFED909,
  0xBCFF4D29,0xBCFF549E,0xBCFFEB49,0xC0019507,0xC0038045,0xC005C21B,0xC0060C3F,0xC006C387,0xC010B15E,0xC011737A,
  0xC0143D2D,0xC014B85E,0xC014FE1A,0xC0151B82,0xC016939C,0xC0174D7A,0xC0175409,0xC0180337,0xC018506E,0xC018852D,
  0xC0194445,0xC01ADA09,0xC01C6A34,0xC0238D7A,0xC0250603,0xC0255C1A,0xC025A522,0xC025E987,0xC0280B3E,0xC0288D4C,
  0xC028971A,0xC02C171A,0xC02C5C09,0xC02CED7F,0xC02E1D5E,0xC02E2562,0xC02E5F9F,0xC02FCD62,0xC0335E52,0xC033793F,
  0xC035324B,0xC03653A2,0xC038962D,0xC038F95E,0xC0393736,0xC0395A20,0xC03A5587,0xC03C0479,0xC03C5944,0xC03D037A,
  0xC03E503F,0xC03E753F,0xC03EBA22,0xC03F0E5C,0xC03FDD3F,0xC041215E,0xC041F647,0xC042D045,0xC04327A4,0xC0444209,
  0xC0470E22,0xC04754A6,0xC048E67A,0xC049439E,0xC049EF29,0xC04A0087,0xC04A0E8B,0xC04E3029,0xC04E8A3F,0xC0515C9E,
  0xC0517E3B,0xC052343F,0xC0544D5E,0xC056274A,0xC056E33B,0xC057243E,0xC0582E1A,0xC05B449C,0xC05BBD3F,0xC05D8929,
  0xC0611887,0xC061943F,0xC0626B1A,0xC063808B,0xC0639409,0xC064C65E,0xC064E41A,0xC065997A,0xC067AF1A,0xC06B5549,
  0xC06C0C09,0xC06DED3B,0xC06F98A2,0xC070093F,0xC076B387,0xC078313F,0xC0798286,0xC07AD67A,0xC07BBC1A,0xC07CD167,
  0xC0800993,0xC083C93F,0xC0847A09,0xC0847D00,0xC084E03F,0xC084FF53,0xC087EB7A,0xC0884053,0xC089977A,0xC089AB1B,
  0xC08ADE77,0xC08B053F,0xC08B2A1A,0xC08C601A,0xC08C7149,0xC08D5107,0xC0913437,0xC091B907,0xC092969E,0xC094351B,
  0xC094AD9E,0xC0956D09,0xC095CF07,0xC095DA59,0xC097277A,0xC0987904,0xC09AD009,0xC09B633F,0xC09B9E7F,0xC09F0562,
  0xC09F4209,0xC09FE19E,0xC0A00D1B,0xC0A0BB1F,0xC0A36D3F,0xC0A4CF5D,0xC0A53E09,0xC0A5E844,0xC0A60009,0xC0A81044,
  0xC0A9383F,0xC0AB2B3F,0xC0AC5479,0xC0AFF224,0xC0B1019E,0xC0B22F09,0xC0B47D3F,0xC0B55017,0xC0B5CD3F,0xC0B5D72E,
  0xC0B5DD7F,0xC0B65809,0xC0B6F944,0xC0B88344,0xC0BC9A3F,0xC0BDC87A,0xC0BDD17A,0xC0BFA745,0xC0BFAC3F,0xC0BFBE0F,
  0xC0BFC03F,0xC0C1C01A,0xC0C52077,0xC0C5221B,0xC0C6871A,0xC0C70A77,0xC0C7DB09,0xC0C9E387,0xC0CB382D,0xC0CCF809,
  0xC0CDD629,0xC0CECD09,0xC0D01209,0xC0D0263F,0xC0D04479,0xC0D1933F,0xC0D2DD7A,0xC0D3C07A,0xC0D46B3F,0xC0D5E27A,
  0xC0D60A8B,0xC0D6D552,0xC0D7AA0A,0xC0D9620E,0xC0DA5E3F,0xC0DCAB47,0xC0DCD73F,0xC0DCDA7A,0xC0DD8A50,0xC0DFED45,
  0xC0E0183F,0xC0E1BE3F,0xC0E3A072,0xC0E3FB3F,0xC0E4228B,0xC0E42D87,0xC0E4340F,0xC0E5793F,0xC0E86209,0xC0EDE562,
  0xC0EE4048,0xC0EEFB63,0xC0F2FB09,0xC0F4E63F,0xC0F53500,0xC0F6C23F,0xC0F6EC3F,0xC0F8538D,0xC0F87F1A,0xC0F8DA2D,
  0xC0F9458C,0xC0F9B03F,0xC0FD6F79,0xC0FD849E,0xC0FFA83F,0xC0FFD45C,0xC4017C77,0xC403A844,0xC404155C,0xC405283F,
  0xC406833F,0xC4072F3F,0xC408263C,0xC4084A5E,0xC409B745,0xC40ACB1A,0xC40B3109,0xC40BCB9C,0xC40D963F,0xC40F0844,
  0xC4108A77,0xC4123409,0xC412EC3F,0xC412F51F,0xC413752D,0xC4141109,0xC4143C1A,0xC414A21A,0xC416883F,0xC4168F09,
  0xC416C83F,0xC4170E3F,0xC417FE2D,0xC418E97A,0xC418FC1A,0xC41C077A,0xC41CFF95,0xC421553F,0xC421B99E,0xC4236044,
  0xC427289E,0xC4278C3F,0xC4279593,0xC4299669,0xC42AD009,0xC42B443F,0xC42C0309,0xC42C4F3C,0xC42F903B,0xC4345B3F,
  0xC4346B37,0xC435D909,0xC4366C47,0xC4387581,0xC438845E,0xC4396053,0xC43AA50F,0xC43ABE82,0xC43D1A44,0xC43DC75C,
  0xC43EAB3F,0xC440F662,0xC4411E4A,0xC442027A,0xC4438F47,0xC4447D3F,0xC444A01A,0xC446061A,0xC446192D,0xC4473F3F,
  0xC4474E44,0xC4491B09,0xC4493E49,0xC44B311A,0xC44D841A,0xC44E5D8B,0xC44F3329,0xC44F5F3F,0xC44FD593,0xC450067A,
  0xC4509C93,0xC4524F09,0xC454446E,0xC4550D3F,0xC457468B,0xC4576E7A,0xC457CD3F,0xC45A863F,0xC45AB122,0xC45BAC09,
  0xC45BBE29,0xC45D837A,0xC45E5C3F,0xC4618B09,0xC4619A8B,0xC461C752,0xC462EA7A,0xC463C43F,0xC464131A,0xC464E38B,
  0xC4651637,0xC46699A6,0xC467D13F,0xC469409C,0xC469F03F,0xC46AB79C,0xC46DD13F,0xC46E1F87,0xC4710F9C,0xC4715487,
  0xC471FE1A,0xC472951A,0xC4731E7A,0xC4741E9E,0xC475AB44,0xC475EA3F,0xC477647A,0xC478A23F,0xC47BE33F,0xC47D462F,
  0xC47D4F1A,0xC47D9F7A,0xC47DA859,0xC47EE01A,0xC480253F,0xC482E18D,0xC4846609,0xC484C049,0xC484FC09,0xC4850844,
  0xC486E93F,0xC488E57A,0xC48ACE3C,0xC48BA31A,0xC48E8F2D,0xC4910C09,0xC492D99E,0xC493BB9C,0xC493D97A,0xC4950007,
  0xC4969F07,0xC4988009,0xC49A0247,0xC49A319F,0xC49A9029,0xC49D083F,0xC49DED52,0xC49E7E29,0xC49F4C3F,0xC4A05249,
  0xC4A1AE3F,0xC4A3669E,0xC4A4023F,0xC4A816A2,0xC4A81D1F,0xC4AA431A,0xC4AA993F,0xC4AAC420,0xC4AB4D1A,0xC4ABB2A6,
  0xC4AC5958,0xC4ACAA09,0xC4AD3455,0xC4AE127A,0xC4B1D93F,0xC4B2391A,0xC4B30109,0xC4B34909,0xC4B36A1A,0xC4B8B43F,
  0xC4B9CD1A,0xC4BB033F,0xC4BDE544,0xC4BE848B,0xC4BEAF58,0xC4C00A52,0xC4C17D09,0xC4C36B09,0xC4C6031A,0xC4CB3331,
  0xC4CB7652,0xC4CBE122,0xC4CCF99E,0xC4D0E344,0xC4D36A8B,0xC4D4383F,0xC4D6661A,0xC4D6D322,0xC4D7383F,0xC4D7FD16,
  0xC4D8C87F,0xC4D8D43F,0xC4D8D529,0xC4D98744,0xC4DB043F,0xC4DBAD74,0xC4DD5729,0xC4DE7B3F,0xC4DEE229,0xC4DF39A4,
  0xC4E1A162,0xC4E2873F,0xC4E39F62,0xC4E5320A,0xC4E90A1F,0xC4E98487,0xC4EA1D93,0xC4EB3979,0xC4EB4179,0xC4EB4279,
  0xC4EB4379,0xC4EB8109,0xC4EBFF9E,0xC4EDBA8B,0xC4EF3D7A,0xC4EFDA3D,0xC4F0813F,0xC4F174A2,0xC4F3128B,0xC4F44509,
  0xC4F7C109,0xC4F7D51A,0xC4FBAA3F,0xC4FE5B62,0xC4FF1F3F,0xC4FF223F,0xC4FF9944,0xC800841A,0xC8021047,0xC803F577,
  0xC805A457,0xC8087377,0xC808E947,0xC809A844,0xC80A353C,0xC80AA96E,0xC80CC83F,0xC80E1403,0xC8102F5C,0xC8120B7A,
  0xC8133745,0xC814513F,0xC814797A,0xC8154E44,0xC816BD3C,0xC816DAA4,0xC819D813,0xC819F77A,0xC81EE709,0xC81F6622,
  0xC81FBE3F,0xC81FE809,0xC8215844,0xC828329C,0xC828E51A,0xC82A1409,0xC82ADD34,0xC82B9629,0xC82E1829,0xC830493F,
  0xC8334B09,0xC833749F,0xC833E53F,0xC8348E44,0xC834E51A,0xC838707A,0xC839AC3F,0xC83A1B8C,0xC83A3589,0xC83A6B76,
  0xC83C8509,0xC83D975E,0xC83DDC9C,0xC83E998B,0xC83E9E3F,0xC83F2652,0xC83FB41B,0xC8418A7A,0xC847091A,0xC8478C11,
  0xC848055D,0xC84AA082,0xC84BD622,0xC84C751A,0xC84C789E,0xC850CE3F,0xC851427A,0xC851953F,0xC852611B,0xC8544B9F,
  0xC8589549,0xC858B344,0xC858C044,0xC85A9F9E,0xC85ACF37,0xC85CCC9C,0xC85D3840,0xC85EA944,0xC8600002,0xC8608F1A,
  0xC863401A,0xC863F182,0xC863FC1B,0xC864C79E,0xC868DE3F,0xC869CD09,0xC86C3D07,0xC86C879F,0xC86E0844,0xC86F1D09,
  0xC8727E5E,0xC875DD47,0xC8787D1F,0xC878F71A,0xC87B2315,0xC87B5B9E,0xC87E757A,0xC87EA186,0xC87F5402,0xC8806D09,
  0xC882341A,0xC8848C77,0xC884A11A,0xC884CF3F,0xC8854129,0xC8855009,0xC889F309,0xC88A7B29,0xC88A9A44,0xC88D833F,
  0xC8908A7A,0xC890A816,0xC890F73F,0xC891435D,0xC8919D3F,0xC891F979,0xC894022E,0xC894BB3F,0xC895CE44,0xC8966552,
  0xC8979F5E,0xC898289E,0xC899B20A,0xC89BAD3E,0xC89BD7A4,0xC89C1D1A,0xC89D183F,0xC89E435C,0xC89F0C49,0xC89F1A3F,
  0xC8A0308B,0xC8A1DC49,0xC8A3E82D,0xC8A4CDA4,0xC8A60877,0xC8A6EF7A,0xC8A7023B,0xC8A7763F,0xC8A8237A,0xC8AA211B,
  0xC8B0B29E,0xC8B1CD09,0xC8B29B44,0xC8B3731A,0xC8B4220E,0xC8B5AD37,0xC8B5B709,0xC8B6D33F,0xC8B6FE2B,0xC8B78A3F,
  0xC8B82FA2,0xC8BA947A,0xC8BB813F,0xC8BC9C3F,0xC8BCC809,0xC8BD4D7A,0xC8BD697A,0xC8BE191F,0xC8BF4C9C,0xC8BFFE3F,
  0xC8C2FA3F,0xC8C4653F,0xC8C6FEA2,0xC8C75049,0xC8C83F8B,0xC8C91917,0xC8C99275,0xC8C9A329,0xC8C9B207,0xC8CA633F,
  0xC8CB9E44,0xC8CBB837,0xC8CC21A2,0xC8CD7279,0xC8D08309,0xC8D10B5E,0xC8D15E3F,0xC8D1A93F,0xC8D3A31F,0xC8D3FF37,
  0xC8D7191A,0xC8D77814,0xC8D77939,0xC8D7B07A,0xC8D95949,0xC8D99545,0xC8D9D237,0xC8DA2929,0xC8DB264C,0xC8DDC949,
  0xC8DF7C5E,0xC8DF848B,0xC8E0EB09,0xC8E26544,0xC8E306A2,0xC8E31D3F,0xC8E5E03F,0xC8E6003F,0xC8E71316,0xC8E7F045,
  0xC8E8AFA2,0xC8EA7129,0xC8EAF89E,0xC8ED8B29,0xC8F09E29,0xC8F23062,0xC8F31947,0xC8F65009,0xC8F73344,0xC8F75022,
  0xC8F9F91A,0xC8FB261A,0xC8FD198B,0xC8FE6A45,0xC8FF284B,0xC8FF7724,0xCC00F179,0xCC033D9C,0xCC037B8B,0xCC03D91A,
  0xCC03FA93,0xCC051B7A,0xCC05773F,0xCC07AB7A,0xCC07E449,0xCC087B3F,0xCC088D09,0xCC08E009,0xCC08FA09,0xCC08FB87,
  0xCC0DCB52,0xCC0DEC1A,0xCC0DF249,0xCC115A09,0xCC12283C,0xCC13F33B,0xCC153144,0xCC167E1A,0xCC1AFA9E,0xCC1B5A77,
  0xCC1E563F,0xCC1E973F,0xCC208C3F,0xCC20AC7A,0xCC20E809,0xCC21197A,0xCC229307,0xCC22FE09,0xCC25EF09,0xCC274609,
  0xCC28AA02,0xCC29BD9E,0xCC29F509,0xCC2D2189,0xCC2D8362,0xCC2D8C47,0xCC2DB709,0xCC2DD277,0xCC2DE055,0xCC2F7144,
  0xCC312A86,0xCC32963F,0xCC32E587,0xCC33318B,0xCC33BB79,0xCC342987,0xCC354093,0xCC35D98F,0xCC36BB7F,0xCC36CF1A,
  0xCC37A90E,0xCC38E13F,0xCC3A617A,0xCC3BFB74,0xCC3D8244,0xCC3DD13F,0xCC3E5F37,0xCC3E791B,0xCC3F3609,0xCC40D05C,
  0xCC42109C,0xCC44603F,0xCC446309,0xCC45A58B,0xCC464E7A,0xCC46D61A,0xCC47400F,0xCC483A22,0xCC4B0409,0xCC4B7300,
  0xCC4D759C,0xCC4EEC40,0xCC50E329,0xCC52AF8E,0xCC53B53F,0xCC576365,0xCC583079,0xCC58C75E,0xCC5A531A,0xCC5B315D,
  0xCC5C613F,0xCC5D4E9F,0xCC5EF82D,0xCC5EFF5E,0xCC602309,0xCC60C852,0xCC61E549,0xCC62003E,0xCC64A63F,0xCC65AD1B,
  0xCC660A09,0xCC66B25E,0xCC68B687,0xCC68C729,0xCC68E009,0xCC69FA09,0xCC6A331A,0xCC6B1E2D,0xCC6DA076,0xCC6E2A1A,
  0xCC6EA47A,0xCC70ED1A,0xCC722A09,0xCC75E21B,0xCC763A9E,0xCC764552,0xCC785F09,0xCC78AB8B,0xCC79D71A,0xCC7B359E,
  0xCC7B5C29,0xCC7D371B,0xCC7E1F29,0xCC7EE765,0xCC7F751A,0xCC7F761A,0xCC808F09,0xCC812AA6,0xCC817D09,0xCC86EC7F,
  0xCC874A5E,0xCC882647,0xCC88C737,0xCC895E3F,0xCC89FD5E,0xCC8A843F,0xCC8CBF8D,0xCC8CE38B,0xCC8DA229,0xCC8E711A,
  0xCC90701A,0xCC90963F,0xCC915B3F,0xCC95D795,0xCC96A03F,0xCC96E522,0xCC988B82,0xCC98911A,0xCC98EF62,0xCC9C3E1A,
  0xCC9E005D,0xCC9EA207,0xCC9ECA5E,0xCCA08F9E,0xCCA12B86,0xCCA17450,0xCCA2233F,0xCCA30C7F,0xCCA4621B,0xCCA7C134,
  0xCCA8237F,0xCCAA0052,0xCCAB2C40,0xCCAF782D,0xCCAFE307,0xCCB0A83F,0xCCB0B352,0xCCB0DA4B,0xCCB11A7A,0xCCB1480A,
  0xCCB1823F,0xCCB2551F,0xCCB3F82F,0xCCB54C8B,0xCCB5D19C,0xCCB6C81A,0xCCB7753F,0xCCB7779E,0xCCB7C43F,0xCCB8A800,
  0xCCBA6F3F,0xCCBA9729,0xCCBABD87,0xCCBBFE3F,0xCCBC2B3F,0xCCBCE33F,0xCCBE6109,0xCCC07958,0xCCC2539E,0xCCC3EA49,
  0xCCC5300F,0xCCC5E522,0xCCC76009,0xCCC95D09,0xCCCC813F,0xCCCCCC7F,0xCCCE1E03,0xCCD08337,0xCCD28109,0xCCD3421A,
  0xCCD42E0A,0xCCD5391A,0xCCD73C3F,0xCCD8439C,0xCCD8C11A,0xCCD9AC44,0xCCDA209C,0xCCDAB58B,0xCCDB931A,0xCCDBA729,
  0xCCDD5814,0xCCDEDE5E,0xCCE17F45,0xCCE19445,0xCCE6867A,0xCCE73229,0xCCE9FA7A,0xCCEB5E9C,0xCCED215E,0xCCED4D1A,
  0xCCEF481A,0xCCF3C893,0xCCF41134,0xCCF73507,0xCCF8267A,0xCCF9E444,0xCCF9E87A,0xCCF9F07A,0xCCFA0047,0xCCFA663F,
  0xCCFA953E,0xCCFAF179,0xCCFB655D,0xCCFE3C7A,0xCCFF903F,0xD0034B09,0xD003DF7A,0xD003EB8B,0xD0040149,0xD004773F,
  0xD004B07A,0xD0052A0A,0xD005E43F,0xD006747E,0xD007908B,0xD007CA45,0xD009C81A,0xD00B2758,0xD00DF73F,0xD011E509,
  0xD012CB03,0xD013FD47,0xD0154A9E,0xD015A637,0xD0167CA2,0xD016B43F,0xD0176958,0xD0176A7A,0xD017C202,0xD01B497A,
  0xD01BF479,0xD020DD62,0xD021F98F,0xD022BE7A,0xD023DB09,0xD025447A,0xD0259809,0xD027882D,0xD0279187,0xD028BAA4,
  0xD02B2009,0xD02C391A,0xD02DB33F,0xD02EAB8B,0xD031697A,0xD032C31F,0xD032E78D,0xD0331109,0xD0374587,0xD037618B,
  0xD039574B,0xD039728B,0xD039B31B,0xD039FA7A,0xD03C1F44,0xD03E0709,0xD03E5C3F,0xD03F279B,0xD03FAA09,0xD040EF58,
  0xD0431E22,0xD0460C22,0xD0484F5E,0xD048A145,0xD0497C63,0xD04D2C76,0xD04D8609,0xD04DC637,0xD04E993F,0xD04F5877,
  0xD04F7E09,0xD0509901,0xD0516282,0xD053494B,0xD055095D,0xD056FB7A,0xD0574C1A,0xD0577B44,0xD0577E44,0xD0579479,
  0xD058A509,0xD058A89E,0xD058C039,0xD059199E,0xD059E47A,0xD05A0093,0xD05AFDA4,0xD05BA89E,0xD05D0187,0xD05FB88B,
  0xD0608C9E,0xD061583F,0xD0654409,0xD0657844,0xD065B386,0xD065CA3F,0xD0667B7A,0xD0672637,0xD067E522,0xD06827A2,
  0xD069C13F,0xD06B7809,0xD06DC83F,0xD06DC979,0xD06EDE79,0xD06F823F,0xD071C49E,0xD072DC1A,0xD073803F,0xD076E787,
  0xD0771449,0xD0789A93,0xD07AB53F,0xD07D333F,0xD07E013F,0xD07E2837,0xD07E3544,0xD07FA07A,0xD0817A09,0xD081C545,
  0xD082E88D,0xD082EB8D,0xD084B079,0xD085431A,0xD087E27A,0xD0880C09,0xD08A9193,0xD08CB58B,0xD08E7922,0xD0928209,
  0xD0929E52,0xD0946622,0xD094CF3F,0xD096EAA6,0xD097FEA4,0xD09AAF29,0xD09C7A9C,0xD09CAEA6,0xD0A5A61A,0xD0A63709,
  0xD0ABD544,0xD0AD0837,0xD0AE059C,0xD0B1287A,0xD0B2C493,0xD0B32409,0xD0B3C250,0xD0B45D3F,0xD0B49814,0xD0B5C28B,
  0xD0B64659,0xD0BB619E,0xD0BF9C37,0xD0C05009,0xD0C1B17A,0xD0C1B522,0xD0C1BF9C,0xD0C24E7A,0xD0C2821A,0xD0C5D30F,
  0xD0C5F309,0xD0C63744,0xD0C65B3F,0xD0C67F3F,0xD0C7309E,0xD0C7891A,0xD0C7C087,0xD0CBDDA2,0xD0CDBF47,0xD0CEC09C,
  0xD0CF0E79,0xD0CF1329,0xD0D0037A,0xD0D04B3F,0xD0D0FD1A,0xD0D23C09,0xD0D2B009,0xD0D3E037,0xD0D49F09,0xD0D7833F,
  0xD0D7BE3F,0xD0DAD709,0xD0DB325E,0xD0DC2C1A,0xD0DD4945,0xD0DD7C9E,0xD0DF9A4B,0xD0DFC77A,0xD0E0421A,0xD0E14009,
  0xD0E44A58,0xD0E54D1B,0xD0E58109,0xD0E7753F,0xD0E7820F,0xD0EA1155,0xD0EA3059,0xD0EB1A7E,0xD0EC351A,0xD0EF7629,
  0xD0EFC13F,0xD0F3F53F,0xD0F4052D,0xD0F4F73F,0xD0F8153F,0xD0F88C57,0xD0F9289E,0xD0F99B9E,0xD0FCCC7A,0xD0FCD040,
  0xD0FF508B,0xD0FF983F,0xD4012917,0xD4016D87,0xD401C355,0xD404CD1B,0xD404E617,0xD404FF45,0xD4051186,0xD4059229,
  0xD405981B,0xD405DEA2,0xD4060F8B,0xD40AA91B,0xD40B1A38,0xD40CFD09,0xD40F9E09,0xD411A37A,0xD4124300,0xD4126E09,
  0xD417619C,0xD4197237,0xD419F659,0xD41A3F62,0xD41AD19F,0xD41B812E,0xD4206D38,0xD421227C,0xD4223F49,0xD424DD03,
  0xD4258B44,0xD427FF79,0xD42B6F1A,0xD42C0F1B,0xD42C441A,0xD42CA67A,0xD42DCC09,0xD42F4B2D,0xD42FCA09,0xD4351D93,
  0xD435389C,0xD436398B,0xD437D79E,0xD4389C82,0xD43A2C34,0xD43B0444,0xD43D7E4D,0xD43DF39F,0xD43F32A2,0xD43F383F,
  0xD43FCB1B,0xD440CF09,0xD440F03F,0xD4430E20,0xD4438A9C,0xD446493F,0xD446E109,0xD448677F,0xD44A857F,0xD44D775E,
  0xD44DA458,0xD44F148A,0xD44F673F,0xD4503979,0xD4503F62,0xD450EE53,0xD4532A9C,0xD4538358,0xD4548B44,0xD4576309,
  0xD45A3F45,0xD45B5149,0xD45D425E,0xD45D6402,0xD45DDF67,0xD45E8949,0xD45EEC9C,0xD45F2C9E,0xD45F7A3F,0xD460E37C,
  0xD4612E3F,0xD461959E,0xD4619D09,0xD461DA09,0xD462EA3F,0xD463C009,0xD463C649,0xD463DEA6,0xD463FE0A,0xD466241A,
  0xD467D362,0xD4684D77,0xD468AA09,0xD46A351A,0xD46A6A2D,0xD46AA83F,0xD46BA63F,0xD46C6D1B,0xD46D501A,0xD46D6D44,
  0xD46E0E87,0xD46E5C3F,0xD472269E,0xD473273F,0xD474153F,0xD476A02C,0xD476EA9E,0xD477981A,0xD4789B1A,0xD479543F,
  0xD47A97A4,0xD47AE27A,0xD47BB00E,0xD47F351A,0xD4808B28,0xD481D722,0xD4845753,0xD4856437,0xD486600A,0xD487D87A,
  0xD488663F,0xD488907A,0xD489C18F,0xD48A397A,0xD48AFC29,0xD48C4929,0xD48CB51A,0xD48D2647,0xD48E8309,0xD48F3352,
  0xD48FA23F,0xD4909C09,0xD4910F07,0xD4925E93,0xD493985E,0xD494003F,0xD494A18B,0xD494A944,0xD494E83F,0xD4955D9E,
  0xD4970B9C,0xD498B9A6,0xD4996C45,0xD49A2009,0xD49AF60F,0xD49B0C3F,0xD49CDD00,0xD49DC07A,0xD49E059E,0xD49FDD3F,
  0xD4A02A1A,0xD4A1483F,0xD4A2543F,0xD4A2CD22,0xD4A33D09,0xD4A3659C,0xD4A6518D,0xD4A9233F,0xD4AB6144,0xD4AB821B,
  0xD4AB9F95,0xD4AD711A,0xD4ADBD1A,0xD4AE057A,0xD4AE5222,0xD4B1103F,0xD4B27A1B,0xD4B4C02C,0xD4B5CD79,0xD4B6C95E,
  0xD4B7099E,0xD4B92F93,0xD4BAFA62,0xD4BBC8A6,0xD4BBE63F,0xD4BD4F77,0xD4BED722,0xD4BED922,0xD4BEDC76,0xD4C19E77,
  0xD4C1C89E,0xD4C1FC5E,0xD4C93C1A,0xD4C94B49,0xD4C9D709,0xD4C9EF37,0xD4CA6D55,0xD4CBAF5E,0xD4CBCCA6,0xD4CE4009,
  0xD4D25244,0xD4D4DA29,0xD4D51B3F,0xD4D65950,0xD4D6DF87,0xD4D7481A,0xD4D7CFA4,0xD4D85344,0xD4D8923F,0xD4D96A9C,
  0xD4DA219C,0xD4DCCD09,0xD4E05337,0xD4E07137,0xD4E22F76,0xD4E2CB93,0xD4E33F5E,0xD4E3C59E,0xD4E6B77A,0xD4E8533B,
  0xD4E8801A,0xD4E8B27A,0xD4E95E8B,0xD4E98A44,0xD4E9F429,0xD4EB681A,0xD4ECABA6,0xD4F0575D,0xD4F0EA9C,0xD4F2423F,
  0xD4F32D44,0xD4F46F09,0xD4F5138B,0xD4F5277E,0xD4F54734,0xD4F5EF37,0xD4F7569E,0xD4F7D582,0xD4F82979,0xD4F98D29,
  0xD4F9A13F,0xD4FB8E09,0xD4FE287F,0xD4FF1A09,0xD8004D09,0xD801D03F,0xD8031A48,0xD806D13D,0xD807B687,0xD808317A,
  0xD8097F9E,0xD80A603F,0xD80AE69E,0xD80B9A7A,0xD80D1787,0xD80E29A6,0xD80F992D,0xD8106858,0xD8109F3F,0xD812652E,
  0xD8132A29,0xD814DF86,0xD8150D87,0xD818D345,0xD81BB53F,0xD81BF48B,0xD81C7909,0xD81D138B,0xD81D7209,0xD81EA83F,
  0xD81EDD62,0xD81F128D,0xD820A23F,0xD8233229,0xD824BD1A,0xD825221B,0xD826D3A2,0xD829183F,0xD829F83F,0xD82A7E5E,
  0xD8306209,0xD8312C9E,0xD8313476,0xD831399E,0xD831CF7A,0xD8321489,0xD832E39C,0xD833B779,0xD8341C53,0xD838FC77,
  0xD83ADD6F,0xD83BBF44,0xD83BDA29,0xD840083F,0xD843AE4D,0xD8448987,0xD846CE09,0xD8473287,0xD8478F51,0xD847BB3F,
  0xD8490B3F,0xD8492F19,0xD84A2B9E,0xD84A83A6,0xD84C9009,0xD84FB847,0xD850E602,0xD852FA8B,0xD8539A45,0xD853AD1A,
  0xD853BC49,0xD854373F,0xD8543A8B,0xD854F23F,0xD855757A,0xD855A39E,0xD857EF7A,0xD859823F,0xD85B2A7A,0xD85CFE37,
  0xD85D4C87,0xD85DE22D,0xD85ED333,0xD860C562,0xD860E69E,0xD862CA1A,0xD8630D57,0xD863759C,0xD867D33F,0xD867D91A,
  0xD868523F,0xD868A07A,0xD868C37A,0xD86B835D,0xD86BF75D,0xD86BFC9E,0xD86C5A40,0xD86C6334,0xD86CE979,0xD86D173F,
  0xD8714D8B,0xD871547A,0xD8715749,0xD8747509,0xD874959E,0xD874DF3F,0xD875335E,0xD876AE3F,0xD878F07F,0xD879882D,
  0xD87A3B7F,0xD87D7F79,0xD8803951,0xD8803C06,0xD880832D,0xD880DC3F,0xD8855E9E,0xD885AC29,0xD888633F,0xD88ADC3F,
  0xD88C739E,0xD88C7934,0xD88ED4A2,0xD88F7609,0xD890E87A,0xD8912A9F,0xD893333F,0xD893D49C,0xD8940337,0xD8952F8B,
  0xD8969509,0xD897BA67,0xD89A0D9E,0xD89AC15E,0xD89B3B3F,0xD89C672D,0xD89D137A,0xD89D6737,0xD89E3F09,0xD89E613F,
  0xD89EF322,0xD8A01D29,0xD8A0E89E,0xD8A25E09,0xD8A315A6,0xD8A35C7A,0xD8A4913F,0xD8A75679,0xD8A8C89E,0xD8A98B8B,
  0xD8AD493E,0xD8AFF165,0xD8B0539C,0xD8B12245,0xD8B12A65,0xD8B1901A,0xD8B1DE37,0xD8B2493F,0xD8B2AA9E,0xD8B32F2D,
  0xD8B3708F,0xD8B37738,0xD8B6738B,0xD8BB2C09,0xD8BBC14D,0xD8BC3829,0xD8BE1F09,0xD8BE6507,0xD8BF4244,0xD8BFC029,
  0xD8C0A60F,0xD8C2628F,0xD8C46A58,0xD8C4976E,0xD8C4E97A,0xD8C7713F,0xD8C7C837,0xD8C80C8D,0xD8C9603F,0xD8CB8A4D,
  0xD8CC983F,0xD8CE3A9C,0xD8CF6179,0xD8CF9C09,0xD8CFBF49,0xD8D09022,0xD8D1CB09,0xD8D26153,0xD8D38537,0xD8D43C82,
  0xD8D6688D,0xD8D77579,0xD8D8E593,0xD8DAF13F,0xD8DC4009,0xD8DDFD8B,0xD8DE3A09,0xD8E0E17A,0xD8E23F39,0xD8E2DF52,
  0xD8E35E47,0xD8E3749C,0xD8E59309,0xD8E6ABA2,0xD8E8449E,0xD8EB4634,0xD8EBA73F,0xD8EC5E4A,0xD8ECE59F,0xD8EDA89C,
  0xD8EF423F,0xD8EFCD5E,0xD8F02F8B,0xD8F12E87,0xD8F15B29,0xD8F2CA44,0xD8F3BC4B,0xD8F88344,0xD8FB5E0E,0xD8FBD607,
  0xD8FC928D,0xD8FC9344,0xD8FEE31F,0xDC007787,0xDC028E9E,0xDC039847,0xDC05391A,0xDC05757E,0xDC067529,0xDC07F83B,
  0xDC080F09,0xDC08DA0E,0xDC094C3F,0xDC0A6929,0xDC0B091A,0xDC0B3447,0xDC0C5C09,0xDC105709,0xDC121D3F,0xDC15C803,
  0xDC16B23F,0xDC1AC5A6,0xDC1B488B,0xDC1BA144,0xDC1ED529,0xDC214844,0xDC215C44,0xDC21E23F,0xDC27273F,0xDC2B2A09,
  0xDC2B6109,0xDC2C6E55,0xDC2D04A6,0xDC2D3C3F,0xDC30529E,0xDC31D1A6,0xDC32979C,0xDC330D39,0xDC330E39,0xDC333D3F,
  0xDC36429E,0xDC371409,0xDC38E145,0xDC396F03,0xDC39791A,0xDC3A5E76,0xDC3EF85E,0xDC415F09,0xDC41A944,0xDC42C83F,
  0xDC446D05,0xDC44B67A,0xDC45171B,0xDC454644,0xDC45B809,0xDC462844,0xDC4A3E37,0xDC4F2229,0xDC51939E,0xDC528509,
  0xDC536044,0xDC537C1C,0xDC539209,0xDC547529,0xDC54D707,0xDC558362,0xDC55B129,0xDC567B2D,0xDC56E709,0xDC5D891A,
  0xDC61803F,0xDC621F3F,0xDC627987,0xDC66727A,0xDC680C37,0xDC68809E,0xDC68EB5D,0xDC69B5A2,0xDC69CC47,0xDC69E27A,
  0xDC6AE79C,0xDC6B1B3F,0xDC6DBC09,0xDC6DCD62,0xDC71379E,0xDC71447A,0xDC719644,0xDC71D009,0xDC729B3F,0xDC730693,
  0xDC73853F,0xDC74A87A,0xDC774C1A,0xDC77943F,0xDC7B941A,0xDC7E1D3F,0xDC7EF53F,0xDC808409,0xDC83BF28,0xDC85DE0F,
  0xDC868D3F,0xDC86D809,0xDC87F87A,0xDC89837A,0xDC8B2844,0xDC8C1BA6,0xDC8C371A,0xDC8D8A5E,0xDC8E6D3F,0xDC8E957F,
  0xDC900944,0xDC90883F,0xDC91663F,0xDC91BF07,0xDC927279,0xDC939609,0xDC956609,0xDC97BA44,0xDC97E679,0xDC984052,
  0xDC99143F,0xDC9A7D3C,0xDC9B9C09,0xDC9C993F,0xDC9DED7A,0xDC9E8F09,0xDC9FA45E,0xDC9FDB8F,0xDCA0D007,0xDCA1205E,
  0xDCA2662D,0xDCA2813E,0xDCA4CA09,0xDCA5F41A,0xDCA6326F,0xDCA6331B,0xDCA7823F,0xDCA90409,0xDCA95662,0xDCA97144,
  0xDCAB391A,0xDCAEEB77,0xDCB0825E,0xDCB3B43D,0xDCB43FA2,0xDCB4C452,0xDCB4CA62,0xDCB4D929,0xDCB54F09,0xDCB72E9C,
  0xDCB7AC37,0xDCB87D37,0xDCBBFA1A,0xDCBE048B,0xDCBFE949,0xDCC2C919,0xDCC49C7A,0xDCC64B3F,0xDCC7935E,0xDCCCE67A,
  0xDCCD185D,0xDCCD2F28,0xDCCD6659,0xDCCEC11A,0xDCCF967A,0xDCD26A3B,0xDCD2FC3F,0xDCD2FD3F,0xDCD32140,0xDCD3A209,
  0xDCD4443F,0xDCD7A03F,0xDCD83B1A,0xDCD9163F,0xDCD9AE5E,0xDCDA0C29,0xDCDB273F,0xDCDCE27A,0xDCDEE38B,0xDCDFD69E,
  0xDCE54109,0xDCE55B34,0xDCE58045,0xDCE5D89E,0xDCE9942D,0xDCEAD81A,0xDCEAE71F,0xDCEB4D57,0xDCEB6993,0xDCEB941A,
  0xDCED839C,0xDCEE063F,0xDCEF095C,0xDCEF803F,0xDCEFCA58,0xDCF1105E,0xDCF31C8B,0xDCF40122,0xDCF4CA09,0xDCF5050F,
  0xDCF51B0A,0xDCF7191A,0xDCF7567A,0xDCF8B99E,0xDCFB4844,0xDCFE0767,0xDCFE1887,0xDCFE2358,0xE000843F,0xE0036B7A,
  0xE005C587,0xE006303F,0xE006E62D,0xE0071B37,0xE0085503,0xE00AF64B,0xE00C7F5D,0xE00CE53F,0xE00DEE3F,0xE00EDA1A,
  0xE0107F77,0xE013B5A6,0xE0150B3F,0xE018772F,0xE0191D3F,0xE019549E,0xE01ADF34,0xE01CFC1F,0xE01F2B5E,0xE01F345E,
  0xE01F6A3F,0xE01F889C,0xE01FED5E,0xE01FFC57,0xE022021B,0xE023FF2C,0xE0247F3F,0xE024813F,0xE0261109,0xE0280A87,
  0xE028613F,0xE0286D03,0xE029675E,0xE02A661A,0xE02A828E,0xE02B9609,0xE02BE944,0xE02CB249,0xE02E0B44,0xE02E3F3F,
  0xE02EFE20,0xE02F6D1A,0xE030F945,0xE0319E92,0xE0338E09,0xE036763F,0xE0371793,0xE0383F9E,0xE038B01A,0xE03AAA44,
  0xE03E4417,0xE03F4902,0xE040073F,0xE040273F,0xE041029E,0xE041233F,0xE0426D62,0xE0469A5C,0xE046EE5C,0xE0482431,
  0xE04BA63F,0xE04C12A4,0xE04E5D3F,0xE04F438E,0xE04F9579,0xE0508B20,0xE0512459,0xE051630A,0xE0553D1A,0xE05A1B29,
  0xE05F4509,0xE05FB91A,0xE060667C,0xE062348B,0xE062679C,0xE063DA8F,0xE063E582,0xE0667809,0xE0699567,0xE069BA1A,
  0xE06CC53F,0xE06D1709,0xE070EA37,0xE0725644,0xE072917F,0xE072A129,0xE073E737,0xE0757D49,0xE076D000,0xE077263F,
  0xE0798D7F,0xE07C139E,0xE07DEA8B,0xE07E5F72,0xE0806B9C,0xE0854D47,0xE0885D93,0xE0897E09,0xE0899D1A,0xE08C3C1A,
  0xE08CFE29,0xE08F4C44,0xE091F55C,0xE0925C09,0xE0928F8B,0xE0946744,0xE095590A,0xE095B38B,0xE097963F,0xE0980629,
  0xE0986149,0xE099717A,0xE09D137A,0xE09D1E9E,0xE09D3144,0xE09E2D5E,0xE0A1CE9E,0xE0A36649,0xE0A3AC3F,0xE0A4479E,
  0xE0A6705E,0xE0AA967A,0xE0ACCB09,0xE0ACF11A,0xE0AD9B3F,0xE0AEA23F,0xE0B52D09,0xE0B55F09,0xE0B6559C,0xE0B6689E,
  0xE0B70A1B,0xE0B76314,0xE0B7B11B,0xE0B9A50F,0xE0B9BA09,0xE0B9E593,0xE0BA7809,0xE0BAAD3B,0xE0BB9E28,0xE0BDA009,
  0xE0BE034B,0xE0BF0B7F,0xE0BFB209,0xE0C0B43F,0xE0C2505C,0xE0C26444,0xE0C29E9E,0xE0C3777A,0xE0C3EA09,0xE0C3F39E,
  0xE0C76709,0xE0C79D8B,0xE0C7DB29,0xE0C93244,0xE0C97A09,0xE0CA3C3B,0xE0CA940E,0xE0CB195E,0xE0CB1D07,0xE0CB4E02,
  0xE0CBBC1A,0xE0CBEE7A,0xE0CC7A3F,0xE0CCF89C,0xE0CDB83F,0xE0CEC30E,0xE0D04544,0xE0D0837A,0xE0D1731A,0xE0D36287,
  0xE0D3B41A,0xE0D4623F,0xE0D46444,0xE0D4911A,0xE0D4E844,0xE0D55D44,0xE0D55E33,0xE0D7BA8B,0xE0D84822,0xE0DA903F,
  0xE0DAD79E,0xE0DB107A,0xE0DB5522,0xE0DBD193,0xE0DCA07E,0xE0DCFF9C,0xE0DD4B52,0xE0DDC0A6,0xE0DEF28B,0xE0DF133B,
  0xE0E0FC3F,0xE0E25844,0xE0E2E629,0xE0E37C3F,0xE0E5CF8B,0xE0E7515D,0xE0EB4009,0xE0EE1B65,0xE0EFBF5D,0xE0F3303F,
  0xE0F4423F,0xE0F5C609,0xE0F62D45,0xE0F6B55D,0xE0F72807,0xE0F84709,0xE0FFF18B,0xE4013B09,0xE4029B44,0xE406BF7F,
  0xE406E03F,0xE4072B3F,0xE407B43F,0xE40A163F,0xE40A757F,0xE40CFD62,0xE40D3644,0xE40EEE3F,0xE410887A,0xE4115B37,
  0xE4121D7A,0xE4135C1A,0xE415F68B,0xE4186B9F,0xE4197FA2,0xE419C13F,0xE41B439C,0xE41F7B1A,0xE41FD544,0xE4222449,
  0xE4233C45,0xE4246C20,0xE425E709,0xE4268B3F,0xE426D549,0xE427613E,0xE42AAC52,0xE42B3409,0xE42B795E,0xE42F3709,
  0xE432CB7A,0xE433AE62,0xE434933F,0xE435C83F,0xE4379F1A,0xE4387E1A,0xE438838F,0xE43A851A,0xE43BC93C,0xE43D1A17,
  0xE43EC63F,0xE43ED70A,0xE4409762,0xE440E27A,0xE4412263,0xE441645E,0xE441D4A6,0xE442A644,0xE4434B22,0xE4438909,
  0xE443CF87,0xE445199C,0xE446B02F,0xE446DA9C,0xE4479062,0xE447B39E,0xE448C71A,0xE44AE044,0xE44E129E,0xE44E2D1A,
  0xE450EB09,0xE4521E8B,0xE4534109,0xE454E53F,0xE454E822,0xE455A81A,0xE456AC7F,0xE457401B,0xE45768A6,0xE458B87A,
  0xE458BC15,0xE458E77A,0xE45AA2A6,0xE45BB39E,0xE45D3745,0xE45D398B,0xE45D757A,0xE45E1B34,0xE45E3744,0xE45ECC45,
  0xE45F016F,0xE4601744,0xE4604D9E,0xE4629B40,0xE462C41A,0xE464491B,0xE465B829,0xE466AB9E,0xE467A614,0xE468A33F,
  0xE46A35A4,0xE46F131F,0xE4701009,0xE470B844,0xE4729D5E,0xE472E23F,0xE473193F,0xE475DC0A,0xE4768409,0xE477239E,
  0xE477273F,0xE4793F45,0xE47CF97A,0xE47DBD7A,0xE47E663F,0xE47E9A9E,0xE47F3C9E,0xE47FB22F,0xE481845E,0xE482103F,
  0xE483263F,0xE483991B,0xE484D39C,0xE489CA1A,0xE48A933C,0xE48B7F09,0xE48C73A4,0xE48D8C55,0xE48EC53F,0xE48F1D3F,
  0xE4902A3F,0xE4907E49,0xE490FD09,0xE492827A,0xE492FB7A,0xE4936A62,0xE49652A6,0xE498D152,0xE498D609,0xE4995F3F,
  0xE49A7909,0xE49ADC09,0xE49C6709,0xE49F1E1B,0xE49F7D7A,0xE4A41C1A,0xE4A4307A,0xE4A47144,0xE4A7A044,0xE4A7C53F,
  0xE4A7D03F,0xE4A8B63F,0xE4AA5D1A,0xE4AAE49C,0xE4AAEA4B,0xE4ADCA58,0xE4AEE48D,0xE4B0217A,0xE4B06329,0xE4B1073F,
  0xE4B16C09,0xE4B2243F,0xE4B2FB09,0xE4B31844,0xE4B32329,0xE4B503A4,0xE4B5553F,0xE4B97A22,0xE4BCAA9C,0xE4BD4B9E,
  0xE4BEFB3F,0xE4BFFA93,0xE4C0E279,0xE4C0FE09,0xE4C1D83F,0xE4C2187F,0xE4C2D13F,0xE4C32A87,0xE4C48362,0xE4C63D09,
  0xE4C7221A,0xE4C76744,0xE4CA129E,0xE4CA5F58,0xE4CDA79E,0xE4CE8F09,0xE4D33287,0xE4D3733F,0xE4D3989C,0xE4D3F11A,
  0xE4D4365E,0xE4D53D2D,0xE4D58B3B,0xE4DB523F,0xE4DB6D9C,0xE4DC433F,0xE4DCCC3F,0xE4DE4037,0xE4E0A609,0xE4E0C57A,
  0xE4E1128B,0xE4E26C62,0xE4E4AB09,0xE4E74937,0xE4EC105E,0xE4ECE87A,0xE4F00422,0xE4F04234,0xE4F1D4A6,0xE4F27C45,
  0xE4F3C47A,0xE4F4C65C,0xE4F75B1B,0xE4F89C44,0xE4F8EF7A,0xE4FA5B8B,0xE4FAC487,0xE4FADE52,0xE4FAED7A,0xE4FAFD44,
  0xE4FB1E52,0xE4FB5D3F,0xE4FC8245,0xE4FD4544,0xE4FDA13F,0xE4FE439C,0xE4FED452,0xE8039A7A,0xE8040B09,0xE804621A,
  0xE8068809,0xE8069029,0xE8088B3F,0xE808AF9E,0xE80AB91A,0xE8109837,0xE811327A,0xE8136E3F,0xE8150E5E,0xE817FC2F,
  0xE81B697C,0xE81CA537,0xE81CBA2C,0xE81CD809,0xE81DA877,0xE81E923F,0xE820E240,0xE8228153,0xE824A645,0xE8268937,
  0xE8288D3F,0xE82A444B,0xE82AEA44,0xE82BC53F,0xE831CD29,0xE832692D,0xE833811B,0xE8361709,0xE8377A9F,0xE838A095,
  0xE8393537,0xE839DF0E,0xE83A127A,0xE83A978C,0xE83DC129,0xE83EFC1B,0xE83F673F,0xE840401A,0xE840F267,0xE843689E,
  0xE843B66C,0xE8473A2D,0xE848B887,0xE84A549C,0xE84A7809,0xE84C4A07,0xE84D743F,0xE84DD03F,0xE84E847A,0xE84EBA34,
  0xE84ECE5D,0xE84F2558,0xE84FA73F,0xE8508B7A,0xE854977A,0xE8567A9E,0xE85A8B9C,0xE85B5B47,0xE85C0A1A,0xE85F0209,
  0xE85FB49C,0xE8617E4B,0xE862BE44,0xE8630189,0xE865382D,0xE865491A,0xE8655F22,0xE865D489,0xE868193F,0xE868B162,
  0xE868E729,0xE86BEA29,0xE86D521B,0xE86DCB7A,0xE86DE93F,0xE86E3A82,0xE86E449E,0xE86F382E,0xE8786509,0xE879A31A,
  0xE87E1C3F,0xE87EEF9C,0xE87F6B7A,0xE87F9509,0xE8802E09,0xE880E73F,0xE8815209,0xE881759E,0xE8825B1B,0xE884A544,
  0xE884C63F,0xE8854B09,0xE886CF5E,0xE888439C,0xE8892C1B,0xE88D2809,0xE8912049,0xE892A447,0xE893097A,0xE893635E,
  0xE894F687,0xE898479C,0xE898EE09,0xE899C438,0xE89A8F6E,0xE89C2502,0xE89D878C,0xE89DEA7F,0xE89EB42D,0xE89F395E,
  0xE89F6D29,0xE89F804A,0xE8A0CD5D,0xE8A0ED3B,0xE8A1F89E,0xE8A24545,0xE8A34E3F,0xE8A55A45,0xE8A6603F,0xE8A6CA3F,
  0xE8A72F52,0xE8A73009,0xE8A7B616,0xE8AACB7A,0xE8ABF33F,0xE8AC233F,0xE8ACAD9E,0xE8ADA679,0xE8B0C544,0xE8B1FC44,
  0xE8B26522,0xE8B2AC09,0xE8B2FE40,0xE8B4C87A,0xE8B5419E,0xE8B5D022,0xE8B6C245,0xE8B7481A,0xE8BA179C,0xE8BA701A,
  0xE8BBA862,0xE8BCE41A,0xE8BDD13F,0xE8BE8179,0xE8BFB844,0xE8BFE144,0xE8C1D769,0xE8C38609,0xE8C3C53F,0xE8C74F4B,
  0xE8C82944,0xE8C9137A,0xE8CA5016,0xE8CBA15E,0xE8CBF548,0xE8CC181F,0xE8CD1593,0xE8CD2D3F,0xE8CF8322,0xE8D0FC4B,
  0xE8D11B0E,0xE8D2FF79,0xE8D3221A,0xE8D3EBA2,0xE8D52B34,0xE8D7653F,0xE8D7753F,0xE8D8190F,0xE8D87E07,0xE8D8D137,
  0xE8DA205D,0xE8DA3E3F,0xE8DB8429,0xE8DC6C1A,0xE8DE2787,0xE8DF7003,0xE8E07E7F,0xE8E0B78C,0xE8E5D67A,0xE8E7C39E,
  0xE8E8B758,0xE8EA343F,0xE8EA4D3F,0xE8EAFA39,0xE8EB118B,0xE8EB1B51,0xE8EB341A,0xE8ED051B,0xE8EDBD29,0xE8EDD62C,
  0xE8EDF31A,0xE8EF227E,0xE8F0853F,0xE8F09453,0xE8F1B079,0xE8F2E247,0xE8F3755E,0xE8F40844,0xE8F60A29,0xE8F6543F,
  0xE8F67352,0xE8F72437,0xE8F72F3F,0xE8F7919C,0xE8F8D05E,0xE8F9D43F,0xE8FA233F,0xE8FB1C0F,0xE8FB9929,0xE8FBE909,
  0xE8FC5F77,0xE8FCAF5C,0xE8FD353F,0xE8FEBE09,0xE8FF983F,0xE8FFF409,0xEC01D51A,0xEC01E22D,0xEC01EE62,0xEC027337,
  0xEC086B87,0xEC08E549,0xEC09C98B,0xEC0BC929,0xEC0C965E,0xEC0D5109,0xEC0DE407,0xEC0EC42D,0xEC10559C,0xEC107B7A,
  0xEC11278B,0xEC13DB45,0xEC172F87,0xEC192E1A,0xEC1A023F,0xEC1A594A,0xEC1B5F37,0xEC1BBD7F,0xEC1BF179,0xEC1C5D7E,
  0xEC1D533F,0xEC1D7F9E,0xEC1D8B1A,0xEC1F727A,0xEC21258C,0xEC2150A6,0xEC21E58C,0xEC22801F,0xEC233D3F,0xEC237B9E,
  0xEC24B88B,0xEC265109,0xEC26CA87,0xEC28D309,0xEC2A7222,0xEC2BEB07,0xEC2C0D09,0xEC2C7309,0xEC2CE209,0xEC2E980F,
  0xEC2F9062,0xEC30911A,0xEC30B39C,0xEC30DDA2,0xEC315F07,0xEC33CC37,0xEC358609,0xEC387345,0xEC388F3F,0xEC3A523F,
  0xEC3A560F,0xEC3CBB3F,0xEC3EB39F,0xEC3EF745,0xEC41189C,0xEC42695E,0xEC42CC09,0xEC43F69F,0xEC44761A,0xEC465409,
  0xEC468452,0xEC4C8C44,0xEC4D3E9C,0xEC4D473F,0xEC50A679,0xEC50AA37,0xEC51BC62,0xEC536F3F,0xEC53823E,0xEC551C3F,
  0xEC55F92D,0xEC56233F,0xEC58EA77,0xEC59E752,0xEC5AA33F,0xEC5C682E,0xEC5C6956,0xEC5C8458,0xEC607387,0xEC626029,
  0xEC63D744,0xEC64883E,0xEC64C929,0xEC65CC65,0xEC679437,0xEC6C9A0A,0xEC6CB59E,0xEC70971B,0xEC71DB73,0xEC725B9E,
  0xEC737909,0xEC7427A2,0xEC748C82,0xEC750C87,0xEC753E3F,0xEC79492F,0xEC79C09E,0xEC7C2C3F,0xEC7C5C45,0xEC7CB67A,
  0xEC7CBA37,0xEC7D11A6,0xEC815009,0xEC81523F,0xEC81934C,0xEC819C3F,0xEC82639E,0xEC835052,0xEC852F09,0xEC877C3F,
  0xEC888F87,0xEC889249,0xEC89143F,0xEC89F549,0xEC8A4C9E,0xEC8AC407,0xEC8C9A3F,0xEC8CA277,0xEC8E125E,0xEC8E7744,
  0xEC8EB537,0xEC90C17A,0xEC91612D,0xEC920E7F,0xEC937D93,0xEC94CB29,0xEC94D545,0xEC97A209,0xEC97E025,0xEC9A348B,
  0xEC9A7437,0xEC9B5B5E,0xEC9B7576,0xEC9B8B37,0xEC9BF37A,0xECA13807,0xECA1CC1A,0xECA1D13F,0xECA62F3F,0xECA78D1A,
  0xECA81F93,0xECA90709,0xECA9401B,0xECA9713B,0xECAA257A,0xECAA8F3F,0xECAAA067,0xECADB809,0xECADE01F,0xECB15779,
  0xECB1D737,0xECB29337,0xECB4E899,0xECB5507A,0xECB5FA69,0xECB8783F,0xECB93187,0xECB9A53F,0xECBB781A,0xECBD1D1A,
  0xECBEDD79,0xECBFD08B,0xECC0181A,0xECC01B3F,0xECC07A48,0xECC30240,0xECC3429E,0xECC3B09E,0xECC40D5D,0xECC5D23F,
  0xECC8821A,0xECC89C3B,0xECC9FF29,0xECCB303F,0xECCE131A,0xECCED709,0xECD09F9C,0xECD50809,0xECD61B29,0xECDA3B29,
  0xECDCAA09,0xECDD241A,0xECDF3AA6,0xECE09B7A,0xECE1A91A,0xECE33429,0xECE512A5,0xECE60E09,0xECE61D3F,0xECE6603C,
  0xECE7A744,0xECE9D209,0xECE9F53F,0xECEBB837,0xECED0444,0xECED7349,0xECF0FE9E,0xECF33C44,0xECF34262,0xECF35B5E,
  0xECF40C1A,0xECF4510A,0xECF4BB22,0xECF64C7F,0xECF8D03F,0xECFA5C9C,0xECFABC29,0xECFC2F79,0xECFCC637,0xECFF3A09,
  0xF0038C0F,0xF003BC1A,0xF004E109,0xF0051B7A,0xF008D129,0xF008F17A,0xF0090D87,0xF00C519E,0xF00FEC3F,0xF010A58B,
  0xF0161D29,0xF0162888,0xF0189809,0xF01AA037,0xF01B249E,0xF01B6CA6,0xF01C1347,0xF01C2D45,0xF01D2D1A,0xF01DBC52,
  0xF01FAF22,0xF01FC709,0xF020FF44,0xF0210E3F,0xF021E0A2,0xF023AE00,0xF0247509,0xF024F929,0xF025721A,0xF0258E3F,
  0xF025B77A,0xF0272D07,0xF0276558,0xF027A009,0xF029291A,0xF02E7A49,0xF02F4B09,0xF02F7402,0xF02F9E07,0xF02FA73F,
  0xF02FBA09,0xF033E53F,0xF037CF3F,0xF039657A,0xF03E0558,0xF03E9077,0xF03F953F,0xF040D909,0xF0421C44,0xF042F53F,
  0xF043473F,0xF044D37F,0xF045DA8B,0xF04A021A,0xF04A3D14,0xF04B3A45,0xF04B8A93,0xF04DA222,0xF04DD479,0xF04EA437,
  0xF04F7C07,0xF04FE095,0xF051EA2B,0xF0524D7A,0xF054943D,0xF055013F,0xF057A644,0xF05A097A,0xF05B7B7A,0xF05C0E3F,
  0xF05C1937,0xF05C7734,0xF05CD509,0xF05D883F,0xF05ECD8B,0xF061C037,0xF0625AA4,0xF0628137,0xF063F93F,0xF065AE7A,
  0xF0672862,0xF067B17A,0xF068E30F,0xF06BCA7A,0xF06C5D9C,0xF06C735E,0xF06D7862,0xF06E0B52,0xF06FCE77,0xF0704F7A,
  0xF0728C7A,0xF072EA34,0xF074BF7F,0xF074C113,0xF0766F09,0xF077C344,0xF0780709,0xF078161A,0xF0795902,0xF0796009,
  0xF079E862,0xF07A559E,0xF07B6579,0xF07BCB2D,0xF07CC745,0xF07D681F,0xF07F061A,0xF0817307,0xF0817579,0xF0826179,
  0xF082C07F,0xF084C99E,0xF086200A,0xF087569F,0xF08A767A,0xF0921C37,0xF098383F,0xF0989D09,0xF0991931,0xF099B609,
  0xF099BF09,0xF09BB83F,0xF09E4A44,0xF09E631A,0xF09E9E29,0xF09FC28F,0xF09FFC7D,0xF0A0B13F,0xF0A22507,0xF0A35A09,
  0xF0A4EA3F,0xF0A6542D,0xF0A73187,0xF0A9513F,0xF0AB1F9E,0xF0AF851B,0xF0B01403,0xF0B05277,0xF0B0E709,0xF0B11D5E,
  0xF0B13F3F,0xF0B1638B,0xF0B2B944,0xF0B2E51A,0xF0B3EC09,0xF0B4299C,0xF0B47909,0xF0B4D21F,0xF0B5D18B,0xF0B61E44,
  0xF0B661A2,0xF0B7153F,0xF0B8F71A,0xF0BDEE3F,0xF0BF9782,0xF0C1F109,0xF0C37109,0xF0C42F3F,0xF0C4783F,0xF0C72509,
  0xF0C77F8B,0xF0C8503F,0xF0C88B9B,0xF0C8B53F,0xF0C9D153,0xF0CBA109,0xF0CD317A,0xF0D01837,0xF0D1A909,0xF0D2F107,
  0xF0D31F09,0xF0D32B45,0xF0D41544,0xF0D4E222,0xF0D5BF44,0xF0D63509,0xF0D79309,0xF0D7AA49,0xF0D7EE3F,0xF0D8051A,
  0xF0DBE209,0xF0DBF809,0xF0DCE209,0xF0DEF199,0xF0E4267A,0xF0E4A23F,0xF0E77E7A,0xF0ED199E,0xF0EE107A,0xF0EE7A09,
  0xF0EF8634,0xF0F0022D,0xF0F0A407,0xF0F33687,0xF0F5647A,0xF0F5BD29,0xF0F61C09,0xF0F6C181,0xF0F7551A,0xF0F7E73F,
  0xF0F7FC3F,0xF0F83234,0xF0F8F28B,0xF0FABA61,0xF0FAC73F,0xF0FCC81B,0xF0FD457F,0xF0FEE73F,0xF400A27A,0xF401CC7F,
  0xF402287A,0xF4027022,0xF4030434,0xF4032A07,0xF4034337,0xF4059579,0xF4061609,0xF4063C8B,0xF4066944,0xF4068DA0,
  0xF406A33F,0xF4085539,0xF409D87A,0xF40E0109,0xF40E227A,0xF40E831B,0xF40F1B1A,0xF40F2409,0xF412DA9E,0xF412FA29,
  0xF414BF47,0xF41A9C9C,0xF41AF79E,0xF41BA109,0xF41D6B3F,0xF41E5755,0xF41F889E,0xF41FC21A,0xF421CA09,0xF4248B3F,
  0xF4253CA2,0xF425FE3F,0xF4267944,0xF4289D2D,0xF42981A6,0xF42A7D87,0xF42ADC87,0xF42B8C7A,0xF42D069E,0xF42DC929,
  0xF42E489E,0xF42E7F37,0xF4308B9C,0xF430B937,0xF431C309,0xF433921A,0xF433B709,0xF434F009,0xF437B709,0xF438C13F,
  0xF4390937,0xF439A609,0xF43A7B9E,0xF43BD844,0xF4419E3F,0xF4425016,0xF4428F7A,0xF445883F,0xF4463744,0xF44B2A1A,
  0xF44C7F3F,0xF44D3D3F,0xF44D5C9F,0xF44E051A,0xF44E3550,0xF44EB42D,0xF44EE344,0xF452460E,0xF4529309,0xF453E43F,
  0xF4559C3F,0xF45B293F,0xF45BB41A,0xF45C423F,0xF45C8909,0xF45EAB8B,0xF45FD41A,0xF460778B,0xF460E29C,0xF462DC3F,
  0xF4631F3F,0xF4635A59,0xF463FCA6,0xF4641282,0xF4645D8C,0xF464B67C,0xF4650B29,0xF465A609,0xF4663953,0xF468023F,
  0xF469420E,0xF46AD752,0xF46ADD4B,0xF46B8C2D,0xF46BEF79,0xF46D0402,0xF46D2F87,0xF46D3F44,0xF46DE29E,0xF4701825,
  0xF470ABA6,0xF471907A,0xF473354C,0xF474701A,0xF478AC09,0xF479463F,0xF479603F,0xF47B0944,0xF47B5E7A,0xF47D8F34,
  0xF47DEF7A,0xF47F351A,0xF4813919,0xF481C409,0xF483CD87,0xF4844C8B,0xF4848D87,0xF487C53F,0xF489183F,0xF489741A,
  0xF48B329C,0xF48C5044,0xF48CEB1F,0xF48E095E,0xF48E3822,0xF48E923F,0xF492BF8F,0xF4939F2D,0xF4963444,0xF49AB137,
  0xF49F547A,0xF49FF33F,0xF4A1573F,0xF4A1A609,0xF4A31009,0xF4A47544,0xF4A4D63F,0xF4A59D3F,0xF4A73945,0xF4A80D99,
  0xF4A99719,0xF4A9A73E,0xF4ACC11A,0xF4AFE709,0xF4B1C220,0xF4B24E3F,0xF4B30144,0xF4B3B17F,0xF4B49EA2,0xF4B52F45,
  0xF4B59909,0xF4B5AA9E,0xF4B78D3F,0xF4B7B3A6,0xF4B7E22D,0xF4B8211A,0xF4B85E8B,0xF4B8988B,0xF4B8A79E,0xF4BBC7A6,
  0xF4BD9E1A,0xF4BEEC09,0xF4BF803F,0xF4BFA845,0xF4C11493,0xF4C2487A,0xF4C7143F,0xF4C88A44,0xF4CAE70A,0xF4CB523F,
  0xF4CBE709,0xF4CC5545,0xF4CE2344,0xF4CE365F,0xF4CE4637,0xF4CFA229,0xF4CFE21A,0xF4D10844,0xF4D48809,0xF4D5809D,
  0xF4D62062,0xF4D7E4A4,0xF4D9FB7A,0xF4DBE309,0xF4DBE61A,0xF4DCF93F,0xF4DD067A,0xF4DEAF3F,0xF4E11E8B,0xF4E1FC37,
  0xF4E2C68F,0xF4E3FB3F,0xF4E4513F,0xF4E4AD9E,0xF4E5F23F,0xF4E84F9E,0xF4E8C709,0xF4EA671A,0xF4EB3879,0xF4EC3887,
  0xF4EE0822,0xF4EE311A,0xF4F15A09,0xF4F19E99,0xF4F1E149,0xF4F26D87,0xF4F28A3F,0xF4F3097A,0xF4F3AA3A,0xF4F50B87,
  0xF4F52449,0xF4F5A55E,0xF4F5D834,0xF4F5DB9C,0xF4F5E834,0xF4F6479E,0xF4F95109,0xF4FBB83F,0xF4FC328B,0xF4FC499E,
  0xF4FE3E09,0xF4FEFB7A,0xF800A13F,0xF800C653,0xF801133F,0xF801B447,0xF8037709,0xF8042E7A,0xF8075D3F,0xF8084F79,
  0xF80BBE1B,0xF80BCB1A,0xF80C4E29,0xF80C9A62,0xF80CF347,0xF80D432D,0xF80D6019,0xF80DA99F,0xF80DAC37,0xF80DF09E,
  0xF80F4199,0xF80F6F1A,0xF80FF934,0xF8109309,0xF813085E,0xF814DD1A,0xF815E07E,0xF8165444,0xF8172D8D,0xF81A2B34,
  0xF81A6787,0xF81E4909,0xF81EDF09,0xF81F3249,0xF820A93F,0xF820D293,0xF821115E,0xF822295E,0xF823B23F,0xF8255128,
  0xF8279309,0xF828194B,0xF828C93F,0xF8293A3F,0xF82A5353,0xF82AE209,0xF82B7F3F,0xF82D7C09,0xF82DC01B,0xF82E0C8B,
  0xF82E3F3F,0xF82F653F,0xF82FA82D,0xF830028B,0xF832E402,0xF833318B,0xF8344144,0xF834E5A6,0xF835F52D,0xF8369B8B,
  0xF8386947,0xF8388009,0xF839181A,0xF83B1D93,0xF83B7E3F,0xF83DC60F,0xF83DFF3F,0xF83E953F,0xF83EB00A,0xF83F517A,
  0xF8424A29,0xF8428809,0xF843EE29,0xF843EF9C,0xF844777F,0xF8461C82,0xF84ABF3F,0xF84CDA3F,0xF84D8909,0xF84DFC3B,
  0xF84E1782,0xF84E587A,0xF84E7309,0xF84F571A,0xF853293F,0xF854B807,0xF854F60F,0xF855488B,0xF856C39E,0xF8597144,
  0xF85B1B29,0xF85B3B0E,0xF85B6E7A,0xF85C2481,0xF85C4D5E,0xF85E0BA4,0xF85E4293,0xF85EA044,0xF85F2A5E,0xF860F037,
  0xF8621409,0xF8622AA2,0xF8633F44,0xF863D91B,0xF864B89E,0xF8665A09,0xF866D12D,0xF866F21A,0xF868FF1A,0xF86BD91A,
  0xF86EEE3F,0xF86FB087,0xF86FC109,0xF8710C9C,0xF871A609,0xF872EA1A,0xF8731A9E,0xF873945C,0xF873DF09,0xF875883F,
  0xF877B87A,0xF879073F,0xF8790A1B,0xF879289E,0xF87A411A,0xF87B201A,0xF87B7A1B,0xF87D3F3F,0xF87D7609,0xF8828A39,
  0xF883069C,0xF884D022,0xF884F27A,0xF887F109,0xF889D22D,0xF88A5E8B,0xF88B371B,0xF88C2187,0xF88F077A,0xF88FCA34,
  0xF8916F8B,0xF894C244,0xF895223F,0xF895C747,0xF895EA09,0xF896FE47,0xF897533F,0xF898B93F,0xF898EF3F,0xF89A253F,
  0xF89A783F,0xF89B6E5E,0xF89E281A,0xF89E9444,0xF8A0971B,0xF8A26D19,0xF8A2D64B,0xF8A34F9E,0xF8A45F9C,0xF8A5C51A,
  0xF8A73A1A,0xF8A98652,0xF8A9D047,0xF8AB0579,0xF8AB829C,0xF8AC6544,0xF8AD24A4,0xF8ADCB5E,0xF8AF053F,0xF8B1323F,
  0xF8B15622,0xF8B1DD09,0xF8B22C76,0xF8B3B729,0xF8B46A37,0xF8B54D44,0xF8B7E21A,0xF8B95A47,0xF8BAE65E,0xF8BBBFA2,
  0xF8BC0EA2,0xF8BC1222,0xF8BF093F,0xF8C00145,0xF8C11645,0xF8C2881A,0xF8C3627F,0xF8C39E3F,0xF8C3CC09,0xF8C4AE62,
  0xF8C4FA62,0xF8C6501A,0xF8C90387,0xF8CAB822,0xF8CB1509,0xF8CE0720,0xF8CE2187,0xF8CE7299,0xF8CF5244,0xF8CFC549,
  0xF8D00E93,0xF8D02728,0xF8D0AC82,0xF8D0BD7A,0xF8D11187,0xF8D2AC93,0xF8D3F009,0xF8D55453,0xF8DA0C2D,0xF8DB7F38,
  0xF8DB8822,0xF8DE733F,0xF8DFA89E,0xF8E07949,0xF8E25209,0xF8E4E344,0xF8E57E1A,0xF8E5CE09,0xF8E61A7A,0xF8E71E77,
  0xF8E7A0A6,0xF8E8113F,0xF8E8773A,0xF8E9031F,0xF8E94E09,0xF8E94F1A,0xF8EDA51B,0xF8EDFC37,0xF8EF5D49,0xF8F1B649,
  0xF8F1E67A,0xF8F21E44,0xF8F5321B,0xF8F58C09,0xF8F7B93F,0xF8FB908B,0xF8FCE107,0xF8FE5E44,0xF8FFC209,0xFC00128C,
  0xFC012C29,0xFC017C2D,0xFC02969C,0xFC039F7A,0xFC041C62,0xFC07363F,0xFC07CDA4,0xFC084A2F,0xFC0F4B8B,0xFC0F7607,
  0xFC0FE682,0xFC0FE751,0xFC11197F,0xFC11933F,0xFC122C3F,0xFC12630E,0xFC13F016,0xFC15B437,0xFC18033F,0xFC183C09,
  0xFC19107A,0xFC19999C,0xFC1A11A6,0xFC1A467A,0xFC1BD13F,0xFC1CA15E,0xFC1D2AA6,0xFC1D3A3F,0xFC1D4309,0xFC1F197A,
  0xFC21201A,0xFC22F49F,0xFC242225,0xFC253F09,0xFC26403F,0xFC268C69,0xFC2A46A4,0xFC2A9C09,0xFC2D5E9E,0xFC2FAA5E,
  0xFC315D09,0xFC334245,0xFC349702,0xFC3CD78D,0xFC3D73A2,0xFC3DA50A,0xFC3F7C3F,0xFC3FA6A2,0xFC3FDB37,0xFC40099E,
  0xFC411634,0xFC42037A,0xFC43459C,0xFC448244,0xFC449F9E,0xFC45C38B,0xFC47D809,0xFC48EF3F,0xFC492D07,0xFC4A475E,
  0xFC4CEA22,0xFC4CEF3F,0xFC4D6A7F,0xFC4DA63F,0xFC4DD48E,0xFC4E6D3F,0xFC4EA409,0xFC50D63F,0xFC51A41B,0xFC51B53F,
  0xFC528D93,0xFC555709,0xFC57033C,0xFC570817,0xFC589A1A,0xFC5B391A,0xFC5B8C9C,0xFC5C4577,0xFC5F4920,0xFC643A7A,
  0xFC64BA9C,0xFC65B33F,0xFC65DE07,0xFC663779,0xFC66CF09,0xFC671F8D,0xFC69478B,0xFC6D7744,0xFC6E837A,0xFC6FB71B,
  0xFC72881A,0xFC73FB3F,0xFC75161F,0xFC777444,0xFC79DD3F,0xFC7FF137,0xFC84173E,0xFC84A758,0xFC862A3F,0xFC87433F,
  0xFC882709,0xFC8A3D9E,0xFC8AF79E,0xFC8C1152,0xFC8E7E1B,0xFC8F907A,0xFC8FA459,0xFC911493,0xFC915D34,0xFC923B5E,
  0xFC925772,0xFC931D3F,0xFC934E71,0xFC936B7A,0xFC942E1A,0xFC94353F,0xFC94CE9E,0xFC94E393,0xFC964345,0xFC99471A,
  0xFC9C980C,0xFC9CA709,0xFC9D054D,0xFC9DD209,0xFC9E5344,0xFC9F2A9F,0xFC9FFD3B,0xFCA0F33F,0xFCA13E7A,0xFCA18307,
  0xFCA27E3F,0xFCA5C809,0xFCA5D062,0xFCA6217A,0xFCA66707,0xFCA89B8B,0xFCA9DC72,0xFCA9F59C,0xFCAA1433,0xFCAA8109,
  0xFCAAB67A,0xFCAB903F,0xFCABD0A6,0xFCABF59E,0xFCAE341B,0xFCB0DE2D,0xFCB21409,0xFCB3AA44,0xFCB3BC44,0xFCB46729,
  0xFCB4E60E,0xFCB69D20,0xFCB6D809,0xFCB9DF49,0xFCBCD13F,0xFCBE7BA6,0xFCC17D9C,0xFCC23302,0xFCC2DE58,0xFCC7347A,
  0xFCC7663F,0xFCC8979E,0xFCCA104F,0xFCCA4082,0xFCD202A4,0xFCD43649,0xFCD6BD14,0xFCD73387,0xFCD74907,0xFCD84809,
  0xFCD9089C,0xFCD96BA4,0xFCDBB358,0xFCDC5529,0xFCDE907A,0xFCDEC58B,0xFCDF0053,0xFCE1A63F,0xFCE26C09,0xFCE33C3F,
  0xFCE33D2D,0xFCE5575E,0xFCE5F07A,0xFCE8C029,0xFCE99809,0xFCE9D807,0xFCEB7B3F,0xFCECDA8F,0xFCEFD73F,0xFCF1367A,
  0xFCF15282,0xFCF5289F,0xFCF5C429,0xFCF7383F,0xFCF77B3F,0xFCF8613A,0xFCF8AE44,0xFCFA219E,0xFCFBFB1A,0xFCFC4809,
};
const int NUM_OUI = sizeof(OUI_TAB) / sizeof(OUI_TAB[0]);
String macVendor(const String& mac) {
    long o = nlMacOui(mac.c_str());
    if (o == -1) return "?";
    if (o == -2) return "Private (randomized)";   // locally-administered bit
    uint32_t oui = (uint32_t)o;
    int lo = 0, hi = NUM_OUI - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2; uint32_t e = pgm_read_dword(&OUI_TAB[mid]); uint32_t k = e >> 8;
        if (k == oui) { char buf[40]; strncpy_P(buf, OUI_NAMES + pgm_read_word(&OUI_NAME_OFS[e & 0xFF]), sizeof(buf) - 1); buf[sizeof(buf) - 1] = 0; return String(buf); }
        if (k < oui) lo = mid + 1; else hi = mid - 1;
    }
    return "Unknown";
}

// ================================================================
//  HELPERS
// ================================================================
void oledMsg(const String& a, const String& b = "", const String& c = "") {
#if ENABLE_OLED
    display.clearDisplay(); display.setTextSize(1);
    display.setCursor(0, 0); display.println(a);
    if (b.length()) { display.setCursor(0, 20); display.println(b); }
    if (c.length()) { display.setCursor(0, 40); display.println(c); }
    display.display();
#endif
}
String jsonEscape(const String& in) {
    String o;
    for (unsigned int i = 0; i < in.length(); i++) { char c = in[i];
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (c == '\n' || c == '\r') o += ' '; else o += c; }
    return o;
}
String encStr(int t) {
    switch (t) { case ENC_TYPE_NONE: return "OPEN"; case ENC_TYPE_WEP: return "WEP";
        case ENC_TYPE_TKIP: return "WPA"; case ENC_TYPE_CCMP: return "WPA2";
        case ENC_TYPE_AUTO: return "WPA/2"; default: return "?"; }
}
String timeString() {
    time_t now = time(nullptr); if (now < 100000) return "--:--:--";
    struct tm* t = localtime(&now); char b[9]; sprintf(b, "%02d:%02d:%02d", t->tm_hour, t->tm_min, t->tm_sec); return String(b);
}
String uptimeStr() {
    unsigned long s = millis() / 1000, h = s / 3600; s %= 3600; unsigned long m = s / 60; s %= 60;
    char b[16]; sprintf(b, "%luh %02lum %02lus", h, m, s); return String(b);
}
// Events go to RAM (the last EVLOG, for the dashboard) and to /events.log, which rolls over to
// /events.old at EVLOG_FILE_MAX so the log can never fill the flash (max ~2 x 32 KB).
#define EVLOG_FILE_MAX 32768
String eventStamp() {
    time_t now = time(nullptr); if (now < 100000) return "--:--:--";
    char b[20]; strftime(b, sizeof(b), "%d %b %H:%M:%S", localtime(&now)); return String(b);
}
void logEvent(const String& type, const String& detail) {
    String line = eventStamp() + "|" + type + "|" + detail;
    evLog[evHead % EVLOG] = line; evHead++;
    File f = LittleFS.open("/events.log", "a");
    if (f) {
        bool full = f.size() >= EVLOG_FILE_MAX; f.println(line); f.close();
        if (full) { LittleFS.remove("/events.old"); LittleFS.rename("/events.log", "/events.old"); }
    }
}
// Internet history survives reboots: saved hourly and after every outage
void saveNet() {
    File f = LittleFS.open("/net.bin", "w"); if (!f) return;
    uint32_t magic = 0x4E455431;   // "NET1"
    f.write((const uint8_t*)&magic, 4); f.write((const uint8_t*)&netLastP, 4);
    f.write((const uint8_t*)netHist, sizeof(netHist)); f.write((const uint8_t*)outages, sizeof(outages));
    f.close();
}
void loadNet() {
    memset(netHist, 0, sizeof(netHist)); memset(outages, 0, sizeof(outages)); netLastP = 0;
    File f = LittleFS.open("/net.bin", "r"); if (!f) return;
    uint32_t magic = 0;
    if (f.size() == 8 + sizeof(netHist) + sizeof(outages) && f.read((uint8_t*)&magic, 4) == 4 && magic == 0x4E455431) {
        f.read((uint8_t*)&netLastP, 4); f.read((uint8_t*)netHist, sizeof(netHist)); f.read((uint8_t*)outages, sizeof(outages));
    }
    f.close();
}
String fmtDur(uint32_t sec) {
    if (sec < 60) return String(sec) + " s";
    if (sec < 3600) return String(sec / 60) + " min";
    return String(sec / 3600) + " h " + String((sec % 3600) / 60) + " min";
}
// One line for the summary, /net and the dashboard: "99.8% up, avg 18 ms, 2 outages (longest 7 min)"
String netSummaryLine() {
    time_t now = time(nullptr);
    if (now > 100000) nlNetAdvance(netHist, netLastP, now / NL_NET_PERIOD);
    int up, avg; nlNetStats(netHist, &up, &avg);
    if (up < 0) return F("no data yet");
    String m = String(up / 10) + "." + String(up % 10) + F("% up, avg ") + (avg >= 0 ? String(avg) + " ms" : String("-"));
    int cnt = 0; uint32_t longest = 0;
    for (int i = 0; i < MAX_OUTAGE; i++) if (outages[i].start && (uint32_t)now - outages[i].start < 86400UL) { cnt++; if (outages[i].dur > longest) longest = outages[i].dur; }
    if (netDownSince) m += F(", DOWN now for ") + fmtDur(now - netDownSince);
    if (cnt) m += ", " + String(cnt) + (cnt == 1 ? F(" outage") : F(" outages")) + F(" (longest ") + fmtDur(longest) + ")";
    return m;
}
// Every 30 s: time a TCP connect to 1.1.1.1:53 (fallback 8.8.8.8) and record it in the 24 h history.
// Two failed checks in a row = outage (one lost packet isn't). No Telegram while down - it can't get
// out anyway - one message on recovery says how long it was down instead.
void checkInternet() {
    if (WiFi.status() != WL_CONNECTED) return;          // our own Wi-Fi is down: not an internet outage
    static uint8_t failStreak = 0; static uint32_t firstFail = 0;
    WiFiClient c; c.setTimeout(1500);
    unsigned long t0 = millis(); bool up = c.connect(IPAddress(1, 1, 1, 1), 53); unsigned long ms = millis() - t0;
    if (!up) { c.stop(); t0 = millis(); up = c.connect(IPAddress(8, 8, 8, 8), 53); ms = millis() - t0; }
    c.stop();
    time_t now = time(nullptr); bool clock = now > 100000;
    if (up) netLastMs = ms > 9999 ? 9999 : (int)ms;
    if (clock) nlNetRecord(netHist, netLastP, now, up, up ? (uint16_t)netLastMs : 0);
    if (!up) {
        if (failStreak++ == 0) firstFail = clock ? now : 0;
        if (netUp && failStreak >= 2) { netUp = false; netDownSince = firstFail; logEvent("INTERNET", F("Internet connection DOWN")); }
        return;
    }
    failStreak = 0;
    if (netUp) return;
    netUp = true;
    String m = F("Internet connection RESTORED");
    if (netDownSince && clock && (uint32_t)now > netDownSince) {
        uint32_t dur = now - netDownSince;
        memmove(&outages[1], &outages[0], sizeof(Outage) * (MAX_OUTAGE - 1)); outages[0] = Outage{ netDownSince, dur };
        time_t ds = netDownSince; char b[6]; strftime(b, sizeof(b), "%H:%M", localtime(&ds));
        m += F(" - was down ") + fmtDur(dur) + F(" (since ") + b + ")";
        saveNet();
    }
    netDownSince = 0;
    logEvent("INTERNET", m); tgNotify(m);
}
// Boot: refill the RAM log with the newest lines from flash so the dashboard keeps its history
void loadEvents() {
    const char* files[] = { "/events.old", "/events.log" };
    for (const char* fn : files) {
        File f = LittleFS.open(fn, "r"); if (!f) continue;
        while (f.available()) { String l = f.readStringUntil('\n'); l.trim(); if (l.length()) { evLog[evHead % EVLOG] = l; evHead++; } }
        f.close(); yield();
    }
}

// ---------------- Telegram push alerts ----------------
#if ENABLE_TELEGRAM
String urlencode(const String& s) {
    String o; char b[4];
    for (unsigned int i = 0; i < s.length(); i++) { char c = s[i];
        if (isalnum(c)) o += c; else { sprintf(b, "%%%02X", (uint8_t)c); o += b; } }
    return o;
}
// One HTTPS GET to the Telegram Bot API. Returns 2 = reply read and "ok":true,
// 1 = request fully sent but the reply couldn't be read, 0 = not sent or Telegram refused it.
// Why 1 exists: the TLS receive buffer is small to save RAM, and Telegram echoes the whole message
// back. For a long message (the daily summary) that reply doesn't fit and can't be decrypted, even
// though the message was delivered. Retrying on that sent duplicates, so callers treat 1 as sent.
int tgCall(const String& path, String& resp, unsigned int keep, int rxBuf) {
    resp = "";
    if (!tgEnabled) { Serial.println(F("[TG] disabled")); return 0; }
    if (tgToken.length() == 0 || tgChatId.length() == 0) { Serial.println(F("[TG] token/chat not set")); return 0; }
    if (WiFi.status() != WL_CONNECTED) { Serial.println(F("[TG] WiFi not connected")); return 0; }
    if (ESP.getFreeHeap() < (uint32_t)(17000 + rxBuf)) { Serial.printf("[TG] low RAM (%u), skipping\n", ESP.getFreeHeap()); return 0; }
    WiFiClientSecure client; client.setInsecure();
    client.setBufferSizes(rxBuf, 512);   // small TLS buffers so it fits in RAM (default 16K stalls)
    client.setTimeout(10000);
    if (!client.connect("api.telegram.org", 443)) { Serial.println(F("[TG] CONNECT FAILED (TLS/RAM/network)")); client.stop(); return 0; }
    String req = String(F("GET ")) + path + F(" HTTP/1.1\r\nHost: api.telegram.org\r\nUser-Agent: ESP8266\r\nConnection: close\r\n\r\n");
    if (client.print(req) != req.length()) { Serial.println(F("[TG] request not fully sent")); client.stop(); return 0; }
    unsigned long t = millis();
    while (client.connected() && millis() - t < 10000) {
        while (client.available()) { char c = client.read(); if (resp.length() < keep) resp += c; }
        yield();
    }
    client.stop();
    int nl = resp.indexOf('\n');
    Serial.println(String(F("[TG] HTTP status line: ")) + resp.substring(0, nl > 0 ? nl : resp.length()));
    if (resp.indexOf("\"ok\":true") >= 0) return 2;
    if (resp.indexOf("chat not found") >= 0) Serial.println(F("[TG] ERROR: chat not found -> wrong Chat ID, or you never messaged the bot"));
    else if (resp.indexOf("Unauthorized") >= 0 || resp.startsWith("HTTP/1.1 401")) Serial.println(F("[TG] ERROR: Unauthorized -> bad/incomplete token"));
    if (resp.indexOf("\"ok\":false") >= 0 || resp.startsWith("HTTP/1.1 4")) return 0;
    Serial.println(resp.length() ? F("[TG] reply not understood - request was sent") : F("[TG] reply unreadable (too big for the TLS buffer) - request was sent"));
    return 1;
}
bool tgSend(const String& msg) {
    String resp;
    int r = tgCall("/bot" + tgToken + "/sendMessage?chat_id=" + tgChatId + "&text=" + urlencode(String(F("[NetMonitor] ")) + msg), resp, 500, 1024);
    if (r == 2) Serial.println(F("[TG] SUCCESS - message sent"));
    return r > 0;
}

// ---------------- Telegram bot commands ----------------
// Polls getUpdates (one message at a time, so replies stay small) every 30 s, every 5 s for two
// minutes after a command. Only messages from the configured chat id are obeyed.
long long tgNextOffset = 0;          // next update_id to ask for (0 = whatever is pending)
unsigned long lastTgPoll = 0, tgFastUntil = 0;
uint8_t tgUnreadable = 0, tgRegTries = 0;
bool tgCmdsRegistered = false;
String tgHandleCommand(String t);
// Register the command list once per boot so Telegram shows a menu with descriptions
void tgRegisterCommands() {
    String c = F("[{\"command\":\"status\",\"description\":\"Internet, devices and alerts\"},{\"command\":\"who\",\"description\":\"Who is home\"},"
                 "{\"command\":\"unknown\",\"description\":\"Devices you have not approved\"},{\"command\":\"approve\",\"description\":\"approve <ip | name | all>\"},"
                 "{\"command\":\"scan\",\"description\":\"Scan the network now\"},{\"command\":\"net\",\"description\":\"Internet uptime and latency, 24 h\"},"
                 "{\"command\":\"mute\",\"description\":\"mute [30m | 2h] routine alerts\"},{\"command\":\"unmute\",\"description\":\"Alerts back on\"},"
                 "{\"command\":\"security\",\"description\":\"Security score and what to fix\"},{\"command\":\"help\",\"description\":\"All commands\"}]");
    String resp;
    if (tgCall("/bot" + tgToken + "/setMyCommands?commands=" + urlencode(c), resp, 300, 1024) > 0 || ++tgRegTries >= 3) tgCmdsRegistered = true;
}
void tgPoll() {
    String path = "/bot" + tgToken + F("/getUpdates?limit=1&timeout=0&allowed_updates=%5B%22message%22%5D");
    if (tgNextOffset) path += "&offset=" + String(tgNextOffset);
    String resp; int r = tgCall(path, resp, 1600, 2048);
    if (r == 0) return;
    if (r == 1) {   // reply unreadable: a very long message is first in the queue. Update ids count up by one, so skip it.
        if (++tgUnreadable >= 2 && tgNextOffset) { tgNextOffset++; tgUnreadable = 0; logEvent("SYS", F("Telegram: skipped a message too long to read")); }
        return;
    }
    tgUnreadable = 0;
    const char* js = resp.c_str(); long long uid = 0, chat = 0, mine = 0, date = 0;
    if (!nlJsonNum(js, "\"update_id\":", &uid)) return;          // nothing new
    tgNextOffset = uid + 1;                                       // confirms this update with Telegram on the next poll
    tgFastUntil = millis() + 120000UL;                            // something arrived: poll every 5 s for a while
    nlJsonNum(js, "\"chat\":{\"id\":", &chat); nlJsonNum(js, "\"date\":", &date);
    char text[160];
    if (nlJsonStr(js, "\"text\":\"", true, text, sizeof(text)) < 0) return;   // stickers, photos, ...
    if (!nlParseI64(tgChatId.c_str(), &mine) || chat != mine) { logEvent("SYS", F("Telegram: ignored a command from a chat that isn't yours")); return; }
    time_t now = time(nullptr);
    if (now > 100000 && date > 0 && (long long)now - date > 300) { Serial.println(F("[TG] old command (sent while offline) ignored")); return; }
    Serial.println(String(F("[TG] command: ")) + text);
    String reply = tgHandleCommand(String(text));
    if (reply.length()) tgSend(reply);
}
void tgLoop() {
    if (!tgCmdOn || !tgEnabled || !tgToken.length() || !tgChatId.length() || !netUp || WiFi.status() != WL_CONNECTED) return;
    if (enrichIdx >= 0 || envBusy || scanRequested) return;       // don't stack a TLS session on top of a scan
    unsigned long iv = (long)(tgFastUntil - millis()) > 0 ? 5000UL : 30000UL;
    if (lastTgPoll && millis() - lastTgPoll < iv) return;
    lastTgPoll = millis(); if (!lastTgPoll) lastTgPoll = 1;
    if (!tgCmdsRegistered) tgRegisterCommands(); else tgPoll();
}
#else
inline bool tgSend(const String&) { return false; }
inline void tgLoop() {}
#endif
bool alertsMuted() { time_t now = time(nullptr); return muteUntil && now > 100000 && (unsigned long)now < muteUntil; }
// Routine alerts go through here and respect /mute. Critical ones (ARP spoofing, honeypot,
// evil twin) call tgSend() directly so they always get through.
bool tgNotify(const String& m) { if (alertsMuted()) { Serial.println(F("[TG] muted - not sent")); return false; } return tgSend(m); }
String hhmm(time_t t) { char b[6]; strftime(b, sizeof(b), "%H:%M", localtime(&t)); return String(b); }
// Find devices by ip, mac, name or hostname (exact first, then a unique partial match on the name)
int findDevices(const String& q, int* idx, int maxN) {
    int n = 0; String ql = q; ql.toLowerCase();
    for (int i = 0; i < MAX_DEV && n < maxN; i++) if (devices[i].used) {
        Dev& d = devices[i]; String nm = d.name, hs = d.host; nm.toLowerCase(); hs.toLowerCase();
        if (d.ip == q || d.mac.equalsIgnoreCase(q) || (nm.length() && nm == ql) || (hs.length() && hs == ql)) idx[n++] = i;
    }
    if (n) return n;
    for (int i = 0; i < MAX_DEV && n < maxN; i++) if (devices[i].used) {
        String lb = devLabel(devices[i]); lb.toLowerCase(); if (lb.indexOf(ql) >= 0) idx[n++] = i;
    }
    return n;
}
String tgHandleCommand(String t) {
    t.trim();
    if (!t.startsWith("/")) return F("Send /help to see what I can do.");
    int sp = t.indexOf(' ');
    String cmd = sp < 0 ? t : t.substring(0, sp), arg = sp < 0 ? String("") : t.substring(sp + 1);
    arg.trim(); int at = cmd.indexOf('@'); if (at > 0) cmd = cmd.substring(0, at);   // "/status@MyBot" in groups
    cmd.toLowerCase();
    time_t now = time(nullptr);
    if (cmd == "/help" || cmd == "/start")
        return F("Commands:\n/status - internet, devices, alerts\n/who - who is home\n/unknown - devices you haven't approved\n"
                 "/approve <ip | name | all> - mark devices as yours\n/scan - scan the network now\n/net - internet uptime + latency (24 h)\n"
                 "/mute [30m | 2h] - pause routine alerts (default 1 h)\n/unmute - alerts back on\n/security - security score and what to fix");
    if (cmd == "/status") {
        int watched = 0, home = 0;
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].watch) { watched++; if (devOnline(devices[i])) home++; }
        String m = String(F("Internet: ")) + (netUp ? "UP" : "DOWN") + (netUp && netLastMs >= 0 ? " (" + String(netLastMs) + " ms)" : String(""));
        m += F("\nDevices: ") + String(onlineCount()) + F(" online of ") + String(devCountUsed());
        if (int u = unknownCount()) m += F("\nUnknown: ") + String(u) + F(" - see /unknown"); else m += F("\nUnknown: none");
        if (watched) m += F("\nHome: ") + String(home) + " of " + String(watched) + F(" watched - see /who");
        if (arpAlert) m += F("\n!! ARP alert: ") + arpMsg;
        if (honeypotEnabled) m += F("\nHoneypot hits: ") + String(honeypotHits);
        if (alertsMuted()) m += F("\nRoutine alerts muted until ") + hhmm((time_t)muteUntil);
        m += F("\nUptime ") + uptimeStr() + F(", free RAM ") + String(ESP.getFreeHeap() / 1024) + " KB";
        return m;
    }
    if (cmd == "/who") {
        String m = "";
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].watch) {
            Dev& d = devices[i]; bool on = devOnline(d);
            m += "\n" + devLabel(d) + ": " + (on ? "home" : "away") + (on ? (d.since > 100000 ? " since " + hhmm((time_t)d.since) : String(""))
                                                                      : (d.last > 100000 && now > 100000 ? ", last seen " + fmtDur(now - d.last) + " ago" : String("")));
        }
        if (m.length() && houseState >= 0) m += String(houseState ? F("\nHouse: occupied") : F("\nHouse: EMPTY")) + (houseSince > 100000 ? " since " + hhmm((time_t)houseSince) : String(""));
        return m.length() ? "Who's home:" + m : String(F("No watched devices yet. Press WATCH on your phones in the Devices tab."));
    }
    if (cmd == "/unknown") {
        String m = ""; int n = 0;
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && !devices[i].known) {
            if (++n > 12) { m += F("\n..."); break; }
            Dev& d = devices[i]; m += "\n" + devLabel(d) + "  " + d.ip + "  " + d.vendor + (devOnline(d) ? "" : " (offline)");
        }
        return n ? String(n) + F(" unknown device(s):") + m + F("\n\nApprove: /approve <ip or name>, or /approve all")
                 : String(F("Every device is approved. Nothing unknown on your network."));
    }
    if (cmd == "/approve") {
        if (!arg.length()) return F("Usage: /approve <ip | name | mac | all>");
        String macs = "";
        if (arg.equalsIgnoreCase("all")) { for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && !devices[i].known) macs += devices[i].mac + ","; }
        else {
            int idx[4]; int n = findDevices(arg, idx, 4);
            if (n == 0) return "No device matches \"" + arg + "\". See /unknown.";
            if (n > 1) { String m = F("Several devices match - be more specific:"); for (int k = 0; k < n; k++) m += "\n" + devLabel(devices[idx[k]]) + "  " + devices[idx[k]].ip; return m; }
            if (devices[idx[0]].known) return devLabel(devices[idx[0]]) + F(" is already approved.");
            macs = devices[idx[0]].mac;
        }
        int c = approveDevices(macs, true);
        return c ? "Approved " + String(c) + (c == 1 ? F(" device.") : F(" devices.")) + (unknownCount() ? F(" Still unknown: /unknown") : F(" Nothing unknown left.")) : String(F("Nothing to approve."));
    }
    if (cmd == "/scan") {
        if (scanRequested || enrichIdx >= 0) return F("A scan is already running - I'll report when it's done.");
        scanRequested = true; tgScanReply = true;
        return F("Scanning the network... I'll message you when it's done.");
    }
    if (cmd == "/net") {
        String m = String(F("Internet: ")) + (netUp ? "UP" : "DOWN") + (netLastMs >= 0 ? ", last check " + String(netLastMs) + " ms" : String(""));
        m += F("\nLast 24 h: ") + netSummaryLine();
        for (int i = 0; i < MAX_OUTAGE && i < 5; i++) if (outages[i].start) {
            time_t st = outages[i].start; char b[16]; strftime(b, sizeof(b), "%d %b %H:%M", localtime(&st));
            m += (i ? String("\n  ") : String(F("\nRecent outages:\n  "))) + b + " - " + fmtDur(outages[i].dur);
        }
        return m;
    }
    if (cmd == "/mute") {
        int mins = nlParseMinutes(arg.c_str());
        if (mins < 0) return F("Usage: /mute, /mute 30m, /mute 2h (max 24 h)");
        if (now < 100000) return F("The clock isn't set yet - try again in a minute.");
        muteUntil = now + mins * 60UL;
        logEvent("SYS", "Routine alerts muted for " + fmtDur(mins * 60UL));
        return "Routine alerts muted until " + hhmm((time_t)muteUntil) + F(". Critical alerts (ARP spoofing, evil twin, honeypot) still come through. /unmute to undo.");
    }
    if (cmd == "/security") return securityText(6);
    if (cmd == "/unmute") { muteUntil = 0; logEvent("SYS", F("Alerts unmuted")); return F("Alerts are back on."); }
    return "Unknown command " + cmd + F(". Send /help.");
}

// ---------------- config persistence ----------------
void saveConfig() {
    File f = LittleFS.open("/config.txt", "w"); if (!f) return;
    f.println("tz=" + String(tzOffset));
    f.println("hpport=" + String(honeypotPort));

    f.println(String(F("homessid=")) + homeSSID);
    f.println(String(F("homebssid=")) + homeBSSID);
    f.println(String(F("tgtoken=")) + tgToken);
    f.println("tgchat=" + tgChatId);
    f.println(String(F("tgcmd=")) + (tgCmdOn ? "1" : "0"));
    f.println(String(F("automin=")) + String(autoScanMin));
    f.println(String(F("awaymin=")) + String(awayMin));
    f.println("sumon=" + String(sumOn ? 1 : 0));
    f.println(String(F("sumhour=")) + String(sumHour));
    f.println("sumday=" + String(sumDay));
    f.println("envmin=" + String(envMin));
    f.println("trust=" + trustB);
    f.println(String(F("autostart=")) + String(autoScanStart));
    f.println(String(F("autoend=")) + String(autoScanEnd));
    f.println(String(F("autoprobe=")) + String(autoProbe ? 1 : 0));
    f.println("gwmac=" + gatewayMAC);
    f.println("mqtten=" + String(mqttEnabled ? 1 : 0));
    f.println(String(F("mqtthost=")) + mqttHost);
    f.println(String(F("mqttport=")) + String(mqttPort));
    f.println(String(F("mqttuser=")) + mqttUser);
    f.println(String(F("mqttpass=")) + mqttPass);
    f.println(String(F("mqttpfx=")) + mqttPrefix);
    f.println("rlink=" + String(routerLink ? 1 : 0));
    f.println("rhost=" + routerHost);
    f.println("rport=" + String(routerPort));
    f.println("rpath=" + routerPath);
    for (int i = 0; i < MAX_SVC; i++) if (services[i].used) f.println("svc=" + services[i].host + ":" + String(services[i].port));
    f.close();
}
void loadConfig() {
    if (!LittleFS.exists("/config.txt")) return;
    File f = LittleFS.open("/config.txt", "r"); if (!f) return;
    int si = 0;
    while (f.available()) {
        String line = f.readStringUntil('\n'); line.trim();
        int eq = line.indexOf('='); if (eq < 0) continue;
        String k = line.substring(0, eq), v = line.substring(eq + 1);
        if (k == "tz") tzOffset = v.toInt();
        else if (k == "hpport") honeypotPort = v.toInt();

        else if (k == "homessid") homeSSID = v;
        else if (k == "homebssid") homeBSSID = v;
        else if (k == "tgtoken") tgToken = v;
        else if (k == "tgchat") tgChatId = v;
        else if (k == "tgcmd") tgCmdOn = (v == "1");
        else if (k == "automin") autoScanMin = v.toInt();
        else if (k == "awaymin") { awayMin = v.toInt(); if (awayMin < 3) awayMin = 3; }
        else if (k == "sumon") sumOn = (v.toInt() == 1);
        else if (k == "sumhour") sumHour = v.toInt();
        else if (k == "sumday") sumDay = v.toInt();
        else if (k == "envmin") envMin = v.toInt();
        else if (k == "trust") trustB = v;
        else if (k == "autostart") autoScanStart = v.toInt();
        else if (k == "autoend") autoScanEnd = v.toInt();
        else if (k == "autoprobe") autoProbe = (v.toInt() == 1);
        else if (k == "gwmac") gatewayMAC = v;
        else if (k == "mqtten") mqttEnabled = (v.toInt() == 1);
        else if (k == "mqtthost") mqttHost = v;
        else if (k == "mqttport") mqttPort = v.toInt();
        else if (k == "mqttuser") mqttUser = v;
        else if (k == "mqttpass") mqttPass = v;
        else if (k == "mqttpfx") mqttPrefix = v;
        else if (k == "rlink") routerLink = (v.toInt() == 1);
        else if (k == "rhost") routerHost = v;
        else if (k == "rport") routerPort = v.toInt();
        else if (k == "rpath") routerPath = v;
        else if (k == "svc") { int c = v.lastIndexOf(':'); if (c > 0 && si < MAX_SVC) {
            services[si].used = true; services[si].host = v.substring(0, c); services[si].port = v.substring(c + 1).toInt();
            services[si].state = -1; services[si].ms = -1; si++; } }
    }
    f.close();
}

// ---------------- device persistence ----------------
void saveDevices() {
    File f = LittleFS.open("/devices.txt", "w"); if (!f) return;
    f.println("#scan|" + String(lastDeviceScanEpoch));
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used)
        f.println(devices[i].mac + "|" + devices[i].ip + "|" + String(devices[i].first) + "|" + String(devices[i].last) + "|" + devices[i].name
                  + "|" + devices[i].host + "|" + devices[i].caps + "|" + devices[i].ports + "|" + (devices[i].watch ? "1" : "0") + "|" + (devices[i].known ? "1" : "0") + "|" + devices[i].disc + "|" + devices[i].model);
    f.close();
}
void loadDevices() {
    if (!LittleFS.exists("/devices.txt")) return;
    File f = LittleFS.open("/devices.txt", "r"); if (!f) return;
    int di = 0;
    while (f.available() && di < MAX_DEV) {
        String line = f.readStringUntil('\n'); line.trim(); if (!line.length()) continue;
        if (line.startsWith("#scan|")) { lastDeviceScanEpoch = line.substring(6).toInt(); continue; }
        int p1 = line.indexOf('|'), p2 = line.indexOf('|', p1 + 1), p3 = line.indexOf('|', p2 + 1);
        if (p1 < 0 || p2 < 0 || p3 < 0) continue;
        // optional fields (newer files): name | host | caps | ports
        int p4 = line.indexOf('|', p3 + 1);
        int p5 = (p4 >= 0) ? line.indexOf('|', p4 + 1) : -1;
        int p6 = (p5 >= 0) ? line.indexOf('|', p5 + 1) : -1;
        int p7 = (p6 >= 0) ? line.indexOf('|', p6 + 1) : -1;
        int p8 = (p7 >= 0) ? line.indexOf('|', p7 + 1) : -1;
        int p9 = (p8 >= 0) ? line.indexOf('|', p8 + 1) : -1;
        int p10 = (p9 >= 0) ? line.indexOf('|', p9 + 1) : -1;
        int p11 = (p10 >= 0) ? line.indexOf('|', p10 + 1) : -1;
        devices[di].used = true;
        devices[di].mac = line.substring(0, p1);
        devices[di].ip = line.substring(p1 + 1, p2);
        devices[di].first = line.substring(p2 + 1, p3).toInt();
        devices[di].last = line.substring(p3 + 1, p4 >= 0 ? p4 : line.length()).toInt();
        devices[di].name  = (p4 >= 0) ? line.substring(p4 + 1, p5 >= 0 ? p5 : line.length()) : "";
        devices[di].host  = (p5 >= 0) ? line.substring(p5 + 1, p6 >= 0 ? p6 : line.length()) : "";
        devices[di].caps  = (p6 >= 0) ? line.substring(p6 + 1, p7 >= 0 ? p7 : line.length()) : "";
        devices[di].ports = (p7 >= 0) ? line.substring(p7 + 1, p8 >= 0 ? p8 : line.length()) : "";
        devices[di].watch = (p8 >= 0) && line.substring(p8 + 1, p9 >= 0 ? p9 : line.length()) == "1";
        devices[di].known = (p9 < 0) || line.substring(p9 + 1, p10 >= 0 ? p10 : line.length()) == "1";
        devices[di].disc  = (p10 >= 0) ? line.substring(p10 + 1, p11 >= 0 ? p11 : line.length()) : "";
        devices[di].model = (p11 >= 0) ? line.substring(p11 + 1) : "";   // files from before approval existed: trust what's there
        devices[di].away = false; devices[di].since = 0;
        devices[di].onlineTried = false;
        devices[di].vendor = macVendor(devices[di].mac);
        devices[di].isNew = false; devices[di].alertPending = false;
        di++;
    }
    f.close();
}
// Online = seen by the most recent scan, or within the "away after" window before it.
// Same rule for the table, dashboard, OLED and MQTT so they always agree.
int devState(const Dev& d) { return nlDevState(d.last, lastDeviceScanEpoch, awayMin, autoScanMin); }
bool devOnline(const Dev& d) { return devState(d) > 0; }
// Your name > the name the device announces (mDNS/UPnP) > router/DNS hostname > IP
String devLabel(const Dev& d) { return d.name.length() ? d.name : (d.disc.length() ? d.disc : (d.host.length() ? d.host : d.ip)); }
void upsertDevice(const String& mac, const String& ip) {
    unsigned long now = time(nullptr);
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(mac)) {
        if (devices[i].watch && devices[i].away) {          // presence: watched device is back
            devices[i].away = false; devices[i].since = now;
            unsigned long gone = (now > devices[i].last) ? (now - devices[i].last) / 60 : 0;
            String m = devLabel(devices[i]) + F(" ARRIVED (was away ") + String(gone) + " min)";
            logEvent("PRESENCE", m); tgQueue += "\n" + m;
        }
        devices[i].ip = ip; devices[i].last = now; seenHour[i] = true; return;
    }
    for (int i = 0; i < MAX_DEV; i++) if (!devices[i].used) {
        devices[i].used = true; devices[i].mac = mac; devices[i].ip = ip;
        devices[i].vendor = macVendor(mac); devices[i].name = ""; devices[i].host = ""; devices[i].caps = ""; devices[i].ports = ""; devices[i].onlineTried = false; devices[i].first = now; devices[i].last = now; devices[i].isNew = true; devices[i].watch = false; devices[i].away = false; devices[i].since = now;
        devices[i].known = baselineScan;   // the baseline scan (first run / after Forget All) is your own gear
        devices[i].disc = ""; devices[i].model = "";
        resetBehav(i); seenHour[i] = true;
        lastAlert = String(F("New device ")) + mac + " (" + devices[i].vendor + ") @ " + ip;
        logEvent("DEVICE", lastAlert);
        devices[i].alertPending = true;   // Telegram goes out after names resolve (see enrichStep)
        if (baselineScan) { baselineNew++; return; }
        alarmActive = true; alarmUntil = millis() + 8000;
        return;
    }
}

// ---------------- honeypot ----------------
void startHoneypot(int port) { honeypot.stop(); honeypot = WiFiServer(port); honeypot.begin(); honeypotPort = port; honeypotEnabled = true; }
void stopHoneypot() { honeypot.stop(); honeypotEnabled = false; }
void honeypotLoop() {
    if (!honeypotEnabled) return;
    WiFiClient c = honeypot.accept();
    if (c) { honeypotHits++; String ipS = c.remoteIP().toString(); logEvent("HONEYPOT", String(F("Probe from ")) + ipS + " :" + String(honeypotPort)); tgSend(String(F("Honeypot probe from ")) + ipS);
        c.println(F("Authorized access only. Login:")); delay(5); c.stop(); }
}

// ---------------- services ----------------
void checkServices() {
    for (int i = 0; i < MAX_SVC; i++) { if (!services[i].used) continue;
        int prev = services[i].state; WiFiClient c; c.setTimeout(400); unsigned long t0 = millis();
        if (c.connect(services[i].host.c_str(), services[i].port)) { services[i].state = 1; services[i].ms = (long)(millis() - t0); c.stop();
            if (prev == 0) logEvent("SERVICE", services[i].host + " recovered"); }
        else { services[i].state = 0; services[i].ms = -1; if (prev == 1) logEvent("SERVICE", services[i].host + " DOWN"); }
        yield(); }
}

// ================================================================
//  DEVICE DISCOVERY (ARP)
// ================================================================
#if USE_ARP
void harvestArp() {
    for (int i = 0; i < 10; i++) {
        ip4_addr_t* ip; struct netif* nif; struct eth_addr* mac;
        if (etharp_get_entry(i, &ip, &nif, &mac)) {
            IPAddress dip(ip->addr);
            char mb[18];
            sprintf(mb, "%02X:%02X:%02X:%02X:%02X:%02X", mac->addr[0], mac->addr[1], mac->addr[2], mac->addr[3], mac->addr[4], mac->addr[5]);
            upsertDevice(String(mb), dip.toString());
        }
    }
}
void deviceScan(int start, int end) {
    struct netif* nif = netif_default;
    if (!nif) return;
    IPAddress my = WiFi.localIP();
    for (int h = start; h <= end; h++) {
        IPAddress t(my[0], my[1], my[2], h);
        ip4_addr_t a; a.addr = (uint32_t)t;
        etharp_request(nif, &a);
        delay(3); yield();
        harvestArp();
    }
    for (int k = 0; k < 4; k++) { delay(15); harvestArp(); yield(); }
    lastDeviceScanEpoch = time(nullptr); scannedThisHour = true;
    saveDevices();
}
#else
// Fallback: TCP-probe discovery (no MAC)
void deviceScan(int start, int end) {
    IPAddress my = WiFi.localIP();
    String base = String(my[0]) + "." + my[1] + "." + my[2] + ".";
    for (int h = start; h <= end; h++) {
        String ip = base + String(h);
        WiFiClient c; c.setTimeout(150);
        if (c.connect(ip.c_str(), 80) || c.connect(ip.c_str(), 443) || c.connect(ip.c_str(), 22)) {
            upsertDevice("n/a", ip); c.stop();
        }
        delay(0); yield();
    }
    lastDeviceScanEpoch = time(nullptr); scannedThisHour = true;
    saveDevices();
}
#endif

// ---------------- per-device capability probe ----------------
struct Sig { int port; const char* cap; };
const Sig SIGS[] = {
  {22,"SSH"},{23,"Telnet(insecure)"},{21,"FTP"},{53,"DNS"},{80,"Web UI"},{443,"Web UI(TLS)"},
  {139,"Windows/SMB"},{445,"Windows/SMB"},{548,"Apple file share"},{3389,"Remote Desktop"},
  {554,"IP Camera(RTSP)"},{37777,"DVR/Camera"},{631,"Printer(IPP)"},{9100,"Printer(RAW)"},
  {1883,"MQTT/IoT"},{8009,"Chromecast"},{62078,"iPhone/iPad"},{32400,"Plex media"},
  {5000,"UPnP/NAS"},{8080,"Web UI(alt)"},{8443,"Web UI(alt TLS)"},{5900,"VNC remote screen"},
};
const int NUM_SIG = sizeof(SIGS) / sizeof(SIGS[0]);

// Fingerprint one host's open ports -> comma-separated capability list
String probeCapsString(const String& ip, int timeoutMs, String& portsOut) {
    String caps = ""; portsOut = "";
    for (int i = 0; i < NUM_SIG; i++) {
        WiFiClient c; c.setTimeout(timeoutMs);
        if (c.connect(ip.c_str(), SIGS[i].port)) {
            if (caps.length()) caps += ","; caps += SIGS[i].cap;
            if (portsOut.length()) portsOut += ","; portsOut += String(SIGS[i].port);
            c.stop();
        }
        delay(0); yield();
    }
    return caps;
}

// ---- Reverse-DNS (PTR) hostname lookup: ask the router what it calls an IP ----
#if RESOLVE_NAMES
WiFiUDP dnsUdp;
String dnsReadName(uint8_t* buf, int len, int& pos) {
    String name = ""; int p = pos; int jumped = -1; int safety = 0;
    while (p >= 0 && p < len && safety++ < 64) {
        uint8_t l = buf[p];
        if (l == 0) { p++; break; }
        if ((l & 0xC0) == 0xC0) { if (p + 1 >= len) break; int ptr = ((l & 0x3F) << 8) | buf[p + 1]; if (jumped < 0) pos = p + 2; p = ptr; jumped = 1; continue; }
        p++;
        if (name.length()) name += ".";
        for (int i = 0; i < l && p < len; i++) name += (char)buf[p++];
    }
    if (jumped < 0) pos = p;
    return name;
}
String resolveHostname(const String& ipStr) {
    IPAddress ip; if (!ip.fromString(ipStr)) return "";
    // Local device names live on the router, not the ISP/VPN DNS, so query the gateway directly.
    IPAddress dns = WiFi.gatewayIP();
    if ((uint32_t)dns == 0) { dns = WiFi.dnsIP(); if ((uint32_t)dns == 0) return ""; }
    uint8_t q[72]; int n = 0; uint16_t id = (uint16_t)millis();
    q[n++] = id >> 8; q[n++] = id & 0xFF; q[n++] = 0x01; q[n++] = 0x00;
    q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0; q[n++] = 0;
    for (int i = 3; i >= 0; i--) { String o = String(ip[i]); q[n++] = o.length(); for (unsigned int k = 0; k < o.length(); k++) q[n++] = o[k]; }
    const char* ia = "in-addr"; q[n++] = 7; for (int i = 0; i < 7; i++) q[n++] = ia[i];
    const char* ar = "arpa";    q[n++] = 4; for (int i = 0; i < 4; i++) q[n++] = ar[i];
    q[n++] = 0; q[n++] = 0; q[n++] = 12; q[n++] = 0; q[n++] = 1;
    uint16_t lport = 40000 + (uint16_t)(millis() & 0x3FFF);   // real local port so the reply is actually received (begin(0) was the bug)
    dnsUdp.begin(lport);
    dnsUdp.beginPacket(dns, 53); dnsUdp.write(q, n); dnsUdp.endPacket();
    unsigned long t = millis(); int plen = 0; uint8_t resp[320];
    while (millis() - t < 700) { int ps = dnsUdp.parsePacket(); if (ps) { plen = dnsUdp.read(resp, sizeof(resp)); break; } delay(4); yield(); }
    dnsUdp.stop();
    if (plen < 12) { Serial.printf("[DNS] %s: no reply from %s\n", ipStr.c_str(), dns.toString().c_str()); return ""; }
    int ancount = (resp[6] << 8) | resp[7];
    if (ancount == 0) { Serial.printf("[DNS] %s: reply but 0 answers\n", ipStr.c_str()); return ""; }
    int pos = 12;
    while (pos < plen && resp[pos] != 0) { if ((resp[pos] & 0xC0) == 0xC0) { pos += 2; break; } pos += resp[pos] + 1; }
    if (pos < plen && resp[pos] == 0) pos++;
    pos += 4;                                   // qtype + qclass
    String dummy = dnsReadName(resp, plen, pos); // answer name
    if (pos + 10 > plen) return "";
    int type = (resp[pos] << 8) | resp[pos + 1]; pos += 8;  // type(2)+class(2)+ttl(4)
    pos += 2;                                   // rdlength
    if (type != 12) { Serial.printf("[DNS] %s: answer type %d (not PTR)\n", ipStr.c_str(), type); return ""; }
    int np = pos; String host = dnsReadName(resp, plen, np);
    int dot = host.indexOf('.'); if (dot > 0) host = host.substring(0, dot);  // keep short name
    Serial.printf("[DNS] %s -> %s\n", ipStr.c_str(), host.c_str());
    return host;
}
#else
String resolveHostname(const String& ipStr) { return ""; }
#endif

// Online OUI lookup: ask a public API for the maker of an unknown MAC prefix.
// Only the 3-byte prefix (not the full device MAC) is sent. Read-only, best-effort.
#if ENABLE_ONLINE_OUI
String lookupVendorOnline(const String& mac) {
    if (WiFi.status() != WL_CONNECTED || ESP.getFreeHeap() < 22000) return "";
    WiFiClientSecure c; c.setInsecure(); c.setBufferSizes(1024, 512); c.setTimeout(5000);
    if (!c.connect("api.macvendors.com", 443)) { c.stop(); return ""; }
    c.print("GET /" + mac.substring(0, 8) + F(" HTTP/1.0\r\nHost: api.macvendors.com\r\nUser-Agent: ESP8266\r\n\r\n"));
    String resp = ""; unsigned long t = millis();
    while (c.connected() && millis() - t < 5000) { while (c.available()) { char ch = c.read(); if (resp.length() < 700) resp += ch; } yield(); }
    c.stop();
    int sp = resp.indexOf(' '); int code = (sp > 0) ? resp.substring(sp + 1, sp + 4).toInt() : 0;
    if (code != 200) return "";
    int b = resp.indexOf("\r\n\r\n"); if (b < 0) return "";
    String body = resp.substring(b + 4); body.trim();
    if (body.length() > 32) body = body.substring(0, 32);
    return body;
}
#else
String lookupVendorOnline(const String&) { return ""; }
#endif

// Pull MAC->name mappings from the router's lease endpoint and apply them.
// Each lease line looks like: <ts> <mac> <ip> <name> <clientid>
void fetchRouterNames() {
    if (!routerLink) { Serial.println(F("[RLINK] off")); return; }
    if (WiFi.status() != WL_CONNECTED) return;
    Serial.printf("[RLINK] GET http://%s:%d%s (heap %u)\n", routerHost.c_str(), routerPort, routerPath.c_str(), ESP.getFreeHeap());
    WiFiClient c; c.setTimeout(3000);
    if (!c.connect(routerHost.c_str(), routerPort)) { Serial.println(F("[RLINK] connect failed")); c.stop(); return; }
    c.print("GET " + routerPath + " HTTP/1.0\r\nHost: " + routerHost + "\r\nConnection: close\r\n\r\n");
    // Read line by line instead of buffering the whole reply (big Strings fail on a fragmented heap)
    String status = c.readStringUntil('\n'); status.trim();
    Serial.println("[RLINK] " + (status.length() ? status : String("(no status line)")));
    if (status.indexOf(" 200") < 0) { c.stop(); return; }
    while (c.connected() || c.available()) {            // skip headers
        String h = c.readStringUntil('\n'); if (h == "\r" || h.length() == 0) break; yield();
    }
    int lines = 0, applied = 0; unsigned long t = millis();
    while ((c.connected() || c.available()) && millis() - t < 5000 && lines < 64) {
        String line = c.readStringUntil('\n'); line.trim();
        if (!line.length()) { if (!c.available() && !c.connected()) break; yield(); continue; }
        lines++;
        if (lines <= 3) Serial.println(String(F("[RLINK]  > ")) + line);    // show a sample so format problems are visible
        // dnsmasq format: <ts> <mac> <ip> <name> <clientid>
        int s1 = line.indexOf(' '); if (s1 < 0) continue;
        int s2 = line.indexOf(' ', s1 + 1); if (s2 < 0) continue;
        int s3 = line.indexOf(' ', s2 + 1); if (s3 < 0) continue;
        int s4 = line.indexOf(' ', s3 + 1);
        String mac = line.substring(s1 + 1, s2);
        String nm  = (s4 < 0) ? line.substring(s3 + 1) : line.substring(s3 + 1, s4);
        if (nm == "*" || nm.length() == 0) continue;
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(mac)) { devices[i].host = nm; applied++; break; }
        yield();
    }
    c.stop();
    Serial.printf("[RLINK] %d lease lines, applied %d names\n", lines, applied);
}

void checkArpSpoof();   // fwd (defined below)
// ---- Background enrichment: one device per loop() pass so the web UI stays responsive ----
int  enrichIdx = -1;        // -1 = idle, otherwise next device slot to enrich
bool enrichProbe = false;
void startEnrich(bool doProbe) {
    enrichProbe = doProbe; enrichIdx = 0;
    fetchRouterNames();     // router-provided names take priority over reverse-DNS
}
void enrichStep() {
    if (enrichIdx < 0) return;
    while (enrichIdx < MAX_DEV && !devices[enrichIdx].used) enrichIdx++;
    if (enrichIdx >= MAX_DEV) {          // finished a full pass
        enrichIdx = -1;
        saveDevices();                   // persist names/caps so a reboot doesn't wipe them
        checkArpSpoof();
        Serial.printf("[ENRICH] done, heap %u\n", ESP.getFreeHeap());
        // Presence: a watched device that a recent scan did NOT see for awayMin minutes has left
        for (int i = 0; i < MAX_DEV; i++) {
            Dev& d = devices[i];
            if (!d.used || !d.watch || d.away || d.last < 100000) continue;
            if (lastDeviceScanEpoch > d.last && lastDeviceScanEpoch - d.last >= (unsigned long)awayMin * 60UL) {
                d.away = true; d.since = d.last;
                String m = devLabel(d) + F(" LEFT (not seen for ") + String((lastDeviceScanEpoch - d.last) / 60) + " min)";
                logEvent("PRESENCE", m); tgQueue += "\n" + m;
            }
        }
        houseCheck();       // "everyone left" / "someone's home"
        afterScanIntel();   // behavior learning: unusual online/offline + who-was-home minutes
        // One Telegram message for every device found this pass, now that names are known
        String body = ""; int cnt = 0;
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].alertPending) {
            Dev& d = devices[i]; d.alertPending = false; cnt++;
            String nm = d.name.length() ? d.name : (d.host.length() ? d.host : String("(unnamed)"));
            body += "\n\n" + nm + "\n" + d.ip + "  " + d.mac + "\n" + d.vendor;
            if (d.caps.length()) body += " | " + d.caps;
            if (!d.known) body += String(F("\nApprove: /approve ")) + d.ip;
            if (!baselineScan) { dNew++; addDigest(String(F("New device: ")) + nm + " " + d.ip + " (" + d.vendor + ")"); }
        }
        String msg = "";
        if (tgQueue.length()) { msg = String(F("Activity:")) + tgQueue; tgQueue = ""; }
        if (cnt > 0) { if (msg.length()) msg += "\n\n"; msg += (baselineScan ? "Baseline scan: " + String(cnt) + F(" devices") : (cnt == 1 ? String("New device") : String(cnt) + F(" new devices"))) + body; }
        if (tgScanReply) {          // /scan from Telegram: always answer, even when muted or nothing is new
            tgScanReply = false;
            int u = unknownCount();
            msg += String(msg.length() ? "\n\n" : "") + F("Scan finished: ") + String(onlineCount()) + F(" online of ") + String(devCountUsed())
                 + (u ? ", " + String(u) + F(" unknown - /unknown") : String(F(", nothing unknown")));
            tgSend(msg);
        } else if (msg.length()) tgNotify(msg);
        baselineScan = false; baselineNew = 0;
        return;
    }
    Dev& d = devices[enrichIdx]; int di = enrichIdx;
    if (d.host.length() == 0) d.host = resolveHostname(d.ip);
    unsigned long nowE = time(nullptr);
    // Port fingerprint: first time, then re-checked every 6 h to catch services that appear or vanish
    if (enrichProbe && devOnline(d) && (probedAt[di] == 0 || nowE - probedAt[di] >= REPROBE_SEC)) {
        String pp; String cc = probeCapsString(d.ip, 180, pp);
        bool haveBase = (probedAt[di] != 0) || d.ports.length();
        probedAt[di] = nowE ? nowE : 1;
        if (!(pp.length() == 0 && d.ports.length())) {     // nothing answering at all = asleep/firewalled: keep the old list
            if (haveBase && pp != d.ports) { pp = verifyPorts(d.ip, d.ports, pp); cc = capsFromPorts(pp); if (pp != d.ports) portDiff(di, d.ports, pp); }
            d.caps = cc; d.ports = pp;
        }
    }
    enrichIdx++;
}

// Fill in hostnames (always), capabilities (if autoProbe), and online vendor (for unknowns)
void enrichDevices(bool doProbe) {
    fetchRouterNames();   // router-provided names take priority over reverse-DNS
    for (int i = 0; i < MAX_DEV; i++) {
        if (!devices[i].used) continue;
        if (devices[i].host.length() == 0) devices[i].host = resolveHostname(devices[i].ip);
        if (doProbe && devices[i].caps.length() == 0) { String pp; devices[i].caps = probeCapsString(devices[i].ip, 180, pp); devices[i].ports = pp; }
        yield();
    }
#if ENABLE_ONLINE_OUI
    int looked = 0;   // cap lookups per pass to respect the API rate limit
    for (int i = 0; i < MAX_DEV && looked < 3; i++) {
        if (!devices[i].used || devices[i].onlineTried) continue;
        if (devices[i].vendor != "Unknown") continue;   // skip known + randomized
        devices[i].onlineTried = true;
        String v = lookupVendorOnline(devices[i].mac);
        if (v.length()) devices[i].vendor = v;
        looked++;
        delay(1100);   // stay under the free-tier rate limit
        yield();
    }
#endif
}

// ---- Schedules: up to MAX_SCHED "on these days at hh:mm, do X" rules, kept in /sched.txt ----
// Actions: 1 wake a device (Wake-on-LAN), 2 scan the network, 3 send the daily summary now, 4 mute alerts for arg minutes
#define MAX_SCHED 8
struct Sched { bool used, on; uint8_t days, hh, mm, act; uint16_t arg; char mac[18]; };
Sched scheds[MAX_SCHED];
long lastSchedMin = -1;
const char* schedActName(uint8_t a) { return a == 1 ? "Wake" : a == 2 ? "Scan network" : a == 3 ? "Send summary" : a == 4 ? "Mute alerts" : "?"; }
void saveSched() {
    File f = LittleFS.open("/sched.txt", "w"); if (!f) return;
    for (int i = 0; i < MAX_SCHED; i++) if (scheds[i].used)
        f.printf("%d|%d|%d|%d|%d|%d|%s\n", scheds[i].on, scheds[i].days, scheds[i].hh, scheds[i].mm, scheds[i].act, scheds[i].arg, scheds[i].mac);
    f.close();
}
void loadSched() {
    memset(scheds, 0, sizeof(scheds));
    File f = LittleFS.open("/sched.txt", "r"); if (!f) return;
    int n = 0;
    while (f.available() && n < MAX_SCHED) {
        String l = f.readStringUntil('\n'); l.trim();
        int on, days, hh, mm, act, arg; char mac[18] = "";
        int got = sscanf(l.c_str(), "%d|%d|%d|%d|%d|%d|%17s", &on, &days, &hh, &mm, &act, &arg, mac);
        if (got < 6 || act < 1 || act > 4 || hh > 23 || mm > 59) continue;
        Sched& S = scheds[n++]; S.used = true; S.on = on; S.days = days & 0x7F; S.hh = hh; S.mm = mm; S.act = act; S.arg = arg; strncpy(S.mac, mac, 17);
    }
    f.close();
}
String schedLabel(int si) {
    const Sched& S = scheds[si];
    String what = schedActName(S.act);
    if (S.act == 1) { String m = S.mac; String nm = m; for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(m)) { nm = devLabel(devices[i]); break; } what += " " + nm; }
    if (S.act == 4) what += " for " + fmtDur(S.arg * 60UL);
    char t[6]; snprintf(t, sizeof(t), "%02d:%02d", S.hh, S.mm);
    return what + " at " + t;
}
void runSched(int si) {
    const Sched& S = scheds[si];
    String what = schedLabel(si);
    if (S.act == 1) sendWol(String(S.mac));
    else if (S.act == 2) { if (!scanRequested && enrichIdx < 0) scanRequested = true; }
    else if (S.act == 3) sendSummary();
    else if (S.act == 4) { time_t now = time(nullptr); if (now > 100000) muteUntil = now + S.arg * 60UL; }
    logEvent("SCHED", String(F("Ran: ")) + what);
}
// Once a minute (local time): run every rule that is due. Missed minutes (reboot, no clock) are skipped, not caught up.
void schedLoop() {
    time_t now = time(nullptr); if (now < 100000) return;
    long minute = (long)(now / 60); if (minute == lastSchedMin) return;
    bool first = lastSchedMin < 0; lastSchedMin = minute;
    if (first) return;                      // don't fire for the minute the board booted in
    struct tm* t = localtime(&now);
    for (int i = 0; i < MAX_SCHED; i++) if (scheds[i].used && scheds[i].on && nlSchedDue(scheds[i].days, scheds[i].hh, scheds[i].mm, t->tm_wday, t->tm_hour, t->tm_min)) runSched(i);
}
void handleSchedList() {
    time_t now = time(nullptr); struct tm* t = localtime(&now); bool clock = now > 100000;
    String j = F("{\"s\":["); bool first = true;
    for (int i = 0; i < MAX_SCHED; i++) if (scheds[i].used) {
        const Sched& S = scheds[i];
        int next = clock ? nlSchedNextMin(S.days, S.hh, S.mm, t->tm_wday, t->tm_hour, t->tm_min) : -1;
        j += String(first ? "" : ",") + F("{\"i\":") + String(i) + F(",\"on\":") + (S.on ? "true" : "false") + F(",\"days\":") + String(S.days) + F(",\"hh\":") + String(S.hh) + F(",\"mm\":") + String(S.mm)
           + F(",\"act\":") + String(S.act) + F(",\"arg\":") + String(S.arg) + F(",\"mac\":\"") + S.mac + F("\",\"label\":\"") + jsonEscape(schedLabel(i)) + F("\",\"next\":") + String(next) + "}";
        first = false;
    }
    j += F("],\"max\":") + String(MAX_SCHED) + "}";
    server.send(200, "application/json", j);
}
// Add (i=-1) or update a rule
void handleSchedSet() {
    int i = server.hasArg("i") ? server.arg("i").toInt() : -1;
    int act = server.arg("act").toInt(), hh = server.arg("hh").toInt(), mm = server.arg("mm").toInt(), days = server.arg("days").toInt() & 0x7F, arg = server.arg("arg").toInt();
    String mac = server.arg("mac"); mac.trim(); mac.toUpperCase();
    if (act < 1 || act > 4 || hh < 0 || hh > 23 || mm < 0 || mm > 59 || !days || (act == 1 && mac.length() != 17) || (act == 4 && (arg < 1 || arg > 1440))) {
        server.send(400, "application/json", "{\"ok\":false,\"error\":\"invalid schedule\"}"); return;
    }
    if (i < 0) { for (int k = 0; k < MAX_SCHED; k++) if (!scheds[k].used) { i = k; break; } }
    if (i < 0 || i >= MAX_SCHED) { server.send(200, "application/json", "{\"ok\":false,\"error\":\"all schedule slots are used\"}"); return; }
    Sched& S = scheds[i]; S.used = true; S.on = !server.hasArg("on") || server.arg("on") == "1"; S.days = days; S.hh = hh; S.mm = mm; S.act = act; S.arg = act == 4 ? arg : 0;
    memset(S.mac, 0, sizeof(S.mac)); if (act == 1) strncpy(S.mac, mac.c_str(), 17);
    saveSched(); logEvent("SCHED", "Saved: " + schedLabel(i));
    server.send(200, "application/json", "{\"ok\":true}");
}
void handleSchedDel() {
    int i = server.arg("i").toInt();
    if (i >= 0 && i < MAX_SCHED && scheds[i].used) { logEvent("SCHED", "Removed: " + schedLabel(i)); scheds[i].used = false; saveSched(); }
    server.send(200, "application/json", "{\"ok\":true}");
}

// ---- House occupancy: is any watched device home? Message on the change, silent at boot ----
void houseCheck() {
    int w = 0, h = 0, last = -1, arrived = -1;
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].watch) {
        w++;
        if (devOnline(devices[i])) { h++; if (arrived < 0 || devices[i].since > devices[arrived].since) arrived = i; }
        else if (last < 0 || devices[i].last > devices[last].last) last = i;
    }
    if (!w) { houseState = -1; return; }
    int8_t st = h > 0 ? 1 : 0;
    time_t now = time(nullptr);
    if (houseState >= 0 && st != houseState) {
        String m;
        if (!st) m = String(F("House is EMPTY - everyone left")) + (last >= 0 ? " (last: " + devLabel(devices[last]) + (devices[last].last > 100000 ? ", " + hhmm((time_t)devices[last].last) : String("")) + ")" : String(""));
        else m = String(F("Someone's HOME: ")) + (arrived >= 0 ? devLabel(devices[arrived]) : String("?")) + F(" arrived")
                 + (houseSince > 100000 && now > 100000 ? String(F(" (house was empty for ")) + fmtDur(now - houseSince) + ")" : String(""));
        logEvent("PRESENCE", m); tgQueue += "\n" + m;
    }
    if (st != houseState) houseSince = now > 100000 ? now : 0;
    houseState = st;
}

// ---- Device names from the devices themselves: mDNS (Bonjour/Cast/AirPlay) and UPnP (SSDP) ----
// Runs in the background in small steps from loop(): one mDNS service type at a time (each query's
// memory is freed before the next), then one SSDP search, then one UPnP description per pass.
// Runs 1 min after boot, every 6 h, and after a manual scan. Takes ~30 s in total.
static const char* const DISC_SVC[] = { "googlecast", "airplay", "raop", "ipp", "hap", "device-info", "spotify-connect", "esphomelib", "workstation" };
#define DISC_NSVC ((int)(sizeof(DISC_SVC) / sizeof(DISC_SVC[0])))
#define DISC_MAX_LOC 12
int discStep = -1;                       // -1 idle, 0..DISC_NSVC-1 mDNS, DISC_NSVC SSDP listen, DISC_NSVC+1 UPnP fetch
unsigned long discAt = 0, nextDisc = 60000UL, discListenUntil = 0;
bool discSent = false;
MDNSResponder::hMDNSServiceQuery discQ = 0;
WiFiUDP discUdp;
struct DiscLoc { uint32_t ip; uint16_t port; String path; };
DiscLoc discLoc[DISC_MAX_LOC]; int discNLoc = 0, discFetch = 0, discFound = 0;
bool gwUpnp = false;                     // the router answered an SSDP search (UPnP is on)
int devByIp(const String& ip) { for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].ip == ip) return i; return -1; }
void discSet(int i, const char* name, const char* model, bool onlyIfEmpty) {
    if (name[0] && (!onlyIfEmpty || !devices[i].disc.length()) && devices[i].disc != name) { devices[i].disc = name; discFound++; }
    if (model[0] && (!onlyIfEmpty || !devices[i].model.length()) && devices[i].model != model) devices[i].model = model;
}
bool startDiscovery() {
    if (discStep >= 0 || WiFi.status() != WL_CONNECTED) return false;
    discStep = 0; discQ = 0; discNLoc = 0; discFetch = 0; discFound = 0; discSent = false;
    Serial.println(F("[DISC] looking for device names (mDNS + UPnP)"));
    return true;
}
void discFinish() {
    discStep = -1; nextDisc = millis() + 6UL * 3600000UL;
    for (int k = 0; k < DISC_MAX_LOC; k++) discLoc[k].path = "";   // free the strings
    if (discFound) { saveDevices(); logEvent("DEVICE", String(F("Discovery named ")) + String(discFound) + F(" device(s)")); }
    Serial.printf("[DISC] done, %d name(s), heap %u\n", discFound, ESP.getFreeHeap());
}
// Fetch one UPnP description (http://ip:port/path) and read friendlyName / manufacturer / modelName
void discFetchOne(int k) {
    const DiscLoc& L = discLoc[k];
    IPAddress ip(L.ip); int i = devByIp(ip.toString()); if (i < 0) return;
    WiFiClient c; c.setTimeout(1200);
    if (!c.connect(ip, L.port)) return;
    c.print(String(F("GET ")) + L.path + F(" HTTP/1.0\r\nHost: ") + ip.toString() + ":" + String(L.port) + F("\r\nConnection: close\r\n\r\n"));
    String body; body.reserve(1600); unsigned long t = millis(); bool inBody = false; int nl = 0;
    while ((c.connected() || c.available()) && millis() - t < 2000 && body.length() < 3000) {
        while (c.available() && body.length() < 3000) {
            char ch = c.read();
            if (!inBody) { if (ch == '\n') { if (++nl == 2) inBody = true; } else if (ch != '\r') nl = 0; continue; }
            body += ch;
        }
        if (body.indexOf(F("</modelName>")) >= 0 && body.indexOf(F("</friendlyName>")) >= 0) break;
        yield();
    }
    c.stop();
    char fn[48] = "", mf[32] = "", mn[40] = "", model[48] = "";
    nlXmlTag(body.c_str(), "friendlyName", fn, sizeof(fn));
    nlXmlTag(body.c_str(), "manufacturer", mf, sizeof(mf));
    nlXmlTag(body.c_str(), "modelName", mn, sizeof(mn));
    if (mn[0]) { if (mf[0] && strncasecmp(mn, mf, strlen(mf)) != 0) snprintf(model, sizeof(model), "%s %s", mf, mn); else snprintf(model, sizeof(model), "%s", mn); }
    discSet(i, fn, model, true);   // mDNS names win; UPnP only fills gaps
}
void discLoop() {
    if (discStep < 0) {
        if ((long)(millis() - nextDisc) >= 0 && enrichIdx < 0 && !envBusy && WiFi.status() == WL_CONNECTED) startDiscovery();
        return;
    }
    if (discStep < DISC_NSVC) {
        if (!discQ) {
            discQ = MDNS.installServiceQuery(DISC_SVC[discStep], "tcp", [](const MDNSResponder::MDNSServiceInfo&, MDNSResponder::AnswerType, bool) {});
            discAt = millis(); if (!discQ) discStep++;
            return;
        }
        if (millis() - discAt < 2500) return;          // MDNS.update() collects answers meanwhile
        uint32_t n = MDNS.answerCount(discQ);
        for (uint32_t a = 0; a < n; a++) {
            if (!MDNS.hasAnswerIP4Address(discQ, a)) continue;
            int i = devByIp(MDNS.answerIP4Address(discQ, a, 0).toString()); if (i < 0) continue;
            char nm[40], md[40];
            if (nlMdnsName(DISC_SVC[discStep], MDNS.answerServiceDomain(discQ, a), MDNS.hasAnswerTxts(discQ, a) ? MDNS.answerTxts(discQ, a) : "", nm, sizeof(nm), md, sizeof(md)))
                discSet(i, nm, md, false);
            yield();
        }
        MDNS.removeServiceQuery(discQ); discQ = 0; discStep++;
        return;
    }
    if (discStep == DISC_NSVC) {                       // SSDP: ask every UPnP root device to answer
        if (!discSent) {                               // first entry: send the search twice (UDP can drop)
            discUdp.begin(1901);
            const char* q = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n";
            for (int k = 0; k < 2; k++) { discUdp.beginPacket(IPAddress(239, 255, 255, 250), 1900); discUdp.write((const uint8_t*)q, strlen(q)); discUdp.endPacket(); delay(10); }
            discSent = true; discListenUntil = millis() + 3000;   // listen for 3 s
            return;
        }
        char buf[512];
        while (discUdp.parsePacket() > 0) {
            int n = discUdp.read(buf, sizeof(buf) - 1); if (n <= 0) continue; buf[n] = 0;
            IPAddress from = discUdp.remoteIP(); char loc[128];
            if (from == WiFi.gatewayIP()) gwUpnp = true;
            if (nlHeader(buf, "LOCATION", loc, sizeof(loc)) <= 0 || strncmp(loc, "http://", 7) != 0) continue;
            // Only fetch from the device that answered, on our LAN, and only once per device
            String ls = String(loc + 7); int sl = ls.indexOf('/'); String hp = sl < 0 ? ls : ls.substring(0, sl); int co = hp.indexOf(':');
            if ((co < 0 ? hp : hp.substring(0, co)) != from.toString() || devByIp(from.toString()) < 0) continue;
            bool dup = false; for (int k = 0; k < discNLoc; k++) if (discLoc[k].ip == (uint32_t)from) dup = true;
            if (dup || discNLoc >= DISC_MAX_LOC) continue;
            discLoc[discNLoc].ip = (uint32_t)from; discLoc[discNLoc].port = co < 0 ? 80 : hp.substring(co + 1).toInt();
            discLoc[discNLoc].path = sl < 0 ? String("/") : ls.substring(sl); discNLoc++;
        }
        if ((long)(millis() - discListenUntil) < 0) return;
        discUdp.stop(); discStep++;
        return;
    }
    if (discFetch < discNLoc) { discFetchOne(discFetch++); return; }
    discFinish();
}

// ---- Security check: a score out of 100 plus a to-do list, built from what the monitor already knows ----
struct Finding { uint8_t sev; String title, fix; };      // sev 0 low, 1 medium, 2 high, 3 critical
#define MAX_FIND 14
Finding secF[MAX_FIND]; int secN = 0;
uint8_t secSev[40]; int secSevN = 0;                     // every finding counts towards the score, even past MAX_FIND
int secScoreCache = -1, secIssuesCache = 0; unsigned long secAt = 0;
void secAdd(uint8_t sev, const String& title, const String& fix) {
    if (secSevN < 40) secSev[secSevN++] = sev;
    if (secN < MAX_FIND) { secF[secN].sev = sev; secF[secN].title = title; secF[secN].fix = fix; secN++; }
}
void secClear() { for (int i = 0; i < secN; i++) { secF[i].title = ""; secF[i].fix = ""; } secN = 0; secSevN = 0; }
int secCompute() {
    secClear();
    String gw = WiFi.gatewayIP().toString(); time_t now = time(nullptr);
    if (arpAlert) secAdd(3, String(F("Possible ARP spoofing / man-in-the-middle: ")) + arpMsg, F("Find the device with that MAC and unplug it. Reset the ARP baseline (Security tab) once it's resolved."));
    if (!strlen(WEB_PASS) || !strcmp(WEB_PASS, "netmonitor") || !strcmp(WEB_PASS, "change-me"))
        secAdd(3, F("This dashboard still uses the default password"), F("Set your own WEB_PASS at the top of the sketch and upload it again."));
    // Your own Wi-Fi's encryption, from the Wi-Fi log
    for (int a = 0; a < MAX_AP; a++) if (aps[a].used && homeBSSID.length() && bssStr(aps[a].b).equalsIgnoreCase(homeBSSID)) {
        uint8_t e = aps[a].enc;
        if (e == ENC_TYPE_NONE) secAdd(3, F("Your Wi-Fi has no password"), F("Turn on WPA2 or WPA3 in the router right away."));
        else if (e == ENC_TYPE_WEP) secAdd(3, F("Your Wi-Fi uses WEP, which can be cracked in minutes"), F("Switch the router to WPA2-AES or WPA3."));
        else if (e == ENC_TYPE_TKIP) secAdd(2, F("Your Wi-Fi uses old WPA (TKIP) encryption"), F("Switch the router to WPA2-AES or WPA3."));
        else if (e == ENC_TYPE_AUTO) secAdd(0, F("Your Wi-Fi allows old WPA next to WPA2"), F("Set the router to WPA2-only (AES) or WPA2/WPA3."));
        break;
    }
    // Radios using your network name that you haven't trusted, seen in the last day
    int twins = 0;
    for (int a = 0; a < MAX_AP; a++) if (aps[a].used && homeSSID.length() && aps[a].ssid == homeSSID) {
        String bs = bssStr(aps[a].b);
        if (!bs.equalsIgnoreCase(homeBSSID) && trustB.indexOf(bs) < 0 && (now < 100000 || aps[a].last + 86400UL > (unsigned long)now)) twins++;
    }
    if (twins) secAdd(2, String(twins) + F(" radio(s) use your network name but aren't yours (possible evil twin)"), F("Check the Wi-Fi tab. If it's your own mesh node or extender, press Trust."));
    if (honeypotHits > hpAtSum) secAdd(2, String(F("Something on your network probed the honeypot ")) + String(honeypotHits - hpAtSum) + F(" time(s) today"), F("The Events tab shows the source IP. An infected device scanning the LAN looks like this."));
    // Devices: unknown ones and risky open ports
    int unk = 0, portF = 0;
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used) {
        Dev& d = devices[i]; bool isGw = d.ip == gw;
        if (!d.known && ++unk <= 3) secAdd(1, String(F("Unknown device: ")) + devLabel(d) + " (" + d.ip + ", " + d.vendor + ")", F("Approve it if it's yours. If not, change your Wi-Fi password."));
        String ps = d.ports + ","; int p = 0; bool has80 = false, has443 = false;
        while (p < (int)ps.length()) {
            int c = ps.indexOf(',', p); int port = ps.substring(p, c).toInt(); p = c + 1;
            if (port == 80) has80 = true; if (port == 443) has443 = true;
            int r = nlPortRisk(port, isGw); if (r < 0 || portF >= 6) continue;
            portF++; String who = isGw ? String(F("the router")) : devLabel(d);
            switch (port) {
                case 23: secAdd(r, String(F("Telnet is open on ")) + who, F("Turn Telnet off in its settings - it sends passwords unencrypted.")); break;
                case 21: secAdd(r, String(F("FTP is open on ")) + who, F("Switch FTP off if you don't use it, or use SFTP.")); break;
                case 3389: secAdd(r, String(F("Remote Desktop is open on ")) + who, F("Fine inside your home, but never forward port 3389 on the router.")); break;
                case 5900: secAdd(r, String(F("VNC (remote screen) is open on ")) + who, F("Give it a strong password and never forward it on the router.")); break;
                case 139: case 445: secAdd(r, isGw ? String(F("The router shares files (SMB)")) : String(F("File sharing (SMB) on ")) + who, isGw ? F("Turn off USB/file sharing on the router if you don't use it.") : F("Normal for PCs and NAS. Make sure guest access is off.")); break;
                case 554: case 37777: secAdd(r, String(F("Camera video stream on ")) + who, F("Make sure the camera's default password is changed.")); break;
                case 1883: secAdd(r, String(F("MQTT broker on ")) + who, F("Make sure the broker requires a username and password.")); break;
            }
        }
        if (isGw && has80 && !has443) secAdd(0, F("The router's admin page has no HTTPS"), F("Only log in to the router from your own devices, and turn off remote administration."));
    }
    if (unk > 3) secAdd(1, String(unk - 3) + F(" more unknown device(s)"), F("See Devices > unknown only."));
    if (gwUpnp) secAdd(0, F("UPnP is on in the router: apps can open ports to the internet by themselves"), F("Turn UPnP off in the router unless a game console or app needs it."));
    if (!tgToken.length() || !tgChatId.length()) secAdd(0, F("Alerts can't reach your phone"), F("Add a Telegram bot in the System tab."));
    if (!autoProbe) secAdd(0, F("Port checks are off, so open services can't be checked"), F("Turn on Auto-fingerprint in the Devices tab."));
    int score = nlSecScore(secSev, secSevN);
    secScoreCache = score; secIssuesCache = secSevN; secAt = millis(); if (!secAt) secAt = 1;
    return score;
}
void secRefresh() { if (!secAt || millis() - secAt > 60000UL) { secCompute(); secClear(); } }   // cheap cached score for /api/status
const char* sevName(uint8_t s) { return s >= 3 ? "critical" : s == 2 ? "high" : s == 1 ? "medium" : "low"; }
// Findings, worst first
void secSort() { for (int i = 1; i < secN; i++) for (int j = i; j > 0 && secF[j].sev > secF[j - 1].sev; j--) { Finding t = secF[j]; secF[j] = secF[j - 1]; secF[j - 1] = t; } }
String securityText(int maxItems) {
    int sc = secCompute(); secSort();
    String m = String(F("Security: ")) + String(sc) + "/100 (" + nlGrade(sc) + ")";
    if (!secSevN) m += F(" - nothing to fix.");
    for (int i = 0; i < secN && i < maxItems; i++) m += String("\n- [") + sevName(secF[i].sev) + "] " + secF[i].title + ". " + secF[i].fix;
    if (secSevN > maxItems) m += "\n(+" + String(secSevN - maxItems) + F(" more in the dashboard)");
    secClear(); return m;
}
void handleSecurity() {
    int sc = secCompute(); secSort();
    String j = String(F("{\"score\":")) + String(sc) + F(",\"grade\":\"") + nlGrade(sc) + F("\",\"n\":") + String(secSevN) + F(",\"f\":[");
    for (int i = 0; i < secN; i++) j += String(i ? "," : "") + F("{\"s\":") + String(secF[i].sev) + F(",\"t\":\"") + jsonEscape(secF[i].title) + F("\",\"x\":\"") + jsonEscape(secF[i].fix) + "\"}";
    j += "]}"; secClear();
    server.send(200, "application/json", j);
}

// ---- ARP / MITM detection ----
bool tgSend(const String&);   // fwd (defined earlier under ENABLE_TELEGRAM / stub)
void raiseArp(const String& m) {
    if (arpAlert && arpMsg == m) return;   // already alerting on this
    arpAlert = true; arpMsg = m; lastAlert = m;
    logEvent("ALERT", "ARP: " + m);
    tgSend(String(F("Possible ARP spoofing / MITM: ")) + m);
    alarmActive = true; alarmUntil = millis() + 8000;
}
void checkArpSpoof() {
    String gw = WiFi.gatewayIP().toString();
    unsigned long now = time(nullptr);
    // 1) Gateway MAC baseline: the classic MITM target
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].ip == gw) {
        if (gatewayMAC.length() == 0) { gatewayMAC = devices[i].mac; saveConfig(); logEvent("SYS", String(F("Gateway MAC baseline ")) + gatewayMAC); }
        else if (!gatewayMAC.equalsIgnoreCase(devices[i].mac)) raiseArp(String(F("Gateway MAC changed ")) + gatewayMAC + " -> " + devices[i].mac);
        break;
    }
    // 2) Two different MACs actively answering for one IP (a live conflict = spoofing)
    for (int i = 0; i < MAX_DEV; i++) {
        if (!devices[i].used || devices[i].last < 100000 || now - devices[i].last >= 180) continue;
        for (int j = i + 1; j < MAX_DEV; j++) {
            if (!devices[j].used || devices[j].last < 100000 || now - devices[j].last >= 180) continue;
            if (devices[i].ip == devices[j].ip && !devices[i].mac.equalsIgnoreCase(devices[j].mac)) {
                raiseArp("IP " + devices[i].ip + " claimed by " + devices[i].mac + " & " + devices[j].mac);
                return;
            }
        }
    }
}

// ================================================================
//  WEB PAGE
// ================================================================
const char index_html[] PROGMEM = R"rawliteral(
<!DOCTYPE html><html lang="en"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetMonitor PRO v18</title>
<style>
 :root{--bg:#05080a;--panel:#0d141a;--line:#1c2a33;--fg:#00ff9c;--dim:#4b6b78;--warn:#ff4d4d;--amber:#ffb000;}
 *{box-sizing:border-box;} body{margin:0;background:var(--bg);color:var(--fg);font-family:'Courier New',monospace;font-size:13px;
  background-image:repeating-linear-gradient(0deg,rgba(0,255,156,0.03) 0 1px,transparent 1px 3px);}
 header{padding:14px 16px;border-bottom:1px solid var(--line);display:flex;gap:10px;align-items:center;flex-wrap:wrap;}
 header h1{margin:0;font-size:18px;letter-spacing:3px;text-shadow:0 0 10px var(--fg);}
 .pill{font-size:10px;border:1px solid var(--line);padding:2px 7px;color:var(--dim);border-radius:10px;}
 #banner{display:none;background:var(--warn);color:#fff;padding:8px 16px;font-weight:bold;box-shadow:0 0 18px var(--warn);}
 nav{display:flex;flex-wrap:wrap;gap:4px;padding:10px 12px;border-bottom:1px solid var(--line);}
 nav button{background:var(--panel);color:var(--dim);border:1px solid var(--line);padding:7px 11px;cursor:pointer;font-family:inherit;font-size:11px;text-transform:uppercase;letter-spacing:1px;}
 nav button.active{color:var(--bg);background:var(--fg);border-color:var(--fg);box-shadow:0 0 10px var(--fg);}
 main{padding:14px 16px 60px;} .tab{display:none;} .tab.show{display:block;}
 h2{font-size:13px;color:var(--dim);text-transform:uppercase;letter-spacing:2px;margin:0 0 10px;}
 .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-bottom:16px;}
 .card{background:var(--panel);border:1px solid var(--line);padding:12px;}
 .card .k{color:var(--dim);font-size:10px;text-transform:uppercase;letter-spacing:1px;} .card .v{font-size:20px;margin-top:4px;text-shadow:0 0 8px var(--fg);word-break:break-all;}
 button.act{background:var(--panel);color:var(--fg);border:1px solid var(--line);padding:8px 14px;cursor:pointer;font-family:inherit;text-transform:uppercase;font-size:11px;letter-spacing:1px;margin:2px 0;}
 button.act:hover{background:var(--fg);color:var(--bg);box-shadow:0 0 10px var(--fg);}
 button.sm{padding:3px 8px;font-size:10px;}
 input{background:#000;border:1px solid var(--line);color:var(--fg);padding:7px;font-family:inherit;width:130px;}
 table{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px;} th,td{text-align:left;padding:5px 7px;border-bottom:1px solid var(--line);vertical-align:top;}
 th{color:var(--dim);text-transform:uppercase;font-size:10px;letter-spacing:1px;}
 .bar{height:14px;background:var(--fg);box-shadow:0 0 6px var(--fg);} .chrow{display:flex;align-items:center;gap:8px;margin:3px 0;} .chrow .lbl{width:52px;color:var(--dim);}
 .up{color:var(--fg);} .down{color:var(--warn);} .flag,.alert{color:var(--warn);text-shadow:0 0 8px var(--warn);} .ok{color:var(--fg);} .new{color:var(--amber);text-shadow:0 0 8px var(--amber);}
 .log{background:#000;border:1px solid var(--line);height:220px;overflow-y:auto;padding:8px;white-space:pre-wrap;color:#9fe;font-size:11px;line-height:1.5;margin-top:8px;}
 .hint{color:var(--dim);font-size:11px;margin:6px 0;} canvas{background:#000;border:1px solid var(--line);width:100%;height:50px;display:block;margin-top:4px;}
 .hero{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:18px;}
 .hero .card{padding:16px;} .hero .v{font-size:28px;} .hero .sub{color:var(--dim);font-size:11px;margin-top:6px;}
 .card.bad{border-color:var(--warn);box-shadow:0 0 12px rgba(255,77,77,.35);} .card.bad .v{color:var(--warn);text-shadow:0 0 8px var(--warn);}
 .sev{display:inline-block;min-width:62px;font-size:9px;letter-spacing:1px;text-transform:uppercase;padding:1px 5px;border:1px solid currentColor;border-radius:3px;margin-right:8px;text-align:center;}
 .sev3,.sev2{color:var(--warn);} .sev1{color:var(--amber);} .sev0{color:var(--dim);}
 .find{padding:7px 0;border-bottom:1px solid var(--line);} .find:last-child{border:none;} .find .x{color:var(--dim);font-size:11px;margin:3px 0 0 74px;}
 .card.warn{border-color:var(--amber);}
 select{background:var(--deep);border:1px solid var(--line);color:var(--fg);padding:6px;font-family:inherit;font-size:12px;max-width:240px;}
 .tag.SCHED{color:#c9f;} .card.warn .v{color:var(--amber);text-shadow:0 0 8px var(--amber);}
 .people{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:10px;margin-bottom:18px;}
 .person{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--fg);padding:12px;}
 .person.away{border-left-color:var(--warn);opacity:.75;} .person .n{font-size:15px;margin-bottom:4px;}
 .person .s{font-size:12px;} .person.away .s{color:var(--warn);}
 .feed{background:#000;border:1px solid var(--line);padding:6px 10px;margin-bottom:18px;max-height:260px;overflow-y:auto;}
 .feed div{padding:4px 0;border-bottom:1px solid #0c1419;font-size:12px;} .feed div:last-child{border:none;}
 .feed .t{color:var(--dim);margin-right:8px;} .tag{display:inline-block;min-width:74px;font-size:10px;letter-spacing:1px;margin-right:6px;}
 .tag.PRESENCE{color:#6cf;} .tag.DEVICE{color:var(--amber);} .tag.ALERT,.tag.HONEYPOT,.tag.INTERNET{color:var(--warn);} .tag.SYS{color:var(--dim);}
 .mini .v{font-size:14px;} .panel{background:var(--panel);border:1px solid var(--line);padding:10px 12px;margin-bottom:10px;}
 tr.off td{opacity:.45;} tr.off td:last-child{opacity:1;} .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:var(--dim);}
 .dot.on{background:var(--fg);box-shadow:0 0 6px var(--fg);} .dot.idle{background:var(--amber);box-shadow:0 0 6px var(--amber);} .dot.off{background:var(--warn);} .sum{font-size:12px;margin:10px 0 0;}
 .badge{display:inline-block;font-size:9px;padding:0 5px;margin-left:6px;border:1px solid var(--line);border-radius:3px;letter-spacing:1px;vertical-align:middle;}
 .badge.warn{color:var(--amber);border-color:var(--amber);text-shadow:0 0 6px var(--amber);} .badge.lrn{color:var(--dim);} .badge.bad{color:var(--warn);border-color:var(--warn);}
 a.nm{color:inherit;text-decoration:none;border-bottom:1px dotted var(--dim);cursor:pointer;}
 .heat{display:grid;gap:2px;font-size:9px;color:var(--dim);margin:8px 0 14px;} .heat div{min-height:13px;line-height:13px;} .heat .cur{outline:1px solid var(--amber);}
 .modal{position:fixed;inset:0;background:rgba(0,0,0,.78);display:none;align-items:center;justify-content:center;z-index:9;} .modal.show{display:flex;}
 .modal .box{background:var(--panel);border:1px solid var(--line);padding:16px;max-width:820px;width:95%;max-height:90vh;overflow:auto;box-shadow:0 0 24px rgba(0,255,156,.15);}
 .tag.BEHAVIOR{color:#c9f;} .tag.PORTS{color:var(--warn);} .tag.WIFI{color:#6cf;} .tag.SUMMARY{color:var(--dim);}
 .cap{display:inline-block;background:var(--capbg);border:1px solid var(--line);color:var(--fg);padding:1px 6px;margin:1px;font-size:10px;border-radius:3px;}
 :root{--cell:#0a1a14;--capbg:#07221a;--deep:#000;--logfg:#9fe;}
 :root[data-theme=light]{--bg:#f3f6f5;--panel:#fff;--line:#d3dfda;--fg:#00774b;--dim:#5b707a;--warn:#cf2c2c;--amber:#a86400;--cell:#e5ede9;--capbg:#e4f4ec;--deep:#fbfdfc;--logfg:#24434a;}
 :root[data-theme=light] body{background-image:none;} :root[data-theme=light] *{text-shadow:none!important;}
 .log,.feed,input,canvas{background:var(--deep);} .log{color:var(--logfg);}
 button.pill{background:none;cursor:pointer;font-family:inherit;} button.pill:hover{color:var(--fg);border-color:var(--fg);}
 .tw{overflow-x:auto;-webkit-overflow-scrolling:touch;}
 #toasts{position:fixed;right:14px;bottom:14px;display:flex;flex-direction:column;gap:8px;z-index:30;width:min(360px,calc(100vw - 28px));}
 .toast{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--fg);padding:8px 10px;display:flex;gap:8px;align-items:center;box-shadow:0 6px 20px rgba(0,0,0,.45);animation:tin .18s ease-out;}
 .toast.err{border-left-color:var(--warn);} .toast .msg{flex:1;word-break:break-word;} .toast .x{background:none;border:none;color:var(--dim);cursor:pointer;font-size:16px;line-height:1;padding:0 2px;}
 @keyframes tin{from{transform:translateY(8px);opacity:0}to{transform:none;opacity:1}}
 .bulk{display:none;position:sticky;top:0;z-index:5;background:var(--panel);border:1px solid var(--fg);padding:6px 10px;margin-top:8px;align-items:center;gap:6px;flex-wrap:wrap;} .bulk.show{display:flex;}
 th.sort{cursor:pointer;user-select:none;white-space:nowrap;} th.sort:hover{color:var(--fg);} th .arr{color:var(--fg);margin-left:3px;}
 input.ck{width:auto;margin:0;cursor:pointer;accent-color:var(--fg);} tr.sel td{background:rgba(0,255,156,.07);}
 .copy{cursor:copy;} .copy:hover{text-decoration:underline dotted;}
 input.inl{width:160px;padding:3px 5px;}
 button.danger{color:var(--warn);} button.act.danger:hover{background:var(--warn);color:#fff;box-shadow:0 0 10px var(--warn);}
 #rowMenu{position:fixed;display:none;z-index:25;background:var(--panel);border:1px solid var(--line);min-width:160px;box-shadow:0 8px 24px rgba(0,0,0,.5);}
 #rowMenu.show{display:block;} #rowMenu button{display:block;width:100%;text-align:left;background:none;border:none;color:var(--fg);padding:8px 12px;font-family:inherit;font-size:11px;cursor:pointer;letter-spacing:1px;}
 #rowMenu button:hover,#rowMenu button:focus{background:var(--fg);color:var(--bg);outline:none;} #rowMenu button.danger{color:var(--warn);} #rowMenu button.danger:hover{background:var(--warn);color:#fff;} #rowMenu hr{border:none;border-top:1px solid var(--line);margin:3px 0;}
 kbd{border:1px solid var(--line);border-bottom-width:2px;padding:0 5px;border-radius:3px;font-family:inherit;font-size:11px;}
</style></head><body>
<header><h1>&#9741; NETMONITOR PRO<span style="font-size:11px;color:var(--dim)">v18</span></h1>
 <span class="pill" id="pillIp">--</span><span class="pill">netmonitor.local</span><span class="pill" id="pillClk">--:--:--</span>
 <span class="pill" id="pillMute" style="display:none;color:var(--amber);border-color:var(--amber);cursor:pointer" onclick="mute(0)" title="Click to unmute">&#128263; alerts muted</span>
 <span style="flex:1"></span><button class="pill" id="thBtn" onclick="cycleTheme()" title="Theme (T)">theme</button><button class="pill" onclick="showHelp()" title="Keyboard shortcuts (?)">?</button></header>
<div id="banner"></div>
<nav>
 <button class="active" data-tab="dash" onclick="tab('dash',this)">Dashboard</button>
 <button data-tab="dev" onclick="tab('dev',this)">Devices</button>
 <button data-tab="wifi" onclick="tab('wifi',this)">WiFi</button>
 <button data-tab="rogue" onclick="tab('rogue',this)">Security</button>
 <button data-tab="svc" onclick="tab('svc',this)">Services</button>
 <button data-tab="hp" onclick="tab('hp',this)">Honeypot</button>
 <button data-tab="events" onclick="tab('events',this)">Events</button>
 <button data-tab="sys" onclick="tab('sys',this)">System</button>
</nav>
<main>
 <section class="tab show" id="dash">
  <div class="hero">
   <div class="card" id="cNet"><div class="k">Internet</div><div class="v" id="dNet">--</div><div class="sub" id="dNetSub">checked every 30s</div></div>
   <div class="card"><div class="k">Devices online</div><div class="v" id="dDev">--</div><div class="sub" id="dDevSub">--</div></div>
   <div class="card"><div class="k">Who's home</div><div class="v" id="dHome">--</div><div class="sub" id="dHomeSub">press WATCH on a device</div></div>
   <div class="card" id="cUnk" style="cursor:pointer" onclick="showUnknown()" title="Show devices you haven't approved"><div class="k">Unknown devices</div><div class="v" id="dUnk">--</div><div class="sub" id="dUnkSub">devices you haven't approved</div></div>
   <div class="card" id="cSec" style="cursor:pointer" onclick="tab('rogue')" title="Open the security check"><div class="k">Security</div><div class="v" id="dSec">--</div><div class="sub" id="dSecSub">score out of 100</div></div>
   <div class="card" id="cAlert"><div class="k">Alerts</div><div class="v" id="dAlert">none</div><div class="sub" id="dAlertSub">ARP / rogue AP / honeypot</div></div>
  </div>
  <h2>Internet &middot; last 24 h <span id="netLine" style="color:var(--dim);text-transform:none;letter-spacing:0"></span></h2>
  <div class="panel" style="margin-bottom:18px"><canvas id="cNet24" width="1152" height="90" style="height:90px;cursor:crosshair" aria-label="Internet latency and failed checks, last 24 hours"></canvas>
   <div class="hint" style="display:flex;justify-content:space-between;gap:8px"><span>-24 h</span><span id="netHover">bar height = latency, red = failed checks. Hover for details.</span><span>now</span></div>
   <div id="netOut" class="hint"></div></div>
  <h2>People &amp; watched devices</h2>
  <div class="people" id="people"><div class="hint">No watched devices yet. Go to Devices and press WATCH on your phones.</div></div>
  <h2>Recent activity</h2>
  <div class="feed" id="feed"><div class="hint">loading...</div></div>
  <h2>Network</h2>
  <div class="grid mini">
   <div class="card"><div class="k">SSID</div><div class="v" id="dSsid">--</div></div>
   <div class="card"><div class="k">Signal</div><div class="v" id="dRssi">--</div></div>
   <div class="card"><div class="k">Channel</div><div class="v" id="dCh">--</div></div>
   <div class="card"><div class="k">IP</div><div class="v" id="dIp">--</div></div>
   <div class="card"><div class="k">Gateway</div><div class="v" id="dGw">--</div></div>
   <div class="card"><div class="k">Subnet</div><div class="v" id="dMask">--</div></div>
   <div class="card"><div class="k">DNS</div><div class="v" id="dDns">--</div></div>
   <div class="card"><div class="k">Router BSSID</div><div class="v" id="dBssid">--</div></div>
   <div class="card"><div class="k">My MAC</div><div class="v" id="dMac">--</div></div>
   <div class="card"><div class="k">Uptime</div><div class="v" id="dUp">--</div></div>
   <div class="card"><div class="k">Free RAM</div><div class="v" id="dHeap">--</div></div>
   <div class="card"><div class="k">Honeypot hits</div><div class="v" id="dHp">--</div></div>
   <div class="card"><div class="k">Services up</div><div class="v" id="dSvc">--</div></div>
  </div>
  <h2>Signal (RSSI)</h2><canvas id="cRssi" width="600" height="50"></canvas>
 </section>

 <section class="tab" id="dev">
  <h2>LAN Device Inventory</h2>
  <div class="panel">
   First:<input id="dStart" value="1" style="width:55px"> Last:<input id="dEnd" value="254" style="width:55px">
   <button class="act" id="btnScan" onclick="devScan()">Scan Network</button><button class="act" onclick="discover()" title="Ask TVs, speakers, printers... for their names (mDNS + UPnP). Also runs after every scan.">Find names</button><button class="act danger" onclick="devForget()">Forget All</button><a href="/download/devices.csv" target="_blank"><button class="act">Export CSV</button></a>
   <div class="hint">Last scanned: <span id="devUpdated">never</span> <span id="devStat"></span></div>
  </div>
  <div class="panel">
   <div class="hint">Auto-watch: sweep every <input id="aMin" value="0" style="width:45px"> min (0=off), range .<input id="aStart" value="1" style="width:45px">-.<input id="aEnd" value="254" style="width:45px"> <button class="act sm" onclick="autoSet()">Apply</button> <span id="aState"></span></div>
   <div class="hint">Presence: a device counts as offline/away after <input id="awayMin" value="15" style="width:45px"> min unseen <button class="act sm" onclick="setAway()">Set</button>. Not seen in the last sweeps = <span class="new">idle</span> (amber), not seen for this long = <span class="down">offline</span> (red). WATCH a device to get Telegram LEFT/ARRIVED alerts. <span id="presWarn" class="down"></span></div>
   <div class="hint">Behavior: every device learns its normal hours for 7 days, then unusual activity is flagged. Open ports are re-checked every 6 h. Click a device name to see its weekly pattern.</div>
   <div class="hint">Auto-fingerprint on scan: <button class="act sm" onclick="setProbe(1)">ON</button><button class="act sm" onclick="setProbe(0)">OFF</button> <span id="probeState"></span></div>
  </div>
  <div id="whoHome" class="hint"></div>
  <div style="display:flex;gap:14px;align-items:center;flex-wrap:wrap">Filter: <input id="devFilter" placeholder="search ip, mac, name..." title="Shortcut: /" style="width:240px" oninput="store('filter',this.value);renderDev(lastDevices)">
   <label class="hint"><input type="checkbox" id="hideOff" style="width:auto" onchange="store('hideOff',this.checked?1:0);renderDev(lastDevices)"> hide offline</label>
   <label class="hint"><input type="checkbox" id="onlyUnk" style="width:auto" onchange="renderDev(lastDevices)"> unknown only</label><span id="devSum" class="sum"></span></div>
  <div class="bulk" id="bulk"><b id="bulkN">0</b> selected <button class="act sm" onclick="approveDevs(Array.from(sel),1)">Approve</button><button class="act sm" onclick="bulkWatch(1)">Watch</button><button class="act sm" onclick="bulkWatch(0)">Unwatch</button><button class="act sm danger" onclick="forgetDevs(Array.from(sel))">Forget</button><button class="act sm" onclick="selClear()">Clear selection</button></div>
  <div class="tw"><table id="devTbl"><thead><tr><th><input type="checkbox" class="ck" id="selAll" title="Select all shown" onclick="selAllShown(this.checked)"></th><th class="sort" data-k="name" onclick="sortBy('name')">Name</th><th class="sort" data-k="ip" onclick="sortBy('ip')">IP</th><th class="sort" data-k="mac" onclick="sortBy('mac')">MAC</th><th class="sort" data-k="vendor" onclick="sortBy('vendor')">Vendor</th><th class="sort" data-k="status" onclick="sortBy('status')">Status</th><th>Capabilities</th><th></th></tr></thead><tbody></tbody></table></div>
 </section>

 <section class="tab" id="wifi">
  <h2>WiFi / Channel Analyzer</h2>
  <button class="act" onclick="wifiScan()">Scan Networks</button>
  <div id="chGraph"></div>
  <div class="tw"><table id="apTbl"><thead><tr><th>SSID</th><th>Ch</th><th>RSSI</th><th>Sec</th><th>Vendor</th><th>BSSID</th></tr></thead><tbody></tbody></table></div>
  <h2 style="margin-top:24px">Wi-Fi Environment Log</h2>
  <div class="panel"><div class="hint">Listens to the air every <input id="envMin" value="10" style="width:45px"> min (0 = off) <button class="act sm" onclick="envSet()">Set</button>
   and remembers every network around you: new ones, ones that disappear, channel crowding per hour, and evil twins of your own network.
   2.4 GHz only (the ESP8266 can't hear 5 GHz).</div><div id="envBest" class="hint"></div></div>
  <h2>Channel crowding by hour of day</h2><div class="hint">Brighter = more networks on that channel at that hour (learned over time).</div><div id="envHeat"></div>
  <h2>Networks around you <span id="envCount" style="color:var(--dim)"></span></h2>
  <div class="tw"><table id="envTbl"><thead><tr><th>SSID</th><th>Ch</th><th>Signal</th><th>Sec</th><th>Vendor</th><th>First seen</th><th>Last seen</th><th></th></tr></thead><tbody></tbody></table></div>
 </section>

 <section class="tab" id="rogue">
  <h2>Security check <span id="secHead" style="color:var(--dim);text-transform:none;letter-spacing:0"></span></h2>
  <div class="panel" style="display:flex;gap:18px;align-items:flex-start;flex-wrap:wrap">
   <div style="min-width:120px;text-align:center"><div id="secScore" style="font-size:44px;line-height:1">--</div><div class="hint" id="secGrade">score / 100</div><button class="act sm" onclick="secLoad(1)">Re-check</button></div>
   <div id="secList" style="flex:1;min-width:240px"><div class="hint">loading...</div></div></div>
  <h2 style="margin-top:22px">Rogue AP / Evil-Twin Detector</h2>
  <div>Baseline: <b id="homeInfo">--</b> <button class="act" onclick="setHome()">Set current</button></div>
  <button class="act" onclick="rogueScan()">Scan for Impostors</button><div id="rogueOut"></div>
  <h2 style="margin-top:22px">ARP / MITM Watch</h2>
  <div class="hint">Watches the ARP table for man-in-the-middle signs: the gateway's MAC changing, or one IP answered by two MACs. Checked on every device scan.</div>
  <div>Gateway MAC baseline: <b id="arpGw">--</b> <button class="act sm" onclick="arpReset()">Reset baseline</button></div>
  <div id="arpStatus" style="margin-top:8px"></div>
 </section>

 <section class="tab" id="svc">
  <h2>Service / Uptime Monitor</h2>
  Host:<input id="sHost" placeholder="192.168.1.1" onkeydown="if(event.key==='Enter')svcAdd()"> Port:<input id="sPort" value="80" style="width:65px" onkeydown="if(event.key==='Enter')svcAdd()">
  <button class="act" onclick="svcAdd()">Add</button><button class="act danger" onclick="svcClear()">Clear all</button>
  <div class="tw"><table id="svcTbl"><thead><tr><th>Host</th><th>Port</th><th>Status</th><th>Latency</th><th></th></tr></thead><tbody></tbody></table></div>
 </section>

 <section class="tab" id="hp">
  <h2>Honeypot</h2>
  Port:<input id="hpPort" value="2323" style="width:75px">
  <button class="act" onclick="hpSet('on')">Start</button><button class="act" onclick="hpSet('off')">Stop</button><span id="hpState">--</span>
  <div class="hint">Probes are logged in the Events tab.</div>
 </section>

 <section class="tab" id="events">
  <h2>Event Log</h2>
  <button class="act" onclick="loadEvents()">Refresh</button><a href="/download/log" target="_blank"><button class="act">Download Log</button></a><button class="act danger" onclick="clearLog()">Clear</button>
  <div class="log" id="evOut"></div>
 </section>

 <section class="tab" id="sys">
  <h2>System</h2>
  <div class="card" style="margin-bottom:12px"><div class="k">OLED Text</div><input id="oledTxt" style="width:60%"><button class="act" onclick="oledSend()">Send</button></div>
  <div class="card" style="margin-bottom:12px"><div class="k">LED</div><br><button class="act" onclick="led('on')">On</button><button class="act" onclick="led('off')">Off</button></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Clock UTC offset (hrs)</div><br><input id="tz" value="0" style="width:60px"><button class="act" onclick="setTz()">Apply</button></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Daily Telegram summary <span id="sumState" style="color:var(--dim)"></span></div>
   <div class="hint">One message a day: new devices, who was home and for how long, unusual activity, port changes, Wi-Fi news and honeypot hits.</div>
   Send at <input id="sumHour" value="8" style="width:45px">:00 <button class="act" onclick="sumSet(1)">Enable &amp; Save</button><button class="act" onclick="sumSet(0)">Disable</button><button class="act" onclick="sumPrev()">Preview</button><button class="act" onclick="sumSend()">Send now</button>
   <div class="hint">"Send now" sends the summary so far and starts a new 24 h period.</div>
   <div class="log" id="sumOut" style="height:auto;max-height:300px;display:none"></div></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Router Link (device names) <span id="rlinkState" style="color:var(--dim)"></span></div>
   <div class="hint">Pulls real device names from your router's lease endpoint and fills the Name column. Fetched on each scan.</div>
   Host:<input id="rlHost" value="192.168.1.1" style="width:120px"> Port:<input id="rlPort" value="8080" style="width:60px"> Path:<input id="rlPath" value="/cgi-bin/leases" style="width:140px"><br>
   <button class="act" onclick="rlinkSave(1)">Enable &amp; Save</button><button class="act" onclick="rlinkSave(0)">Disable</button></div>
  <div class="card" style="margin-bottom:12px"><div class="k">MQTT / Home Assistant <span id="mqttState" style="color:var(--dim)"></span></div>
   <div class="hint">Publishes device counts, RSSI, internet + ARP status to your broker, with Home Assistant auto-discovery.</div>
   Broker:<input id="mqHost" placeholder="192.168.1.x" style="width:140px"> Port:<input id="mqPort" value="1883" style="width:60px"><br>
   User:<input id="mqUser" style="width:120px"> Pass:<input id="mqPass" type="password" style="width:120px"> Topic:<input id="mqPfx" value="netmonitor" style="width:120px"><br>
   <button class="act" onclick="mqttSave(1)">Enable &amp; Save</button><button class="act" onclick="mqttSave(0)">Disable</button></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Telegram Alerts</div>
   <div class="hint">Bot token from @BotFather, chat id from @userinfobot. Saving sends a test message.</div>
   Token:<input id="tgTok" style="width:60%" placeholder="123456789:AAhd..."><br>
   Chat ID:<input id="tgChat" style="width:30%" placeholder="87654321"><button class="act" onclick="tgSave()">Save &amp; Test</button>
   <div class="hint" style="margin-top:10px">Bot commands <b id="tgCmdState">--</b> <button class="act sm" onclick="tgCmd(1)">On</button><button class="act sm" onclick="tgCmd(0)">Off</button>
    &middot; message your bot <kbd>/help</kbd>: /status, /who, /unknown, /approve, /scan, /net, /mute, /unmute. Only your chat id is obeyed.</div>
   <div class="hint">Routine alerts <b id="muteState">--</b> <button class="act sm" onclick="mute(60)">Mute 1 h</button><button class="act sm" onclick="mute(480)">Mute 8 h</button><button class="act sm" onclick="mute(0)">Unmute</button>
    &middot; ARP spoofing, evil twin and honeypot alerts always come through.</div></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Schedules <span id="schedCount" style="color:var(--dim)"></span></div>
   <div class="hint">Do something automatically on the days you pick (device clock, see the UTC offset above).</div>
   <div class="tw"><table id="schedTbl"><thead><tr><th>On</th><th>When</th><th>What</th><th>Next</th><th></th></tr></thead><tbody></tbody></table></div>
   <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:10px">
    <input type="time" id="schTime" value="07:00" style="width:110px" aria-label="Time">
    <select id="schAct" onchange="schForm()" aria-label="Action"><option value="1">Wake a device</option><option value="2">Scan the network</option><option value="3">Send the summary</option><option value="4">Mute alerts</option></select>
    <select id="schMac" aria-label="Device to wake"></select><span id="schMuteW" class="hint">for <input id="schArg" value="60" style="width:55px"> min</span>
    <button class="act" onclick="schAdd()">Add</button></div>
   <div id="schDays" style="margin-top:6px"></div></div>
  <div class="card"><div class="k">Device</div><br><button class="act" onclick="reboot()">Reboot</button><div class="hint">OTA: pick the "netmonitor" network port in Arduino IDE to update over WiFi.</div></div>
 </section>
 <div class="log" id="console"></div>
</main>
<div class="modal" id="bModal" onclick="if(event.target===this)this.classList.remove('show')"><div class="box">
 <h2 id="bTitle">Weekly pattern</h2><div id="bBody"></div>
 <button class="act" onclick="document.getElementById('bModal').classList.remove('show')">Close</button></div></div>
<div id="toasts" aria-live="polite"></div>
<div id="rowMenu" role="menu"></div>
<script>
let rssiHist=[];
function log(m,kind){let c=document.getElementById('console');c.innerHTML+='<span style="color:#466">['+new Date().toLocaleTimeString()+']</span> '+m+'<br>';c.scrollTop=c.scrollHeight;if(kind!=='quiet')toast(m.replace(/<[^>]*>/g,''),{err:kind==='err'});}
function store(k,v){try{if(v===undefined)return localStorage.getItem('nm.'+k);localStorage.setItem('nm.'+k,v);}catch(e){return null;}}
// Anything that changes state is POSTed with the X-NM header (the server refuses it otherwise); the query string becomes the form body
function actJ(u){let i=u.indexOf('?');return fetch(i<0?u:u.slice(0,i),{method:'POST',headers:{'X-NM':'1','Content-Type':'application/x-www-form-urlencoded'},body:i<0?'':u.slice(i+1)}).then(r=>{if(!r.ok)throw new Error('HTTP '+r.status);return r.json();});}
function postJ(u,data){return fetch(u,{method:'POST',headers:{'X-NM':'1'},body:new URLSearchParams(data),keepalive:true}).then(r=>{if(!r.ok)throw new Error('HTTP '+r.status);return r.json();});}
function toast(m,o){o=o||{};let w=document.getElementById('toasts'),t=document.createElement('div');t.className='toast'+(o.err?' err':'');
 let sp=document.createElement('span');sp.className='msg';sp.textContent=m;t.appendChild(sp);let close=()=>{if(t.parentNode)t.remove();};
 if(o.undo){let b=document.createElement('button');b.className='act sm';b.textContent='Undo';b.onclick=()=>{o.undo();close();};t.appendChild(b);}
 let x=document.createElement('button');x.className='x';x.title='Dismiss';x.innerHTML='&times;';x.onclick=close;t.appendChild(x);
 w.appendChild(t);while(w.children.length>4)w.firstChild.remove();setTimeout(close,o.ms||(o.undo?6000:3500));return t;}
// Deletes wait 6 s so they can be undone; anything still pending is sent when the page closes.
let pending=[];
function later(msg,apply,undo){let p={done:false},tm;p.run=()=>{if(p.done)return;p.done=true;clearTimeout(tm);pending=pending.filter(x=>x!==p);apply();};pending.push(p);tm=setTimeout(p.run,6000);
 toast(msg,{ms:6000,undo:()=>{if(p.done)return;p.done=true;clearTimeout(tm);pending=pending.filter(x=>x!==p);undo();toast('Restored');}});}
window.addEventListener('pagehide',()=>pending.slice().forEach(p=>p.run()));
function copy(t){let ok=()=>toast('Copied '+t);let fb=()=>{let a=document.createElement('textarea');a.value=t;a.style.position='fixed';a.style.opacity='0';document.body.appendChild(a);a.select();try{document.execCommand('copy');ok();}catch(e){toast('Copy failed',{err:1});}a.remove();};
 if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(t).then(ok,fb);else fb();}
const THEMES=['dark','light','auto'];
function applyTheme(t){setTimeout(()=>netDraw(),0);let eff=t==='auto'?(window.matchMedia&&matchMedia('(prefers-color-scheme: light)').matches?'light':'dark'):t;document.documentElement.setAttribute('data-theme',eff);let b=document.getElementById('thBtn');if(b)b.textContent=(eff==='light'?'\u2600 ':'\u263E ')+t;}
function cycleTheme(){let t=THEMES[(THEMES.indexOf(store('theme')||'dark')+1)%THEMES.length];store('theme',t);applyTheme(t);toast('Theme: '+t);}
applyTheme(store('theme')||'dark');
if(window.matchMedia)matchMedia('(prefers-color-scheme: light)').addEventListener('change',()=>applyTheme(store('theme')||'dark'));
function fgCol(){return getComputedStyle(document.documentElement).getPropertyValue('--fg').trim()||'#00ff9c';}
// Row action menu (one floating menu so it is never clipped by a scrolling table)
function closeMenu(){let m=document.getElementById('rowMenu');m.classList.remove('show');m.innerHTML='';}
function openMenu(ev,items){ev.stopPropagation();let m=document.getElementById('rowMenu');if(m.classList.contains('show')&&m.dataset.for===ev.currentTarget.dataset.id){closeMenu();return;}
 m.innerHTML='';m.dataset.for=ev.currentTarget.dataset.id||'';items.forEach(it=>{if(it==='-'){m.appendChild(document.createElement('hr'));return;}let b=document.createElement('button');b.textContent=it[0];if(it[2])b.className='danger';b.setAttribute('role','menuitem');b.onclick=()=>{closeMenu();it[1]();};m.appendChild(b);});
 m.classList.add('show');let r=ev.currentTarget.getBoundingClientRect(),mw=m.offsetWidth,mh=m.offsetHeight;
 m.style.left=Math.max(8,Math.min(r.right-mw,innerWidth-mw-8))+'px';m.style.top=(r.bottom+mh+8>innerHeight?Math.max(8,r.top-mh-4):r.bottom+4)+'px';m.firstChild.focus();}
document.addEventListener('click',e=>{if(!e.target.closest('#rowMenu'))closeMenu();});
window.addEventListener('scroll',closeMenu,true);window.addEventListener('resize',closeMenu);
// Keyboard shortcuts
const TABS=['dash','dev','wifi','rogue','svc','hp','events','sys'];
function showHelp(){document.getElementById('bTitle').textContent='Keyboard shortcuts';
 let k=[['1 - 8','Switch tab'],['/','Search devices'],['R','Refresh this tab'],['T','Theme: dark / light / auto'],['Esc','Close menu or dialog'],['?','This help']];
 document.getElementById('bBody').innerHTML='<table>'+k.map(x=>'<tr><td style="width:90px"><kbd>'+x[0]+'</kbd></td><td>'+x[1]+'</td></tr>').join('')+'</table><div class="hint">Tip: tick devices to watch, unwatch or forget several at once. Click an IP or MAC to copy it.</div>';
 document.getElementById('bModal').classList.add('show');}
function refreshTab(){if(curTab==='dash')netLoad();if(curTab==='rogue')secLoad();if(curTab==='dev')devList();else if(curTab==='wifi')envLoad();else if(curTab==='events')loadEvents();else if(curTab==='svc')svcList();else{refresh();feed();}toast('Refreshed');}
document.addEventListener('keydown',e=>{if(e.key==='Escape'){closeMenu();document.querySelectorAll('.modal.show').forEach(m=>m.classList.remove('show'));return;}
 let t=e.target;if(e.ctrlKey||e.metaKey||e.altKey||(t&&(t.tagName==='INPUT'||t.tagName==='TEXTAREA'||t.tagName==='SELECT'||t.isContentEditable)))return;
 if(e.key>='1'&&e.key<='8'){e.preventDefault();tab(TABS[+e.key-1]);}
 else if(e.key==='/'){e.preventDefault();tab('dev');setTimeout(()=>{let f=document.getElementById('devFilter');f.focus();f.select();},0);}
 else if(e.key==='r'||e.key==='R'){e.preventDefault();refreshTab();}
 else if(e.key==='t'||e.key==='T'){e.preventDefault();cycleTheme();}
 else if(e.key==='?'){e.preventDefault();showHelp();}});
let curTab='dash';
function showTab(id){let el=document.getElementById(id);if(!el)return;curTab=id;document.querySelectorAll('.tab').forEach(t=>t.classList.remove('show'));el.classList.add('show');document.querySelectorAll('nav button').forEach(x=>x.classList.remove('active'));let btn=document.querySelector('nav button[data-tab="'+id+'"]');if(btn)btn.classList.add('active');if(id==='events')loadEvents();if(id==='dev')devList();if(id==='wifi')envLoad();if(id==='rogue')secLoad();if(id==='sys'){schForm();schLoad();}}
function tab(id,b){if(location.hash!=='#'+id)location.hash=id;else showTab(id);}
window.addEventListener('hashchange',()=>showTab((location.hash||'#dash').slice(1)));
function getJ(u){return fetch(u).then(r=>r.json());}
function seen(ts){if(!ts||ts<100000)return '-';let d=new Date(ts*1000);return d.toLocaleTimeString();}
function spark(cid,arr,col){let c=document.getElementById(cid);if(!c)return;let x=c.getContext('2d'),w=c.width,h=c.height;x.clearRect(0,0,w,h);if(arr.length<2)return;let mx=Math.max.apply(null,arr),mn=Math.min.apply(null,arr);if(mx===mn){mx++;mn--;}x.strokeStyle=col;x.lineWidth=2;x.shadowColor=col;x.shadowBlur=6;x.beginPath();arr.forEach((v,i)=>{let px=i/(arr.length-1)*w,py=h-((v-mn)/(mx-mn))*(h-6)-3;i?x.lineTo(px,py):x.moveTo(px,py);});x.stroke();}

let lastNet=null,houseSince=0;
function fmtDur(s){if(s<60)return s+' s';if(s<3600)return Math.round(s/60)+' min';return Math.floor(s/3600)+' h '+Math.round(s%3600/60)+' min';}
function netLoad(){return getJ('/api/net').then(n=>{lastNet=n;netDraw();}).catch(()=>{});}
function netDraw(){let n=lastNet,c=document.getElementById('cNet24');if(!n||!c)return;let x=c.getContext('2d'),w=c.width,h=c.height,cs=getComputedStyle(document.documentElement);
 let fg=cs.getPropertyValue('--fg').trim()||'#00ff9c',warn=cs.getPropertyValue('--warn').trim()||'#ff4d4d',bw=w/n.b.length;x.clearRect(0,0,w,h);
 let oks=n.b.filter(b=>b[1]).map(b=>b[0]).sort((a,b)=>a-b),mx=Math.max(40,(oks.length?oks[Math.floor(oks.length*.95)]:0)*1.25);   // scale to the 95th percentile so one spike doesn't flatten the rest
 n.b.forEach((b,i)=>{let ms=b[0],ok=b[1],cnt=b[2],X=i*bw;if(!cnt)return;
  if(ok){let bh=Math.max(2,Math.min(1,ms/mx)*(h-4));x.globalAlpha=.85;x.fillStyle=fg;x.fillRect(X,h-bh,Math.max(1,bw-.5),bh);}
  if(ok<cnt){x.globalAlpha=.35+.65*(cnt-ok)/cnt;x.fillStyle=warn;x.fillRect(X,0,Math.max(1,bw-.5),h*(cnt-ok)/cnt);}});
 x.globalAlpha=1;
 document.getElementById('netLine').textContent=n.line?'\u00b7 '+n.line:'';
 let ds=document.getElementById('dNetSub');if(ds)ds.textContent=(n.last>=0?n.last+' ms':'-')+(n.up>=0?' \u00b7 '+(n.up/10).toFixed(1)+'% up in 24 h':' \u00b7 checked every 30 s');
 let o=n.out.map(a=>new Date(a[0]*1000).toLocaleString([],{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'})+' ('+fmtDur(a[1])+')');
 document.getElementById('netOut').innerHTML=(n.downSince?'<span class="down">DOWN since '+new Date(n.downSince*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})+'</span> &middot; ':'')+(o.length?'Recent outages: '+o.join(' &middot; '):'No outages recorded.');}
function netHover(e){let n=lastNet,c=e.currentTarget;if(!n)return;let i=Math.min(n.b.length-1,Math.max(0,Math.floor(e.offsetX/c.clientWidth*n.b.length))),b=n.b[i];
 let t=new Date((n.p-(n.b.length-1)+i)*n.len*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});
 document.getElementById('netHover').textContent=t+' \u00b7 '+(b[2]?((b[1]?b[0]+' ms avg':'no answer')+' \u00b7 '+(b[2]-b[1])+' of '+b[2]+' checks failed'):'no data');}
function refresh(){getJ('/api/status?v='+curTab).then(d=>{
 document.getElementById('pillIp').textContent=d.ip;document.getElementById('pillClk').textContent=d.time;
 document.getElementById('dSsid').textContent=d.ssid;document.getElementById('dIp').textContent=d.ip;
 document.getElementById('dRssi').textContent=d.rssi+' dBm';document.getElementById('dCh').textContent=d.channel;
 document.getElementById('dGw').textContent=d.gw;document.getElementById('dMask').textContent=d.mask;document.getElementById('dDns').textContent=d.dns;document.getElementById('dBssid').textContent=d.bssid;document.getElementById('dMac').textContent=d.mac;
 document.getElementById('dDev').textContent=d.devOnline+' / '+d.devCount;document.getElementById('dDevSub').textContent=(d.devIdle?d.devIdle+' idle \u00b7 ':'')+(d.devCount-d.devOnline-(d.devIdle||0))+' offline'+(d.autoMin>0?' \u00b7 auto-scan every '+d.autoMin+' min':' \u00b7 auto-scan OFF');
 document.getElementById('dUp').textContent=d.uptime;
 let mu=d.muteUntil||0,muted=mu*1000>Date.now(),pm=document.getElementById('pillMute');pm.style.display=muted?'':'none';if(muted)pm.title='Until '+new Date(mu*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})+'. Click to unmute.';
 document.getElementById('muteState').textContent=muted?('muted until '+new Date(mu*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})):'on';document.getElementById('tgCmdState').textContent=d.tgCmd?'ON':'OFF';
 let sc=d.secScore;if(sc>=0){let ds=document.getElementById('dSec');ds.textContent=sc;document.getElementById('dSecSub').textContent=d.secIssues?(d.secIssues+' thing'+(d.secIssues>1?'s':'')+' to fix - click to see'):'nothing to fix';document.getElementById('cSec').className='card'+(sc<60?' bad':sc<90?' warn':'');}
 houseSince=d.house===0?d.houseSince:0;
 let un=d.devUnknown||0;document.getElementById('dUnk').textContent=un;document.getElementById('dUnkSub').textContent=un?'not approved yet - click to review':'every device is approved';document.getElementById('cUnk').className='card'+(un?' warn':'');
 let ca=document.getElementById('cAlert'),al=d.arpAlert?('ARP: '+d.arpMsg):(d.alarm?d.lastAlert:'');document.getElementById('dAlert').textContent=al?'ALERT':'none';document.getElementById('dAlertSub').textContent=al||'ARP / rogue AP / honeypot';ca.className='card'+(al?' bad':'');document.getElementById('dHeap').textContent=(d.heap/1024).toFixed(1)+' KB';
 document.getElementById('dHp').textContent=d.hpHits;
 document.getElementById('dSvc').textContent=d.svcUp+'/'+d.svcTotal;
 document.getElementById('hpState').textContent=d.hpEnabled?('RUNNING :'+d.hpPort):'stopped';
 document.getElementById('homeInfo').textContent=d.homeSsid?(d.homeSsid+' / '+d.homeBssid):'(not set)';
 let du=document.getElementById('devUpdated');if(du)du.textContent=d.lastScan>100000?new Date(d.lastScan*1000).toLocaleString():'never';
 let as=document.getElementById('aState');if(as&&as.textContent===''){as.textContent=d.autoMin>0?('ON - every '+d.autoMin+' min'):'off';document.getElementById('aMin').value=d.autoMin;}
 let dn=document.getElementById('dNet');if(dn){dn.textContent=d.netUp?'UP':'DOWN';document.getElementById('cNet').className='card'+(d.netUp?'':' bad');}
 let ss=document.getElementById('sumState');if(ss&&ss.textContent===''){ss.textContent=d.sumOn?('(on, '+d.sumHour+':00)'):'(off)';document.getElementById('sumHour').value=d.sumHour;document.getElementById('envMin').value=d.envMin;}
 let ps=document.getElementById('probeState');if(ps&&ps.textContent==='')ps.textContent=d.autoProbe?'ON':'OFF';
 let ag=document.getElementById('arpGw');if(ag)ag.textContent=d.gwMac||'(not set)';
 let ast=document.getElementById('arpStatus');if(ast)ast.innerHTML=d.arpAlert?('<span class="alert">&#9888; ALERT: '+d.arpMsg+'</span>'):'<span class="ok">&#10003; No ARP anomalies</span>';
 let ms=document.getElementById('mqttState');if(ms)ms.textContent=d.mqttEn?(d.mqttOn?'(connected)':'(enabled, connecting...)'):'(off)';
 let rl=document.getElementById('rlinkState');if(rl)rl.textContent=d.rLink?'(on)':'(off)';
 let b=document.getElementById('banner');if(d.alarm){b.style.display='block';b.textContent='\u26A0 '+d.lastAlert;}else b.style.display='none';
 rssiHist.push(d.rssi);if(rssiHist.length>60)rssiHist.shift();spark('cRssi',rssiHist,fgCol());document.title=(d.alarm||d.arpAlert?'\u26A0 ':'')+'NetMonitor PRO';

}).catch(()=>{});}

function busy(id,on,txt){let b=document.getElementById(id);if(!b)return;if(on){b.dataset.t=b.textContent;b.textContent=txt;b.disabled=true;b.style.opacity=.6;}else{b.textContent=b.dataset.t||b.textContent;b.disabled=false;b.style.opacity='';}}
function devScan(){let s=document.getElementById('dStart').value,e=document.getElementById('dEnd').value;document.getElementById('devStat').textContent='Scanning .'+s+'-.'+e+' (ARP sweep)...';log('Device scan...','quiet');busy('btnScan',1,'Scanning...');actJ('/api/devscan?start='+s+'&end='+e).finally(()=>busy('btnScan',0)).then(d=>{document.getElementById('devStat').textContent=' \u00b7 found '+d.devices.length+' device(s), resolving names...';renderDev(d.devices);presHdr(d);log('Scan done: '+d.devices.length+' devices. Resolving names...');let n=0;let t=setInterval(()=>{devList();if(++n>=15)clearInterval(t);},4000);});}
function devList(){return getJ('/api/devlist').then(d=>{renderDev(d.devices);presHdr(d);people(d.devices);return d;});}
function esc(t){return String(t).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c]);}
function nmOf(x){return x.name||x.disc||x.host||x.ip;}
function people(ds){let w=ds.filter(x=>x.watch),el=document.getElementById('people');
 let home=w.filter(x=>x.online||x.idle);document.getElementById('dHome').textContent=w.length?(home.length+' / '+w.length):'--';
 document.getElementById('dHomeSub').textContent=w.length?(home.length?home.map(nmOf).join(', '):'house empty'+(houseSince>100000?' since '+new Date(houseSince*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}):'')):'press WATCH on a device';
 if(!w.length){el.innerHTML='<div class="hint">No watched devices yet. Go to Devices and press WATCH on your phones.</div>';return;}
 el.innerHTML=w.map(x=>'<div class="person'+(x.online||x.idle?'':' away')+'"><div class="n">'+esc(nmOf(x))+'</div><div class="s">'+(x.idle?('&#9679; HOME <span class="new">(idle, seen '+agoStr(x.last)+')</span>'):x.online?('&#9679; HOME'+(x.since>100000?' since '+seen(x.since):'')):('&#9675; AWAY \u00b7 last seen '+agoStr(x.last)))+'</div><div class="hint">'+x.ip+'</div></div>').join('');}
function feed(){getJ('/api/events').then(d=>{let el=document.getElementById('feed');if(!d.events.length){el.innerHTML='<div class="hint">(no events yet)</div>';return;}
 el.innerHTML=d.events.slice(0,12).map(e=>{let p=e.split('|');return '<div><span class="t">'+esc(p[0])+'</span><span class="tag '+esc(p[1]||'')+'">'+esc(p[1]||'')+'</span>'+esc(p.slice(2).join('|'))+'</div>';}).join('');});}
function behav(mac){getJ('/api/behav?mac='+encodeURIComponent(mac)).then(b=>{let d=lastDevices.find(x=>x.mac===mac)||{mac:mac,ip:''};
 document.getElementById('bTitle').textContent='Weekly pattern: '+nmOf(d);
 let days=['Sun','Mon','Tue','Wed','Thu','Fri','Sat'],order=[1,2,3,4,5,6,0],col=['var(--cell)','rgba(0,255,156,.22)','rgba(0,255,156,.5)','rgba(0,255,156,.9)'];
 let h='<div class="hint">'+(b.learn>0?('Still learning: '+b.learn+' day(s) to go. Unusual-activity alerts start after 7 days.'):('Learned. Brighter = more reliably online in that hour. Coming online in a dark area, or an always-on device going offline, is flagged.'+(b.aon>=150?' This device counts as <b>always on</b>.':'')))+'</div>';
 h+='<div class="heat" style="grid-template-columns:34px repeat(24,1fr)"><div></div>';for(let i=0;i<24;i++)h+='<div style="text-align:center">'+(i%3?'':i)+'</div>';
 order.forEach(dw=>{h+='<div>'+days[dw]+'</div>';for(let hr=0;hr<24;hr++){let sl=dw*24+hr,v=0;if(b.v){let by=parseInt(b.v.substr((sl>>2)*2,2),16);v=(by>>((sl&3)*2))&3;}
  h+='<div class="'+(sl===b.slot?'cur':'')+'" style="background:'+col[v]+'" title="'+days[dw]+' '+hr+':00 score '+v+'/3"></div>';}});
 h+='</div><div class="hint">Outlined cell = now. '+esc(d.ip||'')+' &middot; '+esc(d.vendor||'')+'</div>';
 h+='<h2 style="margin-top:12px">Open ports</h2>'+(capChips(d.caps,d.ports)||'<span class="dim">none found</span>')+'<div class="hint">'+(b.probed>100000?('Last checked '+agoStr(b.probed)+', re-checked every 6 h. New ports trigger an alert.'):'Not checked since boot yet.')+'</div>';
 document.getElementById('bBody').innerHTML=h;document.getElementById('bModal').classList.add('show');});}
function envSet(){let m=document.getElementById('envMin').value;actJ('/api/envset?min='+m).then(()=>{log('Wi-Fi log: every '+m+' min');setTimeout(envLoad,6000);});}
function trustAp(b,on){actJ('/api/wifitrust?bssid='+encodeURIComponent(b)+'&on='+on).then(()=>{log((on?'Trusted ':'Untrusted ')+b);envLoad();});}
let lastEnv=null,apHidden=new Set();
function envForget(b){apHidden.add(b);envRender();let unhide=()=>{apHidden.delete(b);envRender();};
 later('Forgot network '+b,()=>postJ('/api/wifi/delete',{bssids:b}).then(()=>envLoad()).then(()=>apHidden.delete(b)).catch(()=>{unhide();log('Forget failed','err');}),unhide);}
function envLoad(){return getJ('/api/wifienv').then(e=>{lastEnv=e;envRender();});}
function envRender(){let e=lastEnv;if(!e)return;{let mx=1;e.heat.forEach(r=>r.forEach(v=>{if(v>mx)mx=v;}));
 let h='<div class="heat" style="grid-template-columns:40px repeat(24,1fr)"><div></div>';for(let i=0;i<24;i++)h+='<div style="text-align:center">'+(i%3?'':i)+'</div>';
 for(let c=0;c<13;c++){h+='<div'+(c+1===e.cur?' style="color:var(--amber)"':'')+'>ch '+(c+1)+'</div>';for(let hr=0;hr<24;hr++){let v=e.heat[hr][c];h+='<div style="background:'+(v?'rgba(0,255,156,'+(0.12+0.85*v/mx).toFixed(2)+')':'var(--cell)')+'" title="ch '+(c+1)+' @ '+hr+':00 ~'+(v/4).toFixed(1)+' networks"></div>';}}
 document.getElementById('envHeat').innerHTML=h+'</div>';
 document.getElementById('envBest').innerHTML=e.best?('Quietest of 1/6/11 over the whole day: <b class="ok">channel '+e.best+'</b> &middot; you are on channel '+e.cur+(e.best!==e.cur?' (consider switching the 2.4 GHz band in your router)':' (good choice)')):'Collecting data...';
 let now=Math.floor(Date.now()/1000),rows=e.aps.filter(a=>!apHidden.has(a.b)).sort((a,b)=>(b.twin-a.twin)||(b.home-a.home)||(b.rssi-a.rssi));document.getElementById('envCount').textContent='('+rows.length+')';
 document.querySelector('#envTbl tbody').innerHTML=rows.map(a=>{let fresh=a.first>100000&&now-a.first<86400,stale=a.last>100000&&now-a.last>3600;
  let st=a.home?'<span class="badge">YOURS</span>':(a.twin?(a.trusted?'<span class="badge">trusted</span> <button class="act sm" onclick="trustAp(\''+a.b+'\',0)">Untrust</button>':'<span class="badge bad">EVIL TWIN?</span> <button class="act sm" onclick="trustAp(\''+a.b+'\',1)">Trust</button>'):(fresh?'<span class="badge warn">NEW</span>':''));
  return '<tr class="'+(a.twin&&!a.trusted?'flag':'')+(stale?' off':'')+'"><td>'+(a.ssid?esc(a.ssid):'<i class="dim">(hidden)</i>')+'</td><td>'+a.ch+'</td><td>'+(a.rssi?a.rssi+' dBm':'-')+'</td><td>'+a.enc+'</td><td>'+esc(a.vendor)+'</td><td>'+(a.first>100000?new Date(a.first*1000).toLocaleString():'-')+'</td><td>'+agoStr(a.last)+'</td><td style="white-space:nowrap">'+st+(a.home?'':' <button class="act sm danger" title="Remove from the log (it comes back as NEW if it is still around)" onclick="envForget(\''+a.b+'\')">Forget</button>')+'</td></tr>';}).join('')||'<tr><td colspan="8" class="hint" style="padding:14px 7px">Nothing logged yet. Set a scan interval above.</td></tr>';}}
function sumSet(on){let h=document.getElementById('sumHour').value;actJ('/api/sumset?on='+on+'&hour='+h).then(()=>{log('Daily summary '+(on?'ON at '+h+':00':'OFF'));document.getElementById('sumState').textContent=on?('(on, '+h+':00)'):'(off)';});}
function sumPrev(){getJ('/api/sumnow').then(d=>{let o=document.getElementById('sumOut');o.style.display='block';o.textContent=d.text;});}
function sumSend(){if(!confirm('Send the summary now? This starts a new 24 h period.'))return;actJ('/api/sumnow?send=1').then(d=>log(d.ok?'Summary sent to Telegram.':'Summary send failed (will retry in 5 min).'));}
let dashTick=0;
setInterval(()=>{if(curTab!=='dash')return;if(dashTick%2===0)devList();if(dashTick%4===0)feed();if(dashTick%12===0)netLoad();dashTick++;},2500);
let awaySet=false;
function presHdr(d){let w=d.devices.filter(x=>x.watch);let nm=nmOf;
 let el=document.getElementById('whoHome');el.innerHTML=w.length?('<span class="up">Home:</span> '+(w.filter(x=>x.online||x.idle).map(nm).join(', ')||'nobody')+' &nbsp; <span class="down">Away:</span> '+(w.filter(x=>!x.online&&!x.idle).map(nm).join(', ')||'nobody')):'';
 if(!awaySet&&d.awayMin){document.getElementById('awayMin').value=d.awayMin;awaySet=true;}
 document.getElementById('presWarn').textContent=(w.length&&!(d.autoMin>0))?'Auto-watch is off - presence needs it ON (e.g. every 2-5 min)':'';}
function setAway(){let m=document.getElementById('awayMin').value;actJ('/api/awaymin?min='+m).then(()=>log('Away threshold: '+m+' min'));}
function watch(mac,on){actJ('/api/devwatch?mac='+encodeURIComponent(mac)+'&on='+on).then(()=>{log((on?'Watching ':'Unwatched ')+mac);devList();});}
function devForget(){if(confirm('Forget all known devices?'))actJ('/api/devforget').then(()=>{log('Device memory cleared.');devList();});}
function autoSet(){let m=document.getElementById('aMin').value,s=document.getElementById('aStart').value,e=document.getElementById('aEnd').value;actJ('/api/autoscan?min='+m+'&start='+s+'&end='+e).then(()=>{log('Auto-watch: every '+m+' min');document.getElementById('aState').textContent=m>0?('ON - every '+m+' min'):'off';});}
let lastDevices=[];
function agoStr(ts){if(!ts||ts<100000)return '-';let s=Math.floor(Date.now()/1000)-ts;if(s<0)s=0;if(s<60)return s+'s ago';if(s<3600)return Math.floor(s/60)+'m ago';if(s<86400)return Math.floor(s/3600)+'h ago';return Math.floor(s/86400)+'d ago';}
function presence(ts){if(!ts||ts<100000)return '<span class="dim">-</span>';let s=Math.floor(Date.now()/1000)-ts;return (s<600?'<span class="up">\u25CF online</span>':'<span class="down">\u25CB</span>')+' <span class="dim">'+agoStr(ts)+'</span>';}
function capChips(s,ports){if(!s&&!ports)return '';let h=s?s.split(',').map(c=>'<span class="cap">'+c+'</span>').join(''):'';if(ports)h+='<div class="hint">ports: '+ports+'</div>';return h;}
function ipNum(ip){return ip.split('.').reduce((a,b)=>a*256+(+b),0);}
let sel=new Set(),hidden=new Set(),shownMacs=[],editing=null,sortKey=store('sort')||'',sortDir=+(store('sortDir')||1);
const SORTS={name:d=>(d.name||d.disc||d.host||'\uffff').toLowerCase(),ip:d=>ipNum(d.ip),mac:d=>d.mac,vendor:d=>(d.vendor||'').toLowerCase(),status:d=>-(d.online*2+d.idle)};
function sortBy(k){if(sortKey===k){if(sortDir===1)sortDir=-1;else{sortKey='';sortDir=1;}}else{sortKey=k;sortDir=1;}store('sort',sortKey);store('sortDir',sortDir);renderDev(lastDevices);}
function devByMac(m){return lastDevices.find(x=>x.mac===m)||{mac:m,ip:m};}
function tog(m,on){if(on)sel.add(m);else sel.delete(m);renderDev(lastDevices);}
function selAllShown(on){shownMacs.forEach(m=>on?sel.add(m):sel.delete(m));renderDev(lastDevices);}
function selClear(){sel.clear();renderDev(lastDevices);}
function bulkWatch(on){let macs=Array.from(sel);if(!macs.length)return;Promise.all(macs.map(m=>actJ('/api/devwatch?mac='+encodeURIComponent(m)+'&on='+on))).then(()=>{log((on?'Watching ':'Stopped watching ')+macs.length+' device(s)');sel.clear();devList();}).catch(()=>log('Watch update failed','err'));}
function forgetDevs(macs){if(!macs.length)return;macs.forEach(m=>{hidden.add(m);sel.delete(m);});renderDev(lastDevices);
 let label=macs.length===1?nmOf(devByMac(macs[0])):macs.length+' devices',unhide=()=>{macs.forEach(m=>hidden.delete(m));renderDev(lastDevices);};
 later('Forgot '+label,()=>postJ('/api/dev/delete',{macs:macs.join(',')}).then(r=>{log('Forgot '+r.removed+' device(s)','quiet');return devList();}).then(()=>macs.forEach(m=>hidden.delete(m))).catch(()=>{unhide();log('Forget failed','err');}),unhide);}
function approveDevs(macs,on){if(!macs.length)return;postJ('/api/dev/approve',{macs:macs.join(','),on:on}).then(r=>{log(on?('Approved '+(macs.length===1?nmOf(devByMac(macs[0])):macs.length+' devices')):'Marked as unknown');sel.clear();devList();refresh();}).catch(()=>log('Approve failed','err'));}
function showUnknown(){tab('dev');let c=document.getElementById('onlyUnk');c.checked=true;document.getElementById('hideOff').checked=false;renderDev(lastDevices);}
function devMenu(ev,mac){let d=devByMac(mac);openMenu(ev,[d.known?['Mark as unknown',()=>approveDevs([mac],0)]:['Approve device',()=>approveDevs([mac],1)],'-',['Probe ports',()=>probe(d.ip)],['Rename',()=>rename(mac)],['Wake (WoL)',()=>wol(mac)],['Weekly pattern',()=>behav(mac)],'-',['Copy IP',()=>copy(d.ip)],['Copy MAC',()=>copy(mac)],'-',['Forget device',()=>forgetDevs([mac]),1]]);}
function renderDev(ds){lastDevices=ds;let re=document.getElementById('ren');if(editing&&re&&document.activeElement===re)return;   // don't wipe an open rename box
 let f=(document.getElementById('devFilter').value||'').toLowerCase(),hide=document.getElementById('hideOff').checked,onlyUnk=document.getElementById('onlyUnk').checked;let tb=document.querySelector('#devTbl tbody');
 ds=ds.filter(d=>!hidden.has(d.mac));let known=new Set(ds.map(d=>d.mac));sel.forEach(m=>{if(!known.has(m))sel.delete(m);});
 let on=ds.filter(d=>d.online).length,idl=ds.filter(d=>d.idle).length;document.getElementById('devSum').innerHTML='<span class="up">'+on+' online</span> &middot; <span class="new">'+idl+' idle</span> &middot; <span class="down">'+(ds.length-on-idl)+' offline</span> &middot; '+ds.filter(d=>d.watch).length+' watched'+(ds.some(d=>!d.known)?' &middot; <span class="down">'+ds.filter(d=>!d.known).length+' unknown</span>':'');
 let cmp=sortKey?((a,b)=>{let x=SORTS[sortKey](a),y=SORTS[sortKey](b);return (x<y?-1:x>y?1:0)*sortDir||(ipNum(a.ip)-ipNum(b.ip));}):((a,b)=>(b.watch-a.watch)||((b.online*2+b.idle)-(a.online*2+a.idle))||(ipNum(a.ip)-ipNum(b.ip)));
 let rows=ds.slice().sort(cmp);let h='';shownMacs=[];
 rows.forEach(d=>{let hay=(d.ip+' '+d.mac+' '+d.name+' '+d.disc+' '+d.host+' '+d.vendor+' '+d.model).toLowerCase();if(f&&hay.indexOf(f)<0)return;if(hide&&!d.online&&!d.idle)return;if(onlyUnk&&d.known)return;shownMacs.push(d.mac);
 let fresh=d.isNew&&d.first>100000&&(Math.floor(Date.now()/1000)-d.first<300),isSel=sel.has(d.mac);
 let nm=editing===d.mac?'<input id="ren" class="inl" maxlength="40" value="'+esc(d.name||'')+'" placeholder="'+esc(d.disc||d.host||'name')+'" onkeydown="if(event.key===\'Enter\'){event.preventDefault();renSave();}else if(event.key===\'Escape\'){event.stopPropagation();renCancel();}" onblur="renSave()">'
  :(d.watch?'<span class="up">&#9733;</span> ':'')+'<a class="nm" onclick="behav(\''+d.mac+'\')" title="Weekly pattern">'+(d.name?esc(d.name):d.disc?('<span title="Name the device announces">'+esc(d.disc)+'</span>'):(d.host?('<span class="ok">'+esc(d.host)+'</span>'):'<span class="dim">(unnamed)</span>'))+'</a>'+(d.known?'':'<span class="badge bad" title="Not approved yet. Approve it from the row menu if it is yours.">UNKNOWN</span>')+(d.unusual?'<span class="badge warn">UNUSUAL</span>':(d.learn>0?'<span class="badge lrn">learning '+d.learn+'d</span>':''));
 let st=d.online?('<span class="dot on"></span><span class="up">online</span> <span class="dim">'+agoStr(d.last)+'</span>'):d.idle?('<span class="dot idle"></span><span class="new">idle</span> <span class="dim">seen '+agoStr(d.last)+'</span>'):('<span class="dot off"></span><span class="down">'+(d.watch?'away':'offline')+'</span> <span class="dim">'+agoStr(d.last)+'</span>');
 h+='<tr class="'+(fresh?'new':'')+(d.online||d.idle?'':' off')+(isSel?' sel':'')+'"><td><input type="checkbox" class="ck" aria-label="Select" '+(isSel?'checked ':'')+'onclick="tog(\''+d.mac+'\',this.checked)"></td><td>'+nm+'</td><td class="copy" title="Click to copy" onclick="copy(\''+d.ip+'\')">'+d.ip+'</td><td class="copy" title="Click to copy" onclick="copy(\''+d.mac+'\')">'+d.mac+'</td><td>'+esc(d.vendor)+(fresh?' <b>NEW</b>':'')+(d.model?'<div class="hint" style="margin:2px 0 0">'+esc(d.model)+'</div>':'')+'</td><td style="white-space:nowrap">'+st+'</td><td id="cap_'+d.ip.replace(/\./g,'_')+'">'+capChips(d.caps,d.ports)+'</td><td style="white-space:nowrap"><button class="act sm" onclick="watch(\''+d.mac+'\','+(d.watch?0:1)+')">'+(d.watch?'Unwatch':'Watch')+'</button> <button class="act sm" data-id="'+d.mac+'" title="More actions" aria-haspopup="menu" onclick="devMenu(event,\''+d.mac+'\')">&middot;&middot;&middot;</button></td></tr>';});
 if(!h)h='<tr><td colspan="8" class="hint" style="padding:14px 7px">'+(ds.length?(onlyUnk&&!ds.some(d=>!d.known)?'Every device is approved. Nothing unknown on your network.':'No devices match the filter.'):'No devices yet. Press <b>Scan Network</b> to find everything on your LAN.')+'</td></tr>';
 tb.innerHTML=h;
 document.querySelectorAll('#devTbl th.sort').forEach(th=>{let a=th.querySelector('.arr');if(a)a.remove();if(th.dataset.k===sortKey){let s=document.createElement('span');s.className='arr';s.textContent=sortDir===1?'\u25B2':'\u25BC';th.appendChild(s);}});
 let sa=document.getElementById('selAll'),nSel=shownMacs.filter(m=>sel.has(m)).length;sa.checked=nSel>0&&nSel===shownMacs.length;sa.indeterminate=nSel>0&&nSel<shownMacs.length;
 document.getElementById('bulkN').textContent=sel.size;document.getElementById('bulk').classList.toggle('show',sel.size>0);}
function discover(){actJ('/api/discover').then(r=>{if(!r.ok){log('Name discovery is already running');return;}log('Asking devices for their names... about 30 s');let n=0,t=setInterval(()=>{devList();if(++n>=8)clearInterval(t);},5000);}).catch(()=>log('Failed','err'));}
function rename(mac){editing=mac;let re=document.getElementById('ren');if(re)re.blur();renderDev(lastDevices);let i=document.getElementById('ren');if(i){i.focus();i.select();}}
function renSave(){if(!editing)return;let mac=editing,i=document.getElementById('ren'),v=i?i.value.trim():'';editing=null;let d=devByMac(mac);
 if(i&&v!==(d.name||'')){d.name=v;actJ('/api/devname?mac='+encodeURIComponent(mac)+'&name='+encodeURIComponent(v)).then(()=>{log(v?('Renamed to '+v):'Name cleared');devList();}).catch(()=>log('Rename failed','err'));}
 renderDev(lastDevices);}
function renCancel(){editing=null;renderDev(lastDevices);}
function wol(mac){actJ('/api/wol?mac='+encodeURIComponent(mac)).then(d=>log(d.ok?('Wake packet sent to '+mac):('WoL error: '+(d.error||'?'))));}
function setProbe(on){actJ('/api/autoprobe?on='+on).then(()=>{log('Auto-fingerprint '+(on?'ON':'OFF'));document.getElementById('probeState').textContent=on?'ON':'OFF';});}
function probe(ip){let cell=document.getElementById('cap_'+ip.replace(/\./g,'_'));cell.textContent='...';getJ('/api/devprobe?ip='+ip).then(d=>{if(!d.caps.length&&!d.ports.length){cell.innerHTML='<span class="dim">no open ports</span>';return;}let h=d.caps.map(c=>'<span class="cap">'+c+'</span>').join('');h+='<div class="hint">ports: '+d.ports.join(', ')+'</div>';cell.innerHTML=h;log(ip+': '+d.caps.join(', '));});}

function wifiScan(){log('Scanning WiFi...');getJ('/api/wifiscan').then(d=>{let tb=document.querySelector('#apTbl tbody');tb.innerHTML='';d.aps.forEach(a=>{let weak=(a.enc==='OPEN'||a.enc==='WEP');tb.innerHTML+='<tr class="'+(weak?'flag':'')+'"><td>'+(a.ssid||'<i>(hidden)</i>')+'</td><td>'+a.ch+'</td><td>'+a.rssi+'</td><td>'+a.enc+(weak?' &#9888;':'')+'</td><td>'+a.vendor+'</td><td>'+a.bssid+'</td></tr>';});let mx=1;d.channels.forEach(c=>{if(c>mx)mx=c;});let g='';for(let i=1;i<=14;i++){let w=Math.round(d.channels[i-1]/mx*100);g+='<div class="chrow"><span class="lbl">ch '+i+'</span><div class="bar" style="width:'+w+'%"></div><span>'+d.channels[i-1]+'</span></div>';}let best=1,bestN=1e9;[1,6,11].forEach(ch=>{if(d.channels[ch-1]<bestN){bestN=d.channels[ch-1];best=ch;}});document.getElementById('chGraph').innerHTML='<div class="hint">Recommended channel (least busy of 1/6/11): <b class="ok">'+best+'</b></div>'+g;log('Found '+d.aps.length+' nets.');});}
function setHome(){actJ('/api/rogue/sethome').then(d=>{log('Baseline: '+d.ssid);refresh();});}
function rogueScan(){log('Hunting evil twins...');getJ('/api/rogue').then(d=>{if(!d.home){document.getElementById('rogueOut').innerHTML='<p class="hint">Set baseline first.</p>';return;}let o='<p>Baseline: <b>'+d.home+'</b></p>';if(!d.impostors.length)o+='<p class="ok">&#10003; No impostors.</p>';else{o+='<p class="alert">&#9888; '+d.impostors.length+' EVIL TWIN(S)</p><table><thead><tr><th>SSID</th><th>BSSID</th><th>Ch</th><th>RSSI</th></tr></thead><tbody>';d.impostors.forEach(a=>o+='<tr class="flag"><td>'+a.ssid+'</td><td>'+a.bssid+'</td><td>'+a.ch+'</td><td>'+a.rssi+'</td></tr>');o+='</tbody></table>';}document.getElementById('rogueOut').innerHTML=o;});}
function svcAdd(){let h=document.getElementById('sHost').value,p=document.getElementById('sPort').value;if(!h)return;actJ('/api/svc/add?host='+encodeURIComponent(h)+'&port='+p).then(d=>{if(d.full){log('Service list is FULL (16 max) - remove one first.');}else{log('Added '+h);}svcList();});}
function svcClear(){if(!confirm('Remove all monitored services?'))return;actJ('/api/svc/clear').then(()=>{log('All services removed');svcList();});}
let lastSvc=[],svcHidden=new Set();
function svcKey(s){return s.host+':'+s.port;}
function svcRender(){let tb=document.querySelector('#svcTbl tbody');let rows=lastSvc.map((s,i)=>[s,i]).filter(x=>!svcHidden.has(svcKey(x[0])));
 tb.innerHTML=rows.length?rows.map(([s,i])=>'<tr><td class="copy" title="Click to copy" onclick="copy(lastSvc['+i+'].host)">'+esc(s.host)+'</td><td>'+s.port+'</td><td class="'+(s.state==1?'up':'down')+'">'+(s.state==1?'UP':(s.state==0?'DOWN':'...'))+'</td><td>'+(s.ms>=0?s.ms+' ms':'-')+'</td><td style="text-align:right"><button class="act sm danger" onclick="svcDel('+i+')">Remove</button></td></tr>').join(''):'<tr><td colspan="5" class="hint" style="padding:14px 7px">No services yet. Add a host and port above to watch it.</td></tr>';}
function svcList(){return getJ('/api/svc/list').then(d=>{lastSvc=d.svc;svcRender();});}
function svcDel(i){let s=lastSvc[i];if(!s)return;let k=svcKey(s);svcHidden.add(k);svcRender();
 later('Removed '+k,()=>postJ('/api/svc/delete',{host:s.host,port:s.port}).then(()=>svcList()).then(()=>svcHidden.delete(k)).catch(()=>{svcHidden.delete(k);svcRender();log('Remove failed','err');}),()=>{svcHidden.delete(k);svcRender();});}
function hpSet(s){let p=document.getElementById('hpPort').value;actJ('/api/honeypot?state='+s+'&port='+p).then(()=>{log('Honeypot '+s);refresh();});}

function loadEvents(){getJ('/api/events').then(d=>document.getElementById('evOut').textContent=d.events.length?d.events.join('\n'):'(no events)');}
function clearLog(){if(!confirm('Clear the event log?'))return;actJ('/api/log/clear').then(()=>{log('Event log cleared');loadEvents();});}
function oledSend(){let t=document.getElementById('oledTxt').value;actJ('/api/oled?text='+encodeURIComponent(t)).then(()=>log('OLED set'));}
function led(s){actJ('/api/led?state='+s).then(()=>log('LED '+s));}
function setTz(){let h=document.getElementById('tz').value;actJ('/api/tz?h='+h).then(()=>log('TZ set'));}
function tgSave(){let t=document.getElementById('tgTok').value,c=document.getElementById('tgChat').value;actJ('/api/tg?token='+encodeURIComponent(t)+'&chat='+encodeURIComponent(c)).then(()=>log('Telegram saved - check your phone for a test message.'));}
function secLoad(manual){return getJ('/api/security').then(r=>{let el=document.getElementById('secScore');el.textContent=r.score;el.style.color=r.score<60?'var(--warn)':r.score<90?'var(--amber)':'var(--fg)';
 document.getElementById('secGrade').textContent='grade '+r.grade+' \u00b7 score / 100';document.getElementById('secHead').textContent=r.n?'\u00b7 '+r.n+' thing'+(r.n>1?'s':'')+' to fix':'\u00b7 all good';
 document.getElementById('secList').innerHTML=r.f.length?r.f.map(f=>'<div class="find"><span class="sev sev'+f.s+'">'+['low','medium','high','critical'][f.s]+'</span>'+esc(f.t)+'<div class="x">'+esc(f.x)+'</div></div>').join('')+(r.n>r.f.length?'<div class="hint">+'+(r.n-r.f.length)+' more</div>':''):'<div class="ok">&#10003; Nothing to fix. Port checks, Wi-Fi encryption, unknown devices, ARP, evil twins and honeypot all look fine.</div>';
 if(manual)toast('Security score: '+r.score+'/100');}).catch(()=>{});}
const DAYN=['Sun','Mon','Tue','Wed','Thu','Fri','Sat'],DORD=[1,2,3,4,5,6,0];let lastSched=[];
function schInit(){document.getElementById('schDays').innerHTML=DORD.map(d=>'<label class="hint" style="margin-right:6px;white-space:nowrap"><input type="checkbox" class="ck" id="schD'+d+'"'+(d>=1&&d<=5?' checked':'')+'> '+DAYN[d]+'</label>').join('')
 +' <button class="act sm" onclick="schPreset(62)">Weekdays</button><button class="act sm" onclick="schPreset(65)">Weekend</button><button class="act sm" onclick="schPreset(127)">Every day</button>';schForm();}
function schPreset(m){for(let d=0;d<7;d++)document.getElementById('schD'+d).checked=!!(m&(1<<d));}
function schForm(){let a=document.getElementById('schAct').value,sel=document.getElementById('schMac'),cur=sel.value;sel.style.display=a==='1'?'':'none';document.getElementById('schMuteW').style.display=a==='4'?'':'none';
 sel.innerHTML=lastDevices.slice().sort((x,y)=>nmOf(x).localeCompare(nmOf(y))).map(d=>'<option value="'+d.mac+'">'+esc(nmOf(d))+' ('+d.ip+')</option>').join('');if(cur)sel.value=cur;}
function daysStr(m){return m===127?'every day':m===62?'weekdays':m===65?'weekends':DORD.filter(d=>m&(1<<d)).map(d=>DAYN[d]).join(' ');}
function nextStr(n){return n<0?'-':n===0?'now':n<60?'in '+n+' min':n<1440?'in '+Math.floor(n/60)+' h '+(n%60)+' min':'in '+Math.floor(n/1440)+' d '+Math.floor(n%1440/60)+' h';}
function hm(x){return String(x.hh).padStart(2,'0')+':'+String(x.mm).padStart(2,'0');}
function schLoad(){return getJ('/api/sched').then(r=>{lastSched=r.s;document.getElementById('schedCount').textContent='('+r.s.length+' / '+r.max+')';
 document.querySelector('#schedTbl tbody').innerHTML=r.s.length?r.s.map(x=>'<tr class="'+(x.on?'':'off')+'"><td><input type="checkbox" class="ck" aria-label="On"'+(x.on?' checked':'')+' onclick="schToggle('+x.i+',this.checked)"></td><td style="white-space:nowrap">'+hm(x)+' &middot; '+daysStr(x.days)+'</td><td>'+esc(x.label.replace(/ at \d\d:\d\d$/,''))+'</td><td class="dim" style="white-space:nowrap">'+(x.on?nextStr(x.next):'off')+'</td><td style="text-align:right"><button class="act sm danger" onclick="schDel('+x.i+')">Remove</button></td></tr>').join('')
  :'<tr><td colspan="5" class="hint" style="padding:12px 7px">No schedules yet. Example: wake the PC on weekdays at 07:00.</td></tr>';}).catch(()=>{});}
function schSave(q,msg){return postJ('/api/sched/set',q).then(r=>{if(!r.ok){log(r.error||'Could not save','err');return;}if(msg)log(msg);schLoad();}).catch(()=>log('That schedule is not valid','err'));}
function schAdd(){let t=(document.getElementById('schTime').value||'').split(':'),days=0;for(let d=0;d<7;d++)if(document.getElementById('schD'+d).checked)days|=1<<d;
 if(t.length<2){toast('Pick a time',{err:1});return;}if(!days){toast('Pick at least one day',{err:1});return;}
 let a=document.getElementById('schAct').value,q={i:-1,on:1,hh:+t[0],mm:+t[1],days:days,act:a};
 if(a==='1'){q.mac=document.getElementById('schMac').value;if(!q.mac){toast('Pick a device to wake',{err:1});return;}}if(a==='4')q.arg=document.getElementById('schArg').value;
 schSave(q,'Schedule added');}
function schFields(x,on){return {i:x.i,on:on?1:0,hh:x.hh,mm:x.mm,days:x.days,act:x.act,arg:x.arg,mac:x.mac};}
function schToggle(i,on){let x=lastSched.find(s=>s.i===i);if(x)schSave(schFields(x,on),on?'Schedule on':'Schedule off');}
function schDel(i){let x=lastSched.find(s=>s.i===i);if(!x)return;postJ('/api/sched/del',{i:i}).then(()=>{schLoad();toast('Removed: '+x.label,{ms:6000,undo:()=>schSave(schFields(x,x.on),'Restored')});}).catch(()=>log('Remove failed','err'));}
function tgCmd(on){postJ('/api/tg/cmd',{on:on}).then(()=>{log('Telegram bot commands '+(on?'ON':'OFF'));refresh();}).catch(()=>log('Failed','err'));}
function mute(m){postJ('/api/mute',{min:m}).then(r=>{log(m?('Routine alerts muted for '+fmtDur(m*60)):'Alerts unmuted');refresh();}).catch(()=>log('Failed','err'));}
function arpReset(){actJ('/api/arpreset').then(()=>log('ARP baseline reset.'));}
function rlinkSave(en){let h=document.getElementById('rlHost').value,p=document.getElementById('rlPort').value,pa=document.getElementById('rlPath').value;actJ('/api/rlink?en='+en+'&host='+encodeURIComponent(h)+'&port='+p+'&path='+encodeURIComponent(pa)).then(()=>{log('Router Link '+(en?'enabled':'disabled')+'.');if(en){log('Run a scan to pull names.');}});}
function mqttSave(en){let h=document.getElementById('mqHost').value,p=document.getElementById('mqPort').value,u=document.getElementById('mqUser').value,pw=document.getElementById('mqPass').value,pf=document.getElementById('mqPfx').value;actJ('/api/mqtt?en='+en+'&host='+encodeURIComponent(h)+'&port='+p+'&user='+encodeURIComponent(u)+'&pass='+encodeURIComponent(pw)+'&pfx='+encodeURIComponent(pf)).then(()=>log('MQTT '+(en?'enabled':'disabled')+'.'));}
function reboot(){if(confirm('Reboot?'))actJ('/api/reboot').then(()=>log('Rebooting'));}
setInterval(refresh,2000);
setInterval(()=>{if(document.getElementById('svc').classList.contains('show'))svcList();},4000);
window.onload=()=>{let f=store('filter');if(f)document.getElementById('devFilter').value=f;document.getElementById('hideOff').checked=store('hideOff')==='1';
 schInit();
 let cn=document.getElementById('cNet24');cn.addEventListener('mousemove',netHover);cn.addEventListener('mouseleave',()=>document.getElementById('netHover').textContent='bar height = latency, red = failed checks. Hover for details.');
 showTab((location.hash||'#dash').slice(1));refresh();devList();feed();netLoad();log('NetMonitor PRO online.','quiet');};
</script></body></html>
)rawliteral";

// ================================================================
//  HANDLERS
// ================================================================
int devCountUsed() { int n = 0; for (int i = 0; i < MAX_DEV; i++) if (devices[i].used) n++; return n; }

// Every endpoint that changes something accepts only POST with an "X-NM: 1" header (read-only ones stay GET). A browser can't add a custom
// header to a cross-site request without a CORS preflight, which this server never approves,
// so another web page can't fire them using your saved dashboard login (CSRF).
bool apiPost() {
    if (server.method() == HTTP_POST && server.header("X-NM") == "1") return true;
    server.send(405, "application/json", "{\"ok\":false,\"error\":\"POST with X-NM header required\"}");
    return false;
}
bool webAuth() {
    if (strlen(WEB_PASS) == 0) return true;
    if (server.authenticate(WEB_USER, WEB_PASS)) return true;
    server.requestAuthentication(BASIC_AUTH, "NetMonitor");
    return false;
}
void handleRoot() { server.send_P(200, "text/html", index_html); }

void handleStatus() {
    secRefresh();
    if (server.hasArg("v")) { currentView = server.arg("v"); lastViewMs = millis(); }
    int up = 0, total = 0;
    for (int i = 0; i < MAX_SVC; i++) if (services[i].used) { total++; if (services[i].state == 1) up++; }
    String j = "{";
    j += F("\"ssid\":\"") + jsonEscape(WiFi.SSID()) + F("\",\"ip\":\"") + WiFi.localIP().toString() + "\",";
    j += F("\"rssi\":") + String(WiFi.RSSI()) + F(",\"channel\":") + String(WiFi.channel()) + ",";
    j += F("\"gw\":\"") + WiFi.gatewayIP().toString() + F("\",\"mask\":\"") + WiFi.subnetMask().toString() + "\",";
    j += F("\"dns\":\"") + WiFi.dnsIP().toString() + F("\",\"bssid\":\"") + WiFi.BSSIDstr() + F("\",\"mac\":\"") + WiFi.macAddress() + "\",";
    j += F("\"uptime\":\"") + uptimeStr() + F("\",\"time\":\"") + timeString() + F("\",\"heap\":") + String(ESP.getFreeHeap()) + ",";

    j += F("\"hpEnabled\":") + String(honeypotEnabled ? "true" : "false") + ",\"hpPort\":" + String(honeypotPort) + ",\"hpHits\":" + String(honeypotHits) + ",";
    j += F("\"svcUp\":") + String(up) + F(",\"svcTotal\":") + String(total) + F(",\"devCount\":") + String(devCountUsed()) + F(",\"devOnline\":") + String(onlineCount()) + F(",\"devIdle\":") + String(idleCount()) + F(",\"devUnknown\":") + String(unknownCount()) + F(",\"netMs\":") + String(netLastMs) + F(",\"house\":") + String(houseState) + F(",\"houseSince\":") + String(houseSince) + F(",\"secScore\":") + String(secScoreCache) + F(",\"secIssues\":") + String(secIssuesCache) + F(",\"tgCmd\":") + (tgCmdOn ? "true" : "false") + F(",\"muteUntil\":") + String(alertsMuted() ? muteUntil : 0) + F(",\"uptimeS\":") + String(millis() / 1000) + ",";
    j += F("\"alarm\":") + String(alarmActive ? "true" : "false") + ",\"lastAlert\":\"" + jsonEscape(lastAlert) + "\",";
    j += F("\"autoMin\":") + String(autoScanMin) + F(",\"lastScan\":") + String(lastDeviceScanEpoch) + ",";
    j += F("\"autoProbe\":") + String(autoProbe ? "true" : "false") + ",\"netUp\":" + String(netUp ? "true" : "false") + ",";
    j += F("\"arpAlert\":") + String(arpAlert ? "true" : "false") + ",\"arpMsg\":\"" + jsonEscape(arpMsg) + "\",\"gwMac\":\"" + gatewayMAC + "\",";
#if ENABLE_MQTT
    j += F("\"mqttOn\":") + String(mqtt.connected() ? "true" : "false") + ",";
#else
    j += F("\"mqttOn\":false,");
#endif
    j += F("\"mqttEn\":") + String(mqttEnabled ? "true" : "false") + ",";
    j += F("\"rLink\":") + String(routerLink ? "true" : "false") + ",";
    j += F("\"sumOn\":") + String(sumOn ? "true" : "false") + ",\"sumHour\":" + String(sumHour) + ",\"envMin\":" + String(envMin) + ",";
    j += F("\"homeSsid\":\"") + jsonEscape(homeSSID) + F("\",\"homeBssid\":\"") + homeBSSID + "\"}";
    server.send(200, "application/json", j);
}

String devicesJson() {
    String j = "{\"devices\":["; bool first = true;
    for (int i = 0; i < MAX_DEV; i++) { if (!devices[i].used) continue; if (!first) j += ","; first = false;
        j += F("{\"ip\":\"") + devices[i].ip + F("\",\"mac\":\"") + devices[i].mac + F("\",\"vendor\":\"") + jsonEscape(devices[i].vendor) + "\",";
        j += F("\"name\":\"") + jsonEscape(devices[i].name) + F("\",\"host\":\"") + jsonEscape(devices[i].host) + F("\",\"disc\":\"") + jsonEscape(devices[i].disc) + F("\",\"model\":\"") + jsonEscape(devices[i].model) + F("\",\"caps\":\"") + jsonEscape(devices[i].caps) + F("\",\"ports\":\"") + jsonEscape(devices[i].ports) + "\",";
        j += F("\"first\":") + String(devices[i].first) + F(",\"last\":") + String(devices[i].last) + F(",\"isNew\":") + String(devices[i].isNew ? "true" : "false")
           + F(",\"watch\":") + String(devices[i].watch ? "true" : "false") + F(",\"known\":") + String(devices[i].known ? "true" : "false") + ",\"away\":" + String(devices[i].away ? "true" : "false")
           + F(",\"online\":") + String(devState(devices[i]) == 2 ? "true" : "false") + F(",\"idle\":") + String(devState(devices[i]) == 1 ? "true" : "false") + ",\"since\":" + String(devices[i].since)
           + F(",\"learn\":") + String(learnDaysLeft(i)) + F(",\"unusual\":") + String((unusualAt[i] && time(nullptr) - unusualAt[i] < 7200UL) ? "true" : "false") + "}"; }
    j += F("],\"awayMin\":") + String(awayMin) + F(",\"autoMin\":") + String(autoScanMin) + "}"; return j;
}
void handleDevScan() {
    int s = server.arg("start").toInt(), e = server.arg("end").toInt();
    if (s < 1) s = 1; if (e > 254) e = 254; if (e < s) e = s;
    deviceScan(s, e);
    server.send(200, "application/json", devicesJson());   // answer fast...
    startEnrich(autoProbe);                                  // ...names/caps fill in from loop()
    if (discStep < 0) nextDisc = millis();                   // then ask the devices for their names
}
// 24 h internet history, oldest bucket first: {"p":period,"len":300,"b":[[ms,ok,n],...],"out":[[start,dur],...]}
void handleNet() {
    time_t now = time(nullptr);
    if (now > 100000) nlNetAdvance(netHist, netLastP, now / NL_NET_PERIOD);
    int up, avg; nlNetStats(netHist, &up, &avg);
    server.setContentLength(CONTENT_LENGTH_UNKNOWN); server.send(200, "application/json", "");
    String j = String(F("{\"p\":")) + String(netLastP) + F(",\"len\":") + String(NL_NET_PERIOD) + F(",\"up\":") + String(up) + F(",\"avg\":") + String(avg)
             + F(",\"last\":") + String(netLastMs) + F(",\"netUp\":") + (netUp ? "true" : "false") + F(",\"downSince\":") + String(netDownSince)
             + F(",\"line\":\"") + jsonEscape(netSummaryLine()) + F("\",\"b\":[");
    for (int k = 0; k < NL_NET_BUCKETS; k++) {
        const NlNetBucket& b = netHist[(netLastP + 1 + k) % NL_NET_BUCKETS];
        j += (k ? ",[" : "[") + String(b.ms) + "," + String(b.ok) + "," + String(b.n) + "]";
        if (j.length() > 700) { server.sendContent(j); j = ""; }
    }
    j += F("],\"out\":[");
    bool first = true;
    for (int i = 0; i < MAX_OUTAGE; i++) if (outages[i].start) { j += (first ? "[" : ",[") + String(outages[i].start) + "," + String(outages[i].dur) + "]"; first = false; }
    j += "]}"; server.sendContent(j); server.sendContent("");
}
void handleTgCmd() { tgCmdOn = server.arg("on") == "1"; saveConfig(); server.send(200, "application/json", "{\"ok\":true}"); }
void handleMute() {
    int m = server.arg("min").toInt(); time_t now = time(nullptr);
    if (m <= 0) { muteUntil = 0; logEvent("SYS", F("Alerts unmuted")); }
    else if (now > 100000) { if (m > 1440) m = 1440; muteUntil = now + m * 60UL; logEvent("SYS", "Routine alerts muted for " + fmtDur(m * 60UL)); }
    server.send(200, "application/json", String(F("{\"ok\":true,\"muteUntil\":")) + String(alertsMuted() ? muteUntil : 0) + "}");
}
void handleDiscover() { bool started = startDiscovery(); server.send(200, "application/json", started ? "{\"ok\":true}" : "{\"ok\":false,\"busy\":true}"); }
void handleDevList() { server.send(200, "application/json", devicesJson()); }
void handleDevForget() {
    for (int i = 0; i < MAX_DEV; i++) { devices[i].used = false; resetBehav(i); }
    LittleFS.remove("/devices.txt"); LittleFS.remove("/behav.bin");
    baselineScan = true; baselineNew = 0;
    server.send(200, "application/json", "{\"ok\":true}");
}
// Forget selected devices: macs=AA:BB:..,CC:DD:.. They come back as new if seen again.
void handleDevDelete() {
    String macs = server.arg("macs") + ","; int removed = 0, p = 0;
    while (p < (int)macs.length()) {
        int c = macs.indexOf(',', p); String mac = macs.substring(p, c); mac.trim(); p = c + 1;
        if (mac.length() != 17) continue;
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(mac)) {
            logEvent("DEVICE", String(F("Forgot ")) + devLabel(devices[i]) + " (" + devices[i].mac + ")");
            Dev& d = devices[i]; d.used = false; d.mac = ""; d.ip = ""; d.vendor = ""; d.name = ""; d.host = ""; d.caps = ""; d.ports = "";
            d.watch = false; d.away = false; d.alertPending = false; d.known = false; d.disc = ""; d.model = "";
            resetBehav(i); learnFrom[i] = 0; removed++;
            break;
        }
    }
    if (removed) { saveDevices(); saveBehav(); }
    server.send(200, "application/json", String(F("{\"ok\":true,\"removed\":")) + String(removed) + "}");
}
int unknownCount() { int n = 0; for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && !devices[i].known) n++; return n; }
String unknownNames(int maxN) {
    String s = ""; int n = 0;
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && !devices[i].known) {
        if (n++ >= maxN) { s += ", ..."; break; }
        s += (s.length() ? ", " : "") + devLabel(devices[i]) + " (" + devices[i].vendor + ")";
    }
    return s;
}
// Mark devices as yours (on=1, default) or back to unknown (on=0): macs=AA:..,BB:..
int approveDevices(const String& macList, bool on) {
    String macs = macList + ","; int n = 0, p = 0;
    while (p < (int)macs.length()) {
        int c = macs.indexOf(',', p); String mac = macs.substring(p, c); mac.trim(); p = c + 1;
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(mac) && devices[i].known != on) {
            devices[i].known = on; n++;
            logEvent("DEVICE", String(on ? F("Approved ") : F("Marked unknown ")) + devLabel(devices[i]) + " (" + devices[i].mac + ")");
        }
    }
    if (n) saveDevices();
    return n;
}
void handleDevApprove() {
    int n = approveDevices(server.arg("macs"), server.arg("on") != "0");
    server.send(200, "application/json", String(F("{\"ok\":true,\"changed\":")) + String(n) + "}");
}
void handleDevWatch() {
    String mac = server.arg("mac"); bool on = server.arg("on") == "1";
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(mac)) {
        devices[i].watch = on; devices[i].away = false;
        logEvent("PRESENCE", String(on ? "Watching " : "Stopped watching ") + devLabel(devices[i]));
        break;
    }
    saveDevices();
    server.send(200, "application/json", "{\"ok\":true}");
}
void handleAwayMin() {
    int m = server.arg("min").toInt(); if (m < 3) m = 3; if (m > 240) m = 240;
    awayMin = m; saveConfig();
    server.send(200, "application/json", "{\"ok\":true}");
}
void handleDevName() {
    String mac = server.arg("mac"), name = server.arg("name"); name.replace("|", "/");
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(mac)) { devices[i].name = name; break; }
    saveDevices();
    server.send(200, "application/json", "{\"ok\":true}");
}
// Wake-on-LAN: broadcast a magic packet (6x FF + 16x the target MAC) on UDP port 9
WiFiUDP wolUdp;
bool sendWol(const String& mac) {
    uint8_t m[6]; int vals[6];
    if (sscanf(mac.c_str(), "%x:%x:%x:%x:%x:%x", &vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5]) != 6) return false;
    for (int i = 0; i < 6; i++) m[i] = (uint8_t)vals[i];
    uint8_t pkt[102];
    for (int i = 0; i < 6; i++) pkt[i] = 0xFF;
    for (int i = 0; i < 16; i++) memcpy(pkt + 6 + i * 6, m, 6);
    IPAddress bcast(255, 255, 255, 255);
    wolUdp.beginPacket(bcast, 9);
    wolUdp.write(pkt, 102);
    wolUdp.endPacket();
    logEvent("SYS", String(F("Wake-on-LAN sent to ")) + mac);
    return true;
}
void handleWol() {
    if (!sendWol(server.arg("mac"))) { server.send(200, "application/json", "{\"ok\":false,\"error\":\"bad MAC\"}"); return; }
    server.send(200, "application/json", "{\"ok\":true}");
}
void handleDevProbe() {
    String ip = server.arg("ip");
    if (!ip.length()) { server.send(200, "application/json", "{\"caps\":[],\"ports\":[]}"); return; }
    String caps = "[", ports = "["; bool fc = true, fp = true; String capList = "";
    for (int i = 0; i < NUM_SIG; i++) {
        WiFiClient c; c.setTimeout(250);
        if (c.connect(ip.c_str(), SIGS[i].port)) {
            if (!fp) ports += ","; fp = false; ports += String(SIGS[i].port);
            if (!fc) caps += ","; fc = false; caps += "\"" + String(SIGS[i].cap) + "\"";
            if (capList.length()) capList += ","; capList += SIGS[i].cap;
            c.stop();
        }
        delay(0); yield();
    }
    caps += "]"; ports += "]";
    String portList = ports.substring(1, ports.length() - 1);   // strip the JSON [ ] -> "22,80,443"
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].ip == ip) {
        if (devices[i].ports.length() && portList.length() && portList != devices[i].ports) {
            portList = verifyPorts(ip, devices[i].ports, portList); capList = capsFromPorts(portList);
            if (portList != devices[i].ports) portDiff(i, devices[i].ports, portList); }
        devices[i].caps = capList; devices[i].ports = portList; probedAt[i] = time(nullptr); saveDevices(); break; }
    server.send(200, "application/json", "{\"caps\":" + caps + ",\"ports\":" + ports + "}");
}

// ================================================================
//  BEHAVIOR LEARNING  +  PORT-CHANGE ALERTS
// ================================================================
int  bGet(int d, int s) { return nlBehavGet(behav[d], s); }
void bSet(int d, int s, int v) { nlBehavSet(behav[d], s, v); }
int  slotOf(time_t t) { struct tm* tm = localtime(&t); return tm->tm_wday * 24 + tm->tm_hour; }
int  learnDaysLeft(int i) { return nlLearnDaysLeft(learnFrom[i], time(nullptr), LEARN_DAYS); }
int  alwaysOnSlots(int i) { int c = 0; for (int s = 0; s < 168; s++) if (bGet(i, s) >= 2) c++; return c; }
void resetBehav(int i) {
    memset(behav[i], 0, 42); unsigned long now = time(nullptr); learnFrom[i] = now > 100000 ? now : 0;
    unusualAt[i] = 0; probedAt[i] = 0; onMin[i] = 0; seenHour[i] = false; wasOn[i] = false;
}
void saveBehav() {
    File f = LittleFS.open("/behav.bin", "w"); if (!f) return;
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used) {
        char m[17]; memset(m, 0, 17); strncpy(m, devices[i].mac.c_str(), 17);
        uint32_t lf = learnFrom[i];
        f.write((const uint8_t*)m, 17); f.write((const uint8_t*)&lf, 4); f.write(behav[i], 42);
    }
    f.close();
}
void loadBehav() {
    for (int i = 0; i < MAX_DEV; i++) { memset(behav[i], 0, 42); learnFrom[i] = 0; }
    if (!LittleFS.exists("/behav.bin")) return;
    File f = LittleFS.open("/behav.bin", "r"); if (!f) return;
    uint8_t rec[63];
    while (f.read(rec, 63) == 63) {
        char m[18]; memcpy(m, rec, 17); m[17] = 0;
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(m)) {
            uint32_t lf; memcpy(&lf, rec + 17, 4); learnFrom[i] = lf; memcpy(behav[i], rec + 21, 42); break;
        }
    }
    f.close();
}
String portName(int p) { for (int k = 0; k < NUM_SIG; k++) if (SIGS[k].port == p) return String(p) + " (" + SIGS[k].cap + ")"; return String(p); }
bool inPortList(const String& list, int p) { String L = "," + list + ","; return L.indexOf("," + String(p) + ",") >= 0; }
// A quick 180 ms probe can miss a slow port. Before calling anything a change, re-test just the
// ports that differ with a patient timeout; returns the corrected port list.
String verifyPorts(const String& ip, const String& oldP, const String& newP) {
    String out = "";
    for (int k = 0; k < NUM_SIG; k++) {
        int p = SIGS[k].port; bool a = inPortList(oldP, p), b = inPortList(newP, p), open = b;
        if (a != b) { WiFiClient c; c.setTimeout(800); open = c.connect(ip.c_str(), p); c.stop(); yield(); }
        if (open) { if (out.length()) out += ","; out += String(p); }
    }
    return out;
}
String capsFromPorts(const String& ports) {
    String caps = "";
    for (int k = 0; k < NUM_SIG; k++) if (inPortList(ports, SIGS[k].port)) { if (caps.length()) caps += ","; caps += SIGS[k].cap; }
    return caps;
}
void portDiff(int i, const String& oldP, const String& newP) {
    String opened = "", closed = "";
    for (int k = 0; k < NUM_SIG; k++) {
        int p = SIGS[k].port; bool a = inPortList(oldP, p), b = inPortList(newP, p);
        if (b && !a) { if (opened.length()) opened += ", "; opened += portName(p); }
        if (a && !b) { if (closed.length()) closed += ", "; closed += portName(p); }
    }
    if (opened.length()) {
        String m = devLabel(devices[i]) + F(" OPENED port ") + opened;
        logEvent("PORTS", m); tgQueue += "\n" + m; dPorts++; addDigest(m); unusualAt[i] = time(nullptr);
    }
    if (closed.length()) { String m = devLabel(devices[i]) + F(" closed port ") + closed; logEvent("PORTS", m); dPorts++; addDigest(m); }
}
// Runs once after every scan + name pass
void afterScanIntel() {
    unsigned long now = time(nullptr); if (now < 100000) return;
    unsigned long el = lastIntelScan ? (now - lastIntelScan) / 60 : 0; if (el > 60) el = 60;
    lastIntelScan = now;
    int s = slotOf(now), sp = (s + 167) % 168, sn = (s + 1) % 168;
    for (int i = 0; i < MAX_DEV; i++) {
        Dev& d = devices[i]; if (!d.used) continue;
        bool on = devOnline(d);
        if (on && onMin[i] < 60000) onMin[i] += el;
        if (on != wasOn[i] && learnDaysLeft(i) == 0 && (unusualAt[i] == 0 || now - unusualAt[i] > 6UL * 3600UL)) {
            String m = "";
            if (on && bGet(i, s) == 0 && bGet(i, sp) == 0 && bGet(i, sn) == 0) m = devLabel(d) + F(" is online at an UNUSUAL time");
            else if (!on && bGet(i, s) >= 2 && alwaysOnSlots(i) >= 150) m = devLabel(d) + F(" went OFFLINE (it is normally always on)");
            if (m.length()) { unusualAt[i] = now; dUnusual++; addDigest(timeString().substring(0, 5) + " " + m); logEvent("BEHAVIOR", m); tgQueue += "\n" + m; }
        }
        wasOn[i] = on;
    }
}

// ================================================================
//  WI-FI ENVIRONMENT LOG
// ================================================================
String bssStr(const uint8_t* b) { char t[18]; sprintf(t, "%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5]); return String(t); }
int bestChannelOverall() {
    int best = 0; long bn = 0x7FFFFFFF; int pref[3] = {1, 6, 11}; bool any = false;
    for (int k = 0; k < 3; k++) { long t = 0; for (int h = 0; h < 24; h++) { t += chHeat[h][pref[k] - 1]; if (chHeat[h][pref[k] - 1]) any = true; } if (t < bn) { bn = t; best = pref[k]; } }
    return any ? best : lastBestCh;
}
void saveAps() {
    File f = LittleFS.open("/aps.txt", "w");
    if (f) { for (int a = 0; a < MAX_AP; a++) if (aps[a].used)
        f.println(bssStr(aps[a].b) + "|" + String(aps[a].first) + "|" + String(aps[a].last) + "|" + String(aps[a].ch) + "|" + String(aps[a].enc) + "|" + aps[a].ssid);
        f.close(); }
    File h = LittleFS.open("/chheat.bin", "w"); if (h) { h.write((const uint8_t*)chHeat, sizeof(chHeat)); h.close(); }
}
void loadAps() {
    if (LittleFS.exists("/chheat.bin")) { File h = LittleFS.open("/chheat.bin", "r"); if (h) { h.read((uint8_t*)chHeat, sizeof(chHeat)); h.close(); } }
    if (!LittleFS.exists("/aps.txt")) return;
    File f = LittleFS.open("/aps.txt", "r"); if (!f) return;
    int a = 0;
    while (f.available() && a < MAX_AP) {
        String l = f.readStringUntil('\n'); l.trim(); if (l.length() < 20) continue;
        int p1 = l.indexOf('|'), p2 = l.indexOf('|', p1 + 1), p3 = l.indexOf('|', p2 + 1), p4 = l.indexOf('|', p3 + 1), p5 = l.indexOf('|', p4 + 1);
        if (p1 < 0 || p5 < 0) continue;
        unsigned int v[6];
        if (sscanf(l.substring(0, p1).c_str(), "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) continue;
        Ap& A = aps[a]; A.used = true; for (int k = 0; k < 6; k++) A.b[k] = v[k];
        A.first = l.substring(p1 + 1, p2).toInt(); A.last = l.substring(p2 + 1, p3).toInt();
        A.ch = l.substring(p3 + 1, p4).toInt(); A.enc = l.substring(p4 + 1, p5).toInt(); A.ssid = l.substring(p5 + 1); A.rssi = 0;
        a++;
    }
    f.close();
    envHaveBase = a > 0;
}
// Feed every scan result (background, WiFi tab, rogue tab) into the log
void envProcess(int n) {
    if (n <= 0) return;
    time_t now = time(nullptr); bool tv = now > 100000;
    int cnt[13]; for (int c = 0; c < 13; c++) cnt[c] = 0;
    bool baseline = !envHaveBase;
    for (int k = 0; k < n; k++) {
        int c = WiFi.channel(k); if (c >= 1 && c <= 13) cnt[c - 1]++;
        uint8_t* b = WiFi.BSSID(k); if (!b) continue;
        String ssid = WiFi.SSID(k);
        int slot = -1, freeS = -1;
        for (int a = 0; a < MAX_AP; a++) {
            if (aps[a].used && memcmp(aps[a].b, b, 6) == 0) { slot = a; break; }
            if (!aps[a].used && freeS < 0) freeS = a;
        }
        if (slot < 0) {
            if (freeS < 0) {                       // full: reuse the stalest entry if it hasn't been seen for an hour
                unsigned long old = 0xFFFFFFFFUL;
                for (int a = 0; a < MAX_AP; a++) if (aps[a].last < old) { old = aps[a].last; freeS = a; }
                if (tv && now - old < 3600) continue;
            }
            slot = freeS; Ap& A = aps[slot];
            A.used = true; memcpy(A.b, b, 6); A.ssid = ssid.substring(0, 32); A.first = tv ? now : 0; A.last = 0;
            apsDirty = true;
            if (!baseline) {
                dWifiNew++;
                String m = String(F("New Wi-Fi network nearby: ")) + (ssid.length() ? ssid : String("(hidden)")) + " ch " + String(c) + " " + String(WiFi.RSSI(k)) + " dBm";
                logEvent("WIFI", m); if (dWifiNew <= 3) addDigest(m);
            }
        }
        Ap& A = aps[slot];
        A.rssi = WiFi.RSSI(k); A.ch = c; A.enc = WiFi.encryptionType(k); if (tv) A.last = now;
        if (ssid.length() && A.ssid != ssid) A.ssid = ssid.substring(0, 32);
        // Evil twin: your network name on a radio that isn't yours (and you haven't trusted)
        if (homeSSID.length() && ssid == homeSSID) {
            String bs = bssStr(b);
            if (!bs.equalsIgnoreCase(homeBSSID) && trustB.indexOf(bs) < 0 && twinAlerted.indexOf(bs) < 0) {
                if (twinAlerted.length() < 200) twinAlerted += bs + ",";
                dTwin++; lastImpostors = (lastImpostors < 0 ? 0 : lastImpostors) + 1;
                String m = String(F("Possible EVIL TWIN of ")) + homeSSID + ": " + bs + " ch " + String(c) + " " + String(WiFi.RSSI(k)) + " dBm" + (A.enc == ENC_TYPE_NONE ? " (OPEN network!)" : "");
                logEvent("ALERT", m); addDigest(m); lastAlert = m; alarmActive = true; alarmUntil = millis() + 8000;
                tgSend(m);
            }
        }
        yield();
    }
    if (tv) {
        for (int a = 0; a < MAX_AP; a++) if (aps[a].used && aps[a].last > 100000 && now - aps[a].last > 86400UL) {
            logEvent("WIFI", String(F("Network gone (24 h unseen): ")) + (aps[a].ssid.length() ? aps[a].ssid : String("(hidden)")));
            aps[a].used = false; aps[a].ssid = ""; apsDirty = true;
        }
        int h = localtime(&now)->tm_hour;
        for (int c = 0; c < 13; c++) { int v = chHeat[h][c], t = cnt[c] * 4; if (t > 255) t = 255; chHeat[h][c] = (v == 0) ? t : (v * 3 + t) / 4; }
    }
    envHaveBase = true;
    lastWifiNets = n;
}
void envFinishPending() {        // a manual scan must not collide with a background one
    if (!envBusy) return;
    unsigned long t = millis();
    while (WiFi.scanComplete() == WIFI_SCAN_RUNNING && millis() - t < 6000) delay(20);
    int n = WiFi.scanComplete(); envBusy = false;
    if (n >= 0) { envProcess(n); WiFi.scanDelete(); }
}
void envLoop() {                 // non-blocking background scan
    if (envBusy) {
        int n = WiFi.scanComplete();
        if (n == WIFI_SCAN_RUNNING) return;
        envBusy = false;
        if (n >= 0) { envProcess(n); WiFi.scanDelete(); }
        return;
    }
    if (envMin <= 0 || enrichIdx >= 0) return;
    if (lastEnvScan && millis() - lastEnvScan < (unsigned long)envMin * 60000UL) return;
    lastEnvScan = millis(); if (!lastEnvScan) lastEnvScan = 1;
    WiFi.scanNetworks(true, true); envBusy = true;
}

// ================================================================
//  DAILY SUMMARY
// ================================================================
String fmtMin(unsigned int m) { return String(m / 60) + "h" + (m % 60 < 10 ? "0" : "") + String(m % 60) + "m"; }
String buildSummary() {
    time_t now = time(nullptr); char ds[24] = "today";
    if (now > 100000) strftime(ds, sizeof(ds), "%a %d %b", localtime(&now));
    String m = String(F("Daily summary - ")) + ds + "\n";
    m += F("\nDevices: ") + String(onlineCount()) + F(" online of ") + String(devCountUsed()) + " known";
    if (dNew) m += ", " + String(dNew) + " new";
    if (int u = unknownCount()) m += F("\nNot approved yet: ") + String(u) + " - " + unknownNames(5);
    String home = "";
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].watch)
        home += "\n  " + devLabel(devices[i]) + ": home " + fmtMin(onMin[i]) + (devOnline(devices[i]) ? " (home now)" : " (away now)");
    if (home.length()) m += F("\nWho was home:") + home;
    m += F("\nInternet (24 h): ") + netSummaryLine();
    { int sc = secCompute(); int n = secSevN; secClear(); m += F("\nSecurity: ") + String(sc) + "/100 (" + nlGrade(sc) + ")" + (n ? ", " + String(n) + F(" thing(s) to fix - /security") : String(F(", nothing to fix"))); }
    m += F("\nUnusual activity: ") + String(dUnusual) + F("  |  Port changes: ") + String(dPorts);
    m += F("\nWi-Fi: ") + String(dWifiNew) + F(" new network(s) nearby, quietest channel ") + String(bestChannelOverall()) + " (you: " + String(WiFi.channel()) + ")";
    if (dTwin) m += "\n!! " + String(dTwin) + F(" possible evil twin(s) of your network");
    m += F("\nHoneypot: ") + String(honeypotHits - hpAtSum) + " probe(s)";
    m += digest.length() ? ("\n\nDetails:" + digest) : String("\n\nNothing unusual - all quiet.");
    return m;
}
bool sendSummary() {
    bool ok = tgSend(buildSummary());
    logEvent("SUMMARY", ok ? "Daily summary sent" : "Daily summary failed - retrying in 5 min");
    if (ok) {
        dNew = dUnusual = dPorts = dWifiNew = dTwin = 0; digest = ""; hpAtSum = honeypotHits;
        for (int i = 0; i < MAX_DEV; i++) onMin[i] = 0;
        sumRetry = 0;
    } else if (sumRetry == 0) { sumRetry = 3; sumRetryAt = millis() + 300000UL; }
    return ok;
}
// Hourly bookkeeping: close the hour in each device's weekly pattern, save, maybe send the summary
void intelTick() {
    time_t now = time(nullptr); if (now < 100000) return;
    int s = slotOf(now);
    if (curSlot < 0) { curSlot = s; return; }
    if (s == curSlot) return;
    if (scannedThisHour) for (int i = 0; i < MAX_DEV; i++) if (devices[i].used) {
        bSet(i, curSlot, nlBehavStep(bGet(i, curSlot), seenHour[i]));
    }
    for (int i = 0; i < MAX_DEV; i++) { seenHour[i] = false; if (devices[i].used && learnFrom[i] < 100000) learnFrom[i] = now; }
    scannedThisHour = false; curSlot = s;
    saveBehav();
    if (apsDirty) { saveAps(); apsDirty = false; }
    saveNet();
    struct tm* tm = localtime(&now);
    if (sumOn && tm->tm_hour == sumHour && tm->tm_yday != sumDay) { sumDay = tm->tm_yday; saveConfig(); sendSummary(); }
}

// ---------------- API ----------------
String jsonNl(String t) { t.replace("\\", "\\\\"); t.replace("\"", "\\\""); t.replace("\n", "\\n"); t.replace("\r", ""); return t; }
void handleBehav() {
    String mac = server.arg("mac");
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].mac.equalsIgnoreCase(mac)) {
        String hx = ""; char t[3];
        for (int k = 0; k < 42; k++) { sprintf(t, "%02x", behav[i][k]); hx += t; }
        time_t now = time(nullptr);
        server.send(200, "application/json", "{\"v\":\"" + hx + "\",\"learn\":" + String(learnDaysLeft(i)) + ",\"slot\":" + String(now > 100000 ? slotOf(now) : -1)
            + F(",\"aon\":") + String(alwaysOnSlots(i)) + F(",\"probed\":") + String(probedAt[i]) + "}");
        return;
    }
    server.send(200, "application/json", "{\"v\":\"\",\"learn\":7,\"slot\":-1,\"aon\":0,\"probed\":0}");
}
void handleWifiEnv() {
    server.setContentLength(CONTENT_LENGTH_UNKNOWN);
    server.send(200, "application/json", "");
    String j = String(F("{\"envMin\":")) + String(envMin) + F(",\"best\":") + String(bestChannelOverall()) + ",\"cur\":" + String(WiFi.channel())
             + F(",\"home\":\"") + jsonEscape(homeSSID) + F("\",\"homeB\":\"") + homeBSSID + F("\",\"heat\":[");
    for (int h = 0; h < 24; h++) { j += (h ? ",[" : "["); for (int c = 0; c < 13; c++) { if (c) j += ","; j += String(chHeat[h][c]); } j += "]"; }
    j += F("],\"aps\":["); server.sendContent(j);
    bool first = true;
    for (int a = 0; a < MAX_AP; a++) if (aps[a].used) {
        String bs = bssStr(aps[a].b);
        bool twin = homeSSID.length() && aps[a].ssid == homeSSID && !bs.equalsIgnoreCase(homeBSSID);
        j = String(first ? "" : ",") + F("{\"ssid\":\"") + jsonEscape(aps[a].ssid) + F("\",\"b\":\"") + bs + F("\",\"ch\":") + String(aps[a].ch) + F(",\"rssi\":") + String(aps[a].rssi)
          + F(",\"enc\":\"") + encStr(aps[a].enc) + F("\",\"vendor\":\"") + jsonEscape(macVendor(bs)) + F("\",\"first\":") + String(aps[a].first) + F(",\"last\":") + String(aps[a].last)
          + F(",\"home\":") + String(bs.equalsIgnoreCase(homeBSSID) ? "true" : "false") + ",\"twin\":" + String(twin ? "true" : "false")
          + F(",\"trusted\":") + String(trustB.indexOf(bs) >= 0 ? "true" : "false") + "}";
        first = false; server.sendContent(j); yield();
    }
    server.sendContent("]}");
    server.sendContent("");
}
void handleEnvSet() { int m = server.arg("min").toInt(); if (m < 0) m = 0; if (m > 120) m = 120; envMin = m; lastEnvScan = 0; saveConfig(); server.send(200, "application/json", "{\"ok\":true}"); }
void handleWifiTrust() {
    String b = server.arg("bssid"); b.toUpperCase(); bool on = server.arg("on") != "0";
    if (b.length() == 17) {
        if (on && trustB.indexOf(b) < 0 && trustB.length() < 180) trustB += b + ",";
        if (!on) trustB.replace(b + ",", "");
        saveConfig(); logEvent("WIFI", String(on ? "Trusted " : "Untrusted ") + b);
    }
    server.send(200, "application/json", "{\"ok\":true}");
}
// Forget Wi-Fi log entries: bssids=AA:BB:..,.. (also drops them from the trusted list)
void handleWifiDelete() {
    String list = server.arg("bssids") + ","; list.toUpperCase(); int removed = 0, p = 0;
    while (p < (int)list.length()) {
        int c = list.indexOf(',', p); String b = list.substring(p, c); b.trim(); p = c + 1;
        if (b.length() != 17) continue;
        for (int a = 0; a < MAX_AP; a++) if (aps[a].used && bssStr(aps[a].b).equalsIgnoreCase(b)) { aps[a].used = false; aps[a].ssid = ""; removed++; break; }
        trustB.replace(b + ",", "");
    }
    if (removed) { saveAps(); saveConfig(); logEvent("WIFI", String(F("Forgot ")) + String(removed) + F(" network(s) from the log")); }
    server.send(200, "application/json", String(F("{\"ok\":true,\"removed\":")) + String(removed) + "}");
}
void handleSumSet() {
    if (server.hasArg("on")) sumOn = server.arg("on") == "1";
    if (server.hasArg("hour")) { int h = server.arg("hour").toInt(); if (h >= 0 && h <= 23) sumHour = h; }
    saveConfig(); server.send(200, "application/json", "{\"ok\":true}");
}
void handleSumNow() {
    if (server.arg("send") == "1") { bool ok = sendSummary(); server.send(200, "application/json", String("{\"ok\":") + (ok ? "true" : "false") + "}"); return; }
    server.send(200, "application/json", "{\"text\":\"" + jsonNl(buildSummary()) + "\"}");
}

void handleWifiScan() {
    envFinishPending();
    int n = WiFi.scanNetworks(); envProcess(n); int chan[14]; for (int i = 0; i < 14; i++) chan[i] = 0;
    String aps = "["; int shown = (n > 30) ? 30 : n;
    for (int i = 0; i < shown; i++) { int c = WiFi.channel(i); if (c >= 1 && c <= 14) chan[c - 1]++;
        if (i) aps += ",";
        aps += F("{\"ssid\":\"") + jsonEscape(WiFi.SSID(i)) + F("\",\"ch\":") + String(c) + F(",\"rssi\":") + String(WiFi.RSSI(i));
        aps += F(",\"enc\":\"") + encStr(WiFi.encryptionType(i)) + F("\",\"vendor\":\"") + jsonEscape(macVendor(WiFi.BSSIDstr(i))) + F("\",\"bssid\":\"") + WiFi.BSSIDstr(i) + "\"}";
        yield(); }
    aps += "]"; WiFi.scanDelete();
    String ch = "["; for (int i = 0; i < 14; i++) { if (i) ch += ","; ch += String(chan[i]); } ch += "]";
    lastWifiNets = shown;
    int bc = 1, bn = 100000, pref[3] = {1, 6, 11};
    for (int k = 0; k < 3; k++) if (chan[pref[k] - 1] < bn) { bn = chan[pref[k] - 1]; bc = pref[k]; }
    lastBestCh = bc;
    server.send(200, "application/json", "{\"aps\":" + aps + ",\"channels\":" + ch + "}");
}

void handleRogueSetHome() { homeSSID = WiFi.SSID(); homeBSSID = WiFi.BSSIDstr(); saveConfig();
    logEvent("SYS", String(F("Rogue baseline ")) + homeSSID);
    server.send(200, "application/json", "{\"ssid\":\"" + jsonEscape(homeSSID) + "\",\"bssid\":\"" + homeBSSID + "\"}"); }
void handleRogue() {
    if (!homeSSID.length()) { server.send(200, "application/json", "{\"home\":\"\",\"impostors\":[]}"); return; }
    envFinishPending();
    int n = WiFi.scanNetworks(); String imp = "["; bool first = true; int count = 0;
    envProcess(n);
    for (int i = 0; i < n; i++) if (WiFi.SSID(i) == homeSSID && WiFi.BSSIDstr(i) != homeBSSID && trustB.indexOf(WiFi.BSSIDstr(i)) < 0) {
        if (!first) imp += ","; first = false; count++;
        imp += F("{\"ssid\":\"") + jsonEscape(WiFi.SSID(i)) + F("\",\"bssid\":\"") + WiFi.BSSIDstr(i) + F("\",\"ch\":") + String(WiFi.channel(i)) + F(",\"rssi\":") + String(WiFi.RSSI(i)) + "}"; yield(); }
    imp += "]"; WiFi.scanDelete();
    lastImpostors = count;
    if (count) logEvent("ALERT", String(F("Evil twin x")) + String(count) + " of " + homeSSID);
    server.send(200, "application/json", "{\"home\":\"" + jsonEscape(homeSSID) + " / " + homeBSSID + F("\",\"impostors\":") + imp + "}");
}

void handleSvcAdd() { String host = server.arg("host"); int port = server.arg("port").toInt();
    bool added = false;
    if (host.length() && port > 0) for (int i = 0; i < MAX_SVC; i++) if (!services[i].used) { services[i].used = true; services[i].host = host; services[i].port = port; services[i].state = -1; services[i].ms = -1; added = true; break; }
    saveConfig(); lastSvcCheck = 0;
    server.send(200, "application/json", added ? "{\"ok\":true}" : "{\"ok\":false,\"full\":true}"); }
void handleSvcDelete() {
    String host = server.arg("host"); int port = server.arg("port").toInt(); bool removed = false;
    for (int i = 0; i < MAX_SVC; i++) if (services[i].used && services[i].port == port && services[i].host == host) {
        services[i].used = false; services[i].host = ""; removed = true; break;
    }
    if (removed) saveConfig();
    server.send(200, "application/json", removed ? "{\"ok\":true}" : "{\"ok\":false}");
}
void handleSvcClear() { for (int i = 0; i < MAX_SVC; i++) services[i].used = false; saveConfig(); server.send(200, "application/json", "{\"ok\":true}"); }
void handleSvcList() { String j = "{\"svc\":["; bool first = true;
    for (int i = 0; i < MAX_SVC; i++) { if (!services[i].used) continue; if (!first) j += ","; first = false;
        j += F("{\"host\":\"") + jsonEscape(services[i].host) + F("\",\"port\":") + String(services[i].port) + F(",\"state\":") + String(services[i].state) + F(",\"ms\":") + String(services[i].ms) + "}"; }
    j += "]}"; server.send(200, "application/json", j); }

void handleHoneypot() { String st = server.arg("state"); int port = server.arg("port").toInt(); if (port <= 0) port = 2323;
    if (st == "on") { startHoneypot(port); logEvent("SYS", String(F("Honeypot :")) + String(port)); } else { stopHoneypot(); logEvent("SYS", "Honeypot off"); }
    saveConfig(); server.send(200, "application/json", "{\"ok\":true}"); }



void handleEvents() { String j = "{\"events\":["; int cnt = (evHead < EVLOG) ? evHead : EVLOG; bool first = true;
    for (int i = 0; i < cnt; i++) { int idx = ((evHead - 1 - i) % EVLOG + EVLOG) % EVLOG; if (!evLog[idx].length()) continue; if (!first) j += ","; first = false; j += "\"" + jsonEscape(evLog[idx]) + "\""; }
    j += "]}"; server.send(200, "application/json", j); }
void handleDownloadLog() {
    server.sendHeader("Content-Disposition", "attachment; filename=netmonitor-events.txt");
    server.setContentLength(CONTENT_LENGTH_UNKNOWN); server.send(200, "text/plain", "");
    bool any = false; char buf[256];
    const char* files[] = { "/events.old", "/events.log" };
    for (const char* fn : files) {
        File f = LittleFS.open(fn, "r"); if (!f) continue;
        while (f.available()) { size_t n = f.read((uint8_t*)buf, sizeof(buf)); if (!n) break; server.sendContent(buf, n); any = true; yield(); }
        f.close();
    }
    if (!any) server.sendContent("(empty)\n");
    server.sendContent("");
}
void handleClearLog() { LittleFS.remove("/events.log"); LittleFS.remove("/events.old"); evHead = 0; for (int i = 0; i < EVLOG; i++) evLog[i] = ""; server.send(200, "application/json", "{\"ok\":true}"); }

void handleOled() { oledMsg(server.arg("text")); server.send(200, "application/json", "{\"ok\":true}"); }
void handleLed() { bool on = (server.arg("state") == "on"); digitalWrite(LED_PIN, on ? LOW : HIGH); server.send(200, "application/json", "{\"ok\":true}"); }
void handleTz() { tzOffset = (long)(server.arg("h").toFloat() * 3600); configTime(tzOffset, 0, "pool.ntp.org"); saveConfig(); server.send(200, "application/json", "{\"ok\":true}"); }
void handleDevCsv() {
    auto q = [](String v) { v.replace("\"", "\"\""); return "\"" + v + "\""; };   // CSV-quote names that may contain commas
    String csv = "ip,mac,name,announced_name,model,host,vendor,approved,watched,first_seen,last_seen\n";
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used)
        csv += devices[i].ip + "," + devices[i].mac + "," + q(devices[i].name) + "," + q(devices[i].disc) + "," + q(devices[i].model) + "," + q(devices[i].host) + "," + q(devices[i].vendor) + ","
             + (devices[i].known ? "yes" : "no") + "," + (devices[i].watch ? "yes" : "no") + "," + String(devices[i].first) + "," + String(devices[i].last) + "\n";
    server.sendHeader("Content-Disposition", "attachment; filename=devices.csv");
    server.send(200, "text/csv", csv);
}

void handleTg() {
    if (server.hasArg("token")) tgToken = server.arg("token");
    if (server.hasArg("chat")) tgChatId = server.arg("chat");
    saveConfig();
    tgSend(F("Test alert - NetMonitor is linked to your phone!"));
    server.send(200, "application/json", "{\"ok\":true}");
}

void handleAutoScan() {
    if (server.hasArg("min")) autoScanMin = server.arg("min").toInt();
    if (server.hasArg("start")) autoScanStart = server.arg("start").toInt();
    if (server.hasArg("end")) autoScanEnd = server.arg("end").toInt();
    if (autoScanStart < 1) autoScanStart = 1;
    if (autoScanEnd > 254) autoScanEnd = 254;
    if (autoScanEnd < autoScanStart) autoScanEnd = autoScanStart;
    lastAutoScan = 0;   // run soon
    saveConfig();
    logEvent("SYS", autoScanMin > 0 ? ("Auto-watch every " + String(autoScanMin) + " min") : "Auto-watch off");
    server.send(200, "application/json", "{\"ok\":true}");
}

void handleReboot() { server.send(200, "application/json", "{\"ok\":true}"); delay(200); ESP.restart(); }

// ================================================================
//  SETUP
// ================================================================
void setup() {
    Serial.begin(115200); delay(200);
    pinMode(LED_PIN, OUTPUT); digitalWrite(LED_PIN, HIGH);
#if ENABLE_OLED
    Wire.begin(OLED_SDA, OLED_SCL);
    display.begin(SSD1306_SWITCHCAPVCC, 0x3C);
    display.clearDisplay(); display.setTextSize(1); display.setTextColor(SSD1306_WHITE);
    bootSplash();
#endif

    if (!LittleFS.begin()) { LittleFS.format(); LittleFS.begin(); }
    for (int i = 0; i < MAX_SVC; i++) services[i].used = false;
    for (int i = 0; i < MAX_DEV; i++) devices[i].used = false;
    Serial.println(String(F("\nReset reason: ")) + ESP.getResetReason());
    loadEvents(); loadConfig(); loadDevices(); loadBehav(); loadAps(); loadNet(); loadSched();
    if (devCountUsed() == 0) baselineScan = true;   // first run: the first scan is your baseline (approved, one summary message)
    for (int i = 0; i < MAX_DEV; i++) { wasOn[i] = devices[i].used && devOnline(devices[i]); seenHour[i] = false; unusualAt[i] = 0; probedAt[i] = 0; onMin[i] = 0; }
    if (strlen(TG_TOKEN_HARDCODED) > 0)  tgToken  = TG_TOKEN_HARDCODED;
    if (strlen(TG_CHATID_HARDCODED) > 0) tgChatId = TG_CHATID_HARDCODED;

    WiFi.mode(WIFI_STA); WiFi.setAutoReconnect(true); WiFi.begin(ssid, password);
    int a = 0; while (WiFi.status() != WL_CONNECTED && a < 40) { delay(500); Serial.print("."); a++; }

    if (WiFi.status() == WL_CONNECTED) {
        if (!homeSSID.length()) { homeSSID = WiFi.SSID(); homeBSSID = WiFi.BSSIDstr(); }
        configTime(tzOffset, 0, "pool.ntp.org");
        oledMsg("ONLINE", WiFi.localIP().toString(), "ch " + String(WiFi.channel()));
    } else oledMsg("WiFi FAILED", "Check creds");

    MDNS.begin(HOSTNAME); ArduinoOTA.setHostname(HOSTNAME);
    ArduinoOTA.setPassword(strlen(OTA_PASSWORD) > 0 ? OTA_PASSWORD : WEB_PASS);   // never leave OTA open
    ArduinoOTA.begin();

    server.on("/", [](){ if (!webAuth()) return; handleRoot(); });
    server.on("/api/status", [](){ if (!webAuth()) return; handleStatus(); });
    server.on("/api/devscan", [](){ if (!webAuth() || !apiPost()) return; handleDevScan(); });
    server.on("/api/devlist", [](){ if (!webAuth()) return; handleDevList(); });
    server.on("/api/devforget", [](){ if (!webAuth() || !apiPost()) return; handleDevForget(); });
    server.on("/api/devname", [](){ if (!webAuth() || !apiPost()) return; handleDevName(); });
    server.on("/api/devwatch", [](){ if (!webAuth() || !apiPost()) return; handleDevWatch(); });
    server.on("/api/dev/delete", [](){ if (!webAuth() || !apiPost()) return; handleDevDelete(); });
    server.on("/api/net", [](){ if (!webAuth()) return; handleNet(); });
    server.on("/api/security", [](){ if (!webAuth()) return; handleSecurity(); });
    server.on("/api/sched", [](){ if (!webAuth()) return; handleSchedList(); });
    server.on("/api/sched/set", [](){ if (!webAuth() || !apiPost()) return; handleSchedSet(); });
    server.on("/api/sched/del", [](){ if (!webAuth() || !apiPost()) return; handleSchedDel(); });
    server.on("/api/discover", [](){ if (!webAuth() || !apiPost()) return; handleDiscover(); });
    server.on("/api/tg/cmd", [](){ if (!webAuth() || !apiPost()) return; handleTgCmd(); });
    server.on("/api/mute", [](){ if (!webAuth() || !apiPost()) return; handleMute(); });
    server.on("/api/dev/approve", [](){ if (!webAuth() || !apiPost()) return; handleDevApprove(); });
    server.on("/api/svc/delete", [](){ if (!webAuth() || !apiPost()) return; handleSvcDelete(); });
    server.on("/api/wifi/delete", [](){ if (!webAuth() || !apiPost()) return; handleWifiDelete(); });
    server.on("/api/awaymin", [](){ if (!webAuth() || !apiPost()) return; handleAwayMin(); });
    server.on("/api/behav", [](){ if (!webAuth()) return; handleBehav(); });
    server.on("/api/wifienv", [](){ if (!webAuth()) return; handleWifiEnv(); });
    server.on("/api/envset", [](){ if (!webAuth() || !apiPost()) return; handleEnvSet(); });
    server.on("/api/wifitrust", [](){ if (!webAuth() || !apiPost()) return; handleWifiTrust(); });
    server.on("/api/sumset", [](){ if (!webAuth() || !apiPost()) return; handleSumSet(); });
    server.on("/api/sumnow", [](){ if (!webAuth() || (server.hasArg("send") && !apiPost())) return; handleSumNow(); });   // preview = GET, send = POST
    server.on("/api/wol", [](){ if (!webAuth() || !apiPost()) return; handleWol(); });
    server.on("/api/devprobe", [](){ if (!webAuth()) return; handleDevProbe(); });
    server.on("/download/devices.csv", [](){ if (!webAuth()) return; handleDevCsv(); });
    server.on("/api/tg", [](){ if (!webAuth() || !apiPost()) return; handleTg(); });
    server.on("/api/autoscan", [](){ if (!webAuth() || !apiPost()) return; handleAutoScan(); });
    server.on("/api/autoprobe", []() { if (!webAuth() || !apiPost()) return; autoProbe = (server.arg("on") == "1"); saveConfig(); server.send(200, "application/json", "{\"ok\":true}"); });
    server.on("/api/arpreset", []() { if (!webAuth() || !apiPost()) return;
        String gw = WiFi.gatewayIP().toString(); gatewayMAC = "";
        for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].ip == gw) { gatewayMAC = devices[i].mac; break; }
        arpAlert = false; arpMsg = ""; saveConfig();
        logEvent("SYS", String(F("ARP baseline reset (")) + gatewayMAC + ")");
        server.send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/rlink", []() { if (!webAuth() || !apiPost()) return;
        if (server.hasArg("en")) routerLink = (server.arg("en") == "1");
        if (server.hasArg("host") && server.arg("host").length()) routerHost = server.arg("host");
        if (server.hasArg("port")) routerPort = server.arg("port").toInt();
        if (server.hasArg("path") && server.arg("path").length()) routerPath = server.arg("path");
        saveConfig();
        server.send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/mqtt", []() { if (!webAuth() || !apiPost()) return;
        if (server.hasArg("en")) mqttEnabled = (server.arg("en") == "1");
        if (server.hasArg("host")) mqttHost = server.arg("host");
        if (server.hasArg("port")) mqttPort = server.arg("port").toInt();
        if (server.hasArg("user")) mqttUser = server.arg("user");
        if (server.hasArg("pass")) mqttPass = server.arg("pass");
        if (server.hasArg("pfx") && server.arg("pfx").length()) mqttPrefix = server.arg("pfx");
        saveConfig(); lastMqttTry = 0;
#if ENABLE_MQTT
        if (!mqttEnabled && mqtt.connected()) mqtt.disconnect();
#endif
        server.send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/wifiscan", [](){ if (!webAuth()) return; handleWifiScan(); });
    server.on("/api/rogue", [](){ if (!webAuth()) return; handleRogue(); });
    server.on("/api/rogue/sethome", [](){ if (!webAuth() || !apiPost()) return; handleRogueSetHome(); });
    server.on("/api/svc/add", [](){ if (!webAuth() || !apiPost()) return; handleSvcAdd(); });
    server.on("/api/svc/clear", [](){ if (!webAuth() || !apiPost()) return; handleSvcClear(); });
    server.on("/api/svc/list", [](){ if (!webAuth()) return; handleSvcList(); });
    server.on("/api/honeypot", [](){ if (!webAuth() || !apiPost()) return; handleHoneypot(); });


    server.on("/api/events", [](){ if (!webAuth()) return; handleEvents(); });
    server.on("/download/log", [](){ if (!webAuth()) return; handleDownloadLog(); });
    server.on("/api/log/clear", [](){ if (!webAuth() || !apiPost()) return; handleClearLog(); });
    server.on("/api/oled", [](){ if (!webAuth() || !apiPost()) return; handleOled(); });
    server.on("/api/led", [](){ if (!webAuth() || !apiPost()) return; handleLed(); });
    server.on("/api/tz", [](){ if (!webAuth() || !apiPost()) return; handleTz(); });
    server.on("/api/reboot", [](){ if (!webAuth() || !apiPost()) return; handleReboot(); });
    server.collectHeaders("X-NM");   // read by apiPost()
    server.onNotFound([]() { server.send(404, "text/plain", "Not Found"); });

    server.begin(); MDNS.addService("http", "tcp", 80);
    wolUdp.begin(9);   // init UDP so Wake-on-LAN can broadcast magic packets
    logEvent("SYS", String(F("Boot - online ")) + WiFi.localIP().toString());
    Serial.println(String(F("Portal: http://")) + String(HOSTNAME) + F(".local (") + WiFi.localIP().toString() + ")");
}

// ================================================================
//  OLED: live per-tab screens
// ================================================================
int idleCount() { int c = 0; for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devState(devices[i]) == 1) c++; return c; }
int onlineCount() {
    int c = 0;
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devState(devices[i]) == 2) c++;
    return c;
}
#if ENABLE_OLED
void drawBars(int x, int y, int rssi) {
    int lit = 0;
    if (rssi >= -55) lit = 5; else if (rssi >= -65) lit = 4; else if (rssi >= -72) lit = 3; else if (rssi >= -80) lit = 2; else if (rssi > -100) lit = 1;
    for (int b = 0; b < 5; b++) { int h = 3 + b * 3; int bx = x + b * 6; int by = y + 15 - h;
        if (b < lit) display.fillRect(bx, by, 4, h, SSD1306_WHITE); else display.drawRect(bx, by, 4, h, SSD1306_WHITE); }
}
// Yellow title strip + divider; body goes below y16 (the blue zone)
void oledHeader(const String& t) {
    display.clearDisplay(); display.setTextSize(1); display.setTextColor(SSD1306_WHITE);
    display.setCursor(0, 0); display.print(t);
    display.drawLine(0, 15, 127, 15, SSD1306_WHITE);
}
void bootSplash() {
    for (int p = 0; p <= 100; p += 10) {
        display.clearDisplay(); display.setTextColor(SSD1306_WHITE);
        display.setTextSize(2); display.setCursor(4, 2); display.print(F("NETMONITOR"));
        display.setTextSize(1); display.setCursor(52, 24); display.print("PRO");
        display.drawRect(14, 42, 100, 10, SSD1306_WHITE);
        display.fillRect(16, 44, p * 96 / 100, 6, SSD1306_WHITE);
        display.setCursor(34, 55); display.print(F("booting..."));
        display.display(); delay(55);
    }
}
String homeLine() {   // "home: A, B" for watched devices that are online
    String h = ""; int w = 0;
    for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].watch) { w++;
        if (devOnline(devices[i])) { if (h.length()) h += ","; h += devLabel(devices[i]); } }
    if (!w) return "up " + uptimeStr();
    return "home: " + (h.length() ? h : String("nobody"));
}
void renderOledView() {
    String v = currentView; String ip = WiFi.localIP().toString(); int rssi = WiFi.RSSI();
    unsigned long now = time(nullptr);
    if (v == "dev") {
        int tot = devCountUsed(), on = onlineCount();
        oledHeader(String(F("DEVICES  ")) + String(tot)); drawBars(104, 0, rssi);
        int idx = 0;                              // live grid: filled square = online
        for (int i = 0; i < MAX_DEV && idx < 42; i++) {
            if (!devices[i].used) continue;
            int col = idx % 14, row = idx / 14, x = 2 + col * 9, y = 20 + row * 9;
            bool onl = devState(devices[i]) == 2;
            if (onl) display.fillRect(x, y, 6, 6, SSD1306_WHITE); else display.drawRect(x, y, 6, 6, SSD1306_WHITE);
            idx++;
        }
        display.setCursor(0, 55); display.print("online " + String(on) + "/" + String(tot));
    } else if (v == "wifi") {
        oledHeader(String(F("WIFI  nets ")) + String(lastWifiNets)); drawBars(104, 0, rssi);
        display.setTextSize(2); display.setCursor(0, 24); display.print("ch " + String(lastBestCh)); display.setTextSize(1);
        display.setCursor(0, 44); display.print(F("best free channel"));
        display.setCursor(0, 55); display.print(String(F("you are on ch ")) + String(WiFi.channel()));
    } else if (v == "rogue") {
        oledHeader(F("ROGUE AP"));
        display.setTextSize(2); display.setCursor(0, 24);
        if (lastImpostors > 0) display.print("! " + String(lastImpostors)); else display.print(lastImpostors == 0 ? "CLEAR" : "--");
        display.setTextSize(1);
        display.setCursor(0, 44); display.print(lastImpostors > 0 ? "EVIL TWIN(S)!" : "no impostors");
        display.setCursor(0, 55); display.print(homeSSID.substring(0, 21));
    } else if (v == "svc") {
        int up = 0, tot = 0; for (int i = 0; i < MAX_SVC; i++) if (services[i].used) { tot++; if (services[i].state == 1) up++; }
        oledHeader(F("SERVICES UP"));
        display.setTextSize(3); display.setCursor(30, 28); display.print(String(up) + "/" + String(tot)); display.setTextSize(1);
    } else if (v == "hp") {
        oledHeader(F("HONEYPOT"));
        display.setTextSize(3); display.setCursor(8, 24); display.print(String(honeypotHits)); display.setTextSize(1);
        display.setCursor(0, 55); display.print(honeypotEnabled ? (String(F("running :")) + String(honeypotPort)) : "stopped");
    } else if (v == "events") {
        oledHeader(F("LAST EVENT"));
        String last = evHead > 0 ? evLog[(evHead - 1) % EVLOG] : "(none)";
        for (int line = 0; line < 5; line++) { int st = line * 21; if (st >= (int)last.length()) break; display.setCursor(0, 20 + line * 9); display.print(last.substring(st, st + 21)); }
    } else if (v == "sys") {
        oledHeader("SYSTEM");
        display.setCursor(0, 22); display.print(ip);
        display.setCursor(0, 34); display.print("RAM  " + String(ESP.getFreeHeap() / 1024) + " KB");
        display.setCursor(0, 44); display.print("Net  " + String(netUp ? "UP" : "DOWN"));
        display.setCursor(0, 55); display.print(timeString());
    } else {   // dash
        oledHeader(F("NETMONITOR")); drawBars(104, 0, rssi);
        display.setTextSize(2); display.setCursor(0, 20); display.print(timeString()); display.setTextSize(1);
        display.setCursor(0, 40); display.print("on " + String(onlineCount()) + "/" + String(devCountUsed()) + "  net " + String(netUp ? "UP" : "DOWN"));
        display.setCursor(0, 52); display.print(homeLine().substring(0, 21));
    }
    display.display();
}
#endif

// ================================================================
//  MQTT / Home Assistant
// ================================================================
#if ENABLE_MQTT
uint32_t mqttTrk = 0;                 // which device slots have a tracker announced
uint8_t trkMac[MAX_DEV][6];           // MAC of each announced tracker, so it can be removed after the slot is freed
void mqttPub(const String& sub, const String& val) {
    mqtt.publish((mqttPrefix + "/" + sub).c_str(), val.c_str(), true);   // retained
}
// Home Assistant auto-discovery. Everything is built from flash strings so it costs no RAM.
void mqttDisc(const __FlashStringHelper* comp, const __FlashStringHelper* id, const __FlashStringHelper* name,
              const __FlashStringHelper* topic, const __FlashStringHelper* extra) {
    String t = String(F("homeassistant/")) + comp + F("/nm_") + id + F("/config");
    String p = String(F("{\"name\":\"NetMonitor ")) + name + F("\",\"stat_t\":\"") + mqttPrefix + "/" + topic + F("\",\"uniq_id\":\"nm_") + id + "\"," + extra
             + F("\"dev\":{\"ids\":[\"netmonitor\"],\"name\":\"NetMonitor\",\"mf\":\"DIY\",\"mdl\":\"ESP8266\"}}");
    mqtt.publish(t.c_str(), p.c_str(), true);
}
void mqttDiscovery() {
    mqttDisc(F("sensor"), F("devices"), F("Devices"), F("devices"), F("\"ic\":\"mdi:lan\","));
    mqttDisc(F("sensor"), F("online"), F("Online"), F("online"), F("\"ic\":\"mdi:lan-connect\","));
    mqttDisc(F("sensor"), F("rssi"), F("RSSI"), F("rssi"), F("\"unit_of_meas\":\"dBm\",\"dev_cla\":\"signal_strength\","));
    mqttDisc(F("sensor"), F("unknown"), F("Unknown Devices"), F("unknown"), F("\"ic\":\"mdi:help-network\","));
    mqttDisc(F("sensor"), F("latency"), F("Internet Latency"), F("latency"), F("\"unit_of_meas\":\"ms\",\"ic\":\"mdi:timer-outline\","));
    mqttDisc(F("sensor"), F("security"), F("Security Score"), F("security_score"), F("\"ic\":\"mdi:shield-check\","));
    mqttDisc(F("sensor"), F("home_count"), F("People Home"), F("home_count"), F("\"ic\":\"mdi:account-multiple\","));
    mqttDisc(F("binary_sensor"), F("net"), F("Internet"), F("internet"), F("\"dev_cla\":\"connectivity\","));
    mqttDisc(F("binary_sensor"), F("arp"), F("ARP Alert"), F("arp_alert"), F("\"dev_cla\":\"problem\","));
    mqttDisc(F("binary_sensor"), F("occupied"), F("Home Occupied"), F("occupied"), F("\"dev_cla\":\"occupancy\","));
    mqttTrk = 0;   // (re)announce the per-person trackers on the next state publish
}
// One device_tracker per watched device (home / not_home), removed again when you unwatch or forget it
void mqttTrackers() {
    for (int i = 0; i < MAX_DEV; i++) {
        bool want = devices[i].used && devices[i].watch && devices[i].mac.length() == 17;   // no tracker without a real MAC (USE_ARP 0)
        char id[13];
        if (want) { String m = devices[i].mac; m.replace(":", ""); m.toLowerCase(); strncpy(id, m.c_str(), 12); id[12] = 0; for (int k = 0; k < 6; k++) trkMac[i][k] = strtoul(m.substring(k * 2, k * 2 + 2).c_str(), nullptr, 16); }
        else if (mqttTrk & (1UL << i)) snprintf(id, sizeof(id), "%02x%02x%02x%02x%02x%02x", trkMac[i][0], trkMac[i][1], trkMac[i][2], trkMac[i][3], trkMac[i][4], trkMac[i][5]);
        else continue;
        String cfg = String(F("homeassistant/device_tracker/nm_")) + id + F("/config");
        if (!want) { mqtt.publish(cfg.c_str(), "", true); mqttTrk &= ~(1UL << i); continue; }   // empty retained config = remove
        String st = mqttPrefix + F("/presence/") + id;
        if (!(mqttTrk & (1UL << i))) {
            String p = String(F("{\"name\":\"")) + jsonEscape(devLabel(devices[i])) + F("\",\"stat_t\":\"") + st + F("\",\"uniq_id\":\"nm_trk_") + id
                     + F("\",\"pl_home\":\"home\",\"pl_not_home\":\"not_home\",\"source_type\":\"router\",\"dev\":{\"ids\":[\"netmonitor\"],\"name\":\"NetMonitor\"}}");
            if (mqtt.publish(cfg.c_str(), p.c_str(), true)) mqttTrk |= (1UL << i);
        }
        mqtt.publish(st.c_str(), devOnline(devices[i]) ? "home" : "not_home", true);
    }
}
void mqttPublishState() {
    if (!mqtt.connected()) return;
    mqttPub("devices", String(devCountUsed()));
    mqttPub("online", String(onlineCount()));
    mqttPub("unknown", String(unknownCount()));
    if (netLastMs >= 0) mqttPub("latency", String(netLastMs));
    secRefresh(); if (secScoreCache >= 0) mqttPub("security_score", String(secScoreCache));
    mqttPub("rssi", String(WiFi.RSSI()));
    mqttPub("honeypot_hits", String(honeypotHits));
    mqttPub("uptime", uptimeStr());
    mqttPub("internet", netUp ? "ON" : "OFF");
    mqttPub("arp_alert", arpAlert ? "ON" : "OFF");
    { int w = 0, h = 0; for (int i = 0; i < MAX_DEV; i++) if (devices[i].used && devices[i].watch) { w++; if (devOnline(devices[i])) h++; }
      mqttPub("home_count", String(h)); if (w) mqttPub("occupied", h ? "ON" : "OFF"); }
    mqttTrackers();
    mqttPub("status", "online");
}
bool mqttReconnect() {
    if (!mqttEnabled || mqttHost.length() == 0 || WiFi.status() != WL_CONNECTED) return false;
    mqtt.setServer(mqttHost.c_str(), mqttPort);
    mqtt.setBufferSize(512);   // discovery payloads exceed the 256-byte default
    String cid = String(F("netmonitor-")) + WiFi.macAddress();
    bool ok = mqttUser.length() ? mqtt.connect(cid.c_str(), mqttUser.c_str(), mqttPass.c_str()) : mqtt.connect(cid.c_str());
    if (ok) { logEvent("MQTT", String(F("Connected to ")) + mqttHost); mqttDiscovery(); mqttPublishState(); }
    return ok;
}
void mqttLoop() {
    if (!mqttEnabled) return;
    if (!mqtt.connected()) { if (millis() - lastMqttTry >= 5000) { lastMqttTry = millis(); mqttReconnect(); } return; }
    mqtt.loop();
    if (millis() - lastMqttPub >= 15000) { lastMqttPub = millis(); mqttPublishState(); }
}
#else
void mqttLoop() {}
#endif

// ================================================================
//  LOOP
// ================================================================
void loop() {
    server.handleClient(); MDNS.update(); ArduinoOTA.handle(); honeypotLoop(); mqttLoop();
    if (scanRequested && enrichIdx < 0) {   // /scan from Telegram
        scanRequested = false; deviceScan(autoScanStart, autoScanEnd); startEnrich(autoProbe);
        if (discStep < 0) nextDisc = millis();
        logEvent("SYS", F("Scan requested via Telegram"));
    }
    tgLoop();
    discLoop();
    schedLoop();
    enrichStep();
    envLoop();
    if (millis() - lastIntelTick >= 10000) { lastIntelTick = millis(); intelTick(); }
    if (sumRetry > 0 && (long)(millis() - sumRetryAt) >= 0) { sumRetry--; if (sendSummary()) sumRetry = 0; else sumRetryAt = millis() + 300000UL; }

    if (millis() - lastSvcCheck >= 15000) { lastSvcCheck = millis(); checkServices(); }

    // Internet (WAN) reachability + latency: TCP-connect to a public DNS every 30 s
    if (millis() - lastNetCheck >= 30000) { lastNetCheck = millis(); checkInternet(); }

    // Automatic background device sweep -> upsertDevice() fires new-device alerts/Telegram on its own
    if (autoScanMin > 0 && millis() - lastAutoScan >= (unsigned long)autoScanMin * 60000UL) {
        lastAutoScan = millis();
        deviceScan(autoScanStart, autoScanEnd);
        if (enrichIdx < 0) startEnrich(autoProbe);
        logEvent("SYS", String(F("Auto-scan done (")) + String(devCountUsed()) + F(" devices)"));
    }

    if (alarmActive && millis() > alarmUntil) alarmActive = false;

#if ENABLE_OLED
    bool browserActive = (millis() - lastViewMs < 12000);
    // Faster refresh (1.2s) while a browser is actively driving the view; relaxed (4s) as a screensaver
    if (millis() - lastOled >= (unsigned long)(browserActive ? 1200 : 4000)) {
        lastOled = millis(); display.invertDisplay(alarmActive);
        if (WiFi.status() == WL_CONNECTED) {
            if (alarmActive) oledMsg("!! ALERT !!", lastAlert.substring(0, 20), "");
            else if (browserActive) renderOledView();   // mirror the tab you're looking at
            else { oledPage = (oledPage + 1) % 4;        // screensaver rotation when idle
                if (oledPage == 0) oledMsg("ONLINE", WiFi.localIP().toString(), timeString());
                else if (oledPage == 1) oledMsg("Devices " + String(devCountUsed()), "Online " + String(onlineCount()), "ch " + String(WiFi.channel()));
                else if (oledPage == 3) oledMsg("WHO'S HOME", homeLine().substring(0, 21), "online " + String(onlineCount()) + "/" + String(devCountUsed()));
                else oledMsg("Internet " + String(netUp ? "UP" : "DOWN"), honeypotEnabled ? ("HP :" + String(honeypotPort)) : "HP off", "Hits " + String(honeypotHits)); }
        }
    }
#endif
}
