// PC-side tests for functions taken from NetMonitor_PRO.ino. Run: tests/run_tests.sh
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Just enough of Arduino's String and flash helpers to build the extracted code.
#define PROGMEM
#define F(s) s
#define strncpy_P strncpy
#define pgm_read_dword(p) (*(const uint32_t*)(p))
#define pgm_read_word(p) (*(const uint16_t*)(p))
class String {
    std::string s;
public:
    String(const char* c = "") : s(c) {}
    String(int n) : s(std::to_string(n)) {}
    String(unsigned int n) : s(std::to_string(n)) {}
    friend String operator+(const String& a, const String& b) { String o; o.s = a.s + b.s; return o; }
    unsigned int length() const { return s.size(); }
    char operator[](unsigned int i) const { return i < s.size() ? s[i] : 0; }
    char charAt(unsigned int i) const { return (*this)[i]; }
    void operator+=(char c) { s += c; }
    void reserve(unsigned int n) { s.reserve(n); }
    bool startsWith(const char* p) const { return s.compare(0, std::strlen(p), p) == 0; }
    void trim() { size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t"); s = a == std::string::npos ? "" : s.substr(a, b - a + 1); }
    const char* c_str() const { return s.c_str(); }
};
static int autoScanMin, awayMin;

// A pretend network for the honeypot: a clock, one listening port, and counters.
static uint32_t now = 1000; static uint32_t millis() { return now; }
static bool probeWaiting, portBusy, discordUp = true; static unsigned int longestWait;
static int logLines, alerts; static unsigned long logged, alerted; static std::string lastAlert;
struct IPAddress { String toString() const { return "192.168.1.20"; } };
struct WiFiClient {
    bool there; explicit operator bool() const { return there; }
    IPAddress remoteIP() const { return {}; }
    void println(const char*) {}
    void stop(unsigned int ms = 300) { if (ms > longestWait) longestWait = ms; }
};
struct WiFiServer {
    bool open; explicit WiFiServer(int) : open(false) {}
    void begin() { open = !portBusy; } void stop() { open = false; }
    int status() const { return open; }
    WiFiClient accept() { bool p = open && probeWaiting; probeWaiting = false; return {p}; }
};
static WiFiServer honeypot(0); static bool honeypotEnabled; static int honeypotPort = 2323; static unsigned long honeypotHits;
static String discordUrl = "https://discord.com/api/webhooks/1/x";
static unsigned long hitsIn(const String& m) { const char* p = std::strstr(m.c_str(), "(+"); return 1 + (p ? std::strtoul(p + 2, nullptr, 10) : 0); }
static void logEvent(const String&, const String& m) { logLines++; logged += hitsIn(m); }
static bool sendAlert(const String& m) { alerts++; lastAlert = m.c_str(); if (discordUp) alerted += hitsIn(m); return discordUp; }
#include "logic_extracted.h"

static int fails = 0, checks = 0;
#define CHECK(ok) do { checks++; if (!(ok)) { fails++; std::printf("FAIL line %d: %s\n", __LINE__, #ok); } } while (0)
#define CHECK_STR(a, b) do { String _a = (a); checks++; if (std::strcmp(_a.c_str(), b)) { fails++; std::printf("FAIL line %d: got \"%s\", expected \"%s\"\n", __LINE__, _a.c_str(), b); } } while (0)

static void testVendorTable() {
    const unsigned names = sizeof(OUI_NAME_OFS) / sizeof(OUI_NAME_OFS[0]);
    CHECK(NUM_OUI == 15360);
    CHECK(names == 167);
    for (unsigned i = 0; i < names; i++) CHECK(OUI_NAME_OFS[i] < sizeof(OUI_NAMES) && (i == 0 || OUI_NAMES[OUI_NAME_OFS[i] - 1] == 0));
    for (int i = 0; i < NUM_OUI; i++) {
        uint32_t oui = OUI_TAB[i] >> 8, brand = OUI_TAB[i] & 0xFF;
        CHECK(brand < names);
        CHECK(i == 0 || (OUI_TAB[i - 1] >> 8) < oui);   // sorted, no duplicates: the search depends on it
        char mac[18]; std::snprintf(mac, sizeof(mac), "%02X:%02X:%02X:12:34:56", oui >> 16, (oui >> 8) & 255, oui & 255);
        CHECK_STR(macVendor(mac), OUI_NAMES + OUI_NAME_OFS[brand]);
    }
    CHECK_STR(macVendor("84:F3:EB:00:00:01"), "Espressif");
    CHECK_STR(macVendor("84:f3:eb:00:00:01"), "Espressif");
    CHECK_STR(macVendor("00:00:00:00:00:00"), "Unknown");
    CHECK_STR(macVendor("DA:A1:19:00:00:01"), "Private (randomized)");
    CHECK_STR(macVendor(""), "?");
    CHECK_STR(macVendor("84:F3"), "?");
}

static void testText() {
    CHECK_STR(jsonEscape("a\"b\\c"), "a\\\"b\\\\c");
    CHECK_STR(jsonEscape("line\nbreak\x7F"), "line break ");
    CHECK_STR(cleanField(" a|b\nc "), "a/b c");
    CHECK(cleanField("0123456789012345678901234567890123456789012345").length() == 40);
}

static void testTimings() {
    const int in[][2]   = {{-5, 1}, {1, 1}, {5, 15}, {10, 15}, {500, 15}, {0, 500}};
    const int want[][2] = {{0, 3},  {3, 9}, {5, 15}, {10, 30}, {120, 240}, {0, 240}};
    for (int i = 0; i < 6; i++) { autoScanMin = in[i][0]; awayMin = in[i][1]; fixTimings(); CHECK(autoScanMin == want[i][0]); CHECK(awayMin == want[i][1]); }
}

static void testWebhook() {
    CHECK(validWebhook("https://discord.com/api/webhooks/1/x"));
    CHECK(validWebhook("https://discordapp.com/api/webhooks/1/x"));
    CHECK(!validWebhook("http://discord.com/api/webhooks/1/x"));
    CHECK(!validWebhook("https://discord.com.example.org/api/webhooks/1/x"));
    CHECK(!validWebhook("https://example.org/?https://discord.com/api/webhooks/1/x"));
    CHECK(!validWebhook(""));
}

static void run(uint32_t ms, bool probing) { for (uint32_t end = now + ms; now != end; now += 50) { probeWaiting = probing; honeypotLoop(); } }

static void testHoneypot() {
    CHECK(!hpDue(0, 0, 5000, 1000)); CHECK(hpDue(1, 0, 5000, 1000));
    CHECK(!hpDue(1, 4500, 5000, 1000)); CHECK(hpDue(1, 4000, 5000, 1000));
    CHECK(!hpDue(1, 0xFFFFFF00u, 100, 1000)); CHECK(hpDue(1, 0xFFFFFF00u, 1000, 1000));   // the clock wraps every 49 days

    CHECK(!startHoneypot(80)); CHECK(!startHoneypot(0)); CHECK(!startHoneypot(65536)); CHECK(!honeypotEnabled);
    portBusy = true; CHECK(!startHoneypot(2323)); CHECK(!honeypotEnabled); portBusy = false;
    run(1000, true); CHECK(honeypotHits == 0);         // off: nothing is counted
    CHECK(startHoneypot(2323)); CHECK(honeypotEnabled);

    run(50, true); run(50, false);                     // one probe is reported straight away
    CHECK(logLines == 1); CHECK(alerts == 1);
    run(300000, true);                                 // 5 minutes of non-stop probing
    CHECK(honeypotHits == 6001); CHECK(logLines <= 6); CHECK(alerts == 1); CHECK(longestWait == 1);
    run(600000, false);                                // quiet again: the rest is reported, nothing is lost
    CHECK(alerts == 2); CHECK(logged == honeypotHits); CHECK(alerted == honeypotHits);
    CHECK(lastAlert == "Honeypot probe from 192.168.1.20 (+5999 more since last alert)");
    discordUp = false; run(600000, false); run(50, true); run(600000, false);
    CHECK(alerts >= 3 && alerted == honeypotHits - 1);   // Discord down: kept
    discordUp = true; run(600000, false); CHECK(alerted == honeypotHits);
}

int main() {
    testVendorTable(); testText(); testTimings(); testWebhook(); testHoneypot();
    std::printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
