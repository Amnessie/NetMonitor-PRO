// PC-side unit tests for the @hosttest block of NetMonitor_PRO_v18.ino. Run: tests/run_tests.sh
#include <cstdio>
#include <cstring>
#include "logic_extracted.h"

static int fails = 0, checks = 0;
#define CHECK_EQ(a, b) do { long _a = (long)(a), _b = (long)(b); checks++; \
    if (_a != _b) { fails++; std::printf("FAIL %s:%d  %s == %ld, expected %ld\n", __FILE__, __LINE__, #a, _a, _b); } } while (0)

static const unsigned long T = 1700000000UL;   // a valid epoch ("now")

static void testDevState() {
    // never seen / clock not synced
    CHECK_EQ(nlDevState(0, T, 15, 5), 0);
    CHECK_EQ(nlDevState(50000, T, 15, 5), 0);
    // seen in (or after) the last sweep
    CHECK_EQ(nlDevState(T, T, 15, 5), 2);
    CHECK_EQ(nlDevState(T + 10, T, 15, 5), 2);
    // auto-scan every 5 min: grace = 5*120+30 = 630 s
    CHECK_EQ(nlDevState(T - 630, T, 15, 5), 2);
    CHECK_EQ(nlDevState(T - 631, T, 15, 5), 1);
    // idle until the away window (15 min = 900 s) runs out
    CHECK_EQ(nlDevState(T - 899, T, 15, 5), 1);
    CHECK_EQ(nlDevState(T - 900, T, 15, 5), 0);
    // auto-scan off: no idle state, online until away
    CHECK_EQ(nlDevState(T - 800, T, 15, 0), 2);
    CHECK_EQ(nlDevState(T - 900, T, 15, 0), 0);
    // away window shorter than the grace period: away wins
    CHECK_EQ(nlDevState(T - 300, T, 3, 10), 0);
}

static void testBehavPacking() {
    uint8_t row[42];
    std::memset(row, 0, sizeof(row));
    for (int s = 0; s < 168; s++) nlBehavSet(row, s, s % 4);
    for (int s = 0; s < 168; s++) CHECK_EQ(nlBehavGet(row, s), s % 4);
    // writing one slot leaves its neighbours alone
    nlBehavSet(row, 5, 0);
    CHECK_EQ(nlBehavGet(row, 4), 0);
    CHECK_EQ(nlBehavGet(row, 5), 0);
    CHECK_EQ(nlBehavGet(row, 6), 2);
    CHECK_EQ(nlBehavGet(row, 7), 3);
    // values are masked to 2 bits
    nlBehavSet(row, 10, 7);
    CHECK_EQ(nlBehavGet(row, 10), 3);
    CHECK_EQ(nlBehavGet(row, 11), 3);
    CHECK_EQ(nlBehavGet(row, 9), 1);
}

static void testBehavStep() {
    CHECK_EQ(nlBehavStep(0, true), 2);
    CHECK_EQ(nlBehavStep(2, true), 3);
    CHECK_EQ(nlBehavStep(3, true), 3);
    CHECK_EQ(nlBehavStep(3, false), 2);
    CHECK_EQ(nlBehavStep(1, false), 0);
    CHECK_EQ(nlBehavStep(0, false), 0);
}

static void testLearnDays() {
    CHECK_EQ(nlLearnDaysLeft(0, T, 7), 7);              // learning not started
    CHECK_EQ(nlLearnDaysLeft(T, 0, 7), 7);              // clock not synced
    CHECK_EQ(nlLearnDaysLeft(T, T, 7), 7);
    CHECK_EQ(nlLearnDaysLeft(T, T + 86399, 7), 7);
    CHECK_EQ(nlLearnDaysLeft(T, T + 86400, 7), 6);
    CHECK_EQ(nlLearnDaysLeft(T, T + 7 * 86400 - 1, 7), 1);
    CHECK_EQ(nlLearnDaysLeft(T, T + 7 * 86400, 7), 0);
    CHECK_EQ(nlLearnDaysLeft(T, T + 30 * 86400, 7), 0);
}

static void testMacOui() {
    CHECK_EQ(nlMacOui("84:F3:EB:6A:DC:85"), 0x84F3EB);
    CHECK_EQ(nlMacOui("84:f3:eb:6a:dc:85"), 0x84F3EB);
    CHECK_EQ(nlMacOui("84-F3-EB-6A-DC-85"), 0x84F3EB);
    CHECK_EQ(nlMacOui("00:00:00:00:00:00"), 0);
    // locally administered bit (2nd hex digit has bit 1 set): 2, 3, 6, 7, A, B, E, F
    CHECK_EQ(nlMacOui("DA:A1:19:00:00:01"), -2);
    CHECK_EQ(nlMacOui("02:00:00:00:00:00"), -2);
    // malformed
    CHECK_EQ(nlMacOui("n/a"), -1);
    CHECK_EQ(nlMacOui(""), -1);
    CHECK_EQ(nlMacOui("84:F3"), -1);
}

static void testNetHistory() {
    static NlNetBucket r[NL_NET_BUCKETS];
    uint32_t lastP = 0;
    const uint32_t t0 = 1700000100UL;              // start of a 5-minute period (t0 % 300 == 0)
    CHECK_EQ(t0 % NL_NET_PERIOD, 0);
    int up, avg;
    // the first record clears whatever was in the ring
    for (int i = 0; i < NL_NET_BUCKETS; i++) r[i] = NlNetBucket{999, 9, 9};
    nlNetRecord(r, lastP, t0, true, 20);
    CHECK_EQ(lastP, t0 / NL_NET_PERIOD);
    nlNetStats(r, &up, &avg);
    CHECK_EQ(up, 1000); CHECK_EQ(avg, 20);
    // same bucket: running average of the successes, failures only count towards n
    nlNetRecord(r, lastP, t0 + 30, true, 40);
    nlNetRecord(r, lastP, t0 + 60, false, 0);
    nlNetRecord(r, lastP, t0 + 90, true, 30);
    NlNetBucket b = r[(t0 / NL_NET_PERIOD) % NL_NET_BUCKETS];
    CHECK_EQ(b.n, 4); CHECK_EQ(b.ok, 3); CHECK_EQ(b.ms, 30);
    nlNetStats(r, &up, &avg);
    CHECK_EQ(up, 750); CHECK_EQ(avg, 30);
    // next period starts a fresh bucket
    nlNetRecord(r, lastP, t0 + 300, false, 0);
    nlNetStats(r, &up, &avg);
    CHECK_EQ(up, 600);                              // 3 ok of 5
    // a gap of 2 hours clears the skipped buckets but keeps older ones
    nlNetRecord(r, lastP, t0 + 300 + 7200, true, 10);
    nlNetStats(r, &up, &avg);
    CHECK_EQ(up, 666);                              // 4 ok of 6
    CHECK_EQ(avg, 25);                              // (20+40+30+10) / 4
    // advancing without recording (reading the stats later) drops data older than 24 h
    nlNetAdvance(r, lastP, (t0 + 300 + 7200) / NL_NET_PERIOD + NL_NET_BUCKETS - 1);
    nlNetStats(r, &up, &avg);
    CHECK_EQ(up, 1000); CHECK_EQ(avg, 10);          // only the newest bucket is still inside the window
    nlNetAdvance(r, lastP, lastP + 1);
    nlNetStats(r, &up, &avg);
    CHECK_EQ(up, -1); CHECK_EQ(avg, -1);            // everything aged out
    // a day-long gap or the clock going backwards wipes the ring
    nlNetRecord(r, lastP, t0, true, 5);
    nlNetStats(r, &up, &avg);
    CHECK_EQ(up, 1000); CHECK_EQ(avg, 5);
    // all failures: 0 % up, no latency
    lastP = 0; nlNetRecord(r, lastP, t0, false, 0); nlNetRecord(r, lastP, t0 + 30, false, 0);
    nlNetStats(r, &up, &avg);
    CHECK_EQ(up, 0); CHECK_EQ(avg, -1);
}

static int js(const char* json, const char* pat, bool last, char* out, int n) { return nlJsonStr(json, pat, last, out, n); }
static bool streq(const char* a, const char* b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }

static void testTelegramParsing() {
    const char* upd =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
        "{\"ok\":true,\"result\":[{\"update_id\":81234567,\"message\":{\"message_id\":55,"
        "\"from\":{\"id\":987654321,\"is_bot\":false,\"first_name\":\"R\"},"
        "\"chat\":{\"id\":-1001234567890,\"title\":\"Home\",\"type\":\"supergroup\"},\"date\":1700000000,"
        "\"reply_to_message\":{\"message_id\":54,\"chat\":{\"id\":1},\"date\":1699999000,\"text\":\"[NetMonitor] New device\"},"
        "\"text\":\"/approve Kitchen \\\"TV\\\" \\u00e9\\u20ac\\ud83d\\ude00!\"}}]}";
    long long v = 0;
    CHECK_EQ(nlJsonNum(upd, "\"update_id\":", &v), 1); CHECK_EQ(v == 81234567LL, 1);
    CHECK_EQ(nlJsonNum(upd, "\"chat\":{\"id\":", &v), 1); CHECK_EQ(v == -1001234567890LL, 1);   // first chat = the message's own
    CHECK_EQ(nlJsonNum(upd, "\"date\":", &v), 1); CHECK_EQ(v == 1700000000LL, 1);
    CHECK_EQ(nlJsonNum(upd, "\"nope\":", &v), 0);
    char out[64];
    // last "text" = the user's message, not the quoted bot message it replies to
    CHECK_EQ(js(upd, "\"text\":\"", true, out, sizeof(out)) > 0, 1);
    CHECK_EQ(streq(out, "/approve Kitchen \"TV\" \xC3\xA9\xE2\x82\xAC?!"), 1);
    CHECK_EQ(js(upd, "\"text\":\"", false, out, sizeof(out)) > 0, 1);
    CHECK_EQ(streq(out, "[NetMonitor] New device"), 1);
    // truncation keeps a valid, terminated string
    char small[8];
    CHECK_EQ(js("{\"text\":\"abcdefghij\"}", "\"text\":\"", false, small, sizeof(small)), 7);
    CHECK_EQ(streq(small, "abcdefg"), 1);
    // cut-off reply (no closing quote) is rejected
    CHECK_EQ(js("{\"text\":\"abc", "\"text\":\"", false, out, sizeof(out)), -1);
    CHECK_EQ(js("{\"text\":\"bad \\u12\"}", "\"text\":\"", false, out, sizeof(out)), -1);
    CHECK_EQ(js("{\"x\":1}", "\"text\":\"", false, out, sizeof(out)), -1);
    // empty result list: no update_id
    CHECK_EQ(nlJsonNum("{\"ok\":true,\"result\":[]}", "\"update_id\":", &v), 0);
    // chat id strings from the settings page
    CHECK_EQ(nlParseI64("87654321", &v), 1); CHECK_EQ(v == 87654321LL, 1);
    CHECK_EQ(nlParseI64("-1001234567890", &v), 1); CHECK_EQ(v == -1001234567890LL, 1);
    CHECK_EQ(nlParseI64("abc", &v), 0);
    CHECK_EQ(nlParseI64("", &v), 0);
}

static void testParseMinutes() {
    CHECK_EQ(nlParseMinutes(""), 60);
    CHECK_EQ(nlParseMinutes("   "), 60);
    CHECK_EQ(nlParseMinutes("90"), 90);
    CHECK_EQ(nlParseMinutes("30m"), 30);
    CHECK_EQ(nlParseMinutes("30min"), 30);
    CHECK_EQ(nlParseMinutes("2h"), 120);
    CHECK_EQ(nlParseMinutes("2H"), 120);
    CHECK_EQ(nlParseMinutes("3hours"), 180);
    CHECK_EQ(nlParseMinutes("1d"), 1440);
    CHECK_EQ(nlParseMinutes("48h"), 1440);                 // capped at 24 h
    CHECK_EQ(nlParseMinutes(" 15 "), 15);
    CHECK_EQ(nlParseMinutes("0"), -1);
    CHECK_EQ(nlParseMinutes("abc"), -1);
    CHECK_EQ(nlParseMinutes("5x"), -1);
    CHECK_EQ(nlParseMinutes("5 h extra"), -1);
    CHECK_EQ(nlParseMinutes("99999999999"), -1);
}

static void testDiscoveryParsers() {
    char out[64], name[48], model[48];
    const char* ssdp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nlocation:  http://192.168.1.20:8060/dial/dd.xml \r\nSERVER: Roku/9.4 UPnP/1.0\r\n\r\n";
    CHECK_EQ(nlHeader(ssdp, "LOCATION", out, sizeof(out)) > 0, 1);
    CHECK_EQ(streq(out, "http://192.168.1.20:8060/dial/dd.xml"), 1);
    CHECK_EQ(nlHeader(ssdp, "server", out, sizeof(out)) > 0 && streq(out, "Roku/9.4 UPnP/1.0"), 1);
    CHECK_EQ(nlHeader(ssdp, "USN", out, sizeof(out)), -1);
    CHECK_EQ(nlHeader("LOCATIONX: a\r\n", "LOCATION", out, sizeof(out)), -1);

    const char* xml = "<?xml version=\"1.0\"?><root><device><deviceType>urn:x</deviceType>"
                      "<friendlyName>[TV] Samsung &amp; Co &#39;7&#39;</friendlyName><manufacturer>Samsung</manufacturer>"
                      "<modelName xmlns:x=\"y\">QE55Q60</modelName><friendlyNameX>no</friendlyNameX></device></root>";
    CHECK_EQ(nlXmlTag(xml, "friendlyName", out, sizeof(out)) > 0, 1);
    CHECK_EQ(streq(out, "[TV] Samsung & Co '7'"), 1);
    CHECK_EQ(nlXmlTag(xml, "modelName", out, sizeof(out)) > 0 && streq(out, "QE55Q60"), 1);   // tag with attributes
    CHECK_EQ(nlXmlTag(xml, "serialNumber", out, sizeof(out)), -1);
    CHECK_EQ(nlXmlTag("<friendlyName>cut off", "friendlyName", out, sizeof(out)), -1);
    CHECK_EQ(nlXmlTag("<friendlyName>A|B</friendlyName>", "friendlyName", out, sizeof(out)) > 0 && streq(out, "A/B"), 1);   // no '|' in stored names

    CHECK_EQ(nlMdnsName("googlecast", "Chromecast-Ultra-1a2b._googlecast._tcp.local", "id=1a2b;md=Chromecast Ultra;fn=Living Room TV;ca=4101", name, sizeof(name), model, sizeof(model)), 1);
    CHECK_EQ(streq(name, "Living Room TV") && streq(model, "Chromecast Ultra"), 1);
    CHECK_EQ(nlMdnsName("airplay", "Bedroom Apple TV._airplay._tcp.local", "deviceid=AA;model=AppleTV6,2;srcvers=1", name, sizeof(name), model, sizeof(model)), 1);
    CHECK_EQ(streq(name, "Bedroom Apple TV") && streq(model, "AppleTV6,2"), 1);
    CHECK_EQ(nlMdnsName("raop", "A1B2C3D4E5F6@Kitchen Speaker._raop._tcp.local", "am=AudioAccessory5,1", name, sizeof(name), model, sizeof(model)), 1);
    CHECK_EQ(streq(name, "Kitchen Speaker") && streq(model, "AudioAccessory5,1"), 1);
    CHECK_EQ(nlMdnsName("ipp", "HP OfficeJet 8020._ipp._tcp.local", "txtvers=1;ty=HP OfficeJet Pro 8020 series", name, sizeof(name), model, sizeof(model)), 1);
    CHECK_EQ(streq(name, "HP OfficeJet 8020") && streq(model, "HP OfficeJet Pro 8020 series"), 1);
    CHECK_EQ(nlMdnsName("workstation", "nas [00:11:32:aa:bb:cc]._workstation._tcp.local", "", name, sizeof(name), model, sizeof(model)), 1);
    CHECK_EQ(streq(name, "nas") && model[0] == 0, 1);
    CHECK_EQ(nlMdnsName("esphomelib", "plug-3._esphomelib._tcp.local", "friendly_name=Desk Plug;board=esp01_1m", name, sizeof(name), model, sizeof(model)), 1);
    CHECK_EQ(streq(name, "Desk Plug") && streq(model, "esp01_1m"), 1);
    CHECK_EQ(nlMdnsName("hap", "Hue Bridge 3A1B._hap._tcp.local", "md=BSB002;c#=2", name, sizeof(name), model, sizeof(model)), 1);
    CHECK_EQ(streq(name, "Hue Bridge 3A1B") && streq(model, "BSB002"), 1);
    CHECK_EQ(nlMdnsName("googlecast", "x._googlecast._tcp.local", "id=1", name, sizeof(name), model, sizeof(model)), 0);   // no fn
    CHECK_EQ(nlMdnsName("hap", nullptr, nullptr, name, sizeof(name), model, sizeof(model)), 0);
    // long values are cut, still terminated
    char tiny[6];
    CHECK_EQ(nlTxt("fn=Living Room", "fn", tiny, sizeof(tiny)), 5);
    CHECK_EQ(streq(tiny, "Livin"), 1);
}

static void testSecurityScore() {
    CHECK_EQ(nlPortRisk(23, false), 2);
    CHECK_EQ(nlPortRisk(21, false), 1);
    CHECK_EQ(nlPortRisk(445, false), 0);
    CHECK_EQ(nlPortRisk(445, true), 2);          // file sharing on the router is a problem
    CHECK_EQ(nlPortRisk(22, false), -1);
    CHECK_EQ(nlPortRisk(443, true), -1);
    CHECK_EQ(nlPortRisk(5900, false), 1);
    uint8_t none[1] = { 0 };
    CHECK_EQ(nlSecScore(none, 0), 100);
    uint8_t mixed[4] = { 0, 1, 2, 3 };           // 3 + 8 + 15 + 30 = 56
    CHECK_EQ(nlSecScore(mixed, 4), 44);
    uint8_t lots[5] = { 3, 3, 3, 3, 9 };         // floors at 0, out-of-range severity counts as critical
    CHECK_EQ(nlSecScore(lots, 5), 0);
    CHECK_EQ(nlGrade(100), 'A'); CHECK_EQ(nlGrade(90), 'A'); CHECK_EQ(nlGrade(89), 'B');
    CHECK_EQ(nlGrade(75), 'B'); CHECK_EQ(nlGrade(60), 'C'); CHECK_EQ(nlGrade(40), 'D'); CHECK_EQ(nlGrade(39), 'F');
}

static void testSchedules() {
    const uint8_t weekdays = 0x3E;                // Mon..Fri
    CHECK_EQ(nlSchedDue(weekdays, 7, 0, 1, 7, 0), 1);      // Monday 07:00
    CHECK_EQ(nlSchedDue(weekdays, 7, 0, 1, 7, 1), 0);
    CHECK_EQ(nlSchedDue(weekdays, 7, 0, 0, 7, 0), 0);      // Sunday not selected
    CHECK_EQ(nlSchedDue(weekdays, 7, 0, 6, 7, 0), 0);      // Saturday not selected
    CHECK_EQ(nlSchedDue(0x7F, 23, 59, 6, 23, 59), 1);
    CHECK_EQ(nlSchedDue(0x7F, 0, 0, 7, 0, 0), 0);          // bad weekday
    // next run
    CHECK_EQ(nlSchedNextMin(weekdays, 7, 0, 1, 7, 0), 0);          // right now
    CHECK_EQ(nlSchedNextMin(weekdays, 7, 0, 1, 6, 30), 30);        // later today
    CHECK_EQ(nlSchedNextMin(weekdays, 7, 0, 1, 7, 1), 1439);       // tomorrow (Tuesday)
    CHECK_EQ(nlSchedNextMin(weekdays, 7, 0, 5, 8, 0), 3 * 1440 - 60);  // Friday after 07:00 -> Monday
    CHECK_EQ(nlSchedNextMin(0x02, 7, 0, 1, 8, 0), 7 * 1440 - 60);  // Mondays only, just missed -> next week
    CHECK_EQ(nlSchedNextMin(0, 7, 0, 1, 8, 0), -1);
}

int main() {
    testDevState();
    testBehavPacking();
    testBehavStep();
    testLearnDays();
    testMacOui();
    testNetHistory();
    testTelegramParsing();
    testParseMinutes();
    testDiscoveryParsers();
    testSecurityScore();
    testSchedules();
    std::printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
