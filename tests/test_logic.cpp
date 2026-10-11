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

int main() {
    testDevState();
    testBehavPacking();
    testBehavStep();
    testLearnDays();
    testMacOui();
    testNetHistory();
    testTelegramParsing();
    testParseMinutes();
    std::printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
