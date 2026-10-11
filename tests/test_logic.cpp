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

int main() {
    testDevState();
    testBehavPacking();
    testBehavStep();
    testLearnDays();
    testMacOui();
    std::printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
