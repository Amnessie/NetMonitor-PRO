#!/usr/bin/env bash
# Tests the pure-logic functions of the sketch on a normal PC (no ESP8266 needed).
# Copies the vendor table and a few functions out of the .ino, then builds and runs test_logic.cpp.
# The dashboard has its own test: node tests/test_page.js
set -euo pipefail
cd "$(dirname "$0")"
OUT="${TMPDIR:-/tmp}/netmonitor-tests"
INO=../NetMonitor_PRO/NetMonitor_PRO.ino
mkdir -p "$OUT"
: > "$OUT/logic_extracted.h"
take() {   # take <first line regex> <last line regex>
  local part; part="$(awk -v a="$1" -v b="$2" '!on && $0 ~ a {on=1} on {print; if ($0 ~ b) exit}' "$INO")"
  if [ -z "$part" ]; then echo "could not extract: $1"; exit 1; fi
  printf '%s\n' "$part" >> "$OUT/logic_extracted.h"
}
take '^const char OUI_NAMES' '^};'
take '^const uint32_t OUI_TAB' '^};'
take '^const int NUM_OUI' ';'
for f in 'String macVendor' 'String jsonEscape' 'String cleanField' 'void fixTimings' 'bool validWebhook' 'bool hpPortOk' 'bool hpDue' 'bool startHoneypot' 'void honeypotLoop'; do take "^$f[(]" '^}'; done
"${CXX:-g++}" -std=c++11 -Wall -Wextra -Werror -I"$OUT" test_logic.cpp -o "$OUT/test_logic"
"$OUT/test_logic"
