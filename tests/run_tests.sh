#!/usr/bin/env bash
# Unit-tests the pure-logic block of the sketch on a normal PC (no ESP8266 needed).
# Copies the code between the @hosttest markers out of the .ino, then builds and runs test_logic.cpp.
set -euo pipefail
cd "$(dirname "$0")"
OUT="${TMPDIR:-/tmp}/netmonitor-tests"
mkdir -p "$OUT"
sed -n '/@hosttest-begin/,/@hosttest-end/p' ../NetMonitor_PRO_v18.ino > "$OUT/logic_extracted.h"
if ! grep -q 'nlDevState' "$OUT/logic_extracted.h"; then echo "could not extract the @hosttest block"; exit 1; fi
"${CXX:-g++}" -std=c++11 -Wall -Wextra -Werror -I"$OUT" test_logic.cpp -o "$OUT/test_logic"
"$OUT/test_logic"
