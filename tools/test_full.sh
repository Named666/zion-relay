#!/bin/bash
# Full tier, before a push: the fast tier, clang strict, cppcheck, then the
# suite and C tests under ASan+UBSan and the suite under TSan.
# Usage: tools/test_full.sh   (optional tools: ZIG=<zig> for clang, CPPCHECK=<cppcheck>;
# JSAN=<jobs> for the sanitizer suites, default 4: their relays are heavy)
cd "$(dirname "$0")/.."
ZIG=${ZIG:-/workspace/ngvenv/lib/python3.13/site-packages/ziglang/zig}
CPPCHECK=${CPPCHECK:-/workspace/tools/cppcheck_whl/cppcheck/Cppcheck/cppcheck}
t0=$(date +%s); rc=0
step() { printf '%-7s %4ss  %s\n' "$1" $(( $(date +%s) - t0 )) "$2"; }
tools/test_fast.sh || rc=1
if [ -x "$ZIG" ]; then s=$(CC="$ZIG cc" OUT=build/full_clang.log tools/strict_check.sh | head -1); step clang "$s"
  [[ $s == "total warnings: 0, errors: 0"* ]] || rc=1; else step clang "SKIP (no zig)"; fi
if [ -x "$CPPCHECK" ]; then
  "$CPPCHECK" -q --enable=warning,portability,performance --inline-suppr -D_GNU_SOURCE -D__GNUC__=12 -Isrc -Isrc/util -Isrc/net -Isrc/storage -Isrc/core -Isrc/util/platform \
    src tools/ngload.c tests/*.c 2>build/full_cppcheck.log >/dev/null
  n=$(grep -cE '(error|warning|portability|performance):' build/full_cppcheck.log); step cppcheck "findings: $n"; [ $n = 0 ] || rc=1
else step cppcheck "SKIP (no cppcheck)"; fi
# standalone bench tools outside nob: they must still link
if cc -O2 -std=gnu99 -D_GNU_SOURCE -Isrc -Isrc/util -Isrc/storage -Isrc/util/platform tools/bench/memidx_scale.c src/storage/memidx.c \
     src/util/json_lite.c src/storage/storage_query.c src/util/zionrelay.c -lpthread -lm -o build/memidx_scale 2>build/full_tools.log
then step tools "memidx_scale links"; else step tools "memidx_scale LINK FAIL (build/full_tools.log)"; rc=1; fi
for SAN in address,undefined thread; do
  SD=$PWD/build/san_${SAN//,/_}; rm -rf $SD; mkdir -p $SD
  NG_SAN=$SAN ./nob linux > build/full_build_$SAN.log 2>&1 || { step $SAN "BUILD FAIL"; rc=1; continue; }
  if [ $SAN = thread ]; then export TSAN_OPTIONS="log_path=$SD/log halt_on_error=0"; else
    export ASAN_OPTIONS="log_path=$SD/log detect_leaks=1" UBSAN_OPTIONS="log_path=$SD/log print_stacktrace=1"; fi
  J=${JSAN:-4} tools/run_all_tests.sh main_$SAN _$SAN > build/full_suite_$SAN.log 2>&1 || rc=1
  step $SAN "suite: $(tail -1 build/full_suite_$SAN.log)"; grep -B6 '^!! FAILED' build/full_suite_$SAN.log
  if [ $SAN != thread ]; then
    CT_OPT="-O1 -g -fno-omit-frame-pointer -fsanitize=$SAN" tools/run_ctests.sh > build/full_ctest_$SAN.log 2>&1 || rc=1
    step $SAN "ctests: $(grep -c '^PASS' build/full_ctest_$SAN.log) pass"; rm -rf build/tests
  fi
  unset ASAN_OPTIONS UBSAN_OPTIONS TSAN_OPTIONS
  n=$(cat $SD/log* 2>/dev/null | grep -cE 'ERROR: |WARNING: ThreadSanitizer|runtime error'); step $SAN "reports: $n"; [ $n = 0 ] || rc=1
done
step total "rc=$rc"
exit $rc
