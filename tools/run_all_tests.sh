#!/bin/bash
# Functional suite against build/${1:-main} (a sanitizer build: main_<san>,
# with $2 the tool suffix, e.g. _thread). Every test starts its own relay
# with --port 0 (the relay binds a port the kernel picks and logs it: no
# free-port race) and its own temp dir, so tests run in parallel: J jobs
# (default nproc; J=1 runs them one by one). ONLY="a b" runs a subset.
# Logs: build/suite$2/<name>.log. Prints "== <name>" and the test's result
# lines in list order; exit 1 if any test failed.
cd "$(dirname "$0")/.."
export B=$PWD/build/${1:-main} S=${2:-} PY=${PY:-/workspace/ngvenv/bin/python}
export RELAY_BIN=$B NEG_C=$PWD/build/neg_harness${2:-} L=$PWD/build/suite${2:-}
J=${J:-$(nproc)}
rm -rf "$L"; mkdir -p "$L"

# Longest first (they bound the wall time).
ALL="consistency acquire mirror zdr overload nips nips_sqlite memidx_crash acquire_bad fetch sub_release zdr_live zdr_services plain_policy zdr_quiet nob_upgrade
acquire_targeted acquire_limits acquire_resume acquire_cursor acquire_reload acquire_hinted acquire_ring dsht dsht_discovery dsht_production dsht_ten acquire_tls acquire_repair rebind durability wal_truncate qcache tls
segment nip77 nip86 nip_compat nip_compat_sqlite nip_registry nip05 wot dm wot_fetch negentropy provenance projections rank followers_count qcache_churn handoff tricks query_merge query_offload
interest_share index metrics landing export backup migration follow_list replaceable_compat
replaceable_compat_sqlite reload config listen_backlog nip13 core dedupe dedupe_norecent
strfry_interop ws_conformance shutdown_limits"

# listen_port LOG PID: the port a server started with port 0 bound, from its
# startup line ("listening on :N" / "server :N"); no free-port race.
listen_port() { local n p; for n in $(seq 1200); do
    p=$(grep -oE '(listening on|server) :[0-9]+' "$1" 2>/dev/null | head -1 | grep -oE '[0-9]+$')
    [ -n "$p" ] && { echo $p; return 0; }; kill -0 $2 2>/dev/null || return 1; sleep 0.05; done; return 1; }

# with_relay <config text> <command...>: a relay for tests that expect one
# running (RELAY_URL, RELAY_DB).
with_relay() {
  local d p rc; d=$(mktemp -d /tmp/ngsuite.XXXXXX)
  printf 'wot = off\n%s\n' "$1" > $d/r.conf; shift      # the web of trust is on by default (needs an owner)
  $B --port 0 --db $d/t.sqlite --config $d/r.conf > $d/relay.log 2>&1 & local pid=$!
  p=$(listen_port $d/relay.log $pid) || { echo "relay did not listen"; cat $d/relay.log; kill $pid; return 1; }
  RELAY_URL=ws://127.0.0.1:$p RELAY_DB=$d/t.sqlite "$@"; rc=$?
  kill -INT $pid; wait $pid
  [ $rc = 0 ] && rm -rf $d || echo "kept: $d"
  return $rc
}
# with_echo <command...>: the ngws echo server (RFC 6455 conformance, fuzz); ECHO_PORT.
with_echo() {
  local p rc
  $PWD/build/ngws_bench_server$S 0 2 echo > $L/echo.log 2>&1 & local pid=$!
  p=$(listen_port $L/echo.log $pid) || { echo "echo server did not listen"; kill $pid; return 1; }
  ECHO_PORT=$p "$@"; rc=$?
  kill $pid; wait $pid 2>/dev/null
  return $rc
}
export -f listen_port with_relay with_echo

one() {
  case $1 in
    core)              with_relay 'nip42 = 2' $PY test_core.py ;;       # NIP-42 challenge on connect
    dedupe)            with_relay '' $PY test_dedupe.py ;;
    dedupe_norecent)   NG_DEDUPE_RECENT=0 with_relay '' $PY test_dedupe.py ;;  # batch + UNIQUE guards alone
    nip13)             $PY test_nip13.py ;;
    nips_sqlite)       NG_TEST_CONF="tag_index = sqlite" $PY tests/test_nips.py ;;
    nip_compat_sqlite) NG_TEST_CONF="tag_index = sqlite" $PY tests/test_nip_compat.py ;;
    replaceable_compat_sqlite) NG_TEST_CONF="tag_index = sqlite" $PY tests/test_replaceable_compat.py ;;
    strfry_interop)    $PY tests/interop_strfry.py ;;                     # SKIP without STRFRY / /tmp/strfry
    ws_conformance)    with_echo sh -c 'STRICT=1 $PY tests/rfc6455_conformance.py 127.0.0.1 $ECHO_PORT &&
                                        timeout 120 $PY tests/ws_split_fuzz.py $ECHO_PORT 200 1' ;;
    *)                 $PY tests/test_$1.py ;;
  esac > $L/$1.log 2>&1
  echo $? > $L/$1.rc
}
export -f one

t0=$(date +%s)
printf '%s\n' ${ONLY:-$ALL} | xargs -P "$J" -I{} bash -c 'one {}'
rc=0
for n in ${ONLY:-$ALL}; do
  echo "== $n"
  grep -E 'passed|FAIL|Traceback|SKIP' $L/$n.log | grep -v '^\[PASS\]' | tail -5
  # Some programs print the ngtest summary without returning its exit code.
  if [ "$(cat $L/$n.rc 2>/dev/null)" != 0 ] || grep -q '^\[FAIL\]' "$L/$n.log"; then
    echo "!! FAILED ($L/$n.log)"; rc=1
  fi
done
echo "suite: $(echo ${ONLY:-$ALL} | wc -w) tests, $(( $(date +%s) - t0 )) s, J=$J"
exit $rc
