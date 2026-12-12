#!/bin/bash
# fairbench.sh BIN ATTACK [label] -> ONE line: the real-workload victims'
# latencies while tools/bench/fairq.py runs ATTACK (docs/FAIRNESS.md).
#   ATTACK: "none", or "NAME:conns:inflight[:noread]" (fairq.py catalogue)
# The relay (cores 0-3) serves a copy of a preloaded database ($FB_DB, made
# once from $REALWL/preload.txt); the attacker starts first and runs through
# nostr-real (startup REQs + RB_SECS of live mix, cores 4-7).
# Reports: browse_p50/p99 (REQ->EOSE of browse REQs), eose_p50/p99 (startup
# REQs), live_p50/p99 (publish -> delivery), ack_p50/p99 (EVENT -> OK, i.e.
# writer + durable commit), REQs, slow-consumer closes, peak WAL MB, peak RSS
# (VmHWM: counts each reader's mmap of the database again) and RssAnon at the end.
cd "$(dirname "$0")/../.."
BIN=$1; ATK=$2; LABEL=${3:-$ATK}
PORT=${PORT:-7482}; L=${L:-$PWD/build/ngload}; W=${REALWL:-/workspace/bench/realwl/w1}
FB_DB=${FB_DB:-/workspace/bench/fair/basedb}; PY=${PY:-/workspace/ngvenv/bin/python}
SUBS=${RB_SUBS:-2000}; RATE=${RB_RATE:-2000}; SECS=${RB_SECS:-10}; BROWSE=${RB_BROWSE:-200}
D=$(mktemp -d /tmp/fb-XXXXXX)
trap 'kill $A $S 2>/dev/null; [ -n "$P" ] && { kill -INT $P; wait $P; } 2>/dev/null; rm -rf "$D"' EXIT
if [ ! -f "$FB_DB/ng.sqlite" ]; then
  mkdir -p "$FB_DB"; printf 'metrics = 1\nwot = off\n' > "$D/c"
  taskset -c 0-3 $BIN --port $PORT --db "$FB_DB/ng.sqlite" --config "$D/c" > /dev/null 2>&1 & P=$!; sleep 1
  taskset -c 4-7 $L -p $PORT -t 4 -q -c 64 -P 16 -d 60 -f $W/preload.txt nostr-pub > /dev/null; kill -INT $P; wait $P; P=
fi
cp -r "$FB_DB" "$D/db"; printf 'metrics = 1\nwot = off\n' > "$D/ng.conf"; [ -z "$RB_CONF" ] || tr ';' '\n' <<< "$RB_CONF" >> "$D/ng.conf"
taskset -c 0-3 $BIN --port $PORT --db "$D/db/ng.sqlite" --config "$D/ng.conf" > "$D/relay.log" 2>&1 & P=$!
for i in $(seq 120); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.25; done
( m=0; while sleep 0.5; do s=$(stat -c %s "$D/db/ng.sqlite-wal" 2>/dev/null || echo 0); [ "$s" -gt "$m" ] && m=$s && echo $m > "$D/walmax"; done ) & S=$!
if [ "$ATK" != none ]; then
  IFS=: read -r an ac ak anr <<< "$ATK"
  taskset -c 7 $PY tools/bench/fairq.py attack $PORT $W $an -c $ac -k $ak -s 300 ${anr:+--noread} > "$D/atk.txt" 2>&1 & A=$!
  sleep 2
fi
o=$(taskset -c 4-6 $L -p $PORT -t 3 -q -c $((SUBS + 4)) -n 4 -R $RATE -d $SECS -f $W/events.txt -S $W/scenario.txt -B $W/browse.txt -b $BROWSE -x $P nostr-real 2>/dev/null | head -1)
kv() { grep -oE " $1=[0-9.e+-]+" <<< "$o" | head -1 | cut -d= -f2; }
p99() { grep -oE " $1=[0-9.]+ p99=[0-9.]+" <<< "$o" | grep -oE "p99=[0-9.]+" | cut -d= -f2; }
lp99=$(grep -oE " lat_us_p50=[0-9.]+ p95=[0-9.]+ p99=[0-9.]+" <<< "$o" | grep -oE "p99=[0-9.]+" | cut -d= -f2)
cl=$(curl -s "http://127.0.0.1:$PORT/metrics" | awk '$1 == "nostrogotho_closed_conn_limit_total" { print $2 }')
if [ -n "$A" ]; then kill -INT $A 2>/dev/null; sleep 0.3; kill $A 2>/dev/null; wait $A 2>/dev/null; fi
atk_req=$(curl -s "http://127.0.0.1:$PORT/metrics" | awk '$1 == "nostrogotho_reqs_total" { print $2 }')
rss=$(awk '/VmHWM/ { print $2 }' /proc/$P/status); anon=$(awk '/RssAnon/ { print $2 }' /proc/$P/status)
awk -v l="$LABEL" -v b5="$(kv browse_ms_p50)" -v b9="$(p99 browse_ms_p50)" -v e5="$(kv eose_ms_p50)" -v e9="$(p99 eose_ms_p50)" \
    -v l5="$(kv lat_us_p50)" -v l9="${lp99:-0}" -v a5="$(kv ack_ms_p50)" -v a9="$(p99 ack_ms_p50)" -v fan="$(kv msgs_s)" \
    -v rq="$atk_req" -v cl="${cl:-0}" -v wal="$(cat $D/walmax 2>/dev/null || echo 0)" -v rss="${rss:-0}" -v anon="${anon:-0}" -v at="$(cat $D/atk.txt 2>/dev/null | tail -1)" 'BEGIN {
  printf "%s browse_p50=%s browse_p99=%s eose_p50=%s eose_p99=%s live_p50=%.2f live_p99=%.2f ack_p50=%s ack_p99=%s fan=%s reqs=%s slowclose=%s wal_MB=%.0f rss_MB=%.0f anon_MB=%.0f", \
    l, b5, b9, e5, e9, l5 / 1000, l9 / 1000, a5, a9, fan, rq, cl, wal / 1048576, rss / 1024, anon / 1024
  if (at != "") { sub(/^attack=[^ ]* /, "", at); printf " | atk: %s", at }
  printf "\n" }'
