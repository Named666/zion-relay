#!/bin/bash
# realbench.sh BIN WLDIR [label] -> ONE summary line for the realistic workload.
#   BIN: a relay binary (nostrogotho), or "strfry" (STRFRY=/tmp/strfry/strfry).
#   WLDIR: realshape.py output (preload.txt events.txt scenario.txt browse.txt).
# Phases (fresh database each run; relay on cores 0-3, load on 4-7):
#   pub    publish the whole history (nostr-pub, 64 conns x 16 in flight)
#          -> pub=ev/s  pub_p50=ms (EVENT -> OK, durable)
#   real   the live mix over that history for RB_SECS (default 10): RB_SUBS
#          subscribers (scenario.txt startup REQs), 4 publishers at RB_RATE ev/s
#          (events.txt), RB_BROWSE browse REQs/s (browse.txt)
#          -> fan=deliveries/s  live_p50=ms (publish -> delivery)  eose_p50=ms
#             browse_p50=ms  sub_B=server bytes per subscribed connection
#   churn  3 s connect + handshake + close, 64 slots -> churn=handshakes/s
#   hold   RB_HOLD (5000) idle connections -> idle_B=bytes per connection
#   disk   (database bytes after a clean stop) / stored events -> B_ev
#          wal_f_ev = WAL pages appended per stored event (nostrogotho only)
# Env: PORT (7471) L (ngload binary) RB_RAW (append the live mix's full ngload line) RB_SUBS RB_RATE RB_SECS RB_BROWSE RB_HOLD
#      RB_CONF: extra config lines for nostrogotho, ';'-separated ("search=0;x=1")
#      RB_TLS_CHAIN + RB_TLS_KEY: the relay serves wss:// (tls_cert_file/tls_key_file)
#      and every load phase connects over TLS (ngload -T RB_TLS_CHAIN: its first certificate)
cd "$(dirname "$0")/../.."
BIN=$1; W=$2; LABEL=${3:-$(basename "$BIN")}
PORT=${PORT:-7471}; L=${L:-$PWD/build/ngload}; STRFRY=${STRFRY:-/tmp/strfry/strfry}
SUBS=${RB_SUBS:-2000}; RATE=${RB_RATE:-2000}; SECS=${RB_SECS:-10}; BROWSE=${RB_BROWSE:-200}; HOLD=${RB_HOLD:-5000}
D=$(mktemp -d /tmp/rb-XXXXXX); PAT="rbport=$PORT"
trap 'stop; rm -rf "$D"' EXIT
stop() { [ -n "$P" ] || return 0; kill -INT $P 2>/dev/null; for i in $(seq 80); do kill -0 $P 2>/dev/null || break; sleep 0.25; done; kill -9 $P 2>/dev/null; wait $P 2>/dev/null; P=; }
start() {
  rm -rf "$D/db" "$D"/ng.*; mkdir -p "$D/db"
  if [ "$BIN" = strfry ]; then
    sed -e "s#^db = .*#db = \"$D/db/\"#" -e "s#port = 7447#port = $PORT#" /workspace/bench/xrelay/strfry.conf > "$D/strfry.conf"
    taskset -c 0-3 $STRFRY --config "$D/strfry.conf" relay > "$D/relay.log" 2>&1 & P=$!
  else
    printf 'metrics = 1\nwot = off\n' > "$D/ng.conf"; [ -z "$RB_TLS_CHAIN" ] || printf 'tls_cert_file = %s\ntls_key_file = %s\n' "$RB_TLS_CHAIN" "$RB_TLS_KEY" >> "$D/ng.conf"; [ -z "$RB_CONF" ] || tr ';' '\n' <<< "$RB_CONF" >> "$D/ng.conf"
    taskset -c 0-3 $BIN --port $PORT --db "$D/db/ng.sqlite" --config "$D/ng.conf" > "$D/relay.log" 2>&1 & P=$!
  fi
  for i in $(seq 120); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && return 0; sleep 0.25; done
  echo "relay did not start: $(tail -3 $D/relay.log)" >&2; exit 1
}
kv() { grep -oE " $1=[0-9.e+-]+" <<< "$2" | head -1 | cut -d= -f2; }
metric() { curl -s "http://127.0.0.1:$PORT/metrics" | awk -v k="$1" '$1 == k { print $2 }'; }
load() { taskset -c 4-7 $L -p $PORT -t 4 -q ${RB_TLS_CHAIN:+-T "$RB_TLS_CHAIN"} "$@" 2>/dev/null | head -1; }

start
o=$(load -c 64 -P 16 -d 60 -f $W/preload.txt -x $P nostr-pub)
pub=$(kv msgs_s "$o"); pubp50=$(kv lat_us_p50 "$o"); pok=$(kv ok "$o"); prej=$(kv rejected "$o")
o=$(load -c $((SUBS + 4)) -n 4 -R $RATE -d $SECS -f $W/events.txt -S $W/scenario.txt -B $W/browse.txt -b $BROWSE -x $P nostr-real)
# A live mix that took far longer than RB_SECS was frozen from outside (a VM
# pause stops relay and load alike: docs/FAIRNESS.md section 8). Its rates are
# meaningless: the line is labelled <label>_stalled so loopcmp.py leaves it out.
[ -z "$RB_RAW" ] || echo "$LABEL $o" >> "$RB_RAW"   # the full ngload line of the live mix
rsecs=$(kv secs "$o"); if awk -v r="$rsecs" -v s="$SECS" 'BEGIN { exit !(r > s * 1.5 + 2) }'; then LABEL="${LABEL}_stalled"; echo "realbench: live mix took ${rsecs}s for ${SECS}s requested: run marked ${LABEL}" >&2; fi
fan=$(kv msgs_s "$o"); live=$(kv lat_us_p50 "$o"); eose=$(kv eose_ms_p50 "$o"); eose99=$(grep -oE "eose_ms_p50=[0-9.]+ p99=[0-9.]+" <<< "$o" | grep -oE "p99=[0-9.]+" | cut -d= -f2); brw=$(kv browse_ms_p50 "$o"); subB=$(kv idle_bytes_per_conn "$o")
if [ "$BIN" != strfry ]; then
  stored=$(curl -s "http://127.0.0.1:$PORT/metrics" | awk '$1 ~ /events_total\{outcome="stored"\}/ { print $2 }')
  walf=$(metric nostrogotho_wal_frames_total); qh=$(curl -s "http://127.0.0.1:$PORT/metrics" | awk '/qcache_total\{result="hit"\}/ {h=$2} /qcache_total\{result="miss"\}/ {m=$2} END { if (h + m) printf "%.0f", 100 * h / (h + m) }')
fi
o=$(load -c 64 -d 3 churn); churn=$(kv msgs_s "$o")
stop; bytes=$(du -sb "$D/db" | cut -f1)
start; o=$(load -c $HOLD -d 3 -x $P hold); idle=$(kv idle_bytes_per_conn "$o"); stop
[ -n "$stored" ] || stored=$pok
awk -v l="$LABEL" -v pub="$pub" -v pp="$pubp50" -v ok="$pok" -v rj="$prej" -v fan="$fan" -v live="$live" -v eose="$eose" -v e99="$eose99" \
    -v brw="$brw" -v subB="$subB" -v ch="$churn" -v idle="$idle" -v by="$bytes" -v st="$stored" -v wf="$walf" -v qh="$qh" 'BEGIN {
  printf "%s pub=%.0f pub_p50=%.1f fan=%.0f live_p50=%.2f eose_p50=%.1f eose_p99=%.1f browse_p50=%.2f churn=%.0f idle_B=%.0f sub_B=%.0f B_ev=%.0f",
    l, pub, pp / 1000, fan, live / 1000, eose, e99, brw, ch, idle, subB, st ? by / st : 0
  if (wf != "") printf " wal_f_ev=%.2f", st ? wf / st : 0
  if (qh != "") printf " qhit=%s%%", qh
  printf " ok=%s rej=%s\n", ok, rj }'
