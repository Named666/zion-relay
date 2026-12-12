#!/bin/bash
# restart_pause.sh BIN SUBS [tls] -> what clients see during a live restart under load.
#   SUBS subscribers (REQ kinds:[1]) and 4 publishers at RP_RATE ev/s (default
#   1000, nostr-fanout, events from RP_EV) for RP_SECS (12); SIGUSR2 at RP_AT
#   (5) s. With "tls" every connection is wss:// (tls_cert_file from
#   RP_CHAIN/RP_KEY). Relay on cores 0-3, load on 4-7, under the bench lock
#   (callers: flock /tmp/ng-bench.lock).
#   Prints the ngload line (dropped = connections lost: 0 expected; lat max =
#   the longest publish -> delivery, i.e. the pause) and the restart's log
#   lines with their time since the signal.
cd "$(dirname "$0")/../.."
BIN=$1; SUBS=$2; MODE=${3:-plain}
PORT=${PORT:-7494}; L=${L:-$PWD/build/ngload}; EV=${RP_EV:-/workspace/bench/ev400k.txt}
RATE=${RP_RATE:-1000}; SECS=${RP_SECS:-12}; AT=${RP_AT:-5}
D=$(mktemp -d /tmp/rp-XXXXXX); trap 'kill -INT $P 2>/dev/null; wait $P 2>/dev/null; rm -rf "$D"' EXIT
printf 'metrics = 1\nwot = off\n' > "$D/ng.conf"; T=
if [ "$MODE" = tls ]; then printf 'tls_cert_file = %s\ntls_key_file = %s\n' "$RP_CHAIN" "$RP_KEY" >> "$D/ng.conf"; T="-T $RP_CHAIN"; fi
taskset -c 0-3 $BIN --port $PORT --db "$D/ng.sqlite" --config "$D/ng.conf" 2> >(while IFS= read -r l; do printf '%s %s\n' "$(date +%s.%N)" "$l"; done > "$D/relay.log") & P=$!
for i in $(seq 120); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.25; done
P=$(pgrep -f -- "--port $PORT --db $D/ng.sqlite" | head -1)
[ "$AT" = 0 ] || (sleep $AT; date +%s.%N > "$D/sig"; kill -USR2 $P) &   # RP_AT=0: no restart (baseline)
taskset -c 4-7 $L -p $PORT -t 4 -q -c $SUBS -n 4 -R $RATE -d $SECS -f $EV -x $P $T nostr-fanout 2>/dev/null | tail -1
[ -f "$D/sig" ] || exit 0; t0=$(cat "$D/sig")
grep -E 'restart:|ngws: (handover|loop)|listening on' "$D/relay.log" | awk -v t0="$t0" '$1 >= t0 { $1 = sprintf("+%.3fs", $1 - t0); print }'
