#!/usr/bin/env python3
"""ONE read-only NEG-OPEN per relay, 12s spacing, no retries, never publishes.
Tiny filter: one author, kind 1, 6-hour window ending 15 minutes ago.
Logs the exact first response (or silence)."""
import json, os, sys, time
sys.path.insert(0, "/workspace/chordwt/tests")
from websockets.sync.client import connect
import neg_client as nc

AUTHOR = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"  # fiatjaf
SPACE = 12
WAIT = 20

def probe(url):
    now = int(time.time())
    flt = {"authors": [AUTHOR], "kinds": [1], "since": now - 6 * 3600, "until": now - 900}
    rec = {"relay": url, "filter": flt}
    ini = nc.Init(nc.INITIATORS["c"], [])
    try:
        msg, _, _ = ini.cmd("initiate")
        rec["init_prefix"] = msg[:4]   # protocol version nibble as hex; 0x61 -> "61"
        rec["init_len"] = len(msg)
        open_msg = ["NEG-OPEN", "p1", flt, msg]
        rec["open"] = open_msg[:3] + [msg[:8] + "..."]
        t0 = time.monotonic()
        try:
            ws = connect(url, open_timeout=15, close_timeout=3, max_size=1 << 20,
                         user_agent_header="zionrelay-nip77-check")
        except Exception as e:
            rec["error"] = f"connect: {type(e).__name__}: {e}"
            return rec
        try:
            ws.send(json.dumps(open_msg))
            rec["sent_at"] = round(time.monotonic() - t0, 3)
            try:
                raw = ws.recv(timeout=WAIT)
                rec["wait_s"] = round(time.monotonic() - t0, 3)
                rec["raw"] = raw if isinstance(raw, str) else repr(raw)[:500]
                try: rec["response"] = json.loads(raw)
                except Exception: rec["response"] = rec["raw"]
            except TimeoutError:
                rec["wait_s"] = WAIT
                rec["response"] = None
                rec["silence"] = True
            except Exception as e:
                rec["error"] = f"recv: {type(e).__name__}: {e}"
            # polite close of the session if we opened one
            try:
                ws.send(json.dumps(["NEG-CLOSE", "p1"]))
            except Exception:
                pass
            try: ws.close()
            except Exception: pass
        finally:
            pass
    finally:
        ini.close()
    return rec

if __name__ == "__main__":
    relays = sys.argv[1:]
    for i, u in enumerate(relays):
        if i: time.sleep(SPACE)
        rec = probe(u)
        print(json.dumps(rec), flush=True)
