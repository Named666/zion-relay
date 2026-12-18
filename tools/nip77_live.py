#!/usr/bin/env python3
"""Read-only NIP-77 check against live relays (never publishes).

For each relay named on the command line: one NIP-11 GET (is 77 in
supported_nips?), and if so ONE websocket connection, a plain REQ of a small
filter (a few authors, kind 1, a window that ended 15 minutes ago, limit
bounded) as the truth set T, then up to three negentropy sessions on that filter
with our C initiator (build/neg_harness):
  A  local set empty                   -> need must equal T
  B  T minus 2 events plus 2 bogus ids -> need == the 2 removed, have == the 2 bogus
  C  every other event of T (>= 20 events) -> need == the other half, several rounds
Seconds of spacing between steps; any NOTICE / CLOSED / NEG-ERR / error stops
that relay (no retry) and is recorded. Prints one JSON line per relay:
support, software, bytes, rounds, correctness, errors.
usage: nip77_live.py [--space SECS] wss://relay1 wss://relay2[#kinds=0,10002] ..."""
import json, os, sys, time, urllib.request, random, hashlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))
from websockets.sync.client import connect
import neg_client as nc

AUTHORS = ["3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",   # fiatjaf
           "32e1827635450ebb3c5a7d12c1f8e7b2b514439ac10a67eef3d9fd9c5c68e245",   # jb55
           "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2",   # jack
           "04c915daefee38317fa734444acee390a8269fe5810b2241e5e6dd343dfbecc9",   # odell
           "6e468422dfb74a5738702a8823b9b28168abab8655faacb6853cd0ee15deee93",   # gigi
           "fa984bd7dbb282f07e16e7ae87b26a2a7b9b90b7246a44771f0cf5ae58018f52",   # pablo
           "3f770d65d3a764a9c5cb503ae123e62ec7598ad035d836e2a810f3877a745b24",   # derek ross
           "97c70a44366a6535c145b333f973ea86dfdc2d7a99da618c40c64705ad98e322"]   # hodlbod
SPACE = 6.0

class Conn:
    """just enough of ngtest.WS for neg_client.sync"""
    def __init__(self, url):
        self.ws = connect(url,  open_timeout=15, close_timeout=3, max_size=4 << 20, user_agent_header="zionrelay-nip77-check")
        self.sent = self.got = 0
    def send_raw(self, t): self.sent += len(t); self.ws.send(t)
    def send(self, *msgs):
        for m in msgs: self.send_raw(json.dumps(m))
    def recv(self, timeout=10):
        try: t = self.ws.recv(timeout=timeout)
        except TimeoutError: return None
        except Exception: return None
        self.got += len(t); return json.loads(t)
    def close(self):
        try: self.ws.close()
        except Exception: pass

def nip11(url):
    http = url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
    rq = urllib.request.Request(http, headers={"Accept": "application/nostr+json", "User-Agent": "zionrelay-nip77-check"})
    with urllib.request.urlopen(rq, timeout=15) as r: return json.loads(r.read())

def plain_req(c, flt, cap=500):
    c.send(["REQ", "t1", dict(flt, limit=cap)]); evs = []
    while True:
        m = c.recv(20)
        if m is None: return None, "REQ timeout"
        if m[0] == "EVENT" and m[1] == "t1": evs.append(m[2])
        elif m[0] == "EOSE": c.send(["CLOSE", "t1"]); return evs, None
        elif m[0] in ("CLOSED", "NOTICE"): return None, f"{m[0]}: {m[-1]}"

def check(spec):
    url, _, opt = spec.partition("#")          # wss://host#kinds=0,10002 : profile / relay-list relays
    kinds = [int(k) for k in opt.split("=", 1)[1].split(",")] if opt.startswith("kinds=") else [1]
    r = {"relay": url, "nip77": False}
    try:
        info = nip11(url)
    except Exception as e:
        r["error"] = f"nip11: {e}"; return r
    r["software"] = f'{info.get("software", "?")} {info.get("version", "")}'.strip()
    r["nips"] = 77 in (info.get("supported_nips") or [])
    r["nip77"] = r["nips"]
    if not r["nip77"]: return r
    now = int(time.time())
    flt = {"authors": AUTHORS, "kinds": kinds, "since": now - 14 * 86400, "until": now - 900}
    if kinds != [1]: flt.pop("since")             # replaceable kinds: the newest one is old
    time.sleep(SPACE)
    try: c = Conn(url)
    except Exception as e: r["error"] = f"connect: {e}"; return r
    try:
        T, err = plain_req(c, flt)
        if err: r["error"] = err; return r
        r["events_req"] = len(T)
        if len(T) >= 500: r["error"] = "window too big for the check"; return r
        ids = {e["id"] for e in T}
        # A: empty local set
        time.sleep(SPACE)
        res, err = nc.sync(c, "n1", flt, [])
        if res is None: r["error"] = f"session A: {err}"; return r
        have, need, nb, rounds = res
        r["A"] = {"ok": not have and set(need) == ids, "need": len(need), "bytes": nb, "rounds": rounds}
        # B: T minus 2, plus 2 bogus
        time.sleep(SPACE)
        T2 = sorted(T, key=lambda e: e["id"])
        drop = {e["id"] for e in T2[:2]} if len(T2) >= 2 else set()
        keep = nc.items_of([e for e in T if e["id"] not in drop])
        bogus = [(now - 3600 - i, hashlib.sha256(f"bogus{now}{i}".encode()).hexdigest()) for i in range(2)]
        res, err = nc.sync(c, "n2", flt, keep + bogus)
        if res is None: r["error"] = f"session B: {err}"; return r
        have, need, nb, rounds = res
        r["B"] = {"ok": set(need) == drop and set(have) == {b[1] for b in bogus}, "need": len(need), "have": len(have),
                  "bytes": nb, "rounds": rounds}
        # C: every other event held locally (more differing ranges: several rounds)
        if len(T2) >= 20:
            time.sleep(SPACE)
            half = {e["id"] for e in T2[::2]}
            res, err = nc.sync(c, "n3", flt, nc.items_of([e for e in T if e["id"] in half]), limit=int(os.environ.get("LIVE_FRAME", "0")))
            if res is None: r["error"] = f"session C: {err}"; return r
            have, need, nb, rounds = res
            r["C"] = {"ok": not have and set(need) == ids - half, "need": len(need), "bytes": nb, "rounds": rounds}
        r["bytes_replay_est"] = sum(len(json.dumps(e)) for e in T)
        r["correct"] = r["A"]["ok"] and r["B"]["ok"] and r.get("C", {"ok": True})["ok"]
    except Exception as e:
        r["error"] = f"{type(e).__name__}: {e}"
    finally:
        c.close()
    return r

if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["--space"]: SPACE = float(a[1]); a = a[2:]
    for u in a:
        print(json.dumps(check(u)), flush=True)
        time.sleep(SPACE)
