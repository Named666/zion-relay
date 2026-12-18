#!/usr/bin/env python3
"""Trust-first fetch, firehose under the web of trust, and DM kinds left out of
acquisition (XΞS t92u A and B), against a scripted in-process upstream.

A.2  wot = on, acquire on, firehose off (the default), empty store: the owner's
     kind 3 / 10002 come first (REQ by author), then ring 1's lists, then the
     next ring, then notes of accepted authors only, all by author.
A.3  firehose = 1 with wot = on: the firehose streams (a REQ without authors)
     but admission is unchanged (a stranger's note is not stored); wot = off
     with the same upstream stores it.
B    an upstream that CLOSEs any REQ naming kind 4 with auth-required: never
     sees kind 4 (acquire_filter {"kinds":[1,4]} is cut to [1] with a warning)
     and kind 1 still arrives.
"""
import base64, hashlib, json, os, socket, struct, sqlite3, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, Relay, WS, check, npub, summary, until

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def sframe(data, op=1):
    n = len(data)
    h = bytes([0x80 | op])
    if n < 126: h += bytes([n])
    elif n < 65536: h += bytes([126]) + struct.pack(">H", n)
    else: h += bytes([127]) + struct.pack(">Q", n)
    return h + data

def read_frames(conn, buf):
    while True:
        b = buf[0]
        if len(b) >= 2:
            n = b[1] & 127; o = 2
            if n == 126 and len(b) >= 4: n = struct.unpack(">H", b[2:4])[0]; o = 4
            elif n == 127 and len(b) >= 10: n = struct.unpack(">Q", b[2:10])[0]; o = 10
            if len(b) >= o + 4 + n:
                m = b[o:o + 4]; p = bytes(c ^ m[i & 3] for i, c in enumerate(b[o + 4:o + 4 + n]))
                buf[0] = b[o + 4 + n:]
                yield b[0] & 15, p
                continue
        d = conn.recv(65536)
        if not d: return
        buf[0] += d

def matches(f, e):
    if "ids" in f and e["id"] not in f["ids"]: return False
    if "authors" in f and e["pubkey"] not in f["authors"]: return False
    if "kinds" in f and e["kind"] not in f["kinds"]: return False
    if "since" in f and e["created_at"] < f["since"]: return False
    if "until" in f and e["created_at"] > f["until"]: return False
    for k, v in f.items():
        if k.startswith("#") and not any(t and t[0] == k[1:] and len(t) > 1 and t[1] in v for t in e["tags"]): return False
    return True

class MiniRelay:
    """Answers REQ from a fixed event list (newest first, limit), EOSE, keeps no
    live subs; NEG-OPEN -> NEG-ERR; close_kinds: CLOSED auth-required: for a REQ
    naming any of them (as a DM-gating relay does)."""
    def __init__(self, events, close_kinds=()):
        self.events = events; self.close_kinds = set(close_kinds); self.reqs = []; self.lock = threading.Lock()
        self.ls = socket.socket(); self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(("127.0.0.1", 0)); self.port = self.ls.getsockname()[1]; self.ls.listen(16)
        self.url = "ws://127.0.0.1:%d" % self.port
        threading.Thread(target=self.accept, daemon=True).start()
    def accept(self):
        while True:
            try: c, _ = self.ls.accept()
            except OSError: return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()
    def serve(self, c):
        try:
            h = b""
            while b"\r\n\r\n" not in h: h += c.recv(4096)
            key = [l.split(b":", 1)[1].strip() for l in h.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key:")][0]
            acc = base64.b64encode(hashlib.sha1(key + GUID.encode()).digest())
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n")
            buf = [h.split(b"\r\n\r\n", 1)[1]]
            for op, p in read_frames(c, buf):
                if op == 8: return
                if op == 9: c.sendall(sframe(p, 10)); continue
                if op != 1: continue
                m = json.loads(p)
                if m[0] == "NEG-OPEN": c.sendall(sframe(json.dumps(["NEG-ERR", m[1], "blocked: no"]).encode())); continue
                if m[0] != "REQ": continue
                with self.lock: self.reqs.append((time.time(), m[1], m[2:]))
                if any(set(f.get("kinds", [])) & self.close_kinds for f in m[2:]):
                    c.sendall(sframe(json.dumps(["CLOSED", m[1], "auth-required: we only serve DMs to their recipients"]).encode())); continue
                out = {}
                for f in m[2:]:
                    got = sorted((e for e in self.events if matches(f, e)), key=lambda e: -e["created_at"])
                    for e in got[:f.get("limit", 500)]: out[e["id"]] = e
                for e in out.values(): c.sendall(sframe(json.dumps(["EVENT", m[1], e]).encode()))
                c.sendall(sframe(json.dumps(["EOSE", m[1]]).encode()))
        except (OSError, ValueError, IndexError):
            pass
        finally:
            c.close()
    def req_log(self):
        with self.lock: return list(self.reqs)

def stored(r, eid):
    try:
        db = sqlite3.connect("file:%s?mode=ro" % r.db, uri=True, timeout=10)
        try: return db.execute("SELECT count(*) FROM event WHERE id = ?", (bytes.fromhex(eid),)).fetchone()[0] == 1
        finally: db.close()
    except sqlite3.Error:
        return False

def has(r, eid, secs=30): return until(lambda: stored(r, eid), secs)

now = int(time.time())
O, A, B, X, Z = Key(), Key(), Key(), Key(), Key()
def fl(k, *ks): return k.ev("", 3, [["p", x.pk] for x in ks], now - 600)
U_EVENTS = []
U = MiniRelay(U_EVENTS, close_kinds=(4,))
o3, a3, b3 = fl(O, A, B), fl(A, X), fl(B, X)
o10002 = O.ev("", 10002, [["r", U.url]], now - 600)
na, nb, nx, nz = (k.ev("note by " + n, 1, [], now - 300) for k, n in ((A, "A"), (B, "B"), (X, "X"), (Z, "Z")))
dm = A.ev("cipher", 4, [["p", O.pk]], now - 200)
U_EVENTS += [o3, a3, b3, o10002, na, nb, nx, nz, dm]

# ---- A.2 trust first ------------------------------------------------------
base = ("wot = on\nowner = %s\nwot_depth = 2\nwot_vouches = 2\nacquire_relay = %s\nacquire_hinted_relays = 0\n"
        "acquire_reconnect_min_ms = 100\n" % (npub(O.pk), U.url))
r = Relay(base)
check("A.2 owner's follow list fetched", has(r, o3["id"]))
check("A.2 owner's relay list (10002) fetched", has(r, o10002["id"]))
check("A.2 ring 1 lists fetched", has(r, a3["id"]) and has(r, b3["id"]))
check("A.2 ring 1 notes fetched by author", has(r, na["id"], 40) and has(r, nb["id"], 40))
check("A.2 ring 2 (2 vouches) note fetched", has(r, nx["id"], 40))
time.sleep(2)
check("A.2 a stranger's note is not fetched", not stored(r, nz["id"]))
check("A.2 a DM is never imported", not stored(r, dm["id"]))
log = U.req_log()
def auth_sets(kind):
    return [(t, set(a for f in fs if kind in f.get("kinds", []) for a in f.get("authors", []))) for t, sid, fs in log
            if any(kind in f.get("kinds", []) for f in fs)]
k3 = [s for t, s in auth_sets(3) if s]
check("A.2 the first follow-list REQ asks for the owner", bool(k3) and O.pk in k3[0], [len(s) for s in k3])
t_owner = min((t for t, s in auth_sets(3) if O.pk in s), default=None)
t_ring1 = min((t for t, s in auth_sets(3) if A.pk in s or B.pk in s), default=None)
t_notes = min((t for t, s in auth_sets(1) if A.pk in s or B.pk in s), default=None)
t_ring2 = min((t for t, s in auth_sets(1) if X.pk in s), default=None)
check("A.2 order: owner's list, then ring 1's lists and notes, then ring 2's notes (the owner's own notes go first)",
      None not in (t_owner, t_ring1, t_notes, t_ring2) and t_owner < t_ring1 and t_owner < t_notes <= t_ring2,
      (t_owner, t_ring1, t_notes, t_ring2))
k1 = [fs for t, sid, fs in log if any(1 in f.get("kinds", []) for f in fs)]
check("A.2 every kind-1 REQ names authors (no firehose)", k1 and all(all("authors" in f for f in fs if 1 in f.get("kinds", [])) for fs in k1), len(k1))
check("A.2 no REQ ever names the stranger", all(Z.pk not in json.dumps(fs) for t, sid, fs in log))
check("A.2 the log says trust first", "trust first" in r.logtext())
r.stop()

# A replacement can change the entire interest set without changing its size.
# Limit regular acquisition to kind 1 so it cannot mask missing-list requests.
old_owner = O.ev("", 3, [["p", A.pk]], now - 30 * 86400)
V = MiniRelay([na, nx, old_owner])
targeted = (base.replace(U.url, V.url) + 'acquire_filter = {"kinds":[1]}\n'
            'acquire_interest_refresh_secs = 3600\n')
r = Relay(targeted)
w = WS(r.port)
check("A.2 cold start fetches a list outside the filter and history window", has(r, old_owner["id"], 10))
check("A.2 initial follow's note is acquired", has(r, na["id"], 15))
w.publish(O.ev("", 3, [["p", X.pk]], now - 500))
check("A.2 swapping one follow for another refreshes acquisition immediately", has(r, nx["id"], 15))

missing = ["%064x" % i for i in range(1, 261)]
def requested_lists():
    return {a for _, _, fs in V.req_log() for f in fs if 3 in f.get("kinds", []) for a in f.get("authors", [])}
def ask_missing(t):
    return w.publish(O.ev("", 3, [["p", pk] for pk in missing], t))
ask_missing(now - 400)
check("A.2 the first batch requests missing follow lists", until(lambda: len(requested_lists().intersection(missing)) >= 256, 12))
ask_missing(now - 300)
check("A.2 missing lists beyond the first 256 get a turn", until(lambda: set(missing) <= requested_lists(), 12))
w.close(); r.stop()

# ---- A.3 firehose with the web of trust -------------------------------------
U.reqs.clear()
r = Relay(base + "acquire_firehose = 1\n")
check("A.3 firehose + wot: members' notes stored", has(r, na["id"], 40) and has(r, nx["id"], 40))
time.sleep(3)
fire = [fs for t, sid, fs in U.req_log() if any(1 in f.get("kinds", []) and "authors" not in f for f in fs)]
check("A.3 the firehose streams (a kind-1 REQ without authors)", bool(fire), len(U.req_log()))
check("A.3 ... yet the stranger's note is refused (admission unchanged)", not stored(r, nz["id"]))
r.stop()
r = Relay(base.replace("wot = on", "wot = off") + "acquire = 1\nacquire_firehose = 1\n")
check("A.3 wot = off with the firehose: the stranger's note is stored", has(r, nz["id"], 40))
r.stop()

# ---- B DM kinds left out of acquisition ---------------------------------------
U.reqs.clear()
r = Relay("acquire = 1\nacquire_firehose = 1\nacquire_relay = %s\nacquire_hinted_relays = 0\n"
          'acquire_filter = {"kinds":[1,4]}\nacquire_reconnect_min_ms = 100\n' % U.url)
check("B kind 1 arrives from an upstream that CLOSEs kind-4 REQs", has(r, nz["id"], 40))
check("B no REQ names kind 4", all(all(4 not in f.get("kinds", []) for f in fs) for t, sid, fs in U.req_log()), U.req_log()[:3])
check("B the warning is logged", "DM kind(s) (4, 1059, 21059) left out" in r.logtext(), r.logtext()[-400:])
check("B the DM is not stored", not stored(r, dm["id"]))
r.stop()
sys.exit(summary())
