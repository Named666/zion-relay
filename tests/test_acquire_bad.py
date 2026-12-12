#!/usr/bin/env python3
"""Hostile / broken upstream (plus an upstream CLOSED that must be resubscribed) (acquire = 1 against a scripted fake relay):
bad signatures, a wrong id, malformed JSON, an incomplete event object, an
event over max_event_size and a frame over max_message_length. Nothing
invalid is stored or credited as provenance; the acquirer keeps going after
each, reconnects after the oversized frame, and the valid events before and
after are stored exactly once."""
import base64, hashlib, json, os, socket, struct, sys, threading, time, sqlite3
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def sframe(data, op=1):                      # server -> client: unmasked
    n = len(data)
    if n < 126: h = bytes([0x80 | op, n])
    elif n < 65536: h = bytes([0x80 | op, 126]) + struct.pack(">H", n)
    else: h = bytes([0x80 | op, 127]) + struct.pack(">Q", n)
    return h + data


def read_frames(conn, buf):
    """Yield (op, payload) of masked client frames; buf is a 1-item list."""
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


class Fake:
    def __init__(self, scripts, per_req=False, host="127.0.0.1"):
        self.scripts = scripts                # per connection (or per "ngl" REQ): list of steps
        self.per_req = per_req; self.ngl_reqs = 0
        self.conns = 0; self.reqs = []
        self.ls = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind((host, 0)); self.port = self.ls.getsockname()[1]; self.ls.listen(8)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try: c, _ = self.ls.accept()
            except OSError: return
            idx = self.conns; self.conns += 1
            threading.Thread(target=self.serve, args=(c, idx), daemon=True).start()

    def serve(self, c, idx):
        try:
            h = b""
            while b"\r\n\r\n" not in h: h += c.recv(4096)
            key = [l.split(b":", 1)[1].strip() for l in h.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key:")][0]
            acc = base64.b64encode(hashlib.sha1(key + GUID.encode()).digest())
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n")
            buf = [h.split(b"\r\n\r\n", 1)[1]]
            script = self.scripts[min(idx, len(self.scripts) - 1)]
            for op, p in read_frames(c, buf):
                if op == 8: return
                if op == 9: c.sendall(sframe(p, 10)); continue
                if op != 1: continue
                m = json.loads(p); self.reqs.append(m)
                if m[0] != "REQ": continue
                if m[1] != "ngl": c.sendall(sframe(json.dumps(["EOSE", m[1]]).encode())); continue
                if self.per_req:
                    script = self.scripts[min(self.ngl_reqs, len(self.scripts) - 1)]; self.ngl_reqs += 1
                for step in script:
                    if isinstance(step, (int, float)): time.sleep(step); continue
                    c.sendall(sframe(step if isinstance(step, bytes) else json.dumps(step).encode()))
        except OSError:
            pass
        finally:
            c.close()


k = Key()
now = int(time.time())
good1 = k.ev("good one", 1, [], now - 5)
good2 = k.ev("good two", 1, [], now - 4)
bad_sig = k.ev("bad sig", 1, [], now - 3); bad_sig["sig"] = ("0" if bad_sig["sig"][0] != "0" else "1") + bad_sig["sig"][1:]
bad_id = k.ev("bad id", 1, [], now - 3); bad_id["content"] = "tampered"
big = k.ev("x" * 40000, 1, [], now - 2)          # over max_event_size = 16K, under the 64K message cap
part = {"id": "ab" * 32, "kind": 1}              # incomplete event object
L = "ngl"
script1 = [["EVENT", L, bad_sig], ["EVENT", L, bad_id], b'["EVENT","ngl",{"id":', b"not json at all",
           ["EVENT", L, part], ["EVENT", L, big], ["NOTICE", "hello"], ["EVENT", L, good1], ["EOSE", L],
           1.5, b'["EVENT","ngl",' + b'"' + b"y" * 100000 + b'"]']     # frame over max_message_length
script2 = [["EVENT", L, good1], ["EVENT", L, good2], ["EOSE", L]]
fake = Fake([script1, script2])
good3 = k.ev("good three", 1, [], now - 1)
fake2 = Fake([[["CLOSED", L, "rate-limited: slow down"]], [["EVENT", L, good3], ["EOSE", L]]], per_req=True)

cat = Relay(f"acquire = 1\nacquire_firehose = 1\nacquire_fetch_misses = 0\nacquire_relays = ws://127.0.0.1:{fake.port},ws://127.0.0.1:{fake2.port}\nacquire_reconnect_min_ms = 100\n"
            "acquire_reconnect_max_ms = 500\nmax_message_length = 64K\nmax_event_size = 16K\nacquire_backfill_jobs = 0\n")


def have(eid):
    c = WS(cat.port); evs, _ = c.req("q", {"ids": [eid]}); c.close(); return len(evs)


t0 = time.monotonic()
while time.monotonic() - t0 < 20 and not (have(good1["id"]) and have(good2["id"]) and have(good3["id"])): time.sleep(0.2)
check("valid event before the bad ones stored", have(good1["id"]) == 1)
check("valid event after the reconnect stored", have(good2["id"]) == 1)
for name, e in (("bad signature", bad_sig), ("tampered id", bad_id), ("oversized event", big)):
    check(f"{name} not stored", have(e["id"]) == 0)
check("incomplete event object not stored", have(part["id"]) == 0)
check("oversized frame -> disconnect and reconnect", fake.conns >= 2, fake.conns)
check("CLOSED live sub resubscribed on the same connection", have(good3["id"]) == 1 and fake2.ngl_reqs >= 2
      and fake2.conns == 1, (fake2.ngl_reqs, fake2.conns))
check("catcher still serving", cat.p.poll() is None)
time.sleep(1.5)
db = sqlite3.connect(f"file:{cat.db}?mode=ro", uri=True, timeout=10)
src = {r[0] for r in db.execute("SELECT lower(hex(event_id)) FROM event_source")}
n_ev = db.execute("SELECT count(*) FROM event").fetchone()[0]
live = db.execute("SELECT since_checkpoint FROM fetch_cursor WHERE stream_id = 'live'").fetchall()
db.close()
check("provenance only for valid events", src == {good1["id"], good2["id"], good3["id"]}, src)
check("exactly the three valid events stored", n_ev == 3, n_ev)
check("live cursor advanced (every answer came back)", len(live) == 2 and min(r[0] for r in live) >= good3["created_at"], live)
cat.stop()
log = cat.logtext()
stats = [l for l in log.splitlines() if l.startswith("acquire: events=")]
check("rejections counted, none refused", stats and " refused=0 " in stats[0] and " rejected=0 " not in stats[0]
      and " closed=0 " not in stats[0], stats)

# IPv6 literal via the repeatable acquire_relay key; acquire_max_subs_per_relay = 1
# leaves no room for the backfill REQ, so only the live stream may be opened.
good4 = k.ev("good four over v6", 1, [], int(time.time()) - 1)
try:
    fake6 = Fake([[["EVENT", L, good4], ["EOSE", L]]], host="::1")
except OSError as e:
    fake6 = None; print("skip IPv6:", e)
if fake6:
    cat6 = Relay(f"acquire = 1\nacquire_firehose = 1\nacquire_fetch_misses = 0\nacquire_relay = ws://[::1]:{fake6.port}\nacquire_relay = ws://[::1]:{fake6.port}/second\n"
                 "acquire_max_subs_per_relay = 1\nacquire_backfill_jobs = 1\n")
    t0 = time.monotonic()
    def have6(eid):
        c = WS(cat6.port); evs, _ = c.req("q", {"ids": [eid]}); c.close(); return len(evs)
    while time.monotonic() - t0 < 15 and not (have6(good4["id"]) and fake6.conns >= 2): time.sleep(0.2)
    check("IPv6 literal upstream (acquire_relay x2) stored its event", have6(good4["id"]) == 1 and fake6.conns >= 2, fake6.conns)
    time.sleep(0.5)
    subs = sorted({m[1] for m in fake6.reqs if m[0] == "REQ"})
    check("acquire_max_subs_per_relay = 1: live REQ only, no backfill REQ", subs == ["ngl"], subs)
    cat6.stop()

sys.exit(summary())
