#!/usr/bin/env python3
"""Discovered upstreams (acquire_hinted_relays): besides the configured
upstreams, the acquirer connects to wss:// relays named as write relays in
NIP-65 lists, most-named first, within acquire_hinted_relays and
acquire_max_connections. Targeted subscriptions carry the authors that name
the relay; live/backfill uses acquire_firehose. Local names are refused unless
acquire_hinted_private = 1."""
import os, re, shutil, socket, sqlite3, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until
from fakeup import Upstream, test_ca

D = tempfile.mkdtemp(prefix="nghint-")
tc = test_ca(D)
if not tc:
    print("SKIP: openssl not found"); sys.exit(0)
ctx, ca = tc

def wait(cond, secs=20): return until(cond, secs)

def q(db, sql, *a):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    try: return c.execute(sql, a).fetchall()
    finally: c.close()

R, X, Y, W, Z, V = Key(), Key(), Key(), Key(), Key(), Key()
now = int(time.time())
nx = X.ev("x only on h1", 1, [], now - 50)
ny = Y.ev("y only on h2", 1, [], now - 40)
nw = W.ev("w only on h2", 1, [], now - 30)
h1 = Upstream([nx], tls=ctx)
h2 = Upstream([ny, nw], tls=ctx)
h3 = Upstream([], tls=ctx)                           # V's (empty) write relay
u1 = Upstream([])                                    # the configured upstream: has none of them
s = socket.socket(socket.AF_INET6); s.bind(("::1", 0)); dead = f"wss://localhost:{s.getsockname()[1]}"; s.close()

def setup(extra):
    conf = (f"acquire = 1\nacquire_fetch_misses = 0\nacquire_relay = {u1.url}\nacquire_firehose = 0\nacquire_interest = {R.pk}\n"
            f"acquire_interest_refresh_secs = 1\nacquire_reconnect_min_ms = 100\nacquire_reconnect_max_ms = 400\n"
            f"acquire_tls_ca_file = {ca}\n" + extra)
    cat = Relay(conf); ws = WS(cat.port)
    def pub(e):
        m = ws.publish(e); assert m and m[0] == "OK" and m[2], m
    pub(R.ev("", 3, [["p", X.pk], ["p", Y.pk], ["p", W.pk], ["p", Z.pk], ["p", V.pk]], now - 100))
    pub(V.ev("", 10002, [["r", h3.url, "write"]], now - 100))
    pub(X.ev("", 10002, [["r", h1.url, "write"]], now - 100))
    pub(Y.ev("", 10002, [["r", h2.url]], now - 100))           # no marker: read + write
    pub(W.ev("", 10002, [["r", h2.url, "write"], ["r", h1.url, "read"]], now - 100))
    pub(Z.ev("", 10002, [["r", dead, "write"]], now - 100))
    def have(e):
        evs, _ = ws.req("h", {"ids": [e["id"]]}); return len(evs) == 1
    return cat, ws, pub, have

def authors(u):
    a = set()
    for m in u.reqs():
        if m[1].startswith("ngt"): a |= set(m[2].get("authors", []))
    return a

# 1. budget 1: only the relay most authors name (h2: Y and W)
cat, ws, pub, have = setup("acquire_hinted_relays = 1\nacquire_hinted_private = 1\n")
check("hinted h2 (named by 2 authors) connected, its events acquired", wait(lambda: have(ny) and have(nw)))
time.sleep(1.5)
check("acquire_hinted_relays = 1: h1 not connected", h1.conns == 0 and not have(nx), h1.conns)
check("h2 is asked only for the authors that name it", authors(h2) == {Y.pk, W.pk}, authors(h2))
check("hinted session sends no broad (firehose) REQ", all(m[1].startswith("ngt") for m in h2.reqs()))
log = cat.logtext()
check("hinted relay logged with its author count", f"hinted relay {h2.url} (NIP-65 write relay of 2 " in log, log[-500:])
ws.close(); cat.stop()

# With no acquire_interest, discovered NIP-65 write relays fill spare
# acquisition slots and use the normal live/backfill stream.
before = len(h1.reqs())
cat = Relay(f"acquire = 1\nacquire_firehose = 1\nacquire_relay = {u1.url}\nacquire_hinted_relays = 1\n"
            f"acquire_hinted_private = 1\nacquire_interest_refresh_secs = 1\n"
            f"acquire_tls_ca_file = {ca}\nacquire_fetch_misses = 0\n")
ws = WS(cat.port)
ws.publish(X.ev("", 10002, [["r", h1.url, "write"]], now - 100))
def discovered():
    events, _ = ws.req("discovered", {"ids": [nx["id"]]})
    return bool(events)
check("discovered relay is acquired without author interest", wait(discovered))
check("discovered relay gets a live stream", any(m[1] == "ngl" for m in h1.reqs()[before:]))
ws.close(); cat.stop()

# 2. budget 4: h1, h3 and h2 join, the unreachable one retires, a NIP-65 change retires h3
c1 = h1.conns
cat, ws, pub, have = setup("acquire_hinted_relays = 4\nacquire_hinted_private = 1\n")
check("h1 connected too (budget 3), X's event acquired", wait(lambda: have(nx)) and h1.conns > c1)
check("h1 is asked only for X (W names h1 as read only)", authors(h1) == {X.pk}, authors(h1))
ok_ret = wait(lambda: f"hinted relay {dead} retired (unreachable)" in cat.logtext())
t_retire = time.time()
check("the unreachable hinted relay retires", ok_ret, cat.logtext()[-400:])
check("the configured upstream still gets the authors no relay of ours names (R)",
      R.pk in authors(u1) and Z.pk in authors(u1), authors(u1))
check("h3 connected for V", wait(lambda: h3.conns > 0 and V.pk in authors(h3)), authors(h3))
pub(V.ev("", 10002, [["r", "wss://elsewhere.example", "write"]], now - 50))
check("V's new NIP-65 list without h3: h3 retires", wait(lambda: f"hinted relay {h3.url} retired (no author" in cat.logtext()),
      cat.logtext()[-400:])
check("X stays at h1 (observed publishing there, not only named)", f"hinted relay {h1.url} retired" not in cat.logtext())
fails = q(cat.db, "SELECT failures, retry_at FROM relay_source WHERE canonical_url = ?", dead)
nfail, retry = (fails[0] if fails else (0, 0))
want = 60 * (2 ** nfail) if nfail else 0
left = retry - time.time()
# The interval is 2^failures minutes from when retry_at was set (around t_retire).
# Measure against t_retire, not now: later checks (and TSan) can eat minutes,
# which made a 480s backoff read as 315s left and fail a tight remaining-time bound.
check("the unreachable relay's failures recorded", nfail >= 3, fails)
check("and it backs off before being proposed again (2^failures min)",
      nfail >= 3 and left > 0 and abs((retry - t_retire) - want) <= 60,
      (nfail, round(left), round(retry - t_retire), want))
ws.close(); cat.stop()

# 3. local names are refused without acquire_hinted_private
c1, c2 = h1.conns, h2.conns
cat, ws, pub, have = setup("acquire_hinted_relays = 3\n")
time.sleep(3)
check("acquire_hinted_private = 0: no hinted connection to localhost", h1.conns == c1 and h2.conns == c2 and
      "hinted relay wss://localhost" not in cat.logtext(), (h1.conns, h2.conns))
ws.close(); cat.stop()

# 4. on by default (8, within acquire_max_connections)
c2 = h2.conns
cat, ws, pub, have = setup("acquire_hinted_private = 1\n")
check("acquire_hinted_relays default (8): hinted connection made", wait(lambda: h2.conns > c2), (h2.conns, c2))
ws.close(); cat.stop()
shutil.rmtree(D, ignore_errors=True)
sys.exit(summary())
