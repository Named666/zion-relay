#!/usr/bin/env python3
"""Response cache (src/storage/qcache.c, ARCHITECTURE-1.md 6 / Phase D): repeated
anonymous REQ/COUNT replies are reused while no event of the filters' kinds
changed (insert, replacement, NIP-09 deletion), and are exactly what a fresh
query returns: new events appear at once, deleted / replaced ones vanish,
expiring events are never cached, other kinds' writes keep the entry,
another subscription id gets its own id on the cached bodies, AUTH-ed
viewers never share anonymous entries (gift wraps), concurrent identical
REQs coalesce, a key is admitted only on its second miss, and the cache is bounded (query_cache_mb). Hits and misses
from the relay's shutdown stats line."""
import os, re, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, dm_sender, summary, until

def stats(r):
    r.stop()
    m = re.search(r"qcache: hits=(\d+) coalesced=(\d+) misses=(\d+) cold=(\d+) big=(\d+) stale=(\d+) bypass=(\d+) evictions=(\d+) entries=(\d+) bytes=(\d+)", r.logtext())
    return dict(zip("hits coalesced misses cold big stale bypass evictions entries bytes".split(), map(int, m.groups()))) if m else None

now = int(time.time())
A = [Key() for _ in range(5)]
r = Relay("query_cache_mb = 16\n")
ws, ws2 = WS(r.port), WS(r.port)
evs = [A[i % 5].ev(f"note {i}", 1, [], now - 1000 + i) for i in range(120)]
for e in evs:
    m = ws.publish(e); assert m and m[2], m
F = {"kinds": [1], "limit": 50}
ids = lambda es: [e["id"] for e in es]
want = [e["id"] for e in sorted(evs, key=lambda e: (-e["created_at"], e["id"]))[:50]]

g1, t1 = ws.req("a", F)
g2, t2 = ws2.req("b", F)
check("first REQ: newest 50, EOSE more", ids(g1) == want and t1 == ["EOSE", "a", ["more"]], t1)
check("same REQ on another connection / sub id: identical (cached bodies, own sub id)", ids(g2) == want and t2 == ["EOSE", "b", ["more"]], t2)
g3, _ = ws.req("c", {"limit": 50, "kinds": [1, 1]})
check("canonical key: same filter written differently -> same answer", ids(g3) == want)

# other kind written: the kind-1 entry stays valid (still exact)
m = ws.publish(A[0].ev("+", 7, [["e", evs[0]["id"]]], now)); assert m and m[2]
g4, _ = ws2.req("d", F)
check("a kind-7 write leaves kind-1 replies unchanged", ids(g4) == want)

# new kind-1 event: the next REQ must include it
new = A[1].ev("fresh", 1, [], now)
m = ws.publish(new); assert m and m[2]
g5, _ = ws2.req("e", F)
check("new kind-1 event appears at once (generation changed)", ids(g5)[:1] == [new["id"]] and ids(g5)[1:] == want[:49], ids(g5)[:2])

# NIP-09 deletion of the newest stored one
m = ws.publish(A[1].ev("", 5, [["e", new["id"]]], now)); assert m and m[2]
g6, _ = ws2.req("f", F)
check("deleted event gone from the next reply", ids(g6) == want, ids(g6)[:2])

# replaceable kind 0
P = Key()
p1 = P.ev('{"name":"one"}', 0, [], now - 10)
m = ws.publish(p1); assert m and m[2]
g7, _ = ws.req("g", {"kinds": [0], "authors": [P.pk]})
p2 = P.ev('{"name":"two"}', 0, [], now - 5)
m = ws.publish(p2); assert m and m[2]
g8, _ = ws2.req("h", {"kinds": [0], "authors": [P.pk]})
check("replaced kind 0: the old version never served again", ids(g7) == [p1["id"]] and ids(g8) == [p2["id"]], (ids(g7), ids(g8)))

# expiring event: never cached; gone once expired
X = Key()
xe = X.ev("soon gone", 30, [["expiration", str(int(time.time()) + 3)]], now)
m = ws.publish(xe); assert m and m[2], m
g9, _ = ws.req("i", {"kinds": [30]})
g10, _ = ws2.req("j", {"kinds": [30]})
time.sleep(4.2)
g11, _ = ws.req("k", {"kinds": [30]})
check("expiring event delivered before, not after its expiration (reply not cached)", ids(g9) == [xe["id"]] and ids(g10) == [xe["id"]] and g11 == [], (len(g9), len(g10), len(g11)))

# COUNT cached and invalidated
_, c1 = ws.req("n", {"kinds": [1]}, verb="COUNT")
_, c2 = ws2.req("o", {"kinds": [1]}, verb="COUNT")
m = ws.publish(A[2].ev("one more", 1, [], now)); assert m and m[2]
_, c3 = ws.req("p", {"kinds": [1]}, verb="COUNT")
check("COUNT computed, repeated, then exact after a write", c1[2]["count"] == 120 and c2[2]["count"] == 120 and c3[2]["count"] == 121, (c1, c2, c3))

# concurrent identical REQs (single flight)
F2 = {"kinds": [1], "limit": 500}
socks = [WS(r.port) for _ in range(16)]
res = [None] * 16
def go(i): res[i] = ids(socks[i].req(f"s{i}", F2, timeout=30)[0])
th = [threading.Thread(target=go, args=(i,)) for i in range(16)]
[t.start() for t in th]; [t.join() for t in th]
check("16 concurrent identical REQs: identical answers", all(x == res[0] for x in res) and len(res[0]) == 121, len(res[0] or []))
st = stats(r)
check("stats line present", st is not None, st)
check("admission: first misses only leave a ghost (a, g, i, n, first of 16 = 5 cold)", st and st["cold"] == 5, st)
check("hits + coalesced = 16 (c, d + 14 of the 16 concurrent), misses = 9", st and st["hits"] + st["coalesced"] == 16 and st["misses"] == 9, st)
print("  stats:", st)

# viewer isolation: AUTH-ed viewers bypass; anonymous never see gift wraps
r = Relay("nip42 = 1\nquery_cache_mb = 16\n")
anon, authed = WS(r.port), WS(r.port)
me = Key()
pub = dm_sender(r.port, Key(), me)
wrap = Key().ev("wrap", 1059, [["p", me.pk]], now)
pub.publish(wrap); pub.publish(Key().ev("hi", 1, [], now))
a1, _ = anon.req("x", {"limit": 10})
m = authed.auth(me, "ws://127.0.0.1"); assert m and m[2], m
b1, _ = authed.req("y", {"limit": 10})
a2, _ = anon.req("z", {"limit": 10})
check("anonymous: no gift wrap; AUTH-ed recipient: its wrap; anonymous again: none",
      all(e["kind"] != 1059 for e in a1 + a2) and any(e["id"] == wrap["id"] for e in b1), (len(a1), len(b1), len(a2)))
stats(r)

# bounded memory: a tiny cache evicts
r = Relay("query_cache_mb = 1\n")
w = WS(r.port)
big = [Key().ev("x" * 2000, 1, [], now - i) for i in range(200)]
for e in big: m = w.publish(e); assert m and m[2]
for i in range(150):
    if i % 20 == 0: w = WS(r.port)                                 # stay under the per-connection REQ rate
    w.req(f"q{i}", {"kinds": [1], "limit": 5, "until": now - i})
    w.req(f"r{i}", {"kinds": [1], "limit": 5, "until": now - i})    # repeated: admitted
w.req("big1", {"kinds": [1], "limit": 40}); w.req("big2", {"kinds": [1], "limit": 40})
st = stats(r)
check("1 MB cache: evictions happen and bytes stay <= 1 MiB", st and st["evictions"] > 0 and st["bytes"] <= 1 << 20, st)
check("a repeated reply over 1/64 of the cache (~80 KB) is not admitted", st and st["big"] == 1, st)

# live counters: stats_log_secs
r = Relay("stats_log_secs = 1\nquery_cache_mb = 16\n")
w = WS(r.port)
for i in range(3): w.req(f"l{i}", {"kinds": [1], "limit": 3})
stats = lambda: re.findall(r"stats: conns=(\d+) .*qcache_hits=(\d+) .*qcache_misses=(\d+) qcache_cold=(\d+)", r.logtext())
m = until(stats, 10, ok=lambda v: v and v[-1][1:] == ("1", "1", "1"))
check("stats_log_secs = 1: live stats line with the cache counters (1 cold, 1 miss, 1 hit)",
      m and m[-1][1:] == ("1", "1", "1") and int(m[-1][0]) >= 1, m[-1:] if m else r.logtext()[-300:])
r.stop()
r = Relay("query_cache_mb = 16\n")
w = WS(r.port); w.req("a", F); time.sleep(1.5); r.stop()
check("stats_log_secs default 0: no live stats line", "stats: " not in r.logtext())

# off
r = Relay("query_cache_mb = 0\n")
w = WS(r.port); w.req("a", F)
r.stop()
check("query_cache_mb = 0: no cache (no stats line)", "qcache:" not in r.logtext())
sys.exit(summary())
