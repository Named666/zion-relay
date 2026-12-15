#!/usr/bin/env python3
"""The Chord ring in acquisition (XΞS t98u, t99u, t101u, docs/ARCHITECTURE.md 9.1): every relay whose NIP-11
names a relay key ("self", else "pubkey", else "owner"; 64 hex or npub) is a ring member at that key itself (the
raw 32 bytes: no hash, no URL). Relays stating the same key share one position: the one with the lowest
relay_id (all up) is the member. Each author of interest is asked of his NIP-65 write relays first; they count
towards acquire_ring_replicas (3), and the members that succeed his pubkey on the ring (among the sessions; all
loopback here, so one latency ring) top him up to 3, not every upstream. A relay without a key is no member and
the ring never routes an author to it (no keyless top-up). A wss:// relay learned from a NIP-65 list is probed
(one NIP-11 GET) and, when the authors need it, connected as a hinted relay. A member that goes down hands its
arc to the successors. acquire_ring_replicas = 0: the old routing (every upstream asks for every unplaced
author)."""
import os, re, sqlite3, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until, npub
from fakeup import Upstream, test_ca

D = tempfile.mkdtemp(prefix="ngring-")
tc = test_ca(D)
if not tc:
    print("SKIP: openssl not found"); sys.exit(0)
ctx, ca = tc

def q(db, sql, *a):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    try: return c.execute(sql, a).fetchall()
    finally: c.close()

def responsible(author_hex, members, nip65=(), r=3):
    """members: {name: key_hex} (one per key); nip65: the author's live NIP-65 sessions (names). -> nip65 plus
    the members succeeding the author's pubkey (Chord successor list, position = the key) that top him up to r."""
    s = set(nip65)
    ring = sorted((bytes.fromhex(k), n) for n, k in members.items())
    a = bytes.fromhex(author_hex)
    start = next((i for i, (t, _) in enumerate(ring) if t >= a), 0)
    for i in range(len(ring)):
        if len(s) >= r: break
        s.add(ring[(start + i) % len(ring)][1])
    return s

now = int(time.time())
authors = [Key() for _ in range(16)]
X = authors[0]                                       # also names u5 (no key) as his NIP-65 write relay
Y = authors[1]                                       # names u0 (a member): 1 of his 3, the ring adds 2
W = authors[2]                                       # names u1, u2, u3: his 3, the ring adds none
NIP65 = {X.pk: {"u5"}, Y.pk: {"u0"}, W.pk: {"u1", "u2", "u3"}}
Z = Key()                                            # not of interest: introduces h (wss://) by his NIP-65 list
keys = {n: Key() for n in ("u0", "u1", "u2", "u3", "u4", "u6", "h")}
other = Key()                                        # a key stated in a lower-priority field: never the position

def ups(names=("u0", "u1", "u2", "u3", "u4", "u5", "u6")):
    u = {n: Upstream([]) for n in names}
    info = {
        "u0": {"name": "u0", "self": keys["u0"].pk, "pubkey": other.pk, "owner": other.pk},   # self beats pubkey, owner
        "u1": {"name": "u1", "self": npub(keys["u1"].pk)},                                    # npub form
        "u2": {"name": "u2", "self": "not-a-key", "pubkey": keys["u2"].pk, "owner": npub(other.pk)},  # bad self: pubkey beats owner
        "u3": {"name": "u3", "self": keys["u3"].pk.upper()},                                  # uppercase hex
        "u4": {"name": "u4", "pubkey": keys["u2"].pk},                                        # pubkey only, u2's key
        "u5": {"name": "u5 has no key", "contact": "x"},                                      # no key: not a member
        "u6": {"name": "u6", "owner": npub(keys["u6"].pk)},                                   # owner only (not NIP-11)
    }
    for n in names: u[n].info = info[n]
    return u

def conf(u, extra=""):
    return ("acquire = 1\nacquire_fetch_misses = 0\nacquire_firehose = 0\nacquire_nip11 = 1\n" +
            "".join(f"acquire_relay = {u[n].url}\n" for n in sorted(u)) +
            "".join(f"acquire_interest = {a.pk}\n" for a in authors) +
            "acquire_interest_refresh_secs = 1\nacquire_reconnect_min_ms = 100\nacquire_reconnect_max_ms = 400\n"
            f"acquire_tls_ca_file = {ca}\nacquire_hinted_private = 1\n" + extra)

def current(u):
    """The authors of the newest targeted REQ per open subscription id (one chunk: the session's list); a CLOSE
    after it (an emptied list: no REQ follows) ends it."""
    last = {}
    for m in list(u.msgs):
        if len(m) < 2 or not isinstance(m[1], str) or not m[1].startswith("ngt"): continue
        if m[0] == "REQ": last[m[1]] = set(m[2].get("authors", []))
        elif m[0] == "CLOSE": last.pop(m[1], None)
    return set().union(*last.values()) if last else set()

def assignment(u):
    return {a.pk: {n for n in u if a.pk in current(u[n])} for a in authors}

def start(u, extra=""):
    cat = Relay(conf(u, extra)); ws = WS(cat.port)
    def pub(e):
        m = ws.publish(e); assert m and m[0] == "OK" and m[2], m
    for a in (X, Y, W):
        pub(a.ev("", 10002, [["r", u[n].url, "write"] for n in sorted(NIP65[a.pk]) if n in u], now - 100))
    return cat, ws, pub

# ---- 1. ring on (default 3), a probed NIP-65 relay joins as a hinted session ----
u = ups()
h = Upstream([], tls=ctx)
def h_arc():
    m = {n: keys[n].pk for n in ("u0", "u1", "u2", "u3", "u6", "h")}           # u4 shares u2's key: one member
    return sum("h" in responsible(a.pk, m, NIP65.get(a.pk, ())) for a in authors)
while not h_arc(): keys["h"] = Key()                  # random keys: h must own some arc, else nothing to prove (~1%)
h.info = {"name": "h", "self": keys["h"].pk}
cat, ws, pub = start(u, "acquire_max_connections = 8\nacquire_hinted_relays = 2\n")
pub(Z.ev("", 10002, [["r", h.url, "write"]], now - 100))
uh = dict(u, h=h)
nkey = {n: keys[n].pk for n in ("u0", "u1", "u2", "u3", "u6", "h")}; nkey["u4"] = keys["u2"].pk
until(lambda: len(q(cat.db, "SELECT relay_id FROM relay_source WHERE canonical_url IN (?, ?)", u["u2"].url, u["u4"].url)) == 2, 20)
rid = dict(q(cat.db, "SELECT canonical_url, relay_id FROM relay_source WHERE canonical_url IN (?, ?)", u["u2"].url, u["u4"].url))
dup_win, dup_lose = ("u2", "u4") if rid[u["u2"].url] < rid[u["u4"].url] else ("u4", "u2")
members6 = {n: nkey[n] for n in nkey if n != dup_lose}                    # one member per key: the lowest relay_id
want6 = {a.pk: responsible(a.pk, members6, NIP65.get(a.pk, ())) for a in authors}
ok = until(lambda: assignment(uh) == want6, 40)
got = assignment(uh)
check("each author asked of his NIP-65 relays, topped up to 3 by his ring successors", ok,
      {a[:8]: (sorted(got[a]), sorted(want6[a])) for a in got if got[a] != want6[a]})
log = cat.logtext()
check("NIP-11 keys read: 6 keyed configured relays (two sharing a key: one member) + the probed one",
      re.search(r"ring: 6 members .* 1 relays sharing a member's key", log) is not None, re.findall(r"ring: .*", log)[-3:])
rows = dict(q(cat.db, "SELECT canonical_url, lower(hex(node_key)) FROM relay_source WHERE canonical_url LIKE '%127.0.0.1%' OR canonical_url LIKE '%localhost%'"))
check("self beats pubkey and owner; npub / uppercase; bad self: pubkey beats owner; pubkey only; owner only: the keys stored",
      all(rows.get(u[n].url) == nkey[n] for n in ("u0", "u1", "u2", "u3", "u4", "u6")), rows)
check(f"{dup_lose} shares {dup_win}'s key: it is no member, the ring never routes to it",
      all(dup_lose not in got[a.pk] or dup_lose in NIP65.get(a.pk, ()) for a in authors), {a.pk[:8]: sorted(got[a.pk]) for a in authors})
check("W (3 NIP-65 relays) asked of exactly those, no ring top-up", got[W.pk] == {"u1", "u2", "u3"}, sorted(got[W.pk]))
check("Y (1 NIP-65 member) asked of u0 + 2 more", "u0" in got[Y.pk] and len(got[Y.pk]) == 3, sorted(got[Y.pk]))
check("no key in the NIP-11 document: no member (node_key NULL)",
      q(cat.db, "SELECT node_key IS NULL FROM relay_source WHERE canonical_url = ?", u["u5"].url) == [(1,)])
rtt = q(cat.db, "SELECT count(*) FROM relay_source WHERE rtt_at > 0 AND rtt_ms BETWEEN 0 AND 60000")[0][0]
check("TCP connect RTT measured for the upstreams and the probe", rtt >= 7, rtt)
check("the NIP-65-learned wss:// relay was probed (NIP-11 GET) before any session", h.info_gets >= 1 and "ring probe " + h.url in log)
check("the probed member serves its arc as a hinted session", "ring member responsible for" in log and h.url in log and current(h))
check("u5 (no key) asked only for X (his NIP-65 relay)", current(u["u5"]) == {X.pk}, len(current(u["u5"])))
load_on = {n: len(current(uh[n])) for n in uh}
# Per-upstream load depends on the random arcs (6 members, no virtual nodes: Chord paper 6.2); the bound that
# holds every run is per author: max(3, his NIP-65 relays) upstreams, not all 7.
check("each author asked of at most max(3, |NIP-65|) upstreams (ring on)",
      all(len(got[a.pk]) <= max(3, len(NIP65.get(a.pk, ()))) for a in authors), load_on)
subs = {m[1] for n in uh for m in uh[n].reqs()}
check("nothing published to the upstreams (REQ / CLOSE only)",
      all(m[0] in ("REQ", "CLOSE") for n in uh for m in uh[n].msgs), {m[0] for n in uh for m in uh[n].msgs})

# ---- 2. churn: u0 goes away, its arc moves to the successors ----
u["u0"].stop(); u["u0"].drop()
members5 = {n: k for n, k in members6.items() if n != "u0"}
want5 = {a.pk: responsible(a.pk, members5, NIP65.get(a.pk, set()) - {"u0"}) for a in authors}   # a down NIP-65 relay does not count
rest = {n: uh[n] for n in uh if n != "u0"}
def assign_rest(): return {a.pk: {n for n in rest if a.pk in current(rest[n])} for a in authors}
ok = until(lambda: assign_rest() == want5, 40)
got = assign_rest()
check("a member down: each author asked of the 3 successors among the rest", ok,
      {a[:8]: (sorted(got[a]), sorted(want5[a])) for a in got if got[a] != want5[a]})
check("the ring log shows the member gone from the usable set", re.search(r"ring: 6 members \(usable: <36 ms 5", cat.logtext()) is not None,
      re.findall(r"ring: .*", cat.logtext())[-2:])
cat.stop()

# ---- 3. acquire_ring_replicas = 0: the old routing (every configured upstream asks for every unplaced author) ----
u2 = ups()
cat2, ws2, pub2 = start(u2, "acquire_ring_replicas = 0\nacquire_hinted_relays = 0\n")
everyone = {a.pk for a in authors}
want_off = {n: (everyone - set(NIP65)) | {a for a in NIP65 if n in NIP65[a]} for n in u2}
ok = until(lambda: all(current(u2[n]) == want_off[n] for n in u2), 30)    # settled: NIP-65 authors on their relays only
load_off = {n: len(current(u2[n])) for n in u2}
check("ring off: every upstream asked for every author without NIP-65 relays (+ the NIP-65 authors naming it)", ok,
      {n: (len(current(u2[n])), len(want_off[n])) for n in u2})
print(f"per-upstream authors: ring on {dict(sorted(load_on.items()))} (sum {sum(load_on.values())}), "
      f"ring off {dict(sorted(load_off.items()))} (sum {sum(load_off.values())})")
check("ring on asks fewer (author, upstream) pairs than ring off", sum(load_on.values()) < sum(load_off.values()))
check("ring off: no ring log, no probe", "ring: " not in cat2.logtext() and "ring probe" not in cat2.logtext())
cat2.stop()

# ---- 4. a keyless configured upstream is connected but never in the ring's routing (t101u) ----
# One member (u0) for R = 3: the ring places every author on u0 alone; u5 (no key) is not used to top up.
u4s = ups(("u0", "u5"))
cat4, ws4, pub4 = start(u4s, "acquire_hinted_relays = 0\n")
want4 = {"u0": everyone, "u5": {X.pk}}                 # u5 only for X, whose NIP-65 list names it
ok = until(lambda: all(current(u4s[n]) == want4[n] for n in u4s), 30)
check("keyless u5 stays connected (asked for X, his NIP-65 relay) but takes no ring top-up; u0 serves everyone", ok,
      {n: len(current(u4s[n])) for n in u4s})
check("one member, no keyless top-up", re.search(r"ring: 1 members", cat4.logtext()) is not None, re.findall(r"ring: .*", cat4.logtext())[-2:])
cat4.stop()
summary()
