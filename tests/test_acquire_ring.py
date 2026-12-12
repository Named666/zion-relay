#!/usr/bin/env python3
"""The Chord ring in acquisition (XΞS t98u, docs/ARCHITECTURE.md 9.1): every relay whose NIP-11 names a
relay key ("self", else "pubkey"; 64 hex or npub) is a ring member at SHA-256("nip666:node:v1" || 0^32 || key).
Each author of interest is asked of the acquire_ring_replicas (3) members that succeed his pubkey on the
ring (among the sessions; all loopback here, so one latency ring) plus his NIP-65 write relays, not of every
upstream. A relay without a key is no member. A wss:// relay learned from a NIP-65 list is probed (one NIP-11
GET) and, when the authors need it, connected as a hinted relay. A member that goes down hands its arc to
the successors. acquire_ring_replicas = 0: the old routing (every upstream asks for every unplaced author)."""
import hashlib, os, re, sqlite3, sys, tempfile, time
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

def token(key_hex):
    return hashlib.sha256(b"nip666:node:v1" + bytes(32) + bytes.fromhex(key_hex)).digest()

def responsible(author_hex, members, r=3):
    """members: {name: key_hex} -> the r names succeeding the author's pubkey (Chord successor list)."""
    ring = sorted((token(k), n) for n, k in members.items())
    a = bytes.fromhex(author_hex)
    start = next((i for i, (t, _) in enumerate(ring) if t >= a), 0)
    return {ring[(start + i) % len(ring)][1] for i in range(min(r, len(ring)))}

now = int(time.time())
authors = [Key() for _ in range(16)]
X = authors[0]                                       # also names u5 (no key) as his NIP-65 write relay
Z = Key()                                            # not of interest: introduces h (wss://) by his NIP-65 list
keys = {n: Key() for n in ("u0", "u1", "u2", "u3", "u4", "h")}

def ups(prefix_tls=False):
    u = {n: Upstream([]) for n in ("u0", "u1", "u2", "u3", "u4", "u5")}
    u["u0"].info = {"name": "u0", "self": keys["u0"].pk}
    u["u1"].info = {"name": "u1", "self": npub(keys["u1"].pk)}                     # npub form
    u["u2"].info = {"name": "u2", "self": "not-a-key", "pubkey": keys["u2"].pk}    # bad self: pubkey used
    u["u3"].info = {"name": "u3", "self": keys["u3"].pk.upper()}                   # uppercase hex
    u["u4"].info = {"name": "u4", "pubkey": keys["u4"].pk}                         # pubkey only
    u["u5"].info = {"name": "u5 has no key"}                                       # no key: not a member
    return u

def conf(u, extra=""):
    return ("acquire = 1\nacquire_fetch_misses = 0\nacquire_firehose = 0\nacquire_nip11 = 1\n" +
            "".join(f"acquire_relay = {u[n].url}\n" for n in sorted(u)) +
            "".join(f"acquire_interest = {a.pk}\n" for a in authors) +
            "acquire_interest_refresh_secs = 1\nacquire_reconnect_min_ms = 100\nacquire_reconnect_max_ms = 400\n"
            f"acquire_tls_ca_file = {ca}\nacquire_hinted_private = 1\n" + extra)

def current(u):
    """The authors of the newest targeted REQ per subscription id (one chunk: the session's list)."""
    last = {}
    for m in u.reqs():
        if m[1].startswith("ngt"): last[m[1]] = set(m[2].get("authors", []))
    return set().union(*last.values()) if last else set()

def assignment(u):
    return {a.pk: {n for n in u if a.pk in current(u[n])} for a in authors}

def start(u, extra=""):
    cat = Relay(conf(u, extra)); ws = WS(cat.port)
    def pub(e):
        m = ws.publish(e); assert m and m[0] == "OK" and m[2], m
    pub(X.ev("", 10002, [["r", u["u5"].url, "write"]], now - 100))
    return cat, ws, pub

# ---- 1. ring on (default 3), a probed NIP-65 relay joins as a hinted session ----
u = ups()
h = Upstream([], tls=ctx); h.info = {"name": "h", "self": keys["h"].pk}
cat, ws, pub = start(u, "acquire_max_connections = 8\nacquire_hinted_relays = 2\n")
pub(Z.ev("", 10002, [["r", h.url, "write"]], now - 100))
members6 = {n: keys[n].pk for n in ("u0", "u1", "u2", "u3", "u4", "h")}
want6 = {a.pk: responsible(a.pk, members6) for a in authors}
want6[X.pk] = want6[X.pk] | {"u5"}                    # plus his NIP-65 write relay
uh = dict(u, h=h)
ok = until(lambda: assignment(uh) == want6, 40)
got = assignment(uh)
check("each author asked of exactly his 3 ring successors (+ X's NIP-65 relay u5)", ok,
      {a[:8]: (sorted(got[a]), sorted(want6[a])) for a in got if got[a] != want6[a]})
log = cat.logtext()
check("NIP-11 keys read: 5 configured members + the probed one", "ring: 6 members" in log, re.findall(r"ring: .*", log)[-3:])
rows = dict(q(cat.db, "SELECT canonical_url, lower(hex(node_key)) FROM relay_source WHERE canonical_url LIKE '%127.0.0.1%' OR canonical_url LIKE '%localhost%'"))
check("self hex / npub / uppercase, pubkey fallback, pubkey only: the relay keys stored",
      all(rows.get(u[n].url) == keys[n].pk for n in ("u0", "u1", "u2", "u3", "u4")), rows)
check("no key in the NIP-11 document: no member (node_key NULL)",
      q(cat.db, "SELECT node_key IS NULL FROM relay_source WHERE canonical_url = ?", u["u5"].url) == [(1,)])
rtt = q(cat.db, "SELECT count(*) FROM relay_source WHERE rtt_at > 0 AND rtt_ms BETWEEN 0 AND 60000")[0][0]
check("TCP connect RTT measured for the upstreams and the probe", rtt >= 7, rtt)
check("the NIP-65-learned wss:// relay was probed (NIP-11 GET) before any session", h.info_gets >= 1 and "ring probe " + h.url in log)
check("the probed member serves its arc as a hinted session", "ring member responsible for" in log and h.url in log and current(h))
check("u5 (no key) asked only for X (his NIP-65 relay)", current(u["u5"]) == {X.pk}, len(current(u["u5"])))
load_on = {n: len(current(uh[n])) for n in uh}
check("no upstream is asked for every author (ring on)", max(load_on.values()) < len(authors), load_on)
subs = {m[1] for n in uh for m in uh[n].reqs()}
check("nothing published to the upstreams (REQ / CLOSE only)",
      all(m[0] in ("REQ", "CLOSE") for n in uh for m in uh[n].msgs), {m[0] for n in uh for m in uh[n].msgs})

# ---- 2. churn: u0 goes away, its arc moves to the successors ----
u["u0"].stop(); u["u0"].drop()
members5 = {n: k for n, k in members6.items() if n != "u0"}
want5 = {a.pk: responsible(a.pk, members5) for a in authors}
want5[X.pk] = want5[X.pk] | {"u5"}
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
ok = until(lambda: all(current(u2[n]) >= everyone - {X.pk} for n in u2), 30)
load_off = {n: len(current(u2[n])) for n in u2}
check("ring off: every upstream asked for every author without NIP-65 relays", ok, load_off)
print(f"per-upstream authors: ring on {dict(sorted(load_on.items()))} (sum {sum(load_on.values())}), "
      f"ring off {dict(sorted(load_off.items()))} (sum {sum(load_off.values())})")
check("ring on asks fewer (author, upstream) pairs than ring off", sum(load_on.values()) < sum(load_off.values()))
check("ring off: no ring log, no probe", "ring: " not in cat2.logtext() and "ring probe" not in cat2.logtext())
cat2.stop()
summary()
