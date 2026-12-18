#!/usr/bin/env python3
"""Read placement uses one position per raw relay key. Ask authors' current
NIP-65 write relays first; they count towards acquire_ring_replicas (3), and the members that succeed his
pubkey on the ring (among the sessions; all loopback here, so one latency ring) top him up to 3, not every
upstream. A relay without a key is no member. A wss:// relay learned from a NIP-65 list is probed (one NIP-11
GET) and, when the authors need it, connected as a hinted relay. A member that goes down hands its arc to
the successors. acquire_ring_replicas = 0: the old routing (every upstream asks for every unplaced author)."""
import os, re, sqlite3, sys, tempfile, time
from pathlib import Path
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
    """members: {name: (key_hex, url)}; nip65: the author's live NIP-65 sessions (names). -> nip65 plus the
    members succeeding the author's pubkey (Chord successor list) that top him up to r."""
    s = set(nip65)
    identities = {}
    for n, (k, _) in members.items():
        identities.setdefault(bytes.fromhex(k), n)
    ring = sorted(identities.items())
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
keys = {n: Key() for n in ("u0", "u1", "u2", "u3", "u4", "h")}

def ups(prefix_tls=False):
    u = {n: Upstream([]) for n in ("u0", "u1", "u2", "u3", "u4", "u5")}
    u["u0"].info = {"name": "u0", "self": keys["u0"].pk, "pubkey": keys["u1"].pk}
    u["u1"].info = {"name": "u1", "self": npub(keys["u1"].pk)}                     # npub form
    u["u2"].info = {"name": "u2", "self": "not-a-key", "pubkey": keys["u2"].pk}    # bad self: pubkey used
    u["u3"].info = {"name": "u3", "self": keys["u3"].pk.upper()}                   # uppercase hex
    u["u4"].info = {"name": "u4", "pubkey": keys["u2"].pk}                         # pubkey only, u2's key
    u["u5"].info = {"name": "invalid self", "self": keys["u1"].pk + "\0garbage"}    # reject a truncated key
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
    for m in list(u.msgs):
        if m[0] == "REQ" and m[1].startswith("ngt"): last[m[1]] = set(m[2].get("authors", []))
        if m[0] == "CLOSE": last.pop(m[1], None)
    return set().union(*last.values()) if last else set()

def assignment(u):
    return {a.pk: {n for n in u if a.pk in current(u[n])} for a in authors}

def start(u, extra=""):
    cat = Relay(conf(u, extra)); ws = WS(cat.port)
    def pub(e):
        m = ws.publish(e); assert m and m[0] == "OK" and m[2], m
    for a in (X, Y, W):
        pub(a.ev("", 10002, [["r", u[n].url, "write"] for n in sorted(NIP65[a.pk])], now - 100))
    return cat, ws, pub

# ---- 1. ring on (default 3), a probed NIP-65 relay joins as a hinted session ----
u = ups()
h = Upstream([], tls=ctx)
def h_arc():
    m = {n: (keys[n].pk if n != "u4" else keys["u2"].pk, (u[n] if n != "h" else h).url) for n in ("u0", "u1", "u2", "u3", "u4", "h")}
    return sum("h" in responsible(a.pk, m, NIP65.get(a.pk, ())) for a in authors)
while not h_arc(): keys["h"] = Key()                  # random keys: h must own some arc, else nothing to prove (~1%)
h.info = {"name": "h", "self": keys["h"].pk}
cat, ws, pub = start(u, "acquire_max_connections = 8\nacquire_hinted_relays = 2\n")
pub(Z.ev("", 10002, [["r", h.url, "write"]], now - 100))
uh = dict(u, h=h)
nkey = {n: keys[n].pk for n in ("u0", "u1", "u2", "u3", "h")}; nkey["u4"] = keys["u2"].pk
members6 = {n: (nkey[n], uh[n].url) for n in nkey}
want6 = {a.pk: responsible(a.pk, members6, NIP65.get(a.pk, ())) for a in authors}
ok = until(lambda: assignment(uh) == want6, 40)
got = assignment(uh)
check("each author asked of his NIP-65 relays, topped up to 3 by his ring successors", ok,
      {a[:8]: (sorted(got[a]), sorted(want6[a])) for a in got if got[a] != want6[a]})
log = cat.logtext()
check("NIP-11 keys read: 4 distinct configured identities + the probed one", "ring: 5 members" in log, re.findall(r"ring: .*", log)[-3:])
check("sharing a key cannot double the lookup budget", not current(u["u4"]))
rows = dict(q(cat.db, "SELECT canonical_url, lower(hex(node_key)) FROM relay_source WHERE canonical_url LIKE '%127.0.0.1%' OR canonical_url LIKE '%localhost%'"))
check("self hex / npub / uppercase, pubkey fallback, pubkey only: the relay keys stored",
      all(rows.get(u[n].url) == nkey[n] for n in ("u0", "u1", "u2", "u3", "u4")), rows)
check("W (3 NIP-65 relays) asked of exactly those, no ring top-up", got[W.pk] == {"u1", "u2", "u3"}, sorted(got[W.pk]))
check("Y (1 NIP-65 member) asked of u0 + 2 more", "u0" in got[Y.pk] and len(got[Y.pk]) == 3, sorted(got[Y.pk]))
check("a NUL-suffixed key is not an identity (node_key NULL)",
      q(cat.db, "SELECT node_key IS NULL FROM relay_source WHERE canonical_url = ?", u["u5"].url) == [(1,)])
rtt = q(cat.db, "SELECT count(*) FROM relay_source WHERE rtt_at > 0 AND rtt_ms BETWEEN 0 AND 60000")[0][0]
check("TCP connect RTT measured for the upstreams and the probe", rtt >= 7, rtt)
check("the NIP-65-learned wss:// relay was probed (NIP-11 GET) before any session", h.info_gets >= 1 and "ring probe " + h.url in log)
dictionary = Path(cat.dir) / "storage" / "known_participants.dict"
check("acquire writes the verified WSS probe to the participant dictionary",
      dictionary.exists() and dictionary.read_text().splitlines() == [f"{keys['h'].pk}:{h.url}"])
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
check("the ring log shows the member gone from the usable set", re.search(r"ring: 5 members \(usable: <36 ms 4", cat.logtext()) is not None,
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

# ---- 4. cold ring discovery and replacement of a full public ring slot by a signed outbox ----
seed = Upstream([])
seed.info = {"name": "unkeyed"}
cold = Upstream([], tls=ctx)
cold.info = {"self": Key().pk}
preferred = Upstream([], tls=ctx)
preferred.info = {"name": "signed outbox"}
cat3 = Relay(f"acquire = 1\nacquire_relay = {seed.url}\nacquire_relay = {seed.url}/\n"
             "acquire_firehose = 0\nacquire_fetch_misses = 0\nacquire_nip11 = 1\n"
             "acquire_max_connections = 2\nacquire_hinted_relays = 1\nacquire_hinted_private = 1\n"
             f"acquire_interest = {X.pk}\nacquire_interest_refresh_secs = 1\nacquire_tls_ca_file = {ca}\n")
ws3 = WS(cat3.port)
assert ws3.publish(Z.ev("", 10002, [["r", cold.url]], now - 100))[2]
check("a probe bootstraps ring placement even without a keyed configured session",
      until(lambda: X.pk in current(cold), 20), cat3.logtext()[-400:])
check("canonical URL aliases use a single upstream session", seed.info_gets == 1, seed.info_gets)
assert ws3.publish(X.ev("", 10002, [["r", preferred.url, "write"]], now - 50))[2]
check("a new signed write relay displaces a public ring session when all slots are full",
      until(lambda: X.pk in current(preferred), 20), cat3.logtext()[-400:])
ws3.close()
cat3.stop()

# ---- 5. Author misses use the same ordering. Give the stored RTT samples deterministic values. ----
v = ups()
cat4 = Relay("acquire = 1\nacquire_firehose = 0\nacquire_fetch_misses = 1\nacquire_hinted_relays = 0\n"
             "acquire_nip11 = 1\nacquire_ring_replicas = 3\n" +
             "".join(f"acquire_relay = {v[n].url}\n" for n in sorted(v)))
ws4 = WS(cat4.port)
assert until(lambda: cat4.logtext().count("acquire: connected to") == len(v))
assert until(lambda: q(cat4.db, "SELECT count(*) FROM relay_source WHERE node_key IS NOT NULL")[0][0] == 5)
with sqlite3.connect(cat4.db, timeout=10) as db:
    for i, rtt in enumerate((216, 72, 36, 35, 1)):
        stamp = int(time.time()) - (3 * 86400 if i == 4 else 0)
        db.execute("UPDATE relay_source SET rtt_ms=?, rtt_at=? WHERE canonical_url=?", (rtt, stamp, v[f"u{i}"].url))
db.close()
assert ws4.publish(X.ev("", 10002, [["r", v["u5"].url, "write"], ["r", v["u4"].url, "read"]], now - 100))[2]
v["u5"].mute.add("ngf")                            # the chosen outbox never answers
v["u2"].delay["ngf"] = 0.6
v["u3"].events = [X.ev('{"name":"from the ring"}', 0, [], now - 50)]
ws4.req("miss", {"authors": [X.pk], "kinds": [0]})

def fetched(pk):
    return {n for n in v if any(m[1] == "ngf" and pk in m[2].get("authors", []) for m in v[n].reqs())}

check("metadata miss races signed write relay with <36 and <72 successors, stale RTT is global",
      until(lambda: len(fetched(X.pk)) >= 3, 5) and fetched(X.pk) == {"u2", "u3", "u5"}, fetched(X.pk))
ws4.req("next", {"authors": [Y.pk], "kinds": [0]})
check("another batch waits only on busy sessions and widens to <216",
      until(lambda: len(fetched(Y.pk)) >= 3, 5) and fetched(Y.pk) == {"u1", "u2", "u3"}, fetched(Y.pk))
check("a new miss does not cancel an in-flight ngf before EOSE",
      [m[0] for m in v["u2"].msgs if m[1] == "ngf"][:3] == ["REQ", "CLOSE", "REQ"], v["u2"].msgs)
check("a signed profile is recovered while the named outbox hangs",
      until(lambda: q(cat4.db, "SELECT 1 FROM event WHERE id=?", bytes.fromhex(v["u3"].events[0]["id"])), 5))
ws4.close()
cat4.stop()
sys.exit(summary())
