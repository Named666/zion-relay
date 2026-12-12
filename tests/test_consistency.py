#!/usr/bin/env python3
"""T12 (spec section 13): the FTS index and the social projections match
the canonical event table after replacement (kind 0/3/30023), NIP-09
deletion, NIP-40 expiry (the background sweep), NIP-62 vanish and a
rebuild of both from the events. Oracles are computed from `event` alone:
search postings per word (searchable kinds, non-empty content), and for
projections: no row names a gone event, follow edges equal the stored
kind-3 lists, and a rebuild reproduces the incremental tables exactly.
(No eviction of durable events exists: the spec's cache budget is not
implemented, so there is nothing to evict.)"""
import os, random, re, sqlite3, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary

random.seed(12)
WORDS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]

def q(db, sql, *a):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    try: return c.execute(sql, a).fetchall()
    finally: c.close()

def settle(db, secs=20):
    t0 = time.monotonic()
    while time.monotonic() - t0 < secs:
        ck = q(db, "SELECT applied_seq FROM projection_checkpoint WHERE projection = 'social'")
        mx = q(db, "SELECT max(seq) FROM projection_outbox")[0][0]
        if ck and (mx is None or ck[0][0] >= mx): return True
        time.sleep(0.1)
    return False

def fts_bad(db):
    rows = q(db, "SELECT seq, kind, content FROM event")
    text = {int(k) for k in q(db, "SELECT v FROM meta WHERE k = 'search_kinds'")[0][0].split(",")}   # the relay's own list
    bad = []
    for w in WORDS + ["ephemeralword", "vanishword", "oldarticle", "newarticle", "secretword"]:
        want = {s for s, k, c in rows if k in text and c and w in re.findall(r"\w+", c.lower())}
        got = {r[0] for r in q(db, "SELECT rowid FROM event_fts WHERE event_fts MATCH ?", w)}
        if got != want: bad.append((w, len(got - want), len(want - got)))
    n_idx = q(db, "SELECT count(*) FROM event_fts_docsize")[0][0]
    n_want = sum(1 for s, k, c in rows if k in text and c)
    if n_idx != n_want: bad.append(("docs", n_idx, n_want))
    return bad

def proj_bad(db):
    bad = []
    ids = {r[0] for r in q(db, "SELECT id FROM event")}
    for t, col in (("follow_edge", "event_id"), ("event_ref", "source")):
        stale = [r[0] for r in q(db, f"SELECT {col} FROM {t}") if r[0] not in ids]
        if stale: bad.append((t, "rows of gone events", len(stale)))
    want = set()
    for pk, tags in q(db, "SELECT lower(hex(pubkey)), tags FROM event WHERE kind = 3"):
        import json
        for tg in json.loads(tags):
            if len(tg) >= 2 and tg[0] == "p" and re.fullmatch(r"[0-9a-f]{64}", tg[1]): want.add((pk, tg[1]))
    got = set(q(db, "SELECT lower(hex(follower)), lower(hex(followed)) FROM follow_edge"))
    if got != want: bad.append(("follow_edge != stored kind 3", len(got - want), len(want - got)))
    return bad

def snap(db):
    return (sorted(q(db, "SELECT follower, followed, event_id FROM follow_edge")),
            sorted(q(db, "SELECT target, rel, source, created_at FROM event_ref")),
            sorted(q(db, "SELECT pubkey, relay_id, direction, evidence_kind, evidence_event_id FROM author_relay")))

keys = [Key() for _ in range(5)]
V = keys[4]                                         # vanishes
now = int(time.time()) - 500
r = Relay("projections = 1\n")
ws = WS(r.port)
def pub(e):
    m = ws.publish(e); assert m and m[0] == "OK" and m[2], m; return e
def text(): return " ".join(random.choice(WORDS) for _ in range(random.randint(1, 4)))

notes = [pub(random.choice(keys).ev(text(), 1, [], now + i)) for i in range(150)]
for i in range(60):                                 # replies, reactions, reposts
    k = random.choice(keys); t = random.choice(notes)
    kind = random.choice((1, 7, 6))
    pub(k.ev(text() if kind == 1 else "+" if kind == 7 else "", kind, [["e", t["id"]], ["p", t["pubkey"]]], now + 200 + i))
pub(V.ev("vanishword " + text(), 1, [], now + 300))
pub(keys[1].ev("", 3, [["p", keys[0].pk]], now + 300))   # XΞS t92u: the recipient follows the sender
m = ws.auth(keys[0], "ws://127.0.0.1"); assert m and m[2], m
pub(keys[0].ev("secretword dm", 4, [["p", keys[1].pk]], now + 301))
for k in keys:                                      # follow lists, then replaced
    pub(k.ev("", 3, [["p", x.pk] for x in random.sample(keys, 3)], now + 310))
    pub(k.ev("", 3, [["p", x.pk] for x in random.sample(keys, 2)], now + 320))
pub(keys[1].ev("oldarticle " + text(), 30023, [["d", "a"]], now + 330))
pub(keys[1].ev("newarticle " + text(), 30023, [["d", "a"]], now + 340))
pub(keys[2].ev('{"name":"old alpha"}', 0, [], now + 330)); pub(keys[2].ev('{"name":"new bravo"}', 0, [], now + 340))
mine = [e for e in notes if e["pubkey"] == keys[3].pk][:10]
pub(keys[3].ev("", 5, [["e", e["id"]] for e in mine], now + 350))          # NIP-09
exp = int(time.time()) + 3
for i in range(8):
    t = random.choice(notes)
    pub(keys[0].ev("ephemeralword " + text(), 1, [["expiration", str(exp)], ["e", t["id"]]], now + 360 + i))
pub(V.ev("", 3, [["p", keys[0].pk]], now + 370))
check("projector caught up", settle(r.db))
check("FTS == events after replacement and deletion", not fts_bad(r.db), fts_bad(r.db))
check("projections == events after replacement and deletion", not proj_bad(r.db), proj_bad(r.db))

# NIP-62 vanish of V
m = ws.publish(V.ev("", 62, [["relay", "ALL_RELAYS"]], int(time.time())))
check("vanish accepted", m and m[2] is True, m)
check("projector caught up after vanish", settle(r.db))
left = q(r.db, "SELECT count(*) FROM event WHERE pubkey = ? AND kind <> 62", bytes.fromhex(V.pk))[0][0]
check("vanished author's events gone", left == 0, left)
check("FTS == events after vanish", not fts_bad(r.db), fts_bad(r.db))
check("projections == events after vanish", not proj_bad(r.db), proj_bad(r.db))

# NIP-40: the sweep (every 60 s) deletes the expired notes. Allow two sweep
# intervals: a box stall can push the first one past a tighter window.
t0 = time.monotonic()
while time.monotonic() - t0 < 135 and q(r.db, "SELECT count(*) FROM event WHERE content LIKE 'ephemeralword%'")[0][0]:
    time.sleep(1)
check("expired notes swept", q(r.db, "SELECT count(*) FROM event WHERE content LIKE 'ephemeralword%'")[0][0] == 0)
check("projector caught up after expiry", settle(r.db))
check("FTS == events after expiry", not fts_bad(r.db), fts_bad(r.db))
check("projections == events after expiry", not proj_bad(r.db), proj_bad(r.db))
for w in ("alpha", "newarticle", "oldarticle", "secretword", "ephemeralword"):
    evs, _ = ws.req("s", {"search": w, "limit": 500})
    want = {bytes.hex(x[0]) for x in q(r.db, "SELECT e.id FROM event_fts f JOIN event e ON e.seq = f.rowid WHERE event_fts MATCH ?", w)}
    if {e["id"] for e in evs} != want: check(f"NIP-50 search '{w}' == index", False, (len(evs), len(want)))
check("NIP-50 answers match the index (old article, DM and expired words find nothing)",
      not ws.req("s", {"search": "oldarticle"})[0] and not ws.req("s", {"search": "secretword"})[0]
      and not ws.req("s", {"search": "ephemeralword"})[0])
ws.close()
before = snap(r.db)
r.stop()

# rebuild both from the events
c = sqlite3.connect(r.db)
c.executescript("DROP TRIGGER pj_event_ins; DROP TRIGGER pj_event_del; DELETE FROM follow_edge; DELETE FROM event_ref;"
                "DROP TRIGGER IF EXISTS event_fts_delete; DROP TABLE event_fts;")
c.commit(); c.close()
r.start()
check("rebuild caught up", settle(r.db))
check("projection rebuild == incremental", snap(r.db) == before)
check("FTS rebuild == events", not fts_bad(r.db), fts_bad(r.db))
r.stop()
sys.exit(summary())
