#!/usr/bin/env python3
"""Engagement ranking (storage_rank.c, docs/ARCHITECTURE.md):
policy "reactors" served through the NIP-50 extension word rank:<name>.
Score = distinct non-author pubkeys with a positive reaction ("+", "",
listed emoji) or a repost (6/16) inside the window; "-" and other emoji do
not count; one pubkey counts once; the target is the last e tag; ties by
created_at DESC then id. Results are rechecked against the whole filter
(kinds, authors, terms, limit after ranking) and a deleted event drops out
of a view computed before the deletion. Unknown names and relays without
projections ignore the extension (plain REQ order)."""
import os, sqlite3, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary

now = int(time.time())
A1, A2, A3 = Key(), Key(), Key()
L = [Key() for _ in range(6)]

P1 = A1.ev("hello world", 1, [], now - 300)
P2 = A2.ev("hello there", 1, [], now - 200)
P3 = A3.ev("other words", 1, [], now - 250)
P4 = A1.ev("older favourite", 1, [], now - 3 * 86400)
P5 = A2.ev("long form", 30023, [["d", "x"]], now - 100)

def react(k, target, content="+", kind=7, ca=None, extra=None):
    tags = (extra or []) + [["e", target["id"]], ["p", target["pubkey"]]]
    return k.ev(content if kind == 7 else "", kind, tags, ca or now - 10)

evs = [P1, P2, P3, P4, P5,
       # P1: L0 "+", L1 call-me emoji, L2 "", L0 again, author's own like -> 3
       react(L[0], P1), react(L[1], P1, "\U0001F919"), react(L[2], P1, ""), react(L[0], P1, "+", ca=now - 5),
       react(A1, P1),
       # P2: L0 "+" (first e tag P3, last P2: counts for P2 only), L1 "-", L2 laughing emoji,
       #     L3 repost (6), L4 generic repost (16) -> 3
       react(L[0], P2, extra=[["e", P3["id"]]]), react(L[1], P2, "-"), react(L[2], P2, "\U0001F602"),
       react(L[3], P2, kind=6), react(L[4], P2, kind=16),
       # P3: four likes -> 4
       react(L[1], P3), react(L[2], P3), react(L[3], P3), react(L[4], P3),
       # P4: five likes 2 days ago: in the 7 d window only
       *[react(L[i], P4, ca=now - 2 * 86400) for i in range(5)],
       # P5 (kind 30023): one like
       react(L[5], P5)]

def run(conf):
    r = Relay(conf)
    ws = WS(r.port)
    for e in evs:
        m = ws.publish(e)
        assert m and m[0] == "OK" and m[2], m
    return r, ws

def settle(r, secs=15):
    t0 = time.monotonic()
    while time.monotonic() - t0 < secs:
        db = sqlite3.connect(f"file:{r.db}?mode=ro", uri=True, timeout=10)
        try:
            ck = db.execute("SELECT applied_seq FROM projection_checkpoint WHERE projection = 'social'").fetchall()
            mx = db.execute("SELECT max(seq) FROM projection_outbox").fetchone()[0]
        finally: db.close()
        if ck and mx is not None and ck[0][0] >= mx: return True
        time.sleep(0.05)
    return False

name = {P1["id"]: "P1", P2["id"]: "P2", P3["id"]: "P3", P4["id"]: "P4", P5["id"]: "P5"}
def ids(ws, flt):
    evs_, term = ws.req("q", flt, timeout=10)
    return [name.get(e["id"], e["kind"]) for e in evs_], term and term[0]

r, ws = run("projections = 1\n")
check("projection caught up", settle(r))
got, t = ids(ws, {"kinds": [1], "search": "rank:reactors-24h"})
check("24h: P3 (4) > P2 (3, newer) > P1 (3); P4 outside the window; EOSE", got == ["P3", "P2", "P1"] and t == "EOSE", (got, t))
got, _ = ids(ws, {"kinds": [1], "search": "rank:reactors-7d"})
check("7d: P4 (5 old likes) first", got == ["P4", "P3", "P2", "P1"], got)
got, _ = ids(ws, {"search": "rank:reactors-24h"})
check("no kinds: the kind-30023 target ranks too (1 like), reactions never", got == ["P3", "P2", "P1", "P5"], got)
got, _ = ids(ws, {"kinds": [1], "search": "rank:reactors-24h", "limit": 2})
check("limit applies after ranking", got == ["P3", "P2"], got)
got, _ = ids(ws, {"kinds": [1], "search": "hello rank:reactors-24h"})
check("search terms filter the ranked list (order kept)", got == ["P2", "P1"], got)
got, _ = ids(ws, {"kinds": [1], "authors": [A1.pk], "search": "rank:reactors-7d"})
check("authors filter rechecked", got == ["P4", "P1"], got)
got, _ = ids(ws, {"kinds": [1], "search": "rank:reactors-1h"})
check("1h window", got == ["P3", "P2", "P1"], got)
got, _ = ids(ws, {"kinds": [1], "search": "rank:bogus"})
check("unknown rank name: extension ignored (created_at DESC)", got == ["P2", "P3", "P1", "P4"], got)
m = ws.publish(A3.ev("", 5, [["e", P3["id"]]], now))
check("delete P3 (NIP-09)", m and m[0] == "OK" and m[2], m)
got, _ = ids(ws, {"kinds": [1], "search": "rank:reactors-24h"})
check("deleted event drops out of the cached view", got == ["P2", "P1"], got)
ws.close()
r.stop()

r, ws = run("projections = 0\n")
got, _ = ids(ws, {"kinds": [1], "search": "rank:reactors-24h"})
check("projections off: extension ignored (created_at DESC)", got == ["P2", "P3", "P1", "P4"], got)
r.stop()
sys.exit(summary())
