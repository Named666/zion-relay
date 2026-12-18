#!/usr/bin/env python3
"""Wrong-case tests for the authors x kinds merge (storage_read.c
merge_filter): per-(author, kind) probes merged by created_at with the limit
pushed down. Every answer is compared with a reference computed here from
the events the relay holds (NIP-01: created_at DESC, then lowest id;
since/until inclusive; limit capped at max_limit).

Inputs chosen to break the shortcut: created_at ties across authors and
inside one author beyond the probe LIMIT, limits at and around the number
of matching events, since/until on a tie value, the same author or kind
listed twice, NIP-09 deleted and replaced events, NIP-40 expired events,
malformed authors."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until

now = int(time.time())
r = Relay("")
ws = WS(r.port)
keys = [Key() for _ in range(4)]
held = {}                                       # id -> event the relay stores


def pub(e):
    m = ws.publish(e)
    assert m and m[0] == "OK" and m[2], m
    held[e["id"]] = e
    return e


# Author 0: 12 kind-1 events all at T0 (a tie wider than any small probe LIMIT)
T0 = now - 1000
for i in range(12): pub(keys[0].ev(f"tie{i}", 1, [], T0))
# Authors 1..3: kind 1 and 7, created_at stepping by 3 so authors interleave and tie
for a in (1, 2, 3):
    for i in range(15):
        pub(keys[a].ev(f"a{a}-{i}", 1, [], T0 - 30 + 3 * i + (a % 2)))
        pub(keys[a].ev(f"r{a}-{i}", 7, [], T0 - 29 + 3 * i))
# one newer event per author above the tie
for a in range(4): pub(keys[a].ev(f"new{a}", 1, [], T0 + 5))


def ref(f):
    au, ki = set(f.get("authors", [])), set(f.get("kinds", []))
    rows = [e for e in held.values()
            if e["pubkey"] in au and (not ki or e["kind"] in ki)
            and e["created_at"] >= f.get("since", 0) and e["created_at"] <= f.get("until", 1 << 62)]
    rows.sort(key=lambda e: (-e["created_at"], e["id"]))
    return [e["id"] for e in rows[:min(f.get("limit", 500), 500)]]


def same(name, f):
    got, end = WS(r.port).req("m", f)
    ids, want = [e["id"] for e in got], ref(f)
    check(f"{name}: same rows and order as the reference", ids == want and end and end[0] == "EOSE",
          (len(ids), len(want), end))


pk = [k.pk for k in keys]
for lim in (1, 2, 4, 5, 6, 12, 13, 16, 17, 30, 31, 60, 200, 500):
    same(f"4 authors kinds 1,7 limit {lim}", {"authors": pk, "kinds": [1, 7], "limit": lim})
for lim in (1, 3, 5, 11, 12, 13):
    same(f"tie past the probe LIMIT: author 0 limit {lim}", {"authors": pk[:2], "kinds": [1], "limit": lim})
same("no limit (default 500)", {"authors": pk, "kinds": [1, 7]})
same("since on the tie value", {"authors": pk, "kinds": [1, 7], "since": T0, "limit": 8})
same("until on the tie value", {"authors": pk, "kinds": [1, 7], "until": T0, "limit": 8})
same("since == until == tie", {"authors": pk, "kinds": [1], "since": T0, "until": T0, "limit": 7})
same("window between ties", {"authors": pk[1:], "kinds": [1, 7], "since": T0 - 20, "until": T0 - 5, "limit": 9})
same("since past everything", {"authors": pk, "kinds": [1], "since": now + 100, "limit": 5})
same("kind nobody has", {"authors": pk, "kinds": [30023, 9802], "limit": 5})

# duplicates in the filter must not count rows twice (they raised the threshold)
for lim in (3, 10, 40):
    f = {"authors": pk + pk[:2] + pk[1:2], "kinds": [1, 7, 1], "limit": lim}
    got, _ = WS(r.port).req("d", f)
    ids = [e["id"] for e in got]
    check(f"duplicate authors and kinds, limit {lim}: no repeats, same rows",
          ids == ref({"authors": pk, "kinds": [1, 7], "limit": lim}) and len(ids) == len(set(ids)), (len(ids),))

# no kinds (the top-k threshold path): a repeated author must not count twice either
for lim in (3, 10, 40):
    got, _ = WS(r.port).req("n", {"authors": pk + pk[1:3], "limit": lim})
    want = sorted((e for e in held.values() if e["pubkey"] in pk), key=lambda e: (-e["created_at"], e["id"]))[:lim]
    check(f"no kinds, duplicate authors, limit {lim}: same rows", [e["id"] for e in got] == [e["id"] for e in want],
          (len(got), len(want)))

# malformed authors never reach the merge: the filter parser refuses them
for bad in ("AB" * 32, pk[1][:63] + "g", pk[2].upper()):
    got, end = WS(r.port).req("b", {"authors": [bad, pk[3]], "kinds": [1], "limit": 50})
    check(f"malformed author {bad[:6]}..: REQ refused, nothing sent", got == [] and end and end[0] == "CLOSED", end)

# NIP-09 delete and replaceable replace: gone rows must not appear, the limit refills
victim = max((e for e in held.values() if e["pubkey"] == pk[1] and e["kind"] == 1), key=lambda e: e["created_at"])
m = ws.publish(keys[1].ev("", 5, [["e", victim["id"]]], now))
check("deletion accepted", m and m[2] is True, m)
del held[victim["id"]]
held_del = [e for e in held.values() if e["kind"] == 5]
for e in held_del: del held[e["id"]]          # kind 5 is outside the kinds asked below
same("after NIP-09 delete", {"authors": pk, "kinds": [1, 7], "limit": 6})
old = pub(keys[2].ev("profile1", 0, [], now - 50))
new = pub(keys[2].ev("profile2", 0, [], now - 40))
del held[old["id"]]
same("replaceable: only the newest kind 0", {"authors": pk, "kinds": [0, 1], "limit": 5})
got, _ = WS(r.port).req("p", {"authors": [pk[2]], "kinds": [0]})
check("replaceable: exactly one kind 0 row", [e["id"] for e in got] == [new["id"]], [e["content"] for e in got])

# NIP-40: an event that expires is not delivered once past its expiration
# (until the sweeper deletes it, it still takes a limit slot, as on the SQL path)
kx = Key()                                     # its own author: an unswept expired row still
created = int(time.time())
exp = kx.ev("expiring", 1, [["expiration", str(created + 2)]], created)
m = ws.publish(exp)
check("expiring event accepted", m and m[2] is True, m)
until(lambda: int(time.time()) > created + 3, secs=6)
got, _ = WS(r.port).req("x", {"authors": pk + [kx.pk], "kinds": [1], "limit": 3})
check("expired event not delivered", exp["id"] not in {e["id"] for e in got})

# many authors (the startup home-feed shape): 300 authors, few with events
many = [Key().pk for _ in range(296)] + pk
same("300 authors x 5 kinds limit 20", {"authors": many, "kinds": [1, 6, 7, 30023, 9802], "limit": 20})
same("300 authors x 1 kind no limit", {"authors": many, "kinds": [7]})

# the probe statement (storage_sqlite.c PS_Q_PROBE) reads the index alone
import sqlite3
plan = sqlite3.connect(f"file:{r.db}?mode=ro", uri=True).execute(
    "EXPLAIN QUERY PLAN SELECT created_at, seq FROM event WHERE pubkey = ?1 AND kind = ?2 AND created_at >= ?3"
    " AND created_at <= ?4 ORDER BY created_at DESC LIMIT ?5", (b"x" * 32, 1, 0, 1 << 62, 10)).fetchall()
check("probe plan: covering pubkindtimeidx, no sort", any("COVERING INDEX pubkindtimeidx" in p[3] for p in plan)
      and not any("TEMP B-TREE" in p[3] for p in plan), plan)

r.stop()
summary()
