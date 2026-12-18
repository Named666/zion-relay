"""Social projections (Phase C): NIP-65 relay lists, kind-3 follows and relay
hints, reply/root/reaction/repost references; replacement and deletion undo
exactly their own rows; a rebuild from the events gives the same tables;
projections = 0 drops the change capture and switching back on rebuilds;
off by default."""
import os, sqlite3, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary

def q(db, sql, *a):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    try: return c.execute(sql, a).fetchall()
    finally: c.close()

def snap(db):
    return {
        "follow": sorted(q(db, "SELECT lower(hex(follower)), lower(hex(followed)), lower(hex(event_id)) FROM follow_edge")),
        "ar": sorted(q(db, "SELECT lower(hex(a.pubkey)), r.canonical_url, a.direction, a.evidence_kind, lower(hex(a.evidence_event_id))"
                           " FROM author_relay a JOIN relay_source r USING (relay_id)")),
        "ref": sorted(q(db, "SELECT lower(hex(target)), rel, lower(hex(source)), created_at FROM event_ref")),
    }

def settle(db, secs=10):
    """until the projector applied everything queued"""
    t0 = time.monotonic()
    while time.monotonic() - t0 < secs:
        ck = q(db, "SELECT applied_seq FROM projection_checkpoint WHERE projection = 'social'")
        mx = q(db, "SELECT max(seq) FROM projection_outbox")[0][0]
        if ck and mx is not None and ck[0][0] >= mx: return True
        time.sleep(0.1)
    return False

A, B, C, D = Key(), Key(), Key(), Key()
now = int(time.time()) - 100
r = Relay("projections = 1\n")
ws = WS(r.port)
def pub(e):
    m = ws.publish(e); assert m and m[0] == "OK" and m[2], m; return e

rl = pub(A.ev("", 10002, [["r", "ws://r1.example", "write"]] * 33 + [
    ["r", "ws://R1.example:80/", "read"], ["r", "wss://R2.example/", "read"], ["r", "ws://r3.example", "write"],
    ["r", "wss://unknown.example", "other"], ["r", "wss://empty.example", ""],
    ["r", "wss://user@host.example/"], ["r", "https://not-a-relay"]], now))
k3 = pub(A.ev("", 3, [["p", B.pk, "ws://hint.example"], ["p", C.pk], ["p", "zz"]], now))
n1 = pub(B.ev("note", 1, [], now + 1))
c1 = pub(C.ev("reply", 1, [["e", n1["id"], "", "root"], ["e", n1["id"], "", "reply"]], now + 2))
d1 = pub(D.ev("reply to reply", 1, [["e", n1["id"], "", "root"], ["e", c1["id"], "", "reply"], ["p", C.pk]], now + 3))
d2 = pub(D.ev("positional", 1, [["e", n1["id"]], ["e", c1["id"]]], now + 4))
rx = pub(B.ev("+", 7, [["e", c1["id"]], ["p", C.pk]], now + 5))
rp = pub(D.ev("", 6, [["e", n1["id"]], ["p", B.pk]], now + 6))
check("projector caught up", settle(r.db))
s = snap(r.db)
check("follow edges from kind 3", [(f, t) for f, t, _ in s["follow"]] == sorted([(A.pk, B.pk), (A.pk, C.pk)]), s["follow"])
nip65 = sorted((u, d) for p, u, d, k, _ in s["ar"] if p == A.pk and k == 1)
check("NIP-65 merges directions by canonical URL before the cap, skips invalid markers and URLs",
      nip65 == sorted([("ws://r1.example", 3), ("wss://r2.example", 1), ("ws://r3.example", 2)]), nip65)
hint = [(p, u, k) for p, u, d, k, _ in s["ar"] if k == 2]
check("kind-3 relay hint for the followed author", hint == [(B.pk, "ws://hint.example", 2)], hint)
want_ref = sorted([
    (n1["id"], 2, c1["id"]), (n1["id"], 1, c1["id"]),          # marked root == reply
    (n1["id"], 2, d1["id"]), (c1["id"], 1, d1["id"]),          # marked root + reply
    (n1["id"], 2, d2["id"]), (c1["id"], 1, d2["id"]),          # positional: first root, last reply
    (c1["id"], 3, rx["id"]), (n1["id"], 4, rp["id"])])
got_ref = sorted((t, rel, src) for t, rel, src, _ in s["ref"])
check("reply / root / reaction / repost references", got_ref == want_ref, got_ref)

# replacement and deletion undo exactly their own rows
k3b = pub(A.ev("", 3, [["p", D.pk]], now + 10))
rl2 = pub(A.ev("", 10002, [["r", "ws://r4.example"]], now + 10))
dl = pub(C.ev("", 5, [["e", c1["id"]]], now + 11))
check("projector caught up after replace/delete", settle(r.db))
s = snap(r.db)
check("newer kind 3 replaces the follow set", [(f, t, e) for f, t, e in s["follow"]] == [(A.pk, D.pk, k3b["id"])], s["follow"])
check("old kind-3 relay hint gone with it", not [x for x in s["ar"] if x[3] == 2], s["ar"])
check("newer NIP-65 list replaces the rows",
      sorted((u, d) for p, u, d, k, _ in s["ar"] if k == 1) == [("ws://r4.example", 3)], s["ar"])
got_ref = sorted((t, rel, src) for t, rel, src, _ in s["ref"])
check("deleted reply's own references gone, others kept", got_ref == sorted(x for x in want_ref if x[2] != c1["id"]), got_ref)
ob = q(r.db, "SELECT count(*) FROM projection_outbox")[0][0]
check("outbox trimmed to the last applied row", ob == 1, ob)

# NIP-01 unchanged: the same events answer a tag query
evs, _ = ws.req("t", {"#e": [n1["id"]]})
check("NIP-01 #e query unchanged", sorted(e["id"] for e in evs) == sorted([d1["id"], d2["id"], rp["id"]]), [e["id"] for e in evs])
ws.close()
before = snap(r.db)
r.stop()

# A v1 projection could retain an invalid write marker. Upgrade only the
# relay lists, without losing the rest of the projection or its checkpoint.
c = sqlite3.connect(r.db)
c.execute("UPDATE meta SET v = '1' WHERE k = 'proj_version'")
c.execute("UPDATE author_relay SET direction = 1 WHERE evidence_kind = 1")
c.commit(); c.close()
r.start()
check("v1 upgrade replays just NIP-65 evidence", settle(r.db) and snap(r.db) == before)
r.stop()

# rebuild from the events: drop the change capture offline, restart
c = sqlite3.connect(r.db); c.execute("DROP TRIGGER pj_event_ins"); c.execute("DROP TRIGGER pj_event_del")
c.execute("DELETE FROM follow_edge"); c.execute("INSERT INTO event_ref VALUES (zeroblob(32), 9, zeroblob(32), 0)"); c.commit(); c.close()
r.start()
check("rebuild caught up", settle(r.db))
check("rebuild == incremental (follows, relay evidence, references)", snap(r.db) == before)
check("rebuild logged (first enable + after the triggers vanished)", r.logtext().count("building the social projections") == 2)
r.stop()

# projections off: no change capture; on again: rebuilt including what came meanwhile
open(r.conf, "w").write("projections = 0\n")
r.start()
trig = q(r.db, "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'pj_%'")[0][0]
check("projections = 0 drops the triggers", trig == 0, trig)
ws = WS(r.port); k3c = pub(A.ev("", 3, [["p", B.pk]], now + 20)); ws.close()
time.sleep(0.3)
check("nothing projected while off", [(f, t) for f, t, _ in snap(r.db)["follow"]] == [(A.pk, D.pk)])
r.stop()
open(r.conf, "w").write("projections = 1\n")
r.start()
check("switched back on: rebuilt", settle(r.db) and [(f, t) for f, t, _ in snap(r.db)["follow"]] == [(A.pk, B.pk)],
      snap(r.db)["follow"])
r.stop()
check("projector stats logged", "projector: steps=" in r.logtext())

# default: off
d = Relay("")
ws = WS(d.port); m = ws.publish(A.ev("", 3, [["p", B.pk]])); ws.close()
time.sleep(0.3)
d.stop()
check("off by default: no triggers, nothing queued",
      q(d.db, "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'pj_%'")[0][0] == 0
      and q(d.db, "SELECT count(*) FROM projection_outbox")[0][0] == 0 and "projector:" not in d.logtext())
sys.exit(summary())
