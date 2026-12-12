"""NIP-77 negentropy sync against the relay (spec section 9 acceptance):
the relay is the responder; the initiator is the C port (build/neg_harness)
and, when present, the hoytech/negentropy JS reference harness (NEG_REF_DIR)
- so the relay is checked against the reference implementation too.

Covers: off by default (NEG-ERR, not in NIP-11), empty / equal / disjoint /
overlapping sets, duplicate timestamps, frame-size-limited multi-round
syncs, deleted and replaced events (absent from the set), private-event
exclusion (DMs, gift wraps unless authenticated as the recipient),
malformed frames, unknown sessions, version negotiation, session replace,
interrupted transfers (disconnect frees the session), relay-wide and
per-connection session limits, idle reclaim, item cap, search filters.
Usage: RELAY_BIN=$PWD/build/main python tests/test_nip77.py"""
import json, os, random, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, Relay, WS, check, dm_sender, summary

from neg_client import INITIATORS, C, Init, recv_sub, sync, items_of, publish_all

rng = random.Random(77)
def rid(): return "%064x" % rng.getrandbits(256)

# ---- off by default ----------------------------------------------------
r = Relay()
w = WS(r.port)
w.send(["NEG-OPEN", "s", {}, "61"])
m = recv_sub(w, "s")
check("sync_enabled = 0 (default): NEG-OPEN -> NEG-ERR blocked:", m and m[0] == "NEG-ERR" and m[2].startswith("blocked:"), m)
head, body = r.http("/", {"Accept": "application/nostr+json"})
check("NIP-11 without 77 when off", 77 not in json.loads(body).get("supported_nips", []), body[:80])
r.stop()

# ---- main relay --------------------------------------------------------
r = Relay("sync_enabled = 1\nsync_max_sessions = 6\n")
head, body = r.http("/", {"Accept": "application/nostr+json"})
check("NIP-11 lists 77 when sync_enabled = 1", 77 in json.loads(body).get("supported_nips", []))
w = WS(r.port)
alice, bob = Key(), Key()
base = 1700000000
pub = [alice.ev(f"n{k}", 1, [], base + k * 13) for k in range(300)]
pub += [bob.ev(f"same{k}", 1, [], base + 5000) for k in range(60)]          # duplicate timestamps
deleted = alice.ev("to delete", 1, [], base + 6000)
old_meta = alice.ev('{"name":"old"}', 0, [], base + 100)
new_meta = alice.ev('{"name":"new"}', 0, [], base + 200)
dm = bob.ev("cipher", 4, [["p", alice.pk]], base + 7000)
wrap = Key().ev("wrap", 1059, [["p", alice.pk]], base + 7001)
n_ok = publish_all(w, pub + [deleted, old_meta, new_meta])
s = dm_sender(r.port, bob, alice)                   # XΞS t92u: alice follows bob, bob is authenticated
n_ok += publish_all(s, [dm, wrap])
n_ok += publish_all(w, [alice.ev("", 5, [["e", deleted["id"]]], base + 6001)])
check("events stored", n_ok >= len(pub) + 5, n_ok)
visible = items_of(pub + [new_meta])
evs, _ = w.req("k3", {"kinds": [3]})                 # alice's follow list (dm_sender)
visible += items_of(evs)
evs, _ = w.req("k5", {"kinds": [5]})
visible += items_of(evs)
vis_ids = {i for _, i in visible}

for who in INITIATORS:
    res, err = sync(w, "e-" + who, {}, [], who)
    check(f"[{who}] empty client: need = every visible event", res and res[1] == vis_ids and not res[0], (err, res and (len(res[1]), len(vis_ids))))
    if res:
        check(f"[{who}] deleted event not offered", deleted["id"] not in res[1])
        check(f"[{who}] replaced kind 0 not offered (newest is)", old_meta["id"] not in res[1] and new_meta["id"] in res[1])
        check(f"[{who}] DM and gift wrap excluded (not authenticated)", dm["id"] not in res[1] and wrap["id"] not in res[1])
    res, err = sync(w, "q-" + who, {}, visible, who)
    check(f"[{who}] equal sets: nothing to transfer", res and not res[0] and not res[1], err)
    mine = [(base + 9000 + k, rid()) for k in range(100)]
    res, err = sync(w, "d-" + who, {}, mine, who)
    check(f"[{who}] disjoint: have = mine, need = theirs", res and res[0] == {i for _, i in mine} and res[1] == vis_ids, err)
    drop = set(rng.sample(sorted(vis_ids), 20))
    part = [x for x in visible if x[1] not in drop] + mine[:10]
    res, err = sync(w, "o-" + who, {}, part, who)
    check(f"[{who}] overlap: exactly the difference", res and res[1] == drop and res[0] == {i for _, i in mine[:10]}, err)
    res, err = sync(w, "f-" + who, {"authors": [bob.pk]}, [], who)
    check(f"[{who}] filter scopes the set (duplicate timestamps)", res and res[1] == {e["id"] for e in pub[300:]}, err)

# frame-limited multi-round (both sides limit their frames)
rs = Relay("sync_enabled = 1\nsync_frame_limit = 4096\n")
ws2 = WS(rs.port)
many = [alice.ev(f"m{k}", 1, [], base + k) for k in range(1500)]
check("1500 events stored", publish_all(ws2, many) == 1500)
have_half = items_of(many[::2])
res, err = sync(ws2, "fl", {}, have_half, "c", 4096)
check("frame limit 4096: multi-round, converges to the difference", res and res[1] == {e["id"] for e in many[1::2]} and res[3] > 1,
      (err, res and (res[3], len(res[0]), len(res[1]), len(res[1] - {e["id"] for e in many[1::2]}))))
rs.stop()

# authenticated recipient sees its DM and gift wrap
wa = WS(r.port)
m = wa.auth(alice, "ws://127.0.0.1")
res, err = sync(wa, "pa", {"#p": [alice.pk]}, [])
check("authenticated p-recipient: DM + gift wrap in the set", res and res[1] == {dm["id"], wrap["id"]}, (m, err, res and res[1]))
res, err = sync(w, "pg", {"kinds": [1059], "#p": [alice.pk]}, [])
check("gift-wrap filter unauthenticated -> NEG-ERR auth-required:", res is None and err and err[0] == "NEG-ERR" and err[2].startswith("auth-required:"), err)

# malformed / protocol errors
def ask(ws, *msg, sub="x"):
    ws.send(list(msg)); return recv_sub(ws, sub)
m = ask(w, "NEG-OPEN", "x", {}, "zz")
check("bad hex -> NEG-ERR invalid:", m and m[0] == "NEG-ERR" and m[2].startswith("invalid:"), m)
m = ask(w, "NEG-OPEN", "x", {}, "61ff")
check("truncated negentropy message -> NEG-ERR", m and m[0] == "NEG-ERR", m)
m = ask(w, "NEG-OPEN", "x", {})
check("NEG-OPEN without a message -> NEG-ERR invalid:", m and m[0] == "NEG-ERR" and m[2].startswith("invalid:"), m)
m = ask(w, "NEG-OPEN", "x", {"kinds": "no"}, "61")
check("bad filter -> NEG-ERR invalid:", m and m[0] == "NEG-ERR" and m[2].startswith("invalid:"), m)
m = ask(w, "NEG-OPEN", "x", {"search": "hi"}, "61")
check("search filter -> NEG-ERR blocked:", m and m[0] == "NEG-ERR" and m[2].startswith("blocked:"), m)
m = ask(w, "NEG-MSG", "nosuch", "61", sub="nosuch")
check("NEG-MSG for an unknown session -> NEG-ERR closed:", m and m[0] == "NEG-ERR" and m[2].startswith("closed:"), m)
m = ask(w, "NEG-OPEN", "x", {}, "62")
check("unsupported version 0x62 -> NEG-MSG with our version 61", m and m[0] == "NEG-MSG" and m[2] == "61", m)
w.send(["NEG-CLOSE", "x"])
w.send(["REQ", "alive", {"limit": 1}]); evs, end = [], None
while True:
    m = w.recv(5)
    if m is None or (m[0] == "EOSE" and m[1] == "alive"): end = m; break
check("connection still serves REQ after the errors", end is not None)

# session replace: reopen the same id mid-sync
ini = Init([C], [])
msg, _, _ = ini.cmd("initiate"); ini.close()
w.send(["NEG-OPEN", "rp", {"authors": [bob.pk]}, msg]); m1 = recv_sub(w, "rp")
res, err = sync(w, "rp", {}, visible)
check("NEG-OPEN with an open id replaces the session", m1 and m1[0] == "NEG-MSG" and res and not res[1], err)

# interrupted transfers free their sessions; per-connection and relay-wide limits
for k in range(6):
    x = WS(r.port); x.send(["NEG-OPEN", "i", {}, msg]); m = recv_sub(x, "i"); x.close()
time.sleep(0.5)
conns = [WS(r.port) for _ in range(6)]
oks = 0
for k, x in enumerate(conns):
    x.send(["NEG-OPEN", "s", {}, msg]); m = recv_sub(x, "s"); oks += m is not None and m[0] == "NEG-MSG"
check("disconnects mid-sync freed their slots (6 new sessions open)", oks == 6, oks)
x = WS(r.port); x.send(["NEG-OPEN", "s", {}, msg]); m = recv_sub(x, "s")
check("relay-wide cap: 7th session -> NEG-ERR blocked:", m and m[0] == "NEG-ERR" and m[2].startswith("blocked:"), m)
conns[0].send(["NEG-CLOSE", "s"]); time.sleep(0.2)
x.send(["NEG-OPEN", "s", {}, msg]); m = recv_sub(x, "s")
check("NEG-CLOSE frees a slot", m and m[0] == "NEG-MSG", m)
for c in conns + [x]: c.close()
time.sleep(0.5)
y = WS(r.port); got = []
for k in range(5):
    y.send(["NEG-OPEN", f"p{k}", {}, msg]); got.append(recv_sub(y, f"p{k}"))
check("per-connection cap: 5th session on one connection -> NEG-ERR blocked:",
      all(g and g[0] == "NEG-MSG" for g in got[:4]) and got[4] and got[4][0] == "NEG-ERR" and got[4][2].startswith("blocked:"), got[4])
y.close()
r.stop()

# idle reclaim and the item cap
r = Relay("sync_enabled = 1\nsync_max_sessions = 1\nsync_idle_secs = 1\nsync_max_items = 50\n")
w = WS(r.port)
publish_all(w, [alice.ev(f"c{k}", 1, [], base + k) for k in range(80)])
m = ask(w, "NEG-OPEN", "big", {}, msg, sub="big")
check("over sync_max_items -> NEG-ERR blocked: too many records", m and m[0] == "NEG-ERR" and "too many" in m[2], m)
m = ask(w, "NEG-OPEN", "lim", {"limit": 40}, msg, sub="lim")
check("filter limit under the cap -> served (newest 40)", m and m[0] == "NEG-MSG", m)
w.send(["NEG-CLOSE", "lim"])
a, b = WS(r.port), WS(r.port)
m = ask(a, "NEG-OPEN", "a", {"limit": 10}, msg, sub="a")
check("the single slot serves a new session after NEG-CLOSE", m and m[0] == "NEG-MSG", m)
m = ask(b, "NEG-OPEN", "b", {"limit": 10}, msg, sub="b")
check("busy relay (1 slot, not idle) -> NEG-ERR blocked:", m and m[0] == "NEG-ERR", m)
time.sleep(2.2)                                    # past sync_idle_secs (the claim under test)
m = ask(b, "NEG-OPEN", "b", {"limit": 10}, msg, sub="b")
check("idle session past sync_idle_secs is reclaimed", m and m[0] == "NEG-MSG", m)
m = ask(a, "NEG-MSG", "a", msg, sub="a")
check("the reclaimed session's owner gets NEG-ERR closed: ... timed out", m and m[0] == "NEG-ERR" and m[2].startswith("closed:") and "timed out" in m[2], m)
r.stop()

sys.exit(summary())
