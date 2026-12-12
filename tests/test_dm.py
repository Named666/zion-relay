#!/usr/bin/env python3
"""Who may send a DM (XΞS t92u, docs/WOT.md "Direct messages"): kinds 4,
1059 and 21059 only from a NIP-42 authenticated sender A whom every "p"
recipient follows (the recipient's stored kind 3); kind 4 must be signed by
A (no cap on recipients, XΞS t93u); participants-only reads; your own copy (p = A) is always fine; kinds 13 / 14 are refused.
An event with more than one recipient other than the sender is nonstandard: only a trusted sender (owner, admin, or in the web of
trust by wot_depth / wot_vouches) may send it (XΞS t94u). Kind 4 (NIP-04) is refused unless allow_kind4 = 1 (t94u). Not
authenticated: "auth-required:" plus a challenge; authenticated but not
followed: "restricted:". The same with wot = on (DMs are not judged by the
web of trust) and wot = off. Read side: DMs only to their authenticated
recipient (or author). Bans apply to A. nip42 = 0: no DMs. An authenticated
connection keeps its identity across a SIGUSR2 live handover.
"""
import os, signal, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, npub, summary, until
from neg_client import sync

def ok(m): return bool(m) and m[0] == "OK" and m[2] is True
def no(m, prefix): return bool(m) and m[0] == "OK" and m[2] is False and m[3].startswith(prefix)
def follows(key, *pks): return key.ev("", 3, [["p", p] for p in pks])

A, B, X, Y, Z = Key(), Key(), Key(), Key(), Key()
S0 = Key()                      # the "participants" relay is owned by S0: a trusted sender

def scenario(r, label):
    url = "ws://127.0.0.1:%d" % r.port
    pub = WS(r.port)
    # unauthenticated: auth-required + a challenge
    m = pub.publish(A.ev("hi", 4, [["p", X.pk]]))
    check(label + " kind 4 before AUTH -> auth-required:", no(m, "auth-required:"), m)
    check(label + " ... and a challenge was sent", pub.challenge is not None)
    m = pub.publish(Key().ev("wrap", 1059, [["p", X.pk]]))
    check(label + " gift wrap before AUTH -> auth-required:", no(m, "auth-required:"), m)
    check(label + " AUTH as A", ok(pub.auth(A, url)))
    m = pub.publish(A.ev("hi", 4, [["p", X.pk]]))
    check(label + " recipient without a stored kind 3 -> restricted:", no(m, "restricted:") and "no follow list" in m[3], m)
    other = WS(r.port)
    check(label + " X follows A (kind 3)", ok(other.publish(follows(X, A.pk))))
    check(label + " Y follows B only", ok(other.publish(follows(Y, B.pk))))
    dm = A.ev("hello X", 4, [["p", X.pk]])
    check(label + " kind 4 from authed A to X who follows A -> accepted", ok(pub.publish(dm)))
    m = pub.publish(B.ev("forged", 4, [["p", X.pk]]))
    check(label + " kind 4 signed by B over A's connection -> restricted:", no(m, "restricted:"), m)
    m = pub.publish(A.ev("hi", 4, [["p", Y.pk]]))
    check(label + " kind 4 to Y who does not follow A -> restricted:", no(m, "restricted:") and "does not follow you" in m[3], m)
    wrap = Key().ev("sealed", 1059, [["p", X.pk]])
    check(label + " gift wrap (throwaway author) over A's connection to X -> accepted", ok(pub.publish(wrap)))
    check(label + " gift wrap to yourself (p = A, NIP-17's own copy) -> accepted", ok(pub.publish(Key().ev("mine", 1059, [["p", A.pk]]))))
    m = pub.publish(Key().ev("both", 1059, [["p", X.pk], ["p", Y.pk]]))
    check(label + " gift wrap to X and Y (A is not trusted) -> restricted: several recipients", no(m, "restricted:") and "several recipients" in m[3], m)
    m = pub.publish(A.ev("group", 4, [["p", X.pk], ["p", A.pk]]))
    check(label + " kind 4 to X and to yourself -> accepted", ok(m), m)
    m = pub.publish(Key().ev("no p", 1059, []))
    check(label + " gift wrap without p -> invalid:", no(m, "invalid:"), m)
    m = pub.publish(A.ev("seal", 13, [["p", X.pk]]))
    check(label + " kind 13 seal -> invalid:", no(m, "invalid:"), m)
    m = pub.publish(A.ev("rumor", 14, [["p", X.pk]]))
    check(label + " kind 14 chat message -> invalid:", no(m, "invalid:"), m)
    eph = Key().ev("live only", 21059, [["p", X.pk]])
    xr = WS(r.port); check(label + " AUTH as X", ok(xr.auth(X, url)))
    evs, end = xr.req("in", {"kinds": [4, 1059], "#p": [X.pk]})
    ids = {e["id"] for e in evs}
    check(label + " X reads its DMs after AUTH", dm["id"] in ids and wrap["id"] in ids, (len(evs), end))
    xr.send(["REQ", "eph", {"kinds": [21059], "#p": [X.pk]}])
    until(lambda: (lambda mm: mm is not None and mm[0] == "EOSE")(xr.recv(0.3)), 5)
    m = pub.publish(eph)
    check(label + " ephemeral gift wrap (21059) to X -> accepted", ok(m), m)
    got = until(lambda: any(mm and mm[0] == "EVENT" and mm[2]["id"] == eph["id"] for mm in [xr.recv(0.3)]), 5)
    check(label + " ... and delivered live to X", got)
    yr = WS(r.port); check(label + " AUTH as Y", ok(yr.auth(Y, url)))
    evs, _ = yr.req("peek", {"kinds": [4, 1059], "#p": [X.pk]})
    check(label + " Y cannot read X's DMs", evs == [], len(evs))
    anon = WS(r.port)
    _, end = anon.req("anon", {"kinds": [1059], "#p": [X.pk]})
    check(label + " unauthenticated REQ for gift wraps -> CLOSED auth-required:", end and end[0] == "CLOSED" and end[2].startswith("auth-required:"), end)
    # A may delete its own kind 4 (NIP-09)
    check(label + " A deletes its kind 4", ok(pub.publish(A.ev("", 5, [["e", dm["id"]], ["k", "4"]]))))
    evs, _ = xr.req("in2", {"ids": [dm["id"]]})
    check(label + " ... gone for X", evs == [], len(evs))
    for w in (pub, other, xr, yr, anon): w.close()

# ---- participants only, and no limit on recipients (XΞS t93u) --------------------
def participants(r):
    url = "ws://127.0.0.1:%d" % r.port
    S, R1, R2, N, M = S0, Key(), Key(), Key(), Key()   # sender, two recipients who follow S, a non-participant, a stranger
    adm = WS(r.port)
    for k in (R1, R2, N): check("part: %s follows S" % k.pk[:6], ok(adm.publish(follows(k, S.pk))))
    sw = WS(r.port); check("part: AUTH as S", ok(sw.auth(S, url)))
    # no cap: one event naming 40 recipients who all follow S is accepted; one stranger in it refuses it
    many = [Key() for _ in range(40)]
    for k in many: adm.publish(follows(k, S.pk))
    wide = Key().ev("w", 1059, [["p", k.pk] for k in many])
    check("part: a nonstandard wrap with 40 p tags, all following S -> accepted (no recipient cap)", ok(sw.publish(wide)))
    m = sw.publish(Key().ev("w", 1059, [["p", k.pk] for k in many] + [["p", M.pk]]))
    check("part: ... with one p user who does not follow S -> restricted: (the base rule per user)", no(m, "restricted:"), m)
    m = sw.publish(Key().ev("w", 1059, [["p", k.pk] for k in many[:3]] + [["p", "zz" * 32]]))
    check("part: ... with a malformed p tag -> invalid:", no(m, "invalid:"), m)
    dm = S.ev("to R1", 4, [["p", R1.pk]]); w1 = Key().ev("w1", 1059, [["p", R1.pk]]); w2 = Key().ev("w2", 1059, [["p", R2.pk]])
    for e in (dm, w1, w2): check("part: S publishes %s" % e["id"][:6], ok(sw.publish(e)))
    def reads(k, filt):
        c = WS(r.port); c.auth(k, url); evs, end = c.req("x", filt); c.close(); return {e["id"] for e in evs}, end
    ids, _ = reads(R1, {"kinds": [4, 1059]})
    check("part: R1 reads its kind 4 and its wrap, not R2's wrap", {dm["id"], w1["id"]} <= ids and w2["id"] not in ids, len(ids))
    ids, _ = reads(S, {"kinds": [4]})
    check("part: the kind 4 author reads it", dm["id"] in ids, len(ids))
    ids, _ = reads(w1["pubkey"] and Key(), {"ids": [dm["id"], w1["id"]]})
    check("part: a stranger reads neither by id", not ids, ids)
    ids, _ = reads(N, {"kinds": [4, 1059], "authors": [S.pk, w1["pubkey"]]})
    check("part: N (follows S, not a participant) cannot read them by author", not (ids & {dm["id"], w1["id"]}), ids)
    ids, _ = reads(R2, {"ids": [dm["id"], w1["id"]]})
    check("part: R2 cannot read R1's DMs by id", not ids, ids)
    ids, _ = reads(R1, {"limit": 500})
    check("part: R1's kind-less REQ includes only its own DMs", {dm["id"], w1["id"]} <= ids and w2["id"] not in ids, len(ids))
    # a wrap's throwaway author is not a participant
    th = Key(); thw = th.ev("by throwaway", 1059, [["p", R1.pk]]); check("part: S publishes a wrap by a throwaway key", ok(sw.publish(thw)))
    ids, _ = reads(th, {"kinds": [1059]})
    check("part: the wrap's own author key does not read it back (participants: the p users)", thw["id"] not in ids, ids)
    # COUNT
    c = WS(r.port); c.auth(N, url)
    _, end = c.req("c", {"kinds": [4, 1059], "#p": [R1.pk]}, verb="COUNT")
    check("part: N cannot COUNT R1's DMs (#p of someone else)", end and end[0] == "CLOSED" and end[2].startswith("restricted:"), end)
    _, end = c.req("c2", {"kinds": [4], "authors": [S.pk]}, verb="COUNT")
    check("part: N cannot COUNT S's kind 4 by author", end and end[0] == "CLOSED" and end[2].startswith("restricted:"), end)
    _, end = c.req("c3", {"#p": [R1.pk]}, verb="COUNT")
    check("part: a kind-less COUNT does not count DMs", end and end[0] == "COUNT" and end[2]["count"] == 0, end)
    c.close()
    c = WS(r.port); c.auth(R1, url)
    _, end = c.req("c4", {"kinds": [4, 1059], "#p": [R1.pk]}, verb="COUNT")
    check("part: R1 counts its own DMs", end and end[0] == "COUNT" and end[2]["count"] >= 3, end)
    c.close()
    # live fanout: only the p user gets a new wrap
    lr, ln = WS(r.port), WS(r.port); lr.auth(R1, url); ln.auth(N, url)
    lr.req("l", {"kinds": [1059], "#p": [R1.pk]}); ln.req("l", {"kinds": [1059]})
    live = Key().ev("live", 1059, [["p", R1.pk]]); check("part: S publishes a live wrap", ok(sw.publish(live)))
    got = until(lambda: any(mm and mm[0] == "EVENT" and mm[2]["id"] == live["id"] for mm in [lr.recv(0.3)]), 5)
    leaked = any(mm and mm[0] == "EVENT" and mm[2]["id"] == live["id"] for mm in [ln.recv(0.5), ln.recv(0.5)])
    check("part: the live wrap reaches R1 and not N", got and not leaked, (got, leaked))
    # kind 5: only an author (kind 4) or a p recipient (wrap) deletes; N and strangers cannot
    adm.publish(N.ev("", 5, [["e", dm["id"]], ["e", w1["id"]]]))
    ids, _ = reads(R1, {"ids": [dm["id"], w1["id"]]})
    check("part: a kind 5 from a non-participant deletes nothing", {dm["id"], w1["id"]} <= ids, ids)
    # NIP-77: the set a non-participant syncs has no DMs; a participant's has its own
    for who, name in ((N, "N"), (R1, "R1")):
        sc = WS(r.port); sc.auth(who, url)
        res, err = sync(sc, "n" + name, {"kinds": [4, 1059]}, [], "c")
        sc.close()
        need = res[1] if res else None
        if name == "N": check("part: NEG-OPEN for the DM kinds as N -> an empty set", res is not None and not (need & {dm["id"], w1["id"], w2["id"]}), (err, need and len(need)))
        else: check("part: ... as R1 -> its own DMs, not R2's", res is not None and {dm["id"], w1["id"]} <= need and w2["id"] not in need, (err, need and len(need)))
    for w in (adm, sw, lr, ln): w.close()

r = Relay("sync_enabled = 1\nallow_kind4 = 1\nowner = %s\n" % npub(S0.pk))
participants(r)
r.stop()

# ---- wot = off (the harness default): the follow rule still applies -----------
r = Relay("allow_kind4 = 1\n")
scenario(r, "off:")
r.stop()

# ---- wot = on: DMs are judged by the recipient's follows, not by the graph -----
O = Key()
r = Relay("allow_kind4 = 1\nwot = on\nacquire = 0\nowner = %s\nwot_depth = 1\nban_file = bans.txt\n" % npub(O.pk))
w = WS(r.port)
check("on: the owner follows X (ring 1)", ok(w.publish(follows(O, X.pk))))
time.sleep(1.5)
check("on: X (ring 1) publishes", ok(w.publish(X.ev("member"))))
m = w.publish(A.ev("outsider note"))
check("on: A (outside the graph) cannot publish a note", no(m, "restricted:"), m)
check("on: X follows A", ok(w.publish(follows(X, A.pk))))
check("on: AUTH as A", ok(w.auth(A, "ws://127.0.0.1:%d" % r.port)))
check("on: A (outside the graph) DMs X who follows A -> accepted", ok(w.publish(A.ev("hi", 4, [["p", X.pk]]))))
m = w.publish(A.ev("hi", 4, [["p", O.pk]]))
check("on: A DMs the owner who does not follow A -> restricted: (no 'from anyone' rule)", no(m, "restricted:"), m)
check("on: gift wrap to X over A's connection -> accepted", ok(w.publish(Key().ev("w", 1059, [["p", X.pk]]))))
# handover keeps the authenticated identity
n = r.logtext().count("listening on :")
os.kill(r.p.pid, signal.SIGUSR2)
live = until(lambda: r.logtext().count("listening on :") > n, 40, step=0.01) and r.p.poll() is None
check("on: SIGUSR2 live handover", live)
check("on: after the handover A is still authenticated and may DM X", ok(w.publish(A.ev("after", 4, [["p", X.pk]]))))
# a ban of A wins
open(os.path.join(r.dir, "bans.txt"), "w").write(npub(A.pk) + "\n")
os.kill(r.p.pid, signal.SIGHUP)
time.sleep(1.5)
m = w.publish(Key().ev("w2", 1059, [["p", X.pk]]))
check("on: A banned -> its gift wraps are blocked:", no(m, "blocked:"), m)
w.close(); r.stop()

# ---- nip42 = 0: no AUTH, so no DMs ----------------------------------------------
r = Relay("allow_kind4 = 1\nnip42 = 0\n")
w = WS(r.port)
w.publish(follows(X, A.pk))
m = w.publish(A.ev("hi", 4, [["p", X.pk]]))
check("nip42 = 0: kind 4 -> restricted: (nobody can authenticate)", no(m, "restricted:"), m)
w.close(); r.stop()

# ---- nonstandard multi-recipient events: only a trusted sender (XΞS t94u) ---------
def multi(label, r, trusted, untrusted, R):
    """trusted / untrusted: keys that may / may not send an event with several recipients; fs: followers of everyone."""
    url = "ws://127.0.0.1:%d" % r.port
    adm = WS(r.port)
    # R[0] follows every sender; the others only the trusted ones (they would vouch for the untrusted otherwise)
    for i, k in enumerate(R): check(label + " %s follows its senders" % k.pk[:6], ok(adm.publish(follows(k, *[s.pk for s in (trusted + untrusted if i == 0 else trusted)]))))
    for u in untrusted:
        c = WS(r.port); check(label + " AUTH as untrusted " + u.pk[:6], ok(c.auth(u, url)))
        check(label + " one recipient -> accepted", ok(c.publish(Key().ev("one", 1059, [["p", R[0].pk]]))))
        check(label + " one recipient and yourself -> accepted", ok(c.publish(Key().ev("me", 1059, [["p", R[0].pk], ["p", u.pk]]))))
        m = c.publish(Key().ev("two", 1059, [["p", R[0].pk], ["p", R[1].pk]]))
        check(label + " two recipients -> restricted: several recipients", no(m, "restricted:") and "several recipients" in m[3], m)
        m = c.publish(u.ev("two", 4, [["p", R[0].pk], ["p", R[1].pk]]))
        check(label + " kind 4 to two recipients -> restricted:", no(m, "restricted:") and "several recipients" in m[3], m)
        c.close()
    for t in trusted:
        c = WS(r.port); check(label + " AUTH as trusted " + t.pk[:6], ok(c.auth(t, url)))
        m = c.publish(Key().ev("two", 1059, [["p", R[0].pk], ["p", R[1].pk]])); check(label + " trusted: two recipients who follow it -> accepted", ok(m), m)
        m = c.publish(Key().ev("two", 1059, [["p", R[0].pk], ["p", Y.pk]]))
        check(label + " trusted: one recipient does not follow it -> restricted: (the base rule per recipient)", no(m, "restricted:") and ("does not follow you" in m[3] or "no follow list" in m[3]), m)
        c.close()
    adm.close()

# wot = off: only the owner / admin
O2, N2 = Key(), Key()
r = Relay("allow_kind4 = 1\nowner = %s\n" % npub(O2.pk))
multi("off:", r, [O2], [N2], [Key() for _ in range(3)])
r.stop()
# wot = on, depth 2, vouches 4: ring 1 and a vouched ring 2 key (V: 4 follows) are trusted; U (3 follows) and a stranger are not
O3, T1, T2, T3, T4, V, U, Q = [Key() for _ in range(8)]
R3 = [Key() for _ in range(3)]       # recipients: ring 1, so their own follow lists are stored
r = Relay("allow_kind4 = 1\nwot = on\nacquire = 0\nowner = %s\nwot_depth = 2\nwot_vouches = 4\n" % npub(O3.pk))
w = WS(r.port)
for e in (follows(O3, T1.pk, T2.pk, T3.pk, T4.pk, *[k.pk for k in R3]), follows(T1, V.pk, U.pk), follows(T2, V.pk, U.pk), follows(T3, V.pk), follows(T4, V.pk)):
    check("on: " + e["pubkey"][:6] + " publishes a follow list", ok(w.publish(e)))
    time.sleep(2.0)                      # the snapshot is rebuilt before the next ring's lists are accepted
time.sleep(2.0)
w.close()
multi("on:", r, [O3, T1, V], [U, Q], R3)
r.stop()

# ---- kind 4 is off by default (XΞS t94u: NIP-04 is deprecated) -------------------------
r = Relay("allow_kind4 = 0\n")      # the harness turns it on for every other test
w = WS(r.port); url = "ws://127.0.0.1:%d" % r.port
m = w.publish(A.ev("hi", 4, [["p", X.pk]]))
check("default: kind 4 before AUTH -> blocked: (nothing to authenticate for)", no(m, "blocked:") and "NIP-17" in m[3], m)
check("default: AUTH as A", ok(w.auth(A, url)))
w.publish(follows(X, A.pk))
m = w.publish(A.ev("hi", 4, [["p", X.pk]]))
check("default: authenticated, recipient follows A: kind 4 -> blocked: NIP-17", no(m, "blocked:") and "NIP-17" in m[3], m)
check("default: a gift wrap to X is still accepted", ok(w.publish(Key().ev("w", 1059, [["p", X.pk]]))))
w.close(); r.stop()
r = Relay("allow_kind4 = 1\n")
w = WS(r.port); w.auth(A, "ws://127.0.0.1:%d" % r.port); w.publish(follows(X, A.pk))
check("allow_kind4 = 1: kind 4 to a follower -> accepted", ok(w.publish(A.ev("hi", 4, [["p", X.pk]]))))
w.close(); r.stop()
sys.exit(summary())
