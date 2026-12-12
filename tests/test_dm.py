#!/usr/bin/env python3
"""Who may send a DM (XΞS t92u, docs/WOT.md "Direct messages"): kinds 4,
1059 and 21059 only from a NIP-42 authenticated sender A whom every "p"
recipient follows (the recipient's stored kind 3); kind 4 must be signed by
A; your own copy (p = A) is always fine; kinds 13 / 14 are refused. Not
authenticated: "auth-required:" plus a challenge; authenticated but not
followed: "restricted:". The same with wot = on (DMs are not judged by the
web of trust) and wot = off. Read side: DMs only to their authenticated
recipient (or author). Bans apply to A. nip42 = 0: no DMs. An authenticated
connection keeps its identity across a SIGUSR2 live handover.
"""
import os, signal, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, npub, summary, until

def ok(m): return bool(m) and m[0] == "OK" and m[2] is True
def no(m, prefix): return bool(m) and m[0] == "OK" and m[2] is False and m[3].startswith(prefix)
def follows(key, *pks): return key.ev("", 3, [["p", p] for p in pks])

A, B, X, Y, Z = Key(), Key(), Key(), Key(), Key()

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
    check(label + " gift wrap to X and Y (Y does not follow A) -> restricted:", no(m, "restricted:"), m)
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

# ---- wot = off (the harness default): the follow rule still applies -----------
r = Relay("")
scenario(r, "off:")
r.stop()

# ---- wot = on: DMs are judged by the recipient's follows, not by the graph -----
O = Key()
r = Relay("wot = on\nacquire = 0\nowner = %s\nwot_depth = 1\nban_file = bans.txt\n" % npub(O.pk))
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
r = Relay("nip42 = 0\n")
w = WS(r.port)
w.publish(follows(X, A.pk))
m = w.publish(A.ev("hi", 4, [["p", X.pk]]))
check("nip42 = 0: kind 4 -> restricted: (nobody can authenticate)", no(m, "restricted:"), m)
w.close(); r.stop()
sys.exit(summary())
