#!/usr/bin/env python3
"""T07 (spec section 13): 100 identical public interests use one upstream
interest per source and phase; individual histories stay correct.
100 clients ask at once for the same missing id, and for the same missing
profile (kind 0 by author): the upstream sees each item in one fetch REQ,
every client gets the event once (live, after its own EOSE). 100 later
clients asking the same get it from local history (their own replay, EOSE
"finish") with no new upstream REQ. Client REQs for a followed author add
no upstream subscription (the targeted interest is shared per source)."""
import os, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until
from fakeup import Upstream

R, P, F = Key(), Key(), Key()
now = int(time.time())
X = P.ev("asked by a hundred", 1, [], now - 60)
prof = P.ev('{"name":"p"}', 0, [], now - 60)
fe = F.ev("followed author's note", 1, [], now - 30)
u = Upstream([X, prof, fe]); u.delay["ngf"] = 1.0
cat = Relay(f"acquire = 1\nacquire_relay = {u.url}\nacquire_firehose = 0\nacquire_hinted_relays = 0\n"
            f"acquire_interest = {R.pk}\nacquire_interest_refresh_secs = 1\nacquire_reconnect_min_ms = 100\n")
t0 = time.monotonic()
while "acquire: connected to" not in cat.logtext() and time.monotonic() - t0 < 15: time.sleep(0.05)
w = WS(cat.port); m = w.publish(R.ev("", 3, [["p", F.pk]], now - 100)); w.close()
# The bounded history request and its live successor are separate phases.
# Take the baseline only once the followed author's live request is open.
check("followed author: shared live subscription opened",
      until(lambda: any(mm[1].startswith("ngt") and "until" not in mm[2] and
                        F.pk in mm[2].get("authors", []) for mm in u.reqs())))

def items(kind):
    out = []
    for mm in u.reqs():
        if mm[1] == "ngf":
            for f in mm[2:]: out += f.get(kind, [])
    return out

def client(flt, res, i):
    c = WS(cat.port); hist, eose = c.req("s", flt, timeout=10); live = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < 4 and not live:
        mm = c.recv(0.5)
        if mm and mm[0] == "EVENT" and mm[1] == "s": live.append(mm[2]["id"])
    c.close(); res[i] = ([e["id"] for e in hist], eose, live)

def crowd(flt, n=100):
    res = [None] * n; th = [threading.Thread(target=client, args=(flt, res, i)) for i in range(n)]
    for t in th: t.start()
    for t in th: t.join(30)
    return res

ngt0 = sum(1 for mm in u.reqs() if mm[1].startswith("ngt"))
for label, flt, want, kind, key in (("id", {"ids": [X["id"]]}, X["id"], "ids", X["id"]),
                                    ("profile", {"kinds": [0], "authors": [P.pk]}, prof["id"], "authors", P.pk)):
    res = crowd(flt)
    check(f"{label}: 100 clients, the item in exactly one upstream fetch REQ", items(kind).count(key) == 1, items(kind).count(key))
    got = [r for r in res if r and (r[0] + r[2]) == [want]]
    check(f"{label}: every client got the event exactly once", len(got) == 100, len(got))
    nf = sum(1 for mm in u.reqs() if mm[1] == "ngf")
    res = crowd(flt)
    hist_ok = [r for r in res if r and r[0] == [want] and r[1] and r[1][2:] == [["finish"]] and not r[2]]
    check(f"{label}: 100 later clients get their own local history (EOSE finish)", len(hist_ok) == 100, len(hist_ok))
    check(f"{label}: and no new upstream REQ", sum(1 for mm in u.reqs() if mm[1] == "ngf") == nf)
res = crowd({"authors": [F.pk], "kinds": [1]})
check("followed author: 100 clients, no new upstream subscription",
      sum(1 for mm in u.reqs() if mm[1].startswith("ngt")) == ngt0, (ngt0, sum(1 for mm in u.reqs() if mm[1].startswith("ngt"))))
check("followed author: each client's history from the shared targeted stream", all(r and r[0] == [fe["id"]] for r in res),
      sum(1 for r in res if r and r[0] == [fe["id"]]))
cat.stop()
sys.exit(summary())
