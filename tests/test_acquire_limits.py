#!/usr/bin/env python3
"""Targeted fetch bounded by what the upstream takes (XΞS t94u): no cap on the authors of interest by
default (acquire_interest_max = 0; a positive value is the optional cap); the upstream's NIP-11
limitation is read when connecting (max_subscriptions, max_message_length, max_limit) and the author
chunks are packed into it: chunks that outnumber the REQ slots are polled in turn, never dropped; a
page the upstream clamps (max_limit) is paged by until; an upstream that refuses a REQ with "too many
subscriptions" lowers the slot count. The upstreams here are nostrogotho relays with small limits."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until

now = int(time.time())

def publish(relay, evs):
    w = WS(relay.port); ok = 0
    for i in range(0, len(evs), 100):
        chunk = evs[i:i + 100]
        w.send(*[["EVENT", e] for e in chunk])
        want = {e["id"] for e in chunk}
        while want:
            m = w.recv(20)
            if m is None: break
            if m[0] == "OK" and m[1] in want: want.discard(m[1]); ok += bool(m[2])
    w.close()
    return ok

def stored(relay, authors):
    w = WS(relay.port); out = set()
    for i in range(0, len(authors), 50):
        evs, _ = w.req("q", {"authors": authors[i:i + 50], "kinds": [1], "limit": 1000}, timeout=10)
        out |= {e["id"] for e in evs}
    w.close()
    return out

def acquirer(up, extra, n_follow=40):
    """A relay that acquires by author from up: root R follows n_follow authors."""
    R = Key()
    follows = [Key() for _ in range(n_follow)]
    conf = (f"acquire = 1\nacquire_fetch_misses = 0\nacquire_relay = {up.url}\nacquire_firehose = 0\nacquire_hinted_relays = 0\n"
            f"acquire_interest = {R.pk}\nacquire_interest_refresh_secs = 1\nacquire_reconnect_min_ms = 100\n"
            f"acquire_targeted_poll_secs = 1\nacquire_nip11 = 1\n" + extra)
    c = Relay(conf)
    w = WS(c.port); m = w.publish(R.ev("", 3, [["p", k.pk] for k in follows], now - 100)); assert m and m[2], m; w.close()
    return c, R, follows

# ---- an upstream that states max_subscriptions = 4, max_limit = 100 -------------------
up = Relay("max_subscriptions = 4\nmax_limit = 100\nmax_message_length = 65536\n")
c, R, follows = acquirer(up, "acquire_authors_per_req = 3\n")
busy = follows[0]
notes = [k.ev("note by %d" % i, 1, [], now - 60 - i) for i, k in enumerate(follows)]
many = [busy.ev("busy %d" % i, 1, [], now - 3000 + i) for i in range(250)]
check("the upstream stores 40 notes and 250 by one author", publish(up, notes + many) == len(notes) + len(many))
want = {e["id"] for e in notes + many}
got = until(lambda: stored(c, [k.pk for k in follows]), 60, ok=lambda s: want <= s)
check("every followed author is fetched: 40 authors in 14 chunks through the upstream's 4 REQs", want <= got, f"{len(want & got)}/{len(want)}")
log = c.logtext()
check("the NIP-11 limits were read", "NIP-11 limits: max_subscriptions 4, max_message_length 65536, max_limit 100" in log, [l for l in log.splitlines() if "NIP-11" in l])
check("more chunks than slots: polled in turn, none dropped", "polled in turn" in log and "no REQ left" not in log, [l for l in log.splitlines() if "authors of interest" in l])
check("the upstream never refused a REQ (never more than 4 open)", "closed ngt" not in log and "too many" not in log, [l for l in log.splitlines() if "closed" in l][:3])
check("the 250 notes of one author came through a max_limit of 100 (paged)", {e["id"] for e in many} <= got, len({e["id"] for e in many} & got))
# a new note appears at the upstream: the next poll gets it
late = follows[5].ev("late", 1, [], int(time.time()))
publish(up, [late])
check("a new note of another author is fetched by a later poll", bool(until(lambda: late["id"] in stored(c, [follows[5].pk]), 30)))
c.stop()

# ---- acquire_interest_max is an optional cap ------------------------------------------------
c, R, follows = acquirer(up, "acquire_authors_per_req = 3\nacquire_interest_max = 10\n")
want = {e["id"] for e in notes}
time.sleep(8)
authors_have = {e["id"] for e in notes if e["id"] in stored(c, [e["pubkey"]])}
check("acquire_interest_max = 10: at most 10 authors of interest are fetched", len(authors_have) <= 10, len(authors_have))
c.stop()

# ---- limits not stated by NIP-11 (acquire_nip11 = 0): a "too many subscriptions" CLOSED lowers the slots -----------
up2 = Relay("max_subscriptions = 3\n")
c, R, follows = acquirer(up2, "acquire_authors_per_req = 3\nacquire_nip11 = 0\n", n_follow=24)
notes2 = [k.ev("n2 %d" % i, 1, [], now - 60 - i) for i, k in enumerate(follows)]
publish(up2, notes2)
want = {e["id"] for e in notes2}
got = until(lambda: stored(c, [k.pk for k in follows]), 60, ok=lambda s: want <= s)
log = c.logtext()
check("an upstream that is not asked (acquire_nip11 = 0) and refuses a REQ: the slots adapt, every author arrives", want <= got, f"{len(want & got)}/{len(want)}")
check("... and the log says what it learned", "takes 3 subscriptions" in log or "takes 2 subscriptions" in log, [l for l in log.splitlines() if "takes" in l])
c.stop()

# ---- one chunk fits a slot: all open at once, a long history is paged, then live -----------------
up3 = Relay("max_limit = 100\n")
c, R, follows = acquirer(up3, "acquire_authors_per_req = 100\n", n_follow=3)
b3 = follows[0]
many3 = [b3.ev("busy3 %d" % i, 1, [], now - 4000 + i) for i in range(260)]
publish(up3, many3)
want = {e["id"] for e in many3}
got = until(lambda: stored(c, [b3.pk]), 60, ok=lambda s: want <= s)
log = c.logtext()
per = [l for l in log.splitlines() if "authors of interest, all asked" in l]
check("one chunk: all open at once", bool(per) and all("all open at once" in l and "polled in turn" not in l for l in per), per)
check("one chunk, max_limit 100: 260 notes paged in", want <= got, len(want & got))
live = b3.ev("live after paging", 1, [], int(time.time()))
publish(up3, [live])
check("... and the REQ is live again after the paging", bool(until(lambda: live["id"] in stored(c, [b3.pk]), 20)))
c.stop()
for r in (up, up2, up3): r.stop()
sys.exit(summary())
