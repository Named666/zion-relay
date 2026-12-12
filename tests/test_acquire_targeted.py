"""Targeted upstream subscriptions (Phase C): authors of interest = the
acquire_interest roots and whom they follow (kind 3, projected); each is
asked of the upstreams their NIP-65 / hint / observed evidence names, or of
every upstream when nothing names one we use. acquire_firehose = 0 opens no
broad stream; chunks of acquire_authors_per_req authors fill the REQ slots
(acquire_max_subs_per_relay) or, when there are more chunks, are polled in turn; a changed follow list is picked
up at the next refresh; each author's progress (author_mark) survives a restart or a rebuilt list; a new author is read back to acquire_history_secs (0 = all time)."""
import os, sqlite3, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until
from fakeup import Upstream

def q(db, sql, *a):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    try: return c.execute(sql, a).fetchall()
    finally: c.close()

wait = until

R, X, Y, Z, W = Key(), Key(), Key(), Key(), Key()
now = int(time.time())
nx = X.ev("x on u2", 1, [], now - 50)
ny = Y.ev("y on u1", 1, [], now - 40)
nz1 = Z.ev("z not followed", 1, [], now - 30)
nw = W.ev("w followed later", 1, [], now - 20)
old_y = Y.ev("y older than the history", 1, [], now - 30 * 86400)
old_w = W.ev("w three days old", 1, [], now - 3 * 86400)
u1 = Upstream([ny, nz1, old_y, nw, old_w])
u2 = Upstream([nx, nz1])

conf = (f"acquire = 1\nacquire_fetch_misses = 0\nacquire_relay = {u1.url}\nacquire_relay = {u2.url}\nacquire_firehose = 0\n"
        f"acquire_interest = {R.pk}\nacquire_interest_refresh_secs = 1\nacquire_hinted_relays = 0\nacquire_authors_per_req = 2\n"
        "acquire_max_subs_per_relay = 4\nacquire_reconnect_min_ms = 100\n")
cat = Relay(conf)
ws = WS(cat.port)
def pub(e):
    m = ws.publish(e); assert m and m[0] == "OK" and m[2], m; return e
pub(R.ev("", 3, [["p", X.pk], ["p", Y.pk]], now - 100))
pub(X.ev("", 10002, [["r", u2.url, "write"], ["r", "wss://elsewhere.example"]], now - 100))

def have(e):
    evs, _ = ws.req("h", {"ids": [e["id"]]}); return len(evs) == 1
check("followed X stored (asked of u2, its NIP-65 write relay)", wait(lambda: have(nx)))
check("followed Y stored (no relay evidence: asked of every upstream)", wait(lambda: have(ny)))
time.sleep(0.5)
check("not-followed Z not acquired", not have(nz1))
check("the history window (7 days) bounds the first since", not have(old_y))

def tgt_authors(u):
    a = set()
    for m in u.reqs():
        if m[1].startswith("ngt"): a |= set(m[2].get("authors", []))
    return a
check("u2 asked for X (and the unplaced R, Y)", {X.pk, Y.pk, R.pk} <= tgt_authors(u2), tgt_authors(u2))
check("u1 not asked for X (X writes to u2)", X.pk not in tgt_authors(u1), tgt_authors(u1))
subs = {m[1] for u in (u1, u2) for m in u.reqs()}
check("acquire_firehose = 0: no broad live/backfill REQ", not (subs & {"ngl", "ngb"}), subs)
check("REQs carry at most acquire_authors_per_req authors",
      all(len(m[2].get("authors", [])) <= 2 for u in (u1, u2) for m in u.reqs()))
obs = q(cat.db, "SELECT count(*) FROM author_relay a JOIN relay_source r USING (relay_id)"
                " WHERE a.pubkey = ? AND a.evidence_kind = 4 AND r.canonical_url = ?", bytes.fromhex(X.pk), u2.url)[0][0]
check("observed-source evidence for X at u2", obs == 1, obs)

# progress marks are written once the chunks are caught up
check("author_mark rows for the authors of interest at both upstreams", wait(lambda: len(q(cat.db, "SELECT 1 FROM author_mark WHERE t >= ?", now - 5)) >= 4))
n_pre = {id(u): len(u.reqs()) for u in (u1, u2)}

# a new follow is picked up at the next refresh: W enters the list, is read back to the window (its 3-day-old
# note too), and the authors already fetched are not read again
pub(R.ev("", 3, [["p", X.pk], ["p", Y.pk], ["p", W.pk]], now - 90))
check("newly followed W acquired after the refresh", wait(lambda: have(nw)))
check("... and its older note (inside the history window): backfilled from the window's start", wait(lambda: have(old_w)))
post = [m for u in (u1, u2) for m in u.reqs()[n_pre[id(u)]:] if m[1].startswith("ngt")]
with_w = [m for m in post if W.pk in m[2].get("authors", [])]
without_w = [m for m in post if W.pk not in m[2].get("authors", [])]
check("the REQ with W starts at the window (about 7 days back)", with_w and min(m[2]["since"] for m in with_w) <= now - 6 * 86400, [m[2].get("since") for m in with_w])
check("REQs without W resume from the marks (not the window)", without_w and all(m[2]["since"] >= now - 300 for m in without_w), [m[2].get("since") for m in without_w])
ws.close()
time.sleep(1.5)
cat.stop()
marks = q(cat.db, "SELECT count(*), min(t) FROM author_mark")[0]
check("marks persisted (for every author asked)", marks[0] >= 4 and marks[1] >= now - 5, marks)

# restart: the same author sets resume from the marks, not the window
n_before = {id(u): len(u.reqs()) for u in (u1, u2)}
cat.start()
check("restart re-subscribes", wait(lambda: len(u1.reqs()) > n_before[id(u1)]))
time.sleep(1.0)
since = [m[2].get("since", 0) for m in u1.reqs()[n_before[id(u1)]:] if m[1].startswith("ngt")]
check("resumed since = mark - overlap", since and min(since) >= now - 120, since)
cat.stop()

# one REQ slot, one author per REQ: the authors are polled in turn, none dropped (XΞS t94u)
open(cat.conf, "w").write(conf.replace("acquire_authors_per_req = 2", "acquire_authors_per_req = 1")
                                .replace("acquire_max_subs_per_relay = 4", "acquire_max_subs_per_relay = 1"))
n_before = {id(u): len(u.reqs()) for u in (u1, u2)}
cat.start()
wait(lambda: {R.pk, X.pk, Y.pk, W.pk} <= tgt_authors(u2) | tgt_authors(u1), 15)
time.sleep(1.0)
asked = tgt_authors(u1) | tgt_authors(u2)
check("one slot: every author of interest is asked in turn", {R.pk, X.pk, Y.pk, W.pk} <= asked, asked)
check("... one author per REQ", all(len(m[2].get("authors", [])) <= 1 for u in (u1, u2) for m in u.reqs()[n_before[id(u)]:] if m[1].startswith("ngt")))
check("... never more than one REQ open: a chunk is closed before the next", all(
    sum(1 for m in u.msgs if m[0] == "CLOSE") >= 1 for u in (u1, u2)))
cat.stop()
log = cat.logtext()
check("polled in turn, logged, none dropped", "polled in turn" in log and "no REQ left" not in log, log[-500:])
last = [l for l in log.splitlines() if l.startswith("acquire: events=")][-1]
check("targeted stats line: reqs counted, none dropped", "targeted_reqs=" in last and " targeted_dropped=0" in last, last)

# acquire_history_secs = 0: all time (a personal / WoT relay backing up its authors' whole history)
cat2 = Relay(conf + "acquire_history_secs = 0\n")
ws2 = WS(cat2.port)
m = ws2.publish(R.ev("", 3, [["p", Y.pk]], now - 100)); assert m and m[0] == "OK" and m[2], m
def have2(e):
    evs, _ = ws2.req("h2", {"ids": [e["id"]]}); return len(evs) == 1
check("acquire_history_secs = 0: Y's 30-day-old note is fetched too", wait(lambda: have2(old_y) and have2(ny)))
ws2.close(); cat2.stop()
check("... the REQs start at 0", any(m[2].get("since", 1) == 0 for m in u1.reqs() if m[1].startswith("ngt")))

# no REQ left for the targeted chunks (firehose takes live + backfill, fetch is off, budget 2): dropped and counted
open(cat.conf, "w").write(conf.replace("acquire_firehose = 0", "acquire_firehose = 1")
                                .replace("acquire_max_subs_per_relay = 4", "acquire_max_subs_per_relay = 2"))
cat.start()
wait(lambda: "no REQ left" in cat.logtext(), 8)
cat.stop()
log = cat.logtext()
check("no slot left: the authors are dropped, logged and counted", "no REQ left" in log, log[-400:])
last = [l for l in log.splitlines() if l.startswith("acquire: events=")][-1]
check("... targeted_dropped counts them", " targeted_dropped=0" not in last, last)
u1.stop(); u2.stop()
sys.exit(summary())
