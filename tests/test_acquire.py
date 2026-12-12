#!/usr/bin/env python3
"""Integrated upstream ingestion (acquire = 1, docs/ARCHITECTURE-1.md Phase B):
three local upstream relays with overlapping event sets feed one catcher.
Checks: every event reaches the catcher's client port exactly once, one
event_source row per (event, upstream), backfill pages through history
larger than a page, a tiny acquire_queue_max (backpressure) still converges,
live events flow after EOSE, SIGKILL of the catcher mid-sync and an upstream
restart both converge without duplicates, and the default config opens no
upstream connection; a wss:// IP literal is refused (no name to verify)."""
import os, random, re, signal, sqlite3, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until

random.seed(7)
ups = [Relay("") for _ in range(3)]
keys = [Key() for _ in range(5)]
now = int(time.time())
truth = {}                     # id -> set of upstream indexes holding it


def seed(n, ca_lo, ca_hi, tag):
    conns = [WS(u.port) for u in ups]
    pending = [0, 0, 0]
    for i in range(n):
        e = random.choice(keys).ev(f"{tag} {i}", 1, [], random.randint(ca_lo, ca_hi))
        where = random.sample(range(3), random.choice((1, 1, 2, 3)))
        truth[e["id"]] = set(where)
        for w in where: conns[w].send(["EVENT", e]); pending[w] += 1
    for w, c in enumerate(conns):
        while pending[w]:
            m = c.recv(10)
            if m is None: break
            if m[0] == "OK": pending[w] -= 1
        c.close()


def count(relay):
    c = WS(relay.port); evs, term = c.req("n", {}, verb="COUNT", timeout=10); c.close()
    return term[2]["count"] if term and term[0] == "COUNT" else -1


def converge(relay, want, secs=90):
    t0 = time.monotonic(); n = -1
    while time.monotonic() - t0 < secs:
        n = count(relay)
        if n >= want: return n
        time.sleep(0.5)
    return n


def all_ids(relay):
    c = WS(relay.port); ids = []
    until = None
    while True:
        f = {"limit": 500}
        if until is not None: f["until"] = until
        evs, _ = c.req("all", f, timeout=10)
        ids += [e["id"] for e in evs]
        if len(evs) < 500: break
        until = evs[-1]["created_at"]
    c.close()
    return ids


def db_q(relay, sql):
    db = sqlite3.connect(f"file:{relay.db}?mode=ro", uri=True, timeout=10)
    try: return db.execute(sql).fetchall()
    finally: db.close()


# history: 1500 events over the last few hours (pages of 100)
seed(1500, now - 20000, now - 200, "old")
total = len(truth)
for i, u in enumerate(ups):
    check(f"upstream {i} seeded", count(u) == sum(1 for w in truth.values() if i in w))

conf = ("acquire = 1\nacquire_firehose = 1\nacquire_fetch_misses = 0\nacquire_relays = " + ",".join(u.url for u in ups) +
        "\nacquire_backfill_limit = 100\nacquire_queue_max = 16\nacquire_reconnect_min_ms = 100"
        "\nacquire_reconnect_max_ms = 1000\nacquire_cursor_overlap_secs = 30\n")
cat = Relay(conf)
n = converge(cat, total)
check("catcher converged on the union of three upstreams", n == total, f"{n}/{total}")
ids = all_ids(cat)
check("every id served", len(set(ids)) == total, f"{len(set(ids))} distinct")
check("exactly the upstream events", set(ids) == set(truth))
want_src = sum(len(w) for w in truth.values())     # provenance rows are written after the OKs
src = until(lambda: db_q(cat, "SELECT count(*) FROM event_source")[0][0], 15, ok=lambda v: v == want_src)
check("one provenance row per (event, upstream)", src == want_src, f"{src}/{want_src}")
rows = db_q(cat, "SELECT count(*), count(DISTINCT id) FROM event")[0]
check("one stored row per id", rows[0] == rows[1] == total, rows)
bf = until(lambda: db_q(cat, "SELECT count(*) FROM fetch_cursor WHERE stream_id = 'backfill' AND reconcile_state = 2")[0][0],
           15, ok=lambda v: v == 3)                 # cursors are persisted after the events
check("backfill finished on every upstream", bf == 3, db_q(cat, "SELECT relay_id, stream_id, since_checkpoint, until_checkpoint, reconcile_state FROM fetch_cursor"))
check("catcher admitted through the normal pipeline (stats)", "acquire: 3 upstream relay(s)" in cat.logtext())

# live: a new event on one upstream reaches the catcher
e = keys[0].ev("live one", 1, [])
p = WS(ups[1].port); p.publish(e); p.close(); truth[e["id"]] = {1}
t0 = time.monotonic(); evs = []
while not evs and time.monotonic() - t0 < 10:
    c = WS(cat.port); evs, _ = c.req("x", {"ids": [e["id"]]}); c.close()
    if not evs: time.sleep(0.2)
check("live event forwarded after EOSE", len(evs) == 1, len(evs))

# crash: SIGKILL the catcher while a burst is being acquired, restart, converge
# (current timestamps, as clients publish: a timestamp cursor resumes with an
# overlap, it cannot find events backdated past it - spec section 1)
t = int(time.time()); seed(600, t - 5, t, "burst")
time.sleep(0.3)
cat.stop(signal.SIGKILL)
cat.start()
n = converge(cat, len(truth))
ids = all_ids(cat)
check("after SIGKILL + restart: converged", n == len(truth), f"{n}/{len(truth)}")
rows = db_q(cat, "SELECT count(*), count(DISTINCT id) FROM event")[0]
check("after SIGKILL + restart: no duplicates", rows[0] == rows[1] == len(truth) == len(set(ids)), rows)

# upstream restart: the catcher reconnects and resumes
ups[2].stop(); time.sleep(1); ups[2].start()
e = keys[1].ev("after upstream restart", 1, [])
p = WS(ups[2].port); p.publish(e); p.close(); truth[e["id"]] = {2}
n = converge(cat, len(truth), 30)
check("reconnected to a restarted upstream", n == len(truth), f"{n}/{len(truth)}")
st = until(lambda: db_q(cat, "SELECT count(*) FROM relay_source WHERE last_connected_at IS NOT NULL")[0][0], 15,
           ok=lambda v: v == 3)
check("relay_source health recorded", st == 3, st)
cat.stop()
log = cat.logtext()
check("clean shutdown with acquisition stats", "acquire: events=" in log)
paused = [int(x) for x in re.findall(r"read_paused=(\d+)", log)]
check("backpressure paused upstream reads (queue_max 16)", any(x > 0 for x in paused), paused)

# default: no acquisition, no upstream connection attempt
plain = Relay("acquire_relays = " + ups[0].url + "\n")
time.sleep(1)
plain.stop()
check("acquire off by default: no upstream connection", "acquire:" not in plain.logtext())

# wss:// is direct TLS now (tests/test_acquire_tls.py); an IP literal cannot
# be verified, so it is refused at startup unless acquire_tls_insecure = 1
try:
    w = Relay("acquire = 1\nacquire_firehose = 1\nacquire_relays = wss://127.0.0.1:1\n"); w.stop(); wmsg = "started"
except RuntimeError as e:
    wmsg = str(e)
check("wss:// IP literal refused (cannot verify the name)", "cannot be verified" in wmsg, wmsg[-300:])

for u in ups: u.stop()
sys.exit(summary())
