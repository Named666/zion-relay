"""Live and backfill requests share a window per upstream and filter."""
import sqlite3
import time

from fakeup import Upstream
from ngtest import Key, Relay, check, summary, until


def config(*upstreams, history=300, firehose=1):
    urls = ",".join(u.url for u in upstreams)
    return (f"acquire = 1\nacquire_relays = {urls}\nacquire_firehose = {firehose}\n"
            f"acquire_history_secs = {history}\nacquire_backfill_limit = 2\n"
            "acquire_cursor_overlap_secs = 60\nacquire_fetch_misses = 0\nacquire_hinted_relays = 0\n")


def filters(u, sub):
    return [m[2] for m in u.reqs() if m[1] == sub]


def rows(r, sql):
    db = sqlite3.connect(f"file:{r.db}?mode=ro", uri=True)
    try:
        return db.execute(sql).fetchall()
    finally:
        db.close()


def stored(r):
    return {row[0] for row in rows(r, "SELECT content FROM event")}


def complete(r):
    return rows(r, "SELECT stream_id FROM fetch_cursor WHERE stream_id = 'live' OR reconcile_state = 2")


key = Key()
now = int(time.time())
# The live page fills with future-dated events. Its continuation must survive
# the EOSE of the shorter history request already in flight below it.
u = Upstream([key.ev(str(offset), ca=now + offset) for offset in (-600, -100, 60, 70, 80)])
r = Relay(config(u))
check("both streams finish their initial queries", until(lambda: len(complete(r)) == 2))
live, back = filters(u, "ngl"), filters(u, "ngb")
check("first contact starts live now and backfills exactly the configured interval",
      live and back and now <= live[0]["since"] <= int(time.time()) and
      back[0]["until"] == live[0]["since"] == back[0]["since"] + 300)
check("the full live page extends the pending window without losing events",
      stored(r) == {"-100", "60", "70", "80"}, stored(r))
r.stop()
mark = rows(r, "SELECT since_checkpoint FROM fetch_cursor WHERE stream_id = 'live'")[0][0]
check("the saved live cursor never follows an event into the future", now <= mark <= int(time.time()), mark)

# There is a newer event in the local database than either relay should start
# from. Only u has a checkpoint. Its overlap is longer than one page.
u.msgs.clear()
u.events = [key.ev(f"gap {age}", ca=mark - age) for age in (10, 20, 30)]
u.events += [key.ev(f"boundary {i}", ca=mark - 60) for i in range(2)]
v = Upstream([key.ev("ancient", ca=now - 30 * 86400)])
start = int(time.time())
r2 = Relay(config(u, v, history=0), db=r.db)
check("both relays finish after restart", until(lambda: len(filters(u, "ngb")) >= 3 and len(complete(r2)) == 4))
live, back = filters(u, "ngl"), filters(u, "ngb")
check("restart and paged catch-up use this upstream's cursor minus overlap",
      live and back and live[0]["since"] == back[0]["since"] == mark - 60)
live, back = filters(v, "ngl"), filters(v, "ngb")
check("a new upstream starts live now and zero history reaches all the way back",
      live and back and start <= live[0]["since"] <= int(time.time()) and back[0].get("since", 0) == 0)
check("the catch-up and old history are stored", {"gap 10", "gap 20", "gap 30", "ancient"} <= stored(r2), stored(r2))
check("a tie at the inclusive lower bound is paged once more", {"boundary 0", "boundary 1"} <= stored(r2))
r2.stop()

# The acquisition firehose setting belongs to the acquire upstream alone.
pull = Upstream([key.ev("recent", ca=now - 60), key.ev("old", ca=now - 600)])
u.msgs.clear()
r3 = Relay(config(u, firehose=0) + f"mirror = {pull.url} pull\n")
check("a pull mirror still backfills with the firehose off", until(lambda: len(complete(r3)) == 2))
check("only the mirror opens streams and its history is bounded", not u.reqs() and stored(r3) == {"recent"})
r3.stop()

# History can finish before the first live EOSE. An event published after
# shutdown must still be covered even though no live checkpoint exists.
slow = Upstream()
slow.mute.add("ngl")
r4 = Relay(config(slow))
check("only history is checkpointed while live is waiting for EOSE",
      until(lambda: complete(r4) == [("backfill",)]))
r4.stop()
created = int(time.time())
slow.events.append(key.ev("between connections", ca=created))
slow.mute.clear()
until(lambda: int(time.time()) > created)
r5 = Relay(config(slow), db=r4.db)
check("a restart before the first live EOSE preserves the gap",
      until(lambda: len(complete(r5)) == 2) and stored(r5) == {"between connections"})
r5.stop()
for upstream in (u, v, pull, slow):
    upstream.stop()
raise SystemExit(summary())
