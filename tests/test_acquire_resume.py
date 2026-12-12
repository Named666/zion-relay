"""A backfill resumes where it stopped (XΞS t96u). Per (upstream, author) the store keeps (lo, t]: t is the newest time
fetched, lo the oldest reached, the backfill cursor. A backfill walks newest to oldest with until; every page is stored
first and only then is lo lowered and the next page asked (until = lo, inclusive: that second is asked again).
1. an all-time backfill killed (SIGKILL) in the middle: the restarted relay asks until = the stored cursor, never a fresh
   top, and the store ends complete; 2. pages full of one created_at still progress (until steps past the second);
3. history widened later: the new floor is walked from the old floor on, no DELETE FROM author_mark;
and a note posted upstream while the relay was down comes with the forward catch-up.
4. a forward gap after downtime, killed in the middle: the restarted relay resumes from the gap cursor, and the store ends complete."""
import os, signal, sqlite3, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, Relay, check, summary, until
from fakeup import Upstream

def q(db, sql, *a):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    try: return c.execute(sql, a).fetchall()
    finally: c.close()

def cfg(u, root, extra):
    return (f"acquire = 1\nacquire_fetch_misses = 0\nacquire_relay = {u.url}\nacquire_firehose = 0\nacquire_interest = {root.pk}\n"
            f"acquire_interest_refresh_secs = 1\nacquire_hinted_relays = 0\nacquire_reconnect_min_ms = 100\n{extra}")

def count(db, k): return q(db, "SELECT count(*) FROM event WHERE pubkey = ?", bytes.fromhex(k.pk))[0][0]
def marks(db, k): return q(db, "SELECT t, lo FROM author_mark WHERE pubkey = ?", bytes.fromhex(k.pk))
def tgt(u, a=0): return [m for m in u.reqs()[a:] if m[1].startswith("ngt")]
now = int(time.time())

# ---- 1. killed in the middle of an all-time backfill ----------------------------------------------------------------
Y = Key()
N = 120
evs = [Y.ev(f"note {i}", 1, [], now - 1000 * (i + 1)) for i in range(N)]      # 120 distinct seconds, ~33 h
u = Upstream(evs); u.delay["ngt0"] = 0.3                                        # a page takes 0.3 s: time to kill
c1 = Relay(cfg(u, Y, "acquire_history_secs = 0\nacquire_backfill_limit = 10\n"))
check("the backfill pages from the top (until = now) with since 0",
      until(lambda: any(m[2].get("until") and m[2].get("since") == 0 for m in tgt(u))), [m[2] for m in tgt(u)][:2])
check("pages are stored and the cursor advances (author_mark lo falls)", until(lambda: marks(c1.db, Y) and marks(c1.db, Y)[0][1] < now - 5000 and
      marks(c1.db, Y)[0][1] > 0), marks(c1.db, Y))
c1.stop(signal.SIGKILL)
mk = marks(c1.db, Y)
check("killed mid-walk: the store holds part of it, one row for the author", len(mk) == 1 and 0 < count(c1.db, Y) < N, (mk, count(c1.db, Y)))
t0, lo = mk[0]
check("the cursor is the oldest second reached (a stored event at or just below it)", lo > 0 and lo >= now - 1000 * (N + 1) and
      count(c1.db, Y) >= len([e for e in evs if e["created_at"] > lo]), (lo, count(c1.db, Y)))
n0 = len(u.reqs())
c2 = Relay(cfg(u, Y, "acquire_history_secs = 0\nacquire_backfill_limit = 10\n"), db=c1.db)
check("restart: the first backfill REQ asks until = the stored cursor", until(lambda: len(tgt(u, n0)) > 0) and tgt(u, n0)[0][2].get("until") == lo,
      [m[2].get("until") for m in tgt(u, n0)][:3] and (lo, tgt(u, n0)[0][2]))
check("... not a fresh top, and every later page asks older", all(m[2].get("until", 0) <= lo for m in tgt(u, n0) if m[2].get("until")) and tgt(u, n0)[0][2]["until"] < now - 5000)
check("the store ends complete: all %d notes" % N, until(lambda: count(c2.db, Y) == N, 60), count(c2.db, Y))
check("the walk ended at the beginning of time (lo = 0) and t is kept", until(lambda: marks(c2.db, Y) and marks(c2.db, Y)[0][1] == 0) and marks(c2.db, Y)[0][0] >= t0, marks(c2.db, Y))
n1 = len(u.reqs()); time.sleep(2)
check("done is done: no more backfill pages (the forward REQ has no until)", all("until" not in m[2] for m in tgt(u, n1)) and all("until" not in m[2] or m[2]["until"] <= lo for m in tgt(u, n0)[-1:]))
c2.stop()

# ---- 2. pages full of one second ----------------------------------------------------------------------------------
S = Key()
same = now - 500
eq = [S.ev(f"same second {i}", 1, [], same) for i in range(25)]
older = [S.ev(f"older {i}", 1, [], now - 2000 - i) for i in range(5)]
u2 = Upstream(eq + older)
c3 = Relay(cfg(u2, S, "acquire_history_secs = 0\nacquire_backfill_limit = 10\n"))
check("a page full of one created_at progresses and the walk ends (lo = 0)", until(lambda: marks(c3.db, S) and marks(c3.db, S)[0][1] == 0, 30), marks(c3.db, S))
us = [m[2]["until"] for m in tgt(u2) if m[2].get("until")]
check("until strictly falls: now, that second (asked again), then one below it", len(us) >= 3 and all(a > b for a, b in zip(us, us[1:])) and us[1] == same and us[2] == same - 1, us)
got_older = q(c3.db, "SELECT count(*) FROM event WHERE pubkey = ? AND created_at < ?", bytes.fromhex(S.pk), same)[0][0]
check("the older notes behind the crowded second are all fetched, and a full page of the crowded second", got_older == 5 and count(c3.db, S) >= 15, (got_older, count(c3.db, S)))
check("bounded: a handful of REQs, no loop", len(tgt(u2)) < 12, len(tgt(u2)))
c3.stop()

# ---- 3. history widened later: the new floor is walked from the old floor on ------------------------------------------
Z = Key()
ez = [Z.ev(f"z {d} days", 1, [], now - d * 86400 - 30) for d in (1, 2, 5, 9)]
u3 = Upstream(ez)
c4 = Relay(cfg(u3, Z, "acquire_history_secs = 259200\n"))
check("3 days: the notes of 1 and 2 days come", until(lambda: count(c4.db, Z) == 2 and marks(c4.db, Z)), count(c4.db, Z))
check("... the cursor rests at the floor (lo about now - 3 days)", until(lambda: marks(c4.db, Z) and abs(marks(c4.db, Z)[0][1] - (now - 259200)) < 120), marks(c4.db, Z))
lo3 = marks(c4.db, Z)[0][1]
c4.stop()
late = Z.ev("posted while down", 1, [], int(time.time()) + 2)    # after the relay stopped (created_at past its mark)
u3.events.append(late)
n3 = len(u3.reqs())
c5 = Relay(cfg(u3, Z, "acquire_history_secs = 0\n"), db=c4.db)
check("all time later: the first REQ asks until = the old floor, since 0 (no DELETE FROM author_mark)",
      until(lambda: len(tgt(u3, n3)) > 0) and tgt(u3, n3)[0][2].get("until") == lo3 and tgt(u3, n3)[0][2].get("since") == 0, tgt(u3, n3)[:1])
check("the 5 and 9 day notes arrive", until(lambda: count(c5.db, Z) >= 4, 30), count(c5.db, Z))
check("the note posted while down comes with the forward catch-up (t - overlap, no until)", until(lambda: count(c5.db, Z) == 5, 30) and
      any("until" not in m[2] and m[2].get("since", 0) > now - 3600 for m in tgt(u3, n3)), ([(m[2].get("since"), m[2].get("until")) for m in tgt(u3, n3)], count(c5.db, Z)))
check("the cursor reached the beginning (lo = 0)", until(lambda: marks(c5.db, Z) and marks(c5.db, Z)[0][1] == 0), marks(c5.db, Z))
c5.stop()
# ---- 4. killed in the middle of a forward gap walk (downtime) --------------------------------------------------------
G = Key()
base = [G.ev(f"g before {i}", 1, [], now - 3000 - 10 * i) for i in range(3)]
u4 = Upstream(base)
c6 = Relay(cfg(u4, G, "acquire_history_secs = 0\nacquire_backfill_limit = 10\n"))
check("caught up before the downtime", until(lambda: count(c6.db, G) == 3 and marks(c6.db, G) and marks(c6.db, G)[0][0] >= now - 5), (count(c6.db, G), marks(c6.db, G)))
c6.stop()
t_before = marks(c6.db, G)[0][0]
gap = [G.ev(f"g during downtime {i}", 1, [], t_before - 30 + i) for i in range(120)]     # 120 notes, 10 a page
u4.events += gap
u4.delay["ngt0"] = 0.3
c7 = Relay(cfg(u4, G, "acquire_history_secs = 0\nacquire_backfill_limit = 10\n"), db=c6.db)
def gmk(): return q(c7.db, "SELECT t, ghi, glo FROM author_mark WHERE pubkey = ?", bytes.fromhex(G.pk))
check("the forward gap is walked newest to oldest and its cursor is kept (ghi, glo)",
      until(lambda: gmk() and gmk()[0][1] > 0 and 0 < gmk()[0][2] < t_before + 70), gmk())
c7.stop(signal.SIGKILL)
t_, ghi, glo = gmk()[0]
check("killed mid-gap: t is still the mark from before the downtime, the gap cursor is inside the gap", t_ == t_before and ghi > 0 and t_before - 30 < glo < t_before + 89, (t_, t_before, ghi, glo))
n4 = len(u4.reqs())
c8 = Relay(cfg(u4, G, "acquire_history_secs = 0\nacquire_backfill_limit = 10\n"), db=c7.db)
check("restart: the first REQ resumes the gap with until = the stored gap cursor, since = the old mark - overlap",
      until(lambda: len(tgt(u4, n4)) > 0) and tgt(u4, n4)[0][2].get("until") == glo and tgt(u4, n4)[0][2].get("since", 0) >= t_before - 120
      and tgt(u4, n4)[0][2].get("since", 0) <= t_before, (glo, t_before, [ (m[2].get("since"), m[2].get("until")) for m in tgt(u4, n4)][:3]))
check("... and no REQ asks from the top of the gap again (no until above the cursor)", all(m[2].get("until", 0) <= glo for m in tgt(u4, n4) if "until" in m[2]))
check("the store ends complete: 3 + 120 notes, no gap", until(lambda: count(c8.db, G) == 123, 60), count(c8.db, G))
check("the gap is closed: t reaches the gap's top, ghi = 0", until(lambda: gmk() and gmk()[0][1] == 0 and gmk()[0][0] >= ghi), gmk())
c8.stop(); u4.stop()
u.stop(); u2.stop(); u3.stop()
sys.exit(summary())
