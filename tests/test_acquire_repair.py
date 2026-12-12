"""NIP-77 repair in the acquirer (acquire_repair_secs; acquisition itself starts 24 h back, so "late" means older than that): an upstream event
published late with a created_at before the live REQ's since (backdated or
delayed) is not delivered by the live stream; the periodic negentropy
reconcile of the acquire_filter window finds it and the on-demand fetch path
brings it in. Also: no repair when off (default), an upstream without NIP-77
(sync_enabled = 0 -> NEG-ERR) does not break acquisition, out-of-window
events are left alone, and private kinds stay private (the upstream never
offers its DMs to the anonymous acquirer)."""
import os, re, sqlite3, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary

k = Key()
now = int(time.time())

def has(relay, eid, secs):
    t0 = time.monotonic()
    while True:
        # not {"ids": [...]}: a local miss of an id is fetched on demand
        c = WS(relay.port); evs, _ = c.req("q", {"authors": [k.pk], "kinds": [1], "limit": 500}); c.close()
        if any(e["id"] == eid for e in evs): return True
        if time.monotonic() - t0 > secs: return False
        time.sleep(0.3)

def catcher(up, extra=""):
    # acquire_history_secs = 86400: the one history setting (default 7 days) back at the 24 h these cases were written for
    return Relay(f"acquire = 1\nacquire_firehose = 1\nacquire_relay = {up.url}\nacquire_hinted_relays = 0\nacquire_cursor_overlap_secs = 60\n"
                 f"acquire_history_secs = 86400\nstats_log_secs = 1\n{extra}")

def published(up, ev):
    w = WS(up.port); m = w.publish(ev); w.close(); return m and m[2]

# ---- repair on ------------------------------------------------------------
up = Relay("sync_enabled = 1\n")
first = k.ev("before", 1, [], now - 30)
check("upstream: first event", published(up, first))
c = catcher(up, "acquire_repair_secs = 1\nacquire_repair_window_secs = 345600\n")
check("live stream delivers the first event", has(c, first["id"], 30))
late = k.ev("backdated", 1, [], now - 2 * 86400)            # before the live since: acquisition starts acquire_history_secs (24 h here) back (57652c4, XΞS t90u, t95u)
old = k.ev("out of window", 1, [], now - 10 * 86400)         # outside the repair window (4 days here)
dm = k.ev("cipher", 4, [["p", Key().pk]], now - 2 * 86400 + 100)
for e in (late, old, dm): published(up, e)
check("backdated event arrives through NIP-77 repair", has(c, late["id"], 40))
check("event outside the repair window is not fetched", not has(c, old["id"], 3))
def stored(relay, eid):
    db = sqlite3.connect(f"file:{relay.db}?mode=ro", uri=True)
    try: return db.execute("SELECT count(*) FROM event WHERE id = ?", (bytes.fromhex(eid),)).fetchone()[0] > 0
    finally: db.close()
check("DM never offered to the anonymous acquirer", not stored(c, dm["id"]) and stored(c, late["id"]))
stats = re.findall(r"repair_runs=(\d+) repair_done=(\d+) repair_failed=(\d+) repair_need=(\d+)", c.logtext())
check("stats: repair runs completed, the late event counted as needed", stats and int(stats[-1][1]) >= 1 and int(stats[-1][3]) >= 1, stats[-1:] if stats else c.logtext()[-400:])
c.stop(); up.stop()

# ---- repair off (default) -----------------------------------------------
up = Relay("sync_enabled = 1\n")
published(up, first)
c = catcher(up)
has(c, first["id"], 30)
late2 = k.ev("backdated 2", 1, [], now - 2 * 86400 + 200)   # older than the acquisition history (24 h here)
published(up, late2)
check("repair off (default): the backdated event is not fetched", not has(c, late2["id"], 4))
c.stop(); up.stop()

# ---- upstream without NIP-77 ---------------------------------------------
up = Relay("")                                               # sync_enabled = 0: NEG-ERR blocked
published(up, first)
c = catcher(up, "acquire_repair_secs = 1\n")
check("live acquisition works next to a NIP-77-less upstream", has(c, first["id"], 30))
time.sleep(2.5)
fresh = k.ev("live after NEG-ERR", 1, [], int(time.time()))
published(up, fresh)
check("still streaming after the upstream refused NEG-OPEN", has(c, fresh["id"], 20))
stats = re.findall(r"repair_runs=(\d+) repair_done=(\d+) repair_failed=(\d+)", c.logtext())
check("stats: repair counted as failed (NEG-ERR), none done", stats and int(stats[-1][2]) >= 1 and int(stats[-1][1]) == 0, stats[-1:])
c.stop(); up.stop()
sys.exit(summary())
