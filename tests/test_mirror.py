#!/usr/bin/env python3
"""Push mirroring (config `mirror`, docs/ARCHITECTURE.md "Mirroring"),
end to end against local relays only (nostrogotho instances, the in-process
fake upstream, strfry when STRFRY / /tmp/strfry/strfry exists):
real-time push; SIGKILL + restart resumes from the durable cursor with no
loss; an upstream down then up catches up; OK false variants (rate-limited
and error retried, blocked and invalid skipped and counted, duplicate);
filters (authors / kinds / #t); NIP-70 protected and ephemeral events never
pushed; A <-> B push loops stay bounded; an AUTH-required upstream with and
without `auth`; a large backlog catch-up with a bounded window and bounded
memory; a seq the database hands out again (replaceable update) is still
pushed; pull lines; /metrics; SIGUSR2 flushes the push cursor and resumes with no
loss; config errors."""
import json, os, re, signal, sqlite3, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, free_port, summary, until
from fakeup import Upstream

FAST = "acquire_reconnect_min_ms = 100\nacquire_reconnect_max_ms = 800\nmetrics = 1\n"
k1, k2 = Key(), Key()


def publish(relay, evs):
    """Pipelined EVENTs -> the OKs that came back true."""
    w = WS(relay.port); ok = 0
    for i in range(0, len(evs), 200):
        chunk = evs[i:i + 200]
        w.send(*[["EVENT", e] for e in chunk])
        want = {e["id"] for e in chunk}
        while want:
            m = w.recv(20)
            if m is None: break
            if m[0] == "OK" and m[1] in want: want.discard(m[1]); ok += bool(m[2])
    w.close()
    return ok


def ids_on(relay, flt=None):
    w = WS(relay.port); out = set(); until_ = None
    while True:
        f = dict(flt or {}, limit=500)
        if until_ is not None: f["until"] = until_
        evs, _ = w.req("q", f, timeout=10)
        out |= {e["id"] for e in evs}
        if len(evs) < 500: break
        until_ = min(e["created_at"] for e in evs)
    w.close()
    return out


def metric(relay, name, url):
    _, body = relay.http("/metrics")
    m = re.search(r'^nostrogotho_%s\{url="%s/?"\} (\d+)$' % (re.escape(name), re.escape(url)), body.decode(), re.M)
    return int(m.group(1)) if m else -1


def rss_kb(relay):
    try:
        for l in open(f"/proc/{relay.p.pid}/status"):
            if l.startswith("VmRSS:"): return int(l.split()[1])
    except OSError: pass
    return -1


def evs(key, n, tag, kind=1, tags=None):
    t = int(time.time())
    return [key.ev(f"{tag} {i}", kind, tags or [], t - n + i) for i in range(n)]


# ---- 1. real-time push to another nostrogotho ------------------------------
B = Relay("")
A = Relay(FAST + f"mirror = {B.url} push\n")
batch = evs(k1, 50, "rt")
t0 = time.monotonic()
publish(A, batch)
got = until(lambda: ids_on(B), 15, ok=lambda s: {e["id"] for e in batch} <= s)
check("real-time push: every event reaches the upstream", {e["id"] for e in batch} <= got, f"{len(got)}/50")
print(f"  50 events published and mirrored in {time.monotonic() - t0:.2f}s", flush=True)
check("metrics: sent / ok per upstream", until(lambda: metric(A, "mirror_ok_total", B.url), 5, ok=lambda v: v >= 50) >= 50
      and metric(A, "mirror_sent_total", B.url) >= 50 and metric(A, "mirror_connected", B.url) == 1,
      (metric(A, "mirror_sent_total", B.url), metric(A, "mirror_ok_total", B.url)))
check("metrics: lag drains to 0", until(lambda: metric(A, "mirror_lag", B.url), 5, ok=lambda v: v == 0) == 0)
eph = k1.ev("ephemeral", 20001)
publish(A, [eph])
time.sleep(0.5)
check("ephemeral events are not mirrored (never stored)", eph["id"] not in ids_on(B, {"kinds": [20001]}))

# ---- 2. the upstream down, then back up ------------------------------------
B.stop()
down = evs(k2, 120, "while down")
publish(A, down)
time.sleep(0.5)
check("upstream down: lag counts the backlog", metric(A, "mirror_lag", B.url) >= 120, metric(A, "mirror_lag", B.url))
B.start()
got = until(lambda: ids_on(B), 20, ok=lambda s: {e["id"] for e in down} <= s)
check("upstream back up: the backlog arrives", {e["id"] for e in down} <= got, f"{len({e['id'] for e in down} & got)}/120")
check("reconnects counted", metric(A, "mirror_reconnects_total", B.url) >= 1)

# ---- 3. SIGKILL + restart: resume from the durable cursor ------------------
U = Upstream()
U.verdict = lambda e: (time.sleep(0.002), (True, ""))[1]          # a little slow: the kill lands mid-stream
A.stop()
A2 = Relay(FAST + f"mirror = {U.url} push from=start\n", db=A.db)
until(lambda: len(U.got), 15, ok=lambda v: v > 20)
A2.stop(signal.SIGKILL)
before = len(U.got)
A2.start()
want = {e["id"] for e in batch + down}
until(lambda: len(U.seen), 30, ok=lambda v: v >= len(want))
check("after SIGKILL + restart: no event lost", want <= U.seen, f"{len(want & U.seen)}/{len(want)} (had {before} at the kill)")
dups = sum(1 for a in U.answers if a[2].startswith("duplicate"))
check("resend after the crash bounded by the window (+1 s of cursor)", dups <= 256 + 200, dups)
log = A2.logtext()
A2.stop()
check("from=start uploaded the whole history", len(U.seen) >= len(want))
check("clean shutdown prints the mirror line", "mirror: " + U.url in A2.logtext() and "cursor=" in A2.logtext())

# ---- 4. OK false variants ---------------------------------------------------
U2 = Upstream()
tries = {}
def verdict(e):
    n = tries[e["id"]] = tries.get(e["id"], 0) + 1
    c = e["content"]
    if c.startswith("rl") and n <= 2: return (False, "rate-limited: slow down")
    if c.startswith("err") and n <= 1: return (False, "error: database busy")
    if c.startswith("blocked"): return (False, "blocked: not here")
    if c.startswith("invalid"): return (False, "invalid: we do not like it")
    if c.startswith("pow"): return (False, "pow: difficulty 30 needed")
    return (True, "")
U2.verdict = verdict
C = Relay(FAST + f"mirror = {U2.url} push\n")
t = int(time.time())
mix = [k1.ev(c, 1, [], t + i) for i, c in enumerate(["rl one", "ok one", "blocked one", "err one", "invalid one",
                                                     "pow one", "ok two", "rl two", "ok three"])]
publish(C, mix)
good = {e["id"] for e in mix if not e["content"].startswith(("blocked", "invalid", "pow"))}
until(lambda: U2.seen, 20, ok=lambda s: good <= s)
check("rate-limited / error: retried until accepted", good <= U2.seen, f"{len(good & U2.seen)}/{len(good)}")
bad = [e["id"] for e in mix if e["content"].startswith(("blocked", "invalid", "pow"))]
time.sleep(1.5)
check("blocked / invalid / pow: sent once, never retried", all(tries.get(i) == 1 for i in bad), [tries.get(i) for i in bad])
check("rejected counted", metric(C, "mirror_rejected_total", U2.url) == 3, metric(C, "mirror_rejected_total", U2.url))
check("retries counted", metric(C, "mirror_retried_total", U2.url) >= 5, metric(C, "mirror_retried_total", U2.url))
check("the cursor passes rejected events (lag 0)", until(lambda: metric(C, "mirror_lag", U2.url), 5, ok=lambda v: v == 0) == 0)
again = mix[1]
U2.seen.discard(again["id"])     # forget it, then the relay is asked to resend nothing: cursor is past it
C.stop()
C.start()
time.sleep(1)
check("restart: settled events are not resent", tries.get(again["id"]) == 1, tries.get(again["id"]))
C.stop()

# ---- 5. filters, protected events --------------------------------------------
Ua, Ut = Upstream(), Upstream()
D = Relay(FAST + f"mirror = {Ua.url} push {{\"authors\":[\"{k1.pk}\"],\"kinds\":[1,7]}}\n"
                 f"mirror = {Ut.url} push {{\"#t\":[\"nostr\"]}}\n")
t = int(time.time())
fe = [k1.ev("a1", 1, [], t), k1.ev("a7", 7, [], t), k1.ev("a30023", 30023, [["d", "x"]], t),
      k2.ev("b1", 1, [], t), k2.ev("tagged", 1, [["t", "nostr"]], t), k1.ev("tagged other", 1, [["t", "zap"]], t)]
publish(D, fe)
w = WS(D.port)
au = w.auth(k1, D.url)
prot = k1.ev("protected", 1, [["-"]], t)
pr = w.publish(prot); w.close()
check("protected event stored on the source (authenticated author)", pr and pr[0] == "OK" and pr[2], (au, pr))
want_a = {fe[0]["id"], fe[1]["id"], fe[5]["id"]}
want_t = {fe[4]["id"]}
until(lambda: Ua.seen, 10, ok=lambda s: want_a <= s)
until(lambda: Ut.seen, 10, ok=lambda s: want_t <= s)
time.sleep(0.5)
check("filter authors + kinds: exactly the matching events", Ua.seen == want_a, (len(Ua.seen), len(want_a)))
check("filter #t: exactly the tagged event", Ut.seen == want_t, len(Ut.seen))
check("NIP-70 protected event never pushed", prot["id"] not in Ua.seen and prot["id"] not in Ut.seen)
check("skipped counted", metric(D, "mirror_skipped_total", Ut.url) >= 5)
D.stop()

# ---- 6. A <-> B loops --------------------------------------------------------
P = Relay("")
Q = Relay(FAST + f"mirror = {P.url} push\n")
P.stop(); P = Relay(FAST + f"mirror = {Q.url} push\n", db=P.db, port=P.port)
pe, qe = evs(k1, 30, "on P"), evs(k2, 30, "on Q")
publish(P, pe); publish(Q, qe)
allids = {e["id"] for e in pe + qe}
okp = until(lambda: ids_on(P), 15, ok=lambda s: allids <= s)
okq = until(lambda: ids_on(Q), 15, ok=lambda s: allids <= s)
check("push <-> push: both hold the union", allids <= okp and allids <= okq)
time.sleep(1.5)
s1 = (metric(P, "mirror_sent_total", Q.url), metric(Q, "mirror_sent_total", P.url))
time.sleep(1.5)
s2 = (metric(P, "mirror_sent_total", Q.url), metric(Q, "mirror_sent_total", P.url))
check("push <-> push: the echo stops (one duplicate per event, no growth)", s1 == s2 and sum(s2) <= 2 * len(allids), (s1, s2))
dupp = metric(P, "mirror_duplicate_total", Q.url) + metric(Q, "mirror_duplicate_total", P.url)
check("push <-> push: at most one echo per event", dupp <= len(allids), dupp)
P.stop(); Q.stop()
# both <-> both: what came from the peer (provenance) is not pushed back
R = Relay("")
S = Relay(FAST + f"mirror = {R.url} both\n")
R.stop(); R = Relay(FAST + f"mirror = {S.url} both\n", db=R.db, port=R.port)
re_, se = evs(k1, 30, "on R"), evs(k2, 30, "on S")
publish(R, re_)
time.sleep(1)
publish(S, se)
allb = {e["id"] for e in re_ + se}
check("both <-> both: union", allb <= until(lambda: ids_on(R), 15, ok=lambda s: allb <= s) and
      allb <= until(lambda: ids_on(S), 15, ok=lambda s: allb <= s))
# Skip counts rise when pull stored the event (from_relay). If the peer's
# push arrived first, it was stored as a normal client EVENT and the
# originator answers "duplicate:" instead; skipped_total can stay 0. The
# invariant is that the echo is bounded, not that one path always wins.
def both_stats():
    return (metric(R, "mirror_skipped_total", S.url) + metric(S, "mirror_skipped_total", R.url),
            metric(R, "mirror_duplicate_total", S.url) + metric(S, "mirror_duplicate_total", R.url),
            metric(R, "mirror_sent_total", S.url), metric(S, "mirror_sent_total", R.url))
until(lambda: both_stats()[0] > 0 or both_stats()[1] > 0, 15)
s1 = both_stats(); time.sleep(1.5); s2 = both_stats()
check("both <-> both: the echo stops", s1[2:4] == s2[2:4], (s1, s2))
check("both <-> both: events pulled from the peer are skipped, not echoed",
      s2[0] > 0 or s2[1] > 0, s2)
R.stop(); S.stop()

# ---- 7. AUTH-required upstream -----------------------------------------------
keyf = os.path.join(tempfile.mkdtemp(prefix="ngmir-"), "relay.key")
rk = Key()
open(keyf, "w").write(rk.sk.secret.hex() + "\n")
Uau = Upstream(); Uau.auth_required = True
E = Relay(FAST + f"relay_secret_key_file = {keyf}\nmirror = {Uau.url} push auth\n")
ae = evs(k1, 20, "authed")
publish(E, ae)
until(lambda: Uau.seen, 15, ok=lambda s: {e["id"] for e in ae} <= s)
check("AUTH-required upstream: authenticated with the relay key", rk.pk in Uau.authed, Uau.authed)
check("AUTH-required upstream: every event accepted", {e["id"] for e in ae} <= Uau.seen, len(Uau.seen))
E.stop()
Uno = Upstream(); Uno.auth_required = True
F = Relay(FAST + f"mirror = {Uno.url} push\n")
publish(F, evs(k1, 5, "no auth"))
time.sleep(1.5)
check("without auth: nothing accepted, the cursor holds", not Uno.seen and metric(F, "mirror_lag", Uno.url) >= 5,
      metric(F, "mirror_lag", Uno.url))
check("without auth: logged once with the fix", F.logtext().count("requires NIP-42 AUTH") == 1)
F.stop()

# ---- 8. large backlog: bounded window, bounded memory ------------------------
G = Relay(FAST)
big = [k1.ev("x" * 900 + str(i), 1, [], int(time.time()) - 30000 + i) for i in range(20000)]
nok = publish(G, big)
check("backlog stored", nok == len(big), nok)
G.stop()
Um = Upstream(); Um.verdict = lambda e: None                     # never answers: the window fills
G = Relay(FAST + f"mirror = {Um.url} push from=start\n", db=G.db)
n_sent = lambda: sum(1 for m in list(Um.msgs) if m and m[0] == "EVENT")
until(n_sent, 10, ok=lambda v: v >= 256)
time.sleep(1)
check("in flight capped at the window (256)", n_sent() == 256, n_sent())
rss0 = rss_kb(G)                                                 # started, history indexed, window full
Um.verdict = None
Um.drop()                                                        # reconnect: resend from the cursor
t0 = time.monotonic(); peak = rss0
while len(Um.seen) < len(big) and time.monotonic() - t0 < 120:
    peak = max(peak, rss_kb(G)); time.sleep(0.1)
dt = time.monotonic() - t0
check("backlog of 20000 x 1 KB caught up", len(Um.seen) == len(big), f"{len(Um.seen)} in {dt:.1f}s")
# TSan and ASan inflate RSS (shadow memory, quarantine). The window cap
# above already bounds what is in flight. A tight 24 MB bound is for a
# normal build; ASan was 25 MB here (139640 -> 165340 kB), TSan ~60 MB.
maps = open(f"/proc/{G.p.pid}/maps").read()
tsan = "libtsan" in maps or "libclang_rt.tsan" in maps
asan = "libasan" in maps or "libclang_rt.asan" in maps
bound = 128 * 1024 if tsan else 48 * 1024 if asan else 24 * 1024
tag = ", TSan" if tsan else ", ASan" if asan else ""
check("memory bounded during catch-up (+< %d MB RSS%s)" % (bound // 1024, tag),
      peak - rss0 < bound, f"rss {rss0} -> peak {peak} kB")
G.stop()

# ---- 9. a seq handed out again (replaceable update) --------------------------
Us = Upstream()
H = Relay(FAST + f"mirror = {Us.url} push\n")
t = int(time.time())
m1 = k2.ev("profile v1", 0, [], t - 10)
publish(H, [m1])
until(lambda: Us.seen, 10, ok=lambda s: m1["id"] in s)
db = sqlite3.connect(f"file:{H.db}?mode=ro", uri=True)
seq1 = db.execute("SELECT max(seq) FROM event").fetchone()[0]
m2 = k2.ev("profile v2", 0, [], t - 5)
publish(H, [m2])
seq2 = db.execute("SELECT max(seq) FROM event").fetchone()[0]; db.close()
print(f"  replaceable: newest seq {seq1} -> {seq2} (equal: the seq was handed out again)", flush=True)
until(lambda: Us.seen, 10, ok=lambda s: m2["id"] in s)
check("replaceable update (its old row the newest, its seq reused) still pushed", m2["id"] in Us.seen)
H.stop()

# ---- 10. pull lines ------------------------------------------------------------
t = int(time.time())
Up = Upstream([k1.ev("pull 1", 1, [], t - 100), k1.ev("pull 7", 7, [], t - 90), k2.ev("pull k2", 1, [], t - 80)])
I = Relay(FAST + f"mirror = {Up.url} pull {{\"kinds\":[1]}}\n")
want = {Up.events[0]["id"], Up.events[2]["id"]}
got = until(lambda: ids_on(I), 15, ok=lambda s: want <= s)
check("pull with a filter: the matching events arrive", want <= got and Up.events[1]["id"] not in got, len(got))
check("pull sends the line's filter", any(m[0] == "REQ" and m[2].get("kinds") == [1] for m in Up.reqs()))
I.stop()

# ---- 11. strfry as the upstream --------------------------------------------------
SF = os.environ.get("STRFRY", "/tmp/strfry/strfry")
if os.path.exists(SF):
    d = tempfile.mkdtemp(prefix="sfmir-"); os.makedirs(os.path.join(d, "db"))
    port = free_port()
    conf = open(os.path.join(os.path.dirname(SF), "strfry.conf")).read().replace('db = "./strfry-db/"', f'db = "{d}/db/"') \
        .replace("port = 7777", f"port = {port}").replace("nofiles = 524288", "nofiles = 0")
    open(os.path.join(d, "strfry.conf"), "w").write(conf)
    sp = subprocess.Popen([SF, "--config=" + os.path.join(d, "strfry.conf"), "relay"], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)
    try:
        until(lambda: subprocess.run(["bash", "-c", f"exec 3<>/dev/tcp/127.0.0.1/{port}"], capture_output=True).returncode == 0, 15)
        url = f"ws://127.0.0.1:{port}"
        J = Relay(FAST + f"mirror = {url} push\n")
        se_ = evs(k1, 40, "to strfry")
        publish(J, se_)
        class P_: port = 0
        pp = P_(); pp.port = port
        got = until(lambda: ids_on(pp), 15, ok=lambda s: {e["id"] for e in se_} <= s)
        check("real-time push to strfry", {e["id"] for e in se_} <= got, f"{len(got)}/40")
        J.stop()
    finally:
        sp.terminate(); sp.wait()
else:
    print("SKIP strfry upstream: no binary", flush=True)

# ---- 12. config errors -------------------------------------------------------------
def refused(conf):
    try: r = Relay(conf); r.stop(); return "started"
    except RuntimeError as e: return str(e).strip().splitlines()[-1]
# The relay always has a signing key now: main.c generates an optional placeholder
# nsec.key beside the config when none is set (XΞS t90u), so "no relay key" is
# unreachable through the binary and mirror ... auth starts with the placeholder.
msg = refused(f"mirror = {U.url} push auth\n")
check("auth with only the generated placeholder key: starts", msg == "started", msg[-200:])
msg = refused(f"mirror = {U.url} push\nmirror = {U.url} pull\n")
check("the same URL twice: refused", "listed twice" in msg, msg[-200:])
msg = refused(f"acquire = 1\nacquire_relays = {U.url}\nmirror = {U.url} both\n")
check("pull from an acquire upstream: refused", "also in acquire_relays" in msg, msg[-200:])
msg = refused(f"mirror = {U.url} push {{\"kinds\":[1],\"limit\":5}}\n")
check("limit in a mirror filter: refused", "do not apply" in msg, msg[-200:])
msg = refused("mirror = http://x push\n")
check("non-ws URL: refused", "started" not in msg, msg[-200:])

# ---- 13. SIGUSR2: the acquire thread stops, the cursor is flushed, no loss ----
# Distinct from §3 (SIGKILL, then a new process): this is the exec-in-place
# path (docs/DEPLOYMENT.md "Restart without dropping clients"). acquire_stop
# force-persists each settled push cursor as a writer job, the writer commits
# it before the database closes, and the new image resumes from that cursor.
Uz = Upstream()
Z = Relay(FAST + f"mirror = {Uz.url} push\n")
pid0 = Z.p.pid
nlisten = Z.logtext().count("listening on :")
batchz = evs(k1, 40, "usr2")
publish(Z, batchz)
wantz = {e["id"] for e in batchz}
until(lambda: Uz.seen, 15, ok=lambda s: wantz <= s)
until(lambda: metric(Z, "mirror_lag", Uz.url), 5, ok=lambda v: v == 0)
seen_before = set(Uz.seen)
n_ans = len(Uz.answers)
os.kill(Z.p.pid, signal.SIGUSR2)
until(lambda: Z.logtext().count("listening on :") > nlisten, 40)
log = Z.logtext()
check("USR2: same pid after the exec", Z.p.pid == pid0 and Z.p.poll() is None, (Z.p.pid, pid0, Z.p.poll()))
needle = "mirror: " + Uz.url + " cursor="
i_cur, i_exec = log.find(needle), log.find("restart: exec")
check("USR2: acquire_stop printed the push cursor before the exec",
      i_cur >= 0 and 0 <= i_cur < i_exec, log[max(0, i_cur):i_cur + 180] if i_cur >= 0 else log[-400:])
time.sleep(1.0)
extra = Uz.answers[n_ans:]
resent = [a for a in extra if a[0] in seen_before]
check("USR2 after lag=0: already-acked events are not resent (cursor was durable)", not resent, f"{len(resent)} resent of {len(seen_before)}")
con = sqlite3.connect(Z.db, timeout=5)
row = con.execute("SELECT fc.since_checkpoint, (SELECT max(seq) FROM event) FROM fetch_cursor fc "
                  "JOIN relay_source rs ON rs.relay_id = fc.relay_id "
                  "WHERE fc.stream_id = 'push' AND rs.canonical_url = ?", (Uz.url,)).fetchone()
con.close()
check("USR2: the push cursor in the database has caught up to the head seq",
      row and row[0] == row[1] and row[1] > 0, row)
after = evs(k2, 20, "after usr2")
publish(Z, after)
got = until(lambda: Uz.seen, 15, ok=lambda s: {e["id"] for e in after} <= s)
check("USR2: events published after the exec are mirrored", {e["id"] for e in after} <= got,
      f"{len({e['id'] for e in after} & got)}/20")
Z.stop(); Uz.stop()

# ---- DMs are never pushed (XΞS t93u: retrievable only by their participants) -----
Ud = Upstream()
Dr = Relay(FAST + "allow_kind4 = 1\n" + f"mirror = {Ud.url} push\n")
da, dx = Key(), Key()
wd = WS(Dr.port)
wd.publish(dx.ev("", 3, [["p", da.pk]]))
wd.auth(da, "ws://127.0.0.1:%d" % Dr.port)
note = da.ev("a public note", 1, [], int(time.time()))
dm4 = da.ev("cipher", 4, [["p", dx.pk]], int(time.time()))
wrap = Key().ev("wrap", 1059, [["p", dx.pk]], int(time.time()))
eph = Key().ev("wrap", 21059, [["p", dx.pk]], int(time.time()))
res = [wd.publish(e) for e in (note, dm4, wrap, eph)]
check("DM push: the note and the DMs are stored here", all(m and m[2] is True for m in res[:3]), res)
until(lambda: Ud.seen, 15, ok=lambda s: note["id"] in s)
until(lambda: metric(Dr, "mirror_lag", Ud.url), 5, ok=lambda v: v == 0)
time.sleep(0.5)
check("DM push: the note is mirrored", note["id"] in Ud.seen, len(Ud.seen))
check("DM push: kind 4 and the gift wraps are not", dm4["id"] not in Ud.seen and wrap["id"] not in Ud.seen, len(Ud.seen))
wd.close(); Dr.stop(); Ud.stop()

# ---- bans and the web of trust apply to what is pushed and what is pulled (XΞS t94u) ----
from ngtest import npub
O, X, Z, Wk, Sx = Key(), Key(), Key(), Key(), Key()   # owner, member who leaves the graph, banned member, member who stays, stranger
def follows(key, *pks, at=None): return key.ev("", 3, [["p", p] for p in pks], at or int(time.time()))
Bt = Relay("")
Bt.stop()                                            # the upstream is down while the events are stored: the push loop reads them later
At = Relay(FAST + "wot = on\nacquire = 0\nowner = %s\nwot_depth = 1\nban_file = bans.txt\nmirror = %s push\n" % (npub(O.pk), Bt.url))
w = WS(At.port)
t = int(time.time())
check("WoT push: the owner follows X, Z and W", w.publish(follows(O, X.pk, Z.pk, Wk.pk, at=t - 20))[2] is True)
time.sleep(2.0)
nx, nz, nw, no_ = X.ev("x note", 1, [], t - 10), Z.ev("z note", 1, [], t - 10), Wk.ev("w note", 1, [], t - 10), O.ev("o note", 1, [], t - 10)
res = [w.publish(e) for e in (nx, nz, nw, no_)]
check("WoT push: all four notes are stored while their authors are admitted", all(m and m[2] is True for m in res), res)
# then: the owner drops X, and Z is banned
check("WoT push: the owner drops X", w.publish(follows(O, Z.pk, Wk.pk, at=t - 5))[2] is True)
open(os.path.join(At.dir, "bans.txt"), "w").write(npub(Z.pk) + "\n")
os.kill(At.p.pid, signal.SIGHUP)
time.sleep(2.5)
Bt.start()
got = until(lambda: ids_on(Bt), 20, ok=lambda s: nw["id"] in s)
time.sleep(1.0)
got = ids_on(Bt)
check("WoT push: the member who stays and the owner are pushed", nw["id"] in got and no_["id"] in got, len(got))
check("WoT push: the author who left the web of trust is not", nx["id"] not in got, len(got))
check("WoT push: the banned author is not", nz["id"] not in got, len(got))
w.close(); At.stop(); Bt.stop()

# pull: the same admission applies to what an upstream supplies
t = int(time.time())
pw, ps, pz = Wk.ev("pulled w", 1, [], t - 30), Sx.ev("pulled stranger", 1, [], t - 30), Z.ev("pulled banned", 1, [], t - 30)
Upl = Upstream([pw, ps, pz])
Pl = Relay("wot = on\nacquire = 0\nowner = %s\nwot_depth = 1\nban_file = bans.txt\n" % npub(O.pk))
open(os.path.join(Pl.dir, "bans.txt"), "w").write(npub(Z.pk) + "\n")
w = WS(Pl.port); w.publish(follows(O, Wk.pk, Z.pk, at=t - 40)); w.close()
time.sleep(2.0)
Pl.stop()
open(Pl.conf, "a").write(FAST + "mirror = %s pull {\"kinds\":[1]}\n" % Upl.url)
Pl.start()
got = until(lambda: ids_on(Pl), 15, ok=lambda s: pw["id"] in s)
time.sleep(1.0)
got = ids_on(Pl)
check("WoT pull: the member's event is stored", pw["id"] in got, len(got))
check("WoT pull: a stranger's event is refused", ps["id"] not in got, len(got))
check("WoT pull: a banned author's event is refused", pz["id"] not in got, len(got))
Pl.stop(); Upl.stop()

for u in (U, U2, Ua, Ut, Uau, Uno, Um, Us, Up): u.stop()
sys.exit(summary())
