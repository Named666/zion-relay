#!/usr/bin/env python3
"""Zero-downtime restart (SIGUSR2, docs/DEPLOYMENT.md "Restart without
dropping clients"; docs/ARCHITECTURE.md "Restart handover").

The relay freezes its connections keeping its listening sockets open,
commits and closes the database, then execs the same binary in place (same
pid) with the listening sockets and every open connection in the
environment (live handover: tests/test_zdr_live.py covers TLS, partial
frames and unsent output).

A  publishers under load across three restarts: every OK'd event is in the
   database exactly once, a connect during the restarts is never refused,
   no WebSocket is closed (subscribers keep getting live events), one
   process holds the database at every sample, a second relay on the
   database is refused
B  SIGKILL at several points of the handover: the next start recovers,
   every OK'd event is present, the database checks out
C  a config the new image rejects: the relay keeps serving, nobody is dropped
D  startup-only setting applied by a restart; the loop count can change in
   both directions (fds are spread over the loops)
E  systemd-style socket activation (LISTEN_FDS): a client that connected
   before the relay existed is served, and restarts keep working
F  SIGTERM during the handover (a closing WebSocket holds the freeze)
   cancels the exec"""
import os, signal, socket, sqlite3, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, BIN, check, summary, until, wait_listen, relays


def listens(r):
    return r.logtext().count("listening on :")


def restart(r, timeout=40):
    n = listens(r)
    os.kill(r.p.pid, signal.SIGUSR2)
    return until(lambda: listens(r) > n, timeout, step=0.01)


def db_holders(path):
    """pids with the database file open (any fd)."""
    out = set()
    for pid in os.listdir("/proc"):
        if not pid.isdigit(): continue
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                try:
                    if os.readlink(f"/proc/{pid}/fd/{fd}") == path: out.add(int(pid)); break
                except OSError: pass
        except OSError: pass
    return out


def stored(r, ids):
    """How many of ids the relay answers for (REQ by id, 100 at a time)."""
    got = set()
    w = WS(r.port)
    ids = list(ids)
    for i in range(0, len(ids), 100):
        if i and i % 5000 == 0: w.close(); w = WS(r.port)     # 50 REQs per connection (REQ rate limit)
        evs, end = w.req(f"c{i}", {"ids": ids[i:i + 100]}, timeout=20)
        got |= {e["id"] for e in evs}
    w.close()
    return len(got)


class Load:
    """Publishers that reconnect and resend an unacknowledged event until OK."""
    def __init__(self, port_of, n=4):
        self.port_of, self.stop = port_of, threading.Event()
        self.acked, self.refused, self.cuts, self.closes = set(), 0, 0, []
        self.lock = threading.Lock()
        self.th = [threading.Thread(target=self.run, args=(i,), daemon=True) for i in range(n)]
        for t in self.th: t.start()

    def run(self, idx):
        k, i, ws = Key(), 0, None
        ev = None
        while not self.stop.is_set():
            try:
                if ws is None: ws = WS(self.port_of())
                if ev is None: ev = k.ev(f"zdr {idx} {i}", 1, [["t", "zdr"]], int(time.time()) - 5000 + i); i += 1
                m = ws.publish(ev, timeout=15)
                if m and m[0] == "OK" and m[2]:
                    with self.lock: self.acked.add(ev["id"])
                    ev = None
                elif m is None:
                    with self.lock: self.closes.append(ws.close_code)
                    ws.close(); ws = None; self.cut()
                else: ev = None
            except ConnectionRefusedError:
                with self.lock: self.refused += 1
                ws = None; time.sleep(0.01)
            except OSError:                      # reset or closed during the handshake (not yet upgraded)
                if ws: ws.close()
                ws = None; self.cut(); time.sleep(0.01)
            time.sleep(0.01)                     # connections are kept across restarts: pace them (rate limits, created_at window)
        if ws: ws.close()

    def cut(self):
        with self.lock: self.cuts += 1

    def finish(self):
        self.stop.set()
        for t in self.th: t.join(30)


# ------------------------------------------------------------------ A -----
r = Relay("io_threads = 2\n")
pid, dbp = r.p.pid, r.db
subs = []
for i in range(10):
    w = WS(r.port); w.req(f"s{i}", {"kinds": [1], "#t": ["zdr"]}); subs.append(w)
base_fds = len(os.listdir(f"/proc/{pid}/fd"))
holders, probe_bad, probe_max, probe_n = set(), [], [0.0], [0]
done = threading.Event()

def sampler():
    while not done.is_set():
        holders.update(db_holders(dbp)); time.sleep(0.005)

def prober():
    """A connect every few ms through the restarts: never refused, and answered once the new image serves."""
    while not done.is_set():
        t0 = time.monotonic()
        try:
            s = socket.create_connection(("127.0.0.1", r.port), timeout=10)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nAccept: application/nostr+json\r\nConnection: close\r\n\r\n")
            d = b""
            while True:
                x = s.recv(65536)
                if not x: break
                d += x
            s.close()
            if b"200" not in d.split(b"\r\n", 1)[0] and d: probe_bad.append(("status", d[:40]))
            if not d: probe_bad.append(("empty", 0))      # accepted but closed with no answer: a drop
        except ConnectionRefusedError as e: probe_bad.append(("refused", e))
        except OSError as e: probe_bad.append(("os", e))
        probe_max[0] = max(probe_max[0], time.monotonic() - t0); probe_n[0] += 1
        time.sleep(0.005)

ts = [threading.Thread(target=f, daemon=True) for f in (sampler, prober)]
for t in ts: t.start()
load = Load(lambda: r.port)
until(lambda: len(load.acked) > 200, 30)
codes = []
for rnd in range(3):
    before = len(load.acked)
    ok = restart(r)
    check(f"A restart {rnd + 1}: new image listens on the same port", ok and r.p.poll() is None and r.p.pid == pid, f"pid {r.p.pid}")
    if rnd == 0:
        got = [w.recv(10) for w in subs]
        check("A subscribers stay connected and keep getting live events", all(m and m[0] == "EVENT" for m in got) and
              all(not w.closed for w in subs), str([w.close_code for w in subs]))
    check(f"A restart {rnd + 1}: publishing resumes", until(lambda: len(load.acked) > before + 100, 30, step=0.05))
load.finish(); done.set()
for t in ts: t.join(5)
log = r.logtext()
check("A listening never refused (publishers)", load.refused == 0, f"refused={load.refused}")
check("A listening never refused / dropped (probe)", not probe_bad and probe_n[0] > 50, f"{probe_n[0]} probes, bad={probe_bad[:3]}")
check("A a connect in the gap is answered soon", probe_max[0] < 8, f"max {probe_max[0]:.2f}s")
check("A no upgraded socket was closed", not load.closes, f"{len(load.closes)} closes {set(load.closes)}")
check("A publishers were never cut", load.cuts == 0 and len(load.acked) > 300, f"cuts={load.cuts} acked={len(load.acked)}")
check("A the process holding the database is always the relay", holders <= {pid}, f"holders={holders}")
check("A 3 execs logged", log.count("restart: exec") == 3 and log.count("adopted") == 3, "")
check("A every OK'd event is stored", stored(r, load.acked) == len(load.acked), f"{len(load.acked)} acked")
second = subprocess.run([BIN, "--port", "0", "--db", dbp, "--config", r.conf], capture_output=True, text=True, timeout=60, cwd=r.dir)
check("A a second relay on the database is refused", second.returncode != 0 and "in use by another process" in second.stderr, second.stderr[-150:])
w = WS(r.port); m = w.publish(Key().ev("still serving")); w.close()
check("A the first relay serves after the refusal", m and m[0] == "OK" and m[2], str(m))
for w in subs: w.close()
until(lambda: len(os.listdir(f"/proc/{pid}/fd")) <= base_fds + 2, 15)
check("A no descriptor leak across restarts", len(os.listdir(f"/proc/{pid}/fd")) <= base_fds + 2, f"{base_fds} -> {len(os.listdir(f'/proc/{pid}/fd'))}")
n_ack = len(load.acked)
r.stop(signal.SIGTERM)
con = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True)
rows = con.execute("SELECT count(*), count(DISTINCT id) FROM event").fetchone(); con.close()
check("A the database holds each event exactly once", rows[0] == rows[1] and rows[0] >= n_ack, f"rows {rows}, acked {n_ack}")

# ------------------------------------------------------------------ B -----
r = Relay("io_threads = 2\n")
acked = set()
for rnd, delay in enumerate([0.0, 0.12, 0.2, 0.35, 0.6, 1.1, 1.6]):
    stop = threading.Event()
    def pub():
        k, i = Key(), 0
        try:
            w = WS(r.port)
            while not stop.is_set():
                ev = k.ev(f"kill {rnd} {i}", 1, [], int(time.time()) - 9000 + rnd * 1000 + i); i += 1
                m = w.publish(ev, timeout=5)
                if m is None: break
                if m[0] == "OK" and m[2]: acked.add(ev["id"])
        except OSError: pass
    t = threading.Thread(target=pub, daemon=True); t.start()
    time.sleep(0.4)
    os.kill(r.p.pid, signal.SIGUSR2)
    time.sleep(delay)
    r.p.kill(); r.p.wait(); stop.set(); t.join(20)
    r.log.close()
    r.start()                                           # same database: the lock died with the process
    n = stored(r, acked)
    check(f"B SIGKILL {delay:.2f}s into the handover: recovered, all {len(acked)} OK'd events present", n == len(acked), f"{n}")
r.stop(signal.SIGTERM)
chk = subprocess.run([BIN, "-database", r.db, "--check-db"], capture_output=True, text=True, timeout=120)
check("B --check-db after the kills", chk.returncode == 0 and "ok" in chk.stdout, chk.stdout.strip()[-100:])

# ------------------------------------------------------------------ C/D ---
r = Relay("io_threads = 2\n")
w = WS(r.port); w.req("x", {"kinds": [1]})
good = open(r.conf).read()
open(r.conf, "w").write(good + "bogus_key_zzz = 1\n")
n = listens(r); os.kill(r.p.pid, signal.SIGUSR2)
until(lambda: "restart: refused" in r.logtext(), 30)
m = w.publish(Key().ev("after refusal"))
check("C a config the new image rejects: restart refused", "restart: refused" in r.logtext() and listens(r) == n and r.p.poll() is None)
check("C ... the client stays connected and served", m and m[0] == "OK" and m[2] and w.close_code is None, str(m))
w.close()
open(r.conf, "w").write("wot = off\nio_threads = 3\n")
w = WS(r.port); w.req("x", {"kinds": [1]})
check("D 2 loops now", "io_loops=2" in r.logtext())
ok = restart(r)
check("D startup-only io_threads applied by a restart (2 -> 3 loops, fds spread)", ok and "io_loops=3" in r.logtext())
m = w.publish(Key().ev("after 2 -> 3 loops"))
check("D ... the client stays connected and served", m and m[0] == "OK" and m[2] and w.close_code is None, str(m))
w.close()
ws = [WS(r.port) for _ in range(12)]
good = [x.publish(Key().ev(f"spread {i}")) for i, x in enumerate(ws)]
check("D every inherited socket is served (12 connections)", all(g and g[0] == "OK" and g[2] for g in good))
for x in ws: x.close()
open(r.conf, "w").write("wot = off\nio_threads = 1\n")
ok = restart(r)
check("D 3 -> 1 loops: one loop serves all three sockets", ok and "io_loops=1" in r.logtext() and "adopted 3" in r.logtext())
ws = [WS(r.port) for _ in range(9)]
good = [x.publish(Key().ev(f"fold {i}")) for i, x in enumerate(ws)]
check("D ... and serves connections", all(g and g[0] == "OK" and g[2] for g in good))
for x in ws: x.close()
r.stop(signal.SIGTERM)

# ------------------------------------------------------------------ E -----
d = tempfile.mkdtemp(prefix="ngzdr-"); open(os.path.join(d, "r.conf"), "w").write("wot = off\nio_threads = 2\n")
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", 0)); ls.listen(64)
port = ls.getsockname()[1]
early = socket.create_connection(("127.0.0.1", port))        # connects before any relay exists: it queues in the kernel
logp = os.path.join(d, "relay.log"); lf = open(logp, "ab")
p = subprocess.Popen(["sh", "-c", f'exec 3<&{ls.fileno()}; LISTEN_PID=$$ LISTEN_FDS=1 exec "$0" "$@"', BIN, "--port", "0",
                      "--db", os.path.join(d, "t.sqlite"), "--config", os.path.join(d, "r.conf")],
                     cwd=d, stdout=lf, stderr=subprocess.STDOUT, pass_fds=(ls.fileno(),))
try:
    got = wait_listen(p, logp)
    check("E the relay serves the socket it was given (LISTEN_FDS)", got == port, f"{got} vs {port}")
    w = WS(port, sock=early)
    m = w.publish(Key().ev("queued before the relay started"))
    check("E a client that connected before the relay started is served", m and m[0] == "OK" and m[2], str(m))
    ls.close()                                                # the relay's copy keeps the port
    n = open(logp, "rb").read().count(b"listening on :")
    os.kill(p.pid, signal.SIGUSR2)
    until(lambda: open(logp, "rb").read().count(b"listening on :") > n, 40)
    m = w.publish(Key().ev("across the restart"))
    check("E restart of a socket-activated relay: the client stays connected, same port", m and m[0] == "OK" and m[2] and
          w.close_code is None and open(logp, "rb").read().count(b"listening on :") == n + 1, str(m))
    w2 = WS(port); m = w2.publish(Key().ev("after")); w2.close()
    check("E ... and served again", m and m[0] == "OK" and m[2], str(m))
finally:
    p.send_signal(signal.SIGTERM)
    try: p.wait(20)
    except subprocess.TimeoutExpired: p.kill(); p.wait()
    lf.close()

# ------------------------------------------------------------------ F -----
r = Relay("io_threads = 2\n")
w = WS(r.port); w.req("x", {"kinds": [1]})
w.s.sendall(bytes([0x88, 0x82]) + b"\0\0\0\0" + b"\x03\xe8")   # Close, then never closes TCP: closing, so the freeze waits its grace period
time.sleep(0.2)
n = listens(r); os.kill(r.p.pid, signal.SIGUSR2)
until(lambda: "restart: freezing" in r.logtext(), 30, step=0.002)
r.p.send_signal(signal.SIGTERM)
try: rc = r.p.wait(20)
except subprocess.TimeoutExpired: rc = None
txt = r.logtext()
check("F SIGTERM during the handover: the relay exits, no exec", rc == 0 and "restart: exec" not in txt and listens(r) == n, f"rc={rc}")
refused = False
try: socket.create_connection(("127.0.0.1", r.port), timeout=2).close()
except OSError: refused = True
check("F ... and the port is closed", refused)
w.close(); r.log.close()
sys.exit(summary())
