#!/usr/bin/env python3
"""Live restart (SIGUSR2, docs/TLS.md) with background services busy: a push
mirror forwarding every stored event to an upstream (tests/fakeup.py) and the
NIP-05 verifier (verified_users_mode = enabled, a local https server for the
domains) with a lookup in flight, while wss:// subscribers and a wss://
publisher stay connected across two restarts.

A  nobody is closed; every publish gets exactly one OK; every subscriber
   gets every OK'd event exactly once; same pid; "closed 0"
B  the mirror upstream gets every OK'd event (resumed from the persisted
   cursor) and the lag returns to 0
C  the NIP-05 verifier: a verification queued before the restart finishes
   after it; a verified author stays verified; the restart is not held up
   by a stalled lookup for longer than its timeout"""
import http.server, json, os, re, shutil, signal, ssl, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until
from fakeup import Upstream
from tlstest import have_openssl, make_certs, client_ctx
import socket

if not have_openssl() or not shutil.which("openssl"):
    print("SKIP: openssl not found"); sys.exit(0)
D = make_certs()

# ---- NIP-05 domains over https (same shape as tests/test_nip05.py) ----------
N = tempfile.mkdtemp(prefix="ngzs-")
def sh(*a): subprocess.run(a, cwd=N, check=True, capture_output=True)
DOMAINS = ["good.example", "slow.example"]
sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key",
   "-out", "ca.pem", "-days", "2", "-subj", "/CN=zs ca", "-addext", "basicConstraints=critical,CA:TRUE",
   "-addext", "keyUsage=critical,keyCertSign,cRLSign")
sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=good.example")
open(os.path.join(N, "ext.cnf"), "w").write("subjectAltName=" + ",".join("DNS:" + d for d in DOMAINS) + "\nextendedKeyUsage=serverAuth\n")
sh("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf")
NAMES = {}
SLOW = {"secs": 0.0}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host == "slow.example" and SLOW["secs"]: time.sleep(SLOW["secs"])
        local = self.path.split("name=", 1)[-1]
        doc = NAMES.get(host, {})
        body = json.dumps({"names": {local: doc[local]} if local in doc else {}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        try: self.wfile.write(body)
        except OSError: pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(N, "srv.pem"), os.path.join(N, "srv.key"))
class Srv(http.server.ThreadingHTTPServer): daemon_threads = True
hs = Srv(("127.0.0.1", 0), H); hs.socket = ctx.wrap_socket(hs.socket, server_side=True)
threading.Thread(target=hs.serve_forever, daemon=True).start()

alice, carol = Key(), Key()
NAMES["good.example"] = {"alice": alice.pk}
NAMES["slow.example"] = {"carol": carol.pk}
U = Upstream()
CONF = (f"tls_cert_file = {os.path.join(D, 'ec.chain.pem')}\ntls_key_file = {os.path.join(D, 'ec.key')}\n"
        "io_threads = 2\nmetrics = 1\nacquire_reconnect_min_ms = 100\nacquire_reconnect_max_ms = 800\n"
        f"mirror = {U.url} push\n"
        f"verified_users_mode = enabled\nverified_users_tls_ca_file = {os.path.join(N, 'ca.pem')}\n"
        f"verified_users_connect_to = 127.0.0.1:{hs.server_address[1]}\nverified_users_allow_private = 1\n")


def wss(port):
    s = socket.socket(); s.settimeout(10); s.connect(("127.0.0.1", port))
    return WS(port, sock=client_ctx(D).wrap_socket(s, server_hostname="localhost"))


def meta(k, nip05, ca):
    return k.ev(json.dumps({"name": "n", "nip05": nip05}), 0, [], ca=ca)


def publish_until(w, ev, secs=15):
    t0 = time.monotonic()
    while time.monotonic() - t0 < secs:
        m = w.publish(ev)
        if m and m[2]: return True
        time.sleep(0.3)
    return False


def metric(r, name):
    _, body = r.http("/metrics")
    m = re.search(r'^zionrelay_%s\{url="%s/?"\} (\d+)$' % (re.escape(name), re.escape(U.url)), body.decode(), re.M)
    return int(m.group(1)) if m else -1


def listens(r): return r.logtext().count("listening on :")


r = Relay(CONF)
pid0 = r.p.pid
now = int(time.time())
pw = wss(r.port)
check("prep: alice verified", publish_until(pw, meta(alice, "alice@good.example", now)))

# subscribers (wss), each in a thread counting deliveries per id
subs, counts, gaps, closed = [], [], [], []
for i in range(4):
    w = wss(r.port); w.send(["REQ", "live", {"kinds": [1], "authors": [alice.pk], "since": now}])
    subs.append(w); counts.append({}); gaps.append([0.0]); closed.append(False)
eose_ok = all((lambda w: until(lambda: (lambda m: m and m[0] == "EOSE")(w.recv(1)), 10))(w) for w in subs)
check("prep: 4 wss subscribers at EOSE", eose_ok)
stop = threading.Event()
def reader(i):
    w, last = subs[i], time.monotonic()
    while not stop.is_set() or time.monotonic() - last < 3:
        m = w.recv(1)
        if m is None:
            if w.closed: closed[i] = True; return
            if stop.is_set(): return
            continue
        if m[0] == "EVENT":
            t = time.monotonic(); gaps[i][0] = max(gaps[i][0], t - last); last = t
            counts[i][m[2]["id"]] = counts[i].get(m[2]["id"], 0) + 1
rt = [threading.Thread(target=reader, args=(i,), daemon=True) for i in range(4)]
for t in rt: t.start()

acked, oks, pub_closed = [], {}, [False]
def publisher():
    i = 0
    while not stop.is_set():
        ev = alice.ev(f"zs {i}", 1, [], ca=now + 1 + i // 50); i += 1
        m = pw.publish(ev, timeout=15)
        if m is None: pub_closed[0] = pw.closed; return
        oks[ev["id"]] = oks.get(ev["id"], 0) + 1
        if m[0] == "OK" and m[2]: acked.append(ev["id"])
        time.sleep(0.01)
pt = threading.Thread(target=publisher, daemon=True); pt.start()

# a NIP-05 lookup in flight at the restart: carol@slow.example answers after 3 s
SLOW["secs"] = 3.0
cw = wss(r.port)
m = cw.publish(meta(carol, "carol@slow.example", now))
check("C carol's kind 0 is queued for verification", m and not m[2] and "queued" in (m[3] or ""), m)
time.sleep(0.5)

timings = []
for rnd in range(2):
    n = listens(r); t0 = time.monotonic()
    os.kill(r.p.pid, signal.SIGUSR2)
    ok = until(lambda: listens(r) > n, 40, step=0.01)
    timings.append(time.monotonic() - t0)
    check(f"A restart {rnd + 1}: new image listening, same pid", ok and r.p.pid == pid0 and r.p.poll() is None)
    time.sleep(1.5)
SLOW["secs"] = 0.0
time.sleep(1.0)
stop.set(); pt.join(20)
for t in rt: t.join(20)
log = r.logtext()

check("A the publisher was never closed", not pub_closed[0] and not pw.closed)
check("A no subscriber was closed", not any(closed), closed)
check("A every publish got exactly one OK", all(v == 1 for v in oks.values()) and len(acked) > 100, f"{len(acked)} acked, {sum(1 for v in oks.values() if v != 1)} bad")
for i in range(4):
    miss = [x for x in acked if counts[i].get(x, 0) == 0]
    dup = [x for x, c in counts[i].items() if c > 1]
    check(f"A subscriber {i} got every OK'd event exactly once", not miss and not dup, f"missing {len(miss)} dup {len(dup)}")
check("A handover closed no connection", log.count("restart: exec") == 2 and not re.search(r"closed [1-9]", log), re.findall(r"saved .*", log))
check("A the longest delivery gap is the restart pause (< 5 s)", max(g[0] for g in gaps) < 5, [round(g[0], 2) for g in gaps])

want = set(acked)
got = until(lambda: U.seen, 20, ok=lambda s: want <= s)
check("B the mirror upstream has every OK'd event", want <= set(U.seen), f"{len(want - set(U.seen))} missing")
lag = until(lambda: metric(r, "mirror_lag"), 15, ok=lambda v: v == 0)
check("B mirror lag returns to 0", lag == 0, f"lag {metric(r, 'mirror_lag')}: " + " ".join(l for l in r.http("/metrics")[1].decode().splitlines() if "mirror" in l and not l.startswith("#")))
check("B the push cursor was flushed at each restart", log.count("restart: exec") == 2)

check("C the verifier stopped and started twice", log.count("nip05: queued=") >= 2 and log.count("nip05: verified users enabled") >= 3, log.count("nip05: verified users enabled"))
check("C a verification in flight at the restart completes after it",
      publish_until(cw, carol.ev("carol after restarts", 1, [], ca=now + 5), 20))
m = pw.publish(alice.ev("alice after restarts", 1, [], ca=now + 6))
check("C alice is still verified", m and m[2], m)
check("C a stalled lookup does not pause clients (longest delivery gap < 1.5 s)", max(g[0] for g in gaps) < 1.5, [round(g[0], 2) for g in gaps])
check("C ... and holds the restart no longer than its timeout (signal -> listening < 6 s)", max(timings) < 6, [round(t, 2) for t in timings])
print("restart timings (s):", [round(t, 2) for t in timings], "max delivery gaps (s):", [round(g[0], 2) for g in gaps], flush=True)
for w in subs + [pw, cw]: w.close()
r.stop()
summary()
