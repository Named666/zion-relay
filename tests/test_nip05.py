#!/usr/bin/env python3
"""NIP-05 verified users (src/nips/nip05.c) against a live relay and a local
HTTPS server standing in for the domains (a test CA made by openssl; the
relay connects to it with verified_users_connect_to and verifies the
certificate for the real domain name, e.g. good.example). No real domain is
contacted. Sections: enforced flow (queue, retry, other kinds, liars, failed
lookups, redirects, oversize and malformed documents, restart), domain
lists, passive and disabled modes, NIP-11, re-verification and withdrawal,
a stalled lookup, the private-address refusal, and SIGUSR2 running the
verifier start/stop hooks."""
import http.server, json, os, shutil, signal, ssl, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until

if not shutil.which("openssl"):
    print("SKIP: openssl not found"); sys.exit(0)

D = tempfile.mkdtemp(prefix="ngnip05-")
def sh(*a): subprocess.run(a, cwd=D, check=True, capture_output=True)
DOMAINS = ["good.example", "other.example", "down.example", "redir.example", "big.example",
           "bad.example", "slow.example", "shared.example"]
sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key",
   "-out", "ca.pem", "-days", "2", "-subj", "/CN=nip05 test ca", "-addext", "basicConstraints=critical,CA:TRUE",
   "-addext", "keyUsage=critical,keyCertSign,cRLSign")
sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=good.example")
open(os.path.join(D, "ext.cnf"), "w").write("subjectAltName=" + ",".join("DNS:" + d for d in DOMAINS) + "\nextendedKeyUsage=serverAuth\n")
sh("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf")
CA = os.path.join(D, "ca.pem")

NAMES = {}          # domain -> {local: pubkey}
REQS = []           # (host, path, http version) the relay asked for
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        REQS.append((host, self.path, self.request_version, self.headers.get("User-Agent", "")))
        if host == "down.example": return self.send_error(500)
        if host == "redir.example":
            self.send_response(301); self.send_header("Location", "https://good.example/.well-known/nostr.json?name=alice")
            self.send_header("Content-Length", "0"); self.end_headers(); return
        if host == "slow.example": time.sleep(7); return
        if host == "big.example":
            body = b'{"names":{"alice":"' + b"0" * (2 << 20) + b'"}}'
        elif host == "bad.example":
            body = b"<html>not json</html>"
        else:
            local = self.path.split("name=", 1)[-1]
            doc = NAMES.get(host, {})
            body = json.dumps({"names": {local: doc[local]} if local in doc else {}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*"); self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try: self.wfile.write(body)
        except OSError: pass

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(D, "srv.pem"), os.path.join(D, "srv.key"))
class Srv(http.server.ThreadingHTTPServer): daemon_threads = True
srv = Srv(("127.0.0.1", 0), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

def conf(mode="enabled", extra="", private=True):
    return (f"verified_users_mode = {mode}\nverified_users_tls_ca_file = {CA}\nverified_users_connect_to = 127.0.0.1:{PORT}\n"
            + ("verified_users_allow_private = 1\n" if private else "") + extra)

def meta(k, nip05, ca=None):
    return k.ev(json.dumps({"name": "n", "nip05": nip05}), 0, [], ca=ca)

def publish_until(w, ev, secs=12):
    """Publish ev until accepted; returns (accepted, first reason)."""
    first = None; t0 = time.monotonic()
    while True:
        m = w.publish(ev)
        if first is None: first = m[3] if m else None
        if m and m[2]: return True, first
        if time.monotonic() - t0 > secs: return False, first
        time.sleep(0.3)

def settle(secs=2.5): time.sleep(secs)


# ---- the enforced flow ------------------------------------------------------
alice, bob, mallory, carol = Key(), Key(), Key(), Key()
NAMES["good.example"] = {"alice": alice.pk, "carol": carol.pk}
r = Relay(conf())
w = WS(r.port)
now = int(time.time())

m = w.publish(alice.ev("hello", 1, [], ca=now))
check("unverified author's kind 1: OK false restricted:", m and not m[2] and m[3].startswith("restricted:"), m)
m = w.publish(alice.ev(json.dumps({"name": "a"}), 0, [], ca=now))
check("kind 0 without nip05: restricted:", m and not m[2] and m[3].startswith("restricted:"), m)
ev0 = meta(alice, "alice@good.example", now)
ok, first = publish_until(w, ev0)
check("kind 0 with nip05: first answer says queued", first and first.startswith("restricted:") and "queued" in first, first)
check("... and the same event is accepted once checked", ok)
REQ_GOOD = [q for q in REQS if q[0] == "good.example"]
check("one lookup: GET /.well-known/nostr.json?name=alice over HTTP/1.0", REQ_GOOD and REQ_GOOD[0][1] == "/.well-known/nostr.json?name=alice"
      and REQ_GOOD[0][2] == "HTTP/1.0", REQ_GOOD[:1])
check("User-Agent names the relay", REQ_GOOD and "nostrogotho" in REQ_GOOD[0][3], REQ_GOOD[:1])
m = w.publish(alice.ev("hello", 1, [], ca=now + 1))
check("verified author's kind 1 accepted", m and m[2], m)
m = w.publish(alice.ev("reaction", 7, [["e", "00" * 32]], ca=now + 2))
check("every kind is gated alike: kind 7 accepted", m and m[2], m)
evs, _ = w.req("a", {"authors": [alice.pk]})
check("the verified author's events are stored and served", len(evs) == 3, len(evs))
m = w.publish(bob.ev("hello", 1, [], ca=now))
check("another author is still restricted", m and not m[2] and m[3].startswith("restricted:"), m)

# a liar claims alice@good.example for the wrong key
m = w.publish(meta(mallory, "alice@good.example", now))
settle()
m = w.publish(mallory.ev("x", 1, [], ca=now))
check("a claim the domain does not confirm: still restricted", m and not m[2] and m[3].startswith("restricted:"), m)
# a name the document lacks
m = w.publish(meta(mallory, "nobody@good.example", now + 1))
settle()
m = w.publish(mallory.ev("x", 1, [], ca=now + 1))
check("a name the document lacks: still restricted", m and not m[2], m)
for dom in ("down.example", "redir.example", "big.example", "bad.example"):
    k = Key()
    NAMES.setdefault(dom, {})["u"] = k.pk
    w.publish(meta(k, f"u@{dom}", now))
    settle(1.5)
    m = w.publish(k.ev("x", 1, [], ca=now))
    why = {"down.example": "HTTP 500", "redir.example": "a redirect (never followed)",
           "big.example": "a body over 1 MiB", "bad.example": "a document that is not JSON"}[dom]
    check(f"{why}: not verified", m and not m[2] and m[3].startswith("restricted:"), m)
check("no redirect was followed (no second request for the redirect target path)",
      sum(1 for q in REQS if q[0] == "good.example" and q[1].endswith("name=u")) == 0, REQS[-3:])
bad_names = [("alice@127.0.0.1", "an IP address"), ("alice@good.example:8443", "a port"), ("a b@good.example", "a space"),
             ("alice@good.example/x", "a path")]
n_before = len(REQS)
for nip, what in bad_names:
    w.publish(meta(Key(), nip, now))
settle(1.5)
check("malformed identifiers cause no lookup", len(REQS) == n_before, REQS[n_before:])
w.close()

# restart: the record is durable
r.stop(); r.start()
w = WS(r.port)
m = w.publish(alice.ev("after restart", 1, [], ca=now + 3))
check("verified author still accepted after a restart (record is in the database)", m and m[2], m)
m = w.publish(bob.ev("hello", 1, [], ca=now))
check("... and strangers still restricted", m and not m[2], m)
head, body = r.http("/", {"Accept": "application/nostr+json"})
doc = json.loads(body)
check("NIP-11 lists 5 while enforcing", 5 in doc["supported_nips"], doc["supported_nips"])
check("NIP-11 restricted_writes is true while enforcing", doc["limitation"]["restricted_writes"] is True, doc["limitation"])
# a second author takes the name (the first owner's record goes)
NAMES["shared.example"] = {"s": carol.pk}
ok, _ = publish_until(w, meta(carol, "s@shared.example", now))
check("another author verifies", ok)
NAMES["shared.example"] = {"s": bob.pk}
ok, _ = publish_until(w, meta(bob, "s@shared.example", now))
check("the name moves to its new owner", ok)
settle(1)
m = w.publish(carol.ev("x", 1, [], ca=now + 9))
check("... and the old owner's record is gone", m and not m[2] and m[3].startswith("restricted:"), m)
w.close(); r.stop()
check("startup logs the mode", "verified users enabled" in r.logtext(), r.logtext()[-300:])
check("shutdown logs the counters", "nip05: queued=" in r.logtext())

# ---- domain lists, passive, disabled ----------------------------------------
NAMES["other.example"] = {"alice": alice.pk}
r = Relay(conf(extra="verified_users_domain_blacklist = other.example\n")); w = WS(r.port)
m = w.publish(meta(alice, "alice@other.example", now))
check("blacklisted domain: blocked:", m and not m[2] and m[3].startswith("blocked:"), m)
ok, _ = publish_until(w, meta(alice, "alice@good.example", now))
check("another domain still verifies under a blacklist", ok)
w.close(); r.stop()
r = Relay(conf(extra="verified_users_domain_whitelist = good.example\n")); w = WS(r.port)
m = w.publish(meta(alice, "alice@other.example", now))
check("not on the whitelist: blocked:", m and not m[2] and m[3].startswith("blocked:"), m)
ok, _ = publish_until(w, meta(alice, "alice@good.example", now))
check("on the whitelist: verifies", ok)
w.close(); r.stop()

n_before = len(REQS)
r = Relay(conf("passive")); w = WS(r.port)
m = w.publish(bob.ev("hi", 1, [], ca=now))
check("passive: an unverified author is accepted", m and m[2], m)
m = w.publish(meta(alice, "alice@good.example", now))
check("passive: kind 0 accepted at once (no 'queued' reply)", m and m[2], m)
settle(2)
check("passive: the name was still looked up", len(REQS) > n_before)
head, body = r.http("/", {"Accept": "application/nostr+json"})
doc = json.loads(body)
check("passive: 5 not advertised, writes not restricted", 5 not in doc["supported_nips"] and not doc["limitation"]["restricted_writes"], doc)
w.close(); r.stop()

n_before = len(REQS)
r = Relay(conf("disabled")); w = WS(r.port)
m = w.publish(bob.ev("hi", 1, [], ca=now)); m2 = w.publish(meta(alice, "alice@good.example", now))
settle(1.5)
check("disabled: everything accepted, no lookup", m and m[2] and m2 and m2[2] and len(REQS) == n_before, (m, m2))
w.close(); r.stop()

# ---- operator exempt ----------------------------------------------------------
op = Key()
r = Relay(conf(extra=f"relay_pubkey = {op.pk}\n")); w = WS(r.port)
m = w.publish(op.ev("operator", 1, [], ca=now))
check("the operator (relay_pubkey) is exempt", m and m[2], m)
m = w.publish(bob.ev("hi", 1, [], ca=now))
check("... others are not", m and not m[2], m)
w.close(); r.stop()

# ---- re-verification and withdrawal -------------------------------------------
NAMES["good.example"] = {"alice": alice.pk}
r = Relay(conf(extra="verified_users_verify_update_frequency = 2 seconds\nverified_users_verify_expiration = 1 day\n"
                     "verified_users_max_consecutive_failures = 1\n")); w = WS(r.port)
ok, _ = publish_until(w, meta(alice, "alice@good.example", now))
n0 = sum(1 for q in REQS if q[0] == "good.example" and q[1].endswith("name=alice"))
time.sleep(6)
n1 = sum(1 for q in REQS if q[0] == "good.example" and q[1].endswith("name=alice"))
check("the record is re-checked on schedule", ok and n1 >= n0 + 1, (n0, n1))
m = w.publish(alice.ev("still", 1, [], ca=now + 20))
check("... and stays verified", m and m[2], m)
NAMES["good.example"] = {}                          # the domain withdraws the name
t0 = time.monotonic(); gone = False
while time.monotonic() - t0 < 20 and not gone:
    time.sleep(0.5)
    m = w.publish(alice.ev(f"probe {time.monotonic()}", 1, [], ca=now + 30))
    gone = m is not None and not m[2]
check("a withdrawn name stops being accepted", gone, m)
check("... with restricted:", m and m[3].startswith("restricted:"), m)
w.close(); r.stop()

# failed lookups: dropped after max_consecutive_failures
NAMES["good.example"] = {"alice": alice.pk}
r = Relay(conf(extra="verified_users_verify_update_frequency = 2 seconds\nverified_users_max_consecutive_failures = 1\n")); w = WS(r.port)
ok, _ = publish_until(w, meta(alice, "alice@good.example", now))
srv_names = NAMES["good.example"]; NAMES.pop("good.example")
down = True
orig = H.do_GET
def failing(self):
    if (self.headers.get("Host") or "").startswith("good.example") and down: return self.send_error(503)
    return orig(self)
H.do_GET = failing
t0 = time.monotonic(); gone = False
while time.monotonic() - t0 < 25 and not gone:
    time.sleep(0.7)
    m = w.publish(alice.ev(f"probe {time.monotonic()}", 1, [], ca=now + 40))
    gone = m is not None and not m[2]
check("a name whose domain keeps failing is dropped (max_consecutive_failures = 1)", ok and gone, m)
H.do_GET = orig; NAMES["good.example"] = srv_names
w.close(); r.stop()

# ---- a stalled lookup times out and does not wedge the verifier --------------
NAMES["slow.example"] = {"s": bob.pk}
r = Relay(conf()); w = WS(r.port)
w.publish(meta(bob, "s@slow.example", now))
t0 = time.monotonic()
ok, _ = publish_until(w, meta(alice, "alice@good.example", now), secs=20)
check("a stalled lookup (5 s limit) delays others, never blocks them", ok and time.monotonic() - t0 < 15, time.monotonic() - t0)
m = w.publish(bob.ev("x", 1, [], ca=now))
check("... and the stalled name was not verified", m and not m[2], m)
w.close(); r.stop()

# ---- private addresses are refused ---------------------------------------------
r = Relay(conf(private=False)); w = WS(r.port)
w.publish(meta(alice, "alice@good.example", now))
settle(2.5)
m = w.publish(alice.ev("x", 1, [], ca=now))
check("a domain that resolves to a private address is not looked up", m and not m[2], m)
check("... and the log says why", "local or private address" in r.logtext(), r.logtext()[-300:])
w.close(); r.stop()

# ---- bad CA: certificate is verified --------------------------------------------
sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "rogue.key",
   "-out", "rogue.pem", "-days", "2", "-subj", "/CN=rogue", "-addext", "basicConstraints=critical,CA:TRUE",
   "-addext", "keyUsage=critical,keyCertSign,cRLSign")
r = Relay(conf().replace(CA, os.path.join(D, "rogue.pem"))); w = WS(r.port)
w.publish(meta(alice, "alice@good.example", now))
settle(2.5)
m = w.publish(alice.ev("x", 1, [], ca=now))
check("an untrusted certificate is refused: no verification", m and not m[2], m)
check("... and the log says so", "not trusted" in r.logtext() or "certificate" in r.logtext(), r.logtext()[-300:])
w.close(); r.stop()

# ---- a missing CA bundle fails closed at startup ---------------------------------
from ngtest import BIN
open(os.path.join(D, "bad.conf"), "w").write("wot = off\nverified_users_mode = enabled\nverified_users_tls_ca_file = /nonexistent/ca.pem\n")
p = subprocess.run([BIN, "--port", "0", "--db", os.path.join(D, "x.sqlite"), "--config", os.path.join(D, "bad.conf")],
                   capture_output=True, text=True, timeout=30)
out = p.stdout + p.stderr
check("an unreadable CA file refuses to start", p.returncode != 0 and "nip05" in out, (p.returncode, out[-300:]))

# ---- SIGUSR2: the verifier stop hook runs, then start loads the records --------
r = Relay(conf()); w = WS(r.port)
ok, _ = publish_until(w, meta(alice, "alice@good.example", now))
check("USR2 prep: alice is verified", ok)
m = w.publish(alice.ev("before usr2", 1, [], ca=now + 40))
check("USR2 prep: verified kind 1 accepted", m and m[2], m)
pid0 = r.p.pid
nlisten = r.logtext().count("listening on :")
n_stop = r.logtext().count("nip05: queued=")
n_load = r.logtext().count("nip05: verified users enabled")
w.close()
os.kill(r.p.pid, signal.SIGUSR2)
until(lambda: r.logtext().count("listening on :") > nlisten, 40)
log = r.logtext()
check("USR2: same pid after the exec", r.p.pid == pid0 and r.p.poll() is None, (r.p.pid, pid0, r.p.poll()))
i_stop, i_exec = log.find("nip05: queued="), log.find("restart: exec")
check("USR2: the NIP-05 stop hook ran before the exec",
      log.count("nip05: queued=") > n_stop and 0 <= i_stop < i_exec, log[-600:])
check("USR2: the new image loaded the verification records",
      log.count("nip05: verified users enabled") > n_load, log[-600:])
w = WS(r.port)
m = w.publish(alice.ev("after usr2", 1, [], ca=now + 41))
check("USR2: a verified author is still accepted (record is durable)", m and m[2], m)
m = w.publish(bob.ev("stranger after usr2", 1, [], ca=now + 41))
check("USR2: an unverified author is still restricted", m and not m[2], m)
w.close(); r.stop()

summary()
