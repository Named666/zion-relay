#!/usr/bin/env python3
"""Acquirer TLS (wss:// upstreams on the vendored BearSSL): a local TLS
upstream (Python ssl) with a test CA made by openssl. Checks: a verified
handshake (CA file, SNI name) acquires every event, including messages much
larger than one TLS record; reconnect after the upstream drops the
connection; refusal of an unknown issuer (rogue CA, and the system bundle),
of a name mismatch, and of a wss:// IP literal at startup; the insecure
test opt-out accepts both; the per-connection TLS bytes are logged."""
import os, re, shutil, ssl, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, npub, summary, until
from fakeup import Upstream

if not shutil.which("openssl"):
    print("SKIP: openssl not found"); sys.exit(0)

D = tempfile.mkdtemp(prefix="ngtls-")
def sh(*a): subprocess.run(a, cwd=D, check=True, capture_output=True)

def make_ca(name):
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
       "-keyout", f"{name}.key", "-out", f"{name}.pem", "-days", "2", "-subj", f"/CN={name}",
       "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")

make_ca("ca"); make_ca("rogue")
# server certificate for DNS:localhost, RSA (exercises the RSA path; the CA is EC)
sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=localhost")
open(os.path.join(D, "ext.cnf"), "w").write("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n"
                                            "keyUsage=critical,digitalSignature,keyEncipherment\n")
sh("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
   "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf")
open(os.path.join(D, "chain.pem"), "w").write(open(os.path.join(D, "srv.pem")).read())

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(D, "chain.pem"), os.path.join(D, "srv.key"))

k = Key(); now = int(time.time())
small = [k.ev(f"tls {i}", 1, [], now - 1000 + i) for i in range(300)]
big = [k.ev("B" * (60000 + i), 1, [], now - 500 + i) for i in range(5)]   # ~4 TLS records each
events = small + big
up = Upstream(events, tls=ctx)
relay_key = Key()
up.info = {"self": npub(relay_key.pk), "pubkey": k.pk}

def count(relay):
    c = WS(relay.port); _, term = c.req("n", {}, verb="COUNT", timeout=10); c.close()
    return term[2]["count"] if term and term[0] == "COUNT" else -1

def converge(relay, want, secs=30):
    t0 = time.monotonic(); n = -1
    while time.monotonic() - t0 < secs:
        n = count(relay)
        if n >= want: return n
        time.sleep(0.3)
    return n

base = "acquire = 1\nacquire_firehose = 1\nacquire_fetch_misses = 0\nacquire_nip11 = 1\nacquire_reconnect_min_ms = 100\nacquire_reconnect_max_ms = 500\nmax_message_length = 256K\n"
ca = os.path.join(D, "ca.pem"); rogue = os.path.join(D, "rogue.pem")

r = Relay(base + f"acquire_relays = {up.url}\nacquire_tls_ca_file = {ca}\n")
dict_path = Path(r.dir) / "storage" / "known_participants.dict"
check("dictionary normalizes a verified relay's self npub to lowercase hex",
      until(lambda: dict_path.exists() and dict_path.read_text() == f"{relay_key.pk}:{up.url}\n"))
n = converge(r, len(events))
check("verified wss:// upstream: every event acquired", n == len(events), f"{n}/{len(events)}")
c = WS(r.port); evs, _ = c.req("b", {"ids": [e["id"] for e in big]}, timeout=10); c.close()
check("messages larger than a TLS record arrive intact", sorted(e["content"] for e in evs) == sorted(e["content"] for e in big), len(evs))
log = r.logtext()
m = re.search(r"TLS \(BearSSL\) (\d+) bytes per wss:// connection \(\+(\d+) during its handshake\)", log)
check("TLS bytes per connection logged", m is not None, log[-400:])
if m: print(f"   TLS bytes per connection: {m.group(1)} (+{m.group(2)} during the handshake)")
check("X.509 context not kept after the handshake (< 21000 B per open connection)", m and int(m.group(1)) < 21000,
      m and m.groups())
check("trust anchors loaded from the configured CA file", "1 trust anchors from " + ca in log, log[-400:])
check("the upstream saw our REQs over TLS", len(up.reqs()) >= 1 and not up.tls_errors, (len(up.reqs()), up.tls_errors))
# reconnect: the upstream drops the TLS connection, a new event is published
conns0 = up.conns
late = k.ev("after drop", 1, [], int(time.time()))
up.events.append(late); up.drop()
n = converge(r, len(events) + 1)
check("reconnected after the upstream dropped the connection", n == len(events) + 1 and up.conns > conns0, (n, up.conns))
r.stop()
check("clean shutdown (stats line)", "acquire: events=" in r.logtext())
kept = f"{relay_key.pk}:wss://retained.example"
with dict_path.open("a", encoding="utf-8") as append:
    append.write(f"{kept}\n{relay_key.pk}:{up.url}\n")
replacement = Key()
up.info = {"self": "ff" * 32, "pubkey": replacement.pk.upper()}
r.start()
check("a new key for the endpoint replaces old lines without dropping other endpoints",
      until(lambda: sorted(dict_path.read_text().splitlines()) == sorted([kept, f"{replacement.pk}:{up.url}"])))
r.stop()

def refused(conf, why, label):
    errs0 = len(up.tls_errors); conns0 = up.conns
    rr = Relay(base + conf)
    time.sleep(2)
    n = count(rr); rr.stop(); log = rr.logtext()
    check(label, n == 0 and why in log and up.conns > conns0, (n, log[-300:]))
    return log

refused(f"acquire_relays = {up.url}\nacquire_tls_ca_file = {rogue}\n", "certificate not trusted",
        "unknown issuer (another CA) -> handshake refused, nothing acquired")
log = refused(f"acquire_relays = {up.url}\n", "certificate not trusted",
              "default (system bundle) does not trust the test CA")
check("default CA bundle found and loaded", re.search(r"\d+ trust anchors from /etc/", log) is not None, log[-300:])
refused(f"acquire_relays = wss://ip6-localhost:{up.port}\nacquire_tls_ca_file = {ca}\n",
        "does not match the host name", "name mismatch (cert for localhost, dialed ip6-localhost) -> refused")
try:
    x = Relay(base + f"acquire_relays = wss://[::1]:{up.port}\nacquire_tls_ca_file = {ca}\n"); x.stop(); msg = "started"
except RuntimeError as e:
    msg = str(e)
check("wss:// IP literal refused at startup without insecure", "cannot be verified" in msg, msg[-200:])
try:
    x = Relay(base + f"acquire_relays = {up.url}\nacquire_tls_ca_file = {os.path.join(D, 'ext.cnf')}\n"); x.stop(); msg = "started"
except RuntimeError as e:
    msg = str(e)
check("a CA file without certificates refuses to start", "no usable certificate" in msg, msg[-200:])

# insecure (tests only): an IP literal and a mismatched name both connect
for url in (f"wss://[::1]:{up.port}", f"wss://ip6-localhost:{up.port}"):
    r = Relay(base + f"acquire_relays = {url}\nacquire_tls_insecure = 1\n")
    n = converge(r, len(up.events))
    r.stop()
    check(f"acquire_tls_insecure = 1 accepts {url.split('//')[1].rsplit(':', 1)[0]}", n == len(up.events)
          and "NOT verified" in r.logtext(), n)
    check("an insecure acquisition session does not update the participant dictionary",
          not (Path(r.dir) / "storage" / "known_participants.dict").exists())

up.stop()
shutil.rmtree(D, ignore_errors=True)
sys.exit(summary())
