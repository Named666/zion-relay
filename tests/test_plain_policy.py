#!/usr/bin/env python3
"""Plain ws:// / http:// only from loopback (docs/TLS.md "Plain connections",
DEPLOYMENT "TLS"). The test dials the box's own non-loopback address, so the
relay sees a non-loopback TCP peer.

A  no certificate: loopback ws works; from the box's address a WebSocket
   upgrade, a plain GET (NIP-11) and junk all get 426 Upgrade Required (no
   101, no document) and a close; the startup line says loopback only
B  with a certificate: the same plain requests are refused from the box's
   address, loopback plain still works, wss and https work from that
   address, /metrics is 403 over https from it and 200 from loopback
C  plain_allow_from = the box's /24: its plain connections work again;
   loopback too; an unrelated range stays refused
D  a bad plain_allow_from entry stops startup"""
import os, socket, subprocess, sys, ssl
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, BIN, check, summary, until
from tlstest import have_openssl, make_certs, client_ctx


def own_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9)); ip = s.getsockname()[0]      # a route lookup; nothing is sent
    except OSError: return None
    finally: s.close()
    return None if ip.startswith("127.") else ip


IP = own_ip()
if not have_openssl() or not IP:
    print("SKIP: openssl or a non-loopback address not available"); sys.exit(0)
D = make_certs()
TLS = f"tls_cert_file = {os.path.join(D, 'ec.chain.pem')}\ntls_key_file = {os.path.join(D, 'ec.key')}\nmetrics = 1\n"


def raw(host, port, payload, tls=False, timeout=5):
    s = socket.create_connection((host, port), timeout=timeout)
    if tls: s = client_ctx(D).wrap_socket(s, server_hostname="localhost")
    s.sendall(payload); data = b""
    try:
        while True:
            x = s.recv(65536)
            if not x: break
            data += x
    except (OSError, ssl.SSLError): pass
    s.close()
    return data


UPGRADE = (b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
NIP11 = b"GET / HTTP/1.1\r\nHost: x\r\nAccept: application/nostr+json\r\n\r\n"
METRICS = b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"


def refused(host, port, payload):
    d = raw(host, port, payload)
    return d.startswith(b"HTTP/1.1 426 ") and b"wss://" in d and b"101" not in d.split(b"\r\n")[0] and b"nostr" not in d.split(b"\r\n\r\n", 1)[-1].lower().replace(b"wss://", b"")


def ws_ok(host, port):
    try:
        s = socket.create_connection((host, port), timeout=5)
        w = WS(port, sock=s)
        k = Key(); m = w.publish(k.ev("plain ok")); w.close()
        return bool(m and m[2])
    except Exception: return False


# ---- A: no certificate ---------------------------------------------------
r = Relay("metrics = 1\n")
check("A startup line: no certificate, loopback only, 426", "no certificate" in r.logtext() and "loopback only" in r.logtext() and "426" in r.logtext(), r.logtext()[-400:])
check("A loopback ws:// works", ws_ok("127.0.0.1", r.port))
check("A loopback http works (NIP-11)", b"200 OK" in raw("127.0.0.1", r.port, NIP11))
check("A a WebSocket upgrade from the box's address: 426, no 101", refused(IP, r.port, UPGRADE), raw(IP, r.port, UPGRADE)[:120])
check("A NIP-11 from the box's address: 426", refused(IP, r.port, NIP11))
check("A /metrics from the box's address: 426", refused(IP, r.port, METRICS))
d = raw(IP, r.port, b"\x16\x03\x01\x00\x05hello")
check("A a TLS ClientHello with no certificate configured: answered 426 and closed", d.startswith(b"HTTP/1.1 426 "), d[:60])
check("A the relay still serves loopback afterwards", ws_ok("127.0.0.1", r.port))
r.stop()

# ---- B: certificate -------------------------------------------------------
r = Relay(TLS)
check("B startup line names TLS and loopback-only plain", "serving wss:// and https://" in r.logtext() and "plain ws:// only from loopback" in r.logtext(), r.logtext()[-400:])
check("B plain upgrade from the box's address: 426", refused(IP, r.port, UPGRADE))
check("B plain NIP-11 from the box's address: 426", refused(IP, r.port, NIP11))
check("B loopback plain ws:// still works", ws_ok("127.0.0.1", r.port))
s = socket.create_connection((IP, r.port), timeout=5)
tw = WS(r.port, sock=client_ctx(D).wrap_socket(s, server_hostname="localhost"))
m = tw.publish(Key().ev("over wss from the box's address")); tw.close()
check("B wss:// works from the box's address", m and m[2], m)
d = raw(IP, r.port, NIP11, tls=True)
check("B https NIP-11 works from the box's address", b"200 OK" in d and b"supported_nips" in d, d[:80])
d = raw(IP, r.port, METRICS, tls=True)
check("B /metrics over https from the box's address: 403", d.startswith(b"HTTP/1.1 403 "), d[:60])
d = raw("127.0.0.1", r.port, METRICS)
check("B /metrics from loopback: 200", d.startswith(b"HTTP/1.1 200 ") and b"nostrogotho_" in d, d[:60])
d = raw("127.0.0.1", r.port, METRICS, tls=True)
check("B /metrics over https from loopback: 200", d.startswith(b"HTTP/1.1 200 "), d[:60])
r.stop()

# ---- C: plain_allow_from ---------------------------------------------------
net = ".".join(IP.split(".")[:3]) + ".0/24"
r = Relay(f"plain_allow_from = {net}\n")
check("C startup line mentions plain_allow_from", "plain_allow_from" in r.logtext(), r.logtext()[-300:])
check("C plain ws:// from an allowed range works", ws_ok(IP, r.port))
check("C loopback still works", ws_ok("127.0.0.1", r.port))
r.stop()
r = Relay("plain_allow_from = 203.0.113.0/24, 2001:db8::/32\n")
check("C an unrelated range does not admit the box's address", refused(IP, r.port, UPGRADE))
r.stop()

# ---- D: bad entry -----------------------------------------------------------
cfgp = os.path.join(D, "bad.conf"); open(cfgp, "w").write("wot = off\nplain_allow_from = not-an-address\n")
p = subprocess.run([BIN, "--port", "0", "--db", os.path.join(D, "x.sqlite"), "--config", cfgp], capture_output=True, text=True, timeout=30)
check("D a bad plain_allow_from entry stops startup", p.returncode != 0 and "plain_allow_from" in p.stdout + p.stderr, (p.returncode, (p.stdout + p.stderr)[-200:]))
summary()
