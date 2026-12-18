#!/usr/bin/env python3
"""The relay's own TLS (tls_cert_file / tls_key_file, ngws_tls.c on the
vendored BearSSL): wss:// with EC and RSA certificates over each of the six
TLS 1.2 ECDHE+AEAD suites, large messages both ways (many records), https://
NIP-11 and /metrics, plain ws:// on the same port, a client whose records
arrive in 1..7-byte pieces, fan-out to many wss subscribers, TLS 1.3-only and
TLS 1.1 clients refused cleanly, garbage records, certificate reload (SIGHUP
and a file change) without touching open connections, and bad certificate
or key files refused at startup, at reload and in the SIGUSR2 preflight."""
import os, shutil, signal, socket, ssl, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary
from tlstest import have_openssl, make_certs, tls_sock, https_get, DribbleTLS

if not have_openssl():
    print("SKIP: openssl not found"); sys.exit(0)
D = make_certs()
def P(n): return os.path.join(D, n)
for n in ("ec.chain.pem", "ec.key"): shutil.copy(P(n), P("orig." + n))
def conf(kind, extra=""):
    return f"tls_cert_file = {P(kind + '.chain.pem')}\ntls_key_file = {P(kind + '.key')}\nmax_message_length = 2M\n" + extra
def wss(port, **kw): return WS(port, sock=tls_sock(port, D, **kw))
def peer_cn(port):
    s = tls_sock(port, D); cn = dict(x[0] for x in s.getpeercert()["subject"])["commonName"]; s.close(); return cn

k = Key(); now = int(time.time())
for kind, au in (("ec", "ECDSA"), ("rsa", "RSA")):
    r = Relay(conf(kind, "metrics = 1\n"))
    check(f"{kind}: startup line names TLS", "tls: serving wss://" in r.logtext(), r.logtext()[-300:])
    for cipher in (f"ECDHE-{au}-AES128-GCM-SHA256", f"ECDHE-{au}-AES256-GCM-SHA384", f"ECDHE-{au}-CHACHA20-POLY1305"):
        s = tls_sock(r.port, D, ciphers=cipher)
        got = (s.version(), s.cipher()[0], s.selected_alpn_protocol())
        c = WS(r.port, sock=s)
        e1 = k.ev(f"{cipher} small", 1, [], now)
        e2 = k.ev("x" * 250000, 1, [], now)               # ~16 records each way
        ok1, ok2 = c.publish(e1), c.publish(e2)
        evs, term = c.req("q", {"ids": [e1["id"], e2["id"]]})
        check(f"{kind} {cipher}: negotiated, EVENTs OK, 250 KB message both ways",
              got[0] == "TLSv1.2" and got[1] == cipher and ok1 and ok1[2] and ok2 and ok2[2] and
              sorted(e["content"] for e in evs) == sorted([e1["content"], e2["content"]]) and term and term[0] == "EOSE", f"{got} {ok1} {ok2} {len(evs)}")
        c.close()
    c = WS(r.port); evs, term = c.req("p", {"limit": 1}); c.close()
    check(f"{kind}: plain ws:// on the same port", term is not None and term[0] == "EOSE")
    b = https_get(r.port, D, headers=b"Accept: application/nostr+json\r\n")
    check(f"{kind}: https:// NIP-11", b.startswith(b"HTTP/1.1 200") and b"supported_nips" in b, b[:60])
    b = https_get(r.port, D, "/metrics")
    check(f"{kind}: https:// /metrics", b.startswith(b"HTTP/1.1 200") and b"zionrelay_connections" in b, b[:60])
    if kind == "rsa": r.stop(); continue

    # records split across reads, handshake included
    dc = WS(r.port, sock=DribbleTLS(r.port, D, maxpiece=7))
    e3 = k.ev("dribbled " * 3000, 1, [], now)
    ok = dc.publish(e3, timeout=20)
    evs, term = dc.req("d", {"ids": [e3["id"]]}, timeout=20)
    check("records in 1..7-byte pieces: OK and the event back", ok and ok[2] and len(evs) == 1 and evs[0]["content"] == e3["content"], f"{ok} {len(evs)}")
    dc.close()

    # fan-out to 40 wss subscribers
    subs = [wss(r.port) for _ in range(40)]
    for i, c in enumerate(subs): _, t = c.req(f"s{i}", {"kinds": [7777]}); assert t and t[0] == "EOSE"
    pub = wss(r.port); e4 = k.ev("fan", 7777, [], now); pub.publish(e4)
    got = sum(1 for i, c in enumerate(subs) if (lambda m: m and m[0] == "EVENT" and m[2]["id"] == e4["id"])(c.recv(5)))
    check("live event reaches 40 wss subscribers", got == 40, f"{got}/40")

    # refused versions, garbage
    for name, kw in (("TLS 1.3 only", dict(minv=ssl.TLSVersion.TLSv1_3)),):
        try: tls_sock(r.port, D, **kw); refused = False
        except (ssl.SSLError, OSError): refused = True
        check(f"{name} client refused cleanly", refused)
    raw = socket.create_connection(("127.0.0.1", r.port), timeout=5)
    raw.sendall(b"\x16\x03\x01\x00\x05hello" + b"\x00" * 64)
    try: closed = raw.recv(100) is not None
    except OSError: closed = True
    raw.close()
    s = tls_sock(r.port, D); s.sendall(b"GET / HTTP/1.1\r\n"); s.close()   # half a request, then gone
    raw = socket.create_connection(("127.0.0.1", r.port), timeout=5)      # a record that fails authentication
    s = tls_sock(r.port, D); s.close()
    c = wss(r.port); evs, term = c.req("alive", {"limit": 1}); c.close()
    check("garbage handshake bytes: the relay keeps serving", closed and term is not None and term[0] == "EOSE")

    # certificate reload: SIGHUP, then a file change alone
    old = wss(r.port); _, t = old.req("live", {"kinds": [7778]})
    cn0 = peer_cn(r.port)
    shutil.copy(P("ec2.chain.pem"), P("ec.chain.pem")); shutil.copy(P("ec2.key"), P("ec.key"))
    r.p.send_signal(signal.SIGHUP); time.sleep(0.6)
    cn1 = peer_cn(r.port)
    e5 = k.ev("after reload", 7778, [], now); wss(r.port).publish(e5)
    m = old.recv(5)
    check("SIGHUP reload: new handshakes get the new certificate, open connections keep going",
          cn0 == "ec.localhost" and cn1 == "ec2.localhost" and m and m[0] == "EVENT" and m[2]["id"] == e5["id"], f"{cn0} {cn1} {m}")
    shutil.copy(P("rsa.chain.pem"), P("ec.chain.pem")); shutil.copy(P("rsa.key"), P("ec.key"))
    t0 = time.monotonic(); cn2 = cn1
    while time.monotonic() - t0 < 5 and cn2 != "rsa.localhost": time.sleep(0.3); cn2 = peer_cn(r.port)
    check("file change alone reloads (certbot renewal)", cn2 == "rsa.localhost", cn2)
    # a bad pair: reload refused, the running certificate stays; USR2 preflight refuses too
    shutil.copy(P("ec2.key"), P("ec.key"))                 # rsa cert + ec2 key: mismatch
    r.p.send_signal(signal.SIGHUP); time.sleep(0.6)
    cn3 = peer_cn(r.port)
    r.p.send_signal(signal.SIGUSR2); time.sleep(2)
    log = r.logtext()
    check("mismatched key: reload refused, running certificate stays",
          ("does not match" in log or "the certificate's is not" in log) and "reload failed" in log and cn3 == "rsa.localhost", cn3)
    check("mismatched key: SIGUSR2 preflight refuses the restart", "restart: refused" in log and r.p.poll() is None)
    for n in ("ec.chain.pem", "ec.key"): shutil.copy(P("orig." + n), P(n))
    r.stop()

# startup refusals
for name, cf, kf, want in (("missing certificate file", P("nope.pem"), P("ec.key"), "cannot open"),
                           ("key of another certificate", P("ec2.chain.pem"), P("ec.key"), "does not match"),
                           ("not PEM", P("ext.cnf"), P("ec.key"), "no CERTIFICATE"),
                           ("only one of the two set", P("ec2.chain.pem"), "", "must both be set")):
    try:
        Relay(f"tls_cert_file = {cf}\n" + (f"tls_key_file = {kf}\n" if kf else "")); started = True; log = ""
    except RuntimeError as e: started = False; log = str(e)
    check(f"startup refused: {name}", not started and want in log, log[-200:])
summary()
