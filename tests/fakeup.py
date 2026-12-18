"""A tiny in-process upstream relay for acquisition tests: answers REQ from
a fixed event list by authors / kinds / since / until / limit, then EOSE;
records every client message. Unmasked server frames, thread per socket.
info: a NIP-11 document served to a GET with Accept: application/nostr+json.
For push mirroring it also takes EVENTs: verdict(event) -> (ok, message)
answers them (None: no answer at all), got lists the ones answered OK true
or duplicate; auth_required sends a NIP-42 challenge on connect and refuses
EVENTs with "auth-required:" until a valid AUTH (kind 22242 for this URL
and challenge, id and signature checked) arrives."""
import base64, hashlib, json, os, socket, struct, threading, time

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def sframe(data, op=1):
    n = len(data)
    if n < 126: h = bytes([0x80 | op, n])
    elif n < 65536: h = bytes([0x80 | op, 126]) + struct.pack(">H", n)
    else: h = bytes([0x80 | op, 127]) + struct.pack(">Q", n)
    return h + data

def read_frames(conn, buf):
    while True:
        b = buf[0]
        if len(b) >= 2:
            n = b[1] & 127; o = 2; ok = True
            if n == 126: ok = len(b) >= 4; n = struct.unpack(">H", b[2:4])[0] if ok else 0; o = 4
            elif n == 127: ok = len(b) >= 10; n = struct.unpack(">Q", b[2:10])[0] if ok else 0; o = 10
            if ok and len(b) >= o + 4 + n:
                m = b[o:o + 4]; p = bytes(c ^ m[i & 3] for i, c in enumerate(b[o + 4:o + 4 + n]))
                buf[0] = b[o + 4 + n:]
                yield b[0] & 15, p
                continue
        d = conn.recv(65536)
        if not d: return
        buf[0] += d

def match(f, e):
    if "ids" in f and e["id"] not in f["ids"]: return False
    if "authors" in f and e["pubkey"] not in f["authors"]: return False
    if "kinds" in f and e["kind"] not in f["kinds"]: return False
    if "since" in f and e["created_at"] < f["since"]: return False
    if "until" in f and e["created_at"] > f["until"]: return False
    return True

class Upstream:
    """With a server SSLContext, serve wss://localhost on both loopbacks.
    The TLS tests also connect to ::1 directly, even on IPv4-first hosts."""
    def __init__(self, events=(), tls=None):
        self.events = list(events); self.msgs = []; self.conns = 0; self.tls = tls
        self.live = []; self.tls_errors = []
        self.mute = set()          # sub ids this upstream never answers (a hung source)
        self.got = []; self.seen = set(); self.answers = []      # push: accepted events / ids / (id, ok, msg)
        self.verdict = None        # push: event -> (ok, msg) or None (no OK); default accept
        self.auth_required = False; self.authed = []             # NIP-42: pubkeys that authenticated
        self.lock = threading.Lock()
        self.delay = {}            # sub id -> seconds to wait before answering (a slow source)
        self.info = None           # NIP-11: a dict served to a GET with Accept: application/nostr+json (None: 101 to anything)
        self.info_gets = 0
        self.listeners = []
        self.port = 0
        for host in (("127.0.0.1", "::1") if tls else ("127.0.0.1",)):
            ls = socket.socket(socket.AF_INET6 if host == "::1" else socket.AF_INET)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind((host, self.port))
            self.port = ls.getsockname()[1]
            ls.listen(16)
            self.listeners.append(ls)
            threading.Thread(target=self._accept, args=(ls,), daemon=True).start()
        self.url = f"wss://localhost:{self.port}" if tls else f"ws://127.0.0.1:{self.port}"

    def drop(self):
        """Close every open upstream connection (the client reconnects)."""
        for c in list(self.live):
            try: c.shutdown(socket.SHUT_RDWR)
            except OSError: pass

    def reqs(self): return [m for m in list(self.msgs) if m and m[0] == "REQ"]

    def _accept(self, listener):
        while True:
            try: c, _ = listener.accept()
            except OSError: return
            self.conns += 1
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        if self.tls:
            try:
                c.settimeout(10); c = self.tls.wrap_socket(c, server_side=True); c.settimeout(None)
            except (OSError, ValueError) as e:
                self.tls_errors.append(str(e)); c.close(); return
        self.live.append(c)
        try:
            h = b""
            while b"\r\n\r\n" not in h:
                d = c.recv(4096)
                if not d: return
                h += d
            hl = h.lower()
            if self.info is not None and b"application/nostr+json" in hl and b"upgrade: websocket" not in hl:
                body = json.dumps(self.info).encode(); self.info_gets += 1
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nContent-Length: " +
                          str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
                return
            key = [l.split(b":", 1)[1].strip() for l in h.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key:")][0]
            acc = base64.b64encode(hashlib.sha1(key + GUID.encode()).digest())
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n")
            buf = [h.split(b"\r\n\r\n", 1)[1]]
            challenge = os.urandom(8).hex(); authed = not self.auth_required
            if self.auth_required: c.sendall(sframe(json.dumps(["AUTH", challenge]).encode()))
            for op, p in read_frames(c, buf):
                if op == 8: return
                if op == 9: c.sendall(sframe(p, 10)); continue
                if op != 1: continue
                m = json.loads(p); self.msgs.append(m)
                if m[0] == "AUTH" and len(m) > 1 and isinstance(m[1], dict):
                    ok = self.auth_ok(m[1], challenge)
                    if ok: authed = True; self.authed.append(m[1]["pubkey"])
                    c.sendall(sframe(json.dumps(["OK", m[1].get("id", ""), ok, "" if ok else "invalid: bad auth"]).encode()))
                    continue
                if m[0] == "EVENT" and len(m) > 1 and isinstance(m[1], dict):
                    e = m[1]
                    if not authed: v = (False, "auth-required: we only accept events from authenticated relays")
                    elif not event_ok(e): v = (False, "invalid: bad id or signature")
                    else: v = self.verdict(e) if self.verdict else (True, "")
                    if v is None: continue
                    with self.lock:
                        if v[0] and e["id"] in self.seen: v = (True, "duplicate: have it")
                        if v[0] and e["id"] not in self.seen: self.seen.add(e["id"]); self.got.append(e); self.events.append(e)
                        self.answers.append((e["id"], v[0], v[1]))
                    c.sendall(sframe(json.dumps(["OK", e["id"], v[0], v[1]]).encode()))
                    continue
                if m[0] != "REQ" or m[1] in self.mute: continue
                if m[1] in self.delay: time.sleep(self.delay[m[1]])
                out = []
                for f in m[2:]:
                    hits = sorted((e for e in self.events if match(f, e)), key=lambda e: -e["created_at"])
                    out += hits[:f.get("limit", len(hits))]
                for e in out: c.sendall(sframe(json.dumps(["EVENT", m[1], e]).encode()))
                c.sendall(sframe(json.dumps(["EOSE", m[1]]).encode()))
        except OSError:
            pass
        finally:
            if c in self.live: self.live.remove(c)
            c.close()

    def auth_ok(self, e, challenge):
        tags = {t[0]: t[1] for t in e.get("tags", []) if len(t) >= 2}
        return (e.get("kind") == 22242 and tags.get("challenge") == challenge and
                tags.get("relay", "").rstrip("/") == self.url.rstrip("/") and abs(e.get("created_at", 0) - time.time()) < 600 and
                event_ok(e))

    def stop(self):
        for ls in self.listeners:
            try: ls.shutdown(socket.SHUT_RDWR)          # wakes accept(): no more connections
            except OSError: pass
            ls.close()


def event_ok(e):
    """NIP-01 id and BIP-340 signature (coincurve)."""
    try:
        ser = json.dumps([0, e["pubkey"], e["created_at"], e["kind"], e["tags"], e["content"]],
                         separators=(",", ":"), ensure_ascii=False)
        if hashlib.sha256(ser.encode()).hexdigest() != e["id"]: return False
        from coincurve import PublicKeyXOnly
        return PublicKeyXOnly(bytes.fromhex(e["pubkey"])).verify(bytes.fromhex(e["sig"]), bytes.fromhex(e["id"]))
    except (KeyError, ValueError, TypeError, ImportError):
        return False


def test_ca(d):
    """openssl: a test CA (EC) and a server certificate for DNS:localhost
    under directory d -> (server ssl.SSLContext, CA PEM path), or None
    without openssl."""
    import os, shutil, ssl, subprocess
    if not shutil.which("openssl"): return None
    def sh(*a): subprocess.run(a, cwd=d, check=True, capture_output=True)
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key",
       "-out", "ca.pem", "-days", "2", "-subj", "/CN=test ca", "-addext", "basicConstraints=critical,CA:TRUE",
       "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "srv.key",
       "-out", "srv.csr", "-subj", "/CN=localhost")
    open(os.path.join(d, "ext.cnf"), "w").write("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    sh("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
       "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(d, "srv.pem"), os.path.join(d, "srv.key"))
    return ctx, os.path.join(d, "ca.pem")
