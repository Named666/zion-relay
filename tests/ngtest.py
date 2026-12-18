"""Shared helpers for the relay functional tests: a minimal WebSocket client,
signed event construction (coincurve) and relay process management."""
import atexit, hashlib, json, os, pathlib, re, shutil, signal, socket, struct, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = os.environ.get("RELAY_BIN", str(ROOT / "build/main"))
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)


def until(fn, secs=15, ok=bool, step=0.05):
    """Poll fn() until ok(value) or secs pass; returns the last value. Use it
    for every 'eventually' assertion: a fixed sleep only proves that
    something does NOT happen."""
    t0 = time.monotonic()
    while True:
        v = fn()
        if ok(v) or time.monotonic() - t0 >= secs: return v
        time.sleep(step)


def summary():
    print(f"{sum(results)}/{len(results)} passed")
    return 0 if results and all(results) else 1     # no checks run is a failure


# Relay temp dirs are removed at exit when every check passed and nothing
# raised; a failing run keeps them (relay.log, database) for diagnosis.
# NG_KEEP_TMP=1 keeps them always.
relays = []
crashed = []
_hook = sys.excepthook
sys.excepthook = lambda *a: (crashed.append(1), _hook(*a))


@atexit.register
def _cleanup():
    for r in relays:                     # never leave a relay running
        p = getattr(r, "p", None)
        if p and p.poll() is None: p.kill(); p.wait()
    if crashed or not results or not all(results) or os.environ.get("NG_KEEP_TMP"):
        if relays: print("kept: " + " ".join(r.dir for r in relays), flush=True)
        return
    for r in relays: shutil.rmtree(r.dir, ignore_errors=True)


class Key:
    def __init__(self, sk=None):
        if sk is None:
            from coincurve import PrivateKey
            sk = PrivateKey()
        self.sk = sk
        self.pk = self.sk.public_key.format(compressed=True)[1:].hex()

    def ev(self, content="", kind=1, tags=None, ca=None):
        tags = tags or []
        ca = int(time.time()) if ca is None else ca
        ser = json.dumps([0, self.pk, ca, kind, tags, content], separators=(",", ":"), ensure_ascii=False)
        eid = hashlib.sha256(ser.encode()).hexdigest()
        return {"id": eid, "pubkey": self.pk, "created_at": ca, "kind": kind, "tags": tags,
                "content": content, "sig": self.sk.sign_schnorr(bytes.fromhex(eid)).hex()}


def frame(text):
    b = text.encode(); m = os.urandom(4); n = len(b)
    if n < 126: h = bytes([0x81, 0x80 | n])
    elif n < 65536: h = bytes([0x81, 0x80 | 126]) + struct.pack(">H", n)
    else: h = bytes([0x81, 0x80 | 127]) + struct.pack(">Q", n)
    return h + m + bytes(c ^ m[i & 3] for i, c in enumerate(b))


class WS:
    def __init__(self, port, host="127.0.0.1", headers=b"", sock=None):
        s = sock or socket.socket()               # sock: an already connected socket (handshake not yet sent)
        if not sock: s.connect((host, port))
        s.settimeout(10)
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" + headers +
                  b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = s.recv(4096)
            if not d: raise IOError("closed in handshake")
            buf += d
        self.s, self.buf, self.closed = s, buf.split(b"\r\n\r\n", 1)[1], False
        self.challenge = None
        self.close_code = None                    # the status of a server Close frame, once seen

    def send(self, *msgs): self.s.sendall(b"".join(frame(json.dumps(m)) for m in msgs))
    def send_raw(self, text): self.s.sendall(frame(text))

    def recv(self, timeout=5, keep_auth=False):
        """Next text message (parsed), or None on close/timeout. AUTH challenges
        are remembered in self.challenge and skipped unless keep_auth."""
        deadline = time.monotonic() + timeout
        while True:
            b = self.buf
            if len(b) >= 2:
                n = b[1] & 127; o = 2
                if n == 126: n = struct.unpack(">H", b[2:4])[0] if len(b) >= 4 else -1; o = 4
                elif n == 127: n = struct.unpack(">Q", b[2:10])[0] if len(b) >= 10 else -1; o = 10
                if n >= 0 and len(b) >= o + n:
                    op = b[0] & 15; payload = b[o:o + n]; self.buf = b[o + n:]
                    if op == 8:
                        self.closed = True
                        self.close_code = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 1005
                        return None
                    if op == 1:
                        m = json.loads(payload)
                        if m and m[0] == "AUTH":
                            self.challenge = m[1]
                            if not keep_auth: continue
                        return m
                    continue
            left = deadline - time.monotonic()
            if left <= 0: return None
            self.s.settimeout(left)
            try: d = self.s.recv(1 << 20)
            except socket.timeout: return None
            except OSError: d = b""
            if not d: self.closed = True; return None
            self.buf += d

    def publish(self, ev, timeout=5):
        """EVENT -> the matching OK (or NOTICE) message."""
        self.send(["EVENT", ev])
        while True:
            m = self.recv(timeout)
            if m is None or m[0] == "NOTICE" or (m[0] == "OK" and m[1] == ev["id"]): return m

    def req(self, sub, *filters, verb="REQ", timeout=5):
        """REQ/COUNT -> (events, terminal message: EOSE / CLOSED / COUNT / None)."""
        self.send([verb, sub, *filters]); evs = []
        while True:
            m = self.recv(timeout)
            if m is None: return evs, None
            if m[0] == "EVENT" and m[1] == sub: evs.append(m[2]); continue
            if m[0] in ("EOSE", "CLOSED", "COUNT") and m[1] == sub: return evs, m
            if m[0] == "NOTICE": return evs, m

    def auth(self, key, relay_url, timeout=5):
        """Answer the last AUTH challenge as key -> the OK message."""
        t0 = time.monotonic()
        while self.challenge is None and time.monotonic() - t0 < min(timeout, 0.4):
            m = self.recv(0.2, keep_auth=True)
        if self.challenge is None:
            # nip42 = 1 sends the challenge only when needed: an AUTH before
            # any challenge is answered with one (and OK false)
            probe = key.ev("", 22242, [["relay", relay_url], ["challenge", ""]])
            self.send(["AUTH", probe])
            while self.challenge is None and time.monotonic() - t0 < timeout:
                self.recv(0.2, keep_auth=True)
        ev = key.ev("", 22242, [["relay", relay_url], ["challenge", self.challenge or ""]])
        self.send(["AUTH", ev])
        while True:
            m = self.recv(timeout)
            if m is None or (m[0] == "OK" and m[1] == ev["id"]): return m

    def close(self):
        try: self.s.close()
        except OSError: pass


def dm_sender(port, sender, *recipients):
    """A connection authenticated as sender that may DM the recipients (Keys):
    each recipient publishes a kind 3 that follows sender (XΞS t92u: a DM is
    accepted only from an authenticated sender every recipient follows)."""
    w = WS(port)
    for k in recipients:
        m = w.publish(k.ev("", 3, [["p", sender.pk]]))
        assert m and m[0] == "OK" and m[2], m
    m = w.auth(sender, "ws://127.0.0.1:%d" % port)
    assert m and m[0] == "OK" and m[2], m
    return w


def free_port():
    """A port free right now (for servers that cannot bind port 0 themselves,
    e.g. strfry). Racy: another process may take it before it is bound."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]


LISTEN_RE = re.compile(rb"listening on :(\d+)")


def wait_listen(proc, log_path, start=0, timeout=60):
    """Port a relay started with --port 0 bound, from its startup line in
    log_path after byte start (no free-port race: the relay picks the port
    when it binds)."""
    deadline = time.monotonic() + timeout          # box freezes of 30-40 s were observed
    while True:
        try:
            with open(log_path, "rb") as f:
                f.seek(start); m = LISTEN_RE.search(f.read())
            if m: return int(m.group(1))
        except OSError: pass
        if proc.poll() is not None: raise RuntimeError("relay exited: " + open(log_path, errors="replace").read()[-2000:])
        if time.monotonic() > deadline: raise RuntimeError("relay did not listen")
        time.sleep(.02)



# bech32 npub of a hex pubkey (NIP-19), for configs and the ban file
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def npub(hexkey):
    def polymod(values):
        g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; chk = 1
        for v in values:
            b = chk >> 25; chk = (chk & 0x1ffffff) << 5 ^ v
            for i in range(5): chk ^= g[i] if ((b >> i) & 1) else 0
        return chk
    data, acc, bits = [], 0, 0
    for byte in bytes.fromhex(hexkey):
        acc = (acc << 8) | byte; bits += 8
        while bits >= 5: bits -= 5; data.append((acc >> bits) & 31)
    if bits: data.append((acc << (5 - bits)) & 31)
    hrp = "npub"
    pm = polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data + [0] * 6) ^ 1
    return hrp + "1" + "".join(BECH32[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])

class Relay:
    """build/main on a free port with a temp DB and an optional config text."""
    def __init__(self, conf="", env=None, db=None, port=None):
        self.dir = tempfile.mkdtemp(prefix="ngtest-")
        relays.append(self)
        self.port = port or 0                        # 0: the relay picks (start reads it back)
        self.db = db(self.dir) if callable(db) else (db or os.path.join(self.dir, "t.sqlite"))
        self.conf = os.path.join(self.dir, "zionrelay.conf")
        # NG_TEST_CONF: extra config lines for every relay (e.g. "tag_index = sqlite"
        # to run a suite against the other tag index mode).
        # "wot = off" first: the web of trust is on by default and needs an owner
        # key (docs/WOT.md); a test that wants it sets wot / owner itself (later lines win).
        # "allow_kind4 = 1": kind 4 is refused by default (XΞS t94u); the many tests that use it as
        # just another kind get it back, and test_dm.py sets allow_kind4 = 0 where the default is tested.
        # "acquire_nip11 = 0": the fake upstreams speak WebSocket only (no NIP-11 GET); test_acquire_limits.py turns it on.
        open(self.conf, "w").write("wot = off\nallow_kind4 = 1\nacquire_nip11 = 0\n" + conf + ("\n" + os.environ["NG_TEST_CONF"] + "\n" if os.environ.get("NG_TEST_CONF") else ""))
        self.url = f"ws://127.0.0.1:{self.port}"
        self.env = dict(os.environ, **(env or {}))
        self.start()

    def start(self):
        """Start (or restart on the same port). The first start binds port 0
        and reads the port back from the log; a restart asks for that port."""
        try: text = open(self.conf).read()
        except FileNotFoundError: text = ""
        if not re.search(r"(?m)^\s*wot\s*=", text):  # a test rewrote the conf: keep WoT off (see __init__)
            open(self.conf, "w").write("wot = off\nallow_kind4 = 1\nacquire_nip11 = 0\n" + text)
        path = os.path.join(self.dir, "relay.log")
        self.log = open(path, "ab")
        start = self.log.tell()                      # the startup line of this run only
        self.p = subprocess.Popen([BIN, "--port", str(self.port), "--db", self.db, "--config", self.conf]
                                  + list(getattr(self, "args", [])),             # extra CLI args (subclasses)
                                  cwd=self.dir, env=self.env, stdout=self.log, stderr=subprocess.STDOUT)
        self.port = wait_listen(self.p, path, start)
        self.url = f"ws://127.0.0.1:{self.port}"

    def logtext(self):
        try: return open(os.path.join(self.dir, "relay.log"), errors="replace").read()
        except OSError: return ""

    def stop(self, sig=signal.SIGINT):
        if self.p.poll() is None:
            self.p.send_signal(sig)
            try: self.p.wait(timeout=20)
            except subprocess.TimeoutExpired: self.p.kill(); self.p.wait()
        self.log.close()

    def http(self, path="/", headers=None, method="GET", body=b""):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        h = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: x\r\n{h}Content-Length: {len(body)}\r\n\r\n".encode() + body)
        data = b""
        while True:
            d = s.recv(65536)
            if not d: break
            data += d
        s.close()
        head, _, payload = data.partition(b"\r\n\r\n")
        return head.decode(errors="replace"), payload
