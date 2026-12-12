#!/usr/bin/env python3
"""Web of trust (src/nips/wot.c, docs/WOT.md) against local relays only.
Sections: A depth 3 admission (roots, follows, follows of follows with k,
one vote per list, unknown authors), refresh after a follow-list change,
gift wraps to a root, NIP-11; B NIP-86 precedence (config ban and API ban
win over trust, the API allow list is a union with trust); C depth 1 and 2,
a plain restart and a live SIGUSR2 handover (the snapshot is rebuilt before
serving); D configuration (npub roots, no root refuses to start, bad
values); E a large graph (NG_WOT_BIG=0 skips it), build time and memory."""
import base64, hashlib, json, os, re, signal, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until

URL = "https://wot.example/"

def ok(m): return bool(m) and m[0] == "OK" and m[2] is True
def refused(m, prefix="restricted:"): return bool(m) and m[0] == "OK" and m[2] is False and m[3].startswith(prefix)

def follows(key, *pks, ca=None):
    return key.ev("", 3, [["p", p] for p in pks], ca=ca)

def builds(r): return len(re.findall(r"wot: \d+ trusted", r.logtext()))

def last_build(r):
    m = re.findall(r"wot: (\d+) trusted \(roots (\d+), follows (\d+), follows of follows (\d+)\) from (\d+) lists, (\d+) missing; "
                   r"built in (\d+) ms, snapshot (\d+) KiB, vote table (\d+) KiB", r.logtext())
    return tuple(int(x) for x in m[-1]) if m else None

def wait_build(r, pred, secs=20):
    """Until the newest build line satisfies pred(trusted, roots, follows, fof, lists, missing, ...)."""
    return until(lambda: (lambda b: b is not None and pred(*b))(last_build(r)), secs)

def pub_until(w, key_fn, want, secs=15):
    """Publish a fresh event (key_fn() makes it) until want(reply): admission follows the next rebuild."""
    return until(lambda: w.publish(key_fn()), secs, ok=want, step=0.2)

def auth_header(body, key):
    tags = [["u", URL], ["method", "POST"], ["nonce", os.urandom(4).hex()], ["payload", hashlib.sha256(body).hexdigest()]]
    return "Nostr " + base64.b64encode(json.dumps(key.ev("", 27235, tags)).encode()).decode()

def rpc(r, key, method, params):
    body = json.dumps({"method": method, "params": params}).encode()
    head, payload = r.http("/", {"Content-Type": "application/nostr+json+rpc", "Authorization": auth_header(body, key)}, "POST", body)
    try: return json.loads(payload)
    except ValueError: return None

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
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
    return hrp + "1" + "".join(CHARSET[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])

O, ADMIN = Key(), Key()
A, B, C, D, E = Key(), Key(), Key(), Key(), Key()
X, Y, Z, W2 = Key(), Key(), Key(), Key()

def main():
    # ---- A: depth 3 ------------------------------------------------------
    r = Relay("relay_pubkey = %s\nwot_depth = 3\nwot_minimum_followers = 3\nnip86_url = %s\nnip86_admins = %s\n" % (O.pk, URL, ADMIN.pk))
    check("A the first build precedes serving (roots only, nothing stored)",
          r.logtext().find("wot: 1 trusted") != -1 and r.logtext().find("wot: 1 trusted") < r.logtext().find("listening on :"))
    w = WS(r.port)
    check("A unknown author refused (restricted:)", refused(w.publish(Z.ev("hi"))))
    check("A the root publishes", ok(w.publish(O.ev("root note"))))
    check("A a follow-to-be is refused before the root's list", refused(w.publish(A.ev("early"))))
    check("A the root's follow list is stored", ok(w.publish(follows(O, A.pk, B.pk, C.pk, D.pk))))
    check("A after the rebuild a follow publishes", ok(pub_until(w, lambda: A.ev("now trusted"), ok)))
    # A, B, C follow X (3 votes); A and B follow Y (2 votes; A lists Y twice: one vote)
    check("A follows' lists stored", all(ok(w.publish(e)) for e in
          [follows(A, X.pk, Y.pk, Y.pk), follows(B, X.pk, Y.pk), follows(C, X.pk)]))
    check("A follow of follows with k = 3 votes publishes", ok(pub_until(w, lambda: X.ev("fof"), ok)))
    b = last_build(r)
    check("A counts: roots 1, follows 4, fof 1, lists 4, 1 missing (D)", b is not None and b[1:6] == (1, 4, 1, 4, 1), str(b))
    check("A 2 votes (one list naming Y twice) is not enough", refused(w.publish(Y.ev("2 votes"))))
    check("A a key nobody follows is still refused", refused(w.publish(Z.ev("still no"))))
    check("A the refusal text", w.publish(Z.ev("txt"))[3] == "restricted: this relay only accepts events from its web of trust")
    # D's list adds the third vote for Y
    check("A a third vote (D's new list) admits Y", ok(w.publish(follows(D, Y.pk))) and ok(pub_until(w, lambda: Y.ev("3 votes"), ok)))
    # refresh: the root drops D, adds E
    check("A the root's new list (drops D, adds E)", ok(w.publish(follows(O, A.pk, B.pk, C.pk, E.pk, ca=int(time.time()) + 1))))
    check("A E publishes after the refresh", ok(pub_until(w, lambda: E.ev("added"), ok)))
    check("A D is refused after the refresh", refused(pub_until(w, lambda: D.ev("dropped"), refused)))
    check("A Y lost D's vote: refused again", refused(pub_until(w, lambda: Y.ev("2 votes again"), refused)))
    # gift wraps: a throwaway author addressed to the root, or to a stranger
    check("A a gift wrap to the root is accepted", ok(w.publish(Key().ev("x", 1059, [["p", O.pk]]))))
    check("A a gift wrap to a stranger is refused", refused(w.publish(Key().ev("x", 1059, [["p", Z.pk]]))))
    head, body = r.http("/", {"Accept": "application/nostr+json"})
    try: doc = json.loads(body)
    except ValueError: doc = {}
    check("A NIP-11 restricted_writes is true", doc.get("limitation", {}).get("restricted_writes") is True, str(doc.get("limitation")))
    # ---- B: NIP-86 precedence --------------------------------------------
    rb = rpc(r, ADMIN, "banpubkey", [A.pk, "spam"])
    check("B NIP-86 banpubkey of a trusted key", rb is not None and rb.get("result") is True, str(rb))
    check("B an API ban wins over trust", refused(w.publish(A.ev("banned")), "blocked:") or refused(w.publish(A.ev("banned2")), "restricted:"))
    ra = rpc(r, ADMIN, "allowpubkey", [Z.pk, "friend"])
    check("B NIP-86 allowpubkey of an untrusted key", ra is not None and ra.get("result") is True, str(ra))
    check("B the allow list admits an untrusted key", ok(w.publish(Z.ev("allowed"))))
    check("B with an allow list, trusted keys still publish (union)", ok(w.publish(B.ev("trusted, not listed"))))
    check("B with an allow list, strangers are still refused", refused(w.publish(W2.ev("stranger"))))
    check("B the admin is exempt", ok(w.publish(ADMIN.ev("admin"))))
    w.close(); r.stop()
    rc = Relay("relay_pubkey = %s\nwot_depth = 2\nbanned_pubkeys = %s\n" % (O.pk, B.pk))
    wc = WS(rc.port)
    wc.publish(follows(O, A.pk, B.pk))
    check("B a config ban wins over trust", ok(pub_until(wc, lambda: A.ev("ok"), ok)) and not ok(wc.publish(B.ev("banned"))))
    wc.close(); rc.stop()

    # ---- C: depth 1 / 2, restart, live handover ---------------------------
    r = Relay("relay_pubkey = %s\nwot_depth = 2\n" % O.pk)
    w = WS(r.port)
    w.publish(follows(O, A.pk, B.pk)); w.publish(follows(A, X.pk)); w.publish(follows(B, X.pk))
    check("C depth 2: a follow publishes", ok(pub_until(w, lambda: A.ev("d2"), ok)))
    check("C depth 2: follows of follows are refused", refused(w.publish(X.ev("fof at d2"))))
    w.close(); r.stop()
    r.start()
    w = WS(r.port)
    check("C after a restart the graph is back before the first EVENT", ok(w.publish(A.ev("after restart"))))
    check("C after a restart strangers are refused", refused(w.publish(Z.ev("after restart"))))
    n = r.logtext().count("listening on :")
    os.kill(r.p.pid, signal.SIGUSR2)
    live = until(lambda: r.logtext().count("listening on :") > n, 40, step=0.01) and r.p.poll() is None
    check("C SIGUSR2 live handover completed", live)
    check("C the same connection publishes as a follow at once after the handover", ok(w.publish(A.ev("after handover"))))
    check("C ... and a stranger is refused", refused(w.publish(Z.ev("after handover"))))
    tail = r.logtext()[r.logtext().rfind("ngws: handover:"):]
    check("C the new image rebuilt the snapshot before serving",
          "wot: 3 trusted" in tail and tail.find("wot: 3 trusted") < tail.find("listening on :"), "")
    check("C no connection closed in the handover", all(l.endswith("closed 0") for l in r.logtext().splitlines() if "ngws: handover:" in l))
    w.close(); r.stop()
    r = Relay("wot_roots = %s\nwot_depth = 1\n" % O.pk)
    w = WS(r.port)
    w.publish(follows(O, A.pk))
    time.sleep(1.5)
    check("C depth 1: only roots (a root's follow is refused)", ok(w.publish(O.ev("root"))) and refused(w.publish(A.ev("d1"))))
    w.close(); r.stop()

    # ---- D: configuration -------------------------------------------------
    r = Relay("wot_roots = %s, %s\nwot_depth = 2\n" % (npub(O.pk), E.pk.upper()))
    w = WS(r.port)
    check("D npub and upper-case hex roots both work", ok(w.publish(O.ev("npub root"))) and ok(w.publish(E.ev("hex root"))))
    check("D the root list replaces relay_pubkey as the seed", refused(w.publish(Z.ev("no"))))
    w.close(); r.stop()
    try:
        Relay("wot_depth = 3\n")
        check("D no root refuses to start", False)
    except RuntimeError as e:
        check("D no root refuses to start", "needs a root" in str(e), str(e)[-200:])
    for bad in ("wot_depth = 4", "wot_roots = npub1notakey", "wot_minimum_followers = 0", "wot_refresh_interval = 5"):
        try:
            Relay("relay_pubkey = %s\n%s\n" % (O.pk, bad))
            check("D rejects " + bad, False)
        except RuntimeError:
            check("D rejects " + bad, True)
    r = Relay("")
    w = WS(r.port)
    check("D off by default: anyone publishes", ok(w.publish(Z.ev("open relay"))))
    head, body = r.http("/", {"Accept": "application/nostr+json"})
    check("D off by default: NIP-11 restricted_writes false", json.loads(body).get("limitation", {}).get("restricted_writes") is False)
    check("D off by default: no wot log line", "wot:" not in r.logtext())
    w.close(); r.stop()

    # ---- E: a large graph -------------------------------------------------
    if os.environ.get("NG_WOT_BIG", "1") != "0":
        big(int(os.environ.get("NG_WOT_FOLLOWS", "2000")), int(os.environ.get("NG_WOT_PER_LIST", "500")),
            int(os.environ.get("NG_WOT_POOL", "100000")))

def rss_kib(pid):
    for line in open("/proc/%d/status" % pid):
        if line.startswith("VmRSS:"): return int(line.split()[1])
    return 0

def big(nf, per, pool_n):
    import random
    rnd = random.Random(7)
    r = Relay("relay_pubkey = %s\nwot_depth = 3\nwot_minimum_followers = 3\nmax_event_tags = 100000\n"
              "max_event_size = 4M\nmax_message_length = 8M\n" % O.pk)
    rss0 = rss_kib(r.p.pid)
    fk = [Key() for _ in range(nf)]
    pool = ["%064x" % rnd.getrandbits(256) for _ in range(pool_n)]
    w = WS(r.port)
    t0 = time.monotonic()
    check("E the root follows %d keys" % nf, ok(w.publish(follows(O, *[k.pk for k in fk]), timeout=30)))
    wait_build(r, lambda t, ro, f, *a: f == nf, 60)
    evs = [follows(k, *rnd.sample(pool, per)) for k in fk]
    sent = 0
    for i in range(0, nf, 100):                     # pipelined in batches of 100
        batch = evs[i:i + 100]
        w.send(*[["EVENT", e] for e in batch])
        got = 0
        while got < len(batch):
            m = w.recv(30)
            if m is None: break
            if m[0] == "OK": got += 1; sent += m[2] is True
    check("E %d follow lists of %d keys stored (%d edges)" % (nf, per, nf * per), sent == nf, str(sent))
    pub_s = time.monotonic() - t0
    b = wait_build(r, lambda t, ro, f, fof, lists, *a: lists == nf + 1, 120)
    check("E the final build saw every list", b is not None and b[4] == nf + 1, str(b))
    if b:
        trusted, roots, f, fof, lists, missing, ms, snap_kib, vote_kib = b
        print("PERF wot big: follows=%d per_list=%d pool=%d edges=%d -> trusted=%d (fof %d) build_ms=%d snapshot_kib=%d "
              "vote_table_kib=%d publish_s=%.1f rss_before_kib=%d rss_after_kib=%d builds=%d"
              % (nf, per, pool_n, nf * per, trusted, fof, ms, snap_kib, vote_kib, pub_s, rss0, rss_kib(r.p.pid), builds(r)), flush=True)
        check("E the build is under 5 s", ms < 5000, "%d ms" % ms)
    sample = [p for p in pool[:2000]]
    # admission of a pool key: trusted iff >= 3 of the lists name it (computed here independently)
    votes = {}
    for e in evs:
        for t in e["tags"]: votes[t[1]] = votes.get(t[1], 0) + 1
    # pool keys have no secret keys; check a trusted and an untrusted follow-list author instead via a fresh signer
    check("E a follow publishes", ok(w.publish(fk[0].ev("big"))))
    check("E a stranger is refused", refused(w.publish(Z.ev("big"))))
    expect = sum(1 for p in pool if votes.get(p, 0) >= 3)
    check("E follows of follows count matches an independent count", b is not None and b[3] == expect, "%s vs %d" % (b and b[3], expect))
    t1 = time.monotonic()
    n = r.logtext().count("listening on :")
    os.kill(r.p.pid, signal.SIGUSR2)
    live = until(lambda: r.logtext().count("listening on :") > n, 60, step=0.01)
    print("PERF wot big: SIGUSR2 to listening %.2f s (includes the rebuild)" % (time.monotonic() - t1), flush=True)
    check("E live handover with the big graph", live and ok(w.publish(fk[1].ev("after"))))
    w.close(); r.stop()

main()
sys.exit(summary())
