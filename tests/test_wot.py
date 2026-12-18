#!/usr/bin/env python3
"""Web of trust (src/nips/wot.c, docs/WOT.md; decisions XΞS t82u, t85u) and the
ban file, against local relays only. Sections:
A wot on, depth 2, 3 vouches (the defaults are 3 / 2, XΞS t87u, checked in D): owner, follows, vouched level 2,
  one vote per list, refresh after a follow-list change, DMs to the owner,
  NIP-11
B bans: NIP-86 banpubkey/unbanpubkey edit ban_file (npub per line), a hand
  edit reloads, bans win over trust and the allow list, the allow list is a
  union with trust, a config ban, migration of old database ban rows
C depth 0 (owner, admins; DMs by the recipient's follow list), depth 1, vouches 0, depth 3 rings (judged once,
  rejected keys never vouch); a restart and a
  live SIGUSR2 handover (the snapshot is rebuilt before serving)
D configuration: owner as npub, wot on without an owner refuses to start
  (also --check-config), bad values
E a large graph (NG_WOT_BIG=0 skips it): build time and memory
F depth 6: a chain of rings, hop 7 refused; the early stop; depth 7 and 1000 start (XΞS t98u) and stop
  at the last ring with keys"""
import base64, hashlib, json, os, re, signal, sqlite3, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import BIN, Key, WS, Relay, check, npub, summary, until

URL = "https://wot.example/"

def ok(m): return bool(m) and m[0] == "OK" and m[2] is True
def refused(m, prefix="restricted:"): return bool(m) and m[0] == "OK" and m[2] is False and m[3].startswith(prefix)
def rejected(m): return bool(m) and m[0] == "OK" and m[2] is False

def follows(key, *pks, ca=None):
    return key.ev("", 3, [["p", p] for p in pks], ca=ca)

BUILD_RE = (r"wot: depth (\d+), (\d+) in graph \(rings ([\d ]+)\) from (\d+) lists, (\d+) missing; "
            r"built in (\d+) ms, snapshot (\d+) KiB, vote table (\d+) KiB")
def builds(r): return len(re.findall(BUILD_RE, r.logtext()))
def rings(r):
    """Ring sizes of the newest build line, up to the outermost ring computed (it stops at an empty one)."""
    m = re.findall(BUILD_RE, r.logtext())
    return [int(x) for x in m[-1][2].split()] if m else None
def last_build(r):
    """(depth, in_graph, l1, l2, l3, lists, missing, ms, snap_kib, vote_kib) of the newest build line."""
    m = re.findall(BUILD_RE, r.logtext())
    if not m: return None
    d, n, rs, *rest = m[-1]
    rs = [int(x) for x in rs.split()] + [0] * 4
    return (int(d), int(n), rs[1], rs[2], rs[3]) + tuple(int(x) for x in rest)

def wait_build(r, pred, secs=20):
    until(lambda: (lambda b: b is not None and pred(*b))(last_build(r)), secs)
    b = last_build(r)
    return b if b is not None and pred(*b) else None

def pub_until(w, make, want, secs=15):
    """Publish a fresh event (make() builds it) until want(reply): admission follows the next rebuild."""
    return until(lambda: w.publish(make()), secs, ok=want, step=0.2)

def auth_header(body, key):
    tags = [["u", URL], ["method", "POST"], ["nonce", os.urandom(4).hex()], ["payload", hashlib.sha256(body).hexdigest()]]
    return "Nostr " + base64.b64encode(json.dumps(key.ev("", 27235, tags)).encode()).decode()

def rpc(r, key, method, params):
    body = json.dumps({"method": method, "params": params}).encode()
    head, payload = r.http("/", {"Content-Type": "application/nostr+json+rpc", "Authorization": auth_header(body, key)}, "POST", body)
    try: return json.loads(payload)
    except ValueError: return None


O, ADMIN = Key(), Key()
A, B, C, D, E = Key(), Key(), Key(), Key(), Key()
X, Y, Z, W2 = Key(), Key(), Key(), Key()

def wot(extra=""):
    """A relay with the web of trust on and its defaults; owner O."""
    return Relay("wot = on\nacquire = 0\nowner = %s\nwot_depth = 2\nwot_vouches = 3\n%s" % (npub(O.pk), extra))   # sections A-C: depth 2, 3 vouches

def bans_text(r):
    try: return open(os.path.join(r.dir, "bans.txt")).read()
    except OSError: return ""

def main():
    # ---- A: defaults -----------------------------------------------------
    r = wot("nip86_url = %s\nnip86_admins = %s\n" % (URL, ADMIN.pk))
    lt = r.logtext()
    check("A defaults: depth 2, ring 0 = owner + admin; the first build precedes serving", "wot: depth 2, 2 in graph (rings 2 0)" in lt and lt.find("wot: depth 2") < lt.find("listening on :"))
    w = WS(r.port)
    check("A unknown author refused (restricted:)", refused(w.publish(Z.ev("hi"))))
    check("A the owner publishes", ok(w.publish(O.ev("owner note"))))
    check("A a follow-to-be is refused before the owner's list", refused(w.publish(A.ev("early"))))
    check("A the owner's follow list is stored", ok(w.publish(follows(O, A.pk, B.pk, C.pk, D.pk))))
    check("A after the rebuild a follow (level 1) publishes", ok(pub_until(w, lambda: A.ev("now trusted"), ok)))
    check("A follows' lists stored", all(ok(w.publish(e)) for e in
          [follows(A, X.pk, Y.pk, Y.pk), follows(B, X.pk, Y.pk), follows(C, X.pk)]))
    check("A level 2 with 3 vouches publishes", ok(pub_until(w, lambda: X.ev("level 2"), ok)))
    b = last_build(r)
    check("A counts: ring 1 4, ring 2 1, lists 4 (owner + A B C), 2 missing (admin, D)", b is not None and b[2:7] == (4, 1, 0, 4, 2), str(b))
    check("A 2 vouches (one list naming Y twice) is not enough", refused(w.publish(Y.ev("2 vouches"))))
    check("A the refusal text", w.publish(Z.ev("txt"))[3] == "restricted: this relay only accepts events from its web of trust")
    check("A a third vouch (D's new list) admits Y", ok(w.publish(follows(D, Y.pk))) and ok(pub_until(w, lambda: Y.ev("3 vouches"), ok)))
    check("A the owner's new list (drops D, adds E)", ok(w.publish(follows(O, A.pk, B.pk, C.pk, E.pk, ca=int(time.time()) + 1))))
    check("A E publishes after the refresh", ok(pub_until(w, lambda: E.ev("added"), ok)))
    check("A D is refused after the refresh", refused(pub_until(w, lambda: D.ev("dropped"), refused)))
    check("A Y lost D's vouch: refused again", refused(pub_until(w, lambda: Y.ev("2 vouches again"), refused)))
    # DMs (XΞS t92u): decided by the recipient's follow list and the AUTH-ed sender, not by the web of trust
    check("A a gift wrap to the owner before AUTH -> auth-required:", refused(w.publish(Key().ev("x", 1059, [["p", O.pk]])), "auth-required:"))
    wa = WS(r.port); wa.auth(A, "ws://127.0.0.1")
    wz = WS(r.port); wz.auth(Z, "ws://127.0.0.1")
    check("A a gift wrap to the owner from a followed AUTH-ed sender is accepted", ok(wa.publish(Key().ev("x", 1059, [["p", O.pk]]))))
    check("A ... from an AUTH-ed stranger is refused", refused(wz.publish(Key().ev("x", 1059, [["p", O.pk]]))))
    check("A a gift wrap to a stranger with no follow list is refused", refused(wa.publish(Key().ev("x", 1059, [["p", Z.pk]]))))
    check("A a kind 4 from the AUTH-ed sender, recipient follows: accepted", ok(wa.publish(A.ev("dm", 4, [["p", O.pk]]))))
    check("A a kind 4 signed by someone else than the AUTH-ed key: refused", refused(wa.publish(B.ev("dm", 4, [["p", O.pk]]))))
    wa.close(); wz.close()
    head, body = r.http("/", {"Accept": "application/nostr+json"})
    try: doc = json.loads(body)
    except ValueError: doc = {}
    check("A NIP-11 restricted_writes is true", doc.get("limitation", {}).get("restricted_writes") is True, str(doc.get("limitation")))
    # ---- B: bans and NIP-86 ----------------------------------------------
    rb = rpc(r, ADMIN, "banpubkey", [A.pk, "spam"])
    check("B NIP-86 banpubkey of a trusted key", rb is not None and rb.get("result") is True, str(rb))
    check("B ... is written to bans.txt as an npub with the reason", npub(A.pk) + " # spam" in bans_text(r), bans_text(r))
    check("B a ban wins over trust", rejected(w.publish(A.ev("banned"))))
    check("B a banned voucher no longer admits X", refused(pub_until(w, lambda: X.ev("lost vouch"), refused)))
    lb = rpc(r, ADMIN, "listbannedpubkeys", [])
    check("B listbannedpubkeys shows it with source file", lb and {"pubkey": A.pk, "reason": "spam", "source": "file"} in (lb.get("result") or []), str(lb))
    ru = rpc(r, ADMIN, "unbanpubkey", [A.pk])
    check("B unbanpubkey rewrites the file", ru and ru.get("result") is True and npub(A.pk) not in bans_text(r), str(ru))
    check("B ... and the next rebuild admits A again", ok(pub_until(w, lambda: A.ev("unbanned"), ok)))
    check("B lifting the ban restores A's vouch", ok(pub_until(w, lambda: X.ev("restored"), ok)))
    with open(os.path.join(r.dir, "bans.txt"), "a") as f: f.write("# by hand\n%s\n" % B.pk)
    check("B a hand edit of bans.txt reloads (hex accepted)", rejected(pub_until(w, lambda: B.ev("hand ban"), rejected, 10)))
    ra = rpc(r, ADMIN, "allowpubkey", [Z.pk, "friend"])
    check("B NIP-86 allowpubkey of an untrusted key", ra is not None and ra.get("result") is True, str(ra))
    check("B the allow list admits an untrusted key", ok(w.publish(Z.ev("allowed"))))
    check("B with an allow list, trusted keys still publish (union)", ok(w.publish(C.ev("trusted, not listed"))))
    check("B with an allow list, strangers are still refused", refused(w.publish(W2.ev("stranger"))))
    with open(os.path.join(r.dir, "bans.txt"), "a") as f: f.write(npub(Z.pk) + "\n")
    check("B a ban wins over the allow list", rejected(pub_until(w, lambda: Z.ev("allowed but banned"), rejected, 10)))
    check("B the admin is exempt", ok(w.publish(ADMIN.ev("admin"))))
    w.close(); r.stop()
    rc = wot("banned_pubkeys = %s\n" % B.pk)
    wc = WS(rc.port)
    wc.publish(follows(O, A.pk, B.pk))
    check("B a config ban wins over trust", ok(pub_until(wc, lambda: A.ev("ok"), ok)) and rejected(wc.publish(B.ev("banned"))))
    wc.close(); rc.stop()
    # migration: a ban row of an older version (mgmt table) moves to the file
    rc.start(); rc.stop()                                          # the schema exists
    db = sqlite3.connect(rc.db)
    db.execute("INSERT INTO mgmt (list, key, value) VALUES ('ban_pk', ?, 'old ban')", (C.pk,)); db.commit(); db.close()
    rc.start()
    wc = WS(rc.port)
    check("B an old database ban moved to bans.txt", npub(C.pk) + " # old ban" in bans_text(rc), bans_text(rc))
    rows = until(lambda: sqlite3.connect(rc.db).execute("SELECT count(*) FROM mgmt WHERE list = 'ban_pk'").fetchone()[0], 10, ok=lambda n: n == 0)
    check("B ... and its row is gone", rows == 0, str(rows))
    check("B ... and it still holds", rejected(wc.publish(C.ev("migrated ban"))))
    wc.close(); rc.stop()

    # ---- C: depths, restart, handover -------------------------------------
    r = wot("wot_depth = 0\nnip86_url = %s\nnip86_admins = %s\n" % (URL, ADMIN.pk))
    w = WS(r.port)
    w.publish(follows(O, A.pk))
    b = wait_build(r, lambda d, *a: d == 0)
    time.sleep(1.2); b = last_build(r)
    check("C depth 0: ring 0 only, no follow lists read (XΞS t92u)", b is not None and b[2] == 0 and b[5] == 0, str(b))
    check("C depth 0: the owner and an admin publish", ok(w.publish(O.ev("o"))) and ok(w.publish(ADMIN.ev("admin"))))
    check("C depth 0: a follow's note is refused", refused(w.publish(A.ev("note"))))
    wa = WS(r.port); wa.auth(A, "ws://127.0.0.1"); wz = WS(r.port); wz.auth(Z, "ws://127.0.0.1")
    check("C depth 0: a follow's AUTH-ed kind 4 DM to the owner is accepted", ok(wa.publish(A.ev("dm", 4, [["p", O.pk]]))))
    check("C depth 0: a follow's kind 4 to someone without a follow list is refused", refused(wa.publish(A.ev("dm", 4, [["p", Z.pk]]))))
    check("C depth 0: an AUTH-ed stranger's kind 4 to the owner is refused", refused(wz.publish(Z.ev("dm", 4, [["p", O.pk]]))))
    check("C depth 0: a gift wrap to the owner over the follow's AUTH-ed connection is accepted", ok(wa.publish(Key().ev("x", 1059, [["p", O.pk]]))))
    wa.close(); wz.close()
    w.close(); r.stop()
    r = wot("wot_depth = 1\n")
    w = WS(r.port)
    w.publish(follows(O, A.pk, B.pk))
    check("C depth 1: a follow publishes", ok(pub_until(w, lambda: A.ev("d1"), ok)))
    w.publish(follows(A, X.pk)); w.publish(follows(B, X.pk))
    time.sleep(1.5)
    check("C depth 1: level 2 is refused", refused(w.publish(X.ev("l2 at d1"))))
    w.close(); r.stop()
    r = wot("wot_vouches = 0\n")
    w = WS(r.port)
    w.publish(follows(O, A.pk)); pub_until(w, lambda: follows(A, X.pk), ok)
    check("C vouches 0: every level-2 key publishes (one follower)", ok(pub_until(w, lambda: X.ev("no vouch check"), ok)))
    w.close(); r.stop()

    # A 64-bit prefix is not a key. Two different targets sharing one
    # prefix must not combine their votes. Each scan can ask for one key.
    r = wot("wot_vouches = 2\nmax_req_authors = 1\nmax_filter_items = 1\n")
    w = WS(r.port)
    collision = X.pk[:-1] + ("1" if X.pk[-1] == "0" else "0")
    w.publish(follows(O, A.pk, B.pk))
    pub_until(w, lambda: follows(A, X.pk, Y.pk), ok)
    w.publish(follows(B, collision, Y.pk))
    check("C small request limits still allow a full graph scan", ok(pub_until(w, lambda: Y.ev("two votes"), ok)))
    check("C votes require full pubkey equality", rings(r) == [1, 2, 1] and refused(w.publish(X.ev("one vote"))), rings(r))
    check("C owner ban list stored", ok(w.publish(O.ev("", 10084, [["p", A.pk]]))))
    check("C the owner's list also revokes vouches", refused(pub_until(w, lambda: Y.ev("lost A"), refused)))
    wa = WS(r.port); wa.auth(A, "ws://127.0.0.1")
    check("C an owner ban applies to the authenticated sender behind a gift wrap",
          refused(wa.publish(Key().ev("wrap", 1059, [["p", O.pk]])), "blocked:"))
    wa.close()
    with open(r.conf, "a") as f: f.write("\nowner = %s\n" % W2.pk)
    os.kill(r.p.pid, signal.SIGHUP)
    reloaded = until(lambda: "changed startup-only keys" in r.logtext(), 5)
    _, info = r.http("/", {"Accept": "application/nostr+json"})
    check("C reload keeps NIP-11 and WoT on the same owner until restart",
          reloaded and json.loads(info).get("pubkey") == O.pk and refused(w.publish(W2.ev("not yet"))))
    w.close(); r.stop()

    r = wot("wot_depth = 1\n")
    w = WS(r.port)
    until_at = int(time.time()) + 4
    w.publish(O.ev("", 3, [["p", A.pk], ["expiration", str(until_at)]]))
    check("C a live temporary follow list admits A", ok(pub_until(w, lambda: A.ev("temporary"), ok, 3)))
    check("C list expiry removes trust without waiting for GC or the hourly rebuild",
          refused(pub_until(w, lambda: A.ev("after expiration"), refused, 8)) and time.time() >= until_at)
    w.close(); r.stop()
    # depth 3, 3 vouches (XΞS t85u): rings outward, judged once at the shortest hop
    r = wot("wot_depth = 3\nnip86_url = %s\nnip86_admins = %s\n" % (URL, ADMIN.pk))
    w = WS(r.port)
    R1 = [Key() for _ in range(4)]; P, Q, R, S, S2, T, U, V = (Key() for _ in range(8))
    w.publish(follows(O, *(k.pk for k in R1)))
    pub_until(w, lambda: follows(R1[0], P.pk, Q.pk, R.pk, S.pk, S2.pk), ok)
    for k in R1[1:2]: w.publish(follows(k, P.pk, Q.pk, R.pk, S.pk, S2.pk))
    w.publish(follows(R1[2], P.pk, Q.pk, R.pk))
    check("C3 ring 2 with 3 vouches publishes", ok(pub_until(w, lambda: P.ev("ring 2"), ok)))
    check("C3 ring 2 with 2 vouches is refused", refused(w.publish(S.ev("2 vouches"))))
    rs = rpc(r, ADMIN, "allowpubkey", [S.pk, "store the rejected key's list"])      # its list is stored, but must not count
    check("C3 (allow-listed so its list is stored)", rs is not None and rs.get("result") is True, str(rs))
    check("C3 the rejected key's list stored", ok(w.publish(follows(S, V.pk))))
    for k in (P, Q, R): pub_until(w, lambda k=k: follows(k, T.pk, S2.pk, *( [U.pk] if k is not R else [] ), *( [V.pk] if k is not R else [] )), ok)
    check("C3 ring 3 with 3 accepted ring-2 followers publishes", ok(pub_until(w, lambda: T.ev("ring 3"), ok)))
    check("C3 ring 3 with 2 is refused", refused(w.publish(U.ev("2 vouches"))))
    check("C3 a rejected follower does not count (2 accepted + 1 rejected)", refused(w.publish(V.ev("rejected voucher"))))
    check("C3 rejected at hop 2 stays rejected though 3 ring-2 keys follow it", refused(w.publish(S2.ev("judged once"))))
    b = wait_build(r, lambda d, n, l1, l2, l3, *a: l3 == 1)
    check("C3 counts: rings 1 / 2 / 3 = 4 / 3 / 1", b is not None and b[2:5] == (4, 3, 1), str(b))
    w.close(); r.stop()
    r = wot("wot_depth = 2\n")
    w = WS(r.port)
    w.publish(follows(O, A.pk, B.pk))
    check("C a follow publishes", ok(pub_until(w, lambda: A.ev("d2"), ok)))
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
          "wot: depth 2, 3 in graph" in tail and tail.find("wot: depth 2, 3 in graph") < tail.find("listening on :"))
    check("C no connection closed in the handover", all(l.endswith("closed 0") for l in r.logtext().splitlines() if "ngws: handover:" in l))
    w.close(); r.stop()

    # ---- D: configuration -------------------------------------------------
    r = Relay("wot = on\nacquire = 0\nrelay_pubkey = %s\n" % O.pk)
    w = WS(r.port)
    check("D relay_pubkey (hex) is the owner too", ok(w.publish(O.ev("hex owner"))) and refused(w.publish(Z.ev("no"))))
    w.close(); r.stop()
    try:
        Relay("wot = on\n")
        check("D wot on without an owner refuses to start", False)
    except RuntimeError as e:
        check("D wot on without an owner refuses to start", "set owner = <npub> or wot = off" in str(e), str(e)[-300:])
    conf = os.path.join(r.dir, "noowner.conf")
    open(conf, "w").write("relay_name = x\n")
    p = subprocess.run([BIN, "--config", conf, "--db", os.path.join(r.dir, "x.sqlite"), "--check-config"], capture_output=True, text=True, timeout=30)
    check("D --check-config fails without an owner (the default wot = on)", p.returncode != 0 and "set owner = <npub> or wot = off" in p.stderr, p.stderr[-300:])
    # XΞS t90u (b): the generated relay key is an optional placeholder, never the owner.
    # Start once with wot = off so main.c generates nsec.key and writes relay_self into the
    # config; then the same config with wot = on (and --check-config) must still refuse.
    r = Relay("")
    r.stop()
    txt = open(r.conf).read()
    check("D t90u: the placeholder key and relay_self exist", os.path.exists(os.path.join(r.dir, "nsec.key")) and
          re.search(r"(?m)^relay_self\s*=\s*npub1", txt) is not None, txt[-300:])
    open(r.conf, "w").write(re.sub(r"(?m)^wot\s*=.*$", "wot = on", txt))
    p = subprocess.run([BIN, "--config", r.conf, "--db", r.db, "--check-config"], capture_output=True, text=True, timeout=30)
    check("D t90u: --check-config with only a placeholder key refuses", p.returncode != 0 and "set owner = <npub> or wot = off" in p.stderr, p.stderr[-300:])
    p = subprocess.run([BIN, "--port", "0", "--config", r.conf, "--db", r.db], capture_output=True, text=True, timeout=30, cwd=r.dir)
    check("D t90u: startup with only a placeholder key refuses", p.returncode != 0 and "set owner = <npub> or wot = off" in p.stderr, p.stderr[-300:])
    check("D t90u: the placeholder is not an owner (no wot line was logged)", "wot: depth" not in p.stdout + p.stderr)
    # an explicit relay_secret_key_file (a chosen relay key) is not an owner either
    open(r.conf, "w").write("wot = on\nrelay_secret_key_file = %s\n" % os.path.join(r.dir, "nsec.key"))
    p = subprocess.run([BIN, "--port", "0", "--config", r.conf, "--db", r.db], capture_output=True, text=True, timeout=30, cwd=r.dir)
    check("D t90u: a relay key without owner = ... refuses too", p.returncode != 0 and "set owner = <npub> or wot = off" in p.stderr, p.stderr[-300:])
    # XΞS t91u: wot on and acquire unset -> acquisition on (a local dead upstream: nothing leaves the box);
    # an explicit acquire = 0 is respected; wot off leaves the default (off)
    up = "acquire_relays = ws://127.0.0.1:1\nacquire_reconnect_min_ms = 1000\nacquire_reconnect_max_ms = 2000\n"
    r = Relay("wot = on\nowner = %s\n%s" % (npub(O.pk), up))
    check("D wot on, acquire unset: acquire = 1 (acquire: 1 upstream relay(s))", "acquire: 1 upstream relay(s)" in r.logtext(), r.logtext()[-300:])
    r.stop()
    r = Relay("wot = on\nowner = %s\nacquire = 0\n%s" % (npub(O.pk), up))
    check("D wot on, explicit acquire = 0: respected (no acquire)", "acquire: " not in r.logtext(), r.logtext()[-300:])
    r.stop()
    r = Relay("wot = on\nowner = %s\nacquire = 1\n%s" % (npub(O.pk), up))
    check("D wot on, explicit acquire = 1", "acquire: 1 upstream relay(s)" in r.logtext())
    r.stop()
    r = Relay("wot = off\n%s" % up)
    check("D wot off, acquire unset: unchanged (no acquire)", "acquire: " not in r.logtext(), r.logtext()[-300:])
    r.stop()
    r = Relay("wot = on\nacquire = 0\nowner = %s\n" % npub(O.pk))
    check("D defaults (XΞS t87u): depth 3", "wot: depth 3," in r.logtext(), r.logtext()[-300:])
    w = WS(r.port)
    w.publish(follows(O, A.pk, B.pk)); pub_until(w, lambda: follows(A, X.pk), ok); w.publish(follows(B, X.pk))
    check("D defaults: 2 vouches admit ring 2", ok(pub_until(w, lambda: X.ev("2 vouches"), ok)))
    w.close(); r.stop()
    # XΞS t98u (supersedes t87u's cap of 6): wot_depth goes up to 1000, nothing above 6 is refused
    open(conf, "w").write("wot = off\nwot_depth = 1000\n")
    p = subprocess.run([BIN, "--config", conf, "--db", os.path.join(r.dir, "x.sqlite"), "--check-config"], capture_output=True, text=True, timeout=30)
    check("D --check-config accepts wot_depth = 1000 (t98u)", p.returncode == 0, p.stderr[-300:])
    for bad in ("wot_depth = -1", "wot_depth = 1001", "owner = npub1notakey", "wot = maybe", "wot_refresh_interval = 5", "wot_roots = x"):
        try:
            Relay("wot = on\nacquire = 0\nowner = %s\n%s\n" % (O.pk, bad))
            check("D rejects " + bad, False)
        except RuntimeError:
            check("D rejects " + bad, True)
    r = Relay("")                                    # the harness's "wot = off"
    w = WS(r.port)
    check("D wot = off: anyone publishes", ok(w.publish(Z.ev("open relay"))))
    head, body = r.http("/", {"Accept": "application/nostr+json"})
    check("D wot = off: NIP-11 restricted_writes false", json.loads(body).get("limitation", {}).get("restricted_writes") is False)
    check("D wot = off: no wot log line", "wot:" not in r.logtext())
    w.close(); r.stop()

    # ---- F: depth 6 (XΞS t87u) and the early stop -------------------------
    # two keys per ring, each followed by both keys of the ring before: 2 vouches each
    r = Relay("wot = on\nacquire = 0\nowner = %s\nwot_depth = 6\nwot_vouches = 2\n" % npub(O.pk))
    w = WS(r.port)
    ring = [[Key(), Key()] for _ in range(8)]                         # ring[1..7]; ring[0] unused
    w.publish(follows(O, *(k.pk for k in ring[1])))
    for n in range(1, 7):
        for k in ring[n]:
            pub_until(w, lambda k=k, n=n: follows(k, *(x.pk for x in ring[n + 1])), ok)
    check("F ring 6 publishes at depth 6", ok(pub_until(w, lambda: ring[6][0].ev("ring 6"), ok)))
    check("F hop 7 is refused at depth 6", refused(w.publish(ring[7][0].ev("hop 7"))))
    until(lambda: rings(r) == [1, 2, 2, 2, 2, 2, 2], 20)
    check("F rings 0..6 = 1 2 2 2 2 2 2", rings(r) == [1, 2, 2, 2, 2, 2, 2], str(rings(r)))
    w.close(); r.stop()
    r = Relay("wot = on\nacquire = 0\nowner = %s\nwot_depth = 6\nwot_vouches = 2\n" % npub(O.pk))
    w = WS(r.port)
    w.publish(follows(O, A.pk, B.pk)); pub_until(w, lambda: follows(A, X.pk), ok)   # ring 2: X has 1 vouch, rejected
    until(lambda: rings(r) == [1, 2, 0], 20)
    check("F a ring that adds no one stops the build (log ends at ring 2, not 6)", rings(r) == [1, 2, 0], str(rings(r)))
    w.close(); r.stop()
    # XΞS t98u: depth 1000 starts; the same chain admits hop 7 and the build stops after the last ring with keys
    r = Relay("wot = on\nacquire = 0\nowner = %s\nwot_depth = 1000\nwot_vouches = 2\n" % npub(O.pk))
    check("F wot_depth = 1000 starts (t98u)", "wot: depth 1000," in r.logtext(), r.logtext()[-300:])
    w = WS(r.port)
    w.publish(follows(O, *(k.pk for k in ring[1])))
    for n in range(1, 8):
        for k in ring[n]:
            pub_until(w, lambda k=k, n=n: follows(k, *(x.pk for x in ring[n + 1])) if n + 1 < len(ring) else follows(k), ok)
    check("F hop 7 publishes at depth 1000", ok(pub_until(w, lambda: ring[7][0].ev("hop 7"), ok)))
    until(lambda: (rings(r) or [])[:8] == [1, 2, 2, 2, 2, 2, 2, 2], 20)
    rs = rings(r)
    check("F depth 1000: rings 0..7 = 1 2 x7, then the build stops (at most one empty ring logged)",
          rs[:8] == [1, 2, 2, 2, 2, 2, 2, 2] and len(rs) <= 9, str(rs))
    w.close(); r.stop()

    # ---- E: a large graph -------------------------------------------------
    if os.environ.get("NG_WOT_BIG", "1") != "0":
        san = "main_" in os.environ.get("RELAY_BIN", "")      # sanitizer builds: a smaller graph
        big(int(os.environ.get("NG_WOT_FOLLOWS", "400" if san else "2000")), int(os.environ.get("NG_WOT_PER_LIST", "250" if san else "500")),
            int(os.environ.get("NG_WOT_POOL", "20000" if san else "100000")))

def rss_kib(pid):
    for line in open("/proc/%d/status" % pid):
        if line.startswith("VmRSS:"): return int(line.split()[1])
    return 0

def big(nf, per, pool_n):
    import random
    rnd = random.Random(7)
    r = wot("max_event_tags = 100000\nmax_event_size = 4M\nmax_message_length = 8M\n")
    rss0 = rss_kib(r.p.pid)
    fk = [Key() for _ in range(nf)]
    pool = ["%064x" % rnd.getrandbits(256) for _ in range(pool_n)]
    w = WS(r.port)
    t0 = time.monotonic()
    check("E the owner follows %d keys" % nf, ok(w.publish(follows(O, *[k.pk for k in fk]), timeout=30)))
    wait_build(r, lambda d, n, l1, *a: l1 == nf, 60)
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
    b = wait_build(r, lambda d, n, l1, l2, l3, lists, *a: lists == nf + 1, 120)
    check("E the final build saw every list", b is not None and b[5] == nf + 1, str(b))
    votes = {}
    for e in evs:
        for t in e["tags"]: votes[t[1]] = votes.get(t[1], 0) + 1
    expect = sum(1 for p in pool if votes.get(p, 0) >= 3)
    if b:
        d, n, l1, l2, l3, lists, missing, ms, snap_kib, vote_kib = b
        print("PERF wot big: follows=%d per_list=%d pool=%d edges=%d -> in_graph=%d (level 2: %d) build_ms=%d snapshot_kib=%d "
              "vote_table_kib=%d publish_s=%.1f rss_before_kib=%d rss_after_kib=%d builds=%d"
              % (nf, per, pool_n, nf * per, n, l2, ms, snap_kib, vote_kib, pub_s, rss0, rss_kib(r.p.pid), builds(r)), flush=True)
        check("E the build is under 5 s", ms < 5000, "%d ms" % ms)
    check("E level 2 matches an independent count of keys with >= 3 vouches", b is not None and b[3] == expect, "%s vs %d" % (b and b[3], expect))
    check("E a follow publishes", ok(w.publish(fk[0].ev("big"))))
    check("E a stranger is refused", refused(w.publish(Z.ev("big"))))
    t1 = time.monotonic()
    n0 = r.logtext().count("listening on :")
    os.kill(r.p.pid, signal.SIGUSR2)
    live = until(lambda: r.logtext().count("listening on :") > n0, 60, step=0.01)
    print("PERF wot big: SIGUSR2 to listening %.2f s (includes the rebuild)" % (time.monotonic() - t1), flush=True)
    check("E live handover with the big graph", live and ok(w.publish(fk[1].ev("after"))))
    w.close(); r.stop()

main()
sys.exit(summary())
