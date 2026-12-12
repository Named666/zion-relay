"""NIP-86 relay management API, end to end over HTTP with real NIP-98
signing: every method, the auth / request negative cases, and the effects
(admission, banned events gone from REQ / COUNT / search / live, blocked IPs
refused and swept, NIP-11 changes, NIP-43 claims and roles) surviving a
SIGKILL restart. SIGUSR2 empties the in-memory NIP-98 replay ring (expected).
Spec: NIP-86 / NIP-43 @62d5fed, NIP-98 @ae0fd96."""
import base64, hashlib, json, os, signal, socket, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, npub, summary, until

URL = "https://relay.example.com/"          # nip86_url: what nginx serves (TLS terminated)
CT = "application/nostr+json+rpc"
ADMIN, OTHER = Key(), Key()
RELAY = Key()
CONF_BANNED = Key()
ALL_METHODS = {
    "supportedmethods", "banpubkey", "unbanpubkey", "listbannedpubkeys", "allowpubkey", "unallowpubkey",
    "listallowedpubkeys", "createrole", "editrole", "deleterole", "assignrole", "unassignrole", "listclaims",
    "createclaim", "deleteclaim", "listeventsneedingmoderation", "allowevent", "unallowevent", "banevent",
    "unbanevent", "listbannedevents", "listallowedevents", "changerelayname", "changerelaydescription",
    "changerelayicon", "allowkind", "disallowkind", "listallowedkinds", "listdisallowedkinds", "blockip",
    "unblockip", "listblockedips"}
NIP43_METHODS = {"createrole", "editrole", "deleterole", "assignrole", "unassignrole", "listclaims", "createclaim", "deleteclaim"}
_xff = [0]


def rec(field, val, reason, source="api"):
    return {field: val, "reason": reason, "source": source}


def fresh_ip():
    """A distinct client address per negative case (X-Forwarded-For from the
    trusted 127.0.0.1), so the failed-auth limiter only fires where tested."""
    _xff[0] += 1
    return "198.51.100.%d" % _xff[0]


def auth_header(body, key=ADMIN, u=URL, mtag="POST", payload=True, ca=None, kind=27235, tamper=False, nonce=True):
    # WatchTower adds a nonce so two clicks in the same second get different
    # ids. Norma does not; identical requests share an id and hit the retry cache.
    tags = [["u", u], ["method", mtag]]
    if nonce is True: tags.append(["nonce", os.urandom(4).hex()])
    elif nonce: tags.append(["nonce", nonce])
    if payload is True: tags.append(["payload", hashlib.sha256(body).hexdigest()])
    elif payload: tags.append(["payload", payload])
    ev = key.ev("", kind, tags, ca=ca)
    if tamper: ev["sig"] = ("0" if ev["sig"][0] != "0" else "1") + ev["sig"][1:]
    return "Nostr " + base64.b64encode(json.dumps(ev).encode()).decode()


def http(r, path="/", headers=None, method="POST", body=b""):
    head, payload = r.http(path, headers or {}, method, body)
    status = int(head.split(" ", 2)[1]) if head.startswith("HTTP/1.1 ") else 0
    try: doc = json.loads(payload) if payload else None
    except ValueError: doc = None
    return status, doc, head


def rpc(r, method, params=None, key=ADMIN, ip="127.0.0.1", body=None, ctype=CT, authz=None, **kw):
    if body is None: body = json.dumps({"method": method, "params": params if params is not None else []}).encode()
    h = {"X-Forwarded-For": ip}
    if ctype is not None: h["Content-Type"] = ctype
    a = authz if authz is not None else auth_header(body, key, **kw)
    if a: h["Authorization"] = a
    return http(r, "/", h, "POST", body)


def ok(r, method, params=None):
    st, doc, _ = rpc(r, method, params)
    return st == 200 and isinstance(doc, dict) and "error" not in doc, doc


def result(r, method, params=None):
    st, doc, _ = rpc(r, method, params)
    return doc.get("result") if st == 200 and isinstance(doc, dict) and "error" not in doc else ("ERR", st, doc)


def err(r, method, params=None):
    st, doc, _ = rpc(r, method, params)
    return st == 200 and isinstance(doc, dict) and doc.get("result") is None and bool(doc.get("error")), doc


def nip11(r, ip="127.0.0.1"):
    head, body = r.http("/", {"Accept": "application/nostr+json", "X-Forwarded-For": ip})
    try: return int(head.split(" ", 2)[1]), json.loads(body)
    except ValueError: return int(head.split(" ", 2)[1]), None


def relay(extra=""):
    d = tempfile.mkdtemp(); kf = os.path.join(d, "relay.key")
    open(kf, "w").write(RELAY.sk.secret.hex() + "\n"); os.chmod(kf, 0o600)
    return Relay("relay_secret_key_file = %s\nnip43 = 1\nnip42 = 1\nnip86_url = %s\nnip86_admins = %s\n"
                 "relay_name = Config Name\ninvite_codes = confcode\nbanned_pubkeys = %s\nbanned_ips = 203.0.113.9\n%s"
                 % (kf, URL, ADMIN.pk, CONF_BANNED.pk, extra))


def ws_ip(r, ip):
    return WS(r.port, headers=("X-Forwarded-For: %s\r\n" % ip).encode())


def main():
    r = relay()
    st, d = nip11(r)
    check("NIP-11 lists 86 while enabled", st == 200 and 86 in d.get("supported_nips", []), d.get("supported_nips"))
    sm = result(r, "supportedmethods")
    check("supportedmethods: exactly the 32 methods of the spec", isinstance(sm, list) and set(sm) == ALL_METHODS and len(sm) == 32, sm)

    # ---- auth and request negatives ----
    body = json.dumps({"method": "supportedmethods", "params": []}).encode()
    st, doc, head = rpc(r, "supportedmethods", ip=fresh_ip(), authz="")
    check("no Authorization -> 401 + WWW-Authenticate", st == 401 and "www-authenticate: nostr" in head.lower() and doc.get("error"), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), authz="Basic Zm9vOmJhcg==")
    check("wrong scheme -> 401", st == 401, (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), authz="Nostr !!!notbase64")
    check("not base64 -> 401", st == 401, (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), authz="Nostr " + base64.b64encode(b"{not json").decode())
    check("token not an event -> 401", st == 401, (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), tamper=True)
    check("bad signature -> 401", st == 401 and "signature" in doc.get("error", ""), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), kind=27236)
    check("wrong kind -> 401", st == 401, (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), u="https://other.example.com/")
    check("wrong u (host) -> 401", st == 401 and '"u"' in doc.get("error", ""), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), u="http://relay.example.com/")
    check("wrong u (https downgraded to http) -> 401", st == 401, (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), u="https://relay.example.com/admin")
    check("wrong u (path) -> 401", st == 401, (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), u="wss://RELAY.example.com:443")
    check("u = the wss:// twin, case and default port normalized -> 200", st == 200 and doc.get("result"), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), mtag="GET")
    check("wrong method tag -> 401", st == 401 and "method" in doc.get("error", ""), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), payload="00" * 32)
    check("wrong payload hash -> 401", st == 401 and "payload" in doc.get("error", ""), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), payload=False)
    check("missing payload tag (required by NIP-86) -> 401", st == 401 and "payload" in doc.get("error", ""), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), ca=int(time.time()) - 120)
    check("stale created_at -> 401", st == 401 and "created_at" in doc.get("error", ""), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), ca=int(time.time()) + 120)
    check("future created_at -> 401", st == 401, (st, doc))
    a = auth_header(body)
    st1, doc1, _ = rpc(r, "supportedmethods", ip=fresh_ip(), body=body, authz=a)
    st2, doc2, _ = rpc(r, "supportedmethods", ip=fresh_ip(), body=body, authz=a)
    check("identical request retried: cached 200, same result",
          st1 == 200 and st2 == 200 and doc1 == doc2 and doc2.get("result"), (st1, st2, doc1, doc2))
    st, doc, _ = rpc(r, "supportedmethods", key=OTHER, ip=fresh_ip())
    check("valid event by a non-admin -> 403", st == 403 and doc.get("error", "").startswith("restricted:"), (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip(), ctype="application/json")
    check("wrong Content-Type (POST) -> 415", st == 415, (st, doc))
    st, doc, _ = http(r, "/", {"Content-Type": CT, "Authorization": auth_header(b"")}, "GET")
    check("GET with the rpc Content-Type -> 405", st == 405, (st, doc))
    st, doc, _ = http(r, "/admin", {"Content-Type": CT, "Authorization": auth_header(b"{}")}, "POST", b"{}")
    check("another path -> 404", st == 404, (st, doc))
    st, doc, _ = rpc(r, "x", ip=fresh_ip(), body=b'{"method": "supportedmethods", "params": [}')
    check("malformed JSON -> 400 with a JSON error", st == 400 and doc.get("error"), (st, doc))
    st, doc, _ = rpc(r, "x", ip=fresh_ip(), body=b'{"method": 5, "params": []}')
    check("method not a string -> 400", st == 400, (st, doc))
    st, doc, _ = rpc(r, "x", ip=fresh_ip(), body=b'["supportedmethods"]')
    check("body not an object -> 400", st == 400, (st, doc))
    st, doc, _ = rpc(r, "nosuchmethod")
    check("unknown method -> 200 {result: null, error}", st == 200 and doc.get("result") is None and "not supported" in doc.get("error", ""), (st, doc))
    st, doc, _ = rpc(r, "x", body=b'{"method": "banpubkey", "params": "abc"}')
    check("params not an array -> error", st == 200 and doc.get("error"), (st, doc))
    for m, p, why in (("banpubkey", ["xyz"], "short pubkey"), ("banpubkey", [], "missing param"), ("banpubkey", [5], "number pubkey"),
                      ("banevent", ["g" * 64], "non-hex id"), ("allowkind", [70000], "kind out of range"),
                      ("allowkind", ["abc"], "kind not a number"), ("allowkind", [1.5], "fractional kind"),
                      ("blockip", ["1.2.3.4:80"], "ip with port"), ("blockip", ["not-an-ip"], "not an ip"),
                      ("changerelayicon", ["ftp://x/y.png"], "icon not http(s)"), ("changerelayname", ["x" * 200], "name too long"),
                      ("banpubkey", [ADMIN.pk, "r" * 2000], "reason too long"), ("createrole", ["r1", "L", "D", 400, 1], "color > 360"),
                      ("createclaim", ["has space"], "claim with a space")):
        e, doc = err(r, m, p)
        check("bad params (%s) -> error" % why, e, doc)
    # body cap: Content-Length over 64 KiB is refused before the body is read
    s = socket.create_connection(("127.0.0.1", r.port), timeout=5)
    s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: " + CT.encode() + b"\r\nContent-Length: 70000\r\n\r\n")
    data = s.recv(4096); s.close()
    check("body over 64 KiB -> 413", data.startswith(b"HTTP/1.1 413"), data[:40])
    # the client hangs up before the deferred reply (FIN after the request,
    # then RST): the job still runs, the reply is dropped, the relay keeps
    # serving (also run under the ASan/TSan tiers)
    def hangup(pk, rst):
        b = json.dumps({"method": "banpubkey", "params": [pk, "hangup"]}).encode()
        s = socket.create_connection(("127.0.0.1", r.port), timeout=5)
        if rst: s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        s.sendall(("POST / HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nAuthorization: %s\r\nContent-Length: %d\r\n\r\n"
                   % (CT, auth_header(b), len(b))).encode() + b)
        s.close()
    def banned():
        lb = result(r, "listbannedpubkeys")
        return {x["pubkey"] for x in lb} if isinstance(lb, list) else set()
    fin, rst = [Key().pk for _ in range(20)], [Key().pk for _ in range(20)]
    for pk in fin: hangup(pk, False)
    for pk in rst: hangup(pk, True)
    until(lambda: banned() >= set(fin), 10)
    check("client gone before the reply: relay serves, the 20 FIN-closed bans committed", set(fin) <= banned(), len(set(fin) & banned()))
    now = banned()
    for pk in fin + rst:
        if pk in now: ok(r, "unbanpubkey", [pk])
    check("hang-up bans removed again", not (set(fin + rst) & banned()))
    limited = "198.51.100.250"
    sts = [rpc(r, "supportedmethods", ip=limited, tamper=True)[0] for _ in range(11)]
    st, _, _ = rpc(r, "supportedmethods", ip=limited)
    check("10 failed auths a minute from one address -> 429 (even with a valid one)", sts[:10] == [401] * 10 and sts[10] == 429 and st == 429, (sts, st))
    st, doc, _ = rpc(r, "supportedmethods", ip=fresh_ip())
    check("other addresses unaffected", st == 200, (st, doc))

    # ---- pubkeys ----
    alice, bob, carol, dave = Key(), Key(), Key(), Key()
    w = WS(r.port)
    check("banpubkey -> true", ok(r, "banpubkey", [bob.pk, "spam"])[0])
    m = w.publish(bob.ev("hi from bob"))
    check("banned pubkey's EVENT -> OK false blocked:", m and m[2] is False and m[3].startswith("blocked:"), m)
    lb = result(r, "listbannedpubkeys")
    check("listbannedpubkeys: NIP-86 ban with reason + config ban marked nostrogotho.conf",
          rec("pubkey", bob.pk, "spam", "file") in lb and rec("pubkey", CONF_BANNED.pk, "nostrogotho.conf", "config") in lb, lb)
    bans = open(os.path.join(r.dir, "bans.txt")).read()
    check("banpubkey wrote the ban file (npub # reason, XΞS t82u)", npub(bob.pk) + " # spam" in bans, bans)
    e, doc = err(r, "unbanpubkey", [CONF_BANNED.pk])
    check("unbanpubkey of a config ban -> error (edit the config)", e and "nostrogotho.conf" in doc["error"], doc)
    e, doc = err(r, "allowpubkey", [CONF_BANNED.pk])
    check("allowpubkey of a config ban -> error", e, doc)
    check("unbanpubkey -> true", ok(r, "unbanpubkey", [bob.pk])[0])
    m = w.publish(bob.ev("bob again"))
    check("unbanned: bob publishes", m and m[2] is True, m)
    check("unbanpubkey did not allow-list bob", result(r, "listallowedpubkeys") == [], result(r, "listallowedpubkeys"))
    check("allowpubkey -> true", ok(r, "allowpubkey", [carol.pk, "friend"])[0])
    check("listallowedpubkeys", result(r, "listallowedpubkeys") == [rec("pubkey", carol.pk, "friend")], result(r, "listallowedpubkeys"))
    _, d = nip11(r)
    check("NIP-11 restricted_writes while the allow list is set", d["limitation"]["restricted_writes"] is True, d["limitation"])
    m = w.publish(dave.ev("dave not allowed"))
    check("allow list set: other pubkey -> restricted:", m and m[2] is False and m[3].startswith("restricted:"), m)
    m = w.publish(carol.ev("carol allowed"))
    check("allow-listed pubkey publishes", m and m[2] is True, m)
    m = w.publish(ADMIN.ev("admin writes"))
    check("NIP-86 admin publishes past the allow list", m and m[2] is True, m)
    dev = dave.ev("dave's one allowed event")
    check("allowevent -> true", ok(r, "allowevent", [dev["id"], "ok this one"])[0])
    m = w.publish(dev)
    check("allow-listed event passes the pubkey allow list", m and m[2] is True, m)
    check("listallowedevents", result(r, "listallowedevents") == [rec("id", dev["id"], "ok this one")], result(r, "listallowedevents"))
    check("unallowevent -> true", ok(r, "unallowevent", [dev["id"]])[0] and result(r, "listallowedevents") == [])
    check("banpubkey removes it from the allow list", ok(r, "banpubkey", [carol.pk])[0] and result(r, "listallowedpubkeys") == []
          and rec("pubkey", carol.pk, "", "file") in result(r, "listbannedpubkeys"), result(r, "listbannedpubkeys"))
    check("allowpubkey removes it from the ban list", ok(r, "allowpubkey", [carol.pk])[0] and
          all(x["pubkey"] != carol.pk for x in result(r, "listbannedpubkeys")), result(r, "listbannedpubkeys"))
    check("unallowpubkey -> true, list empty", ok(r, "unallowpubkey", [carol.pk])[0] and result(r, "listallowedpubkeys") == [])
    m = w.publish(dave.ev("open again"))
    check("allow list empty: writes open again", m and m[2] is True, m)

    # ---- banevent: gone from REQ, COUNT, search, live ----
    target = alice.ev("the zebrafish event")
    m = w.publish(target)
    check("target stored", m and m[2] is True, m)
    found = until(lambda: len(w.req("s0", {"search": "zebrafish"})[0]), secs=30)
    check("searchable before the ban", found == 1, found)
    rep = OTHER.ev("spam!", 1984, [["e", target["id"], "spam"], ["p", alice.pk]])
    check("report stored", w.publish(rep)[2] is True)
    q = result(r, "listeventsneedingmoderation")
    check("listeventsneedingmoderation: the reported event with the report type", q == [{"id": target["id"], "reason": "reported: spam"}], q)
    live = WS(r.port)
    live.send(["REQ", "live", {"authors": [alice.pk]}])
    until(lambda: live.recv(0.2) is not None and False, secs=1)       # drain EVENT/EOSE
    check("banevent -> true", ok(r, "banevent", [target["id"], "illegal"])[0])
    evs, _ = w.req("q1", {"ids": [target["id"]]})
    check("banned event gone from REQ", evs == [], evs)
    _, cnt = w.req("c1", {"ids": [target["id"]]}, verb="COUNT")
    check("banned event gone from COUNT", cnt and cnt[0] == "COUNT" and cnt[2].get("count") == 0, cnt)
    evs, _ = w.req("s1", {"search": "zebrafish"})
    check("banned event gone from search", evs == [], evs)
    m = w.publish(target)
    check("republishing the banned event -> OK false blocked:", m and m[2] is False and m[3].startswith("blocked:"), m)
    got = live.recv(1.0)
    check("banned event not delivered live", got is None or got[0] != "EVENT", got)
    check("listbannedevents", result(r, "listbannedevents") == [rec("id", target["id"], "illegal")], result(r, "listbannedevents"))
    check("moderated events leave the queue", result(r, "listeventsneedingmoderation") == [], result(r, "listeventsneedingmoderation"))
    other = alice.ev("not banned")
    check("other events of the author unaffected", w.publish(other)[2] is True)
    check("allowevent of a banned event lifts the ban", ok(r, "allowevent", [target["id"]])[0] and result(r, "listbannedevents") == [])
    check("banevent again (removes it from the allow list)", ok(r, "banevent", [target["id"], "illegal"])[0] and result(r, "listallowedevents") == [])

    # ---- NIP-11 ----
    check("changerelayname -> true", ok(r, "changerelayname", ["New Name"])[0])
    check("changerelaydescription -> true", ok(r, "changerelaydescription", ["line one\nline two"])[0])
    check("changerelayicon -> true", ok(r, "changerelayicon", ["https://relay.example.com/icon.png"])[0])
    _, d = nip11(r)
    check("NIP-11 shows the changes at once", d.get("name") == "New Name" and d.get("description") == "line one\nline two"
          and d.get("icon") == "https://relay.example.com/icon.png", d)

    # ---- IPs ----
    victim = ws_ip(r, "192.0.2.77")
    victim.send(["REQ", "v", {"kinds": [1], "limit": 1}])
    check("blockip -> true", ok(r, "blockip", ["192.0.2.77", "abuse"])[0])
    def closed():
        m = victim.recv(0.3)
        return victim.closed
    check("blockip closes the address's open connection", until(closed, secs=5), victim.closed)
    again = ws_ip(r, "192.0.2.77")
    m = again.recv(3)
    check("new connection from the blocked address refused", m and m[0] == "NOTICE" and "blocked" in m[1] and (again.recv(3) is None), m)
    st, _ = nip11(r, "192.0.2.77")
    check("NIP-11 from the blocked address -> 403", st == 403, st)
    st, doc, _ = rpc(r, "supportedmethods", ip="192.0.2.77")
    check("the API still answers a blocked address (an admin can unblock)", st == 200, (st, doc))
    check("blockip IPv6 and v4-mapped forms", ok(r, "blockip", ["2001:DB8::1"])[0] and ok(r, "blockip", ["::ffff:192.0.2.78", "m"])[0])
    li = result(r, "listblockedips")
    check("listblockedips: canonical addresses + config ban", rec("ip", "192.0.2.77", "abuse") in li and rec("ip", "2001:db8::1", "") in li
          and rec("ip", "192.0.2.78", "m") in li and rec("ip", "203.0.113.9", "nostrogotho.conf", "config") in li, li)
    e, doc = err(r, "unblockip", ["203.0.113.9"])
    check("unblockip of a config ban -> error", e and "nostrogotho.conf" in doc["error"], doc)
    check("unblockip -> true", ok(r, "unblockip", ["2001:db8::1"])[0] and all(x["ip"] != "2001:db8::1" for x in result(r, "listblockedips")))

    # ---- kinds ----
    check("disallowkind -> true", ok(r, "disallowkind", [7])[0])
    m = w.publish(alice.ev("+", 7))
    check("disallowed kind -> OK false blocked:", m and m[2] is False and "kind 7" in m[3], m)
    check("listdisallowedkinds", result(r, "listdisallowedkinds") == [7], result(r, "listdisallowedkinds"))
    check("allowkind removes it from the disallow list", ok(r, "allowkind", [7])[0] and result(r, "listdisallowedkinds") == []
          and result(r, "listallowedkinds") == [7])
    m = w.publish(alice.ev("kind 1 now", 1))
    check("kind allow list set: other kinds -> blocked:", m and m[2] is False and "kind 1" in m[3], m)
    check("allowkind 1", ok(r, "allowkind", [1])[0] and result(r, "listallowedkinds") == [1, 7])
    m = w.publish(alice.ev("kind 1 allowed", 1))
    check("allow-listed kind accepted", m and m[2] is True, m)

    # ---- NIP-43 claims and roles ----
    check("listclaims: the configured code", result(r, "listclaims") == ["confcode"], result(r, "listclaims"))
    check("createclaim -> true", ok(r, "createclaim", ["newcode"])[0] and result(r, "listclaims") == ["confcode", "newcode"])
    eve = Key()
    we = WS(r.port); we.auth(eve, "ws://127.0.0.1")
    m = we.publish(eve.ev("", 28934, [["-"], ["claim", "newcode"]]))
    check("NIP-43 join with a createclaim code", m and m[2] is True and m[3].startswith("info: welcome"), m)
    e, doc = err(r, "deleteclaim", ["confcode"])
    check("deleteclaim of a configured code -> error", e, doc)
    check("deleteclaim -> true", ok(r, "deleteclaim", ["newcode"])[0] and result(r, "listclaims") == ["confcode"])
    frank = Key(); wf = WS(r.port); wf.auth(frank, "ws://127.0.0.1")
    m = wf.publish(frank.ev("", 28934, [["-"], ["claim", "newcode"]]))
    check("deleted claim no longer admits", m and m[2] is False and m[3].startswith("restricted:"), m)
    check("createrole -> true", ok(r, "createrole", ["mod", "Moderator", "keeps order", 200, 1])[0])
    created, doc = ok(r, "createrole", ["mod", "x", "y", 1, 1])
    check("createrole of an existing id -> true (idempotent)", created, doc)
    evs, _ = w.req("r1", {"kinds": [33534], "authors": [RELAY.pk]})
    check("33534 role event published", len(evs) == 1 and ["d", "mod"] in evs[0]["tags"] and ["label", "Moderator"] in evs[0]["tags"]
          and ["color", "200"] in evs[0]["tags"] and ["order", "1"] in evs[0]["tags"] and ["-"] in evs[0]["tags"], evs)
    check("editrole -> true", ok(r, "editrole", ["mod", "Mod", "keeps order", 100, 2])[0])
    evs, _ = w.req("r2", {"kinds": [33534], "authors": [RELAY.pk]})
    check("editrole replaces the 33534", len(evs) == 1 and ["label", "Mod"] in evs[0]["tags"] and ["color", "100"] in evs[0]["tags"], evs)
    e, doc = err(r, "editrole", ["nope", "x", "y", 1, 1])
    check("editrole of an unknown id -> error", e, doc)
    e, doc = err(r, "assignrole", [eve.pk, "nope"])
    check("assignrole of an unknown role -> error", e, doc)
    check("assignrole -> true", ok(r, "assignrole", [eve.pk, "mod"])[0])
    evs, _ = w.req("m1", {"kinds": [13534], "authors": [RELAY.pk]})
    check("13534 member tag carries the role", len(evs) == 1 and ["member", eve.pk, "mod"] in evs[0]["tags"], evs)
    check("unassignrole -> true", ok(r, "unassignrole", [eve.pk, "mod"])[0])
    evs, _ = w.req("m2", {"kinds": [13534], "authors": [RELAY.pk]})
    check("13534 without the role", len(evs) == 1 and ["member", eve.pk] in evs[0]["tags"], evs)
    check("assignrole again", ok(r, "assignrole", [eve.pk, "mod"])[0])
    check("createrole a second role", ok(r, "createrole", ["vip", "VIP", "", 50, 3])[0])

    # ---- persistence: SIGKILL right after the replies ----
    r.stop(signal.SIGKILL); r.start()
    w = WS(r.port)
    m = w.publish(alice.ev("kind 1 after restart", 1))
    check("restart: kind allow list kept", m and m[2] is True and result(r, "listallowedkinds") == [1, 7])
    lb = [x["pubkey"] for x in result(r, "listbannedpubkeys")]
    check("restart: bans kept", bob.pk not in lb and CONF_BANNED.pk in lb, lb)
    check("restart: banned event still banned and gone", result(r, "listbannedevents") == [rec("id", target["id"], "illegal")]
          and w.req("q2", {"ids": [target["id"]]})[0] == [] and w.publish(target)[2] is False)
    _, d = nip11(r)
    check("restart: NIP-11 overrides kept", d.get("name") == "New Name" and d.get("icon") == "https://relay.example.com/icon.png", d)
    st, _ = nip11(r, "192.0.2.77")
    check("restart: blocked IP still refused", st == 403 and rec("ip", "192.0.2.77", "abuse") in result(r, "listblockedips"), st)
    check("restart: claims kept", result(r, "listclaims") == ["confcode"])
    e1, e2 = ok(r, "editrole", ["vip", "VIP+", "", 50, 3]), ok(r, "createrole", ["mod", "a", "b", 1, 1])
    check("restart: roles kept (createrole of existing id is still true)", e1[0] and e2[0], (e1, e2))
    check("assignrole a second role", ok(r, "assignrole", [eve.pk, "vip"])[0])
    mem, _ = w.req("m4", {"kinds": [13534], "authors": [RELAY.pk]})
    tag = next((x for x in mem[0]["tags"] if x[:2] == ["member", eve.pk]), None) if mem else None
    check("restart: the earlier assignment was kept (13534 carries both roles)", tag and sorted(tag[2:]) == ["mod", "vip"], mem)
    check("deleterole -> true", ok(r, "deleterole", ["mod"])[0])
    evs, _ = w.req("r3", {"kinds": [33534], "authors": [RELAY.pk], "#d": ["mod"]})
    dels, _ = w.req("r4", {"kinds": [5], "authors": [RELAY.pk]})
    mem, _ = w.req("m3", {"kinds": [13534], "authors": [RELAY.pk]})
    check("deleterole: 33534 gone, kind 5 for its address, 13534 without it",
          evs == [] and any(["a", "33534:%s:mod" % RELAY.pk] in x["tags"] for x in dels) and ["member", eve.pk, "vip"] in mem[0]["tags"], (evs, dels, mem))
    deleted, doc = ok(r, "deleterole", ["mod"])
    check("deleterole of an unknown id -> true (idempotent)", deleted, doc)
    check("changerelayname '' restores the config value", ok(r, "changerelayname", [""])[0] and nip11(r)[1].get("name") == "Config Name")
    check("unbanevent -> true", ok(r, "unbanevent", [target["id"]])[0] and result(r, "listbannedevents") == [])
    m = w.publish(target)
    check("unbanned event can be published again", m and m[2] is True, m)
    check("unblockip -> true; the address connects", ok(r, "unblockip", ["192.0.2.77"])[0] and nip11(r, "192.0.2.77")[0] == 200)
    r.stop()

    # ---- without NIP-43: no claim / role methods ----
    r = Relay("nip86_url = %s\nnip86_admins = %s\n" % (URL, ADMIN.pk))
    sm = result(r, "supportedmethods")
    check("NIP-43 off: supportedmethods lists the other 24", set(sm) == ALL_METHODS - NIP43_METHODS and len(sm) == 24, sm)
    st, doc, _ = rpc(r, "createclaim", ["x"])
    check("NIP-43 off: createclaim -> method not supported", st == 200 and "not supported" in doc.get("error", ""), doc)
    r.stop()

    # ---- auto (default): enables with pubkey+url; unavailable without them ----
    r = Relay("relay_url = wss://relay.example.com\nrelay_pubkey = %s\n" % OTHER.pk)
    st, doc, _ = rpc(r, "supportedmethods", key=OTHER, u="https://relay.example.com/")
    check("auto: relay_pubkey + relay_url enable the API, 86 in NIP-11",
          st == 200 and isinstance(doc.get("result"), list) and 86 in nip11(r)[1]["supported_nips"], (st, doc))
    st, doc, _ = rpc(r, "supportedmethods", key=ADMIN, u="https://relay.example.com/", ip=fresh_ip())
    check("others are not admins", st == 403, (st, doc))
    r.stop()
    r = Relay("relay_url = wss://relay.example.com\n")
    st, doc, head = rpc(r, "supportedmethods", u="wss://relay.example.com")
    check("auto without admin: 86 absent, rpc not handled, log says unavailable",
          st == 405 and 86 not in nip11(r)[1]["supported_nips"]
          and "www-authenticate: nostr" not in head.lower()
          and "NIP-86 unavailable: no admin/relay_pubkey" in r.logtext(), (st, doc, r.logtext()[-400:]))
    r.stop()
    r = Relay("nip86_admins = %s\n" % ADMIN.pk)
    st, doc, _ = rpc(r, "supportedmethods")
    check("auto without a URL: 86 absent, rpc not handled, log says unavailable",
          st == 405 and 86 not in nip11(r)[1]["supported_nips"]
          and "NIP-86 unavailable: no relay_url" in r.logtext(), (st, doc, r.logtext()[-400:]))
    r.stop()

    # ---- nip86 = off wins even when an admin and a URL are set ----
    r = Relay("nip86 = off\nrelay_url = wss://relay.example.com\nrelay_pubkey = %s\n" % OTHER.pk)
    st, d = nip11(r)
    st2, doc, head = rpc(r, "supportedmethods", key=OTHER, u="https://relay.example.com/")
    check("nip86 = off: 86 absent and rpc not handled even with pubkey and URL",
          st == 200 and 86 not in d.get("supported_nips", []) and st2 == 405
          and "www-authenticate: nostr" not in head.lower()
          and "NIP-86 unavailable:" not in r.logtext()
          and "management API enabled" not in r.logtext(), (st, d.get("supported_nips"), st2, r.logtext()[-400:]))
    r.stop()

    # ---- durable bans stay in force after the API is turned off ----
    victim = Key()
    r = relay()
    check("ban then turn the API off: ban committed", ok(r, "banpubkey", [victim.pk, "kept"])[0])
    open(r.conf, "w").write("nip86 = off\nrelay_url = wss://relay.example.com\nrelay_pubkey = %s\n" % ADMIN.pk)
    r.stop(); r.start()
    w = WS(r.port)
    m = w.publish(victim.ev("should stay blocked"))
    st, d = nip11(r)
    st2, doc, head = rpc(r, "supportedmethods", key=ADMIN, u="https://relay.example.com/")
    check("API off: stored ban still enforced, 86 not advertised, rpc not handled",
          m and m[2] is False and m[3].startswith("blocked:")
          and 86 not in d.get("supported_nips", [])
          and st2 == 405, (m, d.get("supported_nips"), st2, doc))

    # ---- interop: WatchTower and Norma NIP-98 construction (local relay only) ----
    r = relay()
    body = json.dumps({"method": "supportedmethods", "params": []}).encode()
    # WatchTower: u = absolute HTTP URL (URL.toString() trailing slash), 8-byte
    # nonce, payload of the exact body, empty content; on 401/403 it would retry
    # with the websocket form of u. We accept both on the first try.
    wt = auth_header(body, u="https://relay.example.com/", nonce=os.urandom(8).hex())
    st, doc, _ = rpc(r, "supportedmethods", body=body, authz=wt, ip=fresh_ip())
    check("WatchTower: https u + 8-byte nonce + Content-Type -> 200", st == 200 and doc.get("result"), (st, doc))
    wt2 = auth_header(body, u="wss://relay.example.com/", nonce=os.urandom(8).hex())
    st, doc, _ = rpc(r, "supportedmethods", body=body, authz=wt2, ip=fresh_ip())
    check("WatchTower: wss:// twin of u (the 401/403 retry form) -> 200", st == 200 and doc.get("result"), (st, doc))
    # Norma: u = https base with no trailing slash, no nonce, no Content-Type.
    # An identical retry in the same second must succeed (cached response).
    norma_body = json.dumps({"method": "banpubkey", "params": [Key().pk, ""]}).encode()
    norma_u = "https://relay.example.com"   # UrlStore.getBaseUrl(), often no slash
    norma_auth = auth_header(norma_body, u=norma_u, nonce=False)
    st1, d1, _ = rpc(r, "banpubkey", body=norma_body, authz=norma_auth, ctype=None, ip=fresh_ip())
    st2, d2, _ = rpc(r, "banpubkey", body=norma_body, authz=norma_auth, ctype=None, ip=fresh_ip())
    check("Norma: no Content-Type, u without trailing slash, empty reason, same-second retry succeeds",
          st1 == 200 and d1 == {"result": True} and st2 == 200 and d2 == d1, (st1, d1, st2, d2))
    st, doc, _ = rpc(r, "supportedmethods", body=body, authz=auth_header(body), ctype=None, ip=fresh_ip())
    check("POST with no Content-Type is accepted", st == 200 and doc.get("result"), (st, doc))

    # ---- kind allow list: disallowkind of the last allowed kind returns to all kinds ----
    r.stop()
    r = relay()
    w = WS(r.port)
    check("allowkind 1 then 7", ok(r, "allowkind", [1])[0] and ok(r, "allowkind", [7])[0]
          and result(r, "listallowedkinds") == [1, 7])
    check("disallowkind of one allowed kind drops it only (not added to deny)",
          ok(r, "disallowkind", [7])[0] and result(r, "listallowedkinds") == [1]
          and result(r, "listdisallowedkinds") == [])
    m = w.publish(Key().ev("kind 7 while 1 is the only allowed", 7))
    check("kind 7 refused while 1 remains on the allow list", m and m[2] is False, m)
    check("disallowkind of the last allowed kind clears the allow list",
          ok(r, "disallowkind", [1])[0] and result(r, "listallowedkinds") == []
          and result(r, "listdisallowedkinds") == [])
    m1 = w.publish(Key().ev("kind 1 after clear", 1))
    m7 = w.publish(Key().ev("kind 7 after clear", 7))
    check("after the last disallowkind, kinds 1 and 7 publish again",
          m1 and m1[2] is True and m7 and m7[2] is True, (m1, m7))
    check("disallowkind of a kind not on the allow list still fills the deny list",
          ok(r, "disallowkind", [42])[0] and result(r, "listdisallowedkinds") == [42])
    m = w.publish(Key().ev("kind 42 denied", 42))
    check("explicit deny still refuses", m and m[2] is False, m)

    # ---- kind 10084 owner/admin ban list (haven-compatible convention) ----
    r.stop()
    r = relay()
    w = WS(r.port)
    victim, eve, ignored = Key(), Key(), Key()
    ts = int(time.time())
    ev = RELAY.ev("", 10084, [["p", victim.pk], ["p", RELAY.pk], ["p", ADMIN.pk], ["p", "not-a-pubkey"]], ca=ts)
    m = w.publish(ev)
    check("operator kind 10084 stored", m and m[2] is True, m)
    m = w.publish(victim.ev("victim banned by 10084"))
    check("p tag on the operator's 10084 is a write ban", m and m[2] is False and "10084" in (m[3] or ""), m)
    m = w.publish(RELAY.ev("operator still writes", 1))
    check("operator cannot appear on their own 10084 ban list", m and m[2] is True, m)
    lb = result(r, "listbannedpubkeys")
    check("listbannedpubkeys: 10084 entry has source=list; operator and admin are absent",
          rec("pubkey", victim.pk, "on the owner's kind 10084 ban list", "list") in lb
          and all(x["pubkey"] not in (RELAY.pk, ADMIN.pk) for x in lb), lb)
    e, doc = err(r, "unbanpubkey", [victim.pk])
    check("unbanpubkey cannot lift a 10084 ban", e and "10084" in doc.get("error", ""), doc)
    m = w.publish(victim.ev("still banned after API unban"))
    check("victim still banned after unbanpubkey", m and m[2] is False, m)
    e, doc = err(r, "banpubkey", [RELAY.pk, "nope"])
    check("banpubkey of the operator is refused", e and "cannot ban" in doc.get("error", ""), doc)
    e, doc = err(r, "banpubkey", [ADMIN.pk, "nope"])
    check("banpubkey of a NIP-86 admin is refused", e, doc)
    # encrypted / content-only list: no public hex p tags -> that author's contribution is empty
    ev = RELAY.ev("NIP44-ciphertext-placeholder", 10084, [], ca=ts + 1)
    check("operator 10084 with no public p tags is stored", w.publish(ev)[2] is True)
    m = w.publish(victim.ev("cleared by empty 10084"))
    check("empty public 10084 clears that author's bans", m and m[2] is True, m)
    # union of admin + operator lists; replacing one does not drop the other
    ev_op = RELAY.ev("", 10084, [["p", victim.pk]], ca=ts + 2)
    ev_ad = ADMIN.ev("", 10084, [["p", eve.pk]], ca=ts + 2)
    check("operator and admin 10084 stored", w.publish(ev_op)[2] is True and w.publish(ev_ad)[2] is True)
    m1, m2 = w.publish(victim.ev("union victim")), w.publish(eve.ev("union eve"))
    check("union of operator and admin 10084 bans both p tags",
          m1[2] is False and m2[2] is False, (m1, m2))
    ev_op = RELAY.ev("", 10084, [], ca=ts + 3)
    check("operator clears only their contribution", w.publish(ev_op)[2] is True)
    m1, m2 = w.publish(victim.ev("victim free")), w.publish(eve.ev("eve still"))
    check("after operator clears, only the admin's p tag remains banned",
          m1[2] is True and m2[2] is False, (m1, m2))
    # a non-admin 10084 is stored and ignored
    ev_x = OTHER.ev("", 10084, [["p", ignored.pk]], ca=ts + 4)
    check("non-admin 10084 stored", w.publish(ev_x)[2] is True)
    m = w.publish(ignored.ev("should not be banned"))
    check("non-admin 10084 is ignored for admission", m and m[2] is True, m)
    r.stop(signal.SIGKILL); r.start()
    w = WS(r.port)
    m = w.publish(eve.ev("still banned after restart"))
    check("10084 ban list survives SIGKILL restart", m and m[2] is False and "10084" in (m[3] or ""), m)

    # The NIP-98 replay ring is in memory and starts empty after a restart
    # (docs/DEPLOYMENT.md). A retry of the same event after SIGUSR2 is
    # processed again, so it sees mutations made after the exec; a retry
    # before the exec is served from the cache and would not.
    body = json.dumps({"method": "listbannedpubkeys", "params": []}).encode()
    authz = auth_header(body, nonce=False)
    st1, doc1, _ = rpc(r, "listbannedpubkeys", body=body, authz=authz)
    st2, doc2, _ = rpc(r, "listbannedpubkeys", body=body, authz=authz)
    check("listbannedpubkeys retry is served from the replay cache",
          st1 == 200 and st2 == 200 and doc1 == doc2 and isinstance(doc1.get("result"), list), (st1, st2, doc1, doc2))
    pid0 = r.p.pid
    nlisten = r.logtext().count("listening on :")
    os.kill(r.p.pid, signal.SIGUSR2)
    until(lambda: r.logtext().count("listening on :") > nlisten, 40)
    check("USR2: same pid after the exec", r.p.pid == pid0 and r.p.poll() is None, (r.p.pid, pid0, r.p.poll()))
    check("NIP-11 still lists 86 after USR2", 86 in nip11(r)[1].get("supported_nips", []), nip11(r)[1].get("supported_nips"))
    fresh = Key()
    ok_ban, _ = ok(r, "banpubkey", [fresh.pk, "usr2-replay"])
    check("USR2 prep: a new ban after the exec took", ok_ban)
    st3, doc3, _ = rpc(r, "listbannedpubkeys", body=body, authz=authz)
    names = [x.get("pubkey") for x in (doc3.get("result") or [])] if isinstance(doc3, dict) else []
    check("USR2: the same NIP-98 event is processed again (the replay ring was empty)",
          st3 == 200 and fresh.pk in names, (st3, names, doc3))

    r.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
