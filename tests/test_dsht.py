#!/usr/bin/env python3
"""Admitted relay join, partition placement, replay and public scope."""
import json
import os
import re
import secrets
import socket
import sqlite3
from contextlib import closing
import sys
import tempfile
from pathlib import Path

from fakeup import Upstream, test_ca
from ngtest import BIN, Key, Relay, WS, check, npub, summary, until

keys = sorted((Key() for _ in range(3)), key=lambda k: k.pk)

def reserve_listener():
    # Peers need known URLs before startup. Keep each future listener bound
    # and choose below Linux's default ephemeral range used by parallel tests.
    with socket.socket() as sock:
        for _ in range(100):
            try:
                sock.bind(("127.0.0.1", 10000 + secrets.randbelow(20000)))
            except OSError:
                continue
            return sock.dup()
    raise RuntimeError("could not reserve a loopback DSHT test port")

reservations = [reserve_listener() for _ in keys]
ports = [sock.getsockname()[1] for sock in reservations]
cert_dir = tempfile.TemporaryDirectory(prefix="ngdsht-tls-") if os.getenv("NG_DSHT_TEST_TLS") else None
tls_config = ""
if cert_dir:
    ca = test_ca(cert_dir.name)
    if ca is None:
        sys.exit("NG_DSHT_TEST_TLS needs openssl")
    tls_config = (f"tls_cert_file = {cert_dir.name}/srv.pem\ntls_key_file = {cert_dir.name}/srv.key\n"
                  f"acquire_tls_ca_file = {ca[1]}\n")
urls = [f"{'wss://localhost' if cert_dir else 'ws://127.0.0.1'}:{port}" for port in ports]
def holders(key, replicas=0):
    pos = next((i for i, relay in enumerate(keys) if relay.pk >= key), 0)
    return [(pos + i) % len(keys) for i in range(min(replicas + 1, len(keys)))]

def config(i, members, replicas=0, pins=None):
    pins = pins or {}
    return (f"wot = off\nacquire = 0\nnip42 = 1\nrelay_url = {urls[i]}\n"
            f"relay_self = {npub(keys[i].pk)}\n"
            f"dsht_replicas = {replicas}\n"
            "acquire_reconnect_min_ms = 100\nacquire_reconnect_max_ms = 300\n"
            + tls_config
            + "".join(f"dsht_peer = {pins.get(j, npub(keys[j].pk) if j == 1 else keys[j].pk.upper())} {urls[j]}\n"
                      for j in members if i != j))

def main_database(directory, i):
    storage = Path(directory) / "storage"
    storage.mkdir(parents=True, exist_ok=True)
    return str(storage / f"{keys[i].pk}.sqlite")

def launch(i, members, replicas=0, pins=None):
    with tempfile.TemporaryDirectory(prefix="ngdsht-key-") as directory:
        # The relay uses an explicit key without appending to the config.
        # Copy the disposable key into its permanent fixture directory for restarts.
        path = Path(directory) / "key"
        path.write_text(keys[i].sk.secret.hex())
        reservations[i].close()
        r = Relay(config(i, members, replicas, pins) + f"relay_secret_key_file = {path}\n",
                  port=ports[i], db=lambda directory: main_database(directory, i))
        key_path = Path(r.dir) / "nsec.key"
        key_path.write_text(path.read_text())
    reconfigure(r, i, members, replicas, pins=pins)
    return r

def reconfigure(r, i, members, replicas=0, extra="", pins=None):
    temporary = Path(r.conf + ".tmp")
    temporary.write_text(config(i, members, replicas, pins) +
                         f"relay_secret_key_file = {Path(r.dir) / 'nsec.key'}\n" + extra)
    temporary.replace(r.conf)

def contents(path):
    try:
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1)) as conn:
            return {row[0] for row in conn.execute("SELECT lower(hex(id)) FROM event")}
    except sqlite3.OperationalError:
        return set()

def has_preference(path, author):
    with closing(sqlite3.connect(path, timeout=1)) as conn:
        return conn.execute("SELECT 1 FROM author_relay WHERE pubkey=? AND evidence_kind=1",
                            (bytes.fromhex(author),)).fetchone()

def partition(r, owner):
    parent = Path(r.db).parent
    return (parent if parent.name == "storage" else parent / "storage") / f"{keys[owner].pk}.sqlite"

def owner_file(r, owner):
    shard = partition(r, owner)
    return shard if shard.exists() else shard.parent / "handoff" / shard.name

def resident_files(r):
    return {p.name for p in Path(r.db).parent.iterdir() if re.fullmatch(r"[0-9a-f]{64}\.sqlite", p.name)}

def legacy_catalog(r):
    path = Path(r.db)
    return path.with_name(f"catalog-{path.name}")

def publish(w, ev):
    reply = w.publish(ev)
    assert reply and reply[0] == "OK" and reply[2], reply

a = launch(0, [0])
w = WS(a.port)
authors = dict(enumerate(keys))  # Every exact upper interval endpoint belongs to itself.
events = {i: author.ev(f"belongs to node {i}") for i, author in authors.items()}
for ev in events.values():
    publish(w, ev)
deleted = authors[1].ev("removed before bootstrap")
publish(w, deleted)
deletion = authors[1].ev(kind=5, tags=[["e", deleted["id"]], ["k", "1"]])
publish(w, deletion)
key = authors[1]
assert w.auth(key, urls[0])[2]
protected = key.ev("protected", tags=[["-"]])
publish(w, protected)
w.close()
expected = {ev["id"] for ev in events.values()}
check("singleton stores accepted events directly in its own self-named SQLite file",
      Path(a.db) == partition(a, 0) and expected <= contents(a.db))
check("a fresh relay creates no catalog file", not legacy_catalog(a).exists())

# Node 1 starts with a wrong pin. Later it corrects the pin with a smaller view than node 0.
b = launch(1, [0, 1], pins={0: Key().pk})
check("a mismatched NIP-11 self cannot establish replication",
      until(lambda: "invalid self or store proof" in b.logtext(), 8))
check("the unadmitted node has no payload", not contents(b.db))
reconfigure(b, 1, [0, 1])
check("authenticated peers can connect with different known membership",
      until(lambda: "authenticated to " + urls[0] in b.logtext(), 8))
c = launch(2, range(3))
reconfigure(a, 0, range(3))
check("founder accepts the expanded roster by config reload",
      until(lambda: "config reload: applied" in a.logtext() and "3 members" in a.logtext(), 8))
for i, r in enumerate((a, b, c)):
    check(f"node {i} reports the pinned NIP-11 self",
          json.loads(r.http(headers={"Accept": "application/nostr+json"})[1])["self"] == keys[i].pk)
    check(f"shard owner {i} gets its pre-join note",
          until(lambda: events[i]["id"] in contents(r.db), 10))
    check(f"founder routes owner {i} to its own file",
          until(lambda: expected & contents(owner_file(a, i)) == {events[i]["id"]}, 8))
check("owner-only placement reserves bare hex filenames for resident shards",
      all(resident_files(r) == {f"{keys[i].pk}.sqlite"} for i, r in enumerate((a, b, c))))
check("bootstrap transfers eligible deletion evidence without deleted or protected payloads",
      until(lambda: deletion["id"] in contents(b.db), 8)
      and not ({deleted["id"], protected["id"]} & contents(b.db)))
check("zero backups sends only the owned shards to a joining node",
      expected & contents(b.db) == {events[1]["id"]} and expected & contents(c.db) == {events[2]["id"]})

# Non-local ingress is forwarded, not stored: a lock on the old forwarding
# file of the owner cannot hold it, and the owner commits it remotely.
def nowhere(r, ev):
    root = Path(r.db).parent
    return not any(ev["id"] in contents(p) for p in [*root.glob("*.sqlite"), *(root / "handoff").glob("*.sqlite")])

blocked = authors[1].ev("forwarded while the old forwarding file is locked")
independent = authors[2].ev("independent forward commits")
fwd_lock_path = Path(a.db).parent / "handoff" / f"{keys[1].pk}.sqlite"
fwd_lock_path.parent.mkdir(exist_ok=True)
with sqlite3.connect(fwd_lock_path, isolation_level=None, timeout=5) as lock:
    lock.execute("CREATE TABLE IF NOT EXISTS event(id BLOB)")
    lock.execute("BEGIN IMMEDIATE")
    aw = WS(a.port)
    aw.send(["EVENT", blocked])
    ack = aw.recv(5)
    check("a non-local publish is acknowledged by the remote owner, not a local forwarding file",
          ack and ack[:3] == ["OK", blocked["id"], True]
          and blocked["id"] in contents(b.db) and nowhere(a, blocked))
    retry = WS(a.port)
    retry.send(["EVENT", blocked])
    dup = retry.recv(5)
    check("a retry of a forwarded event is answered without a local copy",
          dup and dup[0] == "OK" and dup[1] == blocked["id"] and nowhere(a, blocked), dup)
    independent_ws = WS(a.port)
    independent_ws.send(["EVENT", independent])
    independent_ack = independent_ws.recv(5)
    check("another non-local author is forwarded to its own owner",
          independent_ack and independent_ack[:3] == ["OK", independent["id"], True]
          and until(lambda: independent["id"] in contents(c.db), 8) and nowhere(a, independent))
    lock.execute("ROLLBACK")
    aw.close()
    retry.close()
    independent_ws.close()

foreign = authors[2].ev("foreign writer continues")
with sqlite3.connect(a.db, isolation_level=None, timeout=5) as lock:
    lock.execute("BEGIN IMMEDIATE")
    local_ws = WS(a.port)
    self_blocked = authors[0].ev("local owner's writer is busy")
    local_ws.send(["EVENT", self_blocked])
    check("a publish waits while the local self shard is locked", local_ws.recv(0.2) is None)
    remote_ws = WS(a.port)
    remote_ws.send(["EVENT", foreign])
    remote_ack = remote_ws.recv(5)
    check("a non-local event is forwarded while the local self shard is locked, and not stored here",
          remote_ack and remote_ack[:3] == ["OK", foreign["id"], True]
          and foreign["id"] in contents(c.db) and nowhere(a, foreign), remote_ack)
    lock.execute("ROLLBACK")
    reply = local_ws.recv()
    assert reply and reply[:3] == ["OK", self_blocked["id"], True]
    local_ws.close()
    remote_ws.close()
check_ws = WS(b.port)
rows, terminal = check_ws.req("owned", {"ids": [events[1]["id"]]})
check_ws.close()
check("bootstrap commits through the normal queryable relay writer",
      terminal and terminal[0] == "EOSE" and [row["id"] for row in rows] == [events[1]["id"]])
bw = WS(b.port)
resp = bw.publish(deleted)
bw.close()
check("bootstrap installs a tombstone", resp and resp[0] == "OK" and not resp[2])

# New writes while the owner is offline must catch up after it returns.
b.stop()
w = WS(a.port)
later = authors[1].ev("published while owner was offline")
reply = w.publish(later)
check("a non-local event whose closer nodes cannot take it is refused and stored nowhere",
      reply and reply[:3] == ["OK", later["id"], False] and nowhere(a, later), reply)
w.close()
b.start()
w = WS(a.port)
def retried():
    r = w.publish(later)
    return bool(r and r[0] == "OK" and r[2])
check("the same event is forwarded once its owner is back",
      until(retried, 15) and until(lambda: later["id"] in contents(b.db), 12) and nowhere(a, later))
w.close()

# The signed write relay never answers, while the primary has the profile.
# With a fan-out of one the DSHT leg must still reach that primary.
outbox = Upstream([])
outbox.info = {"name": "signed outbox"}
outbox.mute.add("ngf")
reconfigure(c, 2, range(3), extra=f"acquire = 1\nacquire_relay = {outbox.url}\n"
                                       "acquire_ring_replicas = 1\nacquire_hinted_relays = 0\n")
check("read planner connects the signed outbox and pinned peers",
      until(lambda: "acquire: connected to " + outbox.url in c.logtext()
            and "acquire: authenticated to " + urls[1] in c.logtext(), 8))
bw = WS(b.port)
profile = authors[1].ev('{"name":"owned profile"}', kind=0)
publish(bw, profile)
bw.close()
cw = WS(c.port)
publish(cw, authors[1].ev(kind=10002, tags=[["r", outbox.url, "write"]]))
assert until(lambda: has_preference(c.db, authors[1].pk), 5)
cw.req("profile", {"authors": [authors[1].pk], "kinds": [0]})
check("signed NIP-65 and DSHT both dispatch with a fan-out of one",
      until(lambda: any(m[1] == "ngf" and authors[1].pk in m[2].get("authors", []) for m in outbox.reqs()), 5)
      and until(lambda: profile["id"] in contents(owner_file(c, 1)), 8))
cw.close()
outbox.stop()

# Move to one backup per owner. The view hash invalidates prior cursors.
for i, r in enumerate((a, b, c)):
    reconfigure(r, i, range(3), 1)
for i, r in enumerate((a, b, c)):
    check(f"node {i} backs up its assigned clockwise neighbor after the view changes",
          until(lambda: all(ev["id"] in contents(partition(r, j)) for j, ev in events.items()
                            if i in holders(authors[j].pk, 1)), 15))
    check(f"node {i} has exactly self and its clockwise predecessor as resident shards",
          resident_files(r) == {f"{keys[j].pk}.sqlite" for j in (i, (i - 1) % len(keys))})
replicated = {i: key.ev("written by the owner with two holders") for i, key in authors.items()}
for i, r in enumerate((a, b, c)):
    w = WS(r.port)
    publish(w, replicated[i])
    w.close()
for i, r in enumerate((a, b, c)):
    check(f"node {i} receives exactly its owner and clockwise backup writes",
          until(lambda: all(ev["id"] in contents(partition(r, owner))
                            for owner, ev in replicated.items() if i in holders(authors[owner].pk, 1)), 12)
          and {ev["id"] for ev in replicated.values()} & set.union(
              *(contents(partition(r, owner)) for owner in range(len(keys))))
          == {ev["id"] for owner, ev in replicated.items() if i in holders(authors[owner].pk, 1)})
# replicas = 1 here. Node 0 does not hold author 1 (holders: node 1 and node 2).
def copies(r, ev):
    root = Path(r.db).parent
    return sum(ev["id"] in contents(p) for p in [*root.glob("*.sqlite"), *(root / "handoff").glob("*.sqlite")])

local_note = authors[0].ev("local owner stored once")
w = WS(a.port)
publish(w, local_note)
check("a local-shard event is stored exactly once on the ingress node",
      copies(a, local_note) == 1 and local_note["id"] in contents(a.db), copies(a, local_note))
check("a local-shard event is replicated to its n = 1 clockwise backup",
      until(lambda: local_note["id"] in contents(partition(b, 0)), 12))
fwd_note = authors[1].ev("non-local forwarded to 1 + n closer nodes")
w.send(["EVENT", fwd_note])
reply = w.recv(8)
w.close()
check("a non-local event is acknowledged after a closer node accepted it, and stored nowhere here",
      reply and reply[:3] == ["OK", fwd_note["id"], True] and copies(a, fwd_note) == 0, reply)
check("a non-local event reaches the 1 + n = 2 closer holders (owner and its backup)",
      until(lambda: fwd_note["id"] in contents(b.db) and fwd_note["id"] in contents(partition(c, 1)), 12))
# A new store behind the same identity and URL restarts the sender's cursor.
old = b.db
b.stop()
b.db = main_database(Path(b.dir) / "fresh", 1)
fresh = Path(b.db).parent
b.start()
check("fresh store at the same identity bootstraps from the beginning",
      until(lambda: later["id"] in contents(b.db), 15))
check("the previous durable database survives", later["id"] in contents(old))
check("the self shard shares its storage directory with replicas",
      later["id"] in contents(fresh / f"{keys[1].pk}.sqlite")
      and not (fresh / "storage").exists())
for i, r in enumerate((a, b, c)):
    reconfigure(r, i, range(3), 6)
for i, r in enumerate((a, b, c)):
    check(f"node {i} caps six requested backups at the two available neighbors",
          until(lambda: resident_files(r) == {f"{key.pk}.sqlite" for key in keys}, 12))
reconfigure(c, 2, range(3), 0)
check("reducing the backup count retires the former resident shards",
      until(lambda: resident_files(c) == {f"{keys[2].pk}.sqlite"}
                    and any(Path(c.db).parent.glob("retired-*/*")), 12))
for r in (a, b, c):
    r.stop()

# The earlier DSHT format used a catalog and derived shard files.
with tempfile.TemporaryDirectory(prefix="ngdsht-migration-key-") as directory:
    key_file = Path(directory) / "key"
    key_file.write_text(keys[0].sk.secret.hex())
    signing = f"relay_secret_key_file = {key_file}\n"
    legacy = Relay(f"relay_self = {keys[0].pk}\n" + signing,
                   db=lambda directory: main_database(directory, 0))
    w = WS(legacy.port)
    retained = keys[0].ev("accepted before DSHT migration")
    publish(w, retained)
    w.close()
    legacy.stop()
    Path(legacy.conf).write_text(config(0, [0]) + signing)
    for suffix in ("", "-wal", "-shm", "-tagidx"):
        previous = Path(legacy.db + suffix)
        if previous.exists():
            previous.rename(str(legacy_catalog(legacy)) + suffix)
    legacy.start()
    check("an earlier authoritative database migrates into the self shard",
          until(lambda: retained["id"] in contents(legacy.db), 8))
    check("migration preserves the original recovery copy",
          not legacy_catalog(legacy).exists() and
          any(retained["id"] in contents(path)
              for path in Path(legacy.db).parent.glob("retired-*/previous-layout.sqlite")))
    legacy.stop()

# A larger known roster verifies that six backups means seven resident
# files even when another relay is known. The seven peers stay offline.
wide_keys = sorted((Key() for _ in range(8)), key=lambda k: k.pk)
wide_ports = [reserve_listener() for _ in wide_keys]
try:
    wide_urls = [f"ws://127.0.0.1:{sock.getsockname()[1]}" for sock in wide_ports]
    local_port = wide_ports[0].getsockname()[1]
    wide_ports[0].close()
    with tempfile.TemporaryDirectory(prefix="ngdsht-wide-key-") as directory:
        key_path = Path(directory) / "key"
        key_path.write_text(wide_keys[0].sk.secret.hex())
        wide_config = (
            f"wot = off\nacquire = 0\nnip42 = 1\nrelay_url = {wide_urls[0]}\n"
            f"relay_self = {npub(wide_keys[0].pk)}\nrelay_secret_key_file = {key_path}\n"
            "dsht_replicas = 6\n"
            + "".join(f"dsht_peer = {npub(k.pk)} {url}\n" for k, url in zip(wide_keys[1:], wide_urls[1:]))
        )
        def wide_db(directory):
            storage = Path(directory) / "storage"
            storage.mkdir()
            return str(storage / f"{wide_keys[0].pk}.sqlite")

        wide = Relay(wide_config, port=local_port, db=wide_db)
        expected_files = {f"{wide_keys[i].pk}.sqlite" for i in (0, 2, 3, 4, 5, 6, 7)}
        check("six backups means seven resident shard files including self",
              resident_files(wide) == expected_files)
        outside = wide_keys[1].ev("outside this relay's replica neighborhood")
        w = WS(wide.port)
        reply = w.publish(outside)
        w.close()
        check("a write for an excluded owner whose peers are offline is refused and not stored",
              reply and reply[:3] == ["OK", outside["id"], False]
              and outside["id"] not in contents(Path(wide.db).parent / "handoff" / f"{wide_keys[1].pk}.sqlite")
              and resident_files(wide) == expected_files, reply)
        # The backup count excludes the self shard.
        Path(wide.conf).write_text(wide_config.replace("dsht_replicas = 6", "dsht_replicas = 3"))
        three = {f"{wide_keys[i].pk}.sqlite" for i in (0, 5, 6, 7)}
        check("three backups means four resident files even with eight known keys",
              until(lambda: resident_files(wide) == three))
        def writers():
            result = set()
            for p in Path(f"/proc/{wide.p.pid}/task").glob("*/comm"):
                try:
                    name = p.read_text().strip()
                except FileNotFoundError:
                    continue  # old writers may exit during a reload
                if name.startswith(("ng-writer", "ng-shard-")):
                    result.add(name)
            return result
        check("self and three resident backups have distinct persistent writers",
              until(lambda: writers() == {"ng-writer", "ng-shard-1", "ng-shard-2", "ng-shard-3"}))
        w = WS(wide.port)
        for i in (0, 5, 6, 7):
            note = wide_keys[i].ev("resident writer test")
            publish(w, note)
            check(f"resident writer commits to exact key {i} before OK",
                  note["id"] in contents(Path(wide.db).parent / f"{wide_keys[i].pk}.sqlite"))
        w.close()
        wide.stop()
finally:
    for sock in wide_ports:
        sock.close()
sys.exit(summary())
