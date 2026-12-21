#!/usr/bin/env python3
"""Directory index (storage/index.sqlite): local NIP-65 lists of non-local
authors, event_id -> author for stored and forwarded events, normalized
author rows, id-routed miss fetches, clean shutdown WALs."""
import os
import socket
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakeup import Upstream
from ngtest import BIN, Key, Relay, WS, check, npub, summary, until

keys = sorted((Key() for _ in range(3)), key=lambda k: k.pk)
ports = []
socks = []
for _ in keys:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    socks.append(s)
    ports.append(s.getsockname()[1])
urls = [f"ws://127.0.0.1:{p}" for p in ports]

def owner_of(pk):
    return next((i for i, k in enumerate(keys) if k.pk >= pk), 0)

def launch(i, extra=""):
    socks[i].close()
    import tempfile
    d = tempfile.mkdtemp(prefix="ngidx-key-")
    kp = Path(d) / "key"
    kp.write_text(keys[i].sk.secret.hex())
    storage = None
    conf = (f"wot = off\nnip42 = 1\nrelay_url = {urls[i]}\nrelay_self = {npub(keys[i].pk)}\n"
            f"dsht_replicas = 0\nacquire = 0\nrelay_secret_key_file = {kp}\n"
            "acquire_reconnect_min_ms = 100\nacquire_reconnect_max_ms = 300\n"
            + "".join(f"dsht_peer = {keys[j].pk} {urls[j]}\n" for j in range(3) if j != i) + extra)
    r = Relay(conf, port=ports[i], db=lambda directory: db_path(directory, i))
    return r

def db_path(directory, i):
    storage = Path(directory) / "storage"
    storage.mkdir(parents=True, exist_ok=True)
    return str(storage / f"{keys[i].pk}.sqlite")

def q(path, sql, args=()):
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)) as c:
        return c.execute(sql, args).fetchall()

def stored_ids(root):
    ids = set()
    for p in [*Path(root).glob("*.sqlite"), *(Path(root) / "handoff").glob("*.sqlite")]:
        if p.name == "index.sqlite":
            continue
        try:
            ids |= {r[0] for r in q(p, "SELECT lower(hex(id)) FROM event")}
        except sqlite3.OperationalError:
            pass
    return ids

def index_rows(root):
    return q(Path(root) / "index.sqlite",
             "SELECT lower(hex(e.event_id)), lower(hex(a.author_id)) FROM event_author e JOIN author a ON a.id = e.author_row")

def wal_sizes(root):
    return {p.name: p.stat().st_size for p in Path(root).rglob("*-wal")}

# Pick an author key owned by node 1 (not node 0, not node 2 preferably).
while True:
    A = Key()
    if owner_of(A.pk) == 1:
        break
while True:
    B = Key()
    if owner_of(B.pk) == 0:
        break

nodes = [launch(i) for i in range(3)]
a, b, c = nodes
root = Path(a.db).parent

outbox = Upstream([])
outbox.info = {"name": "signed outbox"}
other = Upstream([])
other.info = {"name": "unrelated"}

# node 2 is the ingress that holds neither A (owner 1) ...
ingress = c if not any(owner_of(A.pk) == 2 for _ in [0]) else a
# A is owned by 1; node 2 holds A only if it is a backup, replicas = 0 so only owner holds.
ing = 2
r = nodes[ing]
rroot = Path(r.db).parent

# give ingress acquisition: signed outbox + unrelated relay + peers
r.stop()
conf = Path(r.conf).read_text()
Path(r.conf).write_text(conf + f"acquire = 1\nacquire_relay = {outbox.url}\nacquire_relay = {other.url}\n"
                        "acquire_ring_replicas = 1\nacquire_hinted_relays = 0\n")
r.start()
check("ingress connects its upstreams",
      until(lambda: "acquire: connected to " + outbox.url in r.logtext()
            and "acquire: connected to " + other.url in r.logtext(), 10))

w = WS(r.port)
lst = A.ev(kind=10002, tags=[["r", outbox.url, "write"]])
reply = w.publish(lst)
check("a non-local kind 10002 from a client is accepted", reply and reply[:3] == ["OK", lst["id"], True], reply)
check("the non-local kind 10002 is stored locally on the ingress node",
      until(lambda: lst["id"] in stored_ids(rroot), 5))
check("its author_relay projection is populated on the ingress node",
      until(lambda: q(r.db, "SELECT 1 FROM author_relay WHERE pubkey=? AND evidence_kind=1", (bytes.fromhex(A.pk),)), 8))
check("the owner peer still receives the forwarded kind 10002",
      until(lambda: lst["id"] in stored_ids(Path(b.db).parent), 10))

# forwarded non-local note (not stored on ingress) and local note
note = A.ev("forwarded note")
reply = w.publish(note)
check("a non-local note is forwarded and not stored on ingress",
      reply and reply[:3] == ["OK", note["id"], True] and note["id"] not in stored_ids(rroot), reply)
local = None
# a local event for ingress: author owned by ing
while True:
    L = Key()
    if owner_of(L.pk) == ing:
        break
lev = L.ev("local note")
w.publish(lev)
extra = [L.ev(f"local {i}") for i in range(3)]
for e in extra:
    w.publish(e)

idx = Path(rroot) / "index.sqlite"
check("index.sqlite exists next to the shards", idx.exists())
check("the index records the forwarded non-local note with its author",
      until(lambda: (note["id"], A.pk) in index_rows(rroot), 8), index_rows(rroot))
check("the index records the non-local kind 10002", (lst["id"], A.pk) in index_rows(rroot))
check("the index records locally stored events",
      until(lambda: all((e["id"], L.pk) in index_rows(rroot) for e in [lev, *extra]), 8))
na = q(idx, "SELECT count(*) FROM author WHERE author_id=?", (bytes.fromhex(L.pk),))[0][0]
ne = q(idx, "SELECT count(*) FROM event_author e JOIN author a ON a.id=e.author_row WHERE a.author_id=?",
       (bytes.fromhex(L.pk),))[0][0]
check("one author row for several events of the same author (author -> [event_ids])", na == 1 and ne == 4, (na, ne))
by_author = q(idx, "SELECT count(*) FROM event_author WHERE author_row=(SELECT id FROM author WHERE author_id=?)",
              (bytes.fromhex(L.pk),))[0][0]
check("author -> event_ids via event_author_arow", by_author == 4, by_author)
schema = " ".join(r[0] for r in q(idx, "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL"))
check("normalized schema: author(id, author_id BLOB) and event_author(event_id, author_row)",
      "author_id BLOB NOT NULL UNIQUE" in schema and "author_row INTEGER NOT NULL REFERENCES author(id)" in schema
      and "event_author_arow" in schema, schema)

# Missing event by id: known author with signed outbox -> only the outbox.
ghost = A.ev("never published anywhere")
time.sleep(0.5)
w.req("byid", {"ids": [ghost["id"]]})
def asked(u, eid):
    return any(m[1] == "ngf" and eid in m[2].get("ids", []) for m in u.reqs())
# ghost was never seen: unknown id -> broadcast
check("an unknown missing id is still broadcast to every upstream",
      until(lambda: asked(outbox, ghost["id"]) and asked(other, ghost["id"]), 8),
      (outbox.reqs(), other.reqs()))

# note was forwarded and indexed: route by A's NIP-65 write relay only.
# The forwarded note is not stored on ingress, so a REQ for it is a miss.
outbox.msgs.clear() if hasattr(outbox.msgs, "clear") else None
before_other = len(other.reqs())
w.req("known", {"ids": [note["id"]]})
check("a missing id whose author is indexed is asked of the author's NIP-65 write relay",
      until(lambda: asked(outbox, note["id"]), 8), outbox.reqs())
time.sleep(1.5)
check("...and not of the unrelated upstream",
      not asked(other, note["id"]), other.reqs()[before_other:])
# Read-after-write consistency for DSHT ids queries (0 ms after OK, before the 100 ms index poll),
# plus post-index ids routing (mixed present/missing/duplicate/limit), and #e/#p created_at tie ordering.
raw_ev = L.ev("read-after-write immediate")
ok_raw = w.publish(raw_ev)
def req_ids(sub, filt):
    evs, _ = w.req(sub, filt)
    return [e["id"] for e in evs]
raw_got = req_ids("raw_id", {"ids": [raw_ev["id"]]})
check("DSHT ids REQ immediately after OK returns the event before index poll (read-after-write)",
      ok_raw and ok_raw[2] and raw_got == [raw_ev["id"]], raw_got)

# Post-index ids query: duplicate ids, missing id, limit, and NIP-01 ordering
check("raw_ev indexed", until(lambda: (raw_ev["id"], L.pk) in index_rows(rroot), 8))
mix_ids = [lev["id"], extra[0]["id"], lev["id"], ghost["id"], raw_ev["id"]]
mix_got = req_ids("mix_ids", {"ids": mix_ids})
want_mix = sorted([lev, extra[0], raw_ev], key=lambda e: (-e["created_at"], e["id"]))
check("DSHT ids REQ deduplicates, drops misses, and preserves NIP-01 order",
      mix_got == [e["id"] for e in want_mix], (mix_got, [e["id"] for e in want_mix]))
lim_got = req_ids("lim_ids", {"ids": mix_ids, "limit": 2})
check("DSHT ids REQ respects limit", lim_got == [e["id"] for e in want_mix[:2]], lim_got)

# #e tag query with created_at tie-breaking (lowest id first) and limit
tie_ts = int(time.time()) + 10
target_e = "aa" * 32
tie_evs = [L.ev(f"tie {i}", tags=[["e", target_e]], ca=tie_ts) for i in range(4)]
for e in tie_evs:
    w.publish(e)
tie_got = req_ids("tie_e", {"#e": [target_e], "limit": 3})
want_tie = sorted(tie_evs, key=lambda e: (-e["created_at"], e["id"]))[:3]
check("DSHT #e mem_filter breaks created_at ties by lowest id first and respects limit",
      tie_got == [e["id"] for e in want_tie], (tie_got, [e["id"] for e in want_tie]))

# Projection decoupling: acquire without wot/interest/projections uses NG_PROJ_RELAYS (kind 10002 only);
# kind-1 replies with "e" tags do not populate projection_outbox.
outbox_rows = sum(q(Path(p), "SELECT count(*) FROM projection_outbox")[0][0]
                  for p in Path(rroot).glob("*.sqlite") if p.name != "index.sqlite")
# Only kind-10002 (lst) could ever have entered projection_outbox, not the kind-1 notes/replies.
check("NG_PROJ_RELAYS keeps projection_outbox free of kind-1 reply churn",
      outbox_rows <= 2, outbox_rows)
w.close()

for n in nodes:
    n.stop()
outbox.stop()
other.stop()
for n in nodes:
    sizes = wal_sizes(Path(n.db).parent)
    check(f"clean shutdown leaves 0-byte WALs on node {nodes.index(n)} ({sorted(sizes)})",
          (Path(n.db).parent / "index.sqlite").exists() and all(v == 0 for v in sizes.values()), sizes)

# Standalone: index beside the database, backfill not needed.
s = Relay("wot = off\n")
sw = WS(s.port)
K = Key()
evs = [K.ev(f"s{i}") for i in range(3)]
for e in evs:
    sw.publish(e)
sroot = Path(s.db).parent
check("standalone index records stored events",
      until(lambda: (sroot / "index.sqlite").exists()
            and all((e["id"], K.pk) in index_rows(sroot) for e in evs), 8))
sw.close()
s.stop()
sizes = wal_sizes(sroot)
check("standalone shutdown leaves 0-byte WALs including index.sqlite-wal",
      all(v == 0 for v in sizes.values()), sizes)
summary()
