#!/usr/bin/env python3
"""Offline segments (src/core/segment.c): a prefix range of the author
keyspace exported from one store as a canonical, hash-verified segment
(manifest + SHA-256-named pieces), verified offline (piece hashes, event ids
and signatures, author range, counts, id digest; tampering is caught), and
imported by another relay through its normal ingestion path (replacement
and NIP-09 deletion re-derived), after which an export of the same shard
from the importer has the same id digest (7.5 step 8)."""
import os, re, shutil, subprocess, sys, tempfile, time, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ngtest
from ngtest import Key, WS, Relay, check, summary

BIN = ngtest.BIN
now = int(time.time())

class ArgRelay(Relay):
    def __init__(self, args, **kw):
        self.args = args; super().__init__(**kw)

def run(*a):
    p = subprocess.run([BIN] + list(a), capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr

def shard_of(pk, bits): return int(pk[:6], 16) >> (24 - bits) if bits else 0

keys = [Key() for _ in range(24)]
r = Relay("")
ws = WS(r.port)
evs = []
for i, k in enumerate(keys):
    for j in range(4):
        e = k.ev(f"note {i}.{j}", 1, [], now - 1000 + j); evs.append(e)
        m = ws.publish(e); assert m and m[2], m
old0 = keys[0].ev('{"name":"old"}', 0, [], now - 500); new0 = keys[0].ev('{"name":"new"}', 0, [], now - 400)
for e in (old0, new0): m = ws.publish(e); assert m and m[2], m
dele = keys[1].ev("", 5, [["e", evs[4]["id"]]], now - 300)
m = ws.publish(dele); assert m and m[2], m
stored = [e for e in evs if e["id"] != evs[4]["id"]] + [new0, dele]
tmp = tempfile.mkdtemp(prefix="ngseg-")
BITS = 2
want = {s: sorted(e["id"] for e in stored if shard_of(e["pubkey"], BITS) == s) for s in range(4)}
S = max(want, key=lambda s: len(want[s]) + (10 if shard_of(keys[0].pk, BITS) == s and shard_of(keys[1].pk, BITS) == s else 0))

# export every shard while the relay runs (read-only snapshot)
seen = []
info = {}
for s in range(4):
    rc, out = run("--db", r.db, "--segment-export", f"{tmp}/s{s}", "--shard", f"{BITS}/{s}")
    mm = re.search(r"manifest (\w+) shard \d+/\d+ events (\d+) pieces (\d+) bytes \d+ q0 (\d+) id_digest (\w+)", out)
    info[s] = mm.groups() if mm else None
    if rc == 0 and mm:
        for f in os.listdir(f"{tmp}/s{s}"):
            if f.endswith(".piece"):
                seen += [json.loads(l) for l in open(f"{tmp}/s{s}/{f}")]
check("export: 4 shards, exit 0, one manifest each", all(info[s] for s in range(4)), info)
check("the 4 shards hold exactly the stored events (no loss, no overlap)",
      sorted(e["id"] for e in seen) == sorted(e["id"] for e in stored) and len(seen) == len(stored), (len(seen), len(stored)))
check("every event sits in its author's shard", all(int(info[s][1]) == len(want[s]) for s in range(4)), {s: (info[s][1], len(want[s])) for s in range(4)})
rc, out = run("--db", r.db, "--segment-export", f"{tmp}/again", "--shard", f"{BITS}/{S}")
check("re-export of the same shard: byte-identical manifest (canonical)", rc == 0 and info[S][0] in out, out)
rc, out = run("--db", r.db, "--segment-export", f"{tmp}/again", "--shard", f"{BITS}/{S}")
check("export never overwrites an existing segment", rc != 0, out)
rc, out = run("--db", r.db, "--segment-export", f"{tmp}/bad", "--shard", "2/4")
check("shard out of range refused", rc != 0, out)
r.stop()

# verify, then tamper
h = info[S][0]
rc, out = run("--segment-verify", f"{tmp}/s{S}", "--expect", h)
check("verify: OK with the expected manifest hash", rc == 0 and "OK manifest " + h in out, out)
rc, out = run("--segment-verify", f"{tmp}/s{S}", "--expect", "0" * 64)
check("verify: a different expected hash is refused", rc != 0 and "manifest hash" in out, out)
t = f"{tmp}/tamper"; shutil.copytree(f"{tmp}/s{S}", t)
pf = [f for f in os.listdir(t) if f.endswith(".piece")][0]
b = bytearray(open(f"{t}/{pf}", "rb").read()); b[b.index(b"note")] = ord("N"); open(f"{t}/{pf}", "wb").write(bytes(b))
rc, out = run("--segment-verify", t)
check("verify: a changed piece byte is caught (SHA-256)", rc != 0 and "SHA-256" in out, out)
t2 = f"{tmp}/forge"; shutil.copytree(f"{tmp}/s{S}", t2)
pf = [f for f in os.listdir(t2) if f.endswith(".piece")][0]
lines = open(f"{t2}/{pf}").read().splitlines(True)
ev0 = json.loads(lines[0]); ev0["content"] = "forged"; lines[0] = json.dumps(ev0, separators=(",", ":")) + "\n"
data = "".join(lines).encode()
import hashlib
nh = hashlib.sha256(data).hexdigest(); os.remove(f"{t2}/{pf}"); open(f"{t2}/{nh}.piece", "wb").write(data)
man = json.load(open(f"{t2}/manifest.json"))
for p in man["pieces"]:
    if p["sha256"] == pf[:-6]: p["sha256"] = nh; p["bytes"] = len(data)
open(f"{t2}/manifest.json", "w").write(json.dumps(man, separators=(",", ":")))
rc, out = run("--segment-verify", t2)
check("verify: a re-hashed piece with a forged event is caught (id/signature)", rc != 0 and "signature" in out, out)
other = [s for s in range(4) if s != S and want[s]][0]
t3 = f"{tmp}/wrongshard"; shutil.copytree(f"{tmp}/s{other}", t3)
man = json.load(open(f"{t3}/manifest.json")); man["shard"] = S
from ring_py import vrange
f, l = vrange(S, BITS); man["first"], man["last"] = f, l
open(f"{t3}/manifest.json", "w").write(json.dumps(man, separators=(",", ":")))
rc, out = run("--segment-verify", t3)
check("verify: events of another shard under a relabelled manifest are caught", rc != 0 and "outside the shard" in out, out)

# import into a fresh relay through the normal ingestion path
r2 = ArgRelay(["--segment-import", f"{tmp}/s{S}", "--expect", h], conf="")
t0 = time.monotonic()
while "segment: imported" not in r2.logtext() and time.monotonic() - t0 < 30: time.sleep(0.1)
lg = r2.logtext()
mm = re.search(r"segment: imported \S+: sent=(\d+) imported=(\d+) duplicate=(\d+) rejected=(\d+)", lg)
check("import: verified, then every event sent and accepted", mm and mm.group(1) == str(len(want[S])) and mm.group(4) == "0", lg[-400:])
w2 = WS(r2.port)
authors = sorted({e["pubkey"] for e in stored if shard_of(e["pubkey"], BITS) == S})
got, _ = w2.req("a", {"authors": authors, "limit": 500})
check("importer serves exactly the shard's events", sorted(e["id"] for e in got) == want[S], (len(got), len(want[S])))
r2.stop()
rc, out = run("--db", r2.db, "--segment-export", f"{tmp}/back", "--shard", f"{BITS}/{S}")
mm = re.search(r"id_digest (\w+)", out)
check("validate: the importer's export of the shard has the same id digest", mm and mm.group(1) == info[S][4], (out, info[S][4]))
# the whole keyspace (bits 0): replacement and deletion re-derived by the importer
rc, out = run("--db", r.db, "--segment-export", f"{tmp}/all", "--shard", "0/0")
r4 = ArgRelay(["--segment-import", f"{tmp}/all"], conf="")
t0 = time.monotonic()
while "segment: imported" not in r4.logtext() and time.monotonic() - t0 < 30: time.sleep(0.1)
w4 = WS(r4.port)
k0, _ = w4.req("k", {"kinds": [0], "authors": [keys[0].pk]})
gone, _ = w4.req("g", {"ids": [evs[4]["id"], old0["id"]]})
w4.publish(evs[4])
again, _ = w4.req("h", {"ids": [evs[4]["id"]]})
check("bits 0 import: newest kind 0 only, deleted note absent and still refused (tombstone re-derived)",
      [e["id"] for e in k0] == [new0["id"]] and gone == [] and again == [], (len(k0), len(gone), len(again)))
r4.stop()
r3 = None
try:
    r3 = ArgRelay(["--segment-import", t], conf="")
    ok = False
except RuntimeError as e:
    ok = "does not verify" in str(e)
check("a tampered segment is refused at startup (nothing ingested)", ok, r3 and r3.logtext()[-300:])
if r3: r3.stop()
shutil.rmtree(tmp, ignore_errors=True)
sys.exit(summary())
