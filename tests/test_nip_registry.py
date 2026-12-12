#!/usr/bin/env python3
"""The NIP table in NIPS.md is the registry (src/nips/nip_registry.c), and
NIP-11 supported_nips follows it: the docs cannot drift from the code.
Regenerate the table with: build/main --nips-markdown"""
import json, os, re, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from ngtest import BIN, ROOT, Relay, check, summary

table = subprocess.run([BIN, "--nips-markdown"], capture_output=True, text=True, timeout=30).stdout
doc = open(os.path.join(ROOT, "NIPS.md")).read()
m = re.search(r"<!-- nips-registry:begin -->\n(.*?)<!-- nips-registry:end -->", doc, re.S)
check("NIPS.md has the registry block", m is not None)
check("NIPS.md table == build/main --nips-markdown (regenerate it after a registry change)",
      m is not None and m.group(1) == table, "" if m and m.group(1) == table else table)

rows = []
for line in table.splitlines()[2:]:
    cells = [c.strip() for c in line.strip("|").split("|")]
    num = int(re.match(r"\[(\d+)\]", cells[0]).group(1))
    url = re.search(r"\((.*?)\)", cells[0]).group(1)
    rows.append((num, url, cells[1], cells[2]))
nums = [r[0] for r in rows]
check("registry ascending, no duplicates", nums == sorted(set(nums)), nums)
check("every row has a title and an official URL", all(t and (u == f"https://github.com/nostr-protocol/nips/blob/master/{n:02d}.md"
      or u.startswith("https://github.com/nostr-protocol/nips/pull/")) for n, u, t, _ in rows), rows)

# Under a config that enables every optional NIP, supported_nips is exactly
# the rows not marked "no".
key = os.path.join(tempfile.mkdtemp(prefix="ngreg-"), "relay.key")
open(key, "w").write("1" * 64); os.chmod(key, 0o600)
tmp = os.path.dirname(key)
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", os.path.join(tmp, "ca.key"),
                "-out", os.path.join(tmp, "ca.pem"), "-days", "2", "-subj", "/CN=reg", "-addext", "basicConstraints=critical,CA:TRUE"],
               check=True, capture_output=True)       # verified_users needs a CA bundle to start
r = Relay(f"relay_secret_key_file = {key}\nnip43 = 1\nsync_enabled = 1\nrelay_url = ws://127.0.0.1/\n"
          f"relay_pubkey = {'2' * 64}\nverified_users_mode = enabled\nverified_users_tls_ca_file = {os.path.join(tmp, 'ca.pem')}\n")
_, body = r.http("/", {"Accept": "application/nostr+json"})
sn = json.loads(body).get("supported_nips")
want = [n for n, _, _, when in rows if when != "no"]
check("all options on: supported_nips == registry rows not marked 'no'", sn == want, (sn, want))
r.stop()
r = Relay("nip42 = 0\nsearch = 0\nnip86 = off\n")
_, body = r.http("/", {"Accept": "application/nostr+json"})
sn = json.loads(body).get("supported_nips")
# "when relay_secret_key_file is set" is always true now: main.c generates a placeholder key
want = [n for n, _, _, when in rows if when == "yes" or when == "when relay_secret_key_file is set"]
check("all options off: supported_nips == the unconditional rows + the relay-key rows (placeholder key)", sn == want, (sn, want))
r.stop()
os.unlink(key)
sys.exit(summary())
