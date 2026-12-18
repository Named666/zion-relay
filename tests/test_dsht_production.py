#!/usr/bin/env python3
"""Exercise the shipped WoT and replica settings with isolated WSS discovery."""
from contextlib import closing
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

from fakeup import Upstream, test_ca
from ngtest import BIN, ROOT, Key, WS, check, npub, summary, until, wait_listen


def writers(pid):
    names = []
    for f in Path(f"/proc/{pid}/task").glob("*/comm"):
        try:
            name = f.read_text().strip()
        except FileNotFoundError:
            continue
        if name.startswith(("ng-shard-", "ng-writer")):
            names.append(name)
    return sorted(names)


with tempfile.TemporaryDirectory(prefix="zion-production-") as tmp:
    root = Path(tmp)
    tls, _ = test_ca(tmp)
    owner = Key()
    keys = sorted((Key() for _ in range(5)), key=lambda k: k.pk)
    local = keys[1]  # predecessors wrap to 0, 4, 3
    upstreams = [Upstream([], tls=tls) for _ in range(6)]
    for server, key in zip(upstreams, [keys[2], keys[3], keys[4], keys[0], keys[0], Key()]):
        server.info = {"self": key.pk}
    config = (ROOT / "zionrelay.conf").read_text()
    config = re.sub(r"(?m)^relay_self\s*=.*$", f"relay_self = {local.pk}", config)
    config = re.sub(r"(?m)^owner\s*=.*$", f"owner = {npub(owner.pk)}", config)
    config += f"""
acquire_relays = {','.join(s.url for s in upstreams)}
acquire_tls_ca_file = {tmp}/ca.pem
acquire_hinted_private = 1
acquire_interest_refresh_secs = 1
"""
    env = dict(os.environ, NG_IO_THREADS="2", NG_WORKERS="3", NG_QUERY_THREADS="2")
    env.pop("DATABASE_URL", None)
    now = int(time.time()) - 30
    follows = owner.ev("", 3, [["p", k.pk] for k in keys], now)

    def vouch(indices, stamp):
        return owner.ev("", 10002, [["r", upstreams[i].url, "write"] for i in indices], stamp)

    def start(directory, options=""):
        directory.mkdir(exist_ok=True)
        (directory / "nsec.key").write_text(local.sk.secret.hex())
        (directory / "zionrelay.conf").write_text(config + options)
        with (directory / "relay.log").open("wb") as out:
            return subprocess.Popen([BIN, "--port", "0"], cwd=directory, env=env,
                                    stdout=out, stderr=subprocess.STDOUT)

    def stop(proc):
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    try:
        # No follow list here. Two signed vouches plus a duplicate key and
        # several unvouched WSS endpoints must never make a ready listener.
        upstreams[0].events = [vouch([0, 3, 4], now)]
        short = root / "short"
        p = start(short, "dsht_startup_timeout = 5\n")
        try:
            code = p.wait(timeout=18)
            log = (short / "relay.log").read_text()
            check("two neighbors fail before listening despite an alias and untrusted peers",
                  code == 1 and "startup failed" in log and "listening on" not in log and
                  "have 2 neighbors" in log, log[-700:] if "have 2 neighbors" not in log else "")
        finally:
            stop(p)

        # Here the same snapshot admits both the NIP-11 keys and our note
        # authors. A URL vouch alone would not authorize those authors.
        upstreams[0].events = [follows]
        node = root / "node"
        storage = node / "storage"
        expected = {keys[i].pk for i in (1, 0, 4, 3)}
        for attempt in range(2):
            p = start(node)
            try:
                port = wait_listen(p, node / "relay.log", timeout=25)
                check("four resident writers at listen", writers(p.pid) ==
                      ["ng-shard-1", "ng-shard-2", "ng-shard-3", "ng-writer"])
                check("self and exact three admitted predecessor files including wrap",
                      until(lambda: {f.stem for f in storage.glob("*.sqlite")} == expected))
                with closing(WS(port)) as client:
                    for k in keys:
                        if k.pk not in expected:
                            continue
                        ev = k.ev(f"production shard {attempt}")
                        reply = client.publish(ev)
                        file = storage / f"{k.pk}.sqlite"
                        with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as db:
                            check(f"start {attempt + 1} commits to {k.pk[:8]} before OK", reply and reply[2] and
                                  db.execute("SELECT 1 FROM event WHERE id=?", (bytes.fromhex(ev["id"]),)).fetchone(),
                                  reply if not reply or not reply[2] else "")
                    if attempt:
                        assert client.publish(vouch([0, 1], now + 1))[2]
                        assert client.publish(owner.ev("", 3, [], now + 1))[2]
                        check("losing a required neighbor stops the relay", p.wait(timeout=20) == 1 and
                              "required shard layout unavailable" in (node / "relay.log").read_text())
            finally:
                stop(p)
        check("local neighbors never receive storage pushes", not any(s.got for s in upstreams))
    finally:
        for server in upstreams:
            server.stop()
sys.exit(summary())
