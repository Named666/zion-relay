#!/usr/bin/env python3
"""Ten real processes. Every write enters through a nonholder. Check exact IDs and recovery."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile

from ngtest import BIN, Key, WS, check, summary, until, wait_listen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/bench"))
from dsht_stress import start_cluster

N = 10
R = 3
keys = sorted((Key() for _ in range(N)), key=lambda k: k.pk)
expected = [set() for _ in keys]
children = []


def publish(i):
    # The owner's immediate predecessor holds none of this author's rows.
    note = keys[i].ev(f"owner {i} round {len(expected[i])}")
    with closing(WS(ports[(i - 1) % N])) as ws:
        reply = ws.publish(note)
        assert reply and reply[:3] == ["OK", note["id"], True], reply
    expected[i].add(bytes.fromhex(note["id"]))


def correct(i):
    storage = root / f"relay-{i}/storage"
    owners = [(i - step) % N for step in range(R + 1)]
    if {p.stem for p in storage.glob("[0-9a-f]" * 64 + ".sqlite")} != {ids[o] for o in owners}:
        return False
    for o in owners:
        path = storage / f"{ids[o]}.sqlite"
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            if {row[0] for row in db.execute("SELECT id FROM event WHERE kind=1")} != expected[o]:
                return False
    return True


def has_resident_writers(i):
    tasks = Path(f"/proc/{children[i].pid}/task")
    names = set()
    try:
        for comm in tasks.glob("*/comm"):
            try:
                names.add(comm.read_text().strip())
            except FileNotFoundError:
                continue
    except FileNotFoundError:
        return False
    return {"ng-writer", "ng-shard-1", "ng-shard-2", "ng-shard-3"} <= names


with tempfile.TemporaryDirectory(prefix="zion-ten-") as directory:
    root = Path(directory)
    try:
        ids, ports = start_cluster(root, Path(BIN).resolve(), children, N, R, keys)
        check("ten distinct NIP-11 keys and all 90 directed peer sessions authenticated", ids == [k.pk for k in keys])
        check("each node reports four local shard files for three backups",
              all("local shard files=4 (self plus 3 neighbors)" in
                  (root / f"relay-{i}/relay.log").read_text() for i in range(N)))
        check("each node starts three dedicated neighbor writers",
              until(lambda: all(has_resident_writers(i) for i in range(N)), 10))
        with ThreadPoolExecutor(max_workers=N) as pool:
            list(pool.map(publish, range(N)))
        for i in range(N):
            check(f"node {i} has its self shard plus three neighbor files and exact event IDs including wraparound",
                  until(lambda: correct(i), 20))
        children[0].send_signal(signal.SIGINT)
        children[0].wait(timeout=12)
        publish(0)
        check("the three backups catch up with the owner offline",
              until(lambda: all(correct(i) for i in (1, 2, 3)), 20))
        node = root / "relay-0"
        log = node / "restart.log"
        env = dict(os.environ, NG_IO_THREADS="2", NG_WORKERS="3", NG_QUERY_THREADS="2")
        env.pop("DATABASE_URL", None)
        with log.open("wb") as output:
            children[0] = subprocess.Popen([BIN, "--port", str(ports[0])], cwd=node, env=env,
                                           stdout=output, stderr=subprocess.STDOUT)
        wait_listen(children[0], log, timeout=15)
        check("owner restarts and all ten nodes converge to 44 exact resident rows",
              until(lambda: all(correct(i) for i in range(N)), 30))
    finally:
        for child in children:
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
        for child in children:
            try:
                child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
sys.exit(summary())
