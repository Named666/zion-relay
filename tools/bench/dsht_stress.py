#!/usr/bin/env python3
"""Saturate disposable loopback Zion relays with unique signed notes."""
import argparse
from bisect import bisect_left
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from urllib.request import ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from ngtest import Key, WS, npub, until, wait_listen

LEVELS = ((4, 4), (8, 8), (16, 16), (32, 32), (64, 32), (128, 64),
          (256, 64), (512, 64), (1024, 64), (2048, 64))
HTTP = build_opener(ProxyHandler({}))


def reserve_ports(nodes):
    listeners = []
    try:
        while len(listeners) < nodes:
            sock = socket.socket()
            for _ in range(100):
                try:
                    sock.bind(("127.0.0.1", 10000 + secrets.randbelow(20000)))
                    break
                except OSError:
                    continue
            else:
                sock.close()
                raise RuntimeError("could not reserve a loopback port")
            listeners.append(sock)
        return listeners
    except BaseException:
        for sock in listeners:
            sock.close()
        raise


def write_corpus(path, count):
    with path.open("w", encoding="utf-8") as out:
        for _ in range(count):
            event = Key().ev(secrets.token_hex(24), kind=1)
            out.write(json.dumps(["EVENT", event], separators=(",", ":")) + "\n")


def start_cluster(root, binary, children, nodes, replicas, identities=None):
    keys = sorted(identities or (Key() for _ in range(nodes)), key=lambda key: key.pk)
    if len(keys) != nodes or len({key.pk for key in keys}) != nodes:
        raise ValueError("one distinct key required per relay")
    listeners = reserve_ports(nodes)
    ports = [sock.getsockname()[1] for sock in listeners]
    urls = [f"ws://127.0.0.1:{port}" for port in ports]
    try:
        for i, key in enumerate(keys):
            node = root / f"relay-{i}"
            node.mkdir()
            fd = os.open(node / "nsec.key", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as secret:
                secret.write(key.sk.secret.hex() + "\n")
            config = [
                "wot = off", "acquire = 0", "metrics = 1", "nip42 = 1", f"dsht_replicas = {replicas}",
                "acquire_reconnect_min_ms = 100", "acquire_reconnect_max_ms = 400",
                f"relay_url = {urls[i]}",
            ]
            config += [f"dsht_peer = {npub(other.pk)} {urls[j]}"
                       for j, other in enumerate(keys) if j != i]
            (node / "zionrelay.conf").write_text("\n".join(config) + "\n", encoding="utf-8")
            log = node / "relay.log"
            listeners[i].close()
            # The fixture always uses a fresh SQLite directory and loopback.
            env = {k: v for k, v in os.environ.items() if k != "DATABASE_URL"}
            env.update(NG_IO_THREADS="2", NG_WORKERS="3", NG_QUERY_THREADS="2")
            with log.open("wb") as output:
                child = subprocess.Popen([str(binary), "--port", str(ports[i])],
                                         cwd=node, env=env, stdout=output, stderr=subprocess.STDOUT)
                children.append(child)
            wait_listen(child, log, timeout=15)
    finally:
        for sock in listeners:
            sock.close()
    def ready():
        for i, child in enumerate(children):
            if child.poll() is not None:
                raise RuntimeError(f"relay {i} exited before the load")
            log = (root / f"relay-{i}" / "relay.log").read_text(errors="replace")
            if any(f"authenticated to {url}" not in log for j, url in enumerate(urls) if j != i):
                return False
        return True
    if not until(ready, 15):
        raise RuntimeError("the relays did not authenticate all storage peers")
    for i, key in enumerate(keys):
        port = ports[i]
        config = (root / f"relay-{i}" / "zionrelay.conf").read_text(encoding="utf-8")
        if f"relay_self = {npub(key.pk)}" not in config:
            raise RuntimeError(f"relay {i} did not persist the self key derived from nsec.key")
        request = Request(f"http://127.0.0.1:{port}/", headers={"Accept": "application/nostr+json"})
        with HTTP.open(request, timeout=2) as response:
            if json.load(response).get("self") != key.pk:
                raise RuntimeError(f"relay {i} advertised a different ring identity")
    return [key.pk for key in keys], ports


def drive(ngload, port, pid, path, connections, pipeline, seconds, log_path):
    cmd = [str(ngload), "-H", "127.0.0.1", "-p", str(port), "-c", str(connections),
           "-P", str(pipeline), "-t", "2", "-k", "32", "-i", "0", "-d", str(seconds), "-w", "0", "-q",
           "-x", str(pid), "-f", str(path), "nostr-pub"]
    try:
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 35)
    except subprocess.TimeoutExpired:
        return {"driver_timeout": True}
    log_path.write_text(run.stdout + run.stderr, encoding="utf-8")
    fields = dict(field.split("=", 1) for field in run.stdout.split() if "=" in field)
    return {"exit": run.returncode, "ok": int(fields.get("ok", 0)),
            "rejected": int(fields.get("rejected", 0)), "seconds": float(fields.get("secs", 0)),
            "connected": int(fields.get("connected", 0)),
            "failed_connections": int(fields.get("failed", 0)), "dropped": int(fields.get("dropped", 0)),
            "relay_cpu_percent": float(fields.get("srv_cpu_pct", 0)),
            "relay_rss_mib": float(fields.get("srv_rss_end_mb", 0))}


def probe(ports):
    outcomes = []
    for port in ports:
        event = Key().ev(secrets.token_hex(24), kind=1)
        start = time.monotonic()
        try:
            ws = WS(port)
            try:
                reply = ws.publish(event, timeout=2)
                ok = bool(reply and reply[:3] == ["OK", event["id"], True])
            finally:
                ws.close()
        except OSError:
            ok = False
        outcomes.append({"ok": ok, "id": event["id"], "seconds": round(time.monotonic() - start, 4)})
    return outcomes


def metrics(port):
    try:
        with HTTP.open(f"http://127.0.0.1:{port}/metrics", timeout=2) as response:
            text = response.read().decode("ascii")
    except OSError:
        return {}
    wanted = ("zionrelay_writer_queue_depth", "zionrelay_shed_total", "zionrelay_read_paused_total",
              "zionrelay_events_total", "zionrelay_closed_conn_limit_total", "zionrelay_closed_total_limit_total")
    result = {}
    for line in text.splitlines():
        if line.startswith(wanted):
            name, value = line.rsplit(" ", 1)
            result[name] = int(value)
    return result


def rows(path, sql, deadline):
    while True:
        timeout = max(0.01, min(0.25, deadline - time.monotonic()))
        try:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=timeout)) as db:
                return db.execute(sql).fetchall()
        except sqlite3.OperationalError as error:
            code = getattr(error, "sqlite_errorcode", 0) & 0xff
            if code not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.02)


def audit(root, keys, replicas, settle, acknowledged):
    nodes = len(keys)
    paths = [root / f"relay-{i}" / "storage" for i in range(nodes)]
    deadline = time.monotonic() + settle
    expected = [set() for _ in keys]
    sql = "SELECT id,pubkey FROM event WHERE kind=1"
    while True:
        observed = {}
        busy = 0
        for path in paths:
            for file in (*path.glob("*.sqlite"), *(path / "handoff").glob("*.sqlite")):
                records = rows(file, sql, deadline)
                if records is None:
                    busy += 1
                    continue
                ids = observed[file] = set()
                for event_id, author in records:
                    ids.add(event_id)
                    expected[bisect_left(keys, author.hex()) % nodes].add(event_id)
        checked = []
        for i, path in enumerate(paths):
            copies = replicas + 1
            residents = [(i - step) % nodes for step in range(min(copies, nodes))]
            wanted_files = {f"{keys[owner]}.sqlite" for owner in residents}
            actual_files = {p.name for p in path.glob("*.sqlite") if len(p.stem) == 64}
            missing = misplaced = 0
            for owner in residents:
                actual = observed.get(path / f"{keys[owner]}.sqlite", set())
                missing += len(expected[owner] - actual)
                misplaced += len(actual - expected[owner])
            checked.append({"missing": missing, "misplaced": misplaced,
                            "shard_files_match": actual_files == wanted_files})
        retained = sum(map(len, expected))
        complete = not busy and retained >= acknowledged and all(
            not r["missing"] and not r["misplaced"] and r["shard_files_match"] for r in checked
        )
        if complete or time.monotonic() >= deadline:
            return {"acknowledged": acknowledged, "retained": retained, "busy_files": busy,
                    "expected_per_owner": list(map(len, expected)), "relays": checked, "complete": complete}
        time.sleep(0.5)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", type=Path, default=ROOT / "build/main")
    ap.add_argument("--ngload", type=Path, default=ROOT / "build/ngload")
    ap.add_argument("--nodes", type=int, choices=range(2, 11), default=10, metavar="2-10")
    ap.add_argument("--replicas", type=int, choices=range(17), default=3, metavar="0-16")
    ap.add_argument("--seconds", type=int, choices=range(1, 16), default=6, metavar="1-15")
    ap.add_argument("--events-per-relay", type=int, default=12000)
    ap.add_argument("--start-stage", type=int, choices=range(1, len(LEVELS) + 1), default=1)
    ap.add_argument("--stages", type=int, choices=range(1, len(LEVELS) + 1), default=len(LEVELS))
    ap.add_argument("--settle", type=int, choices=range(1, 121), default=45, metavar="1-120")
    args = ap.parse_args()
    if not 1 <= args.events_per_relay <= 150000:
        ap.error("--events-per-relay must be between 1 and 150000")
    if args.start_stage > args.stages or args.events_per_relay < LEVELS[args.stages - 1][0]:
        ap.error("choose a nonempty stage range and at least one event per connection")
    if args.events_per_relay * args.nodes * (args.stages - args.start_stage + 1) > 2000000:
        ap.error("limit the run to two million generated events")
    binary, ngload = args.binary.resolve(), args.ngload.resolve()
    if not binary.is_file() or not ngload.is_file():
        ap.error("build the Linux relay and ngload first with ./nob linux")
    root = Path(tempfile.mkdtemp(prefix="zion-dsht-stress-"))
    print(f"Logs, report and disposable databases: {root}", flush=True)
    children = []
    report = {"workdir": str(root), "nodes": args.nodes, "replicas": args.replicas,
              "workers_per_relay": 3, "io_threads_per_relay": 2, "stages": []}
    try:
        keys, ports = start_cluster(root, binary, children, args.nodes, args.replicas)
        report["ring"] = [{"hex": key, "npub": npub(key)} for key in keys]
        report["initial_probe"] = probe(ports)
        if not all(p["ok"] for p in report["initial_probe"]):
            raise RuntimeError("a fresh relay failed its initial publish")
        report["stop"] = "bounded load matrix finished"
        previous = plateau = 0
        with ProcessPoolExecutor(max_workers=min(args.nodes, 8)) as signing, ThreadPoolExecutor(args.nodes) as load:
            for stage in range(args.start_stage, args.stages + 1):
                connections, pipeline = LEVELS[stage - 1]
                corpora = [root / f"corpus-{i}.jsonl" for i in range(args.nodes)]
                # Signing happens before each measurement window. Never reuse an event.
                for future in [signing.submit(write_corpus, p, args.events_per_relay) for p in corpora]:
                    future.result()
                futures = [load.submit(drive, ngload, port, children[i].pid, corpora[i], connections, pipeline, args.seconds,
                                       root / f"stage-{stage}-relay-{i}.log") for i, port in enumerate(ports)]
                per_relay = [future.result() for future in futures]
                rate = sum(r["ok"] / r["seconds"] for r in per_relay if r.get("seconds"))
                total = sum(r.get("ok", 0) + r.get("rejected", 0) for r in per_relay)
                rejected = sum(r.get("rejected", 0) for r in per_relay)
                # ngload assigns an equal number of events to each connection.
                available = args.events_per_relay // connections * connections
                exhausted = any(r.get("ok", 0) + r.get("rejected", 0) >= available for r in per_relay)
                crashes = [i for i, child in enumerate(children) if child.poll() is not None]
                numbered = {"stage": stage, "connections_per_relay": connections, "pipeline": pipeline,
                            "ack_per_second": round(rate), "rejected": rejected, "corpus_exhausted": exhausted,
                            "relays": per_relay, "processes_exited": crashes,
                            "end_metrics": list(load.map(metrics, ports))}
                report["stages"].append(numbered)
                dropped = sum(connections - r.get("connected", 0) + r.get("dropped", 0) for r in per_relay)
                print(f"Stage {stage}: {connections} connections/relay x {pipeline} in flight, "
                      f"{rate:.0f} OK/s, {rejected} rejected, {dropped} connection failures or drops"
                      + (" (corpus exhausted)" if exhausted else ""), flush=True)
                if crashes:
                    report["stop"] = "relay process exited during load"
                    break
                if any(not r.get("seconds") or r.get("exit") or not r["connected"] for r in per_relay):
                    report["stop"] = "load driver failed or timed out"
                    break
                if total and rejected / total >= 0.01:
                    report["stop"] = "overload: at least 1% of replies rejected"
                    break
                if dropped >= (args.nodes * connections + 19) // 20:
                    report["stop"] = "overload: at least 5% of connections failed or dropped"
                    break
                if not exhausted:
                    plateau = plateau + 1 if previous and rate <= previous * 1.05 else 0
                    if plateau >= 2:
                        report["stop"] = "throughput plateau over two increases in concurrency"
                        break
                    previous = rate
        report["recovery_probe"] = probe(ports)
        if all(child.poll() is None for child in children):
            settle_start = time.monotonic()
            acknowledged = sum(r.get("ok", 0) for stage in report["stages"] for r in stage["relays"])
            acknowledged += sum(p["ok"] for p in report["initial_probe"] + report["recovery_probe"])
            report["replica_audit"] = audit(root, keys, args.replicas, args.settle, acknowledged)
            report["replica_audit"]["seconds"] = round(time.monotonic() - settle_start, 2)
        print(json.dumps({k: v for k, v in report.items() if k != "stages"}), flush=True)
        return 0 if (all(p["ok"] for p in report["recovery_probe"]) and
                     report.get("replica_audit", {}).get("complete") and
                     report["stop"] != "load driver failed or timed out") else 1
    finally:
        for child in children:
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
        for child in children:
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        (root / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
