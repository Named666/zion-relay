#!/usr/bin/env python3
"""Runtime config startup regression tests (no third-party Python packages)."""
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import tempfile
import time
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import wait_listen

BINARY = os.environ.get("RELAY_BIN") or str(Path(__file__).resolve().parents[1] / "build/main")


def check(text, valid, explicit=True):
    with tempfile.TemporaryDirectory(prefix="ng-config-") as root:
        config = Path(root) / "nostrogotho.conf"
        if text is not None:   # WoT is on by default and needs an owner: off unless the case sets it
            config.write_text(text if "wot" in text or "owner" in text else "wot = off\n" + text)
        args = [BINARY, "--port", "0", "--db", str(Path(root) / "test.sqlite")]
        if explicit:
            args += ["--config", str(config)]
        env = dict(os.environ, NG_SYNC="NORMAL")  # obsolete override must not matter
        errp = Path(root) / "err.log"
        errf = open(errp, "wb")
        proc = subprocess.Popen(args, cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=errf)
        try:
            if valid:
                port = wait_listen(proc, errp, timeout=10)
                with socket.create_connection(("127.0.0.1", port), timeout=2):
                    pass
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=10)
                assert proc.returncode == 0, errp.read_text(errors="replace")
            else:
                proc.wait(timeout=10)
                assert proc.returncode != 0, "invalid config was accepted"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            errf.close()


for text, valid, explicit in [
    (None, False, False),  # absent optional file -> defaults: WoT on without an owner refuses (XΞS t82u)
    ("wot = on\n", False, True),   # the same, said explicitly
    ("acquire = 0\nowner = npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m\n", True, True),   # acquire follows wot unless set (t91u)
    ("", True, True),
    ("db_sync=full\n", True, True),
    ("  db_sync = normal  # performance opt-in\n", True, True),
    ("db_sync=full", True, False),  # final line without newline
    (None, False, True),
    ("db_sync=off\n", False, True),
    ("db_sync=FULL\n", False, True),
    ("typo=normal\n", False, True),
    ("db_sync full\n", False, True),
    ("db_sync=" + "x" * 300, False, True),
    ("conn_outbound_max = 2M\ntotal_outbound_max=512M\nworker_queue_max=8M\n"
     "writer_queue_max=4096\nconn_pending_max=64\nio_threads=2\nworkers=auto\n", True, True),
    ("conn_outbound_max = 1K\n", False, True),   # below the 64 KiB floor
    ("total_outbound_max = lots\n", False, True),
    ("writer_queue_max = 0\n", False, True),
    ("io_threads = -1\n", False, True),
    ("conn_pending_max = 5X\n", False, True),
    ("listen_backlog = 8192\n", True, True),
    ("listen_backlog = 0\n", False, True),
    ("acquire = 0\n", True, True),
    ("acquire_relays = ws://127.0.0.1:1\n", True, True),   # listed but off: no connection
    ("acquire = 1\nacquire_relays =\n", False, True),    # on without any seed
    ("acquire = 1\nacquire_relays = ws://127.0.0.1:1\n", True, True),
    ("acquire = 1\nacquire_relays = wss://a.example wss://b.example\nacquire_max_connections = 2\n", True, True),
    ("bootstrap_relays = ws://127.0.0.1:1\n", False, True),
    ("acquire = 1\nacquire_relays = http://x\n", False, True),
    ("acquire = 2\n", False, True),
    ("acquire_relays = ws://a, ,ws://b\n", False, True),   # empty entry
    ("acquire = 1\nacquire_relays = ws://a,ws://b\nacquire_max_connections = 1\n", False, True),
    ("acquire_reconnect_min_ms = 5000\nacquire_reconnect_max_ms = 100\nacquire = 1\n"
     "acquire_relays = wss://r.example\n", False, True),
]:
    check(text, valid, explicit)
print("PASS: 32 runtime config startup cases")


with tempfile.TemporaryDirectory(prefix="ng-relay-identity-") as root:
    config = Path(root) / "nostrogotho.conf"
    key = Path(root) / "nsec.key"
    config.write_text("wot = off\nrelay_name = Identity test")
    args = [BINARY, "--config", str(config), "--db", str(Path(root) / "test.sqlite"), "--port", "0"]
    subprocess.run(args + ["--check-config"], cwd=root, check=True, capture_output=True)
    assert not key.exists()

    for first_start in (True, False):
        log = Path(root) / "relay.log"
        with log.open("wb") as output, subprocess.Popen(args, cwd=root, stderr=output) as proc:
            try:
                wait_listen(proc, log, timeout=10)
                proc.send_signal(signal.SIGINT)
                assert proc.wait(timeout=10) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()

        if first_start:
            saved_key = key.read_bytes()
            saved_config = config.read_text()
            assert re.fullmatch(rb"[0-9a-f]{64}\n", saved_key)
            assert stat.S_IMODE(key.stat().st_mode) == 0o600
            match = re.fullmatch(r"wot = off\nrelay_name = Identity test\nrelay_self = (npub1[a-z0-9]{58})\n", saved_config)
            assert match
            assert match[1] in log.read_text()
        else:
            assert key.read_bytes() == saved_key
            assert config.read_text() == saved_config
            assert "Generated relay signing key" not in log.read_text()

    key.unlink()
    stopped = subprocess.run(args, cwd=root, capture_output=True, timeout=10)
    assert stopped.returncode != 0 and b"nsec.key" in stopped.stderr and not key.exists()

print("PASS: relay identity creation, persistence, and restart")
