#!/usr/bin/env python3
"""SIGTERM must release the listener even with rejected or partial input."""
import signal
import socket
import struct
import subprocess

from ngtest import Key, Relay, WS, check, summary


def shutdown(r, name):
    r.p.send_signal(signal.SIGTERM)
    try:
        rc = r.p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        rc = None
    check(name + ": clean exit within 5 seconds", rc == 0, rc)
    if rc is None:
        r.p.kill()
        r.p.wait()
    r.log.close()
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", r.port))
            free = True
        except OSError:
            free = False
        check(name + ": port can be rebound", free)


key = Key()
for name, content_limit, content in (
    ("oversized content", 1024, "x" * 2048),
    ("oversized event", 8192, "x" * 4096),
):
    r = Relay(f"max_content_length = {content_limit}\nmax_event_size = 4K\n")
    ws = WS(r.port)
    result = ws.publish(key.ev(content))
    check(name + ": rejected", result and result[0] == "OK" and result[2] is False, result)
    shutdown(r, name)  # Leave the peer open and do not acknowledge Close.
    ws.s.close()

for name, length, payload in (
    ("oversized frame", 65537, b""),
    ("partial frame", 65535, b"x" * 32),
):
    r = Relay("max_message_length = 64K\n")
    ws = WS(r.port)
    ws.s.sendall(b"\x81\xff" + struct.pack(">Q", length) + b"\0" * 4 + payload)
    if length > 65536:
        ws.recv(timeout=2)
        check(name + ": close code 1009", ws.close_code == 1009, ws.close_code)
    shutdown(r, name)
    ws.s.close()

raise SystemExit(summary())
