#!/usr/bin/env python3
"""A running relay applies acquisition enable, disable, and URL edits."""
import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary, until

u1, u2 = Relay(""), Relay("")
key = Key()
base = ("wot = off\nconfig_reload = 0\nacquire_firehose = 1\n"
        "acquire_fetch_misses = 0\nacquire_hinted_relays = 0\nacquire_max_connections = 2\n")

def conf(enabled, url):
    return base + f"acquire = {int(enabled)}\nacquire_relays = {url}\n"

cat = Relay(conf(False, u1.url))

def reload(enabled, url):
    before = cat.logtext().count("config reload: applied")
    with open(cat.conf, "w") as f:
        f.write(conf(enabled, url))
    cat.p.send_signal(signal.SIGHUP)
    return until(lambda: cat.logtext().count("config reload: applied") > before, 10)

def publish(up, label):
    ev = key.ev(label, 1, [])
    ws = WS(up.port)
    ws.publish(ev)
    ws.close()
    return ev["id"]

def has(event_id):
    ws = WS(cat.port)
    events, _ = ws.req("reload", {"ids": [event_id]}, timeout=5)
    ws.close()
    return bool(events)

first = publish(u1, "before enable")
check("acquisition starts disabled", not has(first))
check("enable reload accepted", reload(True, u1.url))
check("enable connects and backfills", until(lambda: has(first), 15))

check("disable reload accepted", reload(False, u1.url))
second = publish(u1, "after disable")
time.sleep(1)
check("disable stops ingestion", not has(second))
check("disable closes the upstream", "acquire: disconnected from " + u1.url in cat.logtext())

third = publish(u2, "new upstream")
check("re-enable with a different URL", reload(True, u2.url))
check("new URL is acquired", until(lambda: has(third), 15))
check("old URL stays disconnected", not has(second))

check("live URL replacement accepted", reload(True, u1.url))
check("replacement URL is acquired", until(lambda: has(second), 15))

cat.stop()
u1.stop()
u2.stop()
sys.exit(summary())
