#!/usr/bin/env python3
"""GET /metrics (metrics = 1): Prometheus text with live protocol counters;
off by default (the path then gets the plain banner, no counters)."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Key, WS, Relay, check, summary

def val(text, name):
    m = re.search(r"^" + re.escape(name) + r" (\d+)$", text, re.M)
    return int(m.group(1)) if m else None

off = Relay("")
head, body = off.http("/metrics")
check("metrics off by default: no counters", b"zionrelay_" not in body, body[:80])
off.stop()

r = Relay("metrics = 1\n")
k = Key()
w = WS(r.port)
e = k.ev("hello")
w.publish(e); w.publish(e)                                  # stored, then duplicate
bad = dict(k.ev("x")); bad["sig"] = "00" * 64
w.publish(bad)                                              # rejected
w.req("s1", {"kinds": [1], "limit": 1}); w.req("c1", {"kinds": [1]}, verb="COUNT")
head, body = r.http("/metrics")
t = body.decode()
check("200 and Prometheus content type", head.startswith("HTTP/1.1 200") and "text/plain; version=0.0.4" in head, head)
check("connections gauge counts the open client", (val(t, "zionrelay_connections") or 0) >= 1, t[:120])
check("events stored 1", val(t, 'zionrelay_events_total{outcome="stored"}') == 1, t[-200:])
check("events duplicate 1", val(t, 'zionrelay_events_total{outcome="duplicate"}') == 1, t[-200:])
check("events rejected 1", val(t, 'zionrelay_events_total{outcome="rejected"}') == 1, t[-200:])
check("reqs 1, counts 1", val(t, "zionrelay_reqs_total") == 1 and val(t, "zionrelay_counts_total") == 1, t[-200:])
check("every sample has HELP/TYPE", all(("# TYPE " + l.split("{")[0].split(" ")[0]) in t for l in t.splitlines() if l and not l.startswith("#")), t[-200:])
head2, body2 = r.http("/metrics?x=1")
check("query string accepted", head2.startswith("HTTP/1.1 200") and b"zionrelay_reqs_total" in body2)
head3, body3 = r.http("/metricsX")
check("other paths unaffected", b"zionrelay_" not in body3)
w.close(); r.stop()
summary()
