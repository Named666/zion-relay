#!/usr/bin/env python3
"""Browser GET / is the HTML landing page; NIP-11 Accept still returns JSON;
WebSocket upgrade still works; landing assets are served."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ngtest import Relay, WS, check, summary

r = Relay("wot = off\n")

head, body = r.http("/")
check("browser GET / is 200", head.startswith("HTTP/1.1 200"), head.splitlines()[:3])
check("browser GET / is HTML", "text/html" in head.lower(), head)
check("landing page names ZION Relay", b"ZION Relay" in body and b"id=\"app\"" in body, body[:200])
check("landing page loads BaseDOM bundle", b"/main.js" in body, body[:200])
check("GET / includes the strfry comparison", b"Compared with strfry" in body and b"23,154" in body and b"182.6" in body, body[-400:])

head_idx, body_idx = r.http("/index.html")
check("GET /index.html is the same HTML", head_idx.startswith("HTTP/1.1 200") and b"ZION Relay" in body_idx)

head_js, body_js = r.http("/main.js")
check("GET /main.js is JavaScript", head_js.startswith("HTTP/1.1 200") and "javascript" in head_js.lower() and len(body_js) > 1000, head_js.splitlines()[:4])
check("bundle includes comparison highlights", b"23,154" in body_js and b"5.7 ms" in body_js and b"50.3 MiB" in body_js and b"Web of Trust" in body_js and b"about 32" in body_js and b"faster" in body_js and b"NIP-91 AND tag filters" in body_js)

head_css, body_css = r.http("/landing.css")
check("GET /landing.css is CSS", head_css.startswith("HTTP/1.1 200") and "text/css" in head_css.lower() and b"--cyan: #22d3ee" in body_css, head_css.splitlines()[:4])

head_ico, body_ico = r.http("/favicon.svg")
check("GET /favicon.svg is SVG", head_ico.startswith("HTTP/1.1 200") and b"<svg" in body_ico)

head_q, body_q = r.http("/?utm=1")
check("query string on / still serves HTML", head_q.startswith("HTTP/1.1 200") and b"ZION Relay" in body_q)

head_json, body_json = r.http("/", {"Accept": "application/nostr+json"})
check("NIP-11 Accept still returns JSON", head_json.startswith("HTTP/1.1 200") and "application/nostr+json" in head_json.lower(), head_json.splitlines()[:4])
check("NIP-11 body is a JSON object", body_json.startswith(b"{") and b"supported_nips" in body_json, body_json[:120])

head_miss, body_miss = r.http("/no-such-landing-asset")
check("unknown path is 404", head_miss.startswith("HTTP/1.1 404"), head_miss.splitlines()[:2])

w = WS(r.port)
_, eose = w.req("land", {"kinds": [1], "limit": 1})
check("WebSocket upgrade still succeeds", eose is not None and eose[0] == "EOSE", eose)
w.close()
r.stop()
summary()
