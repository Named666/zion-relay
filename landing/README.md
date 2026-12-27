# ZION Relay landing page

Static HTML for a browser `GET /` on the relay. The page is authored with
[BaseDOM](https://github.com/Named666/BaseDOM) (vendored under `vendor/basedom`)
and bundled with Vite. Setup lives in `landing-setup.js` (`<script setup src>`),
which keeps every template binding explicit. The relay itself never runs Node:
`./nob` embeds the files in `dist/` into the C binary.

## Rebuild

```sh
cd landing
npm install
npm run build
cd ..
python3 tools/embed_landing.py
cc -o nob nob.c && ./nob
```

`npm run dev` serves the page with Vite for editing. Point a browser at the
Vite URL; NIP-11 fetches still need a running relay if you want live data.

## What gets served

| Path | Body |
|---|---|
| `/`, `/index.html` | `dist/index.html` |
| `/main.js` | bundled BaseDOM app |
| `/landing.css` | theme stylesheet |
| `/favicon.svg` | icon |

A request whose `Accept` header contains `application/nostr+json` still
receives the NIP-11 document, including on `/`.
