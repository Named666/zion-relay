# NIP-86 operator how-to

This is the practical guide for running the management API on this relay and
connecting a panel to it. Method lists, ambiguities, and the write-policy
order live in [NOSTR_COMPATABILITY.md](../NOSTR_COMPATABILITY.md) ("NIP-86").
nginx notes also appear in [DEPLOYMENT.md](DEPLOYMENT.md). This document
describes the code as it is.

The API is JSON-RPC over HTTP on the **same URI** as the WebSocket and the
NIP-11 document, distinguished by `Content-Type: application/nostr+json+rpc`
and a POST. Authorization is a NIP-98 event (`Authorization: Nostr <base64>`).
Every change is committed with `synchronous=FULL` before the reply is sent.

## Config

| key | default | meaning |
| --- | --- | --- |
| `nip86` | `auto` | `auto` or `off` only (lowercase). `auto` enables the HTTP API when an admin and a public URL both resolve. `off` disables the HTTP API even then. |
| `nip86_admins` | `relay_pubkey` | Hex pubkeys allowed to call the API (comma or space separated). |
| `nip86_url` | `relay_url` | The public URL clients put in the NIP-98 `u` tag. Behind TLS-terminating nginx this is the `https://` URL browsers see. |

A relay that sets `relay_pubkey` and `relay_url` and leaves `nip86` at `auto`
therefore serves the API with the operator key as the only admin. If `auto`
cannot resolve an admin or a URL, the API stays off, NIP-11 does not list 86,
a management POST is not routed (405), and one startup line says why:
`NIP-86 unavailable: no admin/relay_pubkey` and/or `no relay_url`. The relay
still starts. `nip86 = off` produces no such line.

Durable `mgmt` state (bans, allow and kind lists, IP blocks, NIP-11 name /
description / icon overrides, claims, roles) is **loaded and enforced even
when the API is off**. Turning the switch off does not lift a ban.

The NIP-98 `u` tag must name `nip86_url` (or `relay_url`) or its same-security
twin: `wss://` matches `https://`, `ws://` matches `http://`. Scheme and host
compare case-insensitively, default ports (`:443`, `:80`) are dropped, an
empty path is `/`, and a trailing slash on a longer path is ignored. There is
no scheme downgrade (`https` is not accepted as `http`).

## nginx

Serve the WebSocket, NIP-11, and NIP-86 on one URL. The relay compares the
request path to the path of `nip86_url`, so either put the relay at `/` or
put the same prefix in `nip86_url`.

```
# TLS terminates here. The relay itself speaks HTTP and WebSocket on 127.0.0.1:7777.
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name relay.example.com;
    # ssl_certificate ...;

    location / {
        proxy_pass http://127.0.0.1:7777;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 86400;
        # NIP-86 bodies are capped at 64 KiB by the relay; a default
        # client_max_body_size of 1m is already large enough.
    }
}
```

Set the config to the public URL and a trusted proxy so `blockip` and the
failed-auth limiter see the client, not nginx:

```
relay_url = wss://relay.example.com/
nip86_url = https://relay.example.com/
trusted_proxies = 127.0.0.1
```

`nip86_url` can be omitted when it is just the http(s) twin of `relay_url`.
The signed `u` may be either form.

## Connecting WatchTower

[WatchTower](https://github.com/iqbqioza/watchtower) builds a NIP-98 event
with `u` equal to the **absolute HTTP URL** it POSTs to (via `URL.toString()`,
which adds a trailing slash to a bare origin), `method` = `POST`, a `payload`
sha256 of the exact body, empty content, and a random 8-byte hex `nonce` tag
so two clicks in the same second get different event ids. If the relay
answers 401 or 403, it retries once with the WebSocket form of `u`.

Steps:

1. Enable the API as above. The operator or a `nip86_admins` key must be the
   key WatchTower signs with.
2. Point WatchTower at `wss://relay.example.com/` (or `https://relay.example.com/`).
   Either scheme is accepted in `u`.
3. Use the default management path `/` unless `nip86_url` has a prefix; then
   use that same path.

A missing `Content-Type` is accepted; WatchTower sends
`application/nostr+json+rpc`, which is also accepted. Extra methods some
panels advertise (`assignmethod` and friends) are not in the pinned NIP-86;
`supportedmethods` lists only what this relay serves.

## Connecting Norma

[Norma](https://github.com/Vin-it/norma) splits the URL into a **base** and
an **endpoint**. The NIP-98 `u` tag is the base only (`UrlStore.getBaseUrl()`),
not necessarily the full POST URL. The POST goes to `base + endpoint`. Norma
does not set `Content-Type`, does not add a `nonce` tag, and always sends a
`reason` string (empty when the operator left the box blank).

Steps:

1. Enable the API as above. Sign with an admin key in the browser (NIP-07).
2. Set **base URL** to the public https origin, for example
   `https://relay.example.com` (a trailing slash is optional; both match).
3. Set **endpoint** to `/`. The POST URL is then
   `https://relay.example.com/`, which is this relay's management path.
   Do not set the endpoint to `/admin` or `/manage` unless `nip86_url` uses
   that path; those requests get 404.
4. Because Norma sends the same event id when it retries an identical request
   in the same second, this relay resends the cached response for that id
   when the body hash still matches and the event is still in the ±60 s
   window. It does not run the method a second time. A different body with
   the same id is still refused (401).

## Kind allow list: back to "all kinds"

The spec has no method named "allow all kinds". Once `allowkind` has put a
kind on the allow list, **`disallowkind` of a kind that is on the allow list
removes it from the allow list only** and does not add it to the deny list.
Removing the last allowed kind empties the allow list, and every kind is
accepted again except those on the explicit deny list (`listdisallowedkinds`).

`disallowkind` of a kind that is **not** on the allow list still adds it to
the deny list, as before.

## List `source` and config-file entries

`listbannedpubkeys`, `listallowedpubkeys`, `listbannedevents`,
`listallowedevents`, and `listblockedips` return objects with an extra
`source` field (unknown to a client that only reads `pubkey`/`id`/`ip` and
`reason`; it is ignored). Values:

| `source` | meaning | can the API remove it? |
| --- | --- | --- |
| `api` | written by a NIP-86 method (allow lists, event and kind bans, IP blocks) | yes |
| `file` | a pubkey line in `ban_file` (default `bans.txt`): `banpubkey` writes "npub # reason" there, `unbanpubkey` / `allowpubkey` remove it, and a hand edit is picked up within a second (docs/WOT.md 4.4) | yes |
| `config` | `banned_pubkeys` / `banned_ips` in `nostrogotho.conf` (reason `nostrogotho.conf`) | no: edit the file |
| `list` | a public `p` tag on the operator or an admin's latest kind 10084 (reason `on the owner's kind 10084 ban list`) | no: publish an updated kind 10084 |

When a pubkey appears in more than one of those, it is reported once, with
the source that prevents an API removal (`config`, then `list`, then `file` / `api`). Pubkey bans from older versions (database rows) are moved into `ban_file` at the first start.

`listclaims` stays a string array, as the spec requires. Configured
`invite_codes` appear in it; `deleteclaim` of one still errors and names
`nostrogotho.conf`.

## Kind 10084 owner ban list (haven-compatible convention, not a NIP)

This is not advertised as a NIP in NIP-11. It follows haven's
`docs/access-control.md` / `banlist.go` (kind **10084**), extended so a
NIP-86 admin's list counts as well as the operator's.

- The **latest** replaceable kind 10084 published by `relay_pubkey` or by a
  current `nip86_admins` pubkey is read. Several authors are unioned. A newer
  10084 from one author replaces only that author's contribution; an empty
  tag list clears that author's contribution.
- Each public `["p", "<64-hex>"]` tag is a write ban, applied durably
  through the single writer (the events themselves are ordinary replaceable
  events stored by NIP-01). Encrypted / NIP-44 private entries and any
  non-hex `p` value are skipped. The operator and NIP-86 admins are never
  banned this way, and `banpubkey` of those keys is refused.
- `unbanpubkey` cannot lift a 10084 ban: it may still drop a parallel API
  ban, but the call returns an error telling you to publish an updated list.
- A kind 10084 from anyone else is stored like any other event and ignored
  for admission. 10084 is not claimed as a kind listener; the relay applies
  the list after the event is stored.

To ban from a client (operator key):

```
nak event -k 10084 -t p=<pubkey> -t p=<other-pubkey> --sec <operator-nsec> wss://relay.example.com/
```

To clear that author's contribution, publish a kind 10084 with no `p` tags.
