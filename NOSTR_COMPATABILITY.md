# NOSTR Compatibility & Feature Completeness

> **Status:** Living document — one section per implemented NIP.
>
> **Paths (2026-11-29):** sections written before the relayout name
> `server.c` / `storage.c`. That code now lives in `src/core/relay_core.c`
> (dispatch, `query_events`, `query_sender`, EOSE), `src/core/backend_ngws.c`
> (threads, HTTP / NIP-11 serving) and `src/storage/` (`storage_sqlite.c`,
> `storage_write.c`, `storage_read.c`, `storage_query.c`). The current
> as-built map is [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
> Each NIP is audited by comparing the code against the official text in
> https://github.com/nostr-protocol/nips (pinned for the 2026-12-05 audit at
> `7b2b4633`, 2026-12-02). Older sections linked a local `thirdparty/nips/`
> copy that no longer exists; their links now point to the official repo.
>
> **2026-09-03 audit:** NIP-16 and NIP-33 were consolidated into `nip01.c`
> (both specs are `final mandatory` "Moved to NIP-01"); NIP-40 and NIP-45 were
> wired into the request path; NIP-62 relay-tag enforcement, NIP-13 nonce
> target validation, NIP-26 delegated-author queries and delegator deletion (NIP-26 was later removed),
> NIP-42 `restricted` prefix, and NIP-67 `auth` hint were implemented. NIP-11
> now derives `supported_nips` and `limitation` from real runtime values.
>
> **Status legend**
>
> | Status | Meaning |
> | ------ | ------- |
> | ✅ **Complete** | Spec requirements covered, wired into the server, exercised |
> | 🟡 **Partial** | Core behaviour present, but spec details missing and/or not fully integrated |
> | ⏳ **Infrastructure only** | Helper function exists but is not wired into the request path |
> | 🔌 **Supported-by-other-NIP** | Spec moved/absorbed into another NIP (matches the reference `.md`) |

---

## Summary Table

The list of NIPs, their titles, spec links and when each one appears in NIP-11
`supported_nips` is generated from the code: see
[NIPS.md "Current NIP support"](NIPS.md#current-nip-support-generated-from-the-code)
(`src/nips/nip_registry.c`, checked by `tests/test_nip_registry.py`). This
document keeps the per-NIP details and the reasoning behind each decision.

---

## NIP support decisions (2026-12-05)

The owner asked for parity with nostr-rs-relay on NIPs 02, 03, 05, 12, 15, 20,
22, 28 and 91. "Support" below means the relay behaves as the current text
requires; "advertised" means the number is in NIP-11 `supported_nips`, which
11.md limits to relay-side NIPs ("Client-side NIPs SHOULD NOT be
advertised"). Sources, pinned:

- nips repo `7b2b4633` (2026-12-02): [README](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/README.md),
  the NN.md files (last change of each: 01 `98b57cf`, 02 `46f8e95`, 03 `5491bd5`,
  05 `999f9bf`, 11 `999f9bf`, 12/16/20 `37f6cbb`, 15 `396c584`, 22 `13664fb`,
  28 `999f9bf`, 33 `ca3c52e`).
- NIP-91: merged as [#1365](https://github.com/nostr-protocol/nips/pull/1365) (`7ec4271`, 2026-03-03),
  reverted the same day (`c0398b4`), reopened as [#2252](https://github.com/nostr-protocol/nips/pull/2252)
  (open; implemented text: head `b93bda29`).
- nostr-rs-relay `dbf922f` (0.10.0, 2026-11-20): NIP-11 `supported_nips` =
  `[1, 2, 9, 11, 12, 15, 16, 20, 22, 33, 40]` + 42 when AUTH is on
  (`src/info.rs`); its README checklist adds 05, 28 and 91 (not in NIP-11).
- strfry `4cd3cf6`: `[1, 2, 4, 9, 11, 28, 40, 59, 70]` + 42 / 45 / 77 when on
  (`src/apps/relay/RelayWebsocket.cpp`). khatru `9f99b98`: `[1, 11, 40, 42, 70, 86]`
  (`relay.go`); haven inherits khatru's list.

| NIP | Current text | Supported | Advertised | Evidence and decision | Tests |
|---|---|---|---|---|---|
| 02 Follow List | relays SHOULD delete past follow lists | yes: kind 3 is replaceable (NIP-01), equal `created_at` keeps the lowest id | **yes** (new) | relay-side requirement; nostr-rs-relay and strfry list it | `test_nip_compat.py nip02` |
| 03 OpenTimestamps | kind 1040, `e` + `k` tags; unrecommended | yes: stored, queryable by `#e` / `#k`; proofs are not verified | no | no relay requirement in 03.md; verifying needs Bitcoin block headers (not a relay job); nostr-rs-relay does not support it (README unchecked) | `nip03` |
| 05 DNS identifiers | `/.well-known/nostr.json` mapping; "final optional"; local part `a-z0-9-_.`; defines no relay behavior | yes, as an opt-in write policy: nostr-rs-relay's `verified_users` (see "NIP-05 verified users" below). Off by default: kind 0 stored as published | **only while `verified_users_mode = enabled`** | 05.md has no relay requirement, so nostr-rs-relay, strfry and khatru do not list 5 (nostr-rs-relay claims it in its README only). The owner asked for 05, so the policy is built; it is the one case where 05 changes what the relay accepts, which is the test for advertising (a client learns "this relay only takes verified authors"). `passive` and `disabled` do not advertise it (no write constraint) | `test_nip05.c`, `test_nip05.py`, `test_nip_registry.py` |
| 12 Generic Tag Queries | "Moved to NIP-01" | yes: `#<letter>` on all 52 letters (default `tag_index_letters = *`) | **yes** (new) | same meaning as NIP-01; nostr-rs-relay lists it, older clients look for it | `nip12` |
| 15 | now **Nostr Marketplace** (client-side, unrecommended) | the old NIP-15 (EOSE) is NIP-01 EOSE: yes | no | listing 15 today names the marketplace NIP, a client-side NIP; nostr-rs-relay's 15 is the old EOSE meaning | `nip15_eose` |
| 16 Event Treatment | "Moved to NIP-01" | yes | yes | unchanged | `nip16` |
| 20 Command Results | "Moved to NIP-01" | yes: OK with the NIP-01 prefixes (`duplicate:`, `invalid:`, ...; a superseded replaceable gets strfry's `replaced: have newer event`) | **yes** (new) | same meaning as NIP-01 | `nip20` |
| 22 | now **Comment** (kind 1111, client-side) | old NIP-22 (`created_at` limits): yes, `created_at_lower_limit` (default 0 = off) and `created_at_upper_limit` (default 900 s), refused with `invalid: created_at is out of the acceptable range`, both in NIP-11 `limitation`. Comments: `#K` / `#E` / `#A` / `#I` filters work | no | listing 22 today names the comment NIP, which puts no requirement on relays | `nip22_created_at`, `nip12` |
| 28 Public Chat | kinds 40-44; "imposing no additional requirements on relays"; unrecommended | yes: all stored and queryable; every kind 41 is kept | no | 28.md says relays need nothing; "Only the most recent kind 41 per `e` tag value MAY be available" is a permission, and pruning by `e` alone would let anyone evict a channel owner's metadata, so nothing is pruned (clients take the newest kind 41 by the creator) | `nip28` |
| 33 Addressable | "Renamed ... and moved to NIP-01" | yes | yes | unchanged | `nip33` |
| 91 AND filters | open PR #2252 | yes (see "NIP-91" below) | **yes** (new) | the PR lists nostr-rs-relay, nostr.land, netstr and others as implementations; nostr-rs-relay spells it `#t&` and keeps one operator per letter; we implement the PR's `&t` and accept `#t&` too | `test_json_util.c`, `nip91` |

Also changed while auditing: `max_content_length` now counts Unicode
characters as 11.md defines it (it counted bytes).

### NIP-15 and NIP-22: the numbers were reused

The owner's list says 15 and 22 because nostr-rs-relay lists them. Those
numbers meant something else when nostr-rs-relay chose them, and the nips
repository has since reused them:

| | old meaning (what nostr-rs-relay means) | text at `7b2b4633` (2026-12-02) |
|---|---|---|
| NIP-15 | "End of Stored Events Notice" (`EOSE`), later folded into NIP-01 | **Nostr Marketplace**: stalls, products, auctions (kinds 30017-30020, 1021, 1022, ...); `unrecommended`, client-side |
| NIP-22 | "Event `created_at` Limits" (reject events too far in the past or future), later folded into NIP-01 / NIP-11 | **Comment**: kind 1111 threaded comments with `K` / `E` / `A` / `I` tags; client-side |

Both behaviors the owner meant are supported, under their current homes, and
tested: EOSE after the stored events of every REQ (NIP-01; `nip15_eose`) and
`created_at_lower_limit` / `created_at_upper_limit`, enforced and published in
NIP-11 `limitation` (`nip22_created_at`). The new meanings put no requirement
on a relay, and the relay serves kind 1111 and the marketplace kinds like any
others (`#K` / `#E` / `#A` / `#I` filters work: `nip12`). **Decision: 15 and 22
are not listed in `supported_nips`.** Listing them would tell a client that
reads the current NIP-15 / NIP-22 that the relay offers a marketplace or comment
service, and 11.md says client-side NIPs should not be advertised; nostr-rs-relay
lists them only because its list predates the renumbering. If parity of the
raw list with nostr-rs-relay is wanted anyway, it is a one-word change per row
in `src/nips/nip_registry.c` (`NIP_WHEN_NEVER` to `NIP_WHEN_ALWAYS`); the docs
table and the tests follow the registry.

---

## NIP-11 — Relay Information Document

**Reference:** [11.md @ 7b2b4633](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/11.md) (last change `999f9bf`) · **Implementation:** `src/nips/nip11.c` (document), `src/nips/nip_registry.c` (`supported_nips`), `src/core/backend_ngws.c` `on_http` (HTTP)

Rendered per request from the running config, so a config reload shows at
once. Empty string fields are omitted (11.md: "Any field may be omitted").

| Field (11.md) | Rendered from | Default |
|---|---|---|
| `name` | NIP-86 `changerelayname`, else `relay_name` | `Nostrogotho Relay` (11.md: SHOULD be under 30 characters) |
| `description` | NIP-86 `changerelaydescription`, else `relay_description` | `A Nostr DSHT Relay.` |
| `banner` | `relay_banner` | omitted |
| `icon` | NIP-86 `changerelayicon`, else `relay_icon` | omitted |
| `pubkey` | `relay_pubkey` (64 lowercase hex, checked at load) | omitted |
| `self` | `relay_self`, else the pubkey of `relay_secret_key_file` (they must match when both are set) | omitted |
| `contact` | `relay_contact` (11.md: SHOULD be a URI such as `mailto:`) | omitted |
| `supported_nips` | the registry rows whose condition holds, ascending | see NIPS.md |
| `software` | `relay_software` (startup only) | `https://github.com/Named666/nostrogotho` (11.md: MUST be the project's homepage URL) |
| `version` | `relay_version` (startup only) | `0.01` |
| `terms_of_service` | `terms_of_service` | omitted |
| `limitation.max_message_length` | `max_message_length` | 5242880 |
| `limitation.max_subscriptions` | `max_subscriptions` | 200 |
| `limitation.max_limit` | `max_limit` | 500 |
| `limitation.max_subid_length` | `max_subid_length` | 100 |
| `limitation.max_event_tags` | `max_event_tags` | 5000 |
| `limitation.max_content_length` | `max_content_length`, counted in Unicode characters as 11.md defines it | 262144 |
| `limitation.min_pow_difficulty` | `min_pow_difficulty` | 0 |
| `limitation.auth_required` | always `false`: AUTH is never required before every action (only for DMs, gift wraps, protected events, private groups) | false |
| `limitation.payment_required` | always `false` (no pay-to-relay) | false |
| `limitation.restricted_writes` | `members_only` (NIP-43), a NIP-86 pubkey or kind allow list, `verified_users_mode = enabled` (NIP-05), `wot = on` (the default; nip11.c:120), or `min_pow_difficulty > 0` (11.md names PoW as such a condition) | true (wot on) |
| `limitation.created_at_lower_limit` | `created_at_lower_limit` seconds; **omitted when 0** (off), since a 0 would read as "now only" | omitted |
| `limitation.created_at_upper_limit` | `created_at_upper_limit` seconds; omitted when 0 | 900 |
| `limitation.default_limit` | `default_limit` | 500 |
| `payments_url` | `payments_url` (for an external payment page) | omitted |
| `fees` | not rendered: the relay has no payment support, so a fee schedule would be false | – |

Extensions (clients MUST ignore unknown fields): `limitation.max_filters` (an
enforced limit; it was in 11.md until `611b635`, 2025-04). `privacy_policy`,
`posting_policy`, `relay_countries`, `language_tags` and `tags` (config key
`relay_tags`) were removed from 11.md in `b914aef` (2026-02-14); they are
rendered only when an operator sets them, so a default document carries only
spec fields. Checked against strfry, which still renders `privacy_policy`.

HTTP: a request whose `Accept` header contains `application/nostr+json` gets
the document with `Content-Type: application/nostr+json`; any other GET gets a
short text line. Every response, including `OPTIONS` (204), carries
`Access-Control-Allow-Origin: *`, `Access-Control-Allow-Headers: Authorization, *`
and `Access-Control-Allow-Methods: GET, POST, OPTIONS`, as 11.md requires. A
blocked IP gets 403.

Defaults: the owner's suggestion (name, description, software URL, version)
was applied as given. Nothing in 11.md or other relays conflicts: strfry,
khatru and nostr-rs-relay all use a homepage URL for `software` and a free-form
`version`.

Tests: `tests/test_nips.py nip11` (defaults, CORS, default `supported_nips`,
no removed fields by default, omitted lower limit), `tests/test_nip_compat.py
nip22_created_at`, `tests/test_nip_registry.py`.

---

## NIP-17 — Private Direct Messages

**Reference:** [17.md](https://github.com/nostr-protocol/nips/blob/master/17.md) · **Implementation:** `src/nips/nip17.c`

### What is implemented ✅

- **Gift-wrap gating** — `nip17_can_deliver()` refuses to serve `kind 1059` and
  `kind 21059` events unless the connection is authenticated (NIP-42) as a
  pubkey `p`-tagged on the event.
- **Enforced in both delivery paths** — the `can_deliver` hook runs for live
  broadcasts and stored queries (`relay_core.c`), so gift-wrap metadata is
  only served to participants.
- **`kind 10050` inbox list** — stored as a replaceable event via the
  consolidated NIP-01 listener (10000–19999 range), which is all a relay needs.
- **`auth` hint support** — unauthenticated `REQ`s targeting gift-wrap kinds
  receive an `AUTH` challenge followed by `["EOSE", sub, ["auth", ...]]`
  (NIP-67 integration).

### Notes

- **No encryption / decryption** — NIP-44 and NIP-59 are referenced; relays do
  not decrypt. This is expected: relays should only gate, not decrypt.
- **No `subject` tag semantics** — relays do not track chat-room topics
  (primarily a client concern).
- **Disappearing messages** — the `expiration` tag path is now enforced via
  NIP-40 (expired gift-wraps are dropped on publication and never served).

---

## NIP-45 — Event Counts

**Reference:** [45.md](https://github.com/nostr-protocol/nips/blob/master/45.md) · **Implementation:** `src/nips/nip45.c`

### What is implemented ✅

- **`nip45_build_count_response(sub_id, count)`** — builds a `["COUNT", qid,
  {"count": N}]` JSON array with the JSON builder.
- **Wired end-to-end** — `send_records()` in `storage_read.c` now reports the
  aggregated count via its `out_count` out-parameter instead of formatting the
  response itself; `query_events()` in `server.c` builds and sends the response
  through `nip45_build_count_response()`. The storage layer stays free of
  protocol formatting.
- **Multiple filters are OR'd and aggregated** into a single count, per spec.

- **HyperLogLog** — `hll` (256 registers, the spec's deterministic offset)
  for single-tag COUNTs (`count_hll_offset`).
- **Gating** — COUNT of DMs / gift wraps answers `CLOSED` with
  `auth-required:` / `restricted:` unless the authenticated pubkey is the
  author or the `p` recipient (NIP-17 `accept_query`).

### Planned features

- [ ] Optional `approximate` flag (counts are exact today, so it is never set).

---

## NIP-62 — Request to Vanish

**Reference:** [62.md](https://github.com/nostr-protocol/nips/blob/master/62.md) · **Implementation:** `src/nips/nip62.c`

### What is implemented ✅

- **Kind `62` handler** registered for `62..62`.
- **`nip62_should_vanish()`** — returns `true` when a `relay` tag equals
  `ALL_RELAYS` (global vanish) or matches the relay's service URL (trailing-slash
  normalized via `nip_event_has_relay_tag`).
- **On vanish** — `delete_all_events_by_pubkey(pubkey, created_at)` removes all
  events authored by the pubkey **up to the event's `created_at`**, matching the
  spec's "delete everything ... until its `.created_at`".
- **Stores the request itself for bookkeeping** (`insert_record`), per the spec's
  "MAY store the signed request for bookkeeping".
- **Broadcasts** the request once accepted.
- **`relay` tag enforcement** — kind-62 events without at least one `relay`
  tag are rejected with
  `"invalid: kind 62 requires at least one relay tag"` (spec: the tag list
  MUST include at least one `relay` value).

- **Gift-wrap cleanup** — kind 1059 events `p`-tagged to the vanishing
  pubkey are deleted too (`storage_write.c` `VANISH_WRAPS` / memidx
  `mem_delete_tagged`), and the vanish is kept in the durable `vanished`
  table so re-broadcast copies are refused.

---

## NIP-67 — EOSE Completeness Hint

**Reference:** [67.md](https://github.com/nostr-protocol/nips/blob/master/67.md) · **Implementation:** `src/core/relay_core.c` (EOSE), `src/storage/storage_read.c` (the `more` probe)

### What is implemented ✅

- **EOSE hints** — `["EOSE", sub, [hints]]`: `more` when a filter hit its
  effective limit (storage reads `LIMIT n+1`) or the reply byte budget dropped
  rows; `finish` when neither, unless a filter asked for `limit: 0`; `auth`
  when a plugin withheld rows behind an AUTH challenge.
- **`auth` hint** — when an unauthenticated client REQs gift-wrap kinds
  (1059/21059), the relay sends a fresh `["AUTH", challenge]` (via
  `nip42_open_challenge`) followed by `EOSE` with the `auth` hint, meeting the
  spec's ordering requirement.
- **Advertised** — `67` is present in the NIP-11 `supported_nips`.

### What is missing / partial 🟡

- **`created_at` tie advancement** — the guidance to keep all boundary-timestamp
  events in one response is left to the storage layer (best-effort).

### Planned features

- [ ] Keep all events sharing the boundary `created_at` in one response.

---

## NIP-86 — Relay Management API

**Reference (pinned):** [86.md and 43.md @ `62d5feddb1a12f4d454af3890af5253e7292f1d2`](https://github.com/nostr-protocol/nips/blob/62d5feddb1a12f4d454af3890af5253e7292f1d2/86.md)
(2026-09-24, "Add claim management to nip 86"), [98.md @ `ae0fd96907d0767f07fb54ca1de9f197c600cb27`](https://github.com/nostr-protocol/nips/blob/ae0fd96907d0767f07fb54ca1de9f197c600cb27/98.md)
(2023-12-08). Both were still the latest commits touching these files on 2026-12-05.
**Implementation:** `src/nips/nip86.c` (methods, auth, policy), `src/nips/nip43.c` (claims, roles on the wire),
`src/core/backend_ngws.c` (routing), `src/net/ngws/ngws_handshake.c` (request body, deferred reply),
`src/core/ngb_writer.c` (`ngb_writer_job`), `src/storage/storage_write.c` (`mgmt` table). **Test:** `tests/test_nip86.py`
(suite `nip86`), `tests/test_keyset.c`. Operator how-to: [docs/NIP-86.md](docs/NIP-86.md).

### Enabling it

| key | default | meaning |
| --- | --- | --- |
| `nip86` | `auto` | `auto` enables the HTTP API when an admin and a URL both resolve; `off` disables it even then |
| `nip86_admins` | `relay_pubkey` | hex pubkeys allowed to call the API (comma/space separated) |
| `nip86_url` | `relay_url` | the public URL the NIP-98 `u` tag must name (`https://...` behind nginx) |

The default is `auto`. The API is on when `nip86` is not `off`, an admin resolves
(`nip86_admins`, else `relay_pubkey`), and a public URL resolves (`nip86_url`, else
`relay_url`). NIP-11 then lists `86` in `supported_nips`. A relay that sets
`relay_pubkey` and `relay_url` (and leaves `nip86` at `auto`) therefore serves the API
with the operator key as the only admin. If `auto` cannot resolve an admin or a URL,
the API stays off, NIP-11 does not list 86, a management POST is not routed (405, like
any other non-GET), and one startup line says why: `NIP-86 unavailable: no
admin/relay_pubkey` or `NIP-86 unavailable: no relay_url` (both reasons on one line
if both are missing). The relay still starts. `nip86 = off` disables the API even when
an admin and a URL are set; there is no "unavailable" line in that case. All three
keys take effect on a config reload.

Durable management state (bans, allow lists, kind lists, IP blocks, NIP-11 name /
description / icon overrides, claims, roles) lives in the `mgmt` table and is loaded
at start whether or not the API is on. Setting `nip86 = off` (or leaving the API
unavailable) does not lift a ban: the write-policy checks still run, with the same
O(1) empty-list fast path as a relay that never used the API.

### Protocol checklist

| Requirement | Status |
| --- | --- |
| Same URI as the WebSocket, routed by `Content-Type: application/nostr+json+rpc` | ✅ While the API is on, any POST is routed (a missing Content-Type is accepted: Norma omits it). A present Content-Type must be `application/nostr+json+rpc`, else 415. A GET with that type gets 405. The path must equal the configured URL's (a trailing slash is ignored), else 404. While it is off, the route is not claimed (a POST gets 405) |
| Request `{"method", "params"}` | ✅ The body must be strict JSON (RFC 8259) and an object with a string `method`, else 400. `params` may be missing or `null` (read as `[]`). Any other non-array value gives an error |
| Response `{"result", "error"}` | ✅ Success: `{"result": X}`. Failure: `{"result": null, "error": "..."}` with HTTP 200. The reply's Content-Type is `application/nostr+json+rpc` |
| Unknown method | ✅ 200, `error: "method not supported: <name>"` |
| NIP-98 `Authorization: Nostr <base64>` | ✅ Standard base64 alphabet, padded or not, at most 16 KiB decoded |
| kind 27235, valid id and signature | ✅ else 401 |
| `created_at` within the window | ✅ ±60 s (NIP-98's suggestion), else 401 |
| `u` = the request URL | ✅ See "Ambiguities". The configured URL and its same-security twin are accepted (`wss://` = `https://`, `ws://` = `http://`). Scheme and host compare case-insensitively, default ports are dropped, and a trailing slash on the path is ignored. Anything else gives 401 |
| `method` tag = POST | ✅ else 401 |
| `payload` = sha256 hex of the body (required by NIP-86) | ✅ A missing or wrong payload gives 401 |
| Missing or invalid auth gives 401 | ✅ Sent with `WWW-Authenticate: Nostr` |
| Replay protection | ✅ A cache of 4096 ids, each kept until `created_at + 61 s`, stores the body sha256 and the HTTP response. The same id with the same body, still in the window, is a retry: the cached response is resent and the method is not run again (Norma retries share an id; WatchTower adds a nonce so each click is a new id). The same id with a different body is a replay (401). A full cache gives 429 and never evicts a live id |
| Failed-auth rate limit | ✅ 10 failures a minute per client address (the rate limiter's address: X-Forwarded-For per `trusted_proxies`). After that the address gets 429 `Retry-After: 60`, even for a valid request |
| Body cap | ✅ 64 KiB (`Content-Length`). A larger body gives 413 before it is read. Chunked bodies give 411 |
| Valid event by a non-admin | ✅ 403 |
| Wrong HTTP method / Content-Type | ✅ 405 (`Allow: POST, OPTIONS`) / 415 when a Content-Type is present and is not `application/nostr+json+rpc`. CORS: `OPTIONS` gives 204 with `Access-Control-Allow-Headers: Authorization, *` |

### Methods

Each method below is implemented and covered by `tests/test_nip86.py`. A mutating method returns
`true` only after its change has been committed with `synchronous=FULL`.

| Method | Params | Result | Effect here |
| --- | --- | --- | --- |
| `supportedmethods` | `[]` | names | Exactly the methods served right now: 32, or 24 while NIP-43 is off |
| `banpubkey` | `[pk, reason?]` | `true` | Admission refuses the author (`blocked:`), also on the writer for events already queued. Removes the pubkey from the allow list. The operator and NIP-86 admins cannot be banned this way. A pubkey already banned still returns `true` |
| `unbanpubkey` | `[pk]` | `true` | Not added to the allow list. A ban from `nostrogotho.conf` or from kind 10084 gives an error (edit the file, or publish an updated list). A pubkey that was not API-banned still returns `true` unless one of those applies |
| `listbannedpubkeys` | `[]` | `[{pubkey, reason, source}]` | NIP-86 bans (`source`=`api`), config bans (`source`=`config`, reason `nostrogotho.conf`), and kind 10084 bans (`source`=`list`). A key in more than one is reported once, preferring `config`, then `list`, then `api`. `source` is an extra field; clients that only read `pubkey` and `reason` ignore it |
| `allowpubkey` | `[pk, reason?]` | `true` | While the allow list is not empty, only allow-listed authors, NIP-43 members, admins and the operator may publish. Removes the pubkey from the ban list. A config-banned pubkey gives an error |
| `unallowpubkey` | `[pk]` | `true` | Not added to the ban list |
| `listallowedpubkeys` | `[]` | `[{pubkey, reason, source}]` | `source` is `api` |
| `createrole` | `[id, label, description, color, order]` | `true` | Publishes a relay-signed 33534 (`-`, `d`, `label`, `description`, `color`, `order`). id: 1-64 bytes. label: ≤ 256 bytes. description: ≤ 2048 bytes. color: a hue from 0 to 360 (NIP-43). order: a 32-bit integer. An existing id returns `true` and does not replace the role (use `editrole`) |
| `editrole` | same | `true` | Replaces the 33534. An unknown id gives an error |
| `deleterole` | `[id]` | `true` | Deletes the stored 33534, publishes a kind 5 for its address, drops the role's assignments and publishes a new 13534. An unknown id returns `true` |
| `assignrole` | `[pk, role]` | `true` | The role rides on the member's 13534 tag (`["member", pk, role...]`). An unknown role gives an error |
| `unassignrole` | `[pk, role]` | `true` | Publishes a new 13534 |
| `listclaims` | `[]` | `[claim]` | `invite_codes` plus the codes made with `createclaim`. A string array, as the spec requires (no `source` field). Configured codes cannot be removed with `deleteclaim` |
| `createclaim` | `[claim]` | `true` | A NIP-43 kind 28934 with this code now joins. 1-128 bytes, no spaces, commas or control characters |
| `deleteclaim` | `[claim]` | `true` | The code stops admitting. A code from `invite_codes` gives an error (remove it there) |
| `listeventsneedingmoderation` | `[]` | `[{id, reason}]` | The moderation queue: see below |
| `allowevent` | `[id, reason?]` | `true` | The event passes the kind and pubkey allow lists. Removes it from the ban list |
| `unallowevent` | `[id]` | `true` | |
| `banevent` | `[id, reason?]` | `true` | Deletes the stored copy (the NIP-29 moderation delete path) and refuses it from then on. Removes it from the allow list |
| `unbanevent` | `[id]` | `true` | The event may be published again. It is not restored |
| `listbannedevents` / `listallowedevents` | `[]` | `[{id, reason, source}]` | `source` is `api` |
| `changerelayname` | `[name]` | `true` | Shown by NIP-11 at once (< 128 bytes). `""` restores the config value |
| `changerelaydescription` | `[text]` | `true` | Same, < 2048 bytes (newlines allowed) |
| `changerelayicon` | `[url]` | `true` | Same, < 512 bytes, `http(s)://` only |
| `allowkind` | `[kind]` | `true` | While the kind allow list is not empty, other kinds are refused. Join and leave requests (28934 / 28936), admins and the operator are exempt. Removes the kind from the disallow list |
| `disallowkind` | `[kind]` | `true` | If the kind is on the allow list, it is removed from the allow list only (not added to the deny list). Removing the last allowed kind returns to "all kinds" except explicit denials. If it is not on the allow list, it is refused (`blocked:`) and added to the deny list |
| `listallowedkinds` / `listdisallowedkinds` | `[]` | `[kind]` | Ascending |
| `blockip` | `[ip, reason?]` | `true` | One exact address (no CIDR). Connections from it are refused at open, and the open ones are closed with code 1008 right after the commit. NIP-11 answers it 403. The API still serves it, so an admin behind it can unblock |
| `unblockip` | `[ip]` | `true` | A ban from `nostrogotho.conf` gives an error |
| `listblockedips` | `[]` | `[{ip, reason, source}]` | Canonical text (`inet_ntop`; `::ffff:a.b.c.d` becomes IPv4) plus the config bans (`source`=`config`, reason `nostrogotho.conf`). API blocks have `source`=`api` |

Kinds are 0-65535, given as a JSON integer or a string of digits. Pubkeys and ids are 64 hex
characters, case-insensitive and stored lowercase. A reason is at most 1024 bytes. Extra params
are ignored.

**Moderation queue.** The spec defines no queue, so this relay uses NIP-56 reports. The queue
holds the `e` targets of the newest 1000 stored kind 1984 reports that name an event stored
here. It skips events already on the ban or allow list, puts the newest report first, and
returns at most 500 entries. `reason` is `reported: <report type>` (the third element of the
`e` tag). Banning or allowing an event removes it from the queue.

### Write policy: precedence

1. **Blocked IP** (`banned_ips` / `ban_file` / `blockip`): the WebSocket is refused, and closed by the sweep.
2. **Banned pubkey** (`banned_pubkeys` / `ban_file`, which `banpubkey` edits, or a public `p` tag on the latest kind 10084 of the operator or a NIP-86 admin): `blocked:`. Kind 10084 is a haven-compatible convention, not a NIP; see [docs/NIP-86.md](docs/NIP-86.md).
3. **Banned event id** (`banevent`): `blocked:`.
4. **Disallowed kind** (`disallowkind`): `blocked:`.
5. An **allowed event id**, a **NIP-86 admin** or the **operator** (`relay_pubkey`) skips 6 and 7.
6. **Kind allow list**, when it is not empty: the kind must be on it (`blocked:`).
7. **Write allow list**: active when the NIP-86 pubkey allow list is not empty, or when NIP-43
   `members_only = 1`. Writers allowed: NIP-86-allowed pubkeys, NIP-43 members, admins and the
   operator, and (with `wot = on`) the web of trust. Join and leave requests are exempt. The error is `restricted:`.
8. **Web of trust** (`wot = on`, the default; docs/WOT.md): the author must be within
   `wot_depth` rings of the owner. DMs (kind 4 / 1059 / 21059) skip this step and are decided by the
   NIP-17 rule instead: only over an AUTH-ed connection whose key every "p" recipient's stored
   kind 3 follows (OK `auth-required:` / `restricted:`; docs/RELEASE-NOTES-trust.md). The owner, the
   relay key, admins, NIP-86-allowed pubkeys and NIP-43 members are exempt. The error is
   `restricted: this relay only accepts events from its web of trust`.

Steps 2 and 3 run again on the writer just before an event is stored. This closes the race with
an event that was admitted but still queued when the ban committed. Every check is an O(1) hash
lookup, and none takes a lock while its list is empty.

### Durability and consistency

- **State.** The `mgmt` table (list, key, value) holds the state. The one writer changes it
  inside its batch transaction, in a SAVEPOINT together with any deletion and NIP-43 events. An
  in-memory mirror (hash sets behind one rwlock) is updated in the same step.
- **Reply.** The reply is sent from the job's completion, after the batch COMMIT
  (`synchronous=FULL`). If the job or the COMMIT fails, the client gets an error (500) and memory
  is reloaded from the database. The state survives a SIGKILL right after the reply (tested).
- **banevent** reuses `delete_by_id`, the NIP-29 moderation delete. The REQ index, the tag index
  (memidx) and the FTS index (its delete trigger) drop the row. The response cache follows its
  generation bump, and COUNT, HLL and negentropy read the database. The id is forgotten by the
  dedupe set, so only the ban refuses a copy.
- **Not recallable.** A live delivery that already happened cannot be recalled. Copies on other
  relays are out of reach.

### Ambiguities in the spec, and how they were resolved

- **`u`.** NIP-86 says "the relay URL" (a `ws(s)://` URL), while NIP-98 says "exactly the
  absolute request URL". Behind nginx the relay sees neither the scheme nor the public host.
  Resolution: `nip86_url` (default `relay_url`) is the URL, and its same-security HTTP twin is
  accepted. `http`/`https` are never mixed, so a signature made for TLS is not accepted in
  plaintext.
- **HTTP status of errors.** The spec fixes only 401. Following haven, this relay answers 403 for
  a valid non-admin, 413 / 405 / 415 / 429 for transport problems, 400 for a body that is not a
  request, and 200 with `error` for a method-level failure. khatru answers 200 for everything.
- **Replays.** NIP-98 has no nonce. Two byte-identical requests in the same second produce the
  same event. The second is treated as a retry: if the body hash matches and the event is still
  in the window, the cached response is resent and the method is not run again. WatchTower adds
  a `nonce` tag so two clicks are two events even when the body is the same; those are made
  idempotent on the method side where it is safe (`banpubkey` of an already-banned key, and
  `createrole` of an existing id, return `true`).
- **`createclaim`.** "Users can request a claim using the NIP 86 createclaim method" (NIP-43).
  Here it is admin-only like every method: NIP-86 has no per-method permissions, and
  43.md @ 62d5fed removed the 28935 invite request (only a stale mention is left). An admin
  creates a code and hands it to the user.
- **Roles** have no list method. The 33534 events are their public listing. A role assigned to a
  pubkey that is not a member is stored, and shows on the member tag once the pubkey joins.
- **`unbanevent`** lets the event be published again. It cannot restore the deleted copy.
- **Kind lists.** The spec has no method that says "allow all kinds". `disallowkind` of a kind
  that is on the allow list removes it from the allow list only (it is not moved to the deny
  list). Removing the last allowed kind empties the allow list and every kind is accepted again
  except explicit denials. `disallowkind` of a kind that is not on the allow list still adds it
  to the deny list.
- **Config bans and codes** (`banned_pubkeys`, `banned_ips`, `invite_codes`, and `ip` lines of `ban_file`) are
  listed, but a method cannot remove them. The error names the file, because a restart would
  bring them back. List objects include a `source` field (`api`, `config`, or `list`) so a
  panel can tell them apart; `listclaims` stays a string array.
- **Kind 10084** (haven-compatible convention, not a NIP). The latest kind 10084 published by
  `relay_pubkey` or a NIP-86 admin is a NIP-51-style list: each public `p` tag is a write ban,
  applied through the writer. Encrypted entries are skipped. The operator and admins cannot
  ban themselves. `unbanpubkey` cannot lift a 10084 ban; publish an updated list. Documented
  in [docs/NIP-86.md](docs/NIP-86.md).
- **Reads after a ban.** A banned pubkey may still read. `banpubkey` does not delete its stored
  events; use `banevent` for that.

### Interop

These follow chorus `MANAGEMENT.md`, khatru `nip86.go` and haven `nip86.go`:

- The method names and result shapes are the spec's.
- A list result is always an array (never `null`).
- Booleans are `true`.
- Clients that send no `payload` tag (allowed by plain NIP-98) are refused, because NIP-86
  requires the tag.

---

## NIP-05 — verified users (opt-in write policy)

**Reference:** [05.md @ 7b2b4633](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/05.md) (last change `999f9bf`; `18b948a` made lowercase names and keys explicit) · **Model:** nostr-rs-relay `dbf922f`, `src/nip05.rs`, `src/db.rs`, `config.toml` `[verified_users]`, `docs/user-verification-nip05.md` · **Implementation:** `src/nips/nip05.c`, `src/net/https_get.c`, `src/core/https_service.c`

NIP-05 maps `name@domain` to a pubkey for clients; it says nothing about
relays. nostr-rs-relay turned it into a write policy, and so does this relay,
as nostr-rs-relay's own design document describes it. **Off by default.**

| nostr-rs-relay (`[verified_users]`) | here (`nostrogotho.conf`) | default |
|---|---|---|
| `mode = "disabled" / "passive" / "enabled"` | `verified_users_mode` | `disabled` |
| `domain_whitelist` (TOML list) | `verified_users_domain_whitelist` (comma or space separated) | empty |
| `domain_blacklist` | `verified_users_domain_blacklist` | empty |
| `verify_expiration = "1 week"` | `verified_users_verify_expiration` (`1 week`, `24 hours`, `90 s`, plain seconds) | 1 week |
| `verify_update_frequency = "24 hours"` | `verified_users_verify_update_frequency` | 24 hours |
| `max_consecutive_failures = 20` | `verified_users_max_consecutive_failures` | 20 |
| (system roots) | `verified_users_tls_ca_file`; `verified_users_connect_to` and `verified_users_allow_private` are for tests and local proxies | system bundle, off, off |

A config translator maps the first six one to one (a TOML list becomes a
comma-separated string). All are startup-only.

**Semantics, as nostr-rs-relay:**

- `disabled` does nothing. `passive` checks the nip05 of kind 0 events and
  records successes, and never rejects anything. `enabled` accepts an event
  only from an author with a current record: a success no older than
  `verify_expiration`, on a domain the lists still allow. Every kind is gated.
- The domain lists: when a whitelist is set a domain must be on it (the
  blacklist is then ignored); otherwise it must not be on the blacklist. A
  domain on neither list is allowed. The lists apply when a candidate is
  queued, at every re-check, and at admission (a record on a domain that has
  since been disallowed stops admitting).
- A candidate is a kind 0 event whose content has a `nip05` field naming a
  valid identifier, from an author without a current record, or with a
  different name than the record's and newer than the event it came from.
  Candidates are never stored. The verifier looks up
  `https://<domain>/.well-known/nostr.json?name=<local>`; the pubkey must be
  the value under `names.<local>`. A success creates the record (name, the kind
  0 `created_at`, `last_success = now`); a document that does not name the
  author, a failed lookup or a malformed document creates nothing.
- Re-verification: the record whose last check (success or failure) is oldest,
  and older than
  `verify_update_frequency` is checked next, at most one re-check a second.
  Success: `last_success = now`, failures reset. The domain answers but no
  longer names the author: the record is dropped at once. The lookup fails (or
  the domain is now disallowed): failures + 1 and `last_failure = now`, and a
  record already at `max_consecutive_failures` is dropped.
- Candidate lookups are rate limited to four a second (so at most five lookups a second with the re-check), the queue holds 256
  authors (the newest metadata per author wins) and drops the rest, so a flood
  of kind 0 events cannot make the relay hammer other servers.

**Where this differs from nostr-rs-relay, on purpose:**

- nostr-rs-relay stores the kind 0 event itself once its check succeeds. Here
  the first publish of the kind 0 is answered `OK false "restricted: NIP-05 check
  of name@domain queued; publish this event again in a moment"`; the same signed
  event is accepted once the record exists (the id is not remembered after a
  rejection). This keeps the verifier off the write path: it only creates
  records, through the one writer, and never has to inject someone else's
  signed event.
- One record per author, replaced as soon as the new name verifies (nostr-rs-relay
  keeps the old one valid until it expires). A name has one owner: when another
  author verifies the same name, the earlier author's record is removed.
- In `enabled` mode nostr-rs-relay's writer rejects every event of an author
  without a valid record before it forwards kind 0 events to its verifier
  (`src/db.rs`: the `nip05_enabled` check precedes `metadata_tx.send`), so at
  that commit a first-time author's kind 0 never reaches the verifier. Here the
  kind 0 is exactly how an author gets in, as the design document describes.
- The operator (`relay_pubkey`), the relay's own key and NIP-86 allowed authors
  and admins are exempt from the gate.
- `local@domain` is checked tighter (no IP literals, no ports, no
  credentials, local part `a-z0-9-_.` only as 05.md says) and a lookup refuses
  redirects and private addresses, because the name is chosen by a stranger.

**Reasons** (`OK false`): `restricted: NIP-05 verification needed to publish; publish a kind 0 with a nip05 first`
(no record), `restricted: NIP-05 check of ... queued; ...` / `... verifier is busy; try again later`,
`restricted: your NIP-05 verification expired; ...`, `blocked: the NIP-05 domain ... is not allowed on this relay`.

**The lookup** (`src/net/https_get.c`, on the BearSSL client of `acquire_tls.c`,
one blocking request on the verifier's own thread, never an I/O loop): the
certificate chain and name are verified; HTTP/1.0 with `Connection: close` (no
chunked bodies); only status 200 counts, a redirect is a failed lookup; 5 s
for connect, handshake and response together; the body is capped at 1 MiB (and
the headers at 8 KiB); a host that resolves to a loopback, private, link-local,
CGNAT, multicast or unspecified address is refused unless
`verified_users_allow_private = 1`. Name resolution (`getaddrinfo`) is not
covered by the 5 s, which is why it runs on its own thread. The trust anchors
are shared with `acquire` (one store, loaded once); if `acquire_tls_insecure`
is on, verified users refuse to start rather than check names without
certificates. If the CA bundle cannot be loaded the relay does not start in
`passive` or `enabled`.

**State and durability.** Records are rows of the `mgmt` table (list `nip05`,
key = pubkey, value = `name event_created last_success last_failure failures`),
written only by writer jobs (`relay_core_submit_job`): one job per verifier
step, inside the writer's batch transaction under `synchronous = FULL`, so
batching is the writer's. Memory (a keyset behind a rwlock) changes only
after the COMMIT is durable; the verifier waits for it. Records are loaded at
startup. Admission is one hash lookup under a read lock: O(1), no I/O.

**Not done:** re-checking at the writer (`commit_check`): an expiry or domain
change that lands while an event is queued is not caught; kind 0 events of
other authors are not annotated with verification in query results (nostr-rs-relay
does not either).

---

## NIP-91 — AND tag filters

**Reference:** [PR #2252 @ b93bda29](https://github.com/nostr-protocol/nips/pull/2252) (open; the same text was merged as #1365 and reverted) · **Implementation:** `src/util/json_util.c` (`nip91_fold`)

- `"&t": ["a", "b"]` matches events whose `t` tags include `a` **and** `b`.
  Any single letter (a-z, A-Z) works; `&e` / `&p` values must be 64-char hex
  like `#e` / `#p`.
- "AND MUST take precedence over OR" and "Any tag value used in AND SHOULD be
  ignored in OR": a value listed under `&t` is removed from `#t`; a `#t` left
  empty imposes nothing. So `{"&t": ["meme", "cat"], "#t": ["meme", "cat",
  "black", "white"]}` returns events with meme and cat and (black or white),
  and the client-compatibility form `{"&t": [...], "#t": [same values]}` is
  the plain AND. Relays without NIP-91 ignore `&t` and answer the `#t` OR,
  which clients post-filter (the PR's rule for clients).
- nostr-rs-relay's spelling `"#t&"` is accepted as `"&t"`.
- At most 32 `&` values per filter (`CLOSED "error: too many & tag values in
  one filter (at most 32)"`); an empty list is `invalid:`. The PR suggests a
  NIP-11 `limitation` field for this but defines none, so none is rendered.
- How: each `&` value becomes its own one-value tag condition. Conditions of a
  filter already AND together everywhere (live matching, the in-memory tag
  index, SQL, COUNT, the query cache), and the query drives from the
  condition with the fewest postings and rechecks the rest, so there is no
  new query code. Parse cost only applies to filters that use `&`.

Tests: `tests/test_json_util.c` (fold cases, limits, malformed input),
`tests/test_nip_compat.py nip91` (stored, COUNT, live, `&p`, both tag index
modes).

---

## Cross-cutting notes

### Consolidation record (2026-09-03)

- **NIP-16 / NIP-33** — both specs are `final mandatory` "Moved to NIP-01";
  their listeners were folded into `nip01.c` (`nip01_replaceable_listener`,
  `nip01_addressable_listener`, registered as a built-in plugin via
  `nip_plugin_register()` from `nip01.c`).
  `nip16.c/h` and `nip33.c/h` were deleted and the build list updated.
- **NIP-40** — fully wired (accept + query paths); advertisement is honest.
- **NIP-45** — `nip45_build_count_response` is the single COUNT formatter;
  storage returns the raw count via `out_count`.
- **NIP-11** — document rendered from the running config (`ng_cfg()`); `supported_nips` from the NIP registry (2026-12-05).

### `supported_nips`

Generated from `src/nips/nip_registry.c`; the table and the conditions are in
[NIPS.md](NIPS.md#current-nip-support-generated-from-the-code).

### Shared theme: JSON escaping

`crypto.c` escapes the content when computing the event hash; response
serialization uses `json_builder_escape_string()` in `json_util.c` (single
source of truth for escaping) so all string fields are emitted correctly.

---

## References

- Implementation headers: `src/nips/nip<X>.h`
- Reference specs: https://github.com/nostr-protocol/nips (`NN.md`); NIP-91: PR #2252
- Storage: `src/storage/storage.h` (interface), `src/storage/storage_sqlite.c` (schema/lifecycle), `src/storage/storage_write.c`, `src/storage/storage_query.c` (filter -> SQL), `src/storage/storage_read.c`
- Crypto (ID / signature / delegation / PoW): `src/util/crypto.c`, `src/util/crypto.h`
- Server wiring: `src/server.c`, `src/core/main.c`