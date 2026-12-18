# Compatibility and competitive gaps (2026-11-28, America/Chicago)

How zion (branch Chord-DSHT) compares with the main open-source relays,
and what is still missing. Sources: each project's source tree and README
(shallow clones in /tmp, read 12:40–13:20 CST), an offline conformance suite
run against local builds, and a local benchmark. No live relay was contacted
for this document.

## 1. Conformance: mikedilger/relay-tester (offline, local relays)

`relay-tester --script ws://127.0.0.1:7460 <nsec1> <nsec2>` against a fresh
local instance of each relay with default settings. Runner:
`/workspace/bench/xrelay/conform.sh`, raw JSON lines in `conform-*.jsonl`.

| relay (build) | required pass / total | optional pass | required failures |
|---|---|---|---|
| **zion before (e0525fa)** | 34 / 39 (+4 AUTH skipped) | 19 / 38 | superseded replaceable / addressable accepted; `a`-tag delete missed a same-second target (2 tests); a version older than an address deletion accepted |
| **zion now (49067ee+)** | **39 / 39** (+4 AUTH skipped) | 19 / 38 | none |
| zionrelay, `nip42 = 2` | **43 / 43** | 21 / 38 | none (all 4 AUTH checks pass) |
| strfry 1.1.2-148 (4cd3cf6) | 39 / 39 (+4 skipped) | 18 / 38 | none |
| khatru (basic-lmdb example, HEAD) | 35 / 39 | 19 / 38 | superseded replaceable / addressable accepted; deleted-by-id resend accepted; version before address deletion accepted |
| nostr-rs-relay 0.10.0 (HEAD) | 31 / 39 | 15 / 38 | newest-first order; `limit: 0` EOSE; superseded versions; `a`-tag deletes; deleted resends |

The 4 AUTH tests are skipped unless the relay challenges on connect
(`nip42 = 2` for us; strfry/khatru/nostr-rs-relay were run with defaults).

Optional failures we share with strfry, by policy, not bugs:
`created_at` far in the future / > 2^31 / scientific notation
(`created_at_upper_limit = 900`), "unlisted JSON escapes" (the id is computed
over NIP-01's canonical escapes), "literals for JSON escapes" (raw control
characters make the message invalid JSON: we send a NOTICE, the tester waits
for an OK; strfry and khatru also time out), "Closes complete subscriptions
after EOSE" (NIP-01 keeps them open), "Replaced events still available by
id", "Persists ephemeral events".

## 2. Feature matrix (from source / README; zion from this tree)

Legend: ✔ built in, ◐ partial / opt-in / plugin, – no.

| | zion | strfry | khatru (framework) | nostr-rs-relay | nostream | rnostr | chorus | Citrine | gnost-relay | nostr-relay-nestjs |
|---|---|---|---|---|---|---|---|---|---|---|
| language / store | C / SQLite (WAL, one writer) | C++ / LMDB | Go / pluggable (lmdb, badger, sqlite, pg, es) | Rust / SQLite or Postgres | TS / Postgres + Redis | Rust / LMDB | Rust / LMDB | Kotlin (Android) / SQLite | Go / Postgres | TS / Postgres |
| NIP-01 conformance (relay-tester required) | 39/39 | 39/39 | 35/39 | 31/39 | n/t | n/t | n/t | n/t | n/t | n/t |
| NIP-09 deletion | ✔ (e, a, k; tombstones; gift-wrap recipient) | ✔ | ✔ | ◐ | ✔ | ✔ | ✔ | ✔ | ✔ (SQL triggers) | – (by design) |
| NIP-11 limitation block | ✔ full | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| NIP-13 PoW policy | ✔ | – | ◐ policy | ✔ | ✔ | – | – | – | – | ✔ |
| NIP-17 / 59 gift-wrap gating | ✔ (AUTH + p) | – | ◐ policy | – | – | – | ✔ | ✔ | – | – |
| NIP-29 groups | ✔ (opt-in) | – | ◐ relay29 | – | – | – | – | ✔ | – | – |
| NIP-40 expiration | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| NIP-42 AUTH | ✔ lazy default | ✔ (opt-in) | ✔ | ✔ (opt-in) | ✔ | ✔ ext | ✔ | ✔ | ✔ | ✔ |
| NIP-43 membership | ✔ (opt-in) | – | – | – | ✔ | – | – | – | – | – |
| NIP-45 COUNT (+HLL) | ✔ | ✔ | ✔ | – | ✔ | ✔ ext | ✔ | ✔ | – | – |
| NIP-50 search | ✔ FTS5 | – | ◐ (es backend) | – | ✔ | ✔ ext | – | ✔ | – | ✔ |
| NIP-62 vanish | ✔ | – | – | – | – | – | – | – | – | – |
| NIP-91 AND tag filters (open PR #2252) | ✔ `&t` (and `#t&`) | – (PRs open) | – | ✔ `#t&` (0.10) | – | – | – | – | – | ✔ |
| NIP-70 protected | ✔ | ✔ | ✔ | – | – | ✔ | – | ✔ | – | – |
| NIP-77 negentropy | ✔ off by default | ✔ on | ✔ | – | ✔ (pg) | ✔ ext | ✔ | ✔ | – | – |
| NIP-86 management | ✔ all 32 methods (branch `nip86`) | – | ✔ | – | – (custom /admin console, not NIP-86)¹ | – | ✔ | ✔ | – | – |
| Blossom / NIP-96 media | – | – | ✔ | – | – | – | ✔ | – | – | – |
| write-policy hook | ◐ in-process plugins (C) | ✔ external plugin (stdin/stdout) | ✔ hooks (Go) | ✔ gRPC admission | ◐ config | ◐ ext | ◐ | – | – | ◐ WoT |
| rate limits | ✔ GCRA per IP / pubkey | – (plugin) | ✔ policies | ✔ | ✔ (Redis) | ✔ ext | ◐ | – | ✔ token bucket | ✔ |
| Prometheus metrics | ✔ `/metrics` (opt-in, new) | ✔ `/metrics` | – | ✔ | ◐ OTel | ✔ ext | – | – | – | – |
| export / import JSONL | ✔ `--export` / `--import` (strfry format, new) | ✔ export/import/compact | – | – | – | ✔ | – | ◐ | ✔ `--import` | – |
| config hot reload | ✔ `config_reload = 1` | ✔ | n/a | – | ✔ | ✔ | – | ✔ | ✔ | – |
| upstream mirroring | ✔ acquire (pull, cursors, NIP-65 hints, NIP-77 repair); `mirror` push / pull / both with durable cursors, OK-aware retry, NIP-42 AUTH | ✔ stream / router / sync | ◐ | – | ◐ peering | – | – | – | ◐ import | – |
| permessage-deflate | – | ✔ | ◐ (fasthttp) | ✔ | – | – | – | – | ✔ | – |
| NIP-05 / pay-to-relay | ◐ NIP-05 verified users (opt-in, new; same keys as nostr-rs-relay), no pay-to-relay | – | ◐ | ✔ | ✔ | – | – | – | – | ✔ NIP-05 |
| Windows | stub (WSL2) + BearSSL | – | ✔ (Go) | ✔ | ✔ | ✔ | ✔ | Android | ✔ | ✔ |

n/t = not tested here. Ditto (Deno/TS, Postgres, NIP-50, NIP-77 verified live
in docs/NIP77-LIVE.md, Mastodon API), haven (khatru: 4 relays in one, blossom,
NIP-86, import, blastr) and relay29 (NIP-29 on khatru) are covered through
khatru's column plus their extras. Primal's caching service is an indexer with
its own API, not a general NIP-01 relay, so it is out of scope for this table.
relay.tools is hosted strfry plus a write-policy UI.

¹ nostream's "admin" is its own `/admin` console and HTTP API (`src/controllers/admin/`), not NIP-86. Its own audit, [docs/rewrite/nip-parity.md](https://github.com/Cameri/nostream/blob/526054b/docs/rewrite/nip-parity.md) (526054b, 2026-10-17), lists NIP-86 as "absent". Corrected 2026-12-05.

## 3. Performance (local, same box, relay on CPUs 0-3, ngload on 4-7)

Runner: `/workspace/bench/xrelay/xbench2.sh` (fresh store per test, `sync`
between runs). Durability is each relay's default (ours: `db_sync = full`,
an OK only after the WAL fsync). Numbers are filled in section 3.1.

- pub: 64 connections x 16 in flight, 6 s, pre-signed kind 1 events.
- fan1k: 1000 subscribers on `{"kinds":[1],"limit":0}`, 4 publishers at
  2000 events/s total, 6 s; delivered msgs/s and publish->delivery latency.
- hold10k: 10,000 idle WebSocket connections, server RSS per connection.
- store50k: 50,000 events stored, on-disk bytes / event (allocated blocks).

### 3.1 Results (xbench2, 2026-11-28 13:17–13:26 CST, 2 rounds, ng = 38cf2e2)

| test | zion | strfry 1.1.2-148 | khatru (lmdb) | nostr-rs-relay 0.10 |
|---|---|---|---|---|
| pub events/s (r1 / r2) | 10,020 / 15,434 (earlier round 13:07: 38,307 / 7,504) | 24,730 / 23,371 | 3,436 / 3,425 | 2,920 / 3,015 |
| pub p50 latency | 23–82 ms | 41–44 ms | 289 ms | 331–344 ms |
| fan1k delivered msgs/s (target 2.0M) | **1,992,000** | 231,000–255,000 | 273,000–309,000 | 529,000–631,000 |
| fan1k publish->delivery p50 | **2.7–2.8 ms** | 3.4 s (backlogged) | 1.8–1.9 s | 2.7–2.9 s |
| hold10k bytes / idle connection | 605–612 | **295–296** | 18,500–19,200 | 22,100 |
| store50k bytes / event on disk | **340** (incl. FTS5 + tag index) | 1,171–1,177 (LMDB pages) | 443 | 882–883 |

Reading:
- Fan-out: we deliver the full 2M msgs/s with ms latency; the others fall
  seconds behind at this load (strfry's monitors are single-pass per event
  and were CPU-bound at 4 cores).
- Publish: strfry is steadier on this VM. Our FULL-sync publish rate swings
  between 7.5k and 38k events/s from round to round on the same binary
  (fsync latency of the VM disk: p50 stays 23–82 ms while CPU is ~140%,
  i.e. the writer waits on fsync). The interleaved base-vs-head A/B below
  controls for that drift. khatru and nostr-rs-relay are 7–10x slower.
- Import (50k events, JSONL): `--import` while serving ~2.3 s through
  the full admission path (signature check, policy, writer), strfry
  `import` 2.7 s; ours -> strfry -> export gives identical objects.
- Idle memory: strfry uses half of our per-connection memory (P2 below).
- Storage: smallest per event of the four, including the search index.

### 3.2 Regression A/B (chordC/ab49.sh, 13:27–13:32 CST, interleaved)

base = 1b877d5, head = 5e2d052 (before t49), t49 = 38cf2e2 (P0 fixes +
metrics). Same box, alternating binaries per round.

| test | base 1b877d5 | head 5e2d052 | t49 38cf2e2 |
|---|---|---|---|
| pub msgs/s, 4 rounds | 29.2k / 38.0k / 41.1k / 41.1k (median 39.5k) | 31.6k / 43.8k / 28.1k / 30.1k (median 30.8k) | 23.7k / 34.4k / 42.0k / 37.9k (median 36.1k) |
| lh full REQ wall ms, 3 rounds | 8.23 / 8.41 / 8.79 (median 8.41) | 8.73 / 8.99 / 8.72 (median 8.73) | 8.55 / 8.63 / 8.86 (median 8.63) |

Within run-to-run noise: every binary's pub range overlaps the others
(the base itself spans 29–41k), t49 beats head on both medians, and the
lh medians are within 3%. The t49 write path adds work only for
replaceable / addressable kinds (one address-tombstone SELECT) and on
deletes; kind-1 publish is unchanged apart from three relaxed atomic
counter increments.

### 3.3 Quiet-box A/B (chordC/ab50.sh, 16:39–16:44 CST, 6 pub + 3 lh)

base = 1b877d5, t50 = ad6e70f (HEAD at the time; P0 + metrics + export +
qcache body-ref fix). Interleaved, `sync` + 3 s between runs, no other
gate or bench.

| test | base 1b877d5 | t50 ad6e70f |
|---|---|---|
| pub msgs/s, 6 rounds | 28.7k / 32.0k / 33.8k / 38.4k / 37.1k / 35.7k (median 34.8k) | 32.8k / 35.1k / 36.2k / 39.5k / 37.1k / 33.8k (median 35.6k) |
| lh full REQ wall ms, 3 rounds | 8.37 / 8.02 / 7.95 (median 8.02) | 8.24 / 8.07 / 8.26 (median 8.24) |

Verdict: **no real regression**. Publish median is 2% higher than base
(ranges fully overlap; this VM's FULL-sync publish is fsync-bound and
noisy). REQ latency is +0.22 ms (~3%), inside the same noise as 3.2.
Kind-1 publish work is unchanged; the qcache fix is a retain-before-free
on the hit path only.

A later interleaved head-to-head (pub2 vs c1 vs strfry, realistic workload,
2026-12-05) is in docs/PERF-REFACTOR.md §8.

A use-after-free of cached reply bodies (present since 6e4ac06, surfaced
under TSan as corrupt frames / handoff over-limit / duplicates) was
fixed in ad6e70f; tests/test_qcache_churn.py keeps a publisher and many
readers hitting and replacing cached entries at once (plain / ASan /
TSan all 4/4). Gate M on 88685bf was clean (gcc/clang 0 warnings,
cppcheck 0, ASan+UBSan and TSan suite_rc=0, 0 reports, ctests 15/15).

## 4. Prioritized gaps

### P0: compatibility breakers

| gap | status |
|---|---|
| superseded replaceable / addressable versions answered `OK true duplicate:` (clients and syncing relays think an old profile was stored) | **fixed 49067ee**: `OK false "replaced: have newer event"` (strfry's wording) |
| NIP-09 `a`-tag deletion missed versions with the same `created_at` (NIP-09: up to and including) | **fixed 49067ee** |
| a version at or before an address deletion was re-accepted (the deleted article came back on resend / sync) | **fixed 49067ee**: address tombstone check on admission, `blocked:` |
| recent-id cache answered `duplicate:` for ids that replacement or deletion removed | **fixed 49067ee** (`dedupe_forget`) |

No other P0 found: relay-tester required 39/39 (43/43 with AUTH on),
same as strfry.

### P1: competitive

| gap | who has it | effort | status |
|---|---|---|---|
| Prometheus `/metrics` | strfry, nostr-rs-relay, rnostr, nostream | S | **done 38cf2e2** (opt-in) |
| NIP-11 lists 59 next to 17 | chorus, Citrine | XS | **done 38cf2e2** |
| external write-policy plugin (strfry JSONL stdin/stdout protocol, so relay.tools-style policies run unchanged) | strfry, nostr-rs-relay (gRPC), khatru (hooks) | M (2-3 d: process supervision, per-event IPC off the writer thread, timeouts, fail-closed/open) | open |
| `--export` / `--import` JSONL (migrate from / to strfry, nostr-rs-relay) | strfry, rnostr, gnost | S-M | **done 531668c** (strfry format both ways; import while serving through admission) |
| config reload without restart (bans, rate limits, NIP-11 fields) | strfry, rnostr, nostream, gnost | M (1-2 d: SIGHUP, re-validate, swap read-mostly structs) | **done** (`config_reload = 1`, tests/test_reload.py) |
| permessage-deflate (bandwidth for mobile clients) | strfry, nostr-rs-relay, gnost | M-L (2-4 d in ngws: per-connection zlib-free inflate/deflate is a new vendored dep or an in-tree deflate; memory per connection) | open, needs owner decision (no new deps) |
| push mirroring (stream up / router) | strfry, haven (blastr) | M | **done** (branch `mirror1`): durable per-upstream cursor (strfry's stream loses what is stored while down), OK false handling, AUTH, per-upstream /metrics; hot reload of mirror lines open |
| container image | strfry, nostr-rs-relay, nostream, khatru apps | S | **done** (`Dockerfile`, podman-verified, docs/DEPLOYMENT.md) |

### P2: nice to have

| gap | who has it | effort |
|---|---|---|
| NIP-86 management API | khatru, chorus, Citrine (nostream: own admin API only¹) | M, **done** 2026-12-05 (branch `nip86`) |
| Blossom / NIP-96 media | khatru, chorus, haven | L (separate service) |
| NIP-05 verified writers | nostr-rs-relay, nostream, nestjs | M, **done** 2026-12-05 (branch `nips1`, opt-in `verified_users_mode`) |
| pay-to-relay | nostr-rs-relay, nostream, nestjs | M |
| native Windows relay (uSockets libuv backend) | Go/Rust relays | L |
| `created_at` beyond 2^31 / negative | none of the tested relays accept all | XS (policy) |
| NIP-29 subgroups, LiveKit; NIP-43 roles / claims | – | M |
| NIP-67 cursor past `created_at` ties | – | S |
| idle memory per connection (605 B vs strfry 296 B; matters at 100k+ idle sockets) | strfry | M (shrink per-conn state, lazy buffers) |
