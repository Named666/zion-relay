# ZION Relay — Zero-trust Identity Oriented Network

**Interactive explainer & full docs:** open [docs/index.html](docs/index.html) (GitHub Pages site) for a 12-scene animated walkthrough of how ZION Relay works — from socket to writer to subscribers, Web of Trust rings, NIP-17 DMs, trust-first acquisition, public-key Chord-DSHT, and proposed peer federation.

**ZION Relay** (`zionrelay`) is a single-process C99 Nostr relay with SQLite persistence. It uses its own
in-tree multithreaded WebSocket server, ngws (`src/net/ngws`, pure C on vendored
uSockets, epoll, TLS 1.2 on vendored BearSSL; nginx is optional), and bundled libsecp256k1 for
Schnorr signature verification. SHA-256 always includes the portable C
implementation as the fallback; on Linux x86_64 an optional SHA-NI fast path is
detected at runtime via CPUID (SHA-NI is not available on every Linux CPU or
distro, is never required at compile time, and falls back to portable C
automatically when absent). The build targets Linux with GCC. See
[BENCHMARKS.md](BENCHMARKS.md).

## Repository Structure

```
zionrelay/
├── nob.c, nob.h, src_build/   Build driver (nob): nob_linux.c builds the relay,
│                              nob_win.c builds only the portable TLS library
├── zionrelay.conf           Example runtime config (every key, commented)
├── src/                       First-party C (gnu99), one directory per layer:
│   ├── util/                  data model, JSON, crypto, config, platform adapters
│   ├── net/                   WebSocket server ngws (on uSockets), RFC 6455, TLS client
│   ├── storage/               SQLite schema, shard placement, query compiler,
│   │                          k-way merge reader, memidx tag index, FTS5 search
│   ├── core/                  NIP-01 state machine, workers, writer, I/O backend,
│   │                          acquisition, projections, segments, main
│   └── nips/                  one plugin per NIP (nip_plugin.h)
├── tests/                     C unit tests (test_*.c) and protocol suites (test_*.py)
├── tools/                     test tiers, work loop, benchmarks (tools/bench)
├── docs/                      Markdown docs and the GitHub Pages site (index.html)
├── landing/                   Browser landing page (BaseDOM + Vite); dist/ is embedded
└── thirdparty/                Vendored: SQLite, secp256k1, uSockets, BearSSL
                               (patches listed in thirdparty/VENDOR.md)
```

## Quick Build & Run (Linux)

```sh
cc -o nob nob.c && ./nob            # build/main (+ ngload, ngws_bench_server)
./build/main --port 7447 --config ./zionrelay.conf
```

**Default listener:** `0.0.0.0:7447` (`--port 0` binds any free port and logs it).
**Default database:** `./storage/<relay-self-hex>.sqlite`

The relay serves `wss://` itself when `tls_cert_file` and `tls_key_file` are
set (TLS 1.2 on the vendored BearSSL, one port), or sits
behind nginx; set `relay_url` to the public `wss://` address. A browser
`GET /` returns the HTML landing page; `Accept: application/nostr+json`
still returns NIP-11. Rebuild that page from `landing/` (see
[landing/README.md](landing/README.md)); `./nob` embeds the committed
static files and does not need Node. Plain `ws://` is
accepted from loopback only (`plain_allow_from` for a proxy elsewhere).
`./nob upgrade` builds, checks and swaps the running relay's binary and
`kill -USR2` restarts it into a new binary, both without closing any
connection. A native Windows build of the
relay is not supported (use WSL2); see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
for TLS, systemd, nginx, backup, reload and upgrades, and
[docs/TLS.md](docs/TLS.md) for the design.

## Configuration

| Option | Environment Variable | Default | Description |
|--------|---------------------|---------|-------------|
| `-database PATH`, `--db PATH` | `DATABASE_URL` | `./storage/<relay-self-hex>.sqlite` | SQLite database path or URI. |
| `-port PORT`, `--port PORT` | None | `7447` | Listener TCP port. |
| `-service-url URL` | `SERVICE_URL` | Empty | Public URL used by NIP-42 and NIP-62. |
| `-min-pow BITS` | `MIN_POW_DIFFICULTY` | `0` | Required NIP-13 difficulty; `0` disables it. |
| `-created-at-lower-limit SECONDS` | `CREATED_AT_LOWER_LIMIT` | `0` | Maximum accepted event age; `0` disables it. |
| `-created-at-upper-limit SECONDS` | `CREATED_AT_UPPER_LIMIT` | `900` | Maximum allowed future timestamp; `0` disables it. |

Run `./build/main --help` for every option. Everything else (limits, threads,
NIP switches, tag index, search, sync) is a key in `zionrelay.conf`, read at
start and hot-reloaded when `config_reload = 1`; unknown keys fail at startup.

## NIP Support Status

NIP-11 `supported_nips` is generated from one table in the code
(`src/nips/nip_registry.c`): with the default config it is 1, 2, 9, 11, 12,
13, 16, 17, 20, 29, 33, 40, 42, 45, 50, 59, 62, 67, 70, 91 (29 because the relay
key is always there: `nsec.key` is generated beside the config). NIP-43 with `nip43 = 1`, NIP-77 with `sync_enabled = 1`, NIP-86
while its API is active; NIP-50 drops out with `search = 0` and 17 / 42 / 59
with `nip42 = 0`. NIP-91 AND filters (`"&t": [...]`) follow open PR #2252.
NIPs 03, 15, 22 and 28 are handled (their events are stored and
queryable) but not advertised, because NIP-11 says client-side NIPs should
not be (15 and 22 are now the Marketplace and Comment NIPs; their old
meanings, EOSE and `created_at` limits, are NIP-01 and NIP-11 `limitation`).
NIP-05 is an opt-in write policy, nostr-rs-relay's `verified_users`
(`verified_users_mode = passive | enabled`, off by default); 5 is advertised
only in `enabled` mode, when it constrains who may publish. The full table, generated from the same code, is in
[NIPS.md](NIPS.md#current-nip-support-generated-from-the-code); per-NIP
details and the reasoning are in [NOSTR_COMPATABILITY.md](NOSTR_COMPATABILITY.md).
NIP-26 delegation is not supported (deprecated).

## Limits And Operations

Defaults (all configurable in `zionrelay.conf`): 5 MiB WebSocket message,
512 KiB event, 256 KiB content, 5000 tags, 200 subscriptions per connection,
20 filters per REQ, 500 events per filter (`max_limit` / `default_limit`).
Standalone SQLite uses WAL. [Chord storage](docs/DSHT-STORAGE.md) uses a
writer per resident owner and rollback journals for transactions across
attached files. The self shard also stores shared query and policy indexes.
With `dsht_replicas = 3` a node holds its self shard and up to three
predecessor shards (four resident SQLite files total). The shipped config
requires four writers before listening. Trusted WSS neighbors can fill
local slots without supporting remote storage transfers. A durable EVENT receives OK
after its local shard or handoff transaction commits. Remote delivery is
asynchronous.

The relay supports the client messages `EVENT`, `REQ`, `COUNT`, `CLOSE`, and
`AUTH` (NIP-42 on by default, challenge sent when needed; `nip42 = 2` also sends it on connect, `nip42 = 0` turns it off). Filters support ids, authors, kinds, tags, since/until, limit and NIP-50
search (SQLite FTS5, eventually consistent: the index is fed after OK; see zionrelay.conf `search`); stored events are delivered newest first before EOSE.

## Protocol Modules

Protocol policy is isolated under [src/nips](src/nips): each NIP registers
hooks (`nip_plugin.h`: event admission, delivery checks, REQ/COUNT handling,
HTTP, timers) from its own file; `relay_core.c` owns dispatch and
subscriptions, `src/net/ngws` the event loops and framing, `backend_ngws.c`
the threads. Shared tag inspection is `src/util/event_tags.c`. To add a NIP,
start from [docs/creating_nip_plugin.md](docs/creating_nip_plugin.md).
Architecture, threads and the shortcuts with their tests:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Trust, DMs and acquisition

With the default `wot = on` the relay needs an `owner` (npub or hex) and accepts
events only from the owner's web of trust: whom the owner follows, and keys
followed by at least `wot_vouches` (2) trusted keys out to `wot_depth` (3)
hops. Banned keys (`ban_file = bans.txt`, NIP-86) always lose. DMs are NIP-17
gift wraps from a NIP-42 authenticated sender whom the recipient follows, served
only to the participants; kind 4 is off (`allow_kind4 = 0`). With wot on, the
relay also acquires: it fetches the missing follow lists, then the trusted
authors' events from `acquire_relays`, `acquire_history_secs` back (7 days, 0 =
all time), resuming per author after a restart. Details:
[docs/WOT.md](docs/WOT.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
sections 9-10, decisions in
[docs/RELEASE-NOTES-trust.md](docs/RELEASE-NOTES-trust.md).

## Roadmap

Done since the first roadmap: web of trust, DM rules and trust-first
acquisition (above), NIP-50 full-text search (FTS5), rate limits and
connection/backpressure quotas, metrics, backups, migrations, NIP-29, NIP-43,
NIP-70, NIP-77 (opt-in), NIP-86 management API (all 32 methods; `nip86 =
auto` by default when an admin and a URL are set, or `off`; see
NOSTR_COMPATABILITY.md). Open: the Chord/DSHT federation phase (Phase E); its ring already picks each author's upstreams (t98u). See docs/ARCHITECTURE.md and
docs/QUERY-RESEARCH.md for the measured design and future work.

## Documentation

The docs site is [docs/index.html](docs/index.html) (GitHub Pages from `docs/`):
walkthrough, specification, configuration reference, architecture and the
Chord-DSHT proposal. The Markdown sources:

| Guide | Use it for |
| --- | --- |
| [QUICKSTART.md](QUICKSTART.md) | Build, run and test in five minutes. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layers, threads, request paths, shortcuts and their tests. |
| [docs/DSHT-STORAGE.md](docs/DSHT-STORAGE.md) | Zion storage peers: per-owner SQLite shards, `dsht_*` keys, and bootstrap on join. |
| [docs/CHORD-DSHT.html](docs/CHORD-DSHT.html) | Federation profile (Phase E, proposed), routing walkthrough, placement vectors and pilot gates; the as-built acquisition ring (t98u). |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Running a public relay. |
| [docs/WOT.md](docs/WOT.md), [docs/RELEASE-NOTES-trust.md](docs/RELEASE-NOTES-trust.md) | Web of trust, DMs, acquisition: the rules and the decisions. |
| [docs/TLS.md](docs/TLS.md) | The built-in TLS server and client. |
| [NIPS.md](NIPS.md), [NOSTR_COMPATABILITY.md](NOSTR_COMPATABILITY.md) | NIP table (generated) and per-NIP notes. |
| [docs/NIP-86.md](docs/NIP-86.md) | NIP-86 operator how-to: config, nginx, WatchTower, Norma. |
| [PLATFORM.md](PLATFORM.md) | The C / OS contract the code is written against. |
| [BENCHMARKS.md](BENCHMARKS.md), [SCALING.md](SCALING.md) | Measured performance. |

Design records and measurements (dated, kept for their reasoning):
docs/PERF-REFACTOR.md, docs/FAIRNESS.md, docs/QUERY-RESEARCH.md,
docs/NIP77-LIVE.md, docs/ACQUIRE-TLS-PROXY.md. The protocol specifications
(Chord-DSHT storage and federation, web of trust, private DMs) live with the
ZION ZITs in [Named666/ZION](https://github.com/Named666/ZION/tree/nostr/docs).

## Development

Before a change: `tools/test_fast.sh`; before a push: `tools/test_full.sh`
(adds clang strict, cppcheck, ASan/UBSan and TSan tiers). `tools/loop.sh`
builds, runs the tests mapped to the changed files and an interleaved
realistic benchmark against a baseline.

## Build

The project uses [nob](nob.c) and GCC on Linux:

```sh
cc -o nob nob.c && ./nob            # build/main, build/ngload, build/ngws_bench_server
NG_SAN=address ./nob                # build/main_address (ASan), or NG_SAN=thread
./build/main --port 7447            # env: NG_IO_THREADS, NG_WORKERS, NG_IDLE_TIMEOUT
```

All dependencies (SQLite 3.54.1 amalgamation, secp256k1, uSockets, BearSSL) are compiled
from `thirdparty/`; nothing is linked from the system besides libc/pthread.

### Database durability

The writer defaults to SQLite `synchronous=FULL`; successful publish OKs are
sent only after commit. Runtime settings are read from `./zionrelay.conf`
(if present), or `--config path` (required when explicitly selected):

```ini
# full (default): durable batch commits; normal: faster, weaker durability
db_sync = full
```

`db_sync` accepts `full` or `normal`. With `normal`, a process crash preserves
committed batches, but power loss or a kernel crash can lose recent commits.
The old `NG_SYNC` environment override is removed: use the config file.
Unknown keys/values and unreadable explicitly selected files fail at startup.
No config file is required to get the safe `full` default.
