# Architecture (as built)

This is the map of the code as it is today. The older docs/ARCHITECTURE-1.md is the
design proposal it grew from. `tools/depgraph.py` regenerates the dependency graph
below (`--mermaid`) and lists every edge that goes against the layer order (`--check`).
Run it after moving code so this page does not drift.

## 1. Request path in one paragraph

**Accepting a socket.** An ngws I/O loop thread (`ngws/*`, on vendored uSockets)
accepts the socket, does the HTTP upgrade and parses WebSocket frames. It hands each
whole text message to `backend_ngws`, which:
- checks admission (`ratelimit`, overload);
- picks the shard worker that owns the connection (`ngb_workers`, one thread per shard).

**Handling a message.** The worker runs `relay_core_on_message`. It parses the message
(`json_lite` / `json_util`), validates it (`crypto`: id + Schnorr, pre-verified in
batches by `ngb_workers`) and asks the plugins (`nips/*` through `nip_plugin`).
- **REQ and COUNT** are parsed and registered on the worker; their stored
  part runs on a query thread (`ngb_workers` query pool, start-time fair
  queuing per connection, docs/FAIRNESS.md) from SQLite read connections
  (`storage_read` / `storage_query`, helped by `memidx` and `qcache`). The
  connection's later messages wait (order is kept); other connections on the
  worker do not. Live matches of the pending subscription are held until its
  EOSE.
- **EVENT** is queued to the single writer thread (`ngb_writer`). It commits batches
  in one transaction (`storage_write` → `storage_sqlite`). Once the commit is
  durable (FULL sync), the writer sends the OK.

**After the commit.** The writer hands the stored events back to the workers as a
broadcast set (J_BSET). They match the events against live subscriptions
(`relay_core_broadcast_shard`). The `ngb_outbox` collects the per-connection
output and posts it to the I/O loop that owns the socket.

**Background threads:**

| Thread | Job |
|---|---|
| `ng-query-N`, `ng-qheavy-N` | stored phase of REQ/COUNT: 2 x workers light threads, half as many at nice 10 for connections whose queries average > 10 ms CPU |
| `projector` | follow graph and interest tables |
| `acquire` | pulls from upstream relays; pushes to mirror upstreams (section 7) |
| `segment` | bulk import |
| memidx snapshot | writes the memidx snapshot |
| WAL checkpoint | checkpoints the WAL |
| config watcher in `main` | hot config reload, and the SIGUSR2 restart handover (§5.1) |

## 2. Modules

The directory is the layer: `src/util`, `src/net`, `src/storage`, `src/core`, `src/nips`.
From low to high:

```
util → net → storage → core → nips
```

A module may depend on its own layer and on the layers below it. The plugin
interface (`nips/nip_plugin`), NIP-01 (`nips/nip01`) and the NIP table (`nips/nip_registry`) count as core. Headers
are included by name (`#include "storage.h"`), with one `-I` per layer in the
build.

- **core** holds the protocol state machine, the backend threads (`ngb_*`), and
  the services that drive the core: `acquire`, `projector` and `segment`.
- **net** holds the WebSocket server and protocol, its server-side TLS, the
  live-restart handover, and the TLS client.

`tools/depgraph.py --check` reports any edge that goes upward. There are none now.

| Module | Single responsibility | Owns (memory / threads / state) | In → Out |
|---|---|---|---|
| **util** (`src/util`) | | | |
| platform/ng_alloc, ng_atomic, ng_platform | portability: checked allocation, C11/GCC atomics, thread-local, static asserts | – | – |
| hex.h | strict lowercase hex digit / decode / encode | – | text ↔ bytes |
| ng_status.h | the one error enum (`ng_status_t`) | – | – |
| json_lite | zero-copy JSON tokenizer (`jstr_t`, `jl_next`), string unescape | – | bytes → token views |
| relay_body | refcounted immutable serialized event shared by deliveries and the query cache | the bodies (refcount) | – |
| event_tags | queries over an event's raw tags JSON (has tag, tag value, relay tag): the tag-iteration primitive | – | tags JSON → answers |
| json_util | NIP-01 message parsing (event, filters incl. NIP-91 `&x`, folded into AND'ed tag conditions; arrays) and the JSON builder | parsed `event_t` / `filter_t` (caller frees) | text → structs, structs → text |
| nostrogotho | the data model: `event_t`, `filter_t`, `tag_t` alloc/free, interned hex64 authors, NIP-50 search term helpers | hex64 intern table (global, mutex) | – |
| crypto | SHA-256, NIP-01 id serialization, Schnorr verify (single + batch-proven triple cache), relay key, PoW bits, case-insensitive `hex_to_bytes` | per-thread pre-verified set, secp context, relay secret key | event → valid/invalid |
| schnorr_batch | multi-scalar batch verification over vendored secp256k1 | scratch space (caller-owned) | triples → all valid? |
| ng_config | config parse, validation, published immutable snapshot, limits | atomic snapshot pointer (never freed) | file → `ng_cfg()` / `ng_lim()` |
| dedupe | in-flight event-id claim set (one EVENT id processed at a time) | global hash set + mutex | id → claimed? |
| ratelimit | per-IP / per-pubkey token buckets, bans (config lists + `ban_file`, hash-indexed; atomic file edits for NIP-86), published state | `rl_state_t` (published), bucket tables | key → allow? |
| keyset | hash set of 32-byte keys with string values (linear probing, backward-shift delete) | caller-owned table | key → value |
| ring | binary event segment format (records, CRC) | – | events ↔ segment bytes |
| pushq | the in-flight window of one push upstream: seq order, settled cursor, retries (pure bookkeeping) | caller-owned ring | sent / answers → cursor |
| negentropy | NIP-77 range-based set reconciliation | per-session storage | item lists ↔ messages |
| **net** (`src/net`) | | | |
| ws_proto | RFC 6455 pure functions: accept key, frame header, unmask, UTF-8 check | – | bytes → frames |
| ngws/* | WebSocket server on uSockets: handshake, framing, backpressure, idle shedding, malloc tuning | I/O loop threads; per-socket `sockx_t` + lazily owned `nx_io_t` buffers | socket bytes ↔ messages |
| ngws/ngws_tls | server TLS 1.2 (BearSSL): handshake engine per new TLS connection, then our own AEAD record layer over plain-data keys; credentials and reload | per TLS socket `nx_tls` (33 KiB during the handshake, ~1.3 KiB after) | ciphertext ↔ socket bytes |
| ngws/ngws_handover | live restart: freeze the loops, save each socket (fd, buffers, TLS record state, app blob) into one buffer, restore it in the next image | the handover buffer; per-loop freeze state | sockets → NGHO blob → sockets |
| **storage** (`src/storage`) | | | |
| storage.h, storage_sqlite | storage context, schema, pragmas, prepared statements, change generations, WAL hook / checkpoint policy | the SQLite connections (writer + per-thread readers), gen counters | – |
| storage_write | the one insert/delete path: event + tag rows, replaceable admission, deletions, tombstones, expiry purge | writer-thread scratch | `event_t` → rows |
| storage_read / storage_query | filter → SQL compiler (`sq_build`) and the streaming reader; projection fast paths | per-thread statements | `filter_t` → events / count / HLL |
| storage_project / storage_rank / storage_acquire | schemas + statements for the projection, rank and acquisition tables | – | – |
| storage_vfs | SQLite VFS shim (fsync accounting) | – | – |
| memidx | derived in-memory tag index (lossy, rechecked), snapshot | sharded hash + postings; snapshot thread | tag key → candidate seqs |
| qcache | anonymous-viewer response cache, single flight | LRU of shared bodies | key + gen → bodies / count |
| **core** (`src/core`) | | | |
| relay_conn | connection object (refcount, plugin slots, send hooks) | `relay_conn_t` | – |
| relay_wire | pre-parse wire peeks: overload reply, (id, pk, sig) of an EVENT | – | bytes → fields |
| relay_core | NIP-01 state machine: dispatch, subscriptions, REQ/COUNT/CLOSE, broadcast match | per-shard subscription indexes | message → replies |
| nips/nip_plugin, nip01, nip_registry | the plugin interface + registry, the core NIP-01 rules, the NIP table (number, title, spec URL, when NIP-11 lists it; `--nips-markdown` prints it for NIPS.md) | plugin table (constructors); NIP table (static) | – |
| **nips** (`src/nips`, plugins) | | | |
| nip05 | NIP-05 verified users (opt-in write policy): admission from a hash snapshot (`accept_publish`), a verifier thread (`start` / `stop` plugin hooks) that looks names up through the host's HTTPS service (`nip_plugin_https`, backed by `core/https_service.c` over `net/https_get.c` on the BearSSL client) and records results through writer jobs | records: keyset behind a rwlock, persisted in the `mgmt` table (list `nip05`); candidate queue (256) | kind 0 nip05 → record |
| nip09 / 11 / 13 / 17 / 29 / 40 / 42 / 43 / 45 / 62 / 77 / 86 | one NIP each, through the plugin hooks (NIP-86 also uses `ip_blocked`, `commit_check`, `http_match` / `http_serve`, and `on_event_committed` for the kind 10084 ban list: the core never names a NIP) | own per-connection slots; nip86: the management lists (keysets behind one rwlock, `mgmt` table) | hooks |
| wot | web of trust write policy (docs/WOT.md): rings outward from the owner + admins over stored kind 3, judged once, vouch threshold from ring 2; `accept_publish` is one probe in an immutable snapshot; a builder thread with its own read connection, started before serving; missing lists fetched through `nip_plugin_fetch_authors` (backed by `acquire_fetch`); its accepted keys are the acquirer's authors of interest (`nip_plugin_set_interest_authors`, trust-first fetch, XΞS t92u); DMs are left to nip17 | snapshot behind a rwlock (swapped whole), builder thread | kind 3 → snapshot → admit? |
| nip17 DM admission | kind 4 / 1059 / 21059 only over an AUTH-ed connection whose key every p-tag user's stored kind 3 follows, no recipient cap, more than one recipient only from a trusted sender (`wot_sender_trusted`), kind 4 only with `allow_kind4`, read only by the participants (XΞS t92u, t93u, t94u; docs/RELEASE-NOTES-trust.md); one indexed kind-3 read per recipient on the worker's read connection, nothing cached | none (reads the store) | DM → AUTH? → recipient follows? → admit |
| *backend (in `src/core`)* | | | |
| backend_ngws / server.h | wires ngws to relay_core; start/stop order of all threads | – | – |
| ngb_conn | the backend connection struct (relay_conn + socket + pending) | – | – |
| ngb_workers | shard worker threads, job queues, batch signature pre-verify | N worker threads | jobs → relay_core |
| ngb_writer | the single SQLite writer: batches, FULL-sync commit, OK after commit, broadcast sets, jobs run inside the batch with a completion after COMMIT (`ngb_writer_job`, NIP-86), checkpoint thread | writer + checkpoint threads | events → OK + broadcast |
| ngb_outbox | per-loop outbound queues worker → I/O loop | per-loop queues | replies → sockets |
| *services (in `src/core`)* | | | |
| projector | follow/interest projections from the outbox table | projector thread, its connection | outbox rows → projection rows |
| acquire, acquire_tls | pull events from upstream relays (WS client, BearSSL TLS); mirror lines: pull with their own filter, push stored events after a durable seq cursor (section 7) | acquire thread, upstream sockets, its read connection | upstream → writer; event table → upstream |
| segment | export / verify / import of ring segments and JSONL | import thread | files ↔ events |
| *main* (`src/core/main.c`) | CLI, startup, signals, config watcher | watcher thread | argv → process |


## 3. Dependency graph

### 3.1 Layer level

Generated by `tools/depgraph.py --layers`. Each edge is labelled with its number of
module-to-module includes.

```mermaid
flowchart BT
  core -->|5| net
  core -->|9| storage
  core -->|42| util
  net -->|1| util
  nips -->|18| core
  nips -->|3| storage
  nips -->|36| util
  storage -->|23| util
```

### 3.2 Module level

`tools/depgraph.py --mermaid` prints the module-level graph (about 300 lines; it is
not copied here so it cannot go stale).

## 4. Where responsibilities blur, overlap or cycle

`tools/depgraph.py --check` lists the edges that go against the layer order. Each
one is listed below with what was done about it, followed by the overlaps that the
include graph does not show.

| # | Spot | Why it blurs | Resolution |
|---|---|---|---|
| B1 | `storage_write` → `nips/nip40` | Storage calls a plugin to decide expiry, so the storage layer depends on a NIP. | **Done**: one parse, `event_expiration` (util `event_tags`), used by the plugin and by storage's new `event_expiry` index. |
| B2 | `storage_write`, `nips/*` → `nip_event` | `nip_event` is tag iteration (a util primitive) but sits in `nips/` and drags `relay_conn` in. | **Done**: `src/event_tags.{c,h}` (util, no `relay_conn`); functions renamed `event_has_tag`, `tag_named`, ... |
| B3 | `json_util` → `relay_conn` | Stale include: nothing in `json_util` uses `relay_conn`. | **Done**: include deleted. |
| B4 | `qcache` → `relay_conn` | Only for `relay_body_t`, a shared refcounted byte buffer that is not connection state. | **Done**: `src/relay_body.{c,h}` (util); qcache includes it, not `relay_conn`. |
| B5 | `backend_ngws` → `acquire` / `projector` / `segment` (same layer now) | Backend starts and stops the service threads, because their order relative to the workers and writer matters. | Kept, documented: it is the one place that owns thread start/stop order. A hook table would hide the order rather than simplify it. |
| B6 | `crypto` holds NIP-01 serialization with its own `json_escape_string`, PoW bit counting and a second, case-insensitive hex decoder | Two JSON escapers and two hex decoders that must agree. | **Done (hex)**: one digit source, `hex.h` (`hex_digit` strict, `hex_digit_ci` for `hex_to_bytes`), 256-byte agreement test in test_crypto. Escaper: kept; the two escapers serve different contracts (crypto: the NIP-01 id serialization; json_util: output that must decode back), and test_tricks round-trips every control character, quote, backslash, slash, U+2028/2029 and an astral character through both (id accepted, content and tags returned byte-identical). |
| B7 | `nostrogotho` mixes the data model with NIP-50 search term helpers | Search belongs with the query compiler. | Low value to move (one caller set). Kept, noted. |
| B8 | `nip17`, `nip29` → `nip42` | A plugin depends on another plugin for "who is authenticated". | **Questioned, kept**: NIP-17 and NIP-29 depend on NIP-42 by specification (AUTH is how they know who is asking). The edge stays inside the nips layer; moving the pubkey into core would add an API without removing the dependency. |
| B9 | `nip29`, `nip43`, `nip77` → `relay_core` | Plugins call into core for sending and lookup. | Allowed by the layering (nips above core). Kept. |
| B10 | Error/OK reply building | `["OK",id,false,"prefix: msg"]` and `["CLOSED",...]` strings are built in `relay_core`, `nip01` and several plugins with `snprintf` / builder variations. | **Questioned, nothing to do**: there is already one builder, `nip_plugin_send_status`. Two real copies were merged instead: `nip_plugin_reject_event` (relay_core and nip42 each answered an unparsable EVENT) and `relay_wire_parse_reply` (segment and acquire each parsed the relay's OK). |

There are no include cycles between modules other than header/implementation pairs
(`relay_conn` ↔ `relay_conn_internal`, `storage` ↔ `storage_internal`), which
`depgraph.py` folds into one module.

## 5. Shortcuts and clever tricks

For each trick, this table gives the input that could make it give a wrong result
and the test that covers that input. ✗ means a test was added in this pass (see
§6); "bug" means the test proved the trick wrong.

| Trick | Where | Could be wrong when | Covered by |
|---|---|---|---|
| **memidx**: lossy tag index, every candidate re-read with the full filter | memidx.c | key collision (same 8-byte hash); deleted or rolled-back postings; stale snapshot; event with more tags than the cap (false negative) | test_storage_tags (collision a/b, overflow ×11), test_memidx (tombstones, reclaim, overflow), test_memidx_crash |
| **qcache** (off by default since 219c064; `query_cache_mb` turns it on): per-kind change generation, max over 256 buckets | storage_sqlite.c, qcache.c | a delete that bypasses the writer connection's trigger; a filter without kinds (uses `gen_all`); a time-dependent reply (expiration) | test_qcache (insert, delete, replace, expiration, COUNT), test_qcache_churn; ✗ test_tricks: a filter without kinds sees a kind-7 write, a NIP-09 delete and a NIP-62 vanish, with no duplicate ids |
| **qcache** anonymous-only | relay_core.c | a plugin whose `can_deliver` depends on the viewer even when anonymous (gift wraps, NIP-29 groups) | test_qcache (gift wrap), `cache_unsafe` / `personalized` hooks |
| **Projection fast path** for follower COUNT | storage_read.c | projector lagging behind a kind-3 commit; list over the follow_edge cap; uppercase / short p value | test_followers_count, test_projections |
| **Batch Schnorr pre-verify**: (id, pk, sig) peeked from raw bytes before the parse, triples cached | ngb_workers.c, relay_wire.c, crypto.c | duplicate `"sig"` / `"id"` keys (the peek takes the first, the parser may take another); uppercase hex in the peek; one bad signature in a batch | test_schnorr_batch (bad among good, different message, cache clear); ✗ test_tricks: six duplicate-key shapes pipelined, same OK verdicts with NG_BATCH_VERIFY=1 and 0 (the first key wins in both), every stored event verifies |
| **hex LUT** (case-insensitive) vs strict `hex.h` | crypto.c, hex.h | uppercase id in a filter matching a lowercase stored id | json_util rejects non-lowercase ids/authors at parse (test_json_util); ✗ test_tricks: uppercase ids/authors, 63 chars and a non-hex char are refused with CLOSED |
| **Lazy io** (`nx_io_empty` shared until the first byte) | ngws_send.c | writing into the shared empty buffer; trim while a send is queued | ws_split_fuzz, rfc6455_conformance, test_overload |
| **sockx layout**: extension placed after `us_socket_t`; loop pointer in the context extension | ngws_internal.h | uSockets changes its ext layout or alignment (`USER_OFF`) | vendored uSockets pinned; ✗ NG_STATIC_ASSERTs in ngws_internal.h (the extension follows `us_socket_t` aligned, the context extension is aligned, USER_OFF is the next multiple of 8) |
| **Id fast paths**: `dedupe_claim` on the raw id before storage, `has_id_prefix` | relay_core.c, dedupe.c | two connections sending the same id concurrently; a prefix that is not hex | test_nips (duplicate), test_consistency |
| **WAL checkpoint thresholds**: PASSIVE at ≥ `NG_CKPT_MIN_FRAMES` (4096) or idle `NG_CKPT_IDLE_MS` (30 s), RESTART past 262144 frames, truncate when idle | storage_sqlite.c, ngb_writer.c | long-running reader pinning the WAL (it never restarts); a burst after idle | test_wal_truncate, test_durability |
| **malloc_trim detection** (only when glibc malloc is live) | ngws.c `glibc_malloc_active` | sanitizer or LD_PRELOAD allocator | ASan/TSan tiers run with it detected off |
| **mallopt** mmap threshold = max_payload + 1 MiB | ngws.c | max_payload near 1 GiB (clamped) | – (tuning only, no result effect) |
| **NIP-40 expiry parse** with `strtoll` | nips/nip40.c | `["expiration","abc"]` / `""`: parses as 0, so the event is "expired" at publish | ✗ **bug**: garbage values must be ignored |
| **NIP-40 purge**: collect at most 10000 candidates per sweep, `LIKE '%"expiration"%'` | storage_write.c | 10000 or more not-yet-expired events carrying the tag come first, so the same 10000 are re-read every sweep and expired rows behind them are never deleted (COUNT keeps counting them) | ✗ **bug** (test_nip40), fixed. The design itself was then replaced: the `event_expiry(seq, at)` index; the sweep reads due rows only |
| **Two expiry parsers**: C on insert (`event_expiration`), SQL for the one-time backfill of an old database (`NGDB_EXPIRY_FILL_SQL`) | event_tags.c, storage_internal.h | the parsers disagree on a shape (escapes, 18/19 digits, non-string, several tags) | test_nip40: 18 shapes, C rows == SQL rows; an escaped name (`\u0065xpiration`) was missed by both (substring prefilter), ✗ **bug**, fixed |
| **NIP-50 index kinds**: allowlist `NG_SEARCH_KINDS`, one list for the C check, the SQL fragment and meta `search_kinds` | nostrogotho.h, storage_sqlite.c | the C and SQL checks disagree (the FTS5 delete trigger then touches rows the index never got); an index built with another list | test_storage_query: C == SQL on kinds -1..70000; test_nips: index with another list rebuilt at start, then FTS5 integrity-check and docs == searchable rows; test_consistency |
| **FTS feed by rowid** (`+kind` in `NGDB_FTS_FEED_SQL`) | storage_internal.h | the planner takes `kindtimeidx` for `kind IN (...)` and walks every stored text event per commit | ✗ **bug** found by the loop bench (live p50 ×2), fixed; EXPLAIN test in test_storage_query |
| **NIP-50 index fed after OK** (`meta.fts_done`, cap `NG_FTS_LAG_MAX` 100 000; drain only while queries are quiet) | storage_write.c, ngb_writer.c | a search REQ before the feed catches up misses a just-OK'd event; a crash or reused seq corrupts the mark; a delete or replace before the feed leaves a stale posting | test_fts_lag (bound, exact index at the mark, pending delete/replace/expire/vanish, idle catch-up, seq reuse, kill -9); test_nips nip50b waits for the burst to be searchable. Design: docs/PERF-REFACTOR.md §8 |
| **SQLite pcache1Rekey patch**: a rekey to the lock-page number does not raise `iMaxKey` | thirdparty/sqlite3.c (VENDOR.md) | a page left under that key at a truncate would stay cached past the end of the file | test_sqlite_pcache: ~32k such rekeys in balance-heavy commits and rollbacks on 2 KiB pages, row counts and integrity_check on two connections |
| **authors × kinds merge** (`merge_filter`): one cached covering probe per (author, kind), newest first, all rows ≥ the running heap minimum kept, threshold T = the (limit+1)-th newest; rows sorted (created_at DESC, id ASC), ids read only for ties | storage_read.c | rows tied at T past a probe's LIMIT; repeated authors or kinds counted twice (raised T: the SQL top-k path returned half the answer, ✗ **bug**, fixed in both); since/until on a tie; deleted/replaced rows; the probe falling off its covering index | test_query_merge: 45 checks against a reference sort (limits 1..500 around tie sizes, ties at T inside one author, since/until on ties, duplicates, NIP-09, replaceable, NIP-40, 300 authors) + EXPLAIN of the probe |
| **QPSG** on every connection (plans never depend on bound values) | storage_sqlite.c `register_fns` | a statement whose best plan depends on a bound value (LIKE prefix, stat4): none here (no LIKE with parameters, no stat tables); without it a cached `LIMIT ?` statement re-prepares on every bind | bench (perf: `sqlite3Reprepare` gone); all suites |
| **Escape plain prefix**: 8 bytes at a time find the first `"` / `\` / byte < 0x20, the rest is one memcpy; content by `content_len` when it agrees with the C string | json_util.c | a special byte in any of the 8 lanes, high-bit bytes that differ from `"`/`\` only in bit 7, a NUL (ends the string as before) | test_json_util: 5994 strings, every special at every position of lengths 0..26, append_string and the event serializer vs a byte-by-byte reference, size prediction |
| **NIP-40 skip**: no backslash and no `"expiration"` substring → no expiration | event_tags.c | an escaped tag name (has a backslash, so it is walked) | test_nip40: escaped name, escape elsewhere, near-miss names |
| **Writer batch policy** (`NG_BATCH_MAX` 4096, one transaction per wakeup) | ngb_writer.c | OK before commit (must never happen); batch with a duplicate | test_durability, test_nips; bench WAL frames/event |
| **Interned hex64 authors** | nostrogotho.c | release / intern race across threads | TSan tier |
| **keyset**: 32-byte keys, FNV-1a, linear probing at load ≤ 1/2, backward-shift delete (no tombstones) | util/keyset.c | a delete that breaks another key's probe chain (long runs from colliding keys); growth during a probe; short keys zero-padded to the same 32 bytes | test_keyset: 20000 random put/del/get against a brute-force model over 600 low-entropy keys (long probe runs), clear; ASan tier. Short keys are zero-padded: an IP key carries the address length in byte 16 (so `0.0.0.0` and `::` differ) and kinds have their own set |
| **NIP-86 admission checks** take no lock while a list is empty (per-list counts in atomics) | nips/nip86.c | a ban committed while an event it covers is already queued (the worker read the count before the commit) | the writer re-checks banned ids and authors before storing (`nip86_commit_check`); test_nip86 (ban, then publish); TSan tier |
| **Deferred HTTP reply** (`ngws_http_later`): the socket parks in `ST_HTTP_WAIT`, the reply is posted to its loop from the writer | net/ngws/ngws_handshake.c | the client closes before the reply (use after free); pipelined bytes arriving while parked; replying twice | `on_close` detaches the handle, so the late reply is freed unsent; input in WAIT is ignored; one reply per handle by API. test_nip86: 20 FIN and 20 RST hang-ups before the reply, then the relay still serves and the FIN-closed jobs committed (ASan/TSan tiers) |
| **Writer jobs with a SAVEPOINT** (`ngb_writer_job`): NIP-86 changes run inside the batch transaction; memory is changed before COMMIT | core/ngb_writer.c, nips/nip86.c | the job fails halfway (rows written, memory not); the batch COMMIT fails after the job's memory change | a failed job rolls back to its savepoint, drops the events it emitted (`relay_core_drop_emits_from`) and reloads memory from the DB; a failed COMMIT reloads memory and answers 500. The reply is sent only from `done(durable)`. test_nip86: SIGKILL right after the replies, every list intact after the restart |
| **Push cursor = event seq** (mirroring, section 7): the rowid order is the commit order, so a cursor "everything ≤ seq answered" never skips | storage_write.c, acquire.c | SQLite hands a deleted newest row's seq out again (no AUTOINCREMENT): a pusher already past it would skip the new row; a cursor above MAX(seq) after a restart | the writer tracks inserts at or below the highest seq it has inserted and publishes the lowest after COMMIT (`storage_seq_reused_take`), the pusher steps back to it; at startup a cursor above MAX(seq) is clamped. test_mirror: replaceable update whose old row was the newest (same seq) is pushed |
| **Pusher wake by flag** (`acquire_push_notify`): the writer wakes the acquire loop after a COMMIT only when a pusher set `push_idle` | acquire.c, ngb_writer.c | a commit between the pusher's last read and setting the flag (lost wakeup) | the pusher sets the flag, then reads the head again before sleeping; the 100 ms tick is the fallback. test_mirror real-time push (50 events mirrored in ~0.1 s) |
| **NIP-98 replay cache**: 4096 ids, each until `created_at + 61 s`, only for admin-authenticated requests | nips/nip86.c | more than 4096 admin requests in two minutes (the cache would have to evict a live id) | a full cache refuses with 429 instead of evicting; test_nip86 (replay → 401) |

### 5.1 Restart handover (SIGUSR2)

Requirement: restart (new binary, startup-only settings) without closing a
single client connection and without losing or duplicating an acknowledged
event. The first version (2026-12-05) kept only the listening sockets and
closed every WebSocket with 1001, on the reasoning that nginx terminated TLS
and clients reconnect. The owner then asked for the relay to terminate TLS
itself and to carry live WebSocket state across the restart; with TLS in
the relay, a reconnect is a full handshake per client, so carrying the
connection is also the cheaper path. Design, formats, measurements and prior
art: [TLS.md](TLS.md).

Sequence (main.c `restart_begin`, backend_ngws.c `server_stop_for_restart`,
ngws_handover.c; one process the whole time):

```
SIGUSR2 -> handler sets a flag
watcher: preflight child "exe --check-config <same args>": starts, config and TLS ok, and
         prints "handover-format: writes=W reads=A-B" with A <= ours <= B
         (fail: log "restart: refused, <why>", keep serving, nothing closes)
 plugins nip_plugins_stop (NIP-05 verifier) while clients are still served
 quiesce ngws_server_quiesce: loops stop accepting (listeners kept) but keep serving
         every established socket; wait (NG_RESTART_WAIT_MS, 5 s) until no TLS
         handshake / pending HTTP reply / closing output is in flight
 freeze  ngws_server_freeze: pause reading every socket; stragglers get
         NG_STOP_GRACE_MS, then are closed (closing sockets are flushed, not a loss)
 commit  segment import, acquire_stop (force-
         persists each settled push cursor as a writer job), projector stop;
         ngb_workers_idle(); writer stops (last COMMIT + OKs, those cursor jobs);
         workers stop (last broadcasts into the outboxes)
 save    ngws_server_handover: each loop flushes, saves every socket, dups its fd
         without CLOEXEC, closes the µSockets object; loops exit
 exec    storage closed; blob -> memfd; NG_HANDOVER_FD + NG_LISTEN_FDS; execv (same pid)
 restore new image: database, listeners, then each loop restores its sockets and
         queues their J_RESTORE jobs; no loop runs until all have (nx_restore_barrier)
```

Invariants:

| invariant | how it holds |
|---|---|
| exactly one SQLite writer | one process: the writer stops and the database closes before the exec, the new image opens it after. flock on the database file turns a second relay into an error. |
| OK only after a durable commit | untouched: synchronous = FULL, the writer commits before `done(durable)`; its last OKs are in the output buffers that cross the exec |
| every publish OK'd exactly once | reading is paused at the freeze: an EVENT is either fully processed (committed, OK queued) before the save or still in the kernel receive queue, read by the new image |
| no live event missed | workers stop after the writer's last broadcast; in the new image every restored subscription is queued on its worker before any loop reads a socket, and broadcasts reach a worker after the jobs already in its queue |
| listening never refused | the listening fds are kept (no CLOEXEC); the kernel queues connects in the backlog until the new image accepts |
| a crash anywhere recovers | SIGKILL during the handover: the sockets die with the process, the next start replays the WAL (test_zdr B: seven points, test_zdr_live E: four) |
| SIGTERM wins | `terminating` is checked before the exec |
| mirror push cursors survive the exec | `acquire_stop` force-persists each settled cursor; the writer commits it before the database closes. tests/test_mirror.py (SIGUSR2). |
| NIP-05 verifier stops and starts | plugin `stop` runs before the writer; `start` runs in the new image; records are in the `mgmt` table. tests/test_nip05.py. |
| NIP-86 replay ring starts empty | in memory, as expected; lists and bans are durable. tests/test_nip86.py. |

What was cut, and why (details in TLS.md §7):

| cut | reason |
|---|---|
| two overlapping relay processes (strfry, nginx, Envoy, Facebook) | two SQLite writers, or a writer handover protocol; one process makes the invariant structural |
| fd passing over a unix socket (SCM_RIGHTS, haproxy) | only needed between two processes; `execve` keeps fds without CLOEXEC |
| TCP_REPAIR (CRIU) | the same kernel socket survives exec; nothing to repair |
| serialising BearSSL's handshake engine | not its API; handshakes take milliseconds, so the freeze waits for them |
| subscription structures in binary form | the REQ text is portable and the parser already tested; restored REQs are live only (no replay, no EOSE) |
| carrying rate-limit buckets, query cache, NIP-77 sessions | memory only; they start empty, NIP-77 clients get NEG-ERR and restart the sync |
| rollback to the old binary after the exec (`./nob upgrade` does restore the old file when the relay refuses, before any exec) | the preflight catches the realistic failures; a failure after the exec is an ordinary crash restart (systemd) |
| a config key for the grace period | `NG_STOP_GRACE_MS`, like the other `NG_*` knobs |

systemd socket activation (`LISTEN_PID`/`LISTEN_FDS`) uses the same adoption
code and covers the crash case for new connections.

Tests: tests/test_zdr_live.py (ws and wss subscribers and publishers across
three restarts, 12 MB unsent to slow readers, half frames, half TLS records,
fragmented messages, a TLS handshake spanning the freeze, NIP-42 and
X-Forwarded-For carried over, SIGKILL at four points); tests/test_zdr.py
(probe connects, database holders, second-relay refusal, SIGKILL at seven
points, rejected preflight, loop-count changes both ways, systemd socket
activation, SIGTERM mid-handover, a socket that holds the freeze until the
grace period).

## 6. Change log of this map

The refactor commits that close the B- and ✗-items, and the measurements
behind each design change, are in docs/PERF-REFACTOR.md §7. The NIP-50
index is fed after OK; that path and the later publish numbers are in §8.

## 7. Mirroring

Config: `mirror = <ws(s)://url> [push|pull|both] [auth] [from=now|from=start] [<filter>]`,
one line per upstream, at most 16 (nostrogotho.conf; deployment: docs/DEPLOYMENT.md
"Mirroring"). Code: `core/acquire.c` (sessions), `util/pushq.c` (window),
`storage_write.c` / `storage_read.c` (seq head, reuse, `scan_seq`).

**What was asked, what was cut.** The models were strfry's stream/router (a
memory-only cursor taken from the newest event at startup, so events stored
while the link is down are lost; OK false only logged; no AUTH) and haven's
blastr (fire-and-forget to a list, no retry, no persistence). Questioned:
- *A queue from the writer to the pushers.* Deleted: the event table already is
  a durable, ordered queue. The pusher reads it; the writer does not know it
  exists except for one wake-up call.
- *Ephemeral events.* Not mirrored: they are never stored, and at-least-once
  delivery needs a stored copy. A push of ephemeral traffic is a relay
  broadcast feature, not mirroring.
- *Hot reload of mirror lines.* Cut for now: a change needs a restart (the
  config watcher keeps the startup value, `KEEP(mirror)`). Reloading means
  starting and stopping sessions on a live thread; restarting is cheap because
  every cursor is durable.
- *Eliminating the A ↔ B echo.* Bounded instead (below).
- *A separate pull engine.* pull lines are acquire sessions with their own
  filter; push lines share the transport (URL parse, WS client, BearSSL TLS,
  frames, backoff, read pause, byte budget) and the acquire thread.

**Design.**
- *Bans and the web of trust at push time.* A row is passed over when its author
  is banned now or no longer admitted by a plugin's `can_export` hook (NIP-86
  bans, the web of trust: the same decision as for a new event from that
  author; XΞS t94u). The row is skipped for good: a later trust does not send
  it. Pulled events need no hook: they enter through the normal admission.
- *The queue is the event table.* A push session holds a cursor (an event
  `seq`: every seq ≤ cursor is settled for that upstream). It reads rows after
  its read position with one bounded statement (`scan_seq`, 256 rows) on the
  acquire thread's own read connection, skips what it must not send, renders
  and sends the rest as `["EVENT", …]`. Reading stops when the window is full
  (256 unsettled events) or 1 MiB of output is unsent, and after 4096 rows the
  pump yields to the loop (fairness with the other sessions: the existing loop,
  no new scheduler). Memory per upstream is the window, not the backlog: 20 000
  × 1 KB events caught up in ~3 s with +16 MB RSS peak (test_mirror).
- *Settling* (`pushq`). OK true and `duplicate:` settle; `rate-limited:`,
  `error:` and `auth-required:` mark the entry for a retry after an exponential
  backoff with jitter (`acquire_reconnect_min_ms` .. `max_ms`, one step per
  round); any other refusal (`blocked:`, `invalid:`, `pow:`, `restricted:` …)
  settles it as rejected and is counted. The cursor is
  `ring empty ? read position : oldest unsettled seq − 1`, so it only ever
  covers answered events. No answer for 30 s: reconnect and resend.
- *Durability without a new fsync.* Every second a moved cursor is handed to
  the single writer (`ngb_writer_meta`, the `fetch_cursor` table, stream
  `push`) and commits with the next batch. A crash resends at most the window
  plus one second of answers, all of which the upstream answers `duplicate:`;
  nothing is skipped. The writer never waits for the network and the publish
  path is unchanged: the pusher starts reading only rows a COMMIT made visible,
  and the writer's only extra work is `acquire_push_notify()` (one atomic load
  unless a pusher is idle).
- *Seq reuse.* Without AUTOINCREMENT, SQLite gives a deleted newest row's seq to
  the next insert (a replaceable update does this). The writer notes inserts at
  or below the highest seq it has inserted and publishes the lowest one after
  COMMIT; each pusher steps its read position back to it. At startup a cursor
  above `MAX(seq)` is clamped.
- *Loops.* (1) Event ids: an echo of an event the peer already has is answered
  `duplicate:` and creates no new row, so A → B → A stops after one extra
  message per event (test: 60 events, 60 duplicates, then no growth).
  (2) Provenance: an event that upstream supplied (pulled from it, an
  `event_source` row) is never pushed back to it, so `both` ↔ `both` sends most
  events once. (3) NIP-70 protected events are never pushed (only their author
  may publish them elsewhere).
- *New upstream.* `from=now` (default) starts at the current head, like strfry
  and blastr; `from=start` uploads everything stored. The first cursor is
  written at startup; later filter changes keep it (forward only).
- *AUTH.* With `auth`, a NIP-42 challenge is answered with a kind 22242 event
  signed by the relay key (`relay_secret_key_file`, required at startup); EVENTs
  refused `auth-required:` are retried once it is accepted. Without `auth`,
  such a refusal is logged once and the cursor holds (lag grows in /metrics).
- *Metrics* (`metrics = 1`), per push upstream, label `url`:
  `nostrogotho_mirror_connected`, `_lag` (head seq − cursor), `_cursor`,
  `_sent_total`, `_ok_total`, `_duplicate_total`, `_rejected_total`,
  `_retried_total`, `_skipped_total`, `_reconnects_total`; and a summary line
  per upstream at shutdown.

**Open items.** Hot reload of mirror lines; NIP-77 (negentropy) for a push
upstream's first catch-up instead of `from=start`; recognising a peer relay by
its AUTH key to cut the one-echo-per-event in push ↔ push; ephemeral fan-out.

Tests: tests/test_mirror.py (local nostrogotho, strfry, the in-process fake
upstream: real-time, SIGKILL resume, upstream down/up, OK false variants,
filters, protected, loops, AUTH, 20k backlog, seq reuse, pull, config errors),
tests/test_pushq.c, tests/test_config_parse.c.

