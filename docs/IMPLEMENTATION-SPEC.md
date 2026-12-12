# Nostrogotho — Implementation Specification

**Revision:** 2026-11-21 | **Status:** Proposed engineering requirements

**Target:** `Named666/nostrogotho`, branch `usockets` · C99 / ngws / uSockets / SQLite

**Companion:** `ARCHITECTURE.md` (2026-11-21). This specification governs the standalone implementation preceding NIP-666 Chord/Coral DSHT. It is a proposed replacement or supplement to repository implementation guidance, not a claim that the changes exist. Repository files are not changed by this document.

**Status (reviewed 2026-11-28, updated 2026-12-12):** M0-M6 done (M3 NIP-77 opt-in), M7 partial
(docs/DEPLOYMENT.md verified; no full comparison against strfry / nostr-rs-relay / khatru run). Since then:
NIP-86 (all 32 methods), the web of trust, DM rules and trust-first acquisition (docs/RELEASE-NOTES-trust.md).
Phase E (NIP-666 Chord/DSHT) is deferred; its ring is used for acquisition routing since t98u (ARCHITECTURE.md 9.1). The as-built map is docs/ARCHITECTURE.md. The per-item review
(docs/SPEC-REVIEW.md, docs/SPEC-MAPPING.md) is in git history before 2026-12-12.

## 1. Objective and scope

Deliver a production-grade standard Nostr relay that independently provides useful storage, search, policy, synchronization and optional demand-driven acquisition. Maintain one executable, one ingestion path, one local event model and ordinary NIP-01 client compatibility. Every feature must work without other Nostrogotho instances. Distribution is a subsequent extension, not a dependency.

MUST denotes a release requirement; SHOULD denotes a default with documented exceptions; MAY denotes optional functionality. Proposed internal names are illustrative and must be reconciled with existing symbols before coding. Do not create modules, wrappers or generalized interfaces without a concrete caller.

### 1.1 Baseline and competitive requirements

| Reference | Adopt | Do not introduce |
|---|---|---|
| strfry | NIP-77 interoperability, bounded scans, policy hooks, operational tools | Replacement storage engine merely to copy LMDB |
| nostr-rs-relay | SQLite deployment simplicity | Separate mandatory database server |
| Khatru | Composable policy and developer APIs | Framework rewrite |
| HAVEN | Personal backup and relay roles | Separate binaries per role |
| WoT relay | Configurable trust filtering | Global mandatory trust authority |
| Primal | Rebuildable social projections, discovery, acquisition coverage | Required proprietary client API or PostgreSQL |
| filter.nostr.wine / Bostr | Shared upstream acquisition and proxy behavior | Unbounded broadcast or indiscriminate crawling |
| Wisp / Orly | Reproducible comparative performance tests | Unqualified throughput claims |

### 1.2 Existing implementation constraints

Preserve `relay_core.*`, `backend_ngws.*`, `ngws`, `storage.h`, `storage_sqlite.c`, `storage_query.c`, `memidx.*`, `ngb_writer.*`, existing NIP modules and WAL optimization in `storage_vfs.c` where present. The observed branch uses `event.seq` as a local row ID, unique event ID, author/kind/time and chronology indexes, tag postings, FTS5 and a writer/reader separation. The README contains historical descriptions that may be stale; source and tests are authoritative. Confirm these facts at the pinned baseline commit before changing code. Do not duplicate FTS5, tag indexing, NIP-42, NIP-17, NIP-09, NIP-62 or commit-before-OK behavior.

### 1.3 Non-goals

No distributed transactions, consensus, Chord routing, physical shard migration, remote SQLite pages, mandatory payments, custom database engine, external search service, AI rankings or microservices in this release. No promise of global Nostr coverage. No automatic public export of authenticated or restricted content.

## 2. Engineering rules

1. Start each patch with a failing test or measured deficiency; inspect existing implementation and callers first.
2. Reuse canonical event parsing, verification, admission, storage and dispatch. No parallel import engine or second subscription matcher.
3. Changes MUST compile with the existing `nob` driver and C99 flags. Keep dependencies minimal and document licenses. Use project allocation/error conventions; check integer arithmetic and allocation failure.
4. Explicit ownership for buffers and handles; asynchronous jobs own immutable copies or retained references. No pointers to stack data across queues.
5. Every queue has item and byte limits; overload has explicit behavior. No blocking network or database operations on the I/O loop.
6. Keep SQLite SQL parameterized; do not concatenate untrusted filters or search expressions. All migrations are versioned and transactional.
7. Maintain standalone behavior with new network capabilities disabled. Each milestone must be independently deployable and reversible by configuration where safe.

## 3. Modules and execution model

```text
client WebSocket -> ngws -> relay_core / NIP plugins
                              |             |
                        query planner    admission
                              |             |
                         local reads    existing writer
                              |             |
                      acquisition jobs     +-- committed changes
                              |                 -> matcher / projections
                        upstream pool
                              |
                     other Nostr relays
```

| Concern | Existing integration point | New work only when necessary |
|---|---|---|
| Transport | ngws / backend_ngws | outbound WS/WSS client, bounded reconnect |
| Client subscriptions | relay_core | history/live handoff and shared upstream interest hooks |
| Storage | storage.h / storage_sqlite.c | metadata migrations, retention, consistent scans |
| Queries | storage_query.c / memidx | coverage-aware plans and bounded search |
| Admission | existing NIP plugins | source context and resource/policy checks |
| Acquisition | new small acquire module | connection pool, jobs, upstream subscriptions |
| Discovery | acquire initially | NIP-65 evidence and relay selection |
| Synchronization | NIP module plus storage iterator | NIP-77 session support |
| Projections | storage writer initially | incremental graph and repair checkpoint |
| Operations | main/config and existing metrics hooks | limits, admin commands, health reporting |

Thread contract: I/O loops own sockets, timers and send queues; existing worker threads own parsing/verification and read operations; the writer owns SQLite mutations and emits committed change notifications. Acquisition control state has a single owner, preferably an existing loop; cross-thread messages carry stable IDs and generation tokens. Projection work uses bounded batches and one writer, not a competing writer connection. Avoid holding read snapshots across network waits.

## 4. Unified ingestion

All client EVENT messages, imports, fetched events and reconciliation transfers must enter the same event admission and commit path, with explicit origin and visibility context. Suggested internal contract (adapt names/types to existing API):

```c
typedef enum { ORIGIN_CLIENT, ORIGIN_UPSTREAM, ORIGIN_SYNC,
               ORIGIN_IMPORT } event_origin;
/* Future DSHT is another origin, not another ingestion engine. */
/* context includes authenticated identity, source relay, policy scope,
 * request generation and completion target; ownership is documented. */
```

Processing order: bounded frame and structural checks; cheap connection/source limits; canonical ID and signature verification; kind-specific authorization and validity; local policy; existing transactional persistence and replacement/deletion handling; commit; notify caller and dispatch committed events. Provenance updates for duplicate valid events do not dispatch another insertion. Ephemeral events follow existing NIP-01 live-only semantics. Invalid duplicates must not bypass authentication or signature checks. Local import is not a trusted signature bypass.

A newly accepted persistent event receives successful OK only after its transaction commits under configured durability semantics. Existing duplicate acknowledgments must never imply an event that is absent or rejected was durably stored. `db_sync=full` is the default; weaker settings must retain the existing documented semantics. Failed commit yields failure, not success. Replay after crash is idempotent by event ID. Never forward a client write automatically to external relays in the first release; optional explicit mirroring is a later policy with loop prevention and independent delivery status.

## 5. Local metadata and schema

Use raw 32-byte BLOBs for IDs and pubkeys; timestamps are integer Unix seconds except explicit monotonic durations. Local `seq` is not a portable event identity. The following is proposed migration DDL, contingent on collision checks against actual schema names. Enable foreign keys where compatible; otherwise enforce references and cleanup transactionally. No duplicate index on existing event author range.

```sql
CREATE TABLE relay_source (
 relay_id INTEGER PRIMARY KEY,
 canonical_url TEXT NOT NULL UNIQUE,
 last_success INTEGER, last_failure INTEGER,
 failures INTEGER NOT NULL DEFAULT 0 CHECK(failures>=0)
);
CREATE TABLE author_relay (
 pubkey BLOB NOT NULL CHECK(length(pubkey)=32),
 relay_id INTEGER NOT NULL REFERENCES relay_source(relay_id),
 direction INTEGER NOT NULL CHECK(direction IN (1,2)),
 evidence_kind INTEGER NOT NULL,
 evidence_id BLOB CHECK(evidence_id IS NULL OR length(evidence_id)=32),
 observed_at INTEGER NOT NULL, expires_at INTEGER,
 PRIMARY KEY(pubkey,relay_id,direction,evidence_kind)
) WITHOUT ROWID;
CREATE TABLE event_source (
 event_id BLOB NOT NULL CHECK(length(event_id)=32),
 relay_id INTEGER NOT NULL REFERENCES relay_source(relay_id),
 first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
 PRIMARY KEY(event_id,relay_id)
) WITHOUT ROWID;
CREATE TABLE fetch_cursor (
 relay_id INTEGER NOT NULL REFERENCES relay_source(relay_id),
 scope_key BLOB NOT NULL, filter_json TEXT NOT NULL,
 last_eose INTEGER, last_success INTEGER,
 resume_since INTEGER, status INTEGER NOT NULL,
 PRIMARY KEY(relay_id,scope_key)
) WITHOUT ROWID;
```

`event_source` is optional and capped per event; clean it on eviction/deletion. Never store credentials in canonical URLs. `scope_key` identifies an exact canonical selector and visibility scope; compare serialized selector on hash collisions. Cursor state is evidence of source-specific progress, not a completeness watermark. Update it only after relevant writes are committed. On migration failure, roll back and stop startup with a useful error; test old database fixtures and re-opening after interrupted migrations. Avoid destructive schema changes in the initial patches.

Add durable acquisition job table only when persistent archival jobs arrive: job ID, canonical selector, state, retry time, attempt count and checkpoint. Interactive demand need not survive restart. Use SQLite transaction ordering rather than introduce a new WAL. Add projection mutation log only if synchronous bounded updates are insufficient; projection sequence must be distinct from event.seq and include deletions and replacements.

## 6. Upstream relay pool

### 6.1 Session lifecycle

`DISCONNECTED -> CONNECTING -> OPEN -> BACKOFF -> CONNECTING` with terminal `DISABLED` and shutdown. DNS, connect, TLS handshake and WebSocket upgrade have deadlines. WSS must verify host and certificate using a maintained TLS implementation; never disable verification. Inspect bundled ngws/uSockets client capability; if absent, implement the smallest standards-compatible outbound transport using a maintained client/TLS dependency rather than hand-roll TLS. No network calls on the writer.

One pooled public session per normalized relay URL initially. Separate authorized scopes where explicitly supported; first release does not forward client AUTH or private inbox requests. Support REQ, EVENT, EOSE, CLOSED, NOTICE and CLOSE, and handle malformed frames, ping/pong, fragmented messages and connection errors with bounded memory. Track upstream subscription IDs by session generation; ignore stale completions. Reconnect with exponential backoff and jitter (1s initial, 60s cap proposed). Circuit-break repeated failures; operator override for trusted endpoints.

### 6.2 Endpoint security

Default acquisition disabled. First release only operator-configured relay endpoints; then opt-in NIP-65 discovery. Discovered URLs must be ws/wss, no userinfo or fragments, bounded length. Canonicalize host, scheme and default port without changing significant paths or queries. Reject loopback, private, link-local, metadata and other nonpublic addresses for discovered destinations; validate every resolved address and actual connection destination; redirects disabled or revalidated. Explicit trusted local endpoints may be allowlisted. Enforce DNS, connection, per-host and bandwidth limits; never permit arbitrary client URLs to trigger network access.

### 6.3 Discovery

Use latest valid kind 10002 events and their `r` tags. `write` means the author's publication relay, `read` means their preferred read relay; unmarked means both. For author acquisition choose write relays, then observed source evidence, then configured bootstrap relays. Process replacements/deletions and expiry of evidence. Relay advertisements are hints, not proofs of availability or authority. Do not crawl all follows automatically. NIP-66 observations may inform selection later; do not treat monitor claims as trusted admission.

Rank candidates by configured policy, direction, recent successes, latency and cost; initially use simple ordered selection with max 3 candidates per author. Bound recursive discovery to one metadata lookup stage. Negative cache failed discovery for short TTL; never interpret absence as proof no events exist.

## 7. Demand-driven acquisition and query semantics

### 7.1 Client subscription state

`NEW -> HISTORY -> LIVE -> CLOSED` with a subscription generation per `(connection, subid)`. Replacing or closing a REQ cancels pending results and releases interest references. A connection close cancels all its subscriptions. Existing local query behavior must remain identical with acquisition disabled.

Default proxy behavior is cache-first: establish a live registration/commit boundary, query a local snapshot, buffer matching commits during replay, emit historical events and EOSE, then drain buffered events and continue live. Use existing machinery if it already provides this guarantee. Historical acquisition may optionally delay EOSE for a short bounded deadline; merge local results and committed fetched results before choosing historical top-K for each filter. Preserve per-filter limits, OR across filters, inclusive since/until and deterministic time/ID ordering applicable to NIP-01. Do not impose the historical limit on the live stream. Deduplicate overlap within the historical response and prevent snapshot/live boundary duplicates. An event fetched after EOSE is a newly observed live delivery if it matches; document that this may include older created_at values. EOSE indicates completion of this relay's historical phase, never global completeness.

Cancellation must interrupt expensive scans or discard their results safely. Buffer overflow must close the subscription with a meaningful reason or explicitly restart a bounded replay; never silently claim complete history. Test races with commit, CLOSE, replacement, EOSE and reconnect.

### 7.2 Admission of acquisition demand

First implement exact full-author public filters and exact IDs only against configured sources. No unbounded global/kind-only, arbitrary tag, prefix-only, search or private-filter upstream fanout. Author prefixes are local compatibility behavior if supported; they are not discovery keys. NIP-65 enables author selection in subsequent milestone. IDs without known author/hint use configured bounded sources. All other filters remain local unless an explicitly configured archival stream covers them. Never forward a filter containing authenticated/private scope into a shared public acquisition channel.

### 7.3 Coverage and caching

Keep event storage as the primary cache. No separate response cache until measured costly repeat queries justify it. Track source, exact filter, requested range/limit, EOSE, freshness, truncation/error and reconnect gaps. A count >= requested limit does not establish freshness or completeness. An EOSE from an external relay establishes only that relay's reported end; it may omit events. Resume with overlapping time windows and dedup; timestamps are author controlled and are not arrival offsets. Periodic NIP-77 repair handles late or backdated events where possible. For bounded history, mark coverage as partial when limit or failure prevents proof even relative to the requested source.

## 8. Shared upstream interests

First implement exact normalized filter sharing, then measure overlap. Normalize arrays by sorting/deduplication where order is semantically irrelevant; retain absent versus empty distinctions, exact search string, time bounds, kind restrictions, limit, source and access scope. Maintain reference counts and downstream subscriber generations. A new subscriber arriving after upstream EOSE still needs its own local historical replay; it must not inherit another subscriber's history state.

```text
interest key = (source session, visibility scope, normalized selector, phase)
interest entry = (upstream subid, session generation, refs, state, deadline)
```

Historical and live interests have different sharing rules. Share exact historical requests only while compatible replay/coverage exists. Once history finishes, live interests may omit historical limit if their matching predicates remain identical; narrow local matcher still checks all client predicates. Close upstream when refs reach zero after a short configurable idle grace. No semantic filter union until tests show exact sharing is insufficient; union can increase traffic and accidentally truncate distinct histories. Bound interests, authors per filter, upstream subscriptions per session and pending bytes. Schedule fairly across downstream connections and prioritize interactive demand over archival repair.

## 9. NIP-77 synchronization

Implement interoperable Negentropy using published protocol vectors and a maintained implementation or carefully tested C99 port. NIP-77 is not a new consensus or deletion protocol. Support NEG-OPEN, NEG-MSG, NEG-CLOSE, NEG-ERR per upstream NIP and advertise only after conformance tests. The reconciled set consists of policy-visible event IDs and timestamps selected by the filter. Construct a stable bounded snapshot/iterator ordered by timestamp and ID; release read transaction before prolonged network exchange if materialized within memory cap. Do not reuse FTS or tag postings as a cryptographic set proof.

The protocol identifies differences; fetch missing events via bounded ID REQs and ingest normally; optional upload uses EVENT and respects remote ACK. Absence on a peer is not authorization to delete a local event. Reconcile signed deletion/vanish evidence separately subject to privacy, source policy and NIP semantics; replacement state must not resurrect superseded events on repair. Do not sync restricted data across authorization domains. Cap concurrent sessions, set size, messages, bytes, runtime and retry rate. On disconnect, restart session or resume only if protocol supports it; committed events remain useful.

Acceptance: interoperability with strfry, empty/equal/disjoint/overlapping sets, duplicate timestamps, malformed frames, deleted and replaced events, interrupted transfer, connection limits and private-event exclusion. Measure bytes vs full replay for 0%, 1%, 10% and 100% differences. Use public NIP-77 implementation as protocol reference, not invented message formats.

## 10. Search and projections

Audit existing FTS5 triggers and query planner first. Guarantee insert, replacement, deletion, expiration and eviction consistency; rebuild FTS from canonical storage. NIP-50 search is bounded by input length/token count, result count, execution budget and standard filter restrictions. Bind FTS input, handle syntax errors, define supported query syntax explicitly. Do not silently broaden requests. Only advertise NIP-50 when behavior is tested. BM25 and profile ranking are optional explicit discovery behavior; preserve ordinary historical ordering for non-search filters. Benchmark FTS+author/kind/time/tag combinations and cold cache.

Start with NIP-65 index and kind-3 follow edges only; add replies/reactions if real client or policy caller exists. Existing tag index remains the default relationship lookup. Example incremental projection:

```sql
CREATE TABLE follow_edge (
 follower BLOB NOT NULL CHECK(length(follower)=32),
 followed BLOB NOT NULL CHECK(length(followed)=32),
 source_id BLOB NOT NULL CHECK(length(source_id)=32),
 PRIMARY KEY(follower,followed)
) WITHOUT ROWID;
CREATE INDEX follow_reverse ON follow_edge(followed,follower);
```

Apply replacement of a winning kind-3 event atomically (remove old edges, insert new). Use existing replacement tie rules. Invalid tags do not become edges. Remove projections on deletion, expiration and eviction according to canonical visibility. Rebuild using current canonical winners; compare rebuilt version to incremental results. If asynchronous, use transactional mutation log and durable checkpoints; expose lag and do not use stale projections for strict authorization. NIP-10 and NIP-22 thread semantics require correct marked tags/parent/root distinctions; do not treat every e tag as reply. Zap metrics are not proof of payment without validation. Expose ranking via optional documented APIs only, not fake NIP-01 behavior.

## 11. Policy and retention

Use existing NIP hooks and a compact native policy configuration: connection, pre-validation, event admission and query visibility. Policies distinguish client writes, public upstream cache, sync and imports. Resource limits apply even to allowlisted users unless explicitly configured. Support IP/pubkey token buckets, connection quotas, proof-of-work, kind allow/deny and trust seeds. Pubkey quotas apply after authenticated or verified identity; unsigned claims cannot consume another author's quota. External policy hooks, if added, run with timeouts and documented fail behavior, never hold writer locks. No private content in public search, COUNT, Negentropy, projections, metrics or acquisition. Preserve NIP-17 recipient checks and NIP-70 protected-event semantics; default reject public acquisition of restricted kinds or policies not understood.

Distinguish durable client/archival events from evictable cache. Track retention class locally; acquiring a duplicate must never downgrade a durable event. Evict cache by age/recency and byte budget in small transactions; preserve suppression evidence required by deletion and replacement policies, without retaining deleted payload. Expiration is not deletion request. Never evict acknowledged durable objects silently under cache pressure; reject new writes if configured durable capacity is exhausted. Account for DB, WAL and temporary files, reserve disk headroom. SQLite deletes do not guarantee physical file shrink; schedule checkpoint/maintenance safely; test disk full and long readers. Backup using SQLite online backup APIs or equivalent consistent mechanism including relevant metadata; verify restore.

## 12. Configuration and operations

Retain existing flat `nostrogotho.conf` syntax unless a separately justified migration is approved. Proposed keys below are not implemented claims. Unknown keys fail startup; document supported types/ranges. Secrets are never placed in exported config or logs.

| Proposed key | Initial default | Purpose |
|---|---|---|
| db_sync | full (existing) | durability |
| acquire_enabled | false | opt-in network acquisition |
| acquire_discovery | false | allow learned public endpoints |
| acquire_max_connections | 32 | outbound socket bound |
| acquire_max_interests | 1024 | logical upstream demand bound |
| acquire_history_wait_ms | 0 | cache-first EOSE default |
| acquire_idle_grace_ms | 5000 | release unused interests |
| acquire_max_relays_per_author | 3 | routing budget |
| acquire_cache_max_bytes | 1073741824 | cache quota (not whole DB) |
| sync_enabled | false | NIP-77 opt-in |
| sync_max_sessions | 4 | bounded concurrent sync |
| metrics_enabled | false | opt-in metrics on restricted endpoint |

All new defaults are proposed starting points; benchmark resource use on Raspberry Pi and VPS and tune. Add config only with actual functionality. Profiles personal/public/community/proxy/archive/search are documented presets, not separate binaries. Provide Linux build and container deployment, reverse-proxy WSS guidance, health/readiness, safe backup/restore, import/export and graceful shutdown (stop intake, drain or explicitly fail jobs, commit writer, close sessions). Admin interface initially CLI/local; NIP-86 optional with authentication, authorization and audit; dashboard later. No mandatory payments.

Metrics: per-message counts/rejections, commit batches/latency, query p50/p95/p99, EOSE latency, active subscriptions, queue bytes, acquisition hit/partial/miss counts, upstream sessions/reconnects, dedup, coverage age, sync bytes/repair, projection lag, cache eviction and disk/WAL. Avoid pubkeys, raw filter content, IDs, IPs or unbounded URL labels in exported telemetry. Collect aggregate filter shapes, author count, historical limit and subscription lifetime to guide future DSHT.

## 13. Test and benchmark specification

Pin source commit, compiler, SQLite build options, CPU/RAM/disk, relay versions/config, durability and dataset seed. Run existing test suite first; use ASan/UBSan and separate TSan where supported. Build a local mock relay with scripted EOSE, disconnect, backdated events, duplicate events and malformed responses. Integration clients use unchanged NIP-01 messages. No public relay dependency in CI.

| ID | Acceptance criterion |
|---|---|
| T01 | Feature-off behavior matches baseline REQ/EVENT/CLOSE/AUTH/COUNT and supported NIPs |
| T02 | Invalid ID/signature or denied event never stored, projected or dispatched |
| T03 | Kill before/after commit; successful full-durability ACK implies event surviving process restart (power-loss claims separately tested) |
| T04 | Three upstreams deliver same event; exactly one event row, valid provenance, no duplicate insertion dispatch |
| T05 | Concurrent history and commits; no missed eligible events at EOSE boundary, correct per-filter limits |
| T06 | CLOSE/reused subid/disconnect suppress stale results and release upstream refs |
| T07 | 100 identical public interests use one upstream interest per source/phase; individual histories correct |
| T08 | Source down or slow; local history remains available; deadlines and queue budgets respected |
| T09 | Private or restricted events not leaked through query, search, sync, count, projections or acquisition |
| T10 | NIP-65 replaceable relay list changes routing; malicious URL blocked including DNS rebinding case |
| T11 | NIP-77 interop and set repair; deletion/replacement state not resurrected |
| T12 | FTS and projections match canonical data after replacement, deletion, expiry, eviction and rebuild |
| T13 | Cache budget never evicts durable data; disk-full fails cleanly; backup restore works |
| T14 | Migration from old schema preserves events and indexes; interrupted migration rolls back |
| T15 | Slow clients and adversarial filters cannot grow unbounded queues or starve normal work |
| T16 | Graceful shutdown and restart release sockets, recover committed metadata and preserve durability |

Benchmark 100k, 1M and 10M events; warm and cold cache; 1/4/16/64 active workers/clients as appropriate, then connection scale test. Use signed deterministic synthetic events plus legally reusable public corpus with documented distribution. Replay profile opens, 50/250/1000-author feeds, thread replies, notifications, ID lookups, hashtag queries, search and live publish. Include realistic skew and overlapping interests. Compare standalone baseline and strfry, nostr-rs-relay, Wisp and Khatru where supported; report unsupported workloads, failed requests, durability and p99, not only averages. Run mixed reads/writes and reconnect bursts. Measure acquisition network bytes with/without sharing.

Proposed stretch targets (not measured): 5k durable events/s, warm indexed p95 <5ms, bounded FTS p95 <25ms, 50k concurrent sockets, idle RSS <50MB, 10M+ event corpus. Establish reference hardware and exact query sizes before turning them into release SLOs. Required gates: zero correctness failures, bounded resources, no unexplained regression against baseline, measured improvement for each optimization. Use repeated trials and report median/range. Never sacrifice commit durability or access controls for throughput.

## 14. Delivery plan and patch boundaries

| Milestone | Dependencies | Deliverable / release gate |
|---|---|---|
| M0 Baseline | none | pin commit; clean build; source audit; workload harness; baseline report |
| M1 Hardening | M0 | fix demonstrated defects; resource bounds; metrics; backup/restore; T01–03,T13–16 as applicable |
| M2 Relay pool | M1 | outbound configured WS/WSS, source migration, unified ingestion; T04,T08,T09,T14 |
| M3 Negentropy | M2 | standard NIP-77 sync, strfry interoperability, repair benchmark; T11 |
| M4 Acquisition | M2 | cache-first author/ID queries, historical/live lifecycle, bounded demand; T05–06,T08–09 |
| M5 Discovery and sharing | M4 | NIP-65 learned routing, exact interest reuse, coverage; T07,T10 |
| M6 Search and trust | M1 | FTS audit, graph only for real callers, configurable trust; T12,T15 |
| M7 Operator release | M1–M6 | presets, docs, deployment, full workload comparison, failure tests |

M3 and M4 can proceed independently after M2; M6 can proceed after M1. Each milestone may be split into small commits. Introduce schema with first caller, then feature, then tests/benchmark evidence. No speculative module tree. Estimates from discussion (rough): M0–M1 1–2 weeks, M2–M3 2–3 weeks, M4–M5 2–3 weeks, M6 1–2 weeks, M7 1–2 weeks; revise after source audit.

### First implementation PR

1. Pin `usockets` commit; execute documented build and validation commands; reconcile README against actual storage, NIP support and threading.
2. Instrument existing REQ/EVENT/CLOSE paths with aggregate counters and timing; no new service or schema.
3. Add reproducible baseline workload and tests for history/live handoff, durable ACK and slow-client bounds.
4. Fix only demonstrated defects in separate patches. Publish baseline metrics and choose the smallest outbound transport extension for M2.

## 15. Transition to Chord DSHT (future gate)

After M7, introduce DSHT as a new acquisition/placement provider, using the same admitted event model, query coordinator, reader/writer API and reconciliation lifecycle. No code for it is required now. Canonical placement remains preferred storage responsibility based on full raw 32-byte author pubkey, `successor(pubkey)`, with overlapping replica convergence rather than exclusive ownership. Local `seq` and SQLite files remain implementation details; event IDs never change. Range sync requires explicit author interval semantics beyond ordinary NIP-77 filter selection where necessary. Membership admission, Sybil resistance, replica failure domains, suppression-state repair and conservative retirement must be specified before multi-operator deployment.

Go/no-go evidence: working standalone proxy, NIP-77 interoperability, fair bounded acquisition, coverage semantics, tested deletion/visibility, reproducible workload distribution, subscription overlap/fanout measurements, and operational recovery. Use measurements to decide whether global ID directories, secondary indexes, local multi-file shards or Coral-style caching are actually needed. Do not create stub distributed components now.

## 16. References and verification sources

- Existing architecture: `ARCHITECTURE.md`, revision 2026-11-21.
- Baseline repository: https://github.com/Named666/nostrogotho/tree/usockets ; pin exact commit at M0.
- Nostr protocol: https://github.com/nostr-protocol/nips (NIP-01, 09, 11, 13, 17, 22, 40, 42, 45, 50, 62, 65, 66, 70, 77, 86). Pin individual NIP revisions at implementation; advertise only tested features.
- Negentropy: https://github.com/hoytech/negentropy ; strfry: https://github.com/hoytech/strfry
- Primal: https://github.com/PrimalHQ/primal-server
- Relay comparisons: https://github.com/scsibug/nostr-rs-relay ; https://github.com/fiatjaf/khatru ; https://github.com/bitvora/haven ; https://github.com/bitvora/wot-relay ; https://github.com/nostr-wine/filter-relay
- Comparative harness candidate: https://github.com/privkeyio/nostr-bench ; validate supported versions and workload fairness before using results.

**Definition of done:** a standard Nostr client gains useful, secure local search and optional shared acquisition from one self-contained relay, with robust synchronization and operations, without requiring DSHT or a second service.
