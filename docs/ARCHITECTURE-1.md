# Zion — Unified Nostr Relay, Cache, Discovery and Distributed Database

**Status:** Design proposal (2026-11-18). Phases A-D are built (as-built map: docs/ARCHITECTURE.md); Phase E, the NIP-DSHT Chord/DSHT federation (docs/CHORD-DSHT.html), is not. Its keyspace and ring (src/util/ring.c) are in use: since t98u the ring of relays that name a NIP-11 key, with latency rings, decides which upstreams are asked for each author (docs/ARCHITECTURE.md 9.1)
**Target:** `Named666/zionrelay`, branch `usockets`
**Protocol proposal:** NIP-DSHT (proposed, not an accepted NIP)
**Implementation:** C99, uSockets, existing SQLite backend and NIP plugins
**Last reviewed:** 2026-11-18

The current storage ring configuration and placement rules are documented in
[Zion storage peers](DSHT-STORAGE.md). The group and prefix placement designs
below are historical proposals.

> Architectural intent, not a claim of implementation or universal Nostr completeness.
> The ordinary NIP-01 interface is the primary client contract. Network-wide indexing,
> DSHT ownership, distributed replication, and remote object-VFS remain future work.

## 0. Executive decision

**One program, one event-ingestion pipeline, one logical event model, many optional capabilities.**

Do **not** make relay, catcher/fetcher, cache, indexer and discovery relay separate products.
A Zion process starts as a conventional Nostr relay. When configured to do so,
that same process also acquires events from external relays, keeps source/provenance
metadata, maintains local indexes and materialized social views, and serves standard
NIP-01 requests from its local database. A collection of instances can later share
sharded storage, query indexes, replicas and content via NIP-DSHT. In the
distributed profile, signed Nostr control events advertise a Chord-ring node
topology, and admitted stable nodes acquire key ranges from their successors.

The internal concerns remain separate modules with bounded queues and explicit
threading contracts; they are not independently required deployments.

**Key constraint:** Nostr is not a globally complete or authoritative database. A valid
Nostr signature authenticates an event, not a claim that all relevant events have been
seen. An external relay may omit, delete, withhold or never receive an event. Zion
can provide coherent reads over its declared acquisition and replication coverage; it
cannot truthfully promise complete access to every event on arbitrary Nostr relays.

## 1. Evidence: what Primal does and what it teaches us

Research refers to `PrimalHQ/primal-server` on `main`, as inspected 2026-11-17.
The repository describes an OCaml 5/Eio implementation (earlier Julia/Rust was
retired in October 2026). It self-hosts on PostgreSQL 16 and typically runs:

1. **Fetcher:** maintains WebSocket connections to a configured/learned set of Nostr
   relays, subscribes to events, verifies IDs/signatures, performs a rolling in-memory
   event-ID dedupe and emits a firehose. Relay URLs are gathered from files and a
   `fetcher_relays` database table populated by imported relay metadata.
2. **Importer:** consumes the firehose, durably deduplicates by unique event ID,
   persists events and updates projections for profiles, follow graph, replies,
   reactions, zaps, deleted/replaceable events, notifications and relay lists.
3. **API:** serves cached event retrieval and rich feeds/threads/profiles over a
   WebSocket API. Certain anonymous and viewer-independent responses have a short
   TTL cache with single-flight suppression of concurrent identical computations.
4. **Jobs:** processes derived-table coverage windows, graph-based TrustRank and
   periodically precomputed trending/explore feeds, among other work.

Source files:
- https://github.com/PrimalHQ/primal-server/blob/main/README.md
- https://github.com/PrimalHQ/primal-server/blob/main/fetcher/README.md
- https://github.com/PrimalHQ/primal-server/blob/main/importer/README.md
- https://github.com/PrimalHQ/primal-server/blob/main/api/README.md
- https://github.com/PrimalHQ/primal-server/blob/main/jobs/README.md
- https://github.com/PrimalHQ/primal-server/blob/main/api/lib/anon_cache.ml
- https://github.com/PrimalHQ/primal-server/blob/main/fetcher/lib/relay_conn.ml
- https://github.com/PrimalHQ/primal-server/blob/main/importer/lib/dag_index.ml

### Adopt

- Continuous upstream acquisition and relay-list discovery.
- Cheap rolling dedupe **plus** durable unique-event-ID admission.
- Incremental, replayable materialized projections instead of expensive query-time joins.
- Precomputed hot global feeds, with explicit scoring policies and projection watermarks.
- Query-result caching, canonical cache keys and single-flight coalescing.
- Per-upstream resume/catch-up state; bounded reconnect/backoff and telemetry.
- Separately tracked index coverage, repair and rebuild.
- Fine-grained application-specific scoring as *optional derived views*, not a
  universal definition of Nostr relevance or validity.

### Do not copy

- **A separate proprietary client cache API as the primary interface.** Primal's
  documented public plain-REQ handling is limited; ordinary `authors` and `kinds`
  filters are rejected. Zion must keep full standard NIP-01 REQ/EOSE/live
  behavior as the baseline and expose richer queries only as optional extensions.
- **A central PostgreSQL dependency** for all modes. Zion already has a strong
  SQLite single-writer baseline and should retain zero-external-service self-hosting.
- **One connection to every discovered relay by default.** Prefer bounded interest,
  source quality, relay cost, and subscription priority. Full firehose mode is opt-in.
- **A lossy in-memory firehose as the only delivery path.** Primal's fetcher docs
  explicitly describe a bounded per-subscriber queue that drops events when full.
  Within Zion, durable ingest and projection outbox must bridge failures.
- **Timestamp-only incremental cursors as proof of completeness.** Per-relay resume
  and overlaps are helpful, but cannot prove that an upstream didn't omit older
  events. Use NIP-77 when available and idempotent backfill otherwise.
- **Implicitly trusting remote DB rows.** Primal's peer-import path documents skips
  of signature verification for synchronized rows. A permissionless NIP-DSHT node
  MUST validate imported event authenticity and authenticated replication records.
- **A fixed TrustRank/moderation policy as a storage rule.** Trust scoring is one
  configurable presentation/index projection, not an admission or consensus fact.

## 2. First principles: three independent truths

1. A valid Nostr event has a cryptographically determined ID and author signature.
   Many unrelated relays may possess the same event; there is no intrinsic canonical
   physical relay or universal guarantee it was published to any particular relay.
2. A local persisted event is inexpensive to query with suitable B-tree/FTS/inverted
   indexes. Finding missing remote events requires discovery, polling or synchronization.
3. Distribution moves capacity and failure boundaries: it does **not** eliminate
   membership, replica-freshness, partial-result, or network-partition problems.

Consequently, distinguish:

- **Event authenticity:** Nostr ID/signature checks.
- **Source provenance:** which external relay or cluster peer supplied an event.
- **Acquisition coverage:** which relay/filter/time windows have been queried or reconciled.
- **Network authority:** which *Zion-managed* virtual shard may accept
  durable writes under a particular ownership epoch.

An externally cached Nostr event may be authentic without being exclusively
'owned' by the caching node. Author-keyed ownership only defines where the
NIP-DSHT network stores its own logical record; it does not control where an
independent Nostr client publishes or where an unrelated relay holds copies.

## 3. Product objective and operating modes

### Objective

A developer can launch one Zion binary and obtain a standards-compliant
relay, local event database, optional network event acquisition, discovery, indexed
feeds and a serviceable admin API. Adding nodes must not change ordinary client
protocols; it must increase storage/replica capacity and query reach.

### Modes (feature flags of the same program)

| Mode | Function | Persistent event storage required? |
| --- | --- | --- |
| `relay` (default) | NIP-01 relay and local indexes | Yes |
| `relay+acquire` | Relay + scheduled upstream subscriptions/backfill | Yes |
| `relay+social` | Acquire + graph, discovery, ranking projections | Yes |
| `router` | NIP-DSHT gateway/query coordinator | No |
| `cache` | Bounded disposable response/object cache | No durable event store |
| `shard` | Host assigned authoritative event/index shards | Yes |
| `replica` | Replicated shard store | Yes |

Modes are composable, not separate releases. `router` and `cache` are allowed to
run without `.db` files. A node may have zero, one or many SQLite databases;
one SQLite database may contain multiple whole virtual shards.

`full_firehose`, `discovery_only`, and `targeted_acquisition` are acquisition
*policies*, not incompatible server types.

## 4. Logical data and query model

### 4.1 Event record

Canonical Nostr event fields: `id`, `pubkey`, `created_at`, `kind`, `tags`, `content`, `sig`.
The unique event ID is the identity of the immutable event. Implementations
must preserve NIP-01 replaceable/addressable/deletion semantics and have a
consistent way to surface the effective current view versus retained history.

### 4.2 Acquisition metadata (separate from signed event)

These are *proposed* local schema concepts, not mandatory SQL table names:

```sql
-- id/pubkey columns are 32-byte BLOBs; relay_id is local and opaque.
relay_source(relay_id PRIMARY KEY, canonical_url UNIQUE,
             advertised_nips, health, failures, last_connected_at,
             first_seen_at, last_seen_at, cost_class, source_policy);

-- Evidence is source-specific: NIP-65, NIP-02 legacy hint,
-- NIP-66 monitor, direct observation, operator configuration.
author_relay(pubkey, relay_id, direction, evidence_kind,
             evidence_event_id, observed_at, expires_at,
             PRIMARY KEY(pubkey, relay_id, direction, evidence_kind));

event_source(event_id, relay_id, first_seen_at, last_seen_at,
             PRIMARY KEY(event_id, relay_id));

fetch_cursor(relay_id, stream_id, query_fingerprint, since_checkpoint,
             last_eose_at, last_success_at, last_error, reconcile_state,
             PRIMARY KEY(relay_id, stream_id));

-- (acquisition_job was proposed here; never used, dropped in acq schema v6, t98u.)

-- Materialization changes and progress are local durable metadata.
projection_outbox(seq PRIMARY KEY, event_id, operation, committed_at);
projection_checkpoint(projection, partition_id, applied_seq,
                      PRIMARY KEY(projection, partition_id));
```

Avoid building a global index that replicates every full event payload.
Indexes should store compact references/projections plus validity metadata;
event payloads stay in authoritative storage and optional bounded caches.

### 4.3 Essential index families

| Access path | Logical key | Typical query |
| --- | --- | --- |
| Event directory | `event_id` | `ids` |
| Author history | raw 32-byte pubkey, kind, time | `authors`, profiles |
| Global chronology | kind, time bucket, time, ID | latest posts |
| Tags | tag name/value, time, event ID | `#e`, `#p`, `#t`, etc. |
| Graph | `(follower, followed)` and reverse | social feed and follower counts |
| Relationships | referenced ID/pubkey, time | replies, reposts, mentions |
| Relay whereabouts | pubkey + relay evidence | choose upstream fetch targets |
| Full text | searchable event content | NIP-50 search |
| Engagement | policy + time window + score | trending/top-K |

**Priority:** reuse existing `src/storage/storage_query.c`, SQLite query indexes,
`src/memidx.*` and FTS5. Current `memidx` is a derived in-memory tag posting
index with snapshot/replay and exact JSON recheck; preserve those correctness
properties. Add relationships and acquisition/discovery tables incrementally.

## 5. Single ingestion pipeline — the architecture's center

Every accepted event, regardless of entrance, enters the **same canonical
validation, admission, persistence, projection and delivery path**.

```text
Client EVENT ----+            +--> SQLite authoritative event + outbox
External relay --+--> INGEST --+--> local index/projection workers
NIP-DSHT replica -+            +--> subscriptions / fanout
Backfill/NIP-77 -+            +--> relay-source and coverage metadata
```

Proposed logical input API (not a final C ABI):

```c
ng_ingest_result_t ng_ingest_event(
    ng_ingest_source_t source,
    const ng_event_view_t *event,
    ng_ingest_policy_t policy);
```

Stages:

1. Bound raw message length, parse event, reject malformed/unsupported data.
2. Run cheap bounded in-memory ID lookup to avoid redundant expensive work;
   never treat a probable membership result as durable proof of existence.
3. Verify event ID and BIP-340 signature on all untrusted sources.
4. Load admission policy for direct client publish vs external caching vs
   trusted-internal replication. Keep source policy separate from authenticity.
5. Route to appropriate local shard/primary. Apply event-ID uniqueness,
   replaceable/addressable rules, tombstones and expiration transactionally.
6. Commit event **and a durable outbox record** before acknowledging a direct
   client write under the declared durability policy.
7. Record source provenance even if event payload was already present. Source
   observations may be batched/coalesced, but must never create duplicate events.
8. Let projection workers replay outbox sequences idempotently; refresh graph,
   relay lists, relationship indexes, ranking counters and query caches.
9. Fan out matching live subscriptions after commit. For remote publish to
   external relays, track downstream acknowledgments separately from local `OK`.

**Do not route imported events through a second incompatible storage path.**
A background fetcher is a producer, not an alternate relay implementation.

### 5.1 Upstream acquisition policy

- Seed relay list: operator configuration + optional recommended public relays.
- Enrich from accepted NIP-65 kind-10002 relay lists (read/write directions),
  legacy kind-3 hints, and NIP-66 relay-monitor evidence.
- Track *observed event sources* separately from a user's declared relay list.
- Normalize URLs; obey relay capabilities/rate limits, health and cost.
- Acquire by interests: local subscriptions, followed authors, requested IDs,
  recent/high-value time windows. Broad all-relay acquisition is opt-in.
- Maintain reconnect backoff, overlap cursors, periodic backfill, and NIP-77
  Negentropy reconciliation when supported by the upstream.
- An upstream `EOSE` says a request's historical phase ended **on that relay**;
  it is not a completeness certificate for the Nostr network.
- Bounds: connection budget, fanout, outstanding requests, bytes/s, queue depth,
  disk quota, per-host concurrency, and retry budget.

### 5.2 Lazy miss resolution

If a query is not satisfiable from the local covered data:

1. Check cached full event and local index candidates.
2. Resolve Zion shard/index owners and eligible replicas, if clustered.
3. Resolve NIP-65/observed external relay providers for relevant authors/IDs.
4. Enqueue bounded upstream retrieval. Deduplicate concurrent identical fetches.
5. Store verified returned events through the **same** ingestion path.
6. Return results under a declared query scope; optionally continue enrichment
   asynchronously. Never claim global completeness from an empty response.

A strict local-only REQ can finish quickly and legitimately send EOSE for the
local historical snapshot. Any optional aggregated/upstream mode must explicitly
define its scope, deadline and partial-result behavior. Ordinary NIP-01 clients
must not be forced to parse proprietary result envelopes.

## 6. Query and response cache

Three distinct but integrated cache layers:

1. **Raw event cache:** persisted verified Nostr events, keyed by 32-byte ID.
2. **Index/view cache:** durable or rebuildable relationship, temporal, tag,
   statistics and ranking projections.
3. **Response cache:** short-TTL hot query results, keyed by canonicalized
   filter set + query scope + ranking policy + authorization/mute context +
   projection generation. No cross-user cache leakage.

Response-cache entries for anonymous/public views can be shared; personalized
views require viewer-aware keys. Single-flight requests avoid thundering herds.
Invalidate/generate version keys when relevant projections change. Responses
must still honor deleted/expired/replaced state when materialized from caches.

### 6.1 Standard Nostr query path

`REQ` -> normalize OR-of-filters -> choose cheapest index -> read local
candidate streams -> optionally ask assigned remote partitions -> merge by
`created_at DESC, id ASC` -> dedupe -> verify exact filter -> enforce per-filter
limit and Nostr semantics -> deliver -> EOSE for the declared historical scope.

Do not reinterpret NIP-50 relevance ranking as chronological ordering. Use
separate, explicitly named ranking APIs/policies rather than claiming reactions
are universal upvotes. Support NIP-45 COUNT semantics independently.

### 6.2 Materialized social queries

The first high-value projections:

- Latest metadata for `kind:0`, follow lists `kind:3`, and NIP-65 relay lists
  `kind:10002` (respect replacement tie-breaking).
- Follow and reverse-follow adjacency; optional cached follower counts.
- Replies/roots/reposts/reactions, with reversible effects of deletions.
- Trending/top-K for explicit windows using a documented deterministic
  policy. A default policy may count unique positive reactors and engagement,
  but must not silently equate all kind-7 reactions with an upvote.
- Profile and thread assembly from indexed event references.

Projection processing must be replayable and idempotent. Every projection
advertises an applied sequence/watermark, with repair after crash or lag.

## 7. Distributed scaling: NIP-DSHT, after local integration works

The local event store becomes a partition under a **virtual shard router**.
A physical SQLite file stays wholly local to one writer; it may hold multiple
logical shards. Oversized shards split and move between nodes. Gateways keep
standard NIP-01 client behavior regardless of actual storage placement.

### 7.1 Distinguish two discovery problems

**External Nostr relay discovery:** `pubkey -> relay URLs`, learned from
NIP-65/other evidence. This assists acquisition from arbitrary relays.
These relays are *not* necessarily part of NIP-DSHT and are not shard owners.

**NIP-DSHT network discovery:** `(database_id, namespace, shard_id/object hash)
-> candidate providers, epochs, replica progress` using Coral-inspired DSHT.
DSHT returns provider hints, not authority, membership, or data integrity proof.

Do not combine those two lookup domains or mistake 'relay X served this author's
event' for 'relay X is the primary owner for the author's shard'.

### 7.2 Chord ring: deterministic ownership candidates

**Status: proposed NIP-DSHT extension; not implemented.** A participating node
has a Nostr-compatible x-only Schnorr public key (`node_pubkey`, 32 bytes; its
npub), and its ring position is that public key itself:

```text
ring position = node_pubkey[32]      (the npub decoded to its 32 bytes, or 64 hex)
```

It is not hashed: an npub is already 256 bits (32 bytes) (XΞS t101u, t102u: "Ring
position is the npub because it is 256 bits (32 bytes) and does NOT need to be
hashed."). A relay's key is its NIP-11 `self`, else `pubkey`. This branch reads
those two fields only (src/core/acquire.c); it does not read an `owner` field.
A relay with no valid hex public key or npub is not a ring member. The earlier
hashed, database-specific node token,
`SHA256(ASCII("nip666:node:v1") || database_id[32] || node_pubkey[32])`, is
replaced. Author events are routed on the raw 32-byte author public key, without
rehashing that author key, so an author lookup compares the author key with relay
positions directly. Every ring
coordinate is compared as an unsigned, big-endian 256-bit integer. All
identifiers must be scoped to the same `database_id` and routing-map epoch.

Within a ring of eligible owner positions (node public keys), the **candidate** for key `k` is its
clockwise successor. For node `N`, the interval is `(pred(N), N]` (wraparound
is allowed). A joining `N` gets `(pred(N), N]` from its **immediate successor**
`S`, not an arbitrary nearby node. `S` retains `(N, S]`. Stable sorted position
order makes lookup deterministic; predecessor/successor/finger pointers can
be learned from signed node announcements and refined by Chord stabilization.

Chord topology is a routing and *candidate* ownership function, not proof of
write authority. Until certified, `N` is a non-writing candidate and `S`
continues to own the unsplit interval. A new ring-map version is committed
only after handoff safety checks. An unreachable node is not automatically
removed from the certified topology.

Initial implementation: one position (its public key) per admitted storage node.
The earlier optional **capacity-weighted virtual nodes** (several positions per
machine, derived by hashing) conflict with positions being public keys and are
withdrawn (XΞS t101u).
Never put a position on a node that cannot meet the shard's minimum capacity or
availability policy. In a permissionless network, cheap key generation allows
position grinding (choosing a key that sits next to a target); stability probes
alone do not give Sybil resistance.

Additional query namespaces (event ID, temporal buckets, tag values,
relationships, rankings) use separate logical shard maps and may reuse this
Chord topology with namespace-specific keys. A join of one author partition
must not imply moving all global indexes or dropping their references.

#### Deterministic toy vector (8-bit demonstration only)

```text
Nodes: A=0x20, B=0x90, C=0xE0
New position: X=0x60
Before: B owns (0x20, 0x90]
After:  X owns (0x20, 0x60]; B owns (0x60, 0x90]
Key 0x20 -> A; 0x21 -> X; 0x60 -> X; 0x61 -> B; 0x90 -> B
```

Actual implementations MUST perform this logic in the 256-bit address space.

### 7.3 Nostr-signed DSHT signaling (one overlay, not two competing networks)

Nostr events are the **control-plane envelope** for node discovery and
ownership changes. Chord supplies deterministic routing; the Coral-inspired
*sloppy* provider directory is implemented as expiring multi-provider records
placed at a key's successor and several successors, with optional nearby caches.
There is no need for a separate, incompatible protocol-level notion of an
indexer, catcher, cache node, and relay.

Recommended categories of control events (kind numbers are **candidate
allocations only**, not registered or standardized; check the Nostr kind
registry before freezing NIP-DSHT):

| Candidate kind | NIP-01 class | Use | Persistence rule |
| --- | --- | --- | --- |
| `36666` | Addressable | Current node endpoint/capability advertisement and provider record (`d` identifies record) | Latest signed state; expiring |
| `26666` | Ephemeral | Heartbeats, lookup hints, liveness probes, transfer progress | Disposable; not a log |
| `6666` | Regular | Durable join proposals, ownership votes/certificates, split/activation records | Append-only audit history |

Every such event MUST contain an explicit NIP-DSHT protocol version and database
identifier, and use authenticated node identities. Control events SHOULD be
sent directly to concerned neighbors and quorum members, and MAY be mirrored
to configured Nostr bootstrap relays. Ordinary third-party relays cannot be
relied on to retain, deliver in order, or accept arbitrary control-event kinds.

A typical signed node advertisement has a Nostr `pubkey` equal to the node's
x-only pubkey, a `d` tag scoped to `database_id/node_id`, and JSON `content`
similar to (illustration only; no valid event signature supplied):

```json
{
  "nip": 666,
  "version": 1,
  "type": "node_advertisement",
  "database_id": "<64-hex>",
  "ring_token": "<64-hex: the node's own public key, not hashed>",
  "endpoints": ["wss://node.example.net/peer"],
  "roles": ["gateway", "storage", "index"],
  "capacity_bytes": 10737418240,
  "map_epoch": 18,
  "expires_at": 1795000000
}
```

The `created_at` field and Nostr's replaceable-event rules MUST NOT be used as
an ownership consensus clock. Ordered topology changes require a separate
explicit epoch, a predecessor certificate hash, and quorum-certified votes.
Control events received from any relay MUST be verified and authorized before
altering local shard routing. A control-event anti-entropy/replay mechanism
MUST recover missed or out-of-order control messages after reconnects.

**Transport separation:** Small authenticated signaling events travel through
Nostr WebSockets; shard snapshots, replication streams, and content pieces
travel over authenticated direct peer connections using hash-verified manifests.
Nostr events may carry *references* to immutable manifests, not multi-GB `.db`
payloads.

### 7.4 Admission, membership, and fencing

A node's *health* does not imply its *authorization* to own events. Define a
join state machine:

```text
DISCOVERED -> PROBATION -> ELIGIBLE -> PREPARING -> CATCHING_UP
   -> READY -> ACTIVE -> (DRAINING | FAILED)
```

The operator/coordination profile must specify readiness evidence (continuous
uptime, measured latency, successful challenge/response, disk reserve,
replication capacity, and failure domain). `ELIGIBLE` nodes MAY cache, route,
and serve reads before they own an authoritative shard.

**Required for safe automatic promotion:** a durable, versioned membership
map signed by a coordination quorum. Each transition certificate binds:

```text
database_id, map_epoch, parent_map_hash,
operation, affected_keyspace, affected_range,
old_owner, new_owner, old_owner_epoch, new_owner_epoch,
cutover_commit_sequence, manifest_hash,
quorum_signer_set, quorum_signatures
```

Quorum votes MUST bind the same proposal digest, and an authorized signer MUST
record its vote durably and MUST NOT approve conflicting transitions for the
same epoch. A concrete membership/quorum algorithm, including how reconfiguration
is serialized, is required before claiming split-brain safety. The initial
working profile MAY be a fixed, operator-configured coordination group with
quorum-certified changes; later permissionless profiles need explicit Sybil and
Byzantine-fault handling. For an initial single-node network, a sole owner can
sign genesis transitions but cannot claim fault tolerance.

The old owner MUST NOT be able to acknowledge writes once its epoch is fenced.
If this guarantee depends on a majority replica quorum, an isolated old owner
MUST stop acknowledging writes even if its local SQLite database is writable.
Nostr event signatures establish authenticity, not consensus or fencing.

### 7.5 New-node shard acquisition: normative proposed sequence

1. **Announce:** `N` signs an expiring node/capability event and discovers
   bootstrap peers. `N` is not yet an authoritative owner.
2. **Probe and admit:** peers challenge `N` for identity, reachability and
   capacity. The coordination group certifies its eligibility.
3. **Locate:** obtain the certified ring-map epoch, predecessor `P` and
   successor `S`. Calculate `R=(P,N]` using unsigned 256-bit ordering.
4. **Prepare:** request a *proposed* split from `S` with an operation ID,
   base epoch, target range and resource policy. Reject overlapping or
   conflicting split operations.
5. **Snapshot:** `S` captures a consistent logical snapshot of events,
   tombstones, NIP-01 replacement state and required shard metadata in `R`
   at committed sequence `q0`. Export a new SQLite `.db` if convenient;
   never mutate/ship an active source WAL as if it were a transaction-safe
   cross-machine database. A local whole-database SQLite backup is useful
   for an entire DB, but selecting `R` from a DB that contains several
   shards requires a filtered logical export or shard-specific tables.
6. **Transfer:** produce a canonical signed manifest and SHA-256-addressed
   immutable pieces. `N` downloads, hash-verifies, materializes and opens
   the target DB on a **non-authoritative** connection.
7. **Catch up:** `S` streams **all** committed mutations affecting `R`
   after `q0`, including deletes/replacements/tombstones and outbox records,
   ordered by stable source commit sequence. `N` replays idempotently and
   reports `applied_sequence`. Retransmits and restarts are allowed.
8. **Validate:** compare row counts, event-ID set digests, schema/version,
   committed sequence, shard policy state and applicable source projection
   watermarks. Incomplete data is not eligible for promotion.
9. **Cut over:** briefly barrier writes to `R`, capture `q_cut`, flush all
   mutations through `q_cut`, obtain a quorum-certified **new** owner epoch,
   fence `S` and activate `N`. Gateways still using the old map must retry
   after receiving `STALE_EPOCH`/`NOT_PRIMARY` with the new certificate.
10. **Resume:** `N` serves authoritative reads/writes for `R` under the new
    epoch. `S` redirects relevant writes, holds old data for an agreed
    retention window, and repairs replicas and detached indexes.
11. **Finalize:** certify the new ring map, gossip its signed reference,
    update successor/finger metadata and expire stale DSHT advertisements.
    Remove obsolete copies only when replica durability and rollback
    requirements are satisfied.

An operation MUST be restartable from snapshot or committed-sequence replay.
Before activation, old `S` remains authoritative for `R`. After activation,
only `N` may acknowledge writes for `R`. If no quorum is available, a join
MUST NOT create a competing primary.

### 7.6 Query and subscription consequences

- Any gateway may accept NIP-01 `EVENT`, `REQ`, `COUNT` and `CLOSE`.
- It routes an event by raw author public key to the current *certified* owner
  epoch. Ordinary clients are not exposed to the Chord ring.
- The global temporal/tag/reaction/relationship indexes remain independent
  derived partitions, fed by the authoritative outbox. Migrating `R` MUST
  preserve or replay all pending projection updates exactly once logically.
- During the split, subscriptions MUST follow the old and new owner behind
  an explicit snapshot/live watermark and deduplicate by event ID. EOSE
  MUST not report completion if a necessary historical partition was lost.
- A formerly responsible node MAY keep a disposable event cache, but MUST
  NOT represent that cache as a current authoritative copy.
- No NIP-DSHT node is entitled to declare all independent Nostr relay content
  globally complete. A shard handoff guarantees only records inside the
  NIP-DSHT database's committed acquisition/retention scope.

### 7.7 Ownership and consistency

- Raw author public keys are 32 bytes and serve as author-ring coordinates;
  **node ring positions** are the nodes' own public keys (npubs), not hashed (7.2).
- Event ID, time, kind, tags and graph/ranking indexes are separately partitioned.
- Each managed shard has one authoritative writer and monotonically increasing
  epoch under the declared coordination profile.
- Membership maps and signed control events are durable and replayable;
  a DSHT advertisement alone never elects a leader.
- Replica freshness is expressed by applied sequence, epoch and known snapshot.
- Cross-shard indexes use the durable outbox/replay and explicit freshness bounds.
- External Nostr content acquisition remains best-effort even if an internal
  shard is strongly consistent.

### 7.8 Immutable objects / distributed VFS

Replicate immutable snapshots, segments and content-addressed files as
hash-verified pieces with canonical manifests. Do not implement remote random
writes into live SQLite pages. The existing `src/storage/storage_vfs.c` is a **WAL
coalescing shim**, NOT a distributed object VFS; keep its performance contract
separate from future object/segment transfer code.

For the first distributed milestone, replicate logical committed event/change
records and verified snapshots before implementing generic page-level VFS.

## 8. Module boundaries / smallest useful changes

Preserve `src/relay_core.*`, `src/storage/storage.h`, the SQLite single-writer contract,
`src/storage/storage_query.c`, `src/memidx.*`, `src/ngb_writer.*`, the existing NIP
plugins and `src/storage_vfs.*` WAL optimization.

Add only concrete modules when a working caller exists:

```text
src/
  acquire/           upstream relay sessions, cursors, jobs, reconnect
  discovery/         NIP-65/66 relay metadata, provider selection
  projection/        social-graph/relationship/ranking projections
  cache/             result caching, single-flight, invalidation
  database/          virtual shards, local router (later)
  dht/               Coral-inspired NIP-DSHT providers (later)
  replication/       outbox/segments/epochs (later)
  content/           immutable objects and pieces (later)
```

Modules share a small internal event-ingestion API. Upstream acquisition MUST
use the existing message parser/validation/storage contract; never fork an
independent protocol core. For the initial milestone, schema and acquisition
can be implemented within existing `src/storage_*` and NIP modules without
creating all proposed directories.

## 9. Work plan: minimum viable integrated node first

### Phase A — Baseline and schema (smallest useful patch)

- [ ] Verify current `usockets` build/test status and README against source.
- [ ] Add a schema migration for source/provenance, author-relay, cursor, and
      projection-outbox metadata (names above are proposals).
- [ ] Add tests for migration, duplicate-source observations and crash restart.
- [ ] Define `NG_ACQUIRE` mode (off by default), endpoint and resource budgets.

**Exit:** same old relay behavior by default; database tables survive restart;
no change to published-event ACK durability.

### Phase B — Integrated external relay ingestion

- [ ] Reuse uSockets WebSocket capabilities to connect to a small operator-
      configured relay set; implement upstream REQ/EOSE/CLOSED/reconnect.
- [ ] Verify and insert remote events through the exact existing admission
      pipeline; record source provenance and resume state.
- [ ] Persist bounded backfill jobs and reconcile gaps (NIP-77 later).
- [ ] Exercise overlapping relays, duplicate events, backpressure and crashes.

**Exit:** one process simultaneously acts as traditional relay and network
catcher; events imported from relay A are queryable on its client-facing port;
event IDs do not duplicate across three upstreams.

**Implementation note (Chord-DSHT branch, 2026-11-21): TLS.** The
acquisition client dials wss:// directly (Round D).
- [x] BearSSL 0.6 vendored (MIT, sha256-pinned in thirdparty/VENDOR.md), built
      by nob on Linux (static archive) and by `nob_win.c` for Windows.
- [x] `src/net/acquire_tls.c`: trust anchors parsed once from a PEM CA bundle
      (`acquire_tls_ca_file`, default the system bundle), SNI + host-name
      check, `acquire_tls_insecure` for tests only; a wss:// IP literal is
      refused (BearSSL checks DNS names only). The engine is pumped from the
      uSockets callbacks without blocking (`tls_pump` in acquire.c: records
      straight to the socket, plaintext into the existing handshake/frame
      code; on_writable resumes a blocked record).
- [x] Memory: one BR_SSL_BUFSIZE_MONO buffer per connection, 23,640 bytes per
      open wss:// connection in total, nothing while closed.
- [x] The loopback nginx proxy (docs/ACQUIRE-TLS-PROXY.md) stays as an
      optional route (TLS 1.3-only upstreams, client certificates).
- Client-facing TLS still terminates at a reverse proxy (hard requirement);
  the relay has no server-side TLS. (Superseded 2026-12-06: the relay serves
  wss:// itself, docs/TLS.md.)

### Phase C — Discovery/index integration

- [ ] Index latest kind-10002 (NIP-65) read/write relays, kind-3 follow lists,
      relay health and observed source evidence.
- [ ] Add first-class follow/reply/reaction references and projection checkpoints.
- [ ] Add targeted upstream subscriptions using author interests + relay hints.
- [ ] Preserve existing arbitrary standard NIP-01 REQ semantics.

**Exit:** author relay lookup, follows, replies and latest feeds all work
without separate indexer processes, and all projections are rebuildable.

**Implementation note (Chord-DSHT, Round D): how clients read the
projections.** Clients keep speaking plain NIP-01/NIP-45; there is no custom
verb. What real clients send, and what answers it:

| Need | What clients send | Served by |
|---|---|---|
| author relay lookup | `{"kinds":[10002],"authors":[pk]}` | author index (latest replaceable event, O(1)) |
| follows of pk | `{"kinds":[3],"authors":[pk]}` | author index (O(1)) |
| followers of pk (list) | `{"kinds":[3],"#p":[pk],"limit":n}` | tag index (memidx postings newest first, O(limit) re-reads) |
| follower count | NIP-45 `COUNT {"kinds":[3],"#p":[pk]}` (+ HLL) | **follow_edge** covering index range, no per-request allocation |
| replies / thread | `{"kinds":[1],"#e":[id]}` (+ `#E` NIP-22) | tag index, O(limit) |
| reactions / reposts | `{"kinds":[7],"#e":[id]}`, `{"kinds":[6,16],"#e":[id]}` and their COUNTs | tag index |

Trade-offs: a REQ only needs `limit` newest rows, which the tag index already
streams in O(limit), so answering REQs from projection tables would add a
second code path without a gain (and would need a sort by created_at). COUNT
is different: the generic path re-reads every matching event, O(followers);
follow_edge answers the follower count from one index range (measured 1.9 ms
vs 40 ms for 20k followers, COUNT + HLL). It is used only when the answer is
provably the NIP-01 one: the filter is exactly kinds [3] + one #p value, the
follow cap cannot truncate a stored list (max_event_tags <= 20000), and no
queued projection change touches follow_edge (else the generic path answers,
so read-your-writes holds). event_ref is not used for #e queries: it keeps
the NIP-10/NIP-25 target (last e tag) while NIP-01 `#e` matches any e tag, so
it would change answers; reaction/reply COUNTs keep the generic path. Open:
a count-only memidx shortcut (no re-read) would make those O(postings) too,
at the cost of trusting 64-bit tag-key hashes.

**Implementation note: hinted upstreams (Round D).** With
`acquire_hinted_relays = N` the acquirer adds up to N wss:// upstreams within
`acquire_max_connections`: the relays most authors of interest name as write
relays in NIP-65 (targeted REQs only, only for those authors), retired when
no author names them any more or after 3 failed connects; local names and
private / loopback addresses are refused (SSRF guard). Off by default.

### Phase D — Fast feeds and cache lifecycle

- [x] Add a deterministic named engagement policy and local top-K view.
      `src/storage/storage_rank.c`: policy "reactors" v1 = distinct non-author
      pubkeys with a positive kind-7 ("+", "", a short list of positive
      emoji; "-" and other emoji do not count) or a kind-6/16 repost inside
      the window, target = last e tag (from event_ref); ties created_at DESC,
      id ASC. Names reactors-1h / -24h / -7d, asked for with the NIP-50
      extension word `rank:<name>` in a plain REQ (limit after ranking;
      unknown names and relays without projections ignore it). View = top
      1000 seqs per name, refreshed at most every 60 s by one reader
      (single-flight, partial index event_ref_eng), every candidate
      rechecked against the whole filter by seq (deleted / expired /
      replaced events drop out). tests/test_rank.py.
- [x] Add viewer-safe TTL response caching and single-flight coalescing.
      `src/storage/qcache.c`: the stored-event phase of anonymous REQs (refcounted
      event bodies + the NIP-67 "more" flag) and COUNT / HLL answers, keyed
      by the canonical filter set + mode. Viewer safety: only connections
      without NIP-42 AUTH (every plugin decides alike for them); a reply
      holding an event whose delivery depends on time or group state
      (NIP-40 expiration, NIP-29 h tags / 39000-39003, gift wraps) or a
      withheld row is never cached. Validity: the change generation of the
      filters' kinds (storage_change_gen: TEMP triggers on the writer mark
      kind buckets, published by the WAL hook after the commit) read before
      the query must be unchanged, and the entry younger than
      query_cache_ttl (30 s) - so a hit is exactly the fresh answer
      (deletions, expiry, replacement, new events). Admission: a key's first
      miss only leaves a hash (stats "cold"); its second miss within 2 x TTL
      (or a miss right after its entry went stale) fills, so one-off
      queries pay no capture copies; a repeat whose first reply was over
      1/64 of query_cache_mb is not admitted (stats "big"). Single flight: identical
      concurrent misses under one generation wait for the leader. Bounded by
      query_cache_mb (16; LRU, one entry <= 1/8). tests/test_qcache.py.
      Future: a seq-only (row-id) entry format would let big replies and
      long author lists be cached; not done.
- [x] Add bounded on-demand backfill on cache misses with coverage reporting.
      acquire_fetch_misses (default 1, with acquire = 1): a REQ naming <= 64
      event ids, or <= 64 authors for kinds 0 / 3 / 10002 only, that the
      store lacks asks every open upstream in one REQ "ngf" (ids, and
      authors with kinds [0,3,10002]; up to 100 each; <= 256 waiting; each
      item asked at most once per 10 min; closed at EOSE or after 15 s;
      one REQ of the upstream's subscription budget: its NIP-11 max_subscriptions, else 200; t95u). Fetched
      events take the normal ingestion path and reach the asking client on
      its still-open subscription (plain NIP-01). Coverage: that REQ's EOSE
      carries no NIP-67 "finish" while a fetch is pending (only a local
      snapshot was sent, never a completeness claim), its reply is not
      cached, and the counts are in the shutdown stats (fetch_asked /
      fetch_reqs / fetch_events / fetch_timeouts; live every stats_log_secs
      in one "stats:" log line, off by default). Source outage: a hung or
      vanished upstream never delays the EOSE of the fetching REQ, stored
      reads or cache hits, and with no upstream open a miss is not fetched
      (local "finish"). tests/test_fetch.py.
- [ ] Benchmark warm/cold query latency, ingestion lag, reconnect repair,
      memory and disk on a VPS and Raspberry Pi-class system.

**Exit:** repeated public feed queries avoid redundant computation; source
outage does not block already-cached queries; no false global completeness.

### Phase E — Distribution (only after local proof)

- [~] Add local virtual shards and independent logical index partitions.
      `src/util/ring.c`: 256-bit keyspaces (author = raw pubkey, event = raw id,
      tag = SHA256("nip666:tag:v1" || name || 0x00 || value)), Chord
      successor ownership, node positions = their public keys (7.2), and virtual shards = the 2^bits
      (0..24) top-bit ranges of a keyspace, owned by the successor of their
      last key (whole shards move; a split keeps owners when no token falls
      inside). An author shard is a pubkey range of the existing
      (pubkey, kind, created_at) index: no schema change. tests/test_ring.c.
      Open: event/tag partitions have keys but no partitioned storage yet.
      In use since t98u: the ring of relays that name a NIP-11 key (self, else
      pubkey) at that key itself (not hashed, 7.2), successor-list lookups with latency tiers
      (< 36 / < 72 / < 216 ms / global) pick each author's upstreams
      (docs/ARCHITECTURE.md 9.1, tests/test_acquire_ring.py).
- [~] Add immutable segment format and verified snapshot transfer.
      `src/core/segment.c`: `--segment-export dir --shard B/S` writes one read
      transaction's author shard as SHA-256-named pieces (<= 1 MiB of
      NIP-01 event lines, canonical order pubkey, kind, created_at DESC, id)
      plus a canonical manifest (q0, counts, id_digest = SHA256 of the ids in
      order) named by its own hash; `--segment-verify` checks every piece,
      id, signature, author range, count and the digest; `--segment-import
      dir [--expect hash]` verifies first, then feeds the events through the
      normal ingestion path (deletions / replacements re-derived), so the
      importer's export of the shard has the same id_digest (7.5 step 8).
      tests/test_segment.py. Open: the network transfer channel (pieces
      move as files today) and catch-up streaming after q0 (7.5 step 7).
- [ ] Add multi-provider DSHT discovery + node capability records.
- [ ] Specify ownership membership/quorum profile, safe fencing and replica
      freshness before remote authoritative writes.
- [ ] Add distributed top-K, live subscriptions, EOSE barriers and recovery.

**Exit:** a conventional NIP-01 client can query through any node; shards
reside on other nodes; failover cannot produce two unfenced writers.

## 10. Requirements and tests

### Correctness

- One accepted event ID -> one stored payload; many `event_source` observations.
- Imported events pass ID/signature verification even when trusted relay says
  an event is valid.
- A duplicate from another relay updates provenance, not social counts.
- NIP-01 queries keep OR across filters and AND within each; global limit,
  ordering and EOSE are semantically correct.
- Materialized counters are reversible for valid deletions/replacements and
  rebuildable from committed event history/defined retained inputs.
- `OK` never claims more durability than actually committed.
- A failed/out-of-date projection never silently claims current results.
- A full or overloaded queue cannot silently lose durable direct-client
  writes or acknowledged replication records.
- Cache freshness and incomplete acquisition are not represented as claims
  that every Nostr relay has been searched.

### Measured targets (targets, not established performance)

- **Zero regression:** run the existing test suite and compare throughput,
  connection memory and ACK p95/p99 before and after default-off acquisition.
- **Local read baseline:** record warm query p50/p95/p99 for `ids`, `authors`,
  `kinds`, tags and search at 100k/1M/10M synthetic events; set budgets from
  actual baseline before accepting new complexity.
- **Ingestion loss:** controlled 3-relay test with disconnects, drops and
  restarts must eventually reconcile all *available* test events.
- **Index repair:** kill projector mid-batch and recover exactly the same
  graph and engagement projection as a clean rebuild.
- **Response cache:** demonstrate higher hot-query throughput and bounded
  cache memory, with viewer isolation and correct invalidation.
- **Discovery:** confirm relay recommendations come from explicit signed or
  observed evidence, with expiry and health, not guessed author ownership.
- **Cluster:** later, inject stale DSHT records and split-brain attempts; no
  two nodes may commit as primary under one authorized epoch.

## 11. NIP-DSHT impact (standards boundary)

NIP-DSHT should standardize **node-to-node** interactions once the local
combined product is demonstrated:

- Database/namespace and node identities; signed Nostr node capability events,
  Chord successor/predecessor routing, and coordination-certified membership maps.
- Versioned shard/keyspace IDs, ownership certificates and freshness.
- Provider advertisements with authenticated expiry and provenance.
- Replication records, manifests, hashes, cursor/replay semantics and
  restartable Chord-range shard split/handoff state machines.
- Distributed query/subscription request and failure semantics.
- Conformance profiles and public test vectors.

**Do not** make a particular SQLite schema, C API, Primal-specific cache
funcall, file layout, ranking policy, or upstream acquisition schedule
normative NIP-DSHT behavior. Existing NIPs (01, 11, 45, 50, 65, 66, 77)
remain the primary client/protocol standards where applicable.

The proposed `6666` / `26666` / `36666` control-event kinds are provisional
and MUST be checked and registered/ratified before cross-project deployment.
The previous NIP-DSHT proposal needs detailed framing, canonical serialization,
authentication/membership, error-handling, ownership transitions and test
vectors before declaring a compatible v1. No claim of NIP acceptance is made.

## 12. Non-goals and rejected shortcuts

- A new independent 'catcher server' or 'indexer server' to deploy.
- A PostgreSQL requirement or a wholesale rewrite of the C99 relay.
- Mirroring every external relay or storing every Nostr event everywhere.
- Assuming kind-10002 is always current, exhaustive or truthful.
- Assuming author -> one discoverable physical Nostr relay.
- Treating DSHT search results as primary ownership certificates.
- Assuming EOSE from one or many sources proves global Nostr completeness.
- Remote live SQLite WAL/page writes or global cross-shard ACID.
- Hidden distributed SQL/language dependencies or opaque feed algorithms.

## 13. Research references

Primal code and design:
- https://github.com/PrimalHQ/primal-server
- https://github.com/PrimalHQ/primal-server/blob/main/fetcher/lib/relay_set.ml
- https://github.com/PrimalHQ/primal-server/blob/main/fetcher/lib/dedup.ml
- https://github.com/PrimalHQ/primal-server/blob/main/fetcher/lib/firehose.ml
- https://github.com/PrimalHQ/primal-server/blob/main/importer/lib/cache_storage.ml
- https://github.com/PrimalHQ/primal-server/blob/main/importer/lib/event_syncer.ml
- https://github.com/PrimalHQ/primal-server/blob/main/jobs/lib/trustrank.ml
- https://github.com/PrimalHQ/primal-server/blob/main/api/lib/anon_cache.ml

Zion current surfaces:
- https://github.com/Named666/zion-relay/blob/usockets/src/core/relay_core.c
- https://github.com/Named666/zion-relay/blob/usockets/src/storage/storage.h
- https://github.com/Named666/zion-relay/blob/usockets/src/storage/storage_query.c
- https://github.com/Named666/zion-relay/blob/usockets/src/storage/memidx.h
- https://github.com/Named666/zion-relay/blob/usockets/src/core/ngb_writer.c
- https://github.com/Named666/zion-relay/blob/usockets/src/storage/storage_vfs.h
- https://github.com/Named666/zion-relay/blob/usockets/SCALING.md

Relevant existing NIPs:
- https://nips.nostr.com/01
- https://nips.nostr.com/11
- https://nips.nostr.com/45
- https://nips.nostr.com/50
- https://nips.nostr.com/65
- https://nips.nostr.com/66
- https://nips.nostr.com/77

Additional references (Chord join / Nostr event semantics / SQLite transfer):
- https://pdos.csail.mit.edu/archive/6.824-2007/papers/stoica-chord.pdf
- https://github.com/nostr-protocol/nips/blob/master/01.md
- https://github.com/nostr-protocol/nips/blob/master/77.md
- https://www.sqlite.org/backup.html
- https://www.sqlite.org/sessionintro.html

## 14. Competitive baseline: Primal and strfry (reviewed 2026-11-21)

This section separates *existing, source-confirmed features* from the NIP-DSHT end-state. Do not present unimplemented NIP-DSHT capabilities as existing Zion behavior.

| Dimension | Primal Server (`main`, OCaml 5/Eio) | strfry (`master`, C++20) | Zion (`usockets`, C99) / NIP-DSHT proposal |
|---|---|---|---|
| Primary role | Application cache, social index, discovery and media services | General-purpose high-performance Nostr relay | General-purpose relay plus optional distributed logical database |
| Persistent engine | PostgreSQL | LMDB, packed records and FlatBuffers | SQLite WAL; multiple physical `.db` shards **proposed** |
| Topology | Fetcher, importer, API, jobs, shared database(s) | Independent relays, optionally connected by router streams | One configurable binary per node, Chord-based shard ownership **proposed** |
| Standard NIP-01 REQ | Primal cache API supports only a restricted subset of ordinary filters; author/kind REQs unsupported | General-purpose Nostr filter handling | Existing ordinary REQ; planned distributed planner must preserve compatibility |
| Upstream ingestion | Dedicated relay fetcher, dynamic relay discovery, firehose | Router, stream, download and sync | Unified acquisition path **planned** |
| Social projections | Follow graph, replies, reactions, zaps, notifications, TrustRank, trending and advanced search | Relay-oriented indexes, not Primal-style application projections | Incremental social projections and ranking **planned** |
| Reconciliation | Peer import/backfill, event-ID dedup | NIP-77/Negentropy set reconciliation, cached B-trees per filter | Negentropy-compatible shard verification and repair **planned** |
| Membership/placement | No Chord author-range ownership in documented architecture | No Chord author-range ownership in documented architecture | Nostr-signed discovery, certified ring epochs and author-range ownership **proposed** |
| Join behavior | No automatic Chord database-range split | No automatic Chord database-range split | Successor snapshot + delta replay + fenced cutover **proposed** |
| Queries spanning owners | Application SQL against shared cache DB | Each relay queries its own local DB | Fanout/top-K merge and distributed secondary indexes **planned** |

### 14.1 What to reuse rather than reinvent

**Primal:** separate upstream acquisition from signed event identity; deduplicate on event ID; maintain durable, replayable projections for social graph, mentions, notifications, ranking and search; track materialization coverage/watermarks; support cached feed responses and single-flight refresh. Primal's fetcher explicitly documents that its bounded firehose queues may drop lines under backpressure: Zion's *acknowledged* canonical ingestion and shard handoff must instead use durable log/outbox offsets and replay. Its importer handles deferred references (an interaction may precede the referenced event), reversals, and replaceable state. Its jobs track completed processing windows; use similar recovery semantics without copying its multi-daemon deployment.

**strfry:** use its local-relay architecture as the operational and NIP-01 compatibility baseline: durable OK-after-commit behavior, fast indexed Nostr filters, pausable scans/backpressure, plugins/policy hooks, import/export, router streaming, zero-downtime upgrades, metrics and Negentropy reconciliation. Negentropy can efficiently verify that two replicas have equal event-ID sets for a bounded author interval; it does **not** prove equal tombstones, latest-replaceable state, index projections, or authorized ownership epochs. Those require separate manifest checks and state verification.

**Unique NIP-DSHT work:** deterministic ring membership and primary ownership; capacity-aware physical shard placement; automatic author-range migration between SQLite files; signed membership and epoch fencing; distributed index placement and query coordination; resilient live subscriptions and EOSE across ownership transitions. None of these follows automatically from either relay mirroring or Negentropy.

### 14.2 Key distinction: event replication is not shard ownership

A strfry router can replicate events among independently administered relays, and Primal can import the same events from many sources. Neither operation makes one relay the authoritative owner of a particular author interval. Under NIP-DSHT, `successor(pubkey)` is the *candidate* deterministic primary for a given certified ring epoch; replicas and caches may hold copies, but only the authorized primary may acknowledge authoritative writes under the chosen consistency policy. A signed Nostr node advertisement is evidence of identity and a claim, not itself a membership certificate.

### 14.3 Operational acceptance benchmark

Three local nodes must be able to: (1) admit a new node under a certified epoch; (2) identify the exact `(predecessor, joining_node]` author interval; (3) export a consistent SQLite range snapshot; (4) replay all committed mutations after snapshot sequence; (5) verify signed manifest, event-ID set, tombstones and replaceable state; (6) fence the previous primary and activate the new one; (7) continue NIP-01 publishes, historical REQ/EOSE and live subscriptions through any gateway; (8) survive restarts, duplicate deltas, interrupted transfers and stale-epoch requests. Compare correctness and measured latency against a single-node Zion baseline and strfry's documented relay/sync capabilities; do not invent throughput advantages.

## 15. SQLite author-key layout and physical splitting

**Decision:** use the complete 32-byte Nostr author public key as the *logical* partition key. No extra encoding or hashing of the event author's key is required. The Chord ring position is the relay's own public key (npub), not hashed either: an npub is already 256 bits (32 bytes) (XΞS t101u, t102u; the earlier "may still be independently hashed" is withdrawn). For each admitted event `e`, `owner(e) = successor(e.pubkey)` under a particular certified membership epoch, subject to replica/retention policies. The author key remains immutable and the event ID/signature remain unchanged when the event moves.

### 15.1 Sorting versus indexing versus file partitioning

SQLite does not promise a permanent physical row order merely because a table was inserted in sorted order, or because `CREATE INDEX` exists. A B-tree index ordered by `(pubkey, created_at DESC, id)` makes **logical range scans and export** efficient. The `events` table need not be physically rewritten for each split. `ORDER BY pubkey` affects result ordering, not ownership. `VACUUM` or `WITHOUT ROWID` may change physical organization, but neither replaces a durable shard map or correct migration protocol. Keep the event-ID uniqueness constraint and independent time/kind/tag indexes needed for ordinary NIP-01 queries.

Illustrative schema (adapt to actual existing columns and indexes, avoid duplicate indexes):

```sql
-- BLOB must hold exactly 32 bytes; compare using SQLite's bytewise BLOB order.
CREATE INDEX IF NOT EXISTS idx_events_author_time_id
    ON events(pubkey, created_at DESC, id);

-- Demonstration for a NON-WRAPPING interval (low, high].
SELECT * FROM events
WHERE pubkey > :low32 AND pubkey <= :high32
ORDER BY pubkey, created_at DESC, id;
```

`:low32` and `:high32` are bound 32-byte BLOBs, **not** hex strings or SQLite integers. A wrapping interval `(low, high]` with `low > high` uses `(pubkey > :low32 OR pubkey <= :high32)`. For a full-ring singleton, treat the entire 256-bit keyspace as a special case. Do not convert a 256-bit key to a 64-bit integer or rely on text collation. Prefix filters in NIP-01 are separate from full-key ownership comparisons.

### 15.2 One node, zero or many SQLite files

Maintain a small durable local catalog mapping `database_id`, `shard_id`, `low_exclusive`, `high_inclusive`, `owner_token`, `membership_epoch`, `schema_version`, `path`, `state`, and commit/replay watermark. Each physical file has one declared author range; one node may host many such files, and a routing-only node may host none. The union of active primary ranges must cover the admitted keyspace exactly once, without overlap; replicas are labeled separately. File boundaries may be narrower than a node's entire Chord responsibility and may change independently of ring membership.

For a split, create a new target SQLite database and copy only qualifying canonical events and *their dependent state* under a consistent snapshot. If using `ATTACH ... INSERT INTO target ... SELECT ...`, ensure the snapshot and export are consistent with concurrent writes, and rebuild or transfer dependent tag tables, deletion tombstones, replaceable state, outbox offsets and materialized projections. A raw copy of an active WAL-mode `.db` file is **not** a correct range-filtered transfer. Use SQLite's online backup API for a whole-file snapshot, or an application-controlled transaction/export for a filtered range, plus an ordered durable mutation log.

### 15.3 Query and storage implications

- Author-specific reads can target one primary (or a read replica) per author; multi-author filters target the union of relevant owners and merge/dedupe by event ID.
- Queries such as `latest 100`, kind/time, hashtags, `#p` mentions, search and trending are **not** efficiently solved by author placement alone. Build independently partitioned secondary indexes and/or bounded scatter-gather with correct global ordering and limits; avoid claiming a local top-K is a global top-K.
- `e`/`p` tags refer to events/authors on other shards; materialized social relationships need id-to-owner lookup, event-reference indexes, or asynchronous projections.
- Preserve deletions, expiring events, replaceable/addressable versions and subscription handoff watermarks; copying only surviving event rows can resurrect deleted content or lose newer replaceable state.
- Author-range partitioning gives predictable routing but not even storage or write load: popular authors can be hot. Multiple Chord virtual positions (withdrawn: positions are public keys, 7.2) would redistribute *groups* of authors, not one hot author's events. Separate read replicas and selective derived-index partitioning may be required.
- Scope ownership to a **particular logical database/network**. The system can assert completeness only for events admitted to that database, not all events on unrelated Nostr relays.

## 16. Comparison references and verification

- Primal overview and four-daemon layout: https://github.com/PrimalHQ/primal-server/blob/main/README.md
- Primal fetcher (including lossy firehose backpressure): https://github.com/PrimalHQ/primal-server/blob/main/fetcher/README.md
- Primal importer and derived indexes: https://github.com/PrimalHQ/primal-server/blob/main/importer/README.md
- Primal API and ordinary NIP-01 limitations: https://github.com/PrimalHQ/primal-server/blob/main/api/README.md
- Primal coverage-tracked jobs and TrustRank: https://github.com/PrimalHQ/primal-server/blob/main/jobs/README.md
- strfry README, durable writes, Negentropy and metrics: https://github.com/hoytech/strfry/blob/master/README.md
- strfry storage/query design: https://github.com/hoytech/strfry/blob/master/docs/architecture.md
- strfry router: https://github.com/hoytech/strfry/blob/master/docs/router.md
- strfry Negentropy: https://github.com/hoytech/strfry/blob/master/docs/negentropy.md
- SQLite BLOB comparison and indexes: https://www.sqlite.org/datatype3.html and https://www.sqlite.org/queryplanner.html
- SQLite online backup: https://www.sqlite.org/backup.html

