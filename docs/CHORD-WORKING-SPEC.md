# Chord storage and discovery working spec

Started 2026-12-17 against the local tree based on 7be711b. The tree already
contains uncommitted DSHT, acquisition and storage changes. Preserve them.
The request takes precedence over the supplied “How it works (2)” animation.
Use its draw list to identify active scenes. The DM and service scenes are
unused functions. The animation is reference material, not a test report.

## Decisions and progress

### Production configuration gate

The supplied configuration has WoT on, three backups, no pinned peers and
a loopback URL. An isolated SQLite backup reproduced 37,873 initial events,
45 dictionary entries after discovery, one database and one writer. The
previous ten-node fixture used explicit pins and missed this case.

- [x] Reproduce with the actual configuration and an isolated data copy.
- [x] Allow verified, WoT-admitted WSS identities to fill vacant local
  predecessor slots. Keep signed storage proof mandatory for peer transfers.
- [x] Require four actual resident databases and four ready writers before
  listening. Fail startup on discovery timeout or shard initialization error.
- [x] Check the current configuration with saved data and empty storage,
  restart, insufficient identities, revocation, and the ten-process cluster.
  Count a lone self file as a failed deployment.

### Placement and admission

- [x] Inspect the running paths and reconcile the two counts. On the global
  ring take the first relay key >= the author, wrapping to the smallest.
  Raw 32-byte keys determine placement. Each owner has up to three additional
  clockwise holders, so this node stores self plus three **predecessors**.
  This matches the current placement algorithm and gives four files on a
  sufficiently large ring. Three in the lookup scenes is a request budget.
- [x] Give each resident identity its own event writer, connection and batch.
  Use the existing storage layout as the routing authority. Preserve shared
  sequence, indexes, policy, replay and commit-before-OK semantics. Drain
  before changing membership. A nonresident write needs durable handoff
  under handoff/ and eventual delivery, separate from resident files.
- [x] Enforce relay admission across discovery paths. Keep candidates separate
  from members. In WoT mode require a currently accepted, unbanned signer of
  a current relay hint, or a trusted NIP-11 operator/relay key. Check the
  original author even on kind 3 hints about another key. Recheck on changes.
  A configured seed may bootstrap graph fetches. A URL alone grants no
  storage rights. Preserve endpoint checks, storage proof and NIP-42.
- [x] Integrate eligible discovered storage peers into the existing reload and
  rebalance path. Keep ordinary NIP-11 relays as read sources. Prevent a
  second URL for one key from consuming another replica position.
- [x] Prefer eligible NIP-65 write destinations. Route to the clockwise owner
  before backups on fallback. Use fresh TCP RTT for read selection only.
  Ask distinct live sessions concurrently, topping up to three by default.

## Validation gates and claim ledger

Record evidence below as work progresses. An unchecked gate remains open.

| Gate | Active scenes | Required evidence |
| --- | --- | --- |
| A | 0–19 s | Linux C build, single process, SQLite durability and commit failure tests. Standalone uses WAL. DSHT currently needs rollback journals for atomic cross-file commits. Verify FULL sync. |
| B | 19–42 s | WoT owner/admin, direct follows, two distinct accepted vouches by default at levels 2–3, bans and rejected voters. Fetch follows and lists first, 500 authors per request subject to limits, seven days or zero for all, cursor resume and ordinary admission. |
| C | 42–72 s | Key equality and wrap, no keyless ring membership, current WoT evidence, rejected and revoked hints, operator with distinct self, proof failure. Tier boundaries 36/72/216, stale/global, NIP-65, parallel dispatch, backoff, two-second probes and zero lookup setting. |
| D | 72–83 s | Signed loopback cluster with distinct keys, exact filenames and content, singleton, fewer peers, self plus three, writer isolation, durable forwarding, offline recovery, join/restart, replacement/deletion and private exclusions. |
| E | 83–110 s | Pilot proposals. Separate signed provider records, prefix placement, snapshots, partial query responses, strfry comparison, three or more peers and <=10% p95 regression require independent evidence. Prefix placement conflicts with full-key ownership. Keep it outside active placement. |
| F | 110–120 s | Report actual checks and failures. Never infer “153 focused checks pass” or a performance result from the animation. Verify four latency views and default three-way lookup independently. |

## Execution log

1. Pre-implementation audit complete. Baseline uses a single writer, all
   configured pins enter placement, and discovered NIP-11 keys enter the
   acquisition ring separately. The two peer groups have separate lookup
   budgets. This was the baseline before implementing the changes below.

2. Implemented resident writers and stable batching of adjacent notes by
   target. The self writer handles handoff and metadata. Each replica has
   a persistent thread and SQLite connection. Transactions take turns
   because plugin state, the sequence and indexes are shared. A node with
   three replicas has four event writers. This is not a claim of four
   simultaneous SQLite commits.
3. Implemented candidate observations separately from admitted identities,
   current signed evidence checks, tracking of both NIP-11 keys, signed WSS
   peer discovery, and membership refresh through the existing reload path.
   Deduplicated aliases at the raw key and combined read candidates across
   both groups. Removed URL hashing and ping median overrides of TCP RTT.
4. The first five-node load audit found correct placement but one two-second
   recovery probe timed out. Grouped adjacent notes by writer. A separate
   self-lock regression came from unnecessary social projection writes.
   Limited automatic projections to acquisition or WoT-enabled DSHT. The
   targeted lock checks then passed over plain and TLS connections.

## Validation results on Linux under WSL

All fixtures used disposable identities and loopback data. The ten-node
placement test uses explicit membership with WoT off. The WSS discovery
test separately exercises WoT on. No live relay data was used.

| Gate | Result |
| --- | --- |
| A | Linux GCC build and 6/6 durability checks passed. All 8,291 events acknowledged by the standalone FULL-sync run survived SIGKILL. DSHT lock and duplicate checks withheld OK until commit. Power-loss testing remains open. |
| B | WoT 116/116, WoT fetch 25/25, cursor 13/13, resume 26/26, targeted 26/26. The 500-author limit and seven-day window are configurable defaults. |
| C | Acquisition ring 26/26, hinted 18/18, refresh/reload 11/11, repair 10/10, WSS discovery 12/12. Coverage includes trusted operator with different self, kind 3 signer, current and replaced NIP-65 lists, untrusted pin, ban, withdrawal and authentication. Probe timing checked in source via PROBE_GAP_MS and probe_tick. |
| D | DSHT 56/56 over loopback WS and 56/56 over verified WSS, migration 17/17, ten-node test 14/14. All 90 directed peer sessions authenticated. All ten processes started the self writer and three neighbor writers and had the expected four files. Eleven signed notes produced exactly 44 resident rows after an owner went offline and rejoined. |
| E | Peer count and offline recovery exercised. No strfry executable was available on the WSL PATH. The comparison and healthy p95 budget remain unverified. Signed storage advertisements and live replay exist. Provider records, prefix federation, snapshot exchange and client-visible partial-result status remain proposals. |
| F | The focused runs above total 432 passing checks across 15 invocations during development, counting WS and WSS separately. Eight C suites passed separately. The animation's historical set of 153 checks was unspecified. |

The default optimized build passed the ten-node and WoT discovery suites.
GCC emitted a warning in vendored SQLite during link-time optimization.
The other focused runs used the development build. The C suites covered
config parsing, ring, ring replicas, storage, acquisition, query, tags and
NIP-40. The replica unit test enumerates 1–17 nodes and 0–16 backups.

### Ten-node load check

Ran a bounded stage with 4 publisher connections per node and 4 events in
flight per connection. All 20 initial and recovery probes succeeded. The
driver reported 483 acknowledgements including probes, zero rejections and
zero failed or dropped connections. The audit saw 495 unique notes including
in-flight writes, no missing or misplaced copies, and matching filenames
on every node. The input corpus ran out, so this does not establish sustained
throughput or a p95 comparison. The separate exact-ID test checks the
expected signed IDs independently of the load driver's counters.

Reproduce from the relay directory on Linux with GCC, OpenSSL and Python
with coincurve installed.

~~~sh
gcc -o nob nob.c
./nob linux
./build/main --check-config --config zionrelay.conf
python tests/test_dsht_production.py
python tests/test_dsht_ten.py
python tests/test_dsht_discovery.py
python tests/test_dsht.py
NG_DSHT_TEST_TLS=1 python tests/test_dsht.py
python tests/test_acquire_ring.py
python tools/bench/dsht_stress.py --nodes 10 --replicas 3 --seconds 4 --events-per-relay 48 --stages 1 --settle 90
~~~

## Wording for the explainer

- Standalone storage uses WAL. DSHT uses rollback journals to commit across
  attached files. A durable local handoff can be acknowledged before remote
  delivery. Ephemeral events remain live only.
- A valid key gives a candidate its position. WoT and bans control membership.
  The HTTPS site's NIP-11 operator field is a declaration. The signed
  storage proof demonstrates control of self, not a separate operator key.
- Three is the default lookup target. Live signed write destinations take
  priority. A full set of outboxes can still race a storage holder if none
  is selected. Three backups give up to four resident copies. Consistent
  placement depends on agreement about eligible peers and replica count.

## Final audit rerun

Final count clarification: `dsht_replicas = 3` means the owner plus three
clockwise neighbor holders. Each relay therefore creates its own self-named
SQLite shard and up to three predecessor shard files, with one writer per
file. Startup now reports the local shard file and neighbor counts.

After this correction, the optimized Linux build succeeded. The ten-node
exact placement and recovery test passed 15/15, including the four-file
startup report, three dedicated neighbor writer threads per relay, all 90
directed peer sessions, wraparound placement, offline catch-up and 44 exact
resident rows after restart. DSHT passed 56/56 over loopback WS and 56/56
over verified WSS; WoT discovery passed 12/12; acquisition ring passed
26/26. These final focused reruns total 165 checks. GCC emitted a warning
inside vendored SQLite during LTO; no project build errors occurred.
- An ordinary read relay does not become a storage peer just by answering
  NIP-11. Discovery of storage peers requires a verified WSS endpoint and
  signed storage advertisement. Static pins remain available without
  acquisition. The current limit is 16 remote storage identities.
- Updated the supplied animation captions for the WoT admission gate, owner
  plus three backups, standalone WAL versus DSHT rollback journals, NIP-65
  priority, lookup fan-out, and proposal status for snapshots and partial
  results. The proposal scenes remain labeled as proposed.

## 2026-12-18 verification of the shipped configuration

**Local four-shard gate passed. Public federation remains unverified.**
The optimized Linux build and `--check-config` passed. Runs used the
current config with an ephemeral port and isolated storage. The installed
databases were inspected read-only. The earlier one-file reproduction and
the current snapshot are different datasets. These checks cannot establish
event retention between the two snapshots.

- Empty storage reached four distinct key-named databases through live
  discovery in about ten seconds. The listener started with one self writer
  and three neighbor writers. All four files contained rows. SQLite checks
  and clockwise author placement passed for 1,323 events at shutdown.
- A copy of the installed files passed two starts with four writers and
  continued acquisition. Both short runs stopped cleanly. No SQLite lock
  errors appeared after increasing the sharded maintenance and commit wait
  to 1,500 ms. The event write wait remains 15 ms. The earlier installed
  process recorded `state=failed`. Its cause is unknown without the log.
- The installed snapshot passed SQLite quick checks and had 23,138 distinct
  event IDs with no overlap. All authors mapped to their first clockwise
  key in the resident layout. The files matched self and the three nearest
  predecessors in the participant dictionary.

| Role | File stem prefix | Events |
| --- | --- | ---: |
| Self | `da165ee4` | 46 |
| First predecessor | `d9210506` | 370 |
| Second predecessor | `d49a9023` | 53 |
| Third predecessor | `d3ec9912` | 22,669 |

The four-key fallback places the wraparound range on the third predecessor,
which holds about 98% of the events here. The installed database had 78
distinct admitted keys and zero signed storage advertisements. The configured
relay URL is loopback. Before claiming public replication, configure a
reachable WSS URL, verify authenticated storage neighbors and demonstrate
remote replay with the deployment's WoT policy. Disable local fallback
when remote participation is a hard requirement.

The isolated production configuration fixture passed 19/19. It exercised
startup with too few trusted keys, an unwritable path, exact writer and
file identities, committed publishes, restart, revocation, loss of an open
file, transient lock recovery and shutdown after three failed refreshes.
The ten-node signed fixture passed 15/15 with all 90 directed connections
and 44 expected rows after recovery. WoT admission was tested separately.
DSHT passed 56/56 each over WS and WSS, discovery 12/12, acquisition ring
26/26, reload 11/11, migration 17/17 and runtime config tests passed.
