# Fairness: one client's expensive query must not slow everyone else

Branch fair1, 2026-11-30 (America/Chicago). Measured on this 8-vCPU VM:
- The relay is pinned to CPUs 0-3.
- The real-workload clients are on CPUs 4-6 and the attacker is on CPU 7.
- The database holds 96k events (realshape w1 preload).

Tools:
- `tools/bench/fairq.py`: a catalogue of large or abusive REQs that all stay inside the default limits. It can probe each one alone or attack with C connections × K in flight.
- `tools/bench/fairbench.sh`: the real-workload victims' latencies while an attack runs.
- Raw results are in `/workspace/bench/fair/m_*.txt`.

## 1. Measure first

**What one REQ costs**, sent alone to an idle relay (fairq probe, wall ms):

| REQ | ms | REQ | ms |
|---|---|---|---|
| thread (#e) | 0.2 | authors5kk (5k authors × kinds) | 17.5 |
| home (follows, limit 500) | 3.2 | search (NIP-50) | 19.5 |
| deep (until far back) | 2.8 | authors5k | 31.5 |
| nolimit | 2.4 | authors20x (20 filters) | 34.6 |
| count | 8.2 | empty20 (20 × `{}`), capped by the 2 MB reply budget | 39.8 |
| ids5k | 11.8 | search20 (20 search filters) | 188 |
| p5k | 16 | **tagmiss (`#r` random value, 0 rows)** | **331** |

A tagmiss REQ returns nothing yet costs 1,600× a thread fetch. `#r` was not
in the indexed letters, so its filter scanned every stored event: the cost is
O(N) in the database size, not in the answer.

**What it does to everyone else** (fairbench, base 0a9300e). Columns are ms:
- browse: REQ→EOSE of normal browse REQs.
- live: publish → delivery to subscribers.
- ack: EVENT → OK.

| attack (conns:in flight) | browse p50/p99 | live p50 | ack p50 |
|---|---|---|---|
| none | 0.36 / 1.33 | 1.08 | 1.02 |
| tagmiss 1:1 (**one** client) | 0.45 / 453 | **294** | **195** |
| tagmiss 4:2 | 1510 / 3121 | 3523 | 153 |
| search20 4:2 | 713 / 1040 | 1376 | 203 |
| authors5k 4:4 | 415 / 562 | 822 | 403 |
| p5k 4:4 | 327 / 537 | 579 | 306 |
| ids5k 4:4 | 73 / 147 | 151 | 76 |
| count 4:4 | 31 / 88 | 68 | 36 |
| empty20 4:4 | 24.6 / 176 | 50 | 30 |
| empty20 50:20, never reads | 0.42 / 3.8 | 1.2 | 1.1 (RSS +290 MB, bounded) |

**What resource is scarce.** It is not the CPU.
- During tagmiss 1:1 the box was 75% idle.
- Per-thread CPU: the attacker's shard worker `ng-worker-1` ran at 99%. The other workers ran at 2–7%, the writer at 19% and the I/O loops at 4–9%.
- The scarce resource is **the worker that the attacker's connection is pinned to**. A REQ ran to completion on that worker. Every other connection on the same shard waited behind it: their REQs, their EVENTs (ACK is delayed because the EVENT is parsed on the worker) and their live deliveries (broadcast sets are worker jobs).

The other suspects were ruled out:
- Output memory is bounded (`conn_outbound_max`). The never-reading attacker cost RSS but no latency.
- The writer was not starved.
- The WAL was not starved of checkpoints: its peak was lower under attack, because fewer writes got through.

## 2. What kind of problem is this

It is **scheduling** (head-of-line blocking: a non-preemptive FIFO queue on a
pinned resource), combined with a **cost-estimation gap** (a filter whose cost
does not follow from its size). It is not a throughput problem, so a faster
query engine alone cannot fix it: any query that takes more than a few ms
recreates the problem.

We questioned the requirements:
- **Should big queries be served at all?** Yes. Every probe above is legal NIP-01 within our NIP-11 limits, and real clients send them: search, big follow lists, COUNT. Refusing them breaks clients. Making them wait is acceptable.
- **At what price, and who pays?**
  - The client that asked pays, in its own latency.
  - Everyone else should not notice.
  - The operator pays CPU, which is fine while the box is idle. It becomes a capacity question (a per-client budget, §6) only when the CPU is actually saturated, and none of these attacks saturated it.
- **Bound the cost before running?**
  - Partly. Unindexed scans were the one case where the cost was unbounded *and* avoidable. NIP-01 says single-letter tags are expected to be indexed, so we index them all (§5, step 4).
  - Everything else has a cost bounded by the existing limits (`max_limit`, filters per REQ, the 2 MB reply budget), but nobody can predict it precisely. Scheduling has to work without knowing job sizes.
- **Clamp unbounded filters with CLOSED?** Rejected. NIP-01 clients don't retry a CLOSED with a narrower filter; they just show nothing. The relay already caps `limit` and the reply size, and pagination via `until` is the client's tool.

## 3. Research (read, not copied)

| system | mechanism | what we take / reject |
|---|---|---|
| strfry `QueryScheduler` | a query runs in ~10 ms slices of LMDB scanning; new queries go to the front; resumable cursors per filter | The aim is right: short queries first. The cost is resumable cursor state for every query type. We get the same preemption from the kernel (below) without cursors. strfry slices per query, not per connection, so a client with many REQs gets many slices. |
| nostr-rs-relay | a pool of DB threads; aborts a query that waited > 5 s in the queue (load shedding); aborts queries while a WAL checkpoint waits; drops clients that read too slowly after 2 s; `limit_scrapers`; `subscriptions_per_min` (`db_conns_per_client` is unimplemented) | A separate query pool is the right shape. Shedding by timeout punishes the victims as much as the attacker. |
| khatru | one goroutine per REQ; the Go scheduler preempts | Preemption by the runtime is the right idea. In C we already have the kernel. |
| CFS / EEVDF (Linux) | virtual runtime: the task that ran least goes next; slices are preemptive | Use it directly: more runnable query threads than cores, so the kernel time-slices long queries. |
| Fair queueing: SFQ (Goyal et al. 1996), DRR (Shreedhar & Varghese 1995) | start-time tags per flow; deficit counters per flow | SFQ works with unknown job sizes (we charge after the run). DRR needs a quantum and a size up front. |
| LAS / foreground-background (heavy-tailed jobs) | least attained service first; optimal when job sizes are unknown and heavy-tailed | Our cost distribution is heavy-tailed (0.2 ms to 331 ms). Charging the measured CPU gives LAS-like behaviour per connection. |
| DB admission control (Postgres statement_timeout, SQL Server Resource Governor, token buckets) | a cap or budget per class/user | Kept for the future (§6). It solves capacity, which is not today's problem. |

## 4. Design

1. **Take the stored phase off the connection's worker.**
   - The worker still parses, validates and registers the subscription. That part is fast and keeps the order of messages.
   - The stored part (SQLite/memidx read, render, EOSE/COUNT/CLOSED) runs on a **query thread**.
   - The connection is **parked**: its later messages wait in order behind the query and are replayed when the worker gets `J_QDONE`. Other connections on the worker are not affected.
   - Per-connection order is unchanged: CLOSE after REQ, REQ after EVENT, and so on.
2. **Live events while the stored phase runs.**
   - A pending subscription **holds** its live matches.
   - At EOSE it sends the held matches that are newer than the query's read snapshot (`seq > snap_seq`), in commit order, and drops the rest because the stored answer already contained them.
   - Result: exactly once, stored before EOSE before live. The same handoff as before, made asynchronous.
   - The held list is capped at 4,096 per subscription. Past that, the subscription gets `CLOSED "error: too many live events while the stored ones loaded, subscribe again"`. A silent gap is never possible.
3. **Who goes next: start-time fair queuing by connection.**
   - On arrival a query gets tag = max(now, conn.qvtime). After it runs, `qvtime = tag + its thread CPU time × threads`. The pool pops the smallest tag.
   - A connection that just burnt 300 ms of CPU waits behind light connections. A light connection's queries keep arrival order (FIFO), which fixed the startup-EOSE regression that plain round robin caused (335 → ~210 ms p50).
   - A connection has **at most one query in the pool** (it is parked), so pipelining many REQs on one socket gains nothing.
4. **Preemption by the kernel, not cursors.**
   - The default is `query_threads` = 2 × workers. With more runnable threads than cores, CFS/EEVDF time-slices a long scan against short ones.
   - At 1× workers, 4 attackers held all 4 query threads (tagmiss 4:2 browse p50 533 ms). At 2×, it dropped to 0.52 ms.
   - The worker reader-cache budget is split across the query threads, so memory stays flat: RssAnon +22 MB at 8 threads. VmHWM double-counts mmap pages of the database.
5. **Heavy connections go to a small, low-priority pool.**
   - Steps 1–4 left one hole, found by measuring with more attacker connections: 16 connections × search20 (188 ms each).
     - Each connection is its own fair-queuing flow, so the attacker held all 16 query threads.
     - The kernel shares the CPU per thread, not per connection.
     - The victims' browse p50 was 482–545 ms (base: 3,087).
   - Fix:
     - A connection whose recent queries cost more than **10 ms of CPU each** (an EWMA of the measured thread CPU) queues on a second heap.
     - That heap is served only by the **heavy threads**: half as many as the light ones, at **nice 10**. CFS weight is 110 against 1024, so a light query's thread gets about 9× the CPU of each heavy one.
     - Light threads never take heavy work. Heavy threads take light work when they have none (work-conserving).
     - A connection's first query is always light: least attained service first, the same intuition as strfry's "new queries first", but per connection and enforced by the kernel.
   - Result: 482 → **0.51 ms**.
   - Without root, a thread cannot lower its nice value again, so the two classes are fixed thread sets, not a per-query renice.
6. **Remove the O(N) case.** All 52 single-letter tags are indexed by default (`tag_index_letters = *`), as NIP-01 expects:
   - tagmiss: 331 → 0.4 ms.
   - tagmiss20: 300 → 0.8 ms.
   - memidx size: +9% (snapshot 5.06 → 5.53 MB).
   - Rebuilt once at the first start after an upgrade: 0.49 s per 96k events in memory mode; one transaction in sqlite mode.

### Rejected alternatives

| alternative | why not (evidence) |
|---|---|
| More workers (16 on 4 cores) | dilutes the problem but does not remove it: p99 stays bad, RSS 3× (m_w16.txt) |
| Resumable cursors / cooperative yield (strfry-style) | Every query shape (merge, top-k, FTS, COUNT/HLL) needs resumable state, a large surface for wrong results. Kernel preemption gives the same latency result (tables above). |
| Plain FIFO / round robin in the pool | startup EOSE p50 335 ms (m_qpool.txt); SFQ brings it back to ~210 |
| Per-IP flows | NAT, mobile carriers and single-IP clients get punished. In our own bench every victim shares one IP. Per-connection is what SFQ can see honestly. |
| Snapshot deadline / killing long queries | no evidence of harm: the WAL did not grow. Killing returns partial answers or CLOSED to legitimate searches. |
| CLOSED for "too expensive" filters | the clients don't recover; see §2 |
| Renice each query thread by the cost of the query it runs | An unprivileged thread cannot lower its nice value again (RLIMIT_NICE is 0 by default), so we use two fixed thread classes instead. |
| Cost-based per-IP token bucket | solves CPU capacity, which these attacks never exhausted. Kept as future work (§6). |

## 5. Results

Same workload. Columns are ms, shown as p50 (/p99).
- **base** = 0a9300e.
- **steps 1–4,6** = b7702ac (query threads, SFQ, 2×, all letters indexed).
- **final** = 21537af (plus the heavy pool). Raw results: m_base.txt, m_p2x.txt, m_all.txt, m_many.txt, m_hv.txt.

| attack (conns:in flight) | base browse | steps 1–4,6 browse | **final browse** | base live | **final live** | base ack | **final ack** |
|---|---|---|---|---|---|---|---|
| none | 0.36 / 1.33 | 0.41 / 1.8–5.6 | 0.44 / 2–34 (noisy) | 1.08 | 1.10 | 1.02 | 1.05 |
| tagmiss 1:1 | 0.45 / 453 | 0.48 / 5.6 | – | 294 | – | 195 | – |
| tagmiss 4:2 | 1510 / 3121 | 0.33 / 5.0 | **0.39** / 27 | 3523 | **1.34** | 153 | **1.25** |
| search20 4:2 | 713 / 1040 | 0.65 / 32.5 | **0.44** / 14 | 1376 | **1.51** | 203 | **1.36** |
| **search20 16:2** | 3087 / 4496 | 482 / 1107 | **0.51** / 19 | 5838 | **1.83** | 170 | **1.59** |
| authors5k 4:4 | 415 / 562 | 0.66 / 9.3 | – | 822 | – | 403 | – |
| **authors5k 16:4** | 1711 / 2282 | 31 / 168 | **0.45** / 10 | 3423 | **1.75** | 277 | **1.59** |
| p5k 4:4 | 327 / 537 | 0.57 / 6.2 | **0.43** / 4.9 | 579 | **1.56** | 306 | **1.44** |
| ids5k 4:4 | 73 / 147 | 2.3 / 9.4 | **0.72** / 17 | 151 | **3.05** | 76 | **2.49** |
| count 4:4 | 31 / 88 | 2.3 / 13.4 | **0.84** / 12 | 68 | **2.26** | 36 | **1.97** |
| empty20 4:4 | 24.6 / 176 | 1.4 / 16.4 | **0.46** / 6.8 | 50 | **1.70** | 30 | **1.56** |

With the index, a tagmiss attacker gets about 240k REQs answered in a run instead of 8k. The abusive query became cheap, not merely isolated.
With the index, a tagmiss attacker gets 258k REQs answered in the run instead of 8k. The abusive query became cheap, not merely isolated.

**Cost on the normal workload:**
- See §5.1 for realbench via tools/loop.sh.
- The fairbench startup EOSE p50 (2,000 subscriptions opening at once) is ~190 ms at base and ~210–250 ms after. The bins are 10% wide and the run-to-run spread is about two bins: [F] measured across 3 interleaved reps, [E] the true cost is about +10–20% under a connection storm. The cause is one extra hand-off per REQ (worker → query thread → worker).
- browse p50 is unchanged (0.36 → 0.40).

### 5.1 Real-workload regression check (tools/loop.sh, 5 interleaved reps vs 0a9300e)

b7702ac (steps 1–4,6), median of 5:

| metric | base | after | change |
|---|---|---|---|
| publish events/s | 21,869 | 20,075 | −8% (spreads 21–30%, ~) |
| publish → OK p50 ms | 44.0 | 44.6 | ~ |
| fan-out deliveries/s | 266,118 | 266,113 | 0 |
| live p50 ms | 0.91 | 0.89 | ~ |
| startup EOSE p50 / p99 ms | 260 / 503 | 277 / 482 | ~ (spread 21–36%) |
| **browse p50 ms** | 0.39 | 0.45 | **+0.06 ms, flagged** |
| **idle bytes per connection** | 201 | 221 | **+20 B, flagged** |
| bytes per event on disk | 2,324 | 2,328 | 0 |

The two flags are the price of the design:
- **browse +0.06 ms** comes from one extra hand-off per REQ (worker → query thread → worker).
- **idle +20 B per connection** comes from one pointer to per-connection query state. That state is allocated at the first REQ; an earlier version that inlined it cost +38 B, so it was made lazy.
- We accept both: they are about 60 µs and about 2 MB per 100k connections, against 300–3,500 ms of protection.

One rep of the first loop run (2403bea) delivered fan=34k/s with browse at 13 ms. It was not reproduced in 6 more reps with the same binary, nor in the 5-rep rerun. Publishing and reading were both slow and stored events were fewer, which looks like a VM disk stall: on this VM, publish swings 7.5k–38k events/s (recorded in the retired competitive-gaps notes, §3.1). It is recorded here because it was not explained.

## 6. Future work, only with evidence

- **A CPU budget per client** (cost-based token bucket per IP or pubkey, charged with the same thread-CPU measurement).
  - The heavy pool already caps what many heavy connections can take: half the threads, at nice 10.
  - What remains is many connections sending light-looking queries, which is plain capacity exhaustion. That needs a budget per IP or pubkey, and only with evidence: these attacks never saturated the light pool.
- **Grouping fair-queue flows** by authenticated pubkey (NIP-42) when present.
- **Lowering the held cap** or making it adaptive, if real clients hit it.

## 7. Memory per subscribed connection (fair2 follow-up, 2026-11-30)

`sub_B` (realbench) is (server VmRSS at the end of the live mix − VmRSS
before connecting) / 2,004 connections. It counts **all** process memory
growth, including mapped database pages and freed heap that malloc has
not returned yet. ngload now also prints that delta split into heap
(`end_anon_per_conn`) and mapped file pages (`end_file_per_conn`).
Raw results: `/workspace/bench/fair/m_sub1..4.txt`.

| binary (runs) | sub_B median (range) | heap part | file part |
|---|---|---|---|
| base 0a9300e (6) | ~19.5k (17.7–22.8k) | ~17.5k | ~1.2k |
| fair1 b7968d9 (19 normal runs) | ~23k (18.8–37.5k) | ~20k | ~2.3k |
| b7968d9 with `query_threads = 0` (2) | ~19.3k | ~17.7k | ~1.6k |
| base, `NGWS_NO_MALLOPT=1` (3) | 25.2k (18.0–25.4k) | | |
| b7968d9, `NGWS_NO_MALLOPT=1` (3) | 21.8k (21.4–25.8k) | | |

**Cause.**
- About 85% of the growth goes away with `query_threads = 0`, so it comes from the query threads. It splits into two parts, and neither one is a per-connection structure.
- **Mapped file pages, about +1k per connection.** Each of the 12 extra reader connections maps the database. An mmap'd page counts in VmRSS once per mapping, so this is the same page cache counted again, not new memory.
- **Heap the allocator keeps, about +3k per connection, varying from run to run.**
  - It is already there right after the startup storm, before any live event is published (heap growth up to EOSE: 13.5–21.9k for fair1 against 12.1–15.1k for base). At that point no held live events exist yet.
  - With 24 query threads, more stored replies are rendered and queued at the same moment, so the peak is higher.
  - `mallopt(M_TRIM_THRESHOLD, 256 MB)` (ngws) keeps the freed heap until an I/O loop has been idle for 1 s and calls `malloc_trim`. During the measured run the loops are never idle.
  - Proof: with glibc's default trimming (`NGWS_NO_MALLOPT=1`), fair1 is no higher than base (medians 21.8k against 25.2k, overlapping ranges).

**Ruled out:**
- **Held live events.** They are empty during the startup storm.
- **The per-connection query state.** It is 48 B, allocated only by connections that query.
- **The all-letter tag index.** It is global, about +0.5 MB in total, which is 0.2k per connection here.

**Decision.** No code change. The growth is memory the allocator keeps after the startup peak, plus double-counted mapped pages. Bounding it would mean changing the allocator tuning, which helps publish and send speed, or the reader count, which the fairness results depend on. Neither is a plain lazy allocation or a smaller initial capacity.

**The 37–41k spikes.**
- In normal runs, the large values follow the heap growth at the startup peak (the highest normal run was 37.5k with heap growth of 31k right after EOSE). The live mix and fan-out were normal in those runs.
- One run (m_sub2) and one earlier loop rep were different: **fan-out collapsed to 25–34k/s** (normally 266k/s) and sub_B was 76.6k / 35.9k. Undelivered output piled up.
- That happened 2 times in about 30 fair1 runs and 0 times in about 20 base runs. It did not reproduce in 10 instrumented runs (m_sub3: no CLOSED, no NOTICE, every startup EOSE arrived).
- It is an open issue to look at, not a memory issue.

**idle_B** (199 → about 221 B): the query-state pointer makes `ng_conn_t` 88 → 96 B, which moves it into the next malloc size class (+16 B). Moving the pointer out of the struct is not a simple change; we accept it.

## 8. The rare fan-out collapse (SAT-12, 2026-11-30): the VM was paused, not the relay

**Symptom.** In 2 of about 30 fair1 runs and 0 of about 20 base runs:
- realbench fan-out fell from 266k to 25–34k msgs/s;
- sub_B rose to 36–77k;
- bytes per stored event went up (2,466 against 2,328);
- WAL frames per event went down (4.06 against 5.0);
- live p50 stayed normal (1.36 ms).

**Measured (harness and watchdog in `/workspace/bench/stall`).** The watchdog sampled per-thread CPU and /metrics every 0.5 s, plus cgroup memory/IO pressure.

| condition | head (b7968d9) | base (0a9300e) |
|---|---|---|
| plain live mix | 0 / 89 collapses | 0 / 20 |
| writer fsync stalled 3 s (LD_PRELOAD shim) | fan 200–260k, browse 0.38 ms | fan 210–250k, browse 0.37 ms |
| 2 CPU hogs on the relay's cores | normal | normal |
| competing direct-IO writer with fsync | normal | normal |
| **relay and load frozen 20 s (SIGSTOP)** | **fan 42–48k, sub_B 84–98k** | **fan 46k, sub_B 45–109k** |

- **The whole box froze once.** In one plain run (18:14:23 → 18:15:15 CST), the watchdog recorded nothing for **52 s**: every process stopped, the watchdog included. That rules out a relay stall.
- **The VM is paused regularly.** dmesg shows about 30 "crng reseeded due to virtual machine fork" events that day (VM snapshot or fork). CPU steal is 0.03%, so it is not host contention.
- **The same signature comes back on demand.** Freezing relay and load for 15 s during realbench gave fan 87.7k, sub_B 76.9k, B_ev 2,413, wal_f_ev 4.43 and live p50 1.08 ms. That is the same pattern as the original collapses, and both binaries behave the same.
- **Why the numbers look this way.** During a pause, the clock keeps running while nothing runs. When the load generator resumes, its rate pacer bursts every overdue event at once:
  - output piles up, which raises sub_B;
  - fewer events are stored before the window ends, which raises B_ev;
  - fan-out is divided by a much longer wall time.

**Ruled out.** A relay bug on the query-thread path:
- under every induced condition, head and base behave the same;
- in all 89 plain runs there was no stall, no CLOSED and no lost EOSE.

The 2-versus-0 split between head and base is within sampling of a rare outside event.

**Found on the way (load-generator bug, fixed).** `ngload` `send_frame` masked the payload at an offset taken before `wb_append` compacted a partly sent buffer. After any client stall that left output queued (`woff > 0`), it corrupted frames or crashed: the segfault in dmesg at 18:15:15 came right after the pause. It now locates the payload after the append.

**Graceful handling (benchmarks).** realbench labels a run `<label>_stalled` when the live mix takes more than 1.5 × RB_SECS + 2 s, so `loopcmp.py` and `loop.sh` leave it out. The relay needs no change: after the pause it recovered by itself; churn and hold were normal in the same runs.
