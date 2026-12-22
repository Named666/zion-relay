# Performance Benchmark: `zion-relay` (`00b4e71`) vs `strfry` (`e96f967`)

Date: 2026-12-21  
Branch: `dsht-perf-v1` (published as `perf-tests`)

## 1. Environment & Methodology

- **Host:** 8-core Intel Xeon VM (1 thread/core, 8 cores/socket), 15 GiB RAM (0 swap), Linux `6.12.115+`
- **Storage:** `/dev/vdb` (`ext4`, 125 GiB) and `/dev/shm` (`tmpfs`, 1.0 GiB)
- **Binaries:**
  - `zion-relay`: commit `00b4e71` (`build/main`, SQLite WAL with `db_sync = full`, `wot = off`, `metrics = 1`, `OK` sent after durable `COMMIT`; DSHT 4-shard uses `acquire = 1` with balanced 4-quarter ring keys)
  - `strfry`: commit `e96f967` (`strfry 1.1.2-150-ge96f967`, default durable LMDB, `compression.enabled = false`, `rejectEventsOlderThanSeconds = 500000000` to accept the static benchmark corpus timestamps)
- **Corpora & Harnesses:**
  - **Writes (`build/ngload`):** 162,500 balanced kind-1 events (`25/25/25/25%` pubkey split across the 4 DSHT ring quarters), tagged with `["t","bench"]`. Tested both default tag indexing (hot tag `t` indexed) and `tag_index_letters = e,p` (`nohot`). Every run starts from a fresh database directory, untraced, 2 runs per cell.
  - **Reads, Live Fan-Out & Concurrent RW (Node `reads.cjs`):** 4-core relay (`taskset -c 0-3`) / 4-core client (`taskset -c 4-7`) on `ext4`, 16 readers across 5 NIP-01 query patterns, 250-subscriber sequential live fan-out (100 events = 25,000 deliveries) alone and with 16 concurrent readers, and concurrent 32-writer + 16-reader workloads at 0 and 100 live subscribers.
- **Integrity Checks:** Every `zion-relay` run verified **0 errors, 0 rejected, and 0-byte post-shutdown WALs** across all shard and index databases. Peak RSS is `VmHWM` from `/proc/<pid>/status`.

---

## 2. Max Pipelined & 1-in-Flight Write Throughput (`ngload`, 162.5k Balanced Events)

### 2.1 6-Core Relay (`0-5`) / 2-Core Client (`6-7`), `c=128 pl=16` — `ext4`

| Target | Run 1 / Run 2 (ev/s) | p50 (ms) | p95 (ms) | p99 (ms) | Peak RSS | CPU% | Errors | Post-WAL | vs `strfry` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **zion DSHT 4-shard** (default hot `t`) | **101,462 / 101,453** | 16.78 | 31.46–33.55 | 38.27–50.33 | 141.1–150.9 MB | 530–538% | 0 | 0 B | **3.75×** |
| **zion DSHT 4-shard** (`tag_index_letters=e,p`) | **101,465 / 108,220** | 15.99–16.65 | 29.88–31.20 | 37.75–41.94 | 144.5–146.2 MB | 530–540% | 0 | 0 B | **3.75×–4.00×** |
| zion standalone (default hot `t`) | 62,402 / 70,569 | 24.64–30.41 | 41.94–49.28 | 67.11–80.74 | 127.1–128.3 MB | 355–375% | 0 | 0 B | 2.31×–2.61× |
| zion standalone (`tag_index_letters=e,p`) | 67,612 / 77,292 | 24.38–26.21 | 38.27–40.89 | 47.19–78.64 | 126.4–126.7 MB | 366–400% | 0 | 0 B | 2.50×–2.86× |
| `strfry` (default durable LMDB) | 27,051 / 27,050 | 72.35 | 82.84–91.23 | 91.23–104.86 | 204.5–205.4 MB | 376–377% | 0 | n/a | 1.00× |

### 2.2 6-Core Relay (`0-5`) / 2-Core Client (`6-7`), `c=128 pl=16` — `tmpfs`

| Target | Run 1 / Run 2 (ev/s) | p50 (ms) | p95 (ms) | p99 (ms) | Peak RSS | CPU% | Errors | Post-WAL | vs `strfry` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **zion DSHT 4-shard** (default hot `t`) | **108,224 / 115,951** | 15.34–15.47 | 28.57–28.84 | 34.60–35.13 | 136.8–137.9 MB | 551–580% | 0 | 0 B | **3.97×–4.25×** |
| **zion DSHT 4-shard** (`tag_index_letters=e,p`) | **115,949 / 115,958** | 15.07–15.20 | 26.21–27.26 | 31.72–32.51 | 133.3–133.6 MB | 563–565% | 0 | 0 B | **4.21×–4.29×** |
| zion standalone (default hot `t`) | 90,153 / 95,478 | 19.14–20.71 | 30.67–34.60 | 37.75–39.32 | 126.9–127.9 MB | 445–467% | 0 | 0 B | 3.30×–3.50× |
| zion standalone (`tag_index_letters=e,p`) | 95,459 / 101,461 | 18.35–19.40 | 31.98–35.65 | 39.32–42.99 | 125.5–125.6 MB | 468–485% | 0 | 0 B | 3.50×–3.72× |
| `strfry` (default durable LMDB) | 27,052 / 27,514 | 72.35 | 76.55–82.84 | 81.79–90.18 | 204.2–205.7 MB | 370–375% | 0 | n/a | 1.00× |

### 2.3 4-Core Relay (`0-3`) / 4-Core Client (`4-7`) — `ext4`

| Workload | Target | Run 1 / Run 2 (ev/s) | p50 (ms) | p95 (ms) | p99 (ms) | Peak RSS | CPU% | Errors | Post-WAL | vs `strfry` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `c=64 pl=1` (1-in-flight) | **zion DSHT 4-shard** | **37,767 / 37,766** | **1.28–1.29** | 3.28–3.31 | 5.50–5.77 | 125.0–125.7 MB | 347–349% | 0 | 0 B | **2.07×–2.23×** |
| `c=64 pl=1` (1-in-flight) | zion standalone | 33,142 / 34,553 | 1.61–1.67 | 2.79–3.02 | 5.05–5.50 | 116.2–116.9 MB | 260–262% | 0 | 0 B | 1.89×–1.96× |
| `c=64 pl=1` (1-in-flight) | `strfry` | 16,916 / 18,247 | 3.41–3.57 | 4.98–5.83 | 6.55–8.06 | 197.2–197.5 MB | 304–320% | 0 | n/a | 1.00× |
| `c=128 pl=16` (pipelined) | **zion DSHT 4-shard** | **77,303 / 73,788** | **23.59–24.12** | 41.94 | 49.81–52.43 | 133.9–134.4 MB | 380–385% | 0 | 0 B | **2.73×–2.95×** |
| `c=128 pl=16` (pipelined) | zion standalone | 64,932 / 60,122 | 29.36–30.15 | 48.23–54.53 | 58.72–80.74 | 123.1–124.9 MB | 319–327% | 0 | 0 B | 2.22×–2.48× |
| `c=128 pl=16` (pipelined) | `strfry` | 26,182 / 27,056 | 72.35–75.50 | 89.13–94.37 | 97.52–104.86 | 206.6 MB | 369–372% | 0 | n/a | 1.00× |

### Hardware Ceilings on This 8-Core Single-Disk Host
- **6-core Schnorr/worker CPU ceiling (`~121k ev/s`):** At `108k–116k ev/s` on `tmpfs`, total CPU is `49.6 µs/ev`: `ng-worker*` (JSON + SHA-256 + batch BIP-340 Schnorr verify) uses `30.0 µs/ev` (60%), all 4 SQLite writers combined use `13.4 µs/ev` (27%), and `ng-io` uses `6.2 µs/ev` (13%). DSHT 4-shard is already at **96% of the 6-core hardware ceiling** on `tmpfs`.
- **Single `ext4` journal (`jbd2`):** All 4 shard files share `/dev/vdb`, whose raw 4-thread `pwrite + fdatasync` scales `2.23×` (not `4×`). Reaching `3×–4×` standalone requires either separate NVMe/disks + `18–20+` cores (or 4 separate DSHT nodes) or a writer-heavy workload (e.g., FTS5 / full social projections).

---

## 3. Read Queries, Live Fan-Out & Concurrent Read/Write (`ext4`, 4-Core Relay / 4-Core Client)

### 3.1 Read Queries (16 Concurrent Readers, 0 Errors)

| Query (mean ev/reply) | zion standalone (req/s · p50/p95/p99 ms) | zion DSHT 4-shard (req/s · p50/p95/p99 ms) | `strfry` (req/s · p50/p95/p99 ms) |
|---|---|---|---|
| `authors`, limit 100 (100) | **4,022 / 3,864** · 3.47–3.57 / 6.84–6.98 / 7.47–7.70 | **3,860 / 3,872** · 3.35–3.51 / 6.66–6.87 / 7.66–7.82 | 2,959 / 3,155 · 4.74–4.97 / 7.36–7.67 / 8.37–9.15 |
| `ids`, 10 ids (8) | **20,657 / 19,764** · 0.61–0.63 / 1.26–1.29 / 1.39–1.47 | 15,075 / 19,573 · 0.67–0.89 / 1.31–1.85 / 1.87–2.07 | 18,223 / 19,335 · 0.75–0.79 / 1.21–1.53 / 1.78–2.26 |
| `kinds`, limit 100 (100) | **4,159 / 4,016** · 3.46–3.56 / 6.86–7.03 / 7.22–7.55 | **3,935 / 4,040** · 3.51–3.61 / 6.91–7.06 / 7.52–7.61 | 3,051 / 3,047 · 4.34–4.81 / 7.73–8.10 / 9.41–10.21 |
| `#p`, limit 100 (100) | **3,650 / 3,724** · 3.81 / 7.51–7.55 / 7.96–8.19 | **3,600 / 3,569** · 3.85–3.96 / 7.47–7.71 / 8.29–8.48 | 3,010 / 2,877 · 4.55–5.08 / 7.51–8.89 / 8.34–10.63 |
| `#e`, limit 100 (1.7) | 34,162 / 36,257 · 0.33–0.34 / 0.70–0.72 / 0.88–1.24 | **37,642 / 38,735** · **0.31 / 0.66–0.67 / 0.85–0.88** | 36,344 / 35,872 · 0.35–0.37 / 0.64–0.70 / 1.61–1.81 |

### 3.2 Live Fan-Out (250 Subscribers, 100 Events Sequential, 25,000/25,000 Delivered)

| Scenario | zion standalone (p50 / p95 / p99 ms) | zion DSHT 4-shard (p50 / p95 / p99 ms) | `strfry` (p50 / p95 / p99 ms) |
|---|---|---|---|
| **250 subs, 0 readers** | **1.72–1.80 / 3.05–3.31 / 4.16–4.18** | **1.83–1.86 / 3.52–3.61 / 4.95–6.02** | 134.0–141.6 / 154.7–170.5 / 157.0–174.5 |
| **250 subs + 16 readers** | **7.88–8.01 / 9.67–11.53 / 12.47–12.92** (`4,236–4,254 req/s`) | **7.75–8.13 / 9.26–13.02 / 10.23–25.68** (`4,144–4,326 req/s`) | 62.4–62.6 / 109.6–110.3 / 111.2–115.9 (`3,139–3,279 req/s`) |

### 3.3 Concurrent Read/Write (32 Writers + 16 Readers Rotating All 5 Queries, 0 Errors)

| Scenario | zion standalone (w ev/s · r req/s · w p99) | zion DSHT 4-shard (w ev/s · r req/s · w p99) | `strfry` (w ev/s · r req/s · w p99) |
|---|---|---|---|
| **0 live subs** | **5,468–6,399 w** · **4,413–4,969 r** · `10.1–15.5 ms` | **5,314–5,809 w** · **4,097–4,605 r** · `11.8–13.0 ms` | 4,782–5,083 w · 4,077–4,081 r · `10.6–14.0 ms` |
| **100 live subs** | **1,815–1,870 w** · 1,048–1,103 r · `37.5–50.2 ms` (`839,500` deliv) | 1,629–1,690 w · **1,310–1,313 r** · `41.5–43.5 ms` (`839,500` deliv) | 1,588–1,606 w · 1,238–1,270 r · `105.7–124.1 ms` (`838,656–838,769` deliv) |
| **Suite Peak RSS (`VmHWM`)** | 239.8–248.2 MB (post-ingest: 51.1–51.6 MB) | 275.8–288.5 MB (post-ingest: 58.0–59.8 MB) | 92.1–95.9 MB (post-ingest: 50.5–50.6 MB) |
| **Post-shutdown WAL** | 0 B (both runs) | 0 B (both runs) | n/a (LMDB) |

### `strfry` Stability Note
- On the 250-subscriber read/fan-out suite, `strfry` (`e96f967`) crashed on **2 of 4 attempts** during connection ramp-up:
  - Attempt 1: `SIGABRT` — `phmap.h:2253: Assertion 'i < capacity_' failed`
  - Attempt 3: `SIGBUS`
- Attempts 2 and 4 completed cleanly and are reported above. `zion-relay` (standalone and DSHT 4-shard) had **0 crashes and 0 errors** across every run.

---

## 4. Reference Comparison (`strfry` / `khatru` / NIP-01)

- **Durability & Write Scaling vs `strfry`:** Both relays run with durable commits before `OK` (`zion-relay` SQLite WAL `synchronous=FULL` vs `strfry` default durable LMDB). `strfry`'s single LMDB writer caps at `~27k ev/s` pipelined regardless of `ext4` vs `tmpfs` and uses `197–207 MB` RSS during the 162k write burst. With `SQLITE_DEFAULT_MEMSTATUS=0`, lock-free DSHT writer routing, and per-batch `memidx` updates, `zion-relay` standalone reaches `62k–77k ev/s` (`ext4`) / `90k–101k ev/s` (`tmpfs`) and DSHT 4-shard reaches **`101k–108k ev/s` (`ext4`) / `108k–116k ev/s` (`tmpfs`)** at `125–151 MB` RSS — **3.75×–4.25× `strfry`**.
- **Reads & Fan-Out vs `strfry`:** `zion-relay` (both standalone and DSHT 4-shard) now beats `strfry` on `authors` (+25–30%), `kinds` (+30–34%), `#p` (+20–26%), and `#e` (DSHT4 +5%), matches on `ids` (via `storage/index.sqlite` batch routing with resident-shard fallback), delivers 250-sub live fan-out at **~75× lower p50 latency** (`1.7–1.9 ms` vs `134–142 ms`), and cuts 100-sub concurrent RW p99 write latency by **~2.5×–3×** (`38–50 ms` vs `106–124 ms`). Trade-off: `zion-relay`'s per-subscriber memory footprint at 250 concurrent subscribers is higher (`240–289 MB` `VmHWM` vs `strfry`'s `92–96 MB`).
- **NIP-01 & `khatru` Semantics:** Strict NIP-01 ordering (`created_at DESC, id ASC`), `limit`, `ids` deduplication, exact tag recheck, atomic post-commit `memidx` visibility, and immediate read-after-write consistency are preserved across all 4 shards.
