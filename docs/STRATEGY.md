# Strategy: where nostrogotho wins relays (2026-11-30, America/Chicago)

The aim is not only a faster relay. Every relay that runs our software, and
every relay we work with, counts. This page covers where those relays are,
what hurts their operators, which way in is cheapest for us (the wedge), and
in what order to expand.

Labels: **[F]** measured or read from a source named here; **[E]** an
estimate, with how it was made; **[S]** speculation or judgement.

**Owner decisions of 2026-12-05 (t74u), applied below; the analysis is kept:**
- **Web of trust is now in scope** and no longer just "not a wedge": see
  docs/WOT.md. **Built (branch trust1, 2026-12-12, XΞS t82u-t87u):** on by
  default, one owner key, rings 0..1000 (default 3; 6 generally covers the network) with a vouch threshold
  (default 2), DMs only from people the recipient follows after AUTH (t92u), trust-first acquisition, one
  `ban_file` of npubs; haven / wot-relay keys map one to one (WOT.md 7).
- **Push mirroring (strfry stream and router, haven blastr) is REQUIRED.**
- **DEFERRED:** strfry-style write-policy plugins ("we may want to handle this
  differently") and the nostream migration work (a note to track).

## 1. The landscape [F]

Source: NIP-66 kind-30166 relay-monitor events (12,500 events from
relay.nostr.watch, relaypag.es, monitorlizard, damus and nos.lol), read-only,
fetched 2026-11-30. The software comes from the NIP-11 `software` field. We
keep the newest event per relay URL. Raw data and scripts:
`/workspace/bench/strategy/` (nip66_raw.json, landscape.txt, persoft.txt).

**1,676 relays seen in the last 14 days, by software:**

| software | relays | share |
|---|---|---|
| strfry (C++, LMDB) | 414 | 24.7% |
| khatru family (haven 215, khatru 192, wot-relay 26, sw2 7, chronicle 6, pyramid 2) | ~448 | ~26.7% |
| nostr-rs-relay (Rust, SQLite/Postgres) | 263 | 15.7% |
| other / custom (ngit-grasp 27, block/buzz 17, armada 12, nfdb 9 ...) | 278 | 16.6% |
| unknown (no NIP-11 software field) | 134 | 8.0% |
| nostream (TypeScript, Postgres + Redis) | 36 | 2.1% |
| rnostr, nostrcheck, nosflare, ditto, zooid, chorus ... | each < 1.3% | |

The khatru family was confirmed from each project's go.mod.

**What the NIP-11 documents advertise.** The table counts relays with a
parseable NIP-11 document. Supported NIPs are advertised, not tested.

| software | n | NIP-42 | 45 | 50 | 77 | 86 | paid | auth required | restricted writes |
|---|---|---|---|---|---|---|---|---|---|
| strfry | 447 | 118 | 294 | 9 | **391** | 38 | 14 | 13 | 9 |
| nostr-rs-relay | 263 | 30 | 2 | 1 | 1 | 0 | 4 | 0 | **108** |
| haven | 215 | 215 | 214 | 2 | 3 | 215 | 0 | 0 | 1 |
| khatru (plain) | 100 | 95 | 61 | 8 | 19 | 80 | 0 | 0 | 11 |
| nostream | 36 | 11 | 16 | 11 | 0 | 0 | **17** | 0 | 10 |

- Across all relays, the share advertising each NIP:
  - NIP-1: 94%
  - NIP-11: 93%
  - NIP-9: 90%
  - NIP-40: 81%
  - NIP-70: 61%
  - NIP-45 and NIP-42: 52% each
  - NIP-77: 35%
  - NIP-86: 32%
  - NIP-50: 13%
  - NIP-59: 10%
  - NIP-29: 7%
- 3% of relays require payment and 4% require AUTH.
- nostrogotho lists 86 since 2026-12-05 (branch `nip86`) when `nip86 = auto` (the default) and an admin and a URL resolve; `nip86 = off` hides it.
- Versions in use:
  - strfry: 1.1.3 (92), 1.1.0 (81), 1.0.4 (71).
  - nostr-rs-relay: 0.10.0 (147), 0.9.0 (82); its latest release is 0.10.0 (see COMPETITIVE-GAPS).
  - nostream: spread from 1.22 to 3.15.
- nostream: v3 is maintained until 2026-12-31 and a Rust rewrite is announced as v4 (project README, read during t60u).
- khatru: now maintained as part of fiatjaf.com/nostr. Its old repository is in maintenance.

**Where we stand [F]** (docs/COMPETITIVE-GAPS.md, docs/BENCHMARKS.md):
- **Conformance.** relay-tester required checks: 39/39, the same as strfry. khatru scores 35/39 and nostr-rs-relay 31/39.
- **Fan-out.** At 2M messages/s the delivery delay p50 is 2.7 ms for us. strfry is 3.4 s behind, khatru 1.8 s and nostr-rs-relay 2.7 s.
- **Disk.** 340 B/event for us (including FTS and the tag index). strfry uses 1,171, khatru 443 and nostr-rs-relay 882.
- **Idle memory per connection.** 605 B for us against strfry's 296. This is our one clear loss.
- **Fairness (this task, docs/FAIRNESS.md).** One abusive connection no longer stalls the relay.
- **Advertised NIPs.** 1, 9, 11, 13, 16, 17, 29, 33, 40, 42, 43, 45, 50, 59, 62, 67, 70 and 77. NIP-77 is off by default.

## 2. What operators pay for and complain about

| pain | evidence | our answer today |
|---|---|---|
| **Cost** (RAM, disk, VPS size) | [F] strfry's LMDB uses 3.4x our disk per event. [S] Most relays run on small VPSes, so disk and RAM set the monthly bill. | 340 B/event; one binary; SQLite file |
| **Spam / abuse** | [F] 108 of 263 nostr-rs-relay relays restrict writes, and the WoT relays (haven, wot-relay) are ~14% of all relays. [F] Before this task, one client sending #r-miss REQs added 290 ms to every user's live delivery on our relay. strfry has no per-IP limits without a plugin. | PoW, GCRA rate limits per IP and per pubkey, in-process plugins, and now fair query scheduling. Missing: an external write-policy plugin compatible with strfry's protocol (P1). |
| **Moderation** | [F] 32% advertise NIP-86 (all of haven, 80% of khatru). | NIP-86, all 32 methods (2026-12-05, branch `nip86`): runtime bans and allow lists for pubkeys, events, kinds and IPs, NIP-11 name/description/icon, NIP-43 claims and roles, and a NIP-56 report queue. Changes are durable before the reply |
| **Sync / backfill** | [F] 87% of strfry relays advertise NIP-77 negentropy. strfry router and stream setups are common. | NIP-77 server (off by default); acquire (pull, cursors, NIP-77 repair); push mirroring with a durable per-upstream cursor (`mirror`, branch `mirror1`). |
| **Migration risk** | [S] An operator will not switch unless the switch can be undone in one command. | `--export/--import` in strfry JSONL format, both directions (done) |
| **Paid relays** | [F] only 3% require payment, but nostream relays are half paid (17/36) | NIP-43 membership; no payment flow |
| **Ops** | [S] upgrades, metrics, Docker, config reload | Docker, /metrics, one static binary, config hot reload (SIGHUP / file change, `config_reload = 1`, tests/test_reload.py), TLS in the relay (wss:// on vendored BearSSL, nginx optional, certificate reload on file change, 2026-12-06, branch `tls1`), live restart (SIGUSR2: every connection, TLS included, crosses the exec with its subscriptions; no disconnect, ~0.4 s pause; docs/TLS.md, docs/DEPLOYMENT.md). |

## 3. The wedge

The wedge has to be the cheapest move that switches the most relays that are
already unhappy. In order:

### W1. Replace nostr-rs-relay: "same SQLite file in, 8 conformance bugs out" (best wedge) [S, based on F]

- **Why this segment.**
  - [F] 263 relays (15.7%).
  - [F] The software fails 8 of 39 required relay-tester checks: newest-first order, `limit:0`, superseded replaceable events, `a`-tag deletes, deleted events re-sent.
  - [F] Almost no NIP-42, 45, 50 or 77 is advertised.
  - [F] The latest release (0.10.0) is what most operators already run, which suggests a slow cadence.
  - [F] It is SQLite, like us, so a migration is a file read, not a database port.
  - [F] 108 of these relays restrict writes, which matches our pubkey allow-lists and NIP-43.
- **What to build:**
  - `--import-nostr-rs-relay <path/nostr.db>`: read its `event` table and stream the events through our normal admission path, the same as `--import`. [E] The table should hold the serialized event JSON; check this against their migrations before building. Estimated effort [E]: S, 1–2 days, mostly fixture tests with their schema versions.
  - A config translator from its `config.toml` (limits, whitelist, NIP-42, PoW) to `nostrogotho.conf`. Estimated effort [E]: S.
- **The pitch:** your clients stop getting old profiles back and you gain search, COUNT, AUTH, sync and fairness. Your database is imported in minutes. [E] At about 20k events/s through admission (2.3 s for 50k on this box), 10M events take about 10 minutes.

### W2. Drop in for strfry: "keep your plugins, your sync and your config" [S, based on F]

- **Why this segment.**
  - [F] The largest single software, with 414 relays.
  - strfry relays are healthy and maintained, so they switch only for a clear gain:
    - [F] Fan-out: strfry fell seconds behind at 2M messages/s; we deliver in ms.
    - [F] Fairness: strfry's QueryScheduler time-slices but has no per-connection fairness or cost accounting; see FAIRNESS.md.
    - [F] Disk: 3.4x less.
- **What to build:**
  1. **DEFERRED (owner, 2026-12-05):** the strfry write-policy plugin protocol: JSON lines over stdin/stdout, as used by relay.tools. Previously planned P1; estimated effort [E]: M, 2–3 days. Analysis kept for when it is revisited; nothing else depends on it (docs/WOT.md §2.4).
  2. A `strfry.conf` → `nostrogotho.conf` translator. It must switch on NIP-77 for migrants, because 87% of strfry relays advertise it and their peers sync against them. NIP-77 stays off by default for new installs, which is the hard constraint.
  3. Import of a strfry export, which is already done.
  4. **REQUIRED (owner, 2026-12-05), now done** (branch `mirror1`, local): push mirroring ("stream up", and haven's blastr). `mirror = <url> push|pull|both [auth] [filter]`, at-least-once with a durable cursor, unlike strfry stream (memory cursor) and blastr (fire and forget). Remaining: hot reload of mirror lines. Web of trust can later act as its filter (docs/WOT.md §6.9).
- **Risk [S]:** strfry operators are the most technical. Benchmarks will be checked; publish only what we can reproduce (BENCHMARKS.md).

### W3. Catch nostream's end of life (2026-12-31): a small, timely segment [F + S]

**DEFERRED (owner, 2026-12-05):** track this segment, do no migration work for now. The analysis below stays; the 2026-12-31 date is a fact, not a plan.

- [F] 36 relays, half of them paid. A Postgres-to-JSONL path (`psql \copy` of the event JSON, then `--import`) is a documented recipe, not code [E: XS].
- [S] These operators are about to choose a platform anyway. A migration guide published before 2026-12-31 costs one day.
- Payment is the gap. We cut it as a feature (see §4); NIP-43 membership plus an external payment hook is the fallback.

### Not a wedge (now): the khatru family (~27%)

- **Update 2026-12-05 (owner decision; docs/WOT.md):** web of trust is no longer just "not a wedge". [F] On 2026-12-05 the GitHub API shows both haven and wot-relay **archived** (last pushes 2026-11-14), yet they run on 215 and 26 relays; WoT-flavoured software (haven, pyramid, wot-relay, chronicle) is 336 of 1,676 relays (20.0%). A WoT mode is therefore a way to give 241 unmaintained relays a maintained home, and a spam answer for everyone else. The specification is docs/WOT.md; it is built (2026-12-12, see above).

- [F] haven and wot-relay are applications with their own product: a personal outbox/inbox relay, WoT filtering and Blossom. Their operators chose the product, not the storage.
- [S] Replacing khatru would mean rebuilding haven. The cheaper path is to be the best upstream for them:
  - fast NIP-77 sync targets;
  - conformance they fail (khatru 35/39) documented as interop notes.
- NIP-86 was reconsidered and implemented (2026-12-05): all 215 haven relays advertise it, and haven/khatru admin clients can drive nostrogotho the same way.

### The benevolent part [S]

- Win by being the safest choice, not by locking people in:
  - Export back to strfry format works today, so leaving is one command.
  - Conformance results and benchmark scripts are public and reproducible.
  - Bugs found in other relays (the relay-tester failures above) are reported upstream.
- That makes us the reference others are measured against. Operators trust a relay they can leave, which is why they stay.
- Measure the territory by the same NIP-66 monitors that produced §1:
  - Track our `software` share monthly.
  - Count the relays that sync with ours over NIP-77.

## 4. Sequencing, trade-offs and cuts

| # | step | why now | effort [E] | cost / risk |
|---|---|---|---|---|
| 0 | **Fairness (this task)** | Removes the one-client-stalls-everyone failure. The abuse story is the opening line of every pitch. | done | +1 thread pool; boundary semantics covered by tests |
| 1 | nostr-rs-relay importer + config translator (W1) | biggest unhappy segment, cheapest migration | S (2–4 d) | their schema versions 0.8–0.10 need fixtures |
| 2 | nostream migration guide (W3) | hard deadline 2026-12-31 | XS (1 d) | small segment. **DEFERRED** by the owner 2026-12-05 (track only) |
| 3 | strfry plugin protocol + conf translator (W2) | largest segment; plugins are their moderation | M (3–5 d) | IPC off the writer thread, timeouts, fail-open/closed choice. **DEFERRED** by the owner 2026-12-05 (plugin half only; the conf translator is not part of that decision) |
| ✔ | push mirroring (strfry stream up / router; haven blastr) | unblocks strfry sync topologies | M | **REQUIRED** by the owner 2026-12-05; **done** (branch `mirror1`, local): durable cursor, OK-aware retries, AUTH, /metrics |
| 4b | **web-of-trust mode** (docs/WOT.md) | 336 relays run WoT software, two of the three big projects are archived | S1 3–4 d, S2 3–4 d, S3 2–3 d [E] | **specified 2026-12-05, not built**; decisions D1–D20 open |
| 5 | ~~config hot reload~~ **done** (`config_reload = 1`; tests/test_reload.py) | ops parity with strfry, nostream and rnostr | M | swap read-mostly state safely |
| 6 | cost-based per-IP query budget (FAIRNESS.md future) | turns fair into fair and cheap for the operator | S–M | NAT false positives; needs evidence first |
| 7 | idle memory per connection 605 → ~300 B | the one benchmark strfry wins | M | |
| 8 | zero-downtime restart (binary upgrade, startup-only settings) | strfry has it (two processes, REUSEPORT), nginx and haproxy have it; an operator on a public relay expects upgrades without a blip | done (2026-12-05; live connections 2026-12-06) | re-exec in place keeps one SQLite writer; open connections and their subscriptions are handed to the new image, none is closed; cuts and invariants in ARCHITECTURE §5.1 and TLS.md |
| ✔ | NIP-86 management API | 32% advertise it; needed for the khatru/haven segment | M | **done** 2026-12-05 (branch `nip86`, local): all 32 methods, NIP-98 auth, durable before reply |
| ? | permessage-deflate | mobile bandwidth | M–L | **owner decision** (no new deps) |

**Cut, or deferred without a date:**
- Built-in payments (3% of relays).
- Blossom/NIP-96 media (a separate service; khatru apps own that space).
- A native Windows relay (operators run Linux; the nob_win.c path is kept).
- More NIP-29 and NIP-43 features (7% and 6% advertise them).
- Phase E (deferred by constraint).

**Trade-offs we accept:**
- NIP-77 stays off by default, which costs a little out-of-the-box sync appeal. The strfry translator switches it on for migrants.
- One SQLite writer with FULL sync makes publish fsync-bound on slow disks: strfry is steadier on this VM. We keep it because an OK means the event is durable.

## 5. Honest unknowns

- [S] Why operators chose their software. No survey was run, so the pains in §2 are inferred from configs and NIP-11 documents, not from interviews.
- [S] How many of the 134 relays reporting "unknown" are strfry or khatru with the software field stripped.
- [F/S] Monitor coverage. NIP-66 monitors see only relays that someone announced, so private and paid relays are under-counted.
