# Web of trust (WoT)

The relay accepts writes only from people its owner trusts, directly or
through the owner's follow graph. This is the spec. The code is
`src/nips/wot.c` and the ban file in `src/util/ratelimit.c`; the tests are
`tests/test_wot.py`. The decisions are XΞS's (t74u, t80u, t82u, t85u, t87u, t90u, t91u, t92u);
what t92u changed (DMs, trust-first fetch, firehose off) is in
docs/RELEASE-NOTES-trust.md.
The earlier 16k-word design (observe mode, read gating, prune commands,
NIP-85 and more) was cut back to this. It is in git history at 57652c4.

## 1. Goal

An operator runs a personal or community relay that does not fill with
spam, without approving people one by one: "trust whom I trust, a bounded
number of hops out". DMs have their own rule: a user receives them only
from people they follow, over an authenticated connection (XΞS t92u; see
"Direct messages" in docs/RELEASE-NOTES-trust.md). One file holds the bans. It works the same for anyone moving over
from haven or wot-relay.

## 2. Requirements

| # | Requirement | Source | Verdict |
|---|---|---|---|
| R1 | Gate writes by the owner's follow graph (kind 3) | XΞS t74u | kept |
| R2 | Simple, first principles, strategic, compatible with haven / wot-relay | XΞS t80u | kept (this document) |
| R3 | One owner key: `owner = npub/hex` (= `relay_pubkey`) | XΞS t82u | kept |
| R4 | Depth 0: ring 0 only (owner, NIP-86 admins). The old "DMs to the owner" part (kind 4 from ring 1, kind 1059 from anyone) is replaced by R22 | XΞS t82u, DM part superseded by t92u | changed |
| R5 | Depth 1 adds the follows, each further depth one more ring; range 0..1000, default 3; 6 generally covers the whole network, nothing above it is refused | XΞS t82u, t87u, t98u (was 0..3, default 2; 0..6 at t87u) | changed t98u |
| R6 | `wot_vouches` (default 2, 0 = off) applies from hop 2; alias `wot_minimum_followers` | XΞS t82u, t87u (was 3) | kept |
| R7 | Voucher rule: rings built outward; hop N >= 2 needs >= `wot_vouches` distinct accepted followers from nearer rings; rejected keys never vouch and do not extend the graph | XΞS t85u (t84u's "core only, delete depth 3" withdrawn) | kept |
| R8 | `ban_file`: one npub per line, reloaded on SIGHUP and on change, wins over WoT and the allow list; NIP-86 ban/unban edit it atomically; DB bans migrate | XΞS t82u | kept |
| R9 | On by default; on without an owner refuses to start: "set owner = <npub> or wot = off" | XΞS t82u | kept |
| R10 | O(1) admission from an immutable snapshot built off the writer; one SQLite writer; outbound I/O never blocks it; plugin interface; SIGUSR2 / `./nob upgrade` keep working; no new dependency | XΞS t80u brief (hard constraints) | kept |
| R11 | Missing follow lists are fetched through the existing acquire machinery | XΞS t80u brief | kept |
| R12 | Gate reads (`wot_read = member`) | assistant (old spec) | cut |
| R13 | Observe mode, `--wot-explain`, `--wot-dump` | assistant | cut |
| R14 | Multiple roots, ignore/allow/deny lists inside WoT | assistant | cut (one owner, R3; the NIP-86 allow list and the ban file cover the rest) |
| R15 | Shrink guards, prune commands, metrics beyond the build log line | assistant | cut |
| R16 | NIP-85 trusted assertions, kind 10084, rate classes per ring, PoW bypass, import / mirror filtering | assistant | cut |
| R17 | Carry the snapshot across a SIGUSR2 exec | assistant | deferred (rebuild costs ~0.45 s at 100k members) |
| R18 | Depth 3 | deleted at t84u, re-added at t85u | kept (the add-back); t87u widened the range to 6 |
| R19 | Stop building when a ring adds no one | XΞS t87u | kept |
| R20 | `wot = on` makes `acquire` default to 1 (an explicit `acquire = 0` wins), so missing kind 3 lists are fetched | XΞS t91u | kept |
| R21 | `acquire_firehose` defaults to 0; with wot = on acquisition is trust first: the owner's kind 3 / 10002, then each ring's kind 3, then acquire_filter events of accepted authors only, by author (NIP-65 outbox where known). Firehose + trust: admission unchanged | XΞS t92u | kept (RELEASE-NOTES-trust.md 2) |
| R22 | DMs (kind 4, 1059, 21059) to any user X only over a NIP-42 AUTH-ed connection whose key X's stored kind 3 follows (kind 4: signed by that key); the WoT does not decide DMs; same with wot = off | XΞS t92u | kept (RELEASE-NOTES-trust.md 1) |
| R23 | A DM naming more than one recipient other than the sender (nonstandard) only from a trusted sender: owner, admin, allowed author, NIP-43 member, and with wot = on anyone the snapshot accepts (wot_depth / wot_vouches); with wot = off the owner / admins / allowed / members. Each recipient must still follow the sender | XΞS t94u | new (RELEASE-NOTES-trust.md 8.1) |
| R24 | Kind 4 (NIP-04) is refused unless allow_kind4 = 1 (default 0) | XΞS t94u | new (RELEASE-NOTES-trust.md 8.2) |
| R26 | An author who enters the web of trust is fetched from the next refresh on, back to the one acquisition history (acquire_history_secs, default 7 days, 0 = all time), from his own progress (the backfill resumable per page, t96u), and served like any stored author; authors already fetched are not read again | XΞS t95u, t96u | new (RELEASE-NOTES-trust.md 9) |
| R25 | A mirror push skips events whose author is banned or no longer admitted by the web of trust, checked when the row is reached; pulled events go through the normal admission | XΞS t94u | new (RELEASE-NOTES-trust.md 8.4) |

## 3. Cut list (and add-backs)

Cut: read gating, observe mode, explain/dump commands, multiple roots,
WoT-internal allow/deny/ignore lists, shrink guards, prune commands, NIP-85,
kind 10084, per-ring rate classes, PoW bypass, filtering of imports and
mirrors, gift-wrap AUTH identity, inbox rules beyond DMs to the owner,
snapshot hand-over across exec, a separate WoT metrics endpoint.

Added back: DMs and gift wraps to the owner (t82u; replaced at t92u by the
follow-based DM rule, 4.3), and depth 3 (deleted at t84u, re-added
at t85u: the 10% add-back; t87u then set the range to 0..6, t98u to 0..1000).

## 4. Design

### 4.1 Rings

- Ring 0 is the owner plus the NIP-86 admins (`nip86_admins`).
- Ring 1 is everyone ring 0 follows (their newest stored kind 3). They are
  accepted outright.
- Ring N >= 2 holds the keys first reached at hop N: followed by an
  accepted key in ring N-1 and by no accepted key nearer in. Such a key is
  accepted only when at least `wot_vouches` distinct accepted keys follow
  it. Any accepted follower of a hop-N key is in ring N-1, since a nearer
  one would have put the key nearer.
- A key is judged once, at its shortest hop. A rejected key does not come
  back at a later ring, never vouches, and its follow list extends nothing.
- `wot_vouches` = 0 or 1 means one accepted follower is enough.
- The build stops early when a ring adds no one (nothing further out can
  be reached).

`wot_depth` caps the rounds (how many hops from ring 0); `wot_vouches`
filters each round from ring 2 on (how much agreement a newcomer needs).
They are independent: a deep graph with a high vouch count stays tight, a
shallow one with 0 vouches stays small.

The outer rings need the follow lists of the inner ones stored here. A
ring-N key is found only through stored kind 3 lists of ring N-1. So at
depth 3 and more, mirroring or acquiring kind 3 matters: pull kind 3 from
upstreams (`acquire = 1`, or `mirror = <url> pull {"kinds":[3]}`). The
build also asks the acquisition upstreams for missing lists by itself
(4.5). Without those lists the outer rings stay empty, which is safe but
narrow.

Trade-off (XΞS t85u): a cluster that gets `wot_vouches` of its accounts
accepted can vouch its own accounts into the next ring, and so on outward.
`wot_depth` bounds how far that goes. At depth 2 the vouchers are all ring
1, so the owner's and admins' own follows. From depth 3 on (the default)
the vouchers include keys the owner only knows second-hand. Raise
`wot_vouches` or lower `wot_depth` to tighten.

The choice of who vouches lives in the build loop: votes for ring N come
from the lists of ring N-1's accepted keys only.

### 4.2 Admission by `wot_depth`

| depth | accepted |
|---|---|
| 0 | ring 0 (no follow lists are read) |
| 1 | + ring 1 |
| 2 | + ring 2 |
| 3 (default) | + ring 3 |
| 4 .. 1000 | + rings 4 .. N (6 generally covers the whole network; the build stops at the first ring that adds no one, so a deep setting costs nothing past the last ring with keys) |

Exempt at every depth: the owner, the relay's own key, NIP-86 admins and
allow-listed authors (`allowpubkey`), NIP-43 members. So the allow list is a
union with WoT. Bans (4.4) are checked first and always win.

### 4.3 DMs

DMs are not judged by the web of trust (XΞS t92u). A kind 4, 1059 or 21059
p-tagged to X is accepted only over a NIP-42 authenticated connection as A,
when X's stored kind 3 follows A (every "p" user's, except A's own copy, with
no cap on their number; served only to the participants, XΞS t93u;
for kind 4, A must be the signer). Not authenticated: "auth-required:".
Authenticated but not followed, or X has no list here: "restricted:". The
rule is the same with wot = off. An event naming more than one recipient
other than A is nonstandard (NIP-17 sends one wrap per recipient): it is
accepted only from a trusted sender (R23: the owner, admins, allowed authors,
NIP-43 members and, with wot = on, every key the snapshot accepts at
wot_depth / wot_vouches), and each of its recipients must still follow A. Kind
4 is refused unless allow_kind4 = 1 (R24, "blocked:" naming NIP-17). Since a kind 3 is stored only when its
author passes the WoT, with wot = on the recipients are in effect members,
while senders only need the recipient's follow. Details, edge cases,
references (haven's inbox) and the privacy cost: docs/RELEASE-NOTES-trust.md
section 1.

### 4.4 Ban file

`ban_file` (default `bans.txt`, relative to the working directory) is a
text file:

    # comments and blank lines are fine
    npub1...            # reason
    3bf0c63f...         (64 hex also works)
    pubkey <hex>        (the older form)
    ip 203.0.113.7

A missing file means no bans. The file is re-read on SIGHUP, on a config
reload, and within about 1 s of a change (a hand edit). NIP-86
`banpubkey` appends "npub # reason", and `unbanpubkey` / `allowpubkey`
remove the line. Each edit writes a temporary file, fsyncs it, renames it
over the old one and fsyncs the directory, then reloads. The write happens
on the HTTP loop thread, never the writer. Lookups go through a hash index,
O(1). At first start, bans from older versions (the database's NIP-86
`ban_pk` rows) are moved into the file and the rows are deleted.
`listbannedpubkeys` reports file entries as `"source": "file"`.
`banned_pubkeys =` in the config still works and cannot be lifted over
NIP-86.

### 4.5 Build

- One thread with its own read-only SQLite connection builds the snapshot.
  It does one pass per ring over the stored kind-3 lists of the previous
  ring's accepted keys, in batches of 500 authors, with a vote table keyed
  on the first 8 key bytes and one vote per list.
- The snapshot is an open-addressing table of {key, ring}. It is swapped
  whole under a read/write lock, and admission is one probe.
- `start()` waits for the first build, so a fresh start or a SIGUSR2 exec
  never serves without a snapshot. The relay is fail-closed until then,
  like haven and pyramid.
- A rebuild runs when a stored kind 3, 5 or 62 comes from a key whose list
  shapes the graph (a one-probe check on the writer), at most every
  max(1 s, 10 x the last build time). A rebuild also runs when
  `nip86_admins` changes, and in full every `wot_refresh_interval`.
- After every build, and every 30 s while any are missing, missing lists
  (graph keys with no stored kind 3, nearest rings first, up to 256) are requested from the acquisition
  upstreams through `nip_plugin_fetch_authors` (`acquire_fetch`). That needs
  `acquire = 1`, the default whenever `wot = on` and the config has no `acquire`
  line (XΞS t91u); `acquire = 0` turns it off, and the outer rings then see only
  lists published here. With `wot = off` the `acquire` default is unchanged (0).
  The accepted keys (nearest rings first; all of them unless the optional cap `acquire_interest_max` is set) are also the
  acquirer's authors of interest: their acquire_filter events are asked for by
  author, from his NIP-65 relays and his 3 ring-responsible relays (ARCHITECTURE.md 9.1, t98u), refreshed within 2 s of the graph
  growing (trust-first fetch, XΞS t92u, RELEASE-NOTES-trust.md 2). The broad
  acquire_filter stream (firehose) is off unless `acquire_firehose = 1` (default 0
  since t92u); with it on, admission is unchanged. Fetched lists come in
  through the normal pipeline and trigger the next rebuild.
- Log line: `wot: depth D, N in graph (rings a b c ...) from L lists, M
  missing; built in X ms, snapshot K KiB, vote table V KiB`. The ring sizes
  run from ring 0 to the outermost ring computed, so an early stop shows.

Measured: 1M follow edges over 2000 ring-1 lists gave 101.7k members, a
0.4-0.54 s build, an 8.4 MiB snapshot and a 4-6 MiB vote table. SIGUSR2 to
listening took about 4.0 s with WoT on vs 3.5 s with it off on the same
database.

NIP-11: `limitation.restricted_writes` is true while `wot = on`.

## 5. Configuration

| key | default | meaning |
|---|---|---|
| `wot` | `on` | on/off (also 1/0) |
| `owner` | (none) | the owner's npub or hex; the same field as `relay_pubkey` (either name, npub or hex) |
| `wot_depth` | 3 | 0..1000, see 4.2 (XΞS t98u; 6 generally covers the whole network) |
| `wot_vouches` | 2 | accepted followers a key at hop >= 2 needs; 0 = off; alias `wot_minimum_followers` |
| `acquire` | 1 with `wot = on`, else 0 | acquisition follows the WoT unless the config sets it (XΞS t91u) |
| `wot_refresh_interval` | 1h | full rebuild period (60 s .. 30 d) |
| `ban_file` | `bans.txt` | see 4.4 |

The `wot` keys take effect at the next start (a reload says so); a change to
`nip86_admins` rebuilds live. `wot = on` (the default) without an owner refuses to start, and
`--check-config` refuses it too:
`nostrogotho.conf: the web of trust (wot = on, the default) needs the
owner's key: set owner = <npub> or wot = off`

## 6. Reason texts

- `restricted: this relay only accepts events from its web of trust`
- `restricted: the web of trust is loading; try again in a moment` (no
  snapshot; not reachable in practice because start waits)
- bans: the existing `blocked: ...` texts

## 7. Migration

| haven | wot-relay | nostrogotho |
|---|---|---|
| `OWNER_NPUB` | `RELAY_PUBKEY` | `owner` |
| `WOT_DEPTH` 1 / 2 / 3 | (fixed 2) | `wot_depth` 0 / 1 / 2 (haven counts the owner as hop 1; we go up to 1000) |
| `WOT_MINIMUM_FOLLOWERS` | `MINIMUM_FOLLOWERS` | `wot_vouches` (or `wot_minimum_followers`) |
| `WOT_REFRESH_INTERVAL` (24h) | `REFRESH_INTERVAL_HOURS` | `wot_refresh_interval` |
| whitelist | (none) | NIP-86 `allowpubkey` |
| blacklist | (none) | `ban_file` (paste the npubs, one per line) |

Differences: haven and wot-relay count followers among all keys they
crawl, while we count only accepted ones (R7). Their graph is fetched from
public relays; ours is what the relay stores, plus what acquisition
fetches. Their DM rules differ: haven has separate inbox relays.

## 8. Deferred

- Keeping the snapshot across a SIGUSR2 exec (saves about 0.45 s per
  100k members of handover pause).
- Per-ring limits, and reasons that name the missing vouches.
- Using kind 10000 mute lists as negative votes.
- WoT on reads.

## 9. Compared to the reference (XΞS t89u: always compare to the official reference)

References read at these commits:

- bitvora/wot-relay master 8d86e3e (2026-11-14, archived)
- bitvora/haven master 59ded4d (2026-11-14, archived)
- nostr-protocol/nips f6a79e4: there is no WoT NIP. NIP-85 defines trusted
  assertions from service providers, not a relay write policy. NIP-17 line
  110 and NIP-59 lines 102-104 say gift wraps are signed by random keys, so
  pubkey reputation cannot gate them, and recommend NIP-42 AUTH.
- strfry e96f967 has no built-in WoT. Its write policy is an external plugin
  (strfry.conf:131-135, docs/plugins.md:35).
- khatru 9f99b98 has no built-in WoT either. It offers policy hooks
  (policies/*.go) that wot-relay and haven build on.

| aspect | wot-relay 8d86e3e | haven 59ded4d | nostrogotho trust1 |
|---|---|---|---|
| root(s) | RELAY_PUBKEY, one key (main.go:407) | OWNER_NPUB plus the whitelist file; their connections are merged (config.go:87,145; docs/wot.md) | owner (= relay_pubkey) plus nip86_admins |
| hops / depth | fixed: the owner's follows and their follows (main.go:585-660) | WOT_DEPTH 0 off, 1 owner+whitelist, 2 +follows, 3 +follows' follows (simple_in_memory.go:87-124) | wot_depth 0..1000 rings (default 3), built outward, early stop |
| follower threshold | MINIMUM_FOLLOWERS (code default 1, main.go:316-317; .env.example 5). Applies to every key, direct follows included, except the keys the owner follows: those get one vote per copy of the owner's list returned by the seed relays (main.go:589-604). Counted over the owner's list plus every direct follow's list, trusted or not. Old counts are carried into the next refresh (main.go:565-569) | WOT_MINIMUM_FOLLOWERS (code default 0, config.go:123; .env.example 3). Applies only at depth 3, and direct follows are kept whatever their count (simple_in_memory.go:113-119, 216-221). Counted over the seeds' and direct follows' lists | wot_vouches (default 2). Applies from ring 2; rings 0-1 are never filtered. Counted only from accepted keys in earlier rings; judged once at the shortest hop |
| refresh | every REFRESH_INTERVAL_HOURS (default 3 h, main.go:309-313, 688) | every WOT_REFRESH_INTERVAL (default 24 h, config.go:125) | a relevant kind 3/5/62 change (at most every max(1 s, 10 x build)), plus a full rebuild every wot_refresh_interval (1 h) |
| where lists come from | crawls SEED_RELAYS (12 built-in relays) for kind 3 (main.go:55-66, 589, 648) | crawls its import seed relays for kind 3 (simple_in_memory.go:104, 145) | stored kind 3. Missing lists are fetched by author (kinds 0, 3, 10002) from acquire_relays; acquire = 1 is the default with wot = on (t91u) |
| DMs / gift wraps | kind 4 always refused; 1059 only if its throwaway author is trusted, i.e. never in practice (main.go:212-214) | inbox: kind 4 refused; 1059 accepted if the author or the AUTH user is in the WoT, and it must p-tag the owner or a whitelisted key (policies.go:49-61, 255-283; init.go:551-554) | (t92u) kind 4 / 1059 / 21059 to any user X only from an AUTH-ed key that X follows; not by WoT |
| bans / allow | IGNORE_FOLLOWS_LIST only (main.go:353) | blacklist file plus NIP-86 bans, checked before the WoT; whitelist file and NIP-86 allow (policies.go:64-99) | ban_file (npub per line), banned_pubkeys, kind 10084, NIP-86; all win over the WoT; NIP-86 allow list is a union with the WoT |
| no owner set | does not start: RELAY_PUBKEY is required (main.go:431-437) | does not start: OWNER_NPUB is required (config.go:87) | wot on without an owner refuses to start |
| before the first build | fail-open: accepts everything while the map is empty (main.go:200-206) | fail-closed (simple_in_memory.go:49-52) | fail-closed: start waits for the first build |
| caps | MAX_TRUST_NETWORK 40000, MAX_ONE_HOP_NETWORK 50000 | none | none |

Differences, ranked by impact:

1. **List source (high; addressed by t91u and t92u).** Both references crawl kind 3 from public relays.
   We use what is stored here, and since t91u / t92u wot = on turns acquire on and fetches the graph trust first.
   The original analysis follows. With acquire = 0 (the default) and no mirror
   pull, only lists published to this relay exist, so rings 2+ can starve.
   Proposed minimal fix, not implemented: when wot = on and acquire = 1, ask
   for the graph's missing lists by default. That already happens after each
   full build (fetch_missing). Adding kind 3 to the default acquire_filter
   would not help much, because the default filter only covers the last
   24 h. The better option is a documented default of acquire = 1 for WoT
   relays, or an operator note. Owner decision.
2. **Gift wraps (high; replaced by t92u: AUTH plus the recipient's follow, stricter than haven's per-owner WoT check).** wot-relay effectively drops NIP-17
   to the owner. haven accepts it from WoT members who authenticate. We
   accept any 1059 addressed to the owner, which lets NIP-17 in without
   AUTH but opens a spam path. The NIP-59 recommendation is AUTH. Owner
   decision if spam shows up.
3. **Threshold scope (medium).** wot-relay applies MINIMUM_FOLLOWERS to
   direct follows too; ours never filters ring 1. haven keeps direct follows
   like we do. Our "accepted vouchers only" rule is stricter than both from
   ring 3 on, which helps sybil resistance.
4. **Depth (medium).** The references stop at follows of follows. We go to
   6 rings, default 3 (= their second hop). At the default we include one
   more hop than either reference.
5. **Refresh (low).** Ours reacts to list changes within seconds; theirs
   refresh on a timer.
6. **Startup (low).** wot-relay is fail-open before its first build; we
   are fail-closed, like haven.

Migration with the same values:

- haven WOT_DEPTH 1/2/3 maps to our wot_depth 0/1/2. WOT_MINIMUM_FOLLOWERS
  maps to wot_vouches. At depth 2 the trusted set matches haven's except
  for lists we do not have stored.
- wot-relay MINIMUM_FOLLOWERS = N gives a different set whenever N > 1,
  because it can drop direct follows. With N <= 1 the sets match at our
  depth 2, again apart from stored lists.
