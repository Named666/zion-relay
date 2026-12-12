# Release notes: trust (branch trust1)

This release adds the web of trust (WoT) write policy, a direct-message rule,
and trust-first acquisition. It covers XΞS's instructions t74u through t92u.
Every choice below lists the decision, who made it, the reasoning, what the
reference implementations do, the trade-offs, and the known limitations.

The references are the NIP texts (nostr-protocol/nips f6a79e4), strfry
e96f967 and khatru 9f99b98 for the relay core, and bitvora haven 59ded4d and
wot-relay 8d86e3e for WoT and the DM inbox (XΞS t89u: "Compare to the
official reference implementation always."). The WoT design itself, with its
rings, vouches, ban file and migration, is in docs/WOT.md. This file covers
what t92u changed and why.

## 0. Summary of defaults

| key | default | changed in | note |
|---|---|---|---|
| `wot` | on | t82u | needs `owner`; refuses to start without one |
| `wot_depth` / `wot_vouches` | 3 / 2 | t87u | range 0..6 |
| `acquire` | 1 with wot on and no acquire line; else 0 | t91u | an explicit `acquire = 0` wins |
| `acquire_firehose` | **0** (was 1) | **t92u** | the broad acquire_filter live and backfill streams are off |
| `nip42` | 1 (lazy) | — | DMs need it; with `nip42 = 0` no DM is accepted |

## 1. Direct messages: only from people you follow, after AUTH (XΞS t92u)

> "Not everyone should be able to send anyone a DM! Users should ONLY receive
> DMs from people they follow AFTER they have authenticated the connection."
> — XΞS, pt92u

### 1.1 The rule

An event of kind 4 (NIP-04), 1059 (NIP-59 gift wrap) or 21059 (ephemeral gift
wrap) is accepted only when all of the following hold:

1. **The connection is NIP-42 authenticated** as some key A. If it is not,
   the relay answers `OK false "auth-required: DMs are accepted only from an authenticated sender; AUTH and send again"`
   and sends an AUTH challenge (NIP-42 lines 93-100).
2. **For kind 4, event.pubkey == A.** A kind 4 is signed by its real author,
   so a connection may only send its own. Otherwise:
   `restricted: a kind 4 DM must be signed by the authenticated sender`.
   A gift wrap is signed by a throwaway key, so for kind 1059 and 21059 the
   authenticated key is the only sender identity the relay has.
3. **A is not banned** (the ban file, `banned_pubkeys`, NIP-86):
   `blocked: this pubkey is banned from this relay`. haven checks the
   authenticated user against its ban list the same way (policies.go
   MustNotBeBannedToPost).
4. **The event names its recipients in "p" tags** (64 lowercase hex, at most
   16 distinct; more → `restricted: at most 16 recipients per DM here`,
   none or malformed → `invalid:`).
5. **Every recipient X other than A has a stored kind 3 that p-tags A.**
   - No stored kind 3 →
     `restricted: recipient <16 hex>... has no follow list here; they receive DMs only from people they follow`.
   - A kind 3 that does not name A → `restricted: recipient <16 hex>... does not follow you; ...`.
   - A database read error → `error: could not read the recipient's follow list; try again` (fail closed).
   - A's own copy (p = A, which NIP-17 senders publish for their own inbox)
     needs no follow.

Kinds 13 (seal) and 14 (chat rumor) are refused with `invalid:`. NIP-17 and
NIP-59 say they travel only inside a wrap. A bare 13 or 14 on a relay is a
client bug that leaks the sender, or the rumor itself.

**The read side is unchanged.** Kinds 4, 1059 and 21059 are served only to an
authenticated author or "p" recipient. A REQ or COUNT for them without AUTH
gets `CLOSED auth-required:`, a kind-less REQ withholds them and ends with the
NIP-67 "auth" hint, and live delivery goes to the authenticated recipient
only. tests/test_dm.py covers this.

Code: `nip17_dm_admit` in src/nips/nip17.c, called from the NIP-17 plugin's
`accept_publish` on a worker thread. The follow check is one indexed
`scan_records({kinds:[3], authors:[X]}, cap 1)` per recipient on the worker's own
read connection. The writer is never involved and nothing is cached, so a
new or changed kind 3 takes effect on the next DM.

### 1.2 Who decided what

| choice | decided by | reasoning |
|---|---|---|
| AUTH before a DM is accepted | XΞS t92u | NIP-59 line 104 recommends exactly this: wraps use random keys, so only AUTH gives the relay a sender to judge |
| sender must be followed by the recipient | XΞS t92u | consent is the recipient's own follow list, which is stronger and more personal than the owner's graph |
| applies to every recipient X, not only the owner | XΞS t92u ("Users", plural) | |
| all recipients must follow A (not "any") | first principles | otherwise A could reach a stranger by adding one friend's p tag; NIP-17 wraps carry one p tag each anyway (17.md "Encrypting"), so this only constrains non-standard multi-p events |
| 16-recipient cap | first principles | bounds the per-event work (one indexed read per recipient) on a worker; NIP-04 kind 4 has one recipient and NIP-17 wraps have one each, so real clients never get near it |
| kind 4 pubkey == A | first principles | otherwise anyone authenticated could replay or relay another person's signed kind 4 |
| 13/14 refused | first principles + NIP-17/59 text | never valid outside a wrap |
| nip42 = 0 → no DMs | follows from the rule | without AUTH there is no sender to check; `restricted:`, because no AUTH can be offered |
| same rule with wot = off | first principles (see 1.4) | |
| the WoT no longer decides DMs; depth 0 is ring 0 only | XΞS t92u supersedes t82u R4 | the old rule (1059 to the owner from anyone, kind 4 to the owner from ring 1) was an open spam path, as noted in WOT.md 9 |

### 1.3 Compared to the references

| | haven 59ded4d inbox (init.go:540-556, policies.go) | wot-relay 8d86e3e | strfry / khatru | nostrogotho |
|---|---|---|---|---|
| AUTH to write a DM | required (MustNotBeBlacklistedToPost: "auth-required:") | no | no rule (plugin / policy hook) | required |
| kind 4 | refused ("only gift wrapped DMs are supported") | refused | stored | accepted from the authenticated author when the recipient follows them |
| who may send | the event author **or** the authenticated user is in the owner's WoT (MustBeInWotToPost) | 1059 only if its random author is trusted (effectively never) | anyone | the authenticated user, followed by **each recipient** |
| who may receive | must p-tag the owner or a whitelisted key (MustTagWhitelistedPubKey) | — | anyone | anyone whose kind 3 is stored here (under wot = on, that means WoT members, see 1.4) |
| read gating | inbox served to authenticated owner / whitelist | none | none built in | authenticated author or p-recipient only |

Where we differ, and why:

- **Consent per recipient instead of the owner's graph.** haven is a
  single-user inbox, so "in my WoT" is the right test there. This relay
  serves many users, and XΞS asked for per-user follow consent.
- **Kind 4 is still accepted.** NIP-04 is deprecated but still widely used.
  Under the follow rule a kind 4 has the same consent check as a wrap, plus a
  signature tying it to the sender. Refusing it as haven does would break
  existing clients and gain nothing. Open question for the owner: drop kind 4
  like haven.
- **Fail-closed without a follow list.** NIP-17 (17.md line 77) says a user
  without a kind 10050 "is not ready to receive messages". A user without a
  stored kind 3 has given no consent signal, so we refuse.

### 1.4 Interaction with the web of trust and wot = off

- **DMs skip the WoT author check** (wot.c returns early for DM kinds) and
  are decided only by the rule above, at every `wot_depth`.
- **With wot = on, recipients are in effect WoT members.** A kind 3 is stored
  only if its author passes the WoT, so only members (and exempt keys: the
  owner, admins, allow-listed keys, NIP-43 members) have a follow list here.
  Senders need not be members: a member may receive DMs from someone they
  follow who could not publish a note here. This is intended. The
  recipient's own consent is the stronger signal for a private message.
- **With wot = off the follow check still applies.** XΞS's sentence is not
  conditioned on trust. The NIP-17 and NIP-59 texts also say random-key
  wraps defeat every pubkey-based anti-spam measure, so without this check
  a wot = off relay would be an open drop box for anyone who knows a
  recipient's pubkey. Anyone may still publish kind 3, so on a wot = off
  relay any user can opt in to DMs by publishing their follow list.

### 1.5 Edge cases

| case | behavior | why |
|---|---|---|
| A follows X but **X's kind 3 is not stored yet** | refused (`restricted: ... has no follow list here`) | X's consent lives in X's list, not A's. Once X's kind 3 arrives (published by X, or fetched by trust-first acquisition when X is a member), the next attempt is accepted. A client that retries later succeeds; the refusal text says why |
| **recipient with no kind 3 at all** | refused | no consent signal; NIP-17 treats a user without inbox relays as not ready |
| **multi-recipient kind 4** | every p must follow A | NIP-04 defines one recipient; extra p tags are non-standard |
| **1059 with several p tags** | every p must follow A | NIP-17 makes one wrap per recipient, each with one p tag |
| **kinds 13 / 14** | never stored (`invalid:`) | they are only valid inside a wrap |
| **kind 5 deletes of DMs** | kind 5 is not a DM kind, so it goes through the normal rules (WoT when on). A recipient deletes a wrap addressed to them, and the author deletes their own kind 4 (NIP-09, test_dm / test_nips) | under wot = on a recipient is a member, so their kind 5 is accepted |
| **NIP-17 clients that do not AUTH** | their DMs are refused with `auth-required:` | NIP-59 line 104 says clients SHOULD authenticate to such relays. We have not tested specific clients. A client that does not answer the challenge sees the OK false with the reason and the DM is not stored |
| **ephemeral gift-wrap author** | ignored for admission; the authenticated connection is the sender | the wrap's key is random by design (NIP-59). The relay cannot verify that the seal's real author is A: an authenticated A can relay wraps on behalf of others, and A, whom the recipient follows, answers for them. Bans on A stop that |
| **21059 (ephemeral wrap)** | same rule; never stored; delivered live to an authenticated p-recipient | |
| **imported or mirrored DMs** | never admitted, and acquisition no longer asks for them (section 3) | an import has no authenticated sender |
| **SIGUSR2 handover** | AUTH state survives (conn_save / conn_restore); a DM sent after the exec on the same connection is accepted | test_dm "handover" |
| **recipient replaces or deletes their kind 3** | effective on the next DM | the check reads the stored list every time |
| **mirror push** | stored DMs are pushed by a push line whose filter matches them; an upstream with this same rule refuses them (the mirror authenticates as the relay key, which the recipient does not follow) | known limitation, see section 6 |

### 1.6 Privacy cost

NIP-59 hides the sender from everyone, relays included, by signing the wrap
with a throwaway key. Requiring AUTH gives that up toward this relay: **the
relay learns that the authenticated key A sent a wrap to recipient X, and
when.** The operator, anyone with access to the relay's memory, or a TLS
terminator in front of it can link sender to recipient. Nothing about the
sender is written to the database or logged per DM, but the relay knows it
at admission time, and an operator could change the code to record it.
NIP-59 accepts this cost ("NIP-42 authentication is ephemeral ... it does not
fully undermine the privacy", 59.md line 104). The other side of the
trade-off is that without it, gift wraps are unfilterable spam. Users who
need sender privacy from the relay operator should use inbox relays they
trust (NIP-17 kind 10050).

## 2. Trust-first fetch and the firehose default (XΞS t92u)

> "Default firehose off, trust on. Trust-first fetch when trust is on. If
> firehose AND trust are on, then nothing should actually change functionally
> until trust is turned off." — XΞS, pt92u

### 2.1 What happens on startup and after each rebuild (wot = on, acquire on)

1. **The owner's kind 3 and 10002.** The first build finds the owner without
   a stored list and asks the upstreams by author for kinds 0, 3 and 10002
   (`nip_plugin_fetch_authors` → `acquire_fetch`, an "ngf" REQ). The owner's other
   acquire_filter events go in the targeted REQ at the same time, because
   the owner is an accepted author.
2. **Ring 1's kind 3.** Each rebuild (a stored kind 3 from a graph key
   triggers one) asks for the graph keys still missing a list, nearest ring
   first, up to 256 per build. The same is retried every 30 s while lists are
   missing. The acquirer drops a repeat for the same author within 10
   minutes (F_RECENT_S), so a retry costs nothing upstream.
3. **Later rings' kind 3**, the same way, as the graph grows.
4. **acquire_filter events for accepted authors only.** The WoT hands the
   acquirer its accepted keys (hop 1..depth+1, nearest ring first, capped at
   `acquire_interest_max` = 2000) as the authors of interest. Within 2 s of the
   graph growing, the acquirer recomputes its per-upstream author lists and
   sends batched by-author REQs ("ngt0".."ngt15", `acquire_authors_per_req` =
   200 authors each, limited by `acquire_max_subs_per_relay`). These REQs
   keep the existing windows and cursors: the first `since` is
   `acquire_targeted_lookback_secs` (7 days), then the durable "targeted"
   cursor.

**Outbox model.** Authors whose NIP-65 relay list (kind 10002, kept by the
projections in `author_relay`) names one of our upstreams are asked there.
Authors with no known relay are asked of every upstream. Up to
`acquire_hinted_relays` (8) further wss:// write relays named by the accepted
authors' 10002 lists are dialed and get their own author lists. With no one
trusted yet, no hinted relay is dialed. The fetch REQ for missing lists
(step 2) goes to all open upstreams, not by outbox: the author's 10002 is
usually exactly what is missing. Reused machinery: `st->interest` /
`st->hinted` now take the roots as an exact list (`expand = false`, keeping the
caller's order), and nothing new was added to the event path.

tests/test_wot_fetch.py checks this order against a scripted upstream: the
first kind-3 REQ names the owner, ring 1's lists come next, ring 1's notes
are asked before ring 2's, every kind-1 REQ names authors, no REQ ever names
a stranger, and a DM is never imported.

Code: `interest_authors` in src/nips/wot.c (under the snapshot's read lock),
`nip_plugin_set_interest_authors` / `nip_plugin_interest_bump` /
`nip_plugin_interest_gen` in src/nips/nip_plugin.c (two atomics), and
`wot_targeted` in src/core/acquire.c.

**Bug fixed on the way.** The first version passed the roots as a quoted CSV,
which the SQL root parser (split on commas, length 64) silently matched to
no one, so no targeted REQ was ever sent. test_wot_fetch caught it.

### 2.2 Firehose off by default

| | |
|---|---|
| decision | `acquire_firehose = 0` by default (XΞS t92u) |
| reasoning | Under the WoT almost everything a firehose streams is refused at admission. Measured on the w1 corpus: 95 125 accepted with WoT off vs 2 062 with it on, so about 98% of the bytes and verify work were wasted |
| reference | strfry stream/router subscribes to whatever filter the operator writes (no default). haven imports by author (the owner and whitelist, import.go:87-91), which is trust first. wot-relay crawls kind 0 and 3 by author (main.go:542, 584, 644) but archives notes with a firehose (kinds + since, no authors, main.go:752-760) that it filters by trust, which is our firehose = 1 + wot = on |
| trade-off | a WoT relay no longer sees events from members that the by-author REQs miss (a member's events on a relay that is neither in their 10002 nor an upstream). NIP-77 repair (`acquire_repair_secs`) needs the firehose window, so it is off too |
| how to get it back | `acquire_firehose = 1` |

### 2.3 Firehose and trust both on

With `acquire_firehose = 1` and `wot = on`, the live and backfill acquire_filter
streams run, and so do the trust-first by-author REQs. **Admission is
unchanged.** Every imported event goes through the same `accept_publish`
chain as a client's, so non-members are refused. The only difference is
bandwidth and CPU. Turning `wot = off` (next start) is what changes what gets
stored. test_wot_fetch A.3 checks both halves: the firehose REQ goes out, the
stranger's note is refused, and with wot = off the same upstream's stranger
note is stored.

### 2.4 Limits

- `acquire_interest_max` (2000) caps the by-author set, nearest rings first. A
  graph of 100k members gets by-author REQs for its 2000 nearest. Raise it
  (up to 20000) at the cost of more REQs per upstream. Open question: a
  higher default for WoT relays.
- An explicit `acquire_interest` line wins over the WoT authors (the operator
  chose them). An acquire_filter that names authors turns targeted REQs off,
  as before.
- `acquire_fetch_misses = 0` removes the fetch REQ, so the WoT can then learn
  only follow lists newer than the targeted lookback. The relay logs a
  warning.

## 3. Kind 4 and the backfill: what was kept and why (XΞS t92u item 2)

> "Why would you remove kind for and skip the empty first backfill? Do
> what's best and what most Nostr relays would do." — XΞS, pt92u

**96f6b4f (kept, and extended).** Upstream relays that gate DMs, as NIP-17
asks (strfry with a plugin, haven, nostr.wine and our own relay), answer an
unauthenticated REQ whose filter names kind 4 with
`CLOSED "auth-required: ..."`. NIP-01 and NIP-42 say CLOSED ends the whole
subscription, not only its kind-4 part. Since 57652c4 the default
acquire_filter named kind 4, so on such upstreams the live stream for every
kind was closed and resubscribed in a loop, and nothing arrived. The fix
removes the DM kinds rather than splitting the subscription:

- **First principles (delete before you split).** An imported DM can never
  be admitted, because the import has no authenticated sender (section 1).
  A separate kind-4 REQ would fetch events that are then refused, and it
  would still be CLOSED. Deleting the part beats isolating it.
- t92u extends this: kinds 4, 1059 and 21059 are cut from **any**
  acquire_filter or mirror pull filter, including the operator's, with a
  warning. A filter of only DM kinds is refused at startup.
- **Subscriptions are already split** by purpose, one REQ each: live "ngl",
  backfill "ngb", fetch "ngf", each targeted chunk "ngtK", repair "ngr". A
  CLOSED on one resubscribes that one with backoff and leaves the others
  running (test_acquire_bad "upstream CLOSED is resubscribed").
- **strfry router** (cmd_router.cpp:179) sends one REQ "X" per stream group
  per connection, and a CLOSED reaches the "Unexpected message" branch
  (cmd_router.cpp:426): the group stays dead until reconnect. Ours is per
  REQ and recovers. test_wot_fetch B checks this against an upstream that
  CLOSEs any REQ naming kind 4: kind 1 still arrives, no REQ names kind 4,
  and the warning is logged.

**4293ba4 (kept).** On first contact with an upstream, the backfill range is
[now - acquire_backfill_lookback_secs, live since]. With the default 24 h
lookback and the live REQ's own 24 h window, that range is empty. An empty
backfill got an immediate EOSE, which marked the backfill done and dropped
the live-page extension (the live REQ's first page continues as backfill
when it is truncated), so on a busy upstream the rest of the first 24 h
after the live REQ's first page was never asked for. The fix skips a backfill whose range is empty. That is what any relay
does: it does not ask for an empty interval. It does not remove a backfill
that has work to do. With the firehose now off by default, backfill only
runs when the operator turns the firehose on.

## 4. Release-quality checks (t92u D)

| area | status | evidence |
|---|---|---|
| WoT admission, rings, depth 0..6 | ok | test_wot 103/103 |
| bans (ban file, NIP-86, DB migration, ban wins over trust and over DMs) | ok | test_wot B, test_dm "bans" |
| NIP-86 | ok | test_nip86, test_wot B |
| acquire (live, backfill, targeted, hinted, repair, TLS, bad upstreams) | ok with `acquire_firehose = 1` set in the tests that stream | test_acquire*, test_wot_fetch |
| SIGUSR2 handover: WoT snapshot | rebuilt from the database before serving after the exec (start waits for the first build), as documented in WOT.md 4.5 / R17 | test_wot C |
| SIGUSR2 handover: AUTH state | survives (conn_save / conn_restore) | test_dm "handover" |
| TLS (client side wss, acquire_tls) | ok | test_tls, test_acquire_tls, relay-tester wss |
| registry text "when relay_secret_key_file is set" | fixed: the relay key always exists (relay_secret_key_file, else the generated nsec.key), so NIP-43 and relay-signed features read "with the relay key (... always)" | test_nip_registry |

## 5. Conflicts reconciled

1. **t82u R4 (DMs to the owner from anyone) vs t92u.** t92u wins, and depth 0
   is now ring 0 only (WOT.md R4 updated).
2. **t91u (wot on → acquire on) vs firehose off.** Consistent: acquire is
   on, the firehose is off, and acquisition is by author for the WoT.
3. **"Nothing changes functionally" with firehose + trust.** Admission never
   depended on the source, so this holds by construction; test_wot_fetch A.3
   checks it.
4. **DM consent vs the WoT.** The recipient's follow list decides, not the
   owner's graph. Under wot = on recipients are members anyway (1.4).
5. **Gift-wrap privacy vs anti-spam.** AUTH costs sender privacy toward the
   relay (1.6). NIP-59 recommends AUTH anyway.
6. **NIP-04 deprecation vs compatibility.** Kind 4 kept under the same
   consent rule (1.3); an open question.
7. **Importing DMs.** Impossible to admit, so not requested (section 3).
   This also removes a CLOSED loop that hurt all kinds.

## 6. Known limitations and open questions for the owner

- **Kind 4**: keep it (now) or refuse it like haven.
- **Mirror push of DMs** to an upstream that enforces this same rule is
  refused there, because the mirror authenticates as the relay key. Options:
  exclude DM kinds from push lines by default, or keep the operator's filter
  as it is (now).
- **The 16-recipient cap** and the **all-recipients** rule: both first
  principles, not asked for.
- **acquire_interest_max = 2000** for WoT relays.
- **The fetch REQ for missing lists goes to every open upstream** (not
  outbox), by design: the missing list is usually the author's 10002 itself.
- **NIP-17 clients that never AUTH** cannot DM through this relay.
- **The relay can link sender and recipient** of a gift wrap (1.6).
- **Kind 10050** (NIP-17 DM inbox relays) is stored like any replaceable
  event. The relay does not check that it is listed in X's 10050 before
  accepting a DM for X. NIP-17 puts that duty on clients.
