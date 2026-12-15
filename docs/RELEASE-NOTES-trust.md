# Release notes: trust (branch trust1)

This release adds the web of trust (WoT) write policy, a direct-message rule,
and trust-first acquisition. It covers XΞS's instructions t74u through t96u.
Every choice below lists the decision, who made it, the reasoning, what the
reference implementations do, the trade-offs, and the known limitations.

The references are the NIP texts (nostr-protocol/nips f6a79e4), strfry
e96f967 and khatru 9f99b98 for the relay core, and bitvora haven 59ded4d and
wot-relay 8d86e3e for WoT and the DM inbox (XΞS t89u: "Compare to the
official reference implementation always."). The WoT design itself, with its
rings, vouches, ban file and migration, is in docs/WOT.md. This file covers
what t92u-t96u changed and why; the as-built summary is docs/ARCHITECTURE.md
sections 8-10.

## 0. Summary of defaults

| key | default | changed in | note |
|---|---|---|---|
| `wot` | on | t82u | needs `owner`; refuses to start without one |
| `wot_depth` / `wot_vouches` | 3 / 2 | t87u, **t98u** | range 0..1000 (was 0..6); 6 generally covers the whole network |
| `acquire` | 1 with wot on and no acquire line; else 0 | t91u | an explicit `acquire = 0` wins |
| `acquire_firehose` | **0** (was 1) | **t92u** | the broad acquire_filter live and backfill streams are off |
| `nip42` | 1 (lazy) | — | DMs need it; with `nip42 = 0` no DM is accepted |
| `allow_kind4` | **0** (was accepted) | **t94u** | kind 4 refused, pointing to NIP-17 |
| `acquire_interest_max` | **0** = no cap (was 2000) | **t94u** | positive = optional cap |
| `acquire_max_subs_per_relay` / `acquire_authors_per_req` | **0** (= the upstream's NIP-11 max_subscriptions, else 200) / **500** (were 5 / 200; t94u's 16 was invented and is gone) | **t95u** | clamped by the upstream's NIP-11 and by CLOSED |
| `acquire_history_secs` | **7 days**, 0 = all time (replaces the 24 h backfill window and `acquire_targeted_lookback_secs`) | **t95u** | one acquisition history |
| `max_subscriptions` (server) | **200** (was 100) | **t95u** | strfry's maxSubsPerConnection |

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
4. **The event names its recipients in "p" tags** (64 lowercase hex; none or
   malformed → `invalid:`; there is no limit on how many, XΞS t93u).
5. **Every "p" user X other than A has a stored kind 3 that p-tags A.**
   - No stored kind 3 →
     `restricted: recipient <16 hex>... has no follow list here; they receive DMs only from people they follow`.
   - A kind 3 that does not name A → `restricted: recipient <16 hex>... does not follow you; ...`.
   - A database read error → `error: could not read the recipient's follow list; try again` (fail closed).
   - A's own copy (p = A, which NIP-17 senders publish for their own inbox)
     needs no follow.

Kinds 13 (seal) and 14 (chat rumor) are refused with `invalid:`. NIP-17 and
NIP-59 say they travel only inside a wrap. A bare 13 or 14 on a relay is a
client bug that leaks the sender, or the rumor itself.

**The read side** (XΞS t93u, section 7.1): kinds 4, 1059 and 21059 are served
only to the conversation's authenticated participants: a kind 4's author and
"p" users, a wrap's "p" users only (its author is a throwaway key). A REQ or COUNT for them without AUTH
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
| every "p" user must follow A (not "any") | first principles (mine, not asked for); XΞS t93u objected to "every recipient follows ... with a cap", see 7.1 | otherwise A could reach a stranger by adding one friend's p tag; standard events have one p tag (17.md:23, 59.md), so it only constrains nonstandard multi-p events |
| ~~16-recipient cap~~ | mine, removed by XΞS t93u ("there should be no cap") | work is one indexed read per p tag, bounded by max_event_tags, not by a recipient cap |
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
| **multi-recipient kind 4** | every p user must follow A, any number of them | NIP-04 defines one receiver; extra p tags are nonstandard (7.1) |
| **1059 with several p tags** | every p user must follow A, any number of them | NIP-17 makes one wrap per recipient, each with one p tag; shared fate on delete (7.1) |
| **kinds 13 / 14** | never stored (`invalid:`) | they are only valid inside a wrap |
| **kind 5 deletes of DMs** | kind 5 is not a DM kind, so it goes through the normal rules (WoT when on). A recipient deletes a wrap addressed to them, and the author deletes their own kind 4 (NIP-09, test_dm / test_nips) | under wot = on a recipient is a member, so their kind 5 is accepted |
| **NIP-17 clients that do not AUTH** | their DMs are refused with `auth-required:` | NIP-59 line 104 says clients SHOULD authenticate to such relays. We have not tested specific clients. A client that does not answer the challenge sees the OK false with the reason and the DM is not stored |
| **ephemeral gift-wrap author** | ignored for admission; the authenticated connection is the sender | the wrap's key is random by design (NIP-59). The relay cannot verify that the seal's real author is A: an authenticated A can relay wraps on behalf of others, and A, whom the recipient follows, answers for them. Bans on A stop that |
| **21059 (ephemeral wrap)** | same rule; never stored; delivered live to an authenticated p-recipient | |
| **imported or mirrored DMs** | never admitted, and acquisition no longer asks for them (section 3) | an import has no authenticated sender |
| **SIGUSR2 handover** | AUTH state survives (conn_save / conn_restore); a DM sent after the exec on the same connection is accepted | test_dm "handover" |
| **recipient replaces or deletes their kind 3** | effective on the next DM | the check reads the stored list every time |
| **mirror push** | DM kinds are never pushed (XΞS t93u, 7.1, 7.4) | a push would hand DMs to a third party |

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
- **Mirror push of DMs**: now skipped (7.4).
- **The 16-recipient cap**: removed (7.1). The **all-recipients** rule for
  nonstandard multi-p events is kept pending XΞS (7.6).
- **acquire_interest_max = 2000** for WoT relays.
- **The fetch REQ for missing lists goes to every open upstream** (not
  outbox), by design: the missing list is usually the author's 10002 itself.
- **NIP-17 clients that never AUTH** cannot DM through this relay.
- **The relay can link sender and recipient** of a gift wrap (1.6).
- **Kind 10050** (NIP-17 DM inbox relays) is stored like any replaceable
  event. The relay does not check that it is listed in X's 10050 before
  accepting a DM for X. NIP-17 puts that duty on clients.

## 7. t93u: answers, the DM read rule, and what changed

XΞS's pt93u asked five things. Point 2 changed code; the rest are analysis
(not implemented). File:line references are to commit d485a3c plus this change.

### 7.1 Change: participants only, and no recipient cap (XΞS t93u)

> "It is not right to require that every recipient follows the sender, with a
> cap of 16 recipients. I don't know where you got that from, but there should
> be no cap. However, DMs between User 1 and User 2 should only be retrievable
> by those two who were part of the conversation."

**Where the multi-p handling and the cap came from.** Not from a NIP and not
from XΞS: from me, in t92u, when the brief asked me to document "multi-recipient
kind 4/1059 and 1059 with several p tags". The specs say there is no such thing:
NIP-17 (17.md:23) wraps the chat message "to each receiver and the sender
individually", and the wrap's tags are `[["p", "<recipient pubkey>"]]` (59.md:62-70),
so a standard wrap has exactly one p tag and a group of N is N wraps plus one
to self (17.md:106). The many-p tags live in the kind 14 rumor *inside* the
seal (17.md:116), which the relay never sees. NIP-04 says the tags MUST
identify "the receiver" (04.md:14). So multi-p events are nonstandard, and the
old code defended against them with an array and a cap of 16 that no spec asks
for. Both are gone.

**The rule now.**
- Admission (src/nips/nip17.c, nip17_dm_admit): unchanged base rule. An AUTH-ed
  connection A; kind 4 signed by A; and **every "p" user X other than A follows
  A**. For a standard event that is exactly one lookup, so the number of
  conversations, participants in a group, and messages is unlimited. There is
  no recipient cap in the code any more. A "p" value that is not 64 lowercase
  hex is `invalid:` (before, only the length was checked).
- Read (nip17_can_deliver): **kind 4: the author and the p users. Kinds
  1059 / 21059: only the p users.** The wrap's pubkey is a random one-time key
  (NIP-59), so "author" says nothing about a person; before this change the
  wrap's throwaway key could read the wrap back, which is harmless but not what
  "participants" means. Everything is checked per event, not per filter.

**Why the multi-p rule is "all follow" and not "any" or "none".** A stored event
is served to every p user (read rule). So an event naming X and Y reaches Y.
Accepting it because X follows A would let A reach Y, who does not follow A,
by adding X's tag, which breaks the base rule. The relay cannot know the sender
of a wrap at read time (the wrap does not carry it and the AUTH is not stored),
so it cannot serve X and withhold from Y. The only enforcement point is
admission, per p user. "All follow" is therefore the base rule applied to each
user the event is addressed to, not a second rule. It costs one indexed read per
p tag, bounded by the existing max_event_tags (5000, src/util/ng_config.c:21),
not by a recipient cap; an operator who wants less lowers max_event_tags. If
XΞS prefers refusing every event with more than one p user (plus the sender's
self tag), that is a one-line change and is the simplest option; it is the open
question below.

**Every read path** (all enforced by nip17_can_deliver unless noted; tests:
tests/test_dm.py "part:"):

| path | enforcement | code |
|---|---|---|
| REQ stored rows | can_deliver per row | src/core/relay_core.c:677 |
| REQ before AUTH | CLOSED auth-required: when a filter names 4 / 1059 / 21059 | src/nips/nip17.c accept_query |
| kind-less REQ | rows withheld per row; NIP-67 "auth" hint | relay_core.c:677, nip17.c eose_auth_hint |
| live fanout | can_deliver in deliver() | relay_core.c:582 |
| REQ by id / author / #p | the same per-row check (the filter is never trusted) | relay_core.c:677 |
| COUNT | refused unless #p or authors is exactly [you]; a kind-less COUNT excludes 4 / 1059 / 21059 in SQL | nip17.c accept_query, src/storage/storage_query.c:293 |
| NIP-77 NEG-OPEN | the reconciled set is built by relay_core_scan, which applies can_deliver | src/nips/nip77.c:208, relay_core.c:915 |
| query cache | cache_unsafe: a result with a DM is never cached for others | nip17.c, relay_core.c:653 |
| kind 5 | author deletes own kind 4; **p user** deletes a wrap (NIP-59); nobody else (test: non-participant kind 5 deletes nothing) | src/nips/nip09.c:126-160 |
| projections, search | kinds 4 / 1059 are not projected (only 1, 3, 6, 7, 16, 10002: src/storage/storage_sqlite.c:239-266) and kind-less search is withheld per row | |
| acquire / mirror pull | DM kinds are cut from the filters (never imported) | src/core/acquire.c:2050 |
| **mirror push** | **was a leak: push_row sent every stored event the filter matched, DMs included, to a third-party relay. Now skips kinds 4 / 1059 / 21059** (counted in mirror_skipped_total) | src/core/acquire.c:1157-1164 |
| operator tools (segment export, backup, sqlite file) | not network reads; whoever holds the database holds the DMs (kind 4 sender and recipient in the clear, wraps' recipient) | |

**Shared fate of a nonstandard multi-p wrap.** A p user may delete the wrap
(nip09.c:126), and that removes it for the other p users too, as the event is
one row. With standard wraps (one p) this cannot happen. Documented, not changed.

### 7.2 Kind 4: accept from the authenticated author, or refuse like haven?

Not implemented; XΞS decides. What each option is:

| | accept (now) | refuse like haven / wot-relay |
|---|---|---|
| NIP status | NIP-04 is "final, unrecommended", "deprecated in favor of NIP-17" (04.md:1-8, README) | follows the deprecation |
| metadata | kind 4 puts sender, recipient and time in the clear on the stored event, forever, in the database, backups and segment exports; a wrap stores only the recipient. **On this relay the sender is known at admission either way** (AUTH is required for both, 1.6), so the extra leak is the persistent record, not the live exposure; reads are participants-only | no stored sender-recipient link for kind 4 |
| clients | clients that only speak NIP-04 keep working. I could not check which current clients still send kind 4 offline; NIP-17 is the recommended path in the NIPs repo | a NIP-04-only client gets `OK false` and cannot DM here |
| reference | strfry and khatru store kind 4 and only gate reads (strfry.conf:62-66; khatru policies/nip04.go: RejectKind04Snoopers). haven's inbox refuses it ("only gift wrapped DMs are supported", haven policies.go:OnlyGiftWrappedDMs, init.go:551) and wot-relay refuses it outright (main.go:216-218) | |
| our cost | none beyond what exists: the same follow / AUTH checks, one line for author == AUTH (nip17.c) | deleting the kind-4 branch of the admission and the kind 4 reads; a config switch if it should be optional |
| spam | covered: AUTH, the recipient's follow, participants-only read | covered more strongly |

**Recommendation: keep accepting it** (the default now). The reasons haven
refuses it (no read gating, no sender check, kind 4 spam) are exactly what our
three rules fix, and refusing breaks NIP-04-only clients for a privacy gain
that is small on a relay that learns the sender anyway. If XΞS wants the
privacy-first position, add an operator switch (default accept) instead of a
hard refusal, so a private relay can turn kind 4 off.

### 7.3 What acquire_interest_max is

It is the **cap on the number of authors in the "authors of interest" set**
that the targeted (by-author) acquire REQs ask for. Nothing else.

- **What it counts.** Distinct author pubkeys. With an explicit
  `acquire_interest` list: the roots plus whom they follow, de-duplicated,
  taken in key order. With `wot = on` and no acquire_interest: the web of
  trust's accepted keys, exactly, nearest ring first (src/nips/wot.c
  interest_authors; no follow expansion). Default 2000, range 1..20000
  (src/util/ng_config.c:150, 563).
- **Where it is used.** Three places, all in the writer-side job int_run
  (src/core/acquire.c:667, 658, 666): the WoT callback that builds the root
  list, the hinted-relay query, and the interest query. The last two pass it
  as SQL `LIMIT ?2` (src/storage/storage_project.c, INTEREST_CTE and
  INTEREST_EXACT).
- **At the limit.** The set is cut silently at N. With WoT the cut is by
  ring (nearest first, so the farthest are dropped); with the explicit list the
  cut is by key order, which is arbitrary and can drop a root. Nothing is
  logged at this cut. (A known quirk of the explicit-list path since the
  projections work, not introduced here.)
- **What it costs.** The list is split per upstream (by NIP-65 outbox where
  known, otherwise every static upstream), then sliced into REQs of
  `acquire_authors_per_req` = 200 authors (ng_config.c:152, acquire.c:918), at
  most t_max_subs REQs per upstream (acquire.c:967-975). **Those REQ limits are
  the real ceiling, and today they are lower than 2000**: with the firehose off,
  t_max_subs = acquire_max_subs_per_relay (5) minus the fetch REQ (1) = **4**
  (acquire.c:2170, 1946-1953), so **at most 4 x 200 = 800 authors per upstream**.
  The other 1200 are dropped at the tail of each upstream's list with a log line
  ("authors of interest over the REQ budget", acquire.c:969-973) and counted in
  targeted_dropped. With the firehose on it is 2 x 200 = 400. So raising
  acquire_interest_max alone does nothing; it takes acquire_max_subs_per_relay
  or acquire_authors_per_req too. REQ size: 200 authors = 13.4 KB per REQ
  (67 bytes per author). Upstream limits: strfry packs a filter's authors into at most
  65535 bytes of 32-byte keys, so at most 2047 distinct authors per filter
  (hoytech_strfry src/filters.h:42), and caps filters per REQ only when
  filterValidation is enabled (strfry.conf:186-191, maxFiltersPerReq = 3);
  ours accepts 5000 filter items and 10000 authors (ng_config.c:27-28,
  relay_core.c:972). The 200 here is our own conservative default
  (ng_config.c:152), not strfry's. Public relays set their own limits, which
  this code does not discover (NIP-11 has no authors-limit field) and which I
  could not check offline.
- **Compare.** wot-relay bounds by network size: MAX_TRUST_NETWORK 40000 and
  MAX_ONE_HOP_NETWORK 50000 (main.go:48-50, 340-349) and queries in batches of
  500 authors (main.go:517, 617). haven does not bound: it puts the whole
  whitelist into one filter (import.go:88), which is fine for an owner plus a
  short list and breaks for a big graph.
- **Recommendation.** Not a bug, but a mismatch: the default interest cap (2000)
  exceeds what the default REQ budget can send (800) and the 1200 excess is
  dropped with only a log line. Either lower the default to the budget (800)
  and say so, or (better for a trust-first relay) raise acquire_max_subs_per_relay
  to 8 when the firehose is off so 6 targeted REQs carry 1200, and log
  once at startup when interest_max exceeds the REQ budget. Without a firehose
  the live and backfill REQs are unused, so the budget is free. Not implemented;
  it is one default and one log line, XΞS's call. The stale comment at
  ng_config.c:138 ("live 1 + backfill 1 + fetch 1 + targeted 2") describes the
  firehose-on split.

### 7.4 The mirror feature

- **Purpose.** Push (and pull) between relays with a durable per-upstream
  cursor. XΞS made it REQUIRED on 2026-12-05 ("Push mirroring (strfry stream and
  router, haven blastr) is REQUIRED", docs/STRATEGY.md:17, 126, 166; commit
  0eb3d37 "mirror: push mirroring (and pull lines) with a durable per-upstream
  cursor"). It replaces strfry stream/router and haven's blastr (docs/ARCHITECTURE.md
  section 7, docs/DEPLOYMENT.md "Mirroring"): sync your stored events to an
  archive, a team relay or a public relay, at least once, surviving restarts
  (strfry's stream keeps a memory cursor and loses what is stored while down;
  blastr is fire-and-forget).
- **Why it authenticates as the relay key.** `auth` on a mirror line answers
  the upstream's NIP-42 challenge with the relay's own key
  (nostrogotho.conf "auth answers the upstream's NIP-42 challenge with the
  relay's own key (relay_secret_key_file, required)"; src/core/acquire.c:1272
  signs kind 22242; :2001 refuses a mirror auth line with no key). A push has no
  user behind it: events come from many authors and the process has one
  identity. Upstreams that require AUTH to write (paid, team, haven-style
  private relays) are told to allow this relay's pubkey. There is no better key:
  using a user's key would need that user online.
- **Why push must skip DM kinds.** (Before this change it did not: push_row sent
  every matching stored event, DMs included.) First, disclosure: the upstream is
  a third party with its own read rules; an unfiltered push line would hand
  every stored DM (kind 4 sender, recipient, time; wraps' recipient) to it, and
  the participants-only read promise (7.1) ends at our process boundary.
  Second, it cannot work: an upstream that applies this same DM rule refuses
  them (the relay key is not the sender and the recipient does not follow it),
  and any other would serve them by its own rules. Third, it matches the
  inbound side, where DM kinds are never imported. Now `push_row` skips
  kinds 4 / 1059 / 21059 (counted in `mirror_skipped_total`); test_mirror
  "DM push".
- **Conflicts with other features.**
  - *DM rule:* resolved by the skip above. A push line that names DM kinds in
    its filter is not refused at startup (only stripped for pull); push
    simply never sends them.
  - *WoT:* the upstream's own admission applies; ours judged the event at
    admission and does not re-check on push. A key that left the WoT after its
    event was stored is still pushed. Harmless (we serve it too), but real.
  - *Bans:* a banned key's older stored events are pushed. Same as above: the
    ban stops admission, not history.
  - *Acquire:* events that came from an upstream are not pushed back to it
    (from_relay, acquire.c:894); a URL cannot be both an acquire relay and a
    pull line (config error, test_mirror).
  - *NIP-77:* push does not use negentropy, it uses the cursor; ARCHITECTURE
    section 7 lists negentropy for push as an open item. Repair (acquire_repair)
    is pull-side only.
  - *NIP-09 / NIP-62:* kind 5 and 62 are stored events and are pushed after the
    event they delete, so an upstream that honours them converges. A delete
    never reaches an upstream whose filter excludes kind 5.
- **Compared to the references.** strfry router/stream (cmd_router.cpp:179,
  cmd_stream.cpp:47): one REQ per group, no AUTH, memory cursor, ignores CLOSED.
  haven blastr: broadcasts to a list. Ours: durable cursor, OK-aware retry,
  AUTH, metrics.
- **Recommendation.** Keep the feature and the skip. The only follow-ups worth
  considering: re-check ban / WoT at push time (not a clear bug), and a
  documented operator opt-in for pushing DMs between two of your own relays
  (not implemented; it would need an authenticated sender those relays accept).

### 7.5 Keeping 96f6b4f (no kind 4 in the acquire filter) and 4293ba4 (no empty first backfill)

First principles: an acquirer should ask for what it can admit and should not
ask for an empty interval.

- **96f6b4f.** Cost of keeping: a DM-only pull is impossible (the upstream's DMs
  cannot be mirrored in). Cost of reverting: on any DM-gating upstream (strfry
  with restrictedReadKinds, khatru with RejectKind04Snoopers, haven's inbox) a
  REQ that names kind 4 without AUTH is answered CLOSED, which per NIP-01 ends
  the whole subscription, so every other kind in that filter is lost too
  (that was the 57652c4 regression). Admission makes the import pointless anyway
  (an import has no authenticated sender). References: haven imports by author
  and by kind-less #p (import.go:87-91, 168-172), never naming kind 4, which
  avoids the CLOSED; strfry router sends the operator's filter verbatim and
  would die the same way (cmd_router.cpp:179, 426); khatru has no importer.
  Recommendation: keep (done, and extended to every acquire_filter and pull
  filter with a warning).
- **4293ba4.** Cost of keeping: none found; the skipped range is empty by
  construction. Cost of reverting: an empty range is a REQ the upstream answers
  with an immediate EOSE, which our state machine took as "backfill finished",
  dropping the live page's extension. Any relay avoids an empty interval; strfry
  router sends limit 0, live only (cmd_router.cpp:176-179), and haven imports
  forward in 240-hour windows (import.go:81-86). Recommendation: keep.

### 7.6 Open questions for XΞS (t93u)

1. Multi-p events: keep "every p user must follow the sender" (now), or refuse
   any event with more than one non-self p tag (simplest; standard clients are
   unaffected).
2. Kind 4: keep accepting (recommended) or add an operator switch to refuse it.
3. acquire_interest_max: align defaults with the REQ budget (see 7.3).
4. Re-check bans and WoT when pushing old events (7.4).

## 8. t94u: multi-recipient DMs, kind 4 off, unbounded-by-default fetch, mirror checks (XΞS t94u)

Owner decisions, verbatim: (1) "nonstandard event tags may be filtered in most cases except when the profile is highly trusted (is owner, admin, or is followed by owner/admin, or is vouched/followed by threshold requirement). So generally should closely match depth and vouch config"; (2) "Disable kind 4 by default since it's deprecated"; (3) "How do other relays bound fetching? Figure that out before proceeding. We don't like caps, but we do like the option, but by default there should be no caps (although relays generally only allow max 20 subscriptions)"; (4) "Mirror should respect bans and WoT I think."

### 8.1 A DM with several recipients: trusted senders only (commit d79c98a)

- A kind 4 / 14 / 15 style DM with more than one p tag other than the sender's own is refused with `restricted: a DM to several recipients in one event is accepted only from a trusted sender; send one gift wrap per recipient (NIP-17)` unless the authenticated sender is trusted (src/nips/nip17.c, `nip17_dm_admit`).
- Trusted = `wot_sender_trusted` (src/nips/wot.c): the relay key, the owner, NIP-86 admins and allowed pubkeys, NIP-43 members, and with wot on anyone the snapshot accepts: ring 1 (followed by the owner) through `wot_depth` with `wot_vouches`. It is the same snapshot the publish admission reads (O(1), no new graph code).
- A trusted sender still needs every recipient's follow (the base rule) and reads stay participants-only.
- **wot = off:** there is no graph, so the closest equivalent is owner / admin / allowed / members. Documented in docs/WOT.md (R23).
- Gift wraps (kind 1059) are unaffected: they have exactly one p tag by NIP-59.

### 8.2 Kind 4 off by default (commit d79c98a)

- New switch `allow_kind4` (default 0). Off: kind 4 is refused with `blocked: kind 4 (NIP-04) DMs are deprecated and disabled here; send a NIP-17 gift wrap (kind 1059) instead`, before the AUTH checks. On: the existing rule (AUTH as the author, every p user follows the sender).
- Reference: haven's inbox refuses it ("only gift wrapped DMs are supported", policies.go OnlyGiftWrappedDMs, init.go:551) and wot-relay refuses it outright (main.go:216-218); strfry and khatru store it and only gate reads (strfry.conf:62-66, khatru policies/nip04.go). We now match haven by default and keep the switch for operators with NIP-04 clients. This reverses the recommendation in 7.2 on XΞS's decision (t94u).
- The test harness sets `allow_kind4 = 1` because many tests use kind 4 as an ordinary kind; tests/test_dm.py covers both settings.
- Unverified offline: which real clients still send only NIP-04 and will now see the blocked: message.

### 8.3 How other relays bound fetching, and what we do now

Findings (source files are in /workspace/wot-research2-refs):

| software | what bounds a fetch | where |
|---|---|---|
| strfry (server) | `maxFilterLimit` = 500 events per filter, `maxSubsPerConnection` = 200, `maxTagsPerFilter` = 3; optional `maxFiltersPerReq` = 3 (off); the limit is clamped silently, not refused | strfry.conf:114-126, 186-191; filters.h:209 (limit clamped), RelayIngester.cpp:209-219 |
| strfry router / sync | forwards the operator's filter verbatim; live-only streams use `limit: 0`; negentropy sync is capped by `maxSyncEvents` | cmd_router.cpp:176-179; RelayIngester.cpp:343 |
| khatru (server) | NIP-11 `MaxMessageSize` 512000 bytes | relay.go:45 |
| wot-relay (server side) | NIP-11 `max_limit` = `default_limit` = 500; per-IP filter rate limit 5 per minute, burst 30 | main.go:151-154, 228 |
| wot-relay (crawler) | chunks of 500 authors, a few goroutines at a time, 30 s timeout per batch; no paging, no subscription accounting | main.go:515-551, 630-671 |
| haven (importer) | by-author REQs, time windows of 240 hours walked forward, a 1 s sleep between requests "to avoid bombarding" | import.go:79-90, 153-156 |
| NIP-11 | `limitation`: `max_message_length`, `max_subscriptions`, `max_limit`, `max_filters` (optional; a relay may omit them). Examples: 16384 / 300, 524288 / 50, 65535 / 200 | nips/11.md:99-123, 201-230 |
| public relays | the common subscription limit is about 20 (XΞS) and some NIP-11 documents state 20 (probed in an earlier session, not re-run here) | |

Nobody sends a hard author cap of their own: the bound is chunk size (500 is wot-relay's), a time window or limit with paging (haven), and politeness delays. Servers bound by subscriptions, message size and event limit, so the only correct client behaviour is to learn those limits and fit in.

What we do (src/core/acquire.c, tests/test_acquire_limits.py):

- **No cap by default.** `acquire_interest_max = 0` means every accepted author is asked for; a positive value is the optional cap (nearest rings first).
- **Chunks fit the upstream.** Authors per REQ default to 500 (`acquire_authors_per_req`, 1..2000), reduced where the upstream's NIP-11 `max_message_length` asks (about 66 bytes per author). REQs at once default to 16 (`acquire_max_subs_per_relay`), below the common 20, lowered to the upstream's `max_subscriptions`. The event limit follows `max_limit`.
- **Nothing is dropped.** If chunks outnumber the REQ slots the chunks are polled in turn (each from its own since, at most once per `acquire_targeted_poll_secs` = 60 s). A page that comes back full is continued with an `until` window (stepping past a single busy second); chunks that fit stay open live and reopen as a plain REQ after paging.
- **Learning.** NIP-11 is read on a separate GET connection (5 s timeout, 128 KB, once an hour, switch `acquire_nip11`). If the upstream answers CLOSED "too many subscriptions", the number is learned and the targeted REQs restart within the new budget. An upstream that says nothing keeps the defaults.
- **Startup log** shows the author scope, chunk size, REQ budget and poll interval; each session logs its effective coverage (authors asked, REQs, live or polled, the NIP-11 numbers).

### 8.4 Mirror respects bans and the web of trust (commit d79c98a)

- Pull already went through normal admission (bans, WoT); a new test proves a stranger's and a banned author's events are refused and a member's stored.
- Push now rechecks at push time: a new plugin hook `can_export` (nip_plugin.h) is asked for each row; wot (same `admits` as publish) and nip86 (bans, allowed lists, via `nip86_commit_check`) answer. A row that fails is skipped for good (src/core/acquire.c `export_ok`, `push_row`). tests/test_mirror.py "WoT push" covers an owner drop and a ban with the upstream down; verified non-vacuous by disabling the hook.

### 8.5 Trade-offs and open questions (t94u)

1. A change in the author list restarts the by-author REQs from `acquire_targeted_lookback_secs` (7 days). With a large WoT that re-reads recent history of every author after each rebuild. Preserving per-author cursors across changes would avoid it at the price of state. Do you want it?
2. Every configured upstream is asked for every author it is not named for (N times the load). Unchanged; NIP-65 routing narrows it where known. (Resolved in t98u, section 12: the ring asks 3 per author.)
3. A skipped push is final: if an author becomes trusted later, older events are not back-pushed. Say if you want a re-scan.
4. The NIP-11 probe costs one extra connection per upstream per hour (`acquire_nip11 = 0` disables it and CLOSED learning remains).
5. Defaults 16 REQs and 500 authors are my choice from the table above; raise or lower to taste.
6. Kind 4 off may surprise NIP-04-only clients (8.2).

## 9. t95u: strfry limits, per-author progress, one history setting, newly trusted authors (XΞS t95u)

> "Cap filter at 500 events and each connection at 200 subscriptions or NIP-11 relay defined maximum subscriptions, maximum message length and maximum event limit. If you made up that 16 open requests then you must resolve that sir. Don't add things without good justification, keep things simple. We should definitely keep each author's fetch progress. The history should be configurable [...] one number [...] leave an option for "all time history" [...] When an author becomes trusted we can start gathering their events as well and serve them to requesting/subscribing clients. [...] kind 4 is deprecated and turned off by default." (XΞS, pt95u)

Every item below is checked against the reference named with it.

### 9.1 Limits, strfry-style

| | reference | ours |
|---|---|---|
| events per filter | strfry `maxFilterLimit` = 500, clamped silently (strfry.conf:117, filters.h:209) | `max_limit` = 500 by default, clamped silently (storage_read.c:731, qcache.c:144), advertised in NIP-11 `limitation` as `max_limit` and `default_limit`. Already so; unchanged. |
| subscriptions per connection | `maxSubsPerConnection` = 200 (strfry.conf:126) | `max_subscriptions` default **200** (was 100; ng_config.c), CLOSED "too many subscriptions" past it (relay_core.c:1051), advertised in NIP-11. |
| filters per REQ | `maxReqFilterSize` = 200 | `max_filters` = 20 (existing, advertised; unchanged: each filter costs a store query, so our default is deliberately stricter). |
| message size | `maxWebsocketPayloadSize` = 131072 | `max_message_length` = 5 MiB (existing, advertised; **kept different**: a large kind 3 follow list is a legitimate event of several hundred KB, and the WoT is built from them). |

Outbound to an upstream (src/core/acquire.c): the subscription budget is the upstream's NIP-11 `max_subscriptions`, else strfry's 200 (`DEF_SUBS`); authors per REQ are cut to its `max_message_length` (else 131072, strfry); the event limit follows its `max_limit` (else 500). A CLOSED "too many subscriptions" still teaches the session a smaller number.

**The invented 16 is gone.** `acquire_max_subs_per_relay` now defaults to 0, meaning the upstream's number; a positive value is an optional operator cap (1..10000). With every chunk under the upstream's number (a WoT of 5,000 authors is 10 chunks) **all REQs are open at once and nothing rotates**.

**Constants removed** (each was mine, with no reference): the 16-REQ budget, `acquire_targeted_poll_secs` (60 s), the hourly NIP-11 refresh (the document is read once per connection), `T_MAX_SUBS` 32, the 65536 message-length fallback, the two lookback keys (9.3).
**Constants kept, with the reason:** `DEF_SUBS` 200 and `DEF_MSG_LEN` 131072 (strfry's defaults, used only when the upstream states nothing); `acquire_authors_per_req` 500 (wot-relay main.go:515-551); `REQ_PAUSE_MS` 1000, one REQ a second, used only on the overflow path (haven import.go:153-156); `T_MAX_SUBS` 256, an array size above strfry's 200 (not a policy); `INFO_MAX` 128 KB, the read bound of the NIP-11 document (not a policy); the mark refresh of the live chunks equals the existing `acquire_cursor_overlap_secs` (60 s).

**Rotation, kept only as the overflow path.** It runs only when the chunks outnumber what the upstream actually allows (a small NIP-11 `max_subscriptions`, an operator cap, or a CLOSED). The alternative, dropping authors, loses events; opening more REQs than the upstream allows gets us CLOSED or banned. So the overflow polls each chunk in turn at haven's 1 s pace. Deleting it would break "nothing dropped", so it stays; nothing else in the path is new.

### 9.2 Per-author fetch progress (table `author_mark`; the backfill cursor and per-page saving came in t96u, section 10)

- One row per (upstream relay, author): `t`, the time up to which that upstream was asked for that author and everything it had was taken (acquisition schema 3, WITHOUT ROWID, foreign key to `relay_source`; storage.h `marks_get` / `marks_put`, through the single writer, synchronous=FULL like everything else; a v1/v2 database migrates on open).
- A REQ chunk's `since` is the oldest mark among its authors minus the overlap (never older than the history); the lists are sorted by mark so newly added authors share chunks. A rebuilt list therefore **does not re-read history** of authors already fetched; only the new authors go back to the window.
- Marks are written only when everything delivered has been accepted by the writer (the old cursors' gate), and a live chunk's marks are refreshed every `acquire_cursor_overlap_secs`. A refused or crashed batch never advances a mark.
- Why per (relay, author) and not per author: an author asked of several upstreams would be marked complete by the first to answer and the others would never be asked for the past.
- Tests: tests/test_storage_acquire.c (never = 0, raise-only, per relay, restart); tests/test_acquire_targeted.py (marks persisted; after W is followed the REQ with W starts at the window, the REQs without W resume from the marks).

### 9.3 One acquisition history: `acquire_history_secs`

- One number: how far back a first start, a first-time author and the backfill reach. **Default 7 days. 0 = all time** (clearest: "no limit", like `acquire_interest_max = 0`; the word "all" would need a second value type for one key). An all-time backfill pages in full pages, one REQ a second when polled in turn; an interrupted one resumes from its cursor (section 10).
- `acquire_backfill_lookback_secs` (was 24 h) and `acquire_targeted_lookback_secs` (was 7 days) are deprecated aliases; setting either logs a warning at start-up; the last one set wins.
- Tests that asserted the 24 h window (test_acquire_repair.py) now set `acquire_history_secs = 86400` explicitly; test_acquire_targeted.py also proves 0 reaches a 30-day-old note.
- A history widened later is walked from the old floor on (9.2 as changed by t96u, section 10); nothing to delete by hand.

### 9.4 Newly trusted authors

When the WoT rebuild admits an author, the next refresh (`acquire_interest_refresh_secs`, 60 s) adds him to the per-upstream lists; his chunk starts at the window (his mark is 0) and the events come in through normal admission, are stored, and are served to REQs and live subscriptions like any stored event. Test: W is followed, his note and a 3-day-old note are fetched, and the REQs without W do not go back.

### 9.5 Kind 4

Unchanged: off by default (`allow_kind4 = 0`); per the owner, old clients are not our concern.

### 9.6 Trade-offs and open questions (t95u)

1. A chunk starts at the oldest mark among its authors, so one never-fetched author in a chunk re-reads that chunk's other authors back to his since. Sorting by mark makes new authors share the first chunks, bounding the waste to chunks that contain new authors.
2. The marks table grows with authors x upstreams; stale rows are never deleted.
3. (removed in t96u: a widened history and an interrupted backfill now resume, section 10)
4. (removed in t96u)
5. Every upstream is still asked for every author it is not named for (N times the load); NIP-65 routing narrows it where known (unchanged, t94u item 2). (Resolved in t98u, section 12.)
6. A skipped push is still final (t94u item 3); not changed.
7. Live chunks cost one small writer job each (about 500 rows) every 60 s for the mark refresh.
8. Superseded text above: the 16 / 5 REQ defaults in 8.3 and the references to `acquire_targeted_lookback_secs`, the hourly NIP-11 read and the poll interval are replaced by this section.

## 10. t96u: a backfill resumes where it stopped (XΞS t96u)

> "If an all-time backfill is interrupted, it starts over from the newest events — this is not intended behavior. Fix it immediately." (XΞS, pt96u)

The t95u marks held one number per author, the newest time fetched; a walk from newest to oldest cannot be resumed from that, and the mark moved only when a chunk's whole catch-up ended. Now the store keeps both bounds and the cursor moves per page.

### 10.1 What is stored (table `author_mark`, acquisition schema 4)

Per (upstream, author): `t` and `lo`. The times **(lo, t]** are fetched.
- `t`: the newest time covered. The forward catch-up resumes from it (less `acquire_cursor_overlap_secs`).
- `lo`: the oldest time reached, the backfill cursor. The next page asks `until = lo` (inclusive: that second is asked again, deduplicated).
- "Reached the floor" needs no flag: the history is complete when `lo <= floor` (floor = now - `acquire_history_secs`, 0 for all time). A never fetched author is `t = 0` (no row) and is read from now.
- Migration: a version 3 row (t95u, never released) becomes `lo = t`, so it walks its window once more. Versions 1 and 2 create the table.

### 10.2 How a chunk works

1. **Backfill**, while some author of the chunk has `lo` above the floor: `since = floor`, `until =` the newest such `lo` (a new author: now, which becomes his `t`). Pages run newest to oldest. A page ends at EOSE; **only when everything it delivered is stored** (the writer has answered every event, the gate the old cursors used) is `lo` lowered, through the single writer (synchronous=FULL), to where the next page starts, and that page asked. So a SIGKILL loses at most the page in flight.
2. **Forward**: `since =` the oldest `t` of the chunk less the overlap (not before the floor), then live; its marks are refreshed as in t95u.
Rotating chunks (more chunks than the upstream's REQs, 9.1) take **one backfill page per poll**, so one long all-time walk cannot hold the slot while other chunks wait; each poll resumes from the cursor.
- Equal timestamps: the next page's `until` is the page's oldest second (asked again); when a full page is all one second (no progress) it steps to `until - 1`, so the walk always ends. This is NIP-01's only tool for paging by time; strfry's own REQ answers the same way (by index order), haven walks fixed time windows with a 1 s pause (import.go:79-90, 153-156), wot-relay does not page. Negentropy (strfry sync, hoytech negentropy) has no time cursor at all: it resumes by recomputing the set difference, which is NIP-77's (existing, `acquire_repair_secs`) job, not this walk's.
- Sort order of the author list: complete authors first (oldest `t` first), then backfills under way (oldest cursor first), never fetched last, so authors needing the same walk share chunks.

### 10.3 A history widened later

It falls out of the design: the floor moves older, `lo` is above it, the chunk walks from `until = lo` (the old floor) down. No `DELETE FROM author_mark` any more. A history narrowed later simply finds the authors complete.

### 10.4 Tests (tests/test_acquire_resume.py, tests/test_storage_acquire.c)

- An all-time backfill (120 notes, 10 a page, 0.3 s a page) is **killed with SIGKILL** mid-walk: the stored cursor is a real second inside the walk; the restarted relay's first backfill REQ asks **until = that cursor** (not the fresh top), later pages ask older, the store ends with all 120, `lo = 0`. Verified non-vacuous: with the cursor write disabled four checks fail.
- 25 notes in one second plus 5 older, 10 a page: until runs now, that second, one below it, and the walk ends with the 5 older notes and a full page of the crowded second.
- History 3 days, then 0 on the same database: the first REQ asks until = the old floor with since 0; the 5- and 9-day notes arrive; a note posted while the relay was down arrives by the forward catch-up.
- Storage: `marks_put` (t raises, a new row has lo = t), `marks_back` (lo lowers, a new row gets t = t0), restart, the v3 to v4 migration.

### 10.5 Constants

None added. The page size is the existing limit (the upstream's max_limit, else `acquire_backfill_limit` 500); the pacing is the existing tick and, when polled in turn, haven's 1 s (9.1).

### 10.6 Trade-offs and open questions (t96u)

1. More than `limit` events by one chunk's authors in one second cannot be paged (the upstream answers the same first `limit` each time, strfry too); the walk steps past that second. This is inherent to NIP-01; NIP-77 repair (`acquire_repair_secs`) is the tool for exactness.
2. (removed: the forward gap is resumable too, section 11)
3. A chunk's live stream starts after its own backfill (as before). During an all-time walk the chunk's newest events wait for it; the gap is then closed by the forward catch-up. Other chunks are unaffected.
4. A chunk's backfill starts from the newest cursor among its authors who still need one, so an author with a lower cursor re-reads the part above it (deduplicated); sorting by cursor keeps this to chunk boundaries.
5. The marks table still grows with authors x upstreams; stale rows are never deleted.

## 11. The forward gap resumes too (XΞS t96u, follow-up)

The rule of t96u is that an interrupted fetch never restarts from the top. It also covers the forward gap: after downtime the events between an author's mark `t` and now are walked newest to oldest, and before this change an interruption of that walk started it again from the newest events.

### 11.1 Design

The same per-page cursor as the backfill, kept in a second interval per (upstream, author): `author_mark` gains `ghi` (the gap's top) and `glo` (its cursor, the next `until`). `ghi = 0` means no gap is under way. Schema 5; a version 4 or 3 database gets the two columns with 0.

- A forward REQ (since = `t` less the overlap) whose first page is full begins a gap: its top is the time the REQ was sent.
- Each gap page ends at EOSE; **only after everything it delivered is stored** is the cursor saved (`ghi`, `glo` = where the next page starts) through the single writer, and the next page asked with `until = glo`. Equal timestamps are handled as in the backfill: the oldest second is asked again, and a full page of one second steps to `until - 1`.
- When the walk reaches `t` (short page, or the next `until` below since), `t` is raised to the gap's top and the gap is cleared. `t` never moves while a gap is under way, so nothing above the cursor is claimed early.
- On start, after the backfill, a chunk with a gap under way resumes it: `until =` the newest `glo` of its authors, top = the oldest `ghi` (so `t` rises only to a top every author reached). Then the forward REQ from the top less the overlap covers what came after the gap's top.
- Rotating chunks take one gap page per poll, as for the backfill.
- Events newer than the REQ's send time can carry a later `created_at` than the gap's top; they are in the first page (no `until`), and the next forward REQ starts at the top less the overlap, so they are re-read, never lost.

### 11.2 Trade-off 4 (re-reading above a lower cursor in a chunk)

Not trivial: giving each author his own walk means one REQ per author or per distinct cursor, which multiplies REQs against the upstream's subscription limit. Left as is: the re-read is deduplicated, and sorting by cursor keeps it to chunk boundaries.

### 11.3 Test (tests/test_acquire_resume.py, part 4)

An author is caught up (3 notes), the relay stops, 120 notes appear upstream in the gap, the relay starts and is **killed with SIGKILL** mid-walk once the gap cursor is stored. The stored `t` is still the mark from before the downtime. The restarted relay's first REQ asks **until = the stored gap cursor** with since = the old mark less the overlap, and no later REQ asks above that cursor. The store ends with all 123 notes and the gap is closed (`ghi = 0`, `t` at the top). Non-vacuous: with the gap cursor write disabled, three checks fail. Storage: `marks_gap`, `marks_gap_done` and the v4 to v5 migration in tests/test_storage_acquire.c.

## 12. The Chord ring drives acquisition (XΞS t98u)

Owner: "ring.c should be used, that SHOULD be the Chord DSHT - any relay with a valid NIP-11 self npub or
public key should be added to the ring, and the ring is a core part of our acquisition strategy with the
latency bound lookups via latency rings (36ms, 72ms, 216ms, global)."

### 12.1 What the design says, and what was built

| design (ARCHITECTURE-1.md 7.2, CHORD-DSHT.html §3, "Latency rings") | built | why |
|---|---|---|
| node token SHA-256("nip666:node:v1" ‖ database_id ‖ node key) | t98u: same, database_id = 32 zero bytes; **t99u: see 13**. **Replaced by t101u (section 14): the position is the relay's public key, not hashed** | one public dataset; a private federation keeps its own id |
| key = raw author pubkey; owner = clockwise successor | same (ring.c:169, from ring_successor) | — |
| shard lookup at last(B, S), B = 8 | point lookup at the pubkey | a relay serves whole authors; shards add nothing to a REQ (question 3) |
| R = 3 distinct peers clockwise | acquire_ring_replicas, default 3, 0..16 | the pilot's R; Chord's successor list (r nearest successors) for fault tolerance |
| tiers < 36 / < 72 / < 216 ms / global (unknown, stale), nested views, widen outward | same thresholds and nesting (ring.c:118, 142) | test vectors 35/36/72/216/unknown match the page's |
| RTT by authenticated ping/pong, rolling median | TCP connect time (DNS excluded), last sample, stale after 2 days | public relays have no peer session; a connect is one round trip; re-measured every connect |
| admitted members with signed node records | relays whose NIP-11 names a key: self, else pubkey; hex or npub | the only key public relays state; members are only read from |
| O(log N) local lookup, full membership, no fingers | same: sorted array per refresh, binary search + walk | a one-hop view (all members known locally) needs no finger table or stabilization |
| RTT steers lookups, never migration | same | — |

### 12.2 Decisions

1. **Membership.** Every relay_source row with a node key. Keys come from the NIP-11 read at connect
   (configured and hinted upstreams) and from probes. self wins over pubkey; self that does not parse
   falls back to pubkey. A document with neither clears the key (no longer a member); a failed GET keeps it.
2. **One member per key.** Relays sharing a key (one operator's pubkey on several relays) count once: a live
   session first, then not backing off, then lower RTT, then lower relay_id. (question 1; superseded in 13:
   one member per relay; t101u, section 14: again one used member per key, an implementation choice)
3. **Placement.** Author → his NIP-65 write relays ∪ the R members a lookup over the *sessions* gives.
   Configured upstreams without a key top up to R (chosen by the pubkey, so load spreads). No usable member:
   the old rule (every configured upstream). Not every upstream any more: that is the load win.
4. **Demand.** A lookup over every usable member; members it picks that are not sessions rank first for the
   hinted slots, then NIP-65 write relays as before. Computed over the roots (all trusted keys with wot; the
   acquire_interest seeds otherwise). (question 5)
5. **Churn.** A session whose last connect failed (sess_t.down) and a relay backing off (retry_at > now) are not
   eligible; their arcs fall to the successors at the next refresh (acquire_interest_refresh_secs, 60 s). A
   reconnect returns them. Lists change only for the authors of the arc; per-(relay, author) progress
   (author_mark) is kept, so a returning relay resumes.
6. **Persistence.** relay_source gains node_key, rtt_ms, rtt_at (acq schema v6); writes are writer jobs
   (node_run) inside the batch, like every acquisition write. The never-used acquisition_job table is dropped.
7. **Probes.** One NIP-11 GET (Accept: application/nostr+json) at a time, 2 s apart, ≤ 16 queued per refresh,
   to wss:// relays (hint_url_ok: verified TLS, no local names unless acquire_hinted_private) not measured for a
   day, longest-unmeasured first. Failure = backoff, like a failed connect. Nothing else is sent. Only when
   the ring is on, acquire_nip11 = 1 and acquire_hinted_relays > 0.
8. **Bounds.** ≤ 4096 members per refresh (O(N log N) on the writer, about a millisecond); R ≤ 16.

### 12.3 References compared

- **Chord** (Stoica et al., SIGCOMM 2001): successor ownership and the successor list are as in the paper. There
  is no finger table or stabilization protocol because the whole view is local (as in one-hop DHTs). The ring
  is rebuilt from the database every refresh.
- **NIP-11**: `self` is the relay's own key as hex. We also accept npub and uppercase hex (owner: "self npub
  or public key"). `pubkey` is the operator's key, so it is a weaker identity (question 2).
- **NIP-65 outbox**: an author's write relays are still always asked. Outbox clients (gossip, NDK, welshman)
  ask a small fixed number of relays per author, not all of them. The ring does the same for authors whose
  relays we have no session with.
- **strfry / khatru**: neither has a ring. strfry's NIP-11 has pubkey (operator) and no self as far as its
  config shows, so strfry relays join through pubkey. khatru serves what the operator sets.
- **wot-relay / haven**: they import every trusted author from every configured relay. That was our old rule
  too, and acquire_ring_replicas = 0 restores it.

### 12.4 Load (tests/test_acquire_ring.py)

The test has 16 authors of interest and 6 configured upstreams: 5 keyed and 1 without a key. One more keyed
relay is learned from NIP-65 and probed.

| | author-relay pairs asked | per upstream |
|---|---|---|
| ring on, R = 3 | 49 | 6–10 for keyed relays, 1 for the unkeyed one (X's NIP-65 relay only) |
| ring off (0) | 96 | 16 each |

### 12.5 Open questions (answered by the owner in t99u, see 13)

1. Duplicate keys: should relays sharing an operator pubkey count as one member (now) or as one member per
   URL (token over key ‖ URL)?
2. Should only `self` qualify (strict NIP-11 identity), or `pubkey` too (now; most relays state only that)?
3. Point lookups per author (now) or the design's last(B, S) shard lookups (identical membership, coarser
   placement)?
4. database_id for the public view: 32 zero bytes (now) or a named constant?
5. Demand in acquire_interest (expand) mode counts the seeds only, not their follows. Should it count both?
   That would cost a second interest query each refresh.
6. Should R count NIP-65 relays (fewer requests) or come on top of them (now; more redundancy)?

### 12.6 Gate

- tools/test_full.sh rc 0: build 0 warnings, strict (gnu99) 0, clang 0, cppcheck 0, 21 C unit tests (also under
  ASan/UBSan), suite 64 tests on main / ASan+UBSan / TSan with 0 sanitizer reports.
- test_acquire_ring (15 checks) was added to the suite list after that run and passed on main, ASan+UBSan and TSan
  with 0 reports (with acquire_hinted and acquire_targeted).
- test_ring 48 checks; test_storage_acquire 127 checks.
- depgraph --check clean; nob_win.c compiles.
- relay-tester (native) ws and wss: FAIL 0, UNTESTED 1, NOT_IMPLEMENTED 26 of 107, the same as t94u.

## 13. Ring answers: one member per relay, a named public database_id, NIP-65 counts towards R (XΞS t99u)

Owner: "relays have a self pubkey, so it shouldn't matter if two relays share an operator, they are two different
relays / if a relay doesn't define `self` then fallback to `pubkey` / Lookup per author pubkey / 32 zero bytes as
the public database_id is wrong / acquire_interest should start with the Chord-DSHT most local ring first /
NIP-65 relays count towards R / That's fine".

| question (12.5) | answer | built | reference |
|---|---|---|---|
| 1. duplicate keys | two relays, two members (replaced by t101u, section 14: relays stating the same key share one position, one used; implementation choice) | no per-key dedup; a member is a relay_source row; position over key ‖ canonical URL (ring.c:142, acquire.c:755) | Chord (Stoica et al. 2001, 4.2) gives each node its own identifier by hashing its address; two nodes never share one. A shared operator key is not a shared node. |
| 2. self or pubkey | self, else pubkey | unchanged (ring.c:125, acquire.c NIP-11 read) | NIP-11: `self` is the relay's own key, `pubkey` the operator's. strfry states pubkey only, so strfry relays join through it. |
| 3. lookup granularity | per author pubkey | unchanged (ring.c:169) | design last(B, S) shards: same membership, coarser placement; a REQ is per author. |
| 4. public database_id | not 32 zero bytes (moot since t101u, section 14: positions are not hashed, no database_id) | SHA-256("nip666:database:public-v1") (ring.c:137) | below |
| 5. most local ring first | nearest ring first | discovered slots by (latency ring, demand, index) (ring.c:157, acquire.c:940); demand now counts every author of interest including follows | CHORD-DSHT.html "Latency rings": start at the lowest tier, widen outward |
| 6. NIP-65 towards R | yes | the author's live NIP-65 write relays fill R first; ring successors top up; keyless configured upstreams last (acquire.c:823) | NIP-65 outbox clients (gossip, NDK, welshman) ask a few write relays per author; the design says "preserve signed NIP-65 preference priority" |
| 7. keyless upstreams | fine | they take only top-ups and their own NIP-65 authors | wot-relay / haven ask every relay for everyone; that remains acquire_ring_replicas = 0 |

### 13.1 The public database_id

The design gives database_id one job: the 32 bytes a federation shares so that its nodes land on one ring
(CHORD-DSHT.html 3, "Use one ring per database_id"; ARCHITECTURE-1.md 7.2, "All identifiers must be scoped to
the same database_id"). This section records t99u; **t101u (section 14) replaced hashed relay positions with
the relay's public key itself, so the public database_id and the relay token below are no longer used.** A private federation picks a random one. The public network needs a fixed value that
no random federation id equals and that names itself: **public database_id = SHA-256("nip666:database:public-v1")**
= 0bcef1df…a07b174 (test_ring.c vector). 32 zero bytes was wrong because it is a value a misconfigured or empty
id also produces, and it says nothing about what it scopes.

Relay positions use their own domain string: **token = SHA-256("nip666:relay:v1" ‖ public database_id ‖ key ‖
canonical URL)**. ARCHITECTURE-1.md 7.1 keeps external relay discovery apart from NIP-666 node identity, so an
ordinary relay never sits at the position a NIP-666 node with the same key would take
(SHA-256("nip666:node:v1" ‖ database_id ‖ key), unchanged in ring.c:35). The URL is the canonical form (storage_relay_url_canon, storage_acquire.c:220) stored
in relay_source (lower-case host, default port dropped), so a position is stable across restarts.

### 13.2 Placement and request count

Per author: S = his NIP-65 write relays among the sessions (all of them are asked, as before); the live ones
count towards R; if |S_live| < R, the ring successors among the sessions not in S add R - |S_live|, then the
keyless configured upstreams. A NIP-65 relay that is down does not count, so the ring covers for it.

Pairs asked per author = max(R, |S|) instead of |S ∪ successors(R)| (t98u). The saving is the overlap that
used to be added on top: between 0 and R per author with NIP-65 relays. Authors without NIP-65 relays (the
majority for a fresh relay) are unchanged at R.

tests/test_acquire_ring.py (16 authors; X names the keyless u5, Y names the member u0, W names u1, u2, u3;
u4 has u2's key; h learned from NIP-65 and probed):

| | author-relay pairs asked | note |
|---|---|---|
| ring on, R = 3 | 48 (= 16 × 3) | W asked of exactly his 3; X: u5 + 2 successors; Y: u0 + 2 |
| ring off (0) | 83 | 13 authors on all 6 upstreams + 5 NIP-65 pairs |

Per-upstream load depends on the random arcs (6 members, no virtual nodes; Chord paper 6.2 uses O(log N)
virtual nodes per node to even it out); the test therefore checks the per-author bound, not a per-upstream one.
The t98u numbers (49 vs 96) had one NIP-65 author and R on top.

### 13.3 Demand: follows count

t98u counted demand by a separate lookup over the roots only (the acquire_interest seeds). It is now counted
inside the placement callback, which the interest query calls for every author it selects, follows included,
at no extra query. It is kept by relay_id and used by the next refresh (one refresh late: a probed relay's key
is only known one refresh after its NIP-11 GET anyway).

### 13.4 Tests

- test_ring: 52 checks (public database_id and relay token vectors from Python hashlib, same key at two URLs,
  relay vs node domain, slot order).
- test_acquire_ring: 18 checks (above), main, ASan+UBSan, TSan.
- test_storage_acquire unchanged and passing.

### 13.5 Open questions

1. Virtual nodes: per-upstream load in a small ring is uneven (one relay can hold most arcs). Chord's remedy
   is several positions per node (token over key ‖ URL ‖ i). Worth it once there are many members, or never
   (outbox load is per author anyway)? (Since t101u, section 14, positions are public keys, so derived
   virtual positions are ruled out.)
2. A relay that changes its URL (redirect, new domain) gets a new position. Acceptable? (Moot since t101u: the URL is not part of the position.)
3. tests/test_acquire_reload.py is not in the suite list and fails on trust1 before this change (ab88d56 too);
   see the report.

## 14. Ring position = the relay's public key (XΞS t101u)

XΞS t102u: "Update the docs so that our claims match what I told you to do. Ring position is the npub because it is 256 bits (32 bytes) and does NOT need to be hashed."

XΞS t101u: "Each relay should be a member of the chord ring, but the ring position should be the exact relay
`self`, `pubkey`, `owner` converted to the right format from the npub. If no hex public key or npub is
provided, we should not trust the relay and not admit it to the routing list because it's not a valid member
without a public key. This is a requirement for Chord lookup. We will not use SHA-256 to represent relay ring
membership, only public keys. This is to preserve trust and reduce spam. The npub is already technically 256
bits (32 bytes)."

| item | before (t99u) | now |
|---|---|---|
| position | SHA-256("nip666:relay:v1" ‖ public database_id ‖ key ‖ canonical URL) | the key's 32 bytes; `ring_relay_token`, `ring_public_database_id` and the unused federation `ring_node_token` removed (ring.c) |
| key fields | `self`, else `pubkey` | `self`, else `pubkey`, else `owner` (`ring_member_key`, ring.c:137): the first that parses as 64 hex or npub; an invalid one falls through |
| no key | no member; configured ones topped authors up to R last | no member and never a ring pick (no keyless top-up). Configured keyless upstreams stay connected: they get the authors whose NIP-65 lists name them, and every author the ring cannot place (no usable member, no live NIP-65 relay) as without the ring |
| same key on two relays | two members (URL in the hash) | one position, one used member (implementation choice, 14.1): the first in ring_members order (not backing off first, then lowest relay_id); the others are never ring picks (log: "relays sharing a member's key") |
| author lookup | author pubkey vs relay tokens | author pubkey vs relay keys, directly (both are 32-byte x-only keys) |

### 14.1 Judgment calls

1. **Two relays, one key** (an implementation choice, not a t101u requirement: t101u says each relay should be a member; relays with distinct keys are each members, but relays stating one key share a position and only one of them is used). With the key as the position they would sit at the same point, and `ring_build`
   refused duplicate tokens, which would have turned the whole ring off. Options were: both at one point
   (consecutive successors: one key holder takes up to R slots of every author in its arc), or one member per
   key. Chord has one node per identifier, and t101u makes the key the identity ("to preserve trust and reduce
   spam"): one key = one member, so N relays under one key cannot crowd an arc. The other relays keep their
   sessions and NIP-65 routing. The member fails over: when it backs off, ring_members orders the next relay
   with that key first. t99u's "two relays sharing an operator are two different relays" holds when each
   states its own `self`; relays that state only their operator's `pubkey` now count once. URL hashing is not
   reintroduced to split them.
2. **Keyless configured upstreams.** t101u is about ring membership and the routing list, so they are removed
   from ring placement (the top-up), not disconnected: the operator configured them, and they still serve the
   no-ring path above and NIP-65 evidence. Dropping the connection was not the only coherent reading.

### 14.2 `owner` and NIP-11

NIP-11 (nostr-protocol/nips master, 11.md) defines `pubkey` ("administrative contact pubkey") and `self`
("relay's own pubkey"); it has no `owner` field. We read NIP-11 with json_lite at the top level (`$.self`,
`$.pubkey`, now `$.owner`, acquire.c:2193). `owner` is read only because XΞS named it; a relay that states
it is accepted, none is required to. Our own NIP-11 document emits `pubkey` and `self` (nip11.c).

### 14.3 Against the Chord paper

Chord (Stoica et al. 2001, 4.2) gives each node an m-bit identifier by hashing its IP address with SHA-1 (and
keys likewise), so identifiers are uniform and a node cannot choose where it sits. Here the identifier is the
key. Honest Nostr keys are random secp256k1 x-only points, so the spread is the same as hashed; the difference
is choice: an operator can grind keys until one sits just clockwise of a target author's pubkey and becomes his
successor (each ~2^k key generations buys k leading bits of closeness). R successors, the author's own NIP-65
relays counting first, and reads that are only public REQs bound what such a relay gains: it can withhold, not
forge (events are signed). Virtual nodes (13.5 question 1) would need derived positions (a hash of key ‖ i), so
they are out under t101u. A relay that changes URL now keeps its position (13.5 question 2).

### 14.4 Also in this change

7be711b (XΞS, "WOT") did not compile on top of trust1: it used `A.backfill_lookback_secs` (the field is
`history_secs`; acquire_backfill_lookback_secs is a deprecated alias of acquire_history_secs) and removed the
`restart_since` declaration but not its initialisation. Fixed in a separate commit with 0 = all time, as the
targeted backfill already reads it; the commit's live-cursor logic is unchanged.

### 14.5 Tests

- test_ring: npub and hex give the same position, self > pubkey > owner, invalid fields fall through, no key = no
  position, ring tokens are the keys, author pubkey looked up against relay keys directly, duplicate keys = one
  position (first given, by input order).
- test_acquire_ring: 7 configured upstreams (u6 states only `owner`; u0 states self, pubkey and owner; u2 a bad
  self, a pubkey and an owner), u2 and u4 share a key (one member), expected placement from the raw keys,
  a section where one keyed member and one keyless upstream serve R = 3 (the keyless one takes no top-up). The
  fake upstream's view now honours CLOSE (an emptied list closes its subscriptions without a new REQ). Ring on
  48 author-relay pairs, ring off 96.
