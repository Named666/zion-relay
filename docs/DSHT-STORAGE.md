# Zion storage peers

Zion can replicate public author shards between admitted relays. Each participant has a dedicated signing key and a canonical NIP-11 URL. The administrative `pubkey` serves as the WoT owner and administrative contact. The relay's derived `self` identifies the storage node. The public acquisition ring continues to use relay hints to find ordinary read sources.

## Join the storage ring

The shipped `zionrelay.conf` requires four local files before serving. The
relay starts acquisition, loads the Web of Trust and checks the files and
writers before binding its client port. The initial `self plus 0 neighbors`
line can appear during discovery. Look for `local shard files=4 (self plus
3 neighbors)` followed by `writer=4` on the listening line.

- `dsht_startup_timeout = 90` gives discovery 90 seconds to fill the three
  slots. Startup fails with exit code 1 if the requirement is unmet. While
  serving, the membership watcher stops the relay if it detects a missing
  file, writer or required neighbor. If a roster query fails while all
  files, writers and acquisition remain available, the watcher retries
  and stops on the third consecutive failure. A successful refresh resets
  the count. A timeout of 0 allows a smaller ring for development.
- `dsht_local_replicas = 1` fills any vacant slots with distinct admitted
  WSS identities. Zion walks backwards from self in raw key order, wrapping
  to the largest key. A valid NIP-11 `self` takes precedence over the
  operator `pubkey`. The same WoT rules apply to both. These files hold
  locally accepted and acquired events in the selected author ranges.
  An ordinary WSS relay receives no storage pushes. Its presence gives
  no guarantee of a copy on another machine.
- Both options default to 0 when omitted. For a deployment requiring
  authenticated remote replication, configure signed storage peers and
  disable local fallback. Check authentication and replay separately.

Back up the complete storage directory with the process stopped. The
self file alone no longer contains all events after the first split.
Always restore all files from the same point in time. At restart Zion
opens the last local layout to read the evidence across all shards, then
checks current admission before serving.

List known participants with repeatable `dsht_peer = <self hex or npub> <wss URL>` lines. `dsht_replicas` is the number of additional clockwise holders per author; the owner is always a holder. The default is 3 backups when peers are configured. `dsht_replicas = 1` keeps the owner and one backup. `dsht_replicas = 0` is owner-only. Use the relay URL and key declared by the operator. NIP-42 must be enabled. The service permits literal `ws://127.0.0.1` addresses for local tests. Remote peers use verified WSS.

In WoT mode a pin is a candidate. A relay can enter through its own trusted
identity, a trusted operator in NIP-11, or a surviving relay hint signed by
an accepted key. Bans override these paths. Kind 3 hints use the signer of
the follow list. A server that merely delivers someone else's signed note
gets no vote. Configured upstreams can still fetch bootstrap data. An
unapproved storage-only pin gets information requests while awaiting trust.

With acquisition and DSHT enabled, a verified WSS discovery with a valid
signed storage advertisement can also join as a transfer peer without a pin. The storage
roster has room for 16 remote identities. Configured keys and URLs take
precedence. The watcher rechecks membership about once per second, then
restarts outbound sessions and rebalances if the roster changed. Discovery
depends on each node's own trust graph and connection budget. Consistent
placement requires matching admitted keys and replica counts across nodes.

NIP-11 `pubkey` is the site's operator declaration. The storage proof
authenticates `self`, its endpoint, view and store, and expires after five
minutes. The proof does not demonstrate control of a separate operator
private key. Peers recheck the proof and use NIP-42 before sending events.

Storage works with `acquire = 0`. With `acquire = 1`, admitted peers also take part in the acquisition connection budget. Reserve space for them in `acquire_max_connections`. For author-directed lookups, Zion sends requests to signed NIP-65 write relays alongside the bounded DSHT requests and shares a request when both select the same endpoint. Lookups visit fresh RTT tiers below 36, 72, and 216 ms, then the global tier, walking successors clockwise within a tier. Zion reserves a request for an available shard holder if closer peers would use the entire DSHT budget. Placement uses only the global ring.

Acquisition records NIP-11 ring keys learned over verified WSS in `storage/known_participants.dict`, with one `<64 lowercase hex characters>:<canonical wss URL>` entry per endpoint. It uses a valid `self` key when present and falls back to a valid NIP-11 `pubkey`. A new observation for the same endpoint replaces the previous line. Only admitted identities appear in the dictionary. The relay uses SQLite observations and the current trust graph to rebuild membership. A plain NIP-11 key alone is insufficient for storage transfers.

## Placement and handoff

The ring sorts admitted relays by the 32 bytes of their NIP-11 `self` keys. Each relay owns the interval from its clockwise predecessor (exclusive) to its own key (inclusive). The owner of an author is the first relay at or clockwise after the author's full public key, wrapping at the end. The owner keeps one shard. The next `dsht_replicas` distinct clockwise relays hold copies. From a local relay's point of view, these copies are shards of its immediate predecessors. `dsht_replicas = 3` means four shard files per relay when at least four identities are admitted: its own and those of its three predecessor neighbors, each with its own writer. With fewer identities, all available identities are used. Set the count to 0 for owner-only storage.

Every `storage/<owner-self>.sqlite` file is a resident Chord shard, including the file named after the local relay. Its filename uses the owner's 64-character lowercase hex key. The owner and its backups use the same filename on their own machines. Writes for ranges the relay does not hold are queued durably in `storage/handoff/<owner-self>.sqlite`. On a membership or replica count change, Zion moves rows to the files for the new ranges and archives retired files under `storage/retired-*/`. To relocate DSHT storage, point `--db` or `DATABASE_URL` at the local self shard in another `storage/` directory. Give each relay process its own data directory.

After admission, the relay commits the event and its replay record directly to the file selected by the author's 32 decoded public-key bytes. A successful stored-event acknowledgement follows that commit. Queries combine the local ranges. The file named after the local relay also keeps that process's settings, fetch cursors, and derived query indexes. Each resident file has a dedicated writer thread and connection. The self writer handles metadata and forwarding queues. Commits take turns to protect shared policy state, sequence publication and indexes. Attached files use rollback journals for atomic cross-file commits. Standalone storage uses WAL. Each range has its own replay journal. Ephemeral events use the live-only path.

Zion forwards eligible events to their admitted owner and clockwise backups. A live holder named in the author's current NIP-65 write list gets priority for handoff. Otherwise the owner is first, followed by backups in clockwise order. Other holders retain their own delivery cursors and can catch up independently. Each source scopes its cursors to the membership and destination store. An offline holder catches up after reconnecting. A new store at an existing endpoint replays from the beginning.

The profile allows selected public kinds, globally addressed vanish requests, and deletions of known public events by the same author. It filters out protected events, private messages, group content and expired events. A deletion with an unknown target or ambiguous visibility stays local. The profile covers configured membership and direct transfer. The dynamic Coral provider directory, file-based snapshot exchange and the complete suppression-evidence profile in [Chord-DSHT](CHORD-DSHT.html) describe future interoperability work.

Remove the old group and prefix settings from existing configurations before restarting. On the first start with this layout, Zion imports a previous `storage/catalog-<self>.sqlite` if one exists and migrates its events into their owner files. It archives the original under `storage/retired-*/previous-layout.sqlite` for offline recovery. Enabling or disabling DSHT requires a restart. Peer and replica changes can reload.

Run `python tests/test_dsht_ten.py` to verify exact placement and recovery across ten processes. Run `python tests/test_dsht_discovery.py` for WoT admission and revocation over WSS.

Run `tests/test_dsht.py` against the built relay to exercise joins, placement, backup, restart, replay, tombstones, and private-event exclusion. Set `NG_DSHT_TEST_TLS=1` to run the same test over WSS with a fixture CA.

On Linux, build with `./nob linux` and run `python tools/bench/dsht_stress.py` with `coincurve` installed. The benchmark defaults to ten disposable loopback relays with three backups per range. Each relay derives its identity from a fresh random signing key. The benchmark ramps up concurrent signed kind 1 publishes, audits the replica files, and prints the directory containing its logs and JSON report.
