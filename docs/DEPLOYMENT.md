# Deploying zion (Linux)

Operator notes for one relay process on Linux (Windows: use WSL2). Every
command here was run on the branch Chord-DSHT; the container recipe at the
end is not built by the test gate.

## Build and check

```sh
cc -o nob nob.c && ./nob linux      # build/main (+ ngload, ngws_bench_server, neg_harness)
tools/test_fast.sh                  # build, strict warnings, C tests, functional suite (~2 min)
tools/test_full.sh                  # + clang, cppcheck, ASan/UBSan and TSan runs
```

All dependencies are vendored (thirdparty/, see thirdparty/VENDOR.md);
nothing but libc and pthread is linked from the system.

## Run

```sh
./build/main --config /etc/zionrelay.conf -port 7447
```

Run from the relay data directory. The supplied configuration creates
`storage/<self>.sqlite` and three neighbor databases. The relay must be
able to read its matching signing key beside the configuration. See
[shard readiness and backups](DSHT-STORAGE.md) before deployment.
The shipped loopback URL needs a public WSS endpoint and matching
`relay_url` for public federation. Review these settings for a public relay.

| key | why |
|---|---|
| `owner = npub1...` (or `wot = off`) | the web of trust is on by default and the relay refuses to start without an owner: "set owner = <npub> or wot = off" (docs/WOT.md) |
| `relay_url = wss://relay.example.com` | the public URL; NIP-42 AUTH and NIP-62 vanish compare against it (the relay warns at startup when unset) |
| `trusted_proxies = 127.0.0.1,::1` | take the client address from the proxy's X-Forwarded-For (rate limits, bans, logs) |
| `db_max_mb` | optional cap on the database; when reached, publishes get `OK false "error: storage full"` and reads keep working |
| `rate_*`, `banned_*`, `min_pow_difficulty` | abuse controls (off / permissive by default) |

Defaults that matter: `wot = on` (which also turns `acquire` on: the relay connects to the seven default `acquire_relays` and fetches trust first, by author: the owner's lists, each ring's follow lists, then accepted authors' events; `acquire_firehose = 0` by default, so nothing else is streamed; write `acquire = 0` to stay offline or `acquire_firehose = 1` to also stream the broad filter, admission unchanged), DMs only from an authenticated sender the recipient follows (any user, wot on or off; docs/RELEASE-NOTES-trust.md) with `wot_depth = 3`, `wot_vouches = 2` (only the owner's follow graph, as stored here, may publish; the outer rings need kind 3 lists, so pull them with `acquire = 1` or a mirror line; banned keys live in `ban_file = bans.txt`, one npub per line, which NIP-86 `banpubkey` edits), `db_sync = full` (a publish is OK'd only after its
commit is durable), `nip42 = 1` (lazy AUTH: challenged when a request needs
it, as strfry / khatru do), `sync_enabled = 0` (NIP-77 off), `acquire = 0`
when `wot = off` and `acquire_repair_secs = 0` (no upstream connections unless acquire is on), `projections = 0`.
`acquire_relays` defaults to seven NIP-77-compatible `wss://` relays verified in
docs/NIP77-LIVE.md (offchain.pub, nostr.bitcoiner.social, relay.ditto.pub,
nostr.data.haus, freelay.sovbit.host, relay.angor.io, relay.nos.social).
It opens connections only when `acquire = 1`. Set `acquire_relays` to replace
the default list.

## TLS (wss://) without a proxy

The relay serves `wss://` and `https://` (landing page, NIP-11, NIP-86, `/metrics`) itself
with the vendored BearSSL. **To serve the public you must give it a
certificate**: put the two paths in `zionrelay.conf` (the file `--config`
points at; `./zionrelay.conf` by default):

```ini
tls_cert_file = /etc/letsencrypt/live/relay.example.com/fullchain.pem   # nginx: ssl_certificate
tls_key_file  = /etc/letsencrypt/live/relay.example.com/privkey.pem     # nginx: ssl_certificate_key
```

`tls_cert_file` is the PEM chain, leaf first (certbot's `fullchain.pem`),
`tls_key_file` its private key (`privkey.pem`, RSA or EC P-256/P-384). They
are the same two files nginx takes as `ssl_certificate` and
`ssl_certificate_key`, and where certbot writes them
(`/etc/letsencrypt/live/<name>/`) is where to point them. The relay user must
be able to read both (certbot's `live/` and `archive/` directories are
root-only by default: `chgrp`/`chmod g+rx` them to a group the relay user is
in, or copy the files with a deploy hook). **Are they required?** Yes, to
accept connections from anywhere but the machine itself, because plain
`ws://` from other hosts is refused (next bullet). They are not needed when
nginx (or another proxy) on the same machine terminates TLS and connects
to the relay over `127.0.0.1`: then leave both unset. At startup the log
says which case you are in (`tls: serving wss:// ...` or `tls: no
certificate ...`).

- **One port, both protocols, plain only from loopback.** The first byte of
  a connection picks TLS (a handshake record, 0x16) or plain HTTP. Plain
  `ws://` and `http://` are served to loopback (`127.0.0.1`, `::1`: local
  tools, development, nginx on the same host) and **refused to everyone
  else** with `426 Upgrade Required` and a closed connection, WebSocket,
  NIP-11 and NIP-86 alike (a client that says `ws://` gets a clear answer
  instead of a silent drop; a browser or `curl` shows it). `/metrics` is
  loopback only (403 otherwise) with or without TLS. `plain_allow_from`
  adds peers you trust to speak plain, default none: a proxy or load
  balancer on another host, the Docker bridge gateway (`172.17.0.1`) when
  the relay runs in a container behind a proxy on the host, a private LAN.
  The TCP peer's address decides, never `X-Forwarded-For`. The relay still
  starts without a certificate (loopback and proxy setups need that, and
  the refusal already protects a relay that was started without one by
  mistake): it logs `tls: no certificate (tls_cert_file / tls_key_file not set): plain ws:// is served to loopback only ...` once at startup.
- **TLS 1.2 only**, ECDHE with AES-128-GCM, AES-256-GCM or
  ChaCha20-Poly1305 (ECDSA or RSA certificates). Every Nostr client and
  browser in use speaks it. No session resumption (each connect is a full
  handshake) and no renegotiation. For TLS 1.3, keep a proxy in front (next
  section). Design, limits and measurements: [TLS.md](TLS.md).
- **Prefer an EC certificate**: about 1,400 handshakes/s per core against
  600 for RSA-2048 (TLS.md §5).
- **Checked at startup.** A missing file, a key that does not match the
  leaf, or a chain that does not parse stops the relay with `tls: ...`.
- **Renewal.** The relay re-reads both files when either changes (checked
  every second, with `config_reload`) and on SIGHUP. New handshakes use the
  new certificate; open connections keep theirs. A bad pair is refused and
  the running certificate stays (`tls: reload failed`). certbot or acme.sh
  need only write the files: no deploy hook, no restart. The relay does
  not speak ACME itself: run certbot with `--standalone` on port 80, a
  webroot served by anything on port 80, or DNS-01.
- **Port 443.** Run as an unprivileged user with
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` in the unit, or let systemd own
  the socket (socket activation, below).
- The key file should be readable by the relay user only (`chmod 600`).

## Reverse proxy (optional)

A proxy is no longer required. Keep one for TLS 1.3, for several services
on one address, or for an existing setup: terminate TLS there and pass the
WebSocket upgrade through to plain `ws://`. The live restart (below) keeps
the proxy's connections to the relay too. The matching nginx site (proxy timeouts,
`proxy_buffering off`, forwarded headers) is in `zionrelay.conf` under
`trusted_proxies`. Make sure clients cannot reach the relay port directly
from an address listed in `trusted_proxies`. A proxy on the same machine
connects over loopback and needs nothing else; one on another host (or in
Docker, where the relay sees the bridge gateway) must also be listed in
`plain_allow_from`, or its plain connections get the 426. Large deployments: see
SCALING.md (file descriptor and proxy-tuple limits).

### NIP-86 management API (and behind nginx)

The operator how-to (config, nginx, WatchTower, Norma, kind lists, kind 10084)
is [NIP-86.md](NIP-86.md). The management API (NOSTR_COMPATABILITY.md "NIP-86") is served on the same
URL as the WebSocket and NIP-11: an HTTP `POST` with
`Content-Type: application/nostr+json+rpc`. The `location /` block above
already carries it. When the relay serves TLS itself there is no proxy:
the POST arrives over `https://` on the relay's port, and the first
two points below are about nginx only (the client address is then the TCP peer). Behind
nginx, check four things:

- **Body and headers.** nginx forwards the request body and the
  `Authorization` header by default. Do not add `proxy_request_buffering off`:
  a chunked request body would then reach the relay chunked, and the relay
  refuses it (411; it needs `Content-Length`). Requests are at most 64 KiB
  (413 above that).
- **Client address.** `X-Forwarded-For` must be set as in the snippet, and
  nginx must be in `trusted_proxies`. `blockip`, the failed-auth limit (10 a
  minute per address) and the per-IP limits all use that address. Without it,
  every admin request comes from nginx, and one bad client locks the API for
  everyone for a minute.
- **The signed URL.** Set `nip86_url` to the URL clients see, e.g.
  `nip86_url = https://relay.example.com/`. The relay sees plain HTTP from
  nginx, so it checks the NIP-98 `u` tag against this setting, not against
  the request. The `wss://` form of the same URL is accepted. The request
  path must equal the path of `nip86_url`, so serve the relay at the root,
  or include the prefix in `nip86_url`.
- **Default `auto`.** The API is on when an admin and a public URL both
  resolve. Set `nip86 = off` to disable it even then: NIP-11 does not list
  86, and a management POST is not routed (405, like any other non-GET).
- **Admins and URL.** With no `nip86_admins`, `relay_pubkey` is the admin.
  With `auto` but no admin and no `relay_pubkey`, or with neither
  `nip86_url` nor `relay_url`, the API stays off, one startup line says
  `NIP-86 unavailable: ...`, and NIP-11 does not list 86. Setting
  `nip86 = off` later does not lift durable bans stored in the database.

Smoke test, without credentials: the reply must be a 401 with
`WWW-Authenticate: Nostr`, not a 404 or 405.

```sh
curl -si -X POST -H 'Content-Type: application/nostr+json+rpc' \
  -d '{"method":"supportedmethods","params":[]}' https://relay.example.com/ | head -1
```

Management state (bans, allow lists, NIP-11 overrides, claims) lives in
the database's `mgmt` table, so the backups below cover it.

## Health and readiness

`GET /` with `Accept: application/nostr+json` returns the NIP-11 document
once the relay accepts connections; use it as the readiness probe:

```sh
curl -fsS -H 'Accept: application/nostr+json' http://127.0.0.1:7447/ >/dev/null
```

`stats_log_secs = N` prints counters (queues, sheds, cache, acquisition,
NIP-77) to stderr every N seconds.

## Config reload

The relay re-reads its config file when it changes (checked every second;
`config_reload = 0` turns the watch off) and on SIGHUP
(`ExecReload=/bin/kill -HUP $MAINPID`). Connections and subscriptions stay
open. Limits, relay identity and policy, PoW, NIP-42 mode and rate limits /
bans (ban_file re-read) apply at once; storage, thread, budget and index
settings wait for a restart, and the log says so. An invalid file is
rejected whole and the running config stays (tests/test_reload.py).

## Mirroring (push to / pull from other relays)

Replaces strfry `stream` / `router` and haven's blastr. One `mirror` line
per upstream in zionrelay.conf (at most 16; a change needs a restart):

```ini
# everything stored from now on, to a public relay
mirror = wss://relay.example.com push
# upload the whole history once, then keep up; only some kinds
mirror = wss://archive.example.org push from=start {"kinds":[0,1,3,10002]}
# a team relay that requires NIP-42 AUTH: push and pull one topic
relay_secret_key_file = /etc/zionrelay/relay.key
mirror = wss://team.example.net both auth {"#t":["zionrelay"]}
metrics = 1
```

- Delivery is at least once per upstream. The relay keeps a durable cursor
  per push upstream; a restart, crash or outage resumes from it, so nothing
  stored is lost and at most a window of 256 events is sent twice (the
  upstream answers `duplicate:`).
- Watch it in `/metrics`: `zionrelay_mirror_lag{url="…"}` (events stored
  here that upstream has not acknowledged; it grows while the upstream is
  down or refusing), `_rejected_total` (refused for good: blocked, invalid,
  pow …; skipped), `_retried_total` (rate-limited, error, auth-required),
  `_reconnects_total`, `_connected`. The shutdown log prints one
  `mirror: <url> cursor=… sent=… ok=…` line per upstream.
- A lag that grows while connected usually means `auth-required:` (add `auth`
  and a `relay_secret_key_file`; the log says so once) or a rate limit at the
  upstream (retries back off up to `acquire_reconnect_max_ms`).
- Two relays mirroring each other (`push` both ways) converge; each event is
  echoed back once and answered `duplicate:`. With `both` on both sides, what
  one pulled from the other is not pushed back.
- Not mirrored: ephemeral events (never stored) and NIP-70 protected events.
- Outbound TLS is the relay's own BearSSL client, verified against
  `acquire_tls_ca_file` (default: the system bundle); nginx stays in front for
  inbound TLS only. `wss://` needs a host name, not an IP address.
- Reconnect and per-connection budgets are the acquire ones
  (`acquire_reconnect_*`, `acquire_queue_max`, `acquire_max_bytes_per_sec`);
  `acquire = 1` is not needed.

## Shutdown and restart

SIGTERM or SIGINT stops intake and closes sessions (a Close frame, 1001, so
clients see a clean close; a TLS session also gets close_notify); events already OK'd are
committed (db_sync = full), so a restart loses nothing that was
acknowledged (tests/test_durability.py also covers SIGKILL). To restart
without refusing connections, see the next section. Example
systemd unit:

```ini
[Service]
ExecStart=/opt/zionrelay/build/main --config /etc/zionrelay.conf -port 7447
KillSignal=SIGTERM
TimeoutStopSec=30
Restart=on-failure
LimitNOFILE=1048576
User=zionrelay
WorkingDirectory=/var/lib/zionrelay
```

## Restart without dropping clients

SIGUSR2 restarts the relay in place (Linux, like the relay itself), for a
new binary or for settings that are read once at startup (storage,
threads, budgets). Open connections are **not closed**: each one, with its
TLS keys, its partly received and unsent WebSocket data, its subscriptions
and its NIP-42 login, is handed to the new image in the same process.
Clients see a pause, not a disconnect; no Close frame is sent.

```sh
install -m 755 new-main /opt/zionrelay/build/main.new && mv /opt/zionrelay/build/main.new /opt/zionrelay/build/main
kill -USR2 $(pidof main)            # or: systemctl kill -s USR2 zion / docker kill -s USR2 <container>
```

(Replace the file with `mv` or `install`, not `cp` over the running binary,
which the kernel refuses. A file replaced that way is fine: the relay execs
the new file at its path.) **`./nob upgrade` does all of that and waits for
the result**, see below. What happens, in order, in the one process:

1. **Check.** The relay runs the binary now at its path with your arguments
   and `--check-config` (a child process: the config parses, the settings
   validate, the TLS files load), and the child must report a handover
   format this relay can be read by: its stdout line `handover-format:
   writes=1 reads=1-1` (the versions it writes and can read). A binary that
   does not start, rejects the config, cannot read the format, or predates
   the line is **refused**: the log says `restart: refused, <reason>; still
   serving`, nothing froze, no client noticed (tests/test_zdr_quiet.py D).
2. **Quiesce.** The relay stops accepting but keeps serving every
   established connection, so no client is paused yet. It waits, up to
   `NG_RESTART_WAIT_MS` (default 5000), for what is in flight to finish: TLS
   handshakes, requests waiting for a reply (NIP-86 through the writer),
   sockets that were already closing. New connections queue in the listen
   backlog (`net.core.somaxconn`, 4096 by default: a connect during the
   restart waits, it is not refused). Normally this takes a few ms and
   nothing is closed. If something is still in flight at the bound
   (a client that stalled in its handshake) the log says so and those
   sockets alone are closed.
3. **Freeze.** Every connection stops reading (log `restart: freezing
   connections`); anything still in flight gets up to `NG_STOP_GRACE_MS`
   (default 1000) more.
4. **Commit.** (Plugin stop hooks run before step 2, while clients are
   still served: the NIP-05 verifier finishes a lookup in flight, up to
   its 5 s timeout, and prints its counters.) Background jobs stop: the acquire/mirror thread
   hands each settled push cursor to the writer as a job. The queued
   queries finish, the writer commits the cursors and whatever else it has
   and sends those OKs, and the workers deliver the last events to the
   connections' output.
5. **Save.** Each I/O loop writes its connections into one buffer (format in
   [TLS.md](TLS.md), "Live handover") and keeps their sockets open across
   exec; log `ngws: handover: loop N saved M connection(s)`. The database
   is closed. Nothing is acknowledged after this point.
6. **Exec.** The same pid executes the binary, with the listening sockets in
   `NG_LISTEN_FDS` and the saved connections in a memfd (`NG_HANDOVER_FD`).
   The new image opens the database, adopts the listeners, restores every
   connection on its loop (`ngws: loop N restored M connection(s)`) and
   re-registers its subscriptions, then serves. Unsent output is sent,
   half-received frames and TLS records complete as the client's bytes
   arrive.

The pause clients see is steps 3 to 6. Measured with 1,000 wss://
subscribers and 1,000 events/s: the freeze begins 0.12 s after the signal
(the watcher's tick, the check and the quiesce: nobody paused yet) and
every connection serves again at 0.43 s, a pause of about 0.31 s; no
connection dropped and every event reached every subscriber (docs/TLS.md
§5). It grows with the database open and memidx load and by the output the
workers still have to deliver; a handshake in flight costs established
clients nothing (it is waited out in step 2). There is never more than
one process, so never more than one SQLite writer: the new image takes the
database only after the old one closed it (and a second relay started by
hand on the same file is refused: `database ... is in use by another
process`, an flock on the database file).

nginx needs nothing special: the proxy-to-relay connections are handed over
like any other, and `proxy_read_timeout` (the usual 60 s) is longer than
the pause.

**What can still close a connection** (the full audit, with the SIGHUP and
certificate cases, is in [TLS.md](TLS.md) §4b):

- **Nothing in the normal case.** Restart (SIGUSR2), config reload and
  certificate renewal (SIGHUP, file change) close no connection: the
  in-flight TLS handshakes and NIP-86 requests are waited out, not cut
  (tests/test_zdr_quiet.py A, B).
- A TLS handshake or a request still in flight when `NG_RESTART_WAIT_MS`
  (5 s) runs out is closed, and only that one: a client that stalls in its
  handshake cannot hold a restart (the log says how many).
- A connection that was already closing (a Close frame sent, a rejected
  request) is flushed and closed, as it was going to be.
- The new binary is refused at the check if it cannot read this relay's
  handover format (bumped only when the saved layout changes; the relay
  reads the versions `reads=A-B` and writes `W`), does not report one (an
  older build), or does not start: **nothing closes**, the relay keeps
  serving and says why. An individual connection whose saved state cannot
  be restored (out of memory, a plugin refuses it) is closed and logged.
- If the new binary passes the check but fails after the exec (a database
  it refuses, for instance) or the exec itself fails, the process exits
  non-zero and its connections are gone: that is an ordinary restart from
  here, and systemd's `Restart=on-failure` brings it back. Take a
  `--backup` before an upgrade, as always. A SIGKILL, OOM kill or crash at
  any point is the crash case: the next start recovers from the WAL
  (tests/test_zdr.py and tests/test_zdr_live.py kill at several points).
- SIGTERM or SIGINT during a restart cancels the exec and shuts down.
- NIP-86 `blockip` closes the open connections of the blocked address, by
  design.
- The pause itself can exceed a client's or proxy's timeout (nginx's
  `proxy_read_timeout` is 60 s, a WebSocket ping timeout usually 20-60 s;
  the pause is under a second).

**What does not carry over** (the connection stays; this state restarts):

- A restored subscription is live only: it does not replay stored events
  or send EOSE again (the client already had both). An event stored during
  the pause is delivered after it, like any live event.
- Rate-limit buckets, the query cache and the NIP-86 replay window start
  empty (a retry of the same NIP-98 event is processed again, not served
  from the cache; tests/test_nip86.py).
- NIP-77 (negentropy) sessions: not carried (a session holds a snapshot of
  up to `sync_max_items` items, which cannot ride the handover). The
  client gets `NEG-ERR "closed: no open sync session with this id"` on its
  next NEG-MSG, on the same connection, and starts over (tests/
  test_zdr_quiet.py F).
- The NIP-05 verifier thread is stopped and started again; verification
  records are durable (tests/test_nip05.py). Mirror pushers reconnect to
  their upstreams from the persisted cursor (tests/test_mirror.py).
- Changing `--port` (or the bind address) is not handed over: the new
  image binds the port itself and the log says so.

### `./nob upgrade`

```sh
./nob upgrade --db /var/lib/zionrelay/relay.sqlite    # run in the source tree; --db as the relay's
```

builds like `./nob` (to `build/main.upgrade`, a temporary file), then:

1. finds the running relay through its **status file**, `<database>.status`
   (key=value lines the relay rewrites atomically: `pid`, `state`
   (`serving` or `restarting`), `exe`, `restarts` (a counter, +1 per live
   restart), `restored` (connections carried over by the last one),
   `handover_writes` / `handover_reads`, `refusals` and the last `refusal`
   reason); `--pid N` overrides the pid;
2. runs the new binary's `--check-config` with the relay's own arguments,
   working directory and environment (from `/proc/<pid>`), so the config
   and TLS files it will really load are what is checked, and compares its
   handover format with the one the running relay writes. If anything is
   wrong it prints `REFUSED: <reason>` and exits 2 **before anything was
   changed**: the relay keeps serving, the binary is untouched;
3. installs the binary over the running relay's (`--install PATH` to
   choose) atomically: renamed into place, the previous one kept as
   `<exe>.prev` (a copy next to the target first when it is on another
   filesystem);
4. sends SIGUSR2 and polls the status file until the new image says
   `serving` with `restarts` one higher: `UPGRADED in 1s: pid N now runs the
   new binary (restart #K), M connection(s) carried over, none closed by the
   restart`. If the relay refuses (its own check, or it was stopping) it
   exits 2 and puts the previous binary back; the old relay never stopped.

Exit codes: 0 upgraded, 1 cannot start (no status file, relay not running,
a restart already in progress), 2 refused (the old relay keeps serving),
3 the relay exited during the restart, 4 timed out (`--timeout`, default
90 s; look at the status file and the log). A relay built before the status
file existed has to be restarted once by hand. Linux only: on Windows
`./nob upgrade` says so (the relay itself does not build there).
tests/test_nob_upgrade.py runs it end to end, building the relay, under
wss:// and ws:// load: no connection dropped, every OK'd event delivered
and stored exactly once.

tests/test_zdr_live.py restarts three times under ws and wss subscribers
and publishers (every event OK'd once, every subscriber gets every event),
with 12 MB unsent to slow readers, half frames, half TLS records and a TLS
handshake spanning the restart. tests/test_zdr_quiet.py restarts and
reloads with TLS handshakes and NIP-86 requests half done, a burst of
NIP-86 writes, a stalled handshake, and binaries that are refused. tests/test_zdr_services.py does the same
with a push mirror forwarding every event and a NIP-05 lookup in flight.

**systemd socket activation** also works, and makes even a crash restart
hitless for new connections, because systemd, not the relay, owns the
socket (the relay adopts `LISTEN_FDS` when `LISTEN_PID` is its pid):

```ini
# zionrelay.socket
[Socket]
ListenStream=127.0.0.1:7447
[Install]
WantedBy=sockets.target
```

```ini
# zionrelay.service (add to the unit above): same pid before and after SIGUSR2
ExecReload=/bin/kill -HUP $MAINPID
```

`systemctl reload` stays the live config reload; use `systemctl kill -s
USR2 zionrelay` for the restart. Without the socket unit, the relay binds
its own socket at first start and hands it to its successors.

## Backup and restore

```sh
./build/main -database relay.sqlite --backup /backups/relay-$(date +%F).sqlite   # online, while serving
./build/main -database /backups/relay-2026-11-28.sqlite --check-db               # integrity + event count
```

`--backup` takes a consistent copy (SQLite VACUUM INTO) while the relay
keeps serving, integrity-checks it and refuses to overwrite an existing
file. To restore, stop the relay, replace the database file with the
backup (remove stale `-wal`/`-shm` files next to the old one) and start.

## Upgrades

Schema changes are applied at startup, each step in one transaction: an
interrupted upgrade leaves the previous layout and the next start redoes
it (tests/test_migration.py). A database written by a newer build is
refused at startup and left unchanged. Take a `--backup` before upgrading.
To swap in a new binary without closing connections: `./nob upgrade` (above).

## Profiles (configuration presets)

| profile | keys |
|---|---|
| personal | `members_only = 1` or `rate_*` tight, `nip42 = 1` |
| public | defaults + `relay_url`, `trusted_proxies`, `rate_*`, `min_pow_difficulty` as needed |
| proxy / cache | `acquire = 1`, `acquire_relays` (defaults to seven public relays), `acquire_fetch_misses = 1` |
| archive / sync peer | `sync_enabled = 1` (NIP-77), optionally `acquire = 1` and `acquire_repair_secs` (repair uses the same seed) |
| search | `search = 1` (default), `query_cache_mb` |

NIP-50 search is eventually consistent (the index is fed after OK). The
`search` comments in zionrelay.conf and docs/PERF-REFACTOR.md §8 describe
the lag cap and the drain-when-queries-are-quiet rule.

## Container

The repository root has a two-stage `Dockerfile` (Debian bookworm-slim,
gcc build stage; runtime image ~91 MB, non-root uid 10001, `/data`
volume, port 7447, `STOPSIGNAL SIGTERM`). Verified with podman 5.4
(2026-11-28): build, NIP-11, publish + REQ, clean SIGTERM stop (exit 0,
<0.5 s), data kept across restart, `--export` / `--check-db` via exec.

```sh
podman build -t zion .           # or docker build
podman run -d --name relay -p 7447:7447 -v ngdata:/data zionrelay
podman exec relay zionrelay --export > dump.jsonl
podman exec relay zionrelay --backup /data/storage/copy.sqlite
```

The image is built with `-march=x86-64-v2` so it runs on any recent
x86-64 host; for a host-tuned binary pass
`--build-arg NG_OPT="-O3 -march=native -flto=auto"`. Mount your own
config over `/etc/zionrelay.conf` (set `relay_url`, and `owner` or `wot = off`: the shipped config leaves `owner` unset, so the container exits with "set owner = <npub> or wot = off" until you do). Not built by the
gate.

Plain `ws://` is refused to non-loopback peers, and inside a container a
local `curl` or a proxy on the host arrives from the bridge gateway, not
from loopback. So either serve TLS from the container (mount the chain and
key, e.g. `-v /etc/letsencrypt/live/relay.example.com:/tls:ro`, and set
`tls_cert_file = /tls/fullchain.pem` / `tls_key_file = /tls/privkey.pem`;
resolve the `live/` symlinks by mounting `archive/` too), or run the proxy
on the host and add the gateway to the config (`plain_allow_from =
172.17.0.1`; `podman network inspect` / `docker network inspect` show it).
Connections made from inside the container (`podman exec`) are loopback and
work as before.

## Export / import (JSONL)

`--export` writes every stored event as one JSON object per line, oldest
first, from one read snapshot (safe while a relay serves the database);
the format is strfry's `export`/`import` format (verified both ways with
50k events). `--import file` (`-` = stdin) ingests such a file while
serving, through the normal admission path (signatures, policy,
replaceable and deletion rules), and logs
`import: imported FILE: sent=.. imported=.. duplicate=.. rejected=..`.
