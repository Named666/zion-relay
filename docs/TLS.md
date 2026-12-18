# TLS and live restart

The relay terminates TLS itself (vendored BearSSL, no new dependency), and
a SIGUSR2 restart hands every open connection, TLS included, to the new
image without closing it. This page is the design: what was asked, what
was cut, the formats, and the measured cost. Operator steps are in
[DEPLOYMENT.md](DEPLOYMENT.md) ("TLS", "Restart without dropping clients").

Code: `src/net/ngws/ngws_tls.c` (server TLS), `src/net/ngws/ngws_handover.c`
(freeze, save, restore), `relay_core_conn_save` / `relay_core_on_restore`
(subscriptions, plugin state), `server_stop_for_restart` and
`server_handover_env` in `src/core/backend_ngws.c`. Tests:
tests/test_tls.py, tests/test_plain_policy.py, tests/test_zdr_live.py,
tests/test_zdr.py, tests/test_zdr_services.py (a push mirror and the NIP-05
verifier busy across two restarts), tests/test_zdr_quiet.py (restarts and
reloads that close nothing, refused binaries), tests/test_nob_upgrade.py
(`./nob upgrade` end to end). `./nob upgrade`: `src_build/nob_upgrade.c`.

## 1. Requirements, questioned

| requirement as given | kept as | why |
|---|---|---|
| "factor out our dependence on nginx" | the relay serves `wss://` and `https://` itself; nginx is optional | BearSSL was already vendored for the acquirer (client side); its server side was unused |
| "full TLS" | TLS 1.2, ECDHE + AEAD only | every Nostr client, browser and library speaks TLS 1.2 with these suites; BearSSL has no TLS 1.3. CBC, static RSA, SHA-1 MACs, renegotiation, resumption: cut (attack surface, state to carry) |
| "migrate live WebSocket state without disconnecting clients" | every portable connection survives `exec` in the same process; no Close frame | the kernel socket survives `execve` by itself; only user-space state has to be written down |
| "seamless restarts" | the pause is the commit plus the exec plus the database open; no connect refused, no OK lost or sent twice | see §5 for the numbers |
| "hot reloading shouldn't kill any connections" | in the normal case a restart, a reload and a certificate renewal close none: in-flight handshakes and requests are waited out before the freeze; a binary that cannot read the handover is refused before anything stops | §3, §4b |
| "using nob.h technology" | §6: nob's go-rebuild-yourself pattern, and `./nob upgrade`, which builds, checks, swaps the binary atomically and restarts the running relay (confirmed by the owner); no nob.h code is linked into the relay | |
| "do not accept plain ws:// from clients (except localhost)" | non-loopback plain peers get `426 Upgrade Required`; loopback keeps working; `plain_allow_from` lists proxies elsewhere (default none) | §2 |
| "TLS 1.2 is OK for now" | unchanged | |

## 2. TLS design

**Same port, first byte.** A connection whose first byte is 0x16 (a TLS
handshake record) is TLS; anything else is plain HTTP/WebSocket, with no
second listener.

**Who may speak plain.** Only loopback (`127.0.0.1`, `::1`, including
v4-mapped `::ffff:127.x`) and the peers in `plain_allow_from` (default
empty). Any other peer's plain connection gets, at its first bytes,
`HTTP/1.1 426 Upgrade Required` with a one-line body and is closed: the
same for a WebSocket upgrade, NIP-11, NIP-86 and junk, and `/metrics` is
loopback-only (403) on top. Reasons for the form: a TCP close alone looks
like a network fault to a client that said `ws://`; the 426 tells it (and
whoever reads the log of the client or a `curl`) to use `wss://`, costs
nothing, and one check at the first bytes covers every endpoint, so no
route can forget it. The check uses the TCP peer, never
`X-Forwarded-For` (forgeable). `trusted_proxies` (default loopback) is
unchanged: it only decides whose forwarded address is believed, so nginx on
127.0.0.1 keeps working, its client addresses intact, and a plain
connection from loopback with a forged XFF can only claim an address for
rate limits, as before. **No certificate:** the relay still starts (it binds
all addresses, loopback and proxy setups need it, and the refusal already
protects a mistaken start), and logs one line, `tls: no certificate
(tls_cert_file / tls_key_file not set): plain ws:// is served to loopback only ...`. Refusing to start was considered and
rejected: it would break development, tests and the nginx-on-loopback
setup for no gain over the 426. `plain_allow_from` exists because Docker's
bridge gateway, a proxy on another host, and a private LAN are real; it is
off by default and is the only knob (no "allow all plain" switch).

**µSockets' own TLS is not used.** µSockets (vendored) has an OpenSSL/
WolfSSL/BoringSSL layer compiled in with `LIBUS_USE_OPENSSL`; it has no
BearSSL backend, it owns the SSL object (whose state we could not write
down), and it would be a new dependency. Our TLS sits above µSockets'
plain sockets inside ngws: ciphertext in from `on_data`, ciphertext out
through the same backlog the plain path uses.

**Two phases per connection.**

1. *Handshake.* A BearSSL server engine (`br_ssl_server_context` plus its
   33 KiB bidirectional buffer) runs the full handshake. It is fed one
   record at a time, so it never holds bytes past the Finished record.
2. *Records.* Once the handshake is done the engine is freed. The
   connection keeps `nx_tls_dir_t` per direction: `{seq, aead, key_len,
   key[32], iv[12]}`, derived with the TLS 1.2 PRF from the master secret
   (the key block, RFC 5246 §6.3; both sequence numbers are 1 after
   Finished). Records are sealed and opened with BearSSL's primitives
   (AES-CTR + GHASH, ChaCha20 + Poly1305, the fastest implementation
   the CPU offers: AES-NI, PCLMUL, SSE2). Plus at most one partial input
   record.

The second phase is the point: it is plain data, so it can be written
into the handover buffer and read back by the next image. BearSSL's
engine itself is not serialisable (internal pointers, function tables,
a buffer layout that is not part of its API), so a connection in the
middle of a handshake cannot be handed over; the restart waits for it to
finish before it freezes (§3), so in the normal case none is closed.

Memory: a handshake costs about 33 KiB for its few milliseconds; an
established TLS connection costs about 1.3 KiB more than a plain one
(the AES key schedules of both directions, kept so that no record pays
for a key expansion; realbench `idle_B` 277 → 1534).

**Suites** (server preference order, ECDSA certificate; RSA mirrors it):
ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-ECDSA-CHACHA20-POLY1305,
ECDHE-ECDSA-AES256-GCM-SHA384. Curves: X25519, P-256, P-384 (BearSSL's
defaults). Certificates: RSA (2048+) or EC (P-256/P-384), PEM chain with
the leaf first.

**Certificates: loading and reload.** `tls_cert_file` (the PEM chain, leaf
first: certbot's `fullchain.pem`, nginx's `ssl_certificate`) and
`tls_key_file` (`privkey.pem`, nginx's `ssl_certificate_key`), in
`zionrelay.conf`. Required to serve the public over wss/https; not
needed with a proxy on loopback.
The pair is checked at startup (chain parses, key decodes, the key's
public part matches the leaf), in the restart preflight, and on every
reload. Reload happens on SIGHUP and when either file changes (stat
checked every second): new handshakes take the new credentials
(reference counted), established connections keep their keys (they no
longer need the certificate). A pair that fails the check is refused and
the running one stays. tests/test_tls.py covers both kinds of reload and
the refusals.

**ACME.** Not built in. certbot or acme.sh write the files and the file
watch picks them up; HTTP-01 works with `--standalone` on port 80 or a
webroot behind anything serving port 80, DNS-01 needs nothing from the
relay. An ACME client in the relay would be a JWS/JSON/HTTP client and
an account-key store to maintain for something certbot does well: cut.

**Shutdown.** SIGTERM sends close_notify before the WebSocket Close;
an incoming close_notify or alert closes the connection.

## 3. Live handover

**Order** (one process, the watcher thread drives it):

```
SIGUSR2 -> watcher: preflight child "exe --check-config <same args>": must start, accept the
          config and TLS files, and print "handover-format: writes=W reads=A-B" with A <= our
          version <= B (fail: log "restart: refused, <why>", keep serving; nothing froze)
 plugins  plugin threads stop while clients are still served (the NIP-05 verifier
          finishes a lookup in flight)
 quiesce  every loop: stop accepting (listeners stay open: connects queue in the kernel),
          keep serving every established connection; a 5 ms timer counts what is in
          flight (TLS handshakes, HTTP requests waiting for a reply, sockets closing with
          output left). Wait until it is zero, at most NG_RESTART_WAIT_MS (5 s)
 freeze   every loop: pause reading every socket; still-not-portable sockets get
          NG_STOP_GRACE_MS (1 s), then are closed. Sockets already closing are not waited
          for: they are flushed and closed at save (not a loss)
 commit   stop segment import, acquire (mirror pushers hand their settled cursors to
          the writer), projector; wait until the workers are idle
          (no queued job, no query in flight); stop the writer (last COMMIT, last OKs);
          stop the workers (last broadcasts into each loop's outbox)
 save     each loop: flush its outbox into the sockets' buffers, write every socket into
          the handover buffer, dup its fd without CLOEXEC, close the µSockets object
 exec     close the database; write the buffer to a memfd; NG_HANDOVER_FD + NG_LISTEN_FDS;
          execv(exe, argv)
 restore  new image: open the database; adopt listeners; each loop adopts its saved
          sockets (us_adopt_accepted_socket) and restores their state before running;
          each connection's subscriptions are re-registered on its worker (J_RESTORE)
```

**Portable connection:** a WebSocket (any state of its framing), or an HTTP
connection that is idle or between requests (a partly received request
included), TLS or not, with no handshake in progress, no reply pending and
no close begun.

**Status file and counters.** The relay keeps `<database>.status` (§3b).

**What crosses the exec, per connection** (format NGHO, version 1):

```
header   "NGHO" u32 version u32 n_fds u32 fd[n]          (layout of the header never changes: an
                                                         unreadable version closes the fds and serves)
record   u32 len, then
         u32 fd, u32 loop (restored on loop % n_loops), u8 flags (TLS, PING sent, HTTP),
         u8 message opcode, u32+bytes unparsed input, u32+bytes partial message,
         u32+bytes unsent output (TLS: already sealed records),
         TLS: 2 x {u64 seq, u8 aead, u8 key_len, key[32], iv[12]} + u32+bytes partial record,
         u32+bytes application blob
app blob u8 ip_len, ip[16] (the client address, X-Forwarded-For resolved),
         u16 n_plugins { u8 name_len, name, u16 len, data }   (NIP-42: challenge, pubkeys, limits)
         u32 n_subs { u32 len, the REQ as received }
```

**Versioning (§3b).** Each build has `NGWS_HANDOVER_VERSION` (what it writes)
and `NGWS_HANDOVER_READS_MIN` (the oldest it can read). The version is bumped
whenever a record's layout changes, with the reader keeping the old layout
as long as it wants to support upgrading from it. The preflight asks the
**new** binary (`--check-config` prints `handover-format: writes=W
reads=A-B`) and refuses unless the running image's version is in A..B, so a
binary that cannot read what this one writes is never exec'd into: the relay
keeps serving, no client is closed. A binary that prints no such line
predates the format and is refused too. The check at the receiving end
(`nx_handover_check`, before anything is adopted) stays as the second
line: on an unreadable version it closes the inherited connections and
serves, which is now only reachable by exec'ing around the preflight.

Subscriptions are carried as the REQ text and parsed again: the in-memory
filter structures (interned tags, index pointers) are not portable, the
text is, and the parser is the one already tested against every client.
A restored REQ is **live only**: no stored-events phase and no EOSE (the
client got both before the restart). The REQ rate limit and admission are
skipped; `accept_query` policy and `max_subscriptions` still apply.

**Invariants.**

| invariant | how it holds |
|---|---|
| exactly one SQLite writer | one process: the writer is stopped and the database closed before the exec, the new image opens it after; flock on the database file refuses a second relay |
| OK only after a durable commit | unchanged: the writer's last batch commits (synchronous=FULL) before its OKs go into the output buffers that are handed over and sent by the new image |
| every OK exactly once | an event is either committed and OK'd before the freeze completes, or still unread in the kernel's receive queue (reading was paused) and processed by the new image; no input is dropped and none is processed twice |
| no live event lost | the workers stop only after delivering the writer's last broadcasts; restored subscriptions are registered before the new image's writer accepts its first event on that connection |
| a crash anywhere recovers | SIGKILL during the handover: the sockets die with the process, the next start replays the WAL (test_zdr_live E: four kill points + `--check-db`) |

## 3b. Status file and `./nob upgrade`

The relay writes `<database>.status` (write to `.tmp`, `rename`: a reader
never sees half a file) first as `state=starting` (so the file exists before the loops announce they
are listening), then as `serving` once every I/O loop is up and has adopted
the previous image's connections (zero of them on a first start); also when
a restart begins, and when one is refused:

```
pid=1234  state=serving|restarting  exe=/opt/ng/main  exe_mtime=...  started=...
restarts=2       counter, +1 per live restart (carried across exec in NG_RESTARTS)
restored=8       connections adopted from the previous image by the last restart
handover_writes=1  handover_reads=1-1
refusals=0  refusal=<the last reason>
```

`serving` is written from the server's `on_restored` hook: it fires once
when every I/O loop is up and has adopted the previous image's connections
(zero of them on a first start), so "the new image reports it is serving
with its connections restored" is exactly `state=serving` and `restarts`
one higher. `./nob upgrade` (`src_build/nob_upgrade.c`, pure C on nob.h,
POSIX only; `nob.c` builds the relay to a temporary path with
`NG_MAIN_OUT`, then runs it) is a client of this file and of `/proc/<pid>`:

```
build -> check (new binary's --check-config with the relay's argv, cwd and environ;
               its handover-format against the status file's) -> rename over the exe
      -> SIGUSR2 -> poll the status file: restarts+1 and serving = UPGRADED;
                                           refusals+1 = REFUSED, old binary put back
```

The relay does its own check again after the signal (the file may have
changed between), so a refusal at either stage leaves the old relay serving.
Why a status file and not the log, /metrics or a health check: it works
with the relay's stderr going anywhere (journald, a container), needs no
open port or credentials (`/metrics` is loopback-only and optional), and
the counter survives the exec, which a version string would not for an
identical rebuild. Why `restarts` rather than comparing pids: the pid does
not change. A `(deleted)` exe (the file was replaced by rename while the
relay ran) is handled: the restart execs the new file at the same path.

## 4. Cases at the edges

| case | what happens |
|---|---|
| half a WebSocket frame, a fragmented message | the bytes so far are saved (unparsed input, partial message); the rest arrives at the new image |
| half a TLS record | the partial record is saved; decrypted when complete |
| TLS handshake in progress | the restart waits (quiesce, up to `NG_RESTART_WAIT_MS`, nobody paused) for it to finish and it is then a normal connection that is handed over; unfinished at the bound (+ the freeze grace): closed, and only that one (test_zdr_quiet C) |
| HTTP request waiting for a NIP-86 reply (`ST_HTTP_WAIT`) | the writer answers it during the quiesce; unanswered at the bound: closed (test_zdr_quiet A: 48 writes racing a restart, all answered) |
| HTTP request half sent (headers or body) | handed over with the bytes received so far; the client's remaining bytes complete it in the new image (test_zdr_quiet A) |
| socket already closing | flushed and closed (not counted as a loss) |
| connection that sent nothing yet | handed over (plain HTTP waiting for its first bytes) |
| slow reader with megabytes unsent | the unsent output (sealed records for TLS) is handed over and sent in order (test_zdr_live B: 12 MB) |
| NIP-77 session | not carried: a session is a snapshot of up to `sync_max_items` (default 500,000) 40-byte items, far more than the per-connection plugin blob is meant to hold (and the other side would have to re-snapshot a moved database). The next NEG-MSG gets `NEG-ERR "closed: no open sync session with this id"` on the same connection and the client restarts the sync (test_zdr_quiet F). NIP-77 is off by default |
| rate-limit buckets, query cache | start empty |
| new binary without this format, or one that cannot read it | refused at the preflight (§3): nothing closes, the relay keeps serving (test_zdr_quiet D); the receiver-side check is a second line |
| config reload, certificate renewal | no connection closed (SIGHUP and the file watch; new handshakes use the new credentials; test_zdr_quiet B) |
| SIGTERM during the handover | cancels the exec and shuts down |

## 4b. What can still close a connection

The audit of every path that closes a connection around a restart or reload,
and what the normal case does. "Normal" means a healthy new binary and no
client stalled in the middle of something.

| event | closes | why / what bounds it |
|---|---|---|
| SIGUSR2, normal | none | quiesce waits out handshakes and requests; sockets are saved and restored (test_zdr_quiet A, test_zdr_live A, test_nob_upgrade D) |
| SIGHUP, config change, certificate renewal or file change | none | nothing in the reload path touches sockets; in-flight handshakes finish with the credentials they started with, later ones use the new pair (test_zdr_quiet B). Only NIP-86 `blockip` / banned IP lists sweep their address's connections, by design |
| handshake mid-flight at SIGUSR2 | none | waited out, then a normal connection |
| handshake that never finishes | that one connection, after `NG_RESTART_WAIT_MS` + `NG_STOP_GRACE_MS` | BearSSL's engine cannot be saved; an attacker cannot stall a restart longer than the bound (test_zdr_quiet C) |
| HTTP request waiting for the writer (NIP-86) | none; if no reply by the bound, that connection | the writer answers during the quiesce (it is still running) |
| half-sent HTTP request or WebSocket frame | none | the bytes are saved |
| socket already closing | it was going to be closed | flushed and closed at save, never counted as a loss |
| NIP-77 session | no connection; the session | NEG-ERR on the next NEG-MSG, §4 |
| new binary cannot read the handover format / prints none / does not start / rejects the config | none | refused at the preflight, relay keeps serving, the reason is logged and in the status file (test_zdr_quiet D) |
| old-format blob reaching a new binary anyway (exec'd around the preflight) | all inherited connections | `nx_handover_check` refuses it before adopting anything; the relay serves new connections |
| one connection's state cannot be restored | that connection | logged, the others are unaffected |
| exec fails or the new binary fails after exec (a database it refuses) | all | the process exits; an ordinary restart, `Restart=on-failure`. The preflight makes this rare |
| SIGKILL, OOM kill, crash, power loss | all | durability: every OK'd event is in the WAL (test_zdr_live E) |
| SIGTERM / SIGINT | all, with a Close frame | the restart is cancelled; this is a shutdown |
| `--port` or bind address changed at the restart | not handled | listeners are not handed over for a changed port (the new image binds it itself and logs so); change it with a normal restart |
| the pause (~0.3 s) exceeding someone's timeout | that client or proxy closes | nginx `proxy_read_timeout` 60 s and WebSocket ping timeouts are far above it |

## 5. Measurements

Box: 8 cores shared with other agents (load average about 3), relay
pinned to cores 0-3, load generator to 4-7, every run under
`/tmp/ng-bench.lock`. Commit 0a95805.

**realbench** (`tools/bench/realbench.sh`, workload `realwl/w1`, 2000
subscribers; TLS runs with `RB_TLS_CHAIN`/`RB_TLS_KEY`, EC P-256, every
connection wss://), two interleaved runs each:

| metric | plain 1 | plain 2 | TLS 1 | TLS 2 |
|---|---|---|---|---|
| pub (ev/s, durable OK) | 34,008 | 34,866 | 27,260 | 35,824 |
| pub p50 (ms) | 28.6 | 27.5 | 31.7 | 27.0 |
| fan (deliveries/s) | 266,112 | 266,121 | 266,135 | 266,111 |
| live p50 (ms) | 0.69 | 0.65 | 0.75 | 0.84 |
| EOSE p50 (ms) | 289 | 254 | 237 | 220 |
| browse p50 (ms) | 0.40 | 0.36 | 0.43 | 0.42 |
| churn (connects/s, 64 slots) | 144,292 | 135,360 | 4,702 | 3,918 |
| idle_B (bytes per idle connection) | 277 | 254 | 1,534 | 1,624 |

Publishing and fan-out are within run-to-run noise (fan is capped by the
offered rate). The cost of TLS is the handshake and ~1.3 KiB per
connection.

**Handshakes/s** (`tools/ngload -T ... churn`, 64 slots, full handshake +
WebSocket upgrade per connection, relay CPU from /proc):

| certificate | handshakes/s | relay CPU | client CPU | per relay core |
|---|---|---|---|---|
| EC P-256 | 3,717 | 265% | 326% (the client is the limit) | ~1,400/s |
| RSA 2048 | 2,189 | 368% (the relay is the limit) | 123% | ~600/s |
| plain (no TLS) | 109,828 | 237% | 282% | – |

Use an EC certificate (certbot's default since 2.0, `--key-type ecdsa`): about 2.3 times the
handshakes per core of RSA-2048. A relay's connections last minutes to
hours, so even a reconnect storm of 10,000 clients costs ~2 s of four
cores. nginx was not compared: it is not installed on the test box (no
network installs for this work). OpenSSL's P-256 is faster than BearSSL's
portable code, so expect nginx to do more handshakes per core; the
steady-state record cost is the same AES-GCM/ChaCha20 hardware paths.

**Live restart under load** (`tools/bench/restart_pause.sh`: N subscribers
on `kinds:[1]`, 4 publishers, SIGUSR2 5 s into a 12 s run; times from the
signal, from the relay's log):

| clients | events/s | dropped | deliveries | freeze begins | exec | all restored | max publish→delivery (baseline without restart) |
|---|---|---|---|---|---|---|---|
| 1,000 wss | 1,000 | 0 | 11.98 M (12,032 OK'd x 1,000) | +0.12 s | +0.41 s | +0.43 s | 451 ms (94 ms) |
| 1,000 ws | 1,000 | 0 | 11.97 M (12,016 OK'd) | +0.11 s | +0.39 s | +0.40 s | 386 ms |
| 5,000 wss | 100 | 0 | 6.02 M (1,204 OK'd x 5,000) | +0.14 s | +0.37 s | +0.39 s | 307 ms (161 ms) |
| 5,000 ws | 100 | 0 | 6.01 M (1,204 OK'd) | +0.12 s | +0.37 s | +0.38 s | 304 ms |

(Re-measured 2026-12-06 after the quiesce phase: "freeze begins" now
includes the quiesce, which found nothing in flight and took 2-6 ms; the
client-visible pause is freeze-begins to all-restored, about 0.3 s, as before.)

No connection dropped; every OK'd event reached every subscriber (the
small shortfall is the same as without a restart: events published in the
last milliseconds of the run). The pause is about 0.3 s, of which ~0.1 s
is the watcher's tick and the preflight child, before any client is
touched (after the quiesce phase that is the watcher's tick, the child and 2-6 ms of quiesce). It grows with the database open and memidx load (this database
was small), and with the output the workers still have to deliver when
the relay is overloaded (5,000 subscribers at 1,000 ev/s, 5 M
deliveries/s, past the box's capacity: the freeze took 1.6 s, still no
connection lost).

## 6. "nob.h technology"

nob.h is the single-header build system used for `./nob`. Its signature
feature is `NOB_GO_REBUILD_URSELF`: the build program notices that its
own source changed, rebuilds itself, and `execv`s the new binary with the
same argv, so the user never restarts it by hand. Read as a technique,
that is "a process replaces its own image in place and carries on". The
live restart is that pattern applied to the relay: `./nob` rebuilds
`build/main`, `kill -USR2` makes the running relay `execv` its own path
with its own argv, carrying its listeners and now its live connections.
No nob.h code is linked into the relay (nob.h is a build-time library).

**`./nob upgrade`** (the owner's follow-on, built): the same technique
applied to deploying. `./nob upgrade` builds the relay to a temporary file,
checks it against the running relay's own config and handover format,
renames it over the running binary, sends SIGUSR2 and waits for the new
image to report itself serving with its connections restored (§3b,
DEPLOYMENT.md "`./nob upgrade`"). A refused upgrade leaves the old relay
serving and the old binary in place. It is a few hundred lines of C in
`src_build/nob_upgrade.c` using nob.h's logging and build helpers; on
Windows it reports that it needs POSIX signals (the relay does not build
there either).

## 7. What was cut (5-step: question, delete, simplify, speed up, automate)

| cut | reason |
|---|---|
| µSockets' OpenSSL TLS layer | new dependency; its SSL state cannot be handed over |
| TLS 1.3 | BearSSL has none; adding it means a new library. TLS 1.2 AEAD has no known practical weakness. Keep nginx in front if 1.3 is required |
| session resumption (tickets, IDs) | ticket keys to rotate and share across restarts; Nostr connections live long, so a full handshake per connection is cheap in total |
| renegotiation, CBC/RSA-kex/SHA-1 suites | attack surface |
| serialising BearSSL's engine | not its API; handshakes are short, so waiting for them is simpler |
| ACME in the relay | certbot does it; the file watch is the integration |
| a second process during the restart (Envoy, Facebook, nginx, strfry) | two SQLite writers or a writer handover protocol; exec in place keeps one |
| passing fds over a unix socket (SCM_RIGHTS) | only needed between two processes; `execve` keeps fds without CLOEXEC |
| TCP_REPAIR (CRIU) | for moving a socket to another kernel/host; needs CAP_NET_ADMIN; the same kernel socket survives exec |
| kTLS | would put the record state in the kernel socket (it takes exactly `{key, iv, salt, rec_seq}`); a later speed-up, not needed for correctness |
| replaying stored events for restored REQs | the client already has them; a live-only restore sends no duplicates and no extra EOSE |
| carrying rate-limit buckets and the query cache | memory only; a restart resets them, like a config reload of limits |
| a separate plain/TLS port, and a "TLS only" knob | the first byte decides; non-loopback plain is refused with a 426 and `plain_allow_from` is the only exception (§2) |
| carrying NIP-77 sessions | a snapshot of up to 500,000 items does not belong in the per-connection blob; NEG-ERR and the client restarts the sync |
| refusing to start without a certificate | breaks development, tests and nginx-on-loopback; the 426 already protects |

## 8. Prior art

| system | what survives a restart | how |
|---|---|---|
| nginx (USR2 binary upgrade) | listeners | new master inherits listening fds via the `NGINX` env var; old workers finish their connections, then exit |
| HAProxy (seamless reload) | listeners | new process gets listening fds over a unix socket (`-x`, `expose-fd listeners`); old one soft-stops |
| Envoy hot restart | listeners, stats | listen sockets over a unix socket (SCM_RIGHTS), stats in shared memory; the old process drains (default 15 min) and established connections are not migrated |
| Facebook Zero Downtime Release (SIGCOMM 2020) | listeners; UDP flows | Socket Takeover passes listening fds with SCM_RIGHTS; the old instance drains TCP; QUIC/UDP packets for old flows are forwarded in user space. The paper discusses taking over accepted sockets too |
| Cloudflare (tableflip, Pingora) | listeners | pass listeners to the new process, drain the old one |
| CRIU | whole processes, TCP connections | TCP_REPAIR restores sequence numbers and queues on a new socket; CAP_NET_ADMIN |
| Linux kTLS | TLS record state in the kernel | `setsockopt(TLS_TX/TLS_RX)` with `{iv, key, salt, rec_seq}`: the same plain-data record state as ours |
| strfry | listeners (SO_REUSEPORT) | a second process on the same port, the old one exits when its connections close |
| **this relay** | listeners **and established connections, TLS included** | one process, `execve` keeps the fds, user-space state in a memfd |

The usual answer is "pass the listeners, drain the old process". It fits
HTTP, where connections are short. A relay's connections last hours and
carry subscriptions, so draining means reconnects and resubscriptions; with
one process and a plain-data TLS record layer, carrying the connection
itself turned out to be simpler than coordinating two processes.

Sources checked 2026-12-06: Envoy hot restart docs, the Facebook ZDR paper,
the Linux kTLS documentation. nginx, HAProxy, Cloudflare and CRIU from
their documentation as surveyed for ARCHITECTURE §5.1 (2026-12-05).

## 9. Open decisions

- TLS 1.2 only (TLS 1.3 needs a proxy or a new library).
- Plain `ws://` only from loopback and `plain_allow_from` (default none).
- About 33 KiB per handshake in progress; ~1.3 KiB extra per TLS connection.
- No session resumption.
- Rate limits and the query cache reset on restart; NIP-77 sessions drop.
- `NG_RESTART_WAIT_MS` (5 s) bounds the quiesce (nobody paused);
  `NG_STOP_GRACE_MS` (1 s) bounds the freeze's wait for stragglers.
- The relay starts without a certificate (loopback only, logged).
- kTLS as a future speed-up.
