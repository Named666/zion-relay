# Vendored third-party code

Pinned to the exact commits the previous (dangling, no .gitmodules) gitlinks pointed at.

| Dir | Upstream | Commit | Version | Files kept |
|---|---|---|---|---|
| uSockets/ | https://github.com/uNetworking/uSockets | 166a048 | v0.8.x | src/ (epoll backend; SSL/QUIC/io_uring/libuv sources removed, built with -DLIBUS_NO_SSL), LICENSE (Apache-2.0) |
| secp256k1/ | https://github.com/bitcoin-core/secp256k1 | a9a61831bdcd97475e200a4bdd1ebed641f7268d (2026-08-30) | master | include/, src/, COPYING (MIT) |
| bearssl/ | https://bearssl.org | release tarball bearssl-0.6.tar.gz, sha256 6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14 | 0.6 | src/, inc/, LICENSE.txt (MIT), README.txt |
| sqlite3.c/.h | https://sqlite.org amalgamation | 3.54.1 (zip sha3-256 92281c86…e30, matches sqlite.org) | 3.54.1 | sqlite3.c (one local patch, below), sqlite3.h (public domain) |

## uSockets local patches
- `us_set_listen_backlog` (context/bsd.c): listen(2) backlog for sockets created
  afterwards, upstream hardcodes 512.
- `us_socket_context_listen_fd` (context.c, libusockets.h): the listen-socket
  setup of `us_socket_context_listen` for an fd that is already bound and
  listening (inherited across the zero-downtime restart, or from systemd). It
  creates no socket and does not touch the fd's options. Not for TLS contexts.
  Used by src/net/ngws/ngws.c (`adopt_inherited`); tested by tests/test_zdr.py.
- Update: re-apply both after replacing src/ (grep for "zion patch").

## SQLite local patch (pcache1Rekey)
- One change, marked "zion patch" in `pcache1Rekey`: a rekey to the
  lock-page number (PENDING_BYTE / page_size + 1) does not raise the cache's
  `iMaxKey`. `balance_nonroot` parks a page under that number for a moment
  while it swaps two pages; it is never a real page and is rekeyed away
  before any truncate. Unpatched, every commit that balanced a b-tree then
  makes `pcache1Truncate(dbSize + 1)` scan the whole page-cache hash table,
  on any database under 1 GiB. Measured (docs/PERF-REFACTOR.md 7): 46% of
  the writer thread's CPU; with the patch live p50 2.3 -> 1.0 ms, publish
  +10%, browse p50 -20% on the realistic bench.
- Tested by tests/test_sqlite_pcache.c (balance-heavy commits and rollbacks
  on 2 KiB pages, integrity_check, row counts after reopen).
- Update: re-apply the 3-line change after replacing sqlite3.c, or drop it if
  upstream fixes `pcache1Rekey`.

## BearSSL
- Upstream: https://bearssl.org/bearssl-0.6.tar.gz (latest release, 2018-08-14)
- sha256: 6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14
- License: MIT (thirdparty/bearssl/LICENSE.txt)
- Vendored: src/ and inc/ unmodified (no local patches); the T0 compiler,
  tools, tests, samples and the upstream Makefile are not kept (the generated
  T0 outputs are already in src/).
- Built by nob: `src_build/bearssl_sources.h` lists every TU; `nob_linux.c`
  compiles them into `build/obj<suffix>/libbearssl.a` (vendor flags, rebuilt
  only when a source changes) and links the archive, so only the client
  profile actually referenced ends up in build/main. `nob_win.c` builds the
  same archive for Windows (MSVC cl/lib, or a GCC-compatible $CC/$AR).
- Used by the acquirer (outbound wss:// client) and by the relay's own
  server-side TLS (src/net/ngws/ngws_tls.c: the server handshake engine,
  then AES-CTR/GHASH and ChaCha20/Poly1305 primitives for the record layer;
  docs/TLS.md), and by tools/ngload `-T`.
- Update: replace src/ and inc/, regenerate bearssl_sources.h
  (`find thirdparty/bearssl/src -name '*.c' | sort`), update the hash above.

## Negentropy (ported, not vendored)
- src/util/negentropy.c / .h are a C99 port of https://github.com/hoytech/negentropy
  (C++ reference, commit fe0bb8a), Copyright (c) 2023 Doug Hoyte, MIT license:

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions: The above copyright
  notice and this permission notice shall be included in all copies or
  substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS",
  WITHOUT WARRANTY OF ANY KIND.
- tools/neg_harness.c speaks the reference test harness line protocol;
  tests/test_negentropy.py checks byte-identical transcripts against the JS
  and C++ reference harnesses (NEG_REF_DIR, NEG_CPP) and, without them,
  against tests/data/negentropy_ref_transcripts.json recorded from them.

thirdparty/nips is still a gitlink to the NIPs spec fork (not needed to build).

## uSockets
- Upstream: https://github.com/uNetworking/uSockets
- Commit: 166a04810c9fa970fc22096a7b35b792378364fb
- License: Apache-2.0 (thirdparty/usockets/LICENSE)
- Vendored: src/ only; removed sni_tree.cpp and asio.cpp (C++/TLS-only). Built with -DLIBUS_NO_SSL (epoll backend); TLS terminated by nginx.
- **Local patch (listen backlog):** upstream hardcodes `listen(fd, 512)` in
  `src/bsd.c` (`bsd_create_listen_socket`, `bsd_create_listen_socket_unix`).
  Both now use a process-wide `int us_listen_backlog` (default 512, upstream's
  value) set via the added `void us_set_listen_backlog(int)` (declared in
  `src/libusockets.h`). ngws calls it before creating its listen sockets with
  the `listen_backlog` config value (default `net.core.somaxconn`, 4096 if
  unreadable; the kernel caps it at somaxconn). No other change. Re-apply when
  updating uSockets: `grep -n "us_listen_backlog" src/bsd.c src/libusockets.h`.

Removed: the previous GPLv2/commercial transport library — replaced by the in-tree ngws server.
Evaluated and rejected: wslay (MIT) as the frame codec. Benchmarked against the
in-tree `src/ws_proto.c` codec; the native codec was equal or faster in every
case and used less CPU per byte (see BENCHMARKS.md), so wslay is not vendored.
