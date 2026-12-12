# Quick Start

## Requirements

Linux (x86-64 or AArch64) with GCC or Clang. Everything else is vendored in
`thirdparty/` (SQLite, secp256k1, uSockets, BearSSL). A native Windows build
of the relay is not supported; use WSL2. The tests use Python 3 with
`coincurve` (`/workspace/ngvenv` on the dev box).

## Build

```sh
cc -o nob nob.c && ./nob            # build/main, build/ngload, build/ngws_bench_server
NG_SAN=address,undefined ./nob      # build/main_address,undefined (or NG_SAN=thread)
```

## Start Locally

The default policy is the web of trust (`wot = on`), which needs the relay's
owner; without one the relay refuses to start. Name yourself, or turn it off:

```sh
echo 'owner = npub1...' >> nostrogotho.conf      # or: echo 'wot = off' >> nostrogotho.conf
./build/main --port 7447 --db ./relay.sqlite --config ./nostrogotho.conf
curl -H "Accept: application/nostr+json" http://localhost:7447/   # NIP-11
```

`--port 0` binds any free port and prints it in the startup line
(`listening on :N`). Every runtime setting is a key in `nostrogotho.conf`
(the shipped file lists and explains them). The relay key is generated as
`nsec.key` beside the config unless `relay_self` is set: the shipped file's last
line sets `relay_self` to the maintainer's relay key, so delete that line on a
new install or the start fails with `nsec.key: No such file or directory`. Plain `ws://` is
served to loopback only; other clients get `426` until TLS is configured.

## Public Deployment

Set `tls_cert_file` and `tls_key_file` (the relay serves `wss://` itself on
BearSSL) or terminate TLS in nginx, and set `relay_url` to the public `wss://`
URL (NIP-42 and NIP-62 check it). Keep the database on persistent
storage and back it up online with `./build/main --db … --backup file`. The
full guide (systemd, nginx, health, reload, upgrades, export/import) is
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Validate A Change

```sh
tools/test_fast.sh      # build (0 warnings), strict check, C tests, parallel suite (~2 min)
tools/test_full.sh      # + clang strict, cppcheck, ASan/UBSan and TSan tiers (~8 min)
tools/loop.sh -n        # build + only the tests mapped to the changed files
tools/loop.sh           # ... + interleaved realistic benchmark vs tools/loop.baseline
```

See [README.md](README.md) for NIP support and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the relay is built.
