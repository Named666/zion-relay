#!/usr/bin/env python3
"""WoT admission of observed identities, storage joins and revocation over verified WSS."""
import socket
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

from fakeup import Upstream, test_ca
from ngtest import Key, Relay, WS, check, npub, summary, until


def db_for(key):
    def create(directory):
        root = Path(directory) / "storage"
        root.mkdir()
        return str(root / f"{key.pk}.sqlite")
    return create


def launch(directory, key, owner, options):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    path = Path(directory) / key.pk
    path.write_text(key.sk.secret.hex())
    return Relay(f"""relay_secret_key_file = {path}
relay_self = {key.pk}
owner = {npub(owner.pk)}
relay_url = wss://localhost:{port}
nip42 = 1
dsht_replicas = 3
tls_cert_file = {directory}/srv.pem
tls_key_file = {directory}/srv.key
acquire_tls_ca_file = {directory}/ca.pem
acquire_nip11 = 1
acquire_hinted_private = 1
acquire_interest_refresh_secs = 1
{options}
""", db=db_for(key), port=port)


def query(r, sql, *values):
    with closing(sqlite3.connect(r.db, timeout=3)) as db:
        return db.execute(sql, values).fetchone()


with tempfile.TemporaryDirectory(prefix="zion-discovery-") as directory:
    context, _ = test_ca(directory)
    self_key, peer_key, owner, operator, stranger = [Key() for _ in range(5)]
    peer = launch(directory, peer_key, operator, "wot = off\nacquire = 0")
    url = f"wss://localhost:{peer.port}"
    public = Upstream([], tls=context)
    public.info = {"self": stranger.pk}
    local = launch(directory, self_key, owner, f"""wot = on
acquire = 1
acquire_relay = {url}
acquire_relay = {public.url}""")
    client = WS(local.port)
    root = Path(local.db).parent
    replica = root / f"{peer_key.pk}.sqlite"
    dictionary = root / "known_participants.dict"

    def admitted(endpoint):
        return query(local, "SELECT lower(hex(node_key)) FROM relay_source WHERE canonical_url=?", endpoint)

    def listed(endpoint):
        return dictionary.exists() and endpoint in dictionary.read_text()

    def publish(ev):
        reply = client.publish(ev)
        assert reply and reply[2], reply

    now = int(time.time()) - 60
    check("received both NIP-11 candidates",
          until(lambda: query(local, "SELECT count(*) FROM relay_identity WHERE identity IS NOT NULL") == (2,)))
    check("an unvouched seed and a valid signed peer stay outside the ring",
          admitted(url) == ("",) and admitted(public.url) == ("",) and
          not listed(url) and not replica.exists())
    publish(owner.ev("", 3, [["p", operator.pk]], now))
    check("trusting the NIP-11 operator admits its separate self key and creates the resident shard",
          until(lambda: admitted(url) == (peer_key.pk,) and listed(url) and replica.exists()))
    check("the discovered storage peer authenticates", until(lambda: "authenticated to " + url in local.logtext()))
    note = owner.ev("proof of live storage handoff")
    publish(note)
    check("the unpinned peer receives a signed public event",
          until(lambda: query(peer, "SELECT 1 FROM event WHERE id=?", bytes.fromhex(note["id"]))))
    publish(owner.ev("", 10002, [["r", public.url, "write"]], now))
    check("a current NIP-65 signed by a trusted author admits an ordinary relay for lookup only",
          until(lambda: admitted(public.url) == (stranger.pk,) and listed(public.url))
          and not (root / f"{stranger.pk}.sqlite").exists())
    publish(owner.ev("", 10002, [], now + 1))
    check("replacing the signed list revokes its evidence and dictionary entry",
          until(lambda: admitted(public.url) == ("",) and not listed(public.url)))
    # The hint names an unrelated key. Only the follow list signer vouches.
    publish(owner.ev("", 3, [["p", Key().pk, public.url]], now + 1))
    check("a kind 3 relay hint is credited to the signer",
          until(lambda: admitted(public.url) == (stranger.pk,) and listed(public.url)))
    check("the former operator loses its replica after the graph rebuild",
          until(lambda: admitted(url) == ("",) and not listed(url) and not replica.exists()))
    client.close()
    local.stop()
    pinned = launch(directory, Key(), owner, f"""wot = on
acquire = 0
dsht_peer = {peer_key.pk} {url}""")
    pin_file = Path(pinned.db).parent / replica.name
    check("a configured pin can fetch NIP-11 but cannot bypass WoT",
          until(lambda: query(pinned, "SELECT count(*) FROM relay_identity") == (1,))
          and not pin_file.exists() and "authenticated to " not in pinned.logtext())
    client = WS(pinned.port)
    publish(owner.ev("", 10002, [["r", url]], now))
    check("a signed vouch activates a pinned neighbor even with acquisition disabled",
          until(lambda: pin_file.exists() and "authenticated to " + url in pinned.logtext()))
    publish(owner.ev("", 10084, [["p", peer_key.pk]], now + 1))
    check("a ban overrides the current vouch and the configured pin",
          until(lambda: not pin_file.exists()))
    client.close()
    pinned.stop()
    peer.stop()
    public.stop()
sys.exit(summary())
