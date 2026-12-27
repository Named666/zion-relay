/* Zion storage ring over admitted relay identities. A membership change
 * moves local rows and resets delivery scopes. RTT and discovery affect
 * acquisition routing without changing ownership. */
#include "dsht.h"

#include <pthread.h>
#include <stdio.h>
#include <strings.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "crypto.h"
#include "event_tags.h"
#include "hex.h"
#include "json_lite.h"
#include "nips/nip40.h"
#include "ring.h"
#include "storage_dsht.h"

static ng_dsht_t membership;
static ring_t ring;
static uint8_t tokens[NG_DSHT_PEERS + 1][32];
static size_t position[NG_DSHT_PEERS + 1];
/* Workers ask dsht_local_holds / dsht_is_peer_key while a reload replaces the ring. */
static pthread_mutex_t ring_mu = PTHREAD_MUTEX_INITIALIZER;

/* Only NIP-11 crosses the acquire_prepare/stop lifetime. */
static pthread_mutex_t ad_mu = PTHREAD_MUTEX_INITIALIZER;
static char view[65], instance[33], endpoint[256];
static bool active;

static bool canonical(const char *url, char out[256]) {
    if (!storage_relay_url_canon(url, out, 256)) return false;
    /* A literal loopback endpoint is useful for a local cluster. Never
     * permit a cleartext peer selected by DNS. */
    return !strncmp(out, "wss://", 6) ||
           (!strncmp(out, "ws://127.0.0.1", 14) && (!out[14] || out[14] == ':' || out[14] == '/'));
}

bool dsht_validate(ng_config_t *cfg) {
    ng_acquire_t *a = &cfg->acquire;
    ng_dsht_t *d = &a->dsht;
    if (!ng_dsht_enabled(d)) {
        if (!d->startup_timeout && !d->local_replicas) return true;
        fprintf(stderr, "dsht: set dsht_replicas or dsht_peer to enable storage\n");
        return false;
    }
    char local[256];
    if (!cfg->info.nip42 || a->tls_insecure || !canonical(cfg->info.relay_url, local)) {
        fprintf(stderr, "dsht: set relay_url (wss or ws://127.0.0.1), enable NIP-42 and TLS verification\n");
        return false;
    }
    for (int i = 0; i < d->count; ++i) {
        ng_dsht_peer_t *p = &d->peers[i];
        char url[256];
        if (!canonical(p->url, url) || !strcmp(url, local) || !strcmp(p->key, cfg->info.self)) goto invalid;
        strcpy(p->url, url);
        for (int j = 0; j < i; ++j)
            if (!strcmp(p->key, d->peers[j].key) || !strcmp(url, d->peers[j].url)) goto invalid;
    }
    if (a->reconnect_min_ms > a->reconnect_max_ms) {
        fprintf(stderr, "dsht: acquire_reconnect_min_ms exceeds acquire_reconnect_max_ms\n");
        return false;
    }
    return true;
invalid:
    fprintf(stderr, "dsht: expected distinct remote self keys and wss:// or ws://127.0.0.1 endpoints\n");
    return false;
}

bool dsht_peer_token(const char *url, const uint8_t key[32], uint8_t token[32]) {
    for (int i = 0; i < membership.count; i++) {
        if (!membership.peers[i].local_only && !strcmp(membership.peers[i].url, url) && !memcmp(key, tokens[i + 1], 32)) {
            memcpy(token, key, 32);
            return true;
        }
    }
    return false;
}

static int owner_of(const uint8_t pk[32]) {
    return ring.owner[ring_successor(&ring, pk)];
}

static bool holds(int peer, int owner) {
    /* The owner keeps its shard; replicas counts additional clockwise
     * neighbors. */
    return ring_holds_range(ring.n, position[peer], position[owner], (size_t) membership.replicas);
}

bool dsht_holds_shard(const uint8_t token[32], const uint8_t author[32]) {
    if (!ring.n) return false;
    size_t peer = ring_successor(&ring, token);
    return !ring_cmp(token, ring.tok[peer]) && holds(ring.owner[peer], owner_of(author));
}

int dsht_holder_distance(int peer, const uint8_t author[32]) {
    if (!ring.n || peer < 0 || peer > membership.count) return -1;
    int owner = owner_of(author);
    if (!holds(peer, owner)) return -1;
    return (int) ((position[peer] + ring.n - position[owner]) % ring.n);
}

bool dsht_is_peer_key(const char *key_hex) {
    if (!key_hex) return false;
    bool peer = false;
    pthread_mutex_lock(&ring_mu);
    for (int i = 0; ring.n && !peer && i < membership.count; i++)
        peer = !strcasecmp(membership.peers[i].key, key_hex);
    pthread_mutex_unlock(&ring_mu);
    return peer;
}

/* No ring (between a reload's stop and prepare): keep the storage path. */
bool dsht_local_holds(const uint8_t author[32]) {
    pthread_mutex_lock(&ring_mu);
    bool held = !ring.n || dsht_holder_distance(0, author) >= 0;
    pthread_mutex_unlock(&ring_mu);
    return held;
}

int dsht_forward_targets(const uint8_t author[32], int *peers, int cap) {
    const uint8_t *cand[NG_DSHT_PEERS];
    int idx[NG_DSHT_PEERS], map[NG_DSHT_PEERS], n = 0;
    if (!ring.n) return 0;
    for (int i = 0; i < membership.count; i++) {
        if (membership.peers[i].local_only) continue;
        cand[n] = tokens[i + 1];
        map[n++] = i + 1;
    }
    int want = membership.replicas + 1;
    if (want > cap) want = cap;
    int got = ring_closer_targets(tokens[0], author, cand, n, want, idx);
    for (int i = 0; i < got; i++) peers[i] = map[idx[i]];
    return got;
}

bool dsht_prepare(const ng_dsht_t *cfg) {
    if (!ng_dsht_enabled(cfg)) return storage_dsht_disable();
    uint8_t digest[32];
    const char *keys[NG_DSHT_PEERS + 1];
    int owners[NG_DSHT_PEERS + 1] = { 0 };
    if (!canonical(ng_info()->relay_url, endpoint)) return false;
    pthread_mutex_lock(&ring_mu);
    membership = *cfg;
    if (membership.replicas < 0) membership.replicas = 3;
    for (int i = 0; i <= membership.count; i++) {
        keys[i] = i ? membership.peers[i - 1].key : crypto_relay_pubkey();
        if (!keys[i] || !ring_from_hex(keys[i], tokens[i])) { pthread_mutex_unlock(&ring_mu); return false; }
        owners[i] = i;
    }
    if (!ring_build(&ring, (const uint8_t (*)[32]) tokens, owners, (size_t) membership.count + 1)) {
        pthread_mutex_unlock(&ring_mu);
        fprintf(stderr, "dsht: duplicate node identity or cannot build ring\n");
        return false;
    }
    for (size_t i = 0; i < ring.n; ++i) position[ring.owner[i]] = i;
    pthread_mutex_unlock(&ring_mu);
    /* The commitment is independent of config order and local RTT. */
    uint8_t data[2 + sizeof tokens];
    data[0] = 4; /* placement version: replica count excludes the owner */
    data[1] = (uint8_t) membership.replicas;
    memcpy(data + 2, ring.tok, ring.n * 32);
    sha256(data, 2 + ring.n * 32, digest);
    hex_encode(digest, 32, view);
    if (!storage_dsht_open(keys, membership.count + 1, view, instance, holds)) return false;
    int local_only = 0;
    for (int i = 0; i < membership.count; i++) local_only += membership.peers[i].local_only;
    fprintf(stderr, "dsht: view %s, %zu members, %d local-only neighbors, %d backups requested\n",
            view, ring.n, local_only, membership.replicas);
    int local_shards = storage_dsht_writer_count();
    fprintf(stderr, "dsht: local shard files=%d (self plus %d neighbors)\n",
            local_shards, local_shards - 1);
    return true;
}

bool dsht_start(void) {
    if (!ring.n) return true;
    pthread_mutex_lock(&ad_mu);
    active = true;
    pthread_mutex_unlock(&ad_mu);
    return true;
}

void dsht_stop(void) {
    pthread_mutex_lock(&ad_mu);
    active = false;
    pthread_mutex_unlock(&ad_mu);
    pthread_mutex_lock(&ring_mu);
    ring_free(&ring);
    memset(&membership, 0, sizeof membership);
    pthread_mutex_unlock(&ring_mu);
}

/* Short-lived proof of the relay key, canonical endpoint, complete admitted
 * view and receiving store incarnation. Reconstruct the signed fields from
 * local pins, never from untrusted URLs. These events never enter a feed. */
static void proof(event_t *ev, char tags[256], char *url, const char *view_id, const char *store, time_t at) {
    ev->kind = 36666;
    ev->created_at = at;
    ev->content = url;
    ev->content_len = strlen(url);
    ev->tags_json = tags;
    ev->tags_json_len = (size_t) snprintf(tags, 256,
        "[[\"d\",\"zion/storage-v2/%s\"],[\"store\",\"%s\"],[\"expiration\",\"%lld\"]]",
        view_id, store, (long long) at + 300);
}

void dsht_advertise(json_builder_t *b) {
    pthread_mutex_lock(&ad_mu);
    if (active) {
        event_t ev = {0};
        char tags[256];
        proof(&ev, tags, endpoint, view, instance, time(NULL));
        if (crypto_sign_event(&ev)) {
            json_builder_object_key_string(b, "dsht_view", view);
            json_builder_object_key_string(b, "dsht_store", instance);
            json_builder_object_key_number(b, "dsht_time", (long long) ev.created_at);
            json_builder_object_key_string(b, "dsht_id", ev.id);
            json_builder_object_key_string(b, "dsht_sig", ev.sig);
        }
    }
    pthread_mutex_unlock(&ad_mu);
}

static bool hex_field(jstr_t doc, const char *path, char *out, size_t len) {
    jstr_t tok = jl_get_tok(doc, path);
    if (tok.len != len + 2 || tok.buf[0] != '"' || !hex_is(tok.buf + 1, len)) return false;
    memcpy(out, tok.buf + 1, len);
    out[len] = '\0';
    return true;
}

bool dsht_verify_endpoint(char *url, const char *doc, size_t len, const uint8_t key[32], uint8_t fingerprint[32]) {
    jstr_t obj = jl_str_n(doc, len), k, v;
    int fields = 0;
    for (size_t o = 0; (o = jl_next(obj, o, &k, &v)) != 0; )
        if (jl_tok_eq(k, "self") || jl_tok_eq(k, "dsht_view") || jl_tok_eq(k, "dsht_time") || jl_tok_eq(k, "dsht_store") ||
            jl_tok_eq(k, "dsht_id") || jl_tok_eq(k, "dsht_sig")) fields++;
    char remote_view[65], store[33], tags[256];
    double at;
    time_t now = time(NULL);
    event_t ev = {0};
    hex_encode(key, 32, ev.pubkey);
    if (fields != 6 || !hex_field(obj, "$.dsht_view", remote_view, 64) ||
        !hex_field(obj, "$.dsht_store", store, 32) || !hex_field(obj, "$.dsht_id", ev.id, 64) ||
        !hex_field(obj, "$.dsht_sig", ev.sig, 128) || !jl_get_num(obj, "$.dsht_time", &at) ||
        !(at > (double) now - 300 && at <= (double) now + 60) || at != (double) (time_t) at) return false;
    proof(&ev, tags, url, remote_view, store, (time_t) at);
    if (!check_event(&ev)) return false;
    if (!fingerprint) return true;
    /* A fresh DB behind an unchanged URL/key must bootstrap again. */
    char scope[257];
    int n = snprintf(scope, sizeof scope, "%s%s%s%s%s", view, remote_view, ev.pubkey, instance, store);
    sha256((const uint8_t *) scope, (size_t) n, fingerprint);
    return true;
}

bool dsht_verify(int peer, const char *doc, size_t len, const uint8_t key[32], uint8_t fingerprint[32]) {
    return peer > 0 && peer <= membership.count && !memcmp(tokens[peer], key, 32) &&
           dsht_verify_endpoint(membership.peers[peer - 1].url, doc, len, key, fingerprint);
}

/* Conservative public-v1. An embedded repost is eligible only if the
 * original is itself a verifiable public event. No nested repost chains. */
bool dsht_public(const event_t *ev) {
    if (!ev->tags_json || !ev->content || event_has_tag(ev, "-", NULL) ||
        event_has_tag(ev, "h", NULL) || nip40_event_is_expired(ev)) return false;
    switch (ev->kind) {
    case 0: case 1: case 3: case 7: case 10002: case 30023: return true;
    case 62: return event_has_tag(ev, "relay", "ALL_RELAYS");
    case 5: return storage_dsht_public_deletion(ev);
    case 6: case 16: {
        if (!ev->content_len) return true;
        event_t original = {0};
        if (!json_parse_event(ev->content, &original)) return false;
        bool ok = original.kind != 6 && original.kind != 16 && original.kind != 5 &&
                  original.kind != 62 && dsht_public(&original) && check_event(&original);
        event_release(&original);
        return ok;
    }
    default: return false;
    }
}

int dsht_scan(int peer, int64_t after, int max, storage_seq_cb cb, void *arg) {
    return storage_dsht_scan(peer, after, max, cb, arg);
}
