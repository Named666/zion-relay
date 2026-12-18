/* wot - web of trust: who may publish, from the owner's follow graph as the
 * relay stores it (kind 3). docs/WOT.md is the spec (decisions: XΞS, t82u,
 * t85u, t87u).
 *
 * Rings, built outward: ring 0 the owner (owner = relay_pubkey) and the
 * NIP-86 admins; ring 1 whom ring 0 follows (newest kind 3), accepted
 * outright; ring N >= 2 the keys first reached at hop N (followed by ring
 * N-1, by no nearer ring), accepted only when at least wot_vouches distinct
 * accepted keys follow them (0 = no check). A key is judged once, at its
 * shortest hop: rejected keys never vouch, never come back at a later
 * ring, and their lists extend nothing. One pass per ring over the lists of
 * the previous ring's accepted keys; it stops early when a ring adds no
 * one. wot_depth caps the rounds, wot_vouches filters each one. Admission
 * by wot_depth (0..1000; 6 generally covers the whole network, XΞS t98u):
 *   0  ring 0 only
 *   N  rings 0..N (default 3)
 * DMs (kinds 4, 1059, 21059) are not judged here: nip17.c admits them from
 * a NIP-42 authenticated sender whom every "p" user follows, at every
 * depth and with wot off (XΞS t92u; it replaces the old depth-0 DM rule and
 * "gift wraps to the owner from anyone"). Exempt at
 * every depth: the owner, the relay's own key, NIP-86 admins and allowed
 * authors, NIP-43 members. Bans (ban_file, banned_pubkeys, NIP-86) are
 * checked by the core and NIP-86 and always win.
 *
 * Admission (accept_publish, any worker): one hash probe in an immutable
 * snapshot under a read lock, O(1), no I/O.
 *
 * Build: one thread with its own read-only connection. start() waits for
 * the first build, so the relay never serves (nor resumes a live handover)
 * without a snapshot. Rebuilt when a stored kind 3 / 5 / 62 comes from a
 * key whose list is part of the graph (on_event_visible, writer thread:
 * one probe and an atomic flag), at most every max(1 s, 10 x the last build
 * time), and in full every wot_refresh_interval. Trust-first fetch (XΞS
 * t92u): after every build, and every FETCH_RETRY_MS while lists are
 * missing, the missing lists (graph authors with no stored kind 3, nearest
 * ring first: the owner's, then ring 1's ...) are asked of the acquisition
 * upstreams (nip_plugin_fetch_authors: kinds 0 / 3 / 10002, acquire = 1;
 * the acquirer asks each author at most once per 10 minutes); what arrives
 * is stored through the normal pipeline and triggers the next rebuild. The
 * accepted keys, nearest first, are also the acquirer's authors of interest
 * (nip_plugin_set_interest_authors): their acquire_filter events are
 * fetched by author, routed by NIP-65 where known. The writer is never
 * touched: the snapshot is memory only and is rebuilt from the database
 * after a restart or exec. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "wot.h"
#include "nip_plugin.h"
#include "nip43.h"
#include "nip86.h"
#include "nip17.h"
#include "crypto.h"
#include "event_tags.h"
#include "hex.h"
#include "json_lite.h"
#include "ng_config.h"
#include "platform/ng_atomic.h"
#include "ratelimit.h"

#define CHUNK        500                /* authors per kind-3 scan */
#define SCAN_CAP     100000
#define FETCH_MAX    256                /* missing lists asked for per build */
#define FETCH_RETRY_MS 30000            /* missing lists asked again (the acquirer drops repeats within 10 min) */
#define POLL_MS      250
#define HOP_MASK     0x7fff
#define RINGS        (NG_WOT_MAX_DEPTH + 1)   /* rings 0..1000 (XΞS t98u: up to 1000; 6 generally covers the network) */
#define HAS_LIST     0x8000

/* ---- the snapshot: open addressing with full pubkey equality ------------ */
typedef struct { uint8_t k[32]; uint16_t hop; } slot_t;     /* hop = level + 1 (0 = empty), | HAS_LIST */
typedef struct {
    slot_t *s;
    size_t cap, n, n_hop[RINGS + 1], lists, missing;
    int top;                            /* the largest hop with keys (interest_authors stops there) */
    long long built_at;
    time_t expires;                     /* earliest expiration of a list used in this graph */
    unsigned build_ms;
} snap_t;

static size_t key_slot(const uint8_t k[32], size_t cap) {
    uint64_t h = 1469598103934665603ull;
    for (int i = 0; i < 32; i++) h = (h ^ k[i]) * 1099511628211ull;
    return (size_t) (h ^ (h >> 29)) & (cap - 1);
}

static slot_t *snap_find(const snap_t *t, const uint8_t k[32]) {
    if (!t || !t->cap) return NULL;
    for (size_t i = key_slot(k, t->cap);; i = (i + 1) & (t->cap - 1)) {
        if (!t->s[i].hop) return NULL;
        if (!memcmp(t->s[i].k, k, 32)) return &t->s[i];
    }
}

static bool snap_grow(snap_t *t) {
    size_t cap = t->cap ? t->cap * 2 : 1024;
    slot_t *s = (slot_t *) calloc(cap, sizeof *s);
    if (!s) return false;
    for (size_t i = 0; i < t->cap; i++) {
        if (!t->s[i].hop) continue;
        size_t j = key_slot(t->s[i].k, cap);
        while (s[j].hop) j = (j + 1) & (cap - 1);
        s[j] = t->s[i];
    }
    free(t->s);
    t->s = s; t->cap = cap;
    return true;
}

/* Insert at hop (1..RINGS = ring 0..wot_depth) or lower an existing entry's hop. NULL on OOM. */
static slot_t *snap_put(snap_t *t, const uint8_t k[32], int hop) {
    slot_t *e = snap_find(t, k);
    if (e) {
        if ((e->hop & HOP_MASK) > hop) { t->n_hop[e->hop & HOP_MASK]--; t->n_hop[hop]++; e->hop = (uint16_t) ((e->hop & HAS_LIST) | hop); }
        return e;
    }
    if ((t->n + 1) * 2 > t->cap && !snap_grow(t)) return NULL;
    size_t i = key_slot(k, t->cap);
    while (t->s[i].hop) i = (i + 1) & (t->cap - 1);
    memcpy(t->s[i].k, k, 32);
    t->s[i].hop = (uint16_t) hop;
    if (hop > t->top) t->top = hop;
    t->n++; t->n_hop[hop]++;
    return &t->s[i];
}

static void snap_free(snap_t *t) { if (t) { free(t->s); free(t); } }

/* A follow list can name arbitrary 32-byte values. A shared prefix is never
 * evidence for another key. ring == 0 marks an unused slot. */
typedef struct { uint8_t k[32]; uint32_t votes, last; int ring; } vote_t;
typedef struct { vote_t *v; size_t cap, n; } votes_t;

static vote_t *votes_get(votes_t *m, const uint8_t k[32], int ring) {
    if ((m->n + 1) * 2 > m->cap) {
        size_t cap = m->cap ? m->cap * 2 : 4096;
        vote_t *nv = (vote_t *) calloc(cap, sizeof *nv);
        if (!nv) return NULL;
        for (size_t i = 0; i < m->cap; i++) {
            if (!m->v[i].ring) continue;
            size_t j = key_slot(m->v[i].k, cap);
            while (nv[j].ring) j = (j + 1) & (cap - 1);
            nv[j] = m->v[i];
        }
        free(m->v); m->v = nv; m->cap = cap;
    }
    size_t i = key_slot(k, m->cap);
    while (m->v[i].ring && memcmp(m->v[i].k, k, 32)) i = (i + 1) & (m->cap - 1);
    if (!m->v[i].ring) { memcpy(m->v[i].k, k, 32); m->v[i].ring = ring; m->n++; }
    return &m->v[i];
}

/* ---- p tags ------------------------------------------------------------- */
/* cb(key) for every ["p", <64 hex>, ...] tag of a tags array. */
static void each_p(const char *tags, size_t len, void (*cb)(const uint8_t k[32], void *arg), void *arg) {
    if (!tags || len < 2) return;
    jstr_t arr = jl_str_n(tags, len), tag, el;
    for (size_t o = 0; (o = jl_next(arr, o, NULL, &tag)) != 0;) {
        if (tag.len < 2 || tag.buf[0] != '[') continue;
        if (!tag_named(tag, "p", &el) || !el.buf || el.buf[0] != '"') continue;
        char decoded[64 * 6 + 2];
        const char *pk = el.buf + 1;
        if (el.len != 66) {
            size_t n;
            if (el.len > sizeof decoded || !jl_unescape(el, decoded, &n) || n != 64) continue;
            pk = decoded;
        }
        uint8_t k[32];
        if (hex_decode(pk, 32, k)) cb(k, arg);
    }
}

/* ---- state -------------------------------------------------------------- */
static pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
static snap_t *cur;                     /* under lock; replaced whole, never edited */
static storage_context_t *store;
static char owner_hex[65];              /* fixed at start (a reload cannot move the root) */
static uint8_t owner_key[32];
static ng_atomic_bool dirty;
static ng_atomic_ullong c_builds, c_refused;

static int depth(void) { return ng_cfg()->wot.depth; }
bool wot_enforced(void) { return ng_cfg()->wot.enabled != 0; }

/* Level (ring) of a key in the current snapshot: 0..depth, -1 absent, -2 no snapshot. */
static int level_of(const uint8_t k[32]) {
    pthread_rwlock_rdlock(&lock);
    int l = -2;
    if (cur) { const slot_t *e = snap_find(cur, k); l = e ? (e->hop & HOP_MASK) - 1 : -1; }
    pthread_rwlock_unlock(&lock);
    return l;
}

int wot_level(const char *pk) {
    uint8_t k[32];
    if (!pk || strlen(pk) != 64 || !hex_decode(pk, 32, k)) return -1;
    return level_of(k);
}

bool wot_trusted(const char *pk) {
    if (!wot_enforced()) return false;
    int l = wot_level(pk);
    return l >= 0 && l <= depth();
}

bool wot_sender_trusted(const char *pk) {
    if (!pk || strlen(pk) != 64) return false;
    const char *self = crypto_relay_pubkey();
    if (self && !strcmp(self, pk)) return true;
    const char *owner = ng_info()->pubkey;
    if (owner[0] && !strcmp(owner, pk)) return true;
    event_t who;                                    /* nip86_write_allowed looks at the pubkey (and the id) only */
    memset(&who, 0, sizeof who);
    snprintf(who.pubkey, sizeof who.pubkey, "%s", pk);
    if (nip86_write_allowed(&who) || nip43_is_member(pk)) return true;
    return wot_trusted(pk);
}

void wot_stats(wot_stats_t *out) {
    memset(out, 0, sizeof *out);
    pthread_rwlock_rdlock(&lock);
    if (cur) {
        out->in_graph = cur->n;
        for (int l = 0; l < 7; l++) out->level[l] = cur->n_hop[l + 1];   /* rings 0..6 */
        out->lists = cur->lists; out->missing = cur->missing; out->built_at = cur->built_at; out->build_ms = cur->build_ms;
        out->bytes = cur->cap * sizeof(slot_t);
    }
    pthread_rwlock_unlock(&lock);
    out->builds = (unsigned long long) ng_atomic_load(&c_builds);
    out->refused = (unsigned long long) ng_atomic_load(&c_refused);
}

/* ---- build -------------------------------------------------------------- */
typedef struct {
    snap_t *t;
    votes_t votes;
    int level;                          /* the ring being added (from the lists of ring level - 1) */
    uint32_t need, list_no;
    bool oom;
    size_t peak_votes;
    int last_ring;                      /* the outermost ring computed (the log stops there) */
} build_t;

static build_t *bcur;                   /* the build in progress (the scan callback has no argument) */

static void add_vote(const uint8_t k[32], void *arg) {
    build_t *b = (build_t *) arg;
    if (snap_find(b->t, k)) return;                 /* accepted at this ring or nearer */
    if (b->need > 1) {
        vote_t *v = votes_get(&b->votes, k, b->level);
        if (!v) { b->oom = true; return; }
        if (v->ring != b->level || v->last == b->list_no) return;  /* shortest hop, one vote per list */
        v->last = b->list_no;
        if (++v->votes != b->need) return;
    }
    char hex[65];
    hex_encode(k, 32, hex);
    if (!nip86_pubkey_ban_reason(hex) && !snap_put(b->t, k, b->level + 1)) b->oom = true;
}

static void on_list(const char *json, const event_t *ev) {
    (void) json;
    build_t *b = bcur;
    uint8_t a[32];
    if (!b || !ev || ev->kind != 3 || !hex_decode(ev->pubkey, 32, a)) return;
    slot_t *e = snap_find(b->t, a);
    if (!e || e->hop != b->level) return;   /* wrong ring or already saw this author's newest list */
    time_t at;
    if (event_expiration(ev, &at)) {
        if (at <= time(NULL)) return;
        if (!b->t->expires || at < b->t->expires) b->t->expires = at;
    }
    b->t->lists++;
    e->hop |= HAS_LIST;
    b->list_no++;
    each_p(ev->tags_json, ev->tags_json_len, add_vote, b);
}

/* Scan the newest kind 3 of these authors into on_list. */
static bool scan_lists(char **authors, size_t n) {
    const ng_limits_t *lim = ng_lim();
    size_t chunk = CHUNK;
    if (chunk > (size_t) lim->max_filter_items) chunk = (size_t) lim->max_filter_items;
    if (chunk > (size_t) lim->max_req_authors) chunk = (size_t) lim->max_req_authors;
    if (!chunk) return false;
    for (size_t i = 0; i < n; i += chunk) {
        filter_t f;
        int kind = 3;
        memset(&f, 0, sizeof f);
        f.kinds = &kind; f.kinds_count = 1;
        f.authors = authors + i; f.authors_count = n - i < chunk ? n - i : chunk;
        bool over = false;
        if (store->scan_records(&f, SCAN_CAP, on_list, &over) != NG_OK || over) return false;
    }
    return true;
}

/* Hex of every snapshot key with this hop (malloc'd array of malloc'd strings). */
static char **keys_at(const snap_t *t, int hop, size_t *n) {
    char **v = (char **) malloc((t->n_hop[hop] + 1) * sizeof *v);
    *n = 0;
    if (!v) return NULL;
    for (size_t i = 0; i < t->cap; i++) {
        if ((t->s[i].hop & HOP_MASK) != hop) continue;
        char *h = (char *) malloc(65);
        if (!h) break;
        hex_encode(t->s[i].k, 32, h);
        v[(*n)++] = h;
    }
    return v;
}

static void keys_free(char **v, size_t n) { for (size_t i = 0; i < n; i++) free(v[i]); free(v); }

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Lists that matter: ring 0's always (they shape ring 1, and the owner's is
 * what DMs to the owner are checked against), then rings 1 .. depth - 1. */
static int last_list_level(void) { return depth() >= 2 ? depth() - 1 : 0; }

/* Ring 0: the owner and the NIP-86 admins (hex, comma or space separated). */
static bool put_level0(snap_t *t) {
    if (!nip86_pubkey_ban_reason(owner_hex) && !snap_put(t, owner_key, 1)) return false;
    const char *p = ng_info()->nip86_admins;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        size_t n = strcspn(p, ", \t");
        uint8_t k[32];
        if (n == 64 && hex_decode(p, 32, k)) {
            char hex[65];
            hex_encode(k, 32, hex);
            if (!nip86_pubkey_ban_reason(hex) && !snap_put(t, k, 1)) return false;
        }
        p += n;
    }
    return true;
}

/* A new snapshot from the stored lists; NULL on a database error or OOM. */
static snap_t *build(void) {
    long long t0 = now_ms();
    build_t b;
    memset(&b, 0, sizeof b);
    int vouches = ng_cfg()->wot.vouches;
    b.t = (snap_t *) calloc(1, sizeof *b.t);
    if (!b.t) return NULL;
    /* Every batch and every hop must see the same committed follow lists. */
    int64_t seq;
    bool use_snapshot = depth() && store->read_begin && store->read_end;
    bool reading = use_snapshot && store->read_begin(&seq);
    bool ok = (!use_snapshot || reading) && put_level0(b.t);
    bcur = &b;
    for (int lvl = 1; ok && !b.oom && lvl <= depth(); lvl++) {
        b.level = lvl; b.last_ring = lvl;
        b.need = lvl >= 2 && vouches > 1 ? (uint32_t) vouches : 1;
        size_t n = 0;
        char **authors = keys_at(b.t, lvl, &n);         /* ring lvl - 1 (hop lvl): the vouchers */
        if (!authors || n != b.t->n_hop[lvl]) b.oom = true;
        ok = !b.oom && scan_lists(authors, n);
        if (authors) keys_free(authors, n);
        if (b.votes.cap * sizeof(vote_t) > b.peak_votes) b.peak_votes = b.votes.cap * sizeof(vote_t);
        if (!b.t->n_hop[lvl + 1]) break;              /* this ring added no one: nothing further out */
    }
    if (reading) store->read_end();
    free(b.votes.v);                                 /* kept across rings: who was judged where */
    bcur = NULL;
    if (!ok || b.oom) {
        fprintf(stderr, "wot: build failed (%s); the previous snapshot stays\n", b.oom ? "out of memory" : "database error");
        snap_free(b.t);
        return NULL;
    }
    size_t asked = 0;
    for (int l = 0; l <= last_list_level(); l++) asked += b.t->n_hop[l + 1];
    b.t->missing = asked > b.t->lists ? asked - b.t->lists : 0;
    b.t->built_at = (long long) time(NULL);
    b.t->build_ms = (unsigned) (now_ms() - t0);
    char rings[512] = "";                          /* rings 0..last_ring (a long chain is cut short) */
    for (int l = 0, at = 0; l <= b.last_ring && l < RINGS && at < (int) sizeof rings; l++)
        at += snprintf(rings + at, sizeof rings - (size_t) at, "%s%zu", l ? " " : "", b.t->n_hop[l + 1]);
    fprintf(stderr, "wot: depth %d, %zu in graph (rings %s) from %zu lists, %zu missing; "
            "built in %u ms, snapshot %zu KiB, vote table %zu KiB\n",
            depth(), b.t->n, rings, b.t->lists, b.t->missing, b.t->build_ms,
            b.t->cap * sizeof(slot_t) / 1024, b.peak_votes / 1024);
    return b.t;
}

static void publish(snap_t *t) {
    pthread_rwlock_wrlock(&lock);
    snap_t *old = cur;
    cur = t;
    pthread_rwlock_unlock(&lock);
    snap_free(old);
    ng_atomic_fetch_add(&c_builds, 1);
}

/* The interest cap makes the order matter too. A replacement or promotion
 * can change the chosen authors without changing the size of the graph. */
static bool interest_changed(const snap_t *a, const snap_t *b) {
    if (!a || !a->built_at || a->n != b->n || a->cap != b->cap) return true;
    for (size_t i = 0; i < a->cap; i++) {
        if ((a->s[i].hop & HOP_MASK) != (b->s[i].hop & HOP_MASK)) return true;
        if (a->s[i].hop && memcmp(a->s[i].k, b->s[i].k, 32)) return true;
    }
    return false;
}

/* Walk missing lists in ring order, one bounded batch at a time. An
 * unavailable first batch must not starve every author after it. */
static void fetch_missing(const snap_t *t, size_t *cursor) {
    if (!t || *cursor >= t->missing) *cursor = 0;
    nip_fetch_authors_fn fetch = nip_plugin_fetch_authors();
    if (!t || !t->missing || !fetch) return;
    char (*a)[65] = (char (*)[65]) malloc(FETCH_MAX * sizeof *a);
    if (!a) return;
    size_t skip = *cursor;
    int n = 0;
    for (int hop = 1; hop <= last_list_level() + 1 && hop <= t->top && n < FETCH_MAX; hop++)
        for (size_t i = 0; i < t->cap && n < FETCH_MAX; i++) {
            if (t->s[i].hop != hop) continue;   /* excludes HAS_LIST */
            if (skip) { skip--; continue; }
            hex_encode(t->s[i].k, 32, a[n++]);
        }
    *cursor += (size_t) n;
    if (*cursor >= t->missing) *cursor = 0;
    if (n && fetch((const char (*)[65]) a, n)) fprintf(stderr, "wot: asked the upstreams for %d missing follow list(s)\n", n);
    free(a);
}

/* ---- the thread --------------------------------------------------------- */
static pthread_t thread;
static bool running, stopping, first_done;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;

static void *wot_main(void *arg) {
    (void) arg;
    bool db = !store->thread_open;
    long long next_full = 0, next_ok = 0, next_fetch = 0;
    size_t fetch_cursor = 0;
    uint64_t ban_gen = rl_pubkey_ban_generation();
    char admins[sizeof ng_info()->nip86_admins] = "";
    for (;;) {
        long long t = now_ms();
        if (strcmp(admins, ng_info()->nip86_admins)) {          /* ring 0 changed (a reload) */
            snprintf(admins, sizeof admins, "%s", ng_info()->nip86_admins);
            ng_atomic_store(&dirty, true);
        }
        uint64_t bans = rl_pubkey_ban_generation();
        if (ban_gen != bans || (cur->expires && cur->expires <= time(NULL))) ng_atomic_store(&dirty, true);
        if (t >= next_ok && (t >= next_full || ng_atomic_load(&dirty))) {
            ban_gen = bans;
            ng_atomic_store(&dirty, false);
            if (!db) db = store->thread_open(true);
            snap_t *s = db ? build() : NULL;
            if (s) {
                bool changed = interest_changed(cur, s);
                publish(s);    /* Replies can arrive immediately. Admit new authors before asking. */
                if (changed) nip_plugin_interest_bump();
                /* The host starts acquisition after nip_plugins_start returns.
                 * Keep the first batch for a connected upstream. */
                if (!first_done) next_fetch = now_ms() + 1000;
                else {
                    fetch_missing(s, &fetch_cursor);
                    next_fetch = now_ms() + FETCH_RETRY_MS;
                }
                long long gap = (long long) s->build_ms * 10;
                next_ok = now_ms() + (gap > 1000 ? gap : 1000);
                next_full = now_ms() + (long long) ng_cfg()->wot.refresh_interval * 1000;
            } else {
                if (!db) fprintf(stderr, "wot: no read connection; retrying in 5 seconds\n");
                ng_atomic_store(&dirty, true);
                next_ok = now_ms() + 5000;
            }
        }
        if (db && now_ms() >= next_fetch) {            /* upstreams may have opened since: ask again */
            next_fetch = now_ms() + FETCH_RETRY_MS;
            fetch_missing(cur, &fetch_cursor);           /* only this thread replaces cur */
        }
        pthread_mutex_lock(&mu);
        if (!first_done) { first_done = true; pthread_cond_broadcast(&cv); }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += POLL_MS * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        if (!stopping) pthread_cond_timedwait(&cv, &mu, &ts);
        bool stop = stopping;
        pthread_mutex_unlock(&mu);
        if (stop) break;
    }
    if (db && store->thread_close) store->thread_close();
    return NULL;
}

static void init(storage_context_t *st, void *ctx) { (void) ctx; store = st; }

static bool start(void *ctx) {
    (void) ctx;
    if (!wot_enforced() || running) return true;
    const char *o = ng_info()->pubkey;
    if (strlen(o) != 64 || !hex_decode(o, 32, owner_key)) {     /* main checks this first; a unit host may not */
        fprintf(stderr, "wot: the web of trust needs the owner's key: set owner = <npub> or wot = off\n");
        return false;
    }
    memcpy(owner_hex, o, 65);
    if (!store || !store->scan_records) { fprintf(stderr, "wot: the storage backend cannot scan; refusing to start\n"); return false; }
    snap_t *t = (snap_t *) calloc(1, sizeof *t);    /* the owner alone first: admission is never without a snapshot */
    if (!t || !snap_put(t, owner_key, 1)) { snap_free(t); return false; }
    publish(t);
    pthread_mutex_lock(&mu);
    stopping = false; first_done = false;
    pthread_mutex_unlock(&mu);
    if (pthread_create(&thread, NULL, wot_main, NULL) != 0) { fprintf(stderr, "wot: could not start its thread\n"); return false; }
    running = true;
    pthread_mutex_lock(&mu);                        /* serve only with the first full build in place */
    while (!first_done) pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);
    return true;
}

static void stop(void *ctx) {
    (void) ctx;
    if (!running) return;
    pthread_mutex_lock(&mu);
    stopping = true;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mu);
    pthread_join(thread, NULL);
    running = false;
    fprintf(stderr, "wot: builds=%llu refused=%llu\n", (unsigned long long) ng_atomic_load(&c_builds),
            (unsigned long long) ng_atomic_load(&c_refused));
}

/* ---- admission ---------------------------------------------------------- */
static bool exempt(const event_t *ev) {
    const char *self = crypto_relay_pubkey();
    return !strcmp(owner_hex, ev->pubkey) || (self && !strcmp(self, ev->pubkey)) ||
           nip86_write_allowed(ev) || nip43_is_member(ev->pubkey);
}

/* The write decision for the event's author (*level: the author's ring, -2 while the first snapshot builds). */
static bool admits(const event_t *ev, int *level) {
    *level = 0;
    if (!wot_enforced() || exempt(ev)) return true;
    if (nip17_restricted_kind(ev->kind)) return true;   /* DMs: nip17_dm_admit decides (the recipient's follows) */
    uint8_t k[32];
    int l = hex_decode(ev->pubkey, 32, k) ? level_of(k) : -1;
    *level = l;
    return l >= 0 && l <= depth();
}

/* A stored event goes to a mirror upstream only if its author is still admitted (XΞS t94u). */
static bool can_export(const event_t *ev, void *ctx) {
    (void) ctx;
    int l;
    return admits(ev, &l);
}

static bool accept_publish(relay_conn_t *c, const event_t *ev, char *reason, size_t rs, void *ctx) {
    (void) c; (void) ctx;
    int l;
    if (admits(ev, &l)) return true;
    ng_atomic_fetch_add(&c_refused, 1);
    if (l == -2) snprintf(reason, rs, "restricted: the web of trust is loading; try again in a moment");
    else snprintf(reason, rs, "restricted: this relay only accepts events from its web of trust");
    return false;
}

/* Signal only after COMMIT. The graph reader uses another connection and
 * could otherwise consume the refresh while the old list is still visible. */
static void on_event_visible(const event_t *ev, void *ctx) {
    (void) ctx;
    if ((ev->kind != 3 && ev->kind != 5 && ev->kind != 62 && ev->kind != 10084) || !wot_enforced()) return;
    if (ev->kind != 3) {
        const char *self = crypto_relay_pubkey();
        if (self && !strcmp(self, ev->pubkey)) { ng_atomic_store(&dirty, true); return; }
    }
    uint8_t k[32];
    if (!hex_decode(ev->pubkey, 32, k)) return;
    int l = level_of(k);
    if (l >= 0 && l <= (ev->kind == 10084 ? 0 : last_list_level())) ng_atomic_store(&dirty, true);
}

static nip_plugin_t wot_plugin = {
    .name = "wot",
    .init = init,
    .accept_publish = accept_publish,
    .can_export = can_export,
    .on_event_visible = on_event_visible,
    .start = start,
    .stop = stop,
};

/* The acquirer's authors of interest: the accepted keys, nearest ring first
 * (writer thread, under the read lock). NULL when wot is off or empty. */
static char *interest_authors(int max, int *count) {
    *count = 0;
    if (!wot_enforced() || max <= 0) return NULL;
    pthread_rwlock_rdlock(&lock);
    char *b = NULL;
    if (cur && cur->n) {
        size_t cap = (size_t) (cur->n < (size_t) max ? cur->n : (size_t) max) * 65 + 1, n = 0;   /* "hex,hex" */
        b = (char *) malloc(cap);
        for (int hop = 1; b && hop <= depth() + 1 && hop <= cur->top && *count < max; hop++) {
            if (!cur->n_hop[hop]) continue;     /* deep depths stay cheap: only rings with keys are scanned */
            for (size_t i = 0; i < cur->cap && *count < max; i++) {
                if ((cur->s[i].hop & HOP_MASK) != hop) continue;
                if (n) b[n++] = ',';
                hex_encode(cur->s[i].k, 32, b + n); n += 64;
                (*count)++;
            }
        }
        if (b) b[n] = '\0';
    }
    pthread_rwlock_unlock(&lock);
    if (b && !*count) { free(b); b = NULL; }
    return b;
}

__attribute__((constructor)) static void wot_register(void) {
    nip_plugin_register(&wot_plugin);
    nip_plugin_set_interest_authors(interest_authors);
}
