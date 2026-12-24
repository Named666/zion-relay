#include "platform/ng_platform.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include "crypto.h"
#include "json_lite.h"
#include "json_util.h"
#include "zionrelay.h"
#include "dedupe.h"
#include "relay_conn_internal.h"
#include "relay_core.h"
#include "dedupe.h"
#include "storage.h"
#include "nips/nip01.h"
#include "event_tags.h"
#include "nips/nip_plugin.h"
#include "platform/ng_alloc.h"
#include "ng_config.h"
#include "ratelimit.h"
#include "qcache.h"
#include "platform/ng_atomic.h"
#include "acquire.h"

/* acquire.c is not linked into the C unit tests. */
extern bool acquire_forward(relay_conn_t *conn, relay_bcast_t *bc) __attribute__((weak));
extern bool acquire_forward_also(relay_bcast_t *bc) __attribute__((weak));
#include "dsht.h"
#include "nips/nip42.h"
#include "hex.h"

/* Protocol limits: ng_lim() (ng_config.h, zionrelay.conf). */

/* ============================================================================
 * NIP PLUGIN ARCHITECTURE
 *
 * The core has ZERO knowledge of any specific NIP. Every NIP is a plugin in
 * src/nips/ (*.c) registering hooks via nip_plugin_t; the core walks the
 * registry and invokes the generic hooks (on_connect, on_disconnect,
 * on_message, accept_publish, can_deliver, eose_auth_hint,
 * build_count, timer, info_document).
 * ============================================================================ */

/* One index entry: a filter of a subscription reachable under one key. */
enum { IX_WILD, IX_ID, IX_AUTHOR, IX_TAG, IX_KIND };
/* 32 bytes (was 40): the key keeps its low 32 bits (bucket = key & mask,
 * mask < 2^30; a probe compares them, then confirms the value exactly), and
 * the indexes are bit-packed within the configured limits asserted below. */
#define IX_VI_BITS 15                  /* > max_filter_items (config cap 20000) */
#define IX_FI_BITS 6                   /* filters per REQ <= NG_MAX_FILTERS (64) */
#define IX_VI_MAX (((size_t) 1 << IX_VI_BITS) - 1)
#define IX_VI_MASK ((1u << IX_VI_BITS) - 1)
#define IX_FI_MASK ((1u << IX_FI_BITS) - 1)   /* masks keep -Wconversion quiet; values are in range */
NG_STATIC_ASSERT(NG_MAX_FILTERS <= (1 << IX_FI_BITS), ix_fi_fits);
NG_STATIC_ASSERT(MAX_TAG_ELEMENTS <= 256, ix_ti_fits);
typedef struct sub_entry {
    struct sub_entry *next, **pprev;   /* bucket chain */
    struct subscription *sub;
    uint32_t key;                      /* low 32 bits of the key hash */
    unsigned vi : IX_VI_BITS;          /* index of the value it is filed under */
    unsigned fi : IX_FI_BITS;          /* filter index in sub->filters */
    unsigned field : 3;                /* IX_* */
    unsigned ti : 8;                   /* IX_TAG: tag index in the filter */
} sub_entry_t;
NG_STATIC_ASSERT(sizeof(void *) != 8 || sizeof(sub_entry_t) == 32, sub_entry_32_bytes);

typedef struct subscription {
    relay_conn_t *connection;
    char *id;
    char *id_json; size_t id_json_len;            /* JSON-encoded id, with quotes */
    filter_t *filters;
    size_t filters_count;
    sub_entry_t *entries; size_t entries_count;   /* index entries */
    uint64_t gen;                                 /* last broadcast delivered */
    int64_t hist_seq;                             /* handoff: live events with seq <= this are in its history (0 = none) */
    /* Offloaded stored phase (relay_core_set_query_offload): while pending,
     * live matches are held here and sent after EOSE (seq <= the query's
     * snapshot dropped: already in its history). */
    struct held_ev { relay_body_t *body; int64_t seq; } *held;
    uint32_t n_held, cap_held;
    uint8_t pending, held_over;
    char *req; uint32_t req_len;                  /* ["REQ",id,filters...] as received: a live restart resubscribes with it */
    struct subscription *shard_prev, *shard_next; /* shard-wide list */
    struct subscription *conn_next;               /* per-connection list */
} subscription_t;


/* One unit of rate class c for this connection's peer IP. */
static bool ip_allow(relay_conn_t *connection, rl_class_t c) {
    /* key: the IPv4 address, or the IPv6 /64 */
    return !rl_enabled(c) || !connection->core_open || !connection->ip_len ||
           rl_allow(c, connection->ip, connection->ip_len == 4 ? 4 : 8);
}

/* Per-shard subscription index (strfry's ActiveMonitors, as a hash). Each
 * filter is filed under every value of its most selective exact-match field
 * (ids > authors > one single-letter tag's values > kinds) or on the
 * wildcard list. An event probes the buckets of its own id, pubkey, tag
 * values and kind plus the wildcard list. An entry stores its full key and
 * which value it was filed under, so a probe skips other keys sharing the
 * bucket with one compare, confirms its own value exactly, and evaluates
 * only the rest of the filter (a 500-author filter is not rescanned for the
 * author). The bucket array doubles when entries pass 2 per bucket. */
#define IDX_MIN_BUCKETS 1024
typedef struct {
    sub_entry_t **buckets;
    size_t mask;                       /* buckets - 1 */
    size_t n_entries;
    sub_entry_t *wild;
    uint64_t gen;
    size_t n_subs;
    /* Exactly-once history/live handoff (see handoff_*): broadcasts reach
     * this shard in storage seq order, done_seq = the highest seq
     * processed; pend = subs whose stored history already holds events
     * their pending broadcasts will repeat. */
    int64_t done_seq, pend_max;
    subscription_t **pend; size_t n_pend, cap_pend;
} shard_index_t;

static subscription_t *shard_subs[RELAY_MAX_SHARDS];
static shard_index_t *shard_idx[RELAY_MAX_SHARDS];
static ng_atomic_size live_subs;   /* total indexed subscriptions across all shards */

bool relay_core_has_subs(void) {
    return ng_atomic_load_explicit(&live_subs, NG_MO_SEQ_CST) > 0;
}
static storage_context_t *storage_ctx;
static bool debug_logging;
static relay_publish_fn publisher;
static relay_admit_fn admission;
static relay_fetch_fn fetcher;
void relay_core_set_fetcher(relay_fetch_fn fn) { fetcher = fn; }

/* Miss tracking for the on-demand fetch: a REQ naming at most MISS_MAX ids
 * in all, or MISS_MAX authors for kinds 0 / 3 / 10002 only, records which
 * of them the stored rows covered (every row, delivered or withheld). */
#define MISS_MAX 64
static NG_THREAD_LOCAL bool miss_on;
static NG_THREAD_LOCAL char miss_seen_id[MISS_MAX][65], miss_seen_pk[MISS_MAX][65];
static NG_THREAD_LOCAL int miss_nid, miss_npk;
static void miss_note(const event_t *ev) {
    if (miss_nid < MISS_MAX) memcpy(miss_seen_id[miss_nid++], ev->id, 65);
    if (miss_npk < MISS_MAX) memcpy(miss_seen_pk[miss_npk++], ev->pubkey, 65);
}
static bool seen_in(char (*v)[65], int n, const char *hex) {
    for (int i = 0; i < n; i++) if (!memcmp(v[i], hex, 64)) return true;
    return false;
}
static bool profile_kinds(const filter_t *f) {
    if (!f->kinds_count) return false;
    for (size_t k = 0; k < f->kinds_count; k++)
        if (f->kinds[k] != 0 && f->kinds[k] != 3 && f->kinds[k] != 10002) return false;
    return true;
}
/* Which filters are candidates (before the query). */
static bool miss_candidate(const filter_t *filters, size_t count) {
    size_t ni = 0, na = 0;
    for (size_t i = 0; i < count; i++) {
        const filter_t *f = &filters[i];
        if (f->limit_set && f->limit == 0) continue;
        ni += f->ids_count;
        if (!f->ids_count && f->authors_count && profile_kinds(f) && !f->tags_count && !f->search && !f->since && !f->until)
            na += f->authors_count;
    }
    return (ni || na) && ni <= MISS_MAX && na <= MISS_MAX;
}
/* After the query: hand the missed ones to the fetcher. */
static bool miss_fetch(const filter_t *filters, size_t count) {
    static NG_THREAD_LOCAL char ids[MISS_MAX][65], aut[MISS_MAX][65];
    int ni = 0, na = 0;
    for (size_t i = 0; i < count; i++) {
        const filter_t *f = &filters[i];
        if (f->limit_set && f->limit == 0) continue;
        for (size_t j = 0; j < f->ids_count && ni < MISS_MAX; j++)
            if (strlen(f->ids[j]) == 64 && !seen_in(miss_seen_id, miss_nid, f->ids[j]) && !seen_in(ids, ni, f->ids[j]))
                memcpy(ids[ni++], f->ids[j], 65);
        if (!f->ids_count && f->authors_count && profile_kinds(f) && !f->tags_count && !f->search && !f->since && !f->until)
            for (size_t j = 0; j < f->authors_count && na < MISS_MAX; j++)
                if (strlen(f->authors[j]) == 64 && !seen_in(miss_seen_pk, miss_npk, f->authors[j]) && !seen_in(aut, na, f->authors[j]))
                    memcpy(aut[na++], f->authors[j], 65);
    }
    return (ni || na) && fetcher((const char (*)[65]) ids, ni, (const char (*)[65]) aut, na);
}

/* Per-thread query context for the storage streaming callback. */
static NG_THREAD_LOCAL relay_conn_t *query_connection;
static NG_THREAD_LOCAL size_t query_bytes;
static NG_THREAD_LOCAL bool query_bytes_dropped;   /* NIP-67: budget cut the reply */
static NG_THREAD_LOCAL bool query_render_failed;   /* a stored row could not be rendered */
static NG_THREAD_LOCAL bool query_withheld;        /* a plugin withheld a matching row (can_deliver) */
static size_t query_bytes_max;    /* 0 = unlimited */
/* Response cache capture (leader of a cacheable query): the delivered
 * bodies, or cap_ok = false when the reply cannot be cached. */
static NG_THREAD_LOCAL bool cap_on, cap_ok;
static NG_THREAD_LOCAL relay_body_t **cap_v;
static NG_THREAD_LOCAL size_t cap_n, cap_cap, cap_prefix;
void relay_core_set_query_bytes_max(size_t n) { query_bytes_max = n; }

void relay_core_set_debug(bool enabled) { debug_logging = enabled; }
storage_context_t *relay_core_storage(void) { return storage_ctx; }
void relay_core_set_publisher(relay_publish_fn fn) { publisher = fn; }
static relay_job_runner_fn job_runner;
static void (*ip_sweep)(void);
void relay_core_set_job_runner(relay_job_runner_fn fn) { job_runner = fn; }
bool relay_core_submit_job(relay_job_fn fn, relay_job_done_fn done, void *arg) { return job_runner && job_runner(fn, done, arg); }
void relay_core_set_ip_sweep(void (*fn)(void)) { ip_sweep = fn; }
void relay_core_sweep_ips(void) { if (ip_sweep) ip_sweep(); }
void relay_core_set_admission(relay_admit_fn fn) { admission = fn; }

static void log_message(relay_conn_t *connection, const char *fmt, ...) {
    va_list args;
    if (!debug_logging) return;
    time_t now = time(NULL);
    struct tm tmv;
    char stamp[32];
    if (localtime_r(&now, &tmv) && strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tmv))
        fprintf(stdout, "[%s] ", stamp);
    if (connection) fprintf(stdout, "peer=%s ", relay_conn_peer(connection));
    va_start(args, fmt);
    vfprintf(stdout, fmt, args);
    va_end(args);
    fputc('\n', stdout);
    fflush(stdout);
}



/* ------------------------------------------------------------ index ---- */
static uint64_t key_hash(char type, const char *s, size_t n) {
    uint64_t h = 1469598103934665603ull ^ (uint64_t) (unsigned char) type;
    h *= 1099511628211ull;
    for (size_t i = 0; i < n; i++) { h ^= (unsigned char) s[i]; h *= 1099511628211ull; }
    return h ^ (h >> 29);
}
static uint64_t kind_hash(int kind) { char b[16]; int n = snprintf(b, sizeof(b), "%d", kind); return key_hash('k', b, (size_t) n); }

static shard_index_t *index_of(int shard) {
    if (!shard_idx[shard]) {
        shard_index_t *ix = (shard_index_t *) calloc(1, sizeof(shard_index_t));
        if (!ix) return NULL;
        ix->buckets = (sub_entry_t **) calloc(IDX_MIN_BUCKETS, sizeof(sub_entry_t *));
        if (!ix->buckets) { free(ix); return NULL; }
        ix->mask = IDX_MIN_BUCKETS - 1;
        shard_idx[shard] = ix;
    }
    return shard_idx[shard];
}

static void entry_link(sub_entry_t **head, sub_entry_t *e) {
    e->next = *head; e->pprev = head;
    if (*head) (*head)->pprev = &e->next;
    *head = e;
}
static void entry_unlink(sub_entry_t *e) {
    if (!e->pprev) return;
    *e->pprev = e->next;
    if (e->next) e->next->pprev = e->pprev;
    e->next = NULL; e->pprev = NULL;
}

/* Double the bucket array until it holds `need` entries at <= 2 per bucket
 * (relinks every entry; their pprev point into the new array). On OOM the
 * index keeps its size: longer chains, still correct. */
static void index_grow(shard_index_t *ix, size_t need) {
    size_t nb = ix->mask + 1;
    while (need > nb * 2 && nb < ((size_t) 1 << 30)) nb *= 2;
    if (nb == ix->mask + 1) return;
    sub_entry_t **nbk = (sub_entry_t **) calloc(nb, sizeof(sub_entry_t *));
    if (!nbk) return;
    for (size_t i = 0; i <= ix->mask; i++) {
        sub_entry_t *e = ix->buckets[i];
        while (e) { sub_entry_t *n = e->next; entry_link(&nbk[e->key & (nb - 1)], e); e = n; }
    }
    free(ix->buckets);
    ix->buckets = nbk; ix->mask = nb - 1;
}

static bool all_len(char **v, size_t n, size_t want) {
    for (size_t i = 0; i < n; i++) if (strlen(v[i]) != want) return false;
    return n > 0;
}

/* Number of index keys a filter is stored under; the keys are written to
 * keys when it is not NULL. Every value of the chosen field is a key (a
 * filter must be found by any of its values), 0 = wildcard. */
static size_t filter_keys(const filter_t *f, uint64_t *keys, uint8_t *field, uint8_t *ti) {
    size_t n = 0;
    *field = IX_WILD; *ti = 0;
    if (f->ids_count && f->ids_count <= IX_VI_MAX && all_len(f->ids, f->ids_count, 64)) {
        *field = IX_ID;
        for (size_t i = 0; i < f->ids_count; i++, n++) if (keys) keys[n] = key_hash('i', f->ids[i], 64);
        return n;
    }
    if (f->authors_count && f->authors_count <= IX_VI_MAX && all_len(f->authors, f->authors_count, 64)) {
        *field = IX_AUTHOR;
        for (size_t i = 0; i < f->authors_count; i++, n++) if (keys) keys[n] = key_hash('a', f->authors[i], 64);
        return n;
    }
    for (size_t t = 0; t < f->tags_count && t <= UINT8_MAX; t++) {
        const tag_t *tg = &f->tags[t];
        if (tg->count < 2 || tg->count - 1 > IX_VI_MAX || strlen(tg->elements[0]) != 1) continue;
        *field = IX_TAG; *ti = (uint8_t) t;
        for (size_t v = 1; v < tg->count; v++, n++)
            if (keys) keys[n] = key_hash((char) (tg->elements[0][0] | 0x80), tg->elements[v], strlen(tg->elements[v]));
        return n;
    }
    if (f->kinds_count <= IX_VI_MAX) {
        if (f->kinds_count) *field = IX_KIND;
        for (size_t i = 0; i < f->kinds_count; i++, n++) if (keys) keys[n] = kind_hash(f->kinds[i]);
    }
    return n;
}

/* Index s under its filters' keys. false on OOM: s is then not indexed
 * (entries == NULL) and the caller must not keep it. */
static bool index_add(int shard, subscription_t *s) {
    shard_index_t *ix = index_of(shard);
    if (!ix) return false;
    size_t total = 0, most = 0;
    uint8_t field, ti;
    if (s->filters_count > ((size_t) 1 << IX_FI_BITS)) return false;   /* <= max_filters */
    for (size_t i = 0; i < s->filters_count; i++) {
        size_t nk = filter_keys(&s->filters[i], NULL, &field, &ti);
        if (nk > most) most = nk;
        if (!ng_size_add(total, nk ? nk : 1, &total)) return false;
    }
    uint64_t *keys = (uint64_t *) ng_malloc_array(most ? most : 1, sizeof(uint64_t));
    s->entries = keys ? (sub_entry_t *) calloc(total ? total : 1, sizeof(sub_entry_t)) : NULL;
    if (!s->entries) { free(keys); return false; }
    size_t e = 0, ne;
    if (ng_size_add(ix->n_entries, total, &ne)) index_grow(ix, ne);
    for (size_t i = 0; i < s->filters_count; i++) {
        size_t nk = filter_keys(&s->filters[i], keys, &field, &ti);
        if (!nk) {
            s->entries[e] = (sub_entry_t) { .sub = s, .fi = (unsigned) i & IX_FI_MASK, .field = IX_WILD };
            entry_link(&ix->wild, &s->entries[e]); e++;
            continue;
        }
        for (size_t k = 0; k < nk; k++) {
            s->entries[e] = (sub_entry_t) { .sub = s, .key = (uint32_t) keys[k], .vi = (unsigned) k & IX_VI_MASK, .fi = (unsigned) i & IX_FI_MASK,
                                            .field = field & 7u, .ti = ti };
            entry_link(&ix->buckets[keys[k] & ix->mask], &s->entries[e]);
            e++;
        }
    }
    free(keys);
    s->entries_count = e;
    ix->n_entries += e;
    ix->n_subs++;
    ng_atomic_fetch_add_explicit(&live_subs, 1, NG_MO_SEQ_CST);
    return true;
}

static void index_del(int shard, subscription_t *s) {
    if (!s->entries) return;                 /* never indexed */
    for (size_t i = 0; i < s->entries_count; i++) entry_unlink(&s->entries[i]);
    shard_index_t *ix = shard_idx[shard];
    if (ix) ix->n_entries = ix->n_entries >= s->entries_count ? ix->n_entries - s->entries_count : 0;
    free(s->entries); s->entries = NULL; s->entries_count = 0;
    if (ix && ix->n_subs) {
        ix->n_subs--;
        ng_atomic_fetch_sub_explicit(&live_subs, 1, NG_MO_SEQ_CST);
    }
}

/* ------------------------------------------------------- event tags ---- */
bool relay_tags_parse(const event_t *ev, relay_tags_t *out) {
    memset(out, 0, sizeof(*out));
    if (!ev->tags_json || !ev->tags_json[0]) return true;
    size_t tlen = ev->tags_json_len ? ev->tags_json_len : strlen(ev->tags_json);
    jstr_t tags = jl_str_n(ev->tags_json, tlen), k, tag;
    relay_tagpair_t stack_p[16];
    relay_tagpair_t *p = stack_p;
    size_t n_pairs = 0, cap = 16;
    char *store = NULL;
    size_t so = 0;
    size_t o = 0;
    while ((o = jl_next(tags, o, &k, &tag)) != 0) {
        jstr_t kk, n, v; size_t to = 0;
        if ((to = jl_next(tag, 0, &kk, &n)) == 0) continue;
        if (jl_next(tag, to, &kk, &v) == 0) { v.buf = NULL; v.len = 0; }
        if (!n.buf || n.len < 2 || n.buf[0] != '"') continue;
        const char *name; size_t nl;
        if (!memchr(n.buf + 1, '\\', n.len - 2)) {
            name = n.buf + 1; nl = n.len - 2;
        } else {
            if (!store) {
                store = (char *) malloc(tlen + 1);
                if (!store) goto oom;
            }
            if (!jl_unescape(n, store + so, &nl)) continue;
            name = store + so; so += nl;
        }
        const char *val = NULL; size_t vl = 0;
        if (v.buf && v.len >= 2 && v.buf[0] == '"') {
            if (!memchr(v.buf + 1, '\\', v.len - 2)) {
                val = v.buf + 1; vl = v.len - 2;
            } else {
                if (!store) {
                    store = (char *) malloc(tlen + 1);
                    if (!store) goto oom;
                }
                if (jl_unescape(v, store + so, &vl)) { val = store + so; so += vl; }
            }
        }
        if (n_pairs == cap) {
            size_t ncap = cap * 2;
            relay_tagpair_t *np = p == stack_p
                ? (relay_tagpair_t *) ng_malloc_array(ncap, sizeof(*np))
                : (relay_tagpair_t *) ng_realloc_array(p, ncap, sizeof(*np));
            if (!np) goto oom;
            if (p == stack_p) memcpy(np, stack_p, n_pairs * sizeof(*np));
            p = np; cap = ncap;
        }
        p[n_pairs].name = name; p[n_pairs].nlen = nl;
        p[n_pairs].val = val;   p[n_pairs].vlen = vl;
        n_pairs++;
    }
    if (!n_pairs) {
        if (p != stack_p) free(p);
        free(store);
        return true;
    }
    if (p == stack_p) {
        out->p = (relay_tagpair_t *) ng_malloc_array(n_pairs, sizeof(*out->p));
        if (!out->p) goto oom;
        memcpy(out->p, stack_p, n_pairs * sizeof(*out->p));
    } else {
        out->p = p;
    }
    out->n = n_pairs;
    out->store = store;
    return true;
oom:
    if (p != stack_p) free(p);
    free(store);
    memset(out, 0, sizeof(*out));
    return false;
}
void relay_tags_free(relay_tags_t *t) { free(t->p); free(t->store); memset(t, 0, sizeof(*t)); }

static bool tags_have(const relay_tags_t *t, const char *name, const char *value) {
    size_t nl = strlen(name), vl = strlen(value);
    for (size_t i = 0; i < t->n; i++)
        if (t->p[i].nlen == nl && t->p[i].val && t->p[i].vlen == vl &&
            memcmp(t->p[i].name, name, nl) == 0 && memcmp(t->p[i].val, value, vl) == 0) return true;
    return false;
}


/* ---- exactly-once history/live handoff ---------------------------------
 * A REQ is registered live first and then answered from ONE read snapshot
 * whose highest event seq is M (storage read_begin). An event with seq <= M
 * is in that history; if its broadcast has not reached this shard yet it
 * would be sent again as a live event. The shard thread runs the REQ
 * without interleaving broadcasts, so broadcasts with seq <= done_seq were
 * all processed before the sub existed, and only M > done_seq leaves
 * anything to suppress: the sub records hist_seq = M and deliver() drops
 * its live events with seq <= M. The first broadcast past the largest
 * pending hist_seq ends every window. With no pending sub the per-event
 * cost is one compare per broadcast. Events without a seq (ephemeral,
 * relay-generated: seq 0) are never suppressed. */
static void handoff_clear(shard_index_t *ix) {
    for (size_t i = 0; i < ix->n_pend; i++) ix->pend[i]->hist_seq = 0;
    ix->n_pend = 0; ix->pend_max = 0;
}

static void handoff_arm(int shard, subscription_t *s, int64_t snap) {
    shard_index_t *ix = shard_idx[shard];
    if (!ix || snap <= 0 || snap <= ix->done_seq) return;
    if (ix->n_pend == ix->cap_pend) {
        size_t nc = ix->cap_pend ? ix->cap_pend * 2 : 16;
        subscription_t **v = (subscription_t **) realloc(ix->pend, nc * sizeof(*v));
        if (!v) return;                          /* no window: at-least-once for this sub */
        ix->pend = v; ix->cap_pend = nc;
    }
    s->hist_seq = snap;
    ix->pend[ix->n_pend++] = s;
    if (snap > ix->pend_max) ix->pend_max = snap;
}

static void handoff_forget(int shard, subscription_t *s) {
    shard_index_t *ix = shard_idx[shard];
    if (!ix || !s->hist_seq) return;
    for (size_t i = 0; i < ix->n_pend; i++)
        if (ix->pend[i] == s) { ix->pend[i] = ix->pend[--ix->n_pend]; break; }
    s->hist_seq = 0;
    if (!ix->n_pend) ix->pend_max = 0;
}

static void subscription_free(subscription_t *s) {
    for (uint32_t i = 0; i < s->n_held; i++) relay_body_release(s->held[i].body);
    free(s->held);
    for (size_t i = 0; i < s->filters_count; i++) filter_release(&s->filters[i]);
    free(s->filters); free(s->id); free(s->id_json); free(s->entries); free(s->req); free(s);
}

static void shard_unlink(int shard, subscription_t *s) {
    handoff_forget(shard, s);
    index_del(shard, s);
    if (s->shard_prev) s->shard_prev->shard_next = s->shard_next;
    else shard_subs[shard] = s->shard_next;
    if (s->shard_next) s->shard_next->shard_prev = s->shard_prev;
}

/* Remove subscriptions of `connection` (all, or only `id`). */
static void remove_subscriptions(relay_conn_t *connection, const char *id) {
    if (!connection->core_open) return;
    subscription_t **link = (subscription_t **) &connection->subs;
    while (*link) {
        subscription_t *s = *link;
        if (!id || strcmp(s->id, id) == 0) {
            *link = s->conn_next;
            shard_unlink(connection->shard, s);
            subscription_free(s);
        } else link = &s->conn_next;
    }
}

/* live: also apply the NIP-50 search terms. Stored rows skip them: the
 * FTS5 index already selected the row (and folds more than ASCII), and a
 * row matched by one filter's SQL is delivered whatever the others say. */
static bool matches_filter_skip(const filter_t *filter, const event_t *event, const relay_tags_t *tags,
                                bool live, int skip, size_t skip_tag) {
    if (filter->since && event->created_at < filter->since) return false;
    if (filter->until && event->created_at > filter->until) return false;
    if (filter->kinds_count && skip != IX_KIND) {
        bool matched = false;
        for (size_t i = 0; i < filter->kinds_count && !matched; i++) if (event->kind == filter->kinds[i]) matched = true;
        if (!matched) return false;
    }
    if (filter->ids_count && skip != IX_ID) {
        bool matched = false;
        for (size_t i = 0; i < filter->ids_count && !matched; i++) if (strncmp(event->id, filter->ids[i], strlen(filter->ids[i])) == 0) matched = true;
        if (!matched) return false;
    }
    if (filter->authors_count && skip != IX_AUTHOR) {
        bool matched = false;
        for (size_t i = 0; i < filter->authors_count && !matched; i++) if (strncmp(event->pubkey, filter->authors[i], strlen(filter->authors[i])) == 0) matched = true;
        if (!matched) return false;
    }
    for (size_t i = 0; i < filter->tags_count; i++) {
        if (skip == IX_TAG && i == skip_tag) continue;
        bool matched = false;
        tag_t *tag = &filter->tags[i];
        for (size_t j = 1; j < tag->count && !matched; j++) {
            if (tags ? tags_have(tags, tag->elements[0], tag->elements[j])
                     : event_has_tag(event, tag->elements[0], tag->elements[j])) matched = true;
        }
        if (!matched) return false;
    }
    if (live && filter->search &&
        !ng_search_match(filter->search, event->kind, event->content, event->content_len)) return false;
    return true;
}
static bool matches_filter(const filter_t *filter, const event_t *event, const relay_tags_t *tags, bool live) {
    return matches_filter_skip(filter, event, tags, live, IX_WILD, 0);
}

bool relay_core_filter_match(const filter_t *filter, const event_t *event) {
    return matches_filter(filter, event, NULL, true);
}

static bool plugins_accept_publish(relay_conn_t *connection, const event_t *event,
                                   char *reason, size_t reason_size) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->accept_publish && !plugin->accept_publish(connection, event, reason, reason_size, plugin->ctx)) {
            if (!reason[0]) snprintf(reason, reason_size, "invalid: event not accepted");
            return false;
        }
    }
    return true;
}

static bool plugins_accept_query(relay_conn_t *connection, filter_t *filters, size_t count,
                                 bool is_count, char *reason, size_t reason_size) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->accept_query &&
            !plugin->accept_query(connection, filters, count, is_count, reason, reason_size, plugin->ctx)) {
            if (!reason[0]) snprintf(reason, reason_size, "restricted: query not allowed");
            return false;
        }
    }
    return true;
}

static int plugins_count_hll_offset(const filter_t *filters, size_t count) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next)
        if (plugin->count_hll_offset) return plugin->count_hll_offset(filters, count, plugin->ctx);
    return -1;
}

static bool plugins_can_deliver(const event_t *event, relay_conn_t *connection) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->can_deliver && !plugin->can_deliver(event, connection, plugin->ctx)) return false;
    }
    return true;
}

static bool plugins_cache_unsafe(const event_t *event) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next)
        if (plugin->cache_unsafe && plugin->cache_unsafe(event, plugin->ctx)) return true;
    return false;
}

static bool plugins_personalized(relay_conn_t *connection) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next)
        if (plugin->personalized && plugin->personalized(connection, plugin->ctx)) return true;
    return false;
}

relay_bcast_t *relay_bcast_new_raw(event_t *ev) {
    relay_bcast_t *b = (relay_bcast_t *) calloc(1, sizeof(*b));
    if (!b) { event_release(ev); return NULL; }   /* ev is consumed either way */
    b->ev = *ev;                       /* ownership of tags/content moves */
    return b;
}

bool relay_bcast_prepare(relay_bcast_t *b) {
    if (!b) return false;
    if (b->body) return true;
    json_builder_t *body = json_builder_scratch(JSON_SCRATCH_BCAST);
    json_serialize_event(&b->ev, body);
    const char *j = json_builder_finish(body);    /* "[{...}]", NULL on OOM / cap */
    size_t jl = j ? json_builder_length(body) : 0;
    b->body = jl >= 2 ? relay_body_new(j + 1, jl - 2) : NULL;
    bool tags_ok = b->body && relay_tags_parse(&b->ev, &b->tags);
    if (!tags_ok) {
        relay_body_release(b->body); b->body = NULL;
        relay_tags_free(&b->tags);
        return false;
    }
    return true;
}

relay_bcast_t *relay_bcast_new(event_t *ev) {
    relay_bcast_t *b = relay_bcast_new_raw(ev);
    if (!b) return NULL;
    if (relay_core_has_subs() && !relay_bcast_prepare(b)) {
        relay_bcast_free(b);
        return NULL;
    }
    return b;
}

void relay_bcast_free(relay_bcast_t *b) {
    if (!b) return;
    relay_body_release(b->body);
    relay_tags_free(&b->tags);
    event_release(&b->ev);
    free(b);
}

#define HELD_MAX 4096                   /* live matches held per pending subscription */
static uint32_t held_max = HELD_MAX;    /* NG_TEST_HELD_MAX lowers it for tests */
static void deliver(shard_index_t *ix, subscription_t *s, const relay_bcast_t *b) {
    s->gen = ix->gen;                           /* at most once per subscription */
    if (ix->n_pend && s->hist_seq && b->seq && b->seq <= s->hist_seq) return;   /* already in its history */
    if (!plugins_can_deliver(&b->ev, s->connection)) return;
    if (s->pending) {                           /* stored phase still running: after its EOSE */
        if (s->held_over) return;
        if (s->n_held == s->cap_held) {
            uint32_t nc = s->cap_held ? s->cap_held * 2 : 8;
            if (nc > held_max && s->cap_held < held_max) nc = held_max;
            struct held_ev *v = nc <= held_max ? (struct held_ev *) realloc(s->held, nc * sizeof(*v)) : NULL;
            if (!v) { s->held_over = 1; return; }
            s->held = v; s->cap_held = nc;
        }
        relay_body_retain(b->body, 1);
        s->held[s->n_held].body = b->body; s->held[s->n_held++].seq = b->seq;
        return;
    }
    relay_conn_send_event(s->connection, s->id_json, s->id_json_len, b->body);
}

/* Entries filed under `key` for `field`: confirm the filed value exactly
 * (val/vlen: the event's id, pubkey or tag value; kind for IX_KIND), then
 * check the rest of the filter. */
static void probe(shard_index_t *ix, uint64_t key, int field, const char *val, size_t vlen, char tname,
                  const relay_bcast_t *b) {
    for (sub_entry_t *e = ix->buckets[key & ix->mask]; e; e = e->next) {
        if (e->key != (uint32_t) key || (int) e->field != field) continue;
        subscription_t *s = e->sub;
        if (s->gen == ix->gen) continue;
        const filter_t *f = &s->filters[e->fi];
        switch (field) {
        case IX_ID: if (memcmp(f->ids[e->vi], val, 64) != 0) continue; break;
        case IX_AUTHOR: if (memcmp(f->authors[e->vi], val, 64) != 0) continue; break;
        case IX_TAG: {
            const tag_t *tg = &f->tags[e->ti];
            const char *fv = tg->elements[e->vi + 1];
            if (tg->elements[0][0] != tname || strlen(fv) != vlen || memcmp(fv, val, vlen) != 0) continue;
            break;
        }
        case IX_KIND: if (f->kinds[e->vi] != b->ev.kind) continue; break;
        default: continue;
        }
        if (!matches_filter_skip(f, &b->ev, &b->tags, true, field, e->ti)) continue;
        deliver(ix, s, b);
    }
}

/* Match one event against the subscriptions of `shard` (owner thread only). */
void relay_core_broadcast_shard(int shard, const relay_bcast_t *b) {
    shard_index_t *ix = shard_idx[shard];
    if (ix && b->seq) {
        if (b->seq > ix->done_seq) ix->done_seq = b->seq;
        if (ix->n_pend && b->seq > ix->pend_max) handoff_clear(ix);
    }
    if (!ix || !ix->n_subs) return;
    ix->gen++;
    const event_t *ev = &b->ev;
    if (strlen(ev->id) == 64) probe(ix, key_hash('i', ev->id, 64), IX_ID, ev->id, 64, 0, b);
    if (strlen(ev->pubkey) == 64) probe(ix, key_hash('a', ev->pubkey, 64), IX_AUTHOR, ev->pubkey, 64, 0, b);
    for (size_t i = 0; i < b->tags.n; i++) {
        const relay_tagpair_t *t = &b->tags.p[i];
        if (t->nlen != 1 || !t->val) continue;
        probe(ix, key_hash((char) (t->name[0] | 0x80), t->val, t->vlen), IX_TAG, t->val, t->vlen, t->name[0], b);
    }
    probe(ix, kind_hash(ev->kind), IX_KIND, NULL, 0, 0, b);
    for (sub_entry_t *e = ix->wild; e; e = e->next) {
        subscription_t *s = e->sub;
        if (s->gen == ix->gen || !matches_filter(&s->filters[e->fi], ev, &b->tags, true)) continue;
        deliver(ix, s, b);
    }
}

static void capture(const char *json, size_t n, const event_t *event) {
    /* json = ["EVENT",<sub>,{...}]: the body is {...} */
    if (plugins_cache_unsafe(event) || n < cap_prefix + 2) { cap_ok = false; return; }
    if (cap_n == cap_cap) {
        size_t nc = cap_cap ? cap_cap * 2 : 16;
        relay_body_t **v = (relay_body_t **) realloc(cap_v, nc * sizeof(*v));
        if (!v) { cap_ok = false; return; }
        cap_v = v; cap_cap = nc;
    }
    relay_body_t *b = relay_body_new(json + cap_prefix, n - cap_prefix - 1);
    if (!b) { cap_ok = false; return; }
    cap_v[cap_n++] = b;
}

static void capture_drop(void) {
    for (size_t i = 0; i < cap_n; i++) relay_body_release(cap_v[i]);
    free(cap_v);
    cap_v = NULL; cap_n = cap_cap = 0; cap_on = false;
}

static void query_sender(const char *json, const event_t *event) {
    if (!query_connection || !event) return;
    if (miss_on) miss_note(event);
    if (!json) { query_render_failed = true; return; }   /* storage could not render the row */
    /* Storage returns only rows that match the filters exactly (SQL plus
     * the exact tag JSON recheck in both tag_index modes): no second match. */
    if (!plugins_can_deliver(event, query_connection)) {
        query_withheld = true;
        if (cap_on) cap_ok = false;      /* withheld (group state, expiry...): not cached */
    } else {
        size_t n = strlen(json);
        /* Byte budget per stored-event reply: a REQ may not queue more than
         * the connection's output budget allows in one burst; the rest is
         * dropped and the reply still ends with EOSE (clients paginate). */
        if (query_bytes_max && query_bytes + n > query_bytes_max) { query_bytes_dropped = true; return; }
        query_bytes += n;
        relay_conn_send(query_connection, json, n);
        if (cap_on && cap_ok) capture(json, n, event);
    }
}

/* Stored-event phase of a REQ/COUNT. false when the query was refused or
 * failed: CLOSED (with the NIP-01 reason) was sent instead of EOSE/COUNT
 * and the caller must drop the subscription. */
/* highest event seq the stored phase of the last REQ covered (0 = unknown) */
static NG_THREAD_LOCAL int64_t query_snap_seq;
/* Test hook (NG_TEST_QUERY_SLEEP_MS, read at init): REQs whose id starts
 * with "ngtest-slow" sleep half before and half inside their read snapshot,
 * so the tests can race live events, deletes and later messages with a
 * stored phase deterministically (tests/test_query_offload.py). */
static int test_sleep_ms;
static void sleep_ms(int ms) { struct timespec ts = { ms / 1000, (long) (ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }

/* One REQ / COUNT's stored phase and its results (see query_run). */
struct relay_query {
    relay_conn_t *conn;
    const char *sub;
    filter_t *filters; size_t count;
    bool do_count;
    subscription_t *s;                 /* REQ: the pending subscription (owns filters) */
    ng_status_t st;
    int total_count;
    bool more, have_hll, fetching, withheld, bytes_dropped, render_failed;
    int64_t snap_seq;
    uint8_t hll[256];
};

static void query_run(relay_query_t *rq) {
    relay_conn_t *connection = rq->conn;
    const char *sub = rq->sub;
    filter_t *filters = rq->filters;
    size_t count = rq->count;
    bool do_count = rq->do_count;
    query_snap_seq = 0;
    int total_count = 0;
    bool more = false;
    query_connection = connection;
    query_bytes = 0;
    query_bytes_dropped = false;
    query_render_failed = false;
    query_withheld = false;
    uint8_t *hll = rq->hll;
    bool have_hll = false;
    int hll_offset = do_count && storage_ctx->count_hll ? plugins_count_hll_offset(filters, count) : -1;
    bool use_hll = hll_offset >= 0 && count == 1;
    bool fetching = false;
    ng_status_t st = NG_OK;

    /* Response cache: anonymous viewers only (see qcache.h). The
     * generation is read before the query runs. */
    qc_entry_t *qe = NULL;
    qc_result_t qr = QC_BYPASS;
    char sub_json[2 * 1024 + 8];
    size_t sub_len = 0;
    if (qcache_enabled() && !plugins_personalized(connection)) {
        size_t klen = 0;
        char *key = qcache_key(filters, count, do_count ? (use_hll ? 'H' : 'C') : 'R', use_hll ? hll_offset : -1, &klen);
        if (key && !do_count) {
            json_builder_t jb; json_builder_start(&jb); json_builder_append_string(&jb, sub);
            const char *j = json_builder_finish(&jb);        /* ["<escaped>"] */
            size_t jl = j ? json_builder_length(&jb) : 0;
            if (jl >= 2 && jl - 2 < sizeof sub_json) { memcpy(sub_json, j + 1, jl - 2); sub_len = jl - 2; }
            json_builder_free(&jb);
            if (!sub_len) { free(key); key = NULL; }
        }
        if (key) {
            int kinds[64];
            size_t nk = 0;
            bool all = false;
            for (size_t i = 0; i < count && !all; i++) {
                if (!filters[i].kinds_count || nk + filters[i].kinds_count > 64) { all = true; break; }
                memcpy(kinds + nk, filters[i].kinds, filters[i].kinds_count * sizeof(int));
                nk += filters[i].kinds_count;
            }
            qr = qcache_get(key, klen, all || !nk ? storage_change_gen(NULL, 0) : storage_change_gen(kinds, nk), &qe);
            free(key);
        }
    }
    if (qr == QC_HIT) {
        for (size_t i = 0; i < qe->n; i++) {
            size_t n = qe->bodies[i]->len + sub_len + 11;
            if (query_bytes_max && query_bytes + n > query_bytes_max) { query_bytes_dropped = true; break; }
            query_bytes += n;
            relay_conn_send_event(connection, sub_json, sub_len, qe->bodies[i]);
        }
        more = qe->more;
        query_snap_seq = qe->seq;
        total_count = qe->count;
        if (qe->have_hll) { memcpy(hll, qe->hll, 256); have_hll = true; }
        /* the outbox batches body references: take them before our entry
         * reference goes (an evicted / stale entry frees its bodies here;
         * a later deferred retain would revive freed memory and frame
         * another body's bytes with this one's length) */
        relay_conn_commit_bodies();
        qcache_release(qe);
        qe = NULL;
    } else {
        if (qr == QC_LEAD) { cap_on = true; cap_ok = true; cap_n = 0; cap_prefix = 9 + sub_len + 1; }
        miss_on = fetcher && !do_count && miss_candidate(filters, count);
        miss_nid = miss_npk = 0;
        if (use_hll) {
            st = storage_ctx->count_hll(&filters[0], hll_offset, &total_count, hll);
            have_hll = st == NG_OK;
        } else {
            /* a REQ reads one snapshot (all filters) and learns its highest seq */
            int64_t snap = 0;
            bool slow = test_sleep_ms > 0 && strncmp(sub, "ngtest-slow", 11) == 0;
            if (slow) sleep_ms(test_sleep_ms / 2);           /* test: registered, before the snapshot */
            bool rd = !do_count && storage_ctx->read_begin && storage_ctx->read_end && storage_ctx->read_begin(&snap);
            if (slow) sleep_ms(test_sleep_ms - test_sleep_ms / 2);   /* test: inside the snapshot */
            st = storage_ctx->send_records(query_sender, sub, filters, count, do_count, &total_count, &more);
            if (rd) { storage_ctx->read_end(); query_snap_seq = snap; }
        }
        if (miss_on) {
            miss_on = false;
            /* the fetched events reach this subscription live; until then
             * the stored phase is not known complete (no "finish"), and
             * the reply is not cached */
            if (st == NG_OK && miss_fetch(filters, count)) { fetching = true; cap_ok = false; }
        }
        if (qr == QC_COLD) qcache_cold_done(query_bytes);
        if (qr == QC_LEAD) {
            if (st == NG_OK && cap_ok && !query_bytes_dropped && !query_render_failed) {
                relay_body_t **v = cap_v;
                size_t n = cap_n;
                cap_v = NULL; cap_n = cap_cap = 0; cap_on = false;
                qcache_fill(qe, v, n, more, total_count, have_hll ? hll : NULL, query_snap_seq);
            } else {
                capture_drop();
                qcache_abandon(qe);
            }
            qe = NULL;
        }
    }
    query_connection = NULL;
    rq->st = st; rq->total_count = total_count; rq->more = more; rq->have_hll = have_hll;
    rq->fetching = fetching; rq->snap_seq = query_snap_seq; rq->withheld = query_withheld;
    rq->bytes_dropped = query_bytes_dropped; rq->render_failed = query_render_failed;
}

/* The reply after the stored phase (the connection's shard thread): CLOSED
 * on failure, else COUNT or EOSE with the NIP-67 hints. false = CLOSED was
 * sent (the caller drops the subscription). */
static bool query_finish(relay_query_t *rq) {
    relay_conn_t *connection = rq->conn;
    const char *sub = rq->sub;
    filter_t *filters = rq->filters;
    size_t count = rq->count;
    bool do_count = rq->do_count;
    ng_status_t st = rq->st;
    int total_count = rq->total_count;
    bool more = rq->more, have_hll = rq->have_hll, fetching = rq->fetching;
    const uint8_t *hll = rq->hll;
    if (st != NG_OK) {
        nip_plugin_send_status(connection, "CLOSED", sub, false,
            st == NG_E_TOOBIG ? "error: query too complex (see NIP-11 limitation)"
          : st == NG_E_NOMEM ? "error: server unavailable (out of memory)"
                             : "error: query failed");
        return false;
    }

    char *response = NULL;
    if (do_count) {
        for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
            if (plugin->build_count) { response = plugin->build_count(sub, (unsigned long) total_count, have_hll ? hll : NULL, plugin->ctx); break; }
        }
        if (!response) {
            json_builder_t builder;
            json_builder_start(&builder);
            json_builder_append_string(&builder, "COUNT");
            json_builder_append_string(&builder, sub);
            json_builder_start_object(&builder);
            json_builder_object_key_number(&builder, "count", (long long) total_count);
            json_builder_end_object(&builder);
            const char *j = json_builder_finish(&builder);
            response = j ? string_dup(j) : NULL;
            json_builder_free(&builder);
        }
    } else {
        /* NIP-67 completeness hints. "auth": a plugin sent an AUTH
         * challenge (before this EOSE) behind which more may be readable.
         * "more": a filter hit its effective limit (storage saw a row past
         * it) or the reply byte budget dropped rows. "finish": neither, and
         * no filter asked for limit 0 (live only). */
        bool auth = false;
        for (nip_plugin_t *plugin = rq->withheld ? nip_plugins() : NULL; plugin; plugin = plugin->next)
            if (plugin->eose_auth_hint && plugin->eose_auth_hint(connection, filters, count, plugin->ctx)) { auth = true; break; }
        bool live_only = false;
        for (size_t i = 0; i < count; i++) if (filters[i].limit_set && filters[i].limit == 0) live_only = true;
        more = more || rq->bytes_dropped;
        {
            json_builder_t builder;
            json_builder_start(&builder);
            json_builder_append_string(&builder, "EOSE");
            json_builder_append_string(&builder, sub);  /* NIP-01: ["EOSE",<sub_id>] */
            json_builder_start_array(&builder);
            if (auth) json_builder_append_string(&builder, "auth");
            if (more) json_builder_append_string(&builder, "more");
            else if (!live_only && !rq->render_failed && !fetching) json_builder_append_string(&builder, "finish");
            json_builder_end_array(&builder);
            const char *j = json_builder_finish(&builder);
            response = j ? string_dup(j) : NULL;
            json_builder_free(&builder);
        }
    }
    if (rq->render_failed)
        nip_plugin_send_json(connection, "[\"NOTICE\",\"error: some stored events could not be sent (out of memory)\"]");
    if (response) {
        nip_plugin_send_json(connection, response);
        free(response);
    } else {
        nip_plugin_send_json(connection, "[\"NOTICE\",\"error: could not build query response (out of memory)\"]");
    }
    return true;
}

static void release_filters(filter_t *filters, size_t n);

static NG_THREAD_LOCAL relay_conn_t *scan_conn;
static NG_THREAD_LOCAL relay_scan_fn scan_cb;
static NG_THREAD_LOCAL void *scan_arg;

static void scan_sender(const char *json, const event_t *event) {
    (void) json;
    if (event && plugins_can_deliver(event, scan_conn)) scan_cb(event, scan_arg);
}

const char *relay_core_scan(relay_conn_t *connection, const char *filter_json, size_t cap,
                            relay_scan_fn cb, void *arg) {
    static NG_THREAD_LOCAL char reason[256];
    if (!storage_ctx || !storage_ctx->scan_records) return "error: sync is not available";
    if (!ip_allow(connection, RL_REQ_IP)) return "rate-limited: too many requests from your IP, slow down";
    filter_t filter;
    memset(&filter, 0, sizeof filter);
    const char *why = NULL;
    if (!json_parse_filter_why(filter_json, &filter, &why)) return why ? why : "invalid: bad filter";   /* released by the parser */
    if (filter.search) { filter_release(&filter); return "blocked: search filters cannot be synced"; }
    if (admission && !admission(connection, RELAY_ADMIT_REQ, &why)) { filter_release(&filter); return why; }
    reason[0] = '\0';
    if (!plugins_accept_query(connection, &filter, 1, false, reason, sizeof reason)) { filter_release(&filter); return reason; }
    scan_conn = connection; scan_cb = cb; scan_arg = arg;
    bool over = false;
    ng_status_t st = storage_ctx->scan_records(&filter, cap, scan_sender, &over);
    scan_conn = NULL; scan_cb = NULL; scan_arg = NULL;
    filter_release(&filter);
    if (st == NG_E_TOOBIG) return "blocked: filter too complex (see NIP-11 limitation)";
    if (st != NG_OK) return "error: query failed";
    if (over) return "blocked: too many records";
    return NULL;
}

/* Parse a REQ/COUNT's filters. Accepted layouts:
 *   ["REQ"/"COUNT", id, {filter1}, {filter2}, ...]   (standard)
 *   ["REQ"/"COUNT", id, [{filter1}, {filter2}]]      (wrapped array)
 * NULL on success (*out owns *out_count >= 1 filters), else the NIP-01
 * reason for CLOSED: one bad filter or a breached complexity limit rejects
 * the whole request (never a silently narrowed subscription). */
static const char *collect_filters(json_value_t *values, size_t count, filter_t **out, size_t *out_count) {
    json_value_t inner[MAX_JSON_ARRAY_ELEMENTS] = {{0}};
    size_t inner_count = 0;
    json_value_t *list = values + 2;
    size_t n = count > 2 ? count - 2 : 0;
    if (count == 3 && values[2].type == JSON_TYPE_ARRAY) {
        inner_count = json_array_parse(values[2].value.string_val, inner, MAX_JSON_ARRAY_ELEMENTS);
        list = inner; n = inner_count;
    }
    const char *why = NULL;
    filter_t *filters = NULL;
    size_t got = 0, authors = 0;
    if (n == 0) why = "invalid: no filters";
    else if (n > (size_t) ng_lim()->max_filters) why = "error: too many filters (see NIP-11 limitation)";
    else if (!(filters = (filter_t *) calloc(n, sizeof(*filters)))) why = "error: server unavailable";
    for (size_t i = 0; !why && i < n; i++) {
        if (list[i].type != JSON_TYPE_OBJECT) { why = "invalid: filters must be objects"; break; }
        if (!json_parse_filter_why(list[i].value.string_val, &filters[got], &why)) break;
        if (!ng_lim()->search && filters[got].search) {
            why = "unsupported: search (NIP-50) is disabled on this relay";
            got++;
            break;
        }
        authors += filters[got++].authors_count;
        if (authors > (size_t) ng_lim()->max_req_authors) why = "error: too many authors in one request (see NIP-11 limitation)";
    }
    if (inner_count) json_array_free(inner, inner_count);
    if (why) { if (filters) release_filters(filters, got); return why; }
    *out = filters; *out_count = got;
    return NULL;
}

static void release_filters(filter_t *filters, size_t n) {
    for (size_t i = 0; i < n; i++) filter_release(&filters[i]);
    free(filters);
}

/* ["REQ",<id_json>,<values[2..count) as JSON text>] (malloc'd, NUL-terminated). */
static char *req_text(const char *id_json, size_t id_len, const json_value_t *values, size_t count, uint32_t *out_len) {
    size_t n = 8 + id_len;
    for (size_t i = 2; i < count; i++) {
        if (values[i].type != JSON_TYPE_OBJECT && values[i].type != JSON_TYPE_ARRAY) return NULL;
        n += strlen(values[i].value.string_val) + 1;
    }
    if (n > UINT32_MAX) return NULL;
    char *t = (char *) malloc(n + 1);
    if (!t) return NULL;
    size_t at = 0;
    memcpy(t, "[\"REQ\",", 7); at = 7;
    memcpy(t + at, id_json, id_len); at += id_len;
    for (size_t i = 2; i < count; i++) {
        size_t l = strlen(values[i].value.string_val);
        t[at++] = ',';
        memcpy(t + at, values[i].value.string_val, l); at += l;
    }
    t[at++] = ']'; t[at] = '\0';
    *out_len = (uint32_t) at;
    return t;
}

/* restore: a subscription of a connection carried over a live restart
 * (relay_core_on_restore): its stored phase and EOSE were already sent, so
 * it is only registered for live events; the rate limit and admission do
 * not apply (the policy checks of the running config still do). */
static void query_start(relay_query_t *rq);
static ng_atomic_ullong ctr_req, ctr_count;
static void handle_req(relay_conn_t *connection, json_value_t *values, size_t count, bool do_count, bool restore) {
    if (!restore) ng_atomic_fetch_add_explicit(do_count ? &ctr_count : &ctr_req, 1, NG_MO_RELAXED);
    const char *sub = json_array_get_string(values, count, 1);
    filter_t *filters = NULL;
    size_t filter_count = 0;
    if (!sub || !*sub || strlen(sub) > (size_t) ng_lim()->max_subid_length) {
        nip_plugin_send_status(connection, "CLOSED", sub, false, "invalid: subscription id must be 1 to max_subid_length characters"); return;
    }
    if (!restore && !ip_allow(connection, RL_REQ_IP)) {
        nip_plugin_send_status(connection, "CLOSED", sub, false, "rate-limited: too many requests from your IP, slow down");
        return;
    }
    const char *bad = count < 3 ? "invalid: no filters" : collect_filters(values, count, &filters, &filter_count);
    if (bad) { nip_plugin_send_status(connection, "CLOSED", sub, false, bad); return; }
    const char *why = NULL;
    if (!restore && admission && !admission(connection, RELAY_ADMIT_REQ, &why)) {
        release_filters(filters, filter_count);
        nip_plugin_send_status(connection, "CLOSED", sub, false, why); return;
    }
    char reason[256] = {0};
    if (!plugins_accept_query(connection, filters, filter_count, do_count, reason, sizeof(reason))) {
        release_filters(filters, filter_count);
        nip_plugin_send_status(connection, "CLOSED", sub, false, reason); return;
    }
    if (do_count) {
        relay_query_t *rq = (relay_query_t *) calloc(1, sizeof(*rq));
        char *sub_copy = rq ? string_dup(sub) : NULL;
        if (!sub_copy) {
            free(rq); release_filters(filters, filter_count);
            nip_plugin_send_status(connection, "CLOSED", sub, false, "error: server unavailable"); return;
        }
        rq->conn = connection; rq->sub = sub_copy; rq->filters = filters; rq->count = filter_count; rq->do_count = true;
        query_start(rq);
        return;
    }
    int others = 0;
    for (subscription_t *s = (subscription_t *) connection->subs; s; s = s->conn_next) if (strcmp(s->id, sub) != 0) others++;
    if (others >= ng_lim()->max_subscriptions) {
        release_filters(filters, filter_count);
        nip_plugin_send_status(connection, "CLOSED", sub, false, "error: too many subscriptions"); return;
    }
    remove_subscriptions(connection, sub);
    subscription_t *s = (subscription_t *) calloc(1, sizeof(*s));
    if (!s || !(s->id = string_dup(sub))) {
        free(s); release_filters(filters, filter_count);
        nip_plugin_send_status(connection, "CLOSED", sub, false, "error: server unavailable"); return;
    }
    s->connection = connection; s->filters = filters; s->filters_count = filter_count;
    {
        json_builder_t jb; json_builder_start(&jb); json_builder_append_string(&jb, sub);
        const char *j = json_builder_finish(&jb);        /* ["<escaped>"] */
        size_t jl = j ? json_builder_length(&jb) : 0;
        if (jl >= 2) {
            s->id_json_len = jl - 2;
            s->id_json = (char *) malloc(jl - 1);
            if (s->id_json) { memcpy(s->id_json, j + 1, jl - 2); s->id_json[jl - 2] = '\0'; }
        }
        json_builder_free(&jb);
    }
    if (s->id_json) s->req = req_text(s->id_json, s->id_json_len, values, count, &s->req_len);
    if (!s->req) {
        free(s->id_json); free(s->id); free(s); release_filters(filters, filter_count);
        nip_plugin_send_status(connection, "CLOSED", sub, false, "error: server unavailable"); return;
    }
    int shard = connection->shard;
    if (!index_add(shard, s)) {
        subscription_free(s);                    /* owns filters now */
        nip_plugin_send_status(connection, "CLOSED", sub, false, "error: server unavailable"); return;
    }
    s->conn_next = (subscription_t *) connection->subs; connection->subs = s;
    s->shard_next = shard_subs[shard];
    if (s->shard_next) s->shard_next->shard_prev = s;
    shard_subs[shard] = s;
    if (restore) return;                         /* live only */
    relay_query_t *rq = (relay_query_t *) calloc(1, sizeof(*rq));
    if (!rq) {
        remove_subscriptions(connection, sub);
        nip_plugin_send_status(connection, "CLOSED", sub, false, "error: server unavailable"); return;
    }
    rq->conn = connection; rq->sub = s->id; rq->filters = filters; rq->count = filter_count; rq->s = s;
    query_start(rq);
}

/* ---- stored phase off the shard thread ---------------------------------
 * With an offload hook (the ngws backend's query threads) the shard thread
 * registers the subscription as pending and hands the stored phase over;
 * it keeps serving its other connections meanwhile (one slow REQ no longer
 * stalls every connection pinned to the same worker: docs/FAIRNESS.md).
 * The backend runs relay_core_query_run on another thread and then
 * relay_core_query_done back on the shard thread; the connection's later
 * messages wait for that (per-connection order is unchanged). Live matches
 * of a pending subscription are held and sent after its EOSE, minus those
 * the stored phase already returned (seq <= its snapshot). */
static relay_query_offload_fn query_offload;
void relay_core_set_query_offload(relay_query_offload_fn fn) { query_offload = fn; }

/* Drop subscription s of its connection (s->id is freed with it). */
static void remove_subscription(relay_conn_t *connection, subscription_t *s) {
    subscription_t **link = (subscription_t **) &connection->subs;
    while (*link && *link != s) link = &(*link)->conn_next;
    if (!*link) return;
    *link = s->conn_next;
    shard_unlink(connection->shard, s);
    subscription_free(s);
}

static void query_complete(relay_query_t *rq) {
    subscription_t *s = rq->s;
    relay_conn_t *connection = rq->conn;
    if (s) s->pending = 0;
    if (s && s->held_over) {
        nip_plugin_send_status(connection, "CLOSED", s->id, false,
                               "error: too many live events while the stored ones loaded, subscribe again");
        remove_subscription(connection, s);
    } else if (!query_finish(rq)) {
        if (s) remove_subscription(connection, s);          /* CLOSED was sent */
    } else if (s) {
        for (uint32_t i = 0; i < s->n_held; i++)
            if (!(s->held[i].seq && rq->snap_seq && s->held[i].seq <= rq->snap_seq))
                relay_conn_send_event(connection, s->id_json, s->id_json_len, s->held[i].body);
        relay_conn_commit_bodies();
        for (uint32_t i = 0; i < s->n_held; i++) relay_body_release(s->held[i].body);
        free(s->held); s->held = NULL; s->n_held = s->cap_held = 0;
        handoff_arm(connection->shard, s, rq->snap_seq);
    }
    if (!s) { release_filters(rq->filters, rq->count); free((char *) rq->sub); }
    free(rq);
}

static void query_start(relay_query_t *rq) {
    if (rq->s) rq->s->pending = 1;
    if (query_offload && query_offload(rq->conn, rq)) return;
    if (rq->s) rq->s->pending = 0;
    query_run(rq);
    query_complete(rq);
}

void relay_core_query_run(relay_query_t *rq) {
    if (ng_atomic_load_explicit(&rq->conn->closed, NG_MO_RELAXED)) return;   /* gone: st NG_OK, no rows */
    query_run(rq);
}
void relay_core_query_done(relay_query_t *rq) { query_complete(rq); }

nip01_process_result_t relay_core_commit_event(relay_conn_t *conn, const event_t *event) {
    /* Bans decided while this event waited in the queue (NIP-86: O(1), no
     * lock while nothing is banned). */
    char why[160];
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next)
        if (plugin->commit_check && !plugin->commit_check(event, why, sizeof why, plugin->ctx)) return nip_plugin_reject(why);
    if (storage_ctx && storage_ctx->put_seq) storage_ctx->put_seq(0);
    nip01_process_result_t r = nip01_dispatch_event(conn, event, storage_ctx, ng_info()->relay_url);
    r.seq = storage_ctx && storage_ctx->put_seq ? storage_ctx->put_seq(0) : 0;   /* the row this event was stored as */
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next)
        if (plugin->on_event_committed)
            plugin->on_event_committed(event, r.accepted && !r.duplicate, plugin->ctx);
    return r;
}

/* ---- relay-generated events (writer thread) ---------------------------- */

#define EMIT_MAX 256
static NG_THREAD_LOCAL relay_bcast_t *emits[EMIT_MAX];
static NG_THREAD_LOCAL size_t n_emits;

bool relay_core_emit(event_t *ev) {
    bool ok = n_emits < EMIT_MAX && storage_ctx && crypto_sign_event(ev);
    bool repl = ev->kind == 0 || ev->kind == 3 || (ev->kind >= 10000 && ev->kind < 20000);
    bool addr = ev->kind >= 30000 && ev->kind < 40000;
    if (ok && (repl || addr) && storage_ctx->replaceable_admit) {
        char *d = addr ? event_tag_value(ev, "d") : NULL;
        ok = storage_ctx->replaceable_admit(ev, addr ? (d ? d : "") : NULL) == STORAGE_ADMIT_NEWEST;
        free(d);
    }
    int64_t keep = storage_ctx && storage_ctx->put_seq ? storage_ctx->put_seq(0) : 0;
    if (ok) ok = storage_ctx->insert_event(ev) == STORAGE_PUT_INSERTED;      /* its broadcast keeps seq 0 */
    if (storage_ctx && storage_ctx->put_seq) storage_ctx->put_seq(keep);
    if (ok) dedupe_forget(ev->id);
    relay_bcast_t *b = relay_bcast_new(ev);           /* consumes ev */
    if (!ok || !b) { relay_bcast_free(b); return false; }
    emits[n_emits++] = b;
    return true;
}

size_t relay_core_take_emits(relay_bcast_t **out, size_t cap) {
    size_t n = n_emits < cap ? n_emits : cap;
    memcpy(out, emits, n * sizeof(*out));
    for (size_t i = n; i < n_emits; i++) relay_bcast_free(emits[i]);
    n_emits = 0;
    return n;
}

void relay_core_drop_emits(void) { relay_core_drop_emits_from(0); }

size_t relay_core_emit_mark(void) { return n_emits; }
void relay_core_drop_emits_from(size_t mark) {
    for (size_t i = mark; i < n_emits; i++) relay_bcast_free(emits[i]);
    if (mark < n_emits) n_emits = mark;
}

void relay_core_settle_event(const event_t *event, const nip01_process_result_t *r) {
    if (event->kind >= 20000 && event->kind < 30000) return;
    /* Stored, already present, superseded or tombstoned: remember the id.
     * Anything else (errors, policy rejects, rollback) frees it for a retry. */
    if (r->accepted || strncmp(r->response_msg, "blocked: this event was deleted", 31) == 0)
        dedupe_resolve(event->id);
    else dedupe_release(event->id);
    if (r->accepted && !r->duplicate) {
        for (nip_plugin_t *p = nip_plugins(); p; p = p->next)
            if (p->on_event_visible) p->on_event_visible(event, p->ctx);
    }
}

/* Protocol counters for /metrics (relaxed: one add per EVENT / REQ). */
static ng_atomic_ullong ctr_ev_stored, ctr_ev_dup, ctr_ev_rejected;

void relay_core_counters(relay_counters_t *out) {
    out->events_stored = ng_atomic_load_explicit(&ctr_ev_stored, NG_MO_RELAXED);
    out->events_duplicate = ng_atomic_load_explicit(&ctr_ev_dup, NG_MO_RELAXED);
    out->events_rejected = ng_atomic_load_explicit(&ctr_ev_rejected, NG_MO_RELAXED);
    out->reqs = ng_atomic_load_explicit(&ctr_req, NG_MO_RELAXED);
    out->counts = ng_atomic_load_explicit(&ctr_count, NG_MO_RELAXED);
}

void relay_core_send_ok_id(relay_conn_t *conn, const char *id, const nip01_process_result_t *result) {
    ng_atomic_ullong *c = !result->accepted ? &ctr_ev_rejected : result->duplicate ? &ctr_ev_dup : &ctr_ev_stored;
    ng_atomic_fetch_add_explicit(c, 1, NG_MO_RELAXED);
    nip_plugin_send_status(conn, "OK", id, result->accepted, result->response_msg);
}

void relay_core_send_ok(relay_conn_t *conn, const event_t *event, const nip01_process_result_t *result) {
    relay_core_send_ok_id(conn, event->id, result);
}

static void handle_parsed_event(relay_conn_t *connection, event_t *evp) {
    event_t event = *evp;
    char reject_reason[256] = {0};
    log_message(connection, "event kind=%d id=%.*s pubkey=%.*s created_at=%lld",
                event.kind, (int) sizeof(event.id), event.id,
                (int) sizeof(event.pubkey), event.pubkey, (long long) event.created_at);

    const char *why = NULL;
    if (admission && !admission(connection, RELAY_ADMIT_EVENT, &why)) {
        nip_plugin_send_status(connection, "OK", event.id, false, why);
        event_release(&event);
        return;
    }

    /* Cheap refusals first: before the id hash and the signature check. */
    if (rl_pubkey_banned(event.pubkey)) {
        nip_plugin_send_status(connection, "OK", event.id, false, "blocked: this pubkey is banned from this relay");
        event_release(&event);
        return;
    }
    if (!ip_allow(connection, RL_EVENT_IP)) {
        nip_plugin_send_status(connection, "OK", event.id, false, "rate-limited: too many events from your IP, slow down");
        event_release(&event);
        return;
    }

    /* Ephemeral kinds are never stored, so they are exempt from dedupe. */
    bool guarded = !(event.kind >= 20000 && event.kind < 30000);

    /* CPU-bound, stateless: id hash, schnorr signature, size, timestamps. */
    nip01_process_result_t result = nip01_precheck_event(&event);
    /* Per pubkey only once the signature proved the author (a forger must
     * not be able to spend someone else's budget). */
    if (result.accepted && !rl_allow(RL_EVENT_PUBKEY, event.pubkey, 64)) {
        result.accepted = false;
        snprintf(result.response_msg, sizeof(result.response_msg), "%s",
                 "rate-limited: too many events from this pubkey, slow down");
    }
    if (result.accepted && !plugins_accept_publish(connection, &event, reject_reason, sizeof(reject_reason))) {
        result.accepted = false;
        snprintf(result.response_msg, sizeof(result.response_msg), "%s", reject_reason);
    }
    if (!result.accepted) {
        relay_core_send_ok(connection, &event, &result);
        event_release(&event);
        return;
    }

    /* DSHT duplicates of in-flight events must wait for the same durable
     * shard commit. Already committed duplicates can be acknowledged here. */
    int prior = guarded ? dedupe_claim_state(event.id) : DEDUPE_ABSENT;
    if (prior == DEDUPE_KNOWN || (prior == DEDUPE_INFLIGHT && !ng_dsht_enabled(&ng_cfg()->acquire.dsht))) {
        ng_atomic_fetch_add_explicit(&ctr_ev_dup, 1, NG_MO_RELAXED);
        nip_plugin_send_status(connection, "OK", event.id, true, "duplicate: already have this event");
        event_release(&event);
        return;
    }

    /* DSHT: an event whose author range this relay does not hold is not
     * stored here; it is forwarded to closer peers and answered when one
     * of them accepts it (acquire_forward). Events pulled by this relay's
     * own acquisition (producer "acquire") keep the existing storage path.
     * So do events pushed by an authenticated storage peer (replication and
     * bootstrap): a range this relay does not hold yet stays in the handoff
     * area, which a later membership change can promote. */
    uint8_t fwd_author[32];
    bool fwd_local_too = false;          /* non-local kind 10002: stored here and forwarded */
    if (guarded && ng_dsht_enabled(&ng_cfg()->acquire.dsht) &&
        !(connection->ops && connection->ops->name && !strcmp(connection->ops->name, "acquire")) &&
        hex_decode(event.pubkey, 32, fwd_author) &&
        !dsht_local_holds(fwd_author) &&
        !dsht_is_peer_key(nip42_authenticated_pubkey(connection))) {
        /* NIP-65 relay lists are kept by every node that sees them, so the
         * read planner knows the author's signed write relays. */
        if (event.kind == 10002) fwd_local_too = true;
        else {
        relay_bcast_t *b = relay_bcast_new_raw(&event);   /* takes ownership */
        if (b) {
            relay_conn_retain(connection);
            if (acquire_forward && acquire_forward(connection, b)) return;
            relay_conn_unref(connection);
            relay_bcast_free(b);
        }
        dedupe_release(event.id);
        nip_plugin_send_status(connection, "OK", b ? event.id : event.id, false,
                               b ? "error: DSHT forwarding unavailable" : "error: out of memory");
        return;
        }
    }
    if (fwd_local_too && acquire_forward_also) {
        event_t copy = event;
        copy.tags_json = event.tags_json ? strdup(event.tags_json) : NULL;
        copy.content = event.content ? strdup(event.content) : NULL;
        copy.tag_keys = NULL; copy.tag_keys_n = 0; copy.tag_keys_set = false;
        if ((event.tags_json && !copy.tags_json) || (event.content && !copy.content)) {
            free(copy.tags_json); free(copy.content);
        } else {
            relay_bcast_t *fb = relay_bcast_new_raw(&copy);   /* takes copy */
            if (fb && !acquire_forward_also(fb)) relay_bcast_free(fb);
        }
    }

    if (publisher) {
        if (guarded) storage_prepare_event(&event);   /* writer work done here, on the worker */
        relay_bcast_t *b = relay_bcast_new(&event);   /* takes ownership */
        if (!b) {
            dedupe_release(event.id);
            nip_plugin_send_status(connection, "OK", event.id, false, "error: out of memory");
            return;
        }
        relay_conn_retain(connection); /* released by the writer */
        publisher(connection, b);
        return;
    }

    result = relay_core_commit_event(connection, &event);
    if (guarded) relay_core_settle_event(&event, &result);
    relay_core_send_ok(connection, &event, &result);
    {
        relay_bcast_t *em[EMIT_MAX];
        size_t m = relay_core_take_emits(em, EMIT_MAX);
        for (size_t i = 0; i < m; i++) {   /* emits are unprepared when no subscription existed at emit time */
            if (relay_core_has_subs() && relay_bcast_prepare(em[i])) { relay_core_broadcast_shard(0, em[i]); relay_conn_commit_bodies(); }
            relay_bcast_free(em[i]);
        }
    }
    if (result.accepted && result.should_broadcast && !result.duplicate && relay_core_has_subs()) {
        relay_bcast_t *b = relay_bcast_new(&event);       /* takes ownership */
        if (b && relay_bcast_prepare(b)) { b->seq = result.seq; relay_core_broadcast_shard(0, b); relay_conn_commit_bodies(); }
        relay_bcast_free(b);
        return;
    }
    event_release(&event);
}

static void handle_event(relay_conn_t *connection, json_value_t *values, size_t count) {
    event_t event;
    const char *bad = NULL;
    if (count != 2 || values[1].type != JSON_TYPE_OBJECT || !json_parse_event_why(values[1].value.string_val, &event, &bad)) {
        nip_plugin_reject_event(connection, count == 2 && values[1].type == JSON_TYPE_OBJECT ? values[1].value.string_val : NULL, bad);
        return;
    }
    handle_parsed_event(connection, &event);
}

static inline size_t msg_skip_ws(const char *s, size_t len, size_t i) {
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++;
    return i;
}

/* Fast path for ["EVENT", {...}]: parse the event object once, in place, with
 * no copy of the object. Any non-EVENT message or malformed array/object falls
 * back to json_array_parse so error grammar and replies stay byte-identical. */
static bool try_handle_event_inplace(relay_conn_t *connection, const char *payload, size_t len) {
    size_t i = msg_skip_ws(payload, len, 0);
    if (i >= len || payload[i] != '[') return false;
    i = msg_skip_ws(payload, len, i + 1);
    if (len - i < 7 || memcmp(payload + i, "\"EVENT\"", 7) != 0) return false;
    i = msg_skip_ws(payload, len, i + 7);
    if (i >= len || payload[i] != ',') return false;
    i = msg_skip_ws(payload, len, i + 1);
    if (i >= len || payload[i] != '{') return false;
    event_t event;
    size_t obj_len = 0;
    const char *bad = NULL;
    if (!json_parse_event_slice(payload + i, len - i, &obj_len, &event, &bad)) return false;
    size_t after = msg_skip_ws(payload, len, i + obj_len);
    if (after >= len || payload[after] != ']') {
        event_release(&event);
        return false;
    }
    handle_parsed_event(connection, &event);
    return true;
}

void relay_core_on_message(relay_conn_t *connection, char *payload, size_t len) {
    json_value_t values[MAX_JSON_ARRAY_ELEMENTS] = {{0}};
    size_t count; const char *method;
    if (len > ng_lim()->max_message_length) { nip_plugin_send_status(connection, "NOTICE", NULL, false, "error: message too large"); return; }
    log_message(connection, "recv: %s", payload);
    if (try_handle_event_inplace(connection, payload, len)) return;
    count = json_array_parse(payload, values, MAX_JSON_ARRAY_ELEMENTS);
    method = json_array_get_string(values, count, 0);

    bool consumed = false;
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->on_message && plugin->on_message(connection, values, count, plugin->ctx)) { consumed = true; break; }
    }
    if (!consumed) {
        if (!method || count < 2) nip_plugin_send_status(connection, "NOTICE", NULL, false, "error: invalid request");
        else if (strcmp(method, "REQ") == 0) handle_req(connection, values, count, false, false);
        else if (strcmp(method, "COUNT") == 0) handle_req(connection, values, count, true, false);
        else if (strcmp(method, "CLOSE") == 0) { const char *sub = json_array_get_string(values, count, 1); if (sub) remove_subscriptions(connection, sub); }
        else if (strcmp(method, "EVENT") == 0) handle_event(connection, values, count);
        else nip_plugin_send_status(connection, "NOTICE", NULL, false, "error: invalid request");
    }
    json_array_free(values, count);
}

void relay_core_on_open(relay_conn_t *connection) {
    connection->subs = NULL;
    connection->core_open = 1;
    log_message(connection, "client connected (websocket open)");
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->on_connect) plugin->on_connect(connection, plugin->ctx);
    }
    /* After on_connect so every plugin sees the usual connect/disconnect pair. */
    if (rl_ip_banned(connection->ip, connection->ip_len) || relay_core_ip_blocked(connection->ip, connection->ip_len)) {
        nip_plugin_send_status(connection, "NOTICE", NULL, false, "blocked: your IP is banned from this relay");
        relay_conn_close(connection);
    }
}

/* ---- live restart (docs/TLS.md, "Live handover") ----------------------
 * A connection's protocol state as bytes, all little-endian:
 *   u16 n_plugins, then per plugin: u8 name_len, name, u16 len, bytes
 *   u32 n_subs, then per subscription: u32 len, the REQ text
 * Rate-limit buckets are per process and start over. */
typedef struct { unsigned char **p; size_t *len, *cap; bool ok; } wbuf_t;
static void wput(wbuf_t *w, const void *d, size_t n) {
    if (!w->ok) return;
    if (*w->len + n > *w->cap) {
        size_t nc = *w->cap ? *w->cap : 256;
        while (nc < *w->len + n) nc *= 2;
        unsigned char *np = (unsigned char *) realloc(*w->p, nc);
        if (!np) { w->ok = false; return; }
        *w->p = np; *w->cap = nc;
    }
    memcpy(*w->p + *w->len, d, n); *w->len += n;
}
static void wput_u(wbuf_t *w, uint32_t v, int bytes) {
    unsigned char b[4] = { 0 };
    for (int i = 0; i < bytes; i++) b[i] = (unsigned char) (v >> (8 * i));
    wput(w, b, (size_t) bytes);
}
typedef struct { const unsigned char *p; size_t n; bool ok; } rbuf_t;
static uint32_t rget_u(rbuf_t *r, int bytes) {
    uint32_t v = 0;
    if (!r->ok || r->n < (size_t) bytes) { r->ok = false; return 0; }
    for (int i = 0; i < bytes; i++) v |= (uint32_t) r->p[i] << (8 * i);
    r->p += bytes; r->n -= (size_t) bytes;
    return v;
}
static const unsigned char *rget(rbuf_t *r, size_t n) {
    if (!r->ok || r->n < n) { r->ok = false; return NULL; }
    const unsigned char *d = r->p;
    r->p += n; r->n -= n;
    return d;
}

bool relay_core_conn_save(relay_conn_t *connection, unsigned char **buf, size_t *len, size_t *cap) {
    wbuf_t w = { buf, len, cap, true };
    unsigned char blob[NIP_PLUGIN_SAVE_MAX];
    size_t at = *len;
    uint32_t np = 0, ns = 0;
    wput_u(&w, 0, 2);
    for (nip_plugin_t *plugin = nip_plugins(); connection->core_open && plugin; plugin = plugin->next) {
        size_t n = plugin->conn_save ? plugin->conn_save(connection, blob, sizeof blob, plugin->ctx) : 0;
        size_t nl = strlen(plugin->name);
        if (!n || n > sizeof blob || nl > 255) continue;
        wput_u(&w, (uint32_t) nl, 1); wput(&w, plugin->name, nl);
        wput_u(&w, (uint32_t) n, 2); wput(&w, blob, n);
        np++;
    }
    size_t at_subs = *len;
    wput_u(&w, 0, 4);
    for (subscription_t *s = connection->core_open ? (subscription_t *) connection->subs : NULL; s; s = s->conn_next) {
        if (!s->req) continue;
        wput_u(&w, s->req_len, 4); wput(&w, s->req, s->req_len);
        ns++;
    }
    if (!w.ok) return false;
    (*buf)[at] = (unsigned char) np; (*buf)[at + 1] = (unsigned char) (np >> 8);
    for (int i = 0; i < 4; i++) (*buf)[at_subs + (size_t) i] = (unsigned char) (ns >> (8 * i));
    return true;
}

void relay_core_on_restore(relay_conn_t *connection, const unsigned char *data, size_t len) {
    connection->subs = NULL;
    connection->core_open = 1;
    log_message(connection, "client restored (live restart)");
    rbuf_t r = { data, len, true };
    uint32_t np = rget_u(&r, 2);
    for (uint32_t i = 0; r.ok && i < np; i++) {
        uint32_t nl = rget_u(&r, 1);
        const unsigned char *name = rget(&r, nl);
        uint32_t n = rget_u(&r, 2);
        const unsigned char *d = rget(&r, n);
        if (!r.ok) break;
        for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next)
            if (plugin->conn_restore && strlen(plugin->name) == nl && memcmp(plugin->name, name, nl) == 0)
                plugin->conn_restore(connection, d, n, plugin->ctx);
    }
    uint32_t ns = rget_u(&r, 4);
    /* the connection list is newest first: restore oldest first, same order */
    const unsigned char **reqs = ns && ns <= 65536 ? (const unsigned char **) calloc(ns, sizeof(*reqs)) : NULL;
    uint32_t *lens = reqs ? (uint32_t *) calloc(ns, sizeof(*lens)) : NULL;
    uint32_t got = 0;
    for (uint32_t i = 0; r.ok && lens && i < ns; i++) {
        lens[got] = rget_u(&r, 4);
        reqs[got] = rget(&r, lens[got]);
        if (r.ok) got++;
    }
    for (uint32_t k = got; k-- > 0;) {
        char *t = (char *) malloc(lens[k] + 1);
        if (!t) break;
        memcpy(t, reqs[k], lens[k]); t[lens[k]] = '\0';
        json_value_t values[MAX_JSON_ARRAY_ELEMENTS] = {{0}};
        size_t count = json_array_parse(t, values, MAX_JSON_ARRAY_ELEMENTS);
        const char *method = json_array_get_string(values, count, 0);
        if (method && strcmp(method, "REQ") == 0 && count >= 3) handle_req(connection, values, count, false, true);
        json_array_free(values, count);
        free(t);
    }
    free(reqs); free(lens);
    if (!r.ok) fprintf(stderr, "restore: a connection's saved state was truncated, kept what was readable\n");
    if (rl_ip_banned(connection->ip, connection->ip_len) || relay_core_ip_blocked(connection->ip, connection->ip_len)) {
        nip_plugin_send_status(connection, "NOTICE", NULL, false, "blocked: your IP is banned from this relay");
        relay_conn_close(connection);
    }
}

void relay_core_on_close(relay_conn_t *connection) {
    log_message(connection, "client disconnected");
    remove_subscriptions(connection, NULL);
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->on_disconnect) plugin->on_disconnect(connection, plugin->ctx);
    }
    connection->core_open = 0;
}

bool relay_core_ip_blocked(const unsigned char ip[16], int ip_len) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next)
        if (plugin->ip_blocked && plugin->ip_blocked(ip, ip_len, plugin->ctx)) return true;
    return false;
}

nip_plugin_t *relay_core_http_route(const char *method, size_t method_len, const char *headers, size_t headers_len) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next)
        if (plugin->http_match && plugin->http_serve && plugin->http_match(method, method_len, headers, headers_len, plugin->ctx)) return plugin;
    return NULL;
}

void relay_core_http_serve(nip_plugin_t *plugin, const nip_http_request_t *rq, nip_http_reply_fn reply, void *h) {
    plugin->http_serve(rq, reply, h, plugin->ctx);
}

char *relay_core_info_document(void) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->info_document) return plugin->info_document(plugin->ctx);
    }
    return NULL;
}

unsigned relay_core_timer_interval(void) {
    unsigned interval = 0;
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->timer && (interval == 0 || plugin->timer_interval_ms < interval)) interval = plugin->timer_interval_ms;
    }
    return interval;
}

void relay_core_run_timers(void) {
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (plugin->timer) plugin->timer(storage_ctx, plugin->ctx);
    }
}

void relay_core_configure(storage_context_t *storage) {
    {
        const char *v = getenv("NG_DEDUPE_RECENT");
        static bool dedupe_ready;
        if (!dedupe_ready) { dedupe_init(v ? (size_t) strtoull(v, NULL, 10) : 131072); dedupe_ready = true; }
    }
    storage_ctx = storage;
    {
        const char *t = getenv("NG_TEST_QUERY_SLEEP_MS");
        test_sleep_ms = t ? atoi(t) : 0;
        t = getenv("NG_TEST_HELD_MAX");
        held_max = t && atoi(t) > 0 ? (uint32_t) atoi(t) : HELD_MAX;
    }
    nip_plugins_init(storage);
}

void relay_core_shutdown(void) {
    for (int i = 0; i < RELAY_MAX_SHARDS; i++) {
        while (shard_subs[i]) {
            subscription_t *s = shard_subs[i];
            shard_subs[i] = s->shard_next;
            subscription_free(s);
        }
        if (shard_idx[i]) { free(shard_idx[i]->buckets); free(shard_idx[i]->pend); }
        free(shard_idx[i]); shard_idx[i] = NULL;
    }
    ng_atomic_store_explicit(&live_subs, 0, NG_MO_SEQ_CST);
}
