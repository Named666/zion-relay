/* qcache - viewer-safe response cache with single-flight coalescing
 * (docs/ARCHITECTURE-1.md 6 / Phase D).
 *
 * Caches the stored-event phase of a REQ (the event bodies, shared
 * refcounted relay_body_t, plus the NIP-67 "more" flag) and COUNT answers
 * (count, HLL), keyed by the canonical filter set and the query mode, for
 * the viewer class "anonymous" only: relay_core asks only for connections
 * without NIP-42 AUTH, for which every plugin's accept_query / can_deliver
 * decision is the same, and never caches a reply that holds an event whose
 * delivery depends on time or group state (NIP-40 expiration, NIP-29 h
 * tags / group metadata, gift wraps).
 *
 * Validity: an entry carries the change generation of its filters' kinds
 * (storage_change_gen) read before its query ran; it is served only while
 * that generation is unchanged (no insert, replacement or deletion of
 * those kinds since) and younger than the TTL. So a hit is exactly what
 * the query would return now - deleted / expired / replaced events never
 * come back, and new ones are never missing.
 *
 * Single flight: the first miss for a key becomes the leader and computes;
 * concurrent identical requests under the same generation wait for its
 * result (bounded) instead of running the query again.
 *
 * Admission: a key's first miss only records its hash (st.cold); a second
 * miss within 2 x TTL leads and fills, so one-off queries cost no copies;
 * a repeat whose first reply was over max_bytes / 64 is not admitted
 * (st.big): a few such entries would evict everything else.
 *
 * Memory: entries (key + body pointers + bodies) are accounted and the
 * least recently used ones evicted past max_bytes; one entry may take at
 * most 1/8 of it. */
#ifndef QCACHE_H_
#define QCACHE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "zionrelay.h"
#include "relay_body.h"

typedef struct qc_entry {
    /* payload (immutable once ready) */
    relay_body_t **bodies;
    size_t n;
    bool more;
    int64_t seq;               /* highest event seq in the snapshot the entry was computed from */
    int count;
    bool have_hll;
    uint8_t hll[256];
    /* bookkeeping (qcache.c, under its lock) */
    struct qc_entry *chain, *lru_prev, *lru_next;
    uint64_t hash, gen;
    int64_t born_ms;
    size_t bytes, klen;
    int refs, state;
    char *key;
} qc_entry_t;

typedef enum { QC_BYPASS = 0, QC_HIT, QC_LEAD, QC_COLD } qc_result_t;

/* Startup: max_bytes 0 = off. */
void qcache_configure(size_t max_bytes, int ttl_s);
bool qcache_enabled(void);

/* The canonical key of a filter set (malloc'd, *len set) or NULL when it is
 * not cacheable (too big, a rank: query) or on OOM. mode: 'R' REQ, 'C'
 * COUNT, 'H' COUNT with HLL (hll_offset). */
char *qcache_key(const filter_t *filters, size_t n, char mode, int hll_offset, size_t *len);

/* Look key up under generation gen. QC_HIT: *out is a retained ready entry
 * (qcache_release it). QC_LEAD: compute, then qcache_fill or
 * qcache_abandon *out. QC_BYPASS: compute without the cache. QC_COLD: the
 * key's first miss - compute without the cache, then qcache_cold_done with
 * the reply's size (a repeat is admitted only if it is <= max_bytes / 64). */
qc_result_t qcache_get(const char *key, size_t klen, uint64_t gen, qc_entry_t **out);
/* Leader: publish the result (takes ownership of bodies[0..n), malloc'd
 * array) and drop the leader's reference. */
void qcache_fill(qc_entry_t *e, relay_body_t **bodies, size_t n, bool more, int count,
                 const uint8_t *hll, int64_t seq);
void qcache_abandon(qc_entry_t *e);
void qcache_cold_done(size_t reply_bytes);
void qcache_release(qc_entry_t *e);

typedef struct {
    unsigned long long hits, misses, coalesced, bypass, evictions, stale, cold, big;
    size_t bytes, entries;
} qcache_stats_t;
void qcache_stats(qcache_stats_t *out);
void qcache_shutdown(void);   /* free every entry (process exit) */

#endif
