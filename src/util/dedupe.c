#include "dedupe.h"
#include "platform/ng_alloc.h"
#include "hex.h"
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define STRIPES 64
#define INF_BIT 0x80000000u

typedef struct {
    pthread_mutex_t mu;
    uint32_t *ht; size_t mask, used;               /* 0: empty; bit31=0: ring[v-1]; bit31=1: inf[(v&~INF_BIT)-1] */
    uint8_t (*ring)[32]; size_t ring_cap, ring_head, ring_len;   /* known ids, FIFO */
    uint8_t (*inf)[32]; size_t inf_len, inf_cap;                 /* in-flight ids, swap-removed */
    char pad[64];
} stripe_t;

static stripe_t stripes[STRIPES];
static bool enabled;

static bool parse_id(const char *h, uint8_t out[32]) {   /* hex_decode stops at a short h's NUL */
    return h && hex_decode(h, 32, out) && h[64] == '\0';
}
static uint64_t h64(const uint8_t id[32]) { uint64_t x; memcpy(&x, id, 8); return x; }   /* ids are sha256 */
static const uint8_t *entry_id(const stripe_t *s, uint32_t v) {
    return (v & INF_BIT) ? s->inf[(v & ~INF_BIT) - 1] : s->ring[v - 1];
}
static int entry_state(uint32_t v) {
    return !v ? DEDUPE_ABSENT : (v & INF_BIT) ? DEDUPE_INFLIGHT : DEDUPE_KNOWN;
}

static size_t find(const stripe_t *s, const uint8_t id[32]) {    /* slot index of id or of the empty slot */
    size_t i = (h64(id) >> 6) & s->mask;
    while (s->ht[i] && memcmp(entry_id(s, s->ht[i]), id, 32) != 0) i = (i + 1) & s->mask;
    return i;
}
static void ht_erase(stripe_t *s, size_t i) {                    /* backward-shift deletion */
    s->ht[i] = 0; s->used--;
    for (size_t j = (i + 1) & s->mask; s->ht[j]; j = (j + 1) & s->mask) {
        size_t home = (h64(entry_id(s, s->ht[j])) >> 6) & s->mask;
        if (((j - home) & s->mask) >= ((j - i) & s->mask)) {
            s->ht[i] = s->ht[j]; s->ht[j] = 0; i = j;
        }
    }
}
static void inf_remove(stripe_t *s, size_t slot) {
    size_t k = (size_t) ((s->ht[slot] & ~INF_BIT) - 1);
    ht_erase(s, slot);
    size_t last = --s->inf_len;
    if (k != last) {
        memcpy(s->inf[k], s->inf[last], 32);
        s->ht[find(s, s->inf[k])] = (uint32_t) (k + 1) | INF_BIT;
    }
}

void dedupe_init(size_t cap) {
    enabled = cap > 0;
    if (!enabled) return;
    size_t per = (cap + STRIPES - 1) / STRIPES;
    if (per > 0x7ffffffeu) per = 0x7ffffffeu;
    size_t n = 64;
    while (n < per * 2) n <<= 1;                                  /* <= 50% known load + in-flight headroom */
    for (int k = 0; k < STRIPES; k++) {
        stripe_t *s = &stripes[k];
        pthread_mutex_init(&s->mu, NULL);
        s->ht = (uint32_t *) calloc(n, sizeof(uint32_t)); s->mask = n - 1; s->used = 0;
        s->ring = ng_malloc_array(per, 32); s->ring_cap = per; s->ring_head = s->ring_len = 0;
        s->inf = NULL; s->inf_len = s->inf_cap = 0;
        if (!s->ht || !s->ring) {                                 /* all or nothing */
            for (int j = 0; j <= k; j++) {                        /* only stripes initialized so far */
                free(stripes[j].ht); free(stripes[j].ring);
                stripes[j].ht = NULL; stripes[j].ring = NULL;
                pthread_mutex_destroy(&stripes[j].mu);
            }
            enabled = false;
            return;
        }
    }
}

static stripe_t *stripe_of(const uint8_t id[32]) { return &stripes[id[31] & (STRIPES - 1)]; }

int dedupe_claim_state(const char *hex) {
    uint8_t id[32];
    if (!enabled || !parse_id(hex, id)) return DEDUPE_ABSENT;
    stripe_t *s = stripe_of(id);
    pthread_mutex_lock(&s->mu);
    size_t i = find(s, id);
    int prior = entry_state(s->ht[i]);
    if (prior == DEDUPE_ABSENT && s->used + 1 < s->mask - s->mask / 8) {
        if (s->inf_len == s->inf_cap) {
            size_t nc = s->inf_cap ? s->inf_cap * 2 : 16;
            uint8_t (*ni)[32] = ng_realloc_array(s->inf, nc, 32);
            if (!ni) { pthread_mutex_unlock(&s->mu); return DEDUPE_ABSENT; }
            s->inf = ni; s->inf_cap = nc;
        }
        memcpy(s->inf[s->inf_len], id, 32);
        s->ht[i] = (uint32_t) (++s->inf_len) | INF_BIT;
        s->used++;
    }
    pthread_mutex_unlock(&s->mu);
    return prior;
}

bool dedupe_claim(const char *hex) {
    return dedupe_claim_state(hex) == DEDUPE_ABSENT;
}

void dedupe_resolve(const char *hex) {
    uint8_t id[32];
    if (!enabled || !parse_id(hex, id)) return;
    stripe_t *s = stripe_of(id);
    pthread_mutex_lock(&s->mu);
    size_t i = find(s, id);
    int st = entry_state(s->ht[i]);
    if (st != DEDUPE_KNOWN) {
        if (st == DEDUPE_INFLIGHT) inf_remove(s, i);
        if (s->ring_len == s->ring_cap) {                         /* evict the oldest known id */
            size_t old_idx = s->ring_head;
            size_t old = find(s, s->ring[old_idx]);
            if (s->ht[old] == (uint32_t) (old_idx + 1)) ht_erase(s, old);
            s->ring_head = (s->ring_head + 1) % s->ring_cap; s->ring_len--;
        }
        if (s->used + 1 < s->mask - s->mask / 8) {
            size_t idx = (s->ring_head + s->ring_len) % s->ring_cap;
            memcpy(s->ring[idx], id, 32);
            s->ring_len++;
            s->ht[find(s, id)] = (uint32_t) (idx + 1);
            s->used++;
        }
    }
    pthread_mutex_unlock(&s->mu);
}

void dedupe_release(const char *hex) {
    uint8_t id[32];
    if (!enabled || !parse_id(hex, id)) return;
    stripe_t *s = stripe_of(id);
    pthread_mutex_lock(&s->mu);
    size_t i = find(s, id);
    if (entry_state(s->ht[i]) == DEDUPE_INFLIGHT) inf_remove(s, i);
    pthread_mutex_unlock(&s->mu);
}

void dedupe_forget(const char *hex) {
    uint8_t id[32];
    if (!enabled || !parse_id(hex, id)) return;
    stripe_t *s = stripe_of(id);
    pthread_mutex_lock(&s->mu);
    size_t i = find(s, id);
    if (entry_state(s->ht[i]) == DEDUPE_KNOWN) ht_erase(s, i);   /* its ring entry ages out harmlessly */
    pthread_mutex_unlock(&s->mu);
}
