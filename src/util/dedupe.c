#include "dedupe.h"
#include "platform/ng_alloc.h"
#include "hex.h"
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define STRIPES 64
typedef struct { uint8_t id[32]; uint8_t state; } slot_t;
typedef struct {
    pthread_mutex_t mu;
    slot_t *slots; size_t mask, used;
    uint8_t (*ring)[32]; size_t ring_cap, ring_head, ring_len;   /* known ids, FIFO */
    char pad[64];
} stripe_t;

static stripe_t stripes[STRIPES];
static bool enabled;

static bool parse_id(const char *h, uint8_t out[32]) {   /* hex_decode stops at a short h's NUL */
    return h && hex_decode(h, 32, out) && h[64] == '\0';
}
static uint64_t h64(const uint8_t id[32]) { uint64_t x; memcpy(&x, id, 8); return x; }   /* ids are sha256 */

static size_t find(stripe_t *s, const uint8_t id[32]) {           /* slot index of id or of the empty slot */
    size_t i = (h64(id) >> 6) & s->mask;
    while (s->slots[i].state && memcmp(s->slots[i].id, id, 32) != 0) i = (i + 1) & s->mask;
    return i;
}
static void erase(stripe_t *s, size_t i) {                        /* backward-shift deletion */
    s->slots[i].state = 0; s->used--;
    for (size_t j = (i + 1) & s->mask; s->slots[j].state; j = (j + 1) & s->mask) {
        size_t home = (h64(s->slots[j].id) >> 6) & s->mask;
        if (((j - home) & s->mask) >= ((j - i) & s->mask)) {
            s->slots[i] = s->slots[j]; s->slots[j].state = 0; i = j;
        }
    }
}

void dedupe_init(size_t cap) {
    enabled = cap > 0;
    if (!enabled) return;
    size_t per = cap / STRIPES + 1, n = 1;
    while (n < per * 2 + 1024) n <<= 1;                           /* load <= ~50% + in-flight headroom */
    for (int k = 0; k < STRIPES; k++) {
        stripe_t *s = &stripes[k];
        pthread_mutex_init(&s->mu, NULL);
        s->slots = calloc(n, sizeof(slot_t)); s->mask = n - 1; s->used = 0;
        s->ring = ng_malloc_array(per, 32); s->ring_cap = per; s->ring_head = s->ring_len = 0;
        if (!s->slots || !s->ring) {                                 /* all or nothing */
            for (int j = 0; j <= k; j++) {                           /* only stripes initialized so far */
                free(stripes[j].slots); free(stripes[j].ring);
                stripes[j].slots = NULL; stripes[j].ring = NULL;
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
    int prior = s->slots[i].state;
    if (prior == DEDUPE_ABSENT && s->used + 1 < s->mask - s->mask / 8) {
        memcpy(s->slots[i].id, id, 32); s->slots[i].state = DEDUPE_INFLIGHT; s->used++;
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
    if (s->slots[i].state != DEDUPE_KNOWN) {
        if (!s->slots[i].state) {
            if (s->used + 1 >= s->mask - s->mask / 8) { pthread_mutex_unlock(&s->mu); return; }
            memcpy(s->slots[i].id, id, 32); s->used++;
        }
        s->slots[i].state = DEDUPE_KNOWN;
        if (s->ring_len == s->ring_cap) {                          /* evict the oldest known id */
            size_t old = find(s, s->ring[s->ring_head]);
            if (s->slots[old].state == DEDUPE_KNOWN) erase(s, old);
            s->ring_head = (s->ring_head + 1) % s->ring_cap; s->ring_len--;
            i = find(s, id);                                       /* erase may have shifted us */
        }
        memcpy(s->ring[(s->ring_head + s->ring_len) % s->ring_cap], id, 32);
        s->ring_len++;
    }
    pthread_mutex_unlock(&s->mu);
}

void dedupe_release(const char *hex) {
    uint8_t id[32];
    if (!enabled || !parse_id(hex, id)) return;
    stripe_t *s = stripe_of(id);
    pthread_mutex_lock(&s->mu);
    size_t i = find(s, id);
    if (s->slots[i].state == DEDUPE_INFLIGHT) erase(s, i);
    pthread_mutex_unlock(&s->mu);
}

void dedupe_forget(const char *hex) {
    uint8_t id[32];
    if (!enabled || !parse_id(hex, id)) return;
    stripe_t *s = stripe_of(id);
    pthread_mutex_lock(&s->mu);
    size_t i = find(s, id);
    if (s->slots[i].state == DEDUPE_KNOWN) erase(s, i);   /* its ring entry ages out harmlessly */
    pthread_mutex_unlock(&s->mu);
}
