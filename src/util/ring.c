/* ring - see ring.h. */
#include "ring.h"

#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "hex.h"
#include "ng_config.h"

int ring_cmp(const uint8_t a[32], const uint8_t b[32]) { return memcmp(a, b, 32); }

bool ring_in_interval(const uint8_t k[32], const uint8_t lo[32], const uint8_t hi[32]) {
    int c = ring_cmp(lo, hi);
    if (c == 0) return true;                                   /* one node: the whole ring */
    if (c < 0) return ring_cmp(k, lo) > 0 && ring_cmp(k, hi) <= 0;
    return ring_cmp(k, lo) > 0 || ring_cmp(k, hi) <= 0;        /* wraps past 2^256 - 1 */
}

static void hash_parts(const void *a, size_t al, const void *b, size_t bl, const void *c, size_t cl,
                       const void *d, size_t dl, uint8_t out[32]) {
    size_t n = al + bl + cl + dl;
    uint8_t stackbuf[512];
    uint8_t *buf = n <= sizeof stackbuf ? stackbuf : (uint8_t *) malloc(n);
    if (!buf) { memset(out, 0, 32); return; }
    uint8_t *p = buf;
    memcpy(p, a, al); p += al;
    if (bl) { memcpy(p, b, bl); p += bl; }
    if (cl) { memcpy(p, c, cl); p += cl; }
    if (dl) { memcpy(p, d, dl); }
    sha256(buf, n, out);
    if (buf != stackbuf) free(buf);
}

void ring_node_token(const uint8_t database_id[32], const uint8_t node_pubkey[32], uint8_t out[32]) {
    static const char dom[] = "nip666:node:v1";
    hash_parts(dom, sizeof dom - 1, database_id, 32, node_pubkey, 32, NULL, 0, out);
}

void ring_tag_key(const char *name, const char *value, uint8_t out[32]) {
    static const char dom[] = "nip666:tag:v1";
    size_t nl = strlen(name);
    char *nz = (char *) malloc(nl + 1);
    if (!nz) { memset(out, 0, 32); return; }
    memcpy(nz, name, nl + 1);                                  /* name || 0x00 */
    hash_parts(dom, sizeof dom - 1, nz, nl + 1, value, strlen(value), NULL, 0, out);
    free(nz);
}

typedef struct { uint8_t t[32]; int o; } pair_t;
static int cmp_pair(const void *a, const void *b) { return ring_cmp(((const pair_t *) a)->t, ((const pair_t *) b)->t); }

bool ring_build(ring_t *r, const uint8_t (*tokens)[32], const int *owners, size_t n) {
    memset(r, 0, sizeof *r);
    if (n == 0) return true;
    pair_t *p = (pair_t *) malloc(n * sizeof *p);
    r->tok = (uint8_t (*)[32]) malloc(n * 32);
    r->owner = (int *) malloc(n * sizeof(int));
    if (!p || !r->tok || !r->owner) { free(p); ring_free(r); return false; }
    for (size_t i = 0; i < n; i++) { memcpy(p[i].t, tokens[i], 32); p[i].o = owners[i]; }
    qsort(p, n, sizeof *p, cmp_pair);
    for (size_t i = 0; i < n; i++) {
        if (i && ring_cmp(p[i].t, p[i - 1].t) == 0) { free(p); ring_free(r); return false; }
        memcpy(r->tok[i], p[i].t, 32); r->owner[i] = p[i].o;
    }
    free(p);
    r->n = n;
    return true;
}

void ring_free(ring_t *r) {
    free(r->tok); free(r->owner);
    memset(r, 0, sizeof *r);
}

size_t ring_successor(const ring_t *r, const uint8_t k[32]) {
    size_t lo = 0, hi = r->n;                                  /* first token >= k */
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ring_cmp(r->tok[mid], k) < 0) lo = mid + 1; else hi = mid;
    }
    return lo == r->n ? 0 : lo;
}

size_t ring_predecessor(const ring_t *r, size_t i) { return i == 0 ? r->n - 1 : i - 1; }

uint32_t vshard_of(const uint8_t k[32], int bits) {
    if (bits <= 0) return 0;
    if (bits > RING_MAX_BITS) bits = RING_MAX_BITS;
    uint32_t top = (uint32_t) k[0] << 16 | (uint32_t) k[1] << 8 | k[2];
    return top >> (24 - bits);
}

void vshard_range(uint32_t shard, int bits, uint8_t first[32], uint8_t last[32]) {
    if (bits < 0) bits = 0;
    if (bits > RING_MAX_BITS) bits = RING_MAX_BITS;
    memset(first, 0x00, 32);
    memset(last, 0xff, 32);
    if (bits == 0) return;
    uint32_t top = shard << (24 - bits), mask = (1u << (24 - bits)) - 1;
    uint32_t lt = top | mask;
    first[0] = (uint8_t) (top >> 16); first[1] = (uint8_t) (top >> 8); first[2] = (uint8_t) top;
    last[0] = (uint8_t) (lt >> 16); last[1] = (uint8_t) (lt >> 8); last[2] = (uint8_t) lt;
}

int vshard_owner(const ring_t *r, uint32_t shard, int bits) {
    if (!r->n) return -1;
    uint8_t first[32], last[32];
    vshard_range(shard, bits, first, last);
    return r->owner[ring_successor(r, last)];
}

bool ring_from_hex(const char *hex, uint8_t out[32]) {
    return strnlen(hex, 65) == 64 && hex_decode(hex, 32, out);
}

/* ---- the acquisition ring (see ring.h) ---------------------------------- */
int ring_tier(int rtt_ms) {
    static const int max_ms[RING_TIERS - 1] = { 36, 72, 216 };   /* strictly below (CHORD-DSHT.html vectors) */
    if (rtt_ms < 0) return RING_TIERS - 1;
    for (int t = 0; t < RING_TIERS - 1; t++) if (rtt_ms < max_ms[t]) return t;
    return RING_TIERS - 1;
}

bool ring_key_parse(const char *s, size_t len, uint8_t out[32]) {
    char buf[80], hex[65];
    if (!s || len >= sizeof buf) return false;
    memcpy(buf, s, len); buf[len] = '\0';
    if (len == 64) {
        for (size_t i = 0; i < 64; i++) hex[i] = (char) (buf[i] >= 'A' && buf[i] <= 'F' ? buf[i] + 32 : buf[i]);
        hex[64] = '\0';
        return hex_decode(hex, 32, out);
    }
    return len == 63 && ng_config_decode_npub(buf, hex) && hex_decode(hex, 32, out);
}

void ring_public_database_id(uint8_t out[32]) {
    static const char label[] = "nip666:database:public-v1";
    sha256((const uint8_t *) label, sizeof label - 1, out);
}

void ring_relay_token(const uint8_t key[32], const char *url, uint8_t out[32]) {
    static const char dom[] = "nip666:relay:v1";
    uint8_t db[32];
    ring_public_database_id(db);
    hash_parts(dom, sizeof dom - 1, db, 32, key, 32, url, strlen(url), out);
}

typedef struct { int tier, demand, i; } slot_t;
static int cmp_slot(const void *a, const void *b) {
    const slot_t *x = (const slot_t *) a, *y = (const slot_t *) b;
    if (x->tier != y->tier) return x->tier < y->tier ? -1 : 1;
    if (x->demand != y->demand) return x->demand > y->demand ? -1 : 1;
    return x->i < y->i ? -1 : x->i > y->i;
}

int ring_slot_order(const int *tier, const int *demand, int n, int *out) {
    int k = 0;
    slot_t *s = n > 0 ? (slot_t *) malloc(sizeof *s * (size_t) n) : NULL;
    if (!s) return 0;
    for (int i = 0; i < n; i++)
        if (tier[i] >= 0 && demand[i] > 0) { s[k].tier = tier[i]; s[k].demand = demand[i]; s[k].i = i; k++; }
    qsort(s, (size_t) k, sizeof *s, cmp_slot);
    for (int i = 0; i < k; i++) out[i] = s[i].i;
    free(s);
    return k;
}

int ring_lookup(const ring_t *r, const uint8_t k[32], const int *tier_of, int want, int *out) {
    int got = 0;
    if (!r->n || want <= 0) return 0;
    size_t start = ring_successor(r, k);
    for (int t = 0; t < RING_TIERS && got < want; t++)
        for (size_t c = 0; c < r->n && got < want; c++) {
            int o = r->owner[(start + c) % r->n], ot = tier_of[o];
            if (ot < 0 || ot > t) continue;
            bool seen = false;
            for (int i = 0; i < got && !seen; i++) seen = out[i] == o;
            if (!seen) out[got++] = o;
        }
    return got;
}
