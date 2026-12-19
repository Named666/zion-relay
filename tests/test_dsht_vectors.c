/* Shared Chord-DSHT ring conformance vectors (ZIT-07 section 16).
 * Loads tests/fixtures/dsht-ring-vectors.json, the fixture shared with the
 * ZION client, and checks ring.c against it: member decoding and sorted
 * order, 2^256 clockwise distance (wraparound, equality), owner + R holder
 * placement (R = 3 and R = 1), and the four latency tiers.
 * Usage: test_dsht_vectors [path-to-fixture] (default tests/fixtures/...). */
#include "ring.h"
#include "json_lite.h"
#include "hex.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (c) printf("PASS " __VA_ARGS__); else { printf("FAIL " __VA_ARGS__); fails++; } printf("\n"); } while (0)

enum { MAX_MEMBERS = 16 };

static char labels[MAX_MEMBERS][16];
static uint8_t keys[MAX_MEMBERS][32];
static size_t nmembers;

/* A quoted token holding exactly 64 lowercase hex digits -> 32 bytes. */
static bool tok_key(jstr_t t, uint8_t out[32]) {
    char hex[65];
    if (!t.buf || t.len != 66 || t.buf[0] != '"') return false;
    memcpy(hex, t.buf + 1, 64); hex[64] = '\0';   /* ring_from_hex wants a terminated string */
    return ring_from_hex(hex, out);
}

/* A quoted label token -> member index, or -1. */
static int tok_member(jstr_t t) {
    for (size_t i = 0; i < nmembers; i++) {
        size_t n = strlen(labels[i]);
        if (t.buf && t.len == n + 2 && t.buf[0] == '"' && !memcmp(t.buf + 1, labels[i], n)) return (int) i;
    }
    return -1;
}

/* A placement owner / holder: a quoted member label (M0..M4) or the
 * member's quoted 64-hex key, as in the shared ZION fixture -> index, or -1. */
static int tok_member_ref(jstr_t t) {
    int m = tok_member(t);
    uint8_t k[32];
    if (m >= 0 || !tok_key(t, k)) return m;
    for (size_t i = 0; i < nmembers; i++)
        if (!memcmp(keys[i], k, 32)) return (int) i;
    return -1;
}

static bool tok_int(jstr_t t, long *out) {
    if (!t.buf || !t.len || t.len > 15) return false;
    char tmp[16];
    memcpy(tmp, t.buf, t.len); tmp[t.len] = '\0';
    char *end; long v = strtol(tmp, &end, 10);
    if (*end) return false;
    *out = v;
    return true;
}

static void tok_text(jstr_t t, char *out, size_t cap) {
    size_t n = t.buf && t.len >= 2 ? t.len - 2 : 0;
    if (n >= cap) n = cap - 1;
    if (n) memcpy(out, t.buf + 1, n);
    out[n] = '\0';
}

/* out = (b - a) mod 2^256, byte-wise with borrow (big-endian). */
static void clockwise_distance(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int d = (int) b[i] - (int) a[i] - borrow;
        borrow = d < 0;
        out[i] = (uint8_t) (d & 0xff);
    }
}

/* out = a + b mod 2^256. */
static void add256(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    unsigned carry = 0;
    for (int i = 31; i >= 0; i--) {
        unsigned s = (unsigned) a[i] + (unsigned) b[i] + carry;
        carry = s >> 8;
        out[i] = (uint8_t) (s & 0xff);
    }
}

static char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *buf = NULL; size_t n = 0, cap = 0;
    for (;;) {
        if (n == cap) {
            cap = cap ? cap * 2 : 8192;
            char *nb = realloc(buf, cap + 1);
            if (!nb) { free(buf); fclose(f); return NULL; }
            buf = nb;
        }
        size_t got = fread(buf + n, 1, cap - n, f);
        n += got;
        if (got == 0) break;
    }
    fclose(f);
    if (buf) buf[n] = '\0';
    *len = n;
    return buf;
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "tests/fixtures/dsht-ring-vectors.json";
    size_t len = 0;
    char *text = slurp(path, &len);
    CHECK(text != NULL, "open fixture %s", path);
    if (!text) return 1;
    CHECK(jl_valid(text, len), "fixture is strict JSON");
    jstr_t doc = jl_str_n(text, len);
    double v = 0;
    CHECK(jl_get_num(doc, "$.version", &v) && v == 1, "version 1");
    CHECK(jl_get_num(doc, "$.ring_bits", &v) && v == 256, "ring_bits 256 (2^256 wraparound, not the curve order)");

    /* members */
    jstr_t members = jl_get_tok(doc, "$.members"), key, val;
    size_t o = 0;
    while (members.buf && (o = jl_next(members, o, &key, &val)) != 0) {
        if (nmembers == MAX_MEMBERS || !key.buf || key.len < 3 || key.len > 17) { CHECK(false, "member entry shape"); break; }
        memcpy(labels[nmembers], key.buf + 1, key.len - 2); labels[nmembers][key.len - 2] = '\0';
        if (!tok_key(val, keys[nmembers])) { CHECK(false, "member %s is 64 lowercase hex", labels[nmembers]); break; }
        nmembers++;
    }
    CHECK(nmembers == 5, "5 members M0..M4 decoded (%zu)", nmembers);

    int owners[MAX_MEMBERS];
    for (size_t i = 0; i < nmembers; i++) owners[i] = (int) i;
    ring_t ring;
    bool built = nmembers && ring_build(&ring, (const uint8_t (*)[32]) keys, owners, nmembers);
    CHECK(built, "ring_build over the members");
    if (!built) { free(text); return 1; }

    /* sorted order */
    jstr_t order = jl_get_tok(doc, "$.sorted_order");
    size_t norder = 0; o = 0;
    while (order.buf && (o = jl_next(order, o, &key, &val)) != 0) {
        int m = tok_member(val);
        char name[32]; tok_text(val, name, sizeof name);
        CHECK(m >= 0 && norder < ring.n && ring.owner[norder] == m, "sorted_order[%zu] = %s", norder, name);
        norder++;
    }
    CHECK(norder == ring.n, "sorted_order lists every member (%zu)", norder);

    /* clockwise distances */
    jstr_t dists = jl_get_tok(doc, "$.clockwise_distances");
    size_t nd = 0; o = 0;
    while (dists.buf && (o = jl_next(dists, o, &key, &val)) != 0) {
        uint8_t a[32], b[32], want[32], got[32], back[32];
        bool ok = tok_key(jl_get_tok(val, "$.from"), a) && tok_key(jl_get_tok(val, "$.to"), b) &&
                  tok_key(jl_get_tok(val, "$.distance"), want);
        char fa[65] = "", fb[65] = "", fg[65] = "", fw[65] = "";
        if (ok) {
            clockwise_distance(a, b, got);
            add256(a, want, back);
            /* from + distance wraps back to "to" on the 2^256 ring */
            ok = !memcmp(got, want, 32) && !memcmp(back, b, 32);
            hex_encode(a, 32, fa); hex_encode(b, 32, fb); hex_encode(got, 32, fg); hex_encode(want, 32, fw);
        }
        CHECK(ok, "distance %s -> %s = %s (want %s)", fa, fb, fg, fw);
        nd++;
    }
    CHECK(nd == 5, "5 clockwise distance cases (%zu)", nd);

    /* placements: owner + R clockwise holders */
    jstr_t places = jl_get_tok(doc, "$.placements");
    size_t np = 0; o = 0;
    while (places.buf && (o = jl_next(places, o, &key, &val)) != 0) {
        uint8_t k[32]; long R = -1;
        char fk[65]; tok_text(jl_get_tok(val, "$.key"), fk, sizeof fk);
        bool ok = tok_key(jl_get_tok(val, "$.key"), k) && tok_int(jl_get_tok(val, "$.replicas"), &R) && R >= 0;
        size_t owner_pos = ok ? ring_successor(&ring, k) : 0;
        int owner = tok_member_ref(jl_get_tok(val, "$.owner"));
        ok = ok && owner >= 0 && ring.owner[owner_pos] == owner;
        jstr_t holders = jl_get_tok(val, "$.holders");
        size_t nh = 0, q = 0; jstr_t hk, hv;
        char list[MAX_MEMBERS * 4] = "";
        while (holders.buf && (q = jl_next(holders, q, &hk, &hv)) != 0) {
            int h = tok_member_ref(hv);
            size_t pos = (owner_pos + nh) % ring.n;
            if (!ok || h < 0 || ring.owner[pos] != h) ok = false;
            if (h >= 0) {
                size_t used = strlen(list);
                snprintf(list + used, sizeof list - used, "%s%s", nh ? " " : "", labels[h]);
            }
            nh++;
        }
        size_t want_n = ok && (size_t) R + 1 < ring.n ? (size_t) R + 1 : ring.n;
        ok = ok && nh == want_n;
        /* ring_holds_range agrees: listed holders hold, everyone else does not */
        for (size_t i = 0; ok && i < ring.n; i++) {
            size_t cw = i >= owner_pos ? i - owner_pos : ring.n - (owner_pos - i);
            if (ring_holds_range(ring.n, i, owner_pos, (size_t) R) != (cw < nh)) ok = false;
        }
        CHECK(ok, "placement key %s R=%ld owner %s holders [%s]", fk, R, owner >= 0 ? labels[owner] : "?", list);
        np++;
    }
    CHECK(np == 14, "14 placement cases (7 keys x R=3, R=1) (%zu)", np);

    /* latency tiers */
    jstr_t lt = jl_get_tok(doc, "$.latency_tiers");
    jstr_t th = jl_get_tok(lt, "$.thresholds_ms");
    long thr[3] = { 0, 0, 0 }; size_t nth = 0; o = 0;
    while (th.buf && (o = jl_next(th, o, &key, &val)) != 0) { if (nth < 3 && !tok_int(val, &thr[nth])) thr[nth] = -1; nth++; }
    CHECK(nth == 3 && thr[0] == 36 && thr[1] == 72 && thr[2] == 216, "tier thresholds 36, 72, 216 ms");
    jstr_t cases = jl_get_tok(lt, "$.cases");
    size_t nc = 0; o = 0;
    while (cases.buf && (o = jl_next(cases, o, &key, &val)) != 0) {
        long rtt = -1, tier = -1;
        jstr_t rt = jl_get_tok(val, "$.rtt_ms");
        bool unknown = rt.buf && rt.len == 4 && !memcmp(rt.buf, "null", 4);   /* unknown RTT */
        bool ok = (unknown || tok_int(rt, &rtt)) && tok_int(jl_get_tok(val, "$.tier"), &tier);
        if (unknown) rtt = -1;
        int got = ok ? ring_tier((int) rtt) : -1;
        long expect = rtt < 0 ? 3 : rtt < thr[0] ? 0 : rtt < thr[1] ? 1 : rtt < thr[2] ? 2 : 3;
        ok = ok && got == tier && expect == tier;
        if (unknown) CHECK(ok, "rtt unknown -> tier %ld (ring_tier %d)", tier, got);
        else CHECK(ok, "rtt %ld ms -> tier %ld (ring_tier %d)", rtt, tier, got);
        nc++;
    }
    CHECK(nc == 9, "9 latency tier cases incl. 0, 1000 ms and unknown (%zu)", nc);
    CHECK(ring_tier(-1) == 3, "unknown RTT -> global tier 3");

    ring_free(&ring);
    free(text);
    printf("%s\n", fails ? "dsht vectors: FAIL" : "dsht vectors: all PASS");
    return fails ? 1 : 0;
}
