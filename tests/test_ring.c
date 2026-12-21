/* ring.c (Phase E keyspace): interval math with wraparound, Chord successor
 * ownership on the original 7.2 toy vector (in 256 bits), token and
 * tag-key derivations against fixed SHA-256 vectors, offline prefix ranges,
 * and a brute-force cross-check; the acquisition ring (t98u):
 * latency tiers, NIP-11 key parsing, successor lists, churn, nearest-ring-first lookups. */
#include "../src/util/ring.c"
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (c) printf("PASS " __VA_ARGS__); else { printf("FAIL " __VA_ARGS__); fails++; } printf("\n"); } while (0)

static void key(uint8_t k[32], uint8_t top, uint8_t fill) { memset(k, fill, 32); k[0] = top; }

static uint64_t rng = 88172645463325252ull;
static uint64_t xr(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static void rnd(uint8_t k[32]) { for (int i = 0; i < 32; i += 8) { uint64_t v = xr(); memcpy(k + i, &v, 8); } }

int main(void) {
    uint8_t a[32], b[32], c[32], k[32];
    /* toy vector: A=0x20, B=0x90, C=0xE0, then X=0x60 joins (top byte; rest 0) */
    uint8_t toks[4][32]; int own[4] = { 'A', 'B', 'C', 'X' };
    key(toks[0], 0x20, 0); key(toks[1], 0x90, 0); key(toks[2], 0xE0, 0); key(toks[3], 0x60, 0);
    ring_t r3, r4;
    CHECK(ring_build(&r3, (const uint8_t (*)[32]) toks, own, 3), "build 3-node ring");
    CHECK(ring_build(&r4, (const uint8_t (*)[32]) toks, own, 4), "build 4-node ring");
    key(k, 0x50, 0);
    CHECK(r3.owner[ring_successor(&r3, k)] == 'B', "before join: B owns (0x20, 0x90]");
    struct { uint8_t top; int want; } tv[] = { { 0x20, 'A' }, { 0x21, 'X' }, { 0x60, 'X' }, { 0x61, 'B' }, { 0x90, 'B' } };
    for (size_t i = 0; i < sizeof tv / sizeof tv[0]; i++) {
        key(k, tv[i].top, 0);
        CHECK(r4.owner[ring_successor(&r4, k)] == tv[i].want, "toy vector key 0x%02x -> %c", tv[i].top, tv[i].want);
    }
    key(k, 0xF0, 0);
    CHECK(r4.owner[ring_successor(&r4, k)] == 'A', "wraparound: 0xF0 -> A (past 0xE0)");
    key(k, 0x00, 0);
    CHECK(r4.owner[ring_successor(&r4, k)] == 'A', "key 0 -> smallest token A");
    size_t ix = ring_successor(&r4, toks[3]);
    CHECK(r4.owner[ring_predecessor(&r4, ix)] == 'A' && r4.owner[ring_successor(&r4, toks[3])] == 'X', "pred(X) = A, X covers (A, X]");
    /* interval math */
    key(a, 0x20, 0); key(b, 0x60, 0);
    key(k, 0x20, 0); CHECK(!ring_in_interval(k, a, b), "(lo, hi]: lo excluded");
    key(k, 0x60, 0); CHECK(ring_in_interval(k, a, b), "(lo, hi]: hi included");
    key(c, 0xE0, 0);
    key(k, 0xF0, 0); CHECK(ring_in_interval(k, c, a), "wrapping interval (0xE0, 0x20] holds 0xF0");
    key(k, 0x10, 0); CHECK(ring_in_interval(k, c, a), "wrapping interval holds 0x10");
    key(k, 0x50, 0); CHECK(!ring_in_interval(k, c, a), "wrapping interval excludes 0x50");
    CHECK(ring_in_interval(k, a, a), "lo == hi: the whole ring (single node)");
    /* duplicates refused */
    uint8_t dup[2][32]; int down[2] = { 1, 2 }; key(dup[0], 7, 7); key(dup[1], 7, 7);
    ring_t rd; CHECK(!ring_build(&rd, (const uint8_t (*)[32]) dup, down, 2), "duplicate token refused");
    CHECK(!ring_build(&rd, (const uint8_t (*)[32]) dup, down, SIZE_MAX), "oversized ring allocation refused");
    /* derivations */
    uint8_t t[32]; char hex[65];
    ring_tag_key("t", "nostr", t); hex_encode(t, 32, hex);
    CHECK(strcmp(hex, "a689fdf408287d9e1d61f356b3717ec9f95efd5b65188bff810e39465b649240") == 0, "tag key vector %s", hex);
    uint8_t back[32];
    CHECK(ring_from_hex(hex, back) && memcmp(back, t, 32) == 0, "hex round trip");
    CHECK(!ring_from_hex("ABCD", back), "uppercase / short hex refused");
    /* Offline segment prefixes */
    uint8_t f[32], l[32];
    ring_prefix_range(0x5, 4, f, l);
    CHECK(f[0] == 0x50 && f[31] == 0 && l[0] == 0x5f && l[1] == 0xff && l[31] == 0xff, "bits 4: shard 5 = [0x50.., 0x5fff..]");
    ring_prefix_range(0, 0, f, l);
    CHECK(f[0] == 0 && l[0] == 0xff && l[31] == 0xff, "bits 0: one shard, whole keyspace");
    ring_prefix_range(0xABCDEF, 24, f, l);
    CHECK(f[0] == 0xAB && f[2] == 0xEF && f[3] == 0 && l[2] == 0xEF && l[3] == 0xff, "bits 24");
    /* Random cross-check: binary search agrees with brute force. */
    enum { NN = 37 };
    uint8_t rt[NN][32]; int ro[NN];
    for (int i = 0; i < NN; i++) { rnd(rt[i]); ro[i] = i; }
    ring_t rr; ring_build(&rr, (const uint8_t (*)[32]) rt, ro, NN);
    int bad = 0;
    for (int it = 0; it < 20000; it++) {
        rnd(k);
        int best = -1;
        for (int i = 0; i < NN; i++)
            if (ring_cmp(rt[i], k) >= 0 && (best < 0 || ring_cmp(rt[i], rt[best]) < 0)) best = i;
        if (best < 0) { best = 0; for (int i = 1; i < NN; i++) if (ring_cmp(rt[i], rt[best]) < 0) best = i; }
        if (rr.owner[ring_successor(&rr, k)] != best) bad++;
    }
    CHECK(bad == 0, "20000 random keys: binary-search successor == brute force (%d bad)", bad);

    /* ---- the acquisition ring (XΞS t98u) ---- */
    {
        CHECK(ring_tier(0) == 0 && ring_tier(35) == 0 && ring_tier(36) == 1 && ring_tier(71) == 1 && ring_tier(72) == 2 &&
              ring_tier(215) == 2 && ring_tier(216) == 3 && ring_tier(5000) == 3 && ring_tier(-1) == 3,
              "latency rings: < 36, < 72, < 216 ms, else (and unknown) global (CHORD-DSHT.html vectors)");
        uint8_t npk[32], got[32];
        for (int i = 0; i < 32; i++) npk[i] = (uint8_t) (0xa0 + i);
        char nhex[65], up[65], np[64];
        hex_encode(npk, 32, nhex);
        for (int i = 0; i < 65; i++) up[i] = (char) (nhex[i] >= 'a' && nhex[i] <= 'f' ? nhex[i] - 32 : nhex[i]);
        CHECK(ring_key_parse(nhex, 64, got) && !memcmp(got, npk, 32), "NIP-11 self: 64 lowercase nhex");
        CHECK(ring_key_parse(up, 64, got) && !memcmp(got, npk, 32), "NIP-11 self: 64 uppercase nhex");
        CHECK(ng_config_encode_npub(nhex, np) && ring_key_parse(np, strlen(np), got) && !memcmp(got, npk, 32), "NIP-11 self: npub");
        np[10] = np[10] == 'q' ? 'p' : 'q';
        CHECK(!ring_key_parse(np, strlen(np), got), "npub with a bad checksum refused");
        CHECK(!ring_key_parse(nhex, 63, got) && !ring_key_parse("zz", 2, got) && !ring_key_parse("", 0, got), "short / non-hex keys refused");
        char badk[65]; memcpy(badk, nhex, 65); badk[5] = 'g';
        CHECK(!ring_key_parse(badk, 64, got), "64 chars with a non-hex digit refused");
        {   /* discovered-slot order: nearest ring first, then demand, then index; no demand / unusable skipped */
            int st[6] = { 2, 0, 0, -1, 3, 1 }, sd[6] = { 9, 1, 5, 7, 4, 0 }, so[6];
            int ns = ring_slot_order(st, sd, 6, so);
            CHECK(ns == 4 && so[0] == 2 && so[1] == 1 && so[2] == 0 && so[3] == 4,
                  "slot order: <36 ms (most demand first), then <216, then global; no demand / unusable skipped");
        }

        /* replication: 6 members at 0x10 .. 0x60, all tier 0 */
        uint8_t mt[6][32]; int mo[6] = { 0, 1, 2, 3, 4, 5 }, tier[6] = { 0, 0, 0, 0, 0, 0 }, out[8];
        for (int i = 0; i < 6; i++) key(mt[i], (uint8_t) (0x10 * (i + 1)), 0);
        ring_t m;
        CHECK(ring_build(&m, (const uint8_t (*)[32]) mt, mo, 6), "build 6-member ring");
        key(k, 0x25, 0);
        int n = ring_lookup(&m, k, tier, 3, out);
        CHECK(n == 3 && out[0] == 2 && out[1] == 3 && out[2] == 4, "successor list of 3: 0x30, 0x40, 0x50");
        key(k, 0x55, 0);
        n = ring_lookup(&m, k, tier, 3, out);
        CHECK(n == 3 && out[0] == 5 && out[1] == 0 && out[2] == 1, "successor list wraps: 0x60, 0x10, 0x20");
        CHECK(ring_lookup(&m, k, tier, 8, out) == 6, "want > members: every member once");
        /* churn: member 0x30 down (ineligible) -> its keys go to the next successor */
        tier[2] = -1; key(k, 0x25, 0);
        n = ring_lookup(&m, k, tier, 3, out);
        CHECK(n == 3 && out[0] == 3 && out[1] == 4 && out[2] == 5, "a member down: its arc moves to the successors");
        tier[2] = 0;
        /* latency: 0x30 global, 0x40 < 216, 0x50 < 36, the rest < 72 */
        tier[2] = 3; tier[3] = 2; tier[4] = 0; tier[0] = tier[1] = tier[5] = 1;
        n = ring_lookup(&m, k, tier, 3, out);
        CHECK(n == 3 && out[0] == 4 && out[1] == 5 && out[2] == 0, "nearest ring first: <36 (0x50), then <72 clockwise (0x60, 0x10)");
        for (int i = 0; i < 6; i++) tier[i] = 3;
        n = ring_lookup(&m, k, tier, 2, out);
        CHECK(n == 2 && out[0] == 2 && out[1] == 3, "only global members: the plain successor list");
        for (int i = 0; i < 6; i++) tier[i] = -1;
        CHECK(ring_lookup(&m, k, tier, 3, out) == 0, "no eligible member: no candidate");
        ring_t e; memset(&e, 0, sizeof e);
        CHECK(ring_lookup(&e, k, tier, 3, out) == 0, "empty ring: no candidate");
        ring_free(&m);

        /* brute force: lookup == sort by (tier, clockwise distance from the successor) */
        enum { MN = 40 };
        uint8_t bt[MN][32]; int bo[MN], bti[MN], bad3 = 0;
        for (int i = 0; i < MN; i++) { rnd(bt[i]); bo[i] = i; }
        ring_t br;
        CHECK(ring_build(&br, (const uint8_t (*)[32]) bt, bo, MN), "build 40-member ring");
        for (int iter = 0; iter < 5000; iter++) {
            for (int i = 0; i < MN; i++) bti[i] = (int) (xr() % 5) - 1;          /* -1 .. 3 */
            rnd(k);
            int want = 1 + (int) (xr() % 5), res[8];
            int nn = ring_lookup(&br, k, bti, want, res);
            size_t st0 = ring_successor(&br, k);
            int ref[MN], nr = 0;
            for (int tt = 0; tt < RING_TIERS; tt++)
                for (size_t cc = 0; cc < br.n; cc++) { int o = br.owner[(st0 + cc) % br.n]; if (bti[o] == tt) ref[nr++] = o; }
            if (nn != (nr < want ? nr : want)) bad3++;
            for (int i = 0; i < nn && i < nr; i++) if (res[i] != ref[i]) { bad3++; break; }
        }
        CHECK(bad3 == 0, "5000 random lookups == (tier, clockwise distance) order (%d badk)", bad3);
        ring_free(&br);
    }
    {   /* forward targets: closer to fk than self, nearest first, wraparound */
        uint8_t self[32] = {0}, fk[32] = {0}, fc[4][32] = {{0}};
        const uint8_t *cand[4] = { fc[0], fc[1], fc[2], fc[3] };
        int out[4];
        /* ring positions in the last byte: nodes 10, 50, 90, 200; self = 200 */
        self[31] = 200; fc[0][31] = 10; fc[1][31] = 50; fc[2][31] = 90; fc[3][31] = 200;
        fk[31] = 95;   /* clockwise from 95: 200 (self, the owner), 10, 50, 90 */
        CHECK(ring_closer_targets(self, fk, cand, 4, 2, out) == 0, "wrap: self is the owner, nothing closer");
        fk[31] = 205;  /* clockwise from 205: 10, 50, 90, 200 (self) */
        CHECK(ring_closer_targets(self, fk, cand, 4, 2, out) == 2 && out[0] == 0 && out[1] == 1,
              "wrap: fk past self, closest 10 then 50");
        fk[31] = 5;    /* clockwise from 5: 10, 50, 90, 200 */
        CHECK(ring_closer_targets(self, fk, cand, 4, 4, out) == 3 && out[0] == 0 && out[1] == 1 && out[2] == 2,
              "fk before all: three closer, self excluded");
        self[31] = 50; fk[31] = 60;  /* clockwise from 60: 90, 200, 10, 50 */
        fc[3][31] = 200;
        CHECK(ring_closer_targets(self, fk, cand, 4, 3, out) == 3 && out[0] == 2 && out[1] == 3 && out[2] == 0,
              "self in the middle: 90, 200, 10 closer than 50");
        fk[31] = 50;   /* fk == self: self is the owner, nothing is closer */
        CHECK(ring_closer_targets(self, fk, cand, 4, 3, out) == 0, "fk == self: no closer node");
        fk[31] = 51;   /* self 50 is just before fk: no node between */
        CHECK(ring_closer_targets(self, fk, cand, 4, 3, out) == 3 && out[0] == 2 && out[1] == 3 && out[2] == 0,
              "self just before fk: every other node is closer");
        cand[1] = NULL; fk[31] = 60;
        CHECK(ring_closer_targets(self, fk, cand, 4, 3, out) == 3 && out[0] == 2 && out[1] == 3 && out[2] == 0,
              "NULL candidate skipped (the skipped one is self anyway)");
        cand[1] = fc[1];
        CHECK(ring_closer_targets(self, fk, cand, 4, 3, out) == 3 && out[2] == 0, "unskipped: 10 is third");
        /* full 256-bit wrap: fk = 0xff..ff, self small */
        memset(self, 0, 32); memset(fk, 0xff, 32); memset(fc, 0, sizeof fc);
        self[31] = 7; fc[0][31] = 1; fc[1][31] = 3; fc[2][0] = 0x80; fc[3][31] = 9;
        CHECK(ring_closer_targets(self, fk, cand, 4, 3, out) == 2 && out[0] == 0 && out[1] == 1,
              "fk = 2^256-1: nodes 1 and 3 closer than 7, 9 and 2^255 not");
    }
    ring_free(&r3); ring_free(&r4); ring_free(&rr);
    printf("%s\n", fails ? "FAILED" : "all passed");
    return fails ? 1 : 0;
}
