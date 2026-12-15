/* ring.c (Phase E keyspace): interval math with wraparound, Chord successor
 * ownership on the ARCHITECTURE-1.md 7.2 toy vector (in 256 bits), the tag-key
 * derivation against a fixed SHA-256 vector, virtual shard ranges,
 * split consistency and a brute-force cross-check; the acquisition ring (t98u):
 * latency tiers, NIP-11 key parsing, position = the key (t101u), successor lists, churn,
 * nearest-ring-first lookups. */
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
    /* duplicates: one owner per coordinate, the first given (t101u: relays stating one key) */
    uint8_t dup[3][32]; int down[3] = { 1, 2, 3 }; key(dup[0], 7, 7); key(dup[1], 9, 9); key(dup[2], 7, 7);
    ring_t rd; CHECK(ring_build(&rd, (const uint8_t (*)[32]) dup, down, 3) && rd.n == 2, "duplicate token: one position");
    key(k, 7, 7);
    CHECK(rd.owner[ring_successor(&rd, k)] == 1, "duplicate token: the first given owns it");
    { uint8_t d2[2][32]; int o2[2] = { 3, 1 }; memcpy(d2[0], dup[2], 32); memcpy(d2[1], dup[0], 32); ring_t rd2;
      CHECK(ring_build(&rd2, (const uint8_t (*)[32]) d2, o2, 2) && rd2.n == 1 && rd2.owner[0] == 3, "duplicate token: input order decides, not the owner value");
      ring_free(&rd2); }
    ring_free(&rd);
    /* derivations */
    uint8_t t[32]; char hex[65];
    ring_tag_key("t", "nostr", t); hex_encode(t, 32, hex);
    CHECK(strcmp(hex, "a689fdf408287d9e1d61f356b3717ec9f95efd5b65188bff810e39465b649240") == 0, "tag key vector %s", hex);
    uint8_t back[32];
    CHECK(ring_from_hex(hex, back) && memcmp(back, t, 32) == 0, "hex round trip");
    CHECK(!ring_from_hex("ABCD", back), "uppercase / short hex refused");
    /* virtual shards */
    uint8_t f[32], l[32];
    vshard_range(0x5, 4, f, l);
    CHECK(f[0] == 0x50 && f[31] == 0 && l[0] == 0x5f && l[1] == 0xff && l[31] == 0xff, "bits 4: shard 5 = [0x50.., 0x5fff..]");
    key(k, 0x5a, 0x33); CHECK(vshard_of(k, 4) == 5 && vshard_of(k, 8) == 0x5a && vshard_of(k, 0) == 0, "vshard_of by top bits");
    vshard_range(0, 0, f, l);
    CHECK(f[0] == 0 && l[0] == 0xff && l[31] == 0xff, "bits 0: one shard, whole keyspace");
    vshard_range(0xABCDEF, 24, f, l);
    CHECK(f[0] == 0xAB && f[2] == 0xEF && f[3] == 0 && l[2] == 0xEF && l[3] == 0xff, "bits 24");
    /* toy vector by shard: tokens at a shard's last key reproduce 7.2 exactly */
    uint8_t vt[4][32];
    for (int i = 0; i < 4; i++) { vshard_range(toks[i][0], 8, f, l); memcpy(vt[i], l, 32); }
    ring_t rv; ring_build(&rv, (const uint8_t (*)[32]) vt, own, 4);
    int ok = vshard_owner(&rv, 0x20, 8) == 'A' && vshard_owner(&rv, 0x21, 8) == 'X' && vshard_owner(&rv, 0x60, 8) == 'X'
          && vshard_owner(&rv, 0x61, 8) == 'B' && vshard_owner(&rv, 0x90, 8) == 'B' && vshard_owner(&rv, 0xF0, 8) == 'A';
    CHECK(ok, "shard owners (bits 8, tokens on shard ends) = toy vector");
    /* random cross-check: successor == brute force; every key of a shard
     * without an inner token has the shard's owner; a split keeps owners */
    enum { NN = 37 };
    uint8_t rt[NN][32]; int ro[NN];
    for (int i = 0; i < NN; i++) { rnd(rt[i]); ro[i] = i; }
    ring_t rr; ring_build(&rr, (const uint8_t (*)[32]) rt, ro, NN);
    int bad = 0, bad2 = 0;
    for (int it = 0; it < 20000; it++) {
        rnd(k);
        int best = -1;
        for (int i = 0; i < NN; i++)
            if (ring_cmp(rt[i], k) >= 0 && (best < 0 || ring_cmp(rt[i], rt[best]) < 0)) best = i;
        if (best < 0) { best = 0; for (int i = 1; i < NN; i++) if (ring_cmp(rt[i], rt[best]) < 0) best = i; }
        if (rr.owner[ring_successor(&rr, k)] != best) bad++;
        int bits = 12;
        uint32_t s = vshard_of(k, bits);
        vshard_range(s, bits, f, l);
        size_t si = ring_successor(&rr, f);
        bool inner = ring_cmp(rr.tok[si], f) >= 0 && ring_cmp(rr.tok[si], l) < 0;
        if (!inner && rr.owner[ring_successor(&rr, k)] != vshard_owner(&rr, s, bits)) bad2++;
        if (!inner && (vshard_owner(&rr, s * 2, bits + 1) != vshard_owner(&rr, s, bits) ||
                       vshard_owner(&rr, s * 2 + 1, bits + 1) != vshard_owner(&rr, s, bits))) bad2++;
    }
    CHECK(bad == 0, "20000 random keys: binary-search successor == brute force (%d bad)", bad);
    CHECK(bad2 == 0, "shards without an inner token: one owner for all keys, kept by a split (%d bad)", bad2);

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
        /* a relay's position is its key itself (t101u): self, else pubkey, else owner; hex or npub, same 32 bytes */
        {
            uint8_t ks[32], kp[32], ko[32], p1[32], p2[32];
            char hs[65], hp[65], ho[65], ns[64], no[64];
            memset(ks, 0x11, 32); memset(kp, 0x22, 32); memset(ko, 0x33, 32);
            hex_encode(ks, 32, hs); hex_encode(kp, 32, hp); hex_encode(ko, 32, ho);
            CHECK(ng_config_encode_npub(hs, ns) && ng_config_encode_npub(ho, no), "npub encode");
            CHECK(ring_member_key(hs, NULL, NULL, p1) && ring_member_key(ns, NULL, NULL, p2) && !memcmp(p1, p2, 32) && !memcmp(p1, ks, 32),
                  "npub and hex give the same position: the raw 32-byte key, no hash");
            CHECK(ring_member_key(hs, hp, ho, p1) && !memcmp(p1, ks, 32), "self beats pubkey and owner");
            CHECK(ring_member_key(NULL, hp, no, p1) && !memcmp(p1, kp, 32), "pubkey beats owner");
            CHECK(ring_member_key(NULL, NULL, no, p1) && !memcmp(p1, ko, 32), "owner (npub) alone: its key");
            CHECK(ring_member_key("not-a-key", "", ho, p1) && !memcmp(p1, ko, 32), "invalid self / pubkey fall through to owner");
            CHECK(!ring_member_key(NULL, NULL, NULL, p1) && !ring_member_key("x", "zz", "npub1nope", p1),
                  "no valid key: no position (the relay is not admitted)");
            uint8_t mk[2][32]; int mo2[2] = { 0, 1 }; ring_t mr;
            memcpy(mk[0], ks, 32); memcpy(mk[1], kp, 32);
            CHECK(ring_build(&mr, (const uint8_t (*)[32]) mk, mo2, 2) && !memcmp(mr.tok[0], ks, 32) && !memcmp(mr.tok[1], kp, 32),
                  "ring tokens are the keys as given");
            uint8_t au[32]; memset(au, 0x15, 32);
            CHECK(mr.owner[ring_successor(&mr, au)] == 1, "author pubkey 0x15.. looked up against relay keys directly: 0x22.. succeeds it");
            ring_free(&mr);
        }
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
    ring_free(&r3); ring_free(&r4); ring_free(&rv); ring_free(&rr);
    printf("%s\n", fails ? "FAILED" : "all passed");
    return fails ? 1 : 0;
}
