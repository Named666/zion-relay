/* NIP-19 canonical pubkey parsing: 64 hex, npub and nprofile -> the same 32 bytes. */
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include "../src/util/ng_config.h"

static int fails;
#define CHECK(c, ...) do { if (c) printf("PASS " __VA_ARGS__); else { printf("FAIL " __VA_ARGS__); fails++; } printf("\n"); } while (0)

static const char cs[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static uint32_t step(uint32_t chk, unsigned v) {
    static const uint32_t g[] = { 0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3 };
    uint32_t top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (unsigned i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= g[i];
    return chk;
}
static void b32enc(const char *hrp, const uint8_t *data, size_t n, char *out) {
    uint8_t d[1024]; size_t dn = 0;
    unsigned bits = 0; uint32_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc = (acc << 8) | data[i]; bits += 8;
        while (bits >= 5) { bits -= 5; d[dn++] = (acc >> bits) & 31; }
    }
    if (bits) d[dn++] = (acc << (5 - bits)) & 31;
    uint32_t chk = 1;
    for (const char *h = hrp; *h; h++) chk = step(chk, (unsigned char) *h >> 5);
    chk = step(chk, 0);
    for (const char *h = hrp; *h; h++) chk = step(chk, (unsigned char) *h & 31);
    for (size_t i = 0; i < dn; i++) chk = step(chk, d[i]);
    for (int i = 0; i < 6; i++) chk = step(chk, 0);
    chk ^= 1;
    size_t p = 0;
    for (const char *h = hrp; *h; h++) out[p++] = *h;
    out[p++] = '1';
    for (size_t i = 0; i < dn; i++) out[p++] = cs[d[i]];
    for (int i = 0; i < 6; i++) out[p++] = cs[(chk >> (5 * (5 - i))) & 31];
    out[p] = 0;
}

int main(void) {
    uint8_t pk[32];
    for (int i = 0; i < 32; i++) pk[i] = (uint8_t) (i * 7 + 3);
    char hex[65];
    for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", pk[i]);
    uint8_t got[32];
    CHECK(ng_parse_pubkey_32(hex, got) && !memcmp(got, pk, 32), "64 hex decodes");
    char up[65];
    for (int i = 0; i < 65; i++) up[i] = (char) toupper((unsigned char) hex[i]);
    CHECK(ng_parse_pubkey_32(up, got) && !memcmp(got, pk, 32), "uppercase hex decodes to the same bytes");
    char npub[128];
    b32enc("npub", pk, 32, npub);
    CHECK(ng_parse_pubkey_32(npub, got) && !memcmp(got, pk, 32), "npub decodes to the same bytes");
    for (char *c = npub; *c; c++) *c = (char) toupper((unsigned char) *c);
    CHECK(ng_parse_pubkey_32(npub, got) && !memcmp(got, pk, 32), "uppercase NPUB decodes to the same bytes");

    uint8_t tlv[256]; size_t n = 0;
    tlv[n++] = 0; tlv[n++] = 32; memcpy(tlv + n, pk, 32); n += 32;
    char prof[512];
    b32enc("nprofile", tlv, n, prof);
    CHECK(ng_parse_pubkey_32(prof, got) && !memcmp(got, pk, 32), "nprofile without relays decodes to the same bytes");

    const char *r1 = "wss://relay.example.com", *r2 = "wss://nos.lol";
    tlv[n++] = 1; tlv[n++] = (uint8_t) strlen(r1); memcpy(tlv + n, r1, strlen(r1)); n += strlen(r1);
    tlv[n++] = 1; tlv[n++] = (uint8_t) strlen(r2); memcpy(tlv + n, r2, strlen(r2)); n += strlen(r2);
    b32enc("nprofile", tlv, n, prof);
    CHECK(ng_parse_pubkey_32(prof, got) && !memcmp(got, pk, 32), "nprofile with relay TLV entries decodes to the same bytes");

    /* relay entry first, then the key */
    n = 0;
    tlv[n++] = 1; tlv[n++] = (uint8_t) strlen(r1); memcpy(tlv + n, r1, strlen(r1)); n += strlen(r1);
    tlv[n++] = 0; tlv[n++] = 32; memcpy(tlv + n, pk, 32); n += 32;
    b32enc("nprofile", tlv, n, prof);
    CHECK(ng_parse_pubkey_32(prof, got) && !memcmp(got, pk, 32), "nprofile with the key after a relay decodes");

    n = 0;
    tlv[n++] = 0; tlv[n++] = 31; memcpy(tlv + n, pk, 31); n += 31;
    b32enc("nprofile", tlv, n, prof);
    CHECK(!ng_parse_pubkey_32(prof, got), "nprofile with a 31-byte key entry is rejected");

    n = 0;
    tlv[n++] = 1; tlv[n++] = (uint8_t) strlen(r1); memcpy(tlv + n, r1, strlen(r1)); n += strlen(r1);
    b32enc("nprofile", tlv, n, prof);
    CHECK(!ng_parse_pubkey_32(prof, got), "nprofile without a key entry is rejected");

    n = 0;
    tlv[n++] = 0; tlv[n++] = 32; memcpy(tlv + n, pk, 32); n += 20;   /* truncated TLV */
    b32enc("nprofile", tlv, n, prof);
    CHECK(!ng_parse_pubkey_32(prof, got), "nprofile with truncated TLV framing is rejected");

    n = 0;
    tlv[n++] = 0; tlv[n++] = 32; memcpy(tlv + n, pk, 32); n += 32;
    tlv[n++] = 0; tlv[n++] = 32; memcpy(tlv + n, pk, 32); n += 32;
    b32enc("nprofile", tlv, n, prof);
    CHECK(!ng_parse_pubkey_32(prof, got), "nprofile with two key entries is rejected");

    b32enc("nprofile", tlv, 34, prof);
    prof[strlen(prof) - 1] = prof[strlen(prof) - 1] == 'q' ? 'p' : 'q';
    CHECK(!ng_parse_pubkey_32(prof, got), "nprofile with a bad checksum is rejected");
    strcpy(prof, "note1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq");
    CHECK(!ng_parse_pubkey_32(prof, got), "other NIP-19 types are rejected");
    CHECK(!ng_parse_pubkey_32("xyz", got) && !ng_parse_pubkey_32(NULL, got), "garbage and NULL are rejected");
    printf("%s\n", fails ? "FAILED" : "all passed");
    return fails ? 1 : 0;
}
