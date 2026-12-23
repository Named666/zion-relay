#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"
#include "hex.h"

/* Test count_leading_zero_bits with valid hex */
static void test_count_leading_zero_bits(void) {
    /* Test: "00000001..." should give 31 leading zero bits (7 hex zeros = 28 bits + 3 bits for 0x1) */
    int result = count_leading_zero_bits("00000001");
    if (result == 31) {
        printf("PASS: count_leading_zero_bits '00000001' = 31\n");
    } else {
        printf("FAIL: count_leading_zero_bits '00000001' = %d (expected 31)\n", result);
    }
    
    /* Test: "1abc..." -> 0x1 = 0b0001: 3 leading zero bits (NIP-13 counts
     * bits, not hex digits; the old expectation of 0 was wrong and went
     * unnoticed because FAIL lines did not fail the run). */
    result = count_leading_zero_bits("1abc");
    if (result == 3) {
        printf("PASS: count_leading_zero_bits '1abc' = 3\n");
    } else {
        printf("FAIL: count_leading_zero_bits '1abc' = %d (expected 3)\n", result);
    }
    
    /* Test: NULL input */
    result = count_leading_zero_bits(NULL);
    if (result == 0) {
        printf("PASS: count_leading_zero_bits NULL = 0\n");
    } else {
        printf("FAIL: count_leading_zero_bits NULL = %d (expected 0)\n", result);
    }
    
    /* Test: invalid hex characters */
    result = count_leading_zero_bits("xyz");
    if (result == 0) {
        printf("PASS: count_leading_zero_bits 'xyz' = 0 (invalid hex)\n");
    } else {
        printf("FAIL: count_leading_zero_bits 'xyz' = %d (expected 0 for invalid hex)\n", result);
    }
}

/* Test signature_verify with valid inputs (requires initialized context) */
static void test_signature_verify(void) {
    /* This requires crypto_init() to be called first */
    printf("INFO: test_signature_verify - requires crypto_init first\n");
}

/* Relay key: BIP-340 test vector 1 (secret 3), sign -> verifies. */
static void test_relay_sign(void) {
    if (!crypto_init()) { printf("FAIL: crypto_init\n"); return; }
    int ok = !crypto_relay_key_load("zz") && !crypto_relay_pubkey() &&
             crypto_relay_key_load("0000000000000000000000000000000000000000000000000000000000000003") &&
             strcmp(crypto_relay_pubkey(), "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9") == 0;
    printf("%s: relay key load + pubkey\n", ok ? "PASS" : "FAIL");
    event_t ev; memset(&ev, 0, sizeof ev);
    ev.kind = 39000; ev.created_at = 1700000000;
    ev.tags_json = (char *) "[[\"d\",\"g1\"],[\"name\",\"caf\u00e9\"]]"; ev.tags_json_len = strlen(ev.tags_json);
    ev.content = (char *) "line\n\"q\""; ev.content_len = strlen(ev.content);
    ok = crypto_sign_event(&ev) && check_event_status(&ev) == CHECK_EVENT_OK &&
         strcmp(ev.pubkey, crypto_relay_pubkey()) == 0;
    printf("%s: crypto_sign_event -> check_event OK\n", ok ? "PASS" : "FAIL");
    ev.content = (char *) "tampered"; ev.content_len = 8;
    printf("%s: tampered -> BAD_ID\n", check_event_status(&ev) == CHECK_EVENT_BAD_ID ? "PASS" : "FAIL");
    crypto_relay_key_forget();
    printf("%s: forget\n", !crypto_relay_pubkey() && !crypto_sign_event(&ev) ? "PASS" : "FAIL");
    crypto_deinit();
}

/* hex_digit_ci (table) vs the plain definition for all 256 bytes; the
 * strict hex_digit agrees on everything but 'A'-'F'. */
static int test_hex_digits(void) {
    int bad = 0;
    for (int c = 0; c < 256; c++) {
        int want = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (hex_digit_ci((char) c) != want) bad++;
        if (hex_digit((char) c) != (c >= 'A' && c <= 'F' ? -1 : want)) bad++;
    }
    uint8_t a[4], b[4]; size_t n;
    if (!hex_to_bytes("00fFaA09", 8, a, 4, &n) || !hex_decode("00ffaa09", 4, b) || memcmp(a, b, 4)) bad++;
    if (hex_to_bytes("0g", 2, a, 4, &n) || hex_to_bytes("abc", 3, a, 4, &n) || hex_decode("0A", 1, a)) bad++;
    printf("%s: hex digit tables (%d mismatches)\n", bad ? "FAIL" : "PASS", bad);
    return bad;
}

static int test_sha256_paths(void) {
    int bad = 0;
    struct { const char *in; const char *want; } vecs[] = {
        { "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
        { "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
          "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1" },
    };
    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        uint8_t d1[32], d2[32];
        char h1[65], h2[65];
        sha256((const uint8_t *)vecs[i].in, strlen(vecs[i].in), d1);
        sha256_portable((const uint8_t *)vecs[i].in, strlen(vecs[i].in), d2);
        hex_encode(d1, 32, h1);
        hex_encode(d2, 32, h2);
        if (strcmp(h1, vecs[i].want) != 0 || strcmp(h2, vecs[i].want) != 0) {
            printf("FAIL: sha256 vec %zu got %s / %s want %s\n", i, h1, h2, vecs[i].want);
            bad++;
        }
    }
    uint8_t buf[1024];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
    for (size_t len = 0; len <= sizeof(buf); len++) {
        uint8_t d1[32], d2[32];
        sha256(buf, len, d1);
        sha256_portable(buf, len, d2);
        if (memcmp(d1, d2, 32) != 0) {
            printf("FAIL: sha256 vs portable mismatch at len=%zu\n", len);
            bad++;
            break;
        }
    }
    printf("%s: sha256 vectors + portable/shani parity (shani=%d, %d mismatches)\n",
           bad ? "FAIL" : "PASS", crypto_sha256_has_shani() ? 1 : 0, bad);
    return bad;
}

static size_t ref_escape(const char *s, char *out, size_t cap) {
    static const char hex[] = "0123456789abcdef";
    size_t n = 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"')        { out[n++] = '\\'; out[n++] = '"'; }
        else if (c == '\\') { out[n++] = '\\'; out[n++] = '\\'; }
        else if (c == '\b') { out[n++] = '\\'; out[n++] = 'b'; }
        else if (c == '\f') { out[n++] = '\\'; out[n++] = 'f'; }
        else if (c == '\n') { out[n++] = '\\'; out[n++] = 'n'; }
        else if (c == '\r') { out[n++] = '\\'; out[n++] = 'r'; }
        else if (c == '\t') { out[n++] = '\\'; out[n++] = 't'; }
        else if (c < 0x20) {
            out[n++] = '\\'; out[n++] = 'u'; out[n++] = '0'; out[n++] = '0';
            out[n++] = hex[c >> 4]; out[n++] = hex[c & 0xf];
        } else {
            out[n++] = (char)c;
        }
        if (n + 8 >= cap) return 0;
    }
    out[n] = '\0';
    return n;
}

static int test_event_digest(void) {
    int bad = 0;
    char ctrl[48];
    size_t cl = 0;
    for (int c = 1; c < 32; c++) ctrl[cl++] = (char)c;
    ctrl[cl++] = '"'; ctrl[cl++] = '\\'; ctrl[cl++] = '/'; ctrl[cl++] = '\0';

    char long_content[320];
    memset(long_content, 'x', sizeof(long_content) - 1);
    long_content[61] = '"'; long_content[62] = '\n'; long_content[63] = '\\';
    long_content[64] = 0x01; long_content[127] = '\t'; long_content[200] = '\r';
    long_content[sizeof(long_content) - 1] = '\0';

    struct {
        const char *name;
        time_t created_at;
        int kind;
        const char *tags_in;
        const char *tags_canon;
        const char *content;
    } cases[] = {
        { "empty", 0, 1, NULL, "[]", "" },
        { "empty_null_content", 1700000000, 0, "[]", "[]", NULL },
        { "escapes_and_slash", 1700000001, 1, "[[\"t\",\"a/b\"],[\"e\",\"00\"]]",
          "[[\"t\",\"a/b\"],[\"e\",\"00\"]]", "a/b \"q\" \\ \b\f\n\r\t" },
        { "all_ctrl_chars", 1700000002, 1, "[]", "[]", ctrl },
        { "utf8_unicode", 1700000003, 1, "[[\"subject\",\"caf\\u00e9\"]]",
          "[[\"subject\",\"caf\xc3\xa9\"]]", "caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e \xf0\x9f\x9a\x80" },
        { "noncanon_ws_and_slash", 1700000004, 30023,
          "[ [ \"d\" , \"a\\/b\" ] , [ \"p\" , \"1234\" , \"wss:\\/\\/r.example\" ] ]",
          "[[\"d\",\"a/b\"],[\"p\",\"1234\",\"wss://r.example\"]]", "body" },
        { "noncanon_surrogate_pair", 1700000005, 1,
          "[[\"emoji\",\"\\uD83D\\uDE00\"],[]]",
          "[[\"emoji\",\"\xf0\x9f\x98\x80\"],[]]", "hi" },
        { "long_block_boundary", 1700000006, 1,
          "[[\"a\",\"b\",\"c\",\"d\"],[\"e\",\"f\"]]",
          "[[\"a\",\"b\",\"c\",\"d\"],[\"e\",\"f\"]]", long_content },
    };

    const char *pk = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        event_t ev;
        memset(&ev, 0, sizeof(ev));
        memcpy(ev.pubkey, pk, 65);
        ev.created_at = cases[i].created_at;
        ev.kind = cases[i].kind;
        ev.tags_json = (char *)cases[i].tags_in;
        ev.content = (char *)cases[i].content;

        char esc[4096], ser[8192];
        ref_escape(cases[i].content ? cases[i].content : "", esc, sizeof(esc));
        int n = snprintf(ser, sizeof(ser), "[0,\"%s\",%lld,%d,%s,\"%s\"]",
                         pk, (long long)cases[i].created_at, cases[i].kind,
                         cases[i].tags_canon, esc);
        uint8_t want[32], got[32];
        sha256_portable((const uint8_t *)ser, (size_t)n, want);
        if (!crypto_event_digest(&ev, got) || memcmp(want, got, 32) != 0) {
            char hw[65], hg[65];
            hex_encode(want, 32, hw); hex_encode(got, 32, hg);
            printf("FAIL: event_digest(%s) got %s want %s\n", cases[i].name, hg, hw);
            bad++;
        }
    }
    printf("%s: event_digest reference parity (%zu cases, %d mismatches)\n",
           bad ? "FAIL" : "PASS", sizeof(cases) / sizeof(cases[0]), bad);
    return bad;
}

int main(void) {
    printf("Running crypto tests...\n");
    if (test_hex_digits()) return 1;
    if (test_sha256_paths()) return 1;
    if (test_event_digest()) return 1;
    test_count_leading_zero_bits();
    test_signature_verify();
    test_relay_sign();
    printf("Crypto tests complete.\n");
    return 0;
}
