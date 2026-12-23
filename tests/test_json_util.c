#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "json_util.h"

/* Regression: append_string() used to cap the ids/authors array at 32 slots
 * (capacity passed by value, never updated) while parse_string_array()
 * allowed 256 entries -> heap buffer overflow from a single REQ filter with
 * >= 33 ids. Run under a heap debugger/ASAN for full effect; the count and
 * content checks below catch the accounting part deterministically. */
static void test_filter_many_ids(void) {
    size_t n = 40;
    size_t cap = n * 70 + 32;
    char *buf = (char *) malloc(cap);
    if (!buf) { printf("FAIL: out of memory\n"); return; }
    size_t off = (size_t) snprintf(buf, cap, "{\"ids\":[");
    for (size_t i = 0; i < n; i++)
        off += (size_t) snprintf(buf + off, cap - off, "%s\"%016llx%016llx%016llx%016llx\"",
                                 i ? "," : "",
                                 (unsigned long long) (0x1111111111111111ull * (i + 1)),
                                 (unsigned long long) (0x2222222222222222ull * (i + 1)),
                                 (unsigned long long) (0x3333333333333333ull * (i + 1)),
                                 (unsigned long long) (0x4444444444444444ull * (i + 1)));
    snprintf(buf + off, cap - off, "]}");

    filter_t filter;
    bool ok = json_parse_filter(buf, &filter);
    if (!ok) {
        printf("FAIL: filter with 40 ids should parse\n");
    } else if (filter.ids_count != n) {
        printf("FAIL: ids_count=%zu expected %zu\n", filter.ids_count, n);
        filter_release(&filter);
    } else {
        int intact = 1;
        for (size_t i = 0; i < filter.ids_count && intact; i++) {
            char expected[65];
            snprintf(expected, sizeof(expected), "%016llx%016llx%016llx%016llx",
                     (unsigned long long) (0x1111111111111111ull * (i + 1)),
                     (unsigned long long) (0x2222222222222222ull * (i + 1)),
                     (unsigned long long) (0x3333333333333333ull * (i + 1)),
                     (unsigned long long) (0x4444444444444444ull * (i + 1)));
            if (strcmp(filter.ids[i], expected) != 0) intact = 0;
        }
        printf("%s: filter with 40 ids parses intact\n", intact ? "PASS" : "FAIL");
        filter_release(&filter);
    }
    free(buf);
}

/* Regression (was a stack smash with the fixed 64 KiB buffer): serializing
 * events with ~65.3 KB of tags must produce complete, NUL-terminated JSON
 * whose length matches the builder's position. The builder now grows. */
static void test_serialize_huge_tags_terminated(void) {
    event_t event;
    memset(&event, 0, sizeof(event));
    strcpy(event.id,     "0000000000000000000000000000000000000000000000000000000000000000");
    strcpy(event.pubkey, "1111111111111111111111111111111111111111111111111111111111111111");
    strcpy(event.sig,     "2222222222222222222222222222222222222222222222222222222222222222"
                          "2222222222222222222222222222222222222222222222222222222222222222");
    event.created_at = 1700000000;
    event.kind = 1;
    event.content = (char *) "hi";
    event.content_len = 2;

    int pass = 1;
    char *tags = (char *) malloc(65340 + 1);
    if (!tags) { printf("FAIL: out of memory\n"); return; }
    for (size_t tags_len = 65200; tags_len <= 65340 && pass; tags_len++) {
        size_t off = 0;
        tags[off++] = '[';
        int first = 1;
        while (off + 10 <= tags_len - 1) {
            if (!first) tags[off++] = ',';
            first = 0;
            memcpy(tags + off, "[\"t\",\"x\"]", 9);
            off += 9;
        }
        while (off < tags_len - 1) tags[off++] = ' ';
        tags[tags_len - 1] = ']';
        tags[tags_len] = '\0';
        event.tags_json = tags;
        event.tags_json_len = tags_len;

        json_builder_t b;
        json_builder_start(&b);
        json_builder_append_string(&b, "EVENT");
        json_builder_append_string(&b, "sub");
        json_serialize_event(&event, &b);
        const char *out = json_builder_finish(&b);
        size_t want = json_serialized_event_size(&event) + strlen("[\"EVENT\",\"sub\",]");
        if (!out || strlen(out) != json_builder_length(&b) || strlen(out) != want ||
            memcmp(out + strlen(out) - 2, "}]", 2) != 0) {
            printf("FAIL: incomplete serialization at tags_len=%zu\n", tags_len);
            pass = 0;
        }
        json_builder_free(&b);
    }
    free(tags);
    printf("%s: serialization of ~65 KB tags is complete and terminated\n",
           pass ? "PASS" : "FAIL");
}

/* Regression: validate_event_tags() and check_event()'s tag scanner
 * (parse_tags_json in crypto.c) must agree on the per-tag element cap;
 * events carrying oversized tags must be rejected at parse time. */
static void test_event_with_oversized_tag_rejected(void) {
    char *tags = (char *) malloc(65536);
    char *wire = (char *) malloc(65536 + 512);
    if (!tags || !wire) { printf("FAIL: out of memory\n"); free(tags); free(wire); return; }
    size_t off = (size_t) snprintf(tags, 65536, "[[");
    for (int i = 0; i < 300; i++)
        off += (size_t) snprintf(tags + off, 65536 - off, "%s\"x\"", i ? "," : "");
    off += (size_t) snprintf(tags + off, 65536 - off, "],"
            "[\"p\",\"%064d\"]]", 0);
    (void) off;

    snprintf(wire, 65536 + 512,
             "{\"id\":\"%064d\",\"pubkey\":\"%064d\",\"created_at\":1700000000,"
             "\"kind\":1,\"tags\":%s,\"content\":\"hi\",\"sig\":\"%0128d\"}",
             0, 1, tags, 0);

    event_t parsed;
    if (json_parse_event(wire, &parsed)) {
        printf("FAIL: event with a >%d-element tag must be rejected\n", MAX_TAG_ELEMENTS);
        event_release(&parsed);
    } else {
        printf("PASS: event with a >%d-element tag rejected at parse time\n",
               MAX_TAG_ELEMENTS);
    }
    free(tags);
    free(wire);
}

static void test_parse_string_array_hex64(void) {
    filter_t filter;
    if (json_parse_filter("{\"ids\": [\"short\"]}", &filter)) {
        printf("FAIL: short hex id must be rejected\n");
        filter_release(&filter);
        return;
    }
    printf("PASS: short hex id rejected\n");
}

static void test_filter_empty_is_match_all(void) {
    /* NIP-01: a filter object with no keys matches everything. It must parse
     * successfully and carry no explicit limit. */
    filter_t filter;
    if (!json_parse_filter("{}", &filter)) {
        printf("FAIL: empty filter should parse as match-all\n");
        return;
    }
    printf("%s: empty filter parses as match-all (no limit set, %d)\n",
           !filter.limit_set ? "PASS" : "FAIL", filter.limit);
    filter_release(&filter);
}

static void test_builder_key_number_format(void) {
    json_builder_t builder;
    json_builder_start(&builder);
    json_builder_object_key_number(&builder, "count", 42);
    const char *result = json_builder_finish(&builder);
    printf("%s: builder key-number format\n",
           result && strstr(result, "\"count\":42") ? "PASS" : "FAIL");
    json_builder_free(&builder);
}

/* Invariant: json_serialized_event_size() must exactly predict the number
 * of bytes json_serialize_event() writes, so the publish-time rejection in
 * nip01 guarantees every stored event fits the fixed response buffer. */
static void test_serialized_size_matches(void) {
    const char *contents[] = {"plain", "with/slash", "quote\" and\\back",
                              "control\n\t\x01\x1f", "unicode: \xc3\xa9"};
    int pass = 1;
    for (size_t i = 0; i < sizeof(contents) / sizeof(contents[0]) && pass; i++) {
        event_t event;
        memset(&event, 0, sizeof(event));
        strcpy(event.id,     "0000000000000000000000000000000000000000000000000000000000000000");
        strcpy(event.pubkey, "1111111111111111111111111111111111111111111111111111111111111111");
        strcpy(event.sig,     "2222222222222222222222222222222222222222222222222222222222222222"
                              "2222222222222222222222222222222222222222222222222222222222222222");
        event.created_at = 1700000000;
        event.kind = 1;
        event.content = strdup(contents[i]);
        event.content_len = strlen(event.content);
        event.tags_json = strdup("[[\"t\",\"abc\"],\"x\"]");
        event.tags_json_len = strlen(event.tags_json);

        size_t predicted = json_serialized_event_size(&event);
        json_builder_t b;
        json_builder_start(&b);
        json_serialize_event(&event, &b);
        /* buffer = '[' + '{...}' + ']'  ->  object length = strlen - 2 */
        const char *r = json_builder_finish(&b);
        size_t actual = r ? strlen(r) - 2 : 0;
        if (predicted != actual) {
            printf("FAIL: content[%zu] predicted=%zu actual=%zu (%s)\n",
                   i, predicted, actual, contents[i]);
            pass = 0;
        }
        json_builder_free(&b);
        free(event.content);
        free(event.tags_json);
    }
    printf("%s: json_serialized_event_size matches serialization\n", pass ? "PASS" : "FAIL");
}

/* Regression: control bytes other than \b\f\n\r\t were written as a
 * truncated "\u00X" plus an embedded NUL (snprintf size 6 for a 6-char
 * escape), corrupting stored and broadcast JSON. */
static void test_builder_control_escape(void) {
    json_builder_t b;
    json_builder_start(&b);
    json_builder_append_string(&b, "a\x01\x1f\x7f\"\\z");
    const char *r = json_builder_finish(&b);
    int ok = r && strcmp(r, "[\"a\\u0001\\u001f\x7f\\\"\\\\z\"]") == 0 &&
             strlen(r) == json_builder_length(&b);
    printf("%s: builder escapes control bytes as \\u00XX (%s)\n", ok ? "PASS" : "FAIL", r ? r : "(null)");
    json_builder_free(&b);
}

/* Long keys are written in full (the fixed builder used to drop them). */
static void test_builder_long_key(void) {
    json_builder_t b;
    char key[300]; memset(key, 'k', sizeof(key) - 1); key[sizeof(key) - 1] = '\0';
    json_builder_start(&b);
    json_builder_start_object(&b);
    json_builder_object_key_number(&b, key, 1);
    json_builder_object_key_number(&b, "n", 2);
    json_builder_end_object(&b);
    const char *r = json_builder_finish(&b);
    int ok = r && strlen(r) == json_builder_length(&b) && strstr(r, "\"n\":2") != NULL &&
             strlen(r) == 1 + 1 + (1 + 299 + 1 + 1 + 1) + 1 + 5 + 1 + 1;
    printf("%s: long key written in full\n", ok ? "PASS" : "FAIL");
    json_builder_free(&b);
}

/* Past JSON_BUILDER_MAX the builder fails explicitly: NG_E_TOOBIG, sticky,
 * finish() returns NULL instead of truncated JSON. */
static void test_builder_overflow_is_error(void) {
    size_t chunk = 64 * 1024;
    char *s = (char *) malloc(chunk + 1);
    if (!s) { printf("FAIL: out of memory\n"); return; }
    memset(s, 'x', chunk); s[chunk] = '\0';
    json_builder_t b;
    json_builder_start(&b);
    int ok = 1;
    for (size_t total = 0; total < JSON_BUILDER_MAX - 2 * chunk; total += chunk + 3)
        json_builder_append_string(&b, s);
    ok &= json_builder_status(&b) == NG_OK;                /* still under the cap */
    for (int i = 0; i < 4; i++) json_builder_append_string(&b, s);
    ok &= json_builder_status(&b) == NG_E_TOOBIG;
    size_t pos = json_builder_length(&b);
    json_builder_append_string(&b, "y");                    /* sticky: no-op */
    ok &= json_builder_length(&b) == pos && json_builder_finish(&b) == NULL;
    json_builder_free(&b);
    json_builder_free(&b);                                  /* idempotent */
    free(s);
    printf("%s: builder overflow past JSON_BUILDER_MAX returns NG_E_TOOBIG / NULL\n", ok ? "PASS" : "FAIL");
}

/* Scratch builders: reset on every call, independent slots, reusable after
 * a failure, heap buffer kept between uses. */
static void test_builder_scratch_reuse(void) {
    int ok = 1;
    json_builder_t *a = json_builder_scratch(JSON_SCRATCH_BCAST);
    json_builder_t *q = json_builder_scratch(JSON_SCRATCH_QUERY);
    ok &= a != q;
    char big[2000]; memset(big, 'z', sizeof(big) - 1); big[sizeof(big) - 1] = '\0';
    json_builder_append_string(a, big);
    const char *r = json_builder_finish(a);
    ok &= r && strlen(r) == sizeof(big) - 1 + 4;
    json_builder_t *a2 = json_builder_scratch(JSON_SCRATCH_BCAST);
    ok &= a2 == a;
    json_builder_append_string(a2, "v");
    r = json_builder_finish(a2);
    ok &= r && strcmp(r, "[\"v\"]") == 0;
    json_builder_append_string(q, "q");
    r = json_builder_finish(q);
    ok &= r && strcmp(r, "[\"q\"]") == 0;
    printf("%s: scratch builders reset per use, slots independent\n", ok ? "PASS" : "FAIL");
}

/* The escape fast path (plain_prefix: eight bytes at a time) against a
 * byte-by-byte reference: every special byte at every position of strings
 * around the 8-byte boundaries, through append_string and the event
 * serializer (content by content_len); a NUL ends the string either way. */
static size_t ref_escape(const char *s, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";
    size_t w = 0;
    for (size_t i = 0; i < n && s[i]; i++) {
        unsigned char c = (unsigned char) s[i];
        if (c == '"' || c == '\\') { out[w++] = '\\'; out[w++] = (char) c; }
        else if (c >= 0x20) out[w++] = (char) c;
        else if (c == '\b') { out[w++] = '\\'; out[w++] = 'b'; }
        else if (c == '\f') { out[w++] = '\\'; out[w++] = 'f'; }
        else if (c == '\n') { out[w++] = '\\'; out[w++] = 'n'; }
        else if (c == '\r') { out[w++] = '\\'; out[w++] = 'r'; }
        else if (c == '\t') { out[w++] = '\\'; out[w++] = 't'; }
        else { memcpy(out + w, "\\u00", 4); out[w + 4] = hex[c >> 4]; out[w + 5] = hex[c & 15]; w += 6; }
    }
    out[w] = '\0';
    return w;
}
static void test_escape_fast_path(void) {
    const unsigned char specials[] = {0x00, 0x01, 0x08, 0x0a, 0x1f, '"', '\\', 0x20, 0x21, 0x5b, 0x5d, 0x7f, 0x80, 0xc3, 0xff, 0x22 ^ 0x80, 0x5c ^ 0x80};
    int fails = 0, cases = 0;
    for (size_t len = 0; len <= 26; len++)
        for (size_t pos = 0; pos <= len; pos++)
            for (size_t k = 0; k < sizeof specials; k++) {
                char in[32], ref[256], want[300];
                memset(in, 'a', len);
                in[len] = '\0';
                if (pos < len) in[pos] = (char) specials[k];
                else if (k) continue;                      /* pos == len: the plain string once */
                ref_escape(in, len, ref);
                cases++;
                json_builder_t b;
                json_builder_start(&b);
                json_builder_append_string(&b, in);
                const char *r = json_builder_finish(&b);
                snprintf(want, sizeof want, "[\"%s\"]", ref);
                if (!r || strcmp(r, want) != 0) fails++;
                json_builder_free(&b);

                event_t ev;
                memset(&ev, 0, sizeof ev);
                strcpy(ev.id, "ab"); strcpy(ev.pubkey, "cd"); strcpy(ev.sig, "ef");
                ev.created_at = -5; ev.kind = 0;
                char content[32];
                memcpy(content, in, len + 1);
                ev.content = content; ev.content_len = len;
                json_builder_start(&b);
                json_serialize_event(&ev, &b);
                r = json_builder_finish(&b);
                snprintf(want, sizeof want,
                         "[{\"id\":\"ab\",\"pubkey\":\"cd\",\"created_at\":-5,\"kind\":0,\"tags\":null,\"content\":\"%s\",\"sig\":\"ef\"}]", ref);
                if (!r || strcmp(r, want) != 0) { if (fails < 3) printf("  got %s\n  want %s\n", r ? r : "(null)", want); fails++; }
                if (r && strlen(r) - 2 != json_serialized_event_size(&ev)) fails++;
                json_builder_free(&b);
            }
    json_builder_t b;
    json_builder_start(&b);
    json_builder_append_number(&b, -9223372036854775807LL - 1);
    json_builder_append_number(&b, 9223372036854775807LL);
    json_builder_append_number(&b, 0);
    const char *r = json_builder_finish(&b);
    if (!r || strcmp(r, "[-9223372036854775808,9223372036854775807,0]") != 0) { printf("  numbers: %s\n", r ? r : "(null)"); fails++; }
    json_builder_free(&b);
    printf("%s: escape fast path and event serializer match the byte-by-byte reference (%d cases)\n",
           fails ? "FAIL" : "PASS", cases);
}

/* NIP-91 (PR #2252): "&t" becomes one single-value entry per value (the
 * entries AND together); a value also listed in "#t" is dropped from it and
 * an emptied "#t" goes away; "#t&" is the nostr-rs-relay spelling. */
static int tag_entries(const filter_t *f, const char *want) {
    /* want: "t=a|t=b,c" -> entries in order, values comma-joined */
    char got[512] = "";
    for (size_t i = 0; i < f->tags_count; i++) {
        if (i) strcat(got, "|");
        strcat(got, f->tags[i].elements[0]); strcat(got, "=");
        for (size_t j = 1; j < f->tags[i].count; j++) { if (j > 1) strcat(got, ","); strcat(got, f->tags[i].elements[j]); }
    }
    if (strcmp(got, want) != 0) { printf("  want %s got %s\n", want, got); return 1; }
    return 0;
}

static void test_nip91_and_filters(void) {
    static const struct { const char *json; const char *want; } ok[] = {
        { "{\"&t\":[\"meme\",\"cat\"]}", "t=meme|t=cat" },
        { "{\"&t\":[\"meme\",\"cat\"],\"#t\":[\"meme\",\"cat\",\"black\",\"white\"]}", "t=black,white|t=meme|t=cat" },
        { "{\"#t\":[\"meme\",\"cat\"],\"&t\":[\"meme\",\"cat\"]}", "t=meme|t=cat" },          /* # emptied: dropped */
        { "{\"&t\":[\"a\",\"a\"]}", "t=a" },                                                   /* duplicate value */
        { "{\"&t\":[\"a\"],\"#p\":[\"" "0000000000000000000000000000000000000000000000000000000000000001" "\"]}",
          "p=0000000000000000000000000000000000000000000000000000000000000001|t=a" },
        { "{\"#k\":[\"1\"],\"&t\":[\"a\",\"b\"],\"#t\":[\"c\"]}", "k=1|t=c|t=a|t=b" },       /* other letters untouched */
        { "{\"#t&\":[\"a\",\"b\"]}", "t=a|t=b" },                                              /* nostr-rs-relay */
        { "{\"&T\":[\"x\",\"y\"],\"#t\":[\"x\"]}", "t=x|T=x|T=y" },                            /* letters are case-sensitive */
    };
    static const char too_many[] = /* 33 & values: one over NIP91_MAX_AND_VALUES */
        "{\"&t\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\",\"10\",\"11\",\"12\",\"13\",\"14\",\"15\",\"16\","
        "\"17\",\"18\",\"19\",\"20\",\"21\",\"22\",\"23\",\"24\",\"25\",\"26\",\"27\",\"28\",\"29\",\"30\",\"31\",\"32\",\"33\"]}";
    static const char *bad[] = {
        "{\"&t\":[]}", "{\"&t\":\"a\"}", "{\"&tt\":[\"a\"]}", "{\"&e\":[\"nothex\"]}", "{\"&1\":[\"a\"]}", too_many,
    };
    int fails = 0;
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
        filter_t f;
        const char *why = NULL;
        if (!json_parse_filter_why(ok[i].json, &f, &why)) { printf("  refused %s (%s)\n", ok[i].json, why ? why : ""); fails++; continue; }
        fails += tag_entries(&f, ok[i].want);
        filter_release(&f);
    }
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        filter_t f;
        if (json_parse_filter(bad[i], &f)) { printf("  accepted %s\n", bad[i]); filter_release(&f); fails++; }
    }
    filter_t f;     /* exactly 32 values: accepted */
    const char *j32 = "{\"&t\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\",\"10\",\"11\",\"12\",\"13\",\"14\",\"15\",\"16\","
                      "\"17\",\"18\",\"19\",\"20\",\"21\",\"22\",\"23\",\"24\",\"25\",\"26\",\"27\",\"28\",\"29\",\"30\",\"31\",\"32\"]}";
    if (!json_parse_filter(j32, &f)) { printf("  32 & values refused\n"); fails++; }
    else { if (f.tags_count != 32) { printf("  32 & values: %zu entries\n", f.tags_count); fails++; } filter_release(&f); }
    printf("%s: NIP-91 & filters fold into AND'ed entries (%zu ok, %zu bad cases)\n", fails ? "FAIL" : "PASS",
           sizeof(ok) / sizeof(ok[0]), sizeof(bad) / sizeof(bad[0]));
}

static void test_parse_event_slice_edge_cases(void) {
    event_t ev;
    const char *why = NULL;
    size_t consumed = 0;
    const char *id1 = "1111111111111111111111111111111111111111111111111111111111111111";
    const char *pk1 = "2222222222222222222222222222222222222222222222222222222222222222";
    const char *sg1 = "3333333333333333333333333333333333333333333333333333333333333333"
                      "4444444444444444444444444444444444444444444444444444444444444444";
    char buf[1024];

    /* Valid event with duplicate key (first wins), unknown field, escaped content, 2 tags */
    snprintf(buf, sizeof(buf),
             "{\"id\":\"%s\",\"id\":\"bad\",\"extra\":[1,true,null],"
             "\"pubkey\":\"%s\",\"created_at\":1700000000,\"kind\":1,"
             "\"tags\":[[\"p\",\"%s\"],[\"t\",\"hello\"]],\"content\":\"hi\\nworld\",\"sig\":\"%s\"}   ",
             id1, pk1, pk1, sg1);
    if (!json_parse_event_slice(buf, strlen(buf), &consumed, &ev, &why) ||
        consumed != strlen(buf) - 3 ||
        strcmp(ev.id, id1) != 0 || strcmp(ev.pubkey, pk1) != 0 || strcmp(ev.sig, sg1) != 0 ||
        ev.created_at != 1700000000 || ev.kind != 1 ||
        ev.content_len != 8 || strcmp(ev.content, "hi\nworld") != 0 ||
        !ev.tag_count_set || ev.tag_count != 2 || json_event_tag_count(&ev) != 2) {
        fprintf(stderr, "FAIL: test_parse_event_slice_edge_cases (valid)\n");
        exit(1);
    }
    event_release(&ev);

    /* Bad escape in content takes priority over bad kind (same order as before) */
    snprintf(buf, sizeof(buf),
             "{\"id\":\"%s\",\"pubkey\":\"%s\",\"sig\":\"%s\","
             "\"content\":\"bad\\q\",\"created_at\":1,\"kind\":\"nope\",\"tags\":[]}",
             id1, pk1, sg1);
    if (json_parse_event_why(buf, &ev, &why) || !why || strcmp(why, "invalid: content must be a string") != 0) {
        fprintf(stderr, "FAIL: test_parse_event_slice_edge_cases (content escape priority)\n");
        exit(1);
    }

    /* Embedded NUL in tag element rejected */
    snprintf(buf, sizeof(buf),
             "{\"id\":\"%s\",\"pubkey\":\"%s\",\"sig\":\"%s\","
             "\"content\":\"ok\",\"created_at\":1,\"kind\":1,\"tags\":[[\"t\",\"a\\u0000b\"]]}",
             id1, pk1, sg1);
    if (json_parse_event_why(buf, &ev, &why) || !why || strcmp(why, "invalid: tags must be an array of arrays of strings") != 0) {
        fprintf(stderr, "FAIL: test_parse_event_slice_edge_cases (embedded NUL)\n");
        exit(1);
    }

    printf("PASS: test_parse_event_slice_edge_cases\n");
}

int main(void) {
    printf("Running json_util security regression tests...\n");
    test_filter_many_ids();
    test_serialize_huge_tags_terminated();
    test_event_with_oversized_tag_rejected();
    test_serialized_size_matches();
    test_parse_string_array_hex64();
    test_filter_empty_is_match_all();
    test_nip91_and_filters();
    test_builder_key_number_format();
    test_builder_control_escape();
    test_builder_long_key();
    test_builder_overflow_is_error();
    test_builder_scratch_reuse();
    test_escape_fast_path();
    test_parse_event_slice_edge_cases();
    printf("json_util security regression tests complete.\n");
    return 0;
}
