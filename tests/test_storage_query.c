/* Unit tests for the filter -> SQL compiler (src/storage/storage_query.c). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "storage_query.h"
#include "zionrelay.h"
#include "sqlite3.h"
#include "storage_internal.h"

static int failures;
static void check(const char *name, int ok, const char *detail) {
    printf("%s: %s%s%s\n", ok ? "PASS" : "FAIL", name, detail ? " -- " : "", detail ? detail : "");
    if (!ok) failures++;
}

static char H1[] = "1111111111111111111111111111111111111111111111111111111111111111";
static char H2[] = "2222222222222222222222222222222222222222222222222222222222222222";

static void test_simple_req(void) {
    filter_t f; memset(&f, 0, sizeof(f));
    int kinds[] = {1};
    f.kinds = kinds; f.kinds_count = 1; f.since = 100;
    sq_query_t q = {0};
    ng_status_t st = sq_build(&q, &f, false, 20);
    const char *want = "SELECT " SQ_EVENT_COLUMNS " FROM (SELECT e.seq AS s FROM event e WHERE e.kind = ? AND e.created_at >= 100 "
                       "ORDER BY e.created_at DESC, e.id ASC LIMIT ?) k CROSS JOIN event e ON e.seq = k.s";
    check("kinds+since SQL", st == NG_OK && q.sql && strcmp(q.sql, want) == 0 && q.len == strlen(want), q.sql);
    check("kinds+since params", q.n == 2 && q.params[0].type == SQ_INT && q.params[0].num == 1 &&
          q.params[1].type == SQ_INT && q.params[1].num == 20, NULL);
    sq_free(&q);
}

static void test_count_authors_ids(void) {
    filter_t f; memset(&f, 0, sizeof(f));
    char *ids[] = {H1, H2}, *authors[] = {H2};
    f.ids = ids; f.ids_count = 2; f.authors = authors; f.authors_count = 1; f.until = 5;
    sq_query_t q = {0};
    ng_status_t st = sq_build(&q, &f, true, 500);
    const char *want = "SELECT COUNT(*) FROM event e WHERE e.id IN (?,?) AND "
                       "e.pubkey = ? AND e.created_at <= 5";
    check("COUNT ids+authors SQL", st == NG_OK && strcmp(q.sql, want) == 0, q.sql);
    check("COUNT ids+authors params (no LIMIT)", q.n == 3 && q.params[0].text == H1 && q.params[1].text == H2 &&
          q.params[2].text == H2 && !q.params[0].owned, NULL);
    sq_free(&q);
}

static void test_tags_and_search_fts(void) {
    filter_t f; memset(&f, 0, sizeof(f));
    char *el[] = {(char *) "t", (char *) "a%b", (char *) "c_d"};
    tag_t tag = { el, 3, 3 };
    f.tags = &tag; f.tags_count = 1;
    f.search = (char *) "Best \"nostr\" apps! include:spam 50%_off";
    sq_query_t q = {0};
    ng_status_t st = sq_build(&q, &f, false, 10);
    /* tag table keys (sq_tag_key8), then the exact JSON recheck */
    const char *want = "SELECT DISTINCT " SQ_EVENT_COLUMNS " FROM tag t JOIN event e ON e.seq = t.ev "
                       "JOIN event_fts ON event_fts.rowid = e.seq "
                       "WHERE t.name = 116 AND t.value IN (?,?) AND "
                       "EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(e.tags) THEN e.tags ELSE '[]' END) j "
                       "WHERE json_extract(j.value, '$[0]') = ? AND json_extract(j.value, '$[1]') IN (?,?)) "
                       "AND event_fts MATCH ? "
                       "ORDER BY event_fts.rank, e.created_at DESC, e.id ASC LIMIT ?";
    check("multi-value tag + NIP-50 search SQL", st == NG_OK && strcmp(q.sql, want) == 0, q.sql);
    int ok = q.n == 7 && q.params[0].owned && strlen(q.params[0].text) == 16 && q.params[1].owned &&
             strcmp(q.params[2].text, "t") == 0 && strcmp(q.params[3].text, "a%b") == 0 &&
             strcmp(q.params[4].text, "c_d") == 0 &&
             q.params[5].owned && strcmp(q.params[5].text, "\"Best\" \"nostr\" \"apps\" \"50\" \"off\"") == 0;
    check("tag values exact, FTS5 query quoted terms, extension dropped", ok, q.n > 5 ? q.params[5].text : NULL);
    sq_free(&q);
    f.search = (char *) "  include:spam !!! ";
    st = sq_build(&q, &f, false, 10);
    check("search without terms adds no constraint", st == NG_OK && strstr(q.sql, "event_fts") == NULL, q.sql);
    sq_free(&q);
    check("live: whole word, case-insensitive", ng_search_match("NOSTR apps", 1, "best nostr apps.", 16), NULL);
    check("live: all terms needed", !ng_search_match("nostr zap", 1, "best nostr apps", 15), NULL);
    check("live: no substring match", !ng_search_match("app", 1, "best nostr apps", 15), NULL);
    check("live: encrypted kinds never match", !ng_search_match("x", 4, "x", 1), NULL);
    check("live: no terms matches all", ng_search_match("lang:en", 4, "", 0), NULL);
}

/* Single-value tag drives the join in index order; a second tag name is an
 * EXISTS point lookup; hex values compare as blobs; kinds/since on the tag row. */
static void test_tag_join(void) {
    filter_t f; memset(&f, 0, sizeof(f));
    char *pe[] = {(char *) "p", H1};
    char *te[] = {(char *) "t", (char *) "nostr", (char *) "bitcoin"};
    tag_t tags[2] = { { te, 3, 3 }, { pe, 2, 2 } };
    int kinds[] = {1, 7};
    f.tags = tags; f.tags_count = 2; f.kinds = kinds; f.kinds_count = 2; f.since = 9;
    sq_query_t q = {0};
    ng_status_t st = sq_build(&q, &f, false, 50);
    const char *want = "SELECT " SQ_EVENT_COLUMNS " FROM (SELECT e.seq AS s FROM tag t JOIN event e ON e.seq = t.ev "
                       "WHERE t.name = 112 AND t.value = ? AND "
                       "EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(e.tags) THEN e.tags ELSE '[]' END) j "
                       "WHERE json_extract(j.value, '$[0]') = ? AND json_extract(j.value, '$[1]') = ?) "
                       "AND t.kind IN (?,?) AND t.created_at >= 9 "
                       "AND EXISTS (SELECT 1 FROM tag x WHERE x.name = 116 AND x.value IN (?,?) "
                       "AND x.created_at = e.created_at AND x.ev = e.seq) AND "
                       "EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(e.tags) THEN e.tags ELSE '[]' END) j "
                       "WHERE json_extract(j.value, '$[0]') = ? AND json_extract(j.value, '$[1]') IN (?,?)) "
                       "ORDER BY t.created_at DESC, e.id ASC LIMIT ?) k CROSS JOIN event e ON e.seq = k.s";
    check("tag join SQL", st == NG_OK && strcmp(q.sql, want) == 0, q.sql);
    check("tag join params", q.n == 11 && strcmp(q.params[0].text, "1111111111111111") == 0 &&
          strcmp(q.params[1].text, "p") == 0 && q.params[2].text == H1 &&
          q.params[3].num == 1 && q.params[4].num == 7 && strcmp(q.params[7].text, "t") == 0, NULL);
    sq_free(&q);
    st = sq_build(&q, &f, true, 50);
    check("tag COUNT", st == NG_OK && strncmp(q.sql, "SELECT COUNT(*) FROM tag t JOIN", 31) == 0, q.sql);
    sq_free(&q);
    char *bad[] = {(char *) "title", (char *) "x"};
    tag_t badt = { bad, 2, 2 };
    memset(&f, 0, sizeof(f)); f.tags = &badt; f.tags_count = 1;
    st = sq_build(&q, &f, false, 50);
    check("multi-letter tag name -> NG_E_INVALID", st == NG_E_INVALID, NULL);
    sq_free(&q);
}

/* tag_index = memory: no indexed letter in SQL; the recheck statement
 * evaluates the whole filter for one seq (parameter 1). */
static void test_memory_recheck(void) {
    filter_t f; memset(&f, 0, sizeof(f));
    char *pe[] = {(char *) "p", H1};
    tag_t tags[1] = { { pe, 2, 2 } };
    int kinds[] = {1};
    f.tags = tags; f.tags_count = 1; f.kinds = kinds; f.kinds_count = 1;
    sq_set_tag_letters("");
    sq_set_seq_param(true);
    sq_query_t q = {0};
    ng_status_t st = sq_build(&q, &f, false, 1);
    sq_set_seq_param(false);
    const char *want = "SELECT " SQ_EVENT_COLUMNS " FROM event e WHERE e.seq = ? AND e.kind = ? AND "
                       "EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(e.tags) THEN e.tags ELSE '[]' END) j "
                       "WHERE json_extract(j.value, '$[0]') = ? AND json_extract(j.value, '$[1]') = ?) "
                       "ORDER BY e.created_at DESC, e.id ASC LIMIT ?";
    check("memory recheck SQL", st == NG_OK && strcmp(q.sql, want) == 0, q.sql);
    check("memory recheck params", q.n == 5 && q.params[0].type == SQ_INT && q.params[0].num == 0 &&
          q.params[1].num == 1 && strcmp(q.params[2].text, "p") == 0 && q.params[3].text == H1, NULL);
    sq_free(&q);
    sq_set_tag_letters(SQ_TAG_LETTERS_DEFAULT);
}

/* A long search string is never truncated (was a fixed 512-byte pattern). */
static void test_long_search_not_truncated(void) {
    filter_t f; memset(&f, 0, sizeof(f));
    char *s = (char *) malloc(5001);
    if (!s) { check("long search (alloc)", 0, NULL); return; }
    memset(s, 'q', 5000); s[5000] = '\0';
    f.search = s;
    sq_query_t q = {0};
    ng_status_t st = sq_build(&q, &f, false, 1);
    check("long search kept whole", st == NG_OK && q.n == 2 && strlen(q.params[0].text) == 5002, NULL);
    sq_free(&q);
    free(s);
}

/* Large but legal filters compile (the fixed 2 KiB / 256-param buffers
 * rejected e.g. 200 authors); past the policy caps building fails. */
static void test_caps(void) {
    static char *many[256];
    static int kinds[256];
    for (int i = 0; i < 256; i++) { many[i] = H1; kinds[i] = i; }
    filter_t f; memset(&f, 0, sizeof(f));
    f.ids = many; f.ids_count = 256; f.authors = many; f.authors_count = 256;
    f.kinds = kinds; f.kinds_count = 256;
    sq_query_t q = {0};
    ng_status_t st = sq_build(&q, &f, false, 500);
    check("256 ids + 256 authors + 256 kinds compile", st == NG_OK && q.n == 256 * 3 + 1, NULL);
    sq_free(&q);

    static char *vals[2049];
    vals[0] = (char *) "p";
    for (int i = 1; i < 2049; i++) vals[i] = H2;
    static tag_t tags[16];
    for (int t = 0; t < 16; t++) { tags[t].elements = vals; tags[t].count = 2049; tags[t].capacity = 2049; }
    memset(&f, 0, sizeof(f));
    f.tags = tags; f.tags_count = 16;                  /* 16 * 2048 params > SQ_MAX_PARAMS */
    st = sq_build(&q, &f, false, 500);
    check("past SQ_MAX_PARAMS -> NG_E_TOOBIG", st == NG_E_TOOBIG && q.n <= SQ_MAX_PARAMS && q.len <= SQ_MAX_SQL, NULL);
    sq_free(&q);

    tag_t empty = { vals, 1, 1 };
    memset(&f, 0, sizeof(f));
    f.tags = &empty; f.tags_count = 1;
    st = sq_build(&q, &f, false, 500);
    check("tag name without values -> NG_E_INVALID", st == NG_E_INVALID, NULL);
    sq_free(&q);
}

/* The searchable-kind check exists twice, in C (ng_search_kind: the live
 * match and the bulk feed decision) and as SQL (NG_SEARCH_KIND_SQL: the feed,
 * the delete trigger, the backfill). They must agree on every kind, or the
 * FTS5 delete trigger touches rows the index never got. */
static void test_search_kinds_agree(void) {
    sqlite3 *db = NULL; sqlite3_stmt *st = NULL;
    sqlite3_open(":memory:", &db);
    sqlite3_prepare_v2(db, "SELECT " NG_SEARCH_KIND_SQL("?1"), -1, &st, NULL);
    int bad = 0, yes = 0;
    for (int k = -1; k <= 70000; k++) {
        sqlite3_bind_int(st, 1, k);
        int sq = sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0);
        sqlite3_reset(st);
        if (sq != (int) ng_search_kind(k)) bad++;
        yes += sq;
    }
    sqlite3_finalize(st); sqlite3_close(db);
    check("ng_search_kind == NG_SEARCH_KIND_SQL on kinds -1..70000", bad == 0 && yes > 5 && ng_search_kind(1) && !ng_search_kind(1059) && !ng_search_kind(4420), NULL);
}

/* The per-commit FTS feed must read the batch by rowid range, never through
 * an index on kind (that walks every stored text event on each commit). */
static void test_fts_feed_plan(void) {
    sqlite3 *db = NULL; sqlite3_stmt *st = NULL;
    sqlite3_open(":memory:", &db);
    sqlite3_exec(db, "CREATE TABLE event (seq INTEGER PRIMARY KEY, id BLOB, pubkey BLOB, created_at INTEGER, kind INTEGER, tags TEXT, content TEXT, sig BLOB);"
                     "CREATE INDEX kindtimeidx ON event(kind, created_at DESC); CREATE INDEX timeidx ON event(created_at DESC);"
                     "CREATE VIRTUAL TABLE event_fts USING fts5(content, content='event', content_rowid='seq');", NULL, NULL, NULL);
    char plan[512] = "";
    if (sqlite3_prepare_v2(db, "EXPLAIN QUERY PLAN " NGDB_FTS_FEED_SQL, -1, &st, NULL) == SQLITE_OK)
        while (sqlite3_step(st) == SQLITE_ROW) { strncat(plan, (const char *) sqlite3_column_text(st, 3), sizeof plan - strlen(plan) - 2); strcat(plan, ";"); }
    sqlite3_finalize(st); sqlite3_close(db);
    check("FTS feed plan: rowid range, no kind index", strstr(plan, "PRIMARY KEY") && !strstr(plan, "kindtimeidx"), plan);
}

int main(void) {
    test_search_kinds_agree();
    test_fts_feed_plan();
    test_simple_req();
    test_count_authors_ids();
    test_tags_and_search_fts();
    test_tag_join();
    test_memory_recheck();
    test_long_search_not_truncated();
    test_caps();
    return failures ? 1 : 0;
}
