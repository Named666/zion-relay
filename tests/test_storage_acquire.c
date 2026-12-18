/* test_storage_acquire - acquisition metadata (storage_acquire.c,
 * docs/ARCHITECTURE-1.md 4.2): the migration creates the tables once and is
 * idempotent; an old database gains them with its events intact; a newer
 * schema is refused; one event seen from three relays (twice each) is one
 * event row and three provenance rows; cursors round-trip; committed
 * metadata survives a crash (child _exit mid-batch) and uncommitted does not;
 * the ring's key / RTT columns, members and probe candidates (t98u); v1 and v5 migrations. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sqlite3.h>
#include "storage.h"
#include "storage_internal.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static char dsn[96], path[64];
static storage_context_t s;

static long long q1(const char *sql) {
    sqlite3 *db = NULL; sqlite3_stmt *st = NULL; long long v = -1;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st); sqlite3_close(db);
    return v;
}
static void exec_rw(const char *sql) {
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) == SQLITE_OK) sqlite3_exec(db, sql, NULL, NULL, NULL);
    sqlite3_close(db);
}
static bool open_db(void) { memset(&s, 0, sizeof(s)); storage_context_init_sqlite3(&s); return s.init(dsn); }

static void mk_event(event_t *e, int i) {
    memset(e, 0, sizeof(*e));
    snprintf(e->id, sizeof(e->id), "%064x", 0xabc000 + i);
    snprintf(e->pubkey, sizeof(e->pubkey), "%064x", 7);
    memset(e->sig, 'b', MAX_SIG_SIZE); e->sig[MAX_SIG_SIZE] = '\0';
    e->created_at = 1700000000 + i; e->kind = 1;
    e->tags_json = (char *) "[]"; e->tags_json_len = 2;
    e->content = (char *) "hi"; e->content_len = 2;
}

static void test_canon(void) {
    char o[128];
    CHECK(storage_relay_url_canon(" WSS://Relay.Example.COM:443/ ", o, sizeof o) && !strcmp(o, "wss://relay.example.com"));
    CHECK(storage_relay_url_canon("ws://h:80", o, sizeof o) && !strcmp(o, "ws://h"));
    CHECK(storage_relay_url_canon("ws://h:7000/Path", o, sizeof o) && !strcmp(o, "ws://h:7000/Path"));
    CHECK(storage_relay_url_canon("wss://h:80", o, sizeof o) && !strcmp(o, "wss://h:80"));
    CHECK(storage_relay_url_canon("wss://H:0443?Key=Ab", o, sizeof o) && !strcmp(o, "wss://h/?Key=Ab"));
    CHECK(storage_relay_url_canon("ws://[::1]:80/", o, sizeof o) && !strcmp(o, "ws://[::1]"));
    CHECK(!storage_relay_url_canon("wss://:443", o, sizeof o));
    CHECK(!storage_relay_url_canon("wss://h:65536", o, sizeof o));
    CHECK(!storage_relay_url_canon("wss://user@h", o, sizeof o));
    CHECK(!storage_relay_url_canon("wss://h/#fragment", o, sizeof o));
    CHECK(!storage_relay_url_canon("wss://[bad]/", o, sizeof o));
    CHECK(!storage_relay_url_canon("https://h", o, sizeof o));
    CHECK(!storage_relay_url_canon("ws://", o, sizeof o));
    CHECK(!storage_relay_url_canon("ws:///x", o, sizeof o));
    CHECK(!storage_relay_url_canon("ws://a b", o, sizeof o));
    CHECK(!storage_relay_url_canon("ws://abcdef", o, 8));
}

/* Return slot 1 as the ring successor. Check which placements were already
 * counted against the budget, independently of the final selected slots. */
static int place(const uint8_t pk[32], void *arg, const bool *placed, int n, int *out, int max) {
    int signed_slot = *(int *) arg;
    CHECK(pk[31] == 7 && max == 3 && n == (signed_slot >= 0));
    for (int i = 0; i < max; i++) CHECK(placed[i] == (i == signed_slot));
    out[0] = 1;
    return 1;
}

static void check_interest(const char *pk, const int64_t *ids, int signed_slot, int mask, bool ring) {
    char *lists[3] = {0};
    int counts[3] = {0};
    CHECK(s.interest(pk, false, 1, ids, 3, 3, ring ? place : NULL, &signed_slot, lists, counts) == NG_OK);
    for (int i = 0; i < 3; i++) {
        CHECK(counts[i] == ((mask >> i) & 1));
        if (counts[i]) CHECK(lists[i] && strlen(lists[i]) == 66 && !memcmp(lists[i] + 1, pk, 64));
        free(lists[i]);
    }
}

static void test_outboxes(void) {
    int64_t ids[3], hint;
    char urls[1][256];
    int authors;
    event_t e;
    mk_event(&e, 50);
    CHECK(storage_runtime_projections(true));
    CHECK(s.relay_source_ensure("wss://a", 1, &ids[0]) == NG_OK);
    CHECK(s.relay_source_ensure("wss://b", 1, &ids[1]) == NG_OK);
    CHECK(s.relay_source_ensure("wss://c", 1, &ids[2]) == NG_OK);
    CHECK(s.insert_event(&e) == STORAGE_PUT_INSERTED);
    CHECK(s.source_observe(e.id, ids[2], 1) == NG_OK);
    check_interest(e.pubkey, ids, -1, 2, true);   /* observations never displace a successor */
    check_interest(e.pubkey, ids, -1, 4, false);  /* still a useful fallback */
    mk_event(&e, 51); e.kind = 10002;
    e.tags_json = (char *) "[[\"r\",\"wss://A:443/\",\"read\"],[\"r\",\"wss://a\",\"write\"],"
                           "[\"r\",\"wss://c\",\"unknown\"],[\"r\",\"wss://b\",\"read\"]]";
    e.tags_json_len = strlen(e.tags_json);
    CHECK(s.insert_event(&e) == STORAGE_PUT_INSERTED);
    check_interest(e.pubkey, ids, 0, 3, true);    /* signed outbox works before the projector runs */
    CHECK(s.project_step(100, NULL) > 0);
    check_interest(e.pubkey, ids, 0, 1, false);
    CHECK(s.hinted(e.pubkey, false, 1, 500, NULL, 0, 1, &hint, urls, &authors) == 1 && hint == ids[0]);
    size_t deleted;
    CHECK(s.delete_by_id(e.id, &deleted) && deleted == 1);
    CHECK(s.hinted(NULL, false, 1, 500, NULL, 0, 1, &hint, urls, &authors) == 0);
    check_interest(e.pubkey, ids, -1, 2, true);   /* stale projection, already deleted */
    mk_event(&e, 52); e.kind = 10002;
    CHECK(s.insert_event(&e) == STORAGE_PUT_INSERTED);
    check_interest(e.pubkey, ids, -1, 0, false);  /* known empty, no fallback to observations */
    check_interest(e.pubkey, ids, -1, 2, true);
    CHECK(s.delete_by_id(e.id, &deleted) && deleted == 1);
    mk_event(&e, 53); e.kind = 10002;
    e.tags_json = (char *) "[[\"r\",\"wss://a\"],[\"expiration\",\"500\"]]";
    e.tags_json_len = strlen(e.tags_json);
    CHECK(s.insert_event(&e) == STORAGE_PUT_INSERTED && s.project_step(100, NULL) > 0);
    CHECK(s.hinted(NULL, false, 1, 499, NULL, 0, 1, &hint, urls, &authors) == 1);
    CHECK(s.hinted(NULL, false, 1, 500, NULL, 0, 1, &hint, urls, &authors) == 0);
    check_interest(e.pubkey, ids, -1, 2, true);   /* NIP-40 sweep has not run */
}

int main(void) {
    snprintf(path, sizeof path, "/tmp/ng_acq_%d.sqlite", (int) getpid());
    snprintf(dsn, sizeof dsn, "file:%s", path);
    unlink(path);
    test_canon();

    /* fresh database: tables + version */
    CHECK(open_db());
    CHECK(q1("SELECT v FROM meta WHERE k = 'acq_schema'") == 6);
    CHECK(q1("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('relay_source','author_relay',"
             "'event_source','fetch_cursor','author_mark','projection_outbox','projection_checkpoint')") == 7);
    CHECK(q1("SELECT count(*) FROM sqlite_master WHERE name = 'acquisition_job'") == 0);   /* never used: gone (t98u) */

    /* one event, three relays, each seen twice */
    int64_t r[3], again = 0;
    const char *urls[3] = { "ws://127.0.0.1:7001", "ws://127.0.0.1:7002", "wss://R3.example/" };
    CHECK(s.begin_batch());
    for (int i = 0; i < 3; i++) CHECK(s.relay_source_ensure(urls[i], 100, &r[i]) == NG_OK);
    CHECK(s.relay_source_ensure("WSS://r3.example:443", 150, &again) == NG_OK && again == r[2]);
    CHECK(r[0] != r[1] && r[1] != r[2]);
    CHECK(s.relay_source_ensure("http://x", 1, &again) == NG_E_INVALID);
    event_t e; mk_event(&e, 1);
    CHECK(s.insert_event(&e) == STORAGE_PUT_INSERTED);
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < 3; i++) {
            if (pass) CHECK(s.insert_event(&e) == STORAGE_PUT_DUPLICATE);
            CHECK(s.source_observe(e.id, r[i], 200 + pass * 10 + i) == NG_OK);
        }
    CHECK(s.source_observe(e.id, r[0], 150) == NG_OK);            /* an older sighting widens first_seen */
    CHECK(s.source_observe("zz", r[0], 1) == NG_E_INVALID);
    CHECK(s.source_observe(e.id, 999999, 1) == NG_E_IO);          /* unknown relay: foreign key */
    CHECK(s.commit_batch());
    CHECK(q1("SELECT count(*) FROM event") == 1);
    CHECK(q1("SELECT count(*) FROM event_source") == 3);
    CHECK(q1("SELECT min(first_seen_at) FROM event_source") == 150);
    CHECK(q1("SELECT max(last_seen_at) FROM event_source") == 212);
    CHECK(q1("SELECT count(*) FROM relay_source") == 3);
    CHECK(q1("SELECT last_seen_at FROM relay_source WHERE canonical_url = 'wss://r3.example'") == 150);

    /* cursors and relay status */
    storage_cursor_t c, g;
    memset(&c, 0, sizeof c);
    CHECK(s.begin_batch());
    CHECK(s.cursor_get(r[0], "live", &g) == NG_E_UNKNOWN);
    memset(c.fingerprint, 0x5a, 32); c.since = 1700000123; c.last_eose_at = 300; c.last_success_at = 301;
    c.reconcile_state = 2; c.until = 77; snprintf(c.error, sizeof c.error, "%s", "closed: rate-limited");
    CHECK(s.cursor_put(r[0], "live", &c) == NG_OK);
    c.since = 1700000200; c.error[0] = '\0';
    CHECK(s.cursor_put(r[0], "live", &c) == NG_OK);
    CHECK(s.cursor_get(r[0], "live", &g) == NG_OK && g.since == 1700000200 && g.last_eose_at == 300 &&
          g.reconcile_state == 2 && g.until == 77 && !g.error[0] && g.fingerprint[31] == 0x5a);
    CHECK(s.relay_status(r[1], 400, false, "connect refused") == NG_OK);
    CHECK(s.relay_status(r[1], 401, false, NULL) == NG_OK);
    CHECK(s.relay_status(r[0], 402, true, NULL) == NG_OK);
    CHECK(s.commit_batch());
    CHECK(q1("SELECT count(*) FROM fetch_cursor") == 1);
    CHECK(q1("SELECT failures FROM relay_source WHERE relay_id = 2") == 2);
    CHECK(q1("SELECT health FROM relay_source WHERE relay_id = 2") == -1);
    CHECK(q1("SELECT last_connected_at FROM relay_source WHERE relay_id = 1") == 402);
    /* backoff: second failure at 401 -> 401 + 60 << 2; a connection clears it */
    CHECK(q1("SELECT retry_at FROM relay_source WHERE relay_id = 2") == 401 + 240);
    CHECK(q1("SELECT retry_at FROM relay_source WHERE relay_id = 1") == 0);

    /* the ring (t98u): RTT and NIP-11 key per relay; members = keyed rows (up: not backing off); probe candidates */
    {
        uint8_t k1[32], k2[32]; memset(k1, 0x11, 32); memset(k2, 0x22, 32);
        storage_ring_member_t m[4];
        int64_t pid[4]; char pu[4][256];
        CHECK(s.begin_batch());
        CHECK(s.relay_rtt(r[0], 500, 20) == NG_OK && s.relay_key(r[0], k1) == NG_OK);
        CHECK(s.relay_key(r[1], k2) == NG_OK);
        CHECK(s.relay_rtt(r[2], 500, 100) == NG_OK);
        CHECK(s.commit_batch());
        CHECK(s.begin_batch());
        int n = s.ring_members(600, 1000, 4, m);
        CHECK(n == 2 && m[0].relay_id == r[0] && m[0].up && m[0].rtt_ms == 20 && !memcmp(m[0].key, k1, 32) &&
              !strcmp(m[0].url, urls[0]));
        CHECK(n == 2 && m[1].relay_id == r[1] && !m[1].up && m[1].rtt_ms == -1 && !memcmp(m[1].key, k2, 32));
        n = s.ring_members(600, 50, 4, m);                              /* measured at 500, stale after 550 */
        CHECK(n == 2 && m[0].rtt_ms == -1);
        n = s.ring_members(499, 1000, 4, m);                            /* clock rollback: future RTT is unknown */
        CHECK(n == 2 && m[0].rtt_ms == -1);
        CHECK(s.ring_members(600, 1000, 1, m) == 1);
        n = s.probe_candidates(600, 501, 4, pid, pu);                   /* wss:// only, measured before 501 */
        CHECK(n == 1 && pid[0] == r[2] && !strcmp(pu[0], "wss://r3.example"));
        CHECK(s.probe_candidates(600, 400, 4, pid, pu) == 0);
        CHECK(s.relay_key(r[0], NULL) == NG_OK);
        CHECK(s.ring_members(600, 1000, 4, m) == 1);
        CHECK(s.commit_batch());
        CHECK(q1("SELECT count(*) FROM relay_source WHERE node_key IS NOT NULL") == 1);
    }

    /* per-author progress (t95u, t96u): (lo, t], never = t 0, t raise-only, lo lower-only, per relay, kept over a restart */
    {
        uint8_t pk[3 * 32]; memset(pk, 0, sizeof pk); pk[0] = 1; pk[32] = 2; pk[64] = 3;
        storage_mark_t m[3];
        memset(m, 9, sizeof m);
        CHECK(s.begin_batch());
        CHECK(s.marks_get(r[0], pk, 3, m) == NG_OK && !m[0].t && !m[1].t && !m[2].t && !m[0].lo);
        CHECK(s.marks_put(r[0], pk, 2, 1000) == NG_OK);                 /* new rows: lo = t */
        CHECK(s.marks_put(r[0], pk + 32, 1, 900) == NG_OK);             /* lower t: ignored */
        CHECK(s.marks_back(r[0], pk + 64, 1, 1500, 1200) == NG_OK);     /* new row by a backfill page: t = t0, lo */
        CHECK(s.marks_back(r[0], pk + 64, 1, 1600, 1100) == NG_OK);     /* lo goes down, t stays */
        CHECK(s.marks_back(r[0], pk + 64, 1, 1700, 1150) == NG_OK);     /* a higher lo: ignored */
        CHECK(s.marks_back(r[0], pk, 1, 9999, 400) == NG_OK);           /* an existing row keeps its t */
        CHECK(s.marks_put(r[1], pk, 1, 77) == NG_OK);
        CHECK(s.marks_get(r[0], pk, 3, m) == NG_OK && m[0].t == 1000 && m[0].lo == 400 && m[1].t == 1000 && m[1].lo == 1000 &&
              m[2].t == 1500 && m[2].lo == 1100);
        CHECK(s.marks_put(r[0], pk + 64, 1, 2000) == NG_OK);
        CHECK(s.marks_get(r[0], pk + 64, 1, m) == NG_OK && m[0].t == 2000 && m[0].lo == 1100);
        CHECK(s.marks_get(r[1], pk, 3, m) == NG_OK && m[0].t == 77 && m[0].lo == 77 && !m[1].t && !m[2].t);
        CHECK(s.marks_put(999999, pk, 1, 5) == NG_E_IO);                 /* unknown relay: foreign key */
        CHECK(s.marks_back(999999, pk, 1, 5, 4) == NG_E_IO);
        CHECK(s.commit_batch());
        CHECK(q1("SELECT count(*) FROM author_mark") == 4);
    }
    s.deinit();
    CHECK(open_db());
    {
        uint8_t pk[32]; memset(pk, 0, sizeof pk); pk[0] = 3;
        storage_mark_t m;
        CHECK(s.begin_batch() && s.marks_get(r[0], pk, 1, &m) == NG_OK && m.t == 2000 && m.lo == 1100 && s.commit_batch());
    }
    s.deinit();

    CHECK(open_db());
    /* the forward gap (t96u follow-up): top and cursor kept, ended by raising t to the top and clearing */
    {
        uint8_t pk[32]; memset(pk, 0, sizeof pk); pk[0] = 3;
        storage_mark_t m;
        CHECK(s.begin_batch());
        CHECK(s.marks_get(r[0], pk, 1, &m) == NG_OK && m.ghi == 0 && m.glo == 0);
        CHECK(s.marks_gap(r[0], pk, 1, 5000, 4000) == NG_OK);
        CHECK(s.marks_get(r[0], pk, 1, &m) == NG_OK && m.ghi == 5000 && m.glo == 4000 && m.t == 2000);
        CHECK(s.marks_gap_done(r[0], pk, 1, 5000) == NG_OK);
        CHECK(s.marks_get(r[0], pk, 1, &m) == NG_OK && m.t == 5000 && m.ghi == 0 && m.glo == 0 && m.lo == 1100);
        CHECK(s.commit_batch());
    }
    s.deinit();

    /* v4 -> v5: the gap columns, none under way */
    exec_rw("ALTER TABLE author_mark DROP COLUMN ghi; ALTER TABLE author_mark DROP COLUMN glo; UPDATE meta SET v = '4' WHERE k = 'acq_schema';");
    CHECK(open_db());
    CHECK(q1("SELECT v FROM meta WHERE k = 'acq_schema'") == 6);
    CHECK(q1("SELECT count(*) FROM author_mark WHERE ghi = 0 AND glo = 0") == 4);
    s.deinit();

    /* v3 -> v4: a version 3 row asks for its window once more (lo = t) */
    exec_rw("ALTER TABLE author_mark DROP COLUMN ghi; ALTER TABLE author_mark DROP COLUMN glo; ALTER TABLE author_mark DROP COLUMN lo; UPDATE meta SET v = '3' WHERE k = 'acq_schema';");
    CHECK(open_db());
    CHECK(q1("SELECT v FROM meta WHERE k = 'acq_schema'") == 6);
    CHECK(q1("SELECT count(*) FROM author_mark WHERE lo = t") == 4);
    s.deinit();

    /* restart: idempotent migration, data kept */
    CHECK(open_db());
    CHECK(q1("SELECT count(*) FROM event_source") == 3 && q1("SELECT count(*) FROM fetch_cursor") == 1);
    s.deinit();

    /* crash: committed batch survives, the open one does not */
    pid_t pid = fork();
    if (pid == 0) {
        if (!open_db()) _exit(2);
        int64_t rid = 0;
        event_t e2; mk_event(&e2, 2);
        if (!s.begin_batch() || s.relay_source_ensure("ws://crash.example", 500, &rid) != NG_OK ||
            s.insert_event(&e2) != STORAGE_PUT_INSERTED || s.source_observe(e2.id, rid, 500) != NG_OK ||
            !s.commit_batch()) _exit(3);
        event_t e3; mk_event(&e3, 3);
        if (!s.begin_batch() || s.insert_event(&e3) != STORAGE_PUT_INSERTED ||
            s.source_observe(e3.id, rid, 501) != NG_OK) _exit(4);
        _exit(9);                                    /* no commit, no close */
    }
    int ws = 0;
    waitpid(pid, &ws, 0);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 9);
    CHECK(open_db());
    CHECK(q1("SELECT count(*) FROM event") == 2);
    CHECK(q1("SELECT count(*) FROM event_source") == 4);
    CHECK(q1("SELECT count(*) FROM relay_source WHERE canonical_url = 'ws://crash.example'") == 1);
    s.deinit();

    /* migration of a database from before these tables */
    exec_rw("DROP TABLE author_mark; DROP TABLE event_source; DROP TABLE fetch_cursor; DROP TABLE author_relay;"
            "DROP TABLE projection_outbox; DROP TABLE projection_checkpoint; DROP TABLE relay_source;"
            "DELETE FROM meta WHERE k = 'acq_schema';");
    CHECK(q1("SELECT count(*) FROM sqlite_master WHERE name = 'event_source'") == 0);
    CHECK(open_db());
    CHECK(q1("SELECT v FROM meta WHERE k = 'acq_schema'") == 6);
    CHECK(q1("SELECT count(*) FROM event_source") == 0 && q1("SELECT count(*) FROM event") == 2);
    s.deinit();

    /* v1 -> v2: retry_at added, rows kept */
    exec_rw("INSERT INTO relay_source (canonical_url, first_seen_at, last_seen_at) VALUES ('wss://v1.example', 1, 1);"
            "ALTER TABLE relay_source DROP COLUMN retry_at; ALTER TABLE relay_source DROP COLUMN node_key;"
            "ALTER TABLE relay_source DROP COLUMN rtt_ms; ALTER TABLE relay_source DROP COLUMN rtt_at;"
            "UPDATE meta SET v = '1' WHERE k = 'acq_schema';");
    CHECK(q1("SELECT count(*) FROM pragma_table_info('relay_source') WHERE name IN ('retry_at', 'node_key')") == 0);
    CHECK(open_db());
    CHECK(q1("SELECT v FROM meta WHERE k = 'acq_schema'") == 6);
    CHECK(q1("SELECT retry_at FROM relay_source WHERE canonical_url = 'wss://v1.example'") == 0);
    CHECK(q1("SELECT count(*) FROM pragma_table_info('relay_source') WHERE name IN ('node_key', 'rtt_ms', 'rtt_at')") == 3);
    s.deinit();

    /* v5 -> v6 (t98u): the ring columns added, rows kept, the unused acquisition_job dropped */
    exec_rw("ALTER TABLE relay_source DROP COLUMN node_key; ALTER TABLE relay_source DROP COLUMN rtt_ms;"
            "ALTER TABLE relay_source DROP COLUMN rtt_at;"
            "CREATE TABLE acquisition_job (job_id INTEGER PRIMARY KEY, kind INTEGER NOT NULL, selector TEXT NOT NULL);"
            "UPDATE meta SET v = '5' WHERE k = 'acq_schema';");
    CHECK(open_db());
    CHECK(q1("SELECT v FROM meta WHERE k = 'acq_schema'") == 6);
    CHECK(q1("SELECT count(*) FROM sqlite_master WHERE name = 'acquisition_job'") == 0);
    CHECK(q1("SELECT rtt_at FROM relay_source WHERE canonical_url = 'wss://v1.example'") == 0);
    CHECK(q1("SELECT count(*) FROM relay_source WHERE node_key IS NULL AND rtt_ms IS NULL") >= 1);
    test_outboxes();
    s.deinit();

    /* a newer schema is refused, nothing changed */
    exec_rw("UPDATE meta SET v = '99' WHERE k = 'acq_schema'");
    CHECK(!open_db());
    CHECK(q1("SELECT v FROM meta WHERE k = 'acq_schema'") == 99);

    char side[96];
    unlink(path);
    snprintf(side, sizeof side, "%s-wal", path); unlink(side);
    snprintf(side, sizeof side, "%s-shm", path); unlink(side);
    snprintf(side, sizeof side, "%s-tagidx", path); unlink(side);
    printf("%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures ? 1 : 0;
}
