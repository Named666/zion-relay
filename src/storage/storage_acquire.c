/* storage_acquire - acquisition metadata (docs/ARCHITECTURE.md 9):
 * upstream relays (and their ring keys and RTT), event provenance, per-stream
 * and per-author resume cursors and the projection outbox. Kept apart from the signed event rows:
 * these tables never decide whether an event exists, only where it came
 * from and how far each upstream has been read.
 *
 * Schema version: meta 'acq_schema'. init() creates the tables when they
 * are missing (every database, acquire on or off: empty tables cost
 * nothing) and refuses a database written by a newer version. All writes
 * run on the single writer thread inside its batch transaction. */
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sqlite3.h>

#include "crypto.h"
#include "storage.h"
#include "ng_config.h"
#include "storage_internal.h"

#define ACQ_SCHEMA_VERSION 6      /* 2: relay_source.retry_at; 3: author_mark; 4: author_mark.lo; 5: author_mark.ghi, glo;
                                   * 6: relay_source.node_key, rtt_ms, rtt_at (the ring, XΞS t98u), acquisition_job dropped */

static const char *const acq_schema_sql =
    /* An upstream relay by canonical URL; relay_id is local and opaque.
     * health: 1 last attempt connected, -1 failed, 0 never tried. */
    "CREATE TABLE IF NOT EXISTS relay_source ("
    "    relay_id INTEGER PRIMARY KEY,"
    "    canonical_url TEXT NOT NULL UNIQUE,"
    "    advertised_nips TEXT,"
    "    health INTEGER NOT NULL DEFAULT 0,"
    "    failures INTEGER NOT NULL DEFAULT 0,"
    "    retry_at INTEGER NOT NULL DEFAULT 0,"      /* hinted proposals wait until then (backoff) */
    "    last_connected_at INTEGER,"
    "    first_seen_at INTEGER NOT NULL,"
    "    last_seen_at INTEGER NOT NULL,"
    "    cost_class INTEGER NOT NULL DEFAULT 0,"
    "    source_policy TEXT,"
    /* the ring (XΞS t98u): the relay key its NIP-11 names ("self", else "pubkey"; NULL: none, not a ring
     * member) and the TCP connect time last measured (ms) and when (0: never; the probe order) */
    "    node_key BLOB CHECK (node_key IS NULL OR length(node_key) = 32),"
    "    rtt_ms INTEGER,"
    "    rtt_at INTEGER NOT NULL DEFAULT 0"
    ");"
    /* Where an author says (or was seen) to read/write. direction: 1 read,
     * 2 write, 3 both. evidence_kind: 1 NIP-65, 2 kind-3 hint, 3 NIP-66,
     * 4 observed, 5 operator. Filled from Phase C. */
    "CREATE TABLE IF NOT EXISTS author_relay ("
    "    pubkey BLOB NOT NULL CHECK (length(pubkey) = 32),"
    "    relay_id INTEGER NOT NULL REFERENCES relay_source(relay_id) ON DELETE CASCADE,"
    "    direction INTEGER NOT NULL,"
    "    evidence_kind INTEGER NOT NULL,"
    "    evidence_event_id BLOB,"
    "    observed_at INTEGER NOT NULL,"
    "    expires_at INTEGER,"
    "    PRIMARY KEY (pubkey, relay_id, direction, evidence_kind)"
    ") WITHOUT ROWID;"
    /* Provenance: one row per (event, relay) however often it is seen.
     * Not tied to the event row: an observation of a since-deleted event
     * is still evidence about that relay. */
    "CREATE TABLE IF NOT EXISTS event_source ("
    "    event_id BLOB NOT NULL CHECK (length(event_id) = 32),"
    "    relay_id INTEGER NOT NULL REFERENCES relay_source(relay_id) ON DELETE CASCADE,"
    "    first_seen_at INTEGER NOT NULL,"
    "    last_seen_at INTEGER NOT NULL,"
    "    PRIMARY KEY (event_id, relay_id)"
    ") WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS fetch_cursor ("
    "    relay_id INTEGER NOT NULL REFERENCES relay_source(relay_id) ON DELETE CASCADE,"
    "    stream_id TEXT NOT NULL,"
    "    query_fingerprint BLOB,"
    "    since_checkpoint INTEGER NOT NULL DEFAULT 0,"
    "    until_checkpoint INTEGER NOT NULL DEFAULT 0,"
    "    last_eose_at INTEGER,"
    "    last_success_at INTEGER,"
    "    last_error TEXT,"
    "    reconcile_state INTEGER NOT NULL DEFAULT 0,"
    "    PRIMARY KEY (relay_id, stream_id)"
    ") WITHOUT ROWID;"
    /* What of each author has been fetched from each upstream (XΞS t95u, t96u): everything it had for the times
     * (lo, t] is here. t is where the forward catch-up resumes, lo is the backfill cursor (the next page asks
     * until = lo; the history is complete once lo <= the history floor). ghi / glo (0 = none) are a forward gap
     * after downtime being walked: its top and its own page cursor; t rises to ghi only when the gap is walked.
     * A rebuilt author list, a restart and a widened history all resume from these numbers. */
    "CREATE TABLE IF NOT EXISTS author_mark ("
    "    relay_id INTEGER NOT NULL REFERENCES relay_source(relay_id) ON DELETE CASCADE,"
    "    pubkey BLOB NOT NULL CHECK (length(pubkey) = 32),"
    "    t INTEGER NOT NULL,"
    "    lo INTEGER NOT NULL,"
    "    ghi INTEGER NOT NULL DEFAULT 0,"
    "    glo INTEGER NOT NULL DEFAULT 0,"
    "    PRIMARY KEY (relay_id, pubkey)"
    ") WITHOUT ROWID;"
    /* Projection change log and per-projection progress (Phase C uses them). */
    "CREATE TABLE IF NOT EXISTS projection_outbox ("
    "    seq INTEGER PRIMARY KEY,"
    "    event_id BLOB NOT NULL CHECK (length(event_id) = 32),"
    "    operation INTEGER NOT NULL,"
    "    committed_at INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS projection_checkpoint ("
    "    projection TEXT NOT NULL,"
    "    partition_id INTEGER NOT NULL DEFAULT 0,"
    "    applied_seq INTEGER NOT NULL DEFAULT 0,"
    "    PRIMARY KEY (projection, partition_id)"
    ") WITHOUT ROWID;";

static bool acq_has_col(const char *table, const char *col) {
    sqlite3_stmt *st = NULL;
    bool has = false;
    if (ngdb_prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2", -1, &st, NULL) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, col, -1, SQLITE_STATIC);
    has = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return has;
}

bool ngdb_acq_schema(void) {
    sqlite3_stmt *st = NULL;
    int have = 0;
    if (ngdb_prepare("SELECT v FROM meta WHERE k = 'acq_schema'", -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return false;
    }
    if (sqlite3_step(st) == SQLITE_ROW) have = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    if (have > ACQ_SCHEMA_VERSION) {
        fprintf(stderr, "storage: acquisition schema version %d is newer than this build supports (%d)\n",
                have, ACQ_SCHEMA_VERSION);
        return false;
    }
    /* Keep untrusted observations out of relay_source.node_key. This
     * auxiliary cache can be recreated independently of cursor versions. */
    if (sqlite3_exec(ngdb_conn,
            "CREATE TABLE IF NOT EXISTS relay_identity("
            " relay_id INTEGER PRIMARY KEY REFERENCES relay_source(relay_id) ON DELETE CASCADE,"
            " identity BLOB, operator BLOB,"
            " verified INTEGER NOT NULL, storage INTEGER NOT NULL)", NULL, NULL, NULL) != SQLITE_OK) return false;
    if (have == ACQ_SCHEMA_VERSION) return true;
    char *err = NULL;
    if (have == 1) {                         /* v1 -> v2: the backoff column */
        if (sqlite3_exec(ngdb_conn, "BEGIN IMMEDIATE;"
                         "ALTER TABLE relay_source ADD COLUMN retry_at INTEGER NOT NULL DEFAULT 0;"
                         "INSERT OR REPLACE INTO meta (k, v) VALUES ('acq_schema', '2');COMMIT;",
                         NULL, NULL, &err) != SQLITE_OK) {
            fprintf(stderr, "storage: acquisition schema migration 1->2: %s\n", err ? err : sqlite3_errmsg(ngdb_conn));
            sqlite3_free(err);
            sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
            return false;
        }
        have = 2;
    }
    if (have == 2) {                         /* v2 -> v5: author_mark (created at its v5 shape) */
        if (sqlite3_exec(ngdb_conn, "BEGIN IMMEDIATE", NULL, NULL, &err) != SQLITE_OK ||
            sqlite3_exec(ngdb_conn, acq_schema_sql, NULL, NULL, &err) != SQLITE_OK ||
            sqlite3_exec(ngdb_conn, "INSERT OR REPLACE INTO meta (k, v) VALUES ('acq_schema', '5');COMMIT;", NULL, NULL, &err) != SQLITE_OK) {
            fprintf(stderr, "storage: acquisition schema migration 2->5: %s\n", err ? err : sqlite3_errmsg(ngdb_conn));
            sqlite3_free(err);
            sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
            return false;
        }
        have = 5;
    }
    if (have == 3) {                         /* v3 -> v4: the backfill cursor; a v3 row asks for its window once more */
        if (sqlite3_exec(ngdb_conn, "BEGIN IMMEDIATE;"
                         "ALTER TABLE author_mark ADD COLUMN lo INTEGER NOT NULL DEFAULT 0;"
                         "UPDATE author_mark SET lo = t;"
                         "INSERT OR REPLACE INTO meta (k, v) VALUES ('acq_schema', '4');COMMIT;",
                         NULL, NULL, &err) != SQLITE_OK) {
            fprintf(stderr, "storage: acquisition schema migration 3->4: %s\n", err ? err : sqlite3_errmsg(ngdb_conn));
            sqlite3_free(err);
            sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
            return false;
        }
        have = 4;
    }
    if (have == 4) {                         /* v4 -> v5: the forward gap's top and cursor (0: no gap under way) */
        if (sqlite3_exec(ngdb_conn, "BEGIN IMMEDIATE;"
                         "ALTER TABLE author_mark ADD COLUMN ghi INTEGER NOT NULL DEFAULT 0;"
                         "ALTER TABLE author_mark ADD COLUMN glo INTEGER NOT NULL DEFAULT 0;"
                         "INSERT OR REPLACE INTO meta (k, v) VALUES ('acq_schema', '5');COMMIT;",
                         NULL, NULL, &err) != SQLITE_OK) {
            fprintf(stderr, "storage: acquisition schema migration 4->5: %s\n", err ? err : sqlite3_errmsg(ngdb_conn));
            sqlite3_free(err);
            sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
            return false;
        }
        have = 5;
    }
    if (have == 5) {                         /* v5 -> v6: ring key and RTT (each added unless present); the never-used job table goes */
        static const char *const add[3][2] = {
            { "node_key", "ALTER TABLE relay_source ADD COLUMN node_key BLOB CHECK (node_key IS NULL OR length(node_key) = 32);" },
            { "rtt_ms", "ALTER TABLE relay_source ADD COLUMN rtt_ms INTEGER;" },
            { "rtt_at", "ALTER TABLE relay_source ADD COLUMN rtt_at INTEGER NOT NULL DEFAULT 0;" } };
        char sql[640] = "BEGIN IMMEDIATE;";
        for (int i = 0; i < 3; i++) if (!acq_has_col("relay_source", add[i][0])) strcat(sql, add[i][1]);
        strcat(sql, "DROP INDEX IF EXISTS acquisition_job_ready; DROP TABLE IF EXISTS acquisition_job;"
                    "INSERT OR REPLACE INTO meta (k, v) VALUES ('acq_schema', '6');COMMIT;");
        if (sqlite3_exec(ngdb_conn, sql, NULL, NULL, &err) != SQLITE_OK) {
            fprintf(stderr, "storage: acquisition schema migration 5->6: %s\n", err ? err : sqlite3_errmsg(ngdb_conn));
            sqlite3_free(err);
            sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
            return false;
        }
        return true;
    }
    char ver[96];
    snprintf(ver, sizeof(ver), "INSERT OR REPLACE INTO meta (k, v) VALUES ('acq_schema', '%d');", ACQ_SCHEMA_VERSION);
    /* One transaction: the tables and the version appear together or not at all. */
    if (sqlite3_exec(ngdb_conn, "BEGIN IMMEDIATE", NULL, NULL, &err) != SQLITE_OK ||
        sqlite3_exec(ngdb_conn, acq_schema_sql, NULL, NULL, &err) != SQLITE_OK ||
        sqlite3_exec(ngdb_conn, ver, NULL, NULL, &err) != SQLITE_OK ||
        sqlite3_exec(ngdb_conn, "COMMIT", NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "storage: acquisition schema: %s\n", err ? err : sqlite3_errmsg(ngdb_conn));
        sqlite3_free(err);
        sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
        return false;
    }
    return true;
}

static bool prefix_ci(const char *s, const char *p) {
    for (; *p; s++, p++) if (tolower((unsigned char) *s) != *p) return false;
    return true;
}

bool storage_relay_url_canon(const char *in, char *out, size_t cap) {
    if (!in || !out || cap == 0) return false;
    while (isspace((unsigned char) *in)) in++;
    size_t n = strlen(in);
    while (n && isspace((unsigned char) in[n - 1])) n--;
    size_t sch;
    bool tls;
    if (n > 5 && prefix_ci(in, "ws://")) { sch = 5; tls = false; }
    else if (n > 6 && prefix_ci(in, "wss://")) { sch = 6; tls = true; }
    else return false;
    const char *host = in + sch, *end = in + n;
    const char *path = host;
    while (path < end && *path != '/' && *path != '?') path++;
    if (path == host) return false;
    const char *port = host;
    if (*host == '[') {
        const char *rb = memchr(host, ']', (size_t) (path - host));
        char buf[INET6_ADDRSTRLEN];
        struct in6_addr addr;
        if (!rb || (size_t) (rb - host - 1) >= sizeof buf) return false;
        memcpy(buf, host + 1, (size_t) (rb - host - 1));
        buf[rb - host - 1] = '\0';
        if (inet_pton(AF_INET6, buf, &addr) != 1) return false;
        port = rb + 1;
    } else {
        while (port < path && *port != ':') {
            unsigned char c = (unsigned char) *port++;
            if (!isalnum(c) && c != '.' && c != '-' && c != '_') return false;
        }
        if (port == host) return false;
    }
    size_t hl = (size_t) (port - host);
    char suffix[7] = "";
    if (port < path) {
        if (*port++ != ':') return false;
        unsigned p = 0;
        for (; port < path; port++) {
            if (*port < '0' || *port > '9') return false;
            p = 10 * p + (unsigned) (*port - '0');
            if (p > 65535) return false;
        }
        if (!p) return false;
        if (p != (tls ? 443u : 80u)) snprintf(suffix, sizeof suffix, ":%u", p);
    }
    size_t pl = (size_t) (end - path);
    if (pl == 1 && *path == '/') pl = 0;         /* "wss://h/" == "wss://h" */
    bool query = pl && *path == '?';
    if (sch + hl + strlen(suffix) + query + pl + 1 > cap) return false;
    size_t o = 0;
    memcpy(out, tls ? "wss://" : "ws://", sch); o = sch;
    for (size_t i = 0; i < hl; i++) out[o++] = (char) tolower((unsigned char) host[i]);
    memcpy(out + o, suffix, strlen(suffix)); o += strlen(suffix);
    if (query) out[o++] = '/';
    for (size_t i = 0; i < pl; i++) {
        unsigned char ch = (unsigned char) path[i];
        if (ch < 0x21 || ch == 0x7f || ch == '#' || ch == '\\') return false;
        out[o++] = (char) ch;
    }
    out[o] = '\0';
    return true;
}

static ng_status_t step_done(sqlite3_stmt *st) {
    int rc = sqlite3_step(st);
    sqlite3_reset(st);
    if (rc == SQLITE_DONE) return NG_OK;
    fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
    return NG_E_IO;
}

ng_status_t ngdb_relay_source_ensure(const char *url, int64_t now, int64_t *relay_id) {
    char canon[512];
    if (!relay_id || !storage_relay_url_canon(url, canon, sizeof canon)) return NG_E_INVALID;
    sqlite3_stmt *st = ngdb_ps(PS_RELAY_ENSURE);
    if (!st) return NG_E_IO;
    sqlite3_bind_text(st, 1, canon, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, now);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) *relay_id = sqlite3_column_int64(st, 0);
    while (rc == SQLITE_ROW) rc = sqlite3_step(st);  /* RETURNING: run to completion */
    sqlite3_reset(st);
    if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); return NG_E_IO; }
    return NG_OK;
}

ng_status_t ngdb_source_observe(const char *event_id, int64_t relay_id, int64_t now) {
    uint8_t idb[32]; size_t n = 0;
    if (!event_id || strlen(event_id) != 64 || !hex_to_bytes(event_id, 64, idb, sizeof idb, &n) || n != 32)
        return NG_E_INVALID;
    sqlite3_stmt *st = ngdb_ps(PS_SRC_OBSERVE);
    if (!st) return NG_E_IO;
    sqlite3_bind_blob(st, 1, idb, 32, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, relay_id);
    sqlite3_bind_int64(st, 3, now);
    ng_status_t r = step_done(st);
    /* observed-source evidence for the author (projections, Phase C) */
    if (r == NG_OK && ng_atomic_load(&ngdb_proj_mode) > NG_PROJ_OFF) r = ngdb_observed_author(idb, relay_id, now);
    return r;
}

ng_status_t ngdb_cursor_get(int64_t relay_id, const char *stream_id, storage_cursor_t *out) {
    if (!stream_id || !out) return NG_E_INVALID;
    sqlite3_stmt *st = ngdb_ps(PS_CURSOR_GET);
    if (!st) return NG_E_IO;
    sqlite3_bind_int64(st, 1, relay_id);
    sqlite3_bind_text(st, 2, stream_id, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    ng_status_t r = NG_OK;
    if (rc == SQLITE_ROW) {
        memset(out, 0, sizeof(*out));
        const void *fp = sqlite3_column_blob(st, 0);
        if (fp && sqlite3_column_bytes(st, 0) == 32) memcpy(out->fingerprint, fp, 32);
        out->since = sqlite3_column_int64(st, 1);
        out->last_eose_at = sqlite3_column_int64(st, 2);
        out->last_success_at = sqlite3_column_int64(st, 3);
        const unsigned char *e = sqlite3_column_text(st, 4);
        if (e) snprintf(out->error, sizeof(out->error), "%s", (const char *) e);
        out->reconcile_state = sqlite3_column_int(st, 5);
        out->until = sqlite3_column_int64(st, 6);
    } else if (rc == SQLITE_DONE) {
        r = NG_E_UNKNOWN;
    } else {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        r = NG_E_IO;
    }
    sqlite3_reset(st);
    return r;
}

ng_status_t ngdb_cursor_put(int64_t relay_id, const char *stream_id, const storage_cursor_t *c) {
    if (!stream_id || !c) return NG_E_INVALID;
    sqlite3_stmt *st = ngdb_ps(PS_CURSOR_PUT);
    if (!st) return NG_E_IO;
    sqlite3_bind_int64(st, 1, relay_id);
    sqlite3_bind_text(st, 2, stream_id, -1, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, c->fingerprint, 32, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, c->since);
    sqlite3_bind_int64(st, 5, c->last_eose_at);
    sqlite3_bind_int64(st, 6, c->last_success_at);
    if (c->error[0]) sqlite3_bind_text(st, 7, c->error, -1, SQLITE_STATIC);
    else sqlite3_bind_null(st, 7);
    sqlite3_bind_int(st, 8, c->reconcile_state);
    sqlite3_bind_int64(st, 9, c->until);
    return step_done(st);
}

ng_status_t ngdb_marks_get(int64_t relay_id, const uint8_t *pks, int n, storage_mark_t *out) {
    sqlite3_stmt *st = ngdb_ps(PS_MARK_GET);
    if (!st) return NG_E_IO;
    for (int i = 0; i < n; i++) {
        sqlite3_bind_int64(st, 1, relay_id);
        sqlite3_bind_blob(st, 2, pks + 32 * (size_t) i, 32, SQLITE_STATIC);
        int rc = sqlite3_step(st);
        out[i].t = rc == SQLITE_ROW ? sqlite3_column_int64(st, 0) : 0;
        out[i].lo = rc == SQLITE_ROW ? sqlite3_column_int64(st, 1) : 0;
        out[i].ghi = rc == SQLITE_ROW ? sqlite3_column_int64(st, 2) : 0;
        out[i].glo = rc == SQLITE_ROW ? sqlite3_column_int64(st, 3) : 0;
        sqlite3_reset(st);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) return NG_E_IO;
    }
    return NG_OK;
}

ng_status_t ngdb_marks_put(int64_t relay_id, const uint8_t *pks, int n, int64_t t) {
    sqlite3_stmt *st = ngdb_ps(PS_MARK_PUT);
    if (!st) return NG_E_IO;
    for (int i = 0; i < n; i++) {
        sqlite3_bind_int64(st, 1, relay_id);
        sqlite3_bind_blob(st, 2, pks + 32 * (size_t) i, 32, SQLITE_STATIC);
        sqlite3_bind_int64(st, 3, t);
        ng_status_t r = step_done(st);
        if (r != NG_OK) return r;
    }
    return NG_OK;
}

ng_status_t ngdb_marks_back(int64_t relay_id, const uint8_t *pks, int n, int64_t t0, int64_t lo) {
    sqlite3_stmt *st = ngdb_ps(PS_MARK_BACK);
    if (!st) return NG_E_IO;
    for (int i = 0; i < n; i++) {
        sqlite3_bind_int64(st, 1, relay_id);
        sqlite3_bind_blob(st, 2, pks + 32 * (size_t) i, 32, SQLITE_STATIC);
        sqlite3_bind_int64(st, 3, t0);
        sqlite3_bind_int64(st, 4, lo);
        ng_status_t r = step_done(st);
        if (r != NG_OK) return r;
    }
    return NG_OK;
}

static ng_status_t marks_upd(int ps, int64_t relay_id, const uint8_t *pks, int n, int64_t a, int64_t b, bool two) {
    sqlite3_stmt *st = ngdb_ps(ps);
    if (!st) return NG_E_IO;
    for (int i = 0; i < n; i++) {
        sqlite3_bind_int64(st, 1, relay_id);
        sqlite3_bind_blob(st, 2, pks + 32 * (size_t) i, 32, SQLITE_STATIC);
        sqlite3_bind_int64(st, 3, a);
        if (two) sqlite3_bind_int64(st, 4, b);
        ng_status_t r = step_done(st);
        if (r != NG_OK) return r;
    }
    return NG_OK;
}

ng_status_t ngdb_marks_gap(int64_t relay_id, const uint8_t *pks, int n, int64_t ghi, int64_t glo) {
    return marks_upd(PS_MARK_GAP, relay_id, pks, n, ghi, glo, true);
}

ng_status_t ngdb_marks_gap_done(int64_t relay_id, const uint8_t *pks, int n, int64_t t) {
    return marks_upd(PS_MARK_GAP_DONE, relay_id, pks, n, t, 0, false);
}

ng_status_t ngdb_relay_status(int64_t relay_id, int64_t now, bool connected, const char *error) {
    sqlite3_stmt *st = ngdb_ps(PS_RELAY_STATUS);
    if (!st) return NG_E_IO;
    sqlite3_bind_int64(st, 1, relay_id);
    sqlite3_bind_int64(st, 2, now);
    sqlite3_bind_int(st, 3, connected ? 1 : 0);
    if (error && *error) sqlite3_bind_text(st, 4, error, -1, SQLITE_STATIC);
    else sqlite3_bind_null(st, 4);
    return step_done(st);
}

/* ---- the ring (XΞS t98u) ---- */
ng_status_t ngdb_relay_rtt(int64_t relay_id, int64_t now, int rtt_ms) {
    sqlite3_stmt *st = ngdb_ps(PS_RELAY_RTT);
    if (!st) return NG_E_IO;
    sqlite3_bind_int64(st, 1, relay_id);
    sqlite3_bind_int(st, 2, rtt_ms);
    sqlite3_bind_int64(st, 3, now);
    return step_done(st);
}

ng_status_t ngdb_relay_key(int64_t relay_id, const uint8_t *key) {
    sqlite3_stmt *st = ngdb_ps(PS_RELAY_KEY);
    if (!st) return NG_E_IO;
    sqlite3_bind_int64(st, 1, relay_id);
    if (key) sqlite3_bind_blob(st, 2, key, 32, SQLITE_STATIC);
    else sqlite3_bind_null(st, 2);
    return step_done(st);
}

int ngdb_ring_members(int64_t now, int64_t stale_s, int max, storage_ring_member_t *out) {
    static const char sql[] =
        "SELECT relay_id, node_key, CASE WHEN rtt_ms IS NOT NULL AND rtt_at > 0 AND rtt_at BETWEEN ?2 AND ?1 THEN rtt_ms ELSE -1 END,"
        " retry_at <= ?1, canonical_url FROM relay_source WHERE node_key IS NOT NULL"
        " ORDER BY retry_at <= ?1 DESC, relay_id LIMIT ?3";
    sqlite3_stmt *st = NULL;
    if (max <= 0) return 0;
    if (ngdb_prepare(sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return -1;
    }
    sqlite3_bind_int64(st, 1, now);
    sqlite3_bind_int64(st, 2, now - stale_s);
    sqlite3_bind_int(st, 3, max);
    int n = 0;
    while (n < max && sqlite3_step(st) == SQLITE_ROW) {
        const void *k = sqlite3_column_blob(st, 1);
        const char *url = (const char *) sqlite3_column_text(st, 4);
        if (!k || sqlite3_column_bytes(st, 1) != 32 || !url || strlen(url) >= sizeof out[n].url) continue;
        out[n].relay_id = sqlite3_column_int64(st, 0);
        memcpy(out[n].key, k, 32);
        out[n].rtt_ms = sqlite3_column_int(st, 2);
        out[n].up = sqlite3_column_int(st, 3) != 0;
        memcpy(out[n].url, url, strlen(url) + 1);
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

int ngdb_probe_candidates(int64_t now, int64_t measured_before, int max, int64_t *ids, char (*urls)[256]) {
    static const char sql[] =
        "SELECT relay_id, canonical_url FROM relay_source"
        " WHERE canonical_url LIKE 'wss://%' AND retry_at <= ?1 AND rtt_at < ?2"
        " ORDER BY rtt_at, relay_id LIMIT ?3";
    sqlite3_stmt *st = NULL;
    if (max <= 0) return 0;
    if (ngdb_prepare(sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return -1;
    }
    sqlite3_bind_int64(st, 1, now);
    sqlite3_bind_int64(st, 2, measured_before);
    sqlite3_bind_int(st, 3, max);
    int n = 0;
    while (n < max && sqlite3_step(st) == SQLITE_ROW) {
        const char *url = (const char *) sqlite3_column_text(st, 1);
        if (!url || strlen(url) >= sizeof urls[0]) continue;
        ids[n] = sqlite3_column_int64(st, 0);
        memcpy(urls[n], url, strlen(url) + 1);
        n++;
    }
    sqlite3_finalize(st);
    return n;
}
