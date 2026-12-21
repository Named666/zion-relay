/* storage_project - social projections (docs/ARCHITECTURE.md,
 * Phase C): latest NIP-65 relay lists and kind-3 follow lists, kind-3
 * relay hints, observed-source evidence, and reply / root / reaction /
 * repost references.
 *
 * Change capture: with projections on, SQL triggers on `event` append
 * (event id, insert|delete) to projection_outbox for the projected kinds,
 * inside the transaction that changed the event - whatever deleted it
 * (replacement, NIP-09, NIP-40 expiry, NIP-62 vanish, bans). The single
 * writer drains the outbox in bounded steps (ngdb_project_step, a writer
 * metadata job) and advances projection_checkpoint('social') in the same
 * transaction, so projections are never ahead of or apart from the events.
 *
 * Every projection row names the event it came from (event_id / source /
 * evidence_event_id): a delete removes exactly that event's rows, so the
 * order of a replacement's insert and delete does not matter.
 *
 * Rebuild: everything here is derived from `event` (and event_source for
 * observed evidence). When projections are switched on with the triggers
 * absent (first use, or after running with them off) or the projection
 * version changes, init clears the projections and queues every projected
 * event; the writer replays them. With projections off the triggers are
 * dropped and nothing here costs anything on the write path. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sqlite3.h>

#include "json_lite.h"
#include "ng_config.h"
#include "storage.h"
#include "storage_dsht.h"
#include "storage_internal.h"
#include "hex.h"

#define PJ_VERSION 2
#define PJ_NON_NOTE_KINDS "3, 6, 7, 16, 10002"
#define PJ_MAX_RELAYS_PER_LIST 32       /* NIP-65 / kind-3 hint rows taken per event */

enum { REL_REPLY = 1, REL_ROOT = 2, REL_REACTION = 3, REL_REPOST = 4 };
enum { DIR_READ = 1, DIR_WRITE = 2, DIR_BOTH = 3 };
enum { EV_NIP65 = 1, EV_KIND3 = 2, EV_NIP66 = 3, EV_OBSERVED = 4 };

static const char pj_schema_sql[] =
    "CREATE TABLE IF NOT EXISTS follow_edge ("
    "    follower BLOB NOT NULL, followed BLOB NOT NULL, event_id BLOB NOT NULL,"
    "    PRIMARY KEY (follower, followed)"
    ") WITHOUT ROWID;"
    "CREATE INDEX IF NOT EXISTS follow_edge_rev ON follow_edge(followed, follower);"
    "CREATE INDEX IF NOT EXISTS follow_edge_ev ON follow_edge(event_id);"
    /* rel: 1 reply (immediate parent), 2 thread root, 3 reaction, 4 repost */
    "CREATE TABLE IF NOT EXISTS event_ref ("
    "    target BLOB NOT NULL, rel INTEGER NOT NULL, source BLOB NOT NULL, created_at INTEGER NOT NULL,"
    "    PRIMARY KEY (target, rel, source)"
    ") WITHOUT ROWID;"
    "CREATE INDEX IF NOT EXISTS event_ref_src ON event_ref(source);"
    /* engagement windows (storage_rank.c): reactions and reposts by time */
    "CREATE INDEX IF NOT EXISTS event_ref_eng ON event_ref(created_at) WHERE rel >= 3;"
    "CREATE INDEX IF NOT EXISTS author_relay_ev ON author_relay(evidence_event_id) WHERE evidence_event_id IS NOT NULL;"
    "CREATE INDEX IF NOT EXISTS author_relay_relay ON author_relay(relay_id, direction);";

static const char pj_triggers_sql[] =
    "CREATE TRIGGER IF NOT EXISTS pj_event_ins AFTER INSERT ON main.event"
    " WHEN NEW.kind IN (" PJ_NON_NOTE_KINDS ") OR (NEW.kind = 1 AND instr(NEW.tags, '\"e\"') > 0) BEGIN"
    "  INSERT INTO projection_outbox (event_id, operation, committed_at) VALUES (NEW.id, 1, CAST(strftime('%s','now') AS INTEGER));"
    " END;"
    "CREATE TRIGGER IF NOT EXISTS pj_event_del AFTER DELETE ON main.event"
    " WHEN OLD.kind IN (" PJ_NON_NOTE_KINDS ") OR (OLD.kind = 1 AND instr(OLD.tags, '\"e\"') > 0) BEGIN"
    "  INSERT INTO projection_outbox (event_id, operation, committed_at) VALUES (OLD.id, 2, CAST(strftime('%s','now') AS INTEGER));"
    " END;";

static const char pj_relays_triggers_sql[] =
    "CREATE TRIGGER IF NOT EXISTS pj_event_ins AFTER INSERT ON main.event"
    " WHEN NEW.kind = 10002 BEGIN"
    "  INSERT INTO projection_outbox (event_id, operation, committed_at) VALUES (NEW.id, 1, CAST(strftime('%s','now') AS INTEGER));"
    " END;"
    "CREATE TRIGGER IF NOT EXISTS pj_event_del AFTER DELETE ON main.event"
    " WHEN OLD.kind = 10002 BEGIN"
    "  INSERT INTO projection_outbox (event_id, operation, committed_at) VALUES (OLD.id, 2, CAST(strftime('%s','now') AS INTEGER));"
    " END;";

static const char pj_drop_triggers_sql[] =
    "DROP TRIGGER IF EXISTS pj_event_ins; DROP TRIGGER IF EXISTS pj_event_del;";

/* Clear every projection and queue every projected event (one transaction
 * with the trigger creation, so nothing committed later can be missed). */
static const char pj_rebuild_sql[] =
    "DELETE FROM follow_edge; DELETE FROM event_ref;"
    "DELETE FROM author_relay WHERE evidence_kind IN (1, 2, 4);"
    "DELETE FROM projection_outbox;"
    "INSERT OR REPLACE INTO projection_checkpoint (projection, partition_id, applied_seq) VALUES ('social', 0, 0);"
    "INSERT INTO projection_outbox (event_id, operation, committed_at)"
    "  SELECT id, 1, CAST(strftime('%s','now') AS INTEGER) FROM event"
    "  WHERE kind IN (" PJ_NON_NOTE_KINDS ") OR (kind = 1 AND instr(tags, '\"e\"') > 0) ORDER BY seq;"
    "INSERT INTO author_relay (pubkey, relay_id, direction, evidence_kind, evidence_event_id, observed_at)"
    "  SELECT e.pubkey, s.relay_id, 2, 4, NULL, max(s.last_seen_at) FROM event_source s JOIN event e ON e.id = s.event_id"
    "  GROUP BY e.pubkey, s.relay_id;";

static bool exec_tx(const char *a, const char *b, const char *c) {
    char *err = NULL;
    if (sqlite3_exec(ngdb_conn, "BEGIN IMMEDIATE", NULL, NULL, &err) == SQLITE_OK &&
        (!a || sqlite3_exec(ngdb_conn, a, NULL, NULL, &err) == SQLITE_OK) &&
        (!b || sqlite3_exec(ngdb_conn, b, NULL, NULL, &err) == SQLITE_OK) &&
        (!c || sqlite3_exec(ngdb_conn, c, NULL, NULL, &err) == SQLITE_OK) &&
        sqlite3_exec(ngdb_conn, "COMMIT", NULL, NULL, &err) == SQLITE_OK)
        return true;
    fprintf(stderr, "storage: projections: %s\n", err ? err : sqlite3_errmsg(ngdb_conn));
    sqlite3_free(err);
    sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
    return false;
}

static int scalar_int(const char *sql, int dflt) {
    sqlite3_stmt *st = NULL;
    int v = dflt;
    if (ngdb_prepare(sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return v;
}

bool ngdb_proj_schema(int mode) {
    if (!exec_tx(pj_schema_sql, NULL, NULL)) return false;
    bool have_trig = scalar_int("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'pj_event_ins'", 0) > 0;
    int ver = scalar_int("SELECT v FROM meta WHERE k = 'proj_version'", 0);
    int cur_mode = scalar_int("SELECT v FROM meta WHERE k = 'proj_mode'", have_trig ? NG_PROJ_FULL : NG_PROJ_OFF);
    if (mode <= NG_PROJ_OFF) return !have_trig || exec_tx(pj_drop_triggers_sql, NULL, NULL);
    char vsql[160];
    snprintf(vsql, sizeof vsql,
             "INSERT OR REPLACE INTO meta (k, v) VALUES ('proj_version', '%d'),('proj_mode', '%d');",
             PJ_VERSION, mode);
    if (mode == NG_PROJ_RELAYS) {
        bool relay_only = have_trig && scalar_int("SELECT count(*) FROM sqlite_master WHERE type = 'trigger'"
                                                  " AND name = 'pj_event_ins' AND instr(sql, 'NEW.kind = 10002') > 0", 0) > 0;
        if (relay_only && ver == PJ_VERSION && cur_mode == NG_PROJ_RELAYS) return true;
        if (have_trig && ver == PJ_VERSION && cur_mode >= NG_PROJ_RELAYS)
            return exec_tx(pj_drop_triggers_sql, pj_relays_triggers_sql, vsql);
        return exec_tx("DELETE FROM author_relay WHERE evidence_kind = 1;"
                       "INSERT INTO projection_outbox (event_id, operation, committed_at)"
                       " SELECT id, 1, CAST(strftime('%s','now') AS INTEGER) FROM event WHERE kind = 10002 ORDER BY seq;",
                       pj_drop_triggers_sql, pj_relays_triggers_sql) &&
               exec_tx(vsql, NULL, NULL);
    }
    if (have_trig && ver == PJ_VERSION && cur_mode >= NG_PROJ_FULL) {
        bool filtered = scalar_int("SELECT count(*) FROM sqlite_master WHERE type = 'trigger'"
                                   " AND name = 'pj_event_ins' AND instr(sql, 'instr(') > 0", 0) > 0;
        return filtered || exec_tx(pj_drop_triggers_sql, pj_triggers_sql, NULL);
    }
    if (have_trig && ver == 1 && cur_mode >= NG_PROJ_FULL) {
        /* v1 treated unknown direction markers as both. Replay just the
         * relay lists, leaving the other projections and checkpoint intact. */
        return exec_tx("DELETE FROM author_relay WHERE evidence_kind = 1;"
                       "INSERT INTO projection_outbox (event_id, operation, committed_at)"
                       " SELECT id, 1, unixepoch() FROM event WHERE kind = 10002 ORDER BY seq;",
                       NULL, vsql);
    }
    fprintf(stderr, "storage: (re)building the social projections from the stored events...\n");
    return exec_tx(pj_drop_triggers_sql, pj_rebuild_sql, pj_triggers_sql) &&
           exec_tx(vsql, NULL, NULL);
}

/* ------------------------------------------------------------ apply ---- */
static bool hex32(jstr_t tok, uint8_t out[32]) {      /* a quoted 64-char lowercase hex string */
    return tok.len == 66 && tok.buf[0] == '"' && tok.buf[65] == '"' && hex_decode(tok.buf + 1, 32, out);
}

/* Up to 4 elements of one tag array. */
static int tag_elems(jstr_t tag, jstr_t el[4]) {
    int k = 0;
    jstr_t v;
    for (size_t o = 0; k < 4 && (o = jl_next(tag, o, NULL, &v)) != 0; ) el[k++] = v;
    return k;
}

static bool step_ok(sqlite3_stmt *st) {
    int rc = sqlite3_step(st);
    sqlite3_reset(st);
    if (rc == SQLITE_DONE || rc == SQLITE_ROW) return true;
    fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
    return false;
}

static bool relay_url(jstr_t urltok, char canon[256]) {
    char raw[257];  /* up to 255 URL bytes plus JSON quotes */
    size_t n;
    if (urltok.len > sizeof raw || !jl_unescape(urltok, raw, &n) || memchr(raw, '\0', n)) return false;
    raw[n] = '\0';
    return storage_relay_url_canon(raw, canon, 256);
}

static bool ar_add(const uint8_t pk[32], int64_t rid, int dir, int evk, const uint8_t eid[32], int64_t at) {
    sqlite3_stmt *st = ngdb_ps(PS_PJ_AR_ADD);
    if (!st) return false;
    sqlite3_bind_blob(st, 1, pk, 32, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, rid);
    sqlite3_bind_int(st, 3, dir);
    sqlite3_bind_int(st, 4, evk);
    sqlite3_bind_blob(st, 5, eid, 32, SQLITE_STATIC);
    sqlite3_bind_int64(st, 6, at);
    return step_ok(st);
}

static bool ref_add(const uint8_t target[32], int rel, const uint8_t src[32], int64_t at) {
    sqlite3_stmt *st = ngdb_ps(PS_PJ_REF_ADD);
    if (!st) return false;
    sqlite3_bind_blob(st, 1, target, 32, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, rel);
    sqlite3_bind_blob(st, 3, src, 32, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, at);
    return step_ok(st);
}

static bool by_pubkey(int ps, const uint8_t pk[32], int evk) {
    sqlite3_stmt *st = ngdb_ps(ps);
    if (!st) return false;
    sqlite3_bind_blob(st, 1, pk, 32, SQLITE_STATIC);
    if (evk) sqlite3_bind_int(st, 2, evk);
    return step_ok(st);
}

/* Only an omitted marker denotes both directions. Use the same parser
 * for discovery and for routing against the current signed event. */
static int nip65_entry(jstr_t tag, char url[256]) {
    jstr_t el[4];
    int k = tag_elems(tag, el);
    if (k < 2 || !jl_tok_eq(el[0], "r") || !relay_url(el[1], url)) return 0;
    if (k == 2) return DIR_BOTH;
    if (jl_tok_eq(el[2], "write")) return DIR_WRITE;
    if (jl_tok_eq(el[2], "read")) return DIR_READ;
    return 0;
}

static bool apply_nip65(const uint8_t pk[32], const uint8_t eid[32], int64_t at, jstr_t tags) {
    if (!by_pubkey(PS_PJ_AR_CLEAR, pk, EV_NIP65)) return false;
    struct { char url[256]; int dir; } rows[PJ_MAX_RELAYS_PER_LIST];
    int n = 0;
    jstr_t tag;
    for (size_t o = 0; (o = jl_next(tags, o, NULL, &tag)) != 0; ) {
        char url[256];
        int dir = nip65_entry(tag, url);
        if (!dir) continue;
        int i = 0;
        while (i < n && strcmp(rows[i].url, url)) i++;
        if (i < n) rows[i].dir |= dir;
        else if (n < PJ_MAX_RELAYS_PER_LIST) {
            memcpy(rows[n].url, url, strlen(url) + 1);
            rows[n++].dir = dir;
        }
    }
    for (int i = 0; i < n; i++) {
        int64_t rid;
        if (ngdb_relay_source_ensure(rows[i].url, at, &rid) != NG_OK ||
            !ar_add(pk, rid, rows[i].dir, EV_NIP65, eid, at)) return false;
    }
    return true;
}

static bool apply_follows(const uint8_t pk[32], const uint8_t eid[32], int64_t at, jstr_t tags) {
    if (!by_pubkey(PS_PJ_FOLLOW_CLEAR, pk, 0)) return false;
    sqlite3_stmt *st = ngdb_ps(PS_PJ_FOLLOW_ADD);
    if (!st) return false;
    jstr_t tag, el[4];
    int n = 0, hints = 0;
    uint8_t f[32];
    for (size_t o = 0; n < PJ_MAX_FOLLOWS && (o = jl_next(tags, o, NULL, &tag)) != 0; ) {
        int k = tag_elems(tag, el);
        if (k < 2 || !jl_tok_eq(el[0], "p") || !hex32(el[1], f)) continue;
        sqlite3_bind_blob(st, 1, pk, 32, SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, f, 32, SQLITE_STATIC);
        sqlite3_bind_blob(st, 3, eid, 32, SQLITE_STATIC);
        if (!step_ok(st)) return false;
        n++;
        /* legacy relay hint: where the followed author may be read */
        int64_t rid;
        char url[256];
        if (k >= 3 && el[2].len > 2 && hints < PJ_MAX_RELAYS_PER_LIST && relay_url(el[2], url)) {
            if (ngdb_relay_source_ensure(url, at, &rid) != NG_OK ||
                !ar_add(f, rid, DIR_WRITE, EV_KIND3, eid, at)) return false;
            hints++;
        }
    }
    return true;
}

/* NIP-10: marked "root"/"reply" e tags; unmarked (deprecated positional):
 * first = root, last = reply. Reactions / reposts: the last e tag. */
static bool apply_refs(int kind, const uint8_t eid[32], int64_t at, jstr_t tags) {
    jstr_t tag, el[4];
    uint8_t first[32], last[32], root[32], reply[32], t[32];
    bool hf = false, hroot = false, hreply = false;
    for (size_t o = 0; (o = jl_next(tags, o, NULL, &tag)) != 0; ) {
        int k = tag_elems(tag, el);
        if (k < 2 || !jl_tok_eq(el[0], "e") || !hex32(el[1], t)) continue;
        if (!hf) { memcpy(first, t, 32); hf = true; }
        memcpy(last, t, 32);
        if (k >= 4 && jl_tok_eq(el[3], "root")) { memcpy(root, t, 32); hroot = true; }
        else if (k >= 4 && jl_tok_eq(el[3], "reply")) { memcpy(reply, t, 32); hreply = true; }
    }
    if (!hf) return true;
    if (kind == 7) return ref_add(last, REL_REACTION, eid, at);
    if (kind == 6 || kind == 16) return ref_add(last, REL_REPOST, eid, at);
    if (hroot || hreply) {                       /* marked */
        if (hroot && !ref_add(root, REL_ROOT, eid, at)) return false;
        return ref_add(hreply ? reply : root, REL_REPLY, eid, at);
    }
    return ref_add(first, REL_ROOT, eid, at) && ref_add(last, REL_REPLY, eid, at);
}

static bool apply_insert_stmt(sqlite3_stmt *st, const uint8_t eid[32]) {
    if (!st) return false;
    sqlite3_bind_blob(st, 1, eid, 32, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) { sqlite3_reset(st); return true; }   /* gone again before we got here */
    if (rc != SQLITE_ROW || sqlite3_column_bytes(st, 0) != 32) { sqlite3_reset(st); return false; }
    uint8_t pk[32];
    memcpy(pk, sqlite3_column_blob(st, 0), 32);
    int kind = sqlite3_column_int(st, 1);
    int64_t at = sqlite3_column_int64(st, 2);
    /* the tags text stays valid until this statement is reset, and the
     * apply_* statements are different ones */
    jstr_t tags = jl_str_n((const char *) sqlite3_column_text(st, 3), (size_t) sqlite3_column_bytes(st, 3));
    bool ok = true;
    switch (kind) {
    case 10002: ok = apply_nip65(pk, eid, at, tags); break;
    case 3: ok = apply_follows(pk, eid, at, tags); break;
    case 1: case 6: case 7: case 16: ok = apply_refs(kind, eid, at, tags); break;
    default: break;
    }
    sqlite3_reset(st);
    return ok;
}

static bool apply_insert(const uint8_t eid[32]) {
    return apply_insert_stmt(ngdb_ps(PS_PJ_EVENT), eid);
}

static bool apply_delete(const uint8_t eid[32]) {
    static const int del[] = { PS_PJ_DEL_FOLLOW, PS_PJ_DEL_AR, PS_PJ_DEL_REF };
    for (size_t i = 0; i < sizeof(del) / sizeof(del[0]); i++) {
        sqlite3_stmt *st = ngdb_ps(del[i]);
        if (!st) return false;
        sqlite3_bind_blob(st, 1, eid, 32, SQLITE_STATIC);
        if (!step_ok(st)) return false;
    }
    return true;
}

static int64_t ckpt_get(void) {
    sqlite3_stmt *st = ngdb_ps(PS_PJ_CKPT_GET);
    if (!st) return -1;
    int64_t v = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int64(st, 0) : 0;
    sqlite3_reset(st);
    return v;
}

static int project_shard(int part, const char *s, int max, int64_t *last_out) {
    sqlite3_stmt *ck_st = NULL;
    if (ngdb_prepare("SELECT applied_seq FROM projection_checkpoint WHERE projection='social' AND partition_id=?1",
                     -1, &ck_st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_int(ck_st, 1, part);
    int64_t ck = sqlite3_step(ck_st) == SQLITE_ROW ? sqlite3_column_int64(ck_st, 0) : 0;
    sqlite3_finalize(ck_st);
    int64_t last = ck;
    sqlite3_stmt *sel = NULL, *ev_st = NULL;
    char *sql = sqlite3_mprintf("SELECT seq, event_id, operation FROM %s.projection_outbox WHERE seq > ?1 ORDER BY seq LIMIT ?2", s);
    bool ok = sql && ngdb_prepare(sql, -1, &sel, NULL) == SQLITE_OK;
    sqlite3_free(sql);
    if (!ok) return -1;
    char *ev_sql = sqlite3_mprintf("SELECT pubkey, kind, created_at, tags FROM %s.event WHERE id = ?1", s);
    ok = ev_sql && ngdb_prepare(ev_sql, -1, &ev_st, NULL) == SQLITE_OK;
    sqlite3_free(ev_sql);
    if (!ok) { sqlite3_finalize(sel); return -1; }
    sqlite3_bind_int64(sel, 1, ck);
    sqlite3_bind_int(sel, 2, max);
    int n = 0, rc = SQLITE_DONE;
    while (ok && (rc = sqlite3_step(sel)) == SQLITE_ROW) {
        int64_t seq = sqlite3_column_int64(sel, 0);
        uint8_t eid[32];
        if (sqlite3_column_bytes(sel, 1) != 32) { last = seq; n++; continue; }
        memcpy(eid, sqlite3_column_blob(sel, 1), 32);
        ok = sqlite3_column_int(sel, 2) == 2 ? apply_delete(eid) : apply_insert_stmt(ev_st, eid);
        last = seq; n++;
    }
    if (ok && rc != SQLITE_DONE && rc != SQLITE_ROW) ok = false;
    sqlite3_finalize(ev_st);
    sqlite3_finalize(sel);
    if (ok && n) {
        sqlite3_stmt *cp = NULL;
        ok = ngdb_prepare("INSERT INTO projection_checkpoint (projection, partition_id, applied_seq) VALUES ('social', ?1, ?2)"
                          " ON CONFLICT(projection, partition_id) DO UPDATE SET applied_seq = excluded.applied_seq",
                          -1, &cp, NULL) == SQLITE_OK;
        if (ok) {
            sqlite3_bind_int(cp, 1, part);
            sqlite3_bind_int64(cp, 2, last);
            ok = sqlite3_step(cp) == SQLITE_DONE;
        }
        sqlite3_finalize(cp);
    }
    if (last_out) *last_out = last;
    return ok ? n : -1;
}

int ngdb_project_step(int max, int64_t *applied_seq) {
    if (sqlite3_exec(ngdb_conn, "SAVEPOINT pj", NULL, NULL, NULL) != SQLITE_OK) return -1;
    int64_t ck = ckpt_get(), last = ck;
    int n = 0;
    bool ok = ck >= 0;
    sqlite3_stmt *sel = ok ? ngdb_ps(PS_PJ_OUTBOX_SEL) : NULL;
    if (!sel) ok = false;
    if (ok) {
        sqlite3_bind_int64(sel, 1, ck);
        sqlite3_bind_int(sel, 2, max);
        int rc;
        while (ok && (rc = sqlite3_step(sel)) == SQLITE_ROW) {
            int64_t seq = sqlite3_column_int64(sel, 0);
            uint8_t eid[32];
            if (sqlite3_column_bytes(sel, 1) != 32) { last = seq; n++; continue; }
            memcpy(eid, sqlite3_column_blob(sel, 1), 32);
            ok = sqlite3_column_int(sel, 2) == 2 ? apply_delete(eid) : apply_insert(eid);
            last = seq; n++;
        }
        if (ok && rc != SQLITE_DONE && rc != SQLITE_ROW) ok = false;
        sqlite3_reset(sel);
    }
    if (ok && n) {
        /* keep the newest applied row: its rowid stops seq from restarting */
        sqlite3_stmt *tr = ngdb_ps(PS_PJ_TRIM), *cp = ngdb_ps(PS_PJ_CKPT_PUT);
        ok = tr && cp;
        if (ok) { sqlite3_bind_int64(tr, 1, last); ok = step_ok(tr); }
        if (ok) { sqlite3_bind_int64(cp, 1, last); ok = step_ok(cp); }
    }
    if (ok && storage_dsht_sharded() && n < max) {
        int shards = storage_dsht_shard_count();
        for (int i = 1; ok && i < shards && n < max; i++) {
            char alias[16];
            int64_t slast = 0;
            int got = project_shard(i, storage_dsht_schema_name(i, alias), max - n, &slast);
            if (got < 0) ok = false;
            else { n += got; if (slast > last) last = slast; }
        }
    }
    if (!ok) {
        sqlite3_exec(ngdb_conn, "ROLLBACK TO pj", NULL, NULL, NULL);
        sqlite3_exec(ngdb_conn, "RELEASE pj", NULL, NULL, NULL);
        return -1;
    }
    sqlite3_exec(ngdb_conn, "RELEASE pj", NULL, NULL, NULL);
    if (applied_seq) *applied_seq = last;
    return n;
}

/* Observed-source evidence: the event's author publishes at this relay. */
ng_status_t ngdb_observed_author(const uint8_t eid[32], int64_t relay_id, int64_t now) {
    sqlite3_stmt *st = ngdb_ps(PS_PJ_OBS_AR);
    if (!st) return NG_E_IO;
    sqlite3_bind_blob(st, 1, eid, 32, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, relay_id);
    sqlite3_bind_int64(st, 3, now);
    return step_ok(st) ? NG_OK : NG_E_IO;
}

/* ---------------------------------------------------------- interest --- */
/* Authors of interest: the roots and whom they follow (follow_edge), at
 * most max_authors, ordered by pubkey (stable lists, stable fingerprints).
 * Only the signed NIP-65 outboxes count as placements before ring lookup.
 * A kind-3 hint or previous observation is a last-resort lead when neither
 * a list nor a usable ring is available. lists[i] is a malloc'd comma-
 * separated run of quoted hex pubkeys (or NULL), counts[i] its length. */
#define INTEREST_ROOTS \
    "WITH r(pk, o) AS (SELECT unhex(trim(value)), min(key) FROM json_each('[\"' || replace(?1, ',', '\",\"') || '\"]')" \
    "                  WHERE length(trim(value)) = 64 GROUP BY 1),"
#define INTEREST_CTE INTEREST_ROOTS \
    " i(pk, o) AS (SELECT pk, pk FROM (SELECT pk FROM r WHERE pk IS NOT NULL UNION SELECT followed FROM follow_edge" \
    "                                 WHERE follower IN (SELECT pk FROM r)) ORDER BY pk LIMIT ?2)"
/* exactly the roots, in the caller's order (the web of trust: nearest ring
 * first, so a REQ budget that cannot take them all drops the farthest) */
#define INTEREST_EXACT INTEREST_ROOTS \
    " i(pk, o) AS (SELECT pk, o FROM r WHERE pk IS NOT NULL ORDER BY o LIMIT ?2)"

typedef struct { char *b; size_t n, cap; int count; } sbuf_t;
static bool sb_add(sbuf_t *s, const char *hex) {
    if (s->n + 68 > s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 4096;
        char *nb = (char *) realloc(s->b, nc);
        if (!nb) return false;
        s->b = nb; s->cap = nc;
    }
    if (s->n) s->b[s->n++] = ',';
    s->b[s->n++] = '"'; memcpy(s->b + s->n, hex, 64); s->n += 64; s->b[s->n++] = '"'; s->b[s->n] = '\0';
    s->count++;
    return true;
}

/* Match the stored winner directly. A projection can lag a replacement,
 * vanish or delete, and a valid empty list has no author_relay rows.
 * Use event_expiry even before the next NIP-40 sweep. Sort only the
 * author's key and event rowid, never whole tag lists for a large WoT. */
#define INTEREST_SELECT \
        " SELECT i.pk, (SELECT CASE WHEN x.at IS NULL OR x.at > unixepoch() THEN e.seq END" \
        "  FROM event e LEFT JOIN event_expiry x ON x.seq = e.seq WHERE e.pubkey = i.pk AND e.kind = 10002" \
        "  ORDER BY e.created_at DESC, e.id LIMIT 1) FROM i ORDER BY i.o"

void storage_nip65_writers(const uint8_t author[32], const char *const *urls, size_t n, bool *matches) {
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare("SELECT e.tags, x.at FROM event e LEFT JOIN event_expiry x ON x.seq=e.seq"
                     " WHERE e.pubkey=?1 AND e.kind=10002 ORDER BY e.created_at DESC,e.id LIMIT 1",
                     -1, &st, NULL) != SQLITE_OK) return;
    sqlite3_bind_blob(st, 1, author, 32, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW &&
        (sqlite3_column_type(st, 1) == SQLITE_NULL || sqlite3_column_int64(st, 1) > (int64_t) time(NULL))) {
        const char *tags = (const char *) sqlite3_column_text(st, 0);
        jstr_t list = jl_str_n(tags, (size_t) sqlite3_column_bytes(st, 0)), tag;
        for (size_t off = 0; tags && (off = jl_next(list, off, NULL, &tag)) != 0; ) {
            char url[256];
            if (!(nip65_entry(tag, url) & DIR_WRITE)) continue;
            for (size_t i = 0; i < n; i++) if (!strcmp(urls[i], url)) matches[i] = true;
        }
    }
    sqlite3_finalize(st);
}

static bool session_urls(const int64_t *ids, int n, char (*urls)[256]) {
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare("SELECT canonical_url FROM relay_source WHERE relay_id = ?",
                           -1, &st, NULL) != SQLITE_OK) return false;
    bool ok = true;
    for (int i = 0; ok && i < n; i++) {
        sqlite3_bind_int64(st, 1, ids[i]);
        int rc = sqlite3_step(st);
        const char *url = rc == SQLITE_ROW ? (const char *) sqlite3_column_text(st, 0) : NULL;
        ok = url && strlen(url) < sizeof urls[i];
        if (ok) memcpy(urls[i], url, strlen(url) + 1);
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    return ok;
}

ng_status_t ngdb_interest(const char *roots_csv, bool expand, int max_authors, const int64_t *relay_ids, int n_rel, int n_all,
                          storage_place_fn place, void *place_arg, char **lists, int *counts) {
    static const char sql_expand[] = INTEREST_CTE INTEREST_SELECT;
    static const char sql_exact[] = INTEREST_EXACT INTEREST_SELECT;
    static const char hints_sql[] =
        "SELECT ar.relay_id FROM author_relay ar WHERE ar.pubkey = ? AND ar.direction IN (2, 3) AND ar.evidence_kind <> 1"
        " AND (ar.expires_at IS NULL OR ar.expires_at > unixepoch())"
        " AND (ar.evidence_kind <> 2 OR EXISTS (SELECT 1 FROM event h WHERE h.id = ar.evidence_event_id"
        "  AND NOT EXISTS (SELECT 1 FROM event_expiry x WHERE x.seq = h.seq AND x.at <= unixepoch())))";
    sbuf_t sb[NG_ACQ_MAX_RELAYS];
    char urls[NG_ACQ_MAX_RELAYS][256];
    if (n_rel < 0 || n_rel > NG_ACQ_MAX_RELAYS) return NG_E_INVALID;
    if (!session_urls(relay_ids, n_rel, urls)) return NG_E_IO;
    memset(sb, 0, sizeof(sb));
    ng_status_t status = NG_E_IO;
    sqlite3_stmt *st = NULL, *winner = NULL, *hints = NULL;
    if (ngdb_prepare(expand ? sql_expand : sql_exact, -1, &st, NULL) != SQLITE_OK ||
        ngdb_prepare("SELECT tags FROM event WHERE seq = ?", -1, &winner, NULL) != SQLITE_OK ||
        ngdb_prepare(hints_sql, -1, &hints, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        goto done;
    }
    sqlite3_bind_text(st, 1, roots_csv, -1, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, max_authors);
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const uint8_t *pk = sqlite3_column_blob(st, 0);
        if (!pk || sqlite3_column_bytes(st, 0) != 32) continue;
        char hex[65];
        hex_encode(pk, 32, hex);
        bool known = sqlite3_column_type(st, 1) != SQLITE_NULL;
        bool has_write = false, got[NG_ACQ_MAX_RELAYS] = { false };
        int n_got = 0;
        if (known) {
            sqlite3_bind_int64(winner, 1, sqlite3_column_int64(st, 1));
            if (sqlite3_step(winner) != SQLITE_ROW) goto done;
            const char *tags = (const char *) sqlite3_column_text(winner, 0);
            if (!tags) goto done;
            jstr_t list = jl_str_n(tags, (size_t) sqlite3_column_bytes(winner, 0)), tag;
            for (size_t o = 0; (o = jl_next(list, o, NULL, &tag)) != 0; ) {
                char url[256];
                if (!(nip65_entry(tag, url) & DIR_WRITE)) continue;
                has_write = true;
                for (int i = 0; i < n_rel; i++)
                    if (!got[i] && !strcmp(urls[i], url)) { got[i] = true; n_got++; }
            }
            sqlite3_reset(winner);
        }
        int pl[NG_ACQ_MAX_RELAYS], np = place ? place(pk, place_arg, got, n_got, pl, n_rel) : 0;
        for (int k = 0; k < np; k++)
            if (pl[k] >= 0 && pl[k] < n_rel && !got[pl[k]]) { got[pl[k]] = true; n_got++; }
        if (!n_got && !known) {
            sqlite3_bind_blob(hints, 1, pk, 32, SQLITE_TRANSIENT);
            while ((rc = sqlite3_step(hints)) == SQLITE_ROW) {
                int64_t id = sqlite3_column_int64(hints, 0);
                for (int i = 0; i < n_rel; i++)
                    if (relay_ids[i] == id && !got[i]) { got[i] = true; n_got++; }
            }
            if (rc != SQLITE_DONE) goto done;
            sqlite3_reset(hints);
        }
        /* No list or its outboxes are unreachable: configured public sources
         * remain a fallback. An explicit empty/read-only list is different. */
        bool fallback = !n_got && (!known || has_write);
        for (int i = 0; i < n_rel; i++) {
            if (!got[i] && !(fallback && i < n_all)) continue;
            if (!sb_add(&sb[i], hex)) { status = NG_E_NOMEM; goto done; }
        }
    }
    if (rc == SQLITE_DONE) status = NG_OK;
done:
    sqlite3_finalize(st);
    sqlite3_finalize(winner);
    sqlite3_finalize(hints);
    if (status != NG_OK) { for (int i = 0; i < n_rel; i++) free(sb[i].b); return status; }
    for (int i = 0; i < n_rel; i++) { lists[i] = sb[i].b; counts[i] = sb[i].count; }
    return NG_OK;
}

/* Hinted upstreams (acquire_hinted_relays): NIP-65 write relays (evidence 1),
 * selected from authors of interest when set, otherwise all discovered
 * authors. Kind-3 hints are legacy and shared; observations need a connection.
 * ranked by how many of those authors name them. wss:// only (verified
 * TLS: nothing is sent in clear to a hinted address), not already a
 * session, and not backing off (relay_source.retry_at <= now: after a
 * failure 2^failures minutes, at most 24 h; reset by a connection). Returns the
 * number written to ids/urls/authors (at most max), -1 on error. */
#define ACTIVE_OUTBOX(now) \
        " JOIN event e ON e.id = ar.evidence_event_id AND e.pubkey = ar.pubkey AND e.kind = 10002" \
        " WHERE ar.direction IN (2, 3) AND ar.evidence_kind = 1" \
        " AND NOT EXISTS (SELECT 1 FROM event_expiry x WHERE x.seq = e.seq AND x.at <= " now ")" \
        " AND rs.canonical_url LIKE 'wss://%' AND rs.retry_at <= " now \
        " GROUP BY rs.relay_id ORDER BY n DESC, rs.relay_id"
#define HINTED_SELECT \
        " SELECT rs.relay_id, rs.canonical_url, count(DISTINCT ar.pubkey) AS n" \
        " FROM i JOIN author_relay ar ON ar.pubkey = i.pk" \
        " JOIN relay_source rs ON rs.relay_id = ar.relay_id" \
        ACTIVE_OUTBOX("?3")
int ngdb_hinted(const char *roots_csv, bool expand, int max_authors, int64_t now, const int64_t *exclude, int n_ex,
                int max, int64_t *ids, char (*urls)[256], int *authors) {
    static const char sql_expand[] = INTEREST_CTE HINTED_SELECT;
    static const char sql_exact[] = INTEREST_EXACT HINTED_SELECT;
    const char *sql = expand ? sql_expand : sql_exact;
    static const char discovered_sql[] =
        "SELECT rs.relay_id, rs.canonical_url, count(DISTINCT ar.pubkey) AS n"
        " FROM author_relay ar JOIN relay_source rs ON rs.relay_id = ar.relay_id"
        ACTIVE_OUTBOX("?1");
    sqlite3_stmt *st = NULL;
    if (max <= 0) return 0;
    bool all = !roots_csv || !*roots_csv;
    if (ngdb_prepare(all ? discovered_sql : sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return -1;
    }
    if (all) sqlite3_bind_int64(st, 1, now);
    else {
        sqlite3_bind_text(st, 1, roots_csv, -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 2, max_authors);
        sqlite3_bind_int64(st, 3, now);
    }
    int n = 0, rc;
    while (n < max && (rc = sqlite3_step(st)) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(st, 0);
        const char *url = (const char *) sqlite3_column_text(st, 1);
        bool skip = !url || strlen(url) >= sizeof urls[0];
        for (int k = 0; k < n_ex && !skip; k++) skip = exclude[k] == id;
        if (skip) continue;
        ids[n] = id;
        memcpy(urls[n], url, strlen(url) + 1);
        authors[n] = sqlite3_column_int(st, 2);
        n++;
    }
    sqlite3_finalize(st);
    return n == max || rc == SQLITE_DONE ? n : -1;
}
