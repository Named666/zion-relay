/* storage_sqlite - SQLite backend lifecycle (see storage_internal.h). */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__linux__) && !defined(_FILE_OFFSET_BITS)
#define _FILE_OFFSET_BITS 64
#endif
#include "storage_internal.h"
#include "storage_dsht.h"
#include "storage_vfs.h"
#include "platform/ng_atomic.h"
#include "storage_query.h"
#include "memidx.h"
#include "storage_index.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#include <errno.h>
#endif

/* ============================================================================
 * SQLite3 Storage Backend
 * 
 * Implements Nostr event storage using SQLite3 with:
 * - WAL mode for concurrency and crash safety
 * - Optimized indexes for common queries (created_at, pubkey, kind, tags)
 * - PRAGMA configurations for performance
 * - Support for full-text search via LIKE clause
 * 
 * Thread safety: NOT thread-safe; mutex required at application level
 * ============================================================================ */

/* One SQLite connection per thread. The main/writer thread owns the
 * read-write connection opened by init(); reader threads call
 * thread_open(true) to get their own read-only WAL connection. */
NG_THREAD_LOCAL sqlite3 *ngdb_conn = NULL;

int ngdb_prepare(const char *sql, int length, sqlite3_stmt **statement, const char **tail) {
    if (!storage_dsht_refresh()) return SQLITE_ERROR;
    return sqlite3_prepare_v2(ngdb_conn, sql, length, statement, tail);
}

/* Hex ids/pubkeys/sigs are bound as their bytes (ngdb_bind_hex), not
 * converted with unhex() in SQL: no per-execution function call. */
static const char *const ps_sql[PS_COUNT] = {
    /* seq: explicit in tag_index = memory (ngdb_seq_take), NULL = SQLite's max + 1 otherwise. */
    [PS_INSERT] = ("INSERT INTO event (id, pubkey, created_at, kind, tags, content, sig, seq) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING"),
    [PS_TOMB_CHECK] = "SELECT 1 FROM deleted_event WHERE id = ? AND pubkey = ?",
    [PS_TOMB_ADD] = "INSERT OR IGNORE INTO deleted_event (id, pubkey) VALUES (?, ?)",
    [PS_REPL_SEL] = "SELECT lower(hex(id)), created_at, tags FROM event WHERE pubkey = ? AND kind = ?",
    [PS_DEL_ID] = "DELETE FROM event WHERE id = ?",
    [PS_ADDR_DEL_SEL] = "SELECT tags FROM event WHERE pubkey = ? AND kind = 5 AND created_at >= ?",
    [PS_TAG_OVERFLOW] = "INSERT OR IGNORE INTO tag_overflow (ev, created_at, kind) VALUES (?, ?, ?)",
    [PS_TAG_INSERT] = "INSERT OR IGNORE INTO tag (name, value, created_at, ev, kind) VALUES (?, ?, ?, ?, ?)",
    [PS_TAG_INSERT_CHUNK] = "INSERT OR IGNORE INTO tag (name, value, created_at, ev, kind) VALUES "
                            "(?, ?, ?, ?, ?), (?, ?, ?, ?, ?), (?, ?, ?, ?, ?), (?, ?, ?, ?, ?)",
    [PS_VANISH_CHECK] = "SELECT 1 FROM vanished WHERE pubkey = ? AND until >= ?",
    [PS_EXPIRY_PUT] = "INSERT OR REPLACE INTO event_expiry (seq, at) VALUES (?, ?)",
    [PS_EXPIRY_DUE] = "SELECT lower(hex(e.id)), lower(hex(e.pubkey)) FROM event_expiry x JOIN event e ON e.seq = x.seq"
                      " WHERE x.at <= ? ORDER BY x.at LIMIT ?",
    [PS_FTS_FEED] = NGDB_FTS_FEED_SQL,
    [PS_FTS_HI] = "SELECT coalesce(max(seq), 0) FROM event",
    [PS_FTS_DONE_GET] = "SELECT coalesce((SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'fts_done'), 0)",
    [PS_FTS_DONE_SET] = "INSERT OR REPLACE INTO meta (k, v) VALUES ('fts_done', ?1)",
    /* Acquisition metadata (storage_acquire.c). */
    [PS_RELAY_ENSURE] = "INSERT INTO relay_source (canonical_url, first_seen_at, last_seen_at) VALUES (?1, ?2, ?2)"
                        " ON CONFLICT(canonical_url) DO UPDATE SET last_seen_at = max(last_seen_at, excluded.last_seen_at)"
                        " RETURNING relay_id",
    [PS_SRC_OBSERVE] = "INSERT INTO event_source (event_id, relay_id, first_seen_at, last_seen_at) VALUES (?1, ?2, ?3, ?3)"
                       " ON CONFLICT(event_id, relay_id) DO UPDATE SET"
                       " first_seen_at = min(first_seen_at, excluded.first_seen_at),"
                       " last_seen_at = max(last_seen_at, excluded.last_seen_at)",
    [PS_MARK_GET] = "SELECT t, lo, ghi, glo FROM author_mark WHERE relay_id = ? AND pubkey = ?",
    [PS_MARK_PUT] = "INSERT INTO author_mark (relay_id, pubkey, t, lo) VALUES (?1, ?2, ?3, ?3)"
                    " ON CONFLICT(relay_id, pubkey) DO UPDATE SET t = max(t, ?3)",
    [PS_MARK_BACK] = "INSERT INTO author_mark (relay_id, pubkey, t, lo) VALUES (?1, ?2, ?3, ?4)"
                     " ON CONFLICT(relay_id, pubkey) DO UPDATE SET lo = min(lo, ?4)",
    [PS_MARK_GAP] = "UPDATE author_mark SET ghi = ?3, glo = ?4 WHERE relay_id = ?1 AND pubkey = ?2",
    [PS_MARK_GAP_DONE] = "UPDATE author_mark SET t = max(t, ?3), ghi = 0, glo = 0 WHERE relay_id = ?1 AND pubkey = ?2",
    [PS_RELAY_RTT] = "UPDATE relay_source SET rtt_ms = ?2, rtt_at = ?3 WHERE relay_id = ?1",
    [PS_RELAY_KEY] = "UPDATE relay_source SET node_key = ?2 WHERE relay_id = ?1",
    [PS_CURSOR_GET] = "SELECT query_fingerprint, since_checkpoint, last_eose_at, last_success_at, last_error, reconcile_state,"
                      " until_checkpoint"
                      " FROM fetch_cursor WHERE relay_id = ? AND stream_id = ?",
    [PS_CURSOR_PUT] = "INSERT INTO fetch_cursor (relay_id, stream_id, query_fingerprint, since_checkpoint, last_eose_at,"
                      " last_success_at, last_error, reconcile_state, until_checkpoint) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
                      " ON CONFLICT(relay_id, stream_id) DO UPDATE SET query_fingerprint = ?3, since_checkpoint = ?4,"
                      " last_eose_at = ?5, last_success_at = ?6, last_error = ?7, reconcile_state = ?8,"
                      " until_checkpoint = ?9",
    [PS_RELAY_STATUS] = "UPDATE relay_source SET last_seen_at = max(last_seen_at, ?2),"
                        " last_connected_at = CASE WHEN ?3 THEN ?2 ELSE last_connected_at END,"
                        " failures = CASE WHEN ?3 THEN 0 ELSE failures + 1 END,"
                        /* backoff for hinted proposals: 2^n min after the n-th consecutive failure, at most 24 h */
                        " retry_at = CASE WHEN ?3 THEN 0 ELSE ?2 + min(86400, 60 << min(failures + 1, 11)) END,"
                        " health = CASE WHEN ?3 THEN 1 ELSE -1 END, source_policy = coalesce(?4, source_policy)"
                        " WHERE relay_id = ?1",
    /* Social projections (storage_project.c). */
    [PS_PJ_OUTBOX_SEL] = "SELECT seq, event_id, operation FROM projection_outbox WHERE seq > ?1 ORDER BY seq LIMIT ?2",
    [PS_PJ_EVENT] = "SELECT pubkey, kind, created_at, tags FROM event WHERE id = ?",
    [PS_PJ_FOLLOW_CLEAR] = "DELETE FROM follow_edge WHERE follower = ?",
    [PS_PJ_FOLLOW_ADD] = "INSERT INTO follow_edge (follower, followed, event_id) VALUES (?1, ?2, ?3)"
                         " ON CONFLICT(follower, followed) DO UPDATE SET event_id = ?3",
    [PS_PJ_AR_CLEAR] = "DELETE FROM author_relay WHERE pubkey = ?1 AND evidence_kind = ?2",
    [PS_PJ_AR_ADD] = "INSERT INTO author_relay (pubkey, relay_id, direction, evidence_kind, evidence_event_id, observed_at)"
                     " VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(pubkey, relay_id, direction, evidence_kind)"
                     " DO UPDATE SET evidence_event_id = ?5, observed_at = max(observed_at, ?6)",
    [PS_PJ_REF_ADD] = "INSERT OR IGNORE INTO event_ref (target, rel, source, created_at) VALUES (?, ?, ?, ?)",
    [PS_PJ_DEL_FOLLOW] = "DELETE FROM follow_edge WHERE event_id = ?",
    [PS_PJ_DEL_AR] = "DELETE FROM author_relay WHERE evidence_event_id = ? AND evidence_kind IN (1, 2)",
    [PS_PJ_DEL_REF] = "DELETE FROM event_ref WHERE source = ?",
    [PS_PJ_TRIM] = "DELETE FROM projection_outbox WHERE seq < ?",
    [PS_PJ_CKPT_GET] = "SELECT applied_seq FROM projection_checkpoint WHERE projection = 'social' AND partition_id = 0",
    [PS_PJ_CKPT_PUT] = "INSERT INTO projection_checkpoint (projection, partition_id, applied_seq) VALUES ('social', 0, ?1)"
                       " ON CONFLICT(projection, partition_id) DO UPDATE SET applied_seq = ?1",
    [PS_PJ_OBS_AR] = "INSERT INTO author_relay (pubkey, relay_id, direction, evidence_kind, evidence_event_id, observed_at)"
                     " SELECT pubkey, ?2, 2, 4, NULL, ?3 FROM event WHERE id = ?1"
                     " ON CONFLICT(pubkey, relay_id, direction, evidence_kind) DO UPDATE SET observed_at = max(observed_at, ?3)",
    /* Projection reads (storage_read.c: NIP-45 follower counts). */
    [PS_PJ_OUTBOX_MAX] = "SELECT max(seq) FROM projection_outbox",
    /* a queued change that may touch follow_edge: a kind 3, or a row whose event is gone (deleted) */
    [PS_PJ_PENDING3] = "SELECT EXISTS (SELECT 1 FROM projection_outbox o LEFT JOIN event e ON e.id = o.event_id"
                       " WHERE o.seq > ?1 AND (e.kind IS NULL OR e.kind = 3))",
    [PS_PJ_FOLLOWERS_N] = "SELECT count(*) FROM follow_edge WHERE followed = ?",
    [PS_PJ_FOLLOWERS] = "SELECT follower FROM follow_edge WHERE followed = ?",
    /* Reads (storage_read.c merge_filter): one (pubkey, kind) range newest
     * first from pubkindtimeidx alone (covering: created_at + rowid), then
     * rows / ids by seq. */
    [PS_Q_PROBE] = "SELECT created_at, seq FROM event WHERE pubkey = ?1 AND kind = ?2 AND created_at >= ?3"
                   " AND created_at <= ?4 ORDER BY created_at DESC LIMIT ?5",
    [PS_Q_ROW] = "SELECT " NGDB_EVENT_COLUMNS " FROM event WHERE seq = ?",
    [PS_Q_ID] = "SELECT id FROM event WHERE seq = ?",
};
static NG_THREAD_LOCAL sqlite3_stmt *ps[PS_COUNT];

sqlite3_stmt *ngdb_ps(int which) {
    if (!storage_dsht_refresh()) return NULL;
    if (!ps[which] && sqlite3_prepare_v3(ngdb_conn, ps_sql[which], -1, SQLITE_PREPARE_PERSISTENT,
                                         &ps[which], NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        ps[which] = NULL;
        return NULL;
    }
    sqlite3_reset(ps[which]);
    sqlite3_clear_bindings(ps[which]);
    return ps[which];
}

static void ps_finalize_all(void) {
    for (int i = 0; i < PS_COUNT; i++) { if (ps[i]) sqlite3_finalize(ps[i]); ps[i] = NULL; }
    ngdb_write_scratch_free();
}
static char db_dsn[1024];
static const char *db_sync = "FULL";

void storage_set_sync_full(bool full) { db_sync = full ? "FULL" : "NORMAL"; }
static int db_max_mb;
void storage_set_max_mb(int mb) { db_max_mb = mb > 0 ? mb : 0; }

/* PRAGMA max_page_count for db_max_mb on a read-write connection. */
static void apply_max_pages(sqlite3 *db) {
    if (!db_max_mb) return;
    sqlite3_stmt *st = NULL;
    long long page = 4096;
    if (sqlite3_prepare_v2(db, "PRAGMA page_size", -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
        page = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    char sql[80];
    snprintf(sql, sizeof sql, "PRAGMA max_page_count = %lld;", ((long long) db_max_mb << 20) / (page > 0 ? page : 4096));
    sqlite3_exec(db, sql, NULL, NULL, NULL);
}
static bool db_search = true;
static bool db_sharded;
/* A blocked event yields quickly so other ranges can progress. A commit
 * or a maintenance write may have to wait for a full WoT read snapshot. */
enum { SHARD_WRITE_WAIT_MS = 50, SHARD_COMMIT_WAIT_MS = 1500 };
void storage_set_shard_mode(bool enabled) { db_sharded = enabled; }
void storage_set_search(bool on) { db_search = on; }
ng_atomic_int ngdb_proj_mode;
void storage_set_projection_mode(int mode) { ng_atomic_store(&ngdb_proj_mode, mode); }
void storage_set_projections(bool on) { storage_set_projection_mode(on ? NG_PROJ_FULL : NG_PROJ_OFF); }
bool storage_runtime_projection_mode(int mode) {
    if (!ngdb_conn || !ngdb_proj_schema(mode)) return false;
    ng_atomic_store(&ngdb_proj_mode, mode);
    return true;
}
bool storage_runtime_projections(bool on) {
    return storage_runtime_projection_mode(on ? NG_PROJ_FULL : NG_PROJ_OFF);
}
bool ngdb_search_enabled(void) { return db_search; }
static int db_tag_cap = NG_TAG_CAP_DEFAULT;
static char db_tag_letters[64] = SQ_TAG_LETTERS_DEFAULT;
bool storage_set_tag_index(const char *letters, int max_per_event) {
    if (max_per_event < 1) return false;
    if (letters) {
        if (!sq_set_tag_letters(letters)) return false;      /* validates and normalises */
        snprintf(db_tag_letters, sizeof(db_tag_letters), "%s", sq_tag_letters());
    }
    db_tag_cap = max_per_event;
    return true;
}
int ngdb_tag_cap(void) { return db_tag_cap; }

static bool db_tag_memory = true;
static size_t db_tag_memory_mb;
static int db_tag_snapshot_secs = 300;
bool storage_set_tag_index_mode(bool memory, size_t memory_mb, int snapshot_secs) {
    if (snapshot_secs < 0 || memory_mb > ((size_t) 1 << 24)) return false;
    db_tag_memory = memory;
    db_tag_memory_mb = memory_mb;
    db_tag_snapshot_secs = snapshot_secs;
    return true;
}
/* ---- change generations (the response cache, relay_core / qcache.c) ----
 * Every insert into `event` (ngdb_gen_touch from the one insert path) and
 * every delete from it on the writer connection (a TEMP trigger calling
 * ng_touch(kind): replacement, NIP-09, NIP-40 expiry, NIP-62, bans -
 * whatever path) marks its kind's bucket; once the
 * transaction is committed (WAL hook: after the commit, data visible to
 * new readers) each marked bucket gets the next value of one global
 * counter. A reader that reads the generation of its kinds BEFORE running
 * a query can reuse a result computed under the same generation: nothing
 * of those kinds changed since. Buckets = kind mod 256 (a collision only
 * invalidates more). Off unless storage_set_change_gen(true). */
#define GEN_BUCKETS 256
static bool db_gen_on;
static ng_atomic_ullong gen_all;
static ng_atomic_ullong gen_kind[GEN_BUCKETS];
static NG_THREAD_LOCAL uint64_t gen_touched[GEN_BUCKETS / 64];
static NG_THREAD_LOCAL bool gen_any;
static NG_THREAD_LOCAL int db_wal_ckpt;  /* wal_autocheckpoint emulated by the WAL hook (per writer connection thread) */

void storage_set_change_gen(bool on) { db_gen_on = on; }

uint64_t storage_change_gen(const int *kinds, size_t n) {
    if (!kinds || n == 0) return ng_atomic_load(&gen_all);
    uint64_t g = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t v = ng_atomic_load(&gen_kind[(unsigned) kinds[i] % GEN_BUCKETS]);
        if (v > g) g = v;
    }
    return g;
}

static void gen_mark(int kind) {
    unsigned b = (unsigned) kind % GEN_BUCKETS;
    gen_touched[b >> 6] |= 1ull << (b & 63);
    gen_any = true;
}

/* The one insert path (storage_write.c) marks in C: an AFTER INSERT
 * trigger cost ~2 us per stored event on the writer. */
void ngdb_gen_touch(int kind) { if (db_gen_on) gen_mark(kind); }

static void sql_touch(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void) argc;
    gen_mark(sqlite3_value_int(argv[0]));
    sqlite3_result_null(ctx);
}

static void gen_publish(void) {
    if (!gen_any) return;
    for (unsigned w = 0; w < GEN_BUCKETS / 64; w++) {
        uint64_t m = gen_touched[w];
        while (m) {
            unsigned bit = (unsigned) __builtin_ctzll(m);
            m &= m - 1;
            unsigned long long g = ng_atomic_fetch_add(&gen_all, 1) + 1;
            ng_atomic_store(&gen_kind[w * 64 + bit], g);
        }
        gen_touched[w] = 0;
    }
    gen_any = false;
}

/* After every commit on the writer connection (also autocommit statements,
 * e.g. the NIP-40 sweep). A rolled-back transaction's marks are published
 * with the next commit: only an extra invalidation. */
/* WAL size after the last commit (per shard) and when it happened, for the checkpointer. */
enum { WAL_SLOTS = NG_DSHT_PEERS + 1 };
static ng_atomic_int wal_shard_frames[WAL_SLOTS];
static ng_atomic_llong wal_commit_ms;
static ng_atomic_ullong wal_commits;
static ng_atomic_ullong wal_frames_total;   /* pages appended to the WAL by commits (metrics) */
static NG_THREAD_LOCAL bool replica_writer;
static NG_THREAD_LOCAL int replica_ckpt_slot = -1;

static int wal_slot_for(const char *name) {
    if (!name || !strcmp(name, "main")) return 0;
    if (!strncmp(name, "shard", 5)) {
        int idx = atoi(name + 5);
        if (idx > 0 && idx < WAL_SLOTS) return idx;
    }
    return 0;
}

static int ckpt_min_frames(void) {
    static int min_frames = -1;
    if (min_frames < 0) {
        const char *v = getenv("NG_CKPT_MIN_FRAMES");
        min_frames = v && atoi(v) >= 0 ? atoi(v) : 4096;
    }
    return min_frames;
}

static int ckpt_restart_frames(void) {
    static int restart_frames;
    if (!restart_frames) {
        const char *v = getenv("NG_WAL_RESTART_FRAMES");
        restart_frames = v && atoi(v) > 0 ? atoi(v) : 262144;
    }
    return restart_frames;
}

void storage_wal_stats(unsigned long long *commits, unsigned long long *frames) {
    *commits = ng_atomic_load(&wal_commits);
    *frames = ng_atomic_load(&wal_frames_total);
}

static long long mono_ms(void) {
    struct timespec ts;
#ifdef CLOCK_MONOTONIC_COARSE
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int gen_wal_hook(void *arg, sqlite3 *db, const char *name, int frames) {
    (void) arg;
    int slot = wal_slot_for(name);
    int before = ng_atomic_exchange(&wal_shard_frames[slot], frames); /* a restarted WAL starts again at 0 */
    ng_atomic_fetch_add(&wal_frames_total, (unsigned long long) (frames > before ? frames - before : frames));
    ng_atomic_store(&wal_commit_ms, mono_ms());
    ng_atomic_fetch_add(&wal_commits, 1);
    gen_publish();
    if (replica_writer && slot > 0 && frames >= ckpt_min_frames()) replica_ckpt_slot = slot;
    if (db_wal_ckpt > 0 && frames >= db_wal_ckpt) sqlite3_wal_checkpoint(db, name);
    return SQLITE_OK;
}

static const char gen_trigger_sql[] =
    "CREATE TEMP TRIGGER IF NOT EXISTS ng_gen_del AFTER DELETE ON main.event BEGIN SELECT ng_touch(old.kind); END;";

/* Whether this database runs the in-memory index (set by init). */
static bool db_mem_on;
bool ngdb_tag_memory(void) { return db_mem_on; }

/* tag_index = memory assigns seqs itself, strictly increasing over the
 * life of the database and never reused: the snapshot's "covered" seq and
 * the tombstone bitmap stay meaningful across deletes, rollbacks and
 * restarts. Initialised by init past MAX(seq) and the snapshot. */
static ng_atomic_ullong db_next_seq;
uint64_t ngdb_seq_take(void) { return ng_atomic_fetch_add_explicit(&db_next_seq, 1, NG_MO_SEQ_CST); }
uint64_t ngdb_seq_peek(void) { return ng_atomic_load_explicit(&db_next_seq, NG_MO_SEQ_CST); }

/* ---- memory-mode transaction bookkeeping (per read-write connection) ----
 * Deletes reach memidx through a TEMP trigger calling ng_tomb(old.seq) on
 * every read-write connection; the seqs wait here until the delete is
 * known committed (ngdb_mem_settle after an autocommit statement, the
 * batch COMMIT) and are dropped if it rolls back. Inserts are indexed at
 * once (readers recheck every candidate in SQL, so an uncommitted posting
 * only costs a lookup); the first seq of the open transaction is kept so
 * a rollback tombstones its whole seq range. */
static NG_THREAD_LOCAL uint64_t *mt_pending, *mt_ins;
static NG_THREAD_LOCAL size_t mt_n, mt_cap, mt_ins_n, mt_ins_cap;
static NG_THREAD_LOCAL memidx_post_t *mt_stage;
static NG_THREAD_LOCAL size_t *mt_stage_off;
static NG_THREAD_LOCAL char *mt_stage_buf;
static NG_THREAD_LOCAL size_t mt_stage_n, mt_stage_cap, mt_sp_stage_n;
static NG_THREAD_LOCAL size_t mt_stage_blen, mt_stage_bcap, mt_sp_stage_blen;
static NG_THREAD_LOCAL uint64_t mt_stage_max_seq, mt_sp_stage_max_seq;
void storage_set_replica_writer(bool on) { replica_writer = on; replica_ckpt_slot = -1; }

void storage_replica_checkpoint(void) {
    int slot = replica_ckpt_slot;
    if (slot <= 0 || !ngdb_conn) return;
    replica_ckpt_slot = -1;
    char alias[16];
    snprintf(alias, sizeof alias, "shard%d", slot);
    int log = 0, done = 0;
    if (sqlite3_wal_checkpoint_v2(ngdb_conn, alias, SQLITE_CHECKPOINT_PASSIVE, &log, &done) == SQLITE_OK) {
        if (done >= log) ng_atomic_store(&wal_shard_frames[slot], 0);
        if (log >= ckpt_restart_frames())
            (void) sqlite3_wal_checkpoint_v2(ngdb_conn, alias, SQLITE_CHECKPOINT_RESTART, &log, &done);
    }
}

static void mt_stage_resolve(void) {
    for (size_t i = 0; i < mt_stage_n; i++)
        mt_stage[i].val = mt_stage[i].vlen ? mt_stage_buf + mt_stage_off[i] : NULL;
}

bool storage_savepoint_begin(void) {
    mt_sp_stage_n = mt_stage_n;
    mt_sp_stage_blen = mt_stage_blen;
    mt_sp_stage_max_seq = mt_stage_max_seq;
    return ngdb_conn && sqlite3_exec(ngdb_conn, "SAVEPOINT ng_ev", NULL, NULL, NULL) == SQLITE_OK;
}

void storage_savepoint_end(bool rollback) {
    if (!ngdb_conn) return;
    if (rollback) {
        mt_stage_n = mt_sp_stage_n;
        mt_stage_blen = mt_sp_stage_blen;
        mt_stage_max_seq = mt_sp_stage_max_seq;
        (void) sqlite3_exec(ngdb_conn, "ROLLBACK TO ng_ev; RELEASE ng_ev", NULL, NULL, NULL);
    } else (void) sqlite3_exec(ngdb_conn, "RELEASE ng_ev", NULL, NULL, NULL);
}

static void mt_reset(void) { mt_n = 0; mt_ins_n = 0; mt_stage_n = 0; mt_stage_blen = 0; mt_stage_max_seq = 0; }
static void mt_apply(void) {
    if (mt_stage_n > 0 || mt_stage_max_seq > 0) {
        mt_stage_resolve();
        (void) memidx_add_batch(mt_stage, mt_stage_n, mt_stage_max_seq);
    }
    for (size_t i = 0; i < mt_n; i++) memidx_tomb_set(mt_pending[i]);
    mt_reset();
}
static void mt_free(void) {
    free(mt_pending); mt_pending = NULL; mt_cap = 0;
    free(mt_ins); mt_ins = NULL; mt_ins_cap = 0;
    free(mt_stage); mt_stage = NULL; mt_stage_cap = 0;
    free(mt_stage_off); mt_stage_off = NULL;
    free(mt_stage_buf); mt_stage_buf = NULL; mt_stage_bcap = 0;
    mt_reset();
}

size_t ngdb_mem_stage_mark(void) { return mt_stage_n; }
void ngdb_mem_stage_rewind(size_t mark) {
    if (mark < mt_stage_n) {
        mt_stage_blen = mt_stage_off[mark];
        mt_stage_n = mark;
    }
}

void ngdb_mem_stage_keys(const void *kv, size_t n, bool overflow, uint64_t seq, uint32_t created_at, int kind) {
    const memidx_key_t *k = (const memidx_key_t *) kv;
    if (!db_mem_on || !ngdb_conn || sqlite3_get_autocommit(ngdb_conn)) {
        (void) memidx_add_keys(k, n, overflow, seq, created_at, kind);
        return;
    }
    size_t need = n + (overflow ? 1u : 0u);
    size_t need_bytes = 0;
    for (size_t i = 0; i < n; i++) need_bytes += k[i].vlen;
    if (mt_stage_n + need > mt_stage_cap) {
        size_t nc = ng_grow_cap(mt_stage_cap, mt_stage_n + need, 128);
        memidx_post_t *p = (memidx_post_t *) ng_realloc_array(mt_stage, nc, sizeof(*p));
        size_t *o = p ? (size_t *) ng_realloc_array(mt_stage_off, nc, sizeof(*o)) : NULL;
        if (!p || !o) {
            if (p) mt_stage = p;
            ngdb_mem_inserted(seq);
            (void) memidx_add_keys(k, n, overflow, seq, created_at, kind);
            return;
        }
        mt_stage = p;
        mt_stage_off = o;
        mt_stage_cap = nc;
    }
    if (mt_stage_blen + need_bytes > mt_stage_bcap) {
        size_t nb = ng_grow_cap(mt_stage_bcap, mt_stage_blen + need_bytes, 4096);
        char *b = (char *) realloc(mt_stage_buf, nb);
        if (!b) {
            ngdb_mem_inserted(seq);
            (void) memidx_add_keys(k, n, overflow, seq, created_at, kind);
            return;
        }
        mt_stage_buf = b;
        mt_stage_bcap = nb;
    }
    for (size_t i = 0; i < n; i++) {
        size_t idx = mt_stage_n++;
        mt_stage_off[idx] = mt_stage_blen;
        if (k[i].vlen) {
            memcpy(mt_stage_buf + mt_stage_blen, k[i].val, k[i].vlen);
            mt_stage_blen += k[i].vlen;
        }
        memidx_post_t *mp = &mt_stage[idx];
        mp->hash = k[i].hash;
        mp->val = NULL;
        mp->vlen = k[i].vlen;
        mp->seq = seq;
        mp->created_at = created_at;
        mp->kind = (uint16_t) kind;
        mp->letter = k[i].letter;
    }
    if (overflow) {
        size_t idx = mt_stage_n++;
        mt_stage_off[idx] = mt_stage_blen;
        memidx_post_t *mp = &mt_stage[idx];
        mp->hash = 0;
        mp->val = NULL;
        mp->vlen = 0;
        mp->seq = seq;
        mp->created_at = created_at;
        mp->kind = (uint16_t) kind;
        mp->letter = MEMIDX_OVF_LETTER;
    }
    if (seq > mt_stage_max_seq) mt_stage_max_seq = seq;
}

void ngdb_mem_flush_staged(void) {
    if (!db_mem_on || (mt_stage_n == 0 && mt_stage_max_seq == 0)) return;
    uint64_t last_seq = 0;
    for (size_t i = 0; i < mt_stage_n; i++) {
        if (mt_stage[i].seq != last_seq) {
            ngdb_mem_inserted(mt_stage[i].seq);
            last_seq = mt_stage[i].seq;
        }
    }
    mt_stage_resolve();
    (void) memidx_add_batch(mt_stage, mt_stage_n, mt_stage_max_seq);
    mt_stage_n = 0;
    mt_stage_blen = 0;
    mt_stage_max_seq = 0;
}

void ngdb_mem_inserted(uint64_t seq) {
    if (!db_mem_on || !ngdb_conn || sqlite3_get_autocommit(ngdb_conn)) return;
    if (mt_ins_n == mt_ins_cap) {
        size_t nc = ng_grow_cap(mt_ins_cap, mt_ins_n + 1, 64);
        uint64_t *p = (uint64_t *) ng_realloc_array(mt_ins, nc, sizeof(*p));
        if (!p) return;
        mt_ins = p; mt_ins_cap = nc;
    }
    mt_ins[mt_ins_n++] = seq;
}
void ngdb_mem_settle(void) {
    if (db_mem_on && ngdb_conn && sqlite3_get_autocommit(ngdb_conn)) mt_apply();
}

static void tomb_seq(sqlite3_int64 seq) {
    if (!db_mem_on) return;
    if (mt_n == mt_cap) {
        size_t nc = ng_grow_cap(mt_cap, mt_n + 1, 64);
        uint64_t *p = (uint64_t *) ng_realloc_array(mt_pending, nc, sizeof(*p));
        if (!p) return;                  /* the posting stays: readers' recheck drops it */
        mt_pending = p; mt_cap = nc;
    }
    mt_pending[mt_n++] = (uint64_t) seq;
}

static void sql_tomb(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void) argc;
    sqlite3_result_null(ctx);
    tomb_seq(sqlite3_value_int64(argv[0]));
}

static pthread_mutex_t fts_del_mu = PTHREAD_MUTEX_INITIALIZER;
static sqlite3_int64 *fts_del_q;
static size_t fts_del_n, fts_del_cap;

static void fts_del_enqueue(sqlite3_int64 seq) {
    pthread_mutex_lock(&fts_del_mu);
    if (fts_del_n == fts_del_cap) {
        size_t nc = ng_grow_cap(fts_del_cap, fts_del_n + 1, 64);
        sqlite3_int64 *p = (sqlite3_int64 *) ng_realloc_array(fts_del_q, nc, sizeof(*p));
        if (p) { fts_del_q = p; fts_del_cap = nc; }
    }
    if (fts_del_n < fts_del_cap) fts_del_q[fts_del_n++] = seq;
    pthread_mutex_unlock(&fts_del_mu);
}

static bool fts_del_drain(void) {
    pthread_mutex_lock(&fts_del_mu);
    if (!fts_del_n) { pthread_mutex_unlock(&fts_del_mu); return true; }
    size_t n = fts_del_n;
    sqlite3_int64 *items = fts_del_q;
    fts_del_q = NULL; fts_del_n = fts_del_cap = 0;
    pthread_mutex_unlock(&fts_del_mu);
    sqlite3_stmt *st = NULL, *ex = NULL;
    bool ok = ngdb_prepare("DELETE FROM event_fts WHERE rowid = ?1", -1, &st, NULL) == SQLITE_OK &&
              ngdb_prepare("DELETE FROM event_expiry WHERE seq = ?1", -1, &ex, NULL) == SQLITE_OK;
    for (size_t i = 0; ok && i < n; i++) {
        sqlite3_bind_int64(st, 1, items[i]);
        ok = sqlite3_step(st) == SQLITE_DONE;
        sqlite3_reset(st);
        if (ok) {
            sqlite3_bind_int64(ex, 1, items[i]);
            ok = sqlite3_step(ex) == SQLITE_DONE;
            sqlite3_reset(ex);
        }
    }
    sqlite3_finalize(st);
    sqlite3_finalize(ex);
    if (!ok) {
        pthread_mutex_lock(&fts_del_mu);
        for (size_t i = 0; i < n; i++) {
            if (fts_del_n == fts_del_cap) {
                size_t nc = ng_grow_cap(fts_del_cap, fts_del_n + 1, 64);
                sqlite3_int64 *p = (sqlite3_int64 *) ng_realloc_array(fts_del_q, nc, sizeof(*p));
                if (!p) break;
                fts_del_q = p; fts_del_cap = nc;
            }
            fts_del_q[fts_del_n++] = items[i];
        }
        pthread_mutex_unlock(&fts_del_mu);
    }
    free(items);
    return ok;
}

void ngdb_shard_row_deleted(sqlite3_int64 seq, int kind) {
    tomb_seq(seq);
    ngdb_gen_touch(kind);
    fts_del_enqueue(seq);
}

/* Any rollback (ROLLBACK, or SQLite's own after an I/O / full-disk error
 * mid-batch): the pending deletes did not happen; the events inserted in
 * the transaction never existed. */
static void mt_rollback_hook(void *arg) {
    (void) arg;
    if (!db_mem_on) return;
    for (size_t i = 0; i < mt_ins_n; i++) memidx_tomb_set(mt_ins[i]);
    mt_reset();
}

static const char mem_trigger_sql[] =
    "CREATE TEMP TRIGGER IF NOT EXISTS ng_memidx_delete AFTER DELETE ON main.event BEGIN"
    "  SELECT ng_tomb(old.seq);"
    "END;";

/* Register the delete hooks on a read-write connection (memory mode). */
static bool mem_conn_setup(sqlite3 *db) {
    if (!db_mem_on) return true;
    sqlite3_rollback_hook(db, mt_rollback_hook, NULL);
    char *err = NULL;
    if (sqlite3_exec(db, mem_trigger_sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", err ? err : sqlite3_errmsg(db));
        sqlite3_free(err);
        return false;
    }
    return true;
}

/* NIP-50 full-text index over content (FTS5, external content =
 * the event table, keyed by seq). Encrypted / AUTH kinds and empty
 * content are not indexed. Inserts are fed in bulk, once per batch
 * (PS_FTS_FEED, storage_write.c), not by a per-row trigger: a per-row
 * FTS5 insert cost ~15-20 us/event on the writer. Rows are fed after their
 * OK, up to meta 'fts_done' (storage_write.c); the delete trigger removes
 * only rows at or below that mark, so it never issues an FTS5 'delete' for
 * a row the index lacks. */
static const char search_sql[] =
    "CREATE VIRTUAL TABLE IF NOT EXISTS event_fts USING fts5("
    "    content, content='event', content_rowid='seq',"
    "    tokenize='unicode61 remove_diacritics 2');"
    "DROP TRIGGER IF EXISTS event_fts_insert;"
    "DROP TRIGGER IF EXISTS event_fts_delete;"     /* (re)created: older ones lack the fts_done test */
    "CREATE TRIGGER event_fts_delete AFTER DELETE ON event"
    "  WHEN old.content != '' AND " NG_SEARCH_KIND_SQL("old.kind")
    "  AND old.seq <= (SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'fts_done') BEGIN"
    "  INSERT INTO event_fts (event_fts, rowid, content) VALUES ('delete', old.seq, old.content);"
    "END;";

static bool has_table(const char *name) {
    sqlite3_stmt *st = NULL;
    bool yes = false;
    if (sqlite3_prepare_v2(ngdb_conn, "SELECT 1 FROM sqlite_master WHERE name = ?", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
        yes = sqlite3_step(st) == SQLITE_ROW;
    }
    sqlite3_finalize(st);
    return yes;
}

/* Run sql on the init connection; on error report it and close. */
static bool exec_or_close(const char *sql) {
    char *errmsg = NULL;
    if (sqlite3_exec(ngdb_conn, sql, NULL, NULL, &errmsg) == SQLITE_OK) return true;
    fprintf(stderr, "SQL error: %s\n", errmsg ? errmsg : sqlite3_errmsg(ngdb_conn));
    sqlite3_free(errmsg);
    sqlite3_close_v2(ngdb_conn);
    ngdb_conn = NULL;
    return false;
}

/* tag_index = sqlite: the NIP-01 tag index as a table. One row per
 * (single-letter tag name, first value) of each stored event, written by
 * storage_write.c in the writer's batch transaction: name is the letter's
 * code point, value the exact full tag text (no prefixing or lossy hash,
 * so indexed matches are exact without rescanning tags JSON). The key serves #<name> filters
 * newest-first; kind rides along so kinds filters are checked before the
 * join to event.
 *
 * Every delete path (replaceable overwrite, NIP-09, NIP-40, NIP-62) drops
 * the event's tag rows by recomputing their keys from the stored tags JSON
 * directly from the stored tags JSON: point deletes on
 * the primary key, no second index on ev.
 *
 * tag_overflow lists events with more indexed tags than
 * tag_index_max_per_event: only the first ones are in tag; queries check
 * these events' tags JSON for the rest (storage_query.c). */
static const char tag_table_sql[] =
    "CREATE TABLE IF NOT EXISTS tag ("
    "    name INTEGER NOT NULL, value TEXT NOT NULL, created_at INTEGER NOT NULL,"
    "    ev INTEGER NOT NULL, kind INTEGER NOT NULL,"
    "    PRIMARY KEY (name, value, created_at, ev)"
    ") WITHOUT ROWID;"
    "CREATE TRIGGER IF NOT EXISTS event_tag_delete AFTER DELETE ON event BEGIN"
    "  DELETE FROM tag WHERE (name, value, created_at, ev) IN ("
    "    SELECT unicode(n), v, old.created_at, old.seq"
    "    FROM (SELECT json_extract(j.value, '$[0]') AS n, json_extract(j.value, '$[1]') AS v"
    "          FROM json_each(CASE WHEN json_valid(old.tags) THEN old.tags ELSE '[]' END) AS j"
    "          WHERE json_type(j.value, '$[0]') = 'text' AND json_type(j.value, '$[1]') = 'text')"
    "    WHERE n GLOB '[A-Za-z]');"
    "END;"
    "CREATE TABLE IF NOT EXISTS tag_overflow ("
    "    ev INTEGER PRIMARY KEY, created_at INTEGER NOT NULL, kind INTEGER NOT NULL);"
    "CREATE TRIGGER IF NOT EXISTS event_tag_overflow_delete AFTER DELETE ON event BEGIN"
    "  DELETE FROM tag_overflow WHERE ev = old.seq;"
    "END;";
static const char tag_table_drop_sql[] =
    "DROP TRIGGER IF EXISTS event_tag_delete; DROP TRIGGER IF EXISTS event_tag_overflow_delete;"
    "DROP TABLE IF EXISTS tag; DROP TABLE IF EXISTS tag_overflow;";

/* The tag table holds rows for the configured letters and cap only, in
 * the exact layout. When the settings differ from the ones it was built with
 * (or it predates exact keys, e.g. the old k8 layout), drop it and rebuild it and
 * tag_overflow from the stored events in one transaction. Same selection
 * as store_tags: string first values, the first `cap` qualifying tags in
 * order. */
static bool tag_index_sync(void) {
    char want[96], have[96] = "";
    snprintf(want, sizeof(want), "exact|%s|%d", sq_tag_letters(), db_tag_cap);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(ngdb_conn, "SELECT v FROM meta WHERE k = 'tag_index'", -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return false;
    }
    if (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *v = sqlite3_column_text(st, 0);
        if (v) snprintf(have, sizeof(have), "%s", (const char *) v);
    }
    sqlite3_finalize(st);
    if (strcmp(want, have) == 0) return exec_or_close(tag_table_sql);
    /* letters are validated A-Za-z (sq_set_tag_letters): safe to inline. */
    static const char rows[] =
        "SELECT e.seq AS seq, e.created_at AS created_at, e.kind AS kind,"
        "       json_extract(j.value, '$[0]') AS n, json_extract(j.value, '$[1]') AS v,"
        "       row_number() OVER (PARTITION BY e.seq ORDER BY j.key) AS rn"
        " FROM event e, json_each(CASE WHEN json_valid(e.tags) THEN e.tags ELSE '[]' END) j"
        " WHERE json_type(j.value, '$[0]') = 'text' AND json_type(j.value, '$[1]') = 'text'"
        "   AND length(json_extract(j.value, '$[0]')) = 1"
        "   AND instr('%s', json_extract(j.value, '$[0]')) > 0";
    char sel[1024], sql[6144];
    snprintf(sel, sizeof(sel), rows, sq_tag_letters());
    int w = snprintf(sql, sizeof(sql),
        "BEGIN IMMEDIATE;%s%s"
        "INSERT OR IGNORE INTO tag (name, value, created_at, ev, kind)"
        " SELECT unicode(n), v, created_at, seq, kind FROM (%s) WHERE rn <= %d;"
        "INSERT INTO tag_overflow (ev, created_at, kind)"
        " SELECT seq, created_at, kind FROM (%s) WHERE rn = %d;"
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('tag_index', '%s');"
        "COMMIT;", tag_table_drop_sql, tag_table_sql, sel, db_tag_cap, sel, db_tag_cap + 1, want);
    if (w < 0 || (size_t) w >= sizeof(sql)) return false;
    bool any = false;
    if (sqlite3_prepare_v2(ngdb_conn, "SELECT 1 FROM event LIMIT 1", -1, &st, NULL) == SQLITE_OK)
        any = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    if (any)
        fprintf(stderr, "storage: rebuilding the tag index (letters %s, max %d per event)...\n",
                sq_tag_letters(), db_tag_cap);
    return exec_or_close(sql);
}

/* ---- tag_index = memory: open memidx, load the snapshot or rebuild ---- */
static char db_snap_path[1100];
static uint64_t db_token;

static bool meta_get(const char *k, char *out, size_t n) {
    sqlite3_stmt *st = NULL;
    out[0] = '\0';
    if (sqlite3_prepare_v2(ngdb_conn, "SELECT v FROM meta WHERE k = ?", -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return false;
    }
    sqlite3_bind_text(st, 1, k, -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *v = sqlite3_column_text(st, 0);
        if (v) snprintf(out, n, "%s", (const char *) v);
    }
    sqlite3_finalize(st);
    return true;
}

static sqlite3_int64 max_seq(void) {
    sqlite3_stmt *st = NULL;
    sqlite3_int64 m = 0;
    if (sqlite3_prepare_v2(ngdb_conn, "SELECT MAX(seq) FROM event", -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) m = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return m;
}

/* Index every stored event with seq > after, in seq order. */
static bool mem_replay(uint64_t after, size_t *n) {
    sqlite3_stmt *st = NULL;
    *n = 0;
    if (sqlite3_prepare_v2(ngdb_conn, "SELECT seq, created_at, kind, tags FROM event WHERE seq > ? ORDER BY seq",
                           -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return false;
    }
    sqlite3_bind_int64(st, 1, (sqlite3_int64) after);
    int rc;
    bool ok = true;
    while (ok && (rc = sqlite3_step(st)) == SQLITE_ROW) {
        sqlite3_int64 seq = sqlite3_column_int64(st, 0), ca = sqlite3_column_int64(st, 1);
        const char *tags = (const char *) sqlite3_column_text(st, 3);
        ok = memidx_add_event(tags, tags ? (size_t) sqlite3_column_bytes(st, 3) : 0, (uint64_t) seq,
                              ca < 0 ? 0u : ca > (sqlite3_int64) UINT32_MAX ? UINT32_MAX : (uint32_t) ca,
                              sqlite3_column_int(st, 2));
        (*n)++;
    }
    sqlite3_finalize(st);
    if (!ok) { fprintf(stderr, "memidx: out of memory building the tag index\n"); return false; }
    if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); return false; }
    return true;
}

static double secs_since(const struct timespec *t0) {
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return (double) (t1.tv_sec - t0->tv_sec) + (double) (t1.tv_nsec - t0->tv_nsec) / 1e9;
}

/* meta 'tag_index' = "mem|<token>": the database runs the memory index and
 * its snapshot identity. The token is replaced at every startup (after the
 * snapshot was loaded), so a snapshot written by a later run never matches
 * a database restored from an older copy. Switching from sqlite drops the
 * tag tables (rebuilt from the events if switched back). */
static bool mem_index_init(void) {
    char have[96];
    if (!meta_get("tag_index", have, sizeof(have))) return false;
    uint64_t token = strncmp(have, "mem|", 4) == 0 ? strtoull(have + 4, NULL, 16) : 0;
    if (!token && has_table("tag"))
        fprintf(stderr, "storage: tag_index = memory: dropping the SQLite tag table\n");
    const char *fn = sqlite3_db_filename(ngdb_conn, "main");
    db_snap_path[0] = '\0';
    if (fn && fn[0]) snprintf(db_snap_path, sizeof(db_snap_path), "%s-tagidx", fn);

    memidx_config_t c = { db_tag_letters, (size_t) db_tag_cap, db_tag_memory_mb << 20 };
    if (!memidx_open(&c)) { fprintf(stderr, "memidx: cannot open the tag index\n"); return false; }
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    uint64_t covered = 0;
    sqlite3_int64 top = max_seq();
    ng_status_t st = token && db_snap_path[0] ? memidx_snapshot_load(db_snap_path, token, &covered) : NG_E_UNKNOWN;
    if (st == NG_OK && covered > (uint64_t) top) {         /* the database is older than the snapshot */
        memidx_close();
        if (!memidx_open(&c)) return false;
        st = NG_E_INVALID;
        covered = 0;
    }
    if (st == NG_E_INVALID)
        fprintf(stderr, "memidx: snapshot %s unusable (corrupt, another database or other settings): full rebuild\n",
                db_snap_path);
    size_t n = 0;
    if (!mem_replay(covered, &n)) { memidx_close(); return false; }
    memidx_stats_t ms;
    memidx_stats(&ms);
    fprintf(stderr, "memidx: %s%s + %zu events replayed in %.2f s: %zu keys, %zu postings, %.1f MiB\n",
            st == NG_OK ? "snapshot " : "rebuilt", st == NG_OK ? db_snap_path : "", n, secs_since(&t0),
            ms.keys, ms.postings, (double) ms.bytes / 1048576.0);
    memidx_enforce_cap();

    uint64_t next = (uint64_t) top > covered ? (uint64_t) top : covered;
    ng_atomic_store(&db_next_seq, next + 1);
    sqlite3_randomness((int) sizeof(token), &token);
    token |= 1;                                             /* never 0 */
    char sql[512];
    snprintf(sql, sizeof(sql), "BEGIN IMMEDIATE;%sINSERT OR REPLACE INTO meta (k, v) VALUES ('tag_index', 'mem|%016llx');COMMIT;",
             tag_table_drop_sql, (unsigned long long) token);
    if (!exec_or_close(sql)) { memidx_close(); return false; }
    db_token = token;
    db_mem_on = true;
    if (!mem_conn_setup(ngdb_conn)) { db_mem_on = false; memidx_close(); return false; }
    if (db_snap_path[0] && db_tag_snapshot_secs > 0 && !memidx_snapshot_start(db_snap_path, token, db_tag_snapshot_secs))
        fprintf(stderr, "memidx: warning: no background snapshot thread; the index is written at shutdown only\n");
    return true;
}

bool ngdb_shard_index_start(void) {
    if (db_tag_memory && !mem_index_init()) return false;
    sqlite3_int64 high = max_seq();
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare("SELECT max(ticket) FROM dsht_change", -1, &st, NULL) != SQLITE_OK) return false;
    if (sqlite3_step(st) != SQLITE_ROW) { sqlite3_finalize(st); return false; }
    sqlite3_int64 ticket = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    if (ticket > high) high = ticket;
    sqlite3_stmt *fst = NULL;
    if (ngdb_prepare("SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'fts_done'", -1, &fst, NULL) == SQLITE_OK) {
        if (sqlite3_step(fst) == SQLITE_ROW) {
            sqlite3_int64 fd = sqlite3_column_int64(fst, 0);
            if (fd > high) high = fd;
        }
        sqlite3_finalize(fst);
    }
    ngdb_seq_init(high);
    ng_atomic_store(&db_next_seq, (uint64_t) high + 1);
    return true;
}

/* Shutdown (writer stopped): final snapshot, then free the index. */
static void mem_index_close(void) {
    if (!db_mem_on) return;
    memidx_snapshot_stop();
    if (db_snap_path[0]) {
        ng_status_t st = memidx_snapshot_write(db_snap_path, db_token);
        if (st != NG_OK) fprintf(stderr, "memidx: snapshot %s not written: %s\n", db_snap_path, ng_status_str(st));
    }
    memidx_close();
    memidx_thread_done();
    mt_free();
    db_mem_on = false;
}

/* ============================================================================
 * Database Initialization and Management
 * ============================================================================ */

/* storage_init_sqlite3 - Initialize SQLite3 database connection
 * 
 * Opens a SQLite3 database (file or in-memory) and initializes schema.
 * Sets up tables and indexes for Nostr event storage.
 * 
 * Args: dsn - data source name / connection string
 *             Examples:
 *             - "file:zionrelay.sqlite" -> file database
 *             - "file:zionrelay.sqlite?mode=memory&cache=shared" -> memory
 *             - ":memory:" -> transient in-memory database
 * 
 * Returns: true on success, false if:
 *   - Database open fails
 *   - Schema creation fails
 *   - Connection already exists (closes first and reconnects)
 * 
 * Database Configuration:
 *   - SQLite3 URI mode for flexible connection strings
 *   - NOMUTEX flag (caller handles synchronization)
 *   - WAL mode for better concurrency and crash safety
 *   - 5 second busy timeout
 *   - FULL synchronous mode (durable commits by default)
 *   - 256MB cache for performance
 * 
 * Indexes Created:
 *   - ididx: unique on event.id
 *   - pubkindtimeidx: (pubkey, kind, created_at DESC)
 *   - timeidx: on event.created_at DESC
 *   - kindtimeidx: composite on (kind, created_at DESC)
 * Page size:
 *   - 2048 for a new database (NG_PAGE_SIZE overrides); existing databases
 *     keep theirs, which SQLite fixes at first table creation.
 * 
 * Thread safety: NOT thread-safe; must be called during init
 */

static void register_fns(sqlite3 *db) {
    /* Plans never depend on bound values (query planner stability): without
     * this, a cached statement whose LIMIT or range is a parameter
     * (PS_Q_PROBE) is re-prepared on every rebind (sqlite3ExprIsInteger
     * marks LIMIT ? reprepare-on-bind), which cost more than the probe. */
    sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_QPSG, 1, (int *) 0);
    sqlite3_create_function(db, "ng_tomb", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY, NULL, sql_tomb, NULL, NULL);
    sqlite3_create_function(db, "ng_touch", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY, NULL, sql_touch, NULL, NULL);
}

/* One relay per database file: an advisory lock on the file itself, held
 * from before the first write until deinit (or process exit). SQLite would
 * serialise two processes, not forbid them; this makes "exactly one writer"
 * a checked fact, also across a restart (the old process releases it when it
 * closes the database, the next image takes it). For a SQLite file URI, lock
 * the resolved filename after SQLite opens it and before schema changes. */
#ifndef _WIN32
static int db_lock_fd = -1;
static void db_unlock(void) { if (db_lock_fd >= 0) { close(db_lock_fd); db_lock_fd = -1; } }
static bool db_lock(const char *path) {
    db_unlock();
    if (!path || !*path || strncmp(path, "file:", 5) == 0 || strcmp(path, ":memory:") == 0) return true;
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return true;                       /* SQLite reports the real error */
#if defined(__linux__) && defined(F_OFD_SETLK)
    /* A whole-file flock can conflict with SQLite on Windows-backed WSL
     * mounts. Lock one byte beyond SQLite's maximum database size. An OFD
     * lock survives SQLite closing its own descriptors for the same file. */
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET,
                          .l_start = 1LL << 48, .l_len = 1 };
    int rc = fcntl(fd, F_OFD_SETLK, &lock);
#else
    int rc = flock(fd, LOCK_EX | LOCK_NB);
#endif
    if (rc != 0) {
        const bool busy = errno == EWOULDBLOCK || errno == EAGAIN || errno == EACCES;
        if (busy)
            fprintf(stderr, "database %s is in use by another process (one relay, one writer per database; "
                            "to restart without downtime send SIGUSR2 to the running relay)\n", path);
        else
            fprintf(stderr, "cannot lock database %s: %s\n", path, strerror(errno));
        close(fd);
        return false;
    }
    db_lock_fd = fd;
    return true;
}
#else
static void db_unlock(void) {}
static bool db_lock(const char *path) { (void) path; return true; }
#endif

static bool storage_init_sqlite3(const char *dsn) {
    snprintf(db_dsn, sizeof(db_dsn), "%s", dsn ? dsn : "");
    if (!db_lock(dsn)) return false;
    if (!ngdb_vfs_register()) fprintf(stderr, "warning: WAL write coalescing unavailable\n");
    mem_index_close();                                     /* re-init without deinit */
    if (ngdb_conn) {
        sqlite3_close_v2(ngdb_conn);
    }
    
    int ret = sqlite3_open_v2(dsn, &ngdb_conn,
                         SQLITE_OPEN_URI | SQLITE_OPEN_READWRITE |
                         SQLITE_OPEN_CREATE,
                         NULL);
    
    if (ret == SQLITE_OK) register_fns(ngdb_conn);
    if (ret != SQLITE_OK) {
        fprintf(stderr, "Unable to connect to database: %s\n", sqlite3_errmsg(ngdb_conn));
        return false;
    }
    if (dsn && !strncmp(dsn, "file:", 5) && !db_lock(sqlite3_db_filename(ngdb_conn, "main"))) {
        sqlite3_close_v2(ngdb_conn);
        ngdb_conn = NULL;
        return false;
    }
    if (db_sharded && !storage_dsht_migrate_legacy(ngdb_conn)) {
        fprintf(stderr, "storage: failed to prepare the self shard and its legacy data\n");
        sqlite3_close_v2(ngdb_conn);
        ngdb_conn = NULL;
        storage_dsht_shutdown();
        return false;
    }
    if (!db_sharded && has_table("partition") && !has_table("meta")) {
        fprintf(stderr, "storage: %s is a derived DSHT shard. Move it aside and restore the authoritative database before starting.\n", dsn);
        sqlite3_close_v2(ngdb_conn);
        ngdb_conn = NULL;
        return false;
    }
    
    /* Page size must be set before the first table is created (it is baked
     * into the database file on creation); existing databases keep theirs. */
    char page_sql[64];
    {
        /* Only effective for a new database (fixed at first table). Small
         * pages keep the per-event write cost low: each insert dirties a
         * leaf in every index and the whole page is written to the WAL. */
        const char *ps_env = getenv("NG_PAGE_SIZE");
        snprintf(page_sql, sizeof(page_sql), "PRAGMA page_size = %d;", ps_env ? atoi(ps_env) : 2048);
        sqlite3_exec(ngdb_conn, page_sql, NULL, NULL, NULL);
    }
    const char *pragmas_sql =
        "PRAGMA synchronous = FULL;"
        "PRAGMA busy_timeout = 5000;"
        "PRAGMA cache_size = -262144;"
        "PRAGMA foreign_keys = true;"
        "PRAGMA temp_store = memory;";

    char *errmsg = NULL;
    if (sqlite3_exec(ngdb_conn, "PRAGMA journal_mode=WAL",
                     NULL, NULL, &errmsg) != SQLITE_OK ||
        sqlite3_exec(ngdb_conn, pragmas_sql, NULL, NULL, &errmsg) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", errmsg);
        sqlite3_free(errmsg);
        sqlite3_close_v2(ngdb_conn);
        ngdb_conn = NULL;
        return false;
    }

    /* Create tables and indexes */
    const char *schema_sql = 
        "CREATE TABLE IF NOT EXISTS event ("
        /* seq aliases the rowid: the tag index refers to events by it.
         * ids, pubkeys and sigs are stored binary (32/32/64 bytes); SQL
         * converts at the boundary with unhex(?) / lower(hex(col)). */
        "    seq INTEGER PRIMARY KEY,"
        "    id BLOB NOT NULL CHECK (length(id) = 32),"
        "    pubkey BLOB NOT NULL CHECK (length(pubkey) = 32),"
        "    created_at INTEGER NOT NULL,"
        "    kind INTEGER NOT NULL,"
        "    tags TEXT NOT NULL,"
        "    content TEXT NOT NULL,"
        "    sig BLOB NOT NULL"
        ");"
        "CREATE UNIQUE INDEX IF NOT EXISTS ididx ON event(id);"
        /* (pubkey,kind,created_at) serves authors filters (prefix), the
         * replaceable lookup and the newest-first top-k probes
         * (storage_read.c); it replaces the older (pubkey,kind) index. */
        "CREATE INDEX IF NOT EXISTS pubkindtimeidx ON event(pubkey,kind,created_at DESC);"
        "DROP INDEX IF EXISTS pubkindidx;"
        "CREATE INDEX IF NOT EXISTS timeidx ON event(created_at DESC);"
        "CREATE INDEX IF NOT EXISTS kindtimeidx ON event(kind,created_at DESC);"
        /* Settings the stored indexes were built with (tag_index). */
        "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;"
        /* NIP-09 tombstones: (id, deleting author). */
        "CREATE TABLE IF NOT EXISTS deleted_event ("
        "    id BLOB NOT NULL, pubkey BLOB NOT NULL, PRIMARY KEY (id, pubkey)"
        ") WITHOUT ROWID;"
        /* NIP-62 vanished pubkeys: events by `pubkey` with created_at <=
         * `until` (other than kind 62 requests) are refused on ingest. */
        /* NIP-86 relay management state (bans, allows, blocked IPs, claims,
         * roles, NIP-11 overrides): written by the one writer, in its batch
         * transaction, before the admin's reply. */
        "CREATE TABLE IF NOT EXISTS mgmt ("
        "    list TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL DEFAULT '', PRIMARY KEY (list, key)"
        ") WITHOUT ROWID;"
        "CREATE TABLE IF NOT EXISTS vanished ("
        "    pubkey BLOB PRIMARY KEY CHECK (length(pubkey) = 32), until INTEGER NOT NULL"
        ") WITHOUT ROWID;"
        /* NIP-40 expiry index (NGDB_EXPIRY_FILL_SQL): the sweep reads the
         * due rows by time instead of scanning every event's tags. */
        "CREATE TABLE IF NOT EXISTS event_expiry (seq INTEGER PRIMARY KEY, at INTEGER NOT NULL);"
        "CREATE INDEX IF NOT EXISTS event_expiry_at ON event_expiry(at);"
        "CREATE TRIGGER IF NOT EXISTS event_expiry_delete AFTER DELETE ON event BEGIN"
        "  DELETE FROM event_expiry WHERE seq = old.seq;"
        "END;";
    apply_max_pages(ngdb_conn);
    /* A database from before the search index: index its events once. */
    bool had_events = has_table("event"), had_fts = has_table("event_fts"), had_expiry = has_table("event_expiry");
    if (has_table("pubkindidx"))
        fprintf(stderr, "storage: rebuilding the author index as (pubkey, kind, created_at)...\n");

    /* Migrations are atomic per step and idempotent: an interrupted start
     * (kill, crash, power loss) rolls the step back and the next start
     * redoes it. The acquisition, projection and tag-table steps use their
     * own transactions. */
    if (!exec_or_close("BEGIN IMMEDIATE;") || !exec_or_close(schema_sql)) return false;
    if (had_events && !had_expiry) {             /* a database from before the expiry index */
        fprintf(stderr, "storage: indexing NIP-40 expiration tags of the stored events...\n");
        if (!exec_or_close(NGDB_EXPIRY_FILL_SQL)) return false;
    }
    if (!exec_or_close("COMMIT;")) return false;
    if (!ngdb_acq_schema()) { sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL; return false; }
    ngdb_seq_init((int64_t) max_seq());
    if (!ngdb_proj_schema(ng_atomic_load(&ngdb_proj_mode))) { sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL; return false; }
    /* tag_index = memory: the SQL builder sees no indexed letter (its tag
     * conditions are JSON checks); storage_read.c drives tag filters from
     * memidx. tag_index = sqlite: the tag table. */
    sq_set_tag_letters(db_tag_memory ? "" : db_tag_letters);
    if (!db_tag_memory && !tag_index_sync()) return false;
    /* the search table and its first fill commit together: a start
     * interrupted mid-build leaves no half-filled index behind */
    if (!exec_or_close("BEGIN IMMEDIATE;")) return false;
    /* meta 'search_kinds' records the kind list the index was built with;
     * an index built with another list (or before the key existed) is
     * rebuilt, so the delete trigger never misses rows the index holds. */
    char kinds_have[512];
    if (!meta_get("search_kinds", kinds_have, sizeof kinds_have)) { sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL; return false; }
    bool fts_stale = db_search && had_fts && strcmp(kinds_have, NG_STR(NG_SEARCH_KINDS)) != 0;
    if (fts_stale) fprintf(stderr, "storage: the NIP-50 index kinds changed; rebuilding it...\n");
    if (!exec_or_close(db_search && !fts_stale ? search_sql :
                       "DROP TRIGGER IF EXISTS event_fts_insert; DROP TRIGGER IF EXISTS event_fts_delete;"
                       "DROP TABLE IF EXISTS event_fts;")) return false;
    if (fts_stale && !exec_or_close(search_sql)) return false;
    if (db_search && !exec_or_close("INSERT OR REPLACE INTO meta (k, v) VALUES ('search_kinds', '" NG_STR(NG_SEARCH_KINDS) "');")) return false;
    if (db_search && had_events && (!had_fts || fts_stale)) {
        if (!fts_stale) fprintf(stderr, "storage: building the NIP-50 search index for the stored events...\n");
        if (!exec_or_close("INSERT INTO event_fts (rowid, content) SELECT seq, content FROM event"
                           " WHERE content != '' AND " NG_SEARCH_KIND_SQL("kind"))) return false;
        const char *abort_at = getenv("NG_TEST_MIGRATE_ABORT");     /* tests: die before the COMMIT */
        if (abort_at && strcmp(abort_at, "fts") == 0) { fprintf(stderr, "storage: NG_TEST_MIGRATE_ABORT\n"); abort(); }
    }
    /* fts_done (storage_write.c): an index just built (or from before the
     * mark) holds every stored row; with search off the mark goes. */
    char done_have[32];
    if (!meta_get("fts_done", done_have, sizeof done_have)) { sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL; return false; }
    if (db_search && (!had_fts || fts_stale || !done_have[0]) &&
        !exec_or_close("INSERT OR REPLACE INTO meta (k, v) VALUES ('fts_done', (SELECT coalesce(max(seq), 0) FROM event));")) return false;
    if (!db_search && !exec_or_close("DELETE FROM meta WHERE k = 'fts_done';")) return false;
    if (!exec_or_close("COMMIT;")) return false;
    if (!db_sharded && db_tag_memory && !mem_index_init()) {
        if (ngdb_conn) { sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL; }
        return false;
    }
    return true;
}

/* storage_deinit_sqlite3 - Close database connection
 * 
 * Cleanly shuts down the SQLite3 connection.
 * Safe to call even if init() failed.
 * 
 * Thread safety: NOT thread-safe; must be called during shutdown
 */
static void storage_deinit_sqlite3(void) {
    storage_index_stop();
    mem_index_close();
    ps_finalize_all();
    if (ngdb_conn) {
        if (db_sharded) {
            storage_dsht_checkpoint_shutdown();
        } else {
            int log = 0, done = 0;
            int rc = sqlite3_wal_checkpoint_v2(ngdb_conn, NULL, SQLITE_CHECKPOINT_TRUNCATE, &log, &done);
            if (rc != SQLITE_OK)
                fprintf(stderr, "storage: shutdown WAL truncate failed: rc=%d (%s) log=%d done=%d\n",
                        rc, sqlite3_errmsg(ngdb_conn), log, done);
        }
    }
    storage_dsht_thread_close();
    if (ngdb_conn) {
        sqlite3_close_v2(ngdb_conn);
        ngdb_conn = NULL;
    }
    storage_dsht_shutdown();
    db_unlock();
}

/* ============================================================================
 * Backend Interface Initialization
 * ============================================================================ */

/* storage_context_init_sqlite3 - Set up SQLite3 backend function pointers
 * 
 * Fills in a storage_context_t structure with SQLite3 implementations.
 * After calling this, the context is ready to use:
 * 
 *   storage_context_t ctx = {0};
 *   storage_context_init_sqlite3(&ctx);
 *   ctx.init("file:zionrelay.sqlite");  // opens database
 *   // ... use ctx.get_event_by_id(), ctx.insert_record(), etc.
 *   ctx.deinit();  // closes database
 * 
 * Args: ctx - storage context structure (must not be NULL)
 * 
 * Sets function pointers for:
 *   - init, deinit: database lifecycle
 *   - ngdb_get_event_by_id: retrieve single event
 *   - ngdb_insert_record: store new event
 *   - delete_*: remove events (various criteria)
 *   - ngdb_send_records: query and stream events
 */
/* Open this thread's own connection to the database init() opened.
 * readonly=true is used by REQ reader threads; the single writer thread
 * opens read-write. Schema/migrations are only done by init(). */
static bool storage_thread_open_sqlite3(bool readonly) {
    if (ngdb_conn) return storage_dsht_refresh();
    int flags = SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX |
                (readonly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE);
    if (sqlite3_open_v2(db_dsn, &ngdb_conn, flags, NULL) != SQLITE_OK) {
        fprintf(stderr, "thread db open failed: %s\n", sqlite3_errmsg(ngdb_conn));
        sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL;
        return false;
    }
    register_fns(ngdb_conn);
    if (!readonly && !mem_conn_setup(ngdb_conn)) { sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL; return false; }
    if (!readonly) apply_max_pages(ngdb_conn);
    sqlite3_exec(ngdb_conn,
                 "PRAGMA busy_timeout = 5000;"
                 "PRAGMA cache_size = -65536;"
                 "PRAGMA temp_store = memory;"
                 "PRAGMA mmap_size = 268435456;"
                 "PRAGMA foreign_keys = true;", NULL, NULL, NULL);
    if (!readonly) {
        /* FULL syncs every committed batch by default. The runtime config
         * can opt into NORMAL (process-crash safe, not power-loss durable). */
        char sql[160];
        snprintf(sql, sizeof(sql),
                 "PRAGMA synchronous = %s; PRAGMA cache_size = -262144;"
                 "PRAGMA wal_autocheckpoint = %d;",
                 db_sync,
                 getenv("NG_WAL_CKPT") ? atoi(getenv("NG_WAL_CKPT")) : 0);
        if (sqlite3_exec(ngdb_conn, sql, NULL, NULL, NULL) != SQLITE_OK) {
            fprintf(stderr, "writer db configuration failed: %s\n", sqlite3_errmsg(ngdb_conn));
            sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL;
            return false;
        }
        db_wal_ckpt = getenv("NG_WAL_CKPT") ? atoi(getenv("NG_WAL_CKPT")) : 0;
        if (db_gen_on && sqlite3_exec(ngdb_conn, gen_trigger_sql, NULL, NULL, NULL) != SQLITE_OK) {
            fprintf(stderr, "writer change triggers failed: %s\n", sqlite3_errmsg(ngdb_conn));
            sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL;
            return false;
        }
        sqlite3_wal_hook(ngdb_conn, gen_wal_hook, NULL);   /* replaces wal_autocheckpoint's (emulated) */
        if (db_sharded) sqlite3_busy_timeout(ngdb_conn, SHARD_COMMIT_WAIT_MS);
    }
    return storage_dsht_refresh();
}

static void storage_thread_close_sqlite3(void) {
    ps_finalize_all();
    storage_dsht_thread_close();
    mt_free();
    memidx_thread_done();
    if (ngdb_conn) { sqlite3_close_v2(ngdb_conn); ngdb_conn = NULL; }
}

static bool storage_exec_sqlite3(const char *sql) {
    char *err = NULL;
    if (!ngdb_conn || sqlite3_exec(ngdb_conn, sql, NULL, NULL, &err) != SQLITE_OK) {
        if (err) { fprintf(stderr, "SQL error: %s\n", err); sqlite3_free(err); }
        return false;
    }
    return true;
}
/* PASSIVE checkpoints never block the writer, but under sustained writes
 * they never let the WAL wrap either (the log only restarts once fully
 * backfilled), so it would grow without bound. When the log passes
 * NG_WAL_RESTART_FRAMES (default 262144 pages = 1 GiB at 4 KiB) we follow a
 * PASSIVE pass (which already backfilled almost everything) with a RESTART
 * checkpoint: it waits for the current batch COMMIT, backfills the few
 * remaining frames and makes the next batch rewrite the WAL from the start.
 * The writer stalls only for that short tail. */
/* A fully backfilled WAL is restarted by the next commit, which then
 * writes and fsyncs a fresh WAL header before its frames: two fsyncs on
 * the ACK path. Checkpointing every few hundred ms under light load did
 * that to almost every commit. So the WAL is left to reach
 * NG_CKPT_MIN_FRAMES (default 4096 pages, 8 MiB at 2 KiB) first, or to sit
 * unchanged for NG_CKPT_IDLE_MS (default 30 s); commits are durable in the
 * WAL either way. Once idle, the checkpoint also truncates the WAL file to
 * zero bytes: a burst leaves a log of a gigabyte or more that SQLite would
 * otherwise keep and reuse. That one does not wait: a commit or reader that
 * arrives first wins and the next tick tries again. */
static bool storage_checkpoint_sqlite3(void) {
    int log = 0, done = 0;
    if (!ngdb_conn) return false;
    static int idle_ms;
    static unsigned long long done_n = ~0ull, trunc_n = ~0ull;  /* commit counts at the last full backfill / truncate (this thread only) */
    const int min_frames = ckpt_min_frames();
    if (!idle_ms) {
        const char *w = getenv("NG_CKPT_IDLE_MS");
        idle_ms = w && atoi(w) > 0 ? atoi(w) : 30000;
    }
    const unsigned long long n = ng_atomic_load(&wal_commits);
    const bool idle = mono_ms() - ng_atomic_load(&wal_commit_ms) >= idle_ms;
    if (idle) {
        if (n == trunc_n) return true;
        if (db_sharded) {
            storage_dsht_checkpoint(true);
            for (int i = 0; i < WAL_SLOTS; i++) ng_atomic_store(&wal_shard_frames[i], 0);
            done_n = trunc_n = n;
            return true;
        }
        sqlite3_busy_timeout(ngdb_conn, 0);
        int rc = sqlite3_wal_checkpoint_v2(ngdb_conn, NULL, SQLITE_CHECKPOINT_TRUNCATE, &log, &done);
        sqlite3_busy_timeout(ngdb_conn, 5000);
        if (rc == SQLITE_OK) { ng_atomic_store(&wal_shard_frames[0], 0); done_n = trunc_n = n; }
        return rc == SQLITE_OK || rc == SQLITE_BUSY;
    }
    if (db_sharded) {
        if (n == done_n) return true;
        int main_frames = ng_atomic_load(&wal_shard_frames[0]);
        if (main_frames < min_frames) return true;
        storage_dsht_checkpoint(false);
        ng_atomic_store(&wal_shard_frames[0], 0);
        done_n = n;
        return true;
    }
    if (n == done_n || ng_atomic_load(&wal_shard_frames[0]) < min_frames) return true;
    if (sqlite3_wal_checkpoint_v2(ngdb_conn, NULL, SQLITE_CHECKPOINT_PASSIVE, &log, &done) != SQLITE_OK) return false;
    if (done >= log) { ng_atomic_store(&wal_shard_frames[0], 0); done_n = n; }
    if (log >= ckpt_restart_frames())
        sqlite3_wal_checkpoint_v2(ngdb_conn, NULL, SQLITE_CHECKPOINT_RESTART, &log, &done);
    return true;
}
static void storage_thread_cache_kib_sqlite3(int kib) {
    char sql[64];
    snprintf(sql, sizeof sql, "PRAGMA cache_size = -%d;", kib > 0 ? kib : 1);
    if (ngdb_conn) sqlite3_exec(ngdb_conn, sql, NULL, NULL, NULL);
}
static bool storage_begin_sqlite3(void) {
    ngdb_fts_reset();
    mt_reset();
    if (!storage_dsht_refresh() || !storage_exec_sqlite3(db_sharded ? "BEGIN" : "BEGIN IMMEDIATE")) return false;
    if (db_sharded) sqlite3_busy_timeout(ngdb_conn, SHARD_WRITE_WAIT_MS);
    return true;
}
/* Search rows go in with the batch when no more than NG_FTS_STEP seqs are
 * waiting (steady load: no lag), and down to NG_FTS_LAG_MAX waiting when
 * over it; the rest is fed while the writer is idle (storage_idle_sqlite3). A failed
 * feed fails the commit (the writer rolls back and answers error:). Memory
 * mode: the batch's deletes reach the index once committed; then a slice
 * of the dead-posting sweep and the memory cap, off the commit path. */
static NG_THREAD_LOCAL bool commit_full, commit_busy;
bool storage_commit_full(void) { return commit_full; }
bool storage_commit_busy(void) { return commit_busy; }

static long long env_ll(const char *name, long long dflt) {
    const char *v = getenv(name);
    return v && *v ? atoll(v) : dflt;
}
static long long fts_knob(int which) {   /* 0 step per batch, 1 lag max, 2 idle chunk */
    static long long k[3] = { -1, -1, -1 };
    if (k[which] < 0) k[which] = env_ll(which == 0 ? "NG_FTS_STEP" : which == 1 ? "NG_FTS_LAG_MAX" : "NG_FTS_IDLE_CHUNK",
                                        which == 0 ? 64 : which == 1 ? 100000 : 1024);
    return k[which];
}

/* A locked index file must not keep a different shard from committing.
 * Leave its search feed queued in that case and catch up between batches. */
static bool storage_fts_commit_step(void) {
    if (!db_sharded) return ngdb_fts_step(fts_knob(0), fts_knob(1), true);
    if (!storage_exec_sqlite3("SAVEPOINT shard_fts")) return false;
    if (fts_del_drain() && ngdb_fts_step(fts_knob(0), fts_knob(1), true)) return storage_exec_sqlite3("RELEASE shard_fts");
    int rc = sqlite3_errcode(ngdb_conn) & 0xff;
    if (rc != SQLITE_BUSY) return false;
    ngdb_fts_reset();
    return storage_exec_sqlite3("ROLLBACK TO shard_fts; RELEASE shard_fts");
}

static bool storage_commit_sqlite3(void) {
    commit_full = commit_busy = false;
    bool ok = replica_writer ? true : storage_fts_commit_step();
    if (ok) {
        /* SQLite already holds the written shards. Give readers a chance
         * to finish their snapshots before backing this transaction out. */
        if (db_sharded) sqlite3_busy_timeout(ngdb_conn, SHARD_COMMIT_WAIT_MS);
        ok = storage_exec_sqlite3("COMMIT");
    }
    if (!ok) {
        int rc = sqlite3_errcode(ngdb_conn) & 0xff;
        commit_full = rc == SQLITE_FULL;
        commit_busy = rc == SQLITE_BUSY;
    }
    if (!ok) {
        return false;
    }
    ngdb_seq_commit();
    if (db_sharded) gen_publish();
    if (db_mem_on) {
        mt_apply();
        if (!replica_writer) {
            memidx_maintain(65536);
            memidx_enforce_cap();
        }
    }
    return true;
}
/* Writer, between batches: feed one chunk of waiting search rows in its
 * own transaction. true while rows are still waiting. */
static bool storage_idle_sqlite3(void) {
    sqlite3_int64 backlog;
    if (db_sharded) { ngdb_fts_reset(); sqlite3_busy_timeout(ngdb_conn, SHARD_WRITE_WAIT_MS); }
    if (!ngdb_conn || !ngdb_fts_backlog(&backlog) || backlog <= 0) return false;
    if (!storage_exec_sqlite3(db_sharded ? "BEGIN" : "BEGIN IMMEDIATE")) return false;
    if (!fts_del_drain() || !ngdb_fts_step(fts_knob(2), 0x7fffffffffffffffLL, false) || !storage_exec_sqlite3("COMMIT")) {
        if (!sqlite3_get_autocommit(ngdb_conn)) storage_exec_sqlite3("ROLLBACK");
        ngdb_fts_reset();
        return false;
    }
    return backlog > fts_knob(2);
}
static bool storage_rollback_sqlite3(void) {
    if (db_sharded && ngdb_conn) sqlite3_busy_timeout(ngdb_conn, SHARD_COMMIT_WAIT_MS);
    ngdb_fts_reset();
    ngdb_seq_rollback();
    /* COMMIT failed (e.g. SQLITE_BUSY/IOERR/FULL): the transaction may still be
     * open; roll it back so the writer starts the next batch cleanly. */
    if (!ngdb_conn || sqlite3_get_autocommit(ngdb_conn)) return true;
    return storage_exec_sqlite3("ROLLBACK");
}

void storage_context_init_sqlite3(storage_context_t *ctx) {
    if (!ctx) return;
    
    ctx->init = storage_init_sqlite3;
    ctx->deinit = storage_deinit_sqlite3;
    ctx->get_event_by_id = ngdb_get_event_by_id;
    ctx->insert_record = ngdb_insert_record;
    ctx->insert_event = ngdb_insert_event;
    ctx->replaceable_admit = ngdb_replaceable_admit;
    ctx->add_tombstone = ngdb_add_tombstone;
    ctx->delete_record_by_id_and_pubkey = ngdb_delete_record_by_id_and_pubkey;
    ctx->delete_record_by_kind_and_pubkey = ngdb_delete_record_by_kind_and_pubkey;
    ctx->delete_record_by_kind_and_pubkey_and_dtag = ngdb_delete_record_by_kind_and_pubkey_and_dtag;
    ctx->delete_record_by_id_and_kind_and_ptag = ngdb_delete_record_by_id_and_kind_and_ptag;
    ctx->delete_all_events_by_pubkey = ngdb_delete_all_events_by_pubkey;
    ctx->vanish = ngdb_vanish;
    ctx->delete_by_id = ngdb_delete_by_id;
    ctx->delete_by_tag = ngdb_delete_by_tag;
    ctx->scan_kinds = ngdb_scan_kinds;
    ctx->mgmt_apply = ngdb_mgmt_apply;
    ctx->mgmt_scan = ngdb_mgmt_scan;
    ctx->savepoint = ngdb_savepoint;
    ctx->scan_reports = ngdb_scan_reports;
    ctx->has_id_prefix = ngdb_has_id_prefix;
    ctx->send_records = ngdb_send_records;
    ctx->count_hll = ngdb_count_hll;
    ctx->scan_records = ngdb_scan_records;
    ctx->scan_seq = ngdb_scan_seq;
    ctx->read_begin = ngdb_read_begin;
    ctx->read_end = ngdb_read_end;
    ctx->put_seq = ngdb_put_seq;
    ctx->purge_expired = ngdb_purge_expired;
    ctx->thread_open = storage_thread_open_sqlite3;
    ctx->thread_cache_kib = storage_thread_cache_kib_sqlite3;
    ctx->thread_close = storage_thread_close_sqlite3;
    ctx->begin_batch = storage_begin_sqlite3;
    ctx->commit_batch = storage_commit_sqlite3;
    ctx->rollback_batch = storage_rollback_sqlite3;
    ctx->idle_work = storage_idle_sqlite3;
    ctx->checkpoint = storage_checkpoint_sqlite3;
    ctx->relay_source_ensure = ngdb_relay_source_ensure;
    ctx->source_observe = ngdb_source_observe;
    ctx->cursor_get = ngdb_cursor_get;
    ctx->cursor_put = ngdb_cursor_put;
    ctx->marks_get = ngdb_marks_get;
    ctx->marks_put = ngdb_marks_put;
    ctx->marks_back = ngdb_marks_back;
    ctx->marks_gap = ngdb_marks_gap;
    ctx->marks_gap_done = ngdb_marks_gap_done;
    ctx->relay_status = ngdb_relay_status;
    ctx->project_step = ngdb_project_step;
    ctx->interest = ngdb_interest;
    ctx->hinted = ngdb_hinted;
    ctx->relay_rtt = ngdb_relay_rtt;
    ctx->relay_key = ngdb_relay_key;
    ctx->ring_members = ngdb_ring_members;
    ctx->probe_candidates = ngdb_probe_candidates;
}

/* ---- backup / check (offline tools, main.c --backup / --check-db) ---- */
static ng_status_t check_conn(sqlite3 *db, long long *events, const char **why) {
    static char msg[256];
    sqlite3_stmt *st = NULL;
    ng_status_t rc = NG_E_IO;
    if (sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        const char *r = (const char *) sqlite3_column_text(st, 0);
        if (r && strcmp(r, "ok") == 0) rc = NG_OK;
        else { snprintf(msg, sizeof msg, "integrity_check: %s", r ? r : "?"); *why = msg; }
    } else { snprintf(msg, sizeof msg, "%s", sqlite3_errmsg(db)); *why = msg; }
    sqlite3_finalize(st); st = NULL;
    if (rc == NG_OK) {
        if (sqlite3_prepare_v2(db, "SELECT count(*) FROM event", -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
            *events = sqlite3_column_int64(st, 0);
        else { snprintf(msg, sizeof msg, "%s", sqlite3_errmsg(db)); *why = msg; rc = NG_E_IO; }
        sqlite3_finalize(st);
    }
    return rc;
}

/* JSON string body with NIP-01's escapes (\" \\ \n \r \t \b \f; other
 * control characters as \u00XX); everything else byte for byte. */
static void put_json_str(FILE *o, const unsigned char *s, int n) {
    for (int i = 0; i < n; i++) {
        unsigned char c = s[i];
        switch (c) {
        case '"': fputs("\\\"", o); break;
        case '\\': fputs("\\\\", o); break;
        case '\n': fputs("\\n", o); break;
        case '\r': fputs("\\r", o); break;
        case '\t': fputs("\\t", o); break;
        case '\b': fputs("\\b", o); break;
        case '\f': fputs("\\f", o); break;
        default:
            if (c < 0x20) fprintf(o, "\\u%04x", c);
            else fputc(c, o);
        }
    }
}

ng_status_t storage_sqlite_export(const char *path, FILE *out, long long *events, const char **why) {
    static char msg[256];
    sqlite3 *db = NULL;
    *events = 0; *why = "cannot open the database";
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL) != SQLITE_OK) { sqlite3_close_v2(db); return NG_E_IO; }
    sqlite3_busy_timeout(db, 5000);
    register_fns(db);
    sqlite3_stmt *st = NULL;
    ng_status_t rc = NG_E_IO;
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(db, "SELECT lower(hex(id)), lower(hex(pubkey)), created_at, kind, tags, content, lower(hex(sig))"
                               " FROM event ORDER BY created_at, id", -1, &st, NULL) == SQLITE_OK) {
        int s;
        while ((s = sqlite3_step(st)) == SQLITE_ROW) {
            const char *tags = (const char *) sqlite3_column_text(st, 4);
            fprintf(out, "{\"id\":\"%s\",\"pubkey\":\"%s\",\"created_at\":%lld,\"kind\":%d,\"tags\":%s,\"content\":\"",
                    (const char *) sqlite3_column_text(st, 0), (const char *) sqlite3_column_text(st, 1),
                    (long long) sqlite3_column_int64(st, 2), sqlite3_column_int(st, 3), tags && *tags ? tags : "[]");
            put_json_str(out, sqlite3_column_text(st, 5), sqlite3_column_bytes(st, 5));
            fprintf(out, "\",\"sig\":\"%s\"}\n", (const char *) sqlite3_column_text(st, 6));
            (*events)++;
        }
        if (s == SQLITE_DONE && !ferror(out)) rc = NG_OK;
    }
    if (rc != NG_OK) { snprintf(msg, sizeof msg, "export: %s", ferror(out) ? "write error" : sqlite3_errmsg(db)); *why = msg; }
    sqlite3_finalize(st);
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
    sqlite3_close_v2(db);
    return rc;
}

ng_status_t storage_sqlite_check(const char *path, long long *events, const char **why) {
    sqlite3 *db = NULL;
    *events = 0; *why = "cannot open the database";
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL) != SQLITE_OK) { sqlite3_close_v2(db); return NG_E_IO; }
    sqlite3_busy_timeout(db, 5000);
    register_fns(db);
    ng_status_t rc = check_conn(db, events, why);
    sqlite3_close_v2(db);
    return rc;
}

ng_status_t storage_sqlite_backup(const char *path, const char *out, long long *events, const char **why) {
    static char msg[256];
    *events = 0;
    FILE *f = fopen(out, "rb");
    if (f) { fclose(f); *why = "the output file exists"; return NG_E_INVALID; }
    sqlite3 *db = NULL;
    *why = "cannot open the database";
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL) != SQLITE_OK) { sqlite3_close_v2(db); return NG_E_IO; }
    sqlite3_busy_timeout(db, 5000);
    register_fns(db);
    sqlite3_stmt *st = NULL;
    ng_status_t rc = NG_E_IO;
    if (sqlite3_prepare_v2(db, "VACUUM INTO ?", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, out, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_DONE) rc = NG_OK;
    }
    if (rc != NG_OK) { snprintf(msg, sizeof msg, "VACUUM INTO: %s", sqlite3_errmsg(db)); *why = msg; }
    sqlite3_finalize(st);
    sqlite3_close_v2(db);
    if (rc != NG_OK) return rc;
    return storage_sqlite_check(out, events, why);
}
