/* storage_write - SQLite write path (see storage_internal.h). Runs on the
 * single writer thread, inside its batch transaction. */
#include "storage_internal.h"
#include "storage_dsht.h"
#include "dedupe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "json_lite.h"
#include "storage_query.h"
#include "memidx.h"
#include "event_tags.h"
#include "hex.h"
#include "platform/ng_platform.h"
#include "platform/ng_atomic.h"

/* store_tags - NIP-01 tag index rows for a just-inserted event (seq): one
 * per tag whose name is an indexed letter (tag_index_letters) and whose
 * first value is a string, up to tag_index_max_per_event; past that the
 * event is listed in tag_overflow and queries check its tags JSON.
 * Exact duplicates collapse on the primary key. Values containing NUL are
 * skipped (they cannot round-trip through the C string API).
 *
 * Rows are collected first (writer-thread scratch, reused across events,
 * so no allocation per event once warm), then inserted TAG_CHUNK rows per
 * statement step, which halves the per-row VDBE cost of one INSERT per row.
 * false on a database error or OOM: the caller undoes the insert so a batch
 * never commits an event the index does not know. */
typedef struct { char name; size_t off, len; } tag_row_t;
static NG_THREAD_LOCAL int64_t put_seq_last;     /* seq of the last event row inserted (writer) */
static NG_THREAD_LOCAL bool put_busy;
bool storage_put_busy_take(void) { bool busy = put_busy; put_busy = false; return busy; }
int64_t ngdb_put_seq(int64_t v) { int64_t o = put_seq_last; put_seq_last = v; return o; }
static NG_THREAD_LOCAL tag_row_t *tr_rows;
static NG_THREAD_LOCAL size_t tr_cap;
static NG_THREAD_LOCAL char *tr_buf;
static NG_THREAD_LOCAL size_t tr_buf_cap;

static bool tag_rows_reserve(size_t rows, size_t bytes) {
    if (rows > tr_cap) {
        size_t cap = ng_grow_cap(tr_cap, rows, 64);
        tag_row_t *p = (tag_row_t *) ng_realloc_array(tr_rows, cap, sizeof(*p));
        if (!p) return false;
        tr_rows = p; tr_cap = cap;
    }
    if (bytes > tr_buf_cap) {
        size_t cap = ng_grow_cap(tr_buf_cap, bytes, 4096);
        char *p = (char *) realloc(tr_buf, cap);
        if (!p) return false;
        tr_buf = p; tr_buf_cap = cap;
    }
    return true;
}

/* Writer-thread caches: -1 unknown, 0 the table is empty, 1 not. Only the
 * writer inserts into `vanished` and `deleted_event`, so once 1 it stays 1.
 * A rolled back insert leaves it 1, which only costs an extra point lookup. */
static ng_atomic_int vanished_state, tomb_state;   /* 0 unknown, 1 empty, 2 non-empty */

/* NIP-50 index after OK (docs/PERF-REFACTOR.md section 8). The event table
 * is the queue: meta 'fts_done' is the seq up to which every row has been
 * fed to event_fts, written in the same transaction as the rows it covers,
 * so a crash loses nothing and feeds nothing twice (the next start simply
 * continues from it). seq only grows, so the rows still to index are
 * exactly seq > fts_done. The delete trigger removes FTS rows only for
 * seq <= fts_done: a row deleted before it was fed has nothing to remove,
 * and the feed never sees it. */
static NG_THREAD_LOCAL sqlite3_int64 fts_done = -1;   /* writer cache of the mark; -1: read it */

void ngdb_fts_reset(void) {
    fts_done = -1;
}

static bool fts_step_sql(int ps, sqlite3_int64 a, sqlite3_int64 b, sqlite3_int64 *out) {
    sqlite3_stmt *st = ngdb_ps(ps);
    if (!st) return false;
    if (ps != PS_FTS_HI) sqlite3_bind_int64(st, 1, a);
    if (ps == PS_FTS_FEED) sqlite3_bind_int64(st, 2, b);
    int rc = sqlite3_step(st);
    if (out) *out = rc == SQLITE_ROW ? sqlite3_column_int64(st, 0) : 0;
    sqlite3_reset(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        if (storage_dsht_sharded() && (rc & 0xff) == SQLITE_BUSY) put_busy = true;
        else fprintf(stderr, "SQL error (fts): %s\n", sqlite3_errmsg(ngdb_conn));
        return false;
    }
    return true;
}

/* Rows waiting for the index, in seq units (0 with search off). */
bool ngdb_fts_backlog(sqlite3_int64 *backlog) {
    *backlog = 0;
    if (!ngdb_search_enabled()) return true;
    sqlite3_int64 hi;
    if (fts_done < 0 && !fts_step_sql(PS_FTS_DONE_GET, 0, 0, &fts_done)) { fts_done = -1; return false; }
    if (storage_dsht_sharded()) {
        int64_t m = 0;
        if (!storage_dsht_max_seq(&m)) return false;
        hi = (sqlite3_int64) m;
    } else if (!fts_step_sql(PS_FTS_HI, 0, 0, &hi)) return false;
    *backlog = hi > fts_done ? hi - fts_done : 0;
    return true;
}

/* In the open transaction: feed the next `step` seqs, more when that would
 * leave over lag_max waiting (the bound on how far search may lag). With
 * keep_up (a batch's commit) it feeds nothing unless the whole backlog fits
 * in step: a batch keeps search current, it does not drain a burst (the
 * idle feed does, out of the way of queries). */
bool ngdb_fts_step(sqlite3_int64 step, sqlite3_int64 lag_max, bool keep_up) {
    sqlite3_int64 backlog;
    if (!ngdb_fts_backlog(&backlog)) return false;
    if (backlog <= 0) return true;
    if (step > backlog) step = backlog;
    else if (keep_up && backlog > step) step = 0;
    if (backlog - step > lag_max) step = backlog - lag_max;
    if (step <= 0) return true;
    sqlite3_int64 upto = fts_done + step;
    bool fed = storage_dsht_sharded() ? storage_dsht_fts_feed((int64_t) fts_done, (int64_t) upto)
                                      : fts_step_sql(PS_FTS_FEED, fts_done, upto, NULL);
    if (!fed || !fts_step_sql(PS_FTS_DONE_SET, upto, 0, NULL)) return false;
    fts_done = upto;
    return true;
}

/* A seq can come back: tag_index = sqlite lets SQLite pick max + 1, and
 * memory mode restarts past max(seq) when its snapshot is unusable, so a
 * deleted newest row's seq is reused. A new row at or below the mark pulls
 * the mark back to just under it (nothing else lies above max + 1), so it
 * is fed like any other. */
static bool fts_seq_inserted(sqlite3_int64 seq) {
    if (!ngdb_search_enabled() || storage_dsht_sharded()) return true;
    if (fts_done < 0 && !fts_step_sql(PS_FTS_DONE_GET, 0, 0, &fts_done)) { fts_done = -1; return false; }
    if (seq > fts_done) return true;
    if (!fts_step_sql(PS_FTS_DONE_SET, seq - 1, 0, NULL)) { fts_done = -1; return false; }
    fts_done = seq - 1;
    return true;
}

/* Mirroring (core/acquire.c): push upstreams read the event table in seq
 * order behind a durable cursor, so they need the newest committed seq and
 * to hear when a seq they may have passed is handed out again (a reused
 * max + 1, see fts_seq_inserted). Tracked per insert, published only after
 * the COMMIT: a reader that went back earlier could miss the new row. */
static ng_atomic_llong sq_hi;                    /* newest seq ever inserted (ngdb_seq_init before it starts) */
enum { SQ_SLOTS = 64 };
static ng_atomic_llong sq_inflight[SQ_SLOTS];    /* lowest uncommitted seq per active writer slot (0 = idle) */
static ng_atomic_int sq_slots_used;
static NG_THREAD_LOCAL int sq_slot = -1;
static NG_THREAD_LOCAL bool sq_tx_inflight;
static NG_THREAD_LOCAL int64_t sq_tx_max, sq_tx_reuse, sq_tx_hi0 = -1;
static ng_atomic_llong sq_head, sq_reuse;

void ngdb_seq_init(int64_t max_seq) {
    ng_atomic_store(&sq_hi, max_seq);
    ng_atomic_store(&sq_head, max_seq);
    for (int i = 0; i < SQ_SLOTS; i++) ng_atomic_store_explicit(&sq_inflight[i], 0, NG_MO_SEQ_CST);
}

int64_t storage_seq_head(void) {
    int64_t head = ng_atomic_load_explicit(&sq_head, NG_MO_SEQ_CST);
    int n = ng_atomic_load_explicit(&sq_slots_used, NG_MO_SEQ_CST);
    if (n > SQ_SLOTS) n = SQ_SLOTS;
    for (int i = 0; i < n; i++) {
        int64_t f = ng_atomic_load_explicit(&sq_inflight[i], NG_MO_SEQ_CST);
        if (f > 0 && f - 1 < head) head = f - 1;
    }
    return head;
}

int64_t storage_seq_reused_take(void) { return ng_atomic_exchange(&sq_reuse, 0); }

static uint64_t seq_take_for_tx(void) {
    if (!sq_tx_inflight) {
        if (sq_slot < 0) {
            int s = ng_atomic_fetch_add_explicit(&sq_slots_used, 1, NG_MO_SEQ_CST);
            sq_slot = s < SQ_SLOTS ? s : (s % SQ_SLOTS);
        }
        int64_t floor = (int64_t) ngdb_seq_peek();
        if (floor < 1) floor = 1;
        ng_atomic_store_explicit(&sq_inflight[sq_slot], floor, NG_MO_SEQ_CST);
        sq_tx_inflight = true;
    }
    return ngdb_seq_take();
}

static void seq_inserted(int64_t seq) {
    long long hi = ng_atomic_load(&sq_hi);
    if (sq_tx_hi0 < 0) sq_tx_hi0 = hi;
    if (!storage_dsht_sharded() && seq <= hi && (!sq_tx_reuse || seq < sq_tx_reuse)) sq_tx_reuse = seq;
    while (seq > hi && !ng_atomic_cas_weak_explicit(&sq_hi, &hi, seq, NG_MO_SEQ_CST, NG_MO_SEQ_CST)) {}
    if (seq > sq_tx_max) sq_tx_max = seq;
}

void ngdb_seq_commit(void) {
    long long head = ng_atomic_load(&sq_head);
    while (sq_tx_max > head && !ng_atomic_cas_weak_explicit(&sq_head, &head, sq_tx_max, NG_MO_SEQ_CST, NG_MO_SEQ_CST)) {}
    if (sq_tx_inflight) {
        ng_atomic_store_explicit(&sq_inflight[sq_slot], 0, NG_MO_SEQ_CST);
        sq_tx_inflight = false;
    }
    if (sq_tx_reuse) {
        long long old = ng_atomic_load(&sq_reuse);
        while ((!old || sq_tx_reuse < old) &&
               !ng_atomic_cas_weak_explicit(&sq_reuse, &old, sq_tx_reuse, NG_MO_SEQ_CST, NG_MO_SEQ_CST)) {}
    }
    if (storage_dsht_sharded()) storage_dsht_seq_commit();
    sq_tx_max = sq_tx_reuse = 0; sq_tx_hi0 = -1;
}

void ngdb_seq_rollback(void) {
    if (!storage_dsht_sharded() && sq_tx_hi0 >= 0) ng_atomic_store(&sq_hi, sq_tx_hi0);
    if (storage_dsht_sharded()) storage_dsht_seq_rollback();
    if (sq_tx_inflight) {
        ng_atomic_store_explicit(&sq_inflight[sq_slot], 0, NG_MO_SEQ_CST);
        sq_tx_inflight = false;
    }
    sq_tx_max = sq_tx_reuse = 0; sq_tx_hi0 = -1;
}

void ngdb_write_scratch_free(void) {
    fts_done = -1;
    ng_atomic_store(&vanished_state, 0);
    ng_atomic_store(&tomb_state, 0);
    free(tr_rows); free(tr_buf);
    tr_rows = NULL; tr_buf = NULL; tr_cap = tr_buf_cap = 0;
}

static void bind_tag_row(sqlite3_stmt *st, int base, const tag_row_t *r, const event_t *ev,
                         sqlite3_int64 seq) {
    sqlite3_bind_int(st, base + 1, (int) (unsigned char) r->name);
    sqlite3_bind_text(st, base + 2, tr_buf + r->off, (int) r->len, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, base + 3, (sqlite3_int64) ev->created_at);
    sqlite3_bind_int64(st, base + 4, seq);
    sqlite3_bind_int(st, base + 5, ev->kind);
}

static bool store_tags(const event_t *ev, sqlite3_int64 seq) {
    if (!ev->tags_json || !ev->tags_json[0]) return true;
    jstr_t key, tag, tags = jl_str(ev->tags_json);
    size_t offset = 0, n = 0, used = 0;
    const size_t cap = (size_t) ngdb_tag_cap();
    bool overflow = false;
    /* Unescaped values never exceed the JSON text. */
    size_t json_len = ev->tags_json_len ? ev->tags_json_len : strlen(ev->tags_json);
    if (!tag_rows_reserve(16, json_len + 1)) return false;
    while ((offset = jl_next(tags, offset, &key, &tag)) != 0) {
        jstr_t k2, nm, v;
        size_t to = jl_next(tag, 0, &k2, &nm);
        if (!to || nm.len != 3 || nm.buf[0] != '"') continue;    /* "x": one-letter name */
        char name[2] = { nm.buf[1], '\0' };
        if (!sq_tag_indexed(name)) continue;
        if (jl_next(tag, to, &k2, &v) == 0 || !v.buf || v.buf[0] != '"') continue;
        if (n >= cap) { overflow = true; break; }
        size_t vl;
        if (!jl_unescape(v, tr_buf + used, &vl) || memchr(tr_buf + used, '\0', vl)) continue;
        if (n == tr_cap && !tag_rows_reserve(n + 1, json_len + 1)) return false;
        tr_rows[n].name = name[0]; tr_rows[n].off = used; tr_rows[n].len = vl;
        n++; used += vl;
    }
    size_t i = 0;
    for (; i + TAG_CHUNK <= n; i += TAG_CHUNK) {
        sqlite3_stmt *st = ngdb_ps(PS_TAG_INSERT_CHUNK);
        if (!st) return false;
        for (int r = 0; r < TAG_CHUNK; r++) bind_tag_row(st, r * 5, &tr_rows[i + (size_t) r], ev, seq);
        int rc = sqlite3_step(st);
        sqlite3_reset(st);
        if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error (tag index): %s\n", sqlite3_errmsg(ngdb_conn)); return false; }
    }
    if (overflow) {
        sqlite3_stmt *st = ngdb_ps(PS_TAG_OVERFLOW);
        if (!st) return false;
        sqlite3_bind_int64(st, 1, seq);
        sqlite3_bind_int64(st, 2, (sqlite3_int64) ev->created_at);
        sqlite3_bind_int(st, 3, ev->kind);
        int rc = sqlite3_step(st);
        sqlite3_reset(st);
        if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error (tag overflow): %s\n", sqlite3_errmsg(ngdb_conn)); return false; }
    }
    for (; i < n; i++) {
        sqlite3_stmt *st = ngdb_ps(PS_TAG_INSERT);
        if (!st) return false;
        bind_tag_row(st, 0, &tr_rows[i], ev, seq);
        int rc = sqlite3_step(st);
        sqlite3_reset(st);
        if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error (tag index): %s\n", sqlite3_errmsg(ngdb_conn)); return false; }
    }
    return true;
}

/* ngdb_insert_record - Store a new event in database
 * 
 * Inserts an event into the database. Event should be validated
 * with check_event() before insertion.
 * 
 * Args: ev - event to insert (must not be NULL)
 * 
 * Returns: true on success, false if:
 *   - ev is NULL or ngdb_conn is NULL
 *   - Database error (e.g., unique constraint violation)
 *   - Prepared statement fails
 * 
 * Database columns: id, pubkey, created_at, kind, tags, content, sig
 * Indexes enforce: UNIQUE on id
 * 
 * Note: Does NOT duplicate-check before insert (relies on DB unique constraint)
 */
static int table_any(ng_atomic_int *state, const char *sql) {
    int cur = ng_atomic_load(state);
    if (cur > 0) return cur - 1;
    sqlite3_stmt *s;
    if (ngdb_prepare(sql, -1, &s, NULL) != SQLITE_OK) return -1;
    int r = -1;
    if (sqlite3_step(s) == SQLITE_ROW) { r = sqlite3_column_int(s, 0) ? 1 : 0; ng_atomic_store(state, r + 1); }
    sqlite3_finalize(s);
    return r;
}
static int vanished_any(void) { return table_any(&vanished_state, "SELECT EXISTS(SELECT 1 FROM vanished)"); }
static int tomb_any(void) { return table_any(&tomb_state, "SELECT EXISTS(SELECT 1 FROM deleted_event)"); }

void ngdb_bind_hex(sqlite3_stmt *stmt, int idx, const char *hex, uint8_t *buf, size_t cap) {
    size_t n = 0, hl = hex ? strlen(hex) : 0;
    if (hl && hex_to_bytes(hex, hl, buf, cap, &n)) sqlite3_bind_blob(stmt, idx, buf, (int) n, SQLITE_STATIC);
    else sqlite3_bind_null(stmt, idx);
}

static storage_put_t insert_event(const event_t *ev);

void storage_prepare_event(event_t *ev) {
    if (!ev || ev->tag_keys_set || !ngdb_tag_memory()) return;
    memidx_key_t *k;
    size_t n;
    bool overflow;
    if (!memidx_event_keys(ev->tags_json, ev->tags_json ? ev->tags_json_len : 0, &k, &n, &overflow)) return;
    ev->tag_keys = k; ev->tag_keys_n = n; ev->tag_keys_overflow = overflow; ev->tag_keys_set = true;
}

/* A failure on a full disk or past db_max_mb (SQLITE_FULL) is told apart
 * so the publisher reads "error: storage full" (OK false); nothing is
 * stored, the transaction rolls back and reads keep working. */
storage_put_t ngdb_insert_event(const event_t *ev) {
    storage_put_t r = insert_event(ev);
    if (r == STORAGE_PUT_FAILED && ngdb_conn && (sqlite3_errcode(ngdb_conn) & 0xff) == SQLITE_FULL) return STORAGE_PUT_FULL;
    return r;
}

/* The NIP-40 expiry row of a just-inserted event (none without a valid
 * expiration; event_expiration skips the tag walk for most events). */
static bool store_expiry(const event_t *ev, sqlite3_int64 seq) {
    time_t at;
    if (!event_expiration(ev, &at)) return true;
    sqlite3_stmt *st = ngdb_ps(PS_EXPIRY_PUT);
    if (!st) return false;
    sqlite3_bind_int64(st, 1, seq);
    sqlite3_bind_int64(st, 2, (sqlite3_int64) at);
    int rc = sqlite3_step(st);
    sqlite3_reset(st);
    if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error (expiry): %s\n", sqlite3_errmsg(ngdb_conn)); return false; }
    return true;
}

static storage_put_t insert_event(const event_t *ev) {
    if (!ngdb_conn || !ev) return STORAGE_PUT_FAILED;
    uint8_t idb[32], pkb[32], sigb[64];     /* bound STATIC below; reset before return */
    /* Decoded once, bound up to three times. */
    size_t idn = 0, pkn = 0;
    const bool idok = hex_to_bytes(ev->id, strlen(ev->id), idb, sizeof idb, &idn);
    const bool pkok = hex_to_bytes(ev->pubkey, strlen(ev->pubkey), pkb, sizeof pkb, &pkn);
#define BIND_ID(st, i) (idok ? sqlite3_bind_blob(st, i, idb, (int) idn, SQLITE_STATIC) : sqlite3_bind_null(st, i))
#define BIND_PK(st, i) (pkok ? sqlite3_bind_blob(st, i, pkb, (int) pkn, SQLITE_STATIC) : sqlite3_bind_null(st, i))

    /* NIP-09: an author's deletion request permanently blocks the id.
     * Skipped (one cached flag) while there are no tombstones. */
    sqlite3_stmt *t;
    int rc, tomb = tomb_any();
    if (tomb < 0) return STORAGE_PUT_FAILED;
    if (tomb) {
        if (!(t = ngdb_ps(PS_TOMB_CHECK))) return STORAGE_PUT_FAILED;
        BIND_ID(t, 1);
        BIND_PK(t, 2);
        rc = sqlite3_step(t);
        sqlite3_reset(t);
        if (rc == SQLITE_ROW) return STORAGE_PUT_TOMBSTONED;
        if (rc != SQLITE_DONE) {
            if (storage_dsht_sharded() && (rc & 0xff) == SQLITE_BUSY) put_busy = true;
            return STORAGE_PUT_FAILED;
        }
    }

    /* NIP-62: a vanished author cannot re-publish what it asked to erase.
     * Skipped (one cached flag) while the table is empty. */
    if (ev->kind != 62) {
        int v = vanished_any();
        if (v < 0) return STORAGE_PUT_FAILED;
        if (v) {
            t = ngdb_ps(PS_VANISH_CHECK);
            if (!t) return STORAGE_PUT_FAILED;
            BIND_PK(t, 1);
            sqlite3_bind_int64(t, 2, (sqlite3_int64) ev->created_at);
            rc = sqlite3_step(t);
            sqlite3_reset(t);
            if (rc == SQLITE_ROW) return STORAGE_PUT_VANISHED;
            if (rc != SQLITE_DONE) {
                if (storage_dsht_sharded() && (rc & 0xff) == SQLITE_BUSY) put_busy = true;
                return STORAGE_PUT_FAILED;
            }
        }
    }

    bool sharded = storage_dsht_sharded();
    if (sharded && (!pkok || pkn != sizeof pkb || !storage_dsht_refresh())) return STORAGE_PUT_FAILED;
    sqlite3_stmt *stmt = sharded ? storage_dsht_insert(pkb) : ngdb_ps(PS_INSERT);
    if (!stmt) return STORAGE_PUT_FAILED;
    BIND_ID(stmt, 1);
    BIND_PK(stmt, 2);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64) ev->created_at);
    sqlite3_bind_int(stmt, 4, ev->kind);
    sqlite3_bind_text(stmt, 5, ev->tags_json ? ev->tags_json : "[]", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 6, ev->content ? ev->content : "", -1, SQLITE_STATIC);
    ngdb_bind_hex(stmt, 7, ev->sig, sigb, sizeof sigb);
    const bool mem = ngdb_tag_memory();
    const uint64_t mseq = mem || sharded ? seq_take_for_tx() : 0;
    if (mseq) sqlite3_bind_int64(stmt, 8, (sqlite3_int64) mseq);
    else sqlite3_bind_null(stmt, 8);
    rc = sqlite3_step(stmt);
    int changes = sqlite3_changes(ngdb_conn);
    sqlite3_reset(stmt);
    if (rc != SQLITE_DONE) {
        if (sharded && (rc & 0xff) == SQLITE_BUSY) {
            put_busy = true;
            return STORAGE_PUT_FAILED;
        }
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return STORAGE_PUT_FAILED;
    }
    if (changes == 0) return STORAGE_PUT_DUPLICATE;   /* ON CONFLICT(id) DO NOTHING */
    ngdb_gen_touch(ev->kind);
    /* The event row exists: index its tags. A
     * failed tag index fails the insert; the writer rolls the batch back. */
    sqlite3_int64 seq = mseq ? (sqlite3_int64) mseq : sqlite3_last_insert_rowid(ngdb_conn);
    put_seq_last = (int64_t) seq;
    seq_inserted((int64_t) seq);
    if (sharded) storage_dsht_seq_note(pkb, (int64_t) seq);
    size_t mem_mark = mem ? ngdb_mem_stage_mark() : 0;
    if (mem) {
        /* On OOM memidx marks itself broken and every tag query takes the
         * JSON scan until restart: the event is stored and found either way. */
        const uint32_t ca = ev->created_at < 0 ? 0u : (uint64_t) ev->created_at > UINT32_MAX ? UINT32_MAX
                                                    : (uint32_t) ev->created_at;
        if (ev->tag_keys_set)                    /* keys taken on the worker (storage_prepare_event) */
            ngdb_mem_stage_keys(ev->tag_keys, ev->tag_keys_n, ev->tag_keys_overflow, mseq, ca, ev->kind);
        else if (!sqlite3_get_autocommit(ngdb_conn)) {
            memidx_key_t *tk = NULL;
            size_t tn = 0;
            bool tovf = false;
            if (memidx_event_keys(ev->tags_json, ev->tags_json ? ev->tags_json_len : 0, &tk, &tn, &tovf)) {
                ngdb_mem_stage_keys(tk, tn, tovf, mseq, ca, ev->kind);
                free(tk);
            }
        } else (void) memidx_add_event(ev->tags_json, ev->tags_json ? ev->tags_json_len : 0, mseq, ca, ev->kind);
    }
    if (!fts_seq_inserted(seq) || (!mem && !store_tags(ev, seq)) || !store_expiry(ev, seq)) {
        /* Undo the row (the delete triggers drop any tag / expiry rows
         * written). The undo's own statements overwrite the connection's
         * error code: tell a full database apart first. */
        if (mem) ngdb_mem_stage_rewind(mem_mark);
        const bool full = (sqlite3_errcode(ngdb_conn) & 0xff) == SQLITE_FULL;
        sqlite3_stmt *del = ngdb_ps(PS_DEL_ID);
        if (del) {
            BIND_ID(del, 1);
            if (sqlite3_step(del) != SQLITE_DONE) fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
            sqlite3_reset(del);
        }
        ngdb_mem_settle();
        if (sqlite3_get_autocommit(ngdb_conn)) ngdb_seq_rollback();
        return full ? STORAGE_PUT_FULL : STORAGE_PUT_FAILED;
    }
    if (sqlite3_get_autocommit(ngdb_conn)) ngdb_seq_commit();   /* outside a batch: committed already */
    /* Outside a batch transaction (tests, tools): index it now, atomically
     * with the mark. */
    if (ngdb_search_enabled() && sqlite3_get_autocommit(ngdb_conn)) {
        bool ok = sqlite3_exec(ngdb_conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
        if (ok) ok = ngdb_fts_step((sqlite3_int64) 1 << 60, 0, false) && sqlite3_exec(ngdb_conn, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
        if (!ok) { if (!sqlite3_get_autocommit(ngdb_conn)) sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL); ngdb_fts_reset(); }
    }
    return STORAGE_PUT_INSERTED;
#undef BIND_ID
#undef BIND_PK
}

bool ngdb_insert_record(const event_t *ev) { return ngdb_insert_event(ev) == STORAGE_PUT_INSERTED; }

bool ngdb_add_tombstone(const char *id, const char *pubkey) {
    sqlite3_stmt *t = ngdb_ps(PS_TOMB_ADD);
    if (!t || !id || !pubkey) return false;
    uint8_t idb[32], pkb[32];
    ngdb_bind_hex(t, 1, id, idb, sizeof idb);
    ngdb_bind_hex(t, 2, pubkey, pkb, sizeof pkb);
    int rc = sqlite3_step(t);
    sqlite3_reset(t);
    if (rc == SQLITE_DONE) ng_atomic_store(&tomb_state, 2);
    return rc == SQLITE_DONE;
}

/* d-tag value of a tags JSON array ("" when absent), compared to want. */
static bool tags_d_equals(const char *tags_json, const char *want) {
    if (!tags_json) return want[0] == '\0';
    jstr_t key, t, v, tags_str = jl_str(tags_json);
    size_t offset = 0;
    while ((offset = jl_next(tags_str, offset, &key, &t)) != 0) {
        if (!tag_named(t, "d", &v)) continue;
        if (v.buf && v.buf[0] == '"') return jl_tok_eq(v, want);
        return want[0] == '\0';            /* a non-string value counts as "" */
    }
    return want[0] == '\0';
}

/* NIP-09 address deletion: does a kind 5 tags array name address `addr`
 * (and, with "k" tags, list kind)? For a replaceable kind (alt != NULL)
 * the form without the trailing ':' also matches. */
static bool tags_delete_address(const char *tags_json, const char *addr, const char *alt, int kind) {
    if (!tags_json) return false;
    jstr_t key, t, v, tags_str = jl_str(tags_json);
    size_t offset = 0;
    bool named = false, has_k = false, k_ok = false;
    char kbuf[16];
    snprintf(kbuf, sizeof kbuf, "%d", kind);
    while ((offset = jl_next(tags_str, offset, &key, &t)) != 0) {
        if (tag_named(t, "a", &v) && v.buf && v.buf[0] == '"' &&
            (jl_tok_eq(v, addr) || (alt && jl_tok_eq(v, alt)))) named = true;
        else if (tag_named(t, "k", &v) && v.buf && v.buf[0] == '"') {
            has_k = true;
            if (jl_tok_eq(v, kbuf)) k_ok = true;
        }
    }
    return named && (!has_k || k_ok);
}

/* STORAGE_ADMIT_DELETED if the author deleted this address at or after
 * ev->created_at, STORAGE_ADMIT_NEWEST if not, FAILED on error. One lookup
 * on pubkindtimeidx: an author's kind 5 events at or after created_at. */
static storage_admit_t address_deleted(const event_t *ev, const char *dtag) {
    uint8_t pkb[32];
    size_t pkn = 0;
    bool sharded = storage_dsht_sharded();
    sqlite3_stmt *sel = (sharded && hex_to_bytes(ev->pubkey, strlen(ev->pubkey), pkb, sizeof pkb, &pkn) && pkn == 32)
                      ? storage_dsht_addr_del_sel(pkb) : ngdb_ps(PS_ADDR_DEL_SEL);
    if (!sel) return STORAGE_ADMIT_FAILED;
    size_t dl = dtag ? strlen(dtag) : 0;
    char *addr = (char *) malloc(dl + 96), *alt = NULL;
    if (!addr) return STORAGE_ADMIT_FAILED;
    int n = snprintf(addr, dl + 96, "%d:%s:%s", ev->kind, ev->pubkey, dtag ? dtag : "");
    char altbuf[96];
    if (!dtag && n > 1) {                       /* replaceable: "<kind>:<pubkey>" too */
        snprintf(altbuf, sizeof altbuf, "%.*s", n - 1, addr);
        alt = altbuf;
    }
    ngdb_bind_hex(sel, 1, ev->pubkey, pkb, sizeof pkb);
    sqlite3_bind_int64(sel, 2, (sqlite3_int64) ev->created_at);
    storage_admit_t verdict = STORAGE_ADMIT_NEWEST;
    int rc;
    while ((rc = sqlite3_step(sel)) == SQLITE_ROW)
        if (tags_delete_address((const char *) sqlite3_column_text(sel, 0), addr, alt, ev->kind)) {
            verdict = STORAGE_ADMIT_DELETED; break;
        }
    if (verdict == STORAGE_ADMIT_NEWEST && rc != SQLITE_DONE) {
        if (sharded && (rc & 0xff) == SQLITE_BUSY) put_busy = true;
        verdict = STORAGE_ADMIT_FAILED;
    }
    sqlite3_reset(sel);
    free(addr);
    return verdict;
}

storage_admit_t ngdb_replaceable_admit(const event_t *ev, const char *dtag) {
    if (!ev) return STORAGE_ADMIT_FAILED;
    uint8_t pkb[32], idb[32];
    size_t pkn = 0;
    bool sharded = storage_dsht_sharded();
    bool has_pk = hex_to_bytes(ev->pubkey, strlen(ev->pubkey), pkb, sizeof pkb, &pkn) && pkn == 32;
    sqlite3_stmt *sel = (sharded && has_pk) ? storage_dsht_repl_sel(pkb) : ngdb_ps(PS_REPL_SEL);
    if (!sel) return STORAGE_ADMIT_FAILED;
    ngdb_bind_hex(sel, 1, ev->pubkey, pkb, sizeof pkb);
    sqlite3_bind_int(sel, 2, ev->kind);
    char (*victims)[MAX_ID_SIZE + 1] = NULL;
    size_t nv = 0, cap = 0;
    int rc;
    storage_admit_t verdict = STORAGE_ADMIT_NEWEST;
    while ((rc = sqlite3_step(sel)) == SQLITE_ROW) {
        const char *id = (const char *) sqlite3_column_text(sel, 0);
        sqlite3_int64 at = sqlite3_column_int64(sel, 1);
        if (!id) continue;
        if (dtag && !tags_d_equals((const char *) sqlite3_column_text(sel, 2), dtag)) continue;
        int idcmp = strcmp(id, ev->id);
        if (idcmp == 0) { verdict = STORAGE_ADMIT_DUPLICATE; break; }                  /* exact duplicate */
        /* NIP-01: newest created_at wins; on a tie the lowest id wins. */
        if (at > (sqlite3_int64) ev->created_at ||
            (at == (sqlite3_int64) ev->created_at && idcmp < 0)) { verdict = STORAGE_ADMIT_STALE; break; }
        if (nv == cap) {
            size_t nc = cap ? cap * 2 : 4;
            void *p = ng_realloc_array(victims, nc, sizeof(*victims));
            if (!p) { verdict = STORAGE_ADMIT_FAILED; break; }
            victims = p; cap = nc;
        }
        snprintf(victims[nv++], MAX_ID_SIZE + 1, "%s", id);
    }
    if (verdict == STORAGE_ADMIT_NEWEST && rc != SQLITE_DONE) {
        if (sharded && (rc & 0xff) == SQLITE_BUSY) put_busy = true;
        verdict = STORAGE_ADMIT_FAILED;
    }
    sqlite3_reset(sel);
    if (verdict == STORAGE_ADMIT_NEWEST) verdict = address_deleted(ev, dtag);
    if (verdict == STORAGE_ADMIT_NEWEST) {
        sqlite3_stmt *del = (sharded && has_pk) ? storage_dsht_del_id(pkb) : ngdb_ps(PS_DEL_ID);
        for (size_t i = 0; del && i < nv; i++) {
            ngdb_bind_hex(del, 1, victims[i], idb, sizeof idb);
            int drc = sqlite3_step(del);
            sqlite3_reset(del);
            if (drc != SQLITE_DONE) {
                if (sharded && (drc & 0xff) == SQLITE_BUSY) put_busy = true;
                verdict = STORAGE_ADMIT_FAILED;
                break;
            }
            dedupe_forget(victims[i]);          /* a resend must reach admission again ("replaced:") */
        }
        if (!del && nv) verdict = STORAGE_ADMIT_FAILED;
        ngdb_mem_settle();
    }
    free(victims);
    return verdict;
}

/* Run a prepared DELETE to completion and finalize it. true on success,
 * *deleted (if not NULL) = rows changed. */
static bool run_delete(sqlite3_stmt *stmt, size_t *deleted) {
    storage_dsht_event_changes();
    bool ok = sqlite3_step(stmt) == SQLITE_DONE;
    if (!ok) fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
    else if (deleted) *deleted = (size_t) storage_dsht_event_changes();
    sqlite3_finalize(stmt);
    ngdb_mem_settle();
    return ok;
}

static bool prepare(const char *sql, sqlite3_stmt **stmt) {
    *stmt = NULL;
    if (ngdb_prepare(sql, -1, stmt, NULL) == SQLITE_OK) return true;
    fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
    return false;
}

/* Delete record by ID and pubkey */
bool ngdb_delete_record_by_id_and_pubkey(const char *id, const char *pubkey, size_t *deleted) {
    sqlite3_stmt *stmt;
    if (!ngdb_conn || !id || !pubkey) return false;
    if (!prepare("DELETE FROM event WHERE id = unhex(?) AND pubkey = unhex(?)", &stmt)) return false;
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, pubkey, -1, SQLITE_TRANSIENT);
    return run_delete(stmt, deleted);
}

static bool ids_push(char ***ids, size_t *n, const char *id);
static void ids_free(char **ids, size_t n);
static bool delete_ids(char **ids, size_t n, size_t *deleted);

/* Delete record by kind and pubkey */
bool ngdb_delete_record_by_kind_and_pubkey(int kind, const char *pubkey, time_t created_at,
                                             size_t *deleted) {
    sqlite3_stmt *stmt;
    if (!ngdb_conn || !pubkey) return false;
    if (!prepare("SELECT lower(hex(id)) FROM event WHERE kind = ? AND pubkey = unhex(?) AND created_at < ?", &stmt)) return false;
    sqlite3_bind_int(stmt, 1, kind);
    sqlite3_bind_text(stmt, 2, pubkey, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64) created_at);
    size_t ids_count = 0;
    char **ids = NULL;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *id = (const char *) sqlite3_column_text(stmt, 0);
        if (id && !ids_push(&ids, &ids_count, id)) { sqlite3_finalize(stmt); ids_free(ids, ids_count); return false; }
    }
    if (rc != SQLITE_DONE) fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) { ids_free(ids, ids_count); return false; }
    return delete_ids(ids, ids_count, deleted);
}

/* Growable list of owned hex id strings (NIP-09 delete candidates). */
static bool ids_push(char ***ids, size_t *n, const char *id) {
    char **nv = (char **) ng_realloc_array(*ids, *n + 1, sizeof(char *));
    if (!nv) return false;
    *ids = nv;
    if (!(nv[*n] = string_dup(id))) return false;
    (*n)++;
    return true;
}
static void ids_free(char **ids, size_t n) {
    for (size_t i = 0; i < n; i++) free(ids[i]);
    free(ids);
}

/* DELETE every id in ids with one statement; consumes ids. false on SQL
 * error, OOM, or more ids than SQLite accepts as bound parameters. */
static bool delete_ids(char **ids, size_t n, size_t *deleted) {
    if (!n) { free(ids); if (deleted) *deleted = 0; return true; }
    static const char head[] = "DELETE FROM event WHERE id IN (";
    static const char item[] = "unhex(?),";
    size_t len;
    if (!ng_size_flex(sizeof(head) + 1, n, sizeof(item) - 1, &len)) { ids_free(ids, n); return false; }
    char *sql = (char *) malloc(len), *w = sql;
    if (!sql) { ids_free(ids, n); return false; }
    memcpy(w, head, sizeof(head) - 1); w += sizeof(head) - 1;
    for (size_t i = 0; i < n; i++) { memcpy(w, item, sizeof(item) - 1); w += sizeof(item) - 1; }
    w[-1] = ')'; *w = '\0';                 /* replaces the last ',' */
    sqlite3_stmt *stmt;
    bool ok = prepare(sql, &stmt);
    if (ok) {
        for (size_t i = 0; i < n; i++) sqlite3_bind_text(stmt, (int) i + 1, ids[i], -1, SQLITE_TRANSIENT);
        ok = run_delete(stmt, deleted);
    }
    /* Deleted ids leave the recent-id cache, so a resend reaches the
     * writer (and its tombstone / address-deletion check) again. */
    if (ok) for (size_t i = 0; i < n; i++) dedupe_forget(ids[i]);
    free(sql);
    ids_free(ids, n);
    return ok;
}

/* Delete record by kind, pubkey and "d" tag value */
bool ngdb_delete_record_by_kind_and_pubkey_and_dtag(int kind, const char *pubkey,
                                                      const tag_t *tag, time_t created_at,
                                                      size_t *deleted) {
    sqlite3_stmt *stmt;
    if (!ngdb_conn || !pubkey || !tag) return false;
    /* Candidates by kind, pubkey and created_at; the exact "d" value is then
     * checked by JSON iteration (an event without a "d" tag has d=""). */
    if (!prepare("SELECT lower(hex(id)), tags FROM event WHERE kind = ? AND pubkey = unhex(?) AND created_at < ?", &stmt))
        return false;
    sqlite3_bind_int(stmt, 1, kind);
    sqlite3_bind_text(stmt, 2, pubkey, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64) created_at);

    const char *target_d = (tag->count >= 2 && tag->elements[1]) ? tag->elements[1] : "";
    size_t ids_count = 0;
    char **ids = NULL;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *id = (const char *) sqlite3_column_text(stmt, 0);
        const char *tags_json = (const char *) sqlite3_column_text(stmt, 1);
        if (!id || !tags_json) continue;
        if (!tags_d_equals(tags_json, target_d)) continue;
        if (!ids_push(&ids, &ids_count, id)) { sqlite3_finalize(stmt); ids_free(ids, ids_count); return false; }
    }
    if (rc != SQLITE_DONE) fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) { ids_free(ids, ids_count); return false; }
    return delete_ids(ids, ids_count, deleted);
}

/* Delete record by ID, kind, and p-tag */
bool ngdb_delete_record_by_id_and_kind_and_ptag(const char *id, int kind,
                                                  const tag_t *tag, size_t *deleted) {
    sqlite3_stmt *stmt;
    if (!ngdb_conn || !id || !tag) return false;
    if (!prepare("SELECT lower(hex(id)), tags FROM event WHERE id = unhex(?) AND kind = ?", &stmt)) return false;
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, kind);

    const char *target_p = (tag->count >= 2 && tag->elements[1]) ? tag->elements[1] : NULL;
    size_t ids_count = 0;
    char **ids = NULL;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *found_id = (const char *) sqlite3_column_text(stmt, 0);
        const char *tags_json = (const char *) sqlite3_column_text(stmt, 1);
        if (!found_id || !tags_json || !target_p) continue;
        event_t ev_temp = {0};                     /* exact "p" tag match via JSON iteration */
        ev_temp.tags_json = (char *) tags_json;
        if (!event_has_tag(&ev_temp, "p", target_p)) continue;
        if (!ids_push(&ids, &ids_count, found_id)) { sqlite3_finalize(stmt); ids_free(ids, ids_count); return false; }
    }
    if (rc != SQLITE_DONE) fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) { ids_free(ids, ids_count); return false; }
    return delete_ids(ids, ids_count, deleted);
}

/* Delete all events by pubkey up to a timestamp, optionally excluding one
 * kind. Generic storage primitive — the caller (e.g. the NIP-62 plugin)
 * decides which kind, if any, must survive. */
bool ngdb_delete_all_events_by_pubkey(const char *pubkey, time_t created_at,
                                        int exclude_kind, size_t *deleted) {
    sqlite3_stmt *stmt;
    if (!ngdb_conn || !pubkey) return false;
    if (!prepare(exclude_kind
                 ? "DELETE FROM event WHERE pubkey = unhex(?) AND created_at <= ? AND kind != ?"
                 : "DELETE FROM event WHERE pubkey = unhex(?) AND created_at <= ?", &stmt)) return false;
    sqlite3_bind_text(stmt, 1, pubkey, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64) created_at);
    if (exclude_kind) sqlite3_bind_int(stmt, 3, exclude_kind);
    return run_delete(stmt, deleted);
}


/* tag_index = memory: delete every stored event whose tag `name` has the
 * first value `value` (and, kind > 0, of that kind), calling forget with
 * each id first. memidx gives the candidates (the writer is the only
 * mutator, so one call sees them all); each is rechecked in SQL with the
 * exact JSON match, then deleted by seq. A letter memidx does not index
 * (or a broken index) scans the stored JSON instead. */
#define TAG_JSON_MATCH "EXISTS (SELECT 1 FROM json_each(x.tags) j WHERE json_extract(j.value, '$[0]') = ?1 AND json_extract(j.value, '$[1]') = ?2)"
static bool mem_delete_tagged(char name, const char *value, int kind, void (*forget)(const char *hex_id),
                              size_t *deleted) {
    char n[2] = { name, '\0' };
    char *vals[1] = { (char *) value };
    size_t total = 0, got = 0;
    *deleted = 0;
    ngdb_mem_flush_staged();
    memidx_cand_t *c = NULL;
    ng_status_t st = NG_E_UNKNOWN;
    if (memidx_letter(name)) {
        size_t est = memidx_estimate(name, vals, 1) + 1;
        c = (memidx_cand_t *) ng_malloc_array(est, sizeof(*c));
        if (!c) return false;
        st = memidx_candidates(name, vals, 1, kind > 0 ? &kind : NULL, kind > 0 ? 1 : 0, 0, 0, 0, est, c, &got);
        if (st == NG_E_NOMEM) { free(c); return false; }
    }
    sqlite3_stmt *sel = NULL, *del = NULL;
    bool ok;
    if (st == NG_OK) {
        sqlite3_stmt *sel_ovf = NULL;
        ok = prepare(kind > 0 ? "SELECT lower(hex(x.id)) FROM event x WHERE x.seq = ?1 AND x.kind = ?2"
                              : "SELECT lower(hex(x.id)) FROM event x WHERE x.seq = ?1", &sel) &&
             prepare(kind > 0 ? "SELECT lower(hex(x.id)) FROM event x WHERE x.seq = ?3 AND x.kind = ?4 AND " TAG_JSON_MATCH
                              : "SELECT lower(hex(x.id)) FROM event x WHERE x.seq = ?3 AND " TAG_JSON_MATCH, &sel_ovf) &&
             prepare("DELETE FROM event WHERE seq = ?", &del);
        for (size_t i = 0; ok && i < got; i++) {
            sqlite3_stmt *q = c[i].overflow ? sel_ovf : sel;
            if (c[i].overflow) {
                sqlite3_bind_text(q, 1, n, 1, SQLITE_STATIC);
                sqlite3_bind_text(q, 2, value, -1, SQLITE_STATIC);
                sqlite3_bind_int64(q, 3, (sqlite3_int64) c[i].seq);
                if (kind > 0) sqlite3_bind_int(q, 4, kind);
            } else {
                sqlite3_bind_int64(q, 1, (sqlite3_int64) c[i].seq);
                if (kind > 0) sqlite3_bind_int(q, 2, kind);
            }
            int rc = sqlite3_step(q);
            if (rc == SQLITE_ROW) {
                const char *id = (const char *) sqlite3_column_text(q, 0);
                if (forget && id) forget(id);
                sqlite3_bind_int64(del, 1, (sqlite3_int64) c[i].seq);
                storage_dsht_event_changes();
                ok = sqlite3_step(del) == SQLITE_DONE;
                total += (size_t) storage_dsht_event_changes();
                sqlite3_reset(del);
            } else if (rc != SQLITE_DONE) ok = false;
            sqlite3_reset(q);
        }
        if (!ok) fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        sqlite3_finalize(sel);
        sqlite3_finalize(sel_ovf);
        sqlite3_finalize(del);
        free(c);
        ngdb_mem_settle();
        *deleted = total;
        return ok;
    }
    free(c);
    if (forget) {
        if (!prepare(kind > 0 ? "SELECT lower(hex(x.id)) FROM event x WHERE x.kind = ?3 AND " TAG_JSON_MATCH
                              : "SELECT lower(hex(x.id)) FROM event x WHERE " TAG_JSON_MATCH, &sel)) return false;
        sqlite3_bind_text(sel, 1, n, 1, SQLITE_STATIC);
        sqlite3_bind_text(sel, 2, value, -1, SQLITE_STATIC);
        if (kind > 0) sqlite3_bind_int(sel, 3, kind);
        int rc;
        while ((rc = sqlite3_step(sel)) == SQLITE_ROW) {
            const char *id = (const char *) sqlite3_column_text(sel, 0);
            if (id) forget(id);
        }
        sqlite3_finalize(sel);
        if (rc != SQLITE_DONE) return false;
    }
    if (!prepare(kind > 0 ? "DELETE FROM event WHERE seq IN (SELECT x.seq FROM event x WHERE x.kind = ?3 AND " TAG_JSON_MATCH ")"
                          : "DELETE FROM event WHERE seq IN (SELECT x.seq FROM event x WHERE " TAG_JSON_MATCH ")", &del))
        return false;
    sqlite3_bind_text(del, 1, n, 1, SQLITE_STATIC);
    sqlite3_bind_text(del, 2, value, -1, SQLITE_STATIC);
    if (kind > 0) sqlite3_bind_int(del, 3, kind);
    return run_delete(del, deleted);
}

/* ngdb_vanish - NIP-62: durable vanish record plus the deletes (see
 * storage.h). Runs inside the writer's batch transaction. */
#define VANISH_AUTHOR "pubkey = unhex(?1) AND created_at <= ?2 AND kind != 62"
#define VANISH_WRAPS "seq IN (SELECT t.ev FROM tag t WHERE t.name = 112 AND t.value = ?1 AND t.kind = 1059)"

bool ngdb_vanish(const char *pubkey, time_t until, void (*forget)(const char *hex_id),
                 size_t *deleted) {
    sqlite3_stmt *stmt;
    size_t n = 0, m = 0;
    if (!ngdb_conn || !pubkey) return false;
    const bool mem = ngdb_tag_memory();
    if (forget) {
        if (!prepare(mem ? "SELECT lower(hex(id)) FROM event WHERE " VANISH_AUTHOR
                         : "SELECT lower(hex(id)) FROM event WHERE " VANISH_AUTHOR
                           " UNION ALL SELECT lower(hex(id)) FROM event WHERE " VANISH_WRAPS, &stmt))
            return false;
        sqlite3_bind_text(stmt, 1, pubkey, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64) until);
        int rc;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            const char *id = (const char *) sqlite3_column_text(stmt, 0);
            if (id) forget(id);
        }
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE) return false;
    }
    if (!prepare("INSERT INTO vanished (pubkey, until) VALUES (unhex(?), ?) "
                 "ON CONFLICT(pubkey) DO UPDATE SET until = max(until, excluded.until)", &stmt))
        return false;
    sqlite3_bind_text(stmt, 1, pubkey, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64) until);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return false;
    }
    ng_atomic_store(&vanished_state, 2);
    if (!prepare("DELETE FROM event WHERE " VANISH_AUTHOR, &stmt)) return false;
    sqlite3_bind_text(stmt, 1, pubkey, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64) until);
    if (!run_delete(stmt, &n)) return false;
    /* "Relays SHOULD delete all NIP-59 Gift Wraps that p-tagged the
     * .pubkey": every one stored now, whatever its (randomised) created_at. */
    if (mem) {
        if (!mem_delete_tagged('p', pubkey, 1059, forget, &m)) return false;
        if (deleted) *deleted = n + m;
        return true;
    }
    if (!prepare("DELETE FROM event WHERE " VANISH_WRAPS, &stmt)) return false;
    sqlite3_bind_text(stmt, 1, pubkey, -1, SQLITE_TRANSIENT);
    if (!run_delete(stmt, &m)) return false;
    if (deleted) *deleted = n + m;
    return true;
}

bool ngdb_delete_by_id(const char *id, size_t *deleted) {
    if (!id) return false;
    sqlite3_stmt *stmt = ngdb_ps(PS_DEL_ID);
    if (!stmt) return false;
    uint8_t idb[32];
    ngdb_bind_hex(stmt, 1, id, idb, sizeof idb);
    storage_dsht_event_changes();
    int rc = sqlite3_step(stmt);
    if (deleted) *deleted = rc == SQLITE_DONE ? (size_t) storage_dsht_event_changes() : 0;
    sqlite3_reset(stmt);
    ngdb_mem_settle();
    return rc == SQLITE_DONE;
}

/* Tag rows hold exact full values: no JSON recheck needed. */
bool ngdb_delete_by_tag(char name, const char *value, void (*forget)(const char *hex_id), size_t *deleted) {
    sqlite3_stmt *stmt;
    char n[2] = { name, '\0' };
    if (!ngdb_conn || !value) return false;
    if (ngdb_tag_memory()) {
        size_t d = 0;
        bool ok = mem_delete_tagged(name, value, 0, forget, &d);
        if (deleted) *deleted = d;
        return ok;
    }
    if (forget) {
        if (!prepare("SELECT lower(hex(x.id)) FROM tag t JOIN event x ON x.seq = t.ev WHERE t.name = unicode(?1) AND t.value = ?2", &stmt))
            return false;
        sqlite3_bind_text(stmt, 1, n, 1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, value, -1, SQLITE_TRANSIENT);
        int rc;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            const char *id = (const char *) sqlite3_column_text(stmt, 0);
            if (id) forget(id);
        }
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE) return false;
    }
    if (!prepare("DELETE FROM event WHERE seq IN (SELECT t.ev FROM tag t WHERE t.name = unicode(?1) AND t.value = ?2)", &stmt))
        return false;
    sqlite3_bind_text(stmt, 1, n, 1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, value, -1, SQLITE_TRANSIENT);
    return run_delete(stmt, deleted);
}

/* ---- NIP-86 management rows (storage.h) ---- */
bool ngdb_savepoint(const char *name, int op) {
    if (!ngdb_conn || !name) return false;
    char sql[160];
    if (op == 0) snprintf(sql, sizeof sql, "SAVEPOINT %s", name);
    else if (op == 1) snprintf(sql, sizeof sql, "RELEASE %s", name);
    else snprintf(sql, sizeof sql, "ROLLBACK TO %s; RELEASE %s", name, name);
    char *err = NULL;
    bool ok = sqlite3_exec(ngdb_conn, sql, NULL, NULL, &err) == SQLITE_OK;
    if (!ok) { fprintf(stderr, "SQL error: %s\n", err ? err : "?"); sqlite3_free(err); }
    return ok;
}

bool ngdb_mgmt_apply(const storage_mgmt_op_t *ops, size_t n) {
    if (!ngdb_conn || (n && !ops)) return false;
    sqlite3_stmt *put = NULL, *del = NULL;
    if (!ngdb_savepoint("mgmt_apply", 0)) return false;
    bool ok = prepare("INSERT INTO mgmt (list, key, value) VALUES (?1, ?2, ?3) "
                      "ON CONFLICT (list, key) DO UPDATE SET value = excluded.value", &put) &&
              prepare("DELETE FROM mgmt WHERE list = ?1 AND key = ?2", &del);
    for (size_t i = 0; ok && i < n; i++) {
        if (!ops[i].list || !ops[i].key) { ok = false; break; }
        sqlite3_stmt *s = ops[i].value ? put : del;
        sqlite3_bind_text(s, 1, ops[i].list, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 2, ops[i].key, -1, SQLITE_TRANSIENT);
        if (ops[i].value) sqlite3_bind_text(s, 3, ops[i].value, -1, SQLITE_TRANSIENT);
        ok = sqlite3_step(s) == SQLITE_DONE;
        if (!ok) fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        sqlite3_reset(s); sqlite3_clear_bindings(s);
    }
    sqlite3_finalize(put); sqlite3_finalize(del);
    return ngdb_savepoint("mgmt_apply", ok ? 1 : 2) && ok;
}

bool ngdb_mgmt_scan(void (*cb)(const char *list, const char *key, const char *value, void *arg), void *arg) {
    sqlite3_stmt *stmt;
    if (!ngdb_conn || !cb || !prepare("SELECT list, key, value FROM mgmt ORDER BY list, key", &stmt)) return false;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
        cb((const char *) sqlite3_column_text(stmt, 0), (const char *) sqlite3_column_text(stmt, 1),
           (const char *) sqlite3_column_text(stmt, 2), arg);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

bool ngdb_scan_reports(size_t max_reports, void (*cb)(const char *id, const char *type, void *arg), void *arg) {
    sqlite3_stmt *stmt;
    if (!ngdb_conn || !cb) return false;
    if (!prepare("SELECT lower(json_extract(j.value, '$[1]')), coalesce(json_extract(j.value, '$[2]'), '') "
                 "FROM (SELECT tags, created_at, seq FROM event WHERE kind = 1984 ORDER BY created_at DESC, seq DESC LIMIT ?1) r, "
                 "json_each(r.tags) j "
                 "WHERE json_extract(j.value, '$[0]') = 'e' AND length(json_extract(j.value, '$[1]')) = 64 "
                 "AND EXISTS (SELECT 1 FROM event x WHERE x.id = unhex(json_extract(j.value, '$[1]'))) "
                 "ORDER BY r.created_at DESC, r.seq DESC", &stmt)) return false;
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64) max_reports);
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *id = (const char *) sqlite3_column_text(stmt, 0);
        const char *ty = (const char *) sqlite3_column_text(stmt, 1);
        if (id) cb(id, ty ? ty : "", arg);
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

bool ngdb_scan_kinds(const int *kinds, size_t n, void (*cb)(const event_t *ev, void *arg), void *arg) {
    if (!ngdb_conn || !kinds || !n || n > 64 || !cb) return false;
    char sql[1024];
    size_t len = (size_t) snprintf(sql, sizeof sql, "SELECT " NGDB_EVENT_COLUMNS " FROM event WHERE kind IN (");
    for (size_t i = 0; i < n && len < sizeof sql - 32; i++)
        len += (size_t) snprintf(sql + len, sizeof sql - len, i ? ",%d" : "%d", kinds[i]);
    snprintf(sql + len, sizeof sql - len, ") ORDER BY seq");
    sqlite3_stmt *stmt;
    if (!prepare(sql, &stmt)) return false;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        event_t ev; memset(&ev, 0, sizeof ev);
        ngdb_row_event(stmt, &ev);
        cb(&ev, arg);
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

/* ngdb_purge_expired - Garbage-collect NIP-40 expired events (background)
 *
 * Deletes every stored event whose earliest valid expiration is <= now.
 * Expired events are never served (the NIP-40 plugin's can_deliver
 * withholds them) and never accepted on publication (its accept_publish),
 * but without this sweep the rows would stay and keep counting in COUNT.
 * (The one NIP-specific routine in storage: the NIP-40 plugin's timer
 * drives it.)
 *
 * The due events come from the event_expiry index (at <= now, oldest
 * first), in pages; each page is read before its deletes (deleting rows a
 * running SELECT on the same connection walks is undefined in SQLite), and
 * every delete removes the event's index row, so the next page starts
 * again from the front. Cost: the due rows, not the table (the previous
 * sweep scanned every event's tags with LIKE each minute, on the writer).
 *
 * Returns: false on a database error (rows already purged stay purged and
 * are counted in *deleted). */
bool ngdb_purge_expired(time_t now, size_t *deleted) {
    if (deleted) *deleted = 0;
    if (!ngdb_conn) return false;
    sqlite3_stmt *due = ngdb_ps(PS_EXPIRY_DUE);
    if (!due) return false;
    enum { PAGE = 1024 };
    char (*ids)[2][65] = (char (*)[2][65]) malloc((size_t) PAGE * sizeof(*ids));
    if (!ids) return false;
    size_t n = 0;
    bool ok = true;
    for (;;) {
        sqlite3_bind_int64(due, 1, (sqlite3_int64) now);
        sqlite3_bind_int(due, 2, PAGE);
        size_t nc = 0;
        int rc;
        while ((rc = sqlite3_step(due)) == SQLITE_ROW) {
            const char *id = (const char *) sqlite3_column_text(due, 0), *pk = (const char *) sqlite3_column_text(due, 1);
            if (!id || !pk || strlen(id) != 64 || strlen(pk) != 64) continue;
            memcpy(ids[nc][0], id, 65); memcpy(ids[nc][1], pk, 65); nc++;
        }
        sqlite3_reset(due);
        if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); ok = false; break; }
        size_t before = n;
        for (size_t i = 0; i < nc; i++) {
            size_t d = 0;
            if (ngdb_delete_record_by_id_and_pubkey(ids[i][0], ids[i][1], &d)) n += d;
            else ok = false;
        }
        if (nc < PAGE || n == before) break;      /* done, or nothing deletable (no endless loop) */
    }
    free(ids);
    if (deleted) *deleted = n;
    return ok;
}
