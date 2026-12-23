/* storage_read - SQLite read path (see storage_internal.h). Runs on worker
 * threads, each with its own read-only WAL connection. */
#include "platform/ng_platform.h"
#include "ng_config.h"
#include "storage_internal.h"
#include "storage_dsht.h"
#include "storage_index.h"
#include "event_tags.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "json_util.h"
#include "memidx.h"
#include "platform/ng_atomic.h"
#include "storage_query.h"
#include "hex.h"

/* get_event_by_id - Retrieve a single event by ID from database
 * 
 * Performs a SELECT query to find an event by its ID.
 * Reconstructs the event_t structure from database columns.
 * 
 * Args: id - event ID to search (hex string, NULL-safe)
 * 
 * Returns: malloc'd event_t on success, NULL if:
 *   - id is NULL or ngdb_conn is NULL
 *   - Event not found
 *   - Database error
 * 
 * Caller responsibility: Must call event_free() to release returned event
 * 
 * Database columns retrieved: id, pubkey, created_at, kind, tags, content, sig
 */
static void hex_column(sqlite3_stmt *stmt, int col, char *out, size_t cap) {
    const uint8_t *b = (const uint8_t *) sqlite3_column_blob(stmt, col);
    size_t n = b ? (size_t) sqlite3_column_bytes(stmt, col) : 0;
    if (n > (cap - 1) / 2) n = (cap - 1) / 2;
    hex_encode(b, n, out);
}

void ngdb_row_event(sqlite3_stmt *stmt, event_t *ev) {
    hex_column(stmt, 0, ev->id, sizeof(ev->id));
    hex_column(stmt, 1, ev->pubkey, sizeof(ev->pubkey));
    ev->created_at = (time_t) sqlite3_column_int64(stmt, 2);
    ev->kind = sqlite3_column_int(stmt, 3);
    ev->tags_json = (char *) sqlite3_column_text(stmt, 4);
    ev->tags_json_len = ev->tags_json ? (size_t) sqlite3_column_bytes(stmt, 4) : 0;
    ev->content = (char *) sqlite3_column_text(stmt, 5);
    ev->content_len = ev->content ? (size_t) sqlite3_column_bytes(stmt, 5) : 0;
    hex_column(stmt, 6, ev->sig, sizeof(ev->sig));
}

event_t *ngdb_get_event_by_id(const char *id) {
    if (!ngdb_conn || !id) return NULL;
    sqlite3_stmt *stmt = NULL;
    if (ngdb_prepare("SELECT " NGDB_EVENT_COLUMNS " FROM event WHERE id = unhex(?)", -1, &stmt, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return NULL;
    }
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    event_t *ev = NULL;
    if (sqlite3_step(stmt) == SQLITE_ROW && (ev = event_alloc()) != NULL) {
        event_t row; memset(&row, 0, sizeof row);
        ngdb_row_event(stmt, &row);
        *ev = row;                                    /* then own copies of the borrowed text */
        ev->tags_json = (char *) ng_malloc_add(row.tags_json_len, 1);
        ev->content = (char *) ng_malloc_add(row.content_len, 1);
        if (!ev->tags_json || !ev->content) {
            free(ev->tags_json); free(ev->content); free(ev); ev = NULL;
        } else {
            if (row.tags_json_len) memcpy(ev->tags_json, row.tags_json, row.tags_json_len);
            ev->tags_json[row.tags_json_len] = '\0';
            if (row.content_len) memcpy(ev->content, row.content, row.content_len);
            ev->content[row.content_len] = '\0';
        }
    }
    sqlite3_finalize(stmt);
    return ev;
}

/* Per-REQ complexity policy: ng_lim() (max_filters, max_filter_items,
 * max_req_authors, max_limit, default_limit), enforced by the protocol
 * layer when the REQ is parsed and re-checked here (defense in depth);
 * each filter compiles to one statement. */

/* Stream one compiled query's rows to sender as ["EVENT", sub, {...}]. */
/* The statement is bound with LIMIT limit+1: a row past the limit only
 * proves there are more (NIP-67) and is not sent. */
/* ngdb_scan_records (NIP-77): rows go to the sender unrendered ("" json),
 * and the per-filter limit is the scan cap instead of max_limit. */
static NG_THREAD_LOCAL bool scan_mode;
static NG_THREAD_LOCAL int scan_limit;

static void render_event(const event_t *event, send_records_callback_t sender, const char *sub) {
    if (!sender) return;                                  /* COUNT / HLL passes render nothing */
    if (scan_mode) { sender("", event); return; }
    json_builder_t *builder = json_builder_scratch(JSON_SCRATCH_QUERY);
    json_builder_append_string(builder, "EVENT");
    json_builder_append_string(builder, sub);
    json_serialize_event(event, builder);
    sender(json_builder_finish(builder), event);   /* NULL = could not render */
}

static void render_row(sqlite3_stmt *stmt, send_records_callback_t sender, const char *sub) {
    if (!sender) return;
    event_t event;
    memset(&event, 0, sizeof event);
    ngdb_row_event(stmt, &event);
    render_event(&event, sender, sub);
}

static bool event_matches_filter(const filter_t *f, const event_t *ev, bool check_ids, size_t skip_tag) {
    if (f->hide_gift_wraps && (ev->kind == 4 || ev->kind == 1059 || ev->kind == 21059)) return false;
    if (f->since > 0 && ev->created_at < f->since) return false;
    if (f->until > 0 && ev->created_at > f->until) return false;
    if (f->kinds_count > 0) {
        bool ok = false;
        for (size_t i = 0; i < f->kinds_count && !ok; i++) if (ev->kind == f->kinds[i]) ok = true;
        if (!ok) return false;
    }
    if (check_ids && f->ids_count > 0) {
        bool ok = false;
        for (size_t i = 0; i < f->ids_count && !ok; i++) if (strcasecmp(ev->id, f->ids[i]) == 0) ok = true;
        if (!ok) return false;
    }
    if (f->authors_count > 0) {
        bool ok = false;
        for (size_t i = 0; i < f->authors_count && !ok; i++) if (strcasecmp(ev->pubkey, f->authors[i]) == 0) ok = true;
        if (!ok) return false;
    }
    for (size_t t = 0; t < f->tags_count; t++) {
        if (t == skip_tag) continue;
        const tag_t *tg = &f->tags[t];
        if (tg->count < 2 || !tg->elements[0]) return false;
        bool ok = false;
        for (size_t v = 1; v < tg->count && !ok; v++)
            if (tg->elements[v] && event_has_tag(ev, tg->elements[0], tg->elements[v])) ok = true;
        if (!ok) return false;
    }
    return true;
}

static bool stream_rows(sqlite3_stmt *stmt, send_records_callback_t sender, const char *sub, int limit, bool *more) {
    int rc, fetched = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (++fetched > limit) { *more = true; return true; }
        render_row(stmt, sender, sub);
    }
    if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); return false; }
    return true;
}

/* Bind lowercase hex (validated by the filter parser) as its bytes; the
 * blob is copied by SQLite. Malformed hex binds NULL, which matches nothing,
 * the same as unhex() returning NULL did. */
static void bind_hex(sqlite3_stmt *stmt, int idx, const char *hex) {
    uint8_t b[32]; size_t n = 0;
    size_t hl = hex ? strlen(hex) : 0;
    if (hl && hex_to_bytes(hex, hl, b, sizeof b, &n)) sqlite3_bind_blob(stmt, idx, b, (int) n, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, idx);
}

/* Prepare a compiled query and bind its parameters; frees q either way.
 * NULL (logged) when SQLite cannot prepare it. */
static sqlite3_stmt *prepare_query(sq_query_t *q) {
    sqlite3_stmt *stmt = NULL;
    if (ngdb_prepare(q->sql, (int) q->len, &stmt, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        sq_free(q);
        return NULL;
    }
    for (size_t i = 0; i < q->n; i++) {             /* n <= SQ_MAX_PARAMS */
        int idx = (int) i + 1;
        if (q->params[i].type == SQ_INT) sqlite3_bind_int64(stmt, idx, q->params[i].num);
        else if (q->params[i].type == SQ_HEX) bind_hex(stmt, idx, q->params[i].text);
        else sqlite3_bind_text(stmt, idx, q->params[i].text, -1, SQLITE_TRANSIENT);
    }
    sq_free(q);                                     /* bind copied the text */
    return stmt;
}

/* NIP-45 HyperLogLog register update for one 32-byte pubkey. */
static void hll_add(uint8_t hll[256], int offset, const uint8_t *pk) {
    unsigned zeros = 0;
    for (int b = offset + 1; b < 32; b++) {
        if (pk[b] == 0) { zeros += 8; continue; }
        for (int bit = 7; bit >= 0 && !(pk[b] >> bit & 1); bit--) zeros++;
        break;
    }
    uint8_t v = (uint8_t) (zeros + 1);
    if (v > hll[pk[offset]]) hll[pk[offset]] = v;
}

/* ---------------------------------------------- tag_index = memory --- */
/* Above this many postings for the driving tag, a filter that also names
 * authors is cheaper through the (pubkey, kind) index with the JSON tag
 * check than candidate by candidate. */
#define MEM_AUTHORS_MAX_POSTINGS 2000

/* The tag condition memidx drives this filter with (fewest postings), or
 * f->tags_count: the filter takes the SQL path (no indexed letter, ids,
 * search, or authors with a big tag). */
static size_t mem_drive(const filter_t *f) {
    if (!ngdb_tag_memory() || f->search || f->ids_count) return f->tags_count;
    size_t drive = f->tags_count, best = 0;
    for (size_t t = 0; t < f->tags_count; t++) {
        const tag_t *tg = &f->tags[t];
        if (tg->count < 2 || tg->count - 1 > 256 || !tg->elements[0] || !memidx_letter(tg->elements[0][0]) ||
            tg->elements[0][1] != '\0') continue;
        size_t est = memidx_estimate(tg->elements[0][0], tg->elements + 1, tg->count - 1);
        if (drive == f->tags_count || est < best) { drive = t; best = est; }
    }
    if (drive < f->tags_count && f->authors_count && best > MEM_AUTHORS_MAX_POSTINGS) return f->tags_count;
    return drive;
}

typedef struct { event_t ev; char *buf; } owned_row_t;

static bool own_event_copy(const event_t *src, owned_row_t *dst) {
    size_t tl = src->tags_json ? src->tags_json_len : 0;
    size_t cl = src->content ? src->content_len : 0;
    char *buf = (char *) malloc(tl + cl + 2);
    if (!buf) return false;
    dst->ev = *src;
    dst->buf = buf;
    if (tl) memcpy(buf, src->tags_json, tl);
    buf[tl] = '\0';
    dst->ev.tags_json = buf;
    dst->ev.tags_json_len = tl;
    char *cb = buf + tl + 1;
    if (cl) memcpy(cb, src->content, cl);
    cb[cl] = '\0';
    dst->ev.content = cb;
    dst->ev.content_len = cl;
    return true;
}

static int grp_cmp(const void *a, const void *b) {
    return strcmp(((const owned_row_t *) a)->ev.id, ((const owned_row_t *) b)->ev.id);
}

static int id_row_cmp(const void *a, const void *b) {
    const owned_row_t *x = (const owned_row_t *) a, *y = (const owned_row_t *) b;
    if (x->ev.created_at != y->ev.created_at) return x->ev.created_at > y->ev.created_at ? -1 : 1;
    return strcmp(x->ev.id, y->ev.id);
}

/* Fetch one row by seq using cached per-shard (DSHT) or PS_Q_ROW (standalone)
 * statements, avoiding per-request UNION ALL view compilation and json_each. */
static int fetch_by_seq(bool sharded, int nshards, int *hint_shard, uint64_t seq, sqlite3_stmt **out_stmt) {
    *out_stmt = NULL;
    if (!sharded) {
        sqlite3_stmt *s = ngdb_ps(PS_Q_ROW);
        if (!s) return SQLITE_ERROR;
        sqlite3_bind_int64(s, 1, (sqlite3_int64) seq);
        int rc = sqlite3_step(s);
        if (rc == SQLITE_ROW) { *out_stmt = s; return SQLITE_ROW; }
        sqlite3_reset(s);
        return rc;
    }
    int start = *hint_shard;
    for (int k = 0; k < nshards; k++) {
        int sh = (start + k) % nshards;
        sqlite3_stmt *s = storage_dsht_read_seq(sh);
        if (!s) return SQLITE_ERROR;
        sqlite3_bind_int64(s, 1, (sqlite3_int64) seq);
        int rc = sqlite3_step(s);
        if (rc == SQLITE_ROW) { *hint_shard = sh; *out_stmt = s; return SQLITE_ROW; }
        sqlite3_reset(s);
        if (rc != SQLITE_DONE) return rc;
    }
    return SQLITE_DONE;
}

/* One filter driven by memidx. Candidates come newest first (created_at,
 * then seq, DESC; kinds and since/until already applied on the posting),
 * page by page behind a (created_at, seq) cursor. Each candidate is fetched
 * by seq through a cached single-shard statement and verified in C (exact
 * tag JSON match, other conditions, and existence). Rows are rendered on
 * first read without re-querying SQLite; only equal-created_at ties (or
 * page-boundary rows) are buffered in memory for NIP-01 id tie-breaking. */
static ng_status_t mem_filter(const filter_t *f, size_t drive, sq_mode_t mode, int limit,
                              send_records_callback_t sender, const char *sub, bool *more,
                              int *count, uint8_t *hll, int hll_offset) {
    for (size_t t = 0; t < f->tags_count; t++) {
        const tag_t *tg = &f->tags[t];
        if (tg->count < 2 || !sq_tag_name_indexable(tg->elements[0])) return NG_E_INVALID;
    }
    bool sharded = storage_dsht_sharded();
    int nshards = sharded ? storage_dsht_shard_count() : 1;
    if (nshards < 1) return NG_E_IO;
    int hint_shard = 0;

    const tag_t *tg = &f->tags[drive];
    const char letter = tg->elements[0][0];
    size_t window = mode == SQ_MODE_ROWS ? (size_t) limit * 2 + 16 : 4096;
    memidx_cand_t *c = NULL;
    owned_row_t *g = NULL;
    size_t gn = 0, gcap = 0;
    uint32_t gca = 0, cur_ca = 0;
    uint64_t cur_seq = 0;
    bool have_cur = false, done = false;
    int sent = 0, n_match = 0;
    ng_status_t st = NG_OK;
    while (!done && st == NG_OK) {
        memidx_cand_t *nc = (memidx_cand_t *) ng_realloc_array(c, window, sizeof(*c));
        if (!nc) { st = NG_E_NOMEM; break; }
        c = nc;
        size_t got = 0;
        int64_t until = f->until > 0 ? (int64_t) f->until : 0;
        if (have_cur && cur_ca > 0 && (until == 0 || (int64_t) cur_ca < until)) until = cur_ca;
        st = memidx_candidates(letter, tg->elements + 1, tg->count - 1, f->kinds, f->kinds_count,
                               f->since > 0 ? (int64_t) f->since : 0, until, 0, window, c, &got);
        if (st != NG_OK) break;                          /* NG_E_UNKNOWN: letter dropped meanwhile */
        bool progressed = false;
        for (size_t i = 0; i < got && !done && st == NG_OK; i++) {
            if (have_cur && (c[i].ca > cur_ca || (c[i].ca == cur_ca && c[i].seq >= cur_seq))) continue;
            progressed = true;
            if (mode == SQ_MODE_ROWS && gn && c[i].ca != gca) {
                /* flush the previous created_at group, lowest id first */
                if (gn > 1) qsort(g, gn, sizeof(*g), grp_cmp);
                for (size_t z = 0; z < gn; z++) {
                    if (!done) {
                        if (sent >= limit) { *more = true; done = true; }
                        else { render_event(&g[z].ev, sender, sub); sent++; }
                    }
                    free(g[z].buf);
                }
                gn = 0;
                if (done) break;
            }
            sqlite3_stmt *rstmt = NULL;
            int rc = fetch_by_seq(sharded, nshards, &hint_shard, c[i].seq, &rstmt);
            if (rc == SQLITE_ROW) {
                event_t ev;
                memset(&ev, 0, sizeof ev);
                ngdb_row_event(rstmt, &ev);
                if (event_matches_filter(f, &ev, false, c[i].overflow ? f->tags_count : drive)) {
                    if (mode == SQ_MODE_ROWS) {
                        bool solo = gn == 0 && i + 1 < got && c[i + 1].ca != c[i].ca;
                        if (solo) {
                            if (sent >= limit) { *more = true; done = true; }
                            else { render_event(&ev, sender, sub); sent++; }
                        } else {
                            if (gn == gcap) {
                                size_t ncap = ng_grow_cap(gcap, gn + 1, 8);
                                owned_row_t *ng = (owned_row_t *) ng_realloc_array(g, ncap, sizeof(*g));
                                if (!ng) { st = NG_E_NOMEM; sqlite3_reset(rstmt); break; }
                                g = ng; gcap = ncap;
                            }
                            if (!own_event_copy(&ev, &g[gn])) { st = NG_E_NOMEM; sqlite3_reset(rstmt); break; }
                            gn++;
                            gca = c[i].ca;
                        }
                    } else {
                        n_match++;
                        const uint8_t *pk = (const uint8_t *) sqlite3_column_blob(rstmt, 1);
                        if (hll && pk && sqlite3_column_bytes(rstmt, 1) == 32) hll_add(hll, hll_offset, pk);
                    }
                }
                sqlite3_reset(rstmt);
            } else if (rc != SQLITE_DONE) {
                fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
                st = NG_E_IO;
            }
        }
        if (done || st != NG_OK || got < window) break;
        cur_ca = c[got - 1].ca; cur_seq = c[got - 1].seq; have_cur = true;
        if (!progressed || window < ((size_t) 1 << 16)) window *= 4;   /* a huge created_at tie: widen */
    }
    if (st == NG_OK && mode == SQ_MODE_ROWS && !done && gn) {
        if (gn > 1) qsort(g, gn, sizeof(*g), grp_cmp);
        for (size_t z = 0; z < gn; z++) {
            if (!done) {
                if (sent >= limit) { *more = true; done = true; }
                else { render_event(&g[z].ev, sender, sub); sent++; }
            }
            free(g[z].buf);
        }
        gn = 0;
    }
    for (size_t z = 0; z < gn; z++) free(g[z].buf);
    free(c);
    free(g);
    if (count) *count = n_match;
    return st;
}

/* DSHT ids fast path: resolve requested event ids -> owning shard via
 * storage/index.sqlite in a single read transaction and probe only that
 * shard's cached WHERE id = ?1 statement. Any id not yet present in
 * index.sqlite (100 ms poll lag) falls back to probing all resident shards
 * so read-after-write consistency is 100% preserved. */
static ng_status_t ids_dsht_filter(const filter_t *f, bool do_count, int limit,
                                   send_records_callback_t sender, const char *sub,
                                   bool *more, int *count) {
    int nshards = storage_dsht_shard_count();
    if (nshards < 1) return NG_E_IO;
    size_t n = f->ids_count;
    int fixed_shard = -1;
    if (f->authors_count == 1) {
        fixed_shard = storage_dsht_author_shard(f->authors[0]);
        if (fixed_shard < 0) return NG_OK;              /* invalid author hex -> 0 matches */
    }

    uint8_t s_authors[64][32], s_seen[64][32];
    bool s_found[64];
    uint8_t (*authors)[32] = n <= 64 ? s_authors : (uint8_t (*)[32]) malloc(n * 32);
    uint8_t (*seen)[32] = n <= 64 ? s_seen : (uint8_t (*)[32]) malloc(n * 32);
    bool *found = n <= 64 ? s_found : (bool *) malloc(n * sizeof(bool));
    owned_row_t *rows = do_count ? NULL : (owned_row_t *) malloc(n * sizeof(*rows));
    if (!authors || !seen || !found || (!do_count && !rows)) {
        if (authors != s_authors) free(authors);
        if (seen != s_seen) free(seen);
        if (found != s_found) free(found);
        free(rows);
        return NG_E_NOMEM;
    }

    if (fixed_shard < 0)
        storage_index_authors_batch((const char *const *) f->ids, n, authors, found);
    else
        memset(found, 0, n * sizeof(bool));

    size_t n_seen = 0, n_rows = 0;
    int matched = 0;
    ng_status_t st = NG_OK;
    /* Hold one read snapshot across all shard probes for this REQ instead of
     * acquiring/releasing the WAL read lock per probe. */
    bool sp = sqlite3_exec(ngdb_conn, "SAVEPOINT ng_ids", NULL, NULL, NULL) == SQLITE_OK;
    for (size_t i = 0; i < n && st == NG_OK; i++) {
        uint8_t idb[32];
        if (!f->ids[i] || strlen(f->ids[i]) != 64 || !hex_decode(f->ids[i], 32, idb)) continue;
        bool dup = false;
        for (size_t j = 0; j < n_seen; j++)
            if (memcmp(seen[j], idb, 32) == 0) { dup = true; break; }
        if (dup) continue;
        memcpy(seen[n_seen++], idb, 32);

        int target = fixed_shard >= 0 ? fixed_shard : (found[i] ? storage_dsht_pubkey_shard(authors[i]) : -1);
        int sh_lo = target >= 0 ? target : 0;
        int sh_hi = target >= 0 ? target + 1 : nshards;
        for (int sh = sh_lo; sh < sh_hi; sh++) {
            sqlite3_stmt *s = storage_dsht_read_id(sh);
            if (!s) { st = NG_E_IO; break; }
            sqlite3_bind_blob(s, 1, idb, 32, SQLITE_STATIC);
            int rc = sqlite3_step(s);
            if (rc == SQLITE_ROW) {
                event_t ev;
                memset(&ev, 0, sizeof ev);
                ngdb_row_event(s, &ev);
                if (event_matches_filter(f, &ev, false, f->tags_count)) {
                    if (do_count) matched++;
                    else if (!own_event_copy(&ev, &rows[n_rows])) st = NG_E_NOMEM;
                    else n_rows++;
                }
                sqlite3_reset(s);
                break;
            }
            sqlite3_reset(s);
            if (rc != SQLITE_DONE) {
                fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
                st = NG_E_IO;
                break;
            }
        }
    }
    if (sp) sqlite3_exec(ngdb_conn, "RELEASE ng_ids", NULL, NULL, NULL);

    if (st == NG_OK && !do_count && n_rows > 0) {
        if (n_rows > 1) qsort(rows, n_rows, sizeof(*rows), id_row_cmp);
        for (size_t i = 0; i < n_rows; i++) {
            if ((int) i >= limit) { *more = true; break; }
            render_event(&rows[i].ev, sender, sub);
        }
    }
    if (rows) {
        for (size_t i = 0; i < n_rows; i++) free(rows[i].buf);
        free(rows);
    }
    if (authors != s_authors) free(authors);
    if (seen != s_seen) free(seen);
    if (found != s_found) free(found);
    if (count) *count += matched;
    return st;
}

/* ------------------------------------------- engagement ranking ---- */
/* A filter whose search carries "rank:<name>" (NIP-50 extension; see
 * storage_rank.c): its rows come in the order of that policy's top-K view,
 * each candidate rechecked against the whole filter by seq (it still
 * exists, matches kinds / authors / tags / since / until), the search
 * terms checked on the row (the FTS join per candidate would re-run the
 * MATCH), and the limit applied after the ranking (NIP-50). */
static ng_status_t rank_filter(const filter_t *f, int policy, int limit,
                               send_records_callback_t sender, const char *sub, bool *more) {
    int64_t *seqs = (int64_t *) malloc((size_t) ngdb_rank_k() * sizeof(int64_t));
    if (!seqs) return NG_E_NOMEM;
    int n = ngdb_rank_view(policy, seqs);
    if (n < 0) { free(seqs); return NG_E_IO; }
    filter_t fb = *f;
    fb.search = NULL;
    sq_query_t q = {0};
    sq_set_seq_param(true);
    ng_status_t st = sq_build_mode(&q, &fb, SQ_MODE_ROWS, 1);
    sq_set_seq_param(false);
    if (st != NG_OK) { sq_free(&q); free(seqs); return st; }
    sqlite3_stmt *stmt = prepare_query(&q);
    if (!stmt) { free(seqs); return NG_E_IO; }
    bool terms = ng_search_has_terms(f->search);
    int sent = 0;
    for (int i = 0; i < n && st == NG_OK; i++) {
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64) seqs[i]);
        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            if (!terms || ng_search_match(f->search, sqlite3_column_int(stmt, 3),
                                          (const char *) sqlite3_column_text(stmt, 5),
                                          (size_t) sqlite3_column_bytes(stmt, 5))) {
                if (sent >= limit) { *more = true; sqlite3_reset(stmt); break; }
                render_row(stmt, sender, sub);
                sent++;
            }
        } else if (rc != SQLITE_DONE) {
            fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
            st = NG_E_IO;
        }
        sqlite3_reset(stmt);
    }
    sqlite3_finalize(stmt);
    free(seqs);
    return st;
}

/* ------------------------------------------- authors x kinds top-k --- */
/* A home feed (hundreds of authors, a few kinds, limit 500) matches every
 * stored event of those authors: SQLite reads them all through
 * pubkindtimeidx and sorts for the newest limit. Instead, find the
 * created_at T of the (limit+1)-th newest match with covering-index probes,
 * one per (author, kind) newest first, each bounded below by the running
 * heap minimum (most probes read 0-2 entries once the heap is full); then
 * run the same SQL with since = T. Every row of the full answer has
 * created_at >= T and the bounded query sees the same rows down to T, so
 * the result is identical; probe and query share one read snapshot. Only
 * for filters whose row set the probes describe exactly. */
#define TOPK_MAX_PROBES 50000

static void heap_sift_down(int64_t *h, size_t n, size_t i) {
    for (;;) {
        size_t l = 2 * i + 1, r = l + 1, m = i;
        if (l < n && h[l] < h[m]) m = l;
        if (r < n && h[r] < h[m]) m = r;
        if (m == i) return;
        int64_t t = h[i]; h[i] = h[m]; h[m] = t; i = m;
    }
}
static void heap_push(int64_t *h, size_t *n, int64_t v) {
    size_t i = (*n)++;
    h[i] = v;
    while (i > 0 && h[(i - 1) / 2] > h[i]) { int64_t t = h[i]; h[i] = h[(i - 1) / 2]; h[(i - 1) / 2] = t; i = (i - 1) / 2; }
}

typedef struct { int64_t ca; int64_t seq; uint8_t id[32]; } mcand_t;
typedef struct { uint8_t pk[32]; int kind; } mkey_t;

static int mcand_cmp(const void *a, const void *b) {
    const mcand_t *x = (const mcand_t *) a, *y = (const mcand_t *) b;
    if (x->ca != y->ca) return x->ca > y->ca ? -1 : 1;     /* newest first */
    return x->seq < y->seq ? -1 : x->seq > y->seq;
}
static int mcand_id_cmp(const void *a, const void *b) {
    const mcand_t *x = (const mcand_t *) a, *y = (const mcand_t *) b;
    int c = memcmp(x->id, y->id, 32);
    return c ? c : (x->seq < y->seq ? -1 : x->seq > y->seq);
}
static int pk_cmp(const void *a, const void *b) { return memcmp(a, b, 32); }
static int int_cmp(const void *a, const void *b) { int x = *(const int *) a, y = *(const int *) b; return (x > y) - (x < y); }

/* Sorted unique 32-byte authors (malformed hex matches nothing: skipped). */
static size_t unique_authors(const filter_t *f, uint8_t (*out)[32]) {
    size_t n = 0;
    for (size_t a = 0; a < f->authors_count; a++) {
        size_t bl = 0, hl = f->authors[a] ? strlen(f->authors[a]) : 0;
        if (hl == 64 && hex_to_bytes(f->authors[a], hl, out[n], 32, &bl) && bl == 32) n++;
    }
    if (n > 1) qsort(out, n, 32, pk_cmp);
    size_t u = 0;
    for (size_t i = 0; i < n; i++) if (!u || memcmp(out[u - 1], out[i], 32)) { if (u != i) memcpy(out[u], out[i], 32); u++; }
    return u;
}
static size_t unique_kinds(const filter_t *f, int *out) {
    for (size_t k = 0; k < f->kinds_count; k++) out[k] = f->kinds[k];
    if (f->kinds_count > 1) qsort(out, f->kinds_count, sizeof(int), int_cmp);
    size_t u = 0;
    for (size_t i = 0; i < f->kinds_count; i++) if (!u || out[u - 1] != out[i]) out[u++] = out[i];
    return u;
}

static bool topk_applies(const filter_t *f) {
    if (f->ids_count || f->tags_count || f->search || f->hide_gift_wraps || f->authors_count == 0) return false;
    size_t probes = f->authors_count * (f->kinds_count ? f->kinds_count : 1);
    return probes >= 2 && probes <= TOPK_MAX_PROBES;
}

/* *since_out = T (or the filter's since when fewer than need rows match). */
static ng_status_t topk_since(const filter_t *f, size_t need, time_t *since_out) {
    *since_out = f->since;
    const char *sql = f->kinds_count
        ? "SELECT created_at FROM event WHERE pubkey = ?1 AND kind = ?2 AND created_at >= ?3 AND created_at <= ?4"
          " ORDER BY created_at DESC LIMIT ?5"
        : "SELECT created_at FROM event WHERE pubkey = ?1 AND created_at >= ?3 AND created_at <= ?4"
          " ORDER BY created_at DESC LIMIT ?5";
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare(sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return NG_E_IO;
    }
    int64_t *h = (int64_t *) ng_malloc_array(need, sizeof(*h));
    if (!h) { sqlite3_finalize(st); return NG_E_NOMEM; }
    size_t n = 0;
    ng_status_t rs = NG_OK;
    sqlite3_bind_int64(st, 4, f->until > 0 ? (sqlite3_int64) f->until : INT64_MAX);
    sqlite3_bind_int64(st, 5, (sqlite3_int64) need);
    /* each (author, kind) once: a repeat would count its rows twice */
    uint8_t (*pks)[32] = (uint8_t (*)[32]) ng_malloc_array(f->authors_count, 32);
    int *kinds = (int *) ng_malloc_array(f->kinds_count ? f->kinds_count : 1, sizeof(int));
    if (!pks || !kinds) { free(pks); free(kinds); free(h); sqlite3_finalize(st); return NG_E_NOMEM; }
    size_t na = unique_authors(f, pks);
    size_t nk = f->kinds_count ? unique_kinds(f, kinds) : 1;
    for (size_t a = 0; a < na && rs == NG_OK; a++) {
        sqlite3_bind_blob(st, 1, pks[a], 32, SQLITE_STATIC);
        for (size_t k = 0; k < nk && rs == NG_OK; k++) {
            if (f->kinds_count) sqlite3_bind_int(st, 2, kinds[k]);
            sqlite3_bind_int64(st, 3, n == need ? h[0] : (f->since > 0 ? (sqlite3_int64) f->since : 0));
            int rc;
            while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
                int64_t ca = sqlite3_column_int64(st, 0);
                if (n < need) heap_push(h, &n, ca);
                else if (ca > h[0]) { h[0] = ca; heap_sift_down(h, n, 0); }
                else break;                              /* the rest are older */
            }
            if (rc != SQLITE_ROW && rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); rs = NG_E_IO; }
            sqlite3_reset(st);
        }
    }
    if (rs == NG_OK && n == need && (time_t) h[0] > f->since) *since_out = (time_t) h[0];
    sqlite3_reset(st);                                   /* before pks (bound STATIC) goes */
    free(pks); free(kinds);
    free(h);
    sqlite3_finalize(st);
    return rs;
}

/* ------------------------------------------- authors x kinds merge ---- */
/* strfry's DBScan shape (one newest-first cursor per (author, kind) key,
 * merged by created_at, limit pushed down) on cached statements: a filter
 * of only authors, kinds and since/until costs one covering index probe per
 * (author, kind) plus one row read per event sent, and compiles no SQL (the
 * 500-parameter IN statement cost more to prepare than to run).
 *
 * Exactness: every probe returns its key's rows with created_at >= the
 * current heap minimum (the need-th newest so far), newest first, up to
 * need rows; all of them are kept as candidates. T = the final minimum is
 * the need-th newest created_at overall, so every row of the answer has
 * created_at >= T and is a candidate, except rows tied at T beyond a probe's
 * LIMIT: those keys are re-read at exactly T. Candidates below T are
 * dropped, the rest sorted NIP-01 order (created_at DESC, id ASC: ids are
 * read only for created_at ties), deduplicated by seq. Duplicate authors or
 * kinds in the filter are removed first: counted twice they would raise T
 * and drop rows. Probe and rows share the REQ's read snapshot. */
static bool merge_applies(const filter_t *f) {
    return !scan_mode && f->kinds_count && topk_applies(f);
}

static bool mcand_push(mcand_t **c, size_t *n, size_t *cap, int64_t ca, int64_t seq) {
    if (*n == *cap) {
        size_t ncap = ng_grow_cap(*cap, *n + 1, 64);
        mcand_t *nc = (mcand_t *) ng_realloc_array(*c, ncap, sizeof(**c));
        if (!nc) return false;
        *c = nc; *cap = ncap;
    }
    (*c)[*n].ca = ca; (*c)[*n].seq = seq; (*n)++;
    return true;
}

/* Bind one (pubkey, kind) probe for created_at in [lo, hi], at most lim rows. */
static void probe_bind(sqlite3_stmt *st, const uint8_t pk[32], int kind, int64_t lo, int64_t hi, int64_t lim) {
    sqlite3_reset(st);
    sqlite3_bind_blob(st, 1, pk, 32, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, kind);
    sqlite3_bind_int64(st, 3, lo);
    sqlite3_bind_int64(st, 4, hi);
    sqlite3_bind_int64(st, 5, lim);
}

static ng_status_t merge_filter(const filter_t *f, int limit, send_records_callback_t sender,
                                const char *sub, bool *more) {
    const size_t need = (size_t) limit + 1;
    const int64_t since = f->since > 0 ? (int64_t) f->since : 0;
    const int64_t until = f->until > 0 ? (int64_t) f->until : INT64_MAX;
    uint8_t (*pks)[32] = (uint8_t (*)[32]) ng_malloc_array(f->authors_count ? f->authors_count : 1, 32);
    int *kinds = (int *) ng_malloc_array(f->kinds_count, sizeof(int));
    int64_t *h = (int64_t *) ng_malloc_array(need, sizeof(int64_t));
    mkey_t *trunc = NULL;                        /* keys whose probe hit its LIMIT */
    size_t tn = 0, tcap = 0;
    mcand_t *c = NULL;
    size_t cn = 0, ccap = 0, hn = 0;
    ng_status_t rs = NG_OK;
    if (!pks || !kinds || !h) { rs = NG_E_NOMEM; goto out; }
    size_t na = unique_authors(f, pks), nk = unique_kinds(f, kinds);
    sqlite3_stmt *pr = ngdb_ps(PS_Q_PROBE);
    if (!pr) { rs = NG_E_IO; goto out; }
    for (size_t a = 0; a < na && rs == NG_OK; a++) {
        for (size_t k = 0; k < nk && rs == NG_OK; k++) {
            probe_bind(pr, pks[a], kinds[k], hn == need ? h[0] : since, until, (int64_t) need);
            size_t got = 0;
            int rc;
            while ((rc = sqlite3_step(pr)) == SQLITE_ROW) {
                int64_t ca = sqlite3_column_int64(pr, 0);
                if (!mcand_push(&c, &cn, &ccap, ca, sqlite3_column_int64(pr, 1))) { rs = NG_E_NOMEM; break; }
                if (hn < need) heap_push(h, &hn, ca);
                else if (ca > h[0]) { h[0] = ca; heap_sift_down(h, hn, 0); }
                got++;
            }
            if (rs == NG_OK && rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); rs = NG_E_IO; }
            if (rs == NG_OK && got == need) {
                if (tn == tcap) {
                    size_t ncap = ng_grow_cap(tcap, tn + 1, 8);
                    mkey_t *nt = (mkey_t *) ng_realloc_array(trunc, ncap, sizeof(*trunc));
                    if (!nt) { rs = NG_E_NOMEM; break; }
                    trunc = nt; tcap = ncap;
                }
                memcpy(trunc[tn].pk, pks[a], 32); trunc[tn].kind = kinds[k]; tn++;
            }
            /* keep the candidate list near the answer size */
            if (rs == NG_OK && hn == need && cn > 4 * need) {
                size_t w = 0;
                for (size_t i = 0; i < cn; i++) if (c[i].ca >= h[0]) c[w++] = c[i];
                cn = w;
            }
        }
    }
    const int64_t T = hn == need ? h[0] : since;
    /* rows tied at T past a truncated probe's LIMIT */
    for (size_t t = 0; t < tn && rs == NG_OK && hn == need; t++) {
        probe_bind(pr, trunc[t].pk, trunc[t].kind, T, T, -1);
        int rc;
        while ((rc = sqlite3_step(pr)) == SQLITE_ROW)
            if (!mcand_push(&c, &cn, &ccap, sqlite3_column_int64(pr, 0), sqlite3_column_int64(pr, 1))) { rs = NG_E_NOMEM; break; }
        if (rs == NG_OK && rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); rs = NG_E_IO; }
    }
    sqlite3_reset(pr);
    if (rs != NG_OK) goto out;
    {
        size_t w = 0;
        for (size_t i = 0; i < cn; i++) if (c[i].ca >= T) c[w++] = c[i];
        cn = w;
    }
    if (cn > 1) qsort(c, cn, sizeof(*c), mcand_cmp);
    {
        size_t w = 0;                            /* drop repeats (same seq, adjacent) */
        for (size_t i = 0; i < cn; i++) if (!w || c[w - 1].seq != c[i].seq) c[w++] = c[i];
        cn = w;
    }
    /* created_at ties that reach the sent range: lowest id first */
    sqlite3_stmt *ids = NULL;
    for (size_t i = 0; i < cn && i < (size_t) limit && rs == NG_OK; ) {
        size_t j = i + 1;
        while (j < cn && c[j].ca == c[i].ca) j++;
        if (j - i > 1) {
            if (!ids && !(ids = ngdb_ps(PS_Q_ID))) { rs = NG_E_IO; break; }
            for (size_t z = i; z < j; z++) {
                sqlite3_reset(ids);
                sqlite3_bind_int64(ids, 1, c[z].seq);
                const void *b = sqlite3_step(ids) == SQLITE_ROW ? sqlite3_column_blob(ids, 0) : NULL;
                if (b && sqlite3_column_bytes(ids, 0) == 32) memcpy(c[z].id, b, 32);
                else memset(c[z].id, 0, 32);
            }
            sqlite3_reset(ids);
            qsort(c + i, j - i, sizeof(*c), mcand_id_cmp);
        }
        i = j;
    }
    if (rs != NG_OK) goto out;
    sqlite3_stmt *row = ngdb_ps(PS_Q_ROW);
    if (!row) { rs = NG_E_IO; goto out; }
    for (size_t i = 0; i < cn && i < (size_t) limit; i++) {
        sqlite3_reset(row);
        sqlite3_bind_int64(row, 1, c[i].seq);
        int rc = sqlite3_step(row);
        if (rc == SQLITE_ROW) render_row(row, sender, sub);
        else if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); rs = NG_E_IO; break; }
    }
    sqlite3_reset(row);
    if (cn > (size_t) limit) *more = true;
out:
    free(pks); free(kinds); free(h); free(trunc); free(c);
    return rs;
}

/* Whether any stored event overflowed tag_index_max_per_event (see
 * sq_set_overflow); probed once per query call that has tag conditions. */
static bool tag_overflow_present(void) {
    if (ngdb_tag_memory()) return false;                  /* no tag tables */
    sqlite3_stmt *st = NULL;
    bool yes = false;
    if (ngdb_prepare("SELECT 1 FROM tag_overflow LIMIT 1", -1, &st, NULL) == SQLITE_OK)
        yes = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return yes;
}

/* ---------------------------------------------- projection fast paths --- */
/* NIP-45 follower counts. {"kinds":[3],"#p":[<pk>]} counts the latest
 * contact list (kind 3 is replaceable: only the newest per author is
 * stored) of every author who follows pk - exactly the follow_edge rows
 * with followed = pk (one per follower: a list naming pk twice is still
 * one event). So COUNT reads one covering index range instead of
 * re-reading every candidate event by seq; the HLL variant reads the
 * follower pubkeys from the same range. Nothing is allocated per request
 * (cached prepared statements, stack buffers). Used only when it gives the
 * NIP-01 answer: projections on, no other condition in the filter (ids,
 * authors, since, until, search, another tag), one lowercase 64-hex value
 * (tag values match exactly, and follow_edge only keeps such pubkeys), no
 * stored list can exceed the follow_edge cap (max_event_tags <=
 * PJ_MAX_FOLLOWS), and no change the projector has not applied yet can
 * touch follow_edge: the queued outbox rows (at most PJ_FRESH_MAX of them,
 * else a rebuild or a long backlog is running) include no kind 3 and no
 * deletion. So a client that publishes a contact list and counts right
 * after gets the same answer as from the event table (read-your-writes);
 * while such a change waits (normally < 250 ms) the generic path answers.
 * Expired (NIP-40) and deleted events count exactly as on the generic
 * path: until their row is gone. */
static bool followers_target(const filter_t *f, uint8_t pk[32]) {
    if (ng_atomic_load(&ngdb_proj_mode) < NG_PROJ_FULL || f->ids_count || f->authors_count || f->search || f->since > 0 || f->until > 0 ||
        f->kinds_count != 1 || f->kinds[0] != 3 || f->tags_count != 1) return false;
    const tag_t *t = &f->tags[0];
    if (t->count != 2 || !t->elements[0] || strcmp(t->elements[0], "p") != 0 || !t->elements[1] ||
        strlen(t->elements[1]) != 64 || (size_t) ng_lim()->max_event_tags > PJ_MAX_FOLLOWS ||
        !hex_decode(t->elements[1], 32, pk)) return false;
    sqlite3_stmt *ck = ngdb_ps(PS_PJ_CKPT_GET);
    if (!ck) return false;
    int64_t applied = sqlite3_step(ck) == SQLITE_ROW ? sqlite3_column_int64(ck, 0) : -1;
    sqlite3_reset(ck);
    sqlite3_stmt *mx = ngdb_ps(PS_PJ_OUTBOX_MAX);
    if (!mx || applied < 0) return false;
    int64_t top = sqlite3_step(mx) == SQLITE_ROW ? sqlite3_column_int64(mx, 0) : 0;
    sqlite3_reset(mx);
    if (top <= applied) return true;
    if (top - applied > PJ_FRESH_MAX) return false;
    sqlite3_stmt *pd = ngdb_ps(PS_PJ_PENDING3);
    if (!pd) return false;
    sqlite3_bind_int64(pd, 1, applied);
    bool pending = sqlite3_step(pd) != SQLITE_ROW || sqlite3_column_int(pd, 0) != 0;
    sqlite3_reset(pd);
    return !pending;
}

static ng_atomic_ullong fast_reads;
unsigned long long storage_projection_fast_reads(void) { return ng_atomic_load(&fast_reads); }

/* count / hll (NULL: count only) of pk's followers. */
static ng_status_t count_followers(const uint8_t pk[32], int *out, uint8_t *hll, int offset) {
    ng_atomic_fetch_add(&fast_reads, 1);
    sqlite3_stmt *st = ngdb_ps(hll ? PS_PJ_FOLLOWERS : PS_PJ_FOLLOWERS_N);
    if (!st) return NG_E_IO;
    sqlite3_bind_blob(st, 1, pk, 32, SQLITE_STATIC);
    int rc, n = 0;
    if (!hll) {
        rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) { n = sqlite3_column_int(st, 0); rc = SQLITE_DONE; }
    } else {
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            const uint8_t *f = (const uint8_t *) sqlite3_column_blob(st, 0);
            if (!f || sqlite3_column_bytes(st, 0) != 32) continue;
            n++;
            hll_add(hll, offset, f);
        }
    }
    sqlite3_reset(st);
    if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); return NG_E_IO; }
    *out = n;
    return NG_OK;
}

/* send_records - Query and stream events matching filters (NIP-01, NIP-45)
 *
 * Filters are OR'd: each compiles (storage_query) to one statement with its
 * criteria AND'd, ORDER BY created_at DESC LIMIT min(limit, 500). Rows are
 * passed to sender as ["EVENT", sub, {...}]; with do_count the per-filter
 * COUNT(id) results are summed into *out_count instead.
 *
 * Returns false (after streaming any earlier filters' rows) when the REQ
 * exceeds the complexity policy, a filter cannot be compiled (size caps,
 * OOM) or SQLite fails; details go to stderr.
 */
ng_status_t ngdb_send_records(send_records_callback_t sender, const char *sub,
                              const filter_t *filters, size_t filters_count,
                              bool do_count, int *out_count, bool *out_more) {
    if (!ngdb_conn || !sender) return NG_E_INVALID;
    bool more = false;
    if (out_more) *out_more = false;
    if (do_count && out_count) *out_count = 0;
    const size_t max_items = (size_t) ng_lim()->max_filter_items;
    if (filters_count > (size_t) ng_lim()->max_filters) return NG_E_TOOBIG;
    size_t total_authors = 0;
    for (size_t f = 0; f < filters_count; f++) total_authors += filters[f].authors_count;
    if (total_authors > (size_t) ng_lim()->max_req_authors) return NG_E_TOOBIG;

    bool any_tags = false;
    for (size_t f = 0; f < filters_count; f++) any_tags |= filters[f].tags_count > 0;
    sq_set_overflow(any_tags && tag_overflow_present());

    int total_count = 0;
    for (size_t f = 0; f < filters_count; f++) {
        const filter_t *filter = &filters[f];
        if (filter->ids_count > max_items || filter->authors_count > max_items ||
            filter->kinds_count > max_items || filter->tags_count > max_items) return NG_E_TOOBIG;
        /* NIP-01: limit:0 asks for no stored events (live events only);
         * COUNT ignores limit. */
        if (!do_count && filter->limit_set && filter->limit == 0) continue;
        uint8_t fpk[32];
        if (do_count && followers_target(filter, fpk)) {
            int n = 0;
            ng_status_t fs = count_followers(fpk, &n, NULL, 0);
            if (fs != NG_OK) return fs;
            total_count += n;
            continue;
        }
        const ng_limits_t *lim = ng_lim();
        int limit = !filter->limit_set ? lim->default_limit
                  : filter->limit < lim->max_limit ? filter->limit : lim->max_limit;
        if (scan_mode) limit = scan_limit;

        char rname[32];
        int policy = !do_count && filter->search && ng_search_ext(filter->search, "rank", rname, sizeof rname)
                   ? ngdb_rank_policy(rname) : -1;
        if (policy >= 0) {
            ng_status_t rs = rank_filter(filter, policy, limit, sender, sub, &more);
            if (rs != NG_OK) return rs;
            continue;
        }
        size_t drive = mem_drive(filter);
        if (drive < filter->tags_count) {
            int n = 0;
            ng_status_t ms = mem_filter(filter, drive, do_count ? SQ_MODE_COUNT : SQ_MODE_ROWS, limit,
                                        sender, sub, &more, &n, NULL, 0);
            if (ms == NG_OK) { total_count += n; continue; }
            if (ms != NG_E_UNKNOWN) return ms;
            /* the letter was dropped by the memory cap meanwhile: SQL path */
        }
        if (!do_count && merge_applies(filter)) {
            bool sp = sqlite3_exec(ngdb_conn, "SAVEPOINT ng_merge", NULL, NULL, NULL) == SQLITE_OK;
            ng_status_t ms = merge_filter(filter, limit, sender, sub, &more);
            if (sp) sqlite3_exec(ngdb_conn, "RELEASE ng_merge", NULL, NULL, NULL);
            if (ms != NG_OK) return ms;
            continue;
        }
        /* authors without kinds (or scan mode): bound by the top-k threshold inside one read snapshot */
        filter_t bounded;
        bool topk = !do_count && topk_applies(filter);
        if (topk) {
            if (sqlite3_exec(ngdb_conn, "SAVEPOINT ng_topk", NULL, NULL, NULL) != SQLITE_OK) topk = false;
            else {
                bounded = *filter;
                ng_status_t ts = topk_since(filter, (size_t) limit + 1, &bounded.since);
                if (ts != NG_OK) { sqlite3_exec(ngdb_conn, "RELEASE ng_topk", NULL, NULL, NULL); return ts; }
                filter = &bounded;
            }
        }
        bool sharded = storage_dsht_sharded();
        if (sharded && filter->ids_count > 0 && !filter->search && !filter->tags_count) {
            ng_status_t is = ids_dsht_filter(filter, do_count, limit, sender, sub, &more, &total_count);
            if (topk) sqlite3_exec(ngdb_conn, "RELEASE ng_topk", NULL, NULL, NULL);
            if (is != NG_OK) return is;
            continue;
        }
        char shard_tbl[24];
        const char *direct_tbl = (sharded && filter->authors_count == 1 && !filter->ids_count && !filter->tags_count)
                               ? storage_dsht_author_table(filter->authors[0], shard_tbl) : NULL;
        sq_set_sharded_view(sharded);
        sq_set_event_table(direct_tbl);
        sq_query_t q = {0};
        ng_status_t st = sq_build(&q, filter, do_count, limit + 1);
        sq_set_event_table(NULL);
        sq_set_sharded_view(false);
        if (st != NG_OK) {
            sq_free(&q);
            if (topk) sqlite3_exec(ngdb_conn, "RELEASE ng_topk", NULL, NULL, NULL);
            return st;                                  /* TOOBIG: over SQ_MAX_* */
        }
        sqlite3_stmt *stmt = prepare_query(&q);
        if (!stmt) {
            if (topk) sqlite3_exec(ngdb_conn, "RELEASE ng_topk", NULL, NULL, NULL);
            return NG_E_IO;
        }

        bool ok;
        if (do_count) {
            int rc = sqlite3_step(stmt);
            ok = rc == SQLITE_ROW;
            if (ok) total_count += sqlite3_column_int(stmt, 0);
            else fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        } else {
            ok = stream_rows(stmt, sender, sub, limit, &more);
        }
        sqlite3_finalize(stmt);
        if (topk) sqlite3_exec(ngdb_conn, "RELEASE ng_topk", NULL, NULL, NULL);
        if (!ok) return NG_E_IO;
    }
    if (do_count && out_count) *out_count = total_count;
    if (out_more) *out_more = more;
    return NG_OK;
}

/* One read snapshot for a whole REQ (all its filters see the same database
 * state) and the highest seq in it, for the exactly-once history/live
 * handoff. Nested use is refused (false: the caller runs unsnapshotted). */
static NG_THREAD_LOCAL bool rsnap_open;
bool ngdb_read_begin(int64_t *seq) {
    *seq = 0;
    if (!ngdb_conn || rsnap_open || !sqlite3_get_autocommit(ngdb_conn) || !storage_dsht_refresh()) return false;
    if (sqlite3_exec(ngdb_conn, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) return false;
    bool got;
    if (storage_dsht_sharded()) {
        got = storage_dsht_max_seq(seq);
    } else {
        sqlite3_stmt *st = NULL;
        int rc = ngdb_prepare("SELECT max(seq) FROM event", -1, &st, NULL);
        if (rc == SQLITE_OK) {
            rc = sqlite3_step(st);               /* the snapshot starts here */
            if (rc == SQLITE_ROW) *seq = (int64_t) sqlite3_column_int64(st, 0);
        }
        sqlite3_finalize(st);
        got = rc == SQLITE_ROW || rc == SQLITE_DONE;
    }
    if (!got) {
        sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
        return false;
    }
    rsnap_open = true;
    return true;
}

void ngdb_read_end(void) {
    if (!rsnap_open) return;
    rsnap_open = false;
    sqlite3_exec(ngdb_conn, "COMMIT", NULL, NULL, NULL);
}

/* NIP-77 snapshot: every stored event matching one filter (no search),
 * newest first, passed to sender with json "" (not rendered). At most
 * cap rows (or the filter's own smaller limit); *over = more matched.
 * One statement: its read snapshot ends when the scan returns. */
ng_status_t ngdb_scan_records(const filter_t *filter, size_t cap, send_records_callback_t sender, bool *over) {
    if (!filter || !sender || !over || cap == 0 || cap > (size_t) INT32_MAX - 1 || filter->search) return NG_E_INVALID;
    *over = false;
    scan_mode = true;
    scan_limit = filter->limit_set && filter->limit >= 0 && (size_t) filter->limit < cap ? filter->limit : (int) cap;
    bool more = false;
    ng_status_t st = ngdb_send_records(sender, "", filter, 1, false, NULL, &more);
    scan_mode = false;
    *over = more && !(filter->limit_set && filter->limit >= 0 && (size_t) filter->limit < cap);
    return st;
}

/* Mirroring (core/acquire.c push): the events after a seq cursor, in seq
 * (commit) order, rendered ["EVENT",<event>]; with relay_id, whether that
 * relay supplied the event (provenance, so a pull peer is not sent its own
 * events back). One statement on the rowid range. */
int ngdb_scan_seq(int64_t after, int max, int64_t relay_id, storage_seq_cb cb, void *arg) {
    if (!ngdb_conn || !cb || max <= 0) return -1;
    sqlite3_stmt *st = NULL;
    const char *sql = relay_id > 0
        ? "SELECT " NGDB_EVENT_COLUMNS ", seq, EXISTS (SELECT 1 FROM event_source s WHERE s.event_id = e.id AND s.relay_id = ?3)"
          " FROM event e WHERE seq > ?1 ORDER BY seq LIMIT ?2"
        : "SELECT " NGDB_EVENT_COLUMNS ", seq, 0 FROM event e WHERE seq > ?1 ORDER BY seq LIMIT ?2";
    if (ngdb_prepare(sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return -1;
    }
    sqlite3_bind_int64(st, 1, (sqlite3_int64) after);
    sqlite3_bind_int(st, 2, max);
    if (relay_id > 0) sqlite3_bind_int64(st, 3, (sqlite3_int64) relay_id);
    int rc, n = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        event_t ev;
        memset(&ev, 0, sizeof ev);
        ngdb_row_event(st, &ev);
        n++;
        if (!cb((int64_t) sqlite3_column_int64(st, 7), &ev, sqlite3_column_int(st, 8) != 0, arg)) { rc = SQLITE_DONE; break; }
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); return -1; }
    return n;
}

/* NIP-45 HyperLogLog over the pubkeys of the events one filter counts:
 * register = pubkey[offset], value = leading zero bits from byte
 * offset + 1 on, plus one; each register keeps its maximum. */
ng_status_t ngdb_count_hll(const filter_t *filter, int offset, int *out_count, uint8_t hll[256]) {
    if (!ngdb_conn || !filter || offset < 0 || offset > 30 || !out_count || !hll) return NG_E_INVALID;
    const size_t max_items = (size_t) ng_lim()->max_filter_items;
    if (filter->ids_count > max_items || filter->authors_count > max_items ||
        filter->kinds_count > max_items || filter->tags_count > max_items) return NG_E_TOOBIG;
    memset(hll, 0, 256);
    *out_count = 0;
    uint8_t fpk[32];
    if (followers_target(filter, fpk)) return count_followers(fpk, out_count, hll, offset);
    sq_set_overflow(filter->tags_count > 0 && tag_overflow_present());
    size_t drive = mem_drive(filter);
    if (drive < filter->tags_count) {
        int n = 0;
        ng_status_t ms = mem_filter(filter, drive, SQ_MODE_PUBKEYS, 0, NULL, NULL, NULL, &n, hll, offset);
        if (ms == NG_OK) { *out_count = n; return NG_OK; }
        if (ms != NG_E_UNKNOWN) return ms;
        memset(hll, 0, 256);
    }
    sq_query_t q = {0};
    ng_status_t st = sq_build_mode(&q, filter, SQ_MODE_PUBKEYS, 0);
    if (st != NG_OK) { sq_free(&q); return st; }
    sqlite3_stmt *stmt = prepare_query(&q);
    if (!stmt) return NG_E_IO;
    int rc, n = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const uint8_t *pk = (const uint8_t *) sqlite3_column_blob(stmt, 1);
        if (!pk || sqlite3_column_bytes(stmt, 1) != 32) continue;
        n++;
        hll_add(hll, offset, pk);
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) { fprintf(stderr, "SQL error: %s\n", sqlite3_errmsg(ngdb_conn)); return NG_E_IO; }
    *out_count = n;
    return NG_OK;
}

/* An event id starting with the 4 bytes of hex8 exists: one index seek on
 * the id range [prefix, prefix + 1). */
bool ngdb_has_id_prefix(const char *hex8) {
    if (!ngdb_conn || !hex8 || strlen(hex8) != 8) return false;
    unsigned char lo[4], hi[4];
    if (!hex_decode(hex8, 4, lo)) return false;
    memcpy(hi, lo, 4);
    int i = 3;
    while (i >= 0 && hi[i] == 0xff) hi[i--] = 0;
    bool top = i < 0;                                  /* ffffffff: no upper bound */
    if (!top) hi[i]++;
    sqlite3_stmt *st = NULL;
    const char *sql = top ? "SELECT 1 FROM event WHERE id >= ? LIMIT 1"
                          : "SELECT 1 FROM event WHERE id >= ? AND id < ? LIMIT 1";
    if (ngdb_prepare(sql, -1, &st, NULL) != SQLITE_OK) return false;
    sqlite3_bind_blob(st, 1, lo, 4, SQLITE_TRANSIENT);
    if (!top) sqlite3_bind_blob(st, 2, hi, 4, SQLITE_TRANSIENT);
    bool found = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return found;
}
