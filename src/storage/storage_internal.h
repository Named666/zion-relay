/* storage_internal.h - shared by the SQLite storage backend modules only
 * (not a public API; the relay sees storage_context_t from storage.h).
 *
 *   storage_sqlite.c  lifecycle: open/close, schema, pragmas, per-thread
 *                     connections, prepared statements, batch transactions,
 *                     WAL checkpoint, storage_context_t wiring
 *   storage_write.c   write path (the single writer thread): insert,
 *                     tombstones, replaceable admission, NIP-09/62 deletes,
 *                     NIP-40 purge
 *   storage_query.c   query planner/builder: filter -> SQL + params (pure)
 *   storage_read.c    read path (worker threads): get_event_by_id,
 *                     send_records
 *
 * Every function acts on the calling thread's connection (ngdb_conn).
 */
#ifndef STORAGE_INTERNAL_H_
#define STORAGE_INTERNAL_H_

#include <sqlite3.h>
#include "platform/ng_alloc.h"
#include "platform/ng_atomic.h"
#include "platform/ng_platform.h"
#include "storage.h"

/* This thread's SQLite connection (NULL until init / thread_open). */
extern NG_THREAD_LOCAL sqlite3 *ngdb_conn;
int ngdb_prepare(const char *sql, int length, sqlite3_stmt **statement, const char **tail);
bool ngdb_shard_index_start(void);
void ngdb_shard_row_deleted(sqlite3_int64 seq, int kind);
void storage_set_replica_writer(bool on);
void storage_replica_checkpoint(void);
bool storage_savepoint_begin(void);
void storage_savepoint_end(bool rollback);

/* Per-connection prepared statements for the hot write path, reused across
 * events (reset instead of prepare/finalize per insert). */
enum { PS_INSERT, PS_TOMB_CHECK, PS_TOMB_ADD, PS_REPL_SEL, PS_DEL_ID, PS_TAG_INSERT, PS_TAG_INSERT_CHUNK, PS_VANISH_CHECK, PS_FTS_FEED, PS_FTS_HI, PS_FTS_DONE_GET, PS_FTS_DONE_SET, PS_TAG_OVERFLOW, PS_ADDR_DEL_SEL,
       PS_RELAY_ENSURE, PS_SRC_OBSERVE, PS_CURSOR_GET, PS_CURSOR_PUT, PS_RELAY_STATUS, PS_MARK_GET, PS_MARK_PUT, PS_MARK_BACK, PS_MARK_GAP, PS_MARK_GAP_DONE, PS_RELAY_RTT, PS_RELAY_KEY,
       PS_PJ_OUTBOX_SEL, PS_PJ_EVENT, PS_PJ_FOLLOW_CLEAR, PS_PJ_FOLLOW_ADD, PS_PJ_AR_CLEAR, PS_PJ_AR_ADD, PS_PJ_REF_ADD,
       PS_PJ_DEL_FOLLOW, PS_PJ_DEL_AR, PS_PJ_DEL_REF, PS_PJ_TRIM, PS_PJ_CKPT_GET, PS_PJ_CKPT_PUT, PS_PJ_OBS_AR,
       PS_PJ_OUTBOX_MAX, PS_PJ_PENDING3, PS_PJ_FOLLOWERS_N, PS_PJ_FOLLOWERS, PS_EXPIRY_PUT, PS_EXPIRY_DUE,
       PS_Q_PROBE, PS_Q_ROW, PS_Q_ID, PS_COUNT };
/* NIP-40 expiry index: (seq, earliest valid expiration) of every stored
 * event that has one. Filled by the insert path (event_expiration, C) and,
 * for a database from before the index, once by this statement (the same
 * rule in SQL: a string of 1..18 digits; tests/test_nip40.c compares the
 * two). Rows go with their event (trigger). The sweep reads it by time. */
/* The bulk NIP-50 feed: rows of one batch from seq ?1 on. "+kind" keeps the
 * planner on the rowid range: with a plain "kind IN (...)" it picks
 * kindtimeidx and walks every stored event of the text kinds per commit
 * (measured: live p50 3 -> 6.5 ms on the realistic bench). Tested by EXPLAIN
 * in test_storage_query. */
#define NGDB_FTS_FEED_SQL "INSERT INTO event_fts (rowid, content) SELECT seq, content FROM event" \
                          " WHERE seq > ?1 AND seq <= ?2 AND content != '' AND " NG_SEARCH_KIND_SQL("+kind")
#define NGDB_EXPIRY_FILL_SQL \
    "INSERT OR REPLACE INTO event_expiry (seq, at)" \
    " SELECT e.seq, MIN(CAST(json_extract(j.value, '$[1]') AS INTEGER)) FROM event e," \
    " json_each(CASE WHEN json_valid(e.tags) THEN e.tags ELSE '[]' END) AS j" \
    " WHERE (e.tags LIKE '%\"expiration\"%' OR instr(e.tags, '\\') > 0) AND json_type(j.value, '$[0]') = 'text'" \
    " AND json_extract(j.value, '$[0]') = 'expiration' AND json_type(j.value, '$[1]') = 'text'" \
    " AND length(json_extract(j.value, '$[1]')) BETWEEN 1 AND 18" \
    " AND json_extract(j.value, '$[1]') NOT GLOB '*[^0-9]*' GROUP BY e.seq"

/* Tag index rows per multi-row INSERT step (PS_TAG_INSERT_CHUNK). */
#define TAG_CHUNK 4

/* Raw event columns (binary id/pubkey/sig) in the order ngdb_row_event
 * reads them; hex encoding happens in C, not in per-row SQL functions. */
#define NGDB_EVENT_COLUMNS "id, pubkey, created_at, kind, tags, content, sig"
/* Fill ev from a row of NGDB_EVENT_COLUMNS starting at column 0. tags_json
 * and content borrow the row (valid until the next step/reset). */
void ngdb_row_event(sqlite3_stmt *stmt, event_t *ev);

/* Bind hex (id, pubkey, sig) as its bytes, decoded into buf (cap bytes) and
 * bound SQLITE_STATIC: buf must outlive the step and reset. Malformed or
 * too-long hex binds NULL, as unhex() returning NULL did. */
/* Acquisition metadata (storage_acquire.c; writer thread only). */
bool ngdb_read_begin(int64_t *seq);
void ngdb_read_end(void);
int64_t ngdb_put_seq(int64_t v);
ng_status_t ngdb_relay_source_ensure(const char *url, int64_t now, int64_t *relay_id);
ng_status_t ngdb_source_observe(const char *event_id, int64_t relay_id, int64_t now);
ng_status_t ngdb_cursor_get(int64_t relay_id, const char *stream_id, storage_cursor_t *out);
ng_status_t ngdb_cursor_put(int64_t relay_id, const char *stream_id, const storage_cursor_t *c);
ng_status_t ngdb_relay_status(int64_t relay_id, int64_t now, bool connected, const char *error);
ng_status_t ngdb_marks_get(int64_t relay_id, const uint8_t *pks, int n, storage_mark_t *out);
ng_status_t ngdb_marks_put(int64_t relay_id, const uint8_t *pks, int n, int64_t t);
ng_status_t ngdb_marks_back(int64_t relay_id, const uint8_t *pks, int n, int64_t t0, int64_t lo);
ng_status_t ngdb_marks_gap(int64_t relay_id, const uint8_t *pks, int n, int64_t ghi, int64_t glo);
ng_status_t ngdb_marks_gap_done(int64_t relay_id, const uint8_t *pks, int n, int64_t t);
ng_status_t ngdb_relay_rtt(int64_t relay_id, int64_t now, int rtt_ms);
ng_status_t ngdb_relay_key(int64_t relay_id, const uint8_t *key);
int ngdb_ring_members(int64_t now, int64_t stale_s, int max, storage_ring_member_t *out);
int ngdb_probe_candidates(int64_t now, int64_t measured_before, int max, int64_t *ids, char (*urls)[256]);
/* Create / check the acquisition tables (storage_sqlite.c init). */
bool ngdb_acq_schema(void);
/* Social projections (storage_project.c): tables always; change-capture
 * triggers only when enabled (rebuilding when they were absent). */
bool ngdb_proj_schema(int mode);
extern ng_atomic_int ngdb_proj_mode;
#define PJ_MAX_FOLLOWS 20000            /* p tags taken from one kind-3 (follow_edge) */
#define PJ_FRESH_MAX   4096             /* outbox rows a projection read checks for pending changes (else: the generic path) */
int ngdb_project_step(int max, int64_t *applied_seq);
ng_status_t ngdb_observed_author(const uint8_t eid[32], int64_t relay_id, int64_t now);
ng_status_t ngdb_interest(const char *roots_csv, bool expand, int max_authors, const int64_t *relay_ids, int n_rel, int n_all,
                          storage_place_fn place, void *place_arg, char **lists, int *counts);
int ngdb_hinted(const char *roots_csv, bool expand, int max_authors, int64_t now, const int64_t *exclude, int n_ex,
                int max, int64_t *ids, char (*urls)[256], int *authors);

/* Engagement top-K views (storage_rank.c): the policy index of a
 * "rank:<name>" value (-1: unknown or projections off); the view's seqs,
 * best first, into out[ngdb_rank_k()] (count, -1 on error). */
int ngdb_rank_policy(const char *name);
int ngdb_rank_view(int policy, int64_t *out);
int ngdb_rank_k(void);

void ngdb_bind_hex(sqlite3_stmt *stmt, int idx, const char *hex, uint8_t *buf, size_t cap);

/* The statement, reset and with bindings cleared; NULL on prepare error. */
sqlite3_stmt *ngdb_ps(int which);

/* storage_write.c */
storage_put_t ngdb_insert_event(const event_t *ev);
bool ngdb_insert_record(const event_t *ev);
bool ngdb_add_tombstone(const char *id, const char *pubkey);
storage_admit_t ngdb_replaceable_admit(const event_t *ev, const char *dtag);
bool ngdb_delete_record_by_id_and_pubkey(const char *id, const char *pubkey, size_t *deleted);
bool ngdb_delete_record_by_kind_and_pubkey(int kind, const char *pubkey, time_t created_at,
                                           size_t *deleted);
bool ngdb_delete_record_by_kind_and_pubkey_and_dtag(int kind, const char *pubkey, const tag_t *tag,
                                                    time_t created_at, size_t *deleted);
bool ngdb_delete_record_by_id_and_kind_and_ptag(const char *id, int kind, const tag_t *tag,
                                                size_t *deleted);
bool ngdb_delete_all_events_by_pubkey(const char *pubkey, time_t created_at, int exclude_kind,
                                      size_t *deleted);
bool ngdb_vanish(const char *pubkey, time_t until, void (*forget)(const char *hex_id),
                 size_t *deleted);
bool ngdb_delete_by_id(const char *id, size_t *deleted);
bool ngdb_delete_by_tag(char name, const char *value, void (*forget)(const char *hex_id), size_t *deleted);
bool ngdb_has_id_prefix(const char *hex8);
bool ngdb_mgmt_apply(const storage_mgmt_op_t *ops, size_t n);
bool ngdb_mgmt_scan(void (*cb)(const char *list, const char *key, const char *value, void *arg), void *arg);
bool ngdb_savepoint(const char *name, int op);
bool ngdb_scan_reports(size_t max_reports, void (*cb)(const char *id, const char *type, void *arg), void *arg);
bool ngdb_scan_kinds(const int *kinds, size_t n, void (*cb)(const event_t *ev, void *arg), void *arg);
bool ngdb_purge_expired(time_t now, size_t *deleted);
/* Free the writer thread's tag-index scratch (thread close). */
void ngdb_write_scratch_free(void);
/* NIP-50: rows are fed to event_fts in bulk (see storage_write.c). */
bool ngdb_search_enabled(void);
/* tag_index_max_per_event: indexed tag rows per event; an event with more
 * gets a tag_overflow row and its extra tags are found by the JSON fallback. */
int ngdb_tag_cap(void);
/* NIP-50 index after OK (storage_write.c): rows waiting (seq units); feed
 * the next step of them in the open transaction (more when over lag_max
 * waiting); forget the cached mark after a rollback. */
bool ngdb_fts_backlog(sqlite3_int64 *backlog);
bool ngdb_fts_step(sqlite3_int64 step, sqlite3_int64 lag_max, bool keep_up);
void ngdb_fts_reset(void);
/* tag_index = memory (storage_sqlite.c): the database runs memidx; the
 * next event seq; a just-inserted seq (rollback bookkeeping); apply the
 * deletes of a committed autocommit statement to the index. */
bool ngdb_tag_memory(void);
void ngdb_gen_touch(int kind);   /* change generations: mark an inserted event's kind (writer) */
uint64_t ngdb_seq_take(void);
uint64_t ngdb_seq_peek(void);
void ngdb_mem_inserted(uint64_t seq);
void ngdb_mem_settle(void);
size_t ngdb_mem_stage_mark(void);
void ngdb_mem_stage_rewind(size_t mark);
void ngdb_mem_stage_keys(const void *k, size_t n, bool overflow, uint64_t seq, uint32_t created_at, int kind);
void ngdb_mem_flush_staged(void);
/* Mirroring seq tracking (storage_write.c): the newest seq at open; after
 * a COMMIT / ROLLBACK of the writer's transaction. */
void ngdb_seq_init(int64_t max_seq);
void ngdb_seq_commit(void);
void ngdb_seq_rollback(void);

/* storage_read.c */
event_t *ngdb_get_event_by_id(const char *id);
ng_status_t ngdb_send_records(send_records_callback_t sender, const char *sub,
                       const filter_t *filters, size_t filters_count,
                       bool do_count, int *out_count, bool *out_more);
ng_status_t ngdb_scan_records(const filter_t *filter, size_t cap, send_records_callback_t sender, bool *over);
int ngdb_scan_seq(int64_t after, int max, int64_t relay_id, storage_seq_cb cb, void *arg);
ng_status_t ngdb_count_hll(const filter_t *filter, int offset, int *out_count, uint8_t hll[256]);

#endif /* STORAGE_INTERNAL_H_ */
