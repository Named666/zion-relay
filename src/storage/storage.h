#ifndef STORAGE_H_
#define STORAGE_H_

#include <stdio.h>
#include "zionrelay.h"
#include "ng_status.h"
#include <stdbool.h>
#include <stdint.h>

/* ============================================================================
 * STORAGE.H - Event Storage Backend Interface
 * 
 * Defines the abstract storage interface that can be implemented by
 * different backends (SQLite3, PostgreSQL, etc.). Events are stored
 * persistently and queried via filters.
 * 
 * Threading contract (SQLite backend):
 *   - Connections are per thread (thread-local). A thread calls
 *     thread_open(readonly) once before any other operation and
 *     thread_close() before it exits. Calls on a thread without its own
 *     connection fail (false / NULL / -1).
 *   - Exactly ONE thread (the writer) opens read-write and is the only
 *     caller of the write functions and begin/commit/rollback_batch.
 *     Workers open read-only WAL connections for queries; the checkpointer
 *     opens its own and only calls checkpoint().
 *   - init/deinit and storage_set_sync_full run single-threaded at
 *     startup/shutdown.
 * Ownership: records handed to callbacks are borrowed for the duration of
 * the callback; functions returning allocated objects say so below.
 * Errors: bool false / NULL / negative int; details go to stderr.
 * ============================================================================ */

/* ============================================================================
 * Result and Callback Types
 * ============================================================================ */

/* Outcome of insert_event. */
typedef enum {
    STORAGE_PUT_INSERTED,    /* stored */
    STORAGE_PUT_DUPLICATE,   /* id already stored (UNIQUE index is authoritative) */
    STORAGE_PUT_TOMBSTONED,  /* a NIP-09 tombstone from the same author blocks it */
    STORAGE_PUT_VANISHED,    /* NIP-62: the author vanished at or after created_at */
    STORAGE_PUT_FAILED,      /* database error (details on stderr) */
    STORAGE_PUT_FULL         /* disk full or past db_max_mb (SQLITE_FULL) */
} storage_put_t;

/* Outcome of replaceable_admit. */
typedef enum {
    STORAGE_ADMIT_NEWEST,    /* newest version: older ones were deleted, store it */
    STORAGE_ADMIT_STALE,     /* a newer (or tie-winning) version is stored; drop it */
    STORAGE_ADMIT_DUPLICATE, /* this exact event is already stored */
    STORAGE_ADMIT_DELETED,   /* NIP-09: its author deleted the address at or after created_at */
    STORAGE_ADMIT_FAILED     /* database error or OOM */
} storage_admit_t;

/* send_records_callback_t - Callback for sending records to client
 * 
 * Called by send_records() for each event matching a filter.
 * Also called once for COUNT responses.
 * 
 * Args: json_event - JSON-formatted event string (EVENT or COUNT response)
 *                    Format: ["EVENT", subscription_id, event] or
 *                            ["COUNT", subscription_id, {count: N}]
 * 
 *              NULL when the row could not be rendered (builder OOM / size
 *              cap); the callback should tell the client (NOTICE).
 * 
 * Note: json_event and event are valid only for the duration of the callback
 */
/* One NIP-86 management row change (mgmt_apply): value NULL = delete. */
typedef struct { const char *list, *key, *value; } storage_mgmt_op_t;

typedef void (*send_records_callback_t)(const char *json_event, const event_t *event);

/* scan_seq row: ev borrows the row (valid during the call); from_relay: the
 * relay asked about supplied this event (event_source). false stops. */
typedef bool (*storage_seq_cb)(int64_t seq, const event_t *ev, bool from_relay, void *arg);

/* ============================================================================
 * Storage Context Structure
 * ============================================================================ */

/* Resume state of one upstream stream (fetch_cursor row). Live stream:
 * since is the newest created_at known stored. Backfill stream: the window
 * [since, until] still to fetch, until moving down page by page.
 * fingerprint identifies the filter the stream was built from (a different
 * filter restarts it); error is "" when the last attempt succeeded. */
typedef struct {
    uint8_t fingerprint[32];
    int64_t since;
    int64_t until;
    int64_t last_eose_at;
    int64_t last_success_at;
    int reconcile_state;
    char error[128];
} storage_cursor_t;

/* One author's progress at one upstream (author_mark): the times (lo, t] are fetched; t == 0: never. */
typedef struct { int64_t t, lo, ghi, glo; } storage_mark_t;   /* ghi > 0: a forward gap walk under way, from ghi down to glo */
/* A ring member (XΞS t98u): a known relay whose NIP-11 names a relay key. */
typedef struct { int64_t relay_id; uint8_t key[32]; int rtt_ms; bool up; char url[256]; } storage_ring_member_t;
/* The acquirer's ring placement of one author (raw pubkey). placed[i] is
 * true for the n_placed sessions named by the current signed NIP-65 write
 * list. The callback returns up to max additional relay indexes in out. */
typedef int (*storage_place_fn)(const uint8_t pk[32], void *arg, const bool *placed, int n_placed, int *out, int max);

/* storage_context_t - Abstract storage backend interface
 * 
 * Function pointers to storage operations. Allows switching between
 * SQLite3, PostgreSQL, or other backends without changing application code.
 * 
 * All function pointers must be initialized by the backend (e.g.,
 * storage_context_init_sqlite3). Application uses the public interface
 * through these pointers.
 * 
 * Requirements:
 *   - init() must be called first, before any other operations
 *   - Exactly one backend must be selected and initialized
 *   - deinit() must be called at shutdown
 * 
 * Thread safety: NOT thread-safe; caller must synchronize
 */
typedef struct storage_context {
    /* Initialization and cleanup */
    
    /* init - Initialize storage backend
     * Args: dsn - connection string (varies by backend)
     *             SQLite: "file:zionrelay.sqlite" or ":memory:"
     *             PostgreSQL: "postgresql://user:pass@host/db"
     * Returns: true on success, false on connection failure
     * Must be called exactly once before other operations
     */
    bool (*init)(const char *dsn);
    
    /* deinit - Cleanup storage backend
     * Closes connections and releases resources
     * Safe to call even if init() failed
     */
    void (*deinit)(void);
    
    /* ====================================================================
     * Event Query Operations
     * ==================================================================== */
    
    /* get_event_by_id - Retrieve a single event by ID
     * Args: id - event ID (hex string)
     * Returns: malloc'd event_t on success, NULL if not found
     *          caller must call event_free() to release
     */
    event_t *(*get_event_by_id)(const char *id);
    
    /* insert_record - Store a new event
     * Args: ev - event to store (must be valid, call check_event() first)
     * Returns: true if inserted, false if duplicate or error
     * Note: May enforce uniqueness on event ID
     */
    bool (*insert_record)(const event_t *ev);

    /* insert_event - insert with a precise outcome (writer thread only).
     * See storage_put_t. */
    storage_put_t (*insert_event)(const event_t *ev);

    /* replaceable_admit - NIP-01 replaceable / addressable admission.
     * dtag is NULL for replaceable kinds, the "d" value ("" if absent) for
     * addressable ones. If a stored version for the same key is newer (or
     * same created_at and lower id), returns STORAGE_ADMIT_STALE and deletes
     * nothing (STORAGE_ADMIT_DUPLICATE when it is this very event). A stored
     * kind 5 by the same author whose "a" tag names the address with
     * created_at >= the event's gives STORAGE_ADMIT_DELETED. Otherwise
     * deletes every stored version for the key and returns
     * STORAGE_ADMIT_NEWEST. STORAGE_ADMIT_FAILED on error.
     * Writer thread only; runs inside the batch transaction so two versions
     * in one batch resolve in order and only the winner survives. */
    storage_admit_t (*replaceable_admit)(const event_t *ev, const char *dtag);

    /* add_tombstone - remember that `pubkey` deleted event `id` (NIP-09), so
     * the event can never be re-inserted by that author. */
    bool (*add_tombstone)(const char *id, const char *pubkey);
    
    /* ====================================================================
     * Event Deletion Operations
     * All deletion functions return true on success (false = database error
     * or OOM) and store the number of rows deleted in *deleted when it is
     * not NULL (*deleted is untouched on failure).
     * ==================================================================== */
    
    /* delete_record_by_id_and_pubkey - Delete a specific event (NIP-09)
     * Args: id - event ID, pubkey - author pubkey
     * Used for NIP-09 deletion events
     */
    bool (*delete_record_by_id_and_pubkey)(const char *id, const char *pubkey, size_t *deleted);
    
    /* delete_record_by_kind_and_pubkey - Delete replaceable events (NIP-09, NIP-16)
     * Args:
     *   kind - event kind (0, 3, or 10000-20000 range)
     *   pubkey - author pubkey
     *   created_at - delete events with created_at < this timestamp
     * Used for replaceable events where newer overwrites older
     */
    bool (*delete_record_by_kind_and_pubkey)(int kind, const char *pubkey, time_t created_at,
                                             size_t *deleted);
    
    /* delete_record_by_kind_and_pubkey_and_dtag - Delete addressable events (NIP-09, NIP-33)
     * Args:
     *   kind - addressable event kind (30000-40000 range)
     *   pubkey - author pubkey
     *   tag - tag to match (usually ["d", "identifier"])
     *   created_at - delete events with created_at < this timestamp
     * Used for parameterized replaceable events
     */
    bool (*delete_record_by_kind_and_pubkey_and_dtag)(int kind, const char *pubkey,
                                                      const tag_t *tag, time_t created_at,
                                                      size_t *deleted);
    
    /* delete_record_by_id_and_kind_and_ptag - Delete gift-wrap events (NIP-09, NIP-17)
     * Args:
     *   id - event ID to match
     *   kind - event kind (1059, 21059 for gift wraps)
     *   tag - p-tag to match (usually ["p", pubkey])
     * Used for gift wrap deletion (only sender/recipient can delete)
     */
    bool (*delete_record_by_id_and_kind_and_ptag)(const char *id, int kind,
                                                  const tag_t *tag, size_t *deleted);
    
    /* delete_all_events_by_pubkey - Delete all events by author up to a time
     * Args:
     *   pubkey - author pubkey
     *   created_at - delete events with created_at <= this timestamp
     *   exclude_kind - if non-zero, events of this kind are kept (0 = delete all)
     * Generic primitive; the NIP-62 plugin passes its own kind to keep the
     * vanish request itself from being deleted.
     */
    bool (*delete_all_events_by_pubkey)(const char *pubkey, time_t created_at,
                                        int exclude_kind, size_t *deleted);

    /* vanish - NIP-62 Request to Vanish (writer thread only, inside the
     * batch transaction so it commits atomically with the request).
     * Records (pubkey, until) durably in the `vanished` table (until only
     * ever grows), deletes the author's events with created_at <= until
     * except kind 62 requests, and every kind 1059 gift wrap p-tagging the
     * pubkey. From then on insert_event answers STORAGE_PUT_VANISHED for
     * any non-62 event by that author with created_at <= until, across
     * restarts. forget (may be NULL) is called with each deleted id before
     * the delete, so the caller can drop it from its dedupe set. */
    bool (*vanish)(const char *pubkey, time_t until, void (*forget)(const char *hex_id),
                   size_t *deleted);
    
    /* Group primitives (NIP-29; writer thread only):
     * delete_by_id: delete one event whatever its author (moderation);
     * delete_by_tag: delete every event carrying the single-letter tag
     *   [name, value] (tag index), calling forget(id) for each first;
     * scan_kinds: call cb for every stored event of the given kinds in
     *   insertion order (state replay at startup). */
    bool (*delete_by_id)(const char *id, size_t *deleted);
    bool (*delete_by_tag)(char name, const char *value, void (*forget)(const char *hex_id),
                          size_t *deleted);
    /* has_id_prefix: an event whose id starts with the 8-hex prefix exists
     * (NIP-29 "previous" references). Callable from any thread. */
    bool (*has_id_prefix)(const char *hex8);
    bool (*scan_kinds)(const int *kinds, size_t n, void (*cb)(const event_t *ev, void *arg),
                       void *arg);

    /* Relay management state (NIP-86): rows (list, key) -> value in the
     * mgmt table.
     * mgmt_apply: writer thread, inside the batch transaction; applies
     *   every op or none (a SAVEPOINT); value NULL deletes the row.
     * mgmt_scan: every row, ordered by (list, key); any thread with a
     *   connection (startup load, reload after a failed commit).
     * savepoint: writer thread; op 0 opens SAVEPOINT name, 1 releases it,
     *   2 rolls back to it and releases it (a job's writes all-or-nothing).
     * scan_reports: the targets of the newest max_reports stored NIP-56
     *   reports (kind 1984): cb(event id hex, report type) for each ["e"]
     *   tag naming an event stored here, newest report first. */
    bool (*mgmt_apply)(const storage_mgmt_op_t *ops, size_t n);
    bool (*mgmt_scan)(void (*cb)(const char *list, const char *key, const char *value, void *arg), void *arg);
    bool (*savepoint)(const char *name, int op);
    bool (*scan_reports)(size_t max_reports, void (*cb)(const char *id, const char *type, void *arg), void *arg);

    /* purge_expired - Delete NIP-40 expired events (background GC)
     * 
     * Deletes every stored event whose ["expiration", "<timestamp>"] tag has
     * a timestamp <= now. Intended to be driven by a periodic background task
     * (the server event loop) so that already-accepted events don't linger in
     * the database forever.
     * 
     * Args: now - reference timestamp (time(NULL)); events expiring on or
     *             before this instant are removed.
     * Returns: true on success (*deleted = rows removed), false on error.
     *          The pointer may be NULL if the backend has no expiration GC.
     * Writer thread only (plugin timers run there).
     */
    bool (*purge_expired)(time_t now, size_t *deleted);
    
    /* ====================================================================
     * Event Query and Streaming
     * ==================================================================== */
    
    /* send_records - Query and stream events matching filters (NIP-01, NIP-67)
     * 
     * Searches database for events matching filter criteria and calls
     * the sender callback for each matching event. Also supports COUNT queries.
     * 
     * Args:
     *   sender - callback function called for each result
     *   sub - subscription ID (included in response)
     *   filters - array of filter structures
     *   filters_count - number of filters in array
     *   do_count - if true, count matching events instead of streaming.
     *              When counting, the sender is NOT invoked; the total is
     *              returned via out_count (NIP-45) and the caller builds the
     *              COUNT response.
     *   out_count - when do_count is true, receives the aggregated count.
     *               May be NULL when do_count is false.
     *   out_more  - streaming only (may be NULL): set true when a filter
     *               matched more stored events than its effective limit
     *               (NIP-67 "more"); false when every filter was exhausted.
     * 
     * Returns: NG_OK; NG_E_TOOBIG when the request exceeds the complexity
     * limits (ng_lim(), SQ_MAX_*); NG_E_IO on a database error. Rows of
     * earlier filters may already have been streamed on failure.
     * 
     * Behavior:
     *   - Multiple filters are OR'd (send if ANY filter matches)
     *   - Within a filter, criteria are AND'd
     *   - If do_count is true, reports the count via out_count instead of
     *     emitting a COUNT response (NIP-45)
     */
    ng_status_t (*send_records)(send_records_callback_t sender, const char *sub,
                        const filter_t *filters, size_t filters_count,
                        bool do_count, int *out_count, bool *out_more);

    /* NIP-45 HyperLogLog COUNT of one filter: *out_count events and the
     * 256 registers over their pubkeys with the given offset (8..23).
     * NG_OK / NG_E_TOOBIG / NG_E_IO like send_records. */
    ng_status_t (*count_hll)(const filter_t *filter, int offset,
                             int *out_count, uint8_t hll[256]);

    /* NIP-77 snapshot of one filter (reader threads): sender(json "",
     * event) per matching stored event, at most cap (or the filter's
     * smaller limit); *over = more matched than cap. Search filters are
     * NG_E_INVALID. NULL in backends without it. */
    ng_status_t (*scan_records)(const filter_t *filter, size_t cap,
                                send_records_callback_t sender, bool *over);

    /* Mirroring (reader threads): the stored events with seq > after, in
     * seq order, at most max, each to cb (relay_id > 0: with whether that
     * relay supplied it). One statement: its snapshot ends when the scan
     * returns. Rows passed to cb, -1 on a database error. */
    int (*scan_seq)(int64_t after, int max, int64_t relay_id, storage_seq_cb cb, void *arg);

    /* Exactly-once history/live handoff (relay_core). read_begin (reader
     * threads): open one read snapshot for a whole REQ and report the
     * highest event seq visible in it (*seq; 0 = empty); every query until
     * read_end sees exactly that snapshot. put_seq (writer): swap the seq of
     * the last event row the insert path wrote (v is stored, the previous
     * value returned): relay_core reads it after each dispatch to stamp the
     * broadcast. NULL in backends without them (handoff stays at-least-once). */
    bool (*read_begin)(int64_t *seq);
    void (*read_end)(void);
    int64_t (*put_seq)(int64_t v);

    /* Multi-threaded backends: per-thread connection management and write
     * batching (BEGIN IMMEDIATE ... COMMIT). Only the single writer thread
     * calls the write functions / begin_batch / commit_batch. */
    bool (*thread_open)(bool readonly);
    void (*thread_close)(void);
    /* optional: page cache budget of this thread's connection (after thread_open) */
    void (*thread_cache_kib)(int kib);
    bool (*begin_batch)(void);
    bool (*commit_batch)(void);
    bool (*rollback_batch)(void);   /* after a failed commit */
    /* optional, writer thread, outside a batch while no work is queued:
     * deferred upkeep (the NIP-50 feed). true while more is waiting. */
    bool (*idle_work)(void);
    /* Checkpointer thread: PASSIVE WAL checkpoint on this thread's own
     * connection (never blocks the writer). false on error. */
    bool (*checkpoint)(void);

    /* Acquisition metadata (docs/ARCHITECTURE.md 9), written by the
     * single writer thread only, inside its batch like event inserts.
     * relay_source_ensure: the local id of an upstream URL (created on
     * first use). source_observe: record that relay_id supplied event_id
     * (64 hex) at `now`; repeating it only widens first/last_seen, so a
     * duplicate from another relay adds provenance, never a second event.
     * cursor_get / cursor_put: per (relay, stream) resume state;
     * cursor_get is NG_E_UNKNOWN for a stream never stored.
     * relay_status: a connect (connected) or a failure with its error. */
    ng_status_t (*relay_source_ensure)(const char *url, int64_t now, int64_t *relay_id);
    ng_status_t (*source_observe)(const char *event_id, int64_t relay_id, int64_t now);
    ng_status_t (*cursor_get)(int64_t relay_id, const char *stream_id, storage_cursor_t *out);
    ng_status_t (*cursor_put)(int64_t relay_id, const char *stream_id, const storage_cursor_t *c);
    ng_status_t (*relay_status)(int64_t relay_id, int64_t now, bool connected, const char *error);
    /* Per-author fetch progress (XΞS t95u, t96u): what relay_id gave of author pks[32 * i] is stored for the
     * times (lo, t]. t is the newest covered time (the forward catch-up goes on from it); lo is the oldest
     * reached so far, the backfill cursor: the next page asks until = lo (inclusive, the second is asked
     * again). The author's history is complete back to the floor F when lo <= F. t == 0: never fetched.
     * marks_get fills out[i]; marks_put raises t of n authors (a new row starts with lo = t);
     * marks_back lowers lo (a new row gets t = t0). A forward gap (downtime, a full first page) is walked newest
     * to oldest too: marks_gap records its top ghi and its cursor glo (the next until) after each stored page,
     * marks_gap_done ends it: t = max(t, the gap's top), the gap cleared. Writer thread. (XΞS t96u) */
    ng_status_t (*marks_get)(int64_t relay_id, const uint8_t *pks, int n, storage_mark_t *out);
    ng_status_t (*marks_put)(int64_t relay_id, const uint8_t *pks, int n, int64_t t);
    ng_status_t (*marks_back)(int64_t relay_id, const uint8_t *pks, int n, int64_t t0, int64_t lo);
    ng_status_t (*marks_gap)(int64_t relay_id, const uint8_t *pks, int n, int64_t ghi, int64_t glo);
    ng_status_t (*marks_gap_done)(int64_t relay_id, const uint8_t *pks, int n, int64_t t);

    /* Social projections (Phase C). On the writer thread, inside a batch,
     * project_step applies up to max queued changes, advancing the
     * 'social' checkpoint; the count applied (max: more may wait), -1 on
     * error (rolled back to before the step). interest is read-only and
     * returns malloc'd lists[i] per session, using signed outboxes plus the
     * optional ring placement callback. With neither source available,
     * fall back to hints and configured relays [0, n_all). An explicit
     * empty or read-only list excludes those fallback sources.
     * hinted: relays (not in exclude) where authors say they write (NIP-65),
     * all known authors when roots_csv is empty; wss:// only, not backing off after failures
     * (relay_source.retry_at <= now); up to max, most authors first. */
    int (*project_step)(int max, int64_t *applied_seq);
    /* expand: the roots and whom they follow (acquire_interest); false: exactly
     * the roots (the web of trust's accepted keys, already capped). */
    ng_status_t (*interest)(const char *roots_csv, bool expand, int max_authors, const int64_t *relay_ids, int n_rel, int n_all,
                            storage_place_fn place, void *place_arg, char **lists, int *counts);
    int (*hinted)(const char *roots_csv, bool expand, int max_authors, int64_t now, const int64_t *exclude, int n_ex,
                  int max, int64_t *ids, char (*urls)[256], int *authors);
    /* The ring (XΞS t98u; writer thread, inside its batch). relay_rtt: the TCP connect time just measured.
     * relay_key: the relay key its NIP-11 names (NULL: it names none; no longer a ring member).
     * ring_members: up to max relays with a key; up = not backing off (retry_at <= now); rtt_ms -1 when
     * never measured or older than stale_s. probe_candidates: wss:// relays not backing off whose RTT was
     * last measured before measured_before (0 = never), longest-unmeasured first; their NIP-11 is asked
     * (a polite GET) to learn key and RTT. Both return the number written, -1 on error. */
    ng_status_t (*relay_rtt)(int64_t relay_id, int64_t now, int rtt_ms);
    ng_status_t (*relay_key)(int64_t relay_id, const uint8_t *key);
    int (*ring_members)(int64_t now, int64_t stale_s, int max, storage_ring_member_t *out);
    int (*probe_candidates)(int64_t now, int64_t measured_before, int max, int64_t *ids, char (*urls)[256]);
} storage_context_t;

/* ============================================================================
 * Backend Initialization
 * ============================================================================ */

/* storage_context_init_sqlite3 - Initialize SQLite3 storage backend
 * 
 * Fills in storage_context_t function pointers to use SQLite3.
 * Supports both file and in-memory (:memory:) databases.
 * Uses WAL mode for better concurrency and crash safety.
 * 
 * Args: ctx - storage context to initialize (must not be NULL)
 * 
 * Usage:
 *   storage_context_t ctx = {0};
 *   storage_context_init_sqlite3(&ctx);
 *   ctx.init("file:zionrelay.sqlite");
 */
/* Writer durability: true = PRAGMA synchronous=FULL (default), false =
 * NORMAL. Startup only: call before init() and before any thread runs. */
/* Worker side of a publish (any thread, before the event is queued for the
 * writer): derive what the insert needs from the event alone (the memidx
 * keys with tag_index = memory), so the one writer thread does less. A
 * no-op when there is nothing to do or on OOM (the insert derives it). */
void storage_prepare_event(event_t *ev);
void storage_set_sync_full(bool full);
/* db_max_mb: cap the database file (PRAGMA max_page_count on the writer);
 * 0 = unlimited. Past it, inserts answer STORAGE_PUT_FULL. Before init. */
void storage_set_max_mb(int mb);
/* NIP-50 full-text index (default on). Off: init drops the index and its
 * triggers (re-enabling rebuilds it from the stored events). */
void storage_set_search(bool on);
void storage_nip65_writers(const uint8_t author[32], const char *const *urls, size_t n, bool *matches);
void storage_set_shard_mode(bool enabled);
/* Social projections on (change-capture triggers, rebuild when switched
 * on). Startup only, before init(). */
void storage_set_projections(bool on);
void storage_set_projection_mode(int mode);
/* On an open read-write thread connection, install/remove projection
 * triggers and rebuild their state for a live acquisition enable. */
bool storage_runtime_projections(bool on);
bool storage_runtime_projection_mode(int mode);
/* Change generations for the response cache (storage_sqlite.c): startup,
 * before the writer opens. storage_change_gen: the generation of the given
 * kinds (n = 0: of everything); equal values before two queries mean no
 * event of those kinds was inserted or deleted in between. */
void storage_set_change_gen(bool on);
uint64_t storage_change_gen(const int *kinds, size_t n);
/* NIP-01 tag index scope: only tags named by a letter in `letters`
 * (NULL = keep; default and "*" = all 52) are indexed, at most
 * max_per_event per event (default NG_TAG_CAP_DEFAULT). Filters on other
 * letters, and on tags past the cap, are answered from the stored tags
 * JSON (correct, slower). init() rebuilds the index when these differ from
 * what it was built with. Startup only. false = invalid (nothing set). */
#define NG_TAG_CAP_DEFAULT 2000
bool storage_set_tag_index(const char *letters, int max_per_event);
/* Where the NIP-01 tag index lives. memory (default): memidx, an
 * in-memory posting index rebuilt from the events at startup or loaded
 * from its snapshot side file (<database>-tagidx, rewritten every
 * snapshot_secs seconds while it changed, 0 = at shutdown only, and at
 * shutdown); memory_mb caps it (0 = no cap): over the cap the least
 * queried letters fall back to the JSON scan, logged. sqlite: the tag
 * table. Switching drops the other one. Startup only; false = invalid. */
bool storage_set_tag_index_mode(bool memory, size_t memory_mb, int snapshot_secs);

void storage_context_init_sqlite3(storage_context_t *ctx);

/* Online backup (any time, also while a relay serves the database): one
 * consistent read snapshot of db written to out (VACUUM INTO; out must not
 * exist), then out is checked (PRAGMA integrity_check) and its events
 * counted. Restore = stop the relay, put the backup in place of the
 * database (remove its -wal / -shm), start. NG_E_INVALID when out exists,
 * NG_E_IO on a database error (*why names it). */
ng_status_t storage_sqlite_backup(const char *db, const char *out, long long *events, const char **why);
/* Export every stored event as one NIP-01 event JSON object per line
 * (JSONL, oldest first; the format of strfry export / import), from one
 * read snapshot (also while a relay serves the database). */
ng_status_t storage_sqlite_export(const char *db, FILE *out, long long *events, const char **why);
/* Read-only check: PRAGMA integrity_check (ok) and the event count. */
ng_status_t storage_sqlite_check(const char *db, long long *events, const char **why);

/* Canonical form of an upstream relay URL (relay_source.canonical_url):
 * ws:// or wss:// (any case), lowercase host, default port (80 / 443) and
 * a lone trailing "/" dropped, path kept as is. false when it is not a
 * ws(s) URL with a host or does not fit in cap. */
bool storage_relay_url_canon(const char *in, char *out, size_t cap);

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

/* escape_like - Escape special characters for SQL LIKE clause
 * 
 * Escapes characters that have special meaning in LIKE patterns: %, _, \
 * Output uses backslash escaping (requires ESCAPE '\' in SQL query).
 * 
 * Args:
 *   str - string to escape (NULL-safe)
 *   len - length of string
 * 
 * Returns: malloc'd escaped string, or NULL if str is NULL or malloc fails
 * 
 * Caller responsibility: Must free result with free()
 * 
 * Example: "a_b%c" with backslash escape -> "a\_b\%c"
 */
char *escape_like(const char *str, size_t len);

/* The last failed commit_batch on this thread failed for a full database
 * (db_max_mb or a full disk): the publisher reads "error: storage full". */
bool storage_commit_full(void);
bool storage_commit_busy(void);
bool storage_put_busy_take(void);

/* Commits on the writer connection and the WAL pages they appended
 * (metrics: wal_frames_total / db_commits_total). */
void storage_wal_stats(unsigned long long *commits, unsigned long long *frames);

/* Mirroring (core/acquire.c push upstreams; any thread). storage_seq_head:
 * the newest event seq committed. storage_seq_reused_take: the lowest seq
 * committed again since the last call (SQLite hands out max + 1, so a
 * deleted newest row's seq comes back; 0 = none). One consumer. */
int64_t storage_seq_head(void);
int64_t storage_seq_reused_take(void);

/* COUNTs answered from a projection (storage_read.c fast paths). */
unsigned long long storage_projection_fast_reads(void);

#endif /* STORAGE_H_ */
