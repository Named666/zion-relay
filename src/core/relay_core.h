#ifndef RELAY_CORE_H_
#define RELAY_CORE_H_

/* ============================================================================
 * relay_core - transport-agnostic Nostr protocol engine.
 *
 * The backend (backend_ngws.c) feeds it connection lifecycle + text messages
 * through relay_conn_t handles. Protocol state is sharded: each connection
 * belongs to one shard (conn->shard) and all calls for that connection, plus
 * broadcast matching for its subscriptions, must happen on the thread that
 * owns the shard.
 *
 * EVENT publishing has two halves so the writer can be a single thread:
 *   worker:  parse + precheck (sig verify) + plugin accept_publish
 *   writer:  relay_core_commit_event() (kind dispatch, storage writes)
 *   then:    OK to the publisher, and relay_core_broadcast_shard() on every
 *            shard's owner thread.
 *
 * Threading: configure / set_* / plugin registration happen single-threaded
 * before the backend starts; relay_core_shutdown after every thread
 * stopped. on_open/on_message/on_close/broadcast_shard: the shard's owner
 * thread only. commit_event / settle_event / run_timers: the writer only.
 * relay_core_send_ok, relay_bcast_* and relay_tags_*: any thread.
 * Errors: protocol errors are answered to the client (NOTICE / CLOSED /
 * OK false) and never returned; allocation failures are answered as
 * "error: ..." the same way; nothing is dropped silently.
 * ============================================================================ */

#include <stdbool.h>
#include <time.h>
#include "zionrelay.h"
#include "relay_conn.h"
#include "storage.h"
#include "nips/nip01.h"
#include "nips/nip_plugin.h"

#define RELAY_MAX_SHARDS 64

/* Before serving (main thread): the storage backend, then every plugin's
 * init. Everything else comes from the running config (ng_cfg()). */
void relay_core_configure(storage_context_t *storage);
void relay_core_set_debug(bool enabled);

void relay_core_on_open(relay_conn_t *conn);
/* payload must be NUL-terminated at payload[len]; caller keeps ownership. */
void relay_core_on_message(relay_conn_t *conn, char *payload, size_t len);
/* Live restart (docs/TLS.md, "Live handover"): append the connection's
 * protocol state (live subscriptions, plugin state such as NIP-42 AUTH) to
 * *buf (length *len, capacity *cap, realloc'd). Called once the workers
 * stopped. false: out of memory. */
bool relay_core_conn_save(relay_conn_t *connection, unsigned char **buf, size_t *len, size_t *cap);
/* The next image: open the connection with that state instead of
 * relay_core_on_open (its shard thread). Subscriptions come back live only:
 * their stored phase and EOSE were sent before the restart. */
void relay_core_on_restore(relay_conn_t *connection, const unsigned char *data, size_t len);
void relay_core_on_close(relay_conn_t *conn);

/* NIP-11 document from the first plugin providing one, rendered from the
 * running config (malloc'd, the caller frees), or NULL. Any thread. */
char *relay_core_info_document(void);
/* Plugin policy and HTTP routing (nip_plugin.h hooks). */
bool relay_core_ip_blocked(const unsigned char ip[16], int ip_len);
/* The plugin that claims this HTTP request, or NULL. */
nip_plugin_t *relay_core_http_route(const char *method, size_t method_len, const char *headers, size_t headers_len);
void relay_core_http_serve(nip_plugin_t *plugin, const nip_http_request_t *rq, nip_http_reply_fn reply, void *h);

/* Protocol counters since start (for the /metrics endpoint). */
typedef struct {
    unsigned long long events_stored, events_duplicate, events_rejected, reqs, counts;
} relay_counters_t;
void relay_core_counters(relay_counters_t *out);

/* Smallest plugin timer interval in ms (0 = none) and the tick itself.
 * The tick may write storage: run it on the writer thread. */
unsigned relay_core_timer_interval(void);
void relay_core_run_timers(void);

storage_context_t *relay_core_storage(void);
/* One NIP-01 filter against an event, the live-subscription rules (search
 * terms included); any thread (mirroring's push filter). */
bool relay_core_filter_match(const filter_t *filter, const event_t *event);

/* NIP-77 snapshot (the connection's shard thread): parse one filter, apply
 * the REQ rate limit, admission and plugin query policy, then call cb for
 * each stored event matching it that the plugins would deliver to this
 * connection (private kinds, groups, expired events are excluded), at most
 * cap. NULL on success, else the NIP-01 reason ("blocked: too many..."
 * past cap). The read snapshot ends before this returns. */
typedef void (*relay_scan_fn)(const event_t *ev, void *arg);
const char *relay_core_scan(relay_conn_t *conn, const char *filter_json, size_t cap,
                            relay_scan_fn cb, void *arg);

/* Asynchronous publish hook. When set, a prechecked EVENT is handed to it
 * (heap event_t, ownership transferred; conn already retained by the core
 * via relay_conn_retain — the hook's consumer must release it). When NULL
 * the core commits inline and broadcasts to shard 0. */
struct relay_bcast;
/* The worker pre-serializes the broadcast body and parses tags before
 * queueing (keeps that CPU off the single writer); ownership moves. */
typedef void (*relay_publish_fn)(relay_conn_t *conn, struct relay_bcast *bcast);
void relay_core_set_publisher(relay_publish_fn fn);

/* Durable jobs (NIP-86 management): fn(storage, arg, in_tx) runs on the
 * writer thread inside the next batch transaction and returns success
 * (in_tx false: no transaction could be opened; do nothing, return false).
 * done(arg, durable) runs on the writer thread after that batch's COMMIT:
 * durable = fn succeeded and the COMMIT reached the disk (synchronous=FULL);
 * on false everything fn wrote was rolled back. Exactly one done call per
 * accepted job. submit is false (no done call) when no runner is set or out
 * of memory. Any thread. */
struct storage_context;
typedef bool (*relay_job_fn)(struct storage_context *st, void *arg, bool in_tx);
typedef void (*relay_job_done_fn)(void *arg, bool durable);
typedef bool (*relay_job_runner_fn)(relay_job_fn fn, relay_job_done_fn done, void *arg);
void relay_core_set_job_runner(relay_job_runner_fn fn);
bool relay_core_submit_job(relay_job_fn fn, relay_job_done_fn done, void *arg);
/* Close every open connection whose client address is now blocked
 * (NIP-86 blockip): the backend's sweep over its I/O loops. Any thread;
 * no-op when unset. */
void relay_core_set_ip_sweep(void (*fn)(void));
void relay_core_sweep_ips(void);

/* Admission control (load shedding), consulted before expensive work:
 * REQ/COUNT before the query, EVENT before signature verification. On
 * false the core answers CLOSED / OK false with *why ("error: ..."). */
typedef enum { RELAY_ADMIT_REQ, RELAY_ADMIT_EVENT } relay_admit_kind_t;
typedef bool (*relay_admit_fn)(relay_conn_t *conn, relay_admit_kind_t kind, const char **why);
void relay_core_set_admission(relay_admit_fn fn);
/* On-demand fetch of what a REQ missed locally (acquire_fetch): event ids
 * and authors (kinds 0 / 3 / 10002). true = some are being fetched (the
 * EOSE then carries no NIP-67 "finish"). NULL = off. */
typedef bool (*relay_fetch_fn)(const char (*ids)[65], int nids, const char (*authors)[65], int naut);
void relay_core_set_fetcher(relay_fetch_fn fn);
/* Max bytes of stored events one REQ may queue (0 = unlimited); results
 * past it are dropped, EOSE still follows. */
void relay_core_set_query_bytes_max(size_t n);
/* Stored phase of REQ / COUNT off the shard thread (docs/FAIRNESS.md).
 * When set, the core hands each query to fn on the connection's shard
 * thread; true = taken: the backend must then call relay_core_query_run(q)
 * on any thread with a read connection (thread_open), and afterwards
 * relay_core_query_done(q) on the connection's shard thread, before
 * running any later message or the close of that connection. false = the
 * core runs it inline. NULL = always inline. */
typedef struct relay_query relay_query_t;
typedef bool (*relay_query_offload_fn)(relay_conn_t *conn, relay_query_t *q);
void relay_core_set_query_offload(relay_query_offload_fn fn);
void relay_core_query_run(relay_query_t *q);
void relay_core_query_done(relay_query_t *q);

nip01_process_result_t relay_core_commit_event(relay_conn_t *conn, const event_t *event);
/* Writer: after a batch commits (or rolls back with r->accepted cleared),
 * settle the event id and notify plugins of newly committed events. */
void relay_core_settle_event(const event_t *event, const nip01_process_result_t *r);
void relay_core_send_ok(relay_conn_t *conn, const event_t *event,
                        const nip01_process_result_t *result);
void relay_core_send_ok_id(relay_conn_t *conn, const char *id,
                        const nip01_process_result_t *result);
/* Single-letter-or-longer tag (name, first value) pairs of an event, decoded
 * once and shared read-only by every shard during a broadcast. */
typedef struct { const char *name; size_t nlen; const char *val; size_t vlen; } relay_tagpair_t;
typedef struct { relay_tagpair_t *p; size_t n; char *store; } relay_tags_t;
/* false on allocation failure (out is then empty and needs no free). */
bool relay_tags_parse(const event_t *ev, relay_tags_t *out);
void relay_tags_free(relay_tags_t *t);

/* A committed event prepared for fan-out: serialized once (body), tags
 * decoded once. Immutable after creation; safe to read from all shards. */
typedef struct relay_bcast {
    event_t ev;
    relay_body_t *body;
    relay_tags_t tags;
    int64_t seq;      /* storage seq of the stored row; 0 = not stored / unknown (never suppressed) */
} relay_bcast_t;
/* Consumes ev's heap fields in every case; NULL on allocation failure.
 * relay_bcast_new prepares body/tags only when live subscriptions exist;
 * relay_bcast_new_raw never prepares them (DSHT forwarding);
 * relay_bcast_prepare ensures body/tags are built before fan-out. */
relay_bcast_t *relay_bcast_new(event_t *ev);
relay_bcast_t *relay_bcast_new_raw(event_t *ev);
bool relay_bcast_prepare(relay_bcast_t *b);
bool relay_core_has_subs(void);
void relay_bcast_free(relay_bcast_t *b);
void relay_core_broadcast_shard(int shard, const relay_bcast_t *b);

/* Relay-generated events (writer thread, inside the batch transaction).
 * relay_core_emit signs ev with the relay key, stores it (replacing an
 * older version of a replaceable / addressable one) and queues it for
 * fan-out once the batch commits. Consumes ev's heap fields in every case.
 * The writer calls relay_core_take_emits after a successful COMMIT and
 * relay_core_drop_emits after a failed one. */
bool relay_core_emit(event_t *ev);
size_t relay_core_take_emits(relay_bcast_t **out, size_t cap);
void relay_core_drop_emits(void);
/* A job that rolls back to a SAVEPOINT drops the emits it queued since
 * relay_core_emit_mark() (writer thread). */
size_t relay_core_emit_mark(void);
void relay_core_drop_emits_from(size_t mark);

/* Free all subscriptions of every shard (shutdown). */
void relay_core_shutdown(void);

#endif
