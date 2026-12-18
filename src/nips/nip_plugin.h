#ifndef NIP_PLUGIN_H_
#define NIP_PLUGIN_H_

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>
#include "json_lite.h"
#include "relay_conn.h"
#include "zionrelay.h"
#include "nip01.h"
#include "storage.h"
#include "json_util.h"

/* ============================================================================
 * NIP Plugin Interface
 *
 * Every NIP module in src/nips/ is a self-contained plugin. A plugin links
 * itself into the relay purely by being compiled: each nipXX.c registers a
 * nip_plugin_t via nip_plugin_register() from an __attribute__((constructor))
 * function. server.c knows nothing about individual NIPs — it only walks the
 * registry and invokes whichever hooks a plugin provides (NULL = not used).
 *
 * Kind listening is part of the plugin itself: declare the kinds you handle
 * in kinds[] and provide on_event. nip_plugin_register() wires those kinds
 * into the NIP-01 dispatcher automatically — there is no separate listener
 * registry or second registration call.
 *
 * Adding a NIP  = drop nipXX.c into src/nips/ (the build tool globs it).
 * Removing one  = delete the file; the relay degrades to plain NIP-01.
 *
 * Threading contract for hooks (the relay runs many workers + one writer):
 *   registration, init           before any thread starts (single-threaded)
 *   on_connect / on_disconnect / on_message / accept_publish / can_deliver /
 *   eose_auth_hint / build_count the connection's shard (worker) thread;
 *                                hooks for different shards run in parallel,
 *                                so plugin globals need their own locking
 *                                or per-connection slots (relay_conn_*_slot)
 *   kind on_event handlers, timer the single writer thread (storage writes)
 *   info_document                any loop thread (an HTTP request); returns
 *                                a malloc'd string the core frees
 *   ip_blocked                   any thread
 *   commit_check                 the writer thread
 *   can_export                   any thread (the mirror push loop)
 *   http_match, http_serve       a loop thread; the reply from any thread
 *   on_event_committed           the writer thread, after dispatch inside the transaction
 *   on_event_visible             the writer thread, after a successful commit
 *   start / stop                 the main thread; start after the workers
 *                                and the writer run, stop before they stop
 * Ownership: hook arguments are borrowed for the call; build_count and
 * info_document return malloc'd strings the core frees.
 * Configuration: hooks read the running config with ng_cfg() / ng_lim() /
 * ng_info() (ng_config.h) when they need it, never a copy taken at init:
 * a reload replaces it while connections stay open.
 * ============================================================================
 */

/* Maximum number of event-kind ranges a single plugin may listen for. */
#define NIP_PLUGIN_MAX_KIND_RANGES 4

/* Inclusive kind range a plugin listens for. Use {k, k} for a single kind;
 * the NIP_PLUGIN_KIND(k) macro is shorthand for that. */
typedef struct {
    int kind_min;
    int kind_max;
} nip_plugin_kind_range_t;

#define NIP_PLUGIN_KIND(k) { (k), (k) }

/* An HTTP request a plugin serves (http_match / http_serve). Borrowed for
 * the call. */
typedef struct {
    const char *method; size_t method_len;
    const char *target; size_t target_len;     /* request-target: path and query */
    const char *headers; size_t headers_len;   /* raw "Name: value" lines */
    const char *body; size_t body_len;
    unsigned char ip[16]; int ip_len;          /* client address (rl_parse_peer form) */
} nip_http_request_t;
/* reply(h, status, extra_headers, json body): exactly once per request, on
 * the calling thread or later from any thread (e.g. the writer). */
typedef void (*nip_http_reply_fn)(void *h, int status, const char *extra_headers, const char *json);

#define NIP_PLUGIN_SAVE_MAX 512

typedef struct nip_plugin {
    const char *name;

    /* Per-plugin state. Allocated by the plugin (typically in a constructor
     * or lazily in init()) and threaded back into every hook call, so a
     * plugin never needs file-scope static globals. */
    void *ctx;

    /* Event-kind ranges this plugin listens for. When an event's kind falls
     * inside one of them, on_event is invoked by the NIP-01 dispatcher.
     * kinds_count of 0 means the plugin has no kind listener. */
    nip_plugin_kind_range_t kinds[NIP_PLUGIN_MAX_KIND_RANGES];
    size_t kinds_count;

    /* Kind listener. Called by the NIP-01 dispatcher when an event's kind
     * matches one of the ranges in kinds[]. The first listener to accept
     * wins; if every matching listener rejects, the event is rejected. */
    nip01_event_listener_t on_event;

    /* Called once before serving (relay_core_configure) with the storage
     * backend. Settings are read where they are used, from ng_cfg(): a
     * config reload then reaches the plugin without a hook. */
    void (*init)(storage_context_t *storage, void *ctx);

    /* Connection lifecycle (e.g. NIP-42 sends its AUTH challenge here). */
    void (*on_connect)(relay_conn_t *connection, void *ctx);
    void (*on_disconnect)(relay_conn_t *connection, void *ctx);

    /* Live restart (docs/TLS.md, "Live handover"): the plugin's state for
     * this connection as at most NIP_PLUGIN_SAVE_MAX bytes (returns the
     * count, 0 = nothing to keep; called once the workers stopped), and in
     * the next image the same bytes back, instead of on_connect. A plugin
     * without them starts the restored connection with no state. */
    size_t (*conn_save)(relay_conn_t *connection, unsigned char *buf, size_t cap, void *ctx);
    void (*conn_restore)(relay_conn_t *connection, const unsigned char *data, size_t len, void *ctx);

    /* Return true if the plugin consumed the message (e.g. NIP-42 "AUTH"). */
    bool (*on_message)(relay_conn_t *connection,
                       json_value_t *values, size_t count, void *ctx);

    /* Publish policy. Return false and fill `reason` to reject an EVENT
     * before kind dispatch (e.g. NIP-40 expiry, NIP-42 restricted tags). */
    bool (*accept_publish)(relay_conn_t *connection,
                           const event_t *event,
                           char *reason, size_t reason_size, void *ctx);

    /* Delivery policy. Return false to suppress an event for this
     * connection on both stored queries and broadcasts (NIP-40, NIP-17). */
    bool (*can_deliver)(const event_t *event, relay_conn_t *connection,
                        void *ctx);

    /* Response cache (qcache.h) safety. cache_unsafe: delivery of this
     * event depends on more than an anonymous viewer (time, group state,
     * recipients), so a reply holding it is not cached. personalized: replies
     * to this connection may differ from an anonymous viewer's (e.g. NIP-42
     * authenticated), so its queries bypass the cache. */
    bool (*cache_unsafe)(const event_t *event, void *ctx);
    bool (*personalized)(relay_conn_t *connection, void *ctx);

    /* Query policy for REQ (is_count false) and COUNT, before any stored
     * event is read. May narrow filters (e.g. hide_gift_wraps). Return
     * false and fill `reason` (NIP-01 prefix) to answer CLOSED. */
    bool (*accept_query)(relay_conn_t *connection, filter_t *filters, size_t count,
                         bool is_count, char *reason, size_t reason_size, void *ctx);

    /* NIP-45 HyperLogLog: the register offset (8..23) for a COUNT's
     * filters, or -1 when the request is not eligible. */
    int (*count_hll_offset)(const filter_t *filters, size_t count, void *ctx);

    /* Called when a REQ finishes. May emit its own protocol traffic (e.g.
     * NIP-17 sends a fresh AUTH challenge for gift-wrap subscriptions) and
     * returns true to make the EOSE carry the "auth" completeness hint. */
    bool (*eose_auth_hint)(relay_conn_t *connection,
                           const filter_t *filters, size_t count, void *ctx);

    /* Build the ["COUNT", ...] response (malloc'd, caller frees). hll is
     * the 256 NIP-45 registers or NULL. */
    char *(*build_count)(const char *sub, unsigned long count, const uint8_t *hll, void *ctx);

    /* Periodic maintenance, driven every timer_interval_ms inside the
     * event loop (e.g. NIP-40 expired-event GC). */
    void (*timer)(storage_context_t *storage, void *ctx);
    unsigned timer_interval_ms;

    /* NIP-11 relay information document (HTTP, Accept: application/nostr+json),
     * rendered from the running config; malloc'd, the caller frees. */
    char *(*info_document)(void *ctx);

    /* Connection policy (any thread): true refuses the client address (a
     * connection is closed at open; NIP-11 answers 403). */
    bool (*ip_blocked)(const unsigned char ip[16], int ip_len, void *ctx);

    /* Writer thread, just before an admitted event is stored: false (reason
     * filled, NIP-01 prefix) refuses it after all (a ban decided while it
     * waited in the queue). Must be O(1). */
    bool (*commit_check)(const event_t *event, char *reason, size_t reason_size, void *ctx);

    /* Any thread (the mirror push loop): false keeps a stored event from being
     * pushed to a mirror upstream - its author was banned, or left the web of
     * trust, since it was stored (XΞS t94u). The same decision as the
     * admission of a new event from that author; O(1), no I/O. */
    bool (*can_export)(const event_t *event, void *ctx);

    /* HTTP API on the relay URL (NIP-86). http_match (a loop thread) claims a
     * request by method and headers; http_serve then answers it through
     * reply, now or later from another thread. */
    bool (*http_match)(const char *method, size_t method_len, const char *headers, size_t headers_len, void *ctx);
    void (*http_serve)(const nip_http_request_t *request, nip_http_reply_fn reply, void *h, void *ctx);

    /* Writer thread, after this event was handled in the current transaction.
     * stored is true when the event is now in the database (including a
     * replaceable that replaced an older one), false when it was rejected or
     * was a duplicate. */
    void (*on_event_committed)(const event_t *event, bool stored, void *ctx);

    /* A new persistent event committed successfully. Readers on other
     * connections may now refresh their view of the database. */
    void (*on_event_visible)(const event_t *event, void *ctx);

    /* Background work (the NIP-05 verifier). start: after the workers and
     * the writer run; false aborts startup. stop: before they stop. */
    bool (*start)(void *ctx);
    void (*stop)(void *ctx);

    struct nip_plugin *next;
} nip_plugin_t;

/* Register a plugin. Call from __attribute__((constructor)) in the NIP's
 * own .c file so inclusion in the build is the only opt-in required. */
void nip_plugin_register(nip_plugin_t *plugin);

/* Head of the registration list (in registration order). */
nip_plugin_t *nip_plugins(void);

/* Invoke every plugin's init() hook. Called by relay_core_configure(). */
void nip_plugins_init(storage_context_t *storage);

/* Start / stop every plugin's background work (see start / stop above). */
bool nip_plugins_start(void);
void nip_plugins_stop(void);

/* Outbound HTTPS, a service of the host (the backend sets it; unset in unit
 * tests, which install a fake). get: GET https://host<path> within
 * timeout_ms; true with the body (malloc'd, NUL-terminated) when the
 * response was 200 and at most max_body bytes, else false. connect_to
 * ("host:port") sends the connection elsewhere; allow_private lifts the
 * refusal of local / private addresses. prepare: once at startup, loads the
 * trust anchors (ca_file "" = the system bundle); false = unusable.
 * release: undo prepare. */
typedef struct {
    bool (*prepare)(const char *ca_file);
    bool (*get)(const char *host, const char *connect_to, const char *path, int timeout_ms,
                size_t max_body, bool allow_private, char **body, size_t *len);
    void (*release)(void);
} nip_https_service_t;
void nip_plugin_set_https(const nip_https_service_t *service);
const nip_https_service_t *nip_plugin_https(void);

/* Follow lists from the acquisition upstreams, a service of the host (the
 * backend sets it; unset in unit tests): ask for kinds 0 / 3 / 10002 of
 * these authors (64 hex each); true when at least one is being fetched.
 * What arrives is admitted and stored through the normal pipeline. */
typedef bool (*nip_fetch_authors_fn)(const char (*authors)[65], int n);
void nip_plugin_set_fetch_authors(nip_fetch_authors_fn fn);
nip_fetch_authors_fn nip_plugin_fetch_authors(void);

/* Authors of interest for acquisition by author (trust-first fetch, XΞS
 * t92u), a service a plugin provides (the web of trust): a malloc'd
 * comma-separated run of quoted 64-hex pubkeys, nearest first, at most max
 * (NULL: none); *count their number. Any thread. interest_gen changes when
 * the set may have changed (the acquirer recomputes its lists soon). */
typedef char *(*nip_interest_authors_fn)(int max, int *count);
void nip_plugin_set_interest_authors(nip_interest_authors_fn fn);
nip_interest_authors_fn nip_plugin_interest_authors(void);
void nip_plugin_interest_bump(void);
unsigned long nip_plugin_interest_gen(void);

/* Convenience senders plugins may use instead of hand-rolling JSON. */
void nip_plugin_send_json(relay_conn_t *connection, const char *json);
void nip_plugin_send_status(relay_conn_t *connection, const char *type,
                            const char *id, bool ok, const char *message);
/* An EVENT that did not parse (NIP-01): ["OK",<id>,false,why] when the raw
 * object (may be NULL) still names an id, else ["NOTICE",why]. why NULL ->
 * "invalid: malformed event". */
void nip_plugin_reject_event(relay_conn_t *connection, const char *object_json, const char *why);

/* ============================================================================
 * Ergonomic result / storage helpers
 *
 * Kind listeners return a nip01_process_result_t. These constructors cover
 * the common outcomes so a listener body is a few lines instead of a
 * hand-rolled struct + snprintf dance.
 * ============================================================================
 */

/* Accepted, broadcast to subscribers, no response message. */
nip01_process_result_t nip_plugin_accept(void);

/* Rejected with a human-readable reason (sent as the OK message). */
nip01_process_result_t nip_plugin_reject(const char *message);
nip01_process_result_t nip_plugin_duplicate(const char *message);

/* Store the event and accept it for broadcast. Returns a duplicate result
 * when the event already exists (storage->insert_record returned false). */
nip01_process_result_t nip_plugin_store_and_broadcast(storage_context_t *storage,
                                                      const event_t *event);

/* Store the event without broadcasting (e.g. NIP-09 deletions). Returns a
 * duplicate result when the event already exists. */
nip01_process_result_t nip_plugin_store_only(storage_context_t *storage,
                                             const event_t *event);


#endif /* NIP_PLUGIN_H_ */
