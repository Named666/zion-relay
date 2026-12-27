/* ============================================================================
 * Relay transport: ngws (uSockets + in-tree RFC 6455, pure C; TLS 1.2 on the
 * vendored BearSSL when tls_cert_file is set, else plain behind a proxy). This file is the orchestration layer:
 * thread setup/teardown, the ngws callbacks of the I/O loops, admission and
 * inline load shedding. The other backend modules:
 *
 *   ngb_conn.h     connection object shared by the modules
 *   ngb_workers.*  protocol workers (sharded relay_core state), job queues,
 *                  batch signature pre-verification
 *   ngb_writer.*   the ONE SQLite writer (batched commits, duplicate guard
 *                  layer 1, fan-out hand-off) and the WAL checkpointer
 *   ngb_outbox.*   worker/writer -> loop output path and connection lifetime
 *   relay_wire.*   pure raw-message helpers (overload replies, sig triples)
 *
 * Thread layout
 *   I/O loops  (io_threads / NG_IO_THREADS, default: usable CPUs): ngws loops on
 *              one port via SO_REUSEPORT. TCP, HTTP upgrade, NIP-11, framing,
 *              corked writev output. No protocol logic.
 *   Workers    (workers / NG_WORKERS, default: usable CPUs): each connection is
 *              pinned to one worker (id % W) which owns its protocol state and
 *              its subscriptions, parses JSON, verifies signatures, runs REQ
 *              queries on its own read-only SQLite connection and matches
 *              broadcasts.
 *   Writers    one per resident shard, with shared commit coordination
 *              and a self writer for metadata and handoff (ngb_writer.h).
 *
 * Cross-thread traffic is batched in both directions:
 *   loop -> worker: messages are queued per worker during a loop iteration and
 *                   pushed with one lock + one signal at the end of it.
 *   worker/writer -> loop: thread-local outbox per loop (ngb_outbox.h).
 *
 * Shutdown order: loops stop (ngws_server_run returns) -> writer and
 * checkpointer drain and stop -> workers drain and stop -> core shutdown.
 *
 * Live restart (SIGUSR2, docs/TLS.md "Live handover"): the loops freeze
 * (no accepting, no reading WebSockets) -> intake threads stop -> the
 * workers go idle -> writer stops (last commits and OKs) -> workers stop
 * (last broadcasts) -> the loops save every WebSocket and exit -> the
 * database closes -> exec with the saved state in a memfd
 * (NG_HANDOVER_FD). The next image restores the sockets before serving.
 * All writers have stopped before exec.
 * ============================================================================ */
#include "platform/ng_platform.h"
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#ifdef __linux__
#include <sys/mman.h>
#endif
#include <time.h>

#include "ng_config.h"
#include "ngb_conn.h"
#include "ngb_outbox.h"
#include "ngb_workers.h"
#include "acquire.h"
#include "https_service.h"
#include "nips/nip_plugin.h"
#include "segment.h"
#include "projector.h"
#include "qcache.h"
#include "ngb_writer.h"
#include "storage_dsht.h"
#include "ngws/ngws.h"
#include "ratelimit.h"
#include "platform/ng_atomic.h"
#include "relay_core.h"
#include "relay_wire.h"
#include "server.h"
#include "landing_assets.h"

/* Default I/O loop count for n usable CPUs (io_threads = auto): one per CPU.
 * Fan-out is kernel-send bound on the loops (loopback: ~90% system time), so
 * they must scale with cores; idle loops cost nothing. On 4 CPUs, 4 loops vs
 * the previous nproc/4 halved fan-out p50 latency (SCALING.md). */
#ifndef IO_THREADS_AUTO
#define IO_THREADS_AUTO(n) ((int) (n))
#endif

/* Worker and loop sets are tracked in 64-bit masks. */
NG_STATIC_ASSERT(NG_MAX_WORKERS == RELAY_MAX_SHARDS, workers_are_shards);
NG_STATIC_ASSERT(RELAY_MAX_SHARDS <= 64 && NG_MAX_IO_LOOPS <= 64, masks_fit_64_bits);

/* ------------------------------------------------------- runtime options --
 * The startup-only settings (threads, budgets): copied from the running
 * config when server_run starts and read-only afterwards, so every thread
 * reads them without synchronization (a reload never changes these).
 * NG_IO_THREADS / NG_WORKERS (environment) still override the thread
 * counts for benchmark scripts. */
static ng_config_t opt;

/* ---------------------------------------------------------------- state -- */
static ngws_server_t *srv;              /* set once in server_run */
static ng_atomic_bool listening, shard_failure;
static int n_shards = 1;                /* workers running; immutable while loops run */
static int n_query;                     /* query threads running (0: queries inline on the workers) */
static ng_atomic_ullong next_conn_id = { 1 };   /* round-robin shard assignment */
static ng_atomic_llong stat_open_conns;
static ng_atomic_ullong stat_shed_loop, stat_shed_core, stat_read_paused;
static int n_io_loops;

static int env_int(const char *name, int dflt) {
    const char *v = getenv(name);
    int x = v ? atoi(v) : 0;
    return x > 0 ? x : dflt;
}

/* ------------------------------------------------------------ admission --
 * Worker-side admission (relay_core hook), checked before any expensive
 * work: signature verification for EVENT, the query for REQ/COUNT. Also used
 * quietly (no stat) by batch pre-verification. */
bool ngb_admit(relay_conn_t *rc, relay_admit_kind_t kind, const char **why) {
    ng_conn_t *c = ngb_conn(rc);
    size_t total = ngb_outbox_pending_bytes() + (srv ? ngws_server_backlog_bytes(srv) : 0);
    bool ok = total < opt.total_outbound_max / 10 * 9;   /* 90%: shedding (75%, ngws) did not keep up */
    if (ok && (size_t) ng_atomic_load_explicit(&c->out_buffered, NG_MO_RELAXED) > (size_t) opt.conn_outbound_max / 2) {
        ok = false; *why = "error: output backlog too large, read faster";   /* slow reader */
    } else if (!ok) *why = NGB_OVERLOAD_MSG;
    if (ok && kind == RELAY_ADMIT_EVENT && ngb_writer_depth() >= opt.writer_queue_max) {
        ok = false; *why = NGB_OVERLOAD_MSG;
    }
    return ok;
}

static bool core_admit(relay_conn_t *rc, relay_admit_kind_t kind, const char **why) {
    bool ok = ngb_admit(rc, kind, why);
    if (!ok) ng_atomic_fetch_add_explicit(&stat_shed_core, 1, NG_MO_RELAXED);
    return ok;
}

/* Inline rejection on the I/O thread when a message cannot be queued
 * (worker budget, per-connection pending limit, or allocation failure).
 * Never blocks; see relay_wire_overload_reply. */
static void shed_inline(ngws_socket_t *ws, const char *data, size_t len) {
    char out[RELAY_WIRE_REPLY_MAX];
    ng_atomic_fetch_add_explicit(&stat_shed_loop, 1, NG_MO_RELAXED);
    size_t n = relay_wire_overload_reply(data, len, NGB_OVERLOAD_MSG, out, sizeof(out));
    if (n) ngws_send(ws, out, n, NGWS_OP_TEXT);
}

/* ----------------------------------------------------- ngws callbacks ----
 * All run on the socket's I/O loop thread. */
/* Prometheus text exposition of the live counters (metrics = 1). Built on
 * the requesting loop thread from relaxed atomic reads; no locks. */
static size_t metrics_text(char *b, size_t cap) {
    relay_counters_t rc; relay_core_counters(&rc);
    ngws_stats_t ns; memset(&ns, 0, sizeof ns); if (srv) ngws_server_stats(srv, &ns);
    size_t n = 0;
#define M(name, type, help, val) do { if (n < cap) n += (size_t) snprintf(b + n, cap - n, \
        "# HELP zionrelay_" name " " help "\n# TYPE zionrelay_" name " " type "\nzionrelay_" name " %llu\n", \
        (unsigned long long) (val)); } while (0)
#define ML(name, label, val) do { if (n < cap) n += (size_t) snprintf(b + n, cap - n, \
        "zionrelay_" name "{" label "} %llu\n", (unsigned long long) (val)); } while (0)
    M("connections", "gauge", "Open WebSocket connections.", ng_atomic_load(&stat_open_conns));
    if (n < cap) n += (size_t) snprintf(b + n, cap - n, "# HELP zionrelay_events_total EVENT messages answered, by outcome.\n"
                                        "# TYPE zionrelay_events_total counter\n");
    ML("events_total", "outcome=\"stored\"", rc.events_stored);
    ML("events_total", "outcome=\"duplicate\"", rc.events_duplicate);
    ML("events_total", "outcome=\"rejected\"", rc.events_rejected);
    M("reqs_total", "counter", "REQ messages received.", rc.reqs);
    M("counts_total", "counter", "COUNT messages received.", rc.counts);
    M("writer_queue_depth", "gauge", "Events waiting for the SQLite writer.", ngb_writer_depth());
    if (n < cap) n += (size_t) snprintf(b + n, cap - n, "# HELP zionrelay_shed_total Messages refused for overload, by stage.\n"
                                        "# TYPE zionrelay_shed_total counter\n");
    ML("shed_total", "stage=\"inline\"", ng_atomic_load(&stat_shed_loop));
    ML("shed_total", "stage=\"admission\"", ng_atomic_load(&stat_shed_core));
    ML("shed_total", "stage=\"writer_full\"", ngb_writer_shed());
    M("closed_conn_limit_total", "counter", "Connections closed for exceeding conn_outbound_max.", ns.closed_conn_limit);
    M("closed_total_limit_total", "counter", "Connections closed for exceeding total_outbound_max.", ns.closed_total_limit);
    M("read_paused_total", "counter", "Times a connection's reads were paused for backlog.", ng_atomic_load(&stat_read_paused));
    M("batch_verified_total", "counter", "Signatures verified in batches.", ngb_workers_preverified());
    { unsigned long long wc, wf; storage_wal_stats(&wc, &wf);
      M("db_commits_total", "counter", "Write transactions committed.", wc);
      M("wal_frames_total", "counter", "WAL pages appended by commits.", wf); }
    if (qcache_enabled()) {
        qcache_stats_t qs; qcache_stats(&qs);
        if (n < cap) n += (size_t) snprintf(b + n, cap - n, "# HELP zionrelay_qcache_total Query cache lookups, by result.\n"
                                            "# TYPE zionrelay_qcache_total counter\n");
        ML("qcache_total", "result=\"hit\"", qs.hits);
        ML("qcache_total", "result=\"coalesced\"", qs.coalesced);
        ML("qcache_total", "result=\"miss\"", qs.misses);
        M("qcache_bytes", "gauge", "Bytes held by the query cache.", qs.bytes);
    }
    if (acquire_fetch_enabled()) {
        acquire_stats_t a; acquire_stats(&a);
        M("fetch_reqs_total", "counter", "Upstream fetch REQs sent for local misses.", a.fetch_reqs);
        M("fetch_events_total", "counter", "Events received for upstream fetches.", a.fetch_events);
        M("repair_runs_total", "counter", "NIP-77 repair runs started.", a.repair_runs);
        M("repair_need_total", "counter", "Events NIP-77 repair found missing here.", a.repair_need);
    }
    if (n < cap) n += acquire_mirror_metrics(b + n, cap - n);   /* zionrelay_mirror_*, per push upstream */
#undef M
#undef ML
    return n < cap ? n : cap;
}

/* CORS for browser admin tools: NIP-86 needs POST and the Authorization
 * header (a "*" in Allow-Headers does not cover Authorization). */
static const char cors[] = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Authorization, *\r\n"
                           "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n";

static const char *status_line(int st) {
    switch (st) {
    case 200: return "200 OK";
    case 400: return "400 Bad Request";
    case 401: return "401 Unauthorized";
    case 403: return "403 Forbidden";
    case 404: return "404 Not Found";
    case 405: return "405 Method Not Allowed";
    case 413: return "413 Payload Too Large";
    case 415: return "415 Unsupported Media Type";
    case 429: return "429 Too Many Requests";
    default:  return "500 Internal Server Error";
    }
}

/* nip_http_reply_fn: any thread (the writer, after the commit). */
static void http_reply(void *h, int status, const char *extra, const char *json) {
    char hdr[512];
    snprintf(hdr, sizeof hdr, "%s%s", cors, extra ? extra : "");
    ngws_http_later_respond((ngws_http_later_t *) h, status_line(status), hdr, "application/nostr+json+rpc", json, strlen(json));
}

static void on_http(ngws_socket_t *s, const ngws_http_req_t *req) {
    if (req->method_len == 7 && memcmp(req->method, "OPTIONS", 7) == 0) { ngws_http_respond(s, "204 No Content", cors, NULL, "", 0); return; }
    /* The client address, as the rate limits and bans see it (X-Forwarded-For
     * from a trusted proxy). */
    char tcp_peer[64], peer[64];
    ngws_remote_address(s, tcp_peer, sizeof(tcp_peer));
    rl_client_ip(tcp_peer, req->headers, req->headers_len, peer, sizeof(peer));
    unsigned char ip[16];
    int ip_len = rl_parse_peer(peer, ip);
    /* NIP-86: same URI, Content-Type application/nostr+json+rpc (or any
     * POST); still served to a blocked address so an admin can unblock. */
    nip_plugin_t *api = relay_core_http_route(req->method, req->method_len, req->headers, req->headers_len);
    if (api) {
        ngws_http_later_t *h = ngws_http_later(s);
        if (!h) { ngws_http_respond(s, "503 Service Unavailable", cors, NULL, "", 0); return; }
        nip_http_request_t rq;
        memset(&rq, 0, sizeof rq);
        rq.method = req->method; rq.method_len = req->method_len;
        rq.target = req->path; rq.target_len = req->path_len;
        rq.headers = req->headers; rq.headers_len = req->headers_len;
        rq.body = req->body; rq.body_len = req->body_len;
        memcpy(rq.ip, ip, sizeof ip); rq.ip_len = ip_len;
        relay_core_http_serve(api, &rq, http_reply, h);
        return;
    }
    if (!(req->method_len == 3 && memcmp(req->method, "GET", 3) == 0)) { ngws_http_respond(s, "405 Method Not Allowed", cors, NULL, "", 0); return; }
    if (rl_ip_banned(ip, ip_len) || relay_core_ip_blocked(ip, ip_len)) {
        static const char msg[] = "blocked: your IP is banned from this relay\n";
        ngws_http_respond(s, "403 Forbidden", cors, "text/plain", msg, sizeof(msg) - 1);
        return;
    }
    if (opt.metrics && req->path_len >= 8 && memcmp(req->path, "/metrics", 8) == 0 &&
        (req->path_len == 8 || req->path[8] == '?' || (req->path[8] == '/' && req->path_len == 9))) {
        if (!rl_is_loopback(tcp_peer)) {          /* operational data: this host only (scrape over loopback, SSH or a local proxy) */
            static const char msg[] = "forbidden: /metrics is served to loopback only\n";
            ngws_http_respond(s, "403 Forbidden", cors, "text/plain", msg, sizeof(msg) - 1);
            return;
        }
        size_t cap = 8192 + (size_t) acquire_mirror_count() * 6144;   /* 10 mirror series per push upstream */
        char *body = (char *) malloc(cap);
        if (!body) { ngws_http_respond(s, "503 Service Unavailable", cors, "text/plain", "", 0); return; }
        size_t n = metrics_text(body, cap);
        ngws_http_respond(s, "200 OK", cors, "text/plain; version=0.0.4", body, n);
        free(body);
        return;
    }
    const char *h = req->headers, *e = h + req->headers_len;
    bool nostr_json = false;
    while (h < e) {
        const char *eol = memchr(h, '\n', (size_t) (e - h)); if (!eol) eol = e;
        if ((size_t) (eol - h) > 7 && strncasecmp(h, "Accept:", 7) == 0) {
            for (const char *p = h; p + 22 <= eol; p++) if (strncasecmp(p, "application/nostr+json", 22) == 0) { nostr_json = true; break; }
        }
        h = eol + 1;
    }
    char *doc = nostr_json ? relay_core_info_document() : NULL;   /* the running config, rendered now */
    if (doc) { ngws_http_respond(s, "200 OK", cors, "application/nostr+json", doc, strlen(doc)); free(doc); return; }
    if (nostr_json) {
        static const char msg[] = "zion relay: connect with a Nostr client (WebSocket)\n";
        ngws_http_respond(s, "200 OK", cors, "text/plain", msg, sizeof(msg) - 1);
        return;
    }
    /* Browser GET of / (and the landing assets) is the HTML page. The files
     * are embedded at build time from landing/dist; serving needs no Node. */
    const landing_asset_t *asset = landing_asset_find(req->path, req->path_len);
    if (asset) {
        ngws_http_respond(s, "200 OK", cors, asset->ctype, asset->data, asset->len);
        return;
    }
    static const char missing[] = "not found\n";
    ngws_http_respond(s, "404 Not Found", cors, "text/plain", missing, sizeof(missing) - 1);
}

/* ---- NIP-86 blockip: close the open connections of a blocked address ----
 * One task per loop (coalesced while posted); runs on the loop thread. */
static ngws_task_t sweep_task[NG_MAX_IO_LOOPS];
static ng_atomic_bool sweep_posted[NG_MAX_IO_LOOPS];
static void sweep_one(ngws_socket_t *ws, void *arg) {
    (void) arg;
    ng_conn_t *c = *(ng_conn_t **) ngws_user(ws);
    if (!c || !relay_core_ip_blocked(c->base.ip, c->base.ip_len)) return;
    static const char notice[] = "[\"NOTICE\",\"blocked: your IP is banned from this relay\"]";
    ngws_send(ws, notice, sizeof(notice) - 1, NGWS_OP_TEXT);
    ngws_close(ws, 1008, "blocked");
}
static void sweep_run(ngws_task_t *t, ngws_loop_t *l) {
    (void) t;
    ng_atomic_store(&sweep_posted[ngws_loop_index(l)], false);
    ngws_loop_foreach_ws(l, sweep_one, NULL);
}
static void sweep_ips(void) {                     /* any thread */
    if (!ng_atomic_load(&listening)) return;
    for (int i = 0; i < n_io_loops; i++)
        if (!ng_atomic_exchange(&sweep_posted[i], true)) {
            sweep_task[i].run = sweep_run;
            ngws_loop_post(ngws_server_loop(srv, i), &sweep_task[i]);
        }
}

static ng_conn_t *conn_new(ngws_socket_t *ws) {
    ng_conn_t *c = (ng_conn_t *) calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->base.ops = &ngb_conn_ops;
    c->base.shard = (uint16_t) (ng_atomic_fetch_add(&next_conn_id, 1ULL) % (unsigned long long) n_shards);
    ng_atomic_init(&c->base.refs, 1);            /* held by the socket */
    c->base.lidx = (uint8_t) ngws_loop_index(ngws_socket_loop(ws));
    c->ws = ws;
    return c;
}

static void on_open(ngws_socket_t *ws, const ngws_http_req_t *req) {
    ng_conn_t *c = conn_new(ws);
    if (!c) { ngws_terminate(ws); return; }
    char tcp_peer[64], peer[64];
    ngws_remote_address(ws, tcp_peer, sizeof(tcp_peer));
    /* Behind a trusted reverse proxy: the forwarded client address, so
     * per-IP rate limits, IP bans and logs see the client, not the proxy. */
    rl_client_ip(tcp_peer, req ? req->headers : NULL, req ? req->headers_len : 0, peer, sizeof(peer));
    c->base.ip_len = (uint8_t) rl_parse_peer(peer, c->base.ip);
    *(ng_conn_t **) ngws_user(ws) = c;
    ng_atomic_fetch_add(&stat_open_conns, 1);
    if (!ngb_queue_open(c)) {                    /* no protocol state: refuse */
        static const char notice[] = "[\"NOTICE\",\"error: server unavailable\"]";
        ngws_send(ws, notice, sizeof(notice) - 1, NGWS_OP_TEXT);
        ngws_close(ws, 1011, "server unavailable");
    }
}

/* Live restart: the client's address (as resolved at its upgrade, the
 * forwarded one behind a proxy) and the protocol state. */
static bool on_save(ngws_socket_t *ws, unsigned char **buf, size_t *len, size_t *cap) {
    ng_conn_t *c = *(ng_conn_t **) ngws_user(ws);
    if (!c || !c->base.core_open || ng_atomic_load(&c->base.closed)) return false;
    unsigned char h[17];
    h[0] = c->base.ip_len; memcpy(h + 1, c->base.ip, 16);
    if (*len + sizeof h > *cap) {
        size_t nc = *cap ? *cap * 2 : 4096;
        while (nc < *len + sizeof h) nc *= 2;
        unsigned char *nb = (unsigned char *) realloc(*buf, nc);
        if (!nb) return false;
        *buf = nb; *cap = nc;
    }
    memcpy(*buf + *len, h, sizeof h); *len += sizeof h;
    return relay_core_conn_save(&c->base, buf, len, cap);
}

void server_handover_formats(unsigned *writes, unsigned *rmin) { *writes = NGWS_HANDOVER_VERSION; *rmin = NGWS_HANDOVER_READS_MIN; }
static void (*ready_hook)(unsigned);
void server_set_ready_hook(void (*fn)(unsigned restored)) { ready_hook = fn; }
static void on_restored(unsigned n) { if (ready_hook) ready_hook(n); }

static bool on_restore(ngws_socket_t *ws, const void *data, size_t len) {
    const unsigned char *d = (const unsigned char *) data;
    ng_conn_t *c = len >= 17 && d[0] <= 16 ? conn_new(ws) : NULL;
    if (!c) return false;
    c->base.ip_len = d[0]; memcpy(c->base.ip, d + 1, 16);
    *(ng_conn_t **) ngws_user(ws) = c;
    if (!ngb_queue_restore(c, d + 17, len - 17)) { *(ng_conn_t **) ngws_user(ws) = NULL; free(c); return false; }
    ng_atomic_fetch_add(&stat_open_conns, 1);
    return true;
}

static void on_drain(ngws_socket_t *ws) {
    ng_conn_t *c = *(ng_conn_t **) ngws_user(ws);
    if (c) ng_atomic_store_explicit(&c->out_buffered, (int) ngws_buffered(ws), NG_MO_RELAXED);
}

/* ------------------------------------------------- read pause / resume --
 * Over the soft budgets (worker_queue_max, conn_pending_max) a connection
 * with fewer than read_pause (config, default 0 = off) messages in flight still gets this one queued,
 * and its socket stops being read until the worker drains (TCP backpressure,
 * as nginx/Envoy apply it): in a reconnect storm every client's first REQs
 * are served instead of refused. The slack is bounded (at most read_pause
 * messages per connection, worker_queue_max + 1/4 per worker) so a storm
 * cannot grow the queue, its latency or the output buffers much past the
 * budget; beyond it, or for a message larger than the whole budget, the
 * message is refused inline as before. Off by default: in the 20k-conn
 * reconnect storm, serving the storm late cost more recovery time, live
 * latency and memory than refusing it (round3-report.md). */
static bool resumable(const ng_conn_t *c) {
    return ngb_worker_queued_bytes(c->base.shard) < opt.worker_queue_max / 2 &&
           ng_atomic_load_explicit(&c->pending, NG_MO_RELAXED) < (opt.conn_pending_max + 1) / 2;
}

static void resume_one(ngws_socket_t *ws, void *arg) {
    (void) arg;
    ng_conn_t *c = *(ng_conn_t **) ngws_user(ws);
    if (!c || resumable(c)) { ngws_resume(ws); return; }
    ngb_worker_want_drained(c->base.shard);
    if (resumable(c)) ngws_resume(ws);       /* drained before the flag was seen */
}

static ngws_task_t resume_task[NG_MAX_IO_LOOPS];
static ng_atomic_bool resume_posted[NG_MAX_IO_LOOPS];
static void resume_run(ngws_task_t *t, ngws_loop_t *l) {
    (void) t;
    ng_atomic_store(&resume_posted[ngws_loop_index(l)], false);
    ngws_loop_foreach_paused(l, resume_one, NULL);
}

static void on_worker_drained(int w) {           /* worker thread */
    (void) w;
    if (!ng_atomic_load(&listening)) return;
    for (int i = 0; i < n_io_loops; i++)
        if (!ng_atomic_exchange(&resume_posted[i], true)) {
            resume_task[i].run = resume_run;
            ngws_loop_post(ngws_server_loop(srv, i), &resume_task[i]);
        }
}

static void on_message(ngws_socket_t *ws, char *data, size_t len, int op) {
    (void) op;
    ng_conn_t *c = *(ng_conn_t **) ngws_user(ws);
    if (!c) return;
    size_t queued = ngb_worker_queued_bytes(c->base.shard) + ngb_message_cost(len);
    int pending = ng_atomic_load_explicit(&c->pending, NG_MO_RELAXED);
    bool over = pending >= opt.conn_pending_max || queued > opt.worker_queue_max;
    if (over && !(pending < opt.read_pause && ngb_message_cost(len) <= opt.worker_queue_max &&
                  queued <= opt.worker_queue_max + opt.worker_queue_max / 4)) {
        shed_inline(ws, data, len);
        return;
    }
    if (!ngb_queue_message(c, data, len)) { shed_inline(ws, data, len); return; }   /* OOM: answer, never drop silently */
    if (over && !ngws_paused(ws)) {
        ngws_pause(ws);
        ng_atomic_fetch_add_explicit(&stat_read_paused, 1, NG_MO_RELAXED);
        ngb_worker_want_drained(c->base.shard);
        if (resumable(c)) ngws_resume(ws);
    }
}

static void on_close(ngws_socket_t *ws, int code) {
    (void) code;
    ng_conn_t *c = *(ng_conn_t **) ngws_user(ws);
    if (!c) return;
    *(ng_conn_t **) ngws_user(ws) = NULL;
    c->ws = NULL;
    ng_atomic_store(&c->base.closed, true);
    ng_atomic_fetch_sub(&stat_open_conns, 1);
    ngb_queue_close(c);                          /* hands over the socket's ref */
}

/* ----------------------------------------------------------------- run --- */

/* stats_log_secs: one live line with the counters otherwise printed only at
 * shutdown (overload, response cache, on-demand fetch). Checkpoint thread. */
static void stats_log(void) {
    char q[256] = "", f[256] = "";
    if (qcache_enabled()) {
        qcache_stats_t qs; qcache_stats(&qs);
        snprintf(q, sizeof q, " qcache_hits=%llu qcache_coalesced=%llu qcache_misses=%llu qcache_cold=%llu qcache_big=%llu"
                 " qcache_stale=%llu qcache_evictions=%llu qcache_entries=%zu qcache_bytes=%zu",
                 qs.hits, qs.coalesced, qs.misses, qs.cold, qs.big, qs.stale, qs.evictions, qs.entries, qs.bytes);
    }
    if (acquire_fetch_enabled()) {
        acquire_stats_t a; acquire_stats(&a);
        snprintf(f, sizeof f, " fetch_asked=%llu fetch_reqs=%llu fetch_events=%llu fetch_timeouts=%llu"
                 " repair_runs=%llu repair_done=%llu repair_failed=%llu repair_need=%llu",
                 a.fetch_asked, a.fetch_reqs, a.fetch_events, a.fetch_timeouts,
                 a.repair_runs, a.repair_done, a.repair_failed, a.repair_need);
    }
    fprintf(stderr, "stats: conns=%llu shed_inline=%llu shed_admission=%llu shed_writer_full=%llu%s%s\n",
            (unsigned long long) ng_atomic_load(&stat_open_conns), (unsigned long long) ng_atomic_load(&stat_shed_loop),
            (unsigned long long) ng_atomic_load(&stat_shed_core), ngb_writer_shed(), q, f);
}

/* The startup line; tools read the port from it ("listening on :N"),
 * which is the kernel's pick for --port 0. */
static struct { int loops, backlog; } listen_info;
static void on_listen(int port) {
    ng_atomic_store(&listening, true);
    fprintf(stderr, "zion (ngws) listening on :%d  io_loops=%d workers=%d query=%d writer=%d backlog=%d\n",
            port, listen_info.loops, n_shards, n_query, ngb_writer_count(), listen_info.backlog);
}

static long usable_cpus(void) {
    /* CPUs this process may run on (taskset/cgroup cpusets), not all online. */
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
#ifdef __linux__
    { cpu_set_t cs; if (sched_getaffinity(0, sizeof(cs), &cs) == 0 && CPU_COUNT(&cs) > 0) ncpu = CPU_COUNT(&cs); }
#endif
    return ncpu < 1 ? 1 : ncpu;
}

/* Listening sockets handed to this process: NG_LISTEN_PID == our pid and
 * NG_LISTEN_FDS "a,b,c" (a restart of this relay), else systemd socket
 * activation (LISTEN_PID == our pid, LISTEN_FDS = n, fds 3..). The variables
 * are removed so nothing downstream sees them. */
static int inherited_fds[NG_MAX_IO_LOOPS];
static int inherit_from_env(void) {
    int n = 0;
    const char *pid = getenv("NG_LISTEN_PID"), *list = getenv("NG_LISTEN_FDS");
    const bool own = pid && list;
    if (!own) { pid = getenv("LISTEN_PID"); list = NULL; }
    if (pid && atol(pid) == (long) getpid()) {
        if (own) {
            for (const char *p = list; *p && n < NG_MAX_IO_LOOPS; ) {
                char *end;
                long fd = strtol(p, &end, 10);
                if (end == p || fd < 3 || fd > 65535) break;
                inherited_fds[n++] = (int) fd;
                p = *end == ',' ? end + 1 : end;
            }
        } else if (getenv("LISTEN_FDS")) {
            long c = atol(getenv("LISTEN_FDS"));
            for (long i = 0; i < c && n < NG_MAX_IO_LOOPS; i++) inherited_fds[n++] = 3 + (int) i;
        }
    }
    unsetenv("NG_LISTEN_PID"); unsetenv("NG_LISTEN_FDS"); unsetenv("LISTEN_PID"); unsetenv("LISTEN_FDS"); unsetenv("LISTEN_FDNAMES");
    return n;
}

/* Live restart: the previous image's saved connections (NG_HANDOVER_FD, a
 * memfd; only with NG_LISTEN_PID naming this process). malloc'd, or NULL. */
/* nip_plugin_fetch_authors: acquire's on-demand fetch (acquire = 1, upstreams open). */
static bool core_fetch_authors(const char (*authors)[65], int n) {
    return acquire_fetch_enabled() && acquire_fetch(NULL, 0, authors, n);
}

static unsigned char *handover_from_env(size_t *len) {
    *len = 0;
    const char *e = getenv("NG_HANDOVER_FD"), *pid = getenv("NG_LISTEN_PID");
    unsigned char *buf = NULL;
    if (e && pid && atol(pid) == (long) getpid()) {
        int fd = atoi(e);
        size_t cap = 0;
        for (;;) {
            if (*len + 65536 > cap) {
                unsigned char *nb = (unsigned char *) realloc(buf, cap = cap ? cap * 2 : 1 << 20);
                if (!nb) { free(buf); buf = NULL; *len = 0; break; }
                buf = nb;
            }
            ssize_t r = read(fd, buf + *len, cap - *len);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            *len += (size_t) r;
        }
        if (fd > 2) close(fd);
    }
    unsetenv("NG_HANDOVER_FD");
    if (buf && !*len) { free(buf); buf = NULL; }
    return buf;
}

/* ------------------------------------------------------------------ TLS --
 * The relay serves wss:// and https:// itself when tls_cert_file and
 * tls_key_file are set (ngws_tls.c); a connection's first byte picks TLS
 * or plain on the same port. Reloaded on SIGHUP and when either file
 * changes (main.c), for new handshakes. */
static ngws_tls_creds_t *tls_load(const ng_config_t *c, bool *ok) {
    *ok = true;
    if (!c->tls_cert_file[0] && !c->tls_key_file[0]) return NULL;
    char err[512];
    ngws_tls_creds_t *t = ngws_tls_creds_load(c->tls_cert_file, c->tls_key_file, err, sizeof err);
    if (!t) { fprintf(stderr, "tls: %s\n", err); *ok = false; }
    return t;
}

bool server_tls_check(const ng_config_t *c) {
    bool ok;
    ngws_tls_creds_release(tls_load(c, &ok));
    return ok;
}

void server_tls_reload(const ng_config_t *c) {
    ngws_server_t *s = __atomic_load_n(&srv, __ATOMIC_ACQUIRE);
    if (!s) return;
    bool ok;
    ngws_tls_creds_t *t = tls_load(c, &ok);
    if (!ok) { fprintf(stderr, "tls: reload failed, the running certificate stays\n"); return; }
    if (t) fprintf(stderr, "tls: reloaded %s (%s)\n", c->tls_cert_file, ngws_tls_creds_describe(t));
    else fprintf(stderr, "tls: not configured any more, new connections are plain only\n");
    ngws_server_set_tls(s, t);
}

static unsigned char *handover_buf;               /* the previous image's connections */
/* The thread stops run once, in order, by one thread at a time: a live
 * restart runs them on the watcher thread while the loops still serve; a
 * SIGTERM meanwhile ends ngws_server_run, whose own stops then wait here. */
static pthread_mutex_t stop_mu = PTHREAD_MUTEX_INITIALIZER;
static bool acq_ready;                 /* guarded by stop_mu */
static unsigned refresh_errors;       /* consecutive failed roster checks while serving */
static int projects_latched;           /* active ng_proj_mode_t (0/1/2) */

static bool reload_projections(void *arg) {
    return storage_runtime_projection_mode(*(const int *) arg);
}

static bool prepare_acquire_reload(void *arg) {
    const ng_config_t *config = *(const ng_config_t **) arg;
    return acquire_prepare(&config->acquire, config->mirror);
}

static bool shards_ready(void *arg) {
    const ng_dsht_t *d = arg;
    int required = 1 + (d->replicas < 0 ? 3 : d->replicas);
    return ngb_writer_count() == required && storage_dsht_ready(required);
}

static bool refresh_acquire(const ng_config_t *next, const ng_config_t *previous, bool discovery) {
    bool ok = false;
    pthread_mutex_lock(&stop_mu);
    if (!acq_ready) {
        pthread_mutex_unlock(&stop_mu);
        return false;
    }
    if (discovery) {
        bool changed;
        if (!ngb_writer_maintenance(acquire_members_changed, &changed)) goto done;
        if (!changed) {
            ok = true;
            goto done;
        }
    }
    if (ng_dsht_enabled(&next->acquire.dsht) != ng_dsht_enabled(&previous->acquire.dsht)) {
        fprintf(stderr, "config reload: changing DSHT storage mode requires a restart\n");
        goto done;
    }
    int next_proj = (int) ng_config_projection_mode(next);
    int prev_proj = projects_latched;
    bool upgrade_projects = next_proj > prev_proj;
    if (upgrade_projects) {
        if (!ngb_writer_maintenance(reload_projections, &next_proj)) goto done;
        if (prev_proj == NG_PROJ_OFF) {
            projector_configure(true);
            if (!projector_start()) {
                (void) ngb_writer_maintenance(reload_projections, &prev_proj);
                projector_configure(false);
                goto done;
            }
        }
        projects_latched = next_proj;
    }
    acquire_stop();
    ok = ngb_writer_maintenance(prepare_acquire_reload, &next) && acquire_start();
    if (!ok) {
        acquire_stop();               /* discard a partly prepared new setup */
        if (!ngb_writer_maintenance(prepare_acquire_reload, &previous) || !acquire_start()) {
            acquire_stop();
            acq_ready = false;
            fprintf(stderr, "config reload: could not restore the previous acquisition sessions\n");
        }
        if (upgrade_projects) {
            if (prev_proj == NG_PROJ_OFF) {
                projector_stop();
                projector_configure(false);
            }
            (void) ngb_writer_maintenance(reload_projections, &prev_proj);
            projects_latched = prev_proj;
        }
    }
done:
    if (discovery && ng_atomic_load(&listening) && next->acquire.dsht.startup_timeout) {
        ng_dsht_t d = next->acquire.dsht;
        bool ready = ngb_writer_maintenance(shards_ready, &d);
        if (ok) refresh_errors = 0;
        else refresh_errors++;
        /* A failed roster query is not a revocation. Retry only while the
         * installed files, writers and acquisition sessions remain valid. */
        if (!ready || !acq_ready || refresh_errors >= 3) {
            fprintf(stderr, "dsht: required shard layout unavailable, stopping (writers=%d, refresh errors=%u)\n",
                    ngb_writer_count(), refresh_errors);
            ng_atomic_store(&shard_failure, true);
            server_stop();
        } else if (!ok) fprintf(stderr, "dsht: retrying failed membership refresh (%u/3)\n", refresh_errors);
    }
    pthread_mutex_unlock(&stop_mu);
    return ok;
}

bool server_acquire_reload(const ng_config_t *next, const ng_config_t *previous) {
    return refresh_acquire(next, previous, false);
}

/* The WoT plugin builds its first snapshot after opening the local files.
 * Let acquisition collect signed evidence before binding the public port. */
static bool await_shards(void) {
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        const ng_config_t *config = ng_cfg();
        ng_dsht_t d = config->acquire.dsht;
        if (!d.startup_timeout) return true;
        if (!refresh_acquire(config, config, true)) {
            fprintf(stderr, "dsht: cannot prepare required shard layout\n");
            return false;
        }
        if (ngb_writer_maintenance(shards_ready, &d)) return true;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - start.tv_sec >= d.startup_timeout) {
            fprintf(stderr, "dsht: startup failed, need self plus %d admitted neighbors with writers, have %d neighbors\n",
                    d.replicas < 0 ? 3 : d.replicas, ngb_writer_count() - 1);
            return false;
        }
        sigset_t pending;
        if (!sigpending(&pending) && (sigismember(&pending, SIGINT) || sigismember(&pending, SIGTERM))) return false;
        struct timespec pause = {0, 500000000L};
        nanosleep(&pause, NULL);
    }
}

void server_refresh_members(void) {
    if (!ng_atomic_load(&listening)) return;
    const ng_config_t *config = ng_cfg();
    if (config->acquire.enabled || ng_dsht_enabled(&config->acquire.dsht))
        (void) refresh_acquire(config, config, true);
}

bool server_run(int port) {
    if (!relay_core_storage() || port < 0 || port > 65535) return false;
    opt = *ng_cfg();
    bool tls_ok;
    ngws_tls_creds_t *tls = tls_load(&opt, &tls_ok);
    if (!tls_ok) return false;
    long ncpu = usable_cpus();
    int n_loops = env_int("NG_IO_THREADS", opt.io_threads ? opt.io_threads : IO_THREADS_AUTO(ncpu));
    int n_workers = env_int("NG_WORKERS", opt.workers ? opt.workers : (int) ncpu);
    if (n_loops > NG_MAX_IO_LOOPS) n_loops = NG_MAX_IO_LOOPS;
    if (n_workers > RELAY_MAX_SHARDS) n_workers = RELAY_MAX_SHARDS;

    signal(SIGPIPE, SIG_IGN);
    nip_plugin_set_https(&core_https_service);
    nip_plugin_set_fetch_authors(core_fetch_authors);
    relay_core_set_publisher(ngb_writer_publish);
    relay_core_set_job_runner(ngb_writer_job);       /* NIP-86 changes: durable before the reply */
    relay_core_set_ip_sweep(sweep_ips);
    relay_core_set_fetcher(acquire_fetch);
    relay_core_set_admission(core_admit);
    relay_core_set_query_bytes_max(opt.conn_outbound_max / 2);
    const char *bv = getenv("NG_BATCH_VERIFY");      /* NG_BATCH_VERIFY=0 disables (A/B benchmarks) */

    n_io_loops = n_loops;
    ngb_workers_on_drained(on_worker_drained, opt.worker_queue_max / 2);
    n_shards = ngb_workers_start(n_workers, !(bv && strcmp(bv, "0") == 0));
    n_query = n_shards > 0 ? ngb_workers_start_queries(env_int("NG_QUERY_THREADS", opt.query_threads < 0 ? n_shards : opt.query_threads)) : 0;
    if (opt.stats_log_secs > 0) ngb_writer_set_periodic(stats_log, opt.stats_log_secs);
    bool ok = n_shards > 0 && ngb_writer_start(opt.writer_queue_max);
    if (!ok) fprintf(stderr, "server: could not start worker/writer threads\n");

    if (ok) {
        ngws_config_t cfg; memset(&cfg, 0, sizeof(cfg));
        cfg.port = port;
        cfg.loops = n_loops;
        cfg.max_payload = ng_lim()->max_message_length;
        cfg.max_backpressure = opt.conn_outbound_max;
        cfg.max_total_backlog = opt.total_outbound_max;
        cfg.listen_backlog = opt.listen_backlog;
        cfg.idle_timeout = (unsigned) env_int("NG_IDLE_TIMEOUT", 120);
        cfg.handshake_timeout = 16;
        cfg.max_http_body = 64 << 10;                /* NIP-86 requests */
        cfg.user_size = sizeof(ng_conn_t *);
        cfg.on_open = on_open; cfg.on_message = on_message; cfg.on_close = on_close; cfg.on_drain = on_drain;
        cfg.on_http = on_http;
        cfg.plain_ok = rl_plain_allowed;             /* plain ws:// / http:// only from loopback (and plain_allow_from) */
        cfg.on_listen = on_listen;
        cfg.restore = handover_buf = handover_from_env(&cfg.restore_len);   /* before inherit_from_env clears NG_LISTEN_PID */
        cfg.n_inherit = inherit_from_env(); cfg.inherit_fds = inherited_fds;
        cfg.stop_grace_ms = (unsigned) env_int("NG_STOP_GRACE_MS", 1000);   /* clients get this long to answer Close(1001) */
        cfg.on_save = on_save; cfg.on_restore = on_restore; cfg.on_restored = on_restored;
        ngws_server_t *created = ngws_server_create(&cfg);
        if (created && tls) {
            fprintf(stderr, "tls: serving wss:// and https:// (%s); plain ws:// only from loopback%s\n", ngws_tls_creds_describe(tls),
                    ng_cfg()->policy.plain_allow_from[0] ? " and plain_allow_from" : "");
            ngws_server_set_tls(created, tls); tls = NULL;
        } else if (created) {
            fprintf(stderr, "tls: no certificate (tls_cert_file / tls_key_file not set): plain ws:// is served to loopback only "
                    "(127.0.0.1, ::1)%s, every other client is refused with 426. Set both keys to serve the public.\n",
                    ng_cfg()->policy.plain_allow_from[0] ? " and plain_allow_from" : "");
        }
        __atomic_store_n(&srv, created, __ATOMIC_RELEASE);   /* the restart watcher reads it from its own thread */
        if (srv) { ngb_outbox_set_server(srv); relay_conn_set_body_commit(ngb_outbox_commit_refs); }
        /* after srv exists: workers admit acquired EVENTs against its backlog */
        if (srv && !projector_start()) { fprintf(stderr, "server: could not start the projector thread\n"); ok = false; }
        if (srv && ok && !nip_plugins_start()) ok = false;      /* background plugin work (the NIP-05 verifier) */
        /* Resolve cached identities with the first WoT snapshot before any
         * upstream can submit new events during the initial rebalance. */
        if (srv && ok && opt.acquire.dsht.startup_timeout && opt.wot.enabled) {
            const ng_config_t *current = ng_cfg();
            acquire_stop();
            ok = ngb_writer_maintenance(prepare_acquire_reload, &current);
        }
        if (srv && ok && !acquire_start()) { fprintf(stderr, "server: could not start the acquisition thread\n"); ok = false; }
        else if (srv && ok) {
            pthread_mutex_lock(&stop_mu);
            acq_ready = true;
            projects_latched = (int) ng_config_projection_mode(&opt);
            pthread_mutex_unlock(&stop_mu);
        }
        if (srv && ok && !await_shards()) ok = false;
        if (srv && ok && segment_import_requested() && !segment_import_begin()) ok = false;   /* --segment-import */
        listen_info.loops = n_loops; listen_info.backlog = ngws_listen_backlog(&cfg);
        ok = ok && srv && ngws_server_run(srv);
        ng_atomic_store(&listening, false);
        if (ng_atomic_load(&shard_failure)) ok = false;
        free(handover_buf); handover_buf = NULL;
    }

    pthread_mutex_lock(&stop_mu);
    acq_ready = false;
    nip_plugins_stop();         /* before the writer: its last job still completes */
    segment_import_stop();      /* like acquire: before the workers and writer stop (no-ops after a live restart stopped them) */
    acquire_stop();             /* its last EVENTs still reach the workers and writer */
    projector_stop();
    ngb_writer_stop();          /* still hands broadcasts to the workers */
    ngb_workers_stop();
    pthread_mutex_unlock(&stop_mu);
    if (srv) {
        ngws_stats_t ns; ngws_server_stats(srv, &ns);
        fprintf(stderr, "overload: shed_inline=%llu shed_admission=%llu shed_writer_full=%llu "
                "closed_conn_limit=%llu closed_total_limit=%llu batch_verified=%llu read_paused=%llu\n",
                (unsigned long long) ng_atomic_load(&stat_shed_loop), (unsigned long long) ng_atomic_load(&stat_shed_core),
                ngb_writer_shed(), ns.closed_conn_limit, ns.closed_total_limit, ngb_workers_preverified(),
                (unsigned long long) ng_atomic_load(&stat_read_paused));
    }
    if (qcache_enabled()) {
        qcache_stats_t qs; qcache_stats(&qs);
        fprintf(stderr, "qcache: hits=%llu coalesced=%llu misses=%llu cold=%llu big=%llu stale=%llu bypass=%llu evictions=%llu entries=%zu bytes=%zu\n",
                qs.hits, qs.coalesced, qs.misses, qs.cold, qs.big, qs.stale, qs.bypass, qs.evictions, qs.entries, qs.bytes);
        qcache_shutdown();
    }
    relay_core_shutdown();
    ngb_outbox_pool_drain();
    ngws_tls_creds_release(tls);                 /* not handed to a server */
    return ok;
}

void server_stop(void) {
    if (srv) ngws_server_stop(srv);
}

static void sleep_ms(long ms) { struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }

/* Live restart, the restart watcher's thread (header comment). Every step
 * is bounded; after a bound the next step runs anyway (a step that cannot
 * finish loses at most the connections it holds, never a commit). */
bool server_stop_for_restart(void) {
    if (!ng_atomic_load(&listening)) return false;
    ngws_server_t *s = __atomic_load_n(&srv, __ATOMIC_ACQUIRE);
    if (!s) return false;
    /* Plugin threads first, while every connection is still served: a NIP-05
     * lookup in flight (up to its 5 s timeout) finishes without pausing
     * clients, and its writer job still completes. A kind 0 queued after
     * this is answered "queued" and checked when the client publishes it
     * again (the queue is memory only). */
    pthread_mutex_lock(&stop_mu);
    nip_plugins_stop();
    pthread_mutex_unlock(&stop_mu);
    /* Quiesce: stop accepting (the kernel queues connects) but keep serving
     * every established connection while the TLS handshakes, HTTP requests
     * awaiting a reply and closing sockets in flight finish. Nobody is
     * paused by this wait; the bound only decides when a straggler is
     * given up on. */
    if (!ngws_server_quiesce(s)) return false;
    long wait_ms = env_int("NG_RESTART_WAIT_MS", 5000), waited_q = 0;
    for (; !ngws_server_quiet(s) && waited_q < wait_ms; waited_q += 2) sleep_ms(2);
    if (waited_q >= wait_ms) fprintf(stderr, "restart: %d handshake(s) / request(s) still in flight after %ld ms: they will be closed\n", ngws_server_inflight(s), wait_ms);
    else if (waited_q) fprintf(stderr, "restart: handshakes and requests in flight finished in %ld ms (connections kept serving)\n", waited_q);
    if (!ngws_server_freeze(s)) return false;
    pthread_mutex_lock(&stop_mu);
    acq_ready = false;
    long grace = env_int("NG_STOP_GRACE_MS", 1000);
    fprintf(stderr, "restart: freezing connections (stragglers get %ld ms)\n", grace);
    for (long t = 0; !ngws_server_frozen(s) && t < grace + 2000; t += 2) sleep_ms(2);
    segment_import_stop();
    acquire_stop();
    projector_stop();
    long waited = 0;
    for (; !ngb_workers_idle() && waited < 10000; waited++) sleep_ms(1);
    if (waited >= 10000) fprintf(stderr, "restart: workers still busy after 10 s, stopping them anyway\n");
    ngb_writer_stop();          /* last commits and their OKs; broadcasts to the workers */
    ngb_workers_stop();         /* last broadcasts to the loops */
    ngws_server_handover(s);    /* the loops save their sockets and exit */
    pthread_mutex_unlock(&stop_mu);
    return true;
}

bool server_handover_env(void) {
    int fds[NG_MAX_IO_LOOPS], n = srv ? ngws_server_listeners(srv, fds, NG_MAX_IO_LOOPS) : 0;
    if (n <= 0) return false;
    size_t hl = 0;
    const unsigned char *hd = (const unsigned char *) ngws_server_handover_data(srv, &hl);
#ifdef __linux__
    if (hd) {
        int mfd = (int) memfd_create("ng-handover", 0);  /* not close-on-exec */
        size_t at = 0;
        while (mfd >= 0 && at < hl) {
            ssize_t w = write(mfd, hd + at, hl - at);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { close(mfd); mfd = -1; break; }
            at += (size_t) w;
        }
        char v[16];
        if (mfd >= 0 && lseek(mfd, 0, SEEK_SET) == 0) {
            snprintf(v, sizeof v, "%d", mfd);
            setenv("NG_HANDOVER_FD", v, 1);
        } else fprintf(stderr, "restart: could not write the connection state, its clients reconnect\n");
    }
#else
    (void) hd;
#endif
    char list[NG_MAX_IO_LOOPS * 6 + 1], pid[24];
    size_t at = 0;
    for (int i = 0; i < n; i++) at += (size_t) snprintf(list + at, sizeof list - at, "%s%d", i ? "," : "", fds[i]);
    snprintf(pid, sizeof pid, "%ld", (long) getpid());
    return setenv("NG_LISTEN_FDS", list, 1) == 0 && setenv("NG_LISTEN_PID", pid, 1) == 0;
}
