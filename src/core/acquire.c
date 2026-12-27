/* acquire - see acquire.h. */
#include "acquire.h"
#include "relay_wire.h"

#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "acquire_tls.h"
#include "crypto.h"
#include "dsht.h"
#include "json_lite.h"
#include "known_participants.h"
#include "libusockets.h"
#include "internal/internal.h"          /* LIBUS_SOCKET_READABLE/WRITABLE for read pausing */
#define AQ_READABLE ((int) LIBUS_SOCKET_READABLE)
#define AQ_WRITABLE ((int) LIBUS_SOCKET_WRITABLE)
#include "ngb_conn.h"
#include "ngb_workers.h"
#include "ngb_writer.h"
#include "platform/ng_alloc.h"
#include "platform/ng_atomic.h"
#include "relay_conn_internal.h"
#include "relay_core.h"
#include "ring.h"
#include "storage.h"
#include "storage_dsht.h"
#include "storage_index.h"
#include "ws_proto.h"
#include "negentropy.h"
#include "json_util.h"
#include "hex.h"
#include "pushq.h"
#include "event_tags.h"
#include "nips/nip_plugin.h"
#include "ngb_outbox.h"
#include "dedupe.h"
#include "nips/wot.h"

#define TICK_MS        100
#define PERSIST_MS     1000
#define PING_MS        60000
#define SOCK_TIMEOUT_S 300          /* nothing received for this long: reconnect */
#define HS_MAX         8192         /* upstream handshake response bytes */
#define SUB_LIVE       "ngl"
#define SUB_BACK       "ngb"
#define SUB_TGT        "ngt"        /* + chunk index: targeted (author interest) REQs */
#define T_MAX_SUBS     256          /* array size for the targeted REQs of one upstream (strfry's own limit is 200) */
#define INFO_MAX       (128u * 1024)   /* NIP-11 document bytes read */
/* What an upstream is assumed to take when its NIP-11 states nothing: strfry's defaults (strfry.conf
 * maxSubsPerConnection 200, maxWebsocketPayloadSize 131072; its maxFilterLimit 500 is acquire_backfill_limit). */
#define DEF_SUBS       200
#define DEF_MSG_LEN    131072
/* The least time between two REQ starts to one upstream while chunks rotate: haven's one second between
 * requests ("avoid bombarding relays", import.go:153-156). */
#define REQ_PAUSE_MS   1000
#define TB_TEST(a, k)  (((a)[(k) >> 6] >> ((k) & 63)) & 1u)
#define TB_SET(a, k)   ((a)[(k) >> 6] |= (uint64_t) 1 << ((k) & 63))
#define TB_CLR(a, k)   ((a)[(k) >> 6] &= ~((uint64_t) 1 << ((k) & 63)))
#define SUB_FETCH      "ngf"        /* on-demand fetch of what a local REQ missed (Phase D) */
#define F_MAX_PENDING  256          /* ids / authors waiting for the next fetch REQ (each list) */
#define F_PER_REQ      100          /* ids and authors per fetch REQ (each) */
#define F_TIMEOUT_MS   15000        /* a fetch REQ without EOSE by then is closed */
#define F_RECENT       4096         /* recently asked items (dedupe / negative cache) */
#define F_RECENT_S     600          /* an item asked is not asked again for this long */
#define SUB_REPAIR     "ngr"        /* NIP-77 repair session (acquire_repair_secs) */
#define R_TIMEOUT_MS   30000        /* a repair step without an answer by then is abandoned */
#define R_FRAME_LIMIT  60000
#define HINT_MAX_FAILURES 3         /* consecutive failures: a hinted session retires; the relay is proposed
                                     * again after its backoff (relay_source.retry_at: 2^failures min, <= 24 h) */

static char participants_path[PATH_MAX];    /* prepared before the acquire thread starts */

enum { S_IDLE = 0, S_CONNECTING, S_HANDSHAKE, S_OPEN };
enum { BF_NONE = 0, BF_ACTIVE = 1, BF_DONE = 2 };

/* The connection-like producer the worker sees for one upstream socket.
 * Freed by its last reference (vc_destroy); the session it names is static. */
typedef struct {
    ng_conn_t c;                    /* must be first */
    int sess;
    int64_t relay_id;               /* the session's relay when opened (a hinted slot can be reused) */
    unsigned long epoch;            /* old worker replies must not flag a rebuilt session */
    ng_atomic_int inflight;         /* EVENTs queued to the worker without an answer yet */
} vconn_t;

/* One outstanding ngf per socket. Slow peers queue separately so they cannot
 * replace their in-flight REQ or hold up the other parallel lookups. */
typedef struct {
    char ids[F_MAX_PENDING][65], authors[F_MAX_PENDING][65];
    int ni, na;
} fetch_queue_t;

typedef struct {
    /* configuration: immutable after acquire_prepare for the configured
     * upstreams; a hinted slot is (re)initialised on the acquisition thread
     * under int_mu (int_run reads relay_id / retired under it) */
    bool dyn, retired;                           /* hinted session; retired (slot reusable) */
    bool inspect, discovered;  /* NIP-11 only, or a peer learned via WSS */
    bool probe;                                  /* the ring probe: one NIP-11 GET, then retired (XΞS t98u) */
    int fails;                                   /* consecutive connect / handshake failures */
    char url[256], host[256], path[256];
    bool v6;                                     /* host is an IPv6 literal (bracketed in Host:) */
    bool tls, ip_lit;                            /* wss://; host is an IP literal (no SNI / name check) */
    int port;
    int64_t relay_id;
    /* acquisition thread only */
    struct us_socket_t *s;
    int state;
    aq_tls_t *tl;                                /* wss: the TLS engine while the socket is open */
    bool tl_busy, tl_drop, tl_dead;              /* in tls_pump / freed by sess_reset meanwhile / close at the next tick */
    vconn_t *vc;
    char key[32];
    unsigned char *rbuf; size_t rlen, rcap;      /* handshake bytes / partial frame */
    unsigned char *msg; size_t mlen, mcap;       /* fragmented message */
    bool in_msg;
    char *obuf; size_t olen, ocap;               /* output the kernel did not take */
    long long conn_t0_ms;                        /* the connect call returned (DNS done): RTT = on_open - this */
    int rtt_ms;                                  /* latest TCP connect time */
    long long rtt_at_ms;
    long long next_connect_ms, last_rx_ms, last_ping_ms, last_persist_ms, sec_start_ms;
    int backoff_ms;
    bool paused, paused_rate;
    size_t sec_bytes;
    storage_cursor_t live, bf;                   /* durable state as last persisted */
    bool have_live;
    long long live_sent_max;                     /* newest created_at sent on this socket (live) */
    long long live_floor;                        /* oldest time to backfill for this live REQ */
    bool live_eose, live_open;
    int live_hist_n; long long live_hist_min;    /* events before the live EOSE */
    bool bf_open;
    int bf_page_n; long long bf_page_min, bf_req_since, bf_req_until, bf_next_until;
    bool bf_pending;                             /* a finished page waits for its OKs before persisting */
    long long resub_at_ms; int resub_backoff_ms; /* after an upstream CLOSED */
    int bf_pending_state;
    /* targeted subscriptions (Phase C): the authors of interest for this relay */
    char *t_list; int t_count;                   /* applied list: "hex","hex",... */
    uint8_t t_fp[32];                            /* of the list as the store gave it (order: nearest ring first) */
    storage_mark_t *t_mark;                      /* per author of t_list (sorted by it): what this upstream gave of him, (lo, t]; t = 0 never */
    int t_nsubs; uint64_t t_open[T_MAX_SUBS / 64], t_eose[T_MAX_SUBS / 64];   /* slot bitsets */
    long long t_pause_ms;                        /* rotation: the next REQ may start from here */
    /* chunks of t_list (XΞS t94u): authors [c * t_per, (c + 1) * t_per). Up to the REQ slots they are all
     * open at once; more than that are polled in turn (t_rot). */
    int t_per, t_chunks, t_next, t_log;
    bool t_rot, t_relimit;
    struct tslot { int chunk, n, pk; bool done, back, pend, fin; long long since, until, t0, min, mark_ms, pend_lo; } t_slot[T_MAX_SUBS];   /* chunk -1: idle; pk: PK_BACK / PK_GAP / PK_TOP */
    /* what the upstream takes (NIP-11 limitation, read at connect; 0 = not stated) */
    int lim_subs, lim_msg, lim_limit;
    bool lim_tried, hs_info, info_done;          /* asked / the handshake in flight is the NIP-11 GET / it finished */
    /* handed over by the writer (int_run), under int_mu */
    char *t_new; int t_new_count; bool t_new_ready; storage_mark_t *t_new_marks; uint8_t t_new_fp[32];
    /* on-demand fetch: one REQ at a time (acquisition thread) */
    bool f_open; long long f_sent_ms;
    fetch_queue_t *f_wait;
    /* NIP-77 repair (acquisition thread): the local snapshot and initiator */
    neg_storage_t r_st; neg_t r_ne; bool r_open; long long r_next_ms, r_sent_ms; int r_fails;
    /* role (mirroring: docs/ARCHITECTURE.md "Mirroring") */
    bool acq;                                    /* an acquire upstream: targeted, fetch, repair as configured */
    bool pull;                                   /* a mirror pulling with its own filter (live + backfill) */
    int mi;                                      /* its push state mir[mi], -1 none */
    bool auth;                                   /* answer NIP-42 challenges with the relay key */
    bool authed; char auth_id[65];               /* our AUTH event and whether the upstream took it */
    int peer;                                    /* 1-based configured Zion storage peer, 0 otherwise */
    long long verified_ms;                       /* successful NIP-11 store proof for this connection */
    const char *fbody; uint8_t ffp[32]; bool fbody_owned; /* filter body; owned for mirror filters */
    /* any thread */
    ng_atomic_bool refused;                      /* an EVENT was not stored: replay */
    ng_atomic_bool down;                         /* the last connect failed (the ring skips it; int_run reads it) */
} sess_t;

static ng_acquire_t A;
static bool targeted_on;                         /* acquire_interest set and the filter names no authors */
static pthread_mutex_t int_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t session_mu = PTHREAD_MUTEX_INITIALIZER; /* prepare/stop vs mirror metrics */
static bool int_pending, int_closed;
static unsigned long acq_epoch;                  /* guarded by int_mu */
static long long next_interest_ms;
static unsigned long interest_gen_seen;         /* nip_plugin_interest_gen when the lists were last asked for */
static bool wot_targeted;                        /* the authors of interest are the web of trust (wot = on, no acquire_interest) */
#define N_SESS (NG_ACQ_MAX_RELAYS + NG_MIRROR_MAX + NG_DSHT_PEERS)
static sess_t sess[N_SESS + 1];                  /* + the ring probe slot (PROBE) */
static int n_sess;                               /* slots in use (written under int_mu) */
static int n_static;                             /* the configured upstreams: sess[0, n_static) */
#define WHO(s) ((s)->acq ? "acquire" : "mirror")
/* hinted relays proposed by int_run, taken by the acquisition thread (int_mu) */
typedef struct {
    int64_t relay_id; char url[256]; char *list; int count; storage_mark_t *marks; uint8_t fp[32];
    storage_cursor_t live, bf; bool have_live; int authors; bool ring;
} hint_t;
static hint_t hints[NG_ACQ_MAX_RELAYS];
static int n_hints;
static char *filter_body;                        /* acquire_filter without its outer braces */
static uint8_t filter_fp[32];

static struct us_loop_t *loop;
static struct us_socket_context_t *ctx;
static struct us_timer_t *timer;
static pthread_t th;
static bool started;
static bool acq_tls_ready;
static ng_atomic_bool stopping;
static bool stopped_sockets;

static ng_atomic_ullong st_events, st_accepted, st_dup, st_rejected, st_refused, st_connects, st_disconnects, st_eose,
                        st_paused, st_closed, st_t_reqs, st_t_dropped,
                        st_f_asked, st_f_reqs, st_f_events, st_f_timeouts,
                        st_r_runs, st_r_done, st_r_failed, st_r_need;

void acquire_stats(acquire_stats_t *o) {
    o->events = ng_atomic_load(&st_events); o->accepted = ng_atomic_load(&st_accepted);
    o->duplicate = ng_atomic_load(&st_dup); o->rejected = ng_atomic_load(&st_rejected);
    o->refused = ng_atomic_load(&st_refused); o->connects = ng_atomic_load(&st_connects);
    o->disconnects = ng_atomic_load(&st_disconnects); o->eose = ng_atomic_load(&st_eose);
    o->paused = ng_atomic_load(&st_paused); o->closed = ng_atomic_load(&st_closed);
    o->targeted_reqs = ng_atomic_load(&st_t_reqs); o->targeted_dropped = ng_atomic_load(&st_t_dropped);
    o->fetch_asked = ng_atomic_load(&st_f_asked); o->fetch_reqs = ng_atomic_load(&st_f_reqs);
    o->fetch_events = ng_atomic_load(&st_f_events); o->fetch_timeouts = ng_atomic_load(&st_f_timeouts);
    o->repair_runs = ng_atomic_load(&st_r_runs); o->repair_done = ng_atomic_load(&st_r_done);
    o->repair_failed = ng_atomic_load(&st_r_failed); o->repair_need = ng_atomic_load(&st_r_need);
}

static void ws_send(sess_t *s, int op, const char *data, size_t len);
static void send_close(sess_t *s, const char *sub);
static long long wall_s(void);

/* ------------------------------------------------ on-demand fetch ------ */
/* A local REQ asked for event ids, or for the profile / relay list / follow
 * list of authors, that this relay does not have (relay_core: misses).
 * Exact IDs alone do not identify author shards. Ask all open sessions for
 * those; plan author batches with signed outboxes and the ring, as for the
 * sustained subscriptions. What comes back takes the same
 * ingestion path as everything else and reaches the asking client through
 * its still-open subscription. Each item is asked at most once per
 * F_RECENT_S (a small hash of recent asks), at most F_MAX_PENDING wait,
 * and only while some upstream is open. */
static pthread_mutex_t f_mu = PTHREAD_MUTEX_INITIALIZER;
static char f_ids[F_MAX_PENDING][65], f_aut[F_MAX_PENDING][65];
static int f_nids, f_naut;
static struct { uint64_t key; long long at; } f_recent[F_RECENT];
static ng_atomic_bool fetch_on;
static ng_atomic_int n_open;                     /* acquire sessions in S_OPEN */
static pthread_mutex_t wake_mu = PTHREAD_MUTEX_INITIALIZER;
static bool wake_ok;                             /* the loop exists (under wake_mu) */

static uint64_t f_key(char type, const char *hex) {
    uint64_t h = 1469598103934665603ull ^ (unsigned char) type;
    for (int i = 0; i < 64; i++) { h ^= (unsigned char) hex[i]; h *= 1099511628211ull; }
    return h ? h : 1;
}

/* worker threads: true when at least one item is now being fetched (newly
 * queued, or asked less than F_TIMEOUT_MS ago - its answer may still come) */
static bool f_enqueue(char type, const char *hex, long long now_s) {
    uint64_t k = f_key(type, hex);
    size_t slot = (size_t) (k % F_RECENT);
    if (f_recent[slot].key == k && now_s - f_recent[slot].at < F_RECENT_S)
        return now_s - f_recent[slot].at <= F_TIMEOUT_MS / 1000;
    char (*q)[65] = type == 'i' ? f_ids : f_aut;
    int *n = type == 'i' ? &f_nids : &f_naut;
    if (*n >= F_MAX_PENDING) return false;
    memcpy(q[(*n)++], hex, 65);
    f_recent[slot].key = k; f_recent[slot].at = now_s;
    ng_atomic_fetch_add(&st_f_asked, 1);
    return true;
}

bool acquire_fetch_enabled(void) { return ng_cfg()->acquire.enabled && ng_atomic_load(&fetch_on); }

bool acquire_fetch(const char (*ids)[65], int nids, const char (*authors)[65], int naut) {
    if (!acquire_fetch_enabled() || ng_atomic_load(&n_open) <= 0) return false;
    long long now_s = wall_s();
    bool any = false;
    pthread_mutex_lock(&f_mu);
    for (int i = 0; i < nids; i++) any |= f_enqueue('i', ids[i], now_s);
    for (int i = 0; i < naut; i++) any |= f_enqueue('a', authors[i], now_s);
    pthread_mutex_unlock(&f_mu);
    if (any) {
        pthread_mutex_lock(&wake_mu);
        if (wake_ok) us_wakeup_loop(loop);
        pthread_mutex_unlock(&wake_mu);
    }
    return any;
}

static void f_list(char *b, size_t *n, char (*q)[65], int cnt) {
    for (int i = 0; i < cnt; i++) {
        if (i) b[(*n)++] = ',';
        b[(*n)++] = '"'; memcpy(b + *n, q[i], 64); *n += 64; b[(*n)++] = '"';
    }
}

static void plan_fetch(char (*ids)[65], int ni, char (*aut)[65], int na);

static void send_fetch(sess_t *s, long long now) {
    fetch_queue_t *q = s->f_wait;
    if (!q || s->f_open || (!q->ni && !q->na)) return;
    int ni = q->ni < F_PER_REQ ? q->ni : F_PER_REQ;
    int na = q->na < F_PER_REQ ? q->na : F_PER_REQ;
    /* Allow for the fixed JSON and both filters. */
    int room = s->lim_msg ? (s->lim_msg - 64) / 67 : F_PER_REQ * 2;
    if (room < 1) return;
    if (ni > room) ni = room;
    if (na > room - ni) na = room - ni;
    char b[128 + F_PER_REQ * 2 * 67];
    size_t n = (size_t) snprintf(b, sizeof b, "[\"REQ\",\"" SUB_FETCH "\"");
    if (ni) { memcpy(b + n, ",{\"ids\":[", 9); n += 9; f_list(b, &n, q->ids, ni); memcpy(b + n, "]}", 2); n += 2; }
    if (na) {
        memcpy(b + n, ",{\"authors\":[", 13); n += 13; f_list(b, &n, q->authors, na);
        n += (size_t) snprintf(b + n, sizeof b - n, "],\"kinds\":[0,3,10002]}");
    }
    b[n++] = ']';
    q->ni -= ni; memmove(q->ids, q->ids + ni, (size_t) q->ni * 65);
    q->na -= na; memmove(q->authors, q->authors + na, (size_t) q->na * 65);
    s->f_open = true; s->f_sent_ms = now;
    ws_send(s, WS_OP_TEXT, b, n);
    ng_atomic_fetch_add(&st_f_reqs, 1);
}

/* Acquisition thread: dispatch a batch without waiting on any remote EOSE. */
static void take_fetch(long long now) {
    if (ng_atomic_load(&n_open) <= 0) return;
    for (int i = 0; i < n_sess; i++) {
        sess_t *s = &sess[i];
        if (s->f_open && now - s->f_sent_ms >= F_TIMEOUT_MS) {
            send_close(s, SUB_FETCH);
            s->f_open = false;
            ng_atomic_fetch_add(&st_f_timeouts, 1);
        }
    }
    pthread_mutex_lock(&f_mu);
    static char ids[F_PER_REQ][65], aut[F_PER_REQ][65];
    int ni = f_nids < F_PER_REQ ? f_nids : F_PER_REQ, na = f_naut < F_PER_REQ ? f_naut : F_PER_REQ;
    memcpy(ids, f_ids, (size_t) ni * 65); memcpy(aut, f_aut, (size_t) na * 65);
    memmove(f_ids, f_ids + ni, (size_t) (f_nids - ni) * 65); f_nids -= ni;
    memmove(f_aut, f_aut + na, (size_t) (f_naut - na) * 65); f_naut -= na;
    pthread_mutex_unlock(&f_mu);
    if (ni || na) plan_fetch(ids, ni, aut, na);
    for (int i = 0; i < n_sess; i++) {
        sess_t *s = &sess[i];
        if (!s->retired && s->acq && s->state == S_OPEN && s->vc) send_fetch(s, now);
    }
}

static long long mono_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static long long wall_s(void) { return (long long) time(NULL); }

/* Coalesce a burst of membership / WoT changes instead of waiting a full
 * periodic refresh. Called only by the acquisition loop. */
static void refresh_soon(long long now) {
    if (next_interest_ms > now + 1000) next_interest_ms = now + 1000;
}

/* ---------------------------------------------------- NIP-77 repair ---- */
/* Every acquire_repair_secs per configured upstream (after its live EOSE):
 * reconcile the acquire_filter window [now - acquire_repair_window_secs,
 * now - 60] with the upstream over NIP-77 and queue what it has and we do
 * not on the on-demand fetch path (bounded: F_MAX_PENDING, asked once per
 * F_RECENT_S). This catches what live + backfill cannot see: events
 * published upstream late with a created_at before the live REQ's since
 * (backdated or delayed). The local set is read on this thread's own
 * read-only connection in one statement (bounded: acquire_repair_max_items)
 * before anything is sent, so no read transaction waits on the network.
 * Events are never uploaded (direction down only). An upstream without
 * NIP-77 (NEG-ERR, a NOTICE and no answer) backs off exponentially. */
static bool r_db;                                /* this thread's read connection is open */

static void r_end(sess_t *s, bool ok, long long now) {
    if (s->r_open && s->state == S_OPEN) {
        char b[48]; int n = snprintf(b, sizeof b, "[\"NEG-CLOSE\",\"" SUB_REPAIR "\"]");
        ws_send(s, WS_OP_TEXT, b, (size_t) n);
    }
    s->r_open = false;
    neg_storage_free(&s->r_st);
    if (ok) { s->r_fails = 0; ng_atomic_fetch_add(&st_r_done, 1); }
    else { if (s->r_fails < 6) s->r_fails++; ng_atomic_fetch_add(&st_r_failed, 1); }
    s->r_next_ms = now + (long long) A.repair_secs * 1000 * (1LL << (ok ? 0 : s->r_fails));
}

static neg_storage_t *r_cur;                     /* the snapshot r_start is filling */

static void r_add(const char *json, const event_t *ev) {
    (void) json;
    uint8_t id[32]; size_t n = 0;
    if (!r_cur || ev->created_at < 0 || !hex_to_bytes(ev->id, 64, id, sizeof id, &n) || n != 32) return;
    if (!neg_storage_add(r_cur, (uint64_t) ev->created_at, id)) r_cur = NULL;   /* OOM: abandon */
}
static void r_send_msg(sess_t *s, bool open, const char *flt, const neg_buf_t *out) {
    char *hex = bytes_to_hex(out->p, out->len);
    if (!hex) return;
    size_t cap = strlen(hex) + (flt ? strlen(flt) : 0) + 64;
    char *b = (char *) malloc(cap);
    if (b) {
        int n = open ? snprintf(b, cap, "[\"NEG-OPEN\",\"" SUB_REPAIR "\",%s,\"%s\"]", flt, hex)
                     : snprintf(b, cap, "[\"NEG-MSG\",\"" SUB_REPAIR "\",\"%s\"]", hex);
        if (n > 0 && (size_t) n < cap) ws_send(s, WS_OP_TEXT, b, (size_t) n);
        free(b);
    }
    free(hex);
}

static void r_start(sess_t *s, long long now) {
    storage_context_t *st = relay_core_storage();
    s->r_next_ms = now + (long long) A.repair_secs * 1000;
    if (!st || !st->scan_records) return;
    if (!r_db) { if (st->thread_open && !st->thread_open(true)) return; r_db = true; }
    long long until = wall_s() - 60, since = until - A.repair_window_secs;
    size_t cap = strlen(s->fbody) + 128;
    char *flt = (char *) malloc(cap);
    if (!flt) return;
    int fl = snprintf(flt, cap, "{%s%s\"since\":%lld,\"until\":%lld}", s->fbody, s->fbody[0] ? "," : "",
                      since < 0 ? 0 : since, until);
    if (fl <= 0 || (size_t) fl >= cap) { free(flt); return; }
    filter_t f;
    if (!json_parse_filter(flt, &f)) { free(flt); return; }
    neg_storage_init(&s->r_st);
    r_cur = &s->r_st;
    bool over = false;
    ng_status_t rc = st->scan_records(&f, (size_t) A.repair_max_items, r_add, &over);
    bool oom = r_cur == NULL;
    r_cur = NULL;
    filter_release(&f);
    ng_atomic_fetch_add(&st_r_runs, 1);
    if (rc != NG_OK || over || oom) {
        if (over) fprintf(stderr, "acquire: %s repair window holds more than acquire_repair_max_items: skipped\n", s->url);
        r_end(s, false, now);
        return;
    }
    neg_storage_seal(&s->r_st);
    const char *err = NULL;
    neg_buf_t out = {0};
    if (!neg_init(&s->r_ne, &s->r_st, R_FRAME_LIMIT, &err) || !neg_initiate(&s->r_ne, &out, &err)) {
        neg_buf_free(&out); free(flt); r_end(s, false, now); return;
    }
    s->r_open = true; s->r_sent_ms = now;
    r_send_msg(s, true, flt, &out);              /* the NEG-OPEN carries the filter text */
    free(flt);
    neg_buf_free(&out);
}

static void r_on_msg(sess_t *s, jstr_t hexv) {
    long long now = mono_ms();
    char *hex = NULL; size_t hl = 0;
    uint8_t *q = NULL; size_t qn = 0;
    if (hexv.len >= 2 && hexv.buf[0] == '"') { hex = (char *) hexv.buf + 1; hl = hexv.len - 2; }
    if (!hex || !hl || (hl & 1) || !(q = (uint8_t *) malloc(hl / 2)) || !hex_to_bytes(hex, hl, q, hl / 2, &qn)) {
        free(q); r_end(s, false, now); return;
    }
    neg_buf_t out = {0};
    neg_ids_t have = {0}, need = {0};
    const char *err = NULL;
    bool ok = neg_reconcile_ids(&s->r_ne, q, qn, &out, &have, &need, &err);
    free(q);
    if (ok && need.n) {
        long long now_s = wall_s();
        bool any = false;
        char h[65];
        pthread_mutex_lock(&f_mu);
        for (size_t i = 0; i < need.n; i++) {
            hex_encode(need.v[i], 32, h);
            any |= f_enqueue('i', h, now_s);
        }
        pthread_mutex_unlock(&f_mu);
        ng_atomic_fetch_add(&st_r_need, (unsigned long long) need.n);
        (void) any;
    }
    neg_ids_free(&have); neg_ids_free(&need);
    if (!ok) { neg_buf_free(&out); r_end(s, false, now); return; }
    if (out.len <= 1) { neg_buf_free(&out); r_end(s, true, now); return; }   /* reconciled */
    s->r_sent_ms = now;
    r_send_msg(s, false, NULL, &out);
    neg_buf_free(&out);
}

/* ------------------------------------------------- writer metadata jobs -- */
typedef struct { int64_t relay_id; int64_t now; char id[65]; } obs_job_t;
static void obs_run(struct storage_context *st, void *arg, bool in_tx) {
    obs_job_t *j = (obs_job_t *) arg;
    if (in_tx && st->source_observe) (void) st->source_observe(j->id, j->relay_id, j->now);
    free(j);
}

typedef struct { int64_t relay_id; char stream[16]; storage_cursor_t c; } cur_job_t;
static void cur_run(struct storage_context *st, void *arg, bool in_tx) {
    cur_job_t *j = (cur_job_t *) arg;
    if (in_tx && st->cursor_put) (void) st->cursor_put(j->relay_id, j->stream, &j->c);
    free(j);
}

typedef struct { int64_t relay_id; int64_t now; bool ok; char err[96]; } stat_job_t;
static void stat_run(struct storage_context *st, void *arg, bool in_tx) {
    stat_job_t *j = (stat_job_t *) arg;
    if (in_tx && st->relay_status) (void) st->relay_status(j->relay_id, j->now, j->ok, j->err);
    free(j);
}

static bool persist_cursor(sess_t *s, const char *stream, const storage_cursor_t *c) {
    cur_job_t *j = (cur_job_t *) malloc(sizeof(*j));
    if (!j) return false;                /* retried at the next persist tick */
    j->relay_id = s->relay_id;
    snprintf(j->stream, sizeof(j->stream), "%s", stream);
    j->c = *c;
    if (!ngb_writer_meta(cur_run, j)) { free(j); return false; }
    return true;
}

static void persist_status(sess_t *s, bool ok, const char *err) {
    stat_job_t *j = (stat_job_t *) calloc(1, sizeof(*j));
    if (!j) return;
    j->relay_id = s->relay_id; j->now = wall_s(); j->ok = ok;
    if (err) snprintf(j->err, sizeof(j->err), "%s", err);
    if (!ngb_writer_meta(stat_run, j)) free(j);
}

/* The ring (XΞS t98u): an upstream's RTT (rtt >= 0) and / or the relay key its NIP-11 names (set_key; key
 * NULL: it names none). */
typedef struct {
    int64_t relay_id, now;
    int rtt;
    bool has_key, has_owner, verified, storage;
    uint8_t key[32], owner[32];
} node_job_t;
static ng_atomic_bool discovery_dirty, refresh_routes;

static void node_run(struct storage_context *st, void *arg, bool in_tx) {
    node_job_t *j = arg;
    if (in_tx && j->rtt >= 0 && st->relay_rtt) (void) st->relay_rtt(j->relay_id, j->now, j->rtt);
    if (in_tx && j->rtt < 0 && participant_observe(j->relay_id, j->has_key ? j->key : NULL,
            j->has_owner ? j->owner : NULL, j->verified, j->storage))
        ng_atomic_store(&discovery_dirty, true);
    free(j);
}

static void persist_node(sess_t *s, int rtt, const uint8_t *key, const uint8_t *owner, bool storage) {
    node_job_t *j = calloc(1, sizeof(*j));
    if (!j) return;
    j->relay_id = s->relay_id; j->now = wall_s(); j->rtt = rtt;
    j->verified = s->tls && !A.tls_insecure;
    j->storage = storage;
    if (key) { j->has_key = true; memcpy(j->key, key, 32); }
    if (owner) { j->has_owner = true; memcpy(j->owner, owner, 32); }
    if (!ngb_writer_meta(node_run, j)) free(j);
}

/* -------------------------------------------- the producer connection --- */
/* The core's answers to one upstream EVENT (worker or writer thread). */
static void vc_send(relay_conn_t *rc, const char *json, size_t len) {
    vconn_t *v = (vconn_t *) (void *) rc;
    relay_reply_t r;
    relay_reply_kind_t k = relay_wire_parse_reply(json, len, &r);
    if (k == RELAY_REPLY_NOTICE) {                    /* unparsable EVENT: answered by NOTICE */
        ng_atomic_fetch_sub(&v->inflight, 1);
        ng_atomic_fetch_add(&st_rejected, 1);
        return;
    }
    if (k != RELAY_REPLY_OK) return;                  /* AUTH challenge etc. */
    const char *id = r.id;
    bool ok = r.ok, dup = relay_reply_is(&r, "duplicate:");
    bool refused = !ok && relay_reply_is(&r, "error:");   /* overload / storage: retry later */
    ng_atomic_fetch_sub(&v->inflight, 1);
    if (ok || dup) {
        ng_atomic_fetch_add(dup ? &st_dup : &st_accepted, 1);
        obs_job_t *j = (obs_job_t *) malloc(sizeof(*j));
        if (j) {
            j->relay_id = v->relay_id; j->now = wall_s();
            memcpy(j->id, id, 64); j->id[64] = '\0';
            if (!ngb_writer_meta(obs_run, j)) free(j);
        }
    } else if (refused) {
        ng_atomic_fetch_add(&st_refused, 1);
        pthread_mutex_lock(&int_mu);
        if (v->epoch == acq_epoch) ng_atomic_store(&sess[v->sess].refused, true);
        pthread_mutex_unlock(&int_mu);
    } else {
        ng_atomic_fetch_add(&st_rejected, 1);
    }
}
static void vc_close(relay_conn_t *rc) { ng_atomic_store(&rc->closed, true); }
static void vc_destroy(relay_conn_t *rc) { free(rc); }
static const relay_backend_ops_t vc_ops = { "acquire", vc_send, vc_close, vc_destroy, NULL };


static vconn_t *vc_open(int si) {
    vconn_t *v = (vconn_t *) calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->sess = si;
    v->relay_id = sess[si].relay_id;
    v->epoch = acq_epoch;           /* only the acquisition thread opens connections */
    v->c.base.ops = &vc_ops;
    v->c.base.shard = (uint16_t) (si % ngb_workers_count());
    ng_atomic_init(&v->c.base.refs, 1);             /* ours, handed to the close job */
    if (!ngb_queue_open_direct(&v->c)) { free(v); return NULL; }
    return v;
}

static void vc_close_ours(sess_t *s) {
    vconn_t *v = s->vc;
    if (!v) return;
    s->vc = NULL;                    /* queued EVENTs still run, then on_close */
    if (!ngb_queue_close_direct(&v->c)) relay_conn_unref(&v->c.base);
}

/* ------------------------------------------------------------ output --- */
static bool tls_pump(sess_t *s, const unsigned char *in, size_t inl);

static void out_flush(sess_t *s) {
    if (s->tl) {                                 /* wss: obuf is plaintext for the engine */
        if (!s->tl_busy && s->s && !tls_pump(s, NULL, 0)) s->tl_dead = true;
        return;                                  /* inside tls_pump: its loop takes obuf */
    }
    while (s->olen && s->s) {
        int w = us_socket_write(0, s->s, s->obuf, s->olen > (1u << 30) ? 1 << 30 : (int) s->olen, 0);
        if (w <= 0) return;
        memmove(s->obuf, s->obuf + w, s->olen - (size_t) w);
        s->olen -= (size_t) w;
    }
}

static bool out_append(sess_t *s, const void *d, size_t n) {
    if (s->olen + n > s->ocap) {
        size_t nc = s->ocap ? s->ocap : 4096;
        while (nc < s->olen + n) nc *= 2;
        char *nb = (char *) realloc(s->obuf, nc);
        if (!nb) return false;
        s->obuf = nb; s->ocap = nc;
    }
    memcpy(s->obuf + s->olen, d, n);
    s->olen += n;
    return true;
}

static uint32_t mask_state = 0x9e3779b9u;
static void ws_send(sess_t *s, int op, const char *data, size_t len) {
    unsigned char h[14];
    size_t hl = ws_frame_header(h, op, len);
    h[1] |= 0x80;                                    /* client frames are masked */
    mask_state ^= mask_state << 13; mask_state ^= mask_state >> 17; mask_state ^= mask_state << 5;
    unsigned char mk[4]; memcpy(mk, &mask_state, 4);
    memcpy(h + hl, mk, 4); hl += 4;
    if (!out_append(s, h, hl)) return;
    size_t base = s->olen;
    if (!out_append(s, data, len)) { s->olen -= hl; return; }
    for (size_t i = 0; i < len; i++) s->obuf[base + i] = (char) (s->obuf[base + i] ^ mk[i & 3]);
    out_flush(s);
}

/* ------------------------------------------------------ subscriptions --- */
/* The "limit" we ask for, lowered to the upstream's max_limit: a page the upstream clamps is a full page. */
static int eff_limit(const sess_t *s) {
    return s->lim_limit > 0 && s->lim_limit < A.backfill_limit ? s->lim_limit : A.backfill_limit;
}
/* ["REQ",sub,{<filter>,"since":..,"until":..,"limit":..}] */
static void send_req(sess_t *s, const char *sub, long long since, long long until, int limit) {
    size_t cap = strlen(s->fbody) + 128;
    char *b = (char *) malloc(cap);
    if (!b) return;
    int n = snprintf(b, cap, "[\"REQ\",\"%s\",{%s%s", sub, s->fbody, s->fbody[0] ? "," : "");
    if (n > 0 && (size_t) n < cap && since > 0) n += snprintf(b + n, cap - (size_t) n, "\"since\":%lld,", since);
    if (n > 0 && (size_t) n < cap && until > 0) n += snprintf(b + n, cap - (size_t) n, "\"until\":%lld,", until);
    if (n > 0 && (size_t) n < cap) n += snprintf(b + n, cap - (size_t) n, "\"limit\":%d}]", limit);
    if (n > 0 && (size_t) n < cap) ws_send(s, WS_OP_TEXT, b, (size_t) n);
    free(b);
}

static void send_close(sess_t *s, const char *sub) {
    char b[64];
    int n = snprintf(b, sizeof(b), "[\"CLOSE\",\"%s\"]", sub);
    ws_send(s, WS_OP_TEXT, b, (size_t) n);
}

/* REQs an upstream takes at once: its NIP-11 max_subscriptions (or what a "too many" CLOSED showed), else
 * strfry's 200; acquire_max_subs_per_relay is an optional cap (XΞS t95u: no number of ours). */
static int sub_budget(const sess_t *s) {
    int b = s->lim_subs > 0 ? s->lim_subs : DEF_SUBS;
    return A.max_subs_per_relay > 0 && A.max_subs_per_relay < b ? A.max_subs_per_relay : b;
}

/* Firehose and pull streams share the same history policy as targeted REQs.
 * Anchor a live stream's window to its REQ, even if EOSE arrives much later. */
static long long hist_floor(long long now) {
    return A.history_secs && now > A.history_secs ? now - A.history_secs : 0;
}

static bool streams_on(const sess_t *s) { return s->acq ? A.firehose : s->pull; }

static bool can_backfill(const sess_t *s) {
    return streams_on(s) && A.backfill_jobs > 0 && sub_budget(s) >= 2;
}

static void start_backfill_page(sess_t *s) {
    if (!can_backfill(s) || s->bf.reconcile_state != BF_ACTIVE || s->bf_open || s->bf_pending) return;
    s->bf_open = true; s->bf_page_n = 0; s->bf_page_min = 0;
    s->bf_req_since = s->bf.since; s->bf_req_until = s->bf.until;
    send_req(s, SUB_BACK, s->bf.since, s->bf.until, eff_limit(s));
}

static long long start_live(sess_t *s) {
    /* Resume from this upstream's own durable cursor. On first contact start
     * at the current moment; historical acquisition is a separate opt-in job. */
    long long now_s = wall_s();
    /* Upstream events up to 15 minutes ahead are admitted. Never let one
     * move the durable resume point into the future and stall this stream. */
    if (s->have_live && s->live.since > now_s) s->live.since = now_s;
    long long since = now_s;
    s->live_floor = hist_floor(now_s);
    if (s->have_live) {
        since = s->live.since - A.cursor_overlap_secs;
    } else if (s->bf.reconcile_state != BF_NONE && s->bf.until < now_s) {
        /* The first live REQ may have been interrupted before EOSE while
         * history advanced. Overlap the saved page so no gap opens. */
        since = s->bf.until > s->live_floor ? s->bf.until : s->live_floor;
    }
    if (since < 0) since = 0;
    s->live_open = true; s->live_eose = false; s->live_hist_n = 0; s->live_hist_min = 0;
    s->live_sent_max = s->have_live ? s->live.since : 0;
    if ((s->have_live || s->bf.reconcile_state != BF_NONE) && since > s->live_floor) s->live_floor = since;
    send_req(s, SUB_LIVE, since, 0, eff_limit(s));
    return since;
}

/* ---------------------------------------------------- targeted REQs ---- */
/* Writer thread: recompute every session's author list from the
 * projections and hand the lists over. */
static bool parse_url(sess_t *s);

/* acquire_interest_max: 0 = no cap (the default) */
static int interest_cap(void) { return A.interest_max > 0 ? A.interest_max : INT_MAX; }

/* A hinted URL we may dial: wss:// with a host name (verified TLS), and
 * unless acquire_hinted_private no obviously local name (the address is
 * checked again once connected: on_open). */
static bool hint_url_ok(const char *url) {
    static sess_t t;                             /* writer thread only */
    memset(&t, 0, sizeof t);
    snprintf(t.url, sizeof t.url, "%s", url);
    if (!parse_url(&t) || !t.tls || t.ip_lit) return false;
    if (A.hinted_private) return true;
    size_t hl = strlen(t.host);
    static const char *const local[] = { ".localhost", ".local", ".internal", ".lan", ".home.arpa" };
    if (!strcmp(t.host, "localhost")) return false;
    for (size_t i = 0; i < sizeof local / sizeof local[0]; i++) {
        size_t l = strlen(local[i]);
        if (hl > l && !strcmp(t.host + hl - l, local[i])) return false;
    }
    return strchr(t.host, '.') != NULL;          /* a bare name resolves through the local search domain */
}

/* Writer thread: sort a relay's author list by progress, so authors that need the same walk share chunks:
 * those whose history is complete back to the floor first (oldest forward mark first), then the backfill
 * under way (oldest cursor first), never fetched last; the store's order within a tie. marks[i] follows the
 * sorted order. On any failure the list stays and marks stay NULL (every author is then read from the
 * window's start, as before progress was kept). */
typedef struct { long long k, t; int i; } mk_t;
static int mk_cmp(const void *a, const void *b) {
    const mk_t *x = (const mk_t *) a, *y = (const mk_t *) b;
    if (x->k != y->k) return x->k < y->k ? -1 : 1;
    if (x->t != y->t) return x->t < y->t ? -1 : 1;
    return x->i - y->i;
}
static void attach_marks(struct storage_context *st, int64_t relay_id, char **list, int count, storage_mark_t **marks) {
    *marks = NULL;
    if (!st->marks_get || !*list || count <= 0 || strlen(*list) != (size_t) count * 67 - 1) return;
    uint8_t *pk = (uint8_t *) malloc(32 * (size_t) count);
    storage_mark_t *mv = (storage_mark_t *) malloc(sizeof(storage_mark_t) * (size_t) count);
    mk_t *o = (mk_t *) malloc(sizeof(mk_t) * (size_t) count);
    char *nl = (char *) malloc((size_t) count * 67);
    storage_mark_t *nm = (storage_mark_t *) malloc(sizeof(storage_mark_t) * (size_t) count);
    bool ok = pk && mv && o && nl && nm;
    for (int i = 0; ok && i < count; i++) ok = hex_decode(*list + (size_t) i * 67 + 1, 32, pk + 32 * (size_t) i);
    ok = ok && st->marks_get(relay_id, pk, count, mv) == NG_OK;
    if (ok) {
        long long floor = hist_floor(wall_s());
        for (int i = 0; i < count; i++) {
            o[i].k = !mv[i].t ? LLONG_MAX : mv[i].lo < floor ? floor : mv[i].lo;
            o[i].t = mv[i].t; o[i].i = i;
        }
        qsort(o, (size_t) count, sizeof *o, mk_cmp);
        for (int r = 0; r < count; r++) {
            memcpy(nl + (size_t) r * 67, *list + (size_t) o[r].i * 67, 66);
            nl[(size_t) r * 67 + 66] = r < count - 1 ? ',' : '\0';
            nm[r] = mv[o[r].i];
        }
        free(*list); *list = nl; *marks = nm;
        nl = NULL; nm = NULL;
    }
    free(pk); free(mv); free(o); free(nl); free(nm);
}

/* ---- the ring (XΞS t98u, t99u; docs/ARCHITECTURE.md 9.1) ----------------------------------------------
 * Both read sources and storage peers sit at their raw NIP-11 keys.
 * Storage holders are also eligible for a reserved lookup on a miss.
 * Members a lookup over every usable public member would add but that are not connected are the
 * demand: counted while placing (so every author of interest counts, follows included, NIP-65 first), it
 * ranks the next round's hinted proposals, nearest latency ring first. */
#define RING_MAX_MEMBERS 4096
typedef struct {
    ring_t rg, peers;
    storage_ring_member_t *m; int n_m;
    int *tier_all;                               /* per member: latency tier when usable, else -1 (demand) */
    int *tier_sess;                              /* per member: tier when it is one of ids[] and not down, else -1 */
    int *sess_of;                                /* per member: index into ids[], -1 none */
    int *demand;                                 /* per member: authors it would serve (last round's count) */
    int *dnew;                                   /* per member: this round's count (ring_place) */
    int n_sess_usable;                           /* members with tier_sess >= 0 */

    bool live[NG_ACQ_MAX_RELAYS];                /* per ids index: the session is not down (proposals: true) */
    bool outbox[NG_ACQ_MAX_RELAYS];              /* a signed write destination in this batch */
    int want;
} ring_plan_t;

/* last round's demand by relay_id, sorted by id (writer thread) */
static struct dem { int64_t id; int n; } *dem_last;
static int n_dem_last;
static int dem_cmp(const void *a, const void *b) {
    int64_t x = ((const struct dem *) a)->id, y = ((const struct dem *) b)->id;
    return x < y ? -1 : x > y;
}

static void ring_plan_free(ring_plan_t *P) {
    ring_free(&P->rg); ring_free(&P->peers);
    free(P->m); free(P->tier_all); free(P->tier_sess); free(P->sess_of); free(P->demand); free(P->dnew);
    memset(P, 0, sizeof *P);
}

static int compare_identity(const void *lhs, const void *rhs) {
    const storage_ring_member_t *a = lhs, *b = rhs;
    int cmp = memcmp(a->key, b->key, 32);
    if (cmp) return cmp;
    return (a->relay_id > b->relay_id) - (a->relay_id < b->relay_id);
}

/* Load the members and build the ring; live[j]: session j of ids[0, n) is usable (not down). false: no ring. */
static bool ring_plan_build(struct storage_context *st, ring_plan_t *P, const int64_t *ids, const bool *live,
                            int n, bool discovery) {
    memset(P, 0, sizeof *P);
    P->want = A.ring_replicas < 16 ? A.ring_replicas : 16;
    if (P->want <= 0 || !st->ring_members) return false;
    P->m = (storage_ring_member_t *) malloc(sizeof *P->m * RING_MAX_MEMBERS);
    if (!P->m) return false;
    int got = st->ring_members((int64_t) wall_s(), RING_RTT_STALE_S, RING_MAX_MEMBERS, P->m);
    if (got <= 0) { ring_plan_free(P); return false; }
    uint8_t (*tok)[32] = (uint8_t (*)[32]) malloc(32 * (size_t) got);
    int *own = (int *) malloc(sizeof(int) * (size_t) got);
    P->tier_all = (int *) malloc(sizeof(int) * (size_t) got);
    P->tier_sess = (int *) malloc(sizeof(int) * (size_t) got);
    P->sess_of = (int *) malloc(sizeof(int) * (size_t) got);
    if (discovery) {
        P->demand = (int *) calloc((size_t) got, sizeof(int));
        P->dnew = (int *) calloc((size_t) got, sizeof(int));
    }
    bool ok = tok && own && P->tier_all && P->tier_sess && P->sess_of && (!discovery || (P->demand && P->dnew));
    /* Keep one endpoint per identity. Prefer a live session, then an
     * available candidate. Stable relay_id order breaks ties. */
    qsort(P->m, (size_t) got, sizeof *P->m, compare_identity);
    int distinct = 0;
    for (int i = 0; ok && i < got; i++) {
        int rank = P->m[i].up && discovery && hint_url_ok(P->m[i].url) ? 1 : 0;
        for (int j = 0; j < n; j++)
            if (ids[j] == P->m[i].relay_id) rank = live[j] ? 2 : 0;
        int k = distinct;
        if (k && !memcmp(P->m[k - 1].key, P->m[i].key, 32)) k--;
        if (k == distinct || rank > own[k]) {
            P->m[k] = P->m[i];
            own[k] = rank;
            if (k == distinct) distinct++;
        }
    }
    got = distinct;
    uint8_t peer_keys[NG_DSHT_PEERS][32];
    int peer_ids[NG_DSHT_PEERS], peers = 0;
    for (int i = 0; ok && i < got; i++) {
        bool lv = false;
        P->sess_of[i] = -1;
        for (int j = 0; j < n; j++) if (ids[j] == P->m[i].relay_id) { P->sess_of[i] = j; lv = live[j]; }
        bool usable = P->sess_of[i] >= 0 ? lv : discovery && P->m[i].up && hint_url_ok(P->m[i].url);
        int t = ring_tier(P->m[i].rtt_ms);
        P->tier_all[i] = usable ? t : -1;
        P->tier_sess[i] = usable && P->sess_of[i] >= 0 ? t : -1;
        if (P->tier_sess[i] >= 0) P->n_sess_usable++;
        memcpy(tok[i], P->m[i].key, 32);
        own[i] = i;
        if (peers < NG_DSHT_PEERS && dsht_peer_token(P->m[i].url, P->m[i].key, peer_keys[peers])) {
            peer_ids[peers++] = i;
        } else if (discovery && dem_last) {
            struct dem k = { P->m[i].relay_id, 0 };
            struct dem *d = bsearch(&k, dem_last, (size_t) n_dem_last, sizeof k, dem_cmp);
            if (d) P->demand[i] = d->n;
        }
    }
    ok = ok && ring_build(&P->rg, (const uint8_t (*)[32]) tok, own, (size_t) got)
            && ring_build(&P->peers, (const uint8_t (*)[32]) peer_keys, peer_ids, (size_t) peers);
    P->n_m = got;
    for (int j = 0; j < n; j++) P->live[j] = live[j];
    for (int j = n; j < NG_ACQ_MAX_RELAYS; j++) P->live[j] = true;
    free(tok); free(own);
    if (!ok) { ring_plan_free(P); return false; }
    return true;
}

/* The members of ids[n, n + nc) (this round's proposals) take authors too. */
static void ring_plan_sessions(ring_plan_t *P, const int64_t *ids, int from, int to) {
    for (int i = 0; i < P->n_m; i++) {
        if (P->sess_of[i] >= 0 || P->tier_all[i] < 0) continue;
        for (int j = from; j < to; j++)
            if (ids[j] == P->m[i].relay_id) { P->sess_of[i] = j; P->tier_sess[i] = P->tier_all[i]; P->n_sess_usable++; break; }
    }
}

/* Keep this round's demand for the next round's proposals. */
static void ring_plan_keep_demand(const ring_plan_t *P) {
    int k = 0;
    struct dem *d = (struct dem *) malloc(sizeof *d * (size_t) (P->n_m ? P->n_m : 1));
    if (!d) return;
    for (int i = 0; i < P->n_m; i++) if (P->dnew[i] > 0) { d[k].id = P->m[i].relay_id; d[k].n = P->dnew[i]; k++; }
    qsort(d, (size_t) k, sizeof *d, dem_cmp);
    free(dem_last); dem_last = d; n_dem_last = k;
}

/* Signed NIP-65 writes have priority; a saturated outbox list must never suppress the parallel DSHT lookup.
 * Both use the same session when they overlap. Public-only relays keep the existing total budget R. */
static int ring_place(const uint8_t pk[32], void *arg, const bool *placed, int n_placed, int *out, int max) {
    ring_plan_t *P = (ring_plan_t *) arg;
    for (int j = 0; j < max && j < NG_ACQ_MAX_RELAYS; j++) if (placed[j]) {
        P->outbox[j] = true;
        if (!P->live[j]) n_placed--;              /* a NIP-65 session that is down does not count */
    }
    int picks[16], k = 0;
    int need = P->want - n_placed;
    /* All live identities compete in one lookup. Race a real holder
     * if the signed destinations and nearest caches would miss them all. */
    int g = P->dnew ? ring_lookup(&P->rg, pk, P->tier_all, P->want, picks) : 0;
    for (int i = 0, took = k; i < g && took < need; i++) {           /* demand even on a cold start */
        int j = P->sess_of[picks[i]];
        if (j >= 0 && placed[j]) continue;
        took++;
        if (j < 0) P->dnew[picks[i]]++;
    }
    if (!P->n_sess_usable) return 0;
    g = ring_lookup(&P->rg, pk, P->tier_sess, P->want, picks);
    for (int i = 0; i < g && k < need && k < max; i++) {
        int j = P->sess_of[picks[i]];
        if (!placed[j]) out[k++] = j;
    }
    if (P->peers.n) {
        int candidates[NG_DSHT_PEERS];
        int n = ring_lookup(&P->peers, pk, P->tier_sess, NG_DSHT_PEERS, candidates);
        int first = -1;
        for (int i = 0; i < n; i++) {
            int m = candidates[i], j = P->sess_of[m];
            if (!dsht_holds_shard(P->m[m].key, pk)) continue;
            if (placed[j]) return k;
            for (int p = 0; p < k; p++) if (out[p] == j) return k;
            if (first < 0) first = j;
        }
        if (first >= 0 && max > 0) {
            if (!k) k++;
            out[k - 1] = first;
        }
    }
    return k;
}

/* Reuse the same placement callback for metadata misses and WoT graph fetches.
 * Never expand the batch via follow_edge. The read transaction ends before
 * any socket write. Lists from interest() are quoted 64-hex CSV. */
static void plan_fetch(char (*ids)[65], int ni, char (*aut)[65], int na) {
    int64_t relays[NG_ACQ_MAX_RELAYS];
    bool live[NG_ACQ_MAX_RELAYS];
    sess_t *sessions[NG_ACQ_MAX_RELAYS];
    int n = 0, configured = 0;
    for (int i = 0; i < n_sess && n < NG_ACQ_MAX_RELAYS; i++) {
        sess_t *s = &sess[i];
        if (s->retired || !s->acq || s->state != S_OPEN || !s->vc) continue;
        relays[n] = s->relay_id; live[n] = true; sessions[n++] = s;
        if (i < n_static) configured = n;
    }
    if (!n) return;
    char *lists[NG_ACQ_MAX_RELAYS] = { 0 };
    int counts[NG_ACQ_MAX_RELAYS] = { 0 };
    bool planned = false;
    ring_plan_t P = { 0 };
    storage_context_t *st = relay_core_storage();
    /* Missing ids whose author the directory index knows are routed like
     * that author (signed NIP-65 write relays and nearest Chord node);
     * unknown ids keep the broadcast to every open session. */
    char id_author[F_PER_REQ][65];
    bool id_known[F_PER_REQ] = { false }, id_placed[F_PER_REQ] = { false };
    char roots_pk[2 * F_PER_REQ][65];
    int nr = 0, nk = 0;
    for (int i = 0; i < na; i++) memcpy(roots_pk[nr++], aut[i], 65);
    for (int i = 0; i < ni; i++) {
        id_known[i] = storage_index_author(ids[i], id_author[i]);
        if (!id_known[i]) continue;
        nk++;
        int k = 0;
        while (k < nr && strcasecmp(roots_pk[k], id_author[i])) k++;
        if (k == nr) memcpy(roots_pk[nr++], id_author[i], 65);
    }
    if (nr && st && st->interest) {
        char roots[2 * F_PER_REQ * 65];
        for (int i = 0; i < nr; i++) {
            memcpy(roots + i * 65, roots_pk[i], 64);
            roots[i * 65 + 64] = i == nr - 1 ? '\0' : ',';
        }
        if (!r_db) r_db = !st->thread_open || st->thread_open(true);
        if (r_db) {
            bool ring = ring_plan_build(st, &P, relays, live, n, false);
            planned = st->interest(roots, false, nr, relays, n, configured,
                                   ring ? ring_place : NULL, &P, lists, counts) == NG_OK;
        }
    }
    if (planned && nk) {
        for (int i = 0; i < ni; i++) {
            if (!id_known[i]) continue;
            for (int j = 0; j < n && !id_placed[i]; j++)
                for (int k = 0; k < counts[j] && !id_placed[i]; k++)
                    if (lists[j] && !strncasecmp(lists[j] + 67 * k + 1, id_author[i], 64)) id_placed[i] = true;
        }
    }
    int full[NG_ACQ_MAX_RELAYS];                  /* list lengths before id-only authors are dropped */
    for (int j = 0; j < n; j++) full[j] = counts[j];
    for (int j = 0; j < n; j++) {
        sess_t *s = sessions[j];
        int count = planned ? counts[j] : na;
        if (!na && planned) {
            /* author roots added only for ids: authors are not requested */
            count = 0;
        } else if (planned && na) {
            /* drop authors that were only id authors */
            int w = 0;
            for (int k = 0; k < count; k++) {
                bool want = false;
                for (int a = 0; a < na && !want; a++)
                    if (!strncasecmp(lists[j] + 67 * k + 1, aut[a], 64)) want = true;
                if (want) {
                    if (w != k) memmove(lists[j] + 67 * w, lists[j] + 67 * k, 67);
                    w++;
                }
            }
            count = w;
            counts[j] = w;
        }
        if (!ni && !count) continue;
        if (!s->f_wait) s->f_wait = (fetch_queue_t *) calloc(1, sizeof *s->f_wait);
        fetch_queue_t *q = s->f_wait;
        if (!q) continue;
        for (int i = 0; i < ni && q->ni < F_MAX_PENDING; i++) {
            if (id_placed[i]) {
                bool here = false;
                for (int k = 0; k < full[j] && !here; k++)
                    if (lists[j] && !strncasecmp(lists[j] + 67 * k + 1, id_author[i], 64)) here = true;
                if (!here) continue;
            }
            memcpy(q->ids[q->ni++], ids[i], 65);
        }
        for (int i = 0; i < count && q->na < F_MAX_PENDING; i++) {
            memcpy(q->authors[q->na], planned ? lists[j] + 67 * i + 1 : aut[i], 64);
            q->authors[q->na++][64] = '\0';
        }
    }
    /* Dispatch signed destinations first; the remaining sessions go out
     * on this same loop iteration, without waiting for their replies. */
    long long now = mono_ms();
    for (int j = 0; j < n; j++) {
        if (planned) free(lists[j]);
        if (P.outbox[j]) send_fetch(sessions[j], now);
    }
    ring_plan_free(&P);
}

static void ring_plan_log(const ring_plan_t *P) {
    static int last[7] = { -1 };                 /* writer thread */
    int c[7] = { P->n_m, 0, 0, 0, 0, 0, P->want };
    for (int o = 0; o < P->n_m; o++) {
        if (P->tier_all[o] >= 0) c[1 + P->tier_all[o]]++;
        if (P->tier_sess[o] >= 0) c[5]++;
    }
    if (!memcmp(c, last, sizeof c)) return;
    memcpy(last, c, sizeof c);
    fprintf(stderr, "acquire: ring: %d members (usable: <36 ms %d, <72 ms %d, <216 ms %d, global %d), %d of them sessions, %d per author\n",
            c[0], c[1], c[2], c[3], c[4], c[5], c[6]);
}

/* Probes (XΞS t98u): one NIP-11 GET at a time to a wss:// relay whose key / RTT is unknown or older than a day
 * (polite: nothing is sent but that GET). int_run queues the candidates; the acquisition thread runs them. */
#define PROBE_QUEUE    16
#define PROBE_GAP_MS   2000
#define PROBE_STALE_S  86400
static struct { int64_t relay_id; char url[256]; } probe_q[PROBE_QUEUE];   /* int_mu */
static int n_probe_q;
static long long next_probe_ms;
#define PROBE (&sess[N_SESS])                    /* the probe's own slot, outside n_sess */

static void ring_probe_queue(struct storage_context *st, const int64_t *ids, int n) {
    enum { CAND = 64 };
    if (!st->probe_candidates || !acq_tls_ready) return;
    char (*urls)[256] = (char (*)[256]) malloc(CAND * 256);
    int64_t pid[CAND];
    if (!urls) return;
    long long now = wall_s();
    int got = st->probe_candidates(now, now - PROBE_STALE_S, CAND, pid, urls), q = 0;
    pthread_mutex_lock(&int_mu);
    for (int k = 0; k < got && q < PROBE_QUEUE; k++) {
        bool skip = !hint_url_ok(urls[k]);
        for (int j = 0; j < n && !skip; j++) skip = ids[j] == pid[k];
        if (skip) continue;
        probe_q[q].relay_id = pid[k];
        memcpy(probe_q[q].url, urls[k], 256);
        q++;
    }
    n_probe_q = q;
    pthread_mutex_unlock(&int_mu);
    free(urls);
}

/* Writer thread: recompute author lists when configured and propose NIP-65
 * write relays for free connection slots. Without author interest, rank all
 * discovered write relays. */
static void int_run(struct storage_context *st, void *arg, bool in_tx) {
    (void) arg; (void) in_tx;
    char *lists[NG_ACQ_MAX_RELAYS] = { 0 };
    int counts[NG_ACQ_MAX_RELAYS] = { 0 };
    int64_t ids[NG_ACQ_MAX_RELAYS];
    int idx[NG_ACQ_MAX_RELAYS], n = 0, n_all = 0, dyn_live = 0;
    bool slive[NG_ACQ_MAX_RELAYS];
    pthread_mutex_lock(&int_mu);
    for (int i = 0; i < n_sess && n < NG_ACQ_MAX_RELAYS; i++) {
        if (sess[i].retired || !sess[i].acq) continue;          /* mirror lines take no author lists */
        idx[n] = i; slive[n] = !ng_atomic_load(&sess[i].down); ids[n++] = sess[i].relay_id;
        if (i < n_static) n_all = n; else dyn_live++;
    }
    pthread_mutex_unlock(&int_mu);
    /* the roots: acquire_interest and whom they follow, or (wot = on) exactly
     * the web of trust's accepted keys, nearest ring first (trust-first fetch) */
    const char *roots = targeted_on ? A.interest : "";
    bool expand = true;
    char *wroots = NULL;
    if (wot_targeted) {
        nip_interest_authors_fn wf = nip_plugin_interest_authors();
        int wn = 0;
        wroots = wf ? wf(interest_cap(), &wn) : NULL;
        roots = wroots ? wroots : "";
        expand = false;
    }
    int budget = A.hinted_relays;
    if (budget > A.max_connections - n_all) budget = A.max_connections - n_all;
    if (wot_targeted && !roots[0]) budget = 0;           /* no one trusted yet: no hinted relay (not "all discovered") */
    int slots = budget - dyn_live;
    bool displace[NG_ACQ_MAX_RELAYS] = { false };
    ring_plan_t P;
    bool ring = targeted_on && roots[0] && ring_plan_build(st, &P, ids, slive, n, true);
    int nc = 0;
    char (*curls)[256] = NULL;
    int cauth[NG_ACQ_MAX_RELAYS];
    bool cring[NG_ACQ_MAX_RELAYS];
    if (budget > 0 && (slots > 0 || targeted_on) && (curls = (char (*)[256]) malloc(NG_ACQ_MAX_RELAYS * 256)) != NULL) {
        /* Reserve slots for the top eligible NIP-65 outboxes, including already connected ones.
         * A full set of public ring sessions must not starve a newly signed preference. */
        int64_t cids[NG_ACQ_MAX_RELAYS];
        bool keep[NG_ACQ_MAX_RELAYS] = { false };
        int got = st->hinted ? st->hinted(roots, expand, interest_cap(), (int64_t) wall_s(), ids, n_all,
                                          NG_ACQ_MAX_RELAYS, cids, curls, cauth) : 0;
        int missing = 0, ranked = 0;
        for (int k = 0; k < got && ranked < budget; k++) {
            if (!hint_url_ok(curls[k]) || !participant_vouched(cids[k])) continue;
            ranked++;
            int j = n_all;
            while (j < n && ids[j] != cids[k]) j++;
            if (j < n) { keep[j] = true; continue; }
            if (nc >= slots) { missing++; continue; }
            if (nc != k) { memcpy(curls[nc], curls[k], 256); cauth[nc] = cauth[k]; }
            cring[nc] = false;
            ids[n + nc++] = cids[k];
        }
        if (targeted_on) for (int j = n - 1; missing > 0 && j >= n_all; j--)
            if (!keep[j]) { displace[j] = true; missing--; }
        int *order = ring ? (int *) malloc(sizeof(int) * (size_t) P.n_m) : NULL;
        if (order) {                             /* nearest latency ring first, then most demand (t99u) */
            for (int i = 0; i < P.n_m; i++) if (P.sess_of[i] >= 0) P.demand[i] = 0;
            int no = ring_slot_order(P.tier_all, P.demand, P.n_m, order);
            for (int o = 0; o < no && nc < slots; o++) {
                int best = order[o];
                int j = n;
                while (j < n + nc && ids[j] != P.m[best].relay_id) j++;
                if (j < n + nc) continue;
                ids[n + nc] = P.m[best].relay_id;
                memcpy(curls[nc], P.m[best].url, 256);
                cauth[nc] = P.demand[best]; cring[nc++] = true;
            }
            free(order);
        }
    }
    if (ring) { ring_plan_sessions(&P, ids, n, n + nc); ring_plan_log(&P); }
    bool ok = !targeted_on || (st->interest && st->interest(roots, expand, interest_cap(), ids, n + nc, n_all,
                                                            ring ? ring_place : NULL, &P, lists, counts) == NG_OK);
    if (ring) { if (ok) ring_plan_keep_demand(&P); ring_plan_free(&P); }
    if (targeted_on && roots[0] && A.ring_replicas > 0 && A.hinted_relays > 0 && A.nip11) ring_probe_queue(st, ids, n + nc);
    free(wroots);
    /* a changed list is sorted by the authors' progress marks (a list the session already has is left alone) */
    storage_mark_t *marks[NG_ACQ_MAX_RELAYS] = { 0 };
    uint8_t fps[NG_ACQ_MAX_RELAYS][32];
    for (int j = 0; ok && j < n + nc; j++) {
        if (displace[j]) { free(lists[j]); lists[j] = NULL; counts[j] = 0; }
        sha256((const uint8_t *) (lists[j] ? lists[j] : ""), lists[j] ? strlen(lists[j]) : 0, fps[j]);
        bool same = false;
        if (j < n) {
            pthread_mutex_lock(&int_mu);
            same = !memcmp(fps[j], sess[idx[j]].t_fp, 32);
            pthread_mutex_unlock(&int_mu);
        }
        if (!same) attach_marks(st, ids[j], &lists[j], counts[j], &marks[j]);
    }
    storage_cursor_t live[NG_ACQ_MAX_RELAYS], bf[NG_ACQ_MAX_RELAYS];
    bool have_live[NG_ACQ_MAX_RELAYS];
    for (int k = 0; ok && k < nc; k++) {
        have_live[k] = st->cursor_get && st->cursor_get(ids[n + k], "live", &live[k]) == NG_OK &&
                       !memcmp(live[k].fingerprint, filter_fp, 32);
        if (!have_live[k]) memset(&live[k], 0, sizeof live[k]);
        if (!st->cursor_get || st->cursor_get(ids[n + k], "backfill", &bf[k]) != NG_OK ||
            memcmp(bf[k].fingerprint, filter_fp, 32)) memset(&bf[k], 0, sizeof bf[k]);
    }
    pthread_mutex_lock(&int_mu);
    for (int j = 0; j < n; j++) {
        sess_t *s = &sess[idx[j]];
        if (!ok || int_closed || s->retired || s->relay_id != ids[j]) { free(lists[j]); free(marks[j]); continue; }
        free(s->t_new); free(s->t_new_marks);
        s->t_new = lists[j]; s->t_new_count = counts[j]; s->t_new_ready = true;
        s->t_new_marks = marks[j]; memcpy(s->t_new_fp, fps[j], 32);
    }
    for (int i = 0; i < n_hints; i++) { free(hints[i].list); free(hints[i].marks); }   /* not taken yet: superseded */
    n_hints = 0;
    for (int k = 0; k < nc; k++) {
        if (!ok || int_closed || (targeted_on && !counts[n + k])) { free(lists[n + k]); free(marks[n + k]); continue; }
        hint_t *h = &hints[n_hints++];
        h->relay_id = ids[n + k];
        memcpy(h->url, curls[k], sizeof h->url);
        h->list = lists[n + k]; h->count = counts[n + k];
        h->marks = marks[n + k]; memcpy(h->fp, fps[n + k], 32); h->authors = cauth[k]; h->ring = cring[k];
        h->live = live[k]; h->bf = bf[k]; h->have_live = have_live[k];
    }
    int_pending = false;
    pthread_mutex_unlock(&int_mu);
    free(curls);
}

static int targeted_idx(jstr_t sub) {            /* "ngtK" -> K, else -1 */
    if (sub.len < 6 || sub.len > 8 || memcmp(sub.buf, "\"" SUB_TGT, 4) != 0 || sub.buf[sub.len - 1] != '"') return -1;
    int k = 0;
    for (size_t i = 4; i < sub.len - 1; i++) {
        if (sub.buf[i] < '0' || sub.buf[i] > '9') return -1;
        k = k * 10 + (sub.buf[i] - '0');
    }
    return k < T_MAX_SUBS ? k : -1;
}

/* ---- what an upstream takes, and how the chunks use it (XΞS t94u, t95u) -----
 * REQs at once: sub_budget, less the live / backfill REQs of acquire_firehose and the on-demand fetch REQ;
 * the rest are the slots of the targeted chunks. Authors per REQ: acquire_authors_per_req (500, wot-relay's
 * batch), lowered so the message fits max_message_length (strfry's 131072 when not stated).
 * Progress: t_mark is what this upstream gave of each author (kept in the store, author_mark): the times
 * (lo, t]. A chunk works in two steps. BACKFILL while some author's lo is above the history floor (never
 * fetched: from now): the REQ asks since = floor, until = the newest such lo, newest to oldest; each page
 * is stored, and only then is lo of its authors lowered to where the next page starts and the next page
 * asked, so an interrupted backfill resumes from there (XΞS t96u). Then FORWARD: since = the oldest t of its
 * authors, less the overlap, live (not before the floor). A rebuilt list therefore re-reads nothing for
 * authors already fetched, a new author is read back to the floor, and a floor moved older is walked from
 * the old floor on. The list arrives sorted by progress so authors needing the same walk share chunks.
 * Chunks up to the slots are all open at once, live. Only past what the upstream takes (more chunks than
 * REQs) do they rotate: each is polled in turn, one REQ start per REQ_PAUSE_MS, and marked when its poll ends;
 * that is the one way to cover more authors than the upstream can hold open, instead of dropping them. */
static int sess_slots(const sess_t *s) {
    int b = sub_budget(s);
    int t = b - (A.firehose ? 1 + (A.backfill_jobs > 0 && b >= 2 ? 1 : 0) : 0) - (ng_atomic_load(&fetch_on) ? 1 : 0);
    return t < 0 ? 0 : t > T_MAX_SUBS ? T_MAX_SUBS : t;
}
static int sess_per(const sess_t *s) {
    long long msg = s->lim_msg > 0 ? s->lim_msg : DEF_MSG_LEN;
    long long fit = (msg - (long long) strlen(s->fbody) - 256) / 67;      /* 66 bytes and a comma per author */
    if (fit < 1) fit = 1;
    return A.authors_per_req < fit ? A.authors_per_req : (int) fit;
}

/* The REQ of slot k: its chunk's authors since .. until (paging), limit. Each entry is 66 bytes plus a comma. */
static void tslot_req(sess_t *s, int k) {
    int c = s->t_slot[k].chunk;
    if (c < 0) return;
    size_t per = (size_t) s->t_per, ent = 67;
    size_t from = (size_t) c * per;
    if (from >= (size_t) s->t_count) return;
    size_t cnt = (size_t) s->t_count - from < per ? (size_t) s->t_count - from : per;
    size_t alen = cnt * ent - 1;
    size_t cap = strlen(s->fbody) + alen + 160;
    char *b = (char *) malloc(cap);
    if (!b) return;
    int n = snprintf(b, cap, "[\"REQ\",\"" SUB_TGT "%d\",{%s%s\"authors\":[", k, s->fbody, s->fbody[0] ? "," : "");
    if (n < 0 || (size_t) n + alen + 96 > cap) { free(b); return; }
    memcpy(b + n, s->t_list + from * ent, alen); n += (int) alen;
    n += snprintf(b + n, cap - (size_t) n, "],\"since\":%lld,", s->t_slot[k].since);
    if (s->t_slot[k].until > 0) n += snprintf(b + n, cap - (size_t) n, "\"until\":%lld,", s->t_slot[k].until);
    n += snprintf(b + n, cap - (size_t) n, "\"limit\":%d}]", eff_limit(s));
    ws_send(s, WS_OP_TEXT, b, (size_t) n);
    free(b);
    TB_SET(s->t_open, k); TB_CLR(s->t_eose, k);
    ng_atomic_fetch_add(&st_t_reqs, 1);
}

static bool chunk_back(const sess_t *s, int c, long long now, long long *until);
enum { PK_BACK, PK_GAP, PK_TOP };
static bool chunk_gap(const sess_t *s, int c, long long *until, long long *top);
/* Start chunk c: its backfill walk when one is owed (back_ok), else a forward gap walk left unfinished (resume
 * from its cursor, its top kept), else the forward REQ from since. */
static void tslot_start(sess_t *s, int k, int chunk, long long since, bool back_ok) {
    struct tslot *ts = &s->t_slot[k];
    long long u = 0, top = 0;
    ts->chunk = chunk; ts->t0 = wall_s(); ts->n = 0; ts->min = 0; ts->mark_ms = 0;
    ts->done = ts->pend = ts->fin = false;
    ts->back = back_ok && chunk_back(s, chunk, ts->t0, &u);
    ts->pk = PK_BACK;
    ts->since = ts->back ? hist_floor(ts->t0) : since < 0 ? 0 : since;
    ts->until = ts->back ? u : 0;
    if (!ts->back && chunk_gap(s, chunk, &u, &top) && u >= ts->since) {
        ts->pk = PK_GAP; ts->until = u; ts->t0 = top;
    }
    tslot_req(s, k);
}

static void tslot_close(sess_t *s, int k) {
    char sub[8]; snprintf(sub, sizeof sub, SUB_TGT "%d", k);
    send_close(s, sub);
}

static void chunk_range(const sess_t *s, int c, int *from, int *to) {
    *from = c * s->t_per;
    *to = *from + s->t_per < s->t_count ? *from + s->t_per : s->t_count;
}

/* Forward: where a chunk starts, the oldest t of its authors less the overlap, not before the history floor. */
static long long chunk_since(const sess_t *s, int c) {
    long long floor = hist_floor(wall_s()), since = LLONG_MAX;
    int from, to;
    chunk_range(s, c, &from, &to);
    for (int i = from; i < to; i++) {
        long long m = s->t_mark && s->t_mark[i].t > 0 ? s->t_mark[i].t - A.cursor_overlap_secs : 0;
        if (m < floor) m = floor;
        if (m < since) since = m;
    }
    return since == LLONG_MAX ? floor : since;
}

/* Backfill: does an author of chunk c still lack history below the floor? Then the walk resumes from the newest
 * such cursor (a never fetched author's is now); without progress marks there is nothing to resume (forward only). */
static bool chunk_back(const sess_t *s, int c, long long now, long long *until) {
    if (!s->t_mark) return false;
    long long floor = hist_floor(now), u = 0;
    int from, to;
    chunk_range(s, c, &from, &to);
    for (int i = from; i < to; i++) {
        long long l = s->t_mark[i].t ? s->t_mark[i].lo : now;
        if (l > floor && l > u) u = l;
    }
    *until = u;
    return u > 0;
}

/* Forward gap: an author of chunk c has a gap walk under way (ghi > 0). Resume from the newest such cursor
 * (the part above it is stored for every author of the chunk that needs it; a lower one re-reads, deduplicated),
 * and the top is the oldest such ghi (t is raised only to a top every author reached). */
static bool chunk_gap(const sess_t *s, int c, long long *until, long long *top) {
    if (!s->t_mark) return false;
    long long u = 0, tp = LLONG_MAX;
    int from, to;
    chunk_range(s, c, &from, &to);
    for (int i = from; i < to; i++) {
        if (s->t_mark[i].ghi <= 0) continue;
        if (s->t_mark[i].glo > u) u = s->t_mark[i].glo;
        if (s->t_mark[i].ghi < tp) tp = s->t_mark[i].ghi;
    }
    *until = u; *top = tp;
    return u > 0;
}

enum { MJ_FWD, MJ_BACK, MJ_GAP, MJ_TOP };
typedef struct { int64_t relay_id, t, lo; int kind; int n; uint8_t pk[]; } mark_job_t;
static void mark_run(struct storage_context *st, void *arg, bool in_tx) {
    mark_job_t *j = (mark_job_t *) arg;
    if (in_tx && j->kind == MJ_FWD && st->marks_put) (void) st->marks_put(j->relay_id, j->pk, j->n, j->t);
    if (in_tx && j->kind == MJ_BACK && st->marks_back) (void) st->marks_back(j->relay_id, j->pk, j->n, j->t, j->lo);
    if (in_tx && j->kind == MJ_GAP && st->marks_gap) (void) st->marks_gap(j->relay_id, j->pk, j->n, j->t, j->lo);
    if (in_tx && j->kind == MJ_TOP && st->marks_gap_done) (void) st->marks_gap_done(j->relay_id, j->pk, j->n, j->t);
    free(j);
}

/* The authors of chunk c: fetched forward up to t (back == false), or backfilled down to lo, the walk having
 * begun at t (back). Here at once, in the store through the writer; call it only once what came is stored. */
static void chunk_job_k(sess_t *s, int c, long long t, long long lo, int kind);
static void chunk_job(sess_t *s, int c, long long t, long long lo, bool back) { chunk_job_k(s, c, t, lo, back ? MJ_BACK : MJ_FWD); }
static void chunk_job_k(sess_t *s, int c, long long t, long long lo, int kind) {
    bool back = kind == MJ_BACK;
    int from, to;
    chunk_range(s, c, &from, &to);
    if (to <= from) return;
    if (s->t_mark) for (int i = from; i < to; i++) {
        storage_mark_t *m = &s->t_mark[i];
        if (kind == MJ_GAP) { m->ghi = t; m->glo = lo; continue; }
        if (kind == MJ_TOP) { if (t > m->t) m->t = t; m->ghi = m->glo = 0; continue; }
        if (!m->t) { m->t = t; m->lo = back ? lo : t; }
        else if (back) { if (lo < m->lo) m->lo = lo; }
        else if (t > m->t) m->t = t;
    }
    mark_job_t *j = (mark_job_t *) malloc(sizeof(*j) + 32 * (size_t) (to - from));
    if (!j) return;                              /* the next refresh writes it */
    j->relay_id = s->relay_id; j->t = t; j->lo = lo; j->kind = kind; j->n = to - from;
    for (int i = from; i < to; i++)
        if (!hex_decode(s->t_list + (size_t) i * 67 + 1, 32, j->pk + 32 * (size_t) (i - from))) { free(j); return; }
    if (!ngb_writer_meta(mark_run, j)) free(j);
}

/* Rotation: the next chunk not open goes to an idle slot, when the pause since the last REQ start has passed. */
static void targeted_assign(sess_t *s, long long now) {
    if (!s->t_rot || now < s->t_pause_ms) return;
    for (int k = 0; k < s->t_nsubs; k++) {
        if (s->t_slot[k].chunk >= 0) continue;
        for (int tries = 0; tries < s->t_chunks; tries++) {
            int c = s->t_next;
            s->t_next = (s->t_next + 1) % s->t_chunks;
            bool busy = false;
            for (int j = 0; j < s->t_nsubs; j++) if (s->t_slot[j].chunk == c) busy = true;
            if (busy) continue;
            tslot_start(s, k, c, chunk_since(s, c), true);
            s->t_pause_ms = now + REQ_PAUSE_MS;
            return;
        }
    }
}

static void start_targeted(sess_t *s) {
    memset(s->t_open, 0, sizeof s->t_open); memset(s->t_eose, 0, sizeof s->t_eose);
    s->t_nsubs = 0; s->t_rot = false;
    for (int k = 0; k < T_MAX_SUBS; k++) s->t_slot[k].chunk = -1;
    if (!s->t_list || !s->t_count) return;
    int slots = sess_slots(s);
    if (slots <= 0) {
        ng_atomic_fetch_add(&st_t_dropped, (unsigned long long) s->t_count);
        fprintf(stderr, "acquire: %s: no REQ left for %d authors of interest (%d REQs%s)\n", s->url,
                s->t_count, sub_budget(s), s->lim_subs ? ", the upstream's max_subscriptions" : "");
        return;
    }
    s->t_per = sess_per(s);
    s->t_chunks = (s->t_count + s->t_per - 1) / s->t_per;
    s->t_rot = s->t_chunks > slots;
    s->t_nsubs = s->t_rot ? slots : s->t_chunks;
    int sig = s->t_count ^ (s->t_chunks << 20) ^ (slots << 12) ^ s->t_per;
    if (sig != s->t_log) {
        s->t_log = sig;
        char lim[96];
        snprintf(lim, sizeof lim, "NIP-11 max_subscriptions %d, max_message_length %d, max_limit %d", s->lim_subs, s->lim_msg, s->lim_limit);
        fprintf(stderr, "acquire: %s: %d authors of interest, all asked: %d REQ(s) of up to %d, %s (%s; 0 = not stated, then %d / %d / %d)\n", s->url,
                s->t_count, s->t_chunks, s->t_per,
                s->t_rot ? "more than the upstream holds open: polled in turn, one REQ a second" : "all open at once",
                lim, DEF_SUBS, DEF_MSG_LEN, A.backfill_limit);
        if (s->t_rot) fprintf(stderr, "acquire: %s: %d chunks, %d REQ slot(s)\n", s->url, s->t_chunks, slots);
    }
    if (s->t_rot) {
        s->t_next = 0; s->t_pause_ms = 0;
        targeted_assign(s, mono_ms());
    } else {
        for (int k = 0; k < s->t_nsubs; k++) tslot_start(s, k, k, chunk_since(s, k), true);
    }
}

/* A page of a chunk ended (EOSE). A full page means older events wait: the next page ends where this
 * one began (until is inclusive: the oldest second is asked again, deduplicated; a whole page in one
 * second steps past it). A short page ends the history: a live chunk goes on as a plain REQ (the tick
 * marks it), a rotating one is done: the tick marks it once its events are stored and frees the slot. */
static void targeted_eose(sess_t *s, int k) {
    if (k >= s->t_nsubs || s->t_slot[k].chunk < 0) return;
    struct tslot *ts = &s->t_slot[k];
    if (ts->back) {                              /* a backfill page: its cursor is saved once it is stored (targeted_marks) */
        bool full = ts->n >= eff_limit(s) && ts->min > 0;
        long long nu = full ? (ts->min < ts->until ? ts->min : ts->until - 1) : 0;
        tslot_close(s, k);
        TB_CLR(s->t_open, k);
        ts->pend = true;
        ts->fin = !full || nu < ts->since;
        ts->pend_lo = ts->fin ? ts->since : nu;
        return;
    }
    bool more = false;
    long long nu = 0;
    if (ts->n >= eff_limit(s) && ts->min > 0) {
        nu = !ts->until || ts->min < ts->until ? ts->min : ts->until - 1;
        more = nu >= ts->since;
    }
    if (more || ts->pk == PK_GAP) {              /* a forward gap page: its cursor is saved once it is stored (targeted_marks) */
        tslot_close(s, k);
        TB_CLR(s->t_open, k);
        if (ts->pk != PK_GAP) ts->pk = PK_GAP;   /* the first full page begins the gap; its top is t0 */
        ts->pend = true;
        ts->fin = !more;
        ts->pend_lo = more ? nu : 0;
        return;
    }
    if (!s->t_rot) {
        TB_SET(s->t_eose, k);
        return;
    }
    tslot_close(s, k);
    TB_CLR(s->t_open, k);
    ts->done = true;
}

/* After a CLOSED, or a new slot count: restart what is not open. */
static void targeted_resume(sess_t *s, long long now) {
    for (int k = 0; k < s->t_nsubs; k++) {
        if (TB_TEST(s->t_open, k) || s->t_slot[k].chunk < 0 || s->t_slot[k].done || s->t_slot[k].pend) continue;
        tslot_start(s, k, s->t_slot[k].chunk, chunk_since(s, s->t_slot[k].chunk), true);
    }
    targeted_assign(s, now);
}

/* Once what came is stored (nothing in flight): a finished poll is marked and frees its slot; a live chunk
 * is marked up to now, each acquire_cursor_overlap_secs (a restart re-reads at most that much). */
static void targeted_marks(sess_t *s, long long now) {
    long long every = A.cursor_overlap_secs > 1 ? (long long) A.cursor_overlap_secs * 1000 : 1000;
    for (int k = 0; k < s->t_nsubs; k++) {
        struct tslot *ts = &s->t_slot[k];
        if (ts->chunk < 0) continue;
        if (ts->pend) {                          /* the page is stored: move the cursor, then go on from it */
            ts->pend = false;
            if (ts->pk == PK_GAP && ts->fin) {   /* the gap is walked: t rises to its top, then the gap above it (if any) */
                chunk_job_k(s, ts->chunk, ts->t0, 0, MJ_TOP);
                if (s->t_rot) ts->chunk = -1;
                else tslot_start(s, k, ts->chunk, ts->t0 - A.cursor_overlap_secs, false);
                continue;
            }
            if (ts->pk == PK_GAP) chunk_job_k(s, ts->chunk, ts->t0, ts->pend_lo, MJ_GAP);
            else chunk_job(s, ts->chunk, ts->t0, ts->pend_lo, true);
            if (s->t_rot) ts->chunk = -1;        /* one page a poll: the slot goes on to the next chunk, this one resumes from the cursor */
            else if (ts->fin) tslot_start(s, k, ts->chunk, chunk_since(s, ts->chunk), false);
            else { ts->until = ts->pend_lo; ts->n = 0; ts->min = 0; tslot_req(s, k); }
        }
        else if (ts->done) { chunk_job(s, ts->chunk, ts->t0, 0, false); ts->chunk = -1; ts->done = false; }
        else if (!s->t_rot && TB_TEST(s->t_eose, k) && TB_TEST(s->t_open, k) && (!ts->mark_ms || now - ts->mark_ms >= every)) {
            chunk_job(s, ts->chunk, wall_s(), 0, false);
            ts->mark_ms = now;
        }
    }
    targeted_assign(s, now);
}

/* A hinted session leaves: its socket closes and its slot can be reused
 * (take_hints). Not while a connect is in flight (that socket would land
 * in the reused slot); the callers only retire idle or open sessions. */
static void sess_reset(sess_t *s);
static void retire(sess_t *s, const char *why) {
    if (s->state == S_CONNECTING) return;
    pthread_mutex_lock(&int_mu);
    s->retired = true;                           /* before the close: no reconnect, no failure recorded */
    pthread_mutex_unlock(&int_mu);
    if (s->s) us_socket_close(0, s->s, 0, NULL);
    else sess_reset(s);
    next_interest_ms = 0;                        /* a new outbox can take this slot at the next tick */
    fprintf(stderr, "acquire: hinted relay %s retired (%s)\n", s->url, why);
}

/* Acquisition thread: start the hinted relays int_run proposed, in a
 * retired slot or a new one, within acquire_hinted_relays and
 * acquire_max_connections. */
static void take_hints(long long now) {
    pthread_mutex_lock(&int_mu);
    for (int k = 0; k < n_hints; k++) {
        hint_t *h = &hints[k];
        int slot = -1, dyn_live = 0, n_acq = 0;
        bool dup = false;
        for (int i = 0; i < n_sess; i++) {
            if (sess[i].retired) { if (slot < 0) slot = i; continue; }
            if (sess[i].relay_id == h->relay_id) dup = true;
            if (sess[i].acq) n_acq++;
            if (sess[i].dyn) dyn_live++;
        }
        if (slot < 0 && n_sess < N_SESS) slot = n_sess;
        if (dup || slot < 0 || n_acq >= A.max_connections || dyn_live >= A.hinted_relays) { free(h->list); free(h->marks); continue; }
        sess_t *s = &sess[slot];
        free(s->rbuf); free(s->msg); free(s->obuf); free(s->t_list); free(s->t_new); free(s->t_mark); free(s->t_new_marks);
        if (s->fbody_owned) free((void *) s->fbody);
        memset(s, 0, offsetof(sess_t, refused));  /* refused: atomic, a late OK may still touch it */
        ng_atomic_store(&s->refused, false);
        ng_atomic_store(&s->down, false);
        snprintf(s->url, sizeof s->url, "%s", h->url);
        s->dyn = true; s->acq = true; s->mi = -1;
        s->fbody = filter_body; memcpy(s->ffp, filter_fp, 32);
        if (slot == n_sess) n_sess++;
        if (!parse_url(s)) { s->retired = true; free(h->list); free(h->marks); continue; }
        s->relay_id = h->relay_id;
        s->t_list = h->list; s->t_count = h->count;
        memcpy(s->t_fp, h->fp, 32); s->t_mark = h->marks;
        s->live = h->live; s->bf = h->bf; s->have_live = h->have_live;
        s->next_connect_ms = now; s->sec_start_ms = now;
        if (h->ring)
            fprintf(stderr, "acquire: hinted relay %s (ring member responsible for %d authors of interest)\n", s->url, h->authors);
        else if (targeted_on)
            fprintf(stderr, "acquire: hinted relay %s (NIP-65 write relay of %d authors of interest)\n", s->url, h->authors);
        else fprintf(stderr, "acquire: discovered relay %s (NIP-65 write relay of %d authors)\n", s->url, h->authors);
    }
    n_hints = 0;
    pthread_mutex_unlock(&int_mu);
}

/* A new list from the writer: re-subscribe only when it changed. */
static void take_targeted(sess_t *s) {
    char *nl = NULL; int nc = 0; storage_mark_t *nm = NULL;
    uint8_t fp[32];
    pthread_mutex_lock(&int_mu);
    if (s->t_new_ready) {
        nl = s->t_new; nc = s->t_new_count; nm = s->t_new_marks; memcpy(fp, s->t_new_fp, 32);
        s->t_new = NULL; s->t_new_marks = NULL; s->t_new_ready = false;
    } else { pthread_mutex_unlock(&int_mu); return; }
    pthread_mutex_unlock(&int_mu);
    if (!memcmp(fp, s->t_fp, 32) && (s->t_list != NULL) == (nl != NULL)) { free(nl); free(nm); return; }
    if (s->dyn && (!nl || !nc)) { free(nl); free(nm); retire(s, "no author of interest names it any more"); return; }
    for (int k = 0; k < s->t_nsubs; k++) if (TB_TEST(s->t_open, k)) tslot_close(s, k);
    free(s->t_list); free(s->t_mark);
    s->t_list = nl; s->t_count = nc; s->t_mark = nm;
    pthread_mutex_lock(&int_mu);
    memcpy(s->t_fp, fp, 32);                    /* int_run checks the applied fingerprint */
    pthread_mutex_unlock(&int_mu);
    start_targeted(s);
}

static void start_streams(sess_t *s) {
    if (s->t_list) start_targeted(s);
    if (!streams_on(s)) return;                  /* targeted only or push only */
    long long since = start_live(s);
    if (!s->have_live && can_backfill(s) && s->bf.reconcile_state == BF_NONE) {
        /* first contact: the history before the live window */
        memcpy(s->bf.fingerprint, s->ffp, 32);
        s->bf.since = s->live_floor;
        s->bf.until = since;
        if (s->bf.since < s->bf.until) { s->bf.reconcile_state = BF_ACTIVE; persist_cursor(s, "backfill", &s->bf); }
    }
    s->bf_open = false; s->bf_pending = false;
    start_backfill_page(s);
}

/* ----------------------------------------------------- push mirroring ---- */
/* A mirror line with push (docs/ARCHITECTURE.md "Mirroring") forwards the
 * stored events its filter takes to that upstream, in commit order. The
 * event table is the queue: the session reads rows after its cursor (a
 * seq) on this thread's read connection, one bounded statement at a time,
 * so a slow or absent upstream costs no memory and the writer never waits
 * for it. pushq holds the in-flight window (PUSH_WINDOW events and
 * PUSH_OUT_MAX bytes of unsent output at most); the cursor moves only past
 * events the upstream settled (OK true, "duplicate:", or a rejection that
 * retrying cannot fix) and is persisted by the writer every PERSIST_MS
 * with the next batch, so a restart or reconnect resends at most the
 * window (the upstream answers those "duplicate:"). Not sent: events that
 * upstream supplied (provenance), NIP-70 protected events (only their
 * author may publish them), and ephemeral events (never stored).
 * rate-limited / error / auth-required hold the cursor and retry after an
 * exponential backoff with jitter. New rows wake the loop
 * (acquire_push_notify, from the writer after its COMMIT) when a session
 * is idle; the 100 ms tick is the fallback. */
#define PUSH_WINDOW     256                     /* events in flight per upstream */
#define PUSH_OUT_MAX    (1u << 20)              /* unsent output bytes before reading stops */
#define PUSH_SCAN       256                     /* rows per statement */
#define PUSH_SCAN_MAX   4096                    /* rows per pump before yielding to the loop */
#define PUSH_OK_TIMEOUT_MS 30000                /* an EVENT unanswered this long: reconnect */

typedef struct {
    int si;                                     /* its session */
    filter_t f; bool f_all;                     /* the push filter; f_all: every event */
    pushq_t q;
    int64_t durable;                            /* the cursor as last handed to the writer */
    uint8_t scope[32];                          /* DSHT membership and peer store incarnation */
    long long persist_ms, retry_at_ms;
    int retry_backoff_ms;
    bool warned_auth, stop, budget_out, found;
    int scanned;                                /* rows read in this pump */
    int64_t want;                               /* the seq a retry looks for */
    long long now;
    /* metrics: written here, read by /metrics (I/O threads) */
    ng_atomic_llong m_cur;
    ng_atomic_bool m_open;
    ng_atomic_ullong m_sent, m_ok, m_dup, m_rejected, m_retried, m_skipped, m_reconnects;
} mir_t;

static mir_t mir[NG_MIRROR_MAX + NG_DSHT_PEERS];
static int n_mir;
static ng_atomic_bool push_idle;                 /* a session caught up: the writer may wake the loop */
static uint32_t jit_state = 0x2545f491u;

static int jitter(int ms) {                      /* ms/2 + [0, ms/2] */
    jit_state ^= jit_state << 13; jit_state ^= jit_state >> 17; jit_state ^= jit_state << 5;
    return ms / 2 + (int) (jit_state % (uint32_t) (ms / 2 + 1));
}

void acquire_push_notify(void) {
    if (!ng_atomic_load_explicit(&push_idle, NG_MO_RELAXED) || !ng_atomic_exchange(&push_idle, false)) return;
    pthread_mutex_lock(&wake_mu);
    if (wake_ok) us_wakeup_loop(loop);
    pthread_mutex_unlock(&wake_mu);
}

static void push_persist(mir_t *m, long long now, bool force) {
    sess_t *s = &sess[m->si];
    if (m->q.cur == m->durable || (!force && now - m->persist_ms < PERSIST_MS)) return;
    storage_cursor_t c;
    memset(&c, 0, sizeof c);
    memcpy(c.fingerprint, s->peer ? m->scope : s->ffp, 32);
    c.since = m->q.cur;
    c.last_success_at = wall_s();
    m->persist_ms = now;
    if (persist_cursor(s, s->peer ? "dsht" : "push", &c)) m->durable = m->q.cur;
}

static void push_backoff(mir_t *m, long long now) {
    if (now < m->retry_at_ms) return;            /* one step per round, not per answer */
    m->retry_backoff_ms = m->retry_backoff_ms ? m->retry_backoff_ms * 2 : A.reconnect_min_ms;
    if (m->retry_backoff_ms > A.reconnect_max_ms) m->retry_backoff_ms = A.reconnect_max_ms;
    m->retry_at_ms = now + jitter(m->retry_backoff_ms);
}

static bool dm_kind(long k);
/* The plugins' say on pushing a stored event out (NIP-86 bans, the web of
 * trust): the admission of a new event from the same author, asked again now. */
static bool export_ok(const event_t *ev) {
    for (nip_plugin_t *p = nip_plugins(); p; p = p->next)
        if (p->can_export && !p->can_export(ev, p->ctx)) return false;
    return true;
}

/* Pick the first live holder for a handoff. Every holder keeps its own
 * delivery cursor, so the remaining copies can proceed as soon as that
 * first destination queues the event, or immediately if it is unavailable. */
static bool defer_secondary_holder(const mir_t *current, int64_t seq, const event_t *ev) {
    uint8_t author[32];
    if (!hex_decode(ev->pubkey, 32, author) || dsht_holder_distance(0, author) >= 0) return false;
    const char *urls[NG_DSHT_PEERS];
    int index[NG_DSHT_PEERS], distance[NG_DSHT_PEERS];
    bool preferred[NG_DSHT_PEERS] = {0};
    size_t n = 0;
    for (int i = 0; i < n_mir && n < NG_DSHT_PEERS; i++) {
        mir_t *m = &mir[i];
        const sess_t *s = &sess[m->si];
        if (!s->peer || s->state != S_OPEN || !s->s || !s->authed || !s->verified_ms ||
            m->q.pos >= seq || pushq_full(&m->q) || s->olen >= PUSH_OUT_MAX ||
            current->now < m->retry_at_ms) continue;
        int d = dsht_holder_distance(s->peer, author);
        if (d < 0) continue;
        urls[n] = s->url;
        index[n] = i;
        distance[n++] = d;
    }
    if (n < 2) return false;
    storage_nip65_writers(author, urls, n, preferred);
    size_t first = 0;
    for (size_t i = 1; i < n; i++) {
        if (preferred[i] > preferred[first] ||
            (preferred[i] == preferred[first] && distance[i] < distance[first]))
            first = i;
    }
    return &mir[index[first]] != current;
}

/* scan_seq row: send it or skip it. false: the window or the output is full.
 * DMs (kinds 4, 1059, 21059) are never pushed: they are retrievable only by
 * their participants on this relay (XΞS t93u), and the upstream is a third
 * party that would serve them by its own rules. An author banned or outside
 * the web of trust now is skipped too (XΞS t94u): the row is passed over for
 * good, a later trust does not send it. */
static bool push_row(int64_t seq, const event_t *ev, bool from_relay, void *arg) {
    mir_t *m = (mir_t *) arg;
    sess_t *s = &sess[m->si];
    if (pushq_full(&m->q) || s->olen >= PUSH_OUT_MAX || !s->s) { m->stop = true; return false; }
    if (++m->scanned > PUSH_SCAN_MAX) { m->budget_out = true; return false; }
    uint8_t id[32];
    if (!ev || from_relay || !hex_decode(ev->id, 32, id) ||
        event_has_tag(ev, "-", NULL) || dm_kind(ev->kind) || !export_ok(ev) || (!m->f_all && !relay_core_filter_match(&m->f, ev))) {
        pushq_skip(&m->q, seq);
        ng_atomic_fetch_add_explicit(&m->m_skipped, 1, NG_MO_RELAXED);
        return true;
    }
    if (s->peer && storage_seq_head() - seq < PUSH_WINDOW && defer_secondary_holder(m, seq, ev)) {
        m->stop = true;
        return false;
    }
    json_builder_t *b = json_builder_scratch(JSON_SCRATCH_QUERY);
    json_builder_append_string(b, "EVENT");
    json_serialize_event(ev, b);
    const char *json = json_builder_finish(b);
    if (!json) {                                 /* cannot be rendered: nothing to send */
        pushq_skip(&m->q, seq);
        ng_atomic_fetch_add_explicit(&m->m_rejected, 1, NG_MO_RELAXED);
        return true;
    }
    ws_send(s, WS_OP_TEXT, json, json_builder_length(b));
    pushq_sent(&m->q, seq, id, m->now);
    ng_atomic_fetch_add_explicit(&m->m_sent, 1, NG_MO_RELAXED);
    return true;
}

/* A retry: the row of seq again (gone: settled). */
static bool push_retry_row(int64_t seq, const event_t *ev, bool from_relay, void *arg) {
    (void) from_relay;
    mir_t *m = (mir_t *) arg;
    if (seq != m->want || !ev || !export_ok(ev)) return false;
    json_builder_t *b = json_builder_scratch(JSON_SCRATCH_QUERY);
    json_builder_append_string(b, "EVENT");
    json_serialize_event(ev, b);
    const char *json = json_builder_finish(b);
    if (json) ws_send(&sess[m->si], WS_OP_TEXT, json, json_builder_length(b));
    ng_atomic_fetch_add_explicit(&m->m_retried, 1, NG_MO_RELAXED);
    m->found = true;
    return false;
}

static bool push_db(void) {
    storage_context_t *st = relay_core_storage();
    if (!st || !st->scan_seq) return false;
    if (!r_db) { if (st->thread_open && !st->thread_open(true)) return false; r_db = true; }
    return true;
}

/* Send what the window and the backoff allow: retries first, then new rows. */
static void push_pump(mir_t *m, long long now) {
    sess_t *s = &sess[m->si];
    if (s->peer && (!s->verified_ms || !s->authed)) return;
    if (s->state != S_OPEN || !s->s || now < m->retry_at_ms || !push_db()) return;
    storage_context_t *st = relay_core_storage();
    m->now = now;
    int64_t seq;
    while (m->q.nretry && s->olen < PUSH_OUT_MAX && s->s && (seq = pushq_take_retry(&m->q, now)) != 0) {
        m->want = seq; m->found = false;
        int rc = s->peer ? dsht_scan(s->peer, seq - 1, 1, push_retry_row, m)
                         : st->scan_seq(seq - 1, 1, 0, push_retry_row, m);
        if (rc < 0) return;
        if (!m->found) pushq_settle(&m->q, seq);                  /* the row is gone */
    }
    m->scanned = 0; m->budget_out = false;
    for (;;) {
        if (pushq_full(&m->q) || s->olen >= PUSH_OUT_MAX || !s->s) return;
        if (m->q.pos >= storage_seq_head()) {
            ng_atomic_store(&push_idle, true);   /* then look again: a commit may have raced the store */
            if (m->q.pos >= storage_seq_head()) return;
        }
        int64_t before = m->q.pos;
        m->stop = false;
        int n = s->peer ? dsht_scan(s->peer, m->q.pos, PUSH_SCAN, push_row, m)
                        : st->scan_seq(m->q.pos, PUSH_SCAN, s->relay_id, push_row, m);
        if (n < 0) return;
        if (m->budget_out) { us_wakeup_loop(loop); return; }   /* more after the loop's I/O */
        if (m->stop || m->q.pos == before) return;
        if (n < PUSH_SCAN) {
            if (m->q.pos < storage_seq_head()) continue;
            return;
        }
    }
}

static void push_reused(void) {
    int64_t r = storage_seq_reused_take();
    if (r) for (int i = 0; i < n_mir; i++) if (!sess[mir[i].si].peer) pushq_reused(&mir[i].q, r);
}

static void push_pump_all(long long now) {
    push_reused();
    for (int i = 0; i < n_mir; i++) push_pump(&mir[i], now);
}

/* ["OK", id, ok, msg] from a push upstream. */
static void push_on_ok(mir_t *m, const char *id_hex, bool ok, const char *msg) {
    uint8_t id[32];
    if (!hex_decode(id_hex, 32, id)) return;
    long long now = mono_ms();
    pq_verdict_t v = pushq_verdict(ok, msg, strlen(msg));
    if (!pushq_answer(&m->q, id, v)) return;
    sess_t *s = &sess[m->si];
    switch (v) {
    case PQ_OK: ng_atomic_fetch_add_explicit(&m->m_ok, 1, NG_MO_RELAXED); m->retry_backoff_ms = 0; break;
    case PQ_DUP: ng_atomic_fetch_add_explicit(&m->m_dup, 1, NG_MO_RELAXED); m->retry_backoff_ms = 0; break;
    case PQ_REJECT:
        ng_atomic_fetch_add_explicit(&m->m_rejected, 1, NG_MO_RELAXED);
        break;
    case PQ_AUTH:
        if (!s->auth && !m->warned_auth) {
            m->warned_auth = true;
            fprintf(stderr, "mirror: %s requires NIP-42 AUTH for EVENTs: add 'auth' to its mirror line "
                            "(and set relay_secret_key_file); holding until then\n", s->url);
        }
        /* fall through */
    case PQ_AGAIN:
        push_backoff(m, now);
        break;
    }
    ng_atomic_store_explicit(&m->m_cur, m->q.cur, NG_MO_RELAXED);
}

/* ["AUTH", challenge]: sign kind 22242 with the relay key. */
static void send_auth(sess_t *s, const char *challenge) {
    json_builder_t tb; json_builder_start(&tb);
    json_builder_start_array(&tb); json_builder_append_string(&tb, "relay"); json_builder_append_string(&tb, s->url);
    json_builder_end_array(&tb);
    json_builder_start_array(&tb); json_builder_append_string(&tb, "challenge"); json_builder_append_string(&tb, challenge);
    json_builder_end_array(&tb);
    const char *tags = json_builder_finish(&tb);
    event_t ev; memset(&ev, 0, sizeof ev);
    char empty[1] = "";
    ev.created_at = (time_t) wall_s(); ev.kind = 22242;
    ev.content = empty; ev.content_len = 0;
    ev.tags_json = (char *) tags; ev.tags_json_len = tags ? json_builder_length(&tb) : 0;
    if (tags && crypto_sign_event(&ev)) {
        json_builder_t *b = json_builder_scratch(JSON_SCRATCH_QUERY);
        json_builder_append_string(b, "AUTH");
        json_serialize_event(&ev, b);
        const char *msg = json_builder_finish(b);
        if (msg) {
            ws_send(s, WS_OP_TEXT, msg, json_builder_length(b));
            memcpy(s->auth_id, ev.id, 65);
            s->authed = false;
        }
    }
    json_builder_free(&tb);
}

static void auth_on_ok(sess_t *s, bool ok, const char *msg) {
    s->auth_id[0] = '\0';
    s->authed = ok;
    if (ok) fprintf(stderr, "%s: authenticated to %s as %s\n", s->acq ? "acquire" : "mirror", s->url, crypto_relay_pubkey());
    else fprintf(stderr, "%s: %s refused our AUTH: %s\n", s->acq ? "acquire" : "mirror", s->url, msg);
    if (ok && s->mi >= 0) { mir[s->mi].retry_at_ms = 0; mir[s->mi].retry_backoff_ms = 0; push_pump(&mir[s->mi], mono_ms()); }
    if (ok && s->pull && s->resub_at_ms > mono_ms()) s->resub_at_ms = 0;   /* REQs CLOSED auth-required: now */
}


/* ------------------------------------------- non-local EVENT forwarding -- */
/* An EVENT whose author range this relay does not hold is not stored here.
 * It is forwarded as ["EVENT", <event>] to the 1 + dsht_replicas configured
 * peers clockwise closer to the author than this relay (ZIT-13 8.2), and the
 * client gets OK true as soon as the first of them answers OK true (or
 * duplicate). OK false when none of them is reachable or all reject or time
 * out. fwd_mu guards the table, the input queue and the waiters; the
 * acquisition thread alone sends, times out and frees. */
#define FWD_TIMEOUT_MS 10000
#define FWD_MAX_PENDING 4096
#define FWD_BUCKETS 1024

typedef struct fwd_waiter { struct fwd_waiter *next; relay_conn_t *conn; } fwd_waiter_t;
typedef struct fwd {
    struct fwd *hnext, *qnext;          /* id hash chain, queue link */
    char id[65];
    relay_bcast_t *bc;
    fwd_waiter_t *waiters;
    int target[NG_DSHT_PEERS], ntarget;  /* peer indexes */
    unsigned settled;                    /* bit per target: answered, rejected or gone */
    long long deadline;
    bool started, answered, queued;      /* queued: still in the input queue */
    bool silent;                         /* also stored here (kind 10002): no client answer, no dedupe change */
} fwd_t;
static fwd_t *fwd_tab[FWD_BUCKETS];
static fwd_t *fwd_qhead, *fwd_qtail;     /* acquisition thread */
static fwd_t *fwd_in_head, *fwd_in_tail; /* producers -> acquisition thread */
static int fwd_pending;
static pthread_mutex_t fwd_mu = PTHREAD_MUTEX_INITIALIZER;

static unsigned fwd_bucket(const char *id) {
    unsigned h = 2166136261u;
    for (int i = 0; i < 64; i++) h = (h ^ (unsigned char) id[i]) * 16777619u;
    return h & (FWD_BUCKETS - 1);
}

/* fwd_mu held. */
static void fwd_reply(fwd_t *f, bool ok, const char *msg) {
    if (f->answered) return;
    f->answered = true;
    if (f->silent) return;
    for (fwd_waiter_t *w = f->waiters; w; w = w->next) {
        nip_plugin_send_status(w->conn, "OK", f->id, ok, msg);
        ngb_unref_later(w->conn);
    }
    ngb_outbox_flush_and_unref();
    if (f->silent) return;
    if (ok) dedupe_resolve(f->id); else dedupe_release(f->id);
}

/* fwd_mu held. */
static void fwd_finish_locked(fwd_t *f) {
    fwd_reply(f, false, "error: no closer DSHT node accepted the event");
    unsigned b = fwd_bucket(f->id);
    for (fwd_t **p = &fwd_tab[b]; *p; p = &(*p)->hnext)
        if (*p == f) { *p = f->hnext; break; }
    fwd_waiter_t *w = f->waiters;
    while (w) { fwd_waiter_t *n = w->next; free(w); w = n; }
    relay_bcast_free(f->bc);
    free(f);
    fwd_pending--;
}

static bool fwd_all_settled(const fwd_t *f) {
    unsigned all = (1u << f->ntarget) - 1;   /* ntarget <= NG_DSHT_PEERS == 16 */
    return (f->settled & all) == all;
}

static sess_t *fwd_session(int peer) {
    for (int i = 0; i < n_sess; i++) {
        sess_t *s = &sess[i];
        if (s->peer == peer && !s->retired && s->state == S_OPEN && s->s && s->authed && s->verified_ms) return s;
    }
    return NULL;
}

/* fwd_mu held. */
static void fwd_start(fwd_t *f, long long now) {
    uint8_t author[32];
    f->started = true;
    f->deadline = now + FWD_TIMEOUT_MS;
    if (hex_decode(f->bc->ev.pubkey, 32, author))
        f->ntarget = dsht_forward_targets(author, f->target, NG_DSHT_PEERS);
    storage_index_note(f->bc->ev.id, f->bc->ev.pubkey);
    json_builder_t *b = json_builder_scratch(JSON_SCRATCH_QUERY);
    json_builder_append_string(b, "EVENT");
    json_serialize_event(&f->bc->ev, b);
    const char *json = json_builder_finish(b);
    for (int i = 0; i < f->ntarget; i++) {
        sess_t *s = json ? fwd_session(f->target[i]) : NULL;
        if (s) ws_send(s, WS_OP_TEXT, json, json_builder_length(b));
        else f->settled |= 1u << i;
    }
}

static void fwd_pump(long long now) {
    pthread_mutex_lock(&fwd_mu);
    if (fwd_in_head) {
        for (fwd_t *f = fwd_in_head; f; f = f->qnext) f->queued = false;
        if (fwd_qtail) fwd_qtail->qnext = fwd_in_head; else fwd_qhead = fwd_in_head;
        fwd_qtail = fwd_in_tail;
        fwd_in_head = fwd_in_tail = NULL;
    }
    fwd_t *prev = NULL;
    for (fwd_t *f = fwd_qhead; f; ) {
        fwd_t *next = f->qnext;
        if (!f->started) fwd_start(f, now);
        else if (now >= f->deadline) f->settled = 0xffffffffu;
        else for (int i = 0; i < f->ntarget; i++)
            if (!(f->settled & (1u << i)) && !fwd_session(f->target[i])) f->settled |= 1u << i;
        if (fwd_all_settled(f)) {
            if (prev) prev->qnext = next; else fwd_qhead = next;
            if (fwd_qtail == f) fwd_qtail = prev;
            fwd_finish_locked(f);
        } else prev = f;
        f = next;
    }
    pthread_mutex_unlock(&fwd_mu);
}

/* OK from a storage peer session (acquisition thread). */
static void fwd_on_ok(int peer, const char *id, bool ok, const char *msg) {
    pthread_mutex_lock(&fwd_mu);
    if (fwd_pending) {
        for (fwd_t *f = fwd_tab[fwd_bucket(id)]; f; f = f->hnext) {
            if (strcmp(f->id, id)) continue;
            for (int i = 0; i < f->ntarget; i++) {
                if (f->target[i] != peer) continue;
                f->settled |= 1u << i;
                if (ok || !strncmp(msg, "duplicate:", 10)) fwd_reply(f, true, "");
            }
            break;
        }
    }
    pthread_mutex_unlock(&fwd_mu);
}

static void fwd_shutdown(void) {
    fwd_pump(mono_ms());
    pthread_mutex_lock(&fwd_mu);
    fwd_t *f = fwd_in_head;
    fwd_in_head = fwd_in_tail = NULL;
    while (f) { fwd_t *n = f->qnext; fwd_finish_locked(f); f = n; }
    while (fwd_qhead) {
        f = fwd_qhead;
        fwd_qhead = f->qnext;
        fwd_finish_locked(f);
    }
    fwd_qtail = NULL;
    pthread_mutex_unlock(&fwd_mu);
}

bool acquire_forward(relay_conn_t *conn, relay_bcast_t *bc) {
    fwd_waiter_t *w = (fwd_waiter_t *) malloc(sizeof *w);
    fwd_t *f = (fwd_t *) calloc(1, sizeof *f);
    bool queued = false;
    pthread_mutex_lock(&fwd_mu);
    if (w && f && started && !ng_atomic_load(&stopping) && fwd_pending < FWD_MAX_PENDING) {
        unsigned b = fwd_bucket(bc->ev.id);
        fwd_t *e;
        for (e = fwd_tab[b]; e && strcmp(e->id, bc->ev.id); e = e->hnext) {}
        queued = true;
        if (e) {                              /* same event already forwarded: share its answer */
            free(f); f = NULL;
            w->conn = conn;
            if (e->answered) {
                nip_plugin_send_status(conn, "OK", e->id, true, "duplicate: already forwarded this event");
                ngb_unref_later(conn);
                free(w);
                relay_bcast_free(bc);
                ngb_outbox_flush_and_unref();
            } else {
                w->next = e->waiters;
                e->waiters = w;
                relay_bcast_free(bc);
            }
        } else {
            w->conn = conn; w->next = NULL;
            memcpy(f->id, bc->ev.id, 65);
            f->bc = bc;
            f->waiters = w;
            f->queued = true;
            f->hnext = fwd_tab[b];
            fwd_tab[b] = f;
            if (fwd_in_tail) fwd_in_tail->qnext = f; else fwd_in_head = f;
            fwd_in_tail = f;
            fwd_pending++;
        }
    }
    pthread_mutex_unlock(&fwd_mu);
    if (!queued) { free(w); free(f); return false; }
    pthread_mutex_lock(&wake_mu);
    if (wake_ok) us_wakeup_loop(loop);
    pthread_mutex_unlock(&wake_mu);
    return true;
}

/* Same forwarding for a non-local kind 10002, which is also stored here and
 * answered by its local commit: no waiter, no dedupe change. Takes bc on success. */
bool acquire_forward_also(relay_bcast_t *bc) {
    fwd_t *f = (fwd_t *) calloc(1, sizeof *f);
    bool queued = false;
    pthread_mutex_lock(&fwd_mu);
    if (f && started && !ng_atomic_load(&stopping) && fwd_pending < FWD_MAX_PENDING) {
        unsigned b = fwd_bucket(bc->ev.id);
        fwd_t *e;
        for (e = fwd_tab[b]; e && strcmp(e->id, bc->ev.id); e = e->hnext) {}
        if (!e) {
            memcpy(f->id, bc->ev.id, 65);
            f->bc = bc;
            f->silent = true;
            f->queued = true;
            f->hnext = fwd_tab[b];
            fwd_tab[b] = f;
            if (fwd_in_tail) fwd_in_tail->qnext = f; else fwd_in_head = f;
            fwd_in_tail = f;
            fwd_pending++;
            f = NULL;
        }
        queued = e == NULL;              /* already forwarded: caller frees bc */
    }
    pthread_mutex_unlock(&fwd_mu);
    free(f);
    if (!queued) return false;
    pthread_mutex_lock(&wake_mu);
    if (wake_ok) us_wakeup_loop(loop);
    pthread_mutex_unlock(&wake_mu);
    return true;
}

/* Elements 1.. of ["OK", "<id>", true|false, "<msg>"] / ["AUTH", "<c>"]. */
static void on_ok_msg(sess_t *s, jstr_t idv, jstr_t okv, jstr_t msgv) {
    char id[65], msg[256];
    size_t il = sizeof id - 1, ml = sizeof msg - 1;
    if (idv.len != 66 || !jl_unescape(idv, id, &il) || il != 64) return;
    id[64] = '\0';
    bool ok = okv.len == 4 && !memcmp(okv.buf, "true", 4);
    if (msgv.buf && jl_unescape(msgv, msg, &ml)) msg[ml] = '\0'; else msg[0] = '\0';
    if (s->auth_id[0] && !memcmp(id, s->auth_id, 64)) { auth_on_ok(s, ok, msg); return; }
    if (s->peer) fwd_on_ok(s->peer, id, ok, msg);
    if (s->mi >= 0) push_on_ok(&mir[s->mi], id, ok, msg);
}

static void on_auth_msg(sess_t *s, jstr_t cv) {
    char c[512]; size_t cl = sizeof c - 1;
    if (!s->auth || !cv.buf || !jl_unescape(cv, c, &cl)) return;
    c[cl] = '\0';
    send_auth(s, c);
}

/* Session events. */
static void push_open(sess_t *s) {
    if (s->mi < 0) return;
    mir_t *m = &mir[s->mi];
    pushq_restart(&m->q);                        /* resume after the cursor */
    m->retry_at_ms = 0; m->retry_backoff_ms = 0;
    ng_atomic_store(&m->m_open, true);
    push_pump(m, mono_ms());
}

static void push_closed(sess_t *s, bool was_open) {
    if (s->mi < 0) return;
    mir_t *m = &mir[s->mi];
    pushq_restart(&m->q);
    ng_atomic_store(&m->m_open, false);
    if (was_open) ng_atomic_fetch_add(&m->m_reconnects, 1);
}

static void push_tick(sess_t *s, long long now) {
    if (s->mi < 0) return;
    if (s->peer && now - s->verified_ms > (s->authed ? 240000 : 10000)) {
        if (s->s) us_socket_close(0, s->s, 0, NULL);
        return;
    }
    mir_t *m = &mir[s->mi];
    long long t = pushq_oldest_sent(&m->q);
    if (t && now - t > PUSH_OK_TIMEOUT_MS && s->s) {
        fprintf(stderr, "mirror: %s answered no OK in %d s: reconnecting\n", s->url, PUSH_OK_TIMEOUT_MS / 1000);
        us_socket_close(0, s->s, 0, NULL);
        return;
    }
    push_pump(m, now);
    push_persist(m, now, false);
    ng_atomic_store_explicit(&m->m_cur, m->q.cur, NG_MO_RELAXED);
}

int acquire_mirror_count(void) {
    pthread_mutex_lock(&session_mu);
    int n = n_mir;
    pthread_mutex_unlock(&session_mu);
    return n;
}

/* Prometheus label value: \ " and newline escaped. */
static size_t label(char *b, size_t cap, const char *v) {
    size_t n = 0;
    for (; *v && n + 2 < cap; v++) {
        if (*v == '\\' || *v == '"') b[n++] = '\\';
        else if (*v == '\n') { b[n++] = '\\'; b[n++] = 'n'; continue; }
        b[n++] = *v;
    }
    b[n] = '\0';
    return n;
}

size_t acquire_mirror_metrics(char *b, size_t cap) {
    pthread_mutex_lock(&session_mu);
    size_t n = 0;
    static const struct { const char *name, *type, *help; } H[] = {
        { "mirror_connected", "gauge", "1 while the push upstream's connection is open." },
        { "mirror_lag", "gauge", "Seqs committed here past the upstream's settled cursor (head seq - cursor)." },
        { "mirror_cursor", "gauge", "The upstream's settled cursor (event seq)." },
        { "mirror_sent_total", "counter", "EVENTs sent to the upstream (retries not included)." },
        { "mirror_ok_total", "counter", "EVENTs the upstream accepted (OK true)." },
        { "mirror_duplicate_total", "counter", "EVENTs the upstream already had (duplicate:)." },
        { "mirror_rejected_total", "counter", "EVENTs the upstream refused for good (blocked, invalid, ...): skipped." },
        { "mirror_retried_total", "counter", "EVENTs sent again after rate-limited / error / auth-required." },
        { "mirror_skipped_total", "counter", "Stored events not sent: filter, protected, from that upstream." },
        { "mirror_reconnects_total", "counter", "Times an open push connection closed." },
    };
    for (size_t h = 0; h < sizeof H / sizeof H[0]; h++) {
        if (n < cap) n += (size_t) snprintf(b + n, cap - n, "# HELP zionrelay_%s %s\n# TYPE zionrelay_%s %s\n",
                                            H[h].name, H[h].help, H[h].name, H[h].type);
        for (int i = 0; i < n_mir && n < cap; i++) {
            mir_t *m = &mir[i];
            char u[600]; label(u, sizeof u, sess[m->si].url);
            int64_t head = storage_seq_head();
            long long cur = ng_atomic_load_explicit(&m->m_cur, NG_MO_RELAXED);
            unsigned long long v;
            switch (h) {
            case 0: v = ng_atomic_load(&m->m_open) ? 1 : 0; break;
            case 1: v = head > cur ? (unsigned long long) (head - cur) : 0; break;
            case 2: v = cur > 0 ? (unsigned long long) cur : 0; break;
            case 3: v = ng_atomic_load_explicit(&m->m_sent, NG_MO_RELAXED); break;
            case 4: v = ng_atomic_load_explicit(&m->m_ok, NG_MO_RELAXED); break;
            case 5: v = ng_atomic_load_explicit(&m->m_dup, NG_MO_RELAXED); break;
            case 6: v = ng_atomic_load_explicit(&m->m_rejected, NG_MO_RELAXED); break;
            case 7: v = ng_atomic_load_explicit(&m->m_retried, NG_MO_RELAXED); break;
            case 8: v = ng_atomic_load_explicit(&m->m_skipped, NG_MO_RELAXED); break;
            default: v = ng_atomic_load_explicit(&m->m_reconnects, NG_MO_RELAXED); break;
            }
            n += (size_t) snprintf(b + n, cap - n, "zionrelay_%s{url=\"%s\"} %llu\n", H[h].name, u, v);
        }
    }
    pthread_mutex_unlock(&session_mu);
    return n < cap ? n : cap;
}

/* --------------------------------------------------------- messages ---- */
static void on_upstream_event(sess_t *s, jstr_t sub, const char *obj, size_t olen) {
    bool live = jl_tok_eq(sub, SUB_LIVE), back = jl_tok_eq(sub, SUB_BACK);
    if ((live && !s->live_open) || (back && !s->bf_open)) return;
    bool fetch = !live && !back && s->f_open && jl_tok_eq(sub, SUB_FETCH);
    int tk = live || back || fetch ? -1 : targeted_idx(sub);
    if (!live && !back && !fetch && (tk < 0 || !TB_TEST(s->t_open, tk))) return;
    if (s->peer) {
        /* This socket also authenticates for storage transfer. A read must
         * never import content visible only to the authenticated relay. */
        event_t ev = {0};
        char *json = (char *) malloc(olen + 1);
        if (!json) return;
        memcpy(json, obj, olen);
        json[olen] = '\0';
        bool parsed = json_parse_event(json, &ev);
        bool eligible = parsed && ev.kind != 5 && dsht_public(&ev);
        if (parsed) event_release(&ev);
        free(json);
        if (!eligible) return;
    }
    if (fetch) ng_atomic_fetch_add(&st_f_events, 1);
    double ca = 0;
    if (!jl_get_num(jl_str_n(obj, olen), "$.created_at", &ca) ||
        !(ca >= 0 && ca < (double) LLONG_MAX)) ca = 0;
    long long c = (long long) ca;
    /* ["EVENT",<obj>] exactly as a client would publish it */
    size_t n = 9 + olen + 1;
    char *m = (char *) ng_malloc_add(n, 1);
    if (!m || !s->vc) { free(m); return; }
    memcpy(m, "[\"EVENT\",", 9); memcpy(m + 9, obj, olen); m[n - 1] = ']'; m[n] = '\0';
    ng_atomic_fetch_add(&s->vc->inflight, 1);
    if (!ngb_queue_message_direct(&s->vc->c, m, n)) {
        ng_atomic_fetch_sub(&s->vc->inflight, 1);
        ng_atomic_store(&s->refused, true);
    }
    free(m);
    ng_atomic_fetch_add(&st_events, 1);
    if (live) {
        if (c > s->live_sent_max && c <= wall_s() + 900) s->live_sent_max = c;
        if (!s->live_eose) { s->live_hist_n++; if (!s->live_hist_min || c < s->live_hist_min) s->live_hist_min = c; }
    } else if (back) {
        s->bf_page_n++;
        if (!s->bf_page_min || c < s->bf_page_min) s->bf_page_min = c;
    } else if (tk >= 0 && tk < T_MAX_SUBS) {
        s->t_slot[tk].n++;
        if (!s->t_slot[tk].min || c < s->t_slot[tk].min) s->t_slot[tk].min = c;
    }
    if (ng_atomic_load(&s->vc->inflight) >= A.queue_max && !s->paused && s->s) {
        s->paused = true;                       /* backpressure: stop reading this upstream */
        ng_atomic_fetch_add(&st_paused, 1);
        struct us_poll_t *p = (struct us_poll_t *) s->s;
        us_poll_change(p, loop, us_poll_events(p) & AQ_WRITABLE);
    }
}

static void on_eose(sess_t *s, jstr_t sub) {
    ng_atomic_fetch_add(&st_eose, 1);
    s->resub_backoff_ms = 0;
    if (jl_tok_eq(sub, SUB_FETCH)) { if (s->f_open) { send_close(s, SUB_FETCH); s->f_open = false; } return; }
    int tk = targeted_idx(sub);
    if (tk >= 0) { targeted_eose(s, tk); return; }
    if (jl_tok_eq(sub, SUB_LIVE) && s->live_open && !s->live_eose) {
        s->live_eose = true;
        if (s->live_hist_n >= eff_limit(s) && can_backfill(s)) {
            /* the live window held more than one page: backfill the rest */
            long long floor = s->live_floor;
            if (s->live_hist_min < floor || s->live_hist_min <= 0) return;
            if (s->bf.reconcile_state == BF_ACTIVE) {
                if (floor < s->bf.since) s->bf.since = floor;
                if (s->live_hist_min > s->bf.until) s->bf.until = s->live_hist_min;
            } else {
                memcpy(s->bf.fingerprint, s->ffp, 32);
                s->bf.since = floor; s->bf.until = s->live_hist_min; s->bf.reconcile_state = BF_ACTIVE;
            }
            persist_cursor(s, "backfill", &s->bf);
            start_backfill_page(s);
        }
    } else if (jl_tok_eq(sub, SUB_BACK) && s->bf_open) {
        s->bf_open = false;
        send_close(s, SUB_BACK);
        /* Repeat the oldest second, even at the inclusive lower bound.
         * Step past it when the whole page is tied. Zero omits "until". */
        long long next = s->bf_page_min < s->bf_req_until ? s->bf_page_min : s->bf_req_until - 1;
        bool more = s->bf_page_n >= eff_limit(s) && next > 0 && next >= s->bf_req_since;
        s->bf_pending_state = more ? BF_ACTIVE : BF_DONE;
        s->bf_next_until = more ? next : s->bf_req_until;
        s->bf_pending = true;                    /* persisted once this page's OKs are in */
    }
}

/* An upstream's "too many subscriptions" in its own words (strfry: "too many concurrent REQs"). */
static bool sublimit_reason(const char *r) {
    char l[96]; size_t n = 0;
    for (; r[n] && n + 1 < sizeof l; n++) l[n] = (char) ((r[n] >= 'A' && r[n] <= 'Z') ? r[n] + 32 : r[n]);
    l[n] = '\0';
    return strstr(l, "too many") && (strstr(l, "req") || strstr(l, "subscri"));
}

static void on_closed(sess_t *s, jstr_t sub, jstr_t why) {
    char reason[96] = "";
    size_t rl = sizeof(reason) - 1;
    if (why.buf && jl_unescape(why, reason, &rl)) reason[rl] = '\0'; else reason[0] = '\0';
    fprintf(stderr, "acquire: %s closed %.*s: %s\n", s->url, (int) sub.len, sub.buf, reason);
    if (jl_tok_eq(sub, SUB_LIVE)) s->live_open = s->live_eose = false;
    if (jl_tok_eq(sub, SUB_BACK)) s->bf_open = false;
    if (jl_tok_eq(sub, SUB_FETCH)) { s->f_open = false; ng_atomic_fetch_add(&st_closed, 1); return; }   /* no resubscribe */
    int tk = targeted_idx(sub);
    if (tk >= 0) TB_CLR(s->t_open, tk);
    if (tk >= 0 && sublimit_reason(reason)) {
        /* "too many subscriptions": the upstream takes no more than we have open (NIP-11 did not say, or said more) */
        int open = (s->live_open ? 1 : 0) + (s->bf_open ? 1 : 0) + (s->f_open ? 1 : 0);
        for (int k = 0; k < s->t_nsubs; k++) if (TB_TEST(s->t_open, k)) open++;
        if (open >= 1 && (!s->lim_subs || open < s->lim_subs)) {
            s->lim_subs = open < 2 ? 2 : open;
            s->t_relimit = true;
            fprintf(stderr, "acquire: %s takes %d subscriptions: the targeted REQs adapt\n", s->url, s->lim_subs);
        }
    }
    ng_atomic_fetch_add(&st_closed, 1);
    /* resubscribe after a backoff (rate limits, restarts, auth-required) */
    s->resub_backoff_ms = s->resub_backoff_ms ? s->resub_backoff_ms * 2 : A.reconnect_min_ms;
    if (s->resub_backoff_ms > A.reconnect_max_ms) s->resub_backoff_ms = A.reconnect_max_ms;
    s->resub_at_ms = mono_ms() + s->resub_backoff_ms;
    persist_status(s, false, reason);
}

/* Elements of a top-level JSON array message. */
static void on_text(sess_t *s, const char *m, size_t n) {
    jstr_t el[4]; int k = 0;
    size_t i = 0;
    while (i < n && (m[i] == ' ' || m[i] == '\n' || m[i] == '\r' || m[i] == '\t')) i++;
    if (i >= n || m[i] != '[') return;
    i++;
    while (k < 4 && i < n) {
        while (i < n && (m[i] == ' ' || m[i] == '\n' || m[i] == '\r' || m[i] == '\t' || m[i] == ',')) i++;
        if (i >= n || m[i] == ']') break;
        size_t vl = jl_value_len(m + i, n - i);
        if (!vl) return;
        el[k++] = jl_str_n(m + i, vl);
        i += vl;
    }
    if (k < 1) return;
    if (jl_tok_eq(el[0], "EVENT") && k >= 3 && el[2].len && el[2].buf[0] == '{') on_upstream_event(s, el[1], el[2].buf, el[2].len);
    else if (jl_tok_eq(el[0], "EOSE") && k >= 2) on_eose(s, el[1]);
    else if (jl_tok_eq(el[0], "CLOSED") && k >= 2) on_closed(s, el[1], k >= 3 ? el[2] : jl_str_n(NULL, 0));
    else if (s->r_open && k >= 3 && jl_tok_eq(el[1], SUB_REPAIR)) {
        if (jl_tok_eq(el[0], "NEG-MSG")) r_on_msg(s, el[2]);
        else if (jl_tok_eq(el[0], "NEG-ERR")) { s->r_open = false; r_end(s, false, mono_ms()); }   /* no NEG-CLOSE after NEG-ERR */
    }
    else if (jl_tok_eq(el[0], "OK") && k >= 3) on_ok_msg(s, el[1], el[2], k >= 4 ? el[3] : jl_str_n(NULL, 0));
    else if (jl_tok_eq(el[0], "AUTH") && k >= 2) on_auth_msg(s, el[1]);
    /* NOTICE / COUNT: nothing to do */
}

/* ------------------------------------------------------------ frames --- */
static bool frames_feed(sess_t *s) {
    size_t off = 0;
    size_t maxmsg = ng_lim()->max_message_length;
    while (off < s->rlen) {
        ws_frame_t f;
        ng_status_t r = ws_parse_header(s->rbuf + off, s->rlen - off, &f);
        if (r == NG_E_AGAIN) break;
        if (r != NG_OK || f.len > maxmsg) return false;
        if (s->rlen - off - f.header_len < f.len) break;
        unsigned char *p = s->rbuf + off + f.header_len;
        size_t pl = (size_t) f.len;
        if (f.masked) ws_unmask(p, pl, f.mask);
        off += f.header_len + pl;
        switch (f.opcode) {
        case WS_OP_PING: ws_send(s, WS_OP_PONG, (const char *) p, pl); break;
        case WS_OP_PONG: break; /* Liveness only. RTT is the last TCP connect. */
        case WS_OP_CLOSE: return false;
        case WS_OP_TEXT: case WS_OP_BIN: case WS_OP_CONT:
            if (f.opcode != WS_OP_CONT) s->mlen = 0, s->in_msg = true;
            else if (!s->in_msg) return false;
            if (f.fin && s->mlen == 0) { on_text(s, (const char *) p, pl); s->in_msg = false; break; }
            if (s->mlen + pl > maxmsg) return false;
            if (s->mlen + pl > s->mcap) {
                size_t nc = s->mcap ? s->mcap : 65536;
                while (nc < s->mlen + pl) nc *= 2;
                unsigned char *nb = (unsigned char *) realloc(s->msg, nc);
                if (!nb) return false;
                s->msg = nb; s->mcap = nc;
            }
            memcpy(s->msg + s->mlen, p, pl); s->mlen += pl;
            if (f.fin) { on_text(s, (const char *) s->msg, s->mlen); s->mlen = 0; s->in_msg = false; }
            break;
        default: return false;
        }
        if (!s->s) return true;                  /* closed while handling */
    }
    memmove(s->rbuf, s->rbuf + off, s->rlen - off);
    s->rlen -= off;
    return true;
}

static bool rbuf_append(sess_t *s, const char *d, size_t n) {
    if (s->rlen + n > s->rcap) {
        size_t nc = s->rcap ? s->rcap : 65536;
        while (nc < s->rlen + n) nc *= 2;
        unsigned char *nb = (unsigned char *) realloc(s->rbuf, nc);
        if (!nb) return false;
        s->rbuf = nb; s->rcap = nc;
    }
    memcpy(s->rbuf + s->rlen, d, n);
    s->rlen += n;
    return true;
}

/* Returns false on a bad handshake. */
static bool handshake_feed(sess_t *s) {
    const char *b = (const char *) s->rbuf;
    const char *end = NULL;
    for (size_t i = 3; i < s->rlen; i++) if (!memcmp(b + i - 3, "\r\n\r\n", 4)) { end = b + i + 1; break; }
    if (!end) return s->rlen < HS_MAX;
    size_t hl = (size_t) (end - b);
    if (hl < 12 || memcmp(b, "HTTP/1.1 101", 12) != 0) return false;
    char want[29];
    ws_accept_key(s->key, strlen(s->key), want);
    bool ok = false;
    for (const char *l = b; l < end; ) {
        const char *e = memchr(l, '\n', (size_t) (end - l));
        if (!e) break;
        static const char h[] = "sec-websocket-accept:";
        if ((size_t) (e - l) > sizeof(h) - 1) {
            bool match = true;
            for (size_t i = 0; i < sizeof(h) - 1; i++)
                if ((l[i] | 0x20) != h[i] && !(h[i] == ':' && l[i] == ':') && !(h[i] == '-' && l[i] == '-')) { match = false; break; }
            if (match) {
                const char *v = l + sizeof(h) - 1;
                while (*v == ' ') v++;
                ok = !strncmp(v, want, 28);
            }
        }
        l = e + 1;
    }
    if (!ok) return false;
    memmove(s->rbuf, s->rbuf + hl, s->rlen - hl);
    s->rlen -= hl;
    s->state = S_OPEN;
    if (s->acq) ng_atomic_fetch_add(&n_open, 1);
    s->backoff_ms = 0;
    s->fails = 0;
    s->vc = vc_open((int) (s - sess));
    if (!s->vc) return false;
    ng_atomic_store(&s->refused, false);
    ng_atomic_store(&s->down, false);
    s->last_ping_ms = mono_ms();
    if (s->acq && A.ring_replicas) refresh_soon(s->last_ping_ms);
    ng_atomic_fetch_add(&st_connects, 1);
    persist_status(s, true, NULL);
    fprintf(stderr, "%s: connected to %s\n", WHO(s), s->url);
    start_streams(s);
    push_open(s);
    return frames_feed(s);
}

/* ------------------------------------------------------ socket events --- */
/* Loopback, private, link-local, CGNAT, unspecified, multicast (v4, v6,
 * v4-mapped), or an address we could not read. */
static bool addr_local(const unsigned char *a, int il) {
    static const unsigned char v4m[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (il == 16 && !memcmp(a, v4m, 12)) { a += 12; il = 4; }
    if (il == 16) {
        static const unsigned char z[15] = { 0 };
        return !memcmp(a, z, 15) || (a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) || a[0] == 0xff;
    }
    if (il != 4) return true;
    return a[0] == 0 || a[0] == 10 || a[0] == 127 || (a[0] == 169 && a[1] == 254) || (a[0] == 172 && (a[1] & 0xf0) == 16) ||
           (a[0] == 192 && a[1] == 168) || (a[0] == 100 && (a[1] & 0xc0) == 64) || a[0] >= 224;
}

static sess_t *S(struct us_socket_t *so) { return &sess[*(int *) us_socket_ext(0, so)]; }
static void probe_end(sess_t *s, bool ok);

static void schedule_reconnect(sess_t *s, const char *why) {
    if (!ng_atomic_exchange(&s->down, true) && s->acq && A.ring_replicas) refresh_soon(mono_ms());
    s->backoff_ms = s->backoff_ms ? s->backoff_ms * 2 : A.reconnect_min_ms;
    if (s->backoff_ms > A.reconnect_max_ms) s->backoff_ms = A.reconnect_max_ms;
    s->next_connect_ms = mono_ms() + jitter(s->backoff_ms);   /* no thundering herd after a shared outage */
    if (why) persist_status(s, false, why);
}

static void sess_reset(sess_t *s) {
    vc_close_ours(s);
    if (s->tl) {
        if (s->tl_busy) s->tl_drop = true;      /* tls_pump frees it when it unwinds */
        else { aq_tls_free(s->tl); s->tl = NULL; }
    }
    s->tl_dead = false;
    if (s->state == S_OPEN && s->acq) ng_atomic_fetch_sub(&n_open, 1);
    s->f_open = false;
    free(s->f_wait); s->f_wait = NULL;
    if (s->r_open || s->r_st.items) { s->r_open = false; neg_storage_free(&s->r_st); }
    s->s = NULL; s->state = S_IDLE;
    s->rlen = s->mlen = s->olen = 0; s->in_msg = false;
    s->paused = s->paused_rate = false;
    s->live_open = s->bf_open = s->bf_pending = false;
    memset(s->t_open, 0, sizeof s->t_open); memset(s->t_eose, 0, sizeof s->t_eose); s->t_nsubs = 0;
    s->authed = false; s->auth_id[0] = '\0';
}

/* The first request of a connection: the WebSocket upgrade, or (info) the NIP-11 document of an acquire upstream. */
static void send_handshake(sess_t *s, bool info) {
    char req[1024], port[8] = "";
    if (s->port != (s->tls ? 443 : 80)) snprintf(port, sizeof port, ":%d", s->port);
    int n;
    if (info)
        n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.1\r\nHost: %s%s%s%s\r\nAccept: application/nostr+json\r\nConnection: close\r\n"
                     "User-Agent: zionrelay-acquire\r\n\r\n",
                     s->path, s->v6 ? "[" : "", s->host, s->v6 ? "]" : "", port);
    else
        n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.1\r\nHost: %s%s%s%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: zionrelay-acquire\r\n\r\n",
                     s->path, s->v6 ? "[" : "", s->host, s->v6 ? "]" : "", port, s->key);
    if (n > 0 && (size_t) n < sizeof(req)) out_append(s, req, (size_t) n);
    out_flush(s);
}

static struct us_socket_t *on_open(struct us_socket_t *so, int is_client, char *ip, int ipl) {
    (void) is_client; (void) ip; (void) ipl;
    sess_t *s = S(so);
    s->s = so; s->state = S_HANDSHAKE;
    if (s->acq || s->probe) {                    /* TCP connect time, DNS excluded: the latency ring (XΞS t98u) */
        s->rtt_at_ms = mono_ms();
        long long rtt = s->rtt_at_ms - s->conn_t0_ms;
        s->rtt_ms = rtt < 0 ? 0 : rtt > 60000 ? 60000 : (int) rtt;
        persist_node(s, s->rtt_ms, NULL, NULL, false);
    }
    if ((s->dyn || s->discovered) && !A.hinted_private) {           /* a hinted name must not lead to a local service */
        char ra[16]; int rl = (int) sizeof ra;
        us_socket_remote_address(0, so, ra, &rl);
        if (addr_local((const unsigned char *) ra, rl)) {
            fprintf(stderr, "acquire: hinted relay %s resolves to a local / private address: refused\n", s->url);
            s->fails = HINT_MAX_FAILURES;
            return us_socket_close(0, so, 0, NULL);
        }
    }
    if (s->tls && !(s->tl = aq_tls_new(s->host, s->ip_lit))) return us_socket_close(0, so, 0, NULL);
    uint8_t rnd[32]; char seed[64];
    snprintf(seed, sizeof(seed), "%lld/%p/%d", mono_ms(), (void *) s, (int) wall_s());
    sha256((const uint8_t *) seed, strlen(seed), rnd);
    ws_base64(rnd, 16, s->key);
    /* an acquire upstream's limits first (NIP-11), then the WebSocket on a second connection */
    s->hs_info = s->inspect || (s->peer ? !s->verified_ms : (s->probe || (s->acq && A.nip11)) && !s->lim_tried);
    s->info_done = false;
    send_handshake(s, s->hs_info);
    s->last_rx_ms = mono_ms();
    us_socket_timeout(0, so, s->hs_info ? 5 : 30);
    return so;
}

/* ---- NIP-11 (XΞS t94u): the limitation an upstream states --------------------
 * One GET with Accept: application/nostr+json and Connection: close, then the
 * socket is closed and the WebSocket opens on a new one. Content-Length or
 * chunked bodies; anything else (a redirect, an HTML page, no JSON) leaves
 * the limits unknown and strfry's defaults apply. Read once per upstream session (a restart reads it again). */
static bool hdr_name(const char *l, const char *e, const char *name) {
    size_t n = strlen(name);
    if ((size_t) (e - l) < n) return false;
    for (size_t i = 0; i < n; i++) if ((l[i] | 0x20) != name[i]) return false;
    return true;
}

/* chunked body in b[0, n): 1 complete (out malloc'd, *olen), 0 more needed, -1 invalid or too big */
static int chunked_body(const unsigned char *b, size_t n, char **out, size_t *olen) {
    char *o = (char *) malloc(n + 1);
    if (!o) return -1;
    size_t pos = 0, ol = 0;
    for (;;) {
        size_t e = pos;
        while (e + 1 < n && !(b[e] == '\r' && b[e + 1] == '\n')) e++;
        if (e + 1 >= n) { free(o); return 0; }
        char hex[17]; size_t hl = e - pos < 16 ? e - pos : 16;
        memcpy(hex, b + pos, hl); hex[hl] = '\0';
        char *semi = strchr(hex, ';'); if (semi) *semi = '\0';
        char *endp; unsigned long sz = strtoul(hex, &endp, 16);
        if (endp == hex || sz > INFO_MAX) { free(o); return -1; }
        pos = e + 2;
        if (sz == 0) { o[ol] = '\0'; *out = o; *olen = ol; return 1; }
        if (pos + sz + 2 > n) { free(o); return 0; }
        memcpy(o + ol, b + pos, sz); ol += sz; pos += sz + 2;
    }
}

static int info_num(jstr_t doc, const char *path) {
    double v = 0;
    return jl_get_num(doc, path, &v) && v >= 1 && v <= 1e9 ? (int) v : 0;
}

/* The handshake of an acquire upstream while its NIP-11 document is asked for. false: finished or bad
 * (the caller closes the socket; info_done tells the close handler to reconnect at once). */
static bool info_feed(sess_t *s) {
    const char *b = (const char *) s->rbuf, *end = NULL;
    for (size_t i = 3; i < s->rlen; i++) if (!memcmp(b + i - 3, "\r\n\r\n", 4)) { end = b + i + 1; break; }
    if (!end) return s->rlen < HS_MAX;
    size_t hl = (size_t) (end - b);
    bool ok200 = hl >= 12 && !memcmp(b, "HTTP/1.", 7) && !memcmp(b + 8, " 200", 4);
    long long clen = -1; bool chunked = false;
    for (const char *l = b; l < end; ) {
        const char *e = memchr(l, '\n', (size_t) (end - l));
        if (!e) break;
        if (hdr_name(l, e, "content-length:")) clen = atoll(l + 15);
        else if (hdr_name(l, e, "transfer-encoding:")) for (const char *q = l + 18; q + 7 <= e; q++) if (!strncasecmp(q, "chunked", 7)) chunked = true;
        l = e + 1;
    }
    char *doc = NULL; size_t dl = 0;
    const unsigned char *body = s->rbuf + hl; size_t avail = s->rlen - hl;
    if (ok200 && clen >= 0 && (size_t) clen <= INFO_MAX) {
        if (avail < (size_t) clen) return true;
        doc = (char *) malloc((size_t) clen + 1);
        if (doc) { memcpy(doc, body, (size_t) clen); doc[clen] = '\0'; dl = (size_t) clen; }
    } else if (ok200 && chunked) {
        int r = chunked_body(body, avail, &doc, &dl);
        if (r == 0) return s->rlen < INFO_MAX + HS_MAX;
    }                                            /* else: no usable document */
    s->lim_tried = true;
    bool had = doc != NULL;
    if (doc && !jl_valid(doc, dl)) { free(doc); doc = NULL; had = false; }
    if (doc) {
        int ll = 0, lo = jl_get(jl_str_n(doc, dl), "$.limitation", &ll);   /* paths are one level deep */
        if (lo >= 0 && ll > 0) {
            jstr_t j = jl_str_n(doc + lo, (size_t) ll);
            s->lim_subs = info_num(j, "$.max_subscriptions");
            s->lim_msg = info_num(j, "$.max_message_length");
            s->lim_limit = info_num(j, "$.max_limit");
        }
        /* the ring (XΞS t98u): the relay key, "self" (NIP-11) else "pubkey" (its operator's); 64 hex or npub */
        uint8_t nk[32] = { 0 }, owner[32] = { 0 };
        bool self_key = false, has_owner = false;
        for (int f = 0; f < 2; f++) {
            jstr_t v = jl_get_tok(jl_str_n(doc, dl), f ? "$.pubkey" : "$.self");
            char value[386];
            size_t size = 0;
            uint8_t *key = f ? owner : nk;
            bool valid = v.len <= sizeof value && jl_unescape(v, value, &size) &&
                         ring_key_parse(value, size, key) && crypto_pubkey_valid(key);
            if (f) has_owner = valid;
            else self_key = valid;
        }
        if (!self_key && has_owner) memcpy(nk, owner, 32);
        bool has_key = self_key || has_owner;
        if (s->peer) {
            uint8_t scope[32];
            if (!self_key || !dsht_verify(s->peer, doc, dl, nk, scope)) {
                if (s->discovered || s->acq) persist_node(s, -1, NULL, NULL, false);
                fprintf(stderr, "dsht: %s refused: invalid self or store proof\n", s->url);
                free(doc);
                return false;
            }
            mir_t *m = &mir[s->mi];
            if (memcmp(scope, m->scope, 32)) {
                memcpy(m->scope, scope, 32);
                m->q.cur = m->durable = 0;
                pushq_restart(&m->q);
                fprintf(stderr, "dsht: bootstrapping %s\n", s->url);
            }
            s->verified_ms = mono_ms();
        }
        /* Plaintext over a remote network or insecure TLS cannot establish
         * a trusted operator. Signed event evidence still names the URL. */
        if (wot_enforced() && !(s->tls && !A.tls_insecure) && strncmp(s->url, "ws://127.0.0.1:", 15)) {
            has_owner = false;
            has_key = false;
        }
        bool storage = s->peer || (self_key && s->tls && !A.tls_insecure &&
                       dsht_verify_endpoint(s->url, doc, dl, nk, NULL));
        persist_node(s, -1, has_key ? nk : NULL, has_owner ? owner : NULL, storage);
        if (s->probe || has_key) {
            char kh[65] = "none";
            if (has_key) hex_encode(nk, 32, kh);
            fprintf(stderr, "acquire: %s ring key %s%s\n", s->url, kh, self_key ? " (self)" : "");
        }
        free(doc);
    }
    if (s->probe) { s->info_done = true; return false; }
    fprintf(stderr, "acquire: %s NIP-11 limits: max_subscriptions %d, max_message_length %d, max_limit %d (0 = not stated%s)\n", s->url,
            s->lim_subs, s->lim_msg, s->lim_limit, had ? "" : "; no document: defaults");
    s->info_done = true;
    return false;
}

/* Plaintext from the upstream (the socket for ws://, the TLS engine for wss://). */
static bool plain_in(sess_t *s, const char *data, size_t len) {
    if (!rbuf_append(s, data, len)) return false;
    return s->state == S_HANDSHAKE ? (s->hs_info ? info_feed(s) : handshake_feed(s)) : frames_feed(s);
}

/* wss: move bytes through the engine until nothing progresses. in: the
 * ciphertext just read (what the engine cannot take now waits in its
 * backlog); obuf: plaintext to send. Records go straight to the socket;
 * when the kernel buffer is full uSockets polls for writable and
 * on_writable pumps again. false: the engine closed or failed, or the
 * plaintext was bad (the caller closes the socket). Not reentrant: a
 * ws_send from inside plain_in only appends to obuf (out_flush sees
 * tl_busy) and this loop sends it. */
static bool tls_pump(sess_t *s, const unsigned char *in, size_t inl) {
    aq_tls_t *t = s->tl;
    aq_tls_backlog_t *bk = aq_tls_backlog(t);
    bool ok = true;
    s->tl_busy = true;
    for (;;) {
        if (!s->s || s->tl_drop) { ok = false; break; }    /* closed from a callback */
        unsigned st = aq_tls_state(t);
        if (st & AQ_TLS_CLOSED) {
            int e = aq_tls_error(t);
            fprintf(stderr, "acquire: TLS %s %s: %s (%d)\n", s->state == S_OPEN ? "closed by" : "handshake with",
                    s->url, aq_tls_error_str(e), e);
            ok = false;
            break;
        }
        size_t n;
        unsigned char *b;
        if (st & AQ_TLS_SENDREC) {
            b = aq_tls_sendrec_buf(t, &n);
            int w = us_socket_write(0, s->s, (const char *) b, n > INT_MAX ? INT_MAX : (int) n, 0);
            if (w > 0) { aq_tls_sendrec_ack(t, (size_t) w); continue; }
        }
        if (st & AQ_TLS_RECVAPP) {
            b = aq_tls_recvapp_buf(t, &n);
            bool pok = plain_in(s, (const char *) b, n);
            if (!s->s || s->tl_drop) { ok = false; break; }
            aq_tls_recvapp_ack(t, n);
            if (!pok) { ok = false; break; }
            continue;
        }
        if ((st & AQ_TLS_SENDAPP) && s->olen) {
            b = aq_tls_sendapp_buf(t, &n);
            size_t m = n < s->olen ? n : s->olen;
            memcpy(b, s->obuf, m);
            aq_tls_sendapp_ack(t, m);
            memmove(s->obuf, s->obuf + m, s->olen - m);
            s->olen -= m;
            if (!s->olen) aq_tls_flush(t);
            continue;
        }
        if (st & AQ_TLS_RECVREC) {
            const unsigned char *src = bk->len ? bk->buf : in;
            size_t avail = bk->len ? bk->len : inl;
            if (avail) {
                b = aq_tls_recvrec_buf(t, &n);
                size_t m = n < avail ? n : avail;
                memcpy(b, src, m);
                aq_tls_recvrec_ack(t, m);
                if (bk->len) { memmove(bk->buf, bk->buf + m, bk->len - m); bk->len -= m; }
                else { in += m; inl -= m; }
                continue;
            }
        }
        break;
    }
    if (ok && inl) {                             /* the engine waits for a record write first */
        if (bk->len + inl > bk->cap) {
            size_t nc = bk->cap ? bk->cap : 16384;
            while (nc < bk->len + inl) nc *= 2;
            unsigned char *nb = (unsigned char *) realloc(bk->buf, nc);
            if (!nb) ok = false;
            else { bk->buf = nb; bk->cap = nc; }
        }
        if (ok) { memcpy(bk->buf + bk->len, in, inl); bk->len += inl; }
    } else if (ok && !bk->len && bk->cap > 65536) {
        free(bk->buf); bk->buf = NULL; bk->cap = 0;
    }
    s->tl_busy = false;
    if (s->tl_drop) { aq_tls_free(t); s->tl = NULL; s->tl_drop = false; ok = false; }
    return ok;
}

static struct us_socket_t *on_data(struct us_socket_t *so, char *data, int len) {
    sess_t *s = S(so);
    if (len <= 0) return so;
    s->last_rx_ms = mono_ms();
    us_socket_timeout(0, so, SOCK_TIMEOUT_S);
    s->sec_bytes += (size_t) len;
    bool ok = s->tl ? tls_pump(s, (const unsigned char *) data, (size_t) len) : plain_in(s, data, (size_t) len);
    if (!ok && s->s) return us_socket_close(0, so, 0, NULL);
    if (s->mi >= 0 && s->s) push_pump(&mir[s->mi], s->last_rx_ms);   /* OKs freed window slots */
    if (s->s && A.max_bytes_per_sec && s->sec_bytes >= A.max_bytes_per_sec && !s->paused_rate) {
        s->paused_rate = true;                  /* rate budget: resume next second */
        struct us_poll_t *p = (struct us_poll_t *) so;
        us_poll_change(p, loop, us_poll_events(p) & AQ_WRITABLE);
    }
    return so;
}

static struct us_socket_t *on_writable(struct us_socket_t *so) {
    sess_t *s = S(so);
    if (s->tl && !s->tl_busy) return tls_pump(s, NULL, 0) || !s->s ? so : us_socket_close(0, so, 0, NULL);
    out_flush(s);
    if (s->mi >= 0 && s->s) push_pump(&mir[s->mi], mono_ms());
    return so;
}

static struct us_socket_t *on_close(struct us_socket_t *so, int code, void *reason) {
    (void) code; (void) reason;
    sess_t *s = S(so);
    bool was_open = s->state == S_OPEN;
    bool info_phase = s->state == S_HANDSHAKE && s->hs_info;
    sess_reset(s);
    if (s->inspect) {
        s->next_connect_ms = mono_ms() + 60000;
        return so;
    }
    if (s->probe) { probe_end(s, info_phase && s->info_done); return so; }
    push_closed(s, was_open);
    if (s->peer && (!info_phase || !s->verified_ms)) {
        s->verified_ms = 0;
        info_phase = false;                      /* never fall back to an unverified socket */
    }
    if (info_phase && s->info_done) {            /* the NIP-11 answer is in: the WebSocket next, no backoff */
        s->hs_info = s->info_done = false;
        s->next_connect_ms = mono_ms();
        return so;
    }
    if (info_phase) {                            /* no answer (closed, silent): defaults, do not ask again soon, WebSocket next */
        s->hs_info = false; s->lim_tried = true;
        s->next_connect_ms = mono_ms();
        return so;
    }
    if (was_open) { ng_atomic_fetch_add(&st_disconnects, 1); fprintf(stderr, "%s: disconnected from %s\n", WHO(s), s->url); }
    else s->fails++;
    if (!ng_atomic_load(&stopping) && !s->retired) schedule_reconnect(s, was_open ? "disconnected" : "connect/handshake failed");
    return so;
}

static struct us_socket_t *on_end(struct us_socket_t *so) { return us_socket_close(0, so, 0, NULL); }
static struct us_socket_t *on_timeout(struct us_socket_t *so) { return us_socket_close(0, so, 0, NULL); }
static struct us_socket_t *on_connect_error(struct us_socket_t *so, int code) {
    (void) code;
    sess_t *s = S(so);
    s->verified_ms = 0;
    sess_reset(s);
    if (s->probe) { probe_end(s, false); return so; }
    s->fails++;
    if (!ng_atomic_load(&stopping)) schedule_reconnect(s, "connect failed");
    return so;
}

static void sess_connect(sess_t *s) {
    s->state = S_CONNECTING;
    struct us_socket_t *so = us_socket_context_connect(0, ctx, s->host, s->port, NULL, 0, sizeof(int));
    s->conn_t0_ms = mono_ms();                   /* after the (blocking) name lookup: RTT is the TCP connect */
    if (!so) {
        s->state = S_IDLE;
        if (s->probe) { probe_end(s, false); return; }
        s->fails++;
        schedule_reconnect(s, "connect failed");
        return;
    }
    *(int *) us_socket_ext(0, so) = (int) (s - sess);
    /* Keep the pending socket reachable by shutdown. A silent address
     * must also release its connection slot without a TCP-level timeout. */
    s->s = so;
    us_socket_timeout(0, so, 10);
}

/* The ring probe finished (XΞS t98u): reachable (an HTTP answer came) or not (backoff, like a failed connect). */
static void probe_end(sess_t *s, bool ok) {
    if (ok) { persist_status(s, true, NULL); refresh_soon(mono_ms()); }
    else {
        persist_status(s, false, "ring probe: no NIP-11 answer");
        fprintf(stderr, "acquire: ring probe %s: no answer\n", s->url);
    }
    s->retired = true;
}

/* Acquisition thread: start the next queued probe when the slot is free (one at a time, PROBE_GAP_MS apart). */
static void probe_tick(long long now) {
    sess_t *s = PROBE;
    if (s->probe && !s->retired) {
        if (s->tl_dead && s->s) us_socket_close(0, s->s, 0, NULL);
        return;
    }
    if (!acq_tls_ready || now < next_probe_ms) return;
    int64_t id = 0; char url[256] = "";
    pthread_mutex_lock(&int_mu);
    while (n_probe_q > 0 && !id) {
        n_probe_q--;
        bool busy = false;
        for (int i = 0; i < n_sess && !busy; i++) busy = !sess[i].retired && sess[i].relay_id == probe_q[n_probe_q].relay_id;
        if (!busy) { id = probe_q[n_probe_q].relay_id; memcpy(url, probe_q[n_probe_q].url, sizeof url); }
    }
    pthread_mutex_unlock(&int_mu);
    if (!id) return;
    next_probe_ms = now + PROBE_GAP_MS;
    free(s->rbuf); free(s->msg); free(s->obuf); free(s->t_list); free(s->t_new); free(s->t_mark); free(s->t_new_marks);
    memset(s, 0, offsetof(sess_t, refused));
    snprintf(s->url, sizeof s->url, "%s", url);
    s->probe = true; s->dyn = true; s->mi = -1; s->relay_id = id;
    if (!parse_url(s) || !s->tls) { s->retired = true; return; }
    fprintf(stderr, "acquire: ring probe %s (NIP-11)\n", s->url);
    sess_connect(s);
}

/* -------------------------------------------------------------- tick ---- */
static void resume_reads(sess_t *s) {
    struct us_poll_t *p = (struct us_poll_t *) s->s;
    us_poll_change(p, loop, us_poll_events(p) | AQ_READABLE);
}

static void tick_sess(sess_t *s, long long now) {
    if (s->retired) return;
    if (s->tl_dead && s->s) { us_socket_close(0, s->s, 0, NULL); return; }   /* a TLS send failed (out_flush) */
    if (s->state == S_IDLE && s->dyn && s->fails >= HINT_MAX_FAILURES) { retire(s, "unreachable"); return; }
    if (s->state == S_IDLE) {
        if (now >= s->next_connect_ms) sess_connect(s);
        return;
    }
    if (s->state != S_OPEN || !s->vc) return;
    int infl = ng_atomic_load(&s->vc->inflight);
    if (now - s->sec_start_ms >= 1000) {
        s->sec_start_ms = now; s->sec_bytes = 0;
        if (s->paused_rate) { s->paused_rate = false; if (!s->paused) resume_reads(s); }
    }
    if (s->paused && infl <= A.queue_max / 2) { s->paused = false; if (!s->paused_rate) resume_reads(s); }
    if (now - s->last_ping_ms >= PING_MS) {
        s->last_ping_ms = now;
        ws_send(s, WS_OP_PING, "", 0);
    }
    if (ng_atomic_exchange(&s->refused, false)) {
        /* something was not stored: replay both streams from the durable cursors */
        if (s->live_open) send_close(s, SUB_LIVE);
        if (s->bf_open) send_close(s, SUB_BACK);
        for (int k = 0; k < s->t_nsubs; k++) if (TB_TEST(s->t_open, k)) tslot_close(s, k);
        s->bf_pending = false;
        start_streams(s);
        return;
    }
    if (targeted_on) take_targeted(s);
    push_tick(s, now);
    if (!s->s) return;                           /* closed (an unanswered EVENT) */
    if (s->r_open && now - s->r_sent_ms >= R_TIMEOUT_MS) r_end(s, false, now);   /* no NIP-77 there, or stalled */
    if (A.repair_secs > 0 && ng_atomic_load(&fetch_on) && s->acq && A.firehose && !s->dyn && s->live_eose && !s->r_open && now >= s->r_next_ms) {
        if (!s->r_next_ms) s->r_next_ms = now + (long long) A.repair_secs * 1000;   /* first run one period after the live EOSE */
        else r_start(s, now);
    }
    if (now >= s->resub_at_ms) {
        if (!s->live_open && streams_on(s)) start_live(s);
        start_backfill_page(s);                  /* no-op unless a window waits */
        targeted_resume(s, now);
    }
    if (s->t_relimit) {                          /* the slot count changed: start the chunks again */
        s->t_relimit = false;
        for (int k = 0; k < s->t_nsubs; k++) if (TB_TEST(s->t_open, k)) tslot_close(s, k);
        start_targeted(s);
    }
    if (infl == 0) targeted_marks(s, now);       /* progress marks (XΞS t95u) */
    if (infl != 0 || now - s->last_persist_ms < PERSIST_MS) return;
    s->last_persist_ms = now;
    /* After the live EOSE (with a complete first page, else the backfill
     * covers the rest) everything the upstream had up to the REQ is here,
     * and since then it streamed live: with no answer outstanding and
     * nothing refused, the stream is covered up to now. */
    long long now_s = wall_s();
    long long covered = now_s;
    if (s->live_hist_n >= eff_limit(s) && s->bf.reconcile_state == BF_ACTIVE && s->live_sent_max < covered)
        covered = s->live_sent_max;
    if (s->live_eose && covered > s->live.since) {
        memcpy(s->live.fingerprint, s->ffp, 32);
        s->live.since = covered;
        s->live.last_eose_at = s->live.last_success_at = now_s;
        s->live.error[0] = '\0';
        s->have_live = true;
        persist_cursor(s, "live", &s->live);
    }
    if (s->bf_pending) {
        s->bf_pending = false;
        /* A full live page can extend the window while this page is in
         * flight. Its old EOSE cannot complete or advance the wider range. */
        if (s->bf.since == s->bf_req_since && s->bf.until == s->bf_req_until) {
            s->bf.until = s->bf_next_until;
            s->bf.reconcile_state = s->bf_pending_state;
            s->bf.last_eose_at = now_s;
            persist_cursor(s, "backfill", &s->bf);
            if (s->bf.reconcile_state == BF_DONE) fprintf(stderr, "acquire: %s backfill complete\n", s->url);
        }
        start_backfill_page(s);
    }
}

static void on_tick(struct us_timer_t *t) {
    (void) t;
    if (ng_atomic_load(&stopping)) {
        if (!stopped_sockets) {
            stopped_sockets = true;
            for (int i = 0; i < n_sess; i++) {
                if (sess[i].s) us_socket_close(0, sess[i].s, 0, NULL);
                else sess_reset(&sess[i]);
            }
            if (PROBE->s) us_socket_close(0, PROBE->s, 0, NULL);
            us_timer_close(timer); timer = NULL;
        }
        return;
    }
    long long now = mono_ms();
    if (ng_atomic_exchange(&refresh_routes, false)) refresh_soon(now);
    fwd_pump(now);
    if (wot_targeted && nip_plugin_interest_gen() != interest_gen_seen) refresh_soon(now);
    if ((targeted_on || A.hinted_relays > 0) && now >= next_interest_ms) {
        unsigned long generation = nip_plugin_interest_gen();
        pthread_mutex_lock(&int_mu);
        bool post = !int_pending;
        if (post) int_pending = true;
        pthread_mutex_unlock(&int_mu);
        if (post && ngb_writer_meta(int_run, NULL)) {
            interest_gen_seen = generation;
            next_interest_ms = now + (long long) A.interest_refresh_secs * 1000;
        } else if (post) {
            pthread_mutex_lock(&int_mu); int_pending = false; pthread_mutex_unlock(&int_mu);
        }
    }
    if (A.hinted_relays > 0) take_hints(now);
    probe_tick(now);
    if (ng_atomic_load(&fetch_on)) take_fetch(now);
    if (n_mir) push_reused();
    for (int i = 0; i < n_sess; i++) tick_sess(&sess[i], now);
}

static void on_wakeup(struct us_loop_t *l) {
    (void) l;
    if (!ng_atomic_load(&stopping)) fwd_pump(mono_ms());
    if (!ng_atomic_load(&stopping) && ng_atomic_load(&fetch_on)) take_fetch(mono_ms());
    if (!ng_atomic_load(&stopping) && n_mir) push_pump_all(mono_ms());   /* new rows (acquire_push_notify) or a yielded pump */
}
static void on_pre(struct us_loop_t *l) { (void) l; }
static void on_post(struct us_loop_t *l) { (void) l; }

static void *acq_thread(void *arg) {
    (void) arg;
#ifdef __linux__
    pthread_setname_np(pthread_self(), "ng-acquire");
#endif
    us_loop_run(loop);
    fwd_shutdown();
    ngb_outbox_thread_done();
    storage_index_thread_close();               /* plan_fetch may open it without r_db */
    if (r_db) { storage_context_t *st = relay_core_storage(); if (st && st->thread_close) st->thread_close(); r_db = false; }
    return NULL;
}

/* ------------------------------------------------------------ public --- */
static bool parse_url(sess_t *s) {
    const char *u = s->url;
    s->tls = strncmp(u, "wss://", 6) == 0;
    if (!s->tls && strncmp(u, "ws://", 5) != 0) return false;
    const char *h = u + (s->tls ? 6 : 5), *slash = strchr(h, '/');
    size_t hl = slash ? (size_t) (slash - h) : strlen(h);
    snprintf(s->path, sizeof(s->path), "%s", slash ? slash : "/");
    const char *colon;
    size_t nl;
    s->v6 = h[0] == '[';
    if (s->v6) {                                 /* ws://[2001:db8::1]:7447/ */
        const char *rb = memchr(h, ']', hl);
        if (!rb || rb == h + 1) return false;
        nl = (size_t) (rb - h - 1);
        if (nl >= sizeof(s->host)) return false;
        for (size_t i = 0; i < nl; i++) {
            char c = h[1 + i];
            if (!(c == ':' || c == '.' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                return false;                    /* no zone ids (%eth0) */
        }
        memcpy(s->host, h + 1, nl); s->host[nl] = '\0';
        size_t rest = hl - nl - 2;               /* after ']' */
        colon = rest ? rb + 1 : NULL;
        if (colon && *colon != ':') return false;
        nl += 2;                                 /* bracketed length, for the port math below */
    } else {
        colon = memchr(h, ':', hl);
        nl = colon ? (size_t) (colon - h) : hl;
        if (!nl || nl >= sizeof(s->host)) return false;
        memcpy(s->host, h, nl); s->host[nl] = '\0';
    }
    s->ip_lit = s->v6 || strspn(s->host, "0123456789.") == strlen(s->host);
    s->port = s->tls ? 443 : 80;
    if (colon) {
        char pb[8] = ""; size_t pl = hl - nl - 1;
        if (!pl || pl >= sizeof(pb)) return false;
        memcpy(pb, colon + 1, pl);
        char *e; long p = strtol(pb, &e, 10);
        if (*e || p < 1 || p > 65535) return false;
        s->port = (int) p;
    }
    return true;
}

/* DMs are never acquired (XΞS t92u): a DM is admitted only from a NIP-42
 * authenticated sender whom the recipients follow, and an imported event has
 * no authenticated sender, so kinds 4 / 1059 / 21059 would only be refused
 * here - and asking for them gets the whole REQ CLOSED "auth-required:" by
 * upstreams that gate DMs (strfry restrictedReadKinds, the default 4,1059),
 * which stopped every stream (96f6b4f). Drop them from the filter text (an
 * object body without braces); a filter of DM kinds only is refused. */
static bool dm_kind(long k) { return k == 4 || k == 1059 || k == 21059; }
static bool strip_dm_kinds(char **bodyp, const char *what) {
    const char *body = *bodyp;
    size_t bl = strlen(body);
    char *obj = (char *) malloc(bl + 3), *out = (char *) malloc(bl + 1);
    if (!obj || !out) { free(obj); free(out); return false; }
    obj[0] = '{'; memcpy(obj + 1, body, bl); obj[bl + 1] = '}'; obj[bl + 2] = '\0';
    size_t n = 0;
    int dropped = 0, kept = 0;
    bool had_kinds = false;
    jstr_t o = jl_str_n(obj, bl + 2), k, v;
    for (size_t off = 0; (off = jl_next(o, off, &k, &v)) != 0; ) {
        if (n) out[n++] = ',';
        memcpy(out + n, k.buf, k.len); n += k.len; out[n++] = ':';
        if (!jl_tok_eq(k, "kinds") || v.len < 2 || v.buf[0] != '[') { memcpy(out + n, v.buf, v.len); n += v.len; continue; }
        had_kinds = true;
        out[n++] = '[';
        jstr_t el;
        for (size_t eo = 0; (eo = jl_next(v, eo, NULL, &el)) != 0; ) {
            char num[24];
            size_t l = el.len < sizeof num - 1 ? el.len : sizeof num - 1;
            memcpy(num, el.buf, l); num[l] = '\0';
            if (dm_kind(strtol(num, NULL, 10))) { dropped++; continue; }
            if (kept++) out[n++] = ',';
            memcpy(out + n, el.buf, el.len); n += el.len;
        }
        out[n++] = ']';
    }
    out[n] = '\0';
    free(obj);
    if (!dropped) { free(out); return true; }
    if (had_kinds && !kept) {
        fprintf(stderr, "%s: names only DM kinds (4, 1059, 21059), which are never imported: DMs are accepted only from an "
                        "authenticated sender the recipient follows\n", what);
        free(out); return false;
    }
    fprintf(stderr, "%s: %d DM kind(s) (4, 1059, 21059) left out: DMs are accepted only from an authenticated sender "
                    "the recipient follows, never imported\n", what, dropped);
    free(*bodyp); *bodyp = out;
    return true;
}

static bool acq_prepare(void) {
    storage_context_t *st = relay_core_storage();
    if (!st || !st->relay_source_ensure || !st->begin_batch) return false;
    /* filter: an object without since/until/limit (this module sets them) */
    const char *f = A.filter ? A.filter : "";
    free(filter_body); filter_body = NULL;
    while (*f == ' ') f++;
    size_t fl = strlen(f);
    while (fl && f[fl - 1] == ' ') fl--;
    if (fl) {
        if (f[0] != '{' || f[fl - 1] != '}' || jl_value_len(f, fl) != fl) {
            fprintf(stderr, "acquire_filter: not a JSON object\n"); return false;
        }
        jstr_t obj = jl_str_n(f, fl), k, v;
        for (size_t o = 0; (o = jl_next(obj, o, &k, &v)) != 0; )
            if (jl_tok_eq(k, "since") || jl_tok_eq(k, "until") || jl_tok_eq(k, "limit")) {
                fprintf(stderr, "acquire_filter: since/until/limit are set by the acquirer\n"); return false;
            }
        size_t bl = fl - 2;
        while (bl && (f[1] == ' ')) { f++; bl--; }
        filter_body = (char *) malloc(bl + 1);
        if (!filter_body) return false;
        memcpy(filter_body, f + 1, bl); filter_body[bl] = '\0';
        while (bl && filter_body[bl - 1] == ' ') filter_body[--bl] = '\0';
    } else {
        filter_body = (char *) calloc(1, 1);
        if (!filter_body) return false;
    }
    if (!strip_dm_kinds(&filter_body, "acquire_filter")) return false;
    sha256((const uint8_t *) filter_body, strlen(filter_body), filter_fp);
    int n = 0;
    (void) ng_acquire_check(&A, &n);
    if (!st->begin_batch()) return false;
    for (int i = 0; i < n && i < NG_ACQ_MAX_RELAYS; i++) {
        sess_t *s = &sess[n_sess];
        memset(s, 0, sizeof(*s));
        s->acq = true; s->mi = -1;
        s->fbody = filter_body; memcpy(s->ffp, filter_fp, 32);
        char raw[256];
        if (!ng_acquire_relay(&A, i, raw, sizeof raw) || !storage_relay_url_canon(raw, s->url, sizeof s->url) ||
            !parse_url(s)) {
            fprintf(stderr, "acquire_relays: '%s' is not a valid ws:// or wss:// relay URL\n", raw);
            if (st->rollback_batch) st->rollback_batch();
            return false;
        }
        bool duplicate = false;
        for (int j = 0; j < n_sess; j++) if (!strcmp(sess[j].url, s->url)) { duplicate = true; break; }
        if (duplicate) continue;                 /* canonical aliases share the same connection and cursor */
        if (s->tls && s->ip_lit && !A.tls_insecure) {
            fprintf(stderr, "acquire_relays: '%s': a wss:// IP address cannot be verified (certificates are checked "
                            "against DNS names); use the relay's host name\n", raw);
            if (st->rollback_batch) st->rollback_batch();
            return false;
        }
        if (st->relay_source_ensure(s->url, wall_s(), &s->relay_id) != NG_OK) {
            if (st->rollback_batch) st->rollback_batch();
            return false;
        }
        /* a cursor from a different filter does not apply */
        if (st->cursor_get(s->relay_id, "live", &s->live) == NG_OK && !memcmp(s->live.fingerprint, filter_fp, 32)) s->have_live = true;
        else memset(&s->live, 0, sizeof(s->live));
        if (st->cursor_get(s->relay_id, "backfill", &s->bf) != NG_OK || memcmp(s->bf.fingerprint, filter_fp, 32) != 0)
            memset(&s->bf, 0, sizeof(s->bf));
        n_sess++;
    }
    if (!st->commit_batch()) return false;
    n_static = n_sess;
    /* targeted REQs: the budget of each upstream is its own (sub_budget); the on-demand fetch REQ needs one of them */
    wot_targeted = !A.interest[0] && ng_cfg()->wot.enabled && nip_plugin_interest_authors();
    targeted_on = A.interest[0] != '\0' || wot_targeted;
    if (targeted_on && strstr(filter_body, "\"authors\"")) {
        wot_targeted = false;
        fprintf(stderr, "acquire: acquire_filter names authors: targeted subscriptions off\n");
        targeted_on = false; wot_targeted = false; interest_gen_seen = 0;
    }
    int cap = A.max_subs_per_relay > 0 ? A.max_subs_per_relay : DEF_SUBS;
    ng_atomic_store(&fetch_on, A.fetch_misses && cap >= (targeted_on ? 2 : 1));
    if (A.fetch_misses && !ng_atomic_load(&fetch_on))
        fprintf(stderr, "acquire: acquire_max_subs_per_relay leaves no REQ for on-demand fetches: off\n");
    if (wot_targeted && !ng_atomic_load(&fetch_on))
        fprintf(stderr, "acquire: no on-demand fetch REQ: the web of trust can fetch only follow lists newer than "
                        "acquire_history_secs (set acquire_fetch_misses = 1)\n");
    if (targeted_on)
        fprintf(stderr, "acquire: authors of interest: %s; REQs of up to %d authors (fewer where an upstream's max_message_length asks), "
                        "as many REQs at once as the upstream takes (its NIP-11 max_subscriptions, else %d%s); history %s; "
                        "progress kept per author\n",
                A.interest_max > 0 ? "capped by acquire_interest_max" : "all of them (acquire_interest_max = 0)", A.authors_per_req,
                DEF_SUBS, A.max_subs_per_relay > 0 ? ", at most acquire_max_subs_per_relay" : "",
                A.history_secs ? "acquire_history_secs" : "all time (acquire_history_secs = 0)");
    fprintf(stderr, "acquire: %d upstream relay(s), filter {%s}%s%s\n", n_sess, filter_body,
            wot_targeted ? ", by author for the web of trust (trust first)" : targeted_on ? ", targeted by author interest" : "",
            A.firehose ? ", firehose" : "");
    return true;
}

/* The mirror lines: a session each after the acquire ones. A pull session
 * streams live + backfill with its own filter (acquire's machinery, its
 * cursors keyed by the URL like an acquire upstream's, so the URL cannot
 * also be an acquire upstream); a push session gets its window and its
 * durable cursor (stream "push": the seq up to which that upstream has
 * everything; a new upstream starts at the current head unless
 * from=start). Ephemeral events are never stored, so never mirrored. */
static bool mirrors_prepare(const char *list) {
    storage_context_t *st = relay_core_storage();
    int n = ng_mirror_count(list);
    if (n == 0) return true;
    if (!st || !st->relay_source_ensure || !st->begin_batch || !st->scan_seq || !st->cursor_put) {
        fprintf(stderr, "mirror: needs the sqlite backend\n"); return false;
    }
    int64_t head = storage_seq_head();
    if (!st->begin_batch()) return false;
    bool ok = true;
    for (int i = 0; ok && i < n; i++) {
        ng_mirror_t mc;
        sess_t *s = &sess[n_sess];
        memset(s, 0, sizeof *s);
        s->mi = -1;
        if (!ng_mirror_get(list, i, &mc) || !storage_relay_url_canon(mc.url, s->url, sizeof s->url) || !parse_url(s)) {
            fprintf(stderr, "mirror: '%s' is not a valid ws:// or wss:// relay URL\n", mc.url); ok = false; break;
        }
        if (s->tls && s->ip_lit && !A.tls_insecure) {
            fprintf(stderr, "mirror: '%s': a wss:// IP address cannot be verified; use the relay's host name\n", mc.url);
            ok = false; break;
        }
        for (int j = 0; j < n_sess; j++) {
            if (strcmp(sess[j].url, s->url) != 0) continue;
            if (sess[j].peer) { fprintf(stderr, "mirror: '%s' is already a dsht_peer\n", s->url); ok = false; }
            if (!sess[j].acq) { fprintf(stderr, "mirror: '%s' is listed twice\n", s->url); ok = false; }
            else if (mc.pull) {
                fprintf(stderr, "mirror: '%s' is also in acquire_relays: pull from it there (or drop it from acquire_relays)\n", s->url);
                ok = false;
            }
        }
        if (!ok) break;
        if (mc.auth && !crypto_relay_pubkey()) {
            fprintf(stderr, "mirror: '%s' has auth but no relay key is loaded (relay_secret_key_file)\n", s->url);
            ok = false; break;
        }
        /* the filter: pull sends it (since/until/limit are ours), push matches it */
        const char *f = mc.filter;
        size_t fl = strlen(f);
        if (fl) {
            jstr_t obj = jl_str_n(f, fl), k, v;
            for (size_t o = 0; (o = jl_next(obj, o, &k, &v)) != 0; )
                if (jl_tok_eq(k, "since") || jl_tok_eq(k, "until") || jl_tok_eq(k, "limit")) {
                    fprintf(stderr, "mirror: '%s': since/until/limit do not apply to a mirror filter\n", s->url);
                    ok = false;
                }
            if (!ok) break;
            size_t bl = fl - 2; const char *b = f + 1;
            while (bl && *b == ' ') { b++; bl--; }
            while (bl && b[bl - 1] == ' ') bl--;
            char *copy = (char *) malloc(bl + 1);
            if (!copy) { ok = false; break; }
            memcpy(copy, b, bl); copy[bl] = '\0';
            if (mc.pull && !strip_dm_kinds(&copy, s->url)) { free(copy); ok = false; break; }
            s->fbody = copy; s->fbody_owned = true;
        } else {
            s->fbody = "";
        }
        sha256((const uint8_t *) s->fbody, strlen(s->fbody), s->ffp);
        s->pull = mc.pull; s->auth = mc.auth;
        if (st->relay_source_ensure(s->url, wall_s(), &s->relay_id) != NG_OK) { ok = false; break; }
        if (s->pull) {
            if (st->cursor_get(s->relay_id, "live", &s->live) == NG_OK && !memcmp(s->live.fingerprint, s->ffp, 32)) s->have_live = true;
            else memset(&s->live, 0, sizeof s->live);
            if (st->cursor_get(s->relay_id, "backfill", &s->bf) != NG_OK || memcmp(s->bf.fingerprint, s->ffp, 32) != 0)
                memset(&s->bf, 0, sizeof s->bf);
        }
        if (mc.push) {
            mir_t *m = &mir[n_mir];
            memset(m, 0, sizeof *m);
            m->si = n_sess;
            m->f_all = fl == 0;
            if (!m->f_all) {
                const char *why = NULL;
                if (!json_parse_filter_why(mc.filter, &m->f, &why)) {
                    fprintf(stderr, "mirror: '%s': bad filter: %s\n", s->url, why ? why : "invalid");
                    ok = false; break;
                }
            }
            storage_cursor_t c;
            int64_t cur;
            if (st->cursor_get(s->relay_id, "push", &c) == NG_OK) cur = c.since;
            else {
                cur = mc.from_start ? 0 : head;
                memset(&c, 0, sizeof c);
                memcpy(c.fingerprint, s->ffp, 32);
                c.since = cur; c.last_success_at = wall_s();
                if (st->cursor_put(s->relay_id, "push", &c) != NG_OK) { ok = false; break; }
            }
            if (cur > head) cur = head;          /* the newest rows were deleted: their seqs come back */
            if (cur < 0) cur = 0;
            if (!pushq_init(&m->q, PUSH_WINDOW, cur)) { ok = false; break; }
            m->durable = cur;
            ng_atomic_store(&m->m_cur, cur);
            s->mi = n_mir++;
        }
        fprintf(stderr, "mirror: %s%s%s%s filter {%s}\n", s->url, mc.push ? " push" : "", mc.pull ? " pull" : "",
                mc.auth ? " auth" : "", s->fbody);
        n_sess++;
    }
    if (!ok) {
        if (n_sess < N_SESS && sess[n_sess].fbody_owned) {
            free((void *) sess[n_sess].fbody);
            sess[n_sess].fbody = NULL; sess[n_sess].fbody_owned = false;
        }
        if (st->rollback_batch) st->rollback_batch();
        return false;
    }
    return st->commit_batch();
}

/* The configured roster is immutable. Build a separate admitted snapshot on
 * the writer connection, so a trust change follows the normal reload path. */
static int seed_count;
typedef struct {
    ng_dsht_t members;
    const ng_dsht_t *pins;
    int connections, discovered;
} selection_t;

static bool contains(const ng_dsht_t *d, const char *url, const char *key) {
    for (int i = 0; i < d->count; i++)
        if (!strcmp(d->peers[i].url, url) || !strcmp(d->peers[i].key, key)) return true;
    return false;
}

static bool seed_url(const char *url) {
    for (int i = 0; i < seed_count; i++) if (!strcmp(sess[i].url, url)) return true;
    return false;
}

/* Signed storage identities are visited first. Fill any remaining local
 * slots in decreasing key order below self, then wrap from the largest.
 * Keeping at most replicas neighbors here makes every local-only range
 * resident. No event can be stranded in a handoff to a read-only relay. */
static void add_local_neighbor(ng_dsht_t *d, const char *url, const char *key) {
    if (!d->local_replicas || !d->replicas || !hint_url_ok(url)) return;
    const char *self = crypto_relay_pubkey();
    bool wraps = strcmp(key, self) > 0;
    int pos = d->count;
    while (pos && d->peers[pos - 1].local_only) {
        const char *prev = d->peers[pos - 1].key;
        bool prev_wraps = strcmp(prev, self) > 0;
        if (wraps != prev_wraps ? wraps : strcmp(prev, key) > 0) break;
        pos--;
    }
    if (pos >= d->replicas) return;
    if (d->count < d->replicas) d->count++;
    memmove(d->peers + pos + 1, d->peers + pos, (size_t) (d->count - pos - 1) * sizeof d->peers[0]);
    ng_dsht_peer_t *p = &d->peers[pos];
    *p = (ng_dsht_peer_t) {.local_only = true};
    strcpy(p->key, key);
    strcpy(p->url, url);
}

static void add_discovered(const char *url, const char *key, bool storage, void *arg) {
    selection_t *sel = arg;
    ng_dsht_t *d = &sel->members;
    if (!url || strlen(url) >= sizeof d->peers[0].url ||
        !strcmp(key, crypto_relay_pubkey()) || !strcmp(url, ng_info()->relay_url) ||
        contains(sel->pins, url, key) || contains(d, url, key)) return;
    if (!storage) {
        add_local_neighbor(d, url, key);
        return;
    }
    if (d->count == NG_DSHT_PEERS) return;
    if (!seed_url(url)) {
        if (sel->connections >= A.max_connections || sel->discovered >= A.hinted_relays || !hint_url_ok(url)) return;
        sel->discovered++;
        sel->connections++;
    }
    ng_dsht_peer_t *p = &d->peers[d->count++];
    strcpy(p->key, key);
    strcpy(p->url, url);
}

static bool select_members(const ng_dsht_t *cfg, ng_dsht_t *out) {
    selection_t sel = {.pins = cfg, .connections = seed_count};
    bool enabled = ng_dsht_enabled(cfg);
    sel.members.replicas = enabled && cfg->replicas < 0 ? 3 : cfg->replicas;
    sel.members.local_replicas = cfg->local_replicas;
    sel.members.startup_timeout = cfg->startup_timeout;
    for (int i = 0; i < cfg->count; i++) {
        const ng_dsht_peer_t *p = &cfg->peers[i];
        if (!seed_url(p->url)) sel.connections++;
        bool error = false;
        if (participant_pin(p->url, p->key, &error)) sel.members.peers[sel.members.count++] = *p;
        if (error) return false;
    }
    bool changed = false;
    ng_atomic_store(&discovery_dirty, false);
    if (!participants_refresh(participants_path, enabled && A.enabled ? add_discovered : NULL, &sel, &changed)) {
        ng_atomic_store(&discovery_dirty, true);
        return false;
    }
    if (changed) ng_atomic_store(&refresh_routes, true);
    *out = sel.members;
    return true;
}

bool acquire_members_changed(void *arg) {
    bool *changed = arg;
    *changed = false;
    if (!ng_atomic_load(&discovery_dirty) && !wot_enforced() && !ng_cfg()->acquire.dsht.count && !A.dsht.count) return true;
    ng_dsht_t next;
    if (!select_members(&ng_cfg()->acquire.dsht, &next)) return false;
    *changed = next.count != A.dsht.count || next.replicas != A.dsht.replicas ||
               memcmp(next.peers, A.dsht.peers, (size_t) next.count * sizeof next.peers[0]);
    return true;
}

/* Unadmitted pins get only a periodic information request. This lets a
 * trusted operator be discovered even when self is a separate node key. */
static bool inspect_pins(const ng_dsht_t *pins) {
    storage_context_t *st = relay_core_storage();
    for (int i = 0; i < pins->count; i++) {
        const ng_dsht_peer_t *pin = &pins->peers[i];
        if (contains(&A.dsht, pin->url, pin->key) || seed_url(pin->url)) continue;
        sess_t *s = &sess[n_sess];
        memset(s, 0, sizeof *s);
        s->mi = -1;
        s->inspect = true;
        strcpy(s->url, pin->url);
        if (!parse_url(s) || (s->tls && s->ip_lit) ||
            st->relay_source_ensure(s->url, wall_s(), &s->relay_id) != NG_OK) return false;
        n_sess++;
    }
    return true;
}

/* A peer shares one pinned socket with targeted acquisition if enabled.
 * Storage is independently opted in and uses its own cursor namespace. */
static bool peers_prepare(const ng_dsht_t *pins) {
    storage_context_t *st = relay_core_storage();
    for (int i = 0; i < A.dsht.count; ++i) {
        if (A.dsht.peers[i].local_only) continue;
        const char *url = A.dsht.peers[i].url;
        int j = 0;
        while (j < n_sess && strcmp(url, sess[j].url)) j++;
        sess_t *s = &sess[j];
        if (j == n_sess) {
            if (A.enabled && j >= A.max_connections) {
                fprintf(stderr, "dsht: increase acquire_max_connections to fit configured relays and peers\n");
                return false;
            }
            memset(s, 0, sizeof *s);
            strcpy(s->url, url);
            if (!parse_url(s) || (s->tls && s->ip_lit) ||
                st->relay_source_ensure(url, wall_s(), &s->relay_id) != NG_OK) return false;
            s->acq = A.enabled != 0;
            s->fbody = filter_body ? filter_body : "";
            memcpy(s->ffp, filter_fp, 32);
            n_sess++;
        }
        s->discovered = !seed_url(url) && !contains(pins, url, A.dsht.peers[i].key);
        s->peer = i + 1;
        s->auth = true;
        ng_atomic_store(&s->down, true);
        mir_t *m = &mir[n_mir];
        memset(m, 0, sizeof *m);
        m->si = j;
        m->f_all = true;
        storage_cursor_t c;
        if (st->cursor_get(s->relay_id, "dsht", &c) == NG_OK && c.since > 0) {
            memcpy(m->scope, c.fingerprint, 32);
            m->durable = c.since;
        }
        if (!pushq_init(&m->q, PUSH_WINDOW, m->durable)) return false;
        ng_atomic_store(&m->m_cur, m->durable);
        s->mi = n_mir++;
    }
    return true;
}

static bool acquire_prepare_locked(const ng_acquire_t *cfg, const char *mirrors) {
    pthread_mutex_lock(&int_mu);
    acq_epoch++;
    int_closed = false;
    pthread_mutex_unlock(&int_mu);
    A = *cfg;
    if (!known_participants_path(participants_path, sizeof participants_path)) participants_path[0] = '\0';
    if (!A.enabled) { A.hinted_relays = 0; A.interest[0] = '\0'; A.fetch_misses = 0; }
    if (A.enabled && !acq_prepare()) return false;
    seed_count = n_sess;
    if (cfg->dsht.startup_timeout && wot_enforced() && !storage_dsht_sharded()) {
        A.dsht = (ng_dsht_t) {.replicas = cfg->dsht.replicas < 0 ? 3 : cfg->dsht.replicas};
        if (!storage_dsht_restore_layout(&A.dsht)) return false;
    } else if (!select_members(&cfg->dsht, &A.dsht)) return false;
    if (!peers_prepare(&cfg->dsht) || !inspect_pins(&cfg->dsht)) return false;
    n_static = n_sess;
    if (!mirrors_prepare(mirrors ? mirrors : "")) return false;
    n_static = n_sess;
    bool any_tls = A.enabled && A.hinted_relays > 0;
    for (int i = 0; i < n_sess; i++) any_tls |= sess[i].tls;
    if (any_tls) {
        if (!aq_tls_init(A.tls_ca_file, A.tls_insecure != 0)) return false;
        acq_tls_ready = true;
        fprintf(stderr, "acquire: TLS (BearSSL) %zu bytes per wss:// connection (+%zu during its handshake)\n", aq_tls_conn_bytes(), aq_tls_handshake_bytes());
    }
    return dsht_prepare(&A.dsht);
}

bool acquire_prepare(const ng_acquire_t *cfg, const char *mirrors) {
    pthread_mutex_lock(&session_mu);
    bool ok = acquire_prepare_locked(cfg, mirrors);
    pthread_mutex_unlock(&session_mu);
    return ok;
}

bool acquire_start(void) {
    if (!dsht_start()) return false;
    loop = us_create_loop(NULL, on_wakeup, on_pre, on_post, 0);
    if (!loop) return false;
    struct us_socket_context_options_t o; memset(&o, 0, sizeof(o));
    ctx = us_create_socket_context(0, loop, 0, o);
    if (!ctx) return false;
    us_socket_context_on_open(0, ctx, on_open);
    us_socket_context_on_data(0, ctx, on_data);
    us_socket_context_on_writable(0, ctx, on_writable);
    us_socket_context_on_close(0, ctx, on_close);
    us_socket_context_on_end(0, ctx, on_end);
    us_socket_context_on_timeout(0, ctx, on_timeout);
    us_socket_context_on_connect_error(0, ctx, on_connect_error);
    timer = us_create_timer(loop, 0, 0);
    us_timer_set(timer, on_tick, TICK_MS, TICK_MS);
    long long now = mono_ms();
    for (int i = 0; i < n_sess; i++) { sess[i].next_connect_ms = now; sess[i].sec_start_ms = now; }
    started = pthread_create(&th, NULL, acq_thread, NULL) == 0;
    if (started) { pthread_mutex_lock(&wake_mu); wake_ok = true; pthread_mutex_unlock(&wake_mu); }
    return started;
}

void acquire_stop(void) {
    pthread_mutex_lock(&session_mu);
    bool was_started = started;
    if (started) {
        pthread_mutex_lock(&wake_mu); wake_ok = false; pthread_mutex_unlock(&wake_mu);
        ng_atomic_store(&stopping, true);
        us_wakeup_loop(loop);
        pthread_join(th, NULL);
    }
    bool had_sessions = n_sess > 0;              /* after the join: take_hints (acquisition thread) grows n_sess */
    started = false;
    for (int i = 0; i < n_mir; i++) {            /* the last settled cursors, before the writer stops */
        if (was_started) push_persist(&mir[i], mono_ms(), true);
        sess_t *s = &sess[mir[i].si];
        if (was_started) fprintf(stderr, "mirror: %s cursor=%lld sent=%llu ok=%llu duplicate=%llu rejected=%llu retried=%llu "
                "skipped=%llu reconnects=%llu\n", s->url, (long long) mir[i].q.cur,
                (unsigned long long) ng_atomic_load(&mir[i].m_sent), (unsigned long long) ng_atomic_load(&mir[i].m_ok),
                (unsigned long long) ng_atomic_load(&mir[i].m_dup), (unsigned long long) ng_atomic_load(&mir[i].m_rejected),
                (unsigned long long) ng_atomic_load(&mir[i].m_retried), (unsigned long long) ng_atomic_load(&mir[i].m_skipped),
                (unsigned long long) ng_atomic_load(&mir[i].m_reconnects));
        pushq_free(&mir[i].q);
        if (!mir[i].f_all) filter_release(&mir[i].f);
    }
    if (!was_started && timer) { us_timer_close(timer); timer = NULL; }
    if (ctx) { us_socket_context_free(0, ctx); ctx = NULL; }
    if (loop) { us_loop_free(loop); loop = NULL; }
    pthread_mutex_lock(&int_mu);
    int_closed = true;                           /* an int_run still queued frees its own lists */
    pthread_mutex_unlock(&int_mu);
    /* The writer may still be finishing an interest refresh. Let it finish
     * before the next prepare replaces A and the session slots. */
    for (;;) {
        pthread_mutex_lock(&int_mu);
        bool pending = int_pending;
        pthread_mutex_unlock(&int_mu);
        if (!pending) break;
        struct timespec pause = { 0, 1000000L }; nanosleep(&pause, NULL);
    }
    pthread_mutex_lock(&int_mu);
    for (int k = 0; k < n_hints; k++) { free(hints[k].list); free(hints[k].marks); }
    n_hints = 0;
    n_probe_q = 0;
    free(dem_last); dem_last = NULL; n_dem_last = 0;
    free(PROBE->rbuf); free(PROBE->msg); free(PROBE->obuf);
    PROBE->rbuf = PROBE->msg = NULL; PROBE->obuf = NULL; PROBE->probe = false;
    for (int i = 0; i < n_sess; i++) {
        free(sess[i].rbuf); free(sess[i].msg); free(sess[i].obuf);
        sess[i].rbuf = sess[i].msg = NULL; sess[i].obuf = NULL;
        free(sess[i].t_list); free(sess[i].t_new); sess[i].t_list = sess[i].t_new = NULL;
        free(sess[i].t_mark); free(sess[i].t_new_marks); sess[i].t_mark = sess[i].t_new_marks = NULL;
        if (sess[i].fbody_owned) free((void *) sess[i].fbody);
        sess[i].fbody = NULL; sess[i].fbody_owned = false;
    }
    pthread_mutex_unlock(&int_mu);
    dsht_stop();
    if (acq_tls_ready) { aq_tls_cleanup(); acq_tls_ready = false; }
    acquire_stats_t a; acquire_stats(&a);
    if (was_started && had_sessions) fprintf(stderr, "acquire: events=%llu accepted=%llu duplicate=%llu rejected=%llu refused=%llu "
            "connects=%llu disconnects=%llu eose=%llu closed=%llu read_paused=%llu targeted_reqs=%llu "
            "targeted_dropped=%llu fetch_asked=%llu fetch_reqs=%llu fetch_events=%llu fetch_timeouts=%llu\n",
            a.events, a.accepted, a.duplicate, a.rejected, a.refused, a.connects,
            a.disconnects, a.eose, a.closed, a.paused, a.targeted_reqs, a.targeted_dropped,
            a.fetch_asked, a.fetch_reqs, a.fetch_events, a.fetch_timeouts);
    n_sess = n_static = n_mir = 0;
    ng_atomic_store(&n_open, 0);
    ng_atomic_store(&push_idle, false);
    targeted_on = false;
    ng_atomic_store(&fetch_on, false);
    pthread_mutex_lock(&f_mu);
    f_nids = f_naut = 0;
    memset(f_recent, 0, sizeof f_recent);
    pthread_mutex_unlock(&f_mu);
    ng_atomic_store(&stopping, false);
    stopped_sockets = false;
    next_interest_ms = 0;
    next_probe_ms = 0;
    free(filter_body); filter_body = NULL;
    pthread_mutex_unlock(&session_mu);
}
