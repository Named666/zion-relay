/* ngb_workers - see ngb_workers.h. */
#include "ngb_workers.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __linux__
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include "crypto.h"
#include "ng_config.h"
#include "ngb_outbox.h"
#include "platform/ng_alloc.h"
#include "platform/ng_platform.h"
#include "relay_core.h"
#include "relay_wire.h"

enum { J_OPEN, J_MSG, J_CLOSE, J_BSET, J_QDONE, J_RESTORE };

/* One committed batch's broadcasts, shared by every worker (one job per
 * worker per batch); the last worker to finish frees it. */
typedef struct bset { ng_atomic_int refs; int n; relay_bcast_t *b[]; } bset_t;

typedef struct job {
    struct job *next;
    int type;
    ng_conn_t *conn;
    bset_t *bset;
    relay_query_t *query;       /* J_QDONE (and while on the query queue) */
    uint64_t t_ns;              /* J_MSG: arrival (monotonic ns); on the query queue: fair-queuing tag */
    size_t len;
    char payload[];             /* J_MSG: NUL-terminated message; J_RESTORE: saved state */
} job_t;

typedef struct {
    int idx;
    pthread_t th;
    pthread_mutex_t mu;         /* guards head/tail */
    pthread_cond_t cv;
    job_t *head, *tail;
    NG_ALIGNED(NG_CACHELINE) ng_atomic_size qbytes;   /* queued + in-progress inbound bytes */
    ng_atomic_bool want_drained;                      /* a paused socket waits on this worker */
} worker_t;

/* Per-loop pending jobs for each worker, flushed at the end of the loop
 * iteration. Entry i is touched only by loop i's thread. */
typedef struct {
    job_t *head[RELAY_MAX_SHARDS], *tail[RELAY_MAX_SHARDS];
    uint64_t pending_mask;
    bool flush_scheduled;
} NG_ALIGNED(NG_CACHELINE) loop_ctx_t;

NG_STATIC_ASSERT(RELAY_MAX_SHARDS <= 64, pending_mask_fits);

static worker_t workers[RELAY_MAX_SHARDS];
static int n_workers;
static bool batch_verify = true;
static ng_atomic_bool stopping;
static bool joined;                 /* ngb_workers_stop ran */
static ng_atomic_int q_inflight;    /* queries offloaded and their J_QDONE not run yet */
static ng_atomic_ullong stat_preverified;
static loop_ctx_t loop_ctx[NG_MAX_IO_LOOPS];
static void (*drained_hook)(int w);
static size_t drained_below;


unsigned long long ngb_workers_preverified(void) { return ng_atomic_load(&stat_preverified); }
size_t ngb_worker_queued_bytes(int w) { return ng_atomic_load_explicit(&workers[w].qbytes, NG_MO_RELAXED); }
size_t ngb_message_cost(size_t len) { return sizeof(job_t) + len + 1; }

/* ------------------------------------------------------------ queues --- */
static void worker_push_list(int w, job_t *h, job_t *t) {
    worker_t *wk = &workers[w];
    pthread_mutex_lock(&wk->mu);
    bool was_empty = wk->head == NULL;
    if (wk->tail) wk->tail->next = h; else wk->head = h;
    wk->tail = t;
    pthread_mutex_unlock(&wk->mu);
    if (was_empty) pthread_cond_signal(&wk->cv);
}

static void loop_flush_jobs(void *arg) {
    loop_ctx_t *lc = (loop_ctx_t *) arg;
    uint64_t m = lc->pending_mask;
    lc->pending_mask = 0; lc->flush_scheduled = false;
    while (m) {
        int w = ng_ctz64(m); m &= m - 1;
        worker_push_list(w, lc->head[w], lc->tail[w]);
        lc->head[w] = lc->tail[w] = NULL;
    }
}

static uint64_t mono_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
}
static uint64_t thread_cpu_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
}

static size_t job_cost(const job_t *j) { return sizeof(job_t) + (j->type == J_MSG ? j->len + 1 : 0); }

static job_t *job_new(int type, ng_conn_t *c, size_t extra) {
    job_t *j = (job_t *) ng_malloc_add(sizeof(*j), extra);
    if (j) { memset(j, 0, sizeof(*j)); j->type = type; j->conn = c; }
    return j;
}

/* Loop thread: queue j for worker w; delivered at the end of the iteration. */
static void loop_queue_job(ngws_loop_t *loop, int w, job_t *j) {
    loop_ctx_t *lc = &loop_ctx[ngws_loop_index(loop)];
    ng_atomic_fetch_add_explicit(&workers[w].qbytes, job_cost(j), NG_MO_RELAXED);
    j->next = NULL;
    if (lc->tail[w]) lc->tail[w]->next = j; else lc->head[w] = j;
    lc->tail[w] = j;
    lc->pending_mask |= 1ull << w;
    if (!lc->flush_scheduled) { lc->flush_scheduled = true; ngws_loop_defer(loop, loop_flush_jobs, lc); }
}

bool ngb_queue_open(ng_conn_t *c) {
    job_t *j = job_new(J_OPEN, c, 0);
    if (!j) return false;
    relay_conn_retain(&c->base);
    loop_queue_job(ngb_conn_loop(c), c->base.shard, j);
    return true;
}

bool ngb_queue_restore(ng_conn_t *c, const void *state, size_t len) {
    job_t *j = job_new(J_RESTORE, c, len);
    if (!j) return false;
    memcpy(j->payload, state, len); j->len = len;
    relay_conn_retain(&c->base);
    loop_queue_job(ngb_conn_loop(c), c->base.shard, j);
    return true;
}

bool ngb_workers_idle(void) {
    for (int w = 0; w < n_workers; w++)
        if (ng_atomic_load(&workers[w].qbytes)) return false;
    return ng_atomic_load(&q_inflight) == 0;
}

bool ngb_queue_message(ng_conn_t *c, const char *msg, size_t len) {
    job_t *j = job_new(J_MSG, c, len + 1);          /* len <= max_payload (ngws) */
    if (!j) return false;
    ng_atomic_fetch_add_explicit(&c->pending, 1, NG_MO_RELAXED);
    memcpy(j->payload, msg, len); j->payload[len] = '\0'; j->len = len;
    j->t_ns = mono_ns();
    relay_conn_retain(&c->base);
    loop_queue_job(ngb_conn_loop(c), c->base.shard, j);
    return true;
}

void ngb_queue_close(ng_conn_t *c) {
    job_t *j = job_new(J_CLOSE, c, 0);              /* inherits the socket's ref */
    if (j) loop_queue_job(ngb_conn_loop(c), c->base.shard, j);
    else relay_conn_unref(&c->base);
}

/* Any thread (no I/O loop): connections that are not sockets, e.g. the
 * acquisition sessions (acquire.c). One lock per job. */
static void direct_queue(ng_conn_t *c, job_t *j) {
    ng_atomic_fetch_add_explicit(&workers[c->base.shard].qbytes, job_cost(j), NG_MO_RELAXED);
    j->next = NULL;
    worker_push_list(c->base.shard, j, j);
}

bool ngb_queue_open_direct(ng_conn_t *c) {
    job_t *j = job_new(J_OPEN, c, 0);
    if (!j) return false;
    relay_conn_retain(&c->base);
    direct_queue(c, j);
    return true;
}

bool ngb_queue_message_direct(ng_conn_t *c, const char *msg, size_t len) {
    job_t *j = job_new(J_MSG, c, len + 1);
    if (!j) return false;
    ng_atomic_fetch_add_explicit(&c->pending, 1, NG_MO_RELAXED);
    memcpy(j->payload, msg, len); j->payload[len] = '\0'; j->len = len;
    j->t_ns = mono_ns();
    relay_conn_retain(&c->base);
    direct_queue(c, j);
    return true;
}

bool ngb_queue_close_direct(ng_conn_t *c) {
    job_t *j = job_new(J_CLOSE, c, 0);              /* inherits the caller's ref */
    if (!j) return false;
    direct_queue(c, j);
    return true;
}

static void bset_unref(bset_t *s) {
    if (ng_atomic_fetch_sub(&s->refs, 1) == 1) {
        for (int i = 0; i < s->n; i++) relay_bcast_free(s->b[i]);
        free(s);
    }
}

void ngb_workers_broadcast(relay_bcast_t *const *b, int n) {
    if (n <= 0) return;
    if (!relay_core_has_subs()) {
        for (int i = 0; i < n; i++) relay_bcast_free(b[i]);
        return;
    }
    bset_t *set = (bset_t *) ng_malloc_flex(sizeof(bset_t), (size_t) n, sizeof(relay_bcast_t *));
    if (!set) { for (int i = 0; i < n; i++) relay_bcast_free(b[i]); return; }   /* stored; not fanned out */
    int m = 0;
    for (int i = 0; i < n; i++) {
        if (relay_bcast_prepare(b[i])) set->b[m++] = b[i];
        else relay_bcast_free(b[i]);
    }
    if (!m) { free(set); return; }
    set->n = m;
    ng_atomic_init(&set->refs, n_workers);
    for (int w = 0; w < n_workers; w++) {
        job_t *j = job_new(J_BSET, NULL, 0);
        if (!j) { bset_unref(set); continue; }
        j->bset = set;
        j->next = NULL;
        worker_push_list(w, j, j);
    }
}

/* ----------------------------------------------- batch pre-verification --
 * Pipelined publishers and many connections per shard deliver several
 * EVENTs per wakeup; their (sig, pubkey, claimed id) triples are verified
 * together (crypto_batch_verify, shared multi-scalar multiplication). The
 * normal per-message path then runs unchanged: it recomputes the id from the
 * serialization and calls signature_verify, which skips curve work only for
 * byte-identical triples proven here. Messages the admission check would
 * reject are skipped, so overload does not buy extra crypto. */
#define PREVERIFY_MAX 1024
typedef struct { uint8_t sig[64], pk[32], id[32]; } pv_item_t;
static NG_THREAD_LOCAL pv_item_t *pv;
static NG_THREAD_LOCAL const uint8_t **ps, **pm, **pp;

static void preverify_free(void) { free(pv); free(ps); free(pm); free(pp); pv = NULL; ps = pm = pp = NULL; }

static void preverify_events(job_t *j) {
    size_t n = 0;
    for (; j && n < PREVERIFY_MAX; j = j->next) {
        if (j->type != J_MSG || j->len < 16 || ng_atomic_load_explicit(&j->conn->base.closed, NG_MO_RELAXED)) continue;
        pv_item_t it;
        if (!relay_wire_event_sig(j->payload, j->len, it.id, it.pk, it.sig)) continue;
        if (!pv) {                          /* first EVENT on this thread */
            pv = (pv_item_t *) ng_malloc_array(PREVERIFY_MAX, sizeof(*pv));
            ps = (const uint8_t **) ng_malloc_array(PREVERIFY_MAX, sizeof(*ps));
            pm = (const uint8_t **) ng_malloc_array(PREVERIFY_MAX, sizeof(*pm));
            pp = (const uint8_t **) ng_malloc_array(PREVERIFY_MAX, sizeof(*pp));
            if (!pv || !ps || !pm || !pp) { preverify_free(); return; }   /* all or nothing; plain verify still runs */
        }
        const char *why;
        if (!ngb_admit(&j->conn->base, RELAY_ADMIT_EVENT, &why)) continue;
        pv[n] = it;
        ps[n] = pv[n].sig; pm[n] = pv[n].id; pp[n] = pv[n].pk; n++;
    }
    if (n >= 2) ng_atomic_fetch_add_explicit(&stat_preverified, (unsigned long long) crypto_batch_verify(ps, pm, pp, n), NG_MO_RELAXED);
}

/* ------------------------------------------------------- query threads --
 * The stored phase of REQ / COUNT runs here, not on the connection's worker
 * (relay_core_set_query_offload): a worker never spends a long query's time
 * while its other connections wait (docs/FAIRNESS.md). The connection is
 * parked meanwhile: its later jobs wait on it, in order, and run after
 * J_QDONE, so a connection has at most one query here at a time.
 *
 * Order: start-time fair queuing by connection. A query's tag is
 * max(its REQ's arrival, the connection's virtual time); the free thread
 * takes the smallest tag. After it runs, the connection's virtual time is
 * tag + its CPU cost x threads (one connection's share is one thread). A
 * light connection's tags stay its arrival times (FIFO, so a startup
 * bundle is not round-robined behind everyone else's); a connection that
 * just spent 300 ms queues its next query as if it arrived 300 ms x
 * threads later, behind everyone who asked meanwhile. Idle relay: no
 * effect (the queue is empty).
 *
 * Heavy connections: fair queuing orders the queue, but once a query runs
 * the kernel shares the CPU per thread, so 16 connections each running a
 * 200 ms scan would take 16 threads and nearly all the CPU while a light
 * REQ waits for a thread and then for its slice. A connection whose recent
 * queries cost more than heavy_ns of CPU each (EWMA) queues on a second
 * heap served only by the heavy threads: half as many, at nice 10 (Linux),
 * so the kernel gives a light query's thread ~9x the CPU weight of each
 * heavy one. The light threads never take heavy work; the heavy threads
 * take light work when they have none (work-conserving). A connection's
 * first query is light (least attained service first). */
#define QUERY_HEAVY_NS 10000000ull             /* 10 ms CPU per query (EWMA) */
#define QUERY_HEAVY_NICE 10
typedef struct { job_t **heap; size_t n, cap; } qheap_t;   /* min-heap on t_ns */
static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    qheap_t h[2];                          /* [0] light, [1] heavy */
    pthread_t th[NG_MAX_QUERY_THREADS * 2];
    int threads, heavy, total, started;    /* threads: light count = cost multiplier; set before any starts */
    uint64_t heavy_ns;
    bool stop;
} qpool = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, {{NULL, 0, 0}, {NULL, 0, 0}}, {0}, 0, 0, 0, 0,
            QUERY_HEAVY_NS, false };
static NG_THREAD_LOCAL uint64_t cur_arrival;   /* worker: arrival of the J_MSG being run */
static ng_atomic_int q_busy;                   /* stored-phase queries queued or running */
static ng_atomic_ullong q_last_ns;             /* monotonic ns the last one finished */

static uint64_t mono_ns(void);
long long ngb_queries_quiet_ms(void) {
    if (ng_atomic_load_explicit(&q_busy, NG_MO_RELAXED) > 0) return 0;
    uint64_t last = ng_atomic_load_explicit(&q_last_ns, NG_MO_RELAXED);
    return last ? (long long) ((mono_ns() - last) / 1000000) : 1LL << 40;
}

static void heap_push(qheap_t *q, job_t *j) {   /* qpool.mu held, room checked */
    size_t i = q->n++;
    while (i && q->heap[(i - 1) / 2]->t_ns > j->t_ns) { q->heap[i] = q->heap[(i - 1) / 2]; i = (i - 1) / 2; }
    q->heap[i] = j;
}
static job_t *heap_pop(qheap_t *q) {            /* qpool.mu held, n > 0 */
    job_t *top = q->heap[0], *last = q->heap[--q->n];
    size_t i = 0;
    for (;;) {
        size_t c = 2 * i + 1;
        if (c >= q->n) break;
        if (c + 1 < q->n && q->heap[c + 1]->t_ns < q->heap[c]->t_ns) c++;
        if (q->heap[c]->t_ns >= last->t_ns) break;
        q->heap[i] = q->heap[c]; i = c;
    }
    if (q->n) q->heap[i] = last;
    return top;
}

static bool query_offload(relay_conn_t *rc, relay_query_t *q) {
    ng_conn_t *c = ngb_conn(rc);
    if (!c->q && !(c->q = (ngb_qstate_t *) calloc(1, sizeof(*c->q)))) return false;   /* inline */
    job_t *j = job_new(J_QDONE, c, 0);
    if (!j) return false;
    j->query = q;
    j->t_ns = cur_arrival > c->q->qvtime ? cur_arrival : c->q->qvtime;
    qheap_t *hq = &qpool.h[qpool.heavy && c->q->cost_ns > qpool.heavy_ns];
    pthread_mutex_lock(&qpool.mu);
    if (hq->n == hq->cap) {
        size_t nc = hq->cap ? hq->cap * 2 : 1024;
        job_t **h = qpool.stop ? NULL : (job_t **) ng_realloc_array(hq->heap, nc, sizeof(*h));
        if (h) { hq->heap = h; hq->cap = nc; }
    }
    if (qpool.stop || hq->n == hq->cap) { pthread_mutex_unlock(&qpool.mu); free(j); return false; }   /* inline */
    relay_conn_retain(rc);
    c->q->parked = true;
    heap_push(hq, j);
    ng_atomic_fetch_add_explicit(&q_busy, 1, NG_MO_RELAXED);
    ng_atomic_fetch_add(&q_inflight, 1);
    pthread_mutex_unlock(&qpool.mu);
    pthread_cond_broadcast(&qpool.cv);         /* a light job must not wake only a heavy-only waiter, or vice versa */
    return true;
}

static void *query_thread(void *arg) {
    int idx = (int) (intptr_t) arg;
    bool heavy = idx >= qpool.threads;
#ifdef __linux__
    /* Each pool has at most NG_MAX_QUERY_THREADS entries. Keep its index
     * within the five digits available in a Linux thread name. */
    unsigned short slot = (unsigned short) (heavy ? idx - qpool.threads : idx);
    char name[16]; snprintf(name, sizeof(name), heavy ? "ng-qheavy-%hu" : "ng-query-%hu", slot);
    pthread_setname_np(pthread_self(), name);
    if (heavy) (void) setpriority(PRIO_PROCESS, (id_t) syscall(SYS_gettid), QUERY_HEAVY_NICE);   /* this thread only */
#endif
    storage_context_t *st = relay_core_storage();
    if (st->thread_open && !st->thread_open(true)) fprintf(stderr, "query thread: no reader db\n");
    /* the workers' reader cache budget (64 MiB each), shared by the query
     * threads (there are more of them; mmap and the OS cache hold the rest) */
    else if (st->thread_cache_kib) {
        int kib = (int) (65536LL * n_workers / (qpool.total > 0 ? qpool.total : 1));
        st->thread_cache_kib(kib < 8192 ? 8192 : kib > 65536 ? 65536 : kib);
    }
    for (;;) {
        pthread_mutex_lock(&qpool.mu);
        /* light threads: light heap only; heavy threads: heavy first, then light */
        while (!qpool.h[0].n && !(heavy && qpool.h[1].n) && !qpool.stop) pthread_cond_wait(&qpool.cv, &qpool.mu);
        job_t *j = heavy && qpool.h[1].n ? heap_pop(&qpool.h[1]) : qpool.h[0].n ? heap_pop(&qpool.h[0])
                 : qpool.h[1].n ? heap_pop(&qpool.h[1]) : NULL;   /* stopping: drain both */
        pthread_mutex_unlock(&qpool.mu);
        if (!j) break;                              /* stopping and drained */
        uint64_t c0 = thread_cpu_ns();
        relay_core_query_run(j->query);
        ng_atomic_store_explicit(&q_last_ns, mono_ns(), NG_MO_RELAXED);
        ng_atomic_fetch_sub_explicit(&q_busy, 1, NG_MO_RELAXED);
        uint64_t cost = thread_cpu_ns() - c0;
        ngb_qstate_t *qs = j->conn->q;             /* read by the worker after J_QDONE */
        qs->qvtime = j->t_ns + cost * (uint64_t) qpool.threads;
        qs->cost_ns = qs->cost_ns ? (qs->cost_ns * 3 + cost) / 4 : cost;
        ngb_outbox_flush_and_unref();               /* its rows reach the loop before the worker's EOSE */
        direct_queue(j->conn, j);                   /* J_QDONE: back to the connection's worker */
    }
    ngb_outbox_thread_done();
    if (st->thread_close) st->thread_close();
    return NULL;
}

/* ------------------------------------------------------------ thread --- */
static bool run_job(worker_t *wk, job_t *j);

static void park(ngb_qstate_t *q, job_t *j) {
    j->next = NULL;
    if (q->park_tail) ((job_t *) q->park_tail)->next = j; else q->park_head = j;
    q->park_tail = j;
}

/* The connection's query finished: reply, then its parked jobs in order
 * until one parks it again. */
static void query_done(worker_t *wk, ng_conn_t *c, relay_query_t *q) {
    relay_core_query_done(q);
    ngb_qstate_t *s = c->q;
    s->parked = false;
    while (!s->parked && s->park_head) {
        job_t *pj = (job_t *) s->park_head;
        s->park_head = pj->next;
        if (!s->park_head) s->park_tail = NULL;
        pj->next = NULL;
        if (!run_job(wk, pj)) free(pj);
    }
}

/* true: j was parked on its connection (the caller must not free it). */
static bool run_job(worker_t *wk, job_t *j) {
    relay_conn_t *rc = j->conn ? &j->conn->base : NULL;
    if ((j->type == J_MSG || j->type == J_CLOSE) && j->conn->q && j->conn->q->parked) { park(j->conn->q, j); return true; }
    switch (j->type) {
    case J_OPEN: relay_core_on_open(rc); ngb_unref_later(rc); break;
    case J_MSG:
        cur_arrival = j->t_ns;
        if (rc->core_open && !ng_atomic_load(&rc->closed)) relay_core_on_message(rc, j->payload, j->len);
        ng_atomic_fetch_sub_explicit(&j->conn->pending, 1, NG_MO_RELAXED);
        ngb_unref_later(rc); break;
    case J_CLOSE: if (rc->core_open) relay_core_on_close(rc); ngb_unref_later(rc); break;
    case J_QDONE: query_done(wk, j->conn, j->query); ng_atomic_fetch_sub(&q_inflight, 1); ngb_unref_later(rc); break;
    case J_RESTORE: relay_core_on_restore(rc, (const unsigned char *) j->payload, j->len); ngb_unref_later(rc); break;
    case J_BSET:
        for (int i = 0; i < j->bset->n; i++) {
            relay_core_broadcast_shard(wk->idx, j->bset->b[i]);
            ngb_outbox_commit_refs();          /* bulk body refs, before the set can be freed */
        }
        bset_unref(j->bset); break;
    }
    if (j->type != J_BSET) {
        size_t left = ng_atomic_fetch_sub_explicit(&wk->qbytes, job_cost(j), NG_MO_RELAXED) - job_cost(j);
        if (NG_UNLIKELY(ng_atomic_load_explicit(&wk->want_drained, NG_MO_RELAXED)) &&
            left < drained_below && ng_atomic_exchange(&wk->want_drained, false))
            drained_hook(wk->idx);
    }
    return false;
}

void ngb_workers_on_drained(void (*fn)(int w), size_t below) { drained_hook = fn; drained_below = below; }
void ngb_worker_want_drained(int w) { if (drained_hook) ng_atomic_store(&workers[w].want_drained, true); }

static void *worker_thread(void *arg) {
    worker_t *wk = (worker_t *) arg;
#ifdef __linux__
    char name[16]; snprintf(name, sizeof(name), "ng-worker-%d", wk->idx);
    pthread_setname_np(pthread_self(), name);
#endif
    storage_context_t *st = relay_core_storage();
    if (st->thread_open && !st->thread_open(true)) fprintf(stderr, "worker %d: no reader db\n", wk->idx);
    for (;;) {
        pthread_mutex_lock(&wk->mu);
        while (!wk->head && !ng_atomic_load(&stopping)) pthread_cond_wait(&wk->cv, &wk->mu);
        job_t *j = wk->head;
        wk->head = wk->tail = NULL;
        pthread_mutex_unlock(&wk->mu);
        if (!j && ng_atomic_load(&stopping)) break;
        if (batch_verify) preverify_events(j);
        while (j) {
            job_t *next = j->next;
            if (!run_job(wk, j)) free(j);
            j = next;
        }
        ngb_outbox_flush_and_unref();
        crypto_preverified_clear();
    }
    ngb_outbox_thread_done();
    crypto_thread_cleanup();
    preverify_free();
    if (st->thread_close) st->thread_close();
    return NULL;
}

int ngb_workers_count(void) { return n_workers; }

int ngb_workers_start_queries(int n) {
    if (n > NG_MAX_QUERY_THREADS) n = NG_MAX_QUERY_THREADS;
    qpool.stop = false;
    qpool.threads = n;                          /* before any thread reads it */
    qpool.heavy = n > 0 ? (n + 1) / 2 : 0;
    const char *hv = getenv("NG_TEST_QUERY_HEAVY_US");     /* tests: classify cheaper queries as heavy */
    qpool.heavy_ns = hv ? (uint64_t) strtoull(hv, NULL, 10) * 1000u : QUERY_HEAVY_NS;
    qpool.total = n + qpool.heavy;
    int started = 0;
    while (started < n + qpool.heavy &&
           pthread_create(&qpool.th[started], NULL, query_thread, (void *) (intptr_t) started) == 0) started++;
    if (started < n + qpool.heavy) qpool.heavy = started > n ? started - n : 0;   /* heavy jobs need a heavy thread */
    qpool.started = started;
    if (started) relay_core_set_query_offload(query_offload);
    return started;
}

int ngb_workers_start(int n, bool bv) {
    if (n < 1) n = 1;
    if (n > RELAY_MAX_SHARDS) n = RELAY_MAX_SHARDS;
    batch_verify = bv;
    n_workers = 0;
    for (int i = 0; i < n; i++) {
        workers[i].idx = i;
        pthread_mutex_init(&workers[i].mu, NULL);
        pthread_cond_init(&workers[i].cv, NULL);
        if (pthread_create(&workers[i].th, NULL, worker_thread, &workers[i]) != 0) break;
        n_workers++;
    }
    return n_workers;
}

void ngb_workers_stop(void) {
    if (joined) return;
    joined = true;
    /* query threads first: they drain their queue and hand every J_QDONE
     * to a worker, which still runs it below */
    pthread_mutex_lock(&qpool.mu);
    qpool.stop = true;
    pthread_cond_broadcast(&qpool.cv);
    pthread_mutex_unlock(&qpool.mu);
    for (int i = 0; i < qpool.started; i++) pthread_join(qpool.th[i], NULL);
    qpool.started = 0;
    for (int h = 0; h < 2; h++) { free(qpool.h[h].heap); qpool.h[h].heap = NULL; qpool.h[h].cap = 0; }
    ng_atomic_store(&stopping, true);
    for (int i = 0; i < n_workers; i++) {
        pthread_mutex_lock(&workers[i].mu);
        pthread_cond_broadcast(&workers[i].cv);
        pthread_mutex_unlock(&workers[i].mu);
        pthread_join(workers[i].th, NULL);
    }
}
