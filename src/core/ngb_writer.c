/* ngb_writer - see ngb_writer.h. */
#include "ngb_writer.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "acquire.h"
#include "dedupe.h"
#include "ng_config.h"
#include "ngb_conn.h"
#include "ngb_outbox.h"
#include "ngb_workers.h"
#include "nips/nip_plugin.h"
#include "platform/ng_platform.h"
#include "relay_core.h"
#include "storage_dsht.h"
#include "storage_internal.h"

#define WRITER_BATCH 8192               /* hard cap; NG_BATCH_MAX tunes below it */

typedef struct {
    bool (*fn)(void *);
    void *arg;
    bool done, ok;
} maintenance_t;

typedef struct wjob {
    struct wjob *next;
    relay_conn_t *conn;
    relay_bcast_t *bc;
    ngb_meta_fn meta;                   /* non-NULL: a metadata job (conn, bc NULL) */
    ngb_job_fn job;                     /* non-NULL: a job with a completion (conn, bc NULL) */
    ngb_job_done_fn done;
    void *arg;
    maintenance_t *maintenance;      /* runs alone, outside the normal event transaction */
    long long retry_until;
    bool retry;
} wjob_t;
static bool is_aux(const wjob_t *w) { return w->meta || w->job; }

/* Queue: producers are the workers, the consumer is the writer. */
static pthread_mutex_t writer_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t writer_cv = PTHREAD_COND_INITIALIZER;
static wjob_t *writer_head, *writer_tail;            /* guarded by writer_mu */
static wjob_t *retry_head, *retry_tail;              /* writer thread only */
static long long retry_at;
static ng_atomic_int writer_depth;                   /* EVENTs queued */
static int queue_max = 65536;                        /* set before start */
static ng_atomic_bool stopping;
static ng_atomic_ullong stat_shed;
static pthread_t writer_th;
static bool writer_started;
static int writer_ready;                        /* guarded by writer_mu */

int ngb_writer_depth(void) { return ng_atomic_load_explicit(&writer_depth, NG_MO_RELAXED); }
unsigned long long ngb_writer_shed(void) { return ng_atomic_load(&stat_shed); }

static int env_int(const char *name, int dflt) {
    const char *v = getenv(name);
    int x = v ? atoi(v) : 0;
    return x > 0 ? x : dflt;
}

static long long now_us(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}
static long long now_ms(void) { return now_us() / 1000; }

/* Absolute CLOCK_REALTIME deadline us microseconds from now (condvar wait). */
static struct timespec deadline_in_us(long long us) {
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t) (us / 1000000); ts.tv_nsec += (long) (us % 1000000) * 1000;
    if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
    return ts;
}

static bool replica_try_enqueue(wjob_t *w);

/* ----------------------------------------------------------- publish --- */
void ngb_writer_publish(relay_conn_t *rc, relay_bcast_t *bc) {
    bool full = ng_atomic_fetch_add(&writer_depth, 1) >= queue_max;
    wjob_t *w = full ? NULL : (wjob_t *) malloc(sizeof(*w));
    if (!w) {
        ng_atomic_fetch_sub(&writer_depth, 1);
        if (full) ng_atomic_fetch_add_explicit(&stat_shed, 1, NG_MO_RELAXED);
        nip_plugin_send_status(rc, "OK", bc->ev.id, false, full ? NGB_OVERLOAD_MSG : "error: out of memory");
        dedupe_release(bc->ev.id); relay_bcast_free(bc); ngb_unref_later(rc); return;   /* worker thread */
    }
    *w = (wjob_t) {.conn = rc, .bc = bc, .retry_until = now_ms() + 30000};
    if (replica_try_enqueue(w)) return;
    pthread_mutex_lock(&writer_mu);
    bool was_empty = writer_head == NULL;
    if (writer_tail) writer_tail->next = w; else writer_head = w;
    writer_tail = w;
    pthread_mutex_unlock(&writer_mu);
    if (was_empty) pthread_cond_signal(&writer_cv);
}

static bool enqueue_aux(ngb_meta_fn meta, ngb_job_fn job, ngb_job_done_fn done, void *arg) {
    wjob_t *w = (wjob_t *) malloc(sizeof(*w));
    if (!w) return false;
    ng_atomic_fetch_add(&writer_depth, 1);
    *w = (wjob_t) {.meta = meta, .job = job, .done = done, .arg = arg};
    pthread_mutex_lock(&writer_mu);
    bool was_empty = writer_head == NULL;
    if (writer_tail) writer_tail->next = w; else writer_head = w;
    writer_tail = w;
    pthread_mutex_unlock(&writer_mu);
    if (was_empty) pthread_cond_signal(&writer_cv);
    return true;
}
bool ngb_writer_meta(ngb_meta_fn fn, void *arg) { return enqueue_aux(fn, NULL, NULL, arg); }
bool ngb_writer_job(ngb_job_fn fn, ngb_job_done_fn done, void *arg) { return enqueue_aux(NULL, fn, done, arg); }

bool ngb_writer_maintenance(bool (*fn)(void *), void *arg) {
    maintenance_t work = {.fn = fn, .arg = arg};
    wjob_t *w = malloc(sizeof *w);
    if (!w) return false;
    *w = (wjob_t) {.maintenance = &work};
    pthread_mutex_lock(&writer_mu);
    if (writer_ready != 1 || ng_atomic_load(&stopping)) {
        pthread_mutex_unlock(&writer_mu);
        free(w);
        return false;
    }
    ng_atomic_fetch_add(&writer_depth, 1);
    if (writer_tail) writer_tail->next = w; else writer_head = w;
    writer_tail = w;
    pthread_cond_broadcast(&writer_cv);
    while (!work.done) pthread_cond_wait(&writer_cv, &writer_mu);
    pthread_mutex_unlock(&writer_mu);
    return work.ok;
}

/* ---------------------------------------------- per-batch id set ------
 * Writer thread only. Open addressing over pointers into the batch's own
 * events, invalidated in O(1) per batch by bumping the generation. */
#define BSEEN_SLOTS 16384               /* > 2 * WRITER_BATCH */
static struct { const char *id; unsigned gen; } bseen[BSEEN_SLOTS];
static unsigned bseen_gen;
static void batch_seen_reset(void) { if (++bseen_gen == 0) { memset(bseen, 0, sizeof(bseen)); bseen_gen = 1; } }
static bool batch_seen_add(const char *id) {   /* false: already in this batch */
    uint64_t h; memcpy(&h, id, 8); h *= 0x9E3779B97F4A7C15ull;
    for (size_t i = (size_t) (h >> 50);; i = (i + 1) & (BSEEN_SLOTS - 1)) {
        if (bseen[i].gen != bseen_gen) { bseen[i].gen = bseen_gen; bseen[i].id = id; return true; }
        if (strcmp(bseen[i].id, id) == 0) return false;
    }
}
NG_STATIC_ASSERT(BSEEN_SLOTS >= 2 * WRITER_BATCH && (BSEEN_SLOTS & (BSEEN_SLOTS - 1)) == 0, bseen_sized);

/* ------------------------------------------------------------ writer --- */
typedef struct {
    int batch_max;
    unsigned timer_ms;
    long long next_timer;
    int checkpoint_ms;
    long long next_checkpoint, next_stats;
    bool (*idle)(void);                 /* storage idle_work (the NIP-50 feed) */
    bool idle_more;                     /* it may have work: set by every batch */
    int idle_quiet_ms;                  /* run it only after queries were quiet this long, */
    long long idle_last_ms;             /* or a second after its last chunk */
} knobs_t;
#define IDLE_MAX_DEFER_MS 1000
static void (*periodic_fn)(void);
static int periodic_ms;
void ngb_writer_set_periodic(void (*fn)(void), int secs) { periodic_fn = fn; periodic_ms = secs > 0 ? secs * 1000 : 0; }

static ng_atomic_ullong stat_batches, stat_events;
static ng_atomic_ullong stat_us[4];     /* dispatch, commit, post, idle work */

/* Wait for work (or the next plugin timer) and dequeue up to batch_max
 * events into batch: group commit takes whatever queued while the previous
 * batch committed and never waits for more (a size/time linger was tried:
 * COMMIT cost scales with pages dirtied, not commits, and waiting starved
 * the publishers' in-flight window down to batches of 1-5 events).
 * While nothing is queued, the storage's idle work (the NIP-50 feed) runs
 * a chunk at a time, the queue checked between chunks, and only once no
 * stored query has been queued or running for NG_FTS_IDLE_QUIET ms: the
 * feed is catch-up work and must not take CPU or WAL from a REQ storm.
 * Under nonstop queries it still feeds one chunk per IDLE_MAX_DEFER_MS
 * (past the lag bound the batches feed it anyway).
 * Returns the count; *stop is set when stopping and the queue is empty. */
static int writer_take(wjob_t **batch, knobs_t *k, bool *stop) {
    pthread_mutex_lock(&writer_mu);
    while (!writer_head && !ng_atomic_load(&stopping)) {
        long long now = now_ms(), deadline = k->next_timer;
        if (retry_head && (!deadline || retry_at < deadline)) deadline = retry_at;
        if (k->next_checkpoint && (!deadline || k->next_checkpoint < deadline)) deadline = k->next_checkpoint;
        if (deadline && now >= deadline) break;
        if (k->idle && k->idle_more) {
            long long quiet_needed = k->idle_quiet_ms - ngb_queries_quiet_ms();
            long long defer = k->idle_last_ms + IDLE_MAX_DEFER_MS - now;
            if (quiet_needed <= 0 || defer <= 0) {
                pthread_mutex_unlock(&writer_mu);
                long long t = now_us();
                k->idle_more = k->idle();
                k->idle_last_ms = now_ms();
                ng_atomic_fetch_add_explicit(&stat_us[3], (unsigned long long) (now_us() - t), NG_MO_RELAXED);
                pthread_mutex_lock(&writer_mu);
                continue;
            }
            long long idle_deadline = now + (quiet_needed < defer ? quiet_needed : defer);
            if (!deadline || idle_deadline < deadline) deadline = idle_deadline;
        }
        if (deadline) {
            struct timespec ts = deadline_in_us((deadline - now) * 1000);
            pthread_cond_timedwait(&writer_cv, &writer_mu, &ts);
        } else pthread_cond_wait(&writer_cv, &writer_mu);
    }
    int n = 0;
    while (writer_head && n < k->batch_max) {
        bool maintenance = writer_head->maintenance != NULL;
        if (maintenance && n) break;
        batch[n++] = writer_head;
        writer_head = writer_head->next;
        if (maintenance) break;
    }
    ng_atomic_fetch_sub(&writer_depth, n);
    if (!writer_head) writer_tail = NULL;
    *stop = ng_atomic_load(&stopping) && n == 0;
    pthread_mutex_unlock(&writer_mu);
    return n;
}

static bool can_retry_event(const wjob_t *job) {
    return job->bc && !ng_atomic_load(&stopping) && now_ms() < job->retry_until;
}

/* Guard layer 1 + storage writes + COMMIT for one batch. On a failed
 * COMMIT every accepted result is turned into "error: storage commit
 * failed" (the transaction rolled back). */
static void writer_commit(storage_context_t *st, wjob_t **batch, nip01_process_result_t *results, int n) {
    long long t0 = now_us();
    if (!storage_dsht_sharded()) batch_seen_reset();
    bool tx = st->begin_batch && st->begin_batch();
    for (int i = 0; i < n; i++) {
        if (batch[i]->meta) {                        /* same transaction, no OK */
            memset(&results[i], 0, sizeof(results[i]));
            batch[i]->meta(st, batch[i]->arg, tx);
            continue;
        }
        if (batch[i]->job) {                         /* same transaction; done() after COMMIT */
            memset(&results[i], 0, sizeof(results[i]));
            results[i].accepted = batch[i]->job(st, batch[i]->arg, tx);
            continue;
        }
        if (!tx && st->begin_batch) {
            results[i] = nip_plugin_reject("error: storage transaction unavailable");
            continue;
        }
        if (!storage_dsht_sharded() && !batch_seen_add(batch[i]->bc->ev.id)) {
            results[i] = nip_plugin_duplicate("duplicate: already have this event");
            continue;
        }
        (void) storage_put_busy_take();
        const event_t *ev = &batch[i]->bc->ev;
        int ek = ev->kind;
        bool single_ins = (ek == 1 || ek == 2 || (ek >= 4 && ek <= 44 && ek != 5) || (ek >= 1000 && ek < 10000)) &&
                          (!ev->tags_json || !strstr(ev->tags_json, "\"expiration\""));
        bool need_sp = storage_dsht_sharded() && !single_ins;
        bool has_sp = need_sp && storage_savepoint_begin();
        results[i] = relay_core_commit_event(batch[i]->conn, &batch[i]->bc->ev);
        bool busy = storage_put_busy_take();
        if (has_sp) storage_savepoint_end(busy);
        if (busy && (!need_sp || has_sp) && can_retry_event(batch[i]))
            batch[i]->retry = true;
    }
    long long t1 = now_us();
    ng_atomic_fetch_add_explicit(&stat_us[0], (unsigned long long) (t1 - t0), NG_MO_RELAXED);
    if (!tx) for (int i = 0; i < n; i++) if (batch[i]->job) results[i].accepted = false;
    if (tx && st->commit_batch && !st->commit_batch()) {
        bool retry = storage_dsht_sharded() && storage_commit_busy();
        const char *why = storage_commit_full() ? "error: storage full" : "error: storage commit failed";
        if (st->rollback_batch) st->rollback_batch();
        relay_core_drop_emits();          /* relay-generated events rolled back too */
        for (int i = 0; i < n; i++) if (results[i].accepted) {
            if (retry && can_retry_event(batch[i])) batch[i]->retry = true;
            results[i].accepted = false; results[i].should_broadcast = false; results[i].duplicate = false;
            snprintf(results[i].response_msg, sizeof(results[i].response_msg), "%s", why);
        }
    }
    ng_atomic_fetch_add_explicit(&stat_us[1], (unsigned long long) (now_us() - t1), NG_MO_RELAXED);
}

static void writer_finish_to(wjob_t **batch, nip01_process_result_t *results, int n, relay_bcast_t **fan,
                             wjob_t **r_head, wjob_t **r_tail, long long *r_at) {
    for (int i = 0; i < n; i++) if (!is_aux(batch[i]) && !batch[i]->retry)
        relay_core_settle_event(&batch[i]->bc->ev, &results[i]);
    int k = 0;
    for (int i = 0; i < n; i++) {
        if (batch[i]->job) batch[i]->done(batch[i]->arg, results[i].accepted);   /* after the COMMIT */
        if (is_aux(batch[i])) { free(batch[i]); continue; }
        wjob_t *job = batch[i];
        if (job->retry) {
            job->retry = false;
            job->next = NULL;
            if (*r_tail) (*r_tail)->next = job;
            else { *r_head = job; *r_at = now_ms() + 50; }
            *r_tail = job;
            ng_atomic_fetch_add(&writer_depth, 1);
            continue;
        }
        nip01_process_result_t *result = &results[i];
        relay_core_send_ok(job->conn, &job->bc->ev, result);
        if (result->accepted && result->should_broadcast && !result->duplicate) {
            job->bc->seq = result->seq;
            fan[k++] = job->bc;
        } else relay_bcast_free(job->bc);
        ngb_unref_later(job->conn);
        free(job);
    }
    ngb_workers_broadcast(fan, k);
    /* Relay-generated events (NIP-29 / NIP-43) committed with this batch. */
    relay_bcast_t *emitted[256];
    size_t m = relay_core_take_emits(emitted, sizeof(emitted) / sizeof(emitted[0]));
    if (m) ngb_workers_broadcast(emitted, (int) m);
    if (k || m) acquire_push_notify();          /* new rows for push mirrors (after the COMMIT) */
    ngb_outbox_flush_and_unref();
}

static void writer_finish(wjob_t **batch, nip01_process_result_t *results, int n, relay_bcast_t **fan) {
    writer_finish_to(batch, results, n, fan, &retry_head, &retry_tail, &retry_at);
}

static void writer_requeue_retries(void) {
    if (!retry_head || (!ng_atomic_load(&stopping) && now_ms() < retry_at)) return;
    pthread_mutex_lock(&writer_mu);
    if (writer_tail) writer_tail->next = retry_head; else writer_head = retry_head;
    writer_tail = retry_tail;
    retry_head = retry_tail = NULL;
    pthread_mutex_unlock(&writer_mu);
}

/* Each resident replica owns a persistent writer connection and an
 * autonomous queue for author-local events (kinds 0, 1, 3, 6, 7 without
 * NIP-40 expiration when tag_index = memory). Because each shard writes
 * exclusively to its own WAL SQLite file and thread-safe memidx, all
 * shard writers commit and fsync independently in parallel without a
 * cross-shard barrier. Barrier operations (deletes, vanishes, meta/aux
 * jobs, maintenance) pause and drain the replica queues first. */
typedef struct {
    pthread_t thread;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int slot, ready, count, batch_max;
    bool running, paused, stop;
    wjob_t *q_head, *q_tail;
    wjob_t *r_head, *r_tail;
    long long r_at;
    wjob_t **jobs;
    nip01_process_result_t *results;
    relay_bcast_t **fan;
} shard_writer_t;

static shard_writer_t writers[NG_DSHT_PEERS];
static bool writers_init[NG_DSHT_PEERS];   /* mu and cv live for the process: workers may still reach them */
static int replicas;
static ng_atomic_int ready_replicas;
int ngb_writer_count(void) { return 1 + ng_atomic_load(&ready_replicas); }

static bool is_parallel_note(const wjob_t *job) {
    if (!job->bc || !ngdb_tag_memory()) return false;
    int k = job->bc->ev.kind;
    if (k != 0 && k != 1 && k != 3 && k != 6 && k != 7) return false;
    const char *tags = job->bc->ev.tags_json;
    return !tags || !strstr(tags, "\"expiration\"");
}

static bool replica_try_enqueue(wjob_t *w) {
    int nrep = ng_atomic_load_explicit(&ready_replicas, NG_MO_ACQUIRE);
    if (nrep <= 0 || !is_parallel_note(w)) return false;
    int slot = storage_dsht_writer_for(w->bc->ev.pubkey);
    if (slot <= 0 || slot > nrep) return false;
    shard_writer_t *sw = &writers[slot - 1];
    pthread_mutex_lock(&sw->mu);
    if (sw->paused || sw->stop || sw->ready != 1 || slot > ng_atomic_load_explicit(&ready_replicas, NG_MO_ACQUIRE)) {
        pthread_mutex_unlock(&sw->mu);
        return false;
    }
    bool was_empty = sw->q_head == NULL;
    if (sw->q_tail) sw->q_tail->next = w; else sw->q_head = w;
    sw->q_tail = w;
    pthread_mutex_unlock(&sw->mu);
    if (was_empty) pthread_cond_signal(&sw->cv);
    return true;
}

static void process_batch(wjob_t **jobs, nip01_process_result_t *results, int n, relay_bcast_t **fan) {
    writer_commit(relay_core_storage(), jobs, results, n);
    long long t = now_us();
    ng_atomic_fetch_add_explicit(&stat_batches, 1, NG_MO_RELAXED);
    ng_atomic_fetch_add_explicit(&stat_events, (unsigned long long) n, NG_MO_RELAXED);
    writer_finish(jobs, results, n, fan);
    ng_atomic_fetch_add_explicit(&stat_us[2], (unsigned long long) (now_us() - t), NG_MO_RELAXED);
}

static void *replica_thread(void *arg) {
    shard_writer_t *w = arg;
#ifdef __linux__
    char name[16];
    snprintf(name, sizeof name, "ng-shard-%u", (unsigned) w->slot & 255u);
    pthread_setname_np(pthread_self(), name);
#endif
    storage_context_t *st = relay_core_storage();
    wjob_t **lbatch = (wjob_t **) malloc((size_t) w->batch_max * sizeof(*lbatch));
    nip01_process_result_t *lres = (nip01_process_result_t *) malloc((size_t) w->batch_max * sizeof(*lres));
    relay_bcast_t **lfan = (relay_bcast_t **) malloc((size_t) w->batch_max * sizeof(*lfan));
    bool opened = lbatch && lres && lfan && st->thread_open(false);
    if (opened) storage_set_replica_writer(true);
    pthread_mutex_lock(&w->mu);
    w->ready = opened ? 1 : -1;
    pthread_cond_broadcast(&w->cv);
    while (opened) {
        if (w->r_head && (w->stop || now_ms() >= w->r_at)) {
            if (w->q_tail) w->q_tail->next = w->r_head; else w->q_head = w->r_head;
            w->q_tail = w->r_tail;
            w->r_head = w->r_tail = NULL;
        }
        while (!w->count && !w->q_head && !w->stop) {
            if (w->r_head) {
                long long rem = w->r_at - now_ms();
                if (rem <= 0) break;
                struct timespec ts = deadline_in_us(rem * 1000);
                pthread_cond_timedwait(&w->cv, &w->mu, &ts);
            } else {
                pthread_cond_wait(&w->cv, &w->mu);
            }
        }
        if (w->r_head && (w->stop || now_ms() >= w->r_at)) {
            if (w->q_tail) w->q_tail->next = w->r_head; else w->q_head = w->r_head;
            w->q_tail = w->r_tail;
            w->r_head = w->r_tail = NULL;
        }
        if (w->count > 0) {
            w->running = true;
            wjob_t **jobs = w->jobs;
            nip01_process_result_t *results = w->results;
            relay_bcast_t **fan = w->fan;
            int cnt = w->count;
            pthread_mutex_unlock(&w->mu);
            writer_commit(st, jobs, results, cnt);
            long long t = now_us();
            ng_atomic_fetch_add_explicit(&stat_batches, 1, NG_MO_RELAXED);
            ng_atomic_fetch_add_explicit(&stat_events, (unsigned long long) cnt, NG_MO_RELAXED);
            writer_finish_to(jobs, results, cnt, fan, &w->r_head, &w->r_tail, &w->r_at);
            ng_atomic_fetch_add_explicit(&stat_us[2], (unsigned long long) (now_us() - t), NG_MO_RELAXED);
            pthread_mutex_lock(&w->mu);
            w->count = 0;
            w->running = false;
            pthread_cond_broadcast(&w->cv);
            continue;
        }
        if (w->q_head) {
            int n = 0;
            while (w->q_head && n < w->batch_max) {
                lbatch[n++] = w->q_head;
                w->q_head = w->q_head->next;
            }
            if (!w->q_head) w->q_tail = NULL;
            ng_atomic_fetch_sub(&writer_depth, n);
            w->running = true;
            pthread_mutex_unlock(&w->mu);
            writer_commit(st, lbatch, lres, n);
            long long t = now_us();
            ng_atomic_fetch_add_explicit(&stat_batches, 1, NG_MO_RELAXED);
            ng_atomic_fetch_add_explicit(&stat_events, (unsigned long long) n, NG_MO_RELAXED);
            writer_finish_to(lbatch, lres, n, lfan, &w->r_head, &w->r_tail, &w->r_at);
            ng_atomic_fetch_add_explicit(&stat_us[2], (unsigned long long) (now_us() - t), NG_MO_RELAXED);
            storage_replica_checkpoint();
            pthread_mutex_lock(&w->mu);
            w->running = false;
            if (w->paused || w->stop) pthread_cond_broadcast(&w->cv);
            continue;
        }
        if (w->stop && !w->r_head) break;
    }
    pthread_mutex_unlock(&w->mu);
    free(lbatch); free(lres); free(lfan);
    ngb_outbox_thread_done();
    if (opened) st->thread_close();
    return NULL;
}

static void replicas_pause(void) {
    for (int i = 0; i < replicas; i++) {
        shard_writer_t *w = &writers[i];
        pthread_mutex_lock(&w->mu);
        w->paused = true;
        pthread_cond_broadcast(&w->cv);
        while (w->q_head || w->running) pthread_cond_wait(&w->cv, &w->mu);
        pthread_mutex_unlock(&w->mu);
    }
}

static void replicas_resume(void) {
    for (int i = 0; i < replicas; i++) {
        shard_writer_t *w = &writers[i];
        pthread_mutex_lock(&w->mu);
        w->paused = false;
        pthread_cond_broadcast(&w->cv);
        pthread_mutex_unlock(&w->mu);
    }
}

static void replicas_close(void) {
    ng_atomic_store(&ready_replicas, 0);
    for (int i = 0; i < replicas; i++) {
        shard_writer_t *w = &writers[i];
        pthread_mutex_lock(&w->mu);
        w->stop = true;
        w->paused = false;
        pthread_cond_broadcast(&w->cv);
        pthread_mutex_unlock(&w->mu);
    }
    while (replicas) {
        shard_writer_t *w = &writers[--replicas];
        pthread_join(w->thread, NULL);
    }
}

static bool replicas_open(void) {
    int count = storage_dsht_writer_count();
    int bmax = env_int("NG_BATCH_MAX", 4096);
    if (bmax > WRITER_BATCH) bmax = WRITER_BATCH;
    while (replicas + 1 < count) {
        shard_writer_t *w = &writers[replicas];
        if (!writers_init[replicas]) {
            pthread_mutex_init(&w->mu, NULL);
            pthread_cond_init(&w->cv, NULL);
            writers_init[replicas] = true;
        }
        pthread_mutex_lock(&w->mu);
        w->slot = replicas + 1;
        w->batch_max = bmax;
        w->ready = w->count = 0;
        w->running = w->paused = w->stop = false;
        w->q_head = w->q_tail = w->r_head = w->r_tail = NULL;
        w->r_at = 0;
        pthread_mutex_unlock(&w->mu);
        if (pthread_create(&w->thread, NULL, replica_thread, w)) return false;
        replicas++;
        pthread_mutex_lock(&w->mu);
        while (!w->ready) pthread_cond_wait(&w->cv, &w->mu);
        int ok = w->ready;
        pthread_mutex_unlock(&w->mu);
        if (ok < 0) return false;
        ng_atomic_store_explicit(&ready_replicas, replicas, NG_MO_RELEASE);
    }
    return true;
}

static int writer_slot(const wjob_t *job) {
    return job->bc ? storage_dsht_writer(job->bc->ev.pubkey) : 0;
}

static void dispatch(wjob_t **jobs, nip01_process_result_t *results, int n, relay_bcast_t **fan) {
    if (!replicas) { process_batch(jobs, results, n, fan); return; }
    bool has_barrier = false;
    for (int i = 0; i < n; i++) {
        if (jobs[i]->meta) continue;
        if (!is_parallel_note(jobs[i])) { has_barrier = true; break; }
    }
    if (!has_barrier) {
        int keep = 0;
        bool all_routed = true;
        for (int i = 0; i < n; i++) {
            if (!jobs[i]->meta && writer_slot(jobs[i]) > 0) {
                jobs[i]->next = NULL;
                ng_atomic_fetch_add(&writer_depth, 1);
                if (replica_try_enqueue(jobs[i])) continue;
                ng_atomic_fetch_sub(&writer_depth, 1);
                all_routed = false;
            }
            jobs[keep++] = jobs[i];
        }
        if (all_routed) {
            if (keep > 0) process_batch(jobs, results, keep, fan);
            return;
        }
        n = keep;
    }
    replicas_pause();
    for (int i = 0; i < n; ) {
        int slot = writer_slot(jobs[i]), end = i + 1;
        while (end < n && writer_slot(jobs[end]) == slot) end++;
        if (!slot || slot > replicas || writers[slot - 1].ready < 0) {
            process_batch(jobs + i, results, end - i, fan);
        } else {
            shard_writer_t *w = &writers[slot - 1];
            pthread_mutex_lock(&w->mu);
            w->jobs = jobs + i;
            w->results = results;
            w->fan = fan;
            w->count = end - i;
            pthread_cond_broadcast(&w->cv);
            while (w->count) pthread_cond_wait(&w->cv, &w->mu);
            pthread_mutex_unlock(&w->mu);
        }
        i = end;
    }
    replicas_resume();
}

static void *writer_thread(void *arg) {
    (void) arg;
#ifdef __linux__
    pthread_setname_np(pthread_self(), "ng-writer");
#endif
    storage_context_t *st = relay_core_storage();
    bool opened = !st->thread_open || st->thread_open(false);
    if (opened && !replicas_open()) {
        replicas_close();
        st->thread_close();
        opened = false;
    }
    pthread_mutex_lock(&writer_mu);
    writer_ready = opened ? 1 : -1;
    pthread_cond_broadcast(&writer_cv);
    pthread_mutex_unlock(&writer_mu);
    if (!opened) { fprintf(stderr, "writer: db open failed\n"); return NULL; }
    static wjob_t *batch[WRITER_BATCH];
    static nip01_process_result_t results[WRITER_BATCH];
    static relay_bcast_t *fan[WRITER_BATCH];
    knobs_t k;
    k.batch_max = env_int("NG_BATCH_MAX", 4096);
    if (k.batch_max > WRITER_BATCH) k.batch_max = WRITER_BATCH;
    k.timer_ms = relay_core_timer_interval();
    k.next_timer = k.timer_ms ? now_ms() : 0;
    k.checkpoint_ms = env_int("NG_CKPT_MS", 250);
    k.next_checkpoint = st->checkpoint ? now_ms() + k.checkpoint_ms : 0;
    k.next_stats = periodic_ms ? now_ms() + periodic_ms : 0;
    k.idle = st->idle_work;
    k.idle_more = true;                 /* rows left unindexed by the last run */
    k.idle_quiet_ms = env_int("NG_FTS_IDLE_QUIET", 100);
    k.idle_last_ms = now_ms();
    for (;;) {
        writer_requeue_retries();
        bool stop;
        int n = writer_take(batch, &k, &stop);
        if (stop && retry_head) continue;
        if (stop) break;
        if (k.timer_ms && now_ms() >= k.next_timer) {
            relay_core_run_timers();
            k.next_timer = now_ms() + k.timer_ms;
        }
        if (k.next_checkpoint && now_ms() >= k.next_checkpoint) {
            st->checkpoint();
            k.next_checkpoint = now_ms() + k.checkpoint_ms;
            if (k.next_stats && now_ms() >= k.next_stats) {
                periodic_fn();
                k.next_stats = now_ms() + periodic_ms;
            }
        }
        if (n == 0) continue;
        if (batch[0]->maintenance) {
            maintenance_t *work = batch[0]->maintenance;
            replicas_pause();
            int previous = storage_dsht_writer_count();
            bool ok = work->fn(work->arg);
            if (previous != storage_dsht_writer_count()) {
                replicas_close();
                if (!replicas_open()) {
                    fprintf(stderr, "writer: cannot open all replica writers, retaining coordinated fallback\n");
                    ok = false;
                }
            } else {
                replicas_resume();
            }
            free(batch[0]);
            pthread_mutex_lock(&writer_mu);
            work->ok = ok;
            work->done = true;
            pthread_cond_broadcast(&writer_cv);
            pthread_mutex_unlock(&writer_mu);
            continue;
        }
        dispatch(batch, results, n, fan);
        k.idle_more = true;
    }
    replicas_close();
    if (st->checkpoint) st->checkpoint();
    ngb_outbox_thread_done();
    if (getenv("NG_WRITER_STATS")) {
        fprintf(stderr, "writer: dispatch %.2fs commit %.2fs post %.2fs idle-work %.2fs\n",
                (double) ng_atomic_load(&stat_us[0]) / 1e6, (double) ng_atomic_load(&stat_us[1]) / 1e6, (double) ng_atomic_load(&stat_us[2]) / 1e6, (double) ng_atomic_load(&stat_us[3]) / 1e6);
        unsigned long long se = ng_atomic_load(&stat_events), sb = ng_atomic_load(&stat_batches);
        fprintf(stderr, "writer: %llu events in %llu batches (avg %.1f)\n",
                se, sb, sb ? (double) se / (double) sb : 0.0);
    }
    if (st->thread_close) st->thread_close();
    return NULL;
}

bool ngb_writer_start(int qmax) {
    queue_max = qmax > 0 ? qmax : 1;
    pthread_mutex_lock(&writer_mu);
    writer_ready = 0;
    writer_started = pthread_create(&writer_th, NULL, writer_thread, NULL) == 0;
    while (writer_started && !writer_ready) pthread_cond_wait(&writer_cv, &writer_mu);
    bool ready = writer_ready == 1;
    pthread_mutex_unlock(&writer_mu);
    return ready;
}

void ngb_writer_stop(void) {
    ng_atomic_store(&stopping, true);
    pthread_mutex_lock(&writer_mu); pthread_cond_broadcast(&writer_cv); pthread_mutex_unlock(&writer_mu);
    if (writer_started) pthread_join(writer_th, NULL);
    writer_started = false;
}
