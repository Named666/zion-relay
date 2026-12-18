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

static unsigned long long stat_batches, stat_events;
static unsigned long long stat_us[4];   /* dispatch, commit, post, idle work (writer thread) */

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
                stat_us[3] += (unsigned long long) (now_us() - t);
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

static bool can_retry_note(const wjob_t *job) {
    return job->bc && job->bc->ev.kind == 1 &&
           !ng_atomic_load(&stopping) && now_ms() < job->retry_until;
}

/* Guard layer 1 + storage writes + COMMIT for one batch. On a failed
 * COMMIT every accepted result is turned into "error: storage commit
 * failed" (the transaction rolled back). */
static void writer_commit(storage_context_t *st, wjob_t **batch, nip01_process_result_t *results, int n) {
    long long t0 = now_us();
    batch_seen_reset();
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
        results[i] = relay_core_commit_event(batch[i]->conn, &batch[i]->bc->ev);
        /* Kind 1 has no replacement or deletion to undo before retrying.
         * Yield on its shard lock so queued notes for other ranges can run. */
        if (storage_put_busy_take() && can_retry_note(batch[i]))
            batch[i]->retry = true;
    }
    long long t1 = now_us();
    stat_us[0] += (unsigned long long) (t1 - t0);
    if (!tx) for (int i = 0; i < n; i++) if (batch[i]->job) results[i].accepted = false;
    if (tx && st->commit_batch && !st->commit_batch()) {
        bool retry = storage_dsht_sharded() && storage_commit_busy();
        const char *why = storage_commit_full() ? "error: storage full" : "error: storage commit failed";
        if (st->rollback_batch) st->rollback_batch();
        relay_core_drop_emits();          /* relay-generated events rolled back too */
        for (int i = 0; i < n; i++) if (results[i].accepted) {
            if (retry && can_retry_note(batch[i])) batch[i]->retry = true;
            results[i].accepted = false; results[i].should_broadcast = false; results[i].duplicate = false;
            snprintf(results[i].response_msg, sizeof(results[i].response_msg), "%s", why);
        }
    }
    stat_us[1] += (unsigned long long) (now_us() - t1);
}

static void writer_finish(wjob_t **batch, nip01_process_result_t *results, int n, relay_bcast_t **fan) {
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
            if (retry_tail) retry_tail->next = job;
            else { retry_head = job; retry_at = now_ms() + 50; }
            retry_tail = job;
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
    static relay_bcast_t *emitted[256];
    size_t m = relay_core_take_emits(emitted, sizeof(emitted) / sizeof(emitted[0]));
    if (m) ngb_workers_broadcast(emitted, (int) m);
    if (k || m) acquire_push_notify();          /* new rows for push mirrors (after the COMMIT) */
    ngb_outbox_flush_and_unref();
}

static void writer_requeue_retries(void) {
    if (!retry_head || (!ng_atomic_load(&stopping) && now_ms() < retry_at)) return;
    pthread_mutex_lock(&writer_mu);
    if (writer_tail) writer_tail->next = retry_head; else writer_head = retry_head;
    writer_tail = retry_tail;
    retry_head = retry_tail = NULL;
    pthread_mutex_unlock(&writer_mu);
}

/* Each replica owns a persistent writer connection and a single batch
 * mailbox. The coordinator is the self writer. Hand off the commit turn in
 * queue order because policy plugins, sequence publication, and tag/FTS
 * tables are shared. In particular a failed transaction may roll back only
 * its own owner's events. Drain all mailboxes before maintenance. */
typedef struct {
    pthread_t thread;
    int slot, ready, count;
    wjob_t **jobs;
    nip01_process_result_t *results;
    relay_bcast_t **fan;
} shard_writer_t;

static shard_writer_t writers[NG_DSHT_PEERS];
static int replicas;
static ng_atomic_int ready_replicas;
int ngb_writer_count(void) { return 1 + ng_atomic_load(&ready_replicas); }
static pthread_mutex_t turn_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t turn_cv = PTHREAD_COND_INITIALIZER;

static void process_batch(wjob_t **jobs, nip01_process_result_t *results, int n, relay_bcast_t **fan) {
    writer_commit(relay_core_storage(), jobs, results, n);
    long long t = now_us();
    stat_batches++; stat_events += (unsigned long long) n;
    writer_finish(jobs, results, n, fan);
    stat_us[2] += (unsigned long long) (now_us() - t);
}

static void *replica_thread(void *arg) {
    shard_writer_t *w = arg;
#ifdef __linux__
    char name[16];
    snprintf(name, sizeof name, "ng-shard-%u", (unsigned) w->slot & 255u);
    pthread_setname_np(pthread_self(), name);
#endif
    storage_context_t *st = relay_core_storage();
    bool opened = st->thread_open(false);
    pthread_mutex_lock(&turn_mu);
    w->ready = opened ? 1 : -1;
    pthread_cond_broadcast(&turn_cv);
    while (opened) {
        while (!w->count) pthread_cond_wait(&turn_cv, &turn_mu);
        if (w->count < 0) break;
        pthread_mutex_unlock(&turn_mu);
        process_batch(w->jobs, w->results, w->count, w->fan);
        pthread_mutex_lock(&turn_mu);
        w->count = 0;
        pthread_cond_broadcast(&turn_cv);
    }
    pthread_mutex_unlock(&turn_mu);
    ngb_outbox_thread_done();
    st->thread_close();
    return NULL;
}

static void replicas_close(void) {
    pthread_mutex_lock(&turn_mu);
    for (int i = 0; i < replicas; i++) writers[i].count = -1;
    pthread_cond_broadcast(&turn_cv);
    pthread_mutex_unlock(&turn_mu);
    while (replicas) pthread_join(writers[--replicas].thread, NULL);
    ng_atomic_store(&ready_replicas, 0);
}

static bool replicas_open(void) {
    int count = storage_dsht_writer_count();
    while (replicas + 1 < count) {
        shard_writer_t *w = &writers[replicas];
        *w = (shard_writer_t) {.slot = replicas + 1};
        if (pthread_create(&w->thread, NULL, replica_thread, w)) return false;
        replicas++;
        pthread_mutex_lock(&turn_mu);
        while (!w->ready) pthread_cond_wait(&turn_cv, &turn_mu);
        pthread_mutex_unlock(&turn_mu);
        if (w->ready < 0) return false;
        ng_atomic_store(&ready_replicas, replicas);
    }
    return true;
}

static int writer_slot(const wjob_t *job) {
    return job->bc ? storage_dsht_writer(job->bc->ev.pubkey) : 0;
}

/* Adjacent notes from different authors need no cross-shard ordering.
 * Batch them stably by writer. Metadata, replacements, deletes and other
 * policy operations remain barriers in the original queue order. */
static void group_notes(wjob_t **jobs, int n) {
    wjob_t *sorted[WRITER_BATCH];
    unsigned char slots[WRITER_BATCH];
    for (int i = 0; i < n; ) {
        if (!jobs[i]->bc || jobs[i]->bc->ev.kind != 1) { i++; continue; }
        int end = i, offsets[NG_DSHT_PEERS + 1] = {0};
        while (end < n && jobs[end]->bc && jobs[end]->bc->ev.kind == 1) {
            slots[end] = (unsigned char) writer_slot(jobs[end]);
            offsets[slots[end]]++;
            end++;
        }
        int pos = i;
        for (int j = 0; j <= NG_DSHT_PEERS; j++) {
            int len = offsets[j];
            offsets[j] = pos;
            pos += len;
        }
        for (int j = i; j < end; j++) sorted[offsets[slots[j]]++] = jobs[j];
        memcpy(jobs + i, sorted + i, (size_t) (end - i) * sizeof *jobs);
        i = end;
    }
}

static void dispatch(wjob_t **jobs, nip01_process_result_t *results, int n, relay_bcast_t **fan) {
    if (!replicas) { process_batch(jobs, results, n, fan); return; }
    if (n > 1) group_notes(jobs, n);
    for (int i = 0; i < n; ) {
        int slot = writer_slot(jobs[i]), end = i + 1;
        while (end < n && writer_slot(jobs[end]) == slot) end++;
        if (!slot || slot > replicas || writers[slot - 1].ready < 0) {
            process_batch(jobs + i, results, end - i, fan);
        } else {
            shard_writer_t *w = &writers[slot - 1];
            pthread_mutex_lock(&turn_mu);
            w->jobs = jobs + i;
            w->results = results;
            w->fan = fan;
            w->count = end - i;
            pthread_cond_broadcast(&turn_cv);
            while (w->count) pthread_cond_wait(&turn_cv, &turn_mu);
            pthread_mutex_unlock(&turn_mu);
        }
        i = end;
    }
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
            int previous = storage_dsht_writer_count();
            bool ok = work->fn(work->arg);
            if (previous != storage_dsht_writer_count()) {
                replicas_close();
                if (!replicas_open()) {
                    fprintf(stderr, "writer: cannot open all replica writers, retaining coordinated fallback\n");
                    ok = false;
                }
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
                (double) stat_us[0] / 1e6, (double) stat_us[1] / 1e6, (double) stat_us[2] / 1e6, (double) stat_us[3] / 1e6);
        fprintf(stderr, "writer: %llu events in %llu batches (avg %.1f)\n",
                stat_events, stat_batches, stat_batches ? (double) stat_events / (double) stat_batches : 0.0);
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
