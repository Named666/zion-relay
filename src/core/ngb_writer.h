/* ngb_writer - coordinates the local relay's SQLite transactions.
 *
 * Workers hand prechecked EVENTs (signature verified, id claimed in the
 * dedupe in-flight set) to ngb_writer_publish, which never blocks: when the
 * queue holds writer_queue_max events it answers OK false itself. The
 * writer drains the queue in batches (up to NG_BATCH_MAX, default 4096, hard
 * cap 8192). In DSHT mode each resident has a writer and receives
 * its own sub-batch. The self writer also handles metadata and handoff.
 * Shared policy state and indexes require ordered transactions.
 *   1. duplicate guard layer 1: a second copy of an id inside the batch is
 *      answered "duplicate" and never reaches SQLite or fan-out;
 *   2. relay_core_commit_event per event (kind dispatch, storage writes;
 *      the UNIQUE index is the last guard);
 *   3. COMMIT (ROLLBACK and "error: storage commit failed" on failure);
 *   4. dedupe settle, OK to every publisher, and the newly stored events go
 *      to every worker for matching (ngb_workers_broadcast).
 * Plugin timers (relay_core_run_timers) also run on this thread.
 *
 * The writer checks whether the WAL needs checkpointing every NG_CKPT_MS
 * (250 ms) between batches, on the same connection.
 *
 * Ownership: ngb_writer_publish takes the bcast and the connection
 * reference the core took for it; both are released by the writer (or on
 * refusal, immediately).
 */
#ifndef NGB_WRITER_H_
#define NGB_WRITER_H_

#include <stdbool.h>
#include "relay_conn.h"

struct relay_bcast;

/* Start the writer and checkpoint threads. false if the writer could not
 * be created. queue_max: EVENTs waiting before publish refuses. */
bool ngb_writer_start(int queue_max);
/* Before ngb_writer_start: call fn every secs seconds on the checkpoint
 * thread (live stats); secs <= 0 = never. */
void ngb_writer_set_periodic(void (*fn)(void), int secs);
/* Drain the queue, stop and join both threads (after the I/O loops stopped,
 * before the workers stop: the writer still hands broadcasts to them). */
void ngb_writer_stop(void);

/* relay_publish_fn: worker thread. */
void ngb_writer_publish(relay_conn_t *conn, struct relay_bcast *bcast);

/* Metadata job (acquisition provenance, cursors): fn(storage, arg, in_tx)
 * runs on the writer thread inside the next batch's transaction (in_tx
 * false if BEGIN failed) and owns arg. Never refused for queue depth (the
 * producer bounds itself); false only on allocation failure. Any thread. */
struct storage_context;
typedef void (*ngb_meta_fn)(struct storage_context *st, void *arg, bool in_tx);
bool ngb_writer_meta(ngb_meta_fn fn, void *arg);

/* Durable job with a completion (relay_job_runner_fn, see relay_core.h):
 * fn runs in the next batch transaction, done(arg, durable) after its
 * COMMIT. Never refused for queue depth; false only on allocation failure. */
typedef bool (*ngb_job_fn)(struct storage_context *st, void *arg, bool in_tx);
typedef void (*ngb_job_done_fn)(void *arg, bool durable);
bool ngb_writer_job(ngb_job_fn fn, ngb_job_done_fn done, void *arg);
/* Run a synchronous storage operation outside the normal event transaction. */
bool ngb_writer_maintenance(bool (*fn)(void *), void *arg);

/* EVENTs queued for the writer (any thread, relaxed). */
int ngb_writer_depth(void);
/* Self and ready replica writers while serving. */
int ngb_writer_count(void);
/* Publishes refused because the queue was full. */
unsigned long long ngb_writer_shed(void);

#endif /* NGB_WRITER_H_ */
