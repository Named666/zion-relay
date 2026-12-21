/* acquire - integrated upstream relay ingestion (docs/ARCHITECTURE.md 9,
 * 5.1, Phase B). With acquire = 1 the relay subscribes to each URL of
 * acquire_relays and discovered NIP-65 write relays (within the connection
 * budget), and feeds what they send into the SAME pipeline as a
 * client EVENT: every upstream is a connection-like producer whose
 * ["EVENT", <event>] messages its worker parses, verifies (id, BIP-340),
 * admits and hands to the writer for its shard. The core's OK answer tells this
 * module what happened:
 *   accepted / "duplicate:"  provenance (event_source) recorded by the writer
 *   overload / storage error not stored: the stream is replayed from its
 *                            last durable cursor (nothing is skipped)
 *   any other rejection      counted, never retried
 * Per upstream: a live stream (since = cursor - overlap) and, when history
 * is missing, one bounded backfill window paged downwards with until/limit.
 * Cursors only advance when every event sent before them has its OK, so a
 * crash replays (deduplicated) rather than skips.
 *
 * Threading: one acquisition thread with its own uSockets loop owns every
 * upstream socket. OK callbacks arrive on worker / writer threads and only
 * touch atomics. Metadata (provenance, cursors, relay health) is written by
 * the writer thread (ngb_writer_meta).
 *
 * Transport: ws:// and wss:// (acquire_tls.h: BearSSL client, verified
 * against a CA bundle). Mirrors marked auth answer NIP-42 challenges
 * with the relay key.
 * Configured DSHT peers also use NIP-42 on a socket pinned by the signed
 * NIP-11 storage advertisement. They replicate the public author shards
 * assigned to them and can participate in the public read planner.
 *
 * Mirroring (docs/ARCHITECTURE.md "Mirroring", config `mirror`): each
 * mirror line is one more session on this thread. pull = acquire's live +
 * backfill streams with the line's own filter; push = the stored events
 * the filter takes, read from the event table after a durable per-upstream
 * seq cursor and sent as EVENTs in commit order (at-least-once; the cursor
 * moves only past events the upstream answered). */
#ifndef ACQUIRE_H_
#define ACQUIRE_H_

#include <stdbool.h>
#include "ng_config.h"
#include "relay_core.h"

/* Startup, main thread, after storage init (and the relay key) and before
 * any writer/worker starts: resolve relay ids and load cursors
 * (relay_source / fetch_cursor) on the init connection, for acquire_relays
 * (when acquire = 1) and for the mirror lines (cfg->mirror, '\n'
 * separated). false on a bad mirror line or a database error. */
bool acquire_prepare(const ng_acquire_t *cfg, const char *mirrors);
/* Start the acquisition thread (after workers and writer started). It also
 * runs while acquisition is off, so a reload can enable it. */
bool acquire_start(void);
/* Writer callback. On success writes whether the active roster needs replacement to a bool. */
bool acquire_members_changed(void *arg);
/* Close every upstream and join the thread (before the writer stops). */
void acquire_stop(void);

typedef struct {
    unsigned long long events, accepted, duplicate, rejected, refused;
    unsigned long long connects, disconnects, eose, closed, paused, targeted_reqs, targeted_dropped;
    unsigned long long fetch_asked, fetch_reqs, fetch_events, fetch_timeouts;
    unsigned long long repair_runs, repair_done, repair_failed, repair_need;
} acquire_stats_t;
void acquire_stats(acquire_stats_t *out);

/* On-demand fetch (Phase D, any thread): ask the open upstreams for exact IDs.
 * For kinds 0 / 3 / 10002 of these authors use signed write destinations
 * and parallel locality-ranked successors among open sessions (64-hex each),
 * bounded and deduplicated (acquire_fetch_misses). true when at least one
 * of them is being fetched now, so the caller's reply must not claim
 * completeness (no NIP-67 "finish"). */
bool acquire_fetch(const char (*ids)[65], int nids, const char (*authors)[65], int naut);
/* acquire = 1, acquire_fetch_misses = 1 and a REQ left for it (after acquire_prepare). */
bool acquire_fetch_enabled(void);

/* Writer thread, after a COMMIT that stored events: wake an idle push
 * mirror (cheap when none is idle: one atomic load). */
void acquire_push_notify(void);
/* Mirror lines with push. */
int acquire_mirror_count(void);
/* The zionrelay_mirror_* metric families (Prometheus text, one series
 * per push upstream, labelled url); bytes written, at most cap. Any thread. */
size_t acquire_mirror_metrics(char *b, size_t cap);

/* DSHT: forward a non-local EVENT to closer peers and answer conn later
 * (OK after the first remote OK true). Takes bc; retains nothing (the
 * caller retains conn). false: not queued, bc and conn untouched. */
bool acquire_forward(relay_conn_t *conn, relay_bcast_t *bc);
/* Non-local kind 10002 stored locally too: forward it without answering. */
bool acquire_forward_also(relay_bcast_t *bc);

#endif /* ACQUIRE_H_ */
