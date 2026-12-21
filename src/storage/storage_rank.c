/* storage_rank - deterministic named engagement policies and their local
 * top-K views (docs/ARCHITECTURE.md).
 *
 * Policy "reactors" (version 1): the score of a stored event is the number
 * of DISTINCT pubkeys, other than its author, that engaged positively with
 * it inside the window [t - W, t]:
 *   - a kind-7 reaction whose content is "+" or "" (NIP-25 like) or one of
 *     a short list of unambiguous positive emoji (RANK_POSITIVE_SQL);
 *     "-" (NIP-25 dislike) and every other reaction do NOT count - a
 *     reaction is not silently an upvote;
 *   - a kind-6 / kind-16 repost (NIP-18).
 * The target is the reaction's / repost's last e tag (NIP-25 / NIP-18), as
 * projected into event_ref (rel 3 / 4) by storage_project.c; each pubkey
 * counts once per target however often it reacts. Order: score DESC, then
 * created_at DESC, then id ASC (bytes = lowercase hex): fully deterministic
 * for a given database state and t.
 *
 * Names: "reactors-1h", "reactors-24h", "reactors-7d" (W = 1 h / 24 h /
 * 7 d). Clients ask for one through a NIP-50 search extension word,
 * "rank:<name>" (NIP-50: results in descending order of quality, limit
 * applied after sorting; relays ignore extensions they do not support), so
 * it is a plain REQ, no proprietary envelope.
 *
 * View: per name, the K (RANK_K) highest-scoring event seqs, computed on a
 * reader connection and reused for RANK_REFRESH_S seconds (t = the refresh
 * time). One reader refreshes at a time (single-flight); the others serve
 * the previous view meanwhile, or wait when there is none yet. Memory: K
 * seqs per name (8 KB). Queries recheck every candidate against the whole
 * filter in SQL by seq, so a deleted, expired or replaced event never comes
 * back from a view computed before it went. Needs the social projections
 * (projections = 1 or acquire = 1); without them the extension is ignored. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ng_config.h"
#include "storage_internal.h"

#define RANK_K          1000
#define RANK_REFRESH_S  60

/* NIP-25: "+" or "" = like. Emoji: only ones clients send as a "like". */
#define RANK_POSITIVE_SQL \
    "('+', '', '\xe2\x9d\xa4\xef\xb8\x8f', '\xe2\x9d\xa4', '\xf0\x9f\xa4\x99', '\xf0\x9f\x91\x8d', " \
    "'\xf0\x9f\x94\xa5', '\xf0\x9f\x92\x9c', '\xf0\x9f\xa7\xa1', '\xe2\x9a\xa1', '\xf0\x9f\xab\x82', '\xf0\x9f\x9a\x80')"
/* = + "" heart(+VS16) heart call-me thumbs-up fire purple-heart orange-heart zap people-hugging rocket */

static const char rank_sql[] =
    "SELECT t.seq, count(DISTINCT s.pubkey) AS n"
    " FROM event_ref r"
    " JOIN event s ON s.id = r.source"
    " JOIN event t ON t.id = r.target"
    " WHERE r.rel >= 3 AND r.created_at >= ?1 AND r.created_at <= ?2"
    "   AND s.pubkey != t.pubkey"
    "   AND (s.kind != 7 OR s.content IN " RANK_POSITIVE_SQL ")"
    " GROUP BY r.target"
    " ORDER BY n DESC, t.created_at DESC, t.id ASC"
    " LIMIT ?3";

typedef struct {
    const char *name;
    int64_t window;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int64_t at;              /* refresh time (0: never) */
    int64_t *seq;            /* RANK_K */
    int n;
    bool busy;
} rank_view_t;

static rank_view_t views[] = {
    { "reactors-1h",  3600,      PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, NULL, 0, false },
    { "reactors-24h", 86400,     PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, NULL, 0, false },
    { "reactors-7d",  7 * 86400, PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, NULL, 0, false },
};
#define NVIEWS ((int) (sizeof(views) / sizeof(views[0])))

int ngdb_rank_policy(const char *name) {
    if (ng_atomic_load(&ngdb_proj_mode) < NG_PROJ_FULL || !name) return -1;
    for (int i = 0; i < NVIEWS; i++)
        if (strcmp(views[i].name, name) == 0) return i;
    return -1;
}

static int compute(int64_t window, int64_t now, int64_t *out) {
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare(rank_sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "rank: SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        return -1;
    }
    sqlite3_bind_int64(st, 1, now - window);
    sqlite3_bind_int64(st, 2, now);
    sqlite3_bind_int(st, 3, RANK_K);
    int n = 0, rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && n < RANK_K) out[n++] = sqlite3_column_int64(st, 0);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
        fprintf(stderr, "rank: SQL error: %s\n", sqlite3_errmsg(ngdb_conn));
        n = -1;
    }
    sqlite3_finalize(st);
    return n;
}

/* Copy the view's seqs (best first) into out[RANK_K]; refresh it first
 * when stale (single-flight). Returns the count, -1 on error. */
int ngdb_rank_view(int policy, int64_t *out) {
    if (policy < 0 || policy >= NVIEWS || !ngdb_conn) return -1;
    rank_view_t *v = &views[policy];
    int64_t now = (int64_t) time(NULL);
    pthread_mutex_lock(&v->mu);
    while (v->busy && v->at == 0) pthread_cond_wait(&v->cv, &v->mu);   /* first view: wait for it */
    if (!v->busy && (v->at == 0 || now - v->at >= RANK_REFRESH_S || now < v->at)) {
        v->busy = true;
        pthread_mutex_unlock(&v->mu);
        int64_t *fresh = (int64_t *) malloc(RANK_K * sizeof(int64_t));
        int n = fresh ? compute(v->window, now, fresh) : -1;
        pthread_mutex_lock(&v->mu);
        if (n >= 0) { free(v->seq); v->seq = fresh; v->n = n; v->at = now; }
        else free(fresh);
        v->busy = false;
        pthread_cond_broadcast(&v->cv);
        if (n < 0 && v->at == 0) { pthread_mutex_unlock(&v->mu); return -1; }
    }
    int n = v->n;
    if (n > 0) memcpy(out, v->seq, (size_t) n * sizeof(int64_t));
    pthread_mutex_unlock(&v->mu);
    return n;
}

int ngdb_rank_k(void) { return RANK_K; }
