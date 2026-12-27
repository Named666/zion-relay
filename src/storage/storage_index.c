#include "storage_index.h"

#include <dirent.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sqlite3.h>

#include "hex.h"
#include "platform/ng_atomic.h"
#include "storage_internal.h"
#include "storage_dsht.h"
#include "ng_config.h"

#define POLL_MS 100
#define BATCH_MAX 4096
#define NOTES_MAX 65536

typedef struct note { struct note *next; uint8_t id[32], pk[32]; } note_t;
static note_t *notes_head, *notes_tail;
static int notes_n;
static pthread_mutex_t notes_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct { char path[PATH_MAX]; int64_t seq; } src_t;
static src_t *srcs;
static int n_srcs, cap_srcs;
static char base_dir[PATH_MAX];
static char base_file[PATH_MAX];

static sqlite3 *wdb;
static sqlite3_stmt *w_ins, *w_author, *w_aid;
static uint8_t cache_pk[32];
static sqlite3_int64 cache_aid;
static bool cache_ok;
static pthread_t th;
static bool running;
static ng_atomic_int stop_flag;

static NG_THREAD_LOCAL sqlite3 *rdb;
static NG_THREAD_LOCAL sqlite3_stmt *r_sel, *r_begin, *r_commit;
static char index_path[PATH_MAX];

static bool is_hex64(const char *s) { return s && strlen(s) == 64 && hex_is(s, 64); }

static bool shard_file(const char *name) {
    if (!strncmp(name, "forward-", 8)) name += 8;
    return strlen(name) == 71 && hex_is(name, 64) && !strcmp(name + 64, ".sqlite");
}

static src_t *src_get(const char *path) {
    for (int i = 0; i < n_srcs; i++) if (!strcmp(srcs[i].path, path)) return &srcs[i];
    if (n_srcs == cap_srcs) {
        int nc = cap_srcs ? cap_srcs * 2 : 8;
        src_t *n = realloc(srcs, sizeof *n * (size_t) nc);
        if (!n) return NULL;
        srcs = n; cap_srcs = nc;
    }
    src_t *s = &srcs[n_srcs++];
    memset(s, 0, sizeof *s);
    snprintf(s->path, sizeof s->path, "%s", path);
    return s;
}

static bool insert_pair(const uint8_t id[32], const uint8_t pk[32]) {
    sqlite3_int64 aid;
    if (cache_ok && !memcmp(cache_pk, pk, 32)) aid = cache_aid;
    else {
        sqlite3_bind_blob(w_author, 1, pk, 32, SQLITE_STATIC);
        int rc = sqlite3_step(w_author);
        sqlite3_reset(w_author);
        if (rc != SQLITE_DONE) return false;
        sqlite3_bind_blob(w_aid, 1, pk, 32, SQLITE_STATIC);
        rc = sqlite3_step(w_aid);
        bool got = rc == SQLITE_ROW;
        if (got) aid = sqlite3_column_int64(w_aid, 0);
        sqlite3_reset(w_aid);
        if (!got) return false;
        memcpy(cache_pk, pk, 32);
        cache_aid = aid;
        cache_ok = true;
    }
    sqlite3_bind_blob(w_ins, 1, id, 32, SQLITE_STATIC);
    sqlite3_bind_int64(w_ins, 2, aid);
    int rc = sqlite3_step(w_ins);
    sqlite3_reset(w_ins);
    return rc == SQLITE_DONE;
}

/* Scan one source file for committed rows past its last seen seq. */
static void scan_src(const char *path) {
    src_t *s = src_get(path);
    if (!s) return;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL) != SQLITE_OK) {
        sqlite3_close_v2(db);
        return;
    }
    sqlite3_busy_timeout(db, 1000);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT seq, id, pubkey FROM event WHERE seq > ?1 ORDER BY seq", -1, &st, NULL) != SQLITE_OK) {
        sqlite3_close_v2(db);
        return;
    }
    int64_t from = s->seq;
    for (;;) {
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, from);
        int rc = sqlite3_step(st);
        if (rc != SQLITE_ROW) break;
        int n = 0;
        bool ok = sqlite3_exec(wdb, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
        int64_t last = from;
        while (ok && rc == SQLITE_ROW) {
            if (sqlite3_column_bytes(st, 1) == 32 && sqlite3_column_bytes(st, 2) == 32)
                ok = insert_pair(sqlite3_column_blob(st, 1), sqlite3_column_blob(st, 2));
            last = sqlite3_column_int64(st, 0);
            n++;
            if (n >= BATCH_MAX) break;
            rc = sqlite3_step(st);
        }
        if (ok) ok = sqlite3_exec(wdb, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
        if (!ok) { sqlite3_exec(wdb, "ROLLBACK", NULL, NULL, NULL); cache_ok = false; }
        else { from = last; s->seq = last; }
        if (!ok || n < BATCH_MAX) break;
    }
    sqlite3_finalize(st);
    sqlite3_close_v2(db);
}

static void scan_dir(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!shard_file(e->d_name)) continue;
        char p[PATH_MAX];
        if (snprintf(p, sizeof p, "%s/%s", dir, e->d_name) < (int) sizeof p) scan_src(p);
    }
    closedir(d);
}

static void scan_all(void) {
    if (!storage_dsht_sharded()) { scan_src(base_file); return; }
    scan_dir(base_dir);
    char h[PATH_MAX];
    if (snprintf(h, sizeof h, "%s/handoff", base_dir) < (int) sizeof h) scan_dir(h);
}

static void drain_notes(void) {
    pthread_mutex_lock(&notes_mu);
    note_t *list = notes_head;
    notes_head = notes_tail = NULL;
    notes_n = 0;
    pthread_mutex_unlock(&notes_mu);
    if (!list) return;
    bool ok = sqlite3_exec(wdb, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
    for (note_t *n = list; ok && n; n = n->next) ok = insert_pair(n->id, n->pk);
    if (ok) ok = sqlite3_exec(wdb, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
    if (!ok) { sqlite3_exec(wdb, "ROLLBACK", NULL, NULL, NULL); cache_ok = false; }
    while (list) { note_t *n = list->next; free(list); list = n; }
}

static void *index_thread(void *arg) {
    (void) arg;
    struct timespec ts = { 0, POLL_MS * 1000000L };
    for (;;) {
        bool stop = ng_atomic_load(&stop_flag);
        drain_notes();
        scan_all();
        if (stop) { drain_notes(); break; }
        nanosleep(&ts, NULL);
    }
    return NULL;
}

void storage_index_note(const char *id_hex, const char *pubkey_hex) {
    if (!running || !is_hex64(id_hex) || !is_hex64(pubkey_hex)) return;
    note_t *n = malloc(sizeof *n);
    if (!n) return;
    if (!hex_decode(id_hex, 32, n->id) || !ng_parse_pubkey_32(pubkey_hex, n->pk)) { free(n); return; }
    n->next = NULL;
    pthread_mutex_lock(&notes_mu);
    if (notes_n >= NOTES_MAX) { pthread_mutex_unlock(&notes_mu); free(n); return; }
    if (notes_tail) notes_tail->next = n; else notes_head = n;
    notes_tail = n;
    notes_n++;
    pthread_mutex_unlock(&notes_mu);
}

static void writer_close(void) {
    sqlite3_finalize(w_ins); w_ins = NULL;
    sqlite3_finalize(w_author); w_author = NULL;
    sqlite3_finalize(w_aid); w_aid = NULL;
    sqlite3_close_v2(wdb); wdb = NULL;
}

void storage_index_thread_close(void) {
    sqlite3_finalize(r_sel); r_sel = NULL;
    sqlite3_finalize(r_begin); r_begin = NULL;
    sqlite3_finalize(r_commit); r_commit = NULL;
    sqlite3_close_v2(rdb); rdb = NULL;
}

void storage_index_start(void) {
    if (running || !ngdb_conn) return;
    const char *main = sqlite3_db_filename(ngdb_conn, "main");
    if (!main || !*main || !strncmp(main, "file::memory:", 13)) return;
    const char *slash = strrchr(main, '/');
    if (slash) snprintf(base_dir, sizeof base_dir, "%.*s", (int) (slash - main), main);
    else snprintf(base_dir, sizeof base_dir, ".");
    if (!base_dir[0]) snprintf(base_dir, sizeof base_dir, "/");
    snprintf(base_file, sizeof base_file, "%s", main);
    if (snprintf(index_path, sizeof index_path, "%s/index.sqlite", base_dir) >= (int) sizeof index_path) return;
    if (sqlite3_open_v2(index_path, &wdb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOFOLLOW, NULL) != SQLITE_OK) {
        fprintf(stderr, "index: cannot open %s: %s\n", index_path, sqlite3_errmsg(wdb));
        writer_close(); index_path[0] = '\0';
        return;
    }
    sqlite3_busy_timeout(wdb, 5000);
    char *err = NULL;
    if (sqlite3_exec(wdb,
            "PRAGMA journal_mode=WAL;"
            "PRAGMA synchronous=FULL;"
            "CREATE TABLE IF NOT EXISTS author ("
            " id INTEGER PRIMARY KEY,"
            " author_id BLOB NOT NULL UNIQUE CHECK (length(author_id) = 32));"
            "CREATE TABLE IF NOT EXISTS event_author ("
            " event_id BLOB NOT NULL PRIMARY KEY CHECK (length(event_id) = 32),"
            " author_row INTEGER NOT NULL REFERENCES author(id)) WITHOUT ROWID;"
            "CREATE INDEX IF NOT EXISTS event_author_arow ON event_author(author_row, event_id);",
            NULL, NULL, &err) != SQLITE_OK ||
        sqlite3_prepare_v2(wdb, "INSERT OR IGNORE INTO author(author_id) VALUES(?1)", -1, &w_author, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(wdb, "SELECT id FROM author WHERE author_id = ?1", -1, &w_aid, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(wdb, "INSERT OR IGNORE INTO event_author(event_id, author_row) VALUES(?1, ?2)", -1, &w_ins, NULL) != SQLITE_OK) {
        fprintf(stderr, "index: setup failed: %s\n", err ? err : sqlite3_errmsg(wdb));
        sqlite3_free(err);
        writer_close(); index_path[0] = '\0';
        return;
    }
    n_srcs = 0;
    cache_ok = false;
    ng_atomic_store(&stop_flag, 0);
    running = pthread_create(&th, NULL, index_thread, NULL) == 0;
    if (!running) { writer_close(); index_path[0] = '\0'; }
}

void storage_index_stop(void) {
    storage_index_thread_close();
    if (!running) return;
    ng_atomic_store(&stop_flag, 1);
    pthread_join(th, NULL);
    running = false;
    int log = 0, done = 0;
    int rc = sqlite3_wal_checkpoint_v2(wdb, NULL, SQLITE_CHECKPOINT_TRUNCATE, &log, &done);
    if (rc != SQLITE_OK)
        fprintf(stderr, "index: shutdown WAL truncate failed: rc=%d (%s)\n", rc, sqlite3_errmsg(wdb));
    writer_close();
    free(srcs); srcs = NULL; n_srcs = cap_srcs = 0;
}

static bool ensure_reader(void) {
    if (!index_path[0]) return false;
    if (!rdb) {
        if (sqlite3_open_v2(index_path, &rdb, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL) != SQLITE_OK) {
            sqlite3_close_v2(rdb); rdb = NULL;
            return false;
        }
        sqlite3_busy_timeout(rdb, 1000);
    }
    if (!r_sel && sqlite3_prepare_v3(rdb,
            "SELECT a.author_id FROM event_author e JOIN author a ON a.id = e.author_row WHERE e.event_id = ?1",
            -1, SQLITE_PREPARE_PERSISTENT, &r_sel, NULL) != SQLITE_OK)
        return false;
    if (!r_begin && sqlite3_prepare_v3(rdb, "BEGIN", -1, SQLITE_PREPARE_PERSISTENT, &r_begin, NULL) != SQLITE_OK)
        return false;
    if (!r_commit && sqlite3_prepare_v3(rdb, "COMMIT", -1, SQLITE_PREPARE_PERSISTENT, &r_commit, NULL) != SQLITE_OK)
        return false;
    return true;
}

bool storage_index_author(const char *id_hex, char author_hex[65]) {
    if (!is_hex64(id_hex) || !ensure_reader()) return false;
    uint8_t id[32];
    if (!hex_decode(id_hex, 32, id)) return false;
    sqlite3_bind_blob(r_sel, 1, id, 32, SQLITE_STATIC);
    bool found = false;
    if (sqlite3_step(r_sel) == SQLITE_ROW && sqlite3_column_bytes(r_sel, 0) == 32) {
        hex_encode(sqlite3_column_blob(r_sel, 0), 32, author_hex);
        found = true;
    }
    sqlite3_reset(r_sel);
    return found;
}

void storage_index_authors_batch(const char *const *ids, size_t n, uint8_t (*authors)[32], bool *found) {
    if (!n || !found) return;
    memset(found, 0, n * sizeof(*found));
    if (!ids || !authors || !ensure_reader()) return;
    bool in_tx = sqlite3_step(r_begin) == SQLITE_DONE;
    sqlite3_reset(r_begin);
    for (size_t i = 0; i < n; i++) {
        uint8_t id[32];
        if (!is_hex64(ids[i]) || !hex_decode(ids[i], 32, id)) continue;
        sqlite3_bind_blob(r_sel, 1, id, 32, SQLITE_STATIC);
        if (sqlite3_step(r_sel) == SQLITE_ROW && sqlite3_column_bytes(r_sel, 0) == 32) {
            memcpy(authors[i], sqlite3_column_blob(r_sel, 0), 32);
            found[i] = true;
        }
        sqlite3_reset(r_sel);
    }
    if (in_tx) {
        sqlite3_step(r_commit);
        sqlite3_reset(r_commit);
    }
}
