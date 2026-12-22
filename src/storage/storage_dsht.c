/* Durable events live in a single owner file. The temporary event view
 * lets the existing storage policies and queries see all local ranges. */
#include "storage_dsht.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dsht.h"
#include "event_tags.h"
#include "hex.h"
#include "json_lite.h"
#include "ng_config.h"
#include "storage_internal.h"

#define PARTS (NG_DSHT_PEERS + 1)
#define FILES (PARTS * 3)

typedef struct {
    uint8_t key[32];
    char path[PATH_MAX];
    int writer;
} shard_t;

typedef struct {
    shard_t shard[PARTS];
    int n, writers;
} layout_t;

typedef struct {
    struct { uint8_t key[32]; int writer; } shard[PARTS];
    int n;
} wf_layout_t;

static layout_t layout;
static pthread_mutex_t layout_mu = PTHREAD_MUTEX_INITIALIZER;
static ng_atomic_int generation;
static ng_atomic_int layout_epoch;
static NG_THREAD_LOCAL wf_layout_t wf_cache;
static NG_THREAD_LOCAL int wf_epoch;
static ng_atomic_llong shard_max_seq[PARTS];
static bool (*replica)(int, int);
static int directory_lock = -1;
static char legacy_path[PATH_MAX];
static NG_THREAD_LOCAL sqlite3 *connection;
static NG_THREAD_LOCAL int installed, attached, delete_count;
static NG_THREAD_LOCAL layout_t local;
static NG_THREAD_LOCAL int64_t tx_shard_max[PARTS];
static NG_THREAD_LOCAL bool tx_shard_dirty;
static NG_THREAD_LOCAL sqlite3_stmt *inserts[PARTS], *deletes[PARTS], *repl_sels[PARTS], *addr_del_sels[PARTS], *del_ids[PARTS], *read_seqs[PARTS], *read_ids[PARTS], *fts_feed_stmt;
static bool shard_name(const char *name);

static const char shard_sql[] =
    "CREATE TABLE IF NOT EXISTS event("
    " seq INTEGER PRIMARY KEY,id BLOB NOT NULL UNIQUE,pubkey BLOB NOT NULL,"
    " created_at INTEGER NOT NULL,kind INTEGER NOT NULL,tags TEXT NOT NULL,"
    " content TEXT NOT NULL,sig BLOB NOT NULL);"
    "CREATE INDEX IF NOT EXISTS pubkindtimeidx ON event(pubkey,kind,created_at DESC);"
    "CREATE INDEX IF NOT EXISTS timeidx ON event(created_at DESC);"
    "CREATE INDEX IF NOT EXISTS kindtimeidx ON event(kind,created_at DESC);"
    "CREATE TABLE IF NOT EXISTS projection_outbox("
    " seq INTEGER PRIMARY KEY,event_id BLOB NOT NULL CHECK (length(event_id) = 32),"
    " operation INTEGER NOT NULL,committed_at INTEGER NOT NULL);";

/* Deletion tombstones and public deletion evidence. Live events live in
 * main.event (keyed by seq) without duplicating every insert here. */
static const char journal_sql[] =
    "CREATE TABLE IF NOT EXISTS dsht_change("
    " ticket INTEGER PRIMARY KEY, id BLOB UNIQUE NOT NULL,"
    " author BLOB NOT NULL, removed INTEGER NOT NULL DEFAULT 0);"
    "DROP TRIGGER IF EXISTS range_insert;"
    "DROP TRIGGER IF EXISTS range_delete;"
    "CREATE TRIGGER range_delete AFTER DELETE ON main.event BEGIN"
    " INSERT OR REPLACE INTO dsht_change(ticket,id,author,removed) VALUES(OLD.seq,OLD.id,OLD.pubkey,CASE"
    " WHEN OLD.kind IN (0,1,3,7,10002,30023) AND NOT EXISTS"
    " (SELECT 1 FROM json_each(OLD.tags) WHERE json_extract(value,'$[0]') IN ('-','h'))"
    " THEN 2 ELSE 1 END); END;";

static bool run(sqlite3 *db, const char *sql) {
    if (sql && sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK) return true;
    fprintf(stderr, "dsht: %s\n", sql ? sqlite3_errmsg(db) : "out of memory");
    return false;
}

static bool prepare(sqlite3 *db, sqlite3_stmt **st, const char *sql) {
    if (sql && sqlite3_prepare_v2(db, sql, -1, st, NULL) == SQLITE_OK) return true;
    fprintf(stderr, "dsht: %s\n", sql ? sqlite3_errmsg(db) : "out of memory");
    return false;
}

static bool run_alloc(sqlite3 *db, char *sql) {
    bool ok = run(db, sql);
    sqlite3_free(sql);
    return ok;
}

static int owner_of(const layout_t *l, const uint8_t author[32]) {
    int first = 0, successor = -1;
    for (int i = 0; i < l->n; i++) {
        if (memcmp(l->shard[i].key, l->shard[first].key, 32) < 0) first = i;
        if (memcmp(l->shard[i].key, author, 32) >= 0 &&
            (successor < 0 || memcmp(l->shard[i].key, l->shard[successor].key, 32) < 0)) successor = i;
    }
    return successor < 0 ? first : successor;
}

static const char *schema(int i, char alias[16]) {
    if (!i) return "main";
    snprintf(alias, 16, "shard%d", i);
    return alias;
}

static bool attach(sqlite3 *db, const char *path, int i) {
    char alias[16];
    return run_alloc(db, sqlite3_mprintf("ATTACH DATABASE %Q AS %s", path, schema(i, alias)));
}

static bool set_journal_mode(sqlite3 *db, int i, const char *mode) {
    char alias[16];
    char *sql = sqlite3_mprintf("PRAGMA %s.journal_mode=%s", schema(i, alias), mode);
    sqlite3_stmt *st = NULL;
    bool ok = prepare(db, &st, sql) && sqlite3_step(st) == SQLITE_ROW &&
              sqlite3_column_text(st, 0) && !strcasecmp((const char *) sqlite3_column_text(st, 0), mode);
    sqlite3_finalize(st);
    sqlite3_free(sql);
    if (!ok) fprintf(stderr, "dsht: could not enable %s journal for shard %d\n", mode, i);
    return ok;
}

static bool set_rollback_journal(sqlite3 *db, int i) { return set_journal_mode(db, i, "DELETE"); }
static bool set_wal_journal(sqlite3 *db, int i) { return set_journal_mode(db, i, "WAL"); }

static bool lock_directory(const char *dir) {
    if (directory_lock >= 0) return true;
    directory_lock = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory_lock >= 0 && !flock(directory_lock, LOCK_EX | LOCK_NB)) return true;
    fprintf(stderr, "dsht: cannot lock %s: %s\n", dir, strerror(errno));
    if (directory_lock >= 0) close(directory_lock);
    directory_lock = -1;
    return false;
}

static bool table_exists(sqlite3 *db, int i, const char *name, bool *exists) {
    sqlite3_stmt *st = NULL;
    char alias[16];
    char *sql = sqlite3_mprintf("SELECT 1 FROM %s.sqlite_schema WHERE type='table' AND name=%Q", schema(i, alias), name);
    bool ok = prepare(db, &st, sql);
    int rc = ok ? sqlite3_step(st) : SQLITE_ERROR;
    *exists = rc == SQLITE_ROW;
    sqlite3_finalize(st);
    sqlite3_free(sql);
    return *exists || rc == SQLITE_DONE;
}

/* The previous layout wrote every accepted event to a separate database.
 * Copy that authoritative source into the self file before the first
 * rebalance. Keep the original as an offline recovery source. */
bool storage_dsht_migrate_legacy(sqlite3 *db) {
    const char *file = sqlite3_db_filename(db, "main");
    const char *base = file ? strrchr(file, '/') : NULL;
    if (!base || strlen(base + 1) != 71 || !shard_name(base + 1)) return false;
    char dir[PATH_MAX], legacy[PATH_MAX];
    int parent = (int) (base - file);
    if (snprintf(dir, sizeof dir, "%.*s", parent, file) >= (int) sizeof dir ||
        snprintf(legacy, sizeof legacy, "%s/catalog-%s", dir, base + 1) >= (int) sizeof legacy) return false;
    if (!lock_directory(dir)) return false;
    struct stat info;
    if (lstat(legacy, &info)) {
        if (errno != ENOENT) return false;
        bool derived;
        return table_exists(db, 0, "partition", &derived) && !derived;
    }
    if (!S_ISREG(info.st_mode)) return false;
    memcpy(legacy_path, legacy, strlen(legacy) + 1);

    bool has_meta;
    if (!table_exists(db, 0, "meta", &has_meta)) return false;
    if (has_meta) {
        sqlite3_stmt *st = NULL;
        if (!prepare(db, &st, "SELECT 1 FROM meta WHERE k='dsht_placement'")) return false;
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return rc == SQLITE_ROW;
    }
    sqlite3 *old = NULL;
    bool ok = sqlite3_open_v2(legacy, &old, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL) == SQLITE_OK;
    sqlite3_backup *backup = ok ? sqlite3_backup_init(db, "main", old, "main") : NULL;
    ok = backup && sqlite3_backup_step(backup, -1) == SQLITE_DONE;
    if (backup && sqlite3_backup_finish(backup) != SQLITE_OK) ok = false;
    sqlite3_close_v2(old);
    if (ok) fprintf(stderr, "dsht: importing legacy data from %s\n", legacy);
    return ok;
}

static bool archive_legacy(const char *dir) {
    if (!legacy_path[0]) return true;
    sqlite3 *old = NULL;
    bool ok = sqlite3_open_v2(legacy_path, &old, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, NULL) == SQLITE_OK &&
              set_rollback_journal(old, 0);
    sqlite3_close_v2(old);
    if (!ok) return false;
    char archive[PATH_MAX], dest[PATH_MAX];
    if (snprintf(archive, sizeof archive, "%s/retired-XXXXXX", dir) >= (int) sizeof archive ||
        !mkdtemp(archive) ||
        snprintf(dest, sizeof dest, "%s/previous-layout.sqlite", archive) >= (int) sizeof dest ||
        rename(legacy_path, dest)) return false;
    legacy_path[0] = 0;
    return true;
}

static void delete_event(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void) argc;
    const uint8_t *author = sqlite3_value_blob(argv[0]);
    sqlite3 *db = sqlite3_context_db_handle(ctx);
    if (!author || sqlite3_value_bytes(argv[0]) != 32) {
        sqlite3_result_error(ctx, "invalid shard author", -1);
        return;
    }
    int i = owner_of(&local, author);
    sqlite3_stmt **st = &deletes[i];
    if (!*st) {
        char alias[16];
        char *sql = sqlite3_mprintf("DELETE FROM %s.event WHERE seq=?1", schema(i, alias));
        bool ok = prepare(db, st, sql);
        sqlite3_free(sql);
        if (!ok) { sqlite3_result_error_code(ctx, sqlite3_errcode(db)); return; }
    }
    sqlite3_bind_value(*st, 1, argv[1]);
    int rc = sqlite3_step(*st);
    if (rc == SQLITE_DONE) delete_count += sqlite3_changes(db);
    sqlite3_reset(*st);
    sqlite3_clear_bindings(*st);
    if (rc != SQLITE_DONE) sqlite3_result_error_code(ctx, rc);
}

int storage_dsht_event_changes(void) {
    int count = delete_count;
    delete_count = 0;
    return local.n ? count : sqlite3_changes(ngdb_conn);
}

static void shard_deleted(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void) ctx;
    (void) argc;
    ngdb_shard_row_deleted(sqlite3_value_int64(argv[0]), sqlite3_value_int(argv[1]));
}

/* The derived local indexes already have insert/delete triggers for the
 * self shard. Install the same trigger bodies on the attached stores. */
static bool copy_triggers(sqlite3 *db, int n) {
    sqlite3_stmt *st = NULL;
    if (!prepare(db, &st, "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='event'"))
        return false;
    int rc;
    bool ok = true;
    while (ok && (rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *name = (const char *) sqlite3_column_text(st, 0);
        if (!strcmp(name, "range_insert") || !strcmp(name, "range_delete") ||
            !strcmp(name, "event_fts_delete") || !strcmp(name, "event_expiry_delete")) continue;
        const char *sql = (const char *) sqlite3_column_text(st, 1);
        const char *action = sql ? strstr(sql, " AFTER ") : NULL;
        const char *target = action ? strstr(action, " ON event") : NULL;
        size_t target_len = sizeof " ON event" - 1;
        if (!target && action) {
            target = strstr(action, " ON main.event");
            target_len = sizeof " ON main.event" - 1;
        }
        if (!target) { ok = false; break; }
        const char *body = target + target_len;
        const char *outbox = strstr(body, "INSERT INTO projection_outbox");
        for (int i = 1; i < n && ok; i++) {
            if (outbox) {
                ok = run_alloc(db, sqlite3_mprintf(
                    "CREATE TEMP TRIGGER \"shard%d_%w\" %.*s ON shard%d.event%.*sINSERT INTO shard%d.projection_outbox%s",
                    i, name, (int) (target - action), action, i,
                    (int) (outbox - body), body, i, outbox + sizeof "INSERT INTO projection_outbox" - 1));
            } else {
                ok = run_alloc(db, sqlite3_mprintf(
                    "CREATE TEMP TRIGGER \"shard%d_%w\" %.*s ON shard%d.event%s",
                    i, name, (int) (target - action), action, i, body));
            }
        }
    }
    sqlite3_finalize(st);
    for (int i = 1; i < n && ok; i++) {
        ok = run_alloc(db, sqlite3_mprintf(
            "CREATE TEMP TRIGGER shard%d_row_deleted AFTER DELETE ON shard%d.event "
            "BEGIN SELECT ng_dsht_row_deleted(old.seq,old.kind); END", i, i));
    }
    return ok && rc == SQLITE_DONE;
}

static bool detach_view(sqlite3 *db) {
    if (!local.n && !attached) return true;
    for (int i = 0; i < PARTS; i++) {
        sqlite3_finalize(inserts[i]); inserts[i] = NULL;
        sqlite3_finalize(deletes[i]); deletes[i] = NULL;
        sqlite3_finalize(repl_sels[i]); repl_sels[i] = NULL;
        sqlite3_finalize(addr_del_sels[i]); addr_del_sels[i] = NULL;
        sqlite3_finalize(del_ids[i]); del_ids[i] = NULL;
        sqlite3_finalize(read_seqs[i]); read_seqs[i] = NULL;
        sqlite3_finalize(read_ids[i]); read_ids[i] = NULL;
    }
    sqlite3_finalize(fts_feed_stmt); fts_feed_stmt = NULL;
    sqlite3_stmt *st = NULL;
    if (!prepare(db, &st, "SELECT name FROM temp.sqlite_schema WHERE type='trigger' AND name GLOB 'shard[0-9]*'"))
        return false;
    sqlite3_str *drops = sqlite3_str_new(db);
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW)
        sqlite3_str_appendf(drops, "DROP TRIGGER temp.\"%w\";", sqlite3_column_text(st, 0));
    sqlite3_finalize(st);
    char *sql = sqlite3_str_finish(drops);
    bool ok = rc == SQLITE_DONE && (!sql || run(db, sql));
    sqlite3_free(sql);
    if (!ok || !run(db, "DROP VIEW IF EXISTS temp.event; DROP VIEW IF EXISTS temp.dsht_change")) return false;
    while (attached) {
        if (!run_alloc(db, sqlite3_mprintf("DETACH DATABASE shard%d", attached))) return false;
        attached--;
    }
    local.n = 0;
    return true;
}

bool storage_dsht_sharded(void) { return ng_atomic_load(&generation) != 0; }

bool storage_dsht_refresh(void) {
    sqlite3 *db = ngdb_conn;
    int version = ng_atomic_load(&generation);
    if (!db) return false;
    if (!version || (connection == db && installed == version) || !sqlite3_get_autocommit(db)) return true;
    for (sqlite3_stmt *st = sqlite3_next_stmt(db, NULL); st; st = sqlite3_next_stmt(db, st))
        if (sqlite3_stmt_busy(st)) return true;
    if (connection != db) storage_dsht_thread_close();
    connection = db;
    pthread_mutex_lock(&layout_mu);
    bool ok = detach_view(db);
    bool writable = sqlite3_db_readonly(db, "main") == 0;
    int cache_kib = writable ? 262144 : (layout.n > 1 ? 65536 / layout.n : 65536);
    if (cache_kib < 8192) cache_kib = 8192;
    if (ok && !writable && layout.n > 1)
        run_alloc(db, sqlite3_mprintf("PRAGMA main.cache_size=-%d", cache_kib));
    for (int i = 1; ok && i < layout.n; i++) {
        ok = attach(db, layout.shard[i].path, i);
        if (ok) {
            attached++;
            char alias[16];
            run_alloc(db, sqlite3_mprintf("PRAGMA %s.cache_size=-%d", schema(i, alias), cache_kib));
        }
    }
    sqlite3_str *view = sqlite3_str_new(db);
    sqlite3_str_appendall(view, "CREATE TEMP VIEW event AS ");
    for (int i = 0; i < layout.n; i++) {
        char alias[16];
        sqlite3_str_appendf(view, "%sSELECT seq, " NGDB_EVENT_COLUMNS " FROM %s.event",
                            i ? " UNION ALL " : "", schema(i, alias));
    }
    sqlite3_str_appendall(view, ";CREATE TEMP VIEW dsht_change AS ");
    for (int i = 0; i < layout.n; i++) {
        char alias[16];
        sqlite3_str_appendf(view, "%sSELECT ticket,id,author,removed FROM %s.dsht_change",
                            i ? " UNION ALL " : "", schema(i, alias));
    }
    char *sql = sqlite3_str_finish(view);
    ok = ok && run(db, sql);
    sqlite3_free(sql);
    if (ok && writable) {
        ok = sqlite3_create_function(db, "ng_dsht_delete", 2, SQLITE_UTF8, NULL, delete_event, NULL, NULL) == SQLITE_OK &&
             sqlite3_create_function(db, "ng_dsht_row_deleted", 2, SQLITE_UTF8, NULL, shard_deleted, NULL, NULL) == SQLITE_OK &&
             run(db, "CREATE TEMP TRIGGER dsht_delete_event INSTEAD OF DELETE ON event "
                     "BEGIN SELECT ng_dsht_delete(old.pubkey,old.seq); END") &&
             copy_triggers(db, layout.n);
    }
    if (ok) {
        local = layout;
        installed = ng_atomic_load(&generation);
    }
    pthread_mutex_unlock(&layout_mu);
    return ok;
}

void storage_dsht_thread_close(void) {
    for (int i = 0; i < PARTS; i++) {
        sqlite3_finalize(inserts[i]); inserts[i] = NULL;
        sqlite3_finalize(deletes[i]); deletes[i] = NULL;
        sqlite3_finalize(repl_sels[i]); repl_sels[i] = NULL;
        sqlite3_finalize(addr_del_sels[i]); addr_del_sels[i] = NULL;
        sqlite3_finalize(del_ids[i]); del_ids[i] = NULL;
        sqlite3_finalize(read_seqs[i]); read_seqs[i] = NULL;
        sqlite3_finalize(read_ids[i]); read_ids[i] = NULL;
    }
    sqlite3_finalize(fts_feed_stmt); fts_feed_stmt = NULL;
    connection = NULL;
    installed = attached = delete_count = local.n = 0;
}

int storage_dsht_writer_count(void) { return local.writers; }

bool storage_dsht_ready(int required) {
    if (!storage_dsht_refresh() || local.writers != required) return false;
    int files = 0;
    for (int i = 0; i < local.n; ++i) {
        if (i && !local.shard[i].writer) continue;
        struct stat st;
        char alias[16];
        int moved = 0;
        if (lstat(local.shard[i].path, &st) || !S_ISREG(st.st_mode) || !st.st_size ||
            sqlite3_file_control(ngdb_conn, schema(i, alias), SQLITE_FCNTL_HAS_MOVED, &moved) != SQLITE_OK ||
            moved) return false;
        files++;
    }
    return files == required;
}

/* Reopen the last layout for the first WoT scan. These keys have no
 * network capabilities. Recheck admission before accepting clients. */
bool storage_dsht_restore_layout(ng_dsht_t *d) {
    sqlite3_stmt *st = NULL;
    if (!prepare(ngdb_conn, &st, "SELECT v FROM meta WHERE k='dsht_layout'")) return false;
    int rc = sqlite3_step(st);
    bool ok = rc == SQLITE_DONE;
    if (rc == SQLITE_ROW) {
        const char *keys = (const char *) sqlite3_column_text(st, 0);
        int len = sqlite3_column_bytes(st, 0);
        ok = keys && len >= 2 && len <= 2 + NG_DSHT_PEERS * 64 && (len - 2) % 64 == 0 &&
             keys[0] >= '0' && keys[0] <= '9' && keys[1] >= '0' && keys[1] <= '9';
        if (ok) {
            d->replicas = (keys[0] - '0') * 10 + keys[1] - '0';
            d->count = (len - 2) / 64;
            ok = d->replicas <= NG_DSHT_PEERS;
            for (int i = 0; ok && i < d->count; ++i) {
                ng_dsht_peer_t *p = &d->peers[i];
                memcpy(p->key, keys + 2 + 64 * i, 64);
                p->local_only = true;
                ok = hex_is(p->key, 64);
            }
        }
    }
    sqlite3_finalize(st);
    return ok;
}

int storage_dsht_writer(const char *author_hex) {
    uint8_t key[32];
    if (!local.n || !hex_decode(author_hex, 32, key)) return 0;
    return local.shard[owner_of(&local, key)].writer;
}

int storage_dsht_writer_for(const char *author_hex) {
    uint8_t key[32];
    if (!ng_atomic_load_explicit(&generation, NG_MO_ACQUIRE) || !author_hex || !hex_decode(author_hex, 32, key)) return 0;
    int ep = ng_atomic_load_explicit(&layout_epoch, NG_MO_ACQUIRE);
    if (wf_epoch != ep) {
        pthread_mutex_lock(&layout_mu);
        wf_cache.n = layout.n;
        for (int i = 0; i < layout.n; i++) {
            memcpy(wf_cache.shard[i].key, layout.shard[i].key, 32);
            wf_cache.shard[i].writer = layout.shard[i].writer;
        }
        wf_epoch = ng_atomic_load_explicit(&layout_epoch, NG_MO_RELAXED);
        pthread_mutex_unlock(&layout_mu);
    }
    if (!wf_cache.n) return 0;
    int first = 0, successor = -1;
    for (int i = 0; i < wf_cache.n; i++) {
        if (memcmp(wf_cache.shard[i].key, wf_cache.shard[first].key, 32) < 0) first = i;
        if (memcmp(wf_cache.shard[i].key, key, 32) >= 0 &&
            (successor < 0 || memcmp(wf_cache.shard[i].key, wf_cache.shard[successor].key, 32) < 0)) successor = i;
    }
    return wf_cache.shard[successor < 0 ? first : successor].writer;
}

sqlite3_stmt *storage_dsht_insert(const uint8_t author[32]) {
    int i = owner_of(&local, author);
    sqlite3_stmt **st = &inserts[i];
    if (!*st) {
        char alias[16];
        char *sql = sqlite3_mprintf("INSERT INTO %s.event (id,pubkey,created_at,kind,tags,content,sig,seq)"
                                  " VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING", schema(i, alias));
        bool ok = prepare(ngdb_conn, st, sql);
        sqlite3_free(sql);
        if (!ok) return NULL;
    }
    sqlite3_clear_bindings(*st);
    return *st;
}

sqlite3_stmt *storage_dsht_repl_sel(const uint8_t author[32]) {
    if (!storage_dsht_refresh() || !local.n) return NULL;
    int i = owner_of(&local, author);
    sqlite3_stmt **st = &repl_sels[i];
    if (!*st) {
        char alias[16];
        char *sql = sqlite3_mprintf("SELECT lower(hex(id)), created_at, tags FROM %s.event WHERE pubkey = ?1 AND kind = ?2", schema(i, alias));
        bool ok = prepare(ngdb_conn, st, sql);
        sqlite3_free(sql);
        if (!ok) return NULL;
    }
    sqlite3_clear_bindings(*st);
    return *st;
}

sqlite3_stmt *storage_dsht_addr_del_sel(const uint8_t author[32]) {
    if (!storage_dsht_refresh() || !local.n) return NULL;
    int i = owner_of(&local, author);
    sqlite3_stmt **st = &addr_del_sels[i];
    if (!*st) {
        char alias[16];
        char *sql = sqlite3_mprintf("SELECT tags FROM %s.event WHERE pubkey = ?1 AND kind = 5 AND created_at >= ?2", schema(i, alias));
        bool ok = prepare(ngdb_conn, st, sql);
        sqlite3_free(sql);
        if (!ok) return NULL;
    }
    sqlite3_clear_bindings(*st);
    return *st;
}

sqlite3_stmt *storage_dsht_del_id(const uint8_t author[32]) {
    if (!storage_dsht_refresh() || !local.n) return NULL;
    int i = owner_of(&local, author);
    sqlite3_stmt **st = &del_ids[i];
    if (!*st) {
        char alias[16];
        char *sql = sqlite3_mprintf("DELETE FROM %s.event WHERE id = ?1", schema(i, alias));
        bool ok = prepare(ngdb_conn, st, sql);
        sqlite3_free(sql);
        if (!ok) return NULL;
    }
    sqlite3_clear_bindings(*st);
    return *st;
}

static void move_owner(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void) argc;
    const uint8_t *key = sqlite3_value_blob(argv[0]);
    if (!key || sqlite3_value_bytes(argv[0]) != 32) sqlite3_result_error(ctx, "invalid shard author", -1);
    else sqlite3_result_int(ctx, owner_of(sqlite3_user_data(ctx), key));
}

static bool shard_init(const char *path) {
    sqlite3 *db = NULL;
    bool ok = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOFOLLOW, NULL) == SQLITE_OK;
    if (ok) {
        sqlite3_busy_timeout(db, 5000);
        const char *ps_env = getenv("NG_PAGE_SIZE");
        run_alloc(db, sqlite3_mprintf("PRAGMA page_size = %d", ps_env ? atoi(ps_env) : 2048));
        ok = set_wal_journal(db, 0) && run(db, "PRAGMA synchronous=FULL") &&
             run(db, shard_sql) && run(db, journal_sql);
    }
    sqlite3_close_v2(db);
    return ok;
}

static bool shard_name(const char *name) {
    if (!strncmp(name, "forward-", 8)) name += 8;
    return strlen(name) == 71 && hex_is(name, 64) && !strcmp(name + 64, ".sqlite");
}

static bool collect_old(const char *dir, const layout_t *next, char (*old)[PATH_MAX], int *extra) {
    DIR *files = opendir(dir);
    bool ok = files != NULL;
    struct dirent *ent;
    while (ok && (ent = readdir(files))) {
        if (!shard_name(ent->d_name)) continue;
        char path[PATH_MAX];
        if (snprintf(path, sizeof path, "%s/%s", dir, ent->d_name) >= (int) sizeof path) { ok = false; break; }
        int i = 0;
        while (i < next->n && strcmp(path, next->shard[i].path)) i++;
        if (i != next->n) continue;
        struct stat info;
        if (*extra >= FILES - PARTS || lstat(path, &info) || !S_ISREG(info.st_mode)) { ok = false; break; }
        strcpy(old[(*extra)++], path);
    }
    if (files) closedir(files);
    return ok;
}

static bool rebalance(const char *dir, const char *handoff, const layout_t *next, const char *view, bool first_view) {
    sqlite3 *db = NULL;
    char (*old)[PATH_MAX] = calloc(FILES - PARTS, PATH_MAX);
    if (!old) return false;
    int extra = 0;
    bool ok = collect_old(dir, next, old, &extra) && collect_old(handoff, next, old, &extra);
    ok = ok && sqlite3_open_v2(next->shard[0].path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, NULL) == SQLITE_OK;
    if (ok) {
        sqlite3_busy_timeout(db, 5000);
        sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, NULL);
        ok = sqlite3_create_function(db, "ng_dsht_owner", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC,
                                     (void *) next, move_owner, NULL, NULL) == SQLITE_OK;
    }
    for (int i = 1; ok && i < next->n + extra; i++) {
        const char *file = i < next->n ? next->shard[i].path : old[i - next->n];
        ok = (i < next->n || shard_init(file)) && attach(db, file, i) && set_wal_journal(db, i);
    }

    /* Move only the misplaced events. Rollback journals make the transfer
     * atomic across the source and destination files. Derived indexes are
     * keyed by seq and keep their entries as rows change files. */
    ok = ok && run(db, "BEGIN IMMEDIATE;"
        "CREATE TEMP TABLE move AS SELECT *,0 AS owner FROM main.event WHERE 0;"
        "CREATE TEMP TABLE move_change AS SELECT *,0 AS owner FROM main.dsht_change WHERE 0");
    if (ok && first_view) {
        /* Preserve suppression evidence from the old journal (tombstones only). */
        ok = run(db, "CREATE TEMP TABLE old_removed AS SELECT id,author,removed FROM main.dsht_change WHERE removed<>0;"
            "DELETE FROM main.dsht_change; DELETE FROM meta WHERE k='dsht_store';"
            "INSERT INTO main.dsht_change(ticket,id,author,removed)"
            " SELECT (SELECT coalesce(max(seq),0) FROM main.event)+rowid,id,author,removed FROM old_removed");
    }
    for (int i = 0; ok && i < next->n + extra; i++) {
        char a[16];
        const char *name = schema(i, a);
        int keep = i < next->n ? i : -1;
        bool derived = false;
        if (!table_exists(db, i, "partition", &derived)) { ok = false; break; }
        if (derived) {
            /* The old per-range files used journal tickets as rowids.
             * Copies of those rows are in the legacy authoritative store. */
            ok = legacy_path[0] &&
                 run_alloc(db, sqlite3_mprintf("DELETE FROM %s.event; DELETE FROM %s.dsht_change; DROP TABLE %s.partition",
                                               name, name, name));
            continue;
        }
        ok = run_alloc(db, sqlite3_mprintf(
            "INSERT INTO move SELECT *,ng_dsht_owner(pubkey) FROM %s.event WHERE ng_dsht_owner(pubkey)<>%d;"
            "DELETE FROM %s.event WHERE ng_dsht_owner(pubkey)<>%d;"
            "DELETE FROM %s.dsht_change WHERE id IN (SELECT id FROM move);"
            "INSERT INTO move_change SELECT *,ng_dsht_owner(author) FROM %s.dsht_change WHERE removed<>0 AND ng_dsht_owner(author)<>%d;"
            "DELETE FROM %s.dsht_change WHERE ng_dsht_owner(author)<>%d",
            name, keep, name, keep, name, name, keep, name, keep));
    }
    for (int i = 0; ok && i < next->n; i++) {
        char a[16];
        const char *name = schema(i, a);
        ok = run_alloc(db, sqlite3_mprintf(
            "INSERT OR IGNORE INTO %s.event SELECT seq,id,pubkey,created_at,kind,tags,content,sig FROM move WHERE owner=%d;"
            "INSERT OR IGNORE INTO %s.dsht_change SELECT ticket,id,author,removed FROM move_change WHERE owner=%d",
            name, i, name, i));
    }
    if (ok) {
        char keys[3 + NG_DSHT_PEERS * 64];
        snprintf(keys, sizeof keys, "%02d", next->writers - 1);
        for (int i = 1; i < next->n; i++) hex_encode(next->shard[i].key, 32, keys + 2 + 64 * (i - 1));
        ok = run_alloc(db, sqlite3_mprintf(
            "INSERT OR REPLACE INTO meta VALUES('dsht_layout',%Q),('dsht_placement',%Q);COMMIT", keys, view));
    }
    sqlite3_close_v2(db);
    if (ok && extra) {
        char archive[PATH_MAX];
        ok = snprintf(archive, sizeof archive, "%s/retired-XXXXXX", dir) < (int) sizeof archive && mkdtemp(archive);
        for (int i = 0; ok && i < extra; i++) {
            sqlite3 *ret = NULL;
            if (sqlite3_open_v2(old[i], &ret, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, NULL) == SQLITE_OK) {
                sqlite3_busy_timeout(ret, 5000);
                (void) set_rollback_journal(ret, 0);
            }
            sqlite3_close_v2(ret);
            char dest[PATH_MAX];
            ok = snprintf(dest, sizeof dest, "%s/%s%s", archive, strncmp(old[i], handoff, strlen(handoff)) ? "" : "handoff-",
                          strrchr(old[i], '/') + 1) < (int) sizeof dest &&
                 rename(old[i], dest) == 0;
        }
    }
    free(old);
    return ok;
}

bool storage_dsht_open(const char **keys, int count, const char *view, char instance[33],
                       bool (*holds)(int, int)) {
    if (!ngdb_conn || count < 1 || count > PARTS) return false;
    const char *main = sqlite3_db_filename(ngdb_conn, "main");
    const char *base = main ? strrchr(main, '/') : NULL;
    if (!base || (size_t) (base - main) >= PATH_MAX) return false;
    char dir[PATH_MAX];
    snprintf(dir, sizeof dir, "%.*s", (int) (base - main), main);
    if (!lock_directory(dir)) return false;
    char handoff[PATH_MAX];
    struct stat handoff_stat;
    if (snprintf(handoff, sizeof handoff, "%s/handoff", dir) >= (int) sizeof handoff ||
        (mkdir(handoff, 0700) && errno != EEXIST) ||
        lstat(handoff, &handoff_stat) || !S_ISDIR(handoff_stat.st_mode)) return false;
    layout_t next = {.n = count, .writers = 1};
    for (int i = 0; i < count; i++) {
        shard_t *p = &next.shard[i];
        if (i && holds(0, i)) p->writer = next.writers++;
        if (!hex_decode(keys[i], 32, p->key) ||
            snprintf(p->path, sizeof p->path, "%s/%s.sqlite", holds(0, i) ? dir : handoff, keys[i]) >= (int) sizeof p->path)
            return false;
    }
    if (strcmp(main, next.shard[0].path)) return false;
    bool startup = !storage_dsht_sharded();
    if (startup && !set_wal_journal(ngdb_conn, 0)) return false;
    if (!run(ngdb_conn, "DROP TRIGGER IF EXISTS main.dsht_insert; DROP TRIGGER IF EXISTS main.dsht_delete") ||
        !run(ngdb_conn, journal_sql)) return false;

    sqlite3_stmt *st = NULL;
    bool ok = prepare(ngdb_conn, &st, "SELECT v FROM meta WHERE k='dsht_placement'");
    int rc = ok ? sqlite3_step(st) : SQLITE_ERROR;
    bool changed = rc == SQLITE_DONE || (rc == SQLITE_ROW && strcmp((const char *) sqlite3_column_text(st, 0), view));
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) return false;
    for (int i = 1; i < count; i++) if (!shard_init(next.shard[i].path)) return false;
    if (changed && !rebalance(dir, handoff, &next, view, rc == SQLITE_DONE)) return false;

    pthread_mutex_lock(&layout_mu);
    layout = next;
    replica = holds;
    ng_atomic_store_explicit(&generation, ng_atomic_load(&generation) + 1, NG_MO_RELEASE);
    ng_atomic_fetch_add_explicit(&layout_epoch, 1, NG_MO_RELEASE);
    pthread_mutex_unlock(&layout_mu);
    if (!storage_dsht_refresh()) return false;

    for (int i = 0; i < PARTS; i++) {
        int64_t m = 0;
        if (i < local.n) {
            char alias[16];
            sqlite3_stmt *ms = NULL;
            char *sql = sqlite3_mprintf("SELECT coalesce(max(seq),0) FROM %s.event", schema(i, alias));
            if (sql && prepare(ngdb_conn, &ms, sql) && sqlite3_step(ms) == SQLITE_ROW)
                m = (int64_t) sqlite3_column_int64(ms, 0);
            sqlite3_finalize(ms);
            sqlite3_free(sql);
        }
        ng_atomic_store_explicit(&shard_max_seq[i], m, NG_MO_RELEASE);
    }

    if (!run(ngdb_conn, "INSERT OR IGNORE INTO meta VALUES('dsht_store',lower(hex(randomblob(16))))")) return false;
    st = NULL;
    ok = prepare(ngdb_conn, &st, "SELECT v FROM meta WHERE k='dsht_store'") &&
         sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 0) == 32;
    if (ok) {
        memcpy(instance, sqlite3_column_text(st, 0), 32);
        instance[32] = 0;
        ok = hex_is(instance, 32);
    }
    sqlite3_finalize(st);
    if (!ok || (startup && !ngdb_shard_index_start())) return false;
    if (startup && !archive_legacy(dir))
        fprintf(stderr, "dsht: leaving the offline recovery copy at %s\n", legacy_path);
    return true;
}

bool storage_dsht_disable(void) {
    if (!ngdb_conn) return true;
    return run(ngdb_conn, "DROP TRIGGER IF EXISTS dsht_insert; DROP TRIGGER IF EXISTS dsht_delete");
}

/* An acquisition reload leaves the SQLite connections serving. Release the
 * storage lock only when the backend itself closes. */
void storage_dsht_shutdown(void) {
    if (directory_lock >= 0) close(directory_lock);
    directory_lock = -1;
    legacy_path[0] = 0;
    pthread_mutex_lock(&layout_mu);
    layout.n = 0;
    ng_atomic_store_explicit(&generation, 0, NG_MO_RELEASE);
    ng_atomic_fetch_add_explicit(&layout_epoch, 1, NG_MO_RELEASE);
    pthread_mutex_unlock(&layout_mu);
}

void storage_dsht_seq_note(const uint8_t author[32], int64_t seq) {
    if (!local.n || !author || seq <= 0) return;
    int i = owner_of(&local, author);
    if (i >= 0 && i < PARTS && seq > tx_shard_max[i]) {
        tx_shard_max[i] = seq;
        tx_shard_dirty = true;
    }
}

void storage_dsht_seq_commit(void) {
    if (!tx_shard_dirty) return;
    for (int i = 0; i < PARTS; i++) {
        int64_t v = tx_shard_max[i];
        if (!v) continue;
        tx_shard_max[i] = 0;
        long long cur = ng_atomic_load_explicit(&shard_max_seq[i], NG_MO_RELAXED);
        while (v > cur && !ng_atomic_cas_weak_explicit(&shard_max_seq[i], &cur, v, NG_MO_RELEASE, NG_MO_RELAXED)) {}
    }
    tx_shard_dirty = false;
}

void storage_dsht_seq_rollback(void) {
    if (!tx_shard_dirty) return;
    memset(tx_shard_max, 0, sizeof tx_shard_max);
    tx_shard_dirty = false;
}

/* Lock-free max committed seq across all shards, clamped below any in-flight
 * uncommitted writer transaction so FTS never skips an uncommitted row. */
bool storage_dsht_max_seq(int64_t *out) {
    *out = 0;
    if (!ngdb_conn || !storage_dsht_refresh() || local.n < 1) return false;
    int64_t m = 0;
    for (int i = 0; i < local.n; i++) {
        int64_t v = (int64_t) ng_atomic_load_explicit(&shard_max_seq[i], NG_MO_ACQUIRE);
        if (v > m) m = v;
    }
    int64_t safe = storage_seq_head();
    if (safe < m) m = safe;
    *out = m;
    return true;
}

bool storage_dsht_fts_feed(int64_t after, int64_t upto) {
    if (!ngdb_conn || !storage_dsht_refresh() || local.n < 1) return false;
    if (!fts_feed_stmt) {
        sqlite3_str *q = sqlite3_str_new(ngdb_conn);
        sqlite3_str_appendall(q, "INSERT INTO event_fts (rowid, content) ");
        for (int i = 0; i < local.n; i++) {
            char alias[16];
            sqlite3_str_appendf(q, "%sSELECT seq, content FROM %s.event"
                                " WHERE seq > ?1 AND seq <= ?2 AND content != '' AND " NG_SEARCH_KIND_SQL("+kind"),
                                i ? " UNION ALL " : "", schema(i, alias));
        }
        char *sql = sqlite3_str_finish(q);
        bool ok = prepare(ngdb_conn, &fts_feed_stmt, sql);
        sqlite3_free(sql);
        if (!ok) return false;
    }
    sqlite3_bind_int64(fts_feed_stmt, 1, (sqlite3_int64) after);
    sqlite3_bind_int64(fts_feed_stmt, 2, (sqlite3_int64) upto);
    int rc = sqlite3_step(fts_feed_stmt);
    sqlite3_reset(fts_feed_stmt);
    return rc == SQLITE_DONE;
}

int storage_dsht_shard_count(void) {
    if (!storage_dsht_refresh()) return 0;
    return local.n;
}

const char *storage_dsht_schema_name(int i, char alias[16]) {
    return schema(i, alias);
}

const char *storage_dsht_author_table(const char *author_hex, char buf[24]) {
    uint8_t key[32];
    if (!local.n || !author_hex || !hex_decode(author_hex, 32, key)) return NULL;
    char alias[16];
    int i = owner_of(&local, key);
    snprintf(buf, 24, "%s.event", schema(i, alias));
    return buf;
}

int storage_dsht_pubkey_shard(const uint8_t pk[32]) {
    if (!local.n || !pk) return -1;
    return owner_of(&local, pk);
}

int storage_dsht_author_shard(const char *author_hex) {
    uint8_t key[32];
    if (!local.n || !author_hex || !hex_decode(author_hex, 32, key)) return -1;
    return owner_of(&local, key);
}

sqlite3_stmt *storage_dsht_read_seq(int i) {
    if (i < 0 || i >= local.n) return NULL;
    sqlite3_stmt **st = &read_seqs[i];
    if (!*st) {
        char alias[16];
        char *sql = sqlite3_mprintf("SELECT " NGDB_EVENT_COLUMNS " FROM %s.event WHERE seq=?1", schema(i, alias));
        bool ok = sql && sqlite3_prepare_v3(ngdb_conn, sql, -1, SQLITE_PREPARE_PERSISTENT, st, NULL) == SQLITE_OK;
        sqlite3_free(sql);
        if (!ok) { *st = NULL; return NULL; }
    }
    sqlite3_clear_bindings(*st);
    return *st;
}

sqlite3_stmt *storage_dsht_read_id(int i) {
    if (i < 0 || i >= local.n) return NULL;
    sqlite3_stmt **st = &read_ids[i];
    if (!*st) {
        char alias[16];
        char *sql = sqlite3_mprintf("SELECT " NGDB_EVENT_COLUMNS " FROM %s.event WHERE id=?1", schema(i, alias));
        bool ok = sql && sqlite3_prepare_v3(ngdb_conn, sql, -1, SQLITE_PREPARE_PERSISTENT, st, NULL) == SQLITE_OK;
        sqlite3_free(sql);
        if (!ok) { *st = NULL; return NULL; }
    }
    sqlite3_clear_bindings(*st);
    return *st;
}

void storage_dsht_checkpoint(bool idle) {
    if (!ngdb_conn || !local.n) return;
    int mode = idle ? SQLITE_CHECKPOINT_TRUNCATE : SQLITE_CHECKPOINT_PASSIVE;
    if (idle) sqlite3_busy_timeout(ngdb_conn, 0);
    for (int i = 0; i < local.n; i++) {
        /* While busy (!idle), replica writer threads checkpoint their own shards
         * between batches; main writer handles shard 0 and non-resident shards. */
        if (!idle && i > 0 && local.shard[i].writer > 0) continue;
        char alias[16];
        int log = 0, done = 0;
        (void) sqlite3_wal_checkpoint_v2(ngdb_conn, schema(i, alias), mode, &log, &done);
    }
    if (idle) sqlite3_busy_timeout(ngdb_conn, 1500);
}

void storage_dsht_checkpoint_shutdown(void) {
    if (!ngdb_conn || !storage_dsht_refresh() || !local.n) return;
    sqlite3_busy_timeout(ngdb_conn, 5000);
    for (int i = 0; i < local.n; i++) {
        char alias[16];
        const char *name = schema(i, alias);
        int log = 0, done = 0;
        int rc = sqlite3_wal_checkpoint_v2(ngdb_conn, name, SQLITE_CHECKPOINT_TRUNCATE, &log, &done);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "dsht: shutdown WAL truncate failed on %s: rc=%d (%s) log=%d done=%d\n",
                    name, rc, sqlite3_errmsg(ngdb_conn), log, done);
        }
    }
}

bool storage_dsht_public_deletion(const event_t *ev) {
    if (event_has_tag(ev, "a", NULL)) return false;
    sqlite3_stmt *st = NULL;
    if (!prepare(ngdb_conn, &st, "SELECT 1 FROM dsht_change WHERE id=unhex(?1) AND author=unhex(?2) AND removed=2")) return false;
    sqlite3_bind_text(st, 2, ev->pubkey, -1, SQLITE_STATIC);
    jstr_t tags = jl_str(ev->tags_json), k, t, value;
    bool found = false, ok = true;
    for (size_t off = 0; ok && (off = jl_next(tags, off, &k, &t)) != 0; ) {
        if (!tag_named(t, "e", &value)) continue;
        if (value.len != 66 || value.buf[0] != '"' || !hex_is(value.buf + 1, 64) ||
            jl_get_tok(t, "$[2]").buf) { ok = false; break; }
        sqlite3_bind_text(st, 1, value.buf + 1, 64, SQLITE_TRANSIENT);
        ok = sqlite3_step(st) == SQLITE_ROW;
        sqlite3_reset(st);
        found = true;
    }
    sqlite3_finalize(st);
    return found && ok;
}

int storage_dsht_scan(int peer, int64_t after, int max, storage_seq_cb cb, void *arg) {
    sqlite3_stmt *st = NULL, *rows[PARTS] = {0};
    if (!storage_dsht_refresh()) return -1;
    /* The cursor covers the global commit sequence. Read only this
     * destination's ranges and skip other committed tickets in one step. */
    int64_t head = storage_seq_head();
    if (head <= after) return 0;
    sqlite3_str *query = sqlite3_str_new(ngdb_conn);
    int branches = 0;
    for (int i = 0; i < local.n; i++) {
        if (!replica(peer, i)) continue;
        char alias[16];
        const char *s = schema(i, alias);
        sqlite3_str_appendf(query,
            "%sSELECT seq AS ticket,id,0 AS removed,%d FROM %s.event WHERE seq>?1 AND seq<=?2"
            " UNION ALL SELECT ticket,id,removed,%d FROM %s.dsht_change WHERE removed<>0 AND ticket>?1 AND ticket<=?2",
            branches++ ? " UNION ALL " : "", i, s, i, s);
    }
    if (branches) sqlite3_str_appendall(query, " ORDER BY ticket LIMIT ?3");
    char *sql = sqlite3_str_finish(query);
    if (!branches) { sqlite3_free(sql); cb(head, NULL, false, arg); return 1; }
    bool ok = prepare(ngdb_conn, &st, sql);
    sqlite3_free(sql);
    if (!ok) return -1;
    sqlite3_bind_int64(st, 1, after);
    sqlite3_bind_int64(st, 2, head);
    sqlite3_bind_int(st, 3, max);
    int n = 0, rc;
    bool stopped = false;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (sqlite3_column_bytes(st, 1) != 32) break;
        int64_t ticket = sqlite3_column_int64(st, 0);
        int owner = sqlite3_column_int(st, 3);
        sqlite3_stmt *get = rows[owner];
        event_t ev = {0};
        bool present = false;
        if (!sqlite3_column_int(st, 2)) {
            if (!get) {
                char alias[16];
                char *lookup = sqlite3_mprintf("SELECT " NGDB_EVENT_COLUMNS " FROM %s.event WHERE id=?1", schema(owner, alias));
                bool ready = prepare(ngdb_conn, &rows[owner], lookup);
                sqlite3_free(lookup);
                if (!ready) break;
                get = rows[owner];
            }
            sqlite3_bind_value(get, 1, sqlite3_column_value(st, 1));
            int r = sqlite3_step(get);
            if (r == SQLITE_ROW) {
                ngdb_row_event(get, &ev);
                present = dsht_public(&ev);
            } else if (r != SQLITE_DONE) break;
        }
        after = ticket;
        n++;
        bool more = cb(ticket, present ? &ev : NULL, false, arg);
        if (get) sqlite3_reset(get);
        if (!more) { stopped = true; rc = SQLITE_DONE; break; }
    }
    for (int i = 0; i < local.n; i++) sqlite3_finalize(rows[i]);
    sqlite3_finalize(st);
    if (rc == SQLITE_DONE && n < max && !stopped && after < head) {
        cb(head, NULL, false, arg);
        n++;
    }
    return rc == SQLITE_DONE ? n : -1;
}
