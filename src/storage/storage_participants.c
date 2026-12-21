#include "known_participants.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hex.h"
#include "nips/wot.h"
#include "nips/nip86.h"
#include "storage_internal.h"

#define DICTIONARY "known_participants.dict"

bool known_participants_path(char *path, size_t cap) {
    const char *db = ngdb_conn ? sqlite3_db_filename(ngdb_conn, "main") : NULL;
    const char *base = db ? strrchr(db, '/') : NULL;
    int n;
    if (!base) {
        n = snprintf(path, cap, "storage/" DICTIONARY);
    } else {
        size_t parent = (size_t) (base - db);
        static const char storage[] = "/storage";
        bool in_storage = parent >= sizeof storage - 1 &&
                          !memcmp(base - (sizeof storage - 1), storage, sizeof storage - 1);
        if (parent > INT_MAX) return false;
        n = snprintf(path, cap, "%.*s%s/" DICTIONARY, (int) parent, db, in_storage ? "" : storage);
    }
    return n >= 0 && (size_t) n < cap;
}

static bool same_endpoint(const char *line, size_t len, const char *url) {
    char canonical[256];
    return len >= 66 && !memchr(line, '\0', len) && line[64] == ':' &&
           hex_is(line, 64) && storage_relay_url_canon(line + 65, canonical, sizeof canonical) &&
           !strcmp(url, canonical);
}

/* Caller holds the lock across this read/modify/rename, so simultaneous
 * observations cannot discard each other's entries. */
static bool upsert(const char *path, const char *url, const char *entry, int directory) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 && errno != ENOENT) return false;
    FILE *in = NULL;
    if (fd >= 0) {
        struct stat s;
        if (fstat(fd, &s) || !S_ISREG(s.st_mode) || !(in = fdopen(fd, "r"))) {
            close(fd);
            return false;
        }
    }

    char temp[PATH_MAX];
    int n = snprintf(temp, sizeof temp, "%s.XXXXXX", path);
    int out_fd = n >= 0 && (size_t) n < sizeof temp ? mkstemp(temp) : -1;
    FILE *out = out_fd >= 0 ? fdopen(out_fd, "w") : NULL;
    bool ok = out != NULL, found = false, changed = false, ended = true;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    while (ok && in && (len = getline(&line, &cap, in)) >= 0) {
        if (same_endpoint(line, (size_t) len, url)) {
            if (!found) {
                ok = !entry || fputs(entry, out) >= 0;
                found = true;
                changed = !entry || strcmp(line, entry) != 0;
                ended = true;
            } else changed = true;
        } else {
            ok = fwrite(line, 1, (size_t) len, out) == (size_t) len;
            ended = len == 0 || line[len - 1] == '\n';
        }
    }
    free(line);
    if (in) {
        ok = ok && feof(in) && !ferror(in);
        if (fclose(in)) ok = false;
    }
    if (ok && !found && entry) {
        changed = true;
        ok = (ended || fputc('\n', out) != EOF) && fputs(entry, out) >= 0;
    }
    if (out) {
        if (ok && changed && (fflush(out) || fsync(out_fd))) ok = false;
        if (fclose(out)) ok = false;
    } else if (out_fd >= 0) close(out_fd);
    if (out_fd < 0) return false;
    if (ok && changed && rename(temp, path) == 0) return fsync(directory) == 0;
    unlink(temp);
    return ok && !changed;
}

bool known_participants_record(const char *path, const uint8_t key[32], const char *url) {
    char canonical[256];
    if (!storage_relay_url_canon(url, canonical, sizeof canonical) ||
        strncmp(canonical, "wss://", 6)) return false;
    const char *base = strrchr(path, '/');
    if (!base) return false;
    char parent[PATH_MAX], lock_path[PATH_MAX];
    size_t parent_len = (size_t) (base - path);
    if (parent_len >= sizeof parent) return false;
    memcpy(parent, path, parent_len);
    parent[parent_len] = '\0';
    int n = snprintf(lock_path, sizeof lock_path, "%s/.known_participants.lock", parent);
    if (n < 0 || (size_t) n >= sizeof lock_path || (mkdir(parent, 0700) && errno != EEXIST)) return false;
    int dir = open(parent, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (dir < 0) return false;

    int lock = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    char hex[65], entry[64 + 1 + sizeof canonical + 1];
    if (key) {
        hex_encode(key, 32, hex);
        snprintf(entry, sizeof entry, "%s:%s\n", hex, canonical);
    }
    bool ok = lock >= 0 && flock(lock, LOCK_EX) == 0 && upsert(path, canonical, key ? entry : NULL, dir);
    if (lock >= 0) close(lock);
    close(dir);
    return ok;
}

bool participant_observe(int64_t id, const uint8_t *key, const uint8_t *owner, bool verified, bool storage) {
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare("INSERT OR REPLACE INTO relay_identity VALUES(?,?,?,?,?)", -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int64(st, 1, id);
    sqlite3_bind_blob(st, 2, key, 32, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, owner, 32, SQLITE_STATIC);
    sqlite3_bind_int(st, 4, verified);
    sqlite3_bind_int(st, 5, storage);
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

static bool trusted(const char *key) {
    return key && *key && !nip86_pubkey_ban_reason(key) && wot_trusted(key);
}

/* The signer of a follow-list hint can differ from the hinted pubkey.
 * Use only surviving, unexpired signed rows. Merely receiving an event
 * from a server does not imply that its author vouched for the server. */
static bool vouched(int64_t id, bool *error) {
    if (!wot_enforced()) return true;
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare(
        "SELECT lower(hex(e.pubkey)) FROM author_relay a JOIN event e ON e.id=a.evidence_event_id"
        " WHERE a.relay_id=? AND ((a.evidence_kind=1 AND e.kind=10002) OR"
        " (a.evidence_kind=2 AND e.kind=3) OR a.evidence_kind=3)"
        " AND (a.expires_at IS NULL OR a.expires_at>unixepoch())"
        " AND NOT EXISTS (SELECT 1 FROM event_expiry x WHERE x.seq=e.seq AND x.at<=unixepoch())",
        -1, &st, NULL) != SQLITE_OK) {
        *error = true;
        return false;
    }
    sqlite3_bind_int64(st, 1, id);
    bool ok = false;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (trusted((const char *) sqlite3_column_text(st, 0))) { ok = true; break; }
    }
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) *error = true;
    sqlite3_finalize(st);
    return ok;
}

bool participant_vouched(int64_t id) {
    bool error = false;
    return vouched(id, &error);
}

static bool admitted(int64_t id, const char *key, const char *owner, bool *error) {
    if (!key || strlen(key) != 64 || nip86_pubkey_ban_reason(key) ||
        (owner && *owner && nip86_pubkey_ban_reason(owner))) return false;
    return !wot_enforced() || trusted(key) || trusted(owner) || vouched(id, error);
}

bool participant_pin(const char *url, const char *key, bool *error) {
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare("SELECT r.relay_id,lower(hex(i.operator)),lower(hex(i.identity))"
                     " FROM relay_source r LEFT JOIN relay_identity i USING(relay_id)"
                     " WHERE r.canonical_url=?", -1, &st, NULL) != SQLITE_OK) {
        *error = true;
        return false;
    }
    sqlite3_bind_text(st, 1, url, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) *error = true;
    bool ok = rc == SQLITE_DONE && admitted(-1, key, NULL, error);
    if (rc == SQLITE_ROW) {
        const char *observed = (const char *) sqlite3_column_text(st, 2);
        ok = admitted(sqlite3_column_int64(st, 0), key,
                      observed && !strcmp(observed, key) ? (const char *) sqlite3_column_text(st, 1) : NULL, error);
    }
    sqlite3_finalize(st);
    return ok;
}

/* Rebuild the admitted view from the current graph, including revocations.
 * A dictionary is a diagnostic export. Never read authority back from it. */
bool participants_refresh(const char *path, participant_fn add, void *arg, bool *changed) {
    bool locked = false;
    if (ngdb_conn && sqlite3_get_autocommit(ngdb_conn)) {
        if (sqlite3_exec(ngdb_conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return false;
        locked = true;
    }
    sqlite3_stmt *st = NULL;
    if (ngdb_prepare("SELECT r.relay_id,r.canonical_url,r.node_key,i.identity,lower(hex(i.identity)),"
                     " lower(hex(i.operator)),i.verified,i.storage FROM relay_source r"
                     " LEFT JOIN relay_identity i USING(relay_id)"
                     " WHERE r.node_key IS NOT NULL OR i.identity IS NOT NULL ORDER BY i.storage DESC,r.relay_id",
                     -1, &st, NULL) != SQLITE_OK) {
        if (locked) sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
        return false;
    }
    int rc;
    bool ok = true;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(st, 0);
        const char *url = (const char *) sqlite3_column_text(st, 1);
        const uint8_t *old = sqlite3_column_blob(st, 2);
        const uint8_t *key = sqlite3_column_blob(st, 3);
        const char *hex = (const char *) sqlite3_column_text(st, 4);
        const char *owner = (const char *) sqlite3_column_text(st, 5);
        bool error = false;
        bool allow = key && sqlite3_column_bytes(st, 3) == 32 && admitted(id, hex, owner, &error);
        if (error) { ok = false; break; }
        if (allow ? (!old || memcmp(old, key, 32)) : old != NULL) {
            if (ngdb_relay_key(id, allow ? key : NULL) != NG_OK) { ok = false; break; }
            *changed = true;
            if (path[0] && !strncmp(url, "wss://", 6) && (!allow || sqlite3_column_int(st, 6)) &&
                !known_participants_record(path, allow ? key : NULL, url))
                fprintf(stderr, "acquire: cannot update %s for %s\n", path, url);
        }
        if (allow && add && sqlite3_column_int(st, 6)) add(url, hex, sqlite3_column_int(st, 7) != 0, arg);
    }
    sqlite3_finalize(st);
    bool done = ok && rc == SQLITE_DONE;
    if (locked) {
        if (done) done = sqlite3_exec(ngdb_conn, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
        else sqlite3_exec(ngdb_conn, "ROLLBACK", NULL, NULL, NULL);
    }
    return done;
}
