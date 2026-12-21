#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "nips/nip_registry.h"
#include "ng_config.h"
#include "crypto.h"
#include "server.h"
#include "storage.h"
#include "ratelimit.h"
#include "acquire.h"
#include "dsht.h"
#include "projector.h"
#include "storage_index.h"
#include "qcache.h"
#include "segment.h"
#include "relay_core.h"
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include "platform/ng_atomic.h"

static storage_context_t storage_ctx = {0};
static const char storage_directory[] = "./storage";

static bool valid_self_shard(const char *shard, const char *self) {
    if (!strncmp(shard, "file:", 5)) return false;
    const char *base = strrchr(shard, '/');
    char filename[sizeof ".sqlite" + 64];
    snprintf(filename, sizeof filename, "%s.sqlite", self);
    if (!base || strcmp(base + 1, filename)) return false;
    size_t parent = (size_t) (base - shard);
    size_t component = sizeof "storage" - 1;
    if (parent < component || memcmp(base - component, "storage", component) ||
        (parent > component && shard[parent - component - 1] != '/')) return false;
    return true;
}

static bool dsht_layout(const char *shard, const char *self) {
    if (!valid_self_shard(shard, self)) {
        fprintf(stderr, "dsht: use a file path ending in storage/%s.sqlite\n", self);
        return false;
    }
    return true;
}

static bool parse_int(const char *text, int *value) {
    char *end;
    long parsed;
    if (!text || !*text) return false;
    parsed = strtol(text, &end, 10);
    if (*end || parsed < INT_MIN || parsed > INT_MAX) return false;
    *value = (int) parsed;
    return true;
}

/* ---------------------------------------------------------- config ----
 * Startup: read_config (defaults, file, overrides) -> apply_startup (the
 * settings read once) -> apply_policy -> ng_config_publish. A reload
 * (config_watch: file change or SIGHUP) runs the same read, keeps the
 * startup-only settings, applies the policy and publishes the new snapshot.
 * Acquisition sessions are rebuilt when their settings change. */
static ng_config_t cfg;                 /* the startup config (main thread) */
static const char *config_path = "zionrelay.conf";
static bool config_required;
/* Environment / command-line values override the file, on every read. */
static const char *over_url;
static int over_pow = -1, over_lower = -1, over_upper = -1;

static bool read_config(ng_config_t *c) {
    ng_config_error_t err;
    ng_config_defaults(c);
    ng_status_t st = ng_config_load(c, config_path, config_required, &err);
    if (st == NG_E_IO && err.line == 0) { perror(config_path); return false; }
    if (st != NG_OK) {
        fprintf(stderr, "%s:%u: invalid config line%s%s%s: %s (see zionrelay.conf for keys and values)\n",
                config_path, err.line, err.key[0] ? " (key '" : "", err.key, err.key[0] ? "')" : "",
                ng_status_str(st));
        return false;
    }
    ng_relay_info_t *info = &c->info;
    if (over_url) snprintf(info->relay_url, sizeof(info->relay_url), "%s", over_url);
    if (over_pow >= 0) info->min_pow_difficulty = over_pow;
    if (over_lower >= 0) info->created_at_lower_limit = over_lower;
    if (over_upper >= 0) info->created_at_upper_limit = over_upper;
    return dsht_validate(c);
}

/* The settings read once, at startup (ng_config_keep_startup lists them). */
static bool apply_startup(void) {
    ng_relay_info_t *info = &cfg.info;
    storage_set_sync_full(cfg.db_sync == NG_DB_SYNC_FULL);
    storage_set_max_mb(cfg.db_max_mb);
    storage_set_search(cfg.limits.search != 0);
    ng_proj_mode_t proj_mode = ng_config_projection_mode(&cfg);
    storage_set_projection_mode((int) proj_mode);
    qcache_configure((size_t) cfg.limits.query_cache_mb << 20, cfg.limits.query_cache_ttl);
    storage_set_change_gen(cfg.limits.query_cache_mb > 0);
    projector_configure(proj_mode != NG_PROJ_OFF);
    if (!storage_set_tag_index(cfg.limits.tag_index_letters, cfg.limits.tag_index_max_per_event)) {
        fprintf(stderr, "invalid tag_index_letters '%s': letters a-z / A-Z (commas and spaces ignored) or *\n",
                cfg.limits.tag_index_letters);
        return false;
    }
    bool mem = strcmp(cfg.limits.tag_index, "memory") == 0;
    if ((!mem && strcmp(cfg.limits.tag_index, "sqlite") != 0) ||
        !storage_set_tag_index_mode(mem, (size_t) cfg.limits.tag_index_memory_mb, cfg.limits.tag_index_snapshot_secs)) {
        fprintf(stderr, "invalid tag_index '%s': memory or sqlite\n", cfg.limits.tag_index);
        return false;
    }
    int n_up = 0;
    ng_status_t acq = ng_acquire_check(&cfg.acquire, &n_up);
    if (acq != NG_OK) {
        fprintf(stderr, "invalid acquire settings: %s (acquire = 1 needs 1..acquire_max_connections ws(s):// URLs "
                        "in acquire_relays, and acquire_reconnect_min_ms <= acquire_reconnect_max_ms)\n",
                ng_status_str(acq));
        return false;
    }
    if (!info->nip42 && info->nip43)
        fprintf(stderr, "warning: nip43 = 1 without nip42 = 1: NIP-43 join/leave requests are protected (\"-\") "
                        "events, which need AUTH, so no one can join\n");
    if (info->nip42 && !info->relay_url[0])
        fprintf(stderr, "warning: relay_url is not set (zionrelay.conf or SERVICE_URL): NIP-42 AUTH accepts any "
                        "ws(s):// relay tag (the per-connection challenge still binds it to this relay) and NIP-62 "
                        "honors only ALL_RELAYS requests\n");
    return true;
}

static bool create_relay_key(const char *path, bool *created) {
    char temp[PATH_MAX + sizeof ".XXXXXX"];
    snprintf(temp, sizeof temp, "%s.XXXXXX", path);
    char secret[65];
    if (!crypto_relay_key_generate(secret)) {
        fprintf(stderr, "Failed to generate relay signing key\n");
        return false;
    }
    secret[64] = '\n';
    int fd = mkstemp(temp);          /* mode 0600 */
    bool ok = fd >= 0;
    if (ok) {
        ok = write(fd, secret, sizeof secret) == sizeof secret && fsync(fd) == 0;
        if (close(fd) != 0) ok = false;
        if (ok) {
            *created = link(temp, path) == 0;   /* publish only a complete key */
            ok = *created || errno == EEXIST;
        }
        if (!ok) perror(path);
        unlink(temp);
    } else {
        perror(path);
    }
    for (volatile char *p = secret; p < secret + sizeof secret; p++) *p = 0;
    return ok;
}

static bool save_relay_self(const char *pubkey, const char *npub) {
    int fd = open(config_path, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd < 0) { perror(config_path); return false; }
    bool ok = flock(fd, LOCK_EX) == 0;
    if (ok) {
        ng_config_t current;
        ng_config_defaults(&current);
        ok = ng_config_load(&current, config_path, true, NULL) == NG_OK;
        if (current.acquire.filter_owned) { free((void *) current.acquire.filter); current.acquire.filter_owned = false; }   /* the scratch copy's acquire_filter */
        if (ok && current.info.self[0]) {
            ok = strcmp(current.info.self, pubkey) == 0;
        } else if (ok) {
            char line[sizeof "\nrelay_self = \n" + 63];
            int len = snprintf(line, sizeof line, "\nrelay_self = %s\n", npub);
            off_t end = lseek(fd, 0, SEEK_END);
            ok = end >= 0;
            if (ok && (write(fd, line, (size_t) len) != len || fsync(fd) != 0)) {
                (void) ftruncate(fd, end);
                ok = false;
            }
        }
    }
    if (close(fd) != 0) ok = false;
    if (!ok) fprintf(stderr, "%s: failed to persist relay_self\n", config_path);
    return ok;
}

/* Explicit paths keep their working-directory semantics. The implicit key
 * lives beside the config, so it can be found from any working directory. */
static bool load_relay_key(bool allow_create) {
    ng_relay_info_t *info = &cfg.info;
    bool use_default = !info->secret_key_file[0], created = false;
    char default_path[PATH_MAX];
    const char *path = info->secret_key_file;
    if (use_default) {
        const char *slash = strrchr(config_path, '/');
        size_t prefix = slash ? (size_t) (slash - config_path + 1) : 0;
        if (prefix > sizeof default_path - sizeof "nsec.key") {
            fprintf(stderr, "%s: default relay key path is too long\n", config_path);
            return false;
        }
        memcpy(default_path, config_path, prefix);
        memcpy(default_path + prefix, "nsec.key", sizeof "nsec.key");
        path = default_path;
    }
    FILE *f = fopen(path, "r");
    if (!f && errno == ENOENT && allow_create && use_default && !info->self[0]) {
        if (!create_relay_key(path, &created)) return false;
        f = fopen(path, "r");
    }
    if (!f) { perror(path); return false; }
    char buf[130] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    bool read_ok = !ferror(f);
    if (fclose(f) != 0) read_ok = false;
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) buf[--n] = '\0';
    bool ok = read_ok && n == 64 && crypto_relay_key_load(buf);
    for (volatile char *p = buf; p < buf + sizeof buf; p++) *p = 0;
    if (!ok) { fprintf(stderr, "%s: could not read a 64-hex secp256k1 secret key\n", path); return false; }
    const char *pk = crypto_relay_pubkey();
    if (info->self[0] && strcmp(info->self, pk) != 0) {
        fprintf(stderr, "relay_self does not match the key in %s (its pubkey is %s)\n", path, pk);
        return false;
    }
    if (allow_create && use_default && !info->self[0]) {
        char npub[64];
        if (!ng_config_encode_npub(pk, npub)) return false;
        if (created) fprintf(stderr, "Generated relay signing key in %s (relay_self = %s)\n", path, npub);
        if (!save_relay_self(pk, npub)) return false;
    }
    snprintf(info->self, sizeof(info->self), "%s", pk);
    return true;
}

/* The web of trust is on by default and needs the owner key (docs/WOT.md):
 * without one, refuse (also --check-config) rather than run an open relay. */
static bool wot_check(const ng_config_t *c) {
    if (!c->wot.enabled || c->info.pubkey[0]) return true;
    fprintf(stderr, "%s: the web of trust (wot = on, the default) needs the owner's key: set owner = <npub> or wot = off\n", config_path);
    return false;
}

/* Rate limits and bans (ratelimit.h): at startup and on every reload (the
 * ban_file is re-read). On error the running policy stays. */
static bool apply_policy(const ng_policy_t *p) {
    rl_config_t rc;
    memset(&rc, 0, sizeof(rc));
    rc.per_min[RL_EVENT_IP] = p->event_ip_per_min;         rc.burst[RL_EVENT_IP] = p->event_ip_burst;
    rc.per_min[RL_EVENT_PUBKEY] = p->event_pubkey_per_min; rc.burst[RL_EVENT_PUBKEY] = p->event_pubkey_burst;
    rc.per_min[RL_REQ_IP] = p->req_ip_per_min;             rc.burst[RL_REQ_IP] = p->req_ip_burst;
    rc.banned_pubkeys = p->banned_pubkeys;
    rc.banned_ips = p->banned_ips;
    rc.ban_file = p->ban_file;
    rc.trusted_proxies = p->trusted_proxies;
    rc.plain_allow_from = p->plain_allow_from;
    unsigned line = 0;
    ng_status_t st = rl_configure(&rc, &line);
    if (st == NG_OK) return true;
    if (st == NG_E_IO) perror(p->ban_file);
    else if (line) fprintf(stderr, "%s:%u: invalid ban entry (expected an npub or hex pubkey, \"pubkey <hex>\" or \"ip <address>\")\n", p->ban_file, line);
    else fprintf(stderr, "invalid banned_pubkeys / banned_ips / trusted_proxies / plain_allow_from entry: %s\n", ng_status_str(st));
    return false;
}

/* ---------------------------------------------------- zero-downtime restart
 * SIGUSR2 (docs/DEPLOYMENT.md, "Restart without dropping clients"): the
 * watcher thread (a) checks that the binary at exe_path starts and accepts
 * this config (--check-config, a child process; on failure the relay keeps
 * serving), (b) stops intake keeping the listening sockets open, (c) the
 * normal shutdown path commits and closes the database, and (d) main execs
 * the same binary in place: same pid, the listening sockets in the
 * environment. One process, so one SQLite writer, at every moment. SIGTERM
 * or SIGINT at any point cancels the exec. */
static const char *const *saved_argv;
static char exe_path[4096];
static ng_atomic_bool restart_requested;      /* SIGUSR2 seen (handler) */
static ng_atomic_bool restart_armed;          /* intake stopped for a restart */
static ng_atomic_bool terminating;            /* SIGINT / SIGTERM seen */

static void sigusr2_handler(int sig) { (void) sig; ng_atomic_store(&restart_requested, true); }

static void sigint_handler(int sig) {
    (void)sig;
    ng_atomic_store(&terminating, true);
    server_stop();
}

/* ---------------------------------------------------------- status file
 * <database>.status (one relay per database: the flock): what `./nob
 * upgrade` and operators read. key=value lines, replaced atomically. */
static char status_path[4096];
static pthread_mutex_t status_mu = PTHREAD_MUTEX_INITIALIZER;
static long status_restarts, status_refusals;
static unsigned status_restored;
static char status_refusal[300];
static time_t status_started;
static long status_exe_mtime;

static void status_write(const char *state) {
    if (!status_path[0]) return;
    unsigned w = 0, rmin = 0;
    server_handover_formats(&w, &rmin);
    pthread_mutex_lock(&status_mu);
    char tmp[sizeof status_path + 8];
    snprintf(tmp, sizeof tmp, "%s.tmp", status_path);
    FILE *f = fopen(tmp, "w");
    if (f) {
        fprintf(f, "pid=%ld\nstate=%s\nexe=%s\nexe_mtime=%ld\nstarted=%ld\nrestarts=%ld\nrestored=%u\nhandover_writes=%u\nhandover_reads=%u-%u\nrefusals=%ld\nrefusal=%s\n",
                (long) getpid(), state, exe_path, status_exe_mtime, (long) status_started, status_restarts, status_restored, w, rmin, w,
                status_refusals, status_refusal);
        if (fclose(f) == 0) rename(tmp, status_path); else unlink(tmp);
    }
    pthread_mutex_unlock(&status_mu);
}

/* Every read and write of the counters goes through status_mu: the I/O
 * loop that fires on_restored (status_ready) can overlap the watcher's
 * restart_begin (a SIGUSR2 that arrives while the first "serving" line is
 * still being written). */
static void status_ready(unsigned restored) {          /* the server is up, the previous image's connections adopted */
    pthread_mutex_lock(&status_mu);
    status_restored = restored;
    pthread_mutex_unlock(&status_mu);
    status_write("serving");
}

static void status_refuse(const char *why) {
    pthread_mutex_lock(&status_mu);
    status_refusals++;
    snprintf(status_refusal, sizeof status_refusal, "%s", why);
    pthread_mutex_unlock(&status_mu);
    status_write("serving");
}

static void status_init(const char *db) {
    if (!db || !*db || !strncmp(db, "file:", 5) || !strncmp(db, ":memory:", 8)) return;
    char abs[4000];
    if (db[0] == '/') snprintf(abs, sizeof abs, "%s", db);
    else {
        char cwd[3000];
        if (!getcwd(cwd, sizeof cwd)) return;
        snprintf(abs, sizeof abs, "%s/%s", cwd, db);
    }
    snprintf(status_path, sizeof status_path, "%s.status", abs);
    status_started = time(NULL);
    struct stat st;
    status_exe_mtime = stat(exe_path, &st) == 0 ? (long) st.st_mtime : 0;
    const char *e = getenv("NG_RESTARTS");             /* set by the previous image; read here, before any other thread starts */
    status_restarts = e ? atol(e) : 0;
    unsetenv("NG_RESTARTS");
    status_write("starting");                          /* so the file exists before the loops announce they are listening */
}

/* The preflight: exe_path with the same arguments plus --check-config. The
 * new binary must start, accept this config (and TLS files), and report a
 * handover format it can read ("handover-format: writes=W reads=A-B" on
 * stdout; a binary without that line predates the live handover). On any
 * failure the reason goes in why and the relay keeps serving. */
static bool restart_preflight(char *why, size_t cap) {
    int argc = 0;
    while (saved_argv[argc]) argc++;
    char **av = (char **) calloc((size_t) argc + 2, sizeof(*av));
    int pfd[2];
    if (!av || pipe(pfd) != 0) { free(av); snprintf(why, cap, "cannot start the check (%s)", strerror(errno)); return false; }
    av[0] = exe_path;
    for (int i = 1; i < argc; i++) av[i] = (char *) saved_argv[i];
    av[argc] = (char *) "--check-config";
    pid_t pid = fork();
    if (pid == 0) {
        dup2(pfd[1], 1); close(pfd[0]); close(pfd[1]);
        execv(exe_path, av);
        fprintf(stderr, "restart: cannot run %s: %s\n", exe_path, strerror(errno)); _exit(127);
    }
    free(av);
    close(pfd[1]);
    if (pid < 0) { close(pfd[0]); snprintf(why, cap, "fork: %s", strerror(errno)); return false; }
    fcntl(pfd[0], F_SETFL, fcntl(pfd[0], F_GETFL) | O_NONBLOCK);
    char out[2048]; size_t on = 0;
    int st = 0; bool done = false;
    for (int i = 0; i < 300 && !done; i++) {              /* 15 s */
        ssize_t r;
        while (on < sizeof out - 1 && (r = read(pfd[0], out + on, sizeof out - 1 - on)) > 0) on += (size_t) r;
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) done = true;
        else if (w < 0 && errno != EINTR) break;
        else { struct timespec ts = { 0, 50 * 1000000L }; nanosleep(&ts, NULL); }
    }
    ssize_t r;
    while (done && on < sizeof out - 1 && (r = read(pfd[0], out + on, sizeof out - 1 - on)) > 0) on += (size_t) r;
    close(pfd[0]);
    out[on] = '\0';
    if (!done) { kill(pid, SIGKILL); waitpid(pid, &st, 0); snprintf(why, cap, "the new binary's check did not finish in 15 s"); return false; }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        snprintf(why, cap, "the new binary or config does not start (check exit %d; its message is above)", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        return false;
    }
    unsigned w = 0, rmin = 0, ra = 0, rb = 0, ww = 0;
    server_handover_formats(&w, &rmin);
    const char *line = strstr(out, "handover-format:");
    if (!line || sscanf(line, "handover-format: writes=%u reads=%u-%u", &ww, &ra, &rb) != 3) {
        snprintf(why, cap, "the new binary does not report a handover format (older than the live handover): restarting into it would close every connection");
        return false;
    }
    if (w < ra || w > rb) {
        snprintf(why, cap, "the new binary reads handover format %u-%u, this one writes %u: restarting would close every connection", ra, rb, w);
        return false;
    }
    return true;
}

static void restart_begin(void) {
    if (ng_atomic_load(&terminating)) return;
    fprintf(stderr, "restart: SIGUSR2, checking %s with this config\n", exe_path);
    char why[300];
    if (!restart_preflight(why, sizeof why)) {
        fprintf(stderr, "restart: refused, %s; still serving\n", why);
        status_refuse(why);
        return;
    }
    status_write("restarting");
    ng_atomic_store(&restart_armed, true);
    if (!server_stop_for_restart()) {
        ng_atomic_store(&restart_armed, false);
        fprintf(stderr, "restart: not running or already stopping\n");
        status_refuse("the relay was not running or already stopping");
        return;
    }
    fprintf(stderr, "restart: connections handed over, committed, exec next\n");
}

/* One reload (the watcher thread): an invalid file or policy is rejected
 * whole and the running config stays. */
static void reload_config(void) {
    static ng_config_t next;            /* the watcher thread's scratch */
    if (next.acquire.filter_owned) free((void *) next.acquire.filter);
    next.acquire.filter_owned = false;
    if (!read_config(&next) || ng_acquire_check(&next.acquire, NULL) != NG_OK || !apply_policy(&next.policy)) {
        fprintf(stderr, "config reload: %s rejected, the running config stays\n", config_path);
        return;
    }
    server_tls_reload(&next);           /* certificate files may change without the config (renewal) */
    const ng_config_t *cur = ng_cfg();
    if (next.acquire.filter && cur->acquire.filter &&
        strcmp(next.acquire.filter, cur->acquire.filter) == 0) {
        if (next.acquire.filter_owned) free((void *) next.acquire.filter);
        next.acquire.filter = cur->acquire.filter;  /* compare filter content, not reload allocation address */
        next.acquire.filter_owned = false;
    }
    if (!next.info.self[0]) memcpy(next.info.self, cur->info.self, sizeof next.info.self); /* from the key */
    bool restart = ng_config_keep_startup(&next, cur);
    if (memcmp(&next, cur, sizeof next) == 0 && !restart) return;
    bool acq_changed = memcmp(&next.acquire, &cur->acquire, sizeof next.acquire) != 0;
    if (acq_changed && !server_acquire_reload(&next, cur)) {
        (void) apply_policy(&cur->policy);
        fprintf(stderr, "config reload: acquisition change rejected, the running config stays\n");
        return;
    }
    if (!ng_config_publish(&next)) {
        if (acq_changed) (void) server_acquire_reload(cur, &next);
        (void) apply_policy(&cur->policy);
        fprintf(stderr, "config reload: out of memory, the running config stays\n"); return;
    }
    fprintf(stderr, "config reload: applied %s%s\n", config_path,
            restart ? " (changed startup-only keys take effect at the next start)" : "");
}

/* Reload on SIGHUP, and (config_reload = 1) when the file's mtime, size or
 * inode changes: checked once a second, a stat(2) each time. */
static ng_atomic_bool watch_hup, watch_stop;
static pthread_t watch_th;
static bool watch_started;

static void sighup_handler(int sig) { (void) sig; ng_atomic_store(&watch_hup, true); }

static bool same_file(const struct stat *a, const struct stat *b) {
    return a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_size == b->st_size && a->st_ino == b->st_ino;
}

/* The certificate and key files (TLS): a renewal (certbot, acme.sh)
 * replaces them in place; a change of either reloads them. */
static bool tls_files_changed(struct stat *last) {
    const ng_config_t *c = ng_cfg();
    const char *f[2] = { c->tls_cert_file, c->tls_key_file };
    bool changed = false;
    for (int i = 0; i < 2; i++) {
        struct stat st;
        if (!f[i][0]) continue;
        if (stat(f[i], &st) != 0) memset(&st, 0, sizeof st);
        if (!same_file(&st, &last[i])) { changed = last[i].st_ino != 0 || last[i].st_size != 0 || last[i].st_mtim.tv_sec != 0; last[i] = st; }
    }
    return changed;
}

/* The ban file (XΞS, t82u): an edit by hand or by NIP-86 reloads the bans,
 * like a certificate renewal. */
static bool ban_file_changed(struct stat *last) {
    const char *f = ng_cfg()->policy.ban_file;
    struct stat st;
    if (!f[0] || stat(f, &st) != 0) memset(&st, 0, sizeof st);
    if (same_file(&st, last)) return false;
    *last = st;
    return true;
}

static void *config_watch(void *arg) {
    (void) arg;
    struct stat last, tls_last[2], ban_last;
    memset(tls_last, 0, sizeof tls_last);
    memset(&ban_last, 0, sizeof ban_last);
    tls_files_changed(tls_last);                     /* the state at startup */
    ban_file_changed(&ban_last);
    bool had = stat(config_path, &last) == 0;
    const bool poll = ng_cfg()->config_reload != 0;
    for (unsigned tick = 1; !ng_atomic_load(&watch_stop); tick++) {
        struct timespec ts = { 0, 100 * 1000000L };
        nanosleep(&ts, NULL);
        bool hup = ng_atomic_exchange(&watch_hup, false), changed = false;
        if (poll && tick % 10 == 0) {
            struct stat st;
            bool has = stat(config_path, &st) == 0;
            changed = has != had || (has && !same_file(&st, &last));
            had = has;
            if (has) last = st;
        }
        if (hup || changed) reload_config();
        else if (poll && tick % 10 == 5 && tls_files_changed(tls_last)) server_tls_reload(ng_cfg());
        if (tick % 10 == 7 && ban_file_changed(&ban_last) && apply_policy(&ng_cfg()->policy))
            fprintf(stderr, "bans: reloaded %s\n", ng_cfg()->policy.ban_file);
        if (tick % 10 == 8) server_refresh_members();
        if (ng_atomic_exchange(&restart_requested, false)) restart_begin();
    }
    return NULL;
}

static void watch_start(void) {
    signal(SIGHUP, sighup_handler);
    watch_started = pthread_create(&watch_th, NULL, config_watch, NULL) == 0;
    if (!watch_started) fprintf(stderr, "warning: config reload watcher did not start\n");
}

static void watch_join(void) {
    if (!watch_started) return;
    ng_atomic_store(&watch_stop, true);
    pthread_join(watch_th, NULL);
    watch_started = false;
}

static bool init_storage(const char *db_path) {
    storage_context_init_sqlite3(&storage_ctx);
    if (!storage_ctx.init ||
        !storage_ctx.init(db_path)) {
        fprintf(stderr, "Failed to initialize SQLite storage\n");
        return false;
    }

    return true;
}

static void cleanup(void) {
    watch_join();
    if (storage_ctx.deinit) {
        storage_ctx.deinit();
    }
    rl_shutdown();
    crypto_deinit();
}

/* --nips-markdown: the NIP registry as the Markdown table NIPS.md holds
 * between its "nips-registry" markers (tests/test_nip_registry.py compares
 * them). */
static void print_nips_markdown(void) {
    size_t n;
    const nip_info_t *rows = nip_registry(&n);
    printf("| NIP | Title | In NIP-11 supported_nips | Notes |\n|---|---|---|---|\n");
    for (size_t i = 0; i < n; i++)
        printf("| [%02d](%s) | %s | %s | %s |\n", rows[i].nip, rows[i].url, rows[i].title,
               nip_when_text(rows[i].when), rows[i].note);
}

int main(int argc, const char **argv) {
    const char *db_path = getenv("DATABASE_URL");
    const char *service_url = getenv("SERVICE_URL");
    int port = 7447;
    int min_pow = -1, lower_limit = -1, upper_limit = -1;     /* -1: from the config */
    const char *seg_export = NULL, *seg_verify = NULL, *seg_import = NULL, *seg_shard = NULL, *seg_expect = NULL;
    const char *backup_out = NULL;
    bool export_jsonl = false;
    bool check_db = false, check_config = false;

    if ((getenv("MIN_POW_DIFFICULTY") && (!parse_int(getenv("MIN_POW_DIFFICULTY"), &min_pow) || min_pow < 0)) ||
        (getenv("CREATED_AT_LOWER_LIMIT") && (!parse_int(getenv("CREATED_AT_LOWER_LIMIT"), &lower_limit) || lower_limit < 0)) ||
        (getenv("CREATED_AT_UPPER_LIMIT") && (!parse_int(getenv("CREATED_AT_UPPER_LIMIT"), &upper_limit) || upper_limit < 0))) {
        fprintf(stderr, "Invalid relay security-limit environment variable\n");
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "--db") == 0 || strcmp(argv[i], "-database") == 0) && i + 1 < argc) {
            db_path = argv[++i];
        } else if ((strcmp(argv[i], "--port") == 0 || strcmp(argv[i], "-port") == 0) && i + 1 < argc) {
            if (!parse_int(argv[++i], &port)) return 1;
            if (port < 0 || port > 65535) {
                fprintf(stderr, "Invalid port number: %d (must be 0-65535; 0 = any free port)\n", port);
                return 1;
            }
        } else if (strcmp(argv[i], "-service-url") == 0 && i + 1 < argc) {
            service_url = argv[++i];
        } else if (strcmp(argv[i], "--debug") == 0) {
            relay_core_set_debug(true);
        } else if (strcmp(argv[i], "-min-pow") == 0 && i + 1 < argc) {
            if (!parse_int(argv[++i], &min_pow) || min_pow < 0) return 1;
        } else if (strcmp(argv[i], "-created-at-lower-limit") == 0 && i + 1 < argc) {
            if (!parse_int(argv[++i], &lower_limit) || lower_limit < 0) return 1;
        } else if (strcmp(argv[i], "-created-at-upper-limit") == 0 && i + 1 < argc) {
            if (!parse_int(argv[++i], &upper_limit) || upper_limit < 0) return 1;
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            config_path = argv[++i];
            config_required = true;
        } else if (strcmp(argv[i], "--segment-export") == 0 && i + 1 < argc) {
            seg_export = argv[++i];
        } else if (strcmp(argv[i], "--segment-verify") == 0 && i + 1 < argc) {
            seg_verify = argv[++i];
        } else if (strcmp(argv[i], "--segment-import") == 0 && i + 1 < argc) {
            seg_import = argv[++i];
        } else if (strcmp(argv[i], "--backup") == 0 && i + 1 < argc) {
            backup_out = argv[++i];
        } else if (strcmp(argv[i], "--import") == 0 && i + 1 < argc) {
            jsonl_import_request(argv[++i]);
        } else if (strcmp(argv[i], "--export") == 0) {
            export_jsonl = true;
        } else if (strcmp(argv[i], "--check-db") == 0) {
            check_db = true;
        } else if (strcmp(argv[i], "--check-config") == 0) {
            check_config = true;
        } else if (strcmp(argv[i], "--shard") == 0 && i + 1 < argc) {
            seg_shard = argv[++i];
        } else if (strcmp(argv[i], "--expect") == 0 && i + 1 < argc) {
            seg_expect = argv[++i];
        } else if (strcmp(argv[i], "--nips-markdown") == 0) {
            print_nips_markdown();
            return 0;
        } else if (strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [-database path] [-port num] [-service-url url] [--debug] [--help]\n", argv[0]);
            printf("  -database path                 SQLite database (default: storage/<relay-self-hex>.sqlite)\n");
            printf("  -port num                      WebSocket port (default: 7447; 0 = any free port, logged)\n");
            printf("  -service-url url               Public relay URL for NIP-42/NIP-62\n");
            printf("  --config path                  Runtime config (default: ./zionrelay.conf, optional)\n");
            printf("  --debug                        Print connects, disconnects and events to console\n");
            printf("  -min-pow bits                  Minimum NIP-13 difficulty\n");
            printf("  -created-at-lower-limit sec    Maximum accepted age, 0 disables\n");
            printf("  -created-at-upper-limit sec    Maximum accepted future offset, 0 disables\n");
            printf("  --segment-export dir --shard B/S  Write author prefix S of 2^B as a\n"
                   "                                 hash-verified NIP-DSHT segment, then exit\n");
            printf("  --segment-verify dir [--expect sha256]  Verify a segment (pieces, ids, signatures), then exit\n");
            printf("  --segment-import dir [--expect sha256]  Verify, then ingest a segment while serving\n");
            printf("  --backup file                  Online consistent copy of the database (also while a relay\n"
                   "                                 serves it), integrity-checked, then exit\n");
            printf("  --check-db                     integrity_check + event count of the database, then exit\n");
            printf("  --export                       Every stored event as JSONL on stdout (strfry import format;\n"
                   "                                 one read snapshot, also while a relay serves it), then exit\n");
            printf("  --import file                  Ingest a JSONL event file (\"-\" = stdin; strfry export format)\n"
                   "                                 while serving, through the normal admission path\n");
            printf("  --nips-markdown                The NIP table (registry, as in NIPS.md), then exit\n");
            printf("  --help       Show this help message\n");
            return 0;
        } else {
            fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]);
            return 1;
        }
    }

    bool use_default_database = !db_path || !*db_path;
    bool offline_database = export_jsonl || backup_out || check_db || seg_export;
    char self_database[sizeof storage_directory + 1 + 64 + sizeof ".sqlite"];
    if (use_default_database && offline_database) {
        ng_config_defaults(&cfg);
        if (ng_config_load(&cfg, config_path, config_required, NULL) != NG_OK) {
            fprintf(stderr, "Cannot read relay identity from %s. Supply --db.\n", config_path);
            return 1;
        }
        if (!cfg.info.self[0]) {
            if (!crypto_init()) return 1;
            bool loaded = load_relay_key(false);
            crypto_deinit();
            if (!loaded) return 1;
        }
        snprintf(self_database, sizeof self_database, "%s/%s.sqlite", storage_directory, cfg.info.self);
        db_path = self_database;
    }
    if (export_jsonl) {
        const char *db = db_path, *why = "";
        long long n = 0;
        ng_status_t st = storage_sqlite_export(db, stdout, &n, &why);
        if (fflush(stdout) != 0 && st == NG_OK) { st = NG_E_IO; why = "write error"; }
        if (st != NG_OK) { fprintf(stderr, "export failed: %s\n", why); return 1; }
        fprintf(stderr, "export: %lld events\n", n);
        return 0;
    }
    if (backup_out || check_db) {
        const char *db = db_path, *why = "";
        long long n = 0;
        ng_status_t st = backup_out ? storage_sqlite_backup(db, backup_out, &n, &why) : storage_sqlite_check(db, &n, &why);
        if (st != NG_OK) { fprintf(stderr, "%s failed: %s\n", backup_out ? "backup" : "check", why); return 1; }
        if (backup_out) printf("backup %s: ok, %lld events (integrity_check ok)\n", backup_out, n);
        else printf("check %s: ok, %lld events\n", db, n);
        return 0;
    }
    if (seg_export) {           /* offline, read-only snapshot of the store */
        unsigned b = 0, s = 0;
        char tail;
        if (!seg_shard || sscanf(seg_shard, "%u/%u%c", &b, &s, &tail) != 2 || b > 24 || s >= (1u << b)) {
            fprintf(stderr, "--segment-export needs --shard B/S with 0 <= B <= 24 and S < 2^B\n");
            return 1;
        }
        segment_info_t si;
        ng_status_t st = segment_export(db_path, (int) b, s, seg_export, &si);
        if (st != NG_OK) {
            fprintf(stderr, "segment export failed: %s\n", st == NG_E_INVALID ? "the directory already holds a segment" : ng_status_str(st));
            return 1;
        }
        printf("segment %s: manifest %s shard %u/%u events %zu pieces %zu bytes %zu q0 %lld id_digest %s\n",
               seg_export, si.manifest_sha256, s, b, si.events, si.pieces, si.bytes, si.q0, si.id_digest);
        return 0;
    }
    if (seg_verify) {
        if (!crypto_init()) return 1;
        segment_info_t si;
        const char *why = NULL;
        ng_status_t st = segment_verify(seg_verify, seg_expect, &si, NULL, NULL, &why);
        if (st != NG_OK) printf("segment %s: INVALID: %s\n", seg_verify, why ? why : ng_status_str(st));
        else printf("segment %s: OK manifest %s shard %u/%d events %zu pieces %zu q0 %lld id_digest %s\n",
                    seg_verify, si.manifest_sha256, si.shard, si.bits, si.events, si.pieces, si.q0, si.id_digest);
        crypto_deinit();
        return st == NG_OK ? 0 : 1;
    }
    if (seg_import) segment_import_request(seg_import, seg_expect);

    over_url = service_url && *service_url ? service_url : NULL;
    over_pow = min_pow; over_lower = lower_limit; over_upper = upper_limit;
    if (!read_config(&cfg) || !wot_check(&cfg) || !apply_startup() || !apply_policy(&cfg.policy) || !server_tls_check(&cfg)) return 1;
    if (check_config) {                    /* the restart preflight (and ./nob upgrade) */
        if (ng_dsht_enabled(&cfg.acquire.dsht) && cfg.info.self[0]) {
            snprintf(self_database, sizeof self_database, "%s/%s.sqlite", storage_directory, cfg.info.self);
            if (!dsht_layout(use_default_database ? self_database : db_path, cfg.info.self)) return 1;
        }
        unsigned hw, hmin;
        server_handover_formats(&hw, &hmin);
        const char *t = getenv("NG_TEST_HANDOVER_READS");   /* tests: pretend to read another range, "A-B" */
        unsigned ta, tb;
        if (t && sscanf(t, "%u-%u", &ta, &tb) == 2) { hmin = ta; hw = tb; }
        fprintf(stderr, "config ok: %s\n", config_path);
        printf("handover-format: writes=%u reads=%u-%u\n", hw, hmin, hw);
        return 0;
    }
    if (!crypto_init()) {
        fprintf(stderr, "Failed to initialize crypto\n");
        return 1;
    }
    if (!load_relay_key(true)) { crypto_deinit(); return 1; }
    if (use_default_database) {
        struct stat sb;
        snprintf(self_database, sizeof self_database, "%s/%s.sqlite", storage_directory, cfg.info.self);
        db_path = self_database;
        static const char *const legacy[] = {"./storage/zionrelay.sqlite", "./zionrelay.sqlite", "./relay.sqlite"};
        if (stat(db_path, &sb) && errno == ENOENT) {
            for (size_t i = 0; i < sizeof legacy / sizeof legacy[0]; i++) {
                if (stat(legacy[i], &sb)) continue;
                fprintf(stderr, "Found %s. Move the database and its SQLite sidecars offline to %s.\n",
                        legacy[i], db_path);
                crypto_deinit();
                return 1;
            }
        }
        if ((mkdir(storage_directory, 0700) && errno != EEXIST) ||
            lstat(storage_directory, &sb) || !S_ISDIR(sb.st_mode)) {
            fprintf(stderr, "Cannot use %s as the SQLite storage directory\n", storage_directory);
            crypto_deinit();
            return 1;
        }
    }
    bool sharded = ng_dsht_enabled(&cfg.acquire.dsht);
    if (sharded && !dsht_layout(db_path, cfg.info.self)) {
        crypto_deinit();
        return 1;
    }
    storage_set_shard_mode(sharded);
    if (!ng_config_publish(&cfg)) { crypto_deinit(); return 1; }

    saved_argv = (const char *const *) argv;
    { ssize_t n = readlink("/proc/self/exe", exe_path, sizeof exe_path - 1);
      if (n <= 0) n = (ssize_t) snprintf(exe_path, sizeof exe_path, "%s", argv[0]); else exe_path[n] = '\0';
      /* The file was replaced while this image runs (mv/rename over it, or
       * ./nob upgrade): Linux reports "path (deleted)". The restart execs
       * the new file at that path. */
      static const char gone[] = " (deleted)";
      size_t gl = sizeof gone - 1, el = strlen(exe_path);
      if (el > gl && !strcmp(exe_path + el - gl, gone)) exe_path[el - gl] = '\0'; }
    signal(SIGUSR2, sigusr2_handler);
    status_init(db_path);
    server_set_ready_hook(status_ready);

    /* Every thread started from here on inherits SIGINT/SIGTERM blocked;
     * ngws_server_run unblocks them in this thread once its loop threads
     * exist, so sigint_handler -> server_stop always runs here. */
    sigset_t stop_sigs;
    sigemptyset(&stop_sigs); sigaddset(&stop_sigs, SIGINT); sigaddset(&stop_sigs, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stop_sigs, NULL);
    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    if (!init_storage(db_path)) {
        crypto_deinit();
        return 1;
    }

    relay_core_configure(&storage_ctx);
    if (!acquire_prepare(&cfg.acquire, cfg.mirror)) {
        status_write("failed");
        acquire_stop();
        cleanup();
        return 1;
    }
    storage_index_start();
    watch_start();
    const bool result = server_run(port);
    if (!result) status_write("failed");
    else if (!ng_atomic_load(&restart_armed)) status_write("stopped");
    cleanup();
    if (result && ng_atomic_load(&restart_armed) && !ng_atomic_load(&terminating)) {
        /* the database is closed and no other thread runs: become the new binary */
        if (server_handover_env()) {
            char rs[32];
            snprintf(rs, sizeof rs, "%ld", status_restarts + 1);
            setenv("NG_RESTARTS", rs, 1);
            fprintf(stderr, "restart: exec %s\n", exe_path);
            execv(exe_path, (char *const *) saved_argv);
            fprintf(stderr, "restart: exec %s failed: %s\n", exe_path, strerror(errno));
        } else fprintf(stderr, "restart: no listening sockets to hand over\n");
        return 1;
    }
    return result ? 0 : 1;
}
