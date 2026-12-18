#define NOB_IMPLEMENTATION
#define NOB_STRIP_PREFIX
#include "nob.h"

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ============================================================================
 * ./nob upgrade  (POSIX only; nob.c builds the relay first, then runs this)
 *
 * Replaces the running relay's binary and restarts it into the new one
 * without closing a connection (SIGUSR2 live handover, docs/DEPLOYMENT.md):
 *
 *   1. find the relay: <db>.status (written by the relay: pid, exe, state,
 *      restart counter, handover format) or --pid
 *   2. run the NEW binary's --check-config with the relay's own arguments,
 *      working directory and environment: the config and TLS files must load
 *      and its handover format must be able to read what the running relay
 *      writes. Any failure stops here: nothing was touched.
 *   3. install it atomically (the old file is kept as <exe>.prev), then
 *      send SIGUSR2 and wait until the status file says the new image is
 *      serving with the connections restored.
 *   4. if the relay refuses (its own preflight, the freeze) the previous
 *      binary is put back; the old relay never stopped serving.
 *
 *   exit 0 upgraded, 1 usage/environment, 2 refused (old relay kept serving),
 *   3 relay gone, 4 timed out waiting (state unknown: see the status file)
 * ============================================================================ */

typedef struct { char pid[32], state[32], exe[4096], writes[16], restarts[32], refusals[32], restored[32], refusal[512]; } status_t;

static bool read_status(const char *path, status_t *s)
{
    FILE *f = fopen(path, "r");
    if (!f) return false;
    memset(s, 0, sizeof *s);
    char line[4700];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq++ = 0;
#define KEY(k, field) if (!strcmp(line, k)) snprintf(s->field, sizeof s->field, "%s", eq)
        KEY("pid", pid); KEY("state", state); KEY("exe", exe); KEY("handover_writes", writes);
        KEY("restarts", restarts); KEY("refusals", refusals); KEY("restored", restored); KEY("refusal", refusal);
#undef KEY
    }
    fclose(f);
    return s->pid[0] != 0;
}

static void msleep(int ms) { struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }

/* /proc/<pid>/<what> as NUL-separated strings (cmdline, environ). */
static char **proc_strings(long pid, const char *what, size_t extra)
{
    char p[64]; snprintf(p, sizeof p, "/proc/%ld/%s", pid, what);
    FILE *f = fopen(p, "r");
    if (!f) return NULL;
    size_t cap = 1 << 16, n = 0;
    char *buf = (char *) malloc(cap);
    size_t r;
    while (buf && (r = fread(buf + n, 1, cap - n - 1, f)) > 0) { n += r; if (n + 1 >= cap) { cap *= 2; buf = (char *) realloc(buf, cap); } }
    fclose(f);
    if (!buf) return NULL;
    buf[n] = 0;
    size_t cnt = 0;
    for (size_t i = 0; i < n; i++) if (buf[i] == 0) cnt++;
    char **v = (char **) calloc(cnt + extra + 2, sizeof *v);
    size_t k = 0;
    for (size_t i = 0; i < n; ) { v[k++] = buf + i; i += strlen(buf + i) + 1; }
    return v;
}

/* Run the new binary's check; stdout into out. Returns the exit status or -1. */
static int run_check(const char *exe, char **rargv, char **renv, const char *cwd, char *out, size_t cap)
{
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    size_t ac = 0; while (rargv[ac]) ac++;
    char **av = (char **) calloc(ac + 3, sizeof *av);
    av[0] = (char *) exe;
    size_t k = 1;
    for (size_t i = 1; i < ac; i++) if (strcmp(rargv[i], "--check-config")) av[k++] = rargv[i];
    av[k++] = (char *) "--check-config";
    pid_t pid = fork();
    if (pid == 0) {
        dup2(pfd[1], 1); close(pfd[0]); close(pfd[1]);
        if (cwd && chdir(cwd) != 0) _exit(126);
        if (renv) execve(exe, av, renv); else execv(exe, av);
        _exit(127);
    }
    close(pfd[1]);
    size_t n = 0; ssize_t r;
    while (n + 1 < cap && (r = read(pfd[0], out + n, cap - 1 - n)) > 0) n += (size_t) r;
    close(pfd[0]);
    out[n] = 0;
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static bool copy_bin(const char *from, const char *to)
{
    int a = open(from, O_RDONLY), b = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (a < 0 || b < 0) { if (a >= 0) close(a); if (b >= 0) close(b); return false; }
    char buf[1 << 16]; ssize_t r; bool ok = true;
    while ((r = read(a, buf, sizeof buf)) > 0) if (write(b, buf, (size_t) r) != r) { ok = false; break; }
    if (r < 0) ok = false;
    if (fsync(b) != 0) ok = false;
    close(a);
    if (close(b) != 0) ok = false;
    if (ok) chmod(to, 0755);
    else unlink(to);
    return ok;
}

/* Put src at dst atomically: rename when on one filesystem, else copy next to dst first. */
static bool install_file(const char *src, const char *dst)
{
    if (rename(src, dst) == 0) return true;
    if (errno != EXDEV) return false;
    char tmp[4200]; snprintf(tmp, sizeof tmp, "%s.new.%ld", dst, (long) getpid());
    if (!copy_bin(src, tmp)) return false;
    if (rename(tmp, dst) != 0) { unlink(tmp); return false; }
    return true;
}

static int usage(void)
{
    nob_log(INFO, "Usage: ./nob upgrade [--db FILE] [--status FILE] [--pid N] [--install PATH] [--timeout SECS] [--no-build]");
    nob_log(INFO, "  Builds the relay, checks it against the running relay's config and handover format,");
    nob_log(INFO, "  replaces its binary atomically and live-restarts it without closing connections.");
    nob_log(INFO, "  --db FILE      the running relay's database (default $DATABASE_URL, or find its status in ./storage);");
    nob_log(INFO, "                 its status file is <FILE>.status");
    nob_log(INFO, "  --status FILE  the status file itself");
    nob_log(INFO, "  --pid N        the relay's pid (default: from the status file)");
    nob_log(INFO, "  --install PATH the binary to replace (default: the running relay's, from the status file)");
    nob_log(INFO, "  --timeout S    wait for the new image this long (default 90)");
    nob_log(INFO, "  --no-build     use the already built build/main.upgrade");
    return 1;
}

int main(int argc, char **argv)
{
    const char *newbin = NULL, *db = getenv("DATABASE_URL"), *status_arg = NULL, *install = NULL;
    long pid_arg = 0, timeout = 90;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--new") && v) { newbin = v; i++; }
        else if (!strcmp(a, "--db") && v) { db = v; i++; }
        else if (!strcmp(a, "--status") && v) { status_arg = v; i++; }
        else if (!strcmp(a, "--pid") && v) { pid_arg = atol(v); i++; }
        else if (!strcmp(a, "--install") && v) { install = v; i++; }
        else if (!strcmp(a, "--timeout") && v) { timeout = atol(v); i++; }
        else return usage();
    }
    if (!newbin) return usage();
    char newabs[4096];
    if (!realpath(newbin, newabs)) { nob_log(ERROR, "no new binary at %s (build it first, or drop --no-build)", newbin); return 1; }
    newbin = newabs;                       /* the check runs in the relay's directory */
    char status_path[4200];
    if (status_arg) snprintf(status_path, sizeof status_path, "%s", status_arg);
    else if (db && *db) snprintf(status_path, sizeof status_path, "%s.status", db);
    else {
        glob_t matches = {0};
        int found = glob("./storage/*.sqlite.status", 0, NULL, &matches);
        bool unique = !found && matches.gl_pathc == 1;
        if (unique) snprintf(status_path, sizeof status_path, "%s", matches.gl_pathv[0]);
        globfree(&matches);
        if (!unique) {
            nob_log(ERROR, "could not identify a single relay status in ./storage; supply --db or --status");
            return 1;
        }
    }

    status_t st;
    if (!read_status(status_path, &st)) {
        nob_log(ERROR, "no status file %s: is a relay of this version running with that --db? (a relay older than the live handover has to be restarted once the old way)", status_path);
        return 1;
    }
    long pid = pid_arg ? pid_arg : atol(st.pid);
    if (pid <= 0 || kill((pid_t) pid, 0) != 0) {
        nob_log(ERROR, "the relay (pid %ld from %s) is not running: nothing to upgrade, start it with the new binary instead", pid, status_path);
        return 1;
    }
    if (!strcmp(st.state, "restarting")) {
        nob_log(ERROR, "the relay is in the middle of a restart: wait for it to finish");
        return 1;
    }
    if (!install || !*install) install = st.exe;
    if (!install || !*install) { nob_log(ERROR, "cannot tell which binary to replace: pass --install PATH"); return 1; }
    char **rargv = proc_strings(pid, "cmdline", 0);
    char **renv = proc_strings(pid, "environ", 0);          /* may be unreadable (other user): then our own */
    char cwd[4096] = "", cwdl[64]; snprintf(cwdl, sizeof cwdl, "/proc/%ld/cwd", pid);
    ssize_t cn = readlink(cwdl, cwd, sizeof cwd - 1); cwd[cn > 0 ? cn : 0] = 0;
    if (!rargv || !rargv[0]) { nob_log(ERROR, "cannot read /proc/%ld/cmdline", pid); return 1; }

    nob_log(INFO, "relay pid %ld, serving %s, restart #%s, refusals so far %s", pid, install, st.restarts, st.refusals);
    nob_log(INFO, "checking %s against the relay's config (%s) and handover format %s", newbin, status_path, st.writes);

    char out[2048];
    int rc = run_check(newbin, rargv, renv, cwd[0] ? cwd : NULL, out, sizeof out);
    if (rc != 0) {
        nob_log(ERROR, "REFUSED: the new binary does not accept the running relay's config (check exit %d; its message is above). Nothing was changed; the relay keeps serving.", rc);
        return 2;
    }
    unsigned ww = 0, ra = 0, rb = 0;
    const char *line = strstr(out, "handover-format:");
    if (!line || sscanf(line, "handover-format: writes=%u reads=%u-%u", &ww, &ra, &rb) != 3) {
        nob_log(ERROR, "REFUSED: the new binary reports no handover format. Nothing was changed; the relay keeps serving.");
        return 2;
    }
    unsigned w = (unsigned) atoi(st.writes);
    if (w < ra || w > rb) {
        nob_log(ERROR, "REFUSED: the new binary reads handover format %u-%u, the running relay writes %u: connections could not be carried over. Nothing was changed; the relay keeps serving. (Restart once, closing connections, if you must.)", ra, rb, w);
        return 2;
    }
    nob_log(INFO, "check ok: the new binary reads handover format %u-%u (the relay writes %u), config and certificates load", ra, rb, w);

    char prev[4200]; snprintf(prev, sizeof prev, "%s.prev", install);
    unlink(prev);
    bool have_prev = link(install, prev) == 0;
    if (!install_file(newbin, install)) {
        nob_log(ERROR, "cannot install %s over %s: %s. Nothing was changed.", newbin, install, strerror(errno));
        if (have_prev) unlink(prev);
        return 1;
    }
    nob_log(INFO, "installed %s (previous binary: %s)", install, have_prev ? prev : "not kept");

    long restarts0 = atol(st.restarts), refusals0 = atol(st.refusals);
    if (kill((pid_t) pid, SIGUSR2) != 0) { nob_log(ERROR, "cannot signal pid %ld: %s", pid, strerror(errno)); return 1; }
    nob_log(INFO, "SIGUSR2 sent: the relay checks the new binary, stops accepting, lets handshakes and requests in flight finish, hands every connection over and execs");

    time_t t0 = time(NULL);
    for (;;) {
        status_t s;
        if (read_status(status_path, &s)) {
            if (atol(s.restarts) > restarts0 && !strcmp(s.state, "serving")) {
                nob_log(INFO, "UPGRADED in %lds: pid %s now runs the new binary (restart #%s), %s connection(s) carried over, none closed by the restart", (long) (time(NULL) - t0), s.pid, s.restarts, s.restored);
                return 0;
            }
            if (atol(s.refusals) > refusals0) {
                nob_log(ERROR, "REFUSED by the relay: %s", s.refusal);
                if (have_prev && rename(prev, install) == 0) nob_log(INFO, "previous binary put back; the old relay never stopped serving");
                else nob_log(WARNING, "could not put the previous binary back (%s): copy it from %s", strerror(errno), prev);
                return 2;
            }
        }
        if (kill((pid_t) pid, 0) != 0 && errno == ESRCH) {
            nob_log(ERROR, "the relay (pid %ld) exited during the restart; check its log and the status file %s", pid, status_path);
            return 3;
        }
        if (time(NULL) - t0 > timeout) {
            nob_log(ERROR, "timed out after %lds waiting for the new image (status file %s); the relay may still be restarting", timeout, status_path);
            return 4;
        }
        msleep(50);
    }
}
