/* ratelimit - see ratelimit.h. */
#include "ratelimit.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <libgen.h>

#include "platform/ng_alloc.h"
#include "crypto.h"
#include "platform/ng_atomic.h"
#include "hex.h"
#include "ng_config.h"

#define RL_SLOTS (1u << 16)     /* per row; two rows per enabled class */

typedef struct {
    unsigned long long interval_ns; /* T: one unit every interval */
    unsigned long long window_ns;   /* T * burst: how far TAT may run ahead */
    ng_atomic_ullong *tat;      /* 2 * RL_SLOTS theoretical arrival times */
} rl_bucket_t;

/* trusted proxies: 16-byte ip_entry form + prefix bits (on the 4- or
 * 16-byte address); a short list, scanned linearly. */
typedef struct { unsigned char e[16]; unsigned bits; } rl_net_t;

/* One configuration: built whole by rl_configure, then published. Readers
 * load it once per call; a replaced state stays allocated (a reader may
 * still hold it) until rl_shutdown. A reconfigure that keeps a class's
 * rate and burst keeps its bucket table (and the clients' budgets). */
typedef struct rl_state {
    rl_bucket_t classes[RL_CLASSES];
    bool own_tat[RL_CLASSES];   /* this state allocated classes[c].tat */
    uint64_t seed[2];
    unsigned char (*ban_pk)[32]; size_t ban_pk_n;
    uint64_t ban_pk_generation;
    uint32_t *ban_pk_h; size_t ban_pk_hmask;    /* open addressing: index + 1 into ban_pk (O(1) lookups) */
    unsigned char (*ban_ip)[16]; size_t ban_ip_n;
    rl_net_t *trust; size_t trust_n;
    rl_net_t *plain; size_t plain_n;
    struct rl_state *prev;      /* replaced states, freed by rl_shutdown */
} rl_state_t;

static ng_atomic_ptr current;   /* rl_state_t *, NULL: nothing configured */
static const rl_state_t *state(void) { return (const rl_state_t *) ng_atomic_load_explicit(&current, NG_MO_ACQUIRE); }

static uint64_t mono_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    /* +1 s: 0 means "never used" in the table */
    return (uint64_t) t.tv_sec * 1000000000u + (uint64_t) t.tv_nsec + 1000000000u;
}

static uint64_t hash(const void *key, size_t len, uint64_t s) {
    const unsigned char *p = (const unsigned char *) key;
    uint64_t h = 0xcbf29ce484222325ull ^ s;
    for (size_t i = 0; i < len; i++) { h ^= p[i]; h *= 0x100000001b3ull; }
    h ^= h >> 33; h *= 0xff51afd7ed558ccdull; h ^= h >> 33;
    return h;
}

static bool enabled(const rl_state_t *S, rl_class_t c) { return S && c < RL_CLASSES && S->classes[c].tat != NULL; }
bool rl_enabled(rl_class_t c) { return enabled(state(), c); }

/* GCRA step on one bucket. commit=false: only test. */
static bool gcra(ng_atomic_ullong *slot, const rl_bucket_t *b, uint64_t now, bool commit) {
    unsigned long long tat = ng_atomic_load_explicit(slot, NG_MO_RELAXED);
    for (;;) {
        unsigned long long start = tat > now ? tat : now;
        unsigned long long next = start + b->interval_ns;
        bool ok = next - now <= b->window_ns;
        if (!commit) return ok;
        /* A row that is already full (collision) is not pushed further. */
        if (!ok) next = now + b->window_ns;
        if (ng_atomic_cas_weak_explicit(slot, &tat, next, NG_MO_RELAXED, NG_MO_RELAXED))
            return ok;
    }
}

bool rl_allow_at(rl_class_t c, const void *key, size_t len, uint64_t now) {
    const rl_state_t *S = state();
    if (!enabled(S, c)) return true;
    const rl_bucket_t *b = &S->classes[c];
    ng_atomic_ullong *s0 = &b->tat[hash(key, len, S->seed[0]) & (RL_SLOTS - 1)];
    ng_atomic_ullong *s1 = &b->tat[RL_SLOTS + (hash(key, len, S->seed[1]) & (RL_SLOTS - 1))];
    if (!gcra(s0, b, now, false) && !gcra(s1, b, now, false)) return false;
    (void) gcra(s0, b, now, true);
    (void) gcra(s1, b, now, true);
    return true;
}

bool rl_allow(rl_class_t c, const void *key, size_t len) {
    return !rl_enabled(c) || rl_allow_at(c, key, len, mono_ns());
}

/* ---- addresses ---------------------------------------------------------- */

/* Parse "1.2.3.4", "1.2.3.4:5", "::1", "[::1]:5", "fe80::1:443"? The last
 * is ambiguous; peers from ngws are "ip:port", so a trailing ":<digits>"
 * after an IPv6 address is only stripped when the rest still parses. */
static bool parse_ip(const char *s, unsigned char out[16], bool *v4) {
    char buf[80];
    size_t n = strlen(s);
    if (n == 0 || n >= sizeof buf) return false;
    memcpy(buf, s, n + 1);
    if (buf[0] == '[') {
        char *e = strchr(buf, ']');
        if (!e) return false;
        *e = '\0';
        memmove(buf, buf + 1, strlen(buf + 1) + 1);
    }
    struct in_addr a4; struct in6_addr a6;
    memset(out, 0, 16);
    if (inet_pton(AF_INET, buf, &a4) == 1) { memcpy(out, &a4, 4); *v4 = true; return true; }
    if (inet_pton(AF_INET6, buf, &a6) == 1) { memcpy(out, &a6, 16); *v4 = false; goto mapped; }
    char *colon = strrchr(buf, ':');
    if (!colon || colon == buf) return false;
    for (const char *p = colon + 1; *p; p++) if (*p < '0' || *p > '9') return false;
    *colon = '\0';
    if (inet_pton(AF_INET, buf, &a4) == 1) { memcpy(out, &a4, 4); *v4 = true; return true; }
    if (inet_pton(AF_INET6, buf, &a6) == 1) { memcpy(out, &a6, 16); *v4 = false; goto mapped; }
    return false;
mapped:   /* ::ffff:a.b.c.d is IPv4 */
    {
        static const unsigned char pre[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (!memcmp(out, pre, 12)) { memmove(out, out + 12, 4); memset(out + 4, 0, 12); *v4 = true; }
    }
    return true;
}

/* Ban entries are 16 bytes: IPv4 as 4 bytes + 12 zero, tagged by byte 15
 * = 4 so it cannot equal an IPv6 address with the same leading bytes. */
static void ip_entry(const unsigned char a[16], bool v4, unsigned char e[16]) {
    memcpy(e, a, 16);
    if (v4) { memset(e + 4, 0, 12); e[15] = 4; }
}

static int cmp32(const void *a, const void *b) { return memcmp(a, b, 32); }
static int cmp16(const void *a, const void *b) { return memcmp(a, b, 16); }

uint64_t rl_pubkey_ban_generation(void) {
    const rl_state_t *s = state();
    return s ? s->ban_pk_generation : 0;
}

bool rl_pubkey_banned(const char *hex) {
    const rl_state_t *S = state();
    if (!S || !S->ban_pk_n || !hex) return false;
    unsigned char k[32];
    if (!hex_decode(hex, 32, k)) return false;
    uint64_t h; memcpy(&h, k, 8);
    for (size_t i = (size_t) (h * 0x9E3779B97F4A7C15ull) & S->ban_pk_hmask;; i = (i + 1) & S->ban_pk_hmask) {
        uint32_t x = S->ban_pk_h[i];
        if (!x) return false;
        if (!memcmp(S->ban_pk[x - 1], k, 32)) return true;
    }
}

int rl_parse_peer(const char *peer, unsigned char out[16]) {
    bool v4;
    memset(out, 0, 16);
    if (!peer || !parse_ip(peer, out, &v4)) return 0;
    return v4 ? 4 : 16;
}

bool rl_ip_banned(const unsigned char ip[16], int len) {
    const rl_state_t *S = state();
    if (!S || !S->ban_ip_n || !len) return false;
    unsigned char e[16];
    ip_entry(ip, len == 4, e);
    return bsearch(e, S->ban_ip, S->ban_ip_n, 16, cmp16) != NULL;
}

bool rl_ip_text(const unsigned char ip[16], int len, char *out, size_t cap) {
    if (!out || !cap || (len != 4 && len != 16)) return false;
    return inet_ntop(len == 4 ? AF_INET : AF_INET6, ip, out, (socklen_t) cap) != NULL;
}

void rl_foreach_banned(void (*pk)(const char *hex64, void *arg), void (*ip)(const char *addr, void *arg), void *arg) {
    const rl_state_t *S = state();
    if (!S) return;
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; pk && i < S->ban_pk_n; i++) {
        char h[65];
        for (int j = 0; j < 32; j++) { h[2*j] = hx[S->ban_pk[i][j] >> 4]; h[2*j+1] = hx[S->ban_pk[i][j] & 15]; }
        h[64] = '\0';
        pk(h, arg);
    }
    for (size_t i = 0; ip && i < S->ban_ip_n; i++) {
        const unsigned char *e = S->ban_ip[i];
        bool v4 = e[15] == 4 && !memcmp(e + 4, "\0\0\0\0\0\0\0\0\0\0\0", 11);
        char a[64];
        if (rl_ip_text(e, v4 ? 4 : 16, a, sizeof a)) ip(a, arg);
    }
}

/* ---- trusted proxies / forwarded client address --------------------- */

static bool net_match(const rl_net_t *n, const unsigned char e[16]) {
    bool nv4 = n->e[15] == 4 && !memcmp(n->e + 4, "\0\0\0\0\0\0\0\0\0\0\0", 11);
    bool av4 = e[15] == 4 && !memcmp(e + 4, "\0\0\0\0\0\0\0\0\0\0\0", 11);
    if (nv4 != av4) return false;
    unsigned full = n->bits / 8, rem = n->bits % 8;
    if (memcmp(n->e, e, full)) return false;
    if (rem) {
        unsigned char m = (unsigned char) (0xff << (8 - rem));
        if ((n->e[full] & m) != (e[full] & m)) return false;
    }
    return true;
}

static bool entry_trusted(const rl_state_t *S, const unsigned char e[16]) {
    for (size_t i = 0; S && i < S->trust_n; i++) if (net_match(&S->trust[i], e)) return true;
    return false;
}

static bool trusted_proxy(const rl_state_t *S, const char *addr) {
    unsigned char a[16], e[16]; bool v4;
    if (!S || !S->trust_n || !addr || !parse_ip(addr, a, &v4)) return false;
    ip_entry(a, v4, e);
    return entry_trusted(S, e);
}

bool rl_trusted_proxy(const char *addr) { return trusted_proxy(state(), addr); }

bool rl_is_loopback(const char *peer) {
    unsigned char a[16];
    int n = rl_parse_peer(peer, a);
    if (n == 4) return a[0] == 127;
    return n == 16 && !memcmp(a, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 15) && a[15] == 1;
}

bool rl_plain_allowed(const char *peer) {
    unsigned char a[16], e[16];
    int n = rl_parse_peer(peer, a);
    if (n == 0) return false;
    if (rl_is_loopback(peer)) return true;
    const rl_state_t *S = state();
    ip_entry(a, n == 4, e);
    for (size_t i = 0; S && i < S->plain_n; i++) if (net_match(&S->plain[i], e)) return true;
    return false;
}

/* s[0..n) trimmed of spaces/tabs; parse into a (ip_entry form) + v4. */
static bool parse_token(const char *s, size_t n, unsigned char a[16], unsigned char e[16], bool *v4) {
    while (n && (*s == ' ' || *s == '\t')) { s++; n--; }
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r')) n--;
    char buf[80];
    if (n == 0 || n >= sizeof buf) return false;
    memcpy(buf, s, n); buf[n] = '\0';
    if (!parse_ip(buf, a, v4)) return false;
    ip_entry(a, *v4, e);
    return true;
}

static void format_ip(const unsigned char a[16], bool v4, char *out, size_t cap) {
    char txt[INET6_ADDRSTRLEN] = "";
    inet_ntop(v4 ? AF_INET : AF_INET6, a, txt, sizeof txt);
    snprintf(out, cap, "%s", txt);
}

/* The value of the LAST header line `name` (case-insensitive) before
 * position `end` in the block, or NULL. */
static const char *header_before(const char *h, const char *end, const char *name, size_t nlen,
                                 const char **vend, const char **line_start) {
    const char *found = NULL;
    for (const char *p = h; p < end;) {
        const char *eol = memchr(p, '\n', (size_t) (end - p));
        if (!eol) eol = end;
        if ((size_t) (eol - p) > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            found = p + nlen + 1; *vend = eol; *line_start = p;
        }
        p = eol + 1;
    }
    return found;
}

bool rl_client_ip(const char *peer, const char *headers, size_t headers_len, char *out, size_t cap) {
    char saved[80];
    snprintf(saved, sizeof saved, "%s", peer ? peer : "");
    snprintf(out, cap, "%s", saved);
    const rl_state_t *S = state();
    if (!headers || !headers_len || !trusted_proxy(S, saved)) return false;
    const char *hend = headers + headers_len;
    /* X-Forwarded-For: walk the entries right to left across all its
     * header lines (later lines were appended by nearer proxies). */
    unsigned char a[16], e[16], best[16]; bool v4, best_v4 = false, have = false;
    const char *limit = hend, *vend, *ls;
    const char *v;
    while ((v = header_before(headers, limit, "X-Forwarded-For", 15, &vend, &ls)) != NULL) {
        const char *q = vend;
        while (q > v) {
            const char *c = q;
            while (c > v && c[-1] != ',') c--;
            if (!parse_token(c, (size_t) (q - c), a, e, &v4)) {
                /* garbage (or an empty item): stop at the last good hop */
                bool blank = true;
                for (const char *z = c; z < q; z++) if (*z != ' ' && *z != '\t' && *z != '\r') blank = false;
                if (!blank) goto done;
            } else {
                memcpy(best, a, 16); best_v4 = v4; have = true;
                if (!entry_trusted(S, e)) goto done;
            }
            q = c > v ? c - 1 : v;
        }
        limit = ls;
    }
done:
    if (have) { format_ip(best, best_v4, out, cap); return true; }
    v = header_before(headers, hend, "X-Real-IP", 9, &vend, &ls);
    if (v && parse_token(v, (size_t) (vend - v), a, e, &v4)) { format_ip(a, v4, out, cap); return true; }
    return false;
}

/* ---- configuration ------------------------------------------------------ */

typedef struct { unsigned char *p; size_t n, cap, w; } vec_t;

static bool vec_push(vec_t *v, const unsigned char *item) {
    if (v->n == v->cap) {
        size_t cap = v->cap ? v->cap : 16, bytes;
        if (v->cap && !ng_size_mul(cap, 2, &cap)) return false;
        if (!ng_size_mul(cap, v->w, &bytes)) return false;
        unsigned char *p = (unsigned char *) realloc(v->p, bytes);
        if (!p) return false;
        v->p = p; v->cap = cap;
    }
    memcpy(v->p + v->n * v->w, item, v->w);
    v->n++;
    return true;
}

static ng_status_t add_pubkey(vec_t *v, const char *s, size_t n) {
    unsigned char k[32]; size_t got;
    if (n != 64 || !hex_to_bytes(s, 64, k, 32, &got)) return NG_E_INVALID;  /* operators may write uppercase */
    return vec_push(v, k) ? NG_OK : NG_E_NOMEM;
}

static ng_status_t add_ip(vec_t *v, const char *s, size_t n) {
    char buf[80]; unsigned char a[16], e[16]; bool v4;
    if (n == 0 || n >= sizeof buf) return NG_E_INVALID;
    memcpy(buf, s, n); buf[n] = '\0';
    if (!parse_ip(buf, a, &v4)) return NG_E_INVALID;
    ip_entry(a, v4, e);
    return vec_push(v, e) ? NG_OK : NG_E_NOMEM;
}

static ng_status_t add_list(vec_t *v, const char *list, ng_status_t (*add)(vec_t *, const char *, size_t)) {
    const char *p = list ? list : "";
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        const char *s = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
        if (p > s) { ng_status_t st = add(v, s, (size_t) (p - s)); if (st != NG_OK) return st; }
    }
    return NG_OK;
}

/* One ban-file pubkey token: npub or 64 hex. */
static bool token_key(const char *s, size_t n, unsigned char k[32]) {
    char buf[80], hex[65]; size_t got;
    if (n == 0 || n >= sizeof buf) return false;
    memcpy(buf, s, n); buf[n] = '\0';
    if (n == 63) return ng_config_decode_npub(buf, hex) && hex_decode(hex, 32, k);
    return n == 64 && hex_to_bytes(buf, 64, k, 32, &got);
}

static ng_status_t add_token(vec_t *v, const char *s, size_t n) {
    unsigned char k[32];
    if (!token_key(s, n, k)) return NG_E_INVALID;
    return vec_push(v, k) ? NG_OK : NG_E_NOMEM;
}

/* Lines: an npub or hex pubkey alone (the format NIP-86 writes), "pubkey <hex>",
 * "ip <addr>"; # starts a comment. A missing file is an empty list (NIP-86
 * creates it with its first ban). */
static ng_status_t load_file(const char *path, vec_t *pk, vec_t *ip, unsigned *bad_line) {
    FILE *f = fopen(path, "r");
    if (!f) return errno == ENOENT ? NG_OK : NG_E_IO;
    char line[512];
    unsigned no = 0;
    ng_status_t st = NG_OK;
    while (st == NG_OK && fgets(line, sizeof line, f)) {
        no++;
        char *h = strchr(line, '#'); if (h) *h = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        char *e = p + strlen(p);
        while (e > p && (e[-1] == '\n' || e[-1] == '\r' || e[-1] == ' ' || e[-1] == '\t')) *--e = '\0';
        if (!*p) continue;
        if (!strncmp(p, "pubkey", 6) && (p[6] == ' ' || p[6] == '\t')) st = add_list(pk, p + 7, add_pubkey);
        else if (!strncmp(p, "ip", 2) && (p[2] == ' ' || p[2] == '\t')) st = add_list(ip, p + 3, add_ip);
        else st = add_token(pk, p, strlen(p));
        if (st == NG_E_INVALID) *bad_line = no;
    }
    fclose(f);
    return st;
}

static void dedup_sorted(vec_t *v) {
    if (v->n < 2) return;
    size_t k = 1;
    for (size_t i = 1; i < v->n; i++)
        if (memcmp(v->p + i * v->w, v->p + (k - 1) * v->w, v->w))
            memmove(v->p + k++ * v->w, v->p + i * v->w, v->w);
    v->n = k;
}

static void state_free(rl_state_t *S) {
    for (int c = 0; c < RL_CLASSES; c++) if (S->own_tat[c]) free(S->classes[c].tat);
    free(S->ban_pk); free(S->ban_pk_h); free(S->ban_ip); free(S->trust); free(S->plain); free(S);
}

void rl_shutdown(void) {
    rl_state_t *S = (rl_state_t *) ng_atomic_exchange(&current, NULL);
    while (S) { rl_state_t *p = S->prev; state_free(S); S = p; }
}

/* "addr" or "addr/bits" -> rl_net_t (vec width sizeof(rl_net_t)). */
static ng_status_t add_net(vec_t *v, const char *s, size_t n) {
    char buf[80]; unsigned char a[16]; bool v4;
    if (n == 0 || n >= sizeof buf) return NG_E_INVALID;
    memcpy(buf, s, n); buf[n] = '\0';
    char *slash = strchr(buf, '/');
    long bits = -1;
    if (slash) {
        char *end = NULL;
        *slash = '\0';
        bits = strtol(slash + 1, &end, 10);
        if (end == slash + 1 || *end || bits < 0) return NG_E_INVALID;
    }
    if (!parse_ip(buf, a, &v4)) return NG_E_INVALID;
    long max = v4 ? 32 : 128;
    if (bits < 0) bits = max;
    if (bits > max) return NG_E_INVALID;
    rl_net_t net;
    memset(&net, 0, sizeof net);
    ip_entry(a, v4, net.e);
    net.bits = (unsigned) bits;
    return vec_push(v, (const unsigned char *) &net) ? NG_OK : NG_E_NOMEM;
}

static ng_status_t configure(const rl_config_t *cfg, unsigned *bad_line) {
    unsigned dummy;
    if (!bad_line) bad_line = &dummy;
    *bad_line = 0;
    rl_state_t *old = (rl_state_t *) ng_atomic_load(&current);
    rl_state_t *S = (rl_state_t *) calloc(1, sizeof(*S));
    if (!S) return NG_E_NOMEM;
    if (old) memcpy(S->seed, old->seed, sizeof S->seed);
    else {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0 || read(fd, S->seed, sizeof S->seed) != (ssize_t) sizeof S->seed) {
            S->seed[0] = (uint64_t) time(NULL) ^ ((uint64_t) getpid() << 32); S->seed[1] = ~S->seed[0] * 0x9e3779b97f4a7c15ull;
        }
        if (fd >= 0) close(fd);
    }
    ng_status_t st = NG_OK;
    for (int c = 0; c < RL_CLASSES && st == NG_OK; c++) {
        if (cfg->per_min[c] <= 0) continue;
        int burst = cfg->burst[c] > 0 ? cfg->burst[c] : 1;
        rl_bucket_t *b = &S->classes[c];
        b->interval_ns = 60000000000ull / (unsigned long long) cfg->per_min[c];
        b->window_ns = b->interval_ns * (unsigned long long) burst;
        if (old && old->classes[c].tat && old->classes[c].interval_ns == b->interval_ns &&
            old->classes[c].window_ns == b->window_ns) { b->tat = old->classes[c].tat; continue; }
        b->tat = (ng_atomic_ullong *) calloc(2u * RL_SLOTS, sizeof(ng_atomic_ullong));
        S->own_tat[c] = b->tat != NULL;
        if (!b->tat) st = NG_E_NOMEM;
    }
    vec_t pk = { NULL, 0, 0, 32 }, ip = { NULL, 0, 0, 16 }, tn = { NULL, 0, 0, sizeof(rl_net_t) }, pn = { NULL, 0, 0, sizeof(rl_net_t) };
    if (st == NG_OK) st = add_list(&pk, cfg->banned_pubkeys, add_pubkey);
    if (st == NG_OK) st = add_list(&ip, cfg->banned_ips, add_ip);
    if (st == NG_OK && cfg->ban_file && *cfg->ban_file) st = load_file(cfg->ban_file, &pk, &ip, bad_line);
    if (st == NG_OK)
        st = add_list(&tn, cfg->trusted_proxies ? cfg->trusted_proxies : RL_TRUSTED_PROXIES_DEFAULT, add_net);
    if (st == NG_OK && cfg->plain_allow_from) st = add_list(&pn, cfg->plain_allow_from, add_net);
    if (pk.n) qsort(pk.p, pk.n, 32, cmp32);
    if (ip.n) qsort(ip.p, ip.n, 16, cmp16);
    dedup_sorted(&pk); dedup_sorted(&ip);
    S->ban_pk = (unsigned char (*)[32]) pk.p; S->ban_pk_n = pk.n;
    if (st == NG_OK && pk.n) {
        size_t cap = 16;
        while (cap < pk.n * 2) cap *= 2;
        S->ban_pk_h = (uint32_t *) calloc(cap, sizeof *S->ban_pk_h);
        if (!S->ban_pk_h) st = NG_E_NOMEM;
        else {
            S->ban_pk_hmask = cap - 1;
            for (size_t i = 0; i < pk.n; i++) {
                uint64_t h; memcpy(&h, S->ban_pk[i], 8);
                size_t j = (size_t) (h * 0x9E3779B97F4A7C15ull) & S->ban_pk_hmask;
                while (S->ban_pk_h[j]) j = (j + 1) & S->ban_pk_hmask;
                S->ban_pk_h[j] = (uint32_t) i + 1;
            }
        }
    }
    S->ban_ip = (unsigned char (*)[16]) ip.p; S->ban_ip_n = ip.n;
    S->trust = (rl_net_t *) (void *) tn.p; S->trust_n = tn.n;
    S->plain = (rl_net_t *) (void *) pn.p; S->plain_n = pn.n;
    if (st != NG_OK) { state_free(S); return st; }    /* the running state stays */
    S->ban_pk_generation = old ? old->ban_pk_generation : 0;
    if (!old || old->ban_pk_n != pk.n || (pk.n && memcmp(old->ban_pk, pk.p, pk.n * 32)))
        S->ban_pk_generation++;
    S->prev = old;
    ng_atomic_store_explicit(&current, (void *) S, NG_MO_RELEASE);
    return NG_OK;
}

/* ---- the last configuration, for rl_reload and the ban file ------------ */
static pthread_mutex_t cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static rl_config_t last;                /* strings owned (strdup), under cfg_mu */

static char *dup_or_null(const char *s) { return s ? strdup(s) : NULL; }

static void last_set(const rl_config_t *c) {
    free((char *) last.banned_pubkeys); free((char *) last.banned_ips); free((char *) last.ban_file);
    free((char *) last.trusted_proxies); free((char *) last.plain_allow_from);
    last = *c;
    last.banned_pubkeys = dup_or_null(c->banned_pubkeys); last.banned_ips = dup_or_null(c->banned_ips);
    last.ban_file = dup_or_null(c->ban_file); last.trusted_proxies = dup_or_null(c->trusted_proxies);
    last.plain_allow_from = dup_or_null(c->plain_allow_from);
}

ng_status_t rl_configure(const rl_config_t *cfg, unsigned *bad_line) {
    pthread_mutex_lock(&cfg_mu);
    ng_status_t st = configure(cfg, bad_line);
    if (st == NG_OK && cfg != &last) last_set(cfg);
    pthread_mutex_unlock(&cfg_mu);
    return st;
}

ng_status_t rl_reload(void) {
    pthread_mutex_lock(&cfg_mu);
    unsigned line = 0;
    ng_status_t st = configure(&last, &line);
    pthread_mutex_unlock(&cfg_mu);
    return st;
}

bool rl_pubkey_conf_banned(const char *hex) {
    unsigned char k[32], e[32];
    if (!hex || !hex_decode(hex, 32, k)) return false;
    bool hit = false;
    pthread_mutex_lock(&cfg_mu);
    for (const char *p = last.banned_pubkeys ? last.banned_pubkeys : ""; *p && !hit;) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        const char *s0 = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
        hit = p > s0 && token_key(s0, (size_t) (p - s0), e) && !memcmp(e, k, 32);
    }
    pthread_mutex_unlock(&cfg_mu);
    return hit;
}

/* Parse one ban-file line in place: its pubkey (true) and the comment after it. */
static bool line_key(char *line, unsigned char k[32], char **comment) {
    char *h = strchr(line, '#');
    *comment = NULL;
    if (h) { *h = '\0'; char *c = h + 1; while (*c == ' ') c++; size_t n = strlen(c); while (n && (c[n-1] == '\n' || c[n-1] == '\r')) c[--n] = '\0'; *comment = c; }
    char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!strncmp(p, "pubkey", 6) && (p[6] == ' ' || p[6] == '\t')) { p += 7; while (*p == ' ' || *p == '\t') p++; }
    char *e = p;
    while (*e && *e != ' ' && *e != '\t' && *e != '\n' && *e != '\r' && *e != ',') e++;
    return token_key(p, (size_t) (e - p), k);
}

bool rl_foreach_ban_file(void (*cb)(const char *hex64, const char *reason, void *arg), void *arg) {
    pthread_mutex_lock(&cfg_mu);
    char *path = dup_or_null(last.ban_file);
    pthread_mutex_unlock(&cfg_mu);
    if (!path || !*path) { free(path); return true; }
    FILE *f = fopen(path, "r");
    free(path);
    if (!f) return errno == ENOENT;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        unsigned char k[32]; char *c, hex[65];
        if (!line_key(line, k, &c)) continue;
        hex_encode(k, 32, hex);
        cb(hex, c ? c : "", arg);
    }
    fclose(f);
    return true;
}

static pthread_mutex_t edit_mu = PTHREAD_MUTEX_INITIALIZER;

ng_status_t rl_ban_file_edit(const char *hex, bool add, const char *reason) {
    unsigned char k[32];
    if (!hex || !hex_decode(hex, 32, k)) return NG_E_INVALID;
    pthread_mutex_lock(&cfg_mu);
    char *path = dup_or_null(last.ban_file);
    pthread_mutex_unlock(&cfg_mu);
    if (!path || !*path) { free(path); return NG_E_UNKNOWN; }
    pthread_mutex_lock(&edit_mu);
    ng_status_t st = NG_E_IO;
    size_t plen = strlen(path);
    char *tmp = (char *) malloc(plen + 8), *dir = strdup(path);
    FILE *in = fopen(path, "r"), *out = NULL;
    if (!tmp || !dir || (!in && errno != ENOENT)) goto done;
    snprintf(tmp, plen + 8, "%s.tmp", path);
    out = fopen(tmp, "w");
    if (!out) goto done;
    bool present = false, ok = true;
    char line[512];
    while (in && fgets(line, sizeof line, in)) {
        char copy[512], *c; unsigned char lk[32];
        memcpy(copy, line, sizeof copy);
        bool mine = line_key(copy, lk, &c) && !memcmp(lk, k, 32);
        if (mine) { present = true; if (!add) continue; }
        size_t n = strlen(line);
        ok = ok && fwrite(line, 1, n, out) == n && (n == 0 || line[n - 1] == '\n' || fputc('\n', out) != EOF);
    }
    if (add && !present) {
        char npub[64], why[200];
        size_t w = 0;
        for (const char *r = reason ? reason : ""; *r && w < sizeof why - 1; r++) why[w++] = (*r == '\n' || *r == '\r') ? ' ' : *r;
        why[w] = '\0';
        if (!ng_config_encode_npub(hex, npub)) ok = false;
        else ok = ok && fprintf(out, w ? "%s # %s\n" : "%s\n", npub, why) > 0;
    }
    ok = ok && fflush(out) == 0 && fsync(fileno(out)) == 0;
    ok = fclose(out) == 0 && ok;
    out = NULL;
    if (!ok || rename(tmp, path) != 0) { unlink(tmp); goto done; }
    int dfd = open(dirname(dir), O_RDONLY);      /* the rename itself durable */
    if (dfd >= 0) { (void) fsync(dfd); close(dfd); }
    st = rl_reload();
done:
    if (in) fclose(in);
    if (out) { fclose(out); unlink(tmp); }
    pthread_mutex_unlock(&edit_mu);
    free(tmp); free(dir); free(path);
    return st;
}
