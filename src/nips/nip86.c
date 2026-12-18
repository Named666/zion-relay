/* nip86 - NIP-86 relay management API.
 *
 * Spec: nostr-protocol/nips 86.md and 43.md at 62d5fed, 98.md at ae0fd96
 * (docs/NIPS.md). JSON-RPC-like over HTTP on the relay's own URI, told
 * apart from NIP-11 by Content-Type: application/nostr+json+rpc. Every
 * method of the spec is implemented; the NIP-43 ones (claims, roles) only
 * while NIP-43 is active (nip43 = 1 and a relay key), and supportedmethods
 * lists exactly what this relay serves at that moment.
 *
 * HTTP (nip86_http, on an I/O loop):
 *   The HTTP route is claimed only while nip86_enabled(); otherwise the
 *       request falls through (a POST gets 405, like any other non-GET).
 *   404 another path than the configured URL's; 405 not POST; 415 a
 *       Content-Type is present and is not application/nostr+json+rpc
 *       (a missing Content-Type is accepted: Norma omits it); 413 body
 *       over 64 KiB (ngws max_http_body); 429 too many failed auths from the
 *       client address (NIP86_FAIL_MAX a minute) or the replay cache is full;
 *   401 Authorization missing or not a valid NIP-98 event for this request:
 *       kind 27235, valid id and signature, created_at within
 *       NIP86_AUTH_WINDOW s of now, "u" = the configured URL (or its http(s)
 *       twin; a trailing slash on the path is ignored), "method" = POST,
 *       "payload" = sha256 hex of the body (required by NIP-86);
 *       a new event id is recorded in the replay cache. The same id with
 *       the same body hash, still in the window, is a retry: the cached
 *       response is resent and the method is not run again. The same id
 *       with a different body is a replay (401). WatchTower adds a nonce
 *       tag so each click is a new id; Norma does not, so retries share
 *       an id and need this cache;
 *   403 a valid event by a pubkey that is not an admin;
 *   400 the body is not a JSON object with a string "method";
 *   200 {"result": ...} or {"result": null, "error": "..."} (unknown method,
 *       bad params, a rule refused it); 500 the storage commit failed.
 *
 * nip86 = auto (default) or off. auto enables the HTTP API when an admin
 * and a public URL both resolve: admins from nip86_admins (hex,
 * comma/space separated), else relay_pubkey; URL from nip86_url, else
 * relay_url. ws:// and http:// (wss:// and https://) name the same
 * endpoint, scheme and host compare case-insensitively, default ports are
 * dropped, "" path = "/", a trailing slash on a longer path is ignored.
 * If auto cannot resolve an admin or a URL, the
 * API stays off and one startup line says why ("NIP-86 unavailable: ...").
 * nip86 = off disables the API even when both resolve. Durable mgmt state
 * (bans, allow and kind lists, IP blocks, NIP-11 overrides, claims, roles)
 * is loaded and enforced even when the API is off or unavailable: turning
 * the switch off does not lift a ban. Admission checks stay O(1) and take
 * no lock while a list is empty.
 *
 * State: the mgmt table (storage.h), mirrored in memory in one keyset per
 * list behind one rwlock; per-list counts are published in atomics so the
 * admission checks take no lock while a list is empty (O(1) either way).
 * Every change runs as a writer job (relay_core_submit_job): the rows, the
 * memory, any deletion and NIP-43 events in one SAVEPOINT of the batch
 * transaction; the reply is sent from the job's completion, after the
 * synchronous=FULL COMMIT. A failed job or COMMIT reloads the memory from
 * the database.
 *
 * Write policy, in order (accept_publish on the worker, ids and authors
 * again on the writer, nip86_commit_check):
 *   1. blocked IP (banned_ips / ban_file / blockip): the connection is
 *      refused at open, and closed (1008) when blockip commits;
 *   2. banned pubkey (banned_pubkeys / ban_file / banpubkey, or a public
 *      "p" tag on the latest kind 10084 published by the operator or a
 *      NIP-86 admin — a haven-compatible convention, not a NIP; encrypted
 *      entries are skipped; the operator and admins are never banned this
 *      way);
 *   3. banned event id (banevent: also deletes the stored copy);
 *   4. disallowed kind (disallowkind of a kind that is not on the allow
 *      list). disallowkind of a kind that is on the allow list removes it
 *      from the allow list only, and does not add it to the deny list; when
 *      the last allowed kind is removed this way, the allow list is empty
 *      and every kind is accepted again except explicit denials (the NIP
 *      has no method that says "allow all kinds");
 *   5. an allowed event id (allowevent) skips 6 and 7, so do NIP-86 admins
 *      and the operator (relay_pubkey);
 *   6. when the kind allow list is not empty, the kind must be on it;
 *   7. when the pubkey allow list is not empty, the author must be on it or
 *      a NIP-43 member; NIP-43 members_only accepts NIP-86-allowed authors
 *      the same way (nip86_write_allowed). Join / leave requests (28934 /
 *      28936) pass 6 and 7.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE                     /* asprintf */
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "nip86.h"
#include "nip43.h"
#include "nip_plugin.h"
#include "crypto.h"
#include "dedupe.h"
#include "event_tags.h"
#include "keyset.h"
#include "ng_config.h"
#include "wot.h"
#include "ratelimit.h"
#include "relay_core.h"
#include "platform/ng_atomic.h"

#define NIP86_CTYPE        "application/nostr+json+rpc"
#define NIP86_AUTH_WINDOW  60          /* s: NIP-98 created_at skew either way */
#define NIP86_SEEN_SLOTS   4096        /* replay cache: auth ids within the window */
#define NIP86_FAIL_SLOTS   1024
#define NIP86_FAIL_MAX     10          /* failed auths per client address per minute */
#define NIP86_REASON_MAX   1024
#define NIP86_CLAIM_MAX    128
#define NIP86_ROLE_ID_MAX  64
#define NIP86_REPORTS_MAX  1000        /* newest NIP-56 reports read per call */
#define NIP86_QUEUE_MAX    500         /* events returned per call */
#define CONF_REASON        "zionrelay.conf"

/* ---- state ------------------------------------------------------------- */
enum { L_BAN_PK, L_ALLOW_PK, L_BAN_EV, L_ALLOW_EV, L_ALLOW_KIND, L_DENY_KIND, L_BLOCK_IP,
       L_CLAIM, L_ROLE, L_ROLE_PK, L_COUNT };
static const char *const list_names[L_COUNT] = {
    "ban_pk", "allow_pk", "ban_ev", "allow_ev", "allow_kind", "deny_kind", "block_ip",
    "claim", "role", "role_pk",
};
#define L_INFO "info"                   /* rows name / description / icon */

static pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
static keyset_t sets[L_COUNT];          /* value: reason, or the row value (claim, role, role_pk) */
static keyset_t owner_bans;             /* kind 10084 union; value = the list's author */
static char *info[3];                   /* NIP-11 overrides, NULL = none */
static ng_atomic_int counts[L_COUNT];   /* sets[i].n, for the lock-free fast paths */
static ng_atomic_int owner_count;

static int list_index(const char *name) {
    for (int i = 0; i < L_COUNT; i++) if (!strcmp(list_names[i], name)) return i;
    return -1;
}
static int info_index(const char *key) {
    return !strcmp(key, "name") ? NIP86_INFO_NAME : !strcmp(key, "description") ? NIP86_INFO_DESCRIPTION
         : !strcmp(key, "icon") ? NIP86_INFO_ICON : -1;
}
static bool active(int l) { return ng_atomic_load_explicit(&counts[l], NG_MO_RELAXED) > 0; }
static void publish_counts(void) {
    for (int i = 0; i < L_COUNT; i++) ng_atomic_store_explicit(&counts[i], (int) sets[i].n, NG_MO_RELAXED);
}
static bool is_admin(const char *pk);
static bool is_operator(const char *pk);
static bool hex_key(const char *hex, uint8_t k[32]);
static void owner_reload(storage_context_t *st);
static bool owner_has(const char *hex);
static bool owner_active(void) { return ng_atomic_load_explicit(&owner_count, NG_MO_RELAXED) > 0; }

/* Parse an IP address (no port): IPv4, IPv6, ::ffff:a.b.c.d as IPv4 (as
 * rl_parse_peer stores connection addresses). */
static bool parse_ip(const char *s, unsigned char ip[16], int *len) {
    memset(ip, 0, 16);
    if (inet_pton(AF_INET, s, ip) == 1) { *len = 4; return true; }
    if (inet_pton(AF_INET6, s, ip) != 1) return false;
    static const unsigned char mapped[12] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff };
    if (!memcmp(ip, mapped, 12)) { memmove(ip, ip + 12, 4); memset(ip + 4, 0, 12); *len = 4; }
    else *len = 16;
    return true;
}
static void ip_key(const unsigned char ip[16], int len, uint8_t key[32]) {
    unsigned char b[17];
    memset(b, 0, sizeof b);
    memcpy(b, ip, len == 4 ? 4 : 16);
    b[16] = (unsigned char) len;
    keyset_key(key, b, sizeof b);
}
static bool kind_parse(const char *s, uint32_t *k) {
    if (!*s || strlen(s) > 5) return false;
    uint32_t v = 0;
    for (const char *p = s; *p; p++) { if (*p < '0' || *p > '9') return false; v = v * 10 + (uint32_t) (*p - '0'); }
    if (v > 65535) return false;
    *k = v;
    return true;
}
static void kind_key(uint32_t k, uint8_t key[32]) { keyset_key(key, &k, sizeof k); }

/* The set key of a row's key text. */
static bool row_key(int l, const char *k, uint8_t key[32]) {
    switch (l) {
    case L_BAN_PK: case L_ALLOW_PK: case L_BAN_EV: case L_ALLOW_EV:
        return strlen(k) == 64 && hex_to_bytes(k, 64, key, 32, NULL);
    case L_ALLOW_KIND: case L_DENY_KIND: {
        uint32_t v;
        if (!kind_parse(k, &v)) return false;
        kind_key(v, key);
        return true;
    }
    case L_BLOCK_IP: {
        unsigned char ip[16]; int len;
        if (!parse_ip(k, ip, &len)) return false;
        ip_key(ip, len, key);
        return true;
    }
    default:
        sha256((const uint8_t *) k, strlen(k), key);
        return true;
    }
}

/* Apply one row to memory (lock held for writing). value NULL = delete. */
static bool mem_apply(const char *list, const char *key, const char *value) {
    if (!strcmp(list, L_INFO)) {
        int f = info_index(key);
        if (f < 0) return false;
        char *v = value ? string_dup(value) : NULL;
        if (value && !v) return false;
        free(info[f]); info[f] = v;
        return true;
    }
    int l = list_index(list);
    uint8_t k[32];
    if (l < 0 || !row_key(l, key, k)) return false;
    if (!value) { keyset_del(&sets[l], k); return true; }
    return keyset_put(&sets[l], k, value);
}

static void load_row(const char *list, const char *key, const char *value, void *arg) {
    (void) arg;
    if (!list || (list_index(list) < 0 && strcmp(list, L_INFO))) return;     /* another module's rows (nip05) */
    if (key && value && !mem_apply(list, key, value))
        fprintf(stderr, "nip86: ignoring stored row %s/%s\n", list, key);
}

/* Rebuild memory from the database (this thread's connection). */
static void reload(storage_context_t *st) {
    pthread_rwlock_wrlock(&lock);
    for (int i = 0; i < L_COUNT; i++) keyset_clear(&sets[i]);
    for (int i = 0; i < 3; i++) { free(info[i]); info[i] = NULL; }
    if (st && st->mgmt_scan && !st->mgmt_scan(load_row, NULL))
        fprintf(stderr, "nip86: could not load the management state\n");
    publish_counts();
    pthread_rwlock_unlock(&lock);
    owner_reload(st);
}

/* ---- config ------------------------------------------------------------ */
static const char *admins_csv(void) { return ng_info()->nip86_admins[0] ? ng_info()->nip86_admins : ng_info()->pubkey; }
static const char *api_url(void) { return ng_info()->nip86_url[0] ? ng_info()->nip86_url : ng_info()->relay_url; }

/* The i-th 64-hex entry of a comma/space separated list. */
static bool list_hex(const char *csv, int i, const char **p) {
    const char *s = csv;
    for (int n = 0; *s; ) {
        while (*s == ',' || *s == ' ' || *s == '\t') s++;
        const char *e = s;
        while (*e && *e != ',' && *e != ' ' && *e != '\t') e++;
        if (e - s == 64) { if (n++ == i) { *p = s; return true; } }
        s = e;
    }
    return false;
}
static bool is_admin(const char *pk) {
    const char *a;
    for (int i = 0; pk && list_hex(admins_csv(), i, &a); i++) if (!strncasecmp(a, pk, 64)) return true;
    return false;
}
static bool is_operator(const char *pk) {
    if (!pk || !*pk) return false;
    if (ng_info()->pubkey[0] && !strcasecmp(ng_info()->pubkey, pk)) return true;
    const char *self = crypto_relay_pubkey();
    return self && self[0] && !strcasecmp(self, pk);
}

static bool owner_has(const char *hex) {
    if (!owner_active() || !hex) return false;
    uint8_t k[32];
    if (!hex_key(hex, k)) return false;
    pthread_rwlock_rdlock(&lock);
    const char *author = keyset_get(&owner_bans, k);
    bool r = author && (is_admin(author) || is_operator(author));
    pthread_rwlock_unlock(&lock);
    return r;
}

static void owner_take_p(const event_t *ev, keyset_t *dst) {
    jstr_t key, tag, tags = jl_str(ev->tags_json ? ev->tags_json : "[]");
    size_t off = 0;
    while ((off = jl_next(tags, off, &key, &tag)) != 0) {
        jstr_t v;
        if (!tag_named(tag, "p", &v) || !v.buf) continue;
        char *pk = jl_unquote(v);
        uint8_t k[32];
        if (pk && strlen(pk) == 64 && hex_key(pk, k) && !is_operator(pk) && !is_admin(pk))
            keyset_put(dst, k, ev->pubkey);
        free(pk);
    }
}

static void owner_scan_cb(const event_t *ev, void *arg) {
    if (!ev || ev->kind != 10084) return;
    if (!is_admin(ev->pubkey) && !is_operator(ev->pubkey)) return;
    owner_take_p(ev, (keyset_t *) arg);
}

/* Latest stored kind 10084 of the operator and of each current admin, union
 * of their public "p" tags. Encrypted / non-hex entries are skipped. Called
 * from reload() and after a 10084 or kind-5 is stored. */
static void owner_reload(storage_context_t *st) {
    keyset_t fresh;
    memset(&fresh, 0, sizeof fresh);
    if (st && st->scan_kinds) {
        int kinds[] = { 10084 };
        if (!st->scan_kinds(kinds, 1, owner_scan_cb, &fresh)) {
            keyset_clear(&fresh);
            fprintf(stderr, "nip86: could not load the kind 10084 ban list\n");
            return;   /* keep the previous set */
        }
    }
    pthread_rwlock_wrlock(&lock);
    keyset_clear(&owner_bans);
    owner_bans = fresh;
    ng_atomic_store_explicit(&owner_count, (int) owner_bans.n, NG_MO_RELAXED);
    pthread_rwlock_unlock(&lock);
}

static void on_event_committed(const event_t *ev, bool stored, void *ctx) {
    (void) ctx;
    if (!stored || !ev) return;
    if (ev->kind != 10084 && ev->kind != 5) return;
    owner_reload(relay_core_storage());
}

bool nip86_enabled(void) {
    const char *a;
    return ng_info()->nip86 && list_hex(admins_csv(), 0, &a) && api_url()[0];
}

/* ---- policy -------------------------------------------------------------- */
static bool hex_key(const char *hex, uint8_t k[32]) { return hex && strlen(hex) == 64 && hex_to_bytes(hex, 64, k, 32, NULL); }

static bool in_set(int l, const uint8_t k[32]) {
    if (!active(l)) return false;
    pthread_rwlock_rdlock(&lock);
    bool r = keyset_get(&sets[l], k) != NULL;
    pthread_rwlock_unlock(&lock);
    return r;
}
static bool hex_in(int l, const char *hex) {
    uint8_t k[32];
    return active(l) && hex_key(hex, k) && in_set(l, k);
}

static bool nip86_ip_blocked(const unsigned char ip[16], int len) {
    if (!active(L_BLOCK_IP) || (len != 4 && len != 16)) return false;
    uint8_t k[32];
    ip_key(ip, len, k);
    return in_set(L_BLOCK_IP, k);
}

const char *nip86_pubkey_ban_reason(const char *pk) {
    if (rl_pubkey_banned(pk) || hex_in(L_BAN_PK, pk)) return "blocked: this pubkey is banned from this relay";
    if (owner_has(pk)) return "blocked: this pubkey is on the owner's kind 10084 ban list";
    return NULL;
}

static bool nip86_commit_check(const event_t *ev, char *reason, size_t rs) {
    const char *ban = nip86_pubkey_ban_reason(ev->pubkey);
    if (ban) { snprintf(reason, rs, "%s", ban); return false; }
    if (hex_in(L_BAN_EV, ev->id)) { snprintf(reason, rs, "blocked: this event is banned from this relay"); return false; }
    return true;
}

bool nip86_write_allowed(const event_t *ev) {
    return hex_in(L_ALLOW_EV, ev->id) || hex_in(L_ALLOW_PK, ev->pubkey) || is_admin(ev->pubkey);
}

bool nip86_writes_restricted(void) { return active(L_ALLOW_PK) || active(L_ALLOW_KIND); }

static bool accept_publish(relay_conn_t *c, const event_t *ev, char *reason, size_t rs, void *ctx) {
    (void) c; (void) ctx;
    if (!active(L_BAN_PK) && !active(L_BAN_EV) && !active(L_DENY_KIND) && !active(L_ALLOW_KIND) && !active(L_ALLOW_PK)
        && !owner_active())
        return true;                                    /* the common case: nothing configured (the core checks ban_file) */
    if (!nip86_commit_check(ev, reason, rs)) return false;
    uint8_t kk[32];
    kind_key((uint32_t) ev->kind, kk);
    if (in_set(L_DENY_KIND, kk)) { snprintf(reason, rs, "blocked: kind %d is not allowed on this relay", ev->kind); return false; }
    if (hex_in(L_ALLOW_EV, ev->id) || is_admin(ev->pubkey) || is_operator(ev->pubkey)) return true;
    bool join = ev->kind == 28934 || ev->kind == 28936;
    if (active(L_ALLOW_KIND) && !join && !in_set(L_ALLOW_KIND, kk)) {
        snprintf(reason, rs, "blocked: kind %d is not allowed on this relay", ev->kind); return false;
    }
    /* the allow list, NIP-43 members and the web of trust are one union (docs/WOT.md) */
    if (active(L_ALLOW_PK) && !join && !hex_in(L_ALLOW_PK, ev->pubkey) && !nip43_is_member(ev->pubkey) && !wot_trusted(ev->pubkey)) {
        snprintf(reason, rs, "restricted: this pubkey is not allowed to publish on this relay"); return false;
    }
    return true;
}

bool nip86_claim_ok(const char *code) {
    if (!code || !*code || !active(L_CLAIM)) return false;
    uint8_t k[32];
    sha256((const uint8_t *) code, strlen(code), k);
    return in_set(L_CLAIM, k);
}

void nip86_member_roles(const char *pk, void (*cb)(const char *role, void *arg), void *arg) {
    if (!pk || !active(L_ROLE_PK)) return;
    pthread_rwlock_rdlock(&lock);
    const keyset_t *s = &sets[L_ROLE_PK];
    for (size_t i = 0; i < s->cap; i++)                 /* value "pk:role" */
        if (s->slots[i].used && !strncmp(s->slots[i].val, pk, 64) && s->slots[i].val[64] == ':')
            cb(s->slots[i].val + 65, arg);
    pthread_rwlock_unlock(&lock);
}

char *nip86_info_override(int field) {
    if (field < 0 || field > 2) return NULL;
    pthread_rwlock_rdlock(&lock);
    char *v = info[field] ? string_dup(info[field]) : NULL;
    pthread_rwlock_unlock(&lock);
    return v;
}

/* ---- URLs ------------------------------------------------------------------ */
typedef struct { char scheme[8]; char host[256]; char path[1024]; } url_t;

/* Normalize: ws -> http, wss -> https; scheme and host lowercase; default
 * port dropped; empty path -> "/". false for anything else. */
static bool url_parse(const char *u, size_t n, url_t *o) {
    memset(o, 0, sizeof *o);
    const char *e = u + n, *sep = NULL;
    for (const char *p = u; p + 3 <= e; p++) if (p[0] == ':' && p[1] == '/' && p[2] == '/') { sep = p; break; }
    if (!sep || sep - u >= (long) sizeof o->scheme) return false;
    for (size_t i = 0; i < (size_t) (sep - u); i++) o->scheme[i] = (char) (u[i] >= 'A' && u[i] <= 'Z' ? u[i] + 32 : u[i]);
    if (!strcmp(o->scheme, "ws")) strcpy(o->scheme, "http");
    else if (!strcmp(o->scheme, "wss")) strcpy(o->scheme, "https");
    else if (strcmp(o->scheme, "http") && strcmp(o->scheme, "https")) return false;
    const char *h = sep + 3, *he = h;
    while (he < e && *he != '/' && *he != '?' && *he != '#') he++;
    if (he == h || he - h >= (long) sizeof o->host) return false;
    for (size_t i = 0; i < (size_t) (he - h); i++) {
        char c = h[i];
        if ((unsigned char) c <= 0x20 || c == '@') return false;
        o->host[i] = (char) (c >= 'A' && c <= 'Z' ? c + 32 : c);
    }
    size_t hl = strlen(o->host);
    const char *dp = !strcmp(o->scheme, "https") ? ":443" : ":80";
    if (hl > strlen(dp) && !strcmp(o->host + hl - strlen(dp), dp)) o->host[hl - strlen(dp)] = '\0';
    size_t pl = (size_t) (e - he);
    if (pl + 2 > sizeof o->path) return false;
    if (pl == 0 || *he != '/') o->path[0] = '/';
    memcpy(o->path + strlen(o->path), he, pl);
    for (const char *p = o->path; *p; p++) if ((unsigned char) *p <= 0x20) return false;
    /* Trailing slashes after the first "/" are insignificant (WatchTower's
     * URL.toString() adds one; Norma often omits it). */
    {
        char *q = o->path;
        while (*q && *q != '?' && *q != '#') q++;
        char *slash = q;
        while (slash > o->path + 1 && slash[-1] == '/') slash--;
        if (slash < q) memmove(slash, q, strlen(q) + 1);
    }
    return true;
}
static bool url_same(const url_t *a, const url_t *b) {
    return !strcmp(a->scheme, b->scheme) && !strcmp(a->host, b->host) && !strcmp(a->path, b->path);
}

/* ---- HTTP helpers --------------------------------------------------------- */
static bool header(const char *h, size_t n, const char *name, const char **v, size_t *vl) {
    size_t nl = strlen(name);
    const char *p = h, *end = h + n;
    while (p && p < end) {
        const char *eol = (const char *) memchr(p, '\n', (size_t) (end - p));
        if (!eol) eol = end;
        if ((size_t) (eol - p) > nl && !strncasecmp(p, name, nl) && p[nl] == ':') {
            const char *a = p + nl + 1, *b = eol;
            while (a < b && (*a == ' ' || *a == '\t')) a++;
            while (b > a && (b[-1] == '\r' || b[-1] == ' ' || b[-1] == '\t')) b--;
            *v = a; *vl = (size_t) (b - a);
            return true;
        }
        p = eol + 1;
    }
    return false;
}

static bool is_rpc_ctype(const char *headers, size_t n) {
    const char *v; size_t vl;
    if (!header(headers, n, "Content-Type", &v, &vl)) return false;
    size_t m = 0;
    while (m < vl && v[m] != ';') m++;
    while (m > 0 && (v[m - 1] == ' ' || v[m - 1] == '\t')) m--;
    return m == strlen(NIP86_CTYPE) && !strncasecmp(v, NIP86_CTYPE, m);
}

static bool nip86_is_rpc(const char *method, size_t method_len, const char *headers, size_t headers_len) {
    return (method_len == 4 && !memcmp(method, "POST", 4)) || is_rpc_ctype(headers, headers_len);
}

/* JSON string literal of s (malloc'd). */
static void seen_remember(const uint8_t *id, int status, const char *body);

static char *json_quote(const char *s) {
    json_builder_t b;
    json_builder_start(&b);
    json_builder_append_string(&b, s);
    const char *j = json_builder_finish(&b);
    size_t n = j ? json_builder_length(&b) : 0;
    char *out = n >= 2 ? (char *) malloc(n - 1) : NULL;  /* strip the builder's [ ] */
    if (out) { memcpy(out, j + 1, n - 2); out[n - 2] = '\0'; }
    json_builder_free(&b);
    return out;
}

static void send_error(nip86_reply_fn reply, void *h, int status, const char *extra, const char *msg, const uint8_t *auth_id) {
    char *q = json_quote(msg);
    char *body = NULL;
    if (q && asprintf(&body, "{\"result\":null,\"error\":%s}", q) < 0) body = NULL;
    const char *out = body ? body : "{\"result\":null,\"error\":\"error: out of memory\"}";
    if (auth_id) seen_remember(auth_id, status, out);
    reply(h, status, extra, out);
    free(q); free(body);
}
static void send_result(nip86_reply_fn reply, void *h, const char *result, const uint8_t *auth_id) {
    char *body = NULL;
    if (asprintf(&body, "{\"result\":%s}", result) < 0) body = NULL;
    if (body) {
        if (auth_id) seen_remember(auth_id, 200, body);
        reply(h, 200, NULL, body);
    } else send_error(reply, h, 500, NULL, "error: out of memory", auth_id);
    free(body);
}

/* ---- NIP-98 ---------------------------------------------------------------- */
static pthread_mutex_t auth_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t auth_cv = PTHREAD_COND_INITIALIZER;
static struct { uint8_t id[32]; uint8_t body[32]; time_t until; int status; char *resp; } seen[NIP86_SEEN_SLOTS];
static size_t seen_head;
static struct { uint8_t key[32]; time_t start; int n; } fails[NIP86_FAIL_SLOTS];

static size_t fail_slot(const uint8_t k[32]) {
    uint64_t h = 1469598103934665603ull;
    for (int i = 0; i < 32; i++) h = (h ^ k[i]) * 1099511628211ull;
    return (size_t) (h % NIP86_FAIL_SLOTS);
}
static bool fail_limited(const uint8_t k[32], time_t now) {
    pthread_mutex_lock(&auth_mu);
    size_t i = fail_slot(k);
    bool r = !memcmp(fails[i].key, k, 32) && now - fails[i].start < 60 && fails[i].n >= NIP86_FAIL_MAX;
    pthread_mutex_unlock(&auth_mu);
    return r;
}
static void fail_note(const uint8_t k[32], time_t now) {
    pthread_mutex_lock(&auth_mu);
    size_t i = fail_slot(k);
    if (memcmp(fails[i].key, k, 32) || now - fails[i].start >= 60) {
        memcpy(fails[i].key, k, 32); fails[i].start = now; fails[i].n = 0;
    }
    fails[i].n++;
    pthread_mutex_unlock(&auth_mu);
}

/* 0: recorded as new; 1: same id, different body (replay); 2: cache full;
 * 3: same id and body, *st and *resp set to the cached reply (caller frees *resp);
 * 4: same id and body, the first request never stored a reply (timeout). */
enum { SEEN_NEW = 0, SEEN_REPLAY = 1, SEEN_FULL = 2, SEEN_RETRY = 3, SEEN_WAIT = 4 };

static int seen_check(const uint8_t id[32], const uint8_t body[32], time_t created_at, time_t now,
                      int *st, char **resp) {
    pthread_mutex_lock(&auth_mu);
    for (;;) {
        int idx = -1;
        for (size_t i = 0; i < NIP86_SEEN_SLOTS; i++)
            if (seen[i].until >= now && !memcmp(seen[i].id, id, 32)) { idx = (int) i; break; }
        if (idx >= 0) {
            if (memcmp(seen[idx].body, body, 32)) { pthread_mutex_unlock(&auth_mu); return SEEN_REPLAY; }
            if (seen[idx].resp) {
                *st = seen[idx].status;
                *resp = string_dup(seen[idx].resp);
                pthread_mutex_unlock(&auth_mu);
                return *resp ? SEEN_RETRY : SEEN_FULL;
            }
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += 15;
            if (pthread_cond_timedwait(&auth_cv, &auth_mu, &ts) == ETIMEDOUT) {
                pthread_mutex_unlock(&auth_mu);
                return SEEN_WAIT;
            }
            now = time(NULL);
            continue;
        }
        if (seen[seen_head].until >= now) { pthread_mutex_unlock(&auth_mu); return SEEN_FULL; }
        free(seen[seen_head].resp);
        memset(&seen[seen_head], 0, sizeof seen[0]);
        memcpy(seen[seen_head].id, id, 32);
        memcpy(seen[seen_head].body, body, 32);
        seen[seen_head].until = created_at + NIP86_AUTH_WINDOW + 1;   /* past it the event is stale anyway */
        seen_head = (seen_head + 1) % NIP86_SEEN_SLOTS;
        pthread_mutex_unlock(&auth_mu);
        return SEEN_NEW;
    }
}

static void seen_remember(const uint8_t *id, int status, const char *body) {
    if (!id || !body) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&auth_mu);
    for (size_t i = 0; i < NIP86_SEEN_SLOTS; i++) {
        if (seen[i].until >= now && !memcmp(seen[i].id, id, 32)) {
            free(seen[i].resp);
            seen[i].status = status;
            seen[i].resp = string_dup(body);
            break;
        }
    }
    pthread_cond_broadcast(&auth_cv);
    pthread_mutex_unlock(&auth_mu);
}

/* Verify the Authorization header. NULL on success (*ev filled, release
 * it), else the 401 reason. */
static const char *auth_check(const nip86_request_t *rq, event_t *ev, bool *have_ev, time_t now) {
    *have_ev = false;
    const char *v; size_t vl;
    if (!header(rq->headers, rq->headers_len, "Authorization", &v, &vl)) return "unauthorized: missing Authorization header (NIP-98)";
    if (vl < 6 || strncasecmp(v, "Nostr ", 6)) return "unauthorized: the Authorization scheme must be Nostr (NIP-98)";
    v += 6; vl -= 6;
    while (vl && *v == ' ') { v++; vl--; }
    static const size_t cap = 16384;
    if (!vl || vl > cap / 3 * 4 + 4) return "unauthorized: invalid NIP-98 token";
    char *buf = (char *) malloc(cap + 1);
    if (!buf) return "error: out of memory";
    long n = base64_decode(v, vl, (uint8_t *) buf, cap);
    if (n <= 0) { free(buf); return "unauthorized: the NIP-98 token is not base64"; }
    buf[n] = '\0';
    const char *why = NULL;
    if (memchr(buf, '\0', (size_t) n) || !jl_valid(buf, (size_t) n) || !json_parse_event_why(buf, ev, &why)) {
        free(buf); return "unauthorized: the NIP-98 token is not a valid event";
    }
    free(buf);
    *have_ev = true;
    if (!check_event(ev)) return "unauthorized: bad NIP-98 event id or signature";
    if (ev->kind != 27235) return "unauthorized: the NIP-98 event must be kind 27235";
    if (ev->created_at < now - NIP86_AUTH_WINDOW || ev->created_at > now + NIP86_AUTH_WINDOW)
        return "unauthorized: the NIP-98 event created_at is not within 60 seconds of now";
    char *u = event_tag_value(ev, "u"), *m = event_tag_value(ev, "method"), *pl = event_tag_value(ev, "payload");
    const char *bad = NULL;
    url_t want, got;
    if (!u || !url_parse(u, strlen(u), &got) || !url_parse(api_url(), strlen(api_url()), &want) || !url_same(&got, &want))
        bad = "unauthorized: the NIP-98 \"u\" tag does not match this relay's URL";
    else if (!m || strcmp(m, "POST")) bad = "unauthorized: the NIP-98 \"method\" tag must be POST";
    else {
        uint8_t d[32];
        sha256((const uint8_t *) (rq->body ? rq->body : ""), rq->body_len, d);
        char hex[65];
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) { hex[2*i] = hx[d[i] >> 4]; hex[2*i+1] = hx[d[i] & 15]; }
        hex[64] = '\0';
        if (!pl) bad = "unauthorized: the NIP-98 \"payload\" tag is required";
        else if (strlen(pl) != 64 || strcasecmp(pl, hex)) bad = "unauthorized: the NIP-98 \"payload\" tag does not match the body's sha256";
    }
    free(u); free(m); free(pl);
    return bad;
}

/* ---- params ---------------------------------------------------------------- */
typedef struct {
    nip86_reply_fn reply; void *h;
    jstr_t params;                      /* the params array token (or "[]") */
    const char *err;                    /* first parameter error */
    uint8_t auth_id[32];
    bool have_auth;
} call_t;

static bool param_tok(const call_t *c, int i, jstr_t *out) {
    jstr_t key, val;
    size_t off = 0;
    for (int n = 0; (off = jl_next(c->params, off, &key, &val)) != 0; n++)
        if (n == i) { *out = val; return true; }
    return false;
}

/* Parameter i as a string (malloc'd). Missing or null: "" when optional,
 * else an error. Longer than max bytes, not a string or holding NUL: error. */
static char *param_str(call_t *c, int i, bool optional, size_t max) {
    jstr_t t;
    if (!param_tok(c, i, &t) || (t.len == 4 && !memcmp(t.buf, "null", 4))) {
        if (optional) return string_dup("");
        c->err = "invalid params: a required parameter is missing";
        return NULL;
    }
    if (t.len < 2 || t.buf[0] != '"') { c->err = "invalid params: expected a string"; return NULL; }
    char *s = (char *) malloc(t.len + 1);
    size_t n = 0;
    if (!s || !jl_unescape(t, s, &n)) { free(s); c->err = "invalid params: bad string"; return NULL; }
    s[n] = '\0';
    if (memchr(s, '\0', n)) { free(s); c->err = "invalid params: strings must not contain NUL"; return NULL; }
    if (n > max) { free(s); c->err = "invalid params: a string is too long"; return NULL; }
    return s;
}

static bool param_hex(call_t *c, int i, char out[65], const char *what) {
    char *s = param_str(c, i, false, 64);
    bool ok = s && strlen(s) == 64;
    for (size_t j = 0; ok && j < 64; j++) {
        char ch = s[j];
        if (ch >= 'A' && ch <= 'F') ch = (char) (ch + 32);
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) ok = false;
        out[j] = ch;
    }
    out[64] = '\0';
    if (s && !ok) c->err = what;
    free(s);
    return ok;
}

/* An integer parameter in [lo, hi]: a JSON integer or a string of digits. */
static bool param_int(call_t *c, int i, long long lo, long long hi, long long *v, const char *what) {
    jstr_t t;
    if (!param_tok(c, i, &t)) { c->err = "invalid params: a required parameter is missing"; return false; }
    const char *p = t.buf, *e = t.buf + t.len;
    if (t.len >= 2 && p[0] == '"') { p++; e--; }
    bool neg = p < e && *p == '-';
    if (neg) p++;
    if (p == e || e - p > 12) { c->err = what; return false; }
    long long x = 0;
    for (; p < e; p++) { if (*p < '0' || *p > '9') { c->err = what; return false; } x = x * 10 + (*p - '0'); }
    if (neg) x = -x;
    if (x < lo || x > hi) { c->err = what; return false; }
    *v = x;
    return true;
}

static bool param_kind(call_t *c, int i, uint32_t *k) {
    long long v;
    if (!param_int(c, i, 0, 65535, &v, "invalid params: kind must be an integer from 0 to 65535")) return false;
    *k = (uint32_t) v;
    return true;
}

static bool param_ip(call_t *c, int i, char canon[64], unsigned char ip[16], int *len) {
    char *s = param_str(c, i, false, 63);
    bool ok = s && parse_ip(s, ip, len) && rl_ip_text(ip, *len, canon, 64);
    if (s && !ok) c->err = "invalid params: not an IPv4 or IPv6 address";
    free(s);
    return ok;
}

/* ---- jobs ------------------------------------------------------------------ */
enum { E_NONE, E_SWEEP, E_MEMBERS, E_ROLE_PUT, E_ROLE_DEL, E_REPORTS };
typedef struct job {
    nip86_reply_fn reply; void *h;
    storage_mgmt_op_t *ops; size_t n_ops, cap_ops;
    char **strs; size_t n_strs, cap_strs;
    char del_id[65];                    /* banevent: the stored copy is deleted */
    int effect;
    const char *(*check)(struct job *j);  /* writer: refusal reason, or NULL to go ahead */
    char role_id[NIP86_ROLE_ID_MAX + 1];
    char *label, *description;
    long long color, order;
    const char *err;                    /* in-band error (static string) */
    const char *after_err;              /* in-band error after a successful write (10084 still bans) */
    char *result;                       /* read jobs: the result JSON */
    uint8_t auth_id[32];
    bool have_auth, oom;
} job_t;

static job_t *job_new(const call_t *c, int effect) {
    job_t *j = (job_t *) calloc(1, sizeof *j);
    if (!j) return NULL;
    j->reply = c->reply; j->h = c->h; j->effect = effect;
    if (c->have_auth) { memcpy(j->auth_id, c->auth_id, 32); j->have_auth = true; }
    return j;
}
static void job_free(job_t *j) {
    for (size_t i = 0; i < j->n_strs; i++) free(j->strs[i]);
    free(j->strs); free(j->ops); free(j->label); free(j->description); free(j->result); free(j);
}
static const char *job_keep(job_t *j, const char *s) {
    if (!s) return NULL;
    if (j->n_strs == j->cap_strs) {
        size_t cap = j->cap_strs ? j->cap_strs * 2 : 8;
        char **p = (char **) realloc(j->strs, cap * sizeof *p);
        if (!p) { j->oom = true; return NULL; }
        j->strs = p; j->cap_strs = cap;
    }
    char *d = string_dup(s);
    if (!d) { j->oom = true; return NULL; }
    j->strs[j->n_strs++] = d;
    return d;
}
/* Queue a row change: value NULL deletes. */
static void job_op(job_t *j, const char *list, const char *key, const char *value) {
    if (j->n_ops == j->cap_ops) {
        size_t cap = j->cap_ops ? j->cap_ops * 2 : 4;
        storage_mgmt_op_t *p = (storage_mgmt_op_t *) realloc(j->ops, cap * sizeof *p);
        if (!p) { j->oom = true; return; }
        j->ops = p; j->cap_ops = cap;
    }
    const char *k = job_keep(j, key), *v = value ? job_keep(j, value) : NULL;
    if (!k || (value && !v)) return;
    j->ops[j->n_ops].list = list; j->ops[j->n_ops].key = k; j->ops[j->n_ops].value = v;
    j->n_ops++;
}

static bool role_exists(const char *id) {
    uint8_t k[32];
    sha256((const uint8_t *) id, strlen(id), k);
    pthread_rwlock_rdlock(&lock);
    bool r = keyset_get(&sets[L_ROLE], k) != NULL;
    pthread_rwlock_unlock(&lock);
    return r;
}
static const char *check_role_new(job_t *j) {
    if (!role_exists(j->role_id)) return NULL;
    j->n_ops = 0; j->effect = E_NONE;   /* already created: retry / second click is true */
    return NULL;
}
static const char *check_role_known(job_t *j) { return role_exists(j->role_id) ? NULL : "no role with this id"; }
static const char *check_role_delete(job_t *j) {
    if (!role_exists(j->role_id)) { j->n_ops = 0; j->effect = E_NONE; return NULL; }
    /* drop every assignment of the role ("pk:role" rows) */
    pthread_rwlock_rdlock(&lock);
    const keyset_t *s = &sets[L_ROLE_PK];
    size_t n = 0;
    char **keys = s->n ? (char **) calloc(s->n, sizeof *keys) : NULL;
    for (size_t i = 0; keys && i < s->cap; i++)
        if (s->slots[i].used && strlen(s->slots[i].val) > 65 && !strcmp(s->slots[i].val + 65, j->role_id))
            keys[n++] = string_dup(s->slots[i].val);
    pthread_rwlock_unlock(&lock);
    if (s->n && !keys) { j->oom = true; return NULL; }
    for (size_t i = 0; i < n; i++) { if (keys[i]) job_op(j, list_names[L_ROLE_PK], keys[i], NULL); else j->oom = true; free(keys[i]); }
    free(keys);
    return NULL;
}

typedef struct { keyset_t seen; json_builder_t b; size_t n; } queue_t;
static void queue_add(const char *id, const char *type, void *arg) {
    queue_t *q = (queue_t *) arg;
    uint8_t k[32];
    if (q->n >= NIP86_QUEUE_MAX || !hex_key(id, k) || keyset_get(&q->seen, k)) return;
    if (!keyset_put(&q->seen, k, "")) return;
    if (in_set(L_BAN_EV, k) || in_set(L_ALLOW_EV, k)) return;   /* already moderated */
    json_builder_start_object(&q->b);
    json_builder_object_key_string(&q->b, "id", id);
    char reason[96];
    snprintf(reason, sizeof reason, "reported%s%.64s", *type ? ": " : "", type);
    json_builder_object_key_string(&q->b, "reason", reason);
    json_builder_end_object(&q->b);
    q->n++;
}
static bool run_reports(storage_context_t *st, job_t *j) {
    if (!st->scan_reports) { j->err = "error: not supported by this storage"; return true; }
    queue_t q;
    memset(&q, 0, sizeof q);
    json_builder_start(&q.b);
    bool ok = st->scan_reports(NIP86_REPORTS_MAX, queue_add, &q);
    const char *r = ok ? json_builder_finish(&q.b) : NULL;
    if (r) j->result = string_dup(r);
    if (!ok) j->err = "error: could not read the reports";
    else if (!j->result) j->oom = true;
    json_builder_free(&q.b);
    keyset_clear(&q.seen);
    return true;
}

/* Writer thread, inside the batch transaction. */
static bool job_run(storage_context_t *st, void *arg, bool in_tx) {
    job_t *j = (job_t *) arg;
    if (j->oom) return false;
    if (!in_tx || !st || !st->mgmt_apply || !st->savepoint) return false;
    if (j->effect == E_REPORTS) return run_reports(st, j);
    if (j->check && (j->err = j->check(j)) != NULL) return true;     /* refused: nothing written */
    if (j->oom) return false;
    size_t mark = relay_core_emit_mark();
    if (!st->savepoint("nip86", 0)) return false;
    bool ok = st->mgmt_apply(j->ops, j->n_ops);
    if (ok && j->del_id[0]) ok = st->delete_by_id && st->delete_by_id(j->del_id, NULL);
    if (ok) {
        pthread_rwlock_wrlock(&lock);
        for (size_t i = 0; ok && i < j->n_ops; i++) ok = mem_apply(j->ops[i].list, j->ops[i].key, j->ops[i].value);
        publish_counts();
        pthread_rwlock_unlock(&lock);
    }
    /* NIP-43 events after the memory (13534 reads the assignments); no lock held. */
    if (ok && j->effect == E_ROLE_PUT) ok = nip43_publish_role(j->role_id, j->label, j->description, (int) j->color, (int) j->order);
    if (ok && j->effect == E_ROLE_DEL) ok = nip43_delete_role(j->role_id) && nip43_publish_members();
    if (ok && j->effect == E_MEMBERS) ok = nip43_publish_members();
    if (ok) ok = st->savepoint("nip86", 1);
    if (!ok) {
        st->savepoint("nip86", 2);
        relay_core_drop_emits_from(mark);
        reload(st);
        return false;
    }
    if (j->del_id[0]) dedupe_forget(j->del_id);           /* a later copy is refused by the ban, not the dedupe set */
    return true;
}

/* Writer thread, after the COMMIT. */
static void job_done(void *arg, bool durable) {
    job_t *j = (job_t *) arg;
    if (!durable) {
        reload(relay_core_storage());                       /* the rollback undid the rows: memory follows */
        send_error(j->reply, j->h, 500, NULL, j->oom ? "error: out of memory" : "error: storage commit failed", j->have_auth ? j->auth_id : NULL);
    } else if (j->err) send_error(j->reply, j->h, 200, NULL, j->err, j->have_auth ? j->auth_id : NULL);
    else if (j->oom) send_error(j->reply, j->h, 500, NULL, "error: out of memory", j->have_auth ? j->auth_id : NULL);
    else if (j->after_err) send_error(j->reply, j->h, 200, NULL, j->after_err, j->have_auth ? j->auth_id : NULL);
    else {
        send_result(j->reply, j->h, j->result ? j->result : "true", j->have_auth ? j->auth_id : NULL);
        if (j->effect == E_SWEEP) relay_core_sweep_ips();     /* close the blocked address's connections */
    }
    job_free(j);
}

static void job_submit(call_t *c, job_t *j) {
    if (!j) { send_error(c->reply, c->h, 500, NULL, "error: out of memory", c->have_auth ? c->auth_id : NULL); return; }
    if (j->oom || !relay_core_submit_job(job_run, job_done, j)) {
        send_error(c->reply, c->h, 500, NULL, j->oom ? "error: out of memory" : "error: the writer is not available", c->have_auth ? c->auth_id : NULL);
        job_free(j);
    }
}

/* ---- list results ----------------------------------------------------------- */
typedef struct { char *k; char *v; const char *src; } item_t;
typedef struct { item_t *v; size_t n, cap; bool oom; } items_t;

static bool items_has(const items_t *it, const char *k) {
    for (size_t i = 0; i < it->n; i++) if (!strcmp(it->v[i].k, k)) return true;
    return false;
}
static void items_add(items_t *it, const char *k, const char *v, const char *src) {
    if (items_has(it, k)) return;
    if (it->n == it->cap) {
        size_t cap = it->cap ? it->cap * 2 : 16;
        item_t *p = (item_t *) realloc(it->v, cap * sizeof *p);
        if (!p) { it->oom = true; return; }
        it->v = p; it->cap = cap;
    }
    it->v[it->n].k = string_dup(k);
    it->v[it->n].v = string_dup(v ? v : "");
    it->v[it->n].src = src;
    if (!it->v[it->n].k || !it->v[it->n].v) { free(it->v[it->n].k); free(it->v[it->n].v); it->oom = true; return; }
    it->n++;
}
static void items_free(items_t *it) {
    for (size_t i = 0; i < it->n; i++) { free(it->v[i].k); free(it->v[i].v); }
    free(it->v);
}
static int item_cmp(const void *a, const void *b) { return strcmp(((const item_t *) a)->k, ((const item_t *) b)->k); }
static int item_kind_cmp(const void *a, const void *b) {
    long x = atol(((const item_t *) a)->k), y = atol(((const item_t *) b)->k);
    return x < y ? -1 : x > y;
}

/* Key text of a set slot. */
static void slot_text(int l, const keyset_slot_t *s, char *out, size_t cap) {
    static const char hx[] = "0123456789abcdef";
    switch (l) {
    case L_ALLOW_KIND: case L_DENY_KIND: {
        uint32_t k; memcpy(&k, s->key, sizeof k);
        snprintf(out, cap, "%u", k);
        return;
    }
    case L_BLOCK_IP:
        if (!rl_ip_text(s->key, s->key[16], out, cap)) snprintf(out, cap, "?");
        return;
    default:
        for (int i = 0; i < 32 && 2 * i + 2 < (int) cap; i++) { out[2*i] = hx[s->key[i] >> 4]; out[2*i+1] = hx[s->key[i] & 15]; out[2*i+2] = '\0'; }
    }
}
static void items_from_set(items_t *it, int l) {
    pthread_rwlock_rdlock(&lock);
    const keyset_t *s = &sets[l];
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->slots[i].used) continue;
        char k[80];
        slot_text(l, &s->slots[i], k, sizeof k);
        items_add(it, k, s->slots[i].val, "api");
    }
    pthread_rwlock_unlock(&lock);
}

static void conf_pk(const char *hex, void *arg) { items_add((items_t *) arg, hex, CONF_REASON, "config"); }
static void conf_ip(const char *addr, void *arg) { items_add((items_t *) arg, addr, CONF_REASON, "config"); }
static void conf_pk_only(const char *hex, void *arg) { if (rl_pubkey_conf_banned(hex)) conf_pk(hex, arg); }
static void file_pk(const char *hex, const char *reason, void *arg) { items_add((items_t *) arg, hex, reason, "file"); }

/* [{"<field>": key, "reason": value}, ...] */
static void reply_objects(call_t *c, items_t *it, const char *field) {
    qsort(it->v, it->n, sizeof *it->v, item_cmp);
    json_builder_t b;
    json_builder_start(&b);
    for (size_t i = 0; i < it->n; i++) {
        json_builder_start_object(&b);
        json_builder_object_key_string(&b, field, it->v[i].k);
        json_builder_object_key_string(&b, "reason", it->v[i].v);
        if (it->v[i].src) json_builder_object_key_string(&b, "source", it->v[i].src);
        json_builder_end_object(&b);
    }
    const char *r = it->oom ? NULL : json_builder_finish(&b);
    if (r) send_result(c->reply, c->h, r, c->have_auth ? c->auth_id : NULL); else send_error(c->reply, c->h, 500, NULL, "error: out of memory", c->have_auth ? c->auth_id : NULL);
    json_builder_free(&b);
    items_free(it);
}

/* ---- methods ---------------------------------------------------------------- */
typedef void (*method_fn)(call_t *c);
typedef struct { const char *name; method_fn fn; bool nip43; } method_t;
static void m_supportedmethods(call_t *c);

#define CONF_PK_MSG "this pubkey is banned in zionrelay.conf (banned_pubkeys); remove it there"
#define CONF_IP_MSG "this IP is banned in zionrelay.conf (banned_ips / ban_file); remove it there"

/* ban / allow pairs: "put" adds to list `on` and removes from `off` (-1 none). */
static void hex_change(call_t *c, int on, int off, bool put, bool conf_check, const char *what) {
    char hex[65];
    if (!param_hex(c, 0, hex, what)) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    char *reason = put ? param_str(c, 1, true, NIP86_REASON_MAX) : NULL;
    if (put && !reason) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    if (conf_check && rl_pubkey_conf_banned(hex)) { free(reason); send_error(c->reply, c->h, 200, NULL, CONF_PK_MSG, c->have_auth ? c->auth_id : NULL); return; }
    if (put && on == L_BAN_PK && (is_operator(hex) || is_admin(hex))) {
        free(reason);
        send_error(c->reply, c->h, 200, NULL, "cannot ban the operator or a NIP-86 admin", c->have_auth ? c->auth_id : NULL);
        return;
    }
    /* Pubkey bans live in the ban file (XΞS, t82u): banpubkey appends, unbanpubkey
     * and allowpubkey remove, atomically, before the reply; the mgmt rows of
     * older versions are dropped in the same job. */
    bool file = on == L_BAN_PK || off == L_BAN_PK;
    if (file) {
        ng_status_t fs = rl_ban_file_edit(hex, put && on == L_BAN_PK, reason);
        if (fs != NG_OK) {
            free(reason);
            send_error(c->reply, c->h, 200, NULL, fs == NG_E_UNKNOWN ? "error: no ban_file is configured" : "error: could not write the ban file",
                       c->have_auth ? c->auth_id : NULL);
            return;
        }
    }
    job_t *j = job_new(c, E_NONE);
    if (j) {
        if (on == L_BAN_PK) job_op(j, list_names[on], hex, NULL);
        else if (put) job_op(j, list_names[on], hex, reason);
        else job_op(j, list_names[on], hex, NULL);
        if (off >= 0) job_op(j, list_names[off], hex, NULL);
        if (!put && on == L_BAN_PK && owner_has(hex))
            j->after_err = "this pubkey is on the owner's kind 10084 ban list; publish an updated kind 10084 to lift it";
    }
    free(reason);
    job_submit(c, j);
}
#define BAD_PK "invalid params: expected a 32-byte hex pubkey"
#define BAD_ID "invalid params: expected a 32-byte hex event id"
static void m_banpubkey(call_t *c)     { hex_change(c, L_BAN_PK, L_ALLOW_PK, true, false, BAD_PK); }
static void m_unbanpubkey(call_t *c)   { hex_change(c, L_BAN_PK, -1, false, true, BAD_PK); }
static void m_allowpubkey(call_t *c)   { hex_change(c, L_ALLOW_PK, L_BAN_PK, true, true, BAD_PK); }
static void m_unallowpubkey(call_t *c) { hex_change(c, L_ALLOW_PK, -1, false, false, BAD_PK); }
static void m_allowevent(call_t *c)    { hex_change(c, L_ALLOW_EV, L_BAN_EV, true, false, BAD_ID); }
static void m_unallowevent(call_t *c)  { hex_change(c, L_ALLOW_EV, -1, false, false, BAD_ID); }
static void m_unbanevent(call_t *c)    { hex_change(c, L_BAN_EV, -1, false, false, BAD_ID); }

static void m_banevent(call_t *c) {
    char hex[65];
    if (!param_hex(c, 0, hex, BAD_ID)) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    char *reason = param_str(c, 1, true, NIP86_REASON_MAX);
    if (!reason) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    job_t *j = job_new(c, E_NONE);
    if (j) {
        job_op(j, list_names[L_BAN_EV], hex, reason);
        job_op(j, list_names[L_ALLOW_EV], hex, NULL);
        memcpy(j->del_id, hex, 65);
    }
    free(reason);
    job_submit(c, j);
}

static void items_from_owner(items_t *it) {
    if (!owner_active()) return;
    pthread_rwlock_rdlock(&lock);
    const keyset_t *s = &owner_bans;
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->slots[i].used) continue;
        const char *author = s->slots[i].val;
        if (!author || (!is_admin(author) && !is_operator(author))) continue;
        char k[65];
        slot_text(L_BAN_PK, &s->slots[i], k, sizeof k);
        items_add(it, k, "on the owner's kind 10084 ban list", "list");
    }
    pthread_rwlock_unlock(&lock);
}

static void m_listbannedpubkeys(call_t *c) {
    items_t it = {0};
    rl_foreach_banned(conf_pk_only, NULL, &it); /* source=config first (banned_pubkeys): cannot be removed here */
    items_from_owner(&it);                   /* source=list next: cannot be lifted by unbanpubkey */
    rl_foreach_ban_file(file_pk, &it);       /* source=file: banpubkey / unbanpubkey edit it */
    items_from_set(&it, L_BAN_PK);           /* rows of older versions, until migrated */
    reply_objects(c, &it, "pubkey");
}
static void m_listallowedpubkeys(call_t *c) { items_t it = {0}; items_from_set(&it, L_ALLOW_PK); reply_objects(c, &it, "pubkey"); }
static void m_listbannedevents(call_t *c)   { items_t it = {0}; items_from_set(&it, L_BAN_EV); reply_objects(c, &it, "id"); }
static void m_listallowedevents(call_t *c)  { items_t it = {0}; items_from_set(&it, L_ALLOW_EV); reply_objects(c, &it, "id"); }
static void m_listblockedips(call_t *c) {
    items_t it = {0};
    rl_foreach_banned(NULL, conf_ip, &it);
    items_from_set(&it, L_BLOCK_IP);
    reply_objects(c, &it, "ip");
}

static void m_listeventsneedingmoderation(call_t *c) { job_submit(c, job_new(c, E_REPORTS)); }

static void kind_change(call_t *c, int on, int off) {
    uint32_t k;
    if (!param_kind(c, 0, &k)) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    char key[12];
    snprintf(key, sizeof key, "%u", k);
    job_t *j = job_new(c, E_NONE);
    if (j) { job_op(j, list_names[on], key, ""); job_op(j, list_names[off], key, NULL); }
    job_submit(c, j);
}
static void m_allowkind(call_t *c)    { kind_change(c, L_ALLOW_KIND, L_DENY_KIND); }
static void m_disallowkind(call_t *c) {
    uint32_t k;
    if (!param_kind(c, 0, &k)) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    char key[12];
    snprintf(key, sizeof key, "%u", k);
    job_t *j = job_new(c, E_NONE);
    if (j) {
        uint8_t kk[32];
        kind_key(k, kk);
        if (in_set(L_ALLOW_KIND, kk)) {
            /* On the allow list: drop it only. Removing the last entry returns
             * to "all kinds" (except explicit denials). The NIP has no method
             * that says this; this is the most compatible reading of disallowkind. */
            job_op(j, list_names[L_ALLOW_KIND], key, NULL);
        } else {
            job_op(j, list_names[L_DENY_KIND], key, "");
            job_op(j, list_names[L_ALLOW_KIND], key, NULL);
        }
    }
    job_submit(c, j);
}
static void reply_kinds(call_t *c, int l) {
    items_t it = {0};
    items_from_set(&it, l);
    qsort(it.v, it.n, sizeof *it.v, item_kind_cmp);
    json_builder_t b;
    json_builder_start(&b);
    for (size_t i = 0; i < it.n; i++) json_builder_append_number(&b, atol(it.v[i].k));
    const char *r = it.oom ? NULL : json_builder_finish(&b);
    if (r) send_result(c->reply, c->h, r, c->have_auth ? c->auth_id : NULL); else send_error(c->reply, c->h, 500, NULL, "error: out of memory", c->have_auth ? c->auth_id : NULL);
    json_builder_free(&b);
    items_free(&it);
}
static void m_listallowedkinds(call_t *c)    { reply_kinds(c, L_ALLOW_KIND); }
static void m_listdisallowedkinds(call_t *c) { reply_kinds(c, L_DENY_KIND); }

static void m_blockip(call_t *c) {
    char canon[64]; unsigned char ip[16]; int len;
    if (!param_ip(c, 0, canon, ip, &len)) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    char *reason = param_str(c, 1, true, NIP86_REASON_MAX);
    if (!reason) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    job_t *j = job_new(c, E_SWEEP);
    if (j) job_op(j, list_names[L_BLOCK_IP], canon, reason);
    free(reason);
    job_submit(c, j);
}
static void m_unblockip(call_t *c) {
    char canon[64]; unsigned char ip[16]; int len;
    if (!param_ip(c, 0, canon, ip, &len)) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    if (rl_ip_banned(ip, len)) { send_error(c->reply, c->h, 200, NULL, CONF_IP_MSG, c->have_auth ? c->auth_id : NULL); return; }
    job_t *j = job_new(c, E_NONE);
    if (j) job_op(j, list_names[L_BLOCK_IP], canon, NULL);
    job_submit(c, j);
}

/* changerelay*: "" restores the configured value. */
static void info_change(call_t *c, const char *key, size_t max, bool url) {
    char *v = param_str(c, 0, false, max);
    if (!v) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    for (const char *p = v; *p; p++)
        if ((unsigned char) *p < 0x20 && (url || (*p != '\n' && *p != '\t'))) {
            free(v); send_error(c->reply, c->h, 200, NULL, "invalid params: control characters are not allowed", c->have_auth ? c->auth_id : NULL); return;
        }
    if (url && *v && strncmp(v, "https://", 8) && strncmp(v, "http://", 7)) {
        free(v); send_error(c->reply, c->h, 200, NULL, "invalid params: the icon must be an http(s) URL", c->have_auth ? c->auth_id : NULL); return;
    }
    job_t *j = job_new(c, E_NONE);
    if (j) job_op(j, L_INFO, key, *v ? v : NULL);
    free(v);
    job_submit(c, j);
}
static void m_changerelayname(call_t *c) { info_change(c, "name", sizeof(ng_info()->name) - 1, false); }
static void m_changerelaydescription(call_t *c) { info_change(c, "description", sizeof(ng_info()->description) - 1, false); }
static void m_changerelayicon(call_t *c) { info_change(c, "icon", sizeof(ng_info()->icon) - 1, true); }

/* ---- NIP-43: claims and roles ---- */
static bool conf_code(const char *code) {
    size_t n = strlen(code);
    for (const char *p = ng_info()->invite_codes; *p;) {
        while (*p == ',' || *p == ' ') p++;
        const char *e = p;
        while (*e && *e != ',') e++;
        const char *t = e;
        while (t > p && t[-1] == ' ') t--;
        if ((size_t) (t - p) == n && n && !memcmp(p, code, n)) return true;
        p = e;
    }
    return false;
}
static char *param_claim(call_t *c) {
    char *s = param_str(c, 0, false, NIP86_CLAIM_MAX);
    if (!s) return NULL;
    bool ok = *s != '\0';
    for (const char *p = s; *p && ok; p++) if ((unsigned char) *p <= 0x20 || *p == ',') ok = false;
    if (!ok) { free(s); c->err = "invalid params: a claim is 1-128 bytes without spaces, commas or control characters"; return NULL; }
    return s;
}
static void m_listclaims(call_t *c) {
    items_t it = {0};
    for (const char *p = ng_info()->invite_codes; *p;) {
        while (*p == ',' || *p == ' ') p++;
        const char *e = p;
        while (*e && *e != ',') e++;
        const char *t = e;
        while (t > p && t[-1] == ' ') t--;
        if (t > p) { char code[256]; snprintf(code, sizeof code, "%.*s", (int) (t - p), p); items_add(&it, code, NULL, NULL); }
        p = e;
    }
    pthread_rwlock_rdlock(&lock);
    for (size_t i = 0; i < sets[L_CLAIM].cap; i++)
        if (sets[L_CLAIM].slots[i].used) items_add(&it, sets[L_CLAIM].slots[i].val, NULL, NULL);
    pthread_rwlock_unlock(&lock);
    qsort(it.v, it.n, sizeof *it.v, item_cmp);
    json_builder_t b;
    json_builder_start(&b);
    for (size_t i = 0; i < it.n; i++) json_builder_append_string(&b, it.v[i].k);
    const char *r = it.oom ? NULL : json_builder_finish(&b);
    if (r) send_result(c->reply, c->h, r, c->have_auth ? c->auth_id : NULL); else send_error(c->reply, c->h, 500, NULL, "error: out of memory", c->have_auth ? c->auth_id : NULL);
    json_builder_free(&b);
    items_free(&it);
}
static void m_createclaim(call_t *c) {
    char *code = param_claim(c);
    if (!code) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    job_t *j = job_new(c, E_NONE);
    if (j) job_op(j, list_names[L_CLAIM], code, code);
    free(code);
    job_submit(c, j);
}
static void m_deleteclaim(call_t *c) {
    char *code = param_claim(c);
    if (!code) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); return; }
    if (conf_code(code)) { free(code); send_error(c->reply, c->h, 200, NULL, "this claim is configured in zionrelay.conf (invite_codes); remove it there", c->have_auth ? c->auth_id : NULL); return; }
    job_t *j = job_new(c, E_NONE);
    if (j) job_op(j, list_names[L_CLAIM], code, NULL);
    free(code);
    job_submit(c, j);
}

static bool param_role_id(call_t *c, int i, char out[NIP86_ROLE_ID_MAX + 1]) {
    char *s = param_str(c, i, false, NIP86_ROLE_ID_MAX);
    if (!s) return false;
    bool ok = *s != '\0';
    for (const char *p = s; *p && ok; p++) if ((unsigned char) *p < 0x20) ok = false;
    if (ok) snprintf(out, NIP86_ROLE_ID_MAX + 1, "%s", s);
    else c->err = "invalid params: a role id is 1-64 bytes without control characters";
    free(s);
    return ok;
}
static void role_put(call_t *c, bool create) {
    job_t *j = job_new(c, E_ROLE_PUT);
    if (!j) { send_error(c->reply, c->h, 500, NULL, "error: out of memory", c->have_auth ? c->auth_id : NULL); return; }
    if (!param_role_id(c, 0, j->role_id) || !(j->label = param_str(c, 1, true, 256)) ||
        !(j->description = param_str(c, 2, true, 2048)) ||
        !param_int(c, 3, 0, 360, &j->color, "invalid params: color must be an integer hue from 0 to 360") ||
        !param_int(c, 4, -2147483647LL, 2147483647LL, &j->order, "invalid params: order must be an integer")) {
        send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); job_free(j); return;
    }
    json_builder_t b;
    json_builder_start(&b);
    json_builder_append_string(&b, j->role_id);
    json_builder_append_string(&b, j->label);
    json_builder_append_string(&b, j->description);
    json_builder_append_number(&b, j->color);
    json_builder_append_number(&b, j->order);
    const char *v = json_builder_finish(&b);
    if (v) job_op(j, list_names[L_ROLE], j->role_id, v); else j->oom = true;
    json_builder_free(&b);
    j->check = create ? check_role_new : check_role_known;
    job_submit(c, j);
}
static void m_createrole(call_t *c) { role_put(c, true); }
static void m_editrole(call_t *c) { role_put(c, false); }
static void m_deleterole(call_t *c) {
    job_t *j = job_new(c, E_ROLE_DEL);
    if (!j) { send_error(c->reply, c->h, 500, NULL, "error: out of memory", c->have_auth ? c->auth_id : NULL); return; }
    if (!param_role_id(c, 0, j->role_id)) { send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); job_free(j); return; }
    job_op(j, list_names[L_ROLE], j->role_id, NULL);
    j->check = check_role_delete;
    job_submit(c, j);
}
static void role_assign(call_t *c, bool assign) {
    char hex[65];
    job_t *j = job_new(c, E_MEMBERS);
    if (!j) { send_error(c->reply, c->h, 500, NULL, "error: out of memory", c->have_auth ? c->auth_id : NULL); return; }
    if (!param_hex(c, 0, hex, BAD_PK) || !param_role_id(c, 1, j->role_id)) {
        send_error(c->reply, c->h, 200, NULL, c->err, c->have_auth ? c->auth_id : NULL); job_free(j); return;
    }
    char key[64 + 1 + NIP86_ROLE_ID_MAX + 1];
    snprintf(key, sizeof key, "%s:%s", hex, j->role_id);
    job_op(j, list_names[L_ROLE_PK], key, assign ? key : NULL);
    if (assign) j->check = check_role_known;
    job_submit(c, j);
}
static void m_assignrole(call_t *c) { role_assign(c, true); }
static void m_unassignrole(call_t *c) { role_assign(c, false); }

static const method_t methods[] = {
    { "supportedmethods", m_supportedmethods, false },
    { "banpubkey", m_banpubkey, false },
    { "unbanpubkey", m_unbanpubkey, false },
    { "listbannedpubkeys", m_listbannedpubkeys, false },
    { "allowpubkey", m_allowpubkey, false },
    { "unallowpubkey", m_unallowpubkey, false },
    { "listallowedpubkeys", m_listallowedpubkeys, false },
    { "createrole", m_createrole, true },
    { "editrole", m_editrole, true },
    { "deleterole", m_deleterole, true },
    { "assignrole", m_assignrole, true },
    { "unassignrole", m_unassignrole, true },
    { "listclaims", m_listclaims, true },
    { "createclaim", m_createclaim, true },
    { "deleteclaim", m_deleteclaim, true },
    { "listeventsneedingmoderation", m_listeventsneedingmoderation, false },
    { "allowevent", m_allowevent, false },
    { "unallowevent", m_unallowevent, false },
    { "banevent", m_banevent, false },
    { "unbanevent", m_unbanevent, false },
    { "listbannedevents", m_listbannedevents, false },
    { "listallowedevents", m_listallowedevents, false },
    { "changerelayname", m_changerelayname, false },
    { "changerelaydescription", m_changerelaydescription, false },
    { "changerelayicon", m_changerelayicon, false },
    { "allowkind", m_allowkind, false },
    { "disallowkind", m_disallowkind, false },
    { "listallowedkinds", m_listallowedkinds, false },
    { "listdisallowedkinds", m_listdisallowedkinds, false },
    { "blockip", m_blockip, false },
    { "unblockip", m_unblockip, false },
    { "listblockedips", m_listblockedips, false },
};
static const size_t n_methods = sizeof(methods) / sizeof(methods[0]);

static bool method_on(const method_t *m) { return !m->nip43 || nip43_active(); }

static void m_supportedmethods(call_t *c) {
    json_builder_t b;
    json_builder_start(&b);
    for (size_t i = 0; i < n_methods; i++) if (method_on(&methods[i])) json_builder_append_string(&b, methods[i].name);
    const char *r = json_builder_finish(&b);
    if (r) send_result(c->reply, c->h, r, c->have_auth ? c->auth_id : NULL); else send_error(c->reply, c->h, 500, NULL, "error: out of memory", c->have_auth ? c->auth_id : NULL);
    json_builder_free(&b);
}

/* ---- the request ------------------------------------------------------------ */
static void nip86_http(const nip86_request_t *rq, nip86_reply_fn reply, void *h) {
    static const char www[] = "WWW-Authenticate: Nostr\r\n";
    time_t now = time(NULL);
    if (!nip86_enabled()) {
        send_error(reply, h, 404, NULL, "the NIP-86 management API is not enabled on this relay", NULL); return;
    }
    url_t want, got;
    char target[1100];
    if (rq->target_len + 16 > sizeof target) { send_error(reply, h, 404, NULL, "not found", NULL); return; }
    snprintf(target, sizeof target, "http://h%.*s", (int) rq->target_len, rq->target);
    if (!url_parse(api_url(), strlen(api_url()), &want) || !url_parse(target, strlen(target), &got) || strcmp(want.path, got.path)) {
        send_error(reply, h, 404, NULL, "not found: the management API is served at this relay's URL", NULL); return;
    }
    if (!(rq->method_len == 4 && !memcmp(rq->method, "POST", 4))) {
        send_error(reply, h, 405, "Allow: POST, OPTIONS\r\n", "method not allowed: use POST", NULL); return;
    }
    {
        const char *cv; size_t cvl;
        if (header(rq->headers, rq->headers_len, "Content-Type", &cv, &cvl) && !is_rpc_ctype(rq->headers, rq->headers_len)) {
            send_error(reply, h, 415, NULL, "unsupported media type: use Content-Type: " NIP86_CTYPE, NULL); return;
        }
    }
    uint8_t ipk[32];
    ip_key(rq->ip, rq->ip_len, ipk);
    if (fail_limited(ipk, now)) { send_error(reply, h, 429, "Retry-After: 60\r\n", "too many failed authorizations; retry later", NULL); return; }

    event_t ev;
    bool have = false;
    const char *bad = auth_check(rq, &ev, &have, now);
    int status = bad ? 401 : 0;
    uint8_t auth_id[32], body_hash[32];
    bool have_auth = false;
    const uint8_t *rid = NULL;
    sha256((const uint8_t *) (rq->body ? rq->body : ""), rq->body_len, body_hash);
    if (!bad && !is_admin(ev.pubkey)) { bad = "restricted: this pubkey is not a NIP-86 admin of this relay"; status = 403; }
    if (!bad) {
        if (!hex_key(ev.id, auth_id)) { bad = "unauthorized: the event id is not 32-byte hex"; status = 401; }
        else {
            int cached_st = 0;
            char *cached = NULL;
            int s = seen_check(auth_id, body_hash, ev.created_at, now, &cached_st, &cached);
            if (s == SEEN_RETRY) {
                if (have) event_release(&ev);
                reply(h, cached_st, NULL, cached ? cached : "{\"result\":null,\"error\":\"error: out of memory\"}");
                free(cached);
                return;
            }
            if (s == SEEN_REPLAY) { bad = "unauthorized: this NIP-98 event was already used"; status = 401; }
            else if (s == SEEN_FULL || s == SEEN_WAIT) {
                if (have) event_release(&ev);
                send_error(reply, h, 429, "Retry-After: 60\r\n", "too many requests; retry later", NULL);
                return;
            } else {
                have_auth = true;
                rid = auth_id;
            }
        }
    }
    if (have) event_release(&ev);
    if (bad) {
        fail_note(ipk, now);
        send_error(reply, h, status, status == 401 ? www : NULL, bad, NULL);
        return;
    }
    /* {"method": "...", "params": [...]} */
    jstr_t body = jl_str_n(rq->body ? rq->body : "", rq->body_len);
    size_t i = 0;
    while (i < body.len && (body.buf[i] == ' ' || body.buf[i] == '\t' || body.buf[i] == '\r' || body.buf[i] == '\n')) i++;
    if (!jl_valid(body.buf, body.len) || i >= body.len || body.buf[i] != '{') {
        send_error(reply, h, 400, NULL, "bad request: the body must be a JSON object", rid); return;
    }
    jstr_t obj = jl_str_n(body.buf + i, jl_value_len(body.buf + i, body.len - i));
    jstr_t key, val, mtok = { NULL, 0 }, ptok = { "[]", 2 };
    size_t off = 0;
    bool params_bad = false;
    while ((off = jl_next(obj, off, &key, &val)) != 0) {
        if (jl_tok_eq(key, "method")) mtok = val;
        else if (jl_tok_eq(key, "params")) {
            if (val.len >= 2 && val.buf[0] == '[') ptok = val;
            else if (!(val.len == 4 && !memcmp(val.buf, "null", 4))) params_bad = true;
        }
    }
    char *mname = mtok.buf && mtok.len >= 2 && mtok.buf[0] == '"' ? jl_unquote(mtok) : NULL;
    if (!mname) { send_error(reply, h, 400, NULL, "bad request: \"method\" must be a string", rid); return; }
    if (params_bad) { free(mname); send_error(reply, h, 200, NULL, "invalid params: \"params\" must be an array", rid); return; }
    const method_t *m = NULL;
    for (size_t k = 0; k < n_methods; k++) if (!strcmp(methods[k].name, mname) && method_on(&methods[k])) { m = &methods[k]; break; }
    if (!m) {
        char msg[160];
        snprintf(msg, sizeof msg, "method not supported: %.64s", mname);
        free(mname);
        send_error(reply, h, 200, NULL, msg, rid);
        return;
    }
    free(mname);
    call_t c;
    memset(&c, 0, sizeof c);
    c.reply = reply; c.h = h; c.params = ptok;
    if (have_auth) { memcpy(c.auth_id, auth_id, 32); c.have_auth = true; }
    m->fn(&c);
}

/* ---- plugin ------------------------------------------------------------------ */
static void init(storage_context_t *store, void *ctx) {
    (void) ctx;
    reload(store);
    if (nip86_enabled()) fprintf(stderr, "nip86: management API enabled at %s\n", api_url());
    else if (ng_info()->nip86) {
        const char *a;
        int have_admin = list_hex(admins_csv(), 0, &a);
        int have_url = api_url()[0] != '\0';
        if (!have_admin && !have_url)
            fprintf(stderr, "NIP-86 unavailable: no admin/relay_pubkey, no relay_url\n");
        else if (!have_admin)
            fprintf(stderr, "NIP-86 unavailable: no admin/relay_pubkey\n");
        else
            fprintf(stderr, "NIP-86 unavailable: no relay_url\n");
    }
}

static bool hook_ip_blocked(const unsigned char ip[16], int len, void *ctx) { (void) ctx; return nip86_ip_blocked(ip, len); }
static bool hook_commit_check(const event_t *ev, char *reason, size_t rs, void *ctx) { (void) ctx; return nip86_commit_check(ev, reason, rs); }
static bool hook_can_export(const event_t *ev, void *ctx) {
    (void) ctx;
    char why[160];
    return nip86_commit_check(ev, why, sizeof why);          /* a ban decided since the event was stored */
}
static bool hook_http_match(const char *method, size_t method_len, const char *headers, size_t headers_len, void *ctx) {
    (void) ctx;
    return nip86_enabled() && nip86_is_rpc(method, method_len, headers, headers_len);
}
static void hook_http_serve(const nip_http_request_t *rq, nip_http_reply_fn reply, void *h, void *ctx) { (void) ctx; nip86_http(rq, reply, h); }

/* Pubkey bans of older versions (mgmt rows "ban_pk") move into the ban file
 * once: appended there (bans keep holding through rl), then the rows are
 * deleted by a writer job. Idempotent: a failed job migrates again next start. */
typedef struct { storage_mgmt_op_t *ops; char (*keys)[65]; size_t n; } mig_t;
static bool mig_run(storage_context_t *st, void *arg, bool in_tx) {
    mig_t *m = (mig_t *) arg;
    return in_tx && st && st->mgmt_apply && st->mgmt_apply(m->ops, m->n);
}
static void mig_done(void *arg, bool durable) {
    mig_t *m = (mig_t *) arg;
    if (durable) {
        pthread_rwlock_wrlock(&lock);
        for (size_t i = 0; i < m->n; i++) (void) mem_apply(list_names[L_BAN_PK], m->keys[i], NULL);
        publish_counts();
        pthread_rwlock_unlock(&lock);
        fprintf(stderr, "nip86: moved %zu banned pubkey(s) from the database to the ban file\n", m->n);
    } else {
        fprintf(stderr, "nip86: could not drop the migrated ban rows; retried at the next start\n");
    }
    free(m->ops); free(m->keys); free(m);
}
static bool hook_start(void *ctx) {
    (void) ctx;
    if (!active(L_BAN_PK)) return true;
    mig_t *m = (mig_t *) calloc(1, sizeof *m);
    if (!m) return true;
    pthread_rwlock_rdlock(&lock);
    const keyset_t *bs = &sets[L_BAN_PK];
    m->ops = (storage_mgmt_op_t *) calloc(bs->n + 1, sizeof *m->ops);
    m->keys = (char (*)[65]) calloc(bs->n + 1, sizeof *m->keys);
    for (size_t i = 0; m->ops && m->keys && i < bs->cap; i++) {
        if (!bs->slots[i].used) continue;
        slot_text(L_BAN_PK, &bs->slots[i], m->keys[m->n], sizeof m->keys[m->n]);
        if (rl_ban_file_edit(m->keys[m->n], true, bs->slots[i].val) != NG_OK) continue;
        m->ops[m->n].list = list_names[L_BAN_PK]; m->ops[m->n].key = m->keys[m->n]; m->ops[m->n].value = NULL;
        m->n++;
    }
    pthread_rwlock_unlock(&lock);
    if (!m->n || !relay_core_submit_job(mig_run, mig_done, m)) {
        if (m->n) fprintf(stderr, "nip86: the writer is not available; ban rows stay until the next start\n");
        free(m->ops); free(m->keys); free(m);
    }
    return true;
}

static nip_plugin_t nip86_plugin = {
    .start = hook_start,
    .name = "nip86",
    .init = init,
    .accept_publish = accept_publish,
    .ip_blocked = hook_ip_blocked,
    .commit_check = hook_commit_check,
    .can_export = hook_can_export,
    .http_match = hook_http_match,
    .http_serve = hook_http_serve,
    .on_event_committed = on_event_committed,
};

__attribute__((constructor)) static void nip86_register(void) { nip_plugin_register(&nip86_plugin); }
