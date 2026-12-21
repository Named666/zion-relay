/* ng_config - see ng_config.h. */
#include "ng_config.h"
#include "hex.h"
#include "json_lite.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* No kind 4: an upstream that gates DMs (most do) CLOSEs the whole REQ "auth-required:" for an
 * unauthenticated acquirer, so a 4 here stopped every acquisition stream (57652c4). */
#define NG_DEFAULT_ACQUIRE_FILTER "{\"kinds\":[0,1,2,3,5,6,7,8,9,10,11,12,13,14,15,16,17,40,41,42,43,44,45,10000,10001,10002,10003,10004,10005,10006,10007,10020,10030,21600,30000,30001,30002,30003,30004,30005,30006,30007,30008,30009,30023,30024,30078,30600,31922,31923,31924,31925,31989,31990,34550,38383]}"

static void limits_defaults(ng_limits_t *l) {
    l->max_message_length = (size_t) 5 << 20;
    l->max_event_size = (size_t) 512 << 10;
    l->max_content_length = (size_t) 256 << 10;
    l->max_event_tags = 5000;
    l->max_subscriptions = 200;       /* strfry maxSubsPerConnection (XΞS t95u) */
    l->max_filters = 20;
    l->max_subid_length = 100;
    l->max_limit = 500;
    l->default_limit = 500;
    l->max_filter_items = 5000;
    l->max_req_authors = 10000;
    l->search = 1;
    snprintf(l->tag_index_letters, sizeof(l->tag_index_letters), "%s", "*");
    l->tag_index_max_per_event = 2000;
    snprintf(l->tag_index, sizeof(l->tag_index), "%s", "memory");
    l->tag_index_memory_mb = 0;
    l->tag_index_snapshot_secs = 300;
    l->query_cache_mb = 0;          /* off: no measured gain on the realistic workload (docs/PERF-REFACTOR.md 7) */
    l->query_cache_ttl = 30;
    l->sync_enabled = 0;
    l->sync_max_sessions = 4;
    l->sync_max_items = 500000;
    l->sync_idle_secs = 60;
    l->sync_frame_limit = 60000;
}

static void info_defaults(ng_relay_info_t *info) {
    snprintf(info->name, sizeof(info->name), "%s", NG_DEFAULT_NAME);
    snprintf(info->description, sizeof(info->description), "%s", NG_DEFAULT_DESCRIPTION);
    snprintf(info->software, sizeof(info->software), "%s", NG_SOFTWARE_URL);
    snprintf(info->version, sizeof(info->version), "%s", NG_VERSION);
    info->created_at_upper_limit = 900;
    info->group_max_age = 3600;
    info->nip42 = 1;
    info->allow_kind4 = 0;                   /* XΞS t94u: NIP-04 is deprecated */
    info->nip86 = 1;           /* auto */
}

/* The defaults until main() publishes the loaded config (and in tests). */
static ng_config_t boot;
ng_atomic_ptr ng_config_cur;
__attribute__((constructor)) static void config_boot(void) {
    ng_config_defaults(&boot);
    ng_atomic_init(&ng_config_cur, &boot);
}

/* Every published snapshot stays reachable from here: never freed, since a
 * reader may hold any of them (one per reload; reloads are rare). */
static ng_config_t **published;
static size_t n_published;

bool ng_config_publish(const ng_config_t *cfg) {
    ng_config_t *next = (ng_config_t *) malloc(sizeof(*next));
    ng_config_t **r = (ng_config_t **) realloc(published, (n_published + 1) * sizeof(*r));
    if (r) published = r;
    if (!next || !r) { free(next); return false; }
    *next = *cfg;
    if (cfg->acquire.filter_owned && cfg->acquire.filter) {
        size_t n = strlen(cfg->acquire.filter);
        char *filter = (char *) malloc(n + 1);
        if (!filter) { free(next); return false; }
        memcpy(filter, cfg->acquire.filter, n + 1);
        next->acquire.filter = filter;
        next->acquire.filter_owned = true;
    }
    ng_limits_t *l = &next->limits;
    if (l->default_limit > l->max_limit) l->default_limit = l->max_limit;
    if (l->max_event_size > l->max_message_length) l->max_event_size = l->max_message_length;
    published[n_published++] = next;
    ng_atomic_store_explicit(&ng_config_cur, (void *) next, NG_MO_RELEASE);
    return true;
}

/* Copy one startup-only field from cur into next; note a difference. */
#define KEEP(f) do { if (memcmp(&next->f, &cur->f, sizeof(next->f))) changed = true; \
                     memcpy(&next->f, &cur->f, sizeof(next->f)); } while (0)

static void wot_acquire_default(ng_config_t *cfg);
static ng_status_t ng_config_load_raw(ng_config_t *cfg, const char *path, bool required, ng_config_error_t *err);

bool ng_config_keep_startup(ng_config_t *next, const ng_config_t *cur) {
    bool changed = false;
    KEEP(db_sync); KEEP(db_max_mb); KEEP(io_threads); KEEP(workers); KEEP(query_threads); KEEP(listen_backlog);
    KEEP(conn_outbound_max); KEEP(total_outbound_max); KEEP(worker_queue_max);
    KEEP(writer_queue_max); KEEP(conn_pending_max); KEEP(read_pause); KEEP(stats_log_secs);
    KEEP(metrics); KEEP(config_reload); KEEP(projections); KEEP(verified); KEEP(wot); KEEP(mirror);
    KEEP(limits.max_message_length); KEEP(limits.search); KEEP(limits.tag_index_letters);
    KEEP(limits.tag_index_max_per_event); KEEP(limits.tag_index); KEEP(limits.tag_index_memory_mb);
    KEEP(limits.tag_index_snapshot_secs); KEEP(limits.query_cache_mb); KEEP(limits.query_cache_ttl);
    KEEP(info.relay_url); KEEP(info.self); KEEP(info.secret_key_file); KEEP(info.nip43);
    if (cur->wot.enabled) KEEP(info.pubkey);     /* the owner is also the running trust root */
    KEEP(info.software); KEEP(info.version);
    wot_acquire_default(next);                       /* wot is kept: so is its acquire default */
    return changed;
}
#undef KEEP

void ng_config_defaults(ng_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->acquire.dsht.replicas = -1;
    cfg->db_sync = NG_DB_SYNC_FULL;
    cfg->query_threads = -1;
    cfg->conn_outbound_max = (size_t) 4 << 20;
    cfg->total_outbound_max = (size_t) 1 << 30;
    cfg->worker_queue_max = (size_t) 16 << 20;
    cfg->writer_queue_max = 65536;
    cfg->conn_pending_max = 1024;
    cfg->config_reload = 1;
    cfg->verified.verify_expiration = 7 * 86400;            /* nostr-rs-relay's documented examples: 1 week, 24 hours, 20 failures */
    cfg->verified.verify_update_frequency = 86400;
    cfg->verified.max_consecutive_failures = 20;
    cfg->wot.enabled = 1;                                   /* XΞS (t82u): never an open relay by accident */
    cfg->wot.depth = 3;                                     /* XΞS t87u */
    cfg->wot.vouches = 2;                                   /* XΞS t87u */
    cfg->wot.refresh_interval = 3600;
    limits_defaults(&cfg->limits);
    info_defaults(&cfg->info);
    cfg->policy.event_ip_burst = 60;
    cfg->policy.event_pubkey_burst = 30;
    cfg->policy.req_ip_burst = 60;
    snprintf(cfg->policy.trusted_proxies, sizeof(cfg->policy.trusted_proxies), "%s", "127.0.0.1,::1");
    snprintf(cfg->policy.ban_file, sizeof(cfg->policy.ban_file), "%s", "bans.txt");     /* NIP-86 banpubkey writes it; missing = no bans */
    cfg->acquire.max_connections = 8;
    cfg->acquire.max_subs_per_relay = 0;     /* XΞS t95u: no cap of ours; the upstream's NIP-11 max_subscriptions, else strfry's 200 */
    cfg->acquire.ring_replicas = 3;          /* the Chord ring's successor list (pilot R = 3) */
    cfg->acquire.hinted_relays = 8;          /* only with acquire = 1 and acquire_interest; within max_connections */
    cfg->acquire.queue_max = 4096;
    cfg->acquire.max_bytes_per_sec = (size_t) 4 << 20;
    cfg->acquire.backfill_limit = 500;
    cfg->acquire.backfill_jobs = 1;
    cfg->acquire.history_secs = 7 * 86400;   /* XΞS t95u: one acquisition history (was 24 h backfill + 7 d targeted); 0 = all time */
    cfg->acquire.filter = NG_DEFAULT_ACQUIRE_FILTER;
    cfg->acquire.reconnect_min_ms = 1000;
    cfg->acquire.reconnect_max_ms = 300000;
    cfg->acquire.cursor_overlap_secs = 60;
    cfg->acquire.interest_max = 0;           /* XΞS t94u: no cap by default */
    cfg->acquire.interest_refresh_secs = 60;
    cfg->acquire.authors_per_req = 500;      /* wot-relay's batch; strfry takes 2047 authors in a filter, any upstream at least 977 in 65535 bytes */
    cfg->acquire.nip11 = 1;
    cfg->acquire.firehose = 0;                 /* XΞS t92u: by author (trust first), no broad stream unless asked */
    cfg->acquire.fetch_misses = 1;
    snprintf(cfg->acquire.relays, sizeof cfg->acquire.relays, "%s", NG_DEFAULT_ACQUIRE_RELAYS);
    cfg->acquire.repair_secs = 0;
    cfg->acquire.repair_window_secs = 86400;
    cfg->acquire.repair_max_items = 100000;
}

/* Bounds of the i-th comma-separated entry of list, trimmed; false if none. */
static bool list_item(const char *list, int i, const char **b, size_t *n) {
    const char *p = list;
    for (int k = 0; ; k++) {
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t) (e - p) : strlen(p);
        const char *s = p;
        while (len && isspace((unsigned char) *s)) { s++; len--; }
        while (len && isspace((unsigned char) s[len - 1])) len--;
        if (k == i) { *b = s; *n = len; return len > 0; }
        if (!e) return false;
        p = e + 1;
    }
}

/* i-th token of a comma- or whitespace-separated URL list, trimmed.
 * A comma with only spaces around it, or a trailing comma, is an empty
 * entry (*n == 0, return true) so the caller can reject it. Runs of
 * whitespace alone are separators, not empty entries. */
static bool url_list_item(const char *list, int i, const char **b, size_t *n) {
    const char *p = list ? list : "";
    int k = 0;
    for (;;) {
        while (isspace((unsigned char) *p)) p++;
        if (*p == ',') {                        /* leading / consecutive comma: empty */
            if (k == i) { *b = p; *n = 0; return true; }
            k++; p++;
            continue;
        }
        if (!*p) return false;
        const char *s = p;
        while (*p && *p != ',' && !isspace((unsigned char) *p)) p++;
        size_t len = (size_t) (p - s);
        if (k == i) { *b = s; *n = len; return true; }
        k++;
        while (isspace((unsigned char) *p)) p++;
        if (*p == ',') {
            p++;
            const char *t = p;
            while (isspace((unsigned char) *t)) t++;
            if (!*t) {                          /* trailing comma: empty after last token */
                if (k == i) { *b = p; *n = 0; return true; }
                return false;
            }
        }
    }
}

static ng_status_t check_url_list(const char *list, int *n_out) {
    int n = 0;
    for (;;) {
        const char *b; size_t len;
        if (!url_list_item(list, n, &b, &len)) break;
        if (len == 0) return NG_E_INVALID;
        if (n >= NG_ACQ_MAX_RELAYS || len > NG_ACQ_MAX_URL) return n >= NG_ACQ_MAX_RELAYS ? NG_E_RANGE : NG_E_INVALID;
        size_t sch = !strncmp(b, "ws://", 5) ? 5 : !strncmp(b, "wss://", 6) ? 6 : 0;
        if (!sch || len <= sch) return NG_E_INVALID;
        n++;
    }
    if (n_out) *n_out = n;
    return NG_OK;
}

bool ng_acquire_relay(const ng_acquire_t *a, int i, char *out, size_t cap) {
    const char *b; size_t n;
    if (!url_list_item(a->relays, i, &b, &n) || n == 0 || n >= cap) return false;
    memcpy(out, b, n); out[n] = '\0';
    return true;
}

ng_status_t ng_acquire_check(const ng_acquire_t *a, int *n_relays) {
    int n = 0;
    ng_status_t st = check_url_list(a->relays, &n);
    if (st != NG_OK) return st;
    if (n_relays) *n_relays = n;
    for (int i = 0;; i++) {                     /* acquire_interest: 64-hex pubkeys */
        const char *b; size_t len;
        if (!list_item(a->interest, i, &b, &len)) break;
        if (len != 64 || !hex_is(b, 64)) return NG_E_INVALID;
    }
    if (!a->enabled) return NG_OK;
    if (n == 0) return NG_E_INVALID;
    if (n > a->max_connections) return NG_E_RANGE;
    if (a->reconnect_min_ms > a->reconnect_max_ms) return NG_E_RANGE;
    return NG_OK;
}

ng_status_t ng_mirror_parse(const char *line, ng_mirror_t *out) {
    memset(out, 0, sizeof(*out));
    out->push = true;
    bool dir_set = false;
    const char *p = line;
    for (int tok = 0;; tok++) {
        while (isspace((unsigned char) *p)) p++;
        if (!*p) break;
        if (*p == '{') {                         /* the filter: the rest of the line */
            size_t n = strlen(p);
            while (n && isspace((unsigned char) p[n - 1])) n--;
            if (!tok || jl_value_len(p, n) != n || p[n - 1] != '}') return NG_E_INVALID;
            if (n >= sizeof(out->filter)) return NG_E_RANGE;
            memcpy(out->filter, p, n); out->filter[n] = '\0';
            break;
        }
        const char *e = p;
        while (*e && !isspace((unsigned char) *e)) e++;
        size_t n = (size_t) (e - p);
#define IS(w) (n == sizeof(w) - 1 && !memcmp(p, w, n))
        if (!tok) {
            size_t sch = !strncmp(p, "ws://", 5) ? 5 : !strncmp(p, "wss://", 6) ? 6 : 0;
            if (!sch || n <= sch) return NG_E_INVALID;
            if (n > NG_ACQ_MAX_URL) return NG_E_RANGE;
            memcpy(out->url, p, n); out->url[n] = '\0';
        } else if (!dir_set && (IS("push") || IS("pull") || IS("both"))) {
            dir_set = true;
            out->push = !IS("pull"); out->pull = !IS("push");
        } else if (IS("auth")) out->auth = true;
        else if (IS("from=start")) out->from_start = true;
        else if (IS("from=now")) out->from_start = false;
        else return NG_E_INVALID;
#undef IS
        p = e;
    }
    return out->url[0] ? NG_OK : NG_E_INVALID;
}

int ng_mirror_count(const char *list) {
    int n = 0;
    for (const char *p = list; *p; n++) {
        const char *e = strchr(p, '\n');
        if (!e) { n++; break; }
        p = e + 1;
    }
    return n;
}

bool ng_mirror_get(const char *list, int i, ng_mirror_t *out) {
    const char *p = list;
    for (int k = 0; *p; k++) {
        const char *e = strchr(p, '\n');
        size_t n = e ? (size_t) (e - p) : strlen(p);
        if (k == i) {
            char line[NG_MIRROR_LINE];
            if (n >= sizeof line) return false;
            memcpy(line, p, n); line[n] = '\0';
            return ng_mirror_parse(line, out) == NG_OK;
        }
        if (!e) break;
        p = e + 1;
    }
    return false;
}

bool ng_parse_size(const char *v, size_t lo, size_t hi, size_t *out) {
    char *end;
    if (!v || *v == '-') return false;      /* strtoull would wrap negatives */
    errno = 0;
    unsigned long long x = strtoull(v, &end, 10);
    if (end == v || errno) return false;
    unsigned long long m = 1;
    if (*end == 'K' || *end == 'k') { m = 1ull << 10; end++; }
    else if (*end == 'M' || *end == 'm') { m = 1ull << 20; end++; }
    else if (*end == 'G' || *end == 'g') { m = 1ull << 30; end++; }
    if (*end || x > (unsigned long long) hi / m) return false;
    if (x * m < lo) return false;
    *out = (size_t) (x * m);
    return true;
}

bool ng_parse_duration(const char *v, size_t lo, size_t hi, size_t *out) {
    static const struct { const char *name; unsigned long long secs; } units[] = {
        { "s", 1 }, { "sec", 1 }, { "secs", 1 }, { "second", 1 }, { "seconds", 1 },
        { "m", 60 }, { "min", 60 }, { "mins", 60 }, { "minute", 60 }, { "minutes", 60 },
        { "h", 3600 }, { "hr", 3600 }, { "hrs", 3600 }, { "hour", 3600 }, { "hours", 3600 },
        { "d", 86400 }, { "day", 86400 }, { "days", 86400 },
        { "w", 604800 }, { "week", 604800 }, { "weeks", 604800 },
    };
    if (!v) return false;
    unsigned long long total = 0;
    int terms = 0;
    const char *p = v;
    for (;;) {
        while (*p == ' ') p++;
        if (!*p) break;
        if (*p < '0' || *p > '9') return false;
        unsigned long long x = 0;
        while (*p >= '0' && *p <= '9') {
            if (x > (1ull << 40)) return false;
            x = x * 10 + (unsigned) (*p++ - '0');
        }
        while (*p == ' ') p++;
        char u[12];
        size_t n = 0;
        while ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')) {
            if (n + 1 >= sizeof u) return false;
            u[n++] = (char) (*p >= 'A' && *p <= 'Z' ? *p + 32 : *p);
            p++;
        }
        u[n] = '\0';
        unsigned long long m = 1;
        if (n) {
            size_t i = 0;
            while (i < sizeof units / sizeof units[0] && strcmp(units[i].name, u)) i++;
            if (i == sizeof units / sizeof units[0]) return false;
            m = units[i].secs;
        } else if (terms || *p) {
            return false;                       /* a bare number is the whole value */
        }
        total += x * m;
        terms++;
        if (total > (1ull << 40)) return false;
    }
    if (!terms || total < lo || total > hi) return false;
    *out = (size_t) total;
    return true;
}

/* Value kinds of the key table. */
/* BIP 173 maps 5-bit values to these characters in this order. */
static const char bench32_charset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static const char npub_prefix[] = "npub1";

static uint32_t bech32_step(uint32_t checksum, unsigned value) {
    static const uint32_t generator[] = {
        0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3
    };
    uint32_t top = checksum >> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (unsigned i = 0; i < 5; i++)
        if ((top >> i) & 1) checksum ^= generator[i];
    return checksum;
}

static uint32_t npub_checksum(void) {
    uint32_t checksum = 1;
    for (size_t i = 0; i < 4; i++) checksum = bech32_step(checksum, (unsigned char) npub_prefix[i] >> 5);
    checksum = bech32_step(checksum, 0);
    for (size_t i = 0; i < 4; i++) checksum = bech32_step(checksum, npub_prefix[i] & 31);
    return checksum;
}

bool ng_config_encode_npub(const char *hex, char out[64]) {
    uint8_t bytes[32];
    if (strlen(hex) != 64 || !hex_decode(hex, sizeof bytes, bytes)) return false;
    memcpy(out, npub_prefix, 5);
    size_t pos = 5;
    unsigned bits = 0;
    uint32_t acc = 0, checksum = npub_checksum();
    for (size_t i = 0; i < sizeof bytes; i++) {
        acc = (acc << 8) | bytes[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            unsigned value = (acc >> bits) & 31;
            out[pos++] = bench32_charset[value];
            checksum = bech32_step(checksum, value);
        }
    }
    unsigned last = (acc << (5 - bits)) & 31;
    out[pos++] = bench32_charset[last];
    checksum = bech32_step(checksum, last);
    for (unsigned i = 0; i < 6; i++) checksum = bech32_step(checksum, 0);
    checksum ^= 1;
    for (int shift = 25; shift >= 0; shift -= 5)
        out[pos++] = bench32_charset[(checksum >> shift) & 31];
    out[pos] = '\0';
    return true;
}

bool ng_config_decode_npub(const char *npub, char hex[65]) {
    if (strlen(npub) != 63) return false;
    bool uppercase = strncmp(npub, "NPUB1", 5) == 0;
    if (!uppercase && strncmp(npub, npub_prefix, 5) != 0) return false;
    uint8_t bytes[32];
    size_t pos = 0;
    unsigned bits = 0;
    uint32_t acc = 0, checksum = npub_checksum();
    for (size_t i = 5; i < 63; i++) {
        unsigned char ch = (unsigned char) npub[i];
        if (uppercase && ch >= 'a' && ch <= 'z') return false;
        const char *digit = strchr(bench32_charset, uppercase ? tolower(ch) : ch);
        if (!digit) return false;
        unsigned value = (unsigned) (digit - bench32_charset);
        checksum = bech32_step(checksum, value);
        if (i >= 57) continue;        /* checksum characters */
        acc = (acc << 5) | value;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            bytes[pos++] = (uint8_t) (acc >> bits);
        }
    }
    if (checksum != 1 || (acc & 15) != 0) return false;
    hex_encode(bytes, sizeof bytes, hex);
    return true;
}


/* Canonical raw 32-byte pubkey from 64 hex (either case), NIP-19 npub, or
 * NIP-19 nprofile (bech32, TLV; the key is the type 0 entry of length 32). */
static bool bech32_hrp_is(const char *s, size_t n, const char *hrp, bool *upper) {
    size_t h = strlen(hrp);
    if (n != h) return false;
    bool up = false, lo = false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char) s[i];
        if (tolower(c) != (unsigned char) hrp[i]) return false;
        if (c >= 'A' && c <= 'Z') up = true; else lo = true;
    }
    if (up && lo) return false;
    *upper = up;
    return true;
}

static bool bech32_bytes(const char *hrp, bool upper, const char *d, size_t n, uint8_t *out, size_t cap, size_t *len) {
    if (n < 6) return false;
    uint32_t ck = 1;
    for (const char *h = hrp; *h; h++) ck = bech32_step(ck, (unsigned char) *h >> 5);
    ck = bech32_step(ck, 0);
    for (const char *h = hrp; *h; h++) ck = bech32_step(ck, (unsigned char) *h & 31);
    size_t pos = 0;
    unsigned bits = 0;
    uint32_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char) d[i];
        if (ch < 33 || ch > 126) return false;
        if (upper ? (ch >= 'a' && ch <= 'z') : (ch >= 'A' && ch <= 'Z')) return false;
        const char *digit = strchr(bench32_charset, tolower(ch));
        if (!digit) return false;
        unsigned v = (unsigned) (digit - bench32_charset);
        ck = bech32_step(ck, v);
        if (i >= n - 6) continue;
        acc = (acc << 5) | v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (pos >= cap) return false;
            out[pos++] = (uint8_t) (acc >> bits);
        }
    }
    if (ck != 1 || bits >= 5 || (acc & ((1u << bits) - 1)) != 0) return false;
    *len = pos;
    return true;
}

bool ng_parse_pubkey_32(const char *s, uint8_t out[32]) {
    if (!s) return false;
    size_t n = strlen(s);
    if (n == 64) {
        for (size_t i = 0; i < 64; i++)
            if (hex_digit_ci(s[i]) < 0) return false;
        for (size_t i = 0; i < 32; i++)
            out[i] = (uint8_t) (hex_digit_ci(s[2 * i]) << 4 | hex_digit_ci(s[2 * i + 1]));
        return true;
    }
    if (n < 8 || n > 2048) return false;
    const char *sep = strrchr(s, '1');
    if (!sep || sep == s) return false;
    size_t hl = (size_t) (sep - s);
    bool upper = false;
    uint8_t buf[1280];
    size_t len = 0;
    if (bech32_hrp_is(s, hl, "npub", &upper)) {
        if (!bech32_bytes("npub", upper, sep + 1, n - hl - 1, buf, sizeof buf, &len) || len != 32) return false;
        memcpy(out, buf, 32);
        return true;
    }
    if (!bech32_hrp_is(s, hl, "nprofile", &upper)) return false;
    if (!bech32_bytes("nprofile", upper, sep + 1, n - hl - 1, buf, sizeof buf, &len)) return false;
    bool found = false;
    for (size_t o = 0; o < len; ) {
        if (len - o < 2) return false;
        unsigned type = buf[o], l = buf[o + 1];
        if (len - o - 2 < l) return false;
        if (type == 0) {
            if (l != 32 || found) return false;
            memcpy(out, buf + o + 2, 32);
            found = true;
        }
        o += 2 + l;
    }
    return found;
}

typedef enum { K_SYNC, K_NIP86, K_THREADS, K_BACKLOG, K_SIZE, K_INT, K_STR, K_DYNSTR, K_NPUB, K_APPEND, K_HEXLIST, K_DUR, K_VMODE, K_MIRROR, K_ONOFF, K_PEER } kind_t;
typedef struct {
    const char *key;
    kind_t kind;
    size_t lo, hi;           /* K_STR: hi = buffer size */
    size_t off;              /* offsetof(ng_config_t, field) */
} cfg_key_t;

#define F(field) offsetof(ng_config_t, field)
static const cfg_key_t keys[] = {
    { "db_sync",            K_SYNC,    0, 0,                           F(db_sync) },
    { "db_max_mb",          K_INT,     0, 1 << 30,                     F(db_max_mb) },
    { "io_threads",         K_THREADS, 1, NG_MAX_IO_LOOPS,             F(io_threads) },
    { "workers",            K_THREADS, 1, NG_MAX_WORKERS,              F(workers) },
    { "query_threads",      K_INT,     0, NG_MAX_QUERY_THREADS,        F(query_threads) },
    { "listen_backlog",     K_BACKLOG, 1, (size_t) 1 << 20,            F(listen_backlog) },
    { "conn_outbound_max",  K_SIZE,    (size_t) 64 << 10,  (size_t) 1 << 32, F(conn_outbound_max) },
    { "total_outbound_max", K_SIZE,    (size_t) 256 << 10, (size_t) 1 << 40, F(total_outbound_max) },
    { "worker_queue_max",   K_SIZE,    (size_t) 64 << 10,  (size_t) 1 << 36, F(worker_queue_max) },
    { "writer_queue_max",   K_INT,     1, (size_t) 1 << 24,            F(writer_queue_max) },
    { "conn_pending_max",   K_INT,     1, (size_t) 1 << 20,            F(conn_pending_max) },
    { "read_pause",         K_INT,     0, 1024,                        F(read_pause) },
    { "stats_log_secs",     K_INT,     0, 86400,                       F(stats_log_secs) },
    { "metrics",            K_INT,     0, 1,                           F(metrics) },
    { "config_reload",      K_INT,     0, 1,                           F(config_reload) },
    { "tls_cert_file",      K_STR,     0, sizeof(((ng_config_t *) 0)->tls_cert_file), F(tls_cert_file) },
    { "tls_key_file",       K_STR,     0, sizeof(((ng_config_t *) 0)->tls_key_file),  F(tls_key_file) },
    { "max_message_length", K_SIZE,    (size_t) 64 << 10, (size_t) 64 << 20,  F(limits.max_message_length) },
    { "max_event_size",     K_SIZE,    (size_t) 4 << 10,  (size_t) 4 << 20,   F(limits.max_event_size) },
    { "max_content_length", K_SIZE,    1,                 (size_t) 4 << 20,   F(limits.max_content_length) },
    { "max_event_tags",     K_INT,     1, 100000,                      F(limits.max_event_tags) },
    { "max_subscriptions",  K_INT,     1, 10000,                       F(limits.max_subscriptions) },
    { "max_filters",        K_INT,     1, NG_MAX_FILTERS,              F(limits.max_filters) },
    { "max_subid_length",   K_INT,     1, 1024,                        F(limits.max_subid_length) },
    { "max_limit",          K_INT,     1, 100000,                      F(limits.max_limit) },
    { "default_limit",      K_INT,     1, 100000,                      F(limits.default_limit) },
    { "relay_url",          K_STR,     0, sizeof(((ng_relay_info_t *) 0)->relay_url), F(info.relay_url) },
    { "relay_name",         K_STR,     0, sizeof(((ng_relay_info_t *) 0)->name), F(info.name) },
    { "relay_description",  K_STR,     0, sizeof(((ng_relay_info_t *) 0)->description), F(info.description) },
    { "relay_pubkey",       K_NPUB,    0, 65, F(info.pubkey) },
    { "relay_self",         K_NPUB,    0, 65, F(info.self) },
    { "relay_secret_key_file", K_STR,  0, sizeof(((ng_relay_info_t *) 0)->secret_key_file), F(info.secret_key_file) },
    { "relay_contact",      K_STR,     0, sizeof(((ng_relay_info_t *) 0)->contact), F(info.contact) },
    { "relay_icon",         K_STR,     0, sizeof(((ng_relay_info_t *) 0)->icon), F(info.icon) },
    { "relay_banner",       K_STR,     0, sizeof(((ng_relay_info_t *) 0)->banner), F(info.banner) },
    { "relay_software",     K_STR,     0, sizeof(((ng_relay_info_t *) 0)->software), F(info.software) },
    { "relay_version",      K_STR,     0, sizeof(((ng_relay_info_t *) 0)->version), F(info.version) },
    { "terms_of_service",   K_STR,     0, sizeof(((ng_relay_info_t *) 0)->terms_of_service), F(info.terms_of_service) },
    { "privacy_policy",     K_STR,     0, sizeof(((ng_relay_info_t *) 0)->privacy_policy), F(info.privacy_policy) },
    { "posting_policy",     K_STR,     0, sizeof(((ng_relay_info_t *) 0)->posting_policy), F(info.posting_policy) },
    { "payments_url",       K_STR,     0, sizeof(((ng_relay_info_t *) 0)->payments_url), F(info.payments_url) },
    { "relay_countries",    K_STR,     0, sizeof(((ng_relay_info_t *) 0)->relay_countries), F(info.relay_countries) },
    { "language_tags",      K_STR,     0, sizeof(((ng_relay_info_t *) 0)->language_tags), F(info.language_tags) },
    { "relay_tags",         K_STR,     0, sizeof(((ng_relay_info_t *) 0)->tags), F(info.tags) },
    { "min_pow_difficulty", K_INT,     0, 256,                         F(info.min_pow_difficulty) },
    { "created_at_lower_limit", K_INT, 0, (size_t) 1 << 30,            F(info.created_at_lower_limit) },
    { "created_at_upper_limit", K_INT, 0, (size_t) 1 << 30,            F(info.created_at_upper_limit) },
    { "group_max_age",      K_INT,     0, (size_t) 1 << 30,            F(info.group_max_age) },
    { "nip42",              K_INT,     0, 2,                           F(info.nip42) },
    { "allow_kind4",        K_INT,     0, 1,                           F(info.allow_kind4) },
    { "nip43",              K_INT,     0, 1,                           F(info.nip43) },
    { "members_only",       K_INT,     0, 1,                           F(info.members_only) },
    { "invite_codes",       K_STR,     0, sizeof(((ng_relay_info_t *) 0)->invite_codes), F(info.invite_codes) },
    { "nip86",              K_NIP86,   0, 0,                           F(info.nip86) },
    { "nip86_admins",       K_HEXLIST,     0, sizeof(((ng_relay_info_t *) 0)->nip86_admins), F(info.nip86_admins) },
    { "nip86_url",          K_STR,     0, sizeof(((ng_relay_info_t *) 0)->nip86_url), F(info.nip86_url) },
    { "max_filter_items",   K_INT,     1, 20000,                       F(limits.max_filter_items) },
    { "max_req_authors",    K_INT,     1, 100000,                      F(limits.max_req_authors) },
    { "search",             K_INT,     0, 1,                           F(limits.search) },
    { "tag_index_letters",  K_STR,     1, sizeof(((ng_limits_t *) 0)->tag_index_letters), F(limits.tag_index_letters) },
    { "tag_index_max_per_event", K_INT, 1, 100000,                     F(limits.tag_index_max_per_event) },
    { "tag_index",          K_STR,     1, sizeof(((ng_limits_t *) 0)->tag_index), F(limits.tag_index) },
    { "tag_index_memory_mb", K_INT,    0, (size_t) 1 << 24,            F(limits.tag_index_memory_mb) },
    { "tag_index_snapshot_secs", K_INT, 0, 604800,                     F(limits.tag_index_snapshot_secs) },
    { "query_cache_mb",     K_INT,     0, 65536,                       F(limits.query_cache_mb) },
    { "query_cache_ttl",    K_INT,     1, 86400,                       F(limits.query_cache_ttl) },
    { "sync_enabled",       K_INT,     0, 1,                           F(limits.sync_enabled) },
    { "sync_max_sessions",  K_INT,     1, 64,                          F(limits.sync_max_sessions) },
    { "sync_max_items",     K_INT,     1, 50000000,                    F(limits.sync_max_items) },
    { "sync_idle_secs",     K_INT,     1, 86400,                       F(limits.sync_idle_secs) },
    { "sync_frame_limit",   K_INT,     0, 1 << 30,                     F(limits.sync_frame_limit) },
    { "rate_events_per_min_ip",     K_INT, 0, 10000000, F(policy.event_ip_per_min) },
    { "rate_events_burst_ip",       K_INT, 1, 1000000,  F(policy.event_ip_burst) },
    { "rate_events_per_min_pubkey", K_INT, 0, 10000000, F(policy.event_pubkey_per_min) },
    { "rate_events_burst_pubkey",   K_INT, 1, 1000000,  F(policy.event_pubkey_burst) },
    { "rate_reqs_per_min_ip",       K_INT, 0, 10000000, F(policy.req_ip_per_min) },
    { "rate_reqs_burst_ip",         K_INT, 1, 1000000,  F(policy.req_ip_burst) },
    { "banned_pubkeys",     K_STR,     0, sizeof(((ng_policy_t *) 0)->banned_pubkeys), F(policy.banned_pubkeys) },
    { "banned_ips",         K_STR,     0, sizeof(((ng_policy_t *) 0)->banned_ips), F(policy.banned_ips) },
    { "ban_file",           K_STR,     0, sizeof(((ng_policy_t *) 0)->ban_file), F(policy.ban_file) },
    { "plain_allow_from",   K_STR,     0, sizeof(((ng_policy_t *) 0)->plain_allow_from), F(policy.plain_allow_from) },
    { "trusted_proxies",    K_STR,     0, sizeof(((ng_policy_t *) 0)->trusted_proxies), F(policy.trusted_proxies) },
    { "acquire",            K_INT,     0, 1,                           F(acquire.enabled) },
    { "acquire_relays",     K_STR,     0, sizeof(((ng_acquire_t *) 0)->relays), F(acquire.relays) },
    { "acquire_relay",      K_APPEND,  0, sizeof(((ng_acquire_t *) 0)->relays), F(acquire.relays) },
    { "acquire_filter",     K_DYNSTR, 0, NG_ACQUIRE_FILTER_MAX,       F(acquire.filter) },
    { "acquire_max_connections",   K_INT, 1, NG_ACQ_MAX_RELAYS,     F(acquire.max_connections) },
    { "acquire_max_subs_per_relay", K_INT, 0, 10000,                F(acquire.max_subs_per_relay) },
    { "acquire_queue_max",  K_INT,     1, (size_t) 1 << 20,            F(acquire.queue_max) },
    { "acquire_max_bytes_per_sec", K_SIZE, 0, (size_t) 1 << 32,     F(acquire.max_bytes_per_sec) },
    { "acquire_backfill_limit", K_INT, 1, 5000,                        F(acquire.backfill_limit) },
    { "acquire_backfill_jobs", K_INT,  0, 16,                          F(acquire.backfill_jobs) },
    { "acquire_history_secs", K_INT,   0, INT_MAX,                     F(acquire.history_secs) },
    { "acquire_backfill_lookback_secs", K_INT, 0, INT_MAX,             F(acquire.history_secs) },
    { "acquire_reconnect_min_ms", K_INT, 10, 3600000,                  F(acquire.reconnect_min_ms) },
    { "acquire_reconnect_max_ms", K_INT, 10, 86400000,                 F(acquire.reconnect_max_ms) },
    { "acquire_cursor_overlap_secs", K_INT, 0, 86400,                  F(acquire.cursor_overlap_secs) },
    { "acquire_interest",   K_APPEND,  0, sizeof(((ng_acquire_t *) 0)->interest), F(acquire.interest) },
    { "acquire_interest_max", K_INT,   0, 1 << 30,                       F(acquire.interest_max) },
    { "acquire_interest_refresh_secs", K_INT, 1, 86400,                 F(acquire.interest_refresh_secs) },
    { "acquire_authors_per_req", K_INT, 1, 2000,                         F(acquire.authors_per_req) },
    { "acquire_nip11",      K_INT,     0, 1,                             F(acquire.nip11) },
    { "acquire_targeted_lookback_secs", K_INT, 0, INT_MAX,              F(acquire.history_secs) },
    { "acquire_tls_ca_file", K_STR,    0, sizeof(((ng_acquire_t *) 0)->tls_ca_file), F(acquire.tls_ca_file) },
    { "acquire_tls_insecure", K_INT,   0, 1,                             F(acquire.tls_insecure) },
    { "acquire_hinted_relays", K_INT,  0, NG_ACQ_MAX_RELAYS,             F(acquire.hinted_relays) },
    { "acquire_hinted_private", K_INT, 0, 1,                             F(acquire.hinted_private) },
    { "acquire_ring_replicas", K_INT,  0, 16,                            F(acquire.ring_replicas) },
    { "dsht_replicas",      K_INT,     0, NG_DSHT_PEERS,                 F(acquire.dsht.replicas) },
    { "dsht_local_replicas", K_INT,    0, 1,                             F(acquire.dsht.local_replicas) },
    { "dsht_startup_timeout", K_INT,   0, 3600,                          F(acquire.dsht.startup_timeout) },
    { "dsht_peer",          K_PEER,    0, 0,                             F(acquire.dsht) },
    { "acquire_firehose",   K_INT,     0, 1,                             F(acquire.firehose) },
    { "acquire_fetch_misses", K_INT,   0, 1,                             F(acquire.fetch_misses) },
    { "acquire_repair_secs", K_INT,    0, 604800,                        F(acquire.repair_secs) },
    { "acquire_repair_window_secs", K_INT, 60, 1 << 30,                  F(acquire.repair_window_secs) },
    { "acquire_repair_max_items", K_INT, 1, 10000000,                    F(acquire.repair_max_items) },
    { "verified_users_mode", K_VMODE,  0, 0,                             F(verified.mode) },
    { "verified_users_domain_whitelist", K_STR, 0, sizeof(((ng_verified_t *) 0)->domain_whitelist), F(verified.domain_whitelist) },
    { "verified_users_domain_blacklist", K_STR, 0, sizeof(((ng_verified_t *) 0)->domain_blacklist), F(verified.domain_blacklist) },
    { "verified_users_verify_expiration", K_DUR, 1, 10 * 365 * 86400,    F(verified.verify_expiration) },
    { "verified_users_verify_update_frequency", K_DUR, 1, 10 * 365 * 86400, F(verified.verify_update_frequency) },
    { "verified_users_max_consecutive_failures", K_INT, 0, 1000000,      F(verified.max_consecutive_failures) },
    { "verified_users_tls_ca_file", K_STR, 0, sizeof(((ng_verified_t *) 0)->tls_ca_file), F(verified.tls_ca_file) },
    { "verified_users_connect_to", K_STR, 0, sizeof(((ng_verified_t *) 0)->connect_to), F(verified.connect_to) },
    { "verified_users_allow_private", K_INT, 0, 1,                       F(verified.allow_private) },
    { "wot",                K_ONOFF,   0, 0,                           F(wot.enabled) },
    { "wot_depth",          K_INT,     0, NG_WOT_MAX_DEPTH,               F(wot.depth) },
    { "wot_vouches",        K_INT,     0, 1000000,                     F(wot.vouches) },
    { "wot_minimum_followers", K_INT,  0, 1000000,                     F(wot.vouches) },     /* haven's name */
    { "wot_refresh_interval", K_DUR,   60, 30 * 86400,                 F(wot.refresh_interval) },
    { "owner",              K_NPUB,    0, 65, F(info.pubkey) },                               /* = relay_pubkey */
    { "projections",        K_INT,     0, 1,                             F(projections) },
    { "mirror",             K_MIRROR,  0, sizeof(((ng_config_t *) 0)->mirror), F(mirror) },
};
#undef F

ng_status_t ng_config_set(ng_config_t *cfg, const char *key, const char *value) {
    const cfg_key_t *k = NULL;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        if (strcmp(keys[i].key, key) == 0) { k = &keys[i]; break; }
    if (!k) return NG_E_UNKNOWN;
    if (!strcmp(key, "acquire_backfill_lookback_secs") || !strcmp(key, "acquire_targeted_lookback_secs"))
        fprintf(stderr, "config: %s is deprecated, use acquire_history_secs (one acquisition history, XΞS t95u)\n", key);
    char *field = (char *) cfg + k->off;
    size_t v = 0;
    switch (k->kind) {
    case K_SYNC:
        if (strcmp(value, "full") == 0) cfg->db_sync = NG_DB_SYNC_FULL;
        else if (strcmp(value, "normal") == 0) cfg->db_sync = NG_DB_SYNC_NORMAL;
        else return NG_E_INVALID;
        return NG_OK;
    case K_NIP86:
        if (strcmp(value, "auto") == 0) cfg->info.nip86 = 1;
        else if (strcmp(value, "off") == 0) cfg->info.nip86 = 0;
        else return NG_E_INVALID;
        return NG_OK;
    case K_THREADS:
    case K_BACKLOG:
        if (strcmp(value, "auto") == 0) { *(int *) (void *) field = 0; return NG_OK; }
        /* fall through */
    case K_INT:
        if (!ng_parse_size(value, k->lo, k->hi, &v)) return NG_E_RANGE;
        *(int *) (void *) field = (int) v;          /* hi <= 2^30: fits */
        if (!strcmp(key, "acquire")) cfg->acquire.enabled_set = true;   /* wins over the wot default (t91u) */
        return NG_OK;
    case K_DUR:
        if (!ng_parse_duration(value, k->lo, k->hi, &v)) return NG_E_RANGE;
        *(int *) (void *) field = (int) v;
        return NG_OK;
    case K_VMODE:
        if (strcmp(value, "disabled") == 0) cfg->verified.mode = NG_VERIFIED_OFF;
        else if (strcmp(value, "passive") == 0) cfg->verified.mode = NG_VERIFIED_PASSIVE;
        else if (strcmp(value, "enabled") == 0) cfg->verified.mode = NG_VERIFIED_ENABLED;
        else return NG_E_INVALID;
        return NG_OK;
    case K_SIZE:
        if (!ng_parse_size(value, k->lo, k->hi, &v)) return NG_E_RANGE;
        *(size_t *) (void *) field = v;
        return NG_OK;
    case K_HEXLIST: {                           /* 64-hex keys, comma/space separated; stored lowercase */
        size_t n = strlen(value), run = 0;
        if (n >= k->hi) return NG_E_RANGE;
        for (size_t i = 0; i <= n; i++) {
            char c = value[i];
            if (c == '\0' || c == ',' || c == ' ' || c == '\t') { if (run && run != 64) return NG_E_INVALID; run = 0; continue; }
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return NG_E_INVALID;
            run++;
        }
        for (size_t i = 0; i <= n; i++) field[i] = (value[i] >= 'A' && value[i] <= 'F') ? (char) (value[i] + 32) : value[i];
        return NG_OK;
    }
    case K_STR: {
        size_t n = strlen(value);
        if (n >= k->hi) return NG_E_RANGE;
        for (size_t i = 0; i < n; i++) if ((unsigned char) value[i] < 0x20) return NG_E_INVALID;
        memcpy(field, value, n + 1);
        return NG_OK;
    }
    case K_DYNSTR: {
        size_t n = strlen(value);
        if (n >= k->hi) return NG_E_RANGE;
        for (size_t i = 0; i < n; i++) if ((unsigned char) value[i] < 0x20) return NG_E_INVALID;
        char *copy = (char *) malloc(n + 1);
        if (!copy) return NG_E_NOMEM;
        memcpy(copy, value, n + 1);
        *(const char **) (void *) field = copy;
        cfg->acquire.filter_owned = true;
        return NG_OK;
    }
    case K_APPEND: {                            /* repeatable: one list item per occurrence */
        size_t n = strlen(value), have = strlen(field);
        if (!n) return NG_E_INVALID;
        for (size_t i = 0; i < n; i++)
            if ((unsigned char) value[i] <= 0x20 || value[i] == ',') return NG_E_INVALID;
        if (!strcmp(key, "acquire_relay") && !strcmp(field, NG_DEFAULT_ACQUIRE_RELAYS)) have = 0;
        if (have + (have ? 1 : 0) + n >= k->hi) return NG_E_RANGE;
        if (have) field[have++] = ',';
        memcpy(field + have, value, n + 1);
        return NG_OK;
    }
    case K_PEER: {
        ng_dsht_t *d = &cfg->acquire.dsht;
        if (d->count >= NG_DSHT_PEERS) return NG_E_RANGE;
        ng_dsht_peer_t p = {0};
        char key_text[2049], tail;
        uint8_t key_raw[32];
        if (sscanf(value, "%2048s %255s %c", key_text, p.url, &tail) != 2) return NG_E_INVALID;
        size_t len = strlen(key_text);
        if (!isspace((unsigned char) value[len])) return NG_E_INVALID;
        if (!ng_parse_pubkey_32(key_text, key_raw)) return NG_E_INVALID;
        hex_encode(key_raw, 32, p.key);
        d->peers[d->count++] = p;
        return NG_OK;
    }
    case K_MIRROR: {                            /* repeatable: one entry per line */
        ng_mirror_t m;
        ng_status_t st = ng_mirror_parse(value, &m);
        if (st != NG_OK) return st;
        size_t n = strlen(value), have = strlen(field);
        if (ng_mirror_count(field) >= NG_MIRROR_MAX || have + (have ? 1 : 0) + n >= k->hi) return NG_E_RANGE;
        if (have) field[have++] = '\n';
        memcpy(field + have, value, n + 1);
        return NG_OK;
    }
    case K_ONOFF:
        if (!strcmp(value, "on") || !strcmp(value, "1")) *(int *) (void *) field = 1;
        else if (!strcmp(value, "off") || !strcmp(value, "0")) *(int *) (void *) field = 0;
        else return NG_E_INVALID;
        return NG_OK;
    case K_NPUB:
        if (strlen(value) == 63)
            return ng_config_decode_npub(value, field) ? NG_OK : NG_E_INVALID;
        if (*value && (strlen(value) != 64 || !hex_is(value, 64))) return NG_E_INVALID;
        memcpy(field, value, strlen(value) + 1);
        return NG_OK;
    }
    return NG_E_UNKNOWN;
}

static char *trim(char *s) {
    while (isspace((unsigned char) *s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char) e[-1])) e--;
    *e = '\0';
    return s;
}

/* '#' starts a comment at the start of the line or after white space, so a
 * value can hold one elsewhere (a filter's "#t" tag key, "relay#2"). */
ng_status_t ng_config_parse_line(char *line, char **key, char **value) {
    for (char *c = line; (c = strchr(c, '#')) != NULL; c++)
        if (c == line || isspace((unsigned char) c[-1])) { *c = '\0'; break; }
    char *k = trim(line);
    if (!*k) return NG_E_AGAIN;
    char *eq = strchr(k, '=');
    if (!eq) return NG_E_INVALID;
    *eq = '\0';
    k = trim(k);
    if (!*k) return NG_E_INVALID;
    *key = k;
    *value = trim(eq + 1);
    return NG_OK;
}

/* XΞS t91u: with wot = on the graph's missing kind 3 lists are fetched by author,
 * which needs acquisition, so acquire is 1 unless the config says acquire = 0/1. */
static void wot_acquire_default(ng_config_t *cfg) {
    if (cfg->wot.enabled && !cfg->acquire.enabled_set) cfg->acquire.enabled = 1;
}

ng_status_t ng_config_load(ng_config_t *cfg, const char *path, bool required,
                           ng_config_error_t *err) {
    ng_status_t st = ng_config_load_raw(cfg, path, required, err);
    if (st == NG_OK) wot_acquire_default(cfg);
    return st;
}

static ng_status_t ng_config_load_raw(ng_config_t *cfg, const char *path, bool required,
                                      ng_config_error_t *err) {
    ng_config_error_t dummy;
    if (!err) err = &dummy;
    memset(err, 0, sizeof(*err));
    FILE *f = fopen(path, "r");
    if (!f) {
        if (!required && errno == ENOENT) return NG_OK;
        err->status = NG_E_IO;
        return NG_E_IO;
    }
    size_t cap = 1024;
    char *line = (char *) malloc(cap);
    if (!line) { fclose(f); err->status = NG_E_NOMEM; return NG_E_NOMEM; }
    ng_status_t st = NG_OK;
    for (;;) {
        size_t len = 0;
        int ch;
        while ((ch = fgetc(f)) != EOF && ch != '\n') {
            if (ch == 0) { err->line++; st = NG_E_INVALID; break; }
            if (len >= NG_CONFIG_MAX_LINE) { err->line++; st = NG_E_RANGE; break; }
            if (len + 1 >= cap) {
                size_t next_cap = cap * 2;
                char *next = (char *) realloc(line, next_cap);
                if (!next) { st = NG_E_NOMEM; break; }
                line = next; cap = next_cap;
            }
            line[len++] = (char) ch;
        }
        if (st != NG_OK) break;
        if (ch == EOF && len == 0) break;
        line[len] = '\0';
        err->line++;
        char *k, *v;
        ng_status_t r = ng_config_parse_line(line, &k, &v);
        if (r == NG_E_AGAIN) continue;
        if (r == NG_OK) {
            snprintf(err->key, sizeof(err->key), "%s", k);
            const char *old_filter = cfg->acquire.filter;
            bool old_filter_owned = cfg->acquire.filter_owned;
            r = ng_config_set(cfg, k, v);
            if (r == NG_OK && strcmp(k, "acquire_filter") == 0 && old_filter_owned && old_filter != cfg->acquire.filter)
                free((void *) old_filter);
        }
        if (r != NG_OK) { st = r; break; }
        if (ch == EOF) break;
    }
    if (st == NG_OK && ferror(f)) st = NG_E_IO;
    free(line);
    fclose(f);
    err->status = st;
    if (st == NG_OK) { err->line = 0; err->key[0] = '\0'; }
    return st;
}
