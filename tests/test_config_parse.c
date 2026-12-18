/* Unit tests for the pure half of ng_config.c: line splitting, size parsing,
 * the key table and its ranges, and file loading with error positions. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ng_config.h"
#include "json_lite.h"

static int fails;
#define CHECK(c) do { if (!(c)) { fails++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void test_parse_line(void) {
    char b[128], *k = NULL, *v = NULL;
    strcpy(b, "  key =  value  # c\n"); CHECK(ng_config_parse_line(b, &k, &v) == NG_OK && !strcmp(k, "key") && !strcmp(v, "value"));
    strcpy(b, "k=v"); CHECK(ng_config_parse_line(b, &k, &v) == NG_OK && !strcmp(k, "k") && !strcmp(v, "v"));
    strcpy(b, "k ="); CHECK(ng_config_parse_line(b, &k, &v) == NG_OK && !strcmp(v, ""));
    strcpy(b, "   # only a comment"); CHECK(ng_config_parse_line(b, &k, &v) == NG_E_AGAIN);
    strcpy(b, "\n"); CHECK(ng_config_parse_line(b, &k, &v) == NG_E_AGAIN);
    strcpy(b, "novalue\n"); CHECK(ng_config_parse_line(b, &k, &v) == NG_E_INVALID);
    strcpy(b, " = v"); CHECK(ng_config_parse_line(b, &k, &v) == NG_E_INVALID);
    strcpy(b, "a = b = c"); CHECK(ng_config_parse_line(b, &k, &v) == NG_OK && !strcmp(k, "a") && !strcmp(v, "b = c"));
    /* '#' is a comment only at the start or after white space */
    strcpy(b, "f = {\"#t\":[\"x\"]} # c"); CHECK(ng_config_parse_line(b, &k, &v) == NG_OK && !strcmp(v, "{\"#t\":[\"x\"]}"));
    strcpy(b, "n = relay#2"); CHECK(ng_config_parse_line(b, &k, &v) == NG_OK && !strcmp(v, "relay#2"));
    strcpy(b, "n = v\t#c"); CHECK(ng_config_parse_line(b, &k, &v) == NG_OK && !strcmp(v, "v"));
    strcpy(b, "#k = v"); CHECK(ng_config_parse_line(b, &k, &v) == NG_E_AGAIN);
}

static void test_mirror(void) {
    ng_mirror_t m;
    CHECK(ng_mirror_parse("wss://r.example.com", &m) == NG_OK && m.push && !m.pull && !m.auth && !m.from_start &&
          !strcmp(m.url, "wss://r.example.com") && !m.filter[0]);
    CHECK(ng_mirror_parse(" ws://h:7447/x  both auth from=start {\"kinds\":[1], \"#t\":[\"a b\"]} ", &m) == NG_OK &&
          m.push && m.pull && m.auth && m.from_start && !strcmp(m.url, "ws://h:7447/x") &&
          !strcmp(m.filter, "{\"kinds\":[1], \"#t\":[\"a b\"]}"));
    CHECK(ng_mirror_parse("ws://h pull", &m) == NG_OK && !m.push && m.pull);
    CHECK(ng_mirror_parse("ws://h push from=now", &m) == NG_OK && m.push && !m.pull && !m.from_start);
    CHECK(ng_mirror_parse("http://h", &m) == NG_E_INVALID);
    CHECK(ng_mirror_parse("ws://", &m) == NG_E_INVALID);
    CHECK(ng_mirror_parse("", &m) == NG_E_INVALID);
    CHECK(ng_mirror_parse("{\"kinds\":[1]}", &m) == NG_E_INVALID);       /* no URL */
    CHECK(ng_mirror_parse("ws://h push pull", &m) == NG_E_INVALID);       /* one direction */
    CHECK(ng_mirror_parse("ws://h sideways", &m) == NG_E_INVALID);
    CHECK(ng_mirror_parse("ws://h {\"kinds\":[1]", &m) == NG_E_INVALID);  /* unbalanced */
    CHECK(ng_mirror_parse("ws://h {\"kinds\":[1]} x", &m) == NG_E_INVALID);
    ng_config_t c; ng_config_defaults(&c);
    CHECK(!c.mirror[0] && ng_mirror_count(c.mirror) == 0);
    CHECK(ng_config_set(&c, "mirror", "ws://a") == NG_OK);
    CHECK(ng_config_set(&c, "mirror", "wss://b.example both {\"authors\":[\"ab\"]}") == NG_OK);
    CHECK(ng_config_set(&c, "mirror", "bad") == NG_E_INVALID && ng_mirror_count(c.mirror) == 2);
    CHECK(ng_mirror_get(c.mirror, 0, &m) && !strcmp(m.url, "ws://a") && m.push && !m.pull);
    CHECK(ng_mirror_get(c.mirror, 1, &m) && !strcmp(m.url, "wss://b.example") && m.pull && !strcmp(m.filter, "{\"authors\":[\"ab\"]}"));
    CHECK(!ng_mirror_get(c.mirror, 2, &m));
    for (int i = 2; i < NG_MIRROR_MAX; i++) CHECK(ng_config_set(&c, "mirror", "ws://more") == NG_OK);
    CHECK(ng_config_set(&c, "mirror", "ws://one-too-many") == NG_E_RANGE && ng_mirror_count(c.mirror) == NG_MIRROR_MAX);
    ng_config_t d; ng_config_defaults(&d);
    CHECK(ng_config_keep_startup(&d, &c) && !strcmp(d.mirror, c.mirror));   /* a restart setting */
}

static void test_parse_size(void) {
    size_t x = 7;
    CHECK(ng_parse_size("0", 0, 10, &x) && x == 0);
    CHECK(ng_parse_size("4K", 0, (size_t) -1, &x) && x == 4096);
    CHECK(ng_parse_size("4m", 0, (size_t) -1, &x) && x == ((size_t) 4 << 20));
    CHECK(ng_parse_size("1G", 0, (size_t) -1, &x) && x == ((size_t) 1 << 30));
    x = 7;
    CHECK(!ng_parse_size("", 0, 10, &x) && x == 7);
    CHECK(!ng_parse_size("-1", 0, 10, &x) && x == 7);
    CHECK(!ng_parse_size("11", 0, 10, &x) && x == 7);          /* above hi */
    CHECK(!ng_parse_size("1", 2, 10, &x) && x == 7);           /* below lo */
    CHECK(!ng_parse_size("1T", 0, (size_t) -1, &x));           /* unknown suffix */
    CHECK(!ng_parse_size("1KK", 0, (size_t) -1, &x));
    CHECK(!ng_parse_size("99999999999999999999", 0, (size_t) -1, &x));  /* strtoull overflow */
    CHECK(!ng_parse_size("17179869184G", 0, (size_t) -1, &x)); /* x*m would overflow */
    CHECK(!ng_parse_size(NULL, 0, 10, &x));
}

static void test_keys(void) {
    ng_config_t c, d;
    ng_config_defaults(&c);
    CHECK(c.db_sync == NG_DB_SYNC_FULL && c.conn_outbound_max == ((size_t) 4 << 20) &&
          c.total_outbound_max == ((size_t) 1 << 30) && c.worker_queue_max == ((size_t) 16 << 20) &&
          c.writer_queue_max == 65536 && c.conn_pending_max == 1024 && c.io_threads == 0 &&
          c.workers == 0 && c.listen_backlog == 0);
    CHECK(ng_config_set(&c, "db_sync", "normal") == NG_OK && c.db_sync == NG_DB_SYNC_NORMAL);
    CHECK(ng_config_set(&c, "db_sync", "full") == NG_OK && c.db_sync == NG_DB_SYNC_FULL);
    d = c; CHECK(ng_config_set(&c, "db_sync", "off") == NG_E_INVALID && !memcmp(&c, &d, sizeof c));
    CHECK(c.info.nip86 == 1);                   /* default auto */
    CHECK(ng_config_set(&c, "nip86", "off") == NG_OK && c.info.nip86 == 0);
    CHECK(ng_config_set(&c, "nip86", "auto") == NG_OK && c.info.nip86 == 1);
    d = c; CHECK(ng_config_set(&c, "nip86", "on") == NG_E_INVALID && !memcmp(&c, &d, sizeof c));
    d = c; CHECK(ng_config_set(&c, "nip86", "1") == NG_E_INVALID && !memcmp(&c, &d, sizeof c));
    CHECK(ng_config_set(&c, "io_threads", "8") == NG_OK && c.io_threads == 8);
    CHECK(ng_config_set(&c, "io_threads", "auto") == NG_OK && c.io_threads == 0);
    CHECK(ng_config_set(&c, "io_threads", "65") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "io_threads", "0") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "workers", "64") == NG_OK && c.workers == 64);
    CHECK(ng_config_set(&c, "listen_backlog", "auto") == NG_OK && c.listen_backlog == 0);
    CHECK(ng_config_set(&c, "listen_backlog", "8192") == NG_OK && c.listen_backlog == 8192);
    CHECK(ng_config_set(&c, "conn_outbound_max", "64K") == NG_OK && c.conn_outbound_max == 65536);
    CHECK(ng_config_set(&c, "conn_outbound_max", "63K") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "total_outbound_max", "2G") == NG_OK && c.total_outbound_max == ((size_t) 2 << 30));
    CHECK(ng_config_set(&c, "worker_queue_max", "1M") == NG_OK && c.worker_queue_max == ((size_t) 1 << 20));
    CHECK(ng_config_set(&c, "writer_queue_max", "16777216") == NG_OK && c.writer_queue_max == 16777216);
    CHECK(ng_config_set(&c, "writer_queue_max", "16777217") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "conn_pending_max", "1") == NG_OK && c.conn_pending_max == 1);
    CHECK(ng_config_set(&c, "no_such_key", "1") == NG_E_UNKNOWN);
}

/* XΞS t91u: wot = on and no acquire line -> acquire 1; an explicit line wins; wot off leaves it */
static int temp_config(char path[1024]) {
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = "/tmp";
    if (snprintf(path, 1024, "%s/ng_cfg_XXXXXX", dir) >= 1024) return -1;
    return mkstemp(path);
}

static bool acq_load(const char *text, bool missing, int *acquire) {
    char path[1024];
    int fd = temp_config(path);
    if (fd < 0) return false;
    FILE *f = fdopen(fd, "w");
    if (!f) return false;
    fputs(text, f); fclose(f);
    if (missing) remove(path);
    ng_config_t c; ng_config_error_t e;
    ng_config_defaults(&c);
    bool ok = ng_config_load(&c, path, !missing, &e) == NG_OK;
    *acquire = c.acquire.enabled;
    if (!missing) remove(path);
    return ok;
}

static void test_wot_acquire(void) {
    int a = -1;
    CHECK(acq_load("", false, &a) && a == 1);                              /* wot on (default), acquire unset */
    CHECK(acq_load("", true, &a) && a == 1);                               /* no config file at all */
    CHECK(acq_load("wot = on\n", false, &a) && a == 1);
    CHECK(acq_load("acquire = 0\n", false, &a) && a == 0);                 /* explicit 0 wins */
    CHECK(acq_load("acquire = 1\n", false, &a) && a == 1);
    CHECK(acq_load("acquire = 0\nwot = on\n", false, &a) && a == 0);      /* order does not matter */
    CHECK(acq_load("wot = off\n", false, &a) && a == 0);                   /* wot off: the default is unchanged */
    CHECK(acq_load("wot = off\nacquire = 1\n", false, &a) && a == 1);
    ng_config_t cur, next;                                                /* wot is startup-only: a reload keeps its acquire default */
    ng_config_defaults(&cur); cur.wot.enabled = 1; cur.acquire.enabled = 1;
    ng_config_defaults(&next); next.wot.enabled = 0;
    ng_config_keep_startup(&next, &cur);
    CHECK(next.wot.enabled == 1 && next.acquire.enabled == 1);
}

static void test_load(void) {
    char path[1024];
    int fd = temp_config(path); CHECK(fd >= 0);
    FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
    CHECK(f); if (!f) return;
    fputs("# comment\n\ndb_sync = normal\nworkers = 3 # trailing\nconn_pending_max = nope\nio_threads = 2\n", f);
    fclose(f);
    ng_config_t c; ng_config_error_t e;
    ng_config_defaults(&c);
    CHECK(ng_config_load(&c, path, true, &e) == NG_E_RANGE);
    CHECK(e.line == 5 && !strcmp(e.key, "conn_pending_max") && e.status == NG_E_RANGE);
    CHECK(c.db_sync == NG_DB_SYNC_NORMAL && c.workers == 3 && c.io_threads == 0);   /* stopped at line 5 */
    f = fopen(path, "w"); CHECK(f); if (!f) return;
    fputs("db_sync = normal\nio_threads=auto\n", f); fclose(f);
    ng_config_defaults(&c);
    CHECK(ng_config_load(&c, path, true, &e) == NG_OK && e.line == 0 && c.db_sync == NG_DB_SYNC_NORMAL);
    f = fopen(path, "w"); CHECK(f); if (!f) return;
    for (int i = 0; i < 600; i++) fputc('x', f);
    fputs("\n", f); fclose(f);
    CHECK(ng_config_load(&c, path, true, &e) == NG_E_INVALID && e.line == 1);   /* malformed line */
    remove(path);
    ng_config_defaults(&c);
    CHECK(ng_config_load(&c, path, false, &e) == NG_OK);       /* missing, optional */
    CHECK(ng_config_load(&c, path, true, &e) == NG_E_IO && e.line == 0);
}

static void test_limits_and_info(void) {
    ng_config_t c, d; ng_config_defaults(&c);
    CHECK(c.limits.max_event_tags == 5000 && c.limits.max_subscriptions == 200 && !strcmp(c.info.name, "Zion Relay") &&
          !strcmp(c.info.description, "A Nostr DSHT Relay.") && !strcmp(c.info.version, "0.01") &&
          !strcmp(c.info.software, "https://github.com/Named666/zionrelay"));
    CHECK(ng_config_set(&c, "max_event_size", "256K") == NG_OK && c.limits.max_event_size == 256 << 10);
    CHECK(ng_config_set(&c, "max_filters", "65") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "max_event_tags", "0") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "relay_name", "My relay") == NG_OK && !strcmp(c.info.name, "My relay"));
    char longv[300]; memset(longv, 'a', sizeof longv - 1); longv[sizeof longv - 1] = 0;
    d = c; CHECK(ng_config_set(&c, "relay_contact", longv) == NG_E_RANGE && !memcmp(&c, &d, sizeof c));
    CHECK(ng_config_set(&c, "relay_pubkey", "abc") == NG_E_INVALID);
    CHECK(ng_config_set(&c, "relay_pubkey", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF") == NG_E_INVALID);
    CHECK(ng_config_set(&c, "relay_pubkey", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == NG_OK && c.info.pubkey[63] == 'f');
    CHECK(ng_config_set(&c, "relay_pubkey", "") == NG_OK && !c.info.pubkey[0]);
    CHECK(ng_config_set(&c, "created_at_upper_limit", "0") == NG_OK && c.info.created_at_upper_limit == 0);
    CHECK(c.limits.search == 1 && ng_config_set(&c, "search", "0") == NG_OK && c.limits.search == 0);
    CHECK(ng_config_set(&c, "search", "2") == NG_E_RANGE);
    /* publish clamps: default_limit <= max_limit, max_event_size <= max_message_length */
    d = c; d.limits.max_limit = 100; d.limits.default_limit = 200;
    d.limits.max_message_length = 4096; d.limits.max_event_size = 8192;
    CHECK(ng_config_publish(&d) && ng_lim()->default_limit == 100 && ng_lim()->max_limit == 100);
    CHECK(ng_lim()->max_event_size == 4096 && d.limits.default_limit == 200);  /* caller's copy untouched */
    /* reload keeps the startup-only keys and reports them */
    ng_config_t n = d; n.workers = d.workers + 1; n.limits.max_limit = 50; n.info.min_pow_difficulty = 9;
    CHECK(ng_config_keep_startup(&n, ng_cfg()) && n.workers == d.workers && n.limits.max_limit == 50);
    n = d; n.limits.max_limit = 50; CHECK(!ng_config_keep_startup(&n, ng_cfg()));
    ng_config_defaults(&d); CHECK(ng_config_publish(&d) && ng_lim()->max_limit == d.limits.max_limit);
}

static void test_acquire(void) {
    ng_config_t c; ng_config_defaults(&c);
    int n = -1; char u[64];
    CHECK(c.acquire.enabled == 0 && c.acquire.repair_secs == 0);
    /* The omitted acquire_filter default must pass acq_prepare's check: one
     * complete JSON object with no trailing bytes. */
    size_t fl = strlen(c.acquire.filter);
    CHECK(fl >= 2 && c.acquire.filter[0] == '{' && c.acquire.filter[fl - 1] == '}' &&
          jl_value_len(c.acquire.filter, fl) == fl);
    CHECK(strstr(c.acquire.filter, "\"kinds\":[") && strstr(c.acquire.filter, "38383"));
    /* Publishing must not truncate or detach the default filter. */
    CHECK(ng_config_publish(&c));
    const char *published = ng_cfg()->acquire.filter;
    size_t pl = published ? strlen(published) : 0;
    CHECK(pl >= 2 && published[0] == '{' && published[pl - 1] == '}' &&
          jl_value_len(published, pl) == pl);
    CHECK(!strcmp(c.acquire.relays, NG_DEFAULT_ACQUIRE_RELAYS));
    CHECK(ng_acquire_check(&c.acquire, &n) == NG_OK && n == NG_DEFAULT_ACQUIRE_RELAY_COUNT);
    CHECK(ng_config_set(&c, "acquire", "1") == NG_OK && ng_acquire_check(&c.acquire, &n) == NG_OK && n == NG_DEFAULT_ACQUIRE_RELAY_COUNT);
    CHECK(ng_config_set(&c, "acquire_relays", " ws://a:7000 ,wss://b.example/x ") == NG_OK);
    CHECK(ng_acquire_check(&c.acquire, &n) == NG_OK && n == 2);
    CHECK(ng_acquire_relay(&c.acquire, 0, u, sizeof u) && !strcmp(u, "ws://a:7000"));
    CHECK(ng_acquire_relay(&c.acquire, 1, u, sizeof u) && !strcmp(u, "wss://b.example/x"));
    CHECK(!ng_acquire_relay(&c.acquire, 2, u, sizeof u));
    CHECK(!ng_acquire_relay(&c.acquire, 0, u, 5));                         /* does not fit */
    CHECK(ng_config_set(&c, "acquire_max_connections", "1") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_RANGE);
    CHECK(ng_config_set(&c, "acquire_max_connections", "65") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "acquire_max_connections", "8") == NG_OK);
    CHECK(ng_config_set(&c, "acquire_relays", "ws://a,,ws://b") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    CHECK(ng_config_set(&c, "acquire_relays", "ws://a,") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    CHECK(ng_config_set(&c, "acquire_relays", "ws://") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    CHECK(ng_config_set(&c, "acquire_relays", "https://a") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    CHECK(ng_config_set(&c, "acquire_relays", "ws://a b") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID); /* second token has no scheme */
    CHECK(ng_config_set(&c, "acquire_relays", "ws://a ws://b") == NG_OK && ng_acquire_check(&c.acquire, &n) == NG_OK && n == 2);
    CHECK(ng_acquire_relay(&c.acquire, 0, u, sizeof u) && !strcmp(u, "ws://a"));
    CHECK(ng_acquire_relay(&c.acquire, 1, u, sizeof u) && !strcmp(u, "ws://b"));
    CHECK(ng_config_set(&c, "acquire_relays", "ws://a") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_OK);
    CHECK(ng_config_set(&c, "acquire_reconnect_min_ms", "9000") == NG_OK &&
          ng_config_set(&c, "acquire_reconnect_max_ms", "8000") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_RANGE);
    CHECK(ng_config_set(&c, "acquire", "0") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_OK);  /* off: budgets unchecked */
    CHECK(ng_config_set(&c, "acquire", "2") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "acquire_max_bytes_per_sec", "0") == NG_OK && c.acquire.max_bytes_per_sec == 0);
    CHECK(ng_config_set(&c, "acquire_queue_max", "0") == NG_E_RANGE);
    /* acquire_relay appends one URL per line: lists longer than one config line */
    {
        char raw[256], url[80];
        CHECK(ng_config_set(&c, "acquire_relays", "") == NG_OK);
        CHECK(ng_config_set(&c, "acquire_relay", "ws://[::1]:7000") == NG_OK);
        for (int i = 1; i < NG_ACQ_MAX_RELAYS; i++) {
            snprintf(url, sizeof url, "ws://relay-%02d.some-long-domain-name.example:7447/n", i);
            CHECK(ng_config_set(&c, "acquire_relay", url) == NG_OK);
        }
        CHECK(strlen(c.acquire.relays) > 480);
        CHECK(ng_acquire_relay(&c.acquire, 0, raw, sizeof raw) && !strcmp(raw, "ws://[::1]:7000"));
        CHECK(ng_acquire_relay(&c.acquire, NG_ACQ_MAX_RELAYS - 1, raw, sizeof raw) && strstr(raw, "relay-63"));
        CHECK(ng_config_set(&c, "acquire_reconnect_max_ms", "10000") == NG_OK);
        CHECK(ng_config_set(&c, "acquire_max_connections", "64") == NG_OK && ng_config_set(&c, "acquire", "1") == NG_OK);
        int nrel = 0;
        CHECK(ng_acquire_check(&c.acquire, &nrel) == NG_OK && nrel == NG_ACQ_MAX_RELAYS);
        CHECK(ng_config_set(&c, "acquire_relay", "") == NG_E_INVALID);
        CHECK(ng_config_set(&c, "acquire_relay", "ws://a,ws://b") == NG_E_INVALID);
        CHECK(ng_config_set(&c, "acquire_relay", "ws://a b") == NG_E_INVALID);
        CHECK(ng_config_set(&c, "acquire_relays", "ws://x") == NG_OK && !strcmp(c.acquire.relays, "ws://x"));  /* replaces */
        CHECK(ng_config_set(&c, "acquire", "0") == NG_OK);
    }
    /* acquire_interest: repeatable 64-hex pubkeys, checked by ng_acquire_check */
    CHECK(ng_config_set(&c, "acquire_interest", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == NG_OK);
    CHECK(ng_acquire_check(&c.acquire, NULL) == NG_OK);
    CHECK(ng_config_set(&c, "acquire_interest", "XYZ") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    CHECK(ng_config_set(&c, "acquire_firehose", "2") == NG_E_RANGE);
    CHECK(c.info.allow_kind4 == 0 && ng_config_set(&c, "allow_kind4", "1") == NG_OK && c.info.allow_kind4 == 1 && ng_config_set(&c, "allow_kind4", "2") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "acquire_authors_per_req", "0") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "acquire_authors_per_req", "2001") == NG_E_RANGE);
    {   /* no cap by default (XΞS t94u); 0 = none, a positive value is the optional cap */
        ng_config_t d; ng_config_defaults(&d);
        CHECK(d.acquire.interest_max == 0 && d.acquire.authors_per_req == 500 && d.acquire.max_subs_per_relay == 0 && d.acquire.history_secs == 7 * 86400);
        CHECK(ng_config_set(&d, "acquire_interest_max", "0") == NG_OK && d.acquire.interest_max == 0);
        CHECK(ng_config_set(&d, "acquire_interest_max", "250000") == NG_OK && d.acquire.interest_max == 250000);
        CHECK(ng_config_set(&d, "acquire_interest_max", "-1") == NG_E_RANGE);
        /* one history number (XΞS t95u); the two old names set it */
        CHECK(ng_config_set(&d, "acquire_history_secs", "0") == NG_OK && d.acquire.history_secs == 0);
        CHECK(ng_config_set(&d, "acquire_history_secs", "86400") == NG_OK && d.acquire.history_secs == 86400);
        CHECK(ng_config_set(&d, "acquire_targeted_lookback_secs", "3600") == NG_OK && d.acquire.history_secs == 3600);
        CHECK(ng_config_set(&d, "acquire_backfill_lookback_secs", "7200") == NG_OK && d.acquire.history_secs == 7200);
        CHECK(ng_config_set(&d, "acquire_history_secs", "-1") == NG_E_RANGE);
        CHECK(ng_config_set(&d, "acquire_targeted_poll_secs", "1") == NG_E_UNKNOWN);
        CHECK(ng_config_set(&d, "acquire_max_subs_per_relay", "0") == NG_OK && ng_config_set(&d, "acquire_max_subs_per_relay", "-1") == NG_E_RANGE);
    }
    CHECK(ng_config_set(&c, "projections", "1") == NG_OK && c.projections == 1);
}

static void test_acquire_relays(void) {
    ng_config_t c; ng_config_defaults(&c);
    int n = -1; char u[64];
    static const char *expect[] = {
        "wss://offchain.pub",
        "wss://nostr.bitcoiner.social",
        "wss://relay.ditto.pub",
        "wss://nostr.data.haus",
        "wss://freelay.sovbit.host",
        "wss://relay.angor.io",
        "wss://relay.nos.social",
    };
    CHECK(sizeof expect / sizeof expect[0] == NG_DEFAULT_ACQUIRE_RELAY_COUNT);
    CHECK(!strcmp(c.acquire.relays, NG_DEFAULT_ACQUIRE_RELAYS));
    CHECK(c.acquire.enabled == 0 && c.acquire.repair_secs == 0);
    CHECK(ng_acquire_check(&c.acquire, &n) == NG_OK && n == NG_DEFAULT_ACQUIRE_RELAY_COUNT);
    for (int i = 0; i < NG_DEFAULT_ACQUIRE_RELAY_COUNT; i++)
        CHECK(ng_acquire_relay(&c.acquire, i, u, sizeof u) && !strcmp(u, expect[i]));
    CHECK(!ng_acquire_relay(&c.acquire, NG_DEFAULT_ACQUIRE_RELAY_COUNT, u, sizeof u));
    CHECK(ng_config_set(&c, "acquire_relay", "ws://one.example") == NG_OK &&
          ng_acquire_check(&c.acquire, &n) == NG_OK && n == 1);
    ng_config_defaults(&c);

    /* comma or whitespace separators, spaces around commas trimmed */
    CHECK(ng_config_set(&c, "acquire_relays", "wss://a.example wss://b.example") == NG_OK);
    CHECK(ng_acquire_check(&c.acquire, &n) == NG_OK && n == 2);
    CHECK(ng_acquire_relay(&c.acquire, 0, u, sizeof u) && !strcmp(u, "wss://a.example"));
    CHECK(ng_acquire_relay(&c.acquire, 1, u, sizeof u) && !strcmp(u, "wss://b.example"));
    CHECK(ng_config_set(&c, "acquire_relays", "wss://a.example, wss://b.example ,wss://c.example") == NG_OK);
    CHECK(ng_acquire_check(&c.acquire, &n) == NG_OK && n == 3);
    CHECK(ng_acquire_relay(&c.acquire, 2, u, sizeof u) && !strcmp(u, "wss://c.example"));

    /* acquire_relays replaces its default. */
    CHECK(ng_config_set(&c, "acquire_relays", "ws://127.0.0.1:1") == NG_OK);
    CHECK(ng_acquire_check(&c.acquire, &n) == NG_OK && n == 1);
    CHECK(ng_acquire_relay(&c.acquire, 0, u, sizeof u) && !strcmp(u, "ws://127.0.0.1:1"));
    CHECK(!ng_acquire_relay(&c.acquire, 1, u, sizeof u));

    /* acquire = 1 with the default list is valid; an empty list is not. */
    ng_config_defaults(&c);
    CHECK(ng_config_set(&c, "acquire", "1") == NG_OK && ng_acquire_check(&c.acquire, &n) == NG_OK && n == NG_DEFAULT_ACQUIRE_RELAY_COUNT);
    CHECK(ng_config_set(&c, "acquire_relays", "") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);

    /* empty tokens, bad scheme, over-long URL, more than NG_ACQ_MAX_RELAYS */
    CHECK(ng_config_set(&c, "acquire_relays", "wss://a.example,,wss://b.example") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    CHECK(ng_config_set(&c, "acquire_relays", "wss://a.example,") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    CHECK(ng_config_set(&c, "acquire_relays", "https://a.example") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    CHECK(ng_config_set(&c, "acquire_relays", "wss://") == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
    {
        char longu[NG_ACQ_MAX_URL + 16];
        memset(longu, 'x', sizeof longu);
        memcpy(longu, "wss://", 6);
        longu[NG_ACQ_MAX_URL + 1] = 0;          /* 256-byte URL */
        CHECK(ng_config_set(&c, "acquire_relays", longu) == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_INVALID);
        longu[NG_ACQ_MAX_URL] = 0;              /* 255-byte URL, host present */
        CHECK(ng_config_set(&c, "acquire_relays", longu) == NG_OK && ng_acquire_check(&c.acquire, &n) == NG_OK && n == 1);
    }
    {
        char many[NG_ACQ_MAX_RELAYS * 16], *w = many;
        for (int i = 0; i <= NG_ACQ_MAX_RELAYS; i++) {
            if (i) *w++ = ' ';
            w += snprintf(w, 12, "ws://r%d", i);
        }
        *w = 0;
        CHECK(ng_config_set(&c, "acquire", "0") == NG_OK);
        CHECK(ng_config_set(&c, "acquire_relays", many) == NG_OK && ng_acquire_check(&c.acquire, NULL) == NG_E_RANGE); /* cap even when off */
    }
    CHECK(ng_config_set(&c, "bootstrap_relays", "ws://x") == NG_E_UNKNOWN);
}

static void test_duration_and_verified(void) {
    size_t x = 7;
    CHECK(ng_parse_duration("90", 0, 1000, &x) && x == 90);
    CHECK(ng_parse_duration("90s", 0, 1000, &x) && x == 90);
    CHECK(ng_parse_duration("1 week", 0, 10000000, &x) && x == 604800);
    CHECK(ng_parse_duration("24 hours", 0, 10000000, &x) && x == 86400);
    CHECK(ng_parse_duration("1h 30m", 0, 10000000, &x) && x == 5400);
    CHECK(ng_parse_duration("2 Days", 0, 10000000, &x) && x == 172800);
    CHECK(ng_parse_duration("10min", 0, 10000000, &x) && x == 600);
    x = 7;
    CHECK(!ng_parse_duration("", 0, 1000, &x) && x == 7);
    CHECK(!ng_parse_duration("week", 0, 1000, &x));
    CHECK(!ng_parse_duration("1 fortnight", 0, 10000000, &x));
    CHECK(!ng_parse_duration("1 hour 5", 0, 10000000, &x));        /* a bare number only stands alone */
    CHECK(!ng_parse_duration("1.5 hours", 0, 10000000, &x));
    CHECK(!ng_parse_duration("-5", 0, 1000, &x));
    CHECK(!ng_parse_duration("2000", 0, 1000, &x));                 /* above hi */
    CHECK(!ng_parse_duration("0", 1, 1000, &x));                    /* below lo */
    CHECK(!ng_parse_duration("99999999999999999999 s", 0, (size_t) -1, &x));
    CHECK(!ng_parse_duration(NULL, 0, 10, &x));

    ng_config_t c;
    ng_config_defaults(&c);
    CHECK(c.verified.mode == NG_VERIFIED_OFF && c.verified.verify_expiration == 7 * 86400 &&
          c.verified.verify_update_frequency == 86400 && c.verified.max_consecutive_failures == 20);
    CHECK(ng_config_set(&c, "verified_users_mode", "enabled") == NG_OK && c.verified.mode == NG_VERIFIED_ENABLED);
    CHECK(ng_config_set(&c, "verified_users_mode", "passive") == NG_OK && c.verified.mode == NG_VERIFIED_PASSIVE);
    CHECK(ng_config_set(&c, "verified_users_mode", "on") == NG_E_INVALID && c.verified.mode == NG_VERIFIED_PASSIVE);
    /* web of trust (docs/WOT.md, XΞS t82u): on by default, depth 2, 3 vouches; owner = relay_pubkey */
    {
        ng_config_t d;
        ng_config_defaults(&d);
        CHECK(d.wot.enabled == 1 && d.wot.depth == 3 && d.wot.vouches == 2 && d.wot.refresh_interval == 3600);
        CHECK(!strcmp(d.policy.ban_file, "bans.txt"));
        CHECK(ng_config_set(&d, "wot", "off") == NG_OK && d.wot.enabled == 0);
        CHECK(ng_config_set(&d, "wot", "maybe") == NG_E_INVALID && d.wot.enabled == 0);
        CHECK(ng_config_set(&d, "wot", "on") == NG_OK && d.wot.enabled == 1);
        CHECK(ng_config_set(&d, "wot_depth", "0") == NG_OK && d.wot.depth == 0);
        CHECK(ng_config_set(&d, "wot_depth", "6") == NG_OK && d.wot.depth == 6);
        CHECK(ng_config_set(&d, "wot_depth", "1000") == NG_OK && d.wot.depth == 1000);   /* XΞS t98u: up to 1000, not refused */
        CHECK(ng_config_set(&d, "wot_depth", "1001") == NG_E_RANGE);
        CHECK(ng_config_set(&d, "wot_depth", "0") == NG_OK && d.wot.depth == 0);
        CHECK(ng_config_set(&d, "wot_vouches", "0") == NG_OK && d.wot.vouches == 0);
        CHECK(ng_config_set(&d, "wot_minimum_followers", "5") == NG_OK && d.wot.vouches == 5);
        CHECK(ng_config_set(&d, "wot_refresh_interval", "24h") == NG_OK && d.wot.refresh_interval == 86400);
        CHECK(ng_config_set(&d, "owner", "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6") == NG_OK &&
              !strcmp(d.info.pubkey, "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"));
        CHECK(ng_config_set(&d, "relay_pubkey", "npub1notakey") == NG_E_INVALID);
        CHECK(ng_config_set(&d, "wot_roots", "x") == NG_E_UNKNOWN);
    }
    CHECK(ng_config_set(&c, "verified_users_verify_expiration", "2 days") == NG_OK && c.verified.verify_expiration == 172800);
    CHECK(ng_config_set(&c, "verified_users_verify_update_frequency", "30 minutes") == NG_OK && c.verified.verify_update_frequency == 1800);
    CHECK(ng_config_set(&c, "verified_users_verify_update_frequency", "soon") == NG_E_RANGE && c.verified.verify_update_frequency == 1800);
    CHECK(ng_config_set(&c, "verified_users_max_consecutive_failures", "3") == NG_OK && c.verified.max_consecutive_failures == 3);
    CHECK(ng_config_set(&c, "verified_users_domain_whitelist", "a.com, b.com") == NG_OK && !strcmp(c.verified.domain_whitelist, "a.com, b.com"));
    CHECK(ng_config_set(&c, "verified_users_domain_blacklist", "bad.com") == NG_OK && !strcmp(c.verified.domain_blacklist, "bad.com"));
    ng_config_t next;
    ng_config_defaults(&next);
    CHECK(ng_config_keep_startup(&next, &c) && next.verified.mode == NG_VERIFIED_PASSIVE);   /* startup-only: a reload keeps it */
}

static void test_relay_self_npub(void) {
    /* Published NIP-19 npub test vector. */
    const char hex[] = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
    const char npub[] = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
    const char uppercase[] = "NPUB10ELFCS4FR0L0R8AF98JLMGDH9C8TCXJVZ9QKW038JS35MP4DMA8QZVJPTG";
    ng_config_t c;
    ng_config_defaults(&c);
    char encoded[64];
    CHECK(ng_config_encode_npub(hex, encoded) && !strcmp(encoded, npub));
    CHECK(ng_config_set(&c, "relay_self", npub) == NG_OK && !strcmp(c.info.self, hex));
    CHECK(ng_config_set(&c, "relay_self", uppercase) == NG_OK && !strcmp(c.info.self, hex));
    strcpy(encoded, uppercase);
    encoded[62] = 'g';
    CHECK(ng_config_set(&c, "relay_self", encoded) == NG_E_INVALID);
    strcpy(encoded, npub);
    encoded[62] = 'q';
    CHECK(ng_config_set(&c, "relay_self", encoded) == NG_E_INVALID);
}

static void test_dsht_replicas(void) {
    ng_config_t c;
    ng_config_defaults(&c);
    CHECK(!ng_dsht_enabled(&c.acquire.dsht));
    CHECK(ng_config_set(&c, "dsht_replicas", "0") == NG_OK);
    CHECK(ng_dsht_enabled(&c.acquire.dsht) && c.acquire.dsht.replicas == 0);
    CHECK(ng_config_set(&c, "dsht_replicas", "6") == NG_OK && c.acquire.dsht.replicas == 6);
    CHECK(ng_config_set(&c, "dsht_replicas", "17") == NG_E_RANGE);
    CHECK(ng_config_set(&c, "dsht_replicas", "-1") == NG_E_RANGE);
}

int main(void) {
    test_parse_line();
    test_parse_size();
    test_acquire();
    test_acquire_relays();
    test_wot_acquire();
    test_keys();
    test_load();
    test_limits_and_info();
    test_duration_and_verified();
    test_mirror();
    test_relay_self_npub();
    test_dsht_replicas();
    if (fails) { fprintf(stderr, "%d failure(s)\n", fails); return 1; }
    printf("test_config_parse: all passed\n");
    return 0;
}
