/* ng_config - the runtime configuration contract (zionrelay.conf).
 *
 * File format: one "key = value" per line; '#' starts a comment; blank
 * lines are ignored; surrounding whitespace is trimmed. Every key, its
 * range and its default is in the table in ng_config.c and documented in
 * zionrelay.conf. Unknown keys and invalid values are errors (the relay
 * refuses to start). Byte values accept K/M/G (binary) suffixes; thread
 * and backlog values also accept "auto" (stored as 0).
 *
 * Layering: ng_config_parse_line, ng_config_set and ng_parse_size are pure
 * (no I/O, no globals, thread-safe on distinct objects). ng_config_load is
 * the only function that touches the filesystem.
 *
 * Environment overrides (benchmark knobs such as NG_IO_THREADS) are applied
 * by the consumer (backend_ngws.c), not here.
 */
#ifndef NG_CONFIG_H_
#define NG_CONFIG_H_

#include <stdbool.h>
#include <stddef.h>
#include "ng_status.h"

#define NG_CONFIG_MAX_LINE ((size_t) 1 << 20)
#define NG_ACQUIRE_FILTER_MAX ((size_t) 1 << 20)
#include "platform/ng_atomic.h"

#define NG_MAX_IO_LOOPS 64      /* io_threads upper bound */
#define NG_MAX_WORKERS  64      /* workers upper bound (== RELAY_MAX_SHARDS) */
#define NG_MAX_QUERY_THREADS 256 /* query_threads upper bound */

#define NG_MAX_FILTERS  64      /* max_filters upper bound (stack-sized index) */

typedef enum { NG_DB_SYNC_FULL = 0, NG_DB_SYNC_NORMAL = 1 } ng_db_sync_t;

/* Protocol limits (also published in the NIP-11 limitation object). */
typedef struct {
    size_t max_message_length;  /* max_message_length: bytes of one client message */
    size_t max_event_size;      /* max_event_size: bytes of the serialized event JSON */
    size_t max_content_length;  /* max_content_length: Unicode characters of "content" (NIP-11) */
    int max_event_tags;         /* max_event_tags: tags per event */
    int max_subscriptions;      /* max_subscriptions: open REQs per connection */
    int max_filters;            /* max_filters: filters per REQ/COUNT */
    int max_subid_length;       /* max_subid_length: subscription id bytes */
    int max_limit;              /* max_limit: cap on a filter's "limit" */
    int default_limit;          /* default_limit: stored events when no "limit" */
    int max_filter_items;       /* max_filter_items: ids/authors/kinds/#tag values per filter */
    int max_req_authors;        /* max_req_authors: authors summed over a REQ's filters */
    int search;                 /* search: 1 = NIP-50 full-text index on (default), 0 = off */
    char tag_index_letters[64]; /* tag_index_letters: tag names the tag table indexes */
    int tag_index_max_per_event;/* tag_index_max_per_event: indexed tags per event */
    char tag_index[16];         /* tag_index: "memory" (default) or "sqlite" */
    int tag_index_memory_mb;    /* tag_index_memory_mb: memory index cap, 0 = none */
    int tag_index_snapshot_secs;/* tag_index_snapshot_secs: memory index snapshot interval, 0 = shutdown only */
    int query_cache_mb;         /* query_cache_mb: response cache (anonymous REQ/COUNT replies), 0 = off */
    int query_cache_ttl;        /* query_cache_ttl: seconds an unchanged reply may be reused */
    int sync_enabled;           /* sync_enabled: 1 = NIP-77 negentropy sync offered (default 0) */
    int sync_max_sessions;      /* sync_max_sessions: concurrent NIP-77 sessions, relay-wide */
    int sync_max_items;         /* sync_max_items: events one NIP-77 session may reconcile */
    int sync_idle_secs;         /* sync_idle_secs: an idle session may be reclaimed after this */
    int sync_frame_limit;       /* sync_frame_limit: bytes of one NEG-MSG reply (0 = unlimited) */
} ng_limits_t;

/* Relay identity and policy (NIP-11 document, NIP-42 relay tag, NIP-62).
 * Strings are "" when unset; lists are comma-separated. */
typedef struct {
    char relay_url[256];        /* relay_url: public ws(s):// URL of this relay */
    char name[128];             /* relay_name */
    char description[2048];     /* relay_description */
    char pubkey[65];            /* relay_pubkey: operator's pubkey (hex) */
    char self[65];              /* relay_self: the relay's own pubkey (hex) */
    char secret_key_file[256];  /* relay_secret_key_file: hex secret of "self" */
    char contact[256];          /* relay_contact */
    char icon[512];             /* relay_icon */
    char banner[512];           /* relay_banner */
    char software[256];         /* relay_software */
    char version[64];           /* relay_version */
    char terms_of_service[512]; /* terms_of_service */
    char privacy_policy[512];   /* privacy_policy */
    char posting_policy[512];   /* posting_policy */
    char payments_url[512];     /* payments_url */
    char relay_countries[256];  /* relay_countries: e.g. "US,CA" */
    char language_tags[256];    /* language_tags: e.g. "en,es" */
    char tags[256];             /* relay_tags: e.g. "sfw-only" */
    int min_pow_difficulty;     /* min_pow_difficulty: NIP-13 bits, 0 = off */
    int created_at_lower_limit; /* created_at_lower_limit: max age (s), 0 = off */
    int created_at_upper_limit; /* created_at_upper_limit: max future (s), 0 = off */
    int group_max_age;          /* group_max_age: NIP-29 late publication cutoff (s), 0 = off */
    int nip42;                  /* nip42: 1 = NIP-42 AUTH, challenge when needed (default; strfry/khatru); 2 = also on connect (nostr-rs-relay/HAVEN); 0 = off */
    int allow_kind4;            /* allow_kind4: 1 = accept NIP-04 kind 4 DMs (deprecated; default 0: refused, use NIP-17) */
    int nip43;                  /* nip43: 1 = relay membership (NIP-43), needs relay_secret_key_file */
    int members_only;           /* members_only: 1 = only NIP-43 members may publish */
    char invite_codes[512];     /* invite_codes: claims accepted by kind 28934, comma-separated */
    int nip86;                  /* nip86: 1 = auto (default), 0 = off. auto enables the
                                 * HTTP API when an admin (nip86_admins, else relay_pubkey)
                                 * and a URL (nip86_url, else relay_url) both resolve.
                                 * off disables the API even then. Durable mgmt state is
                                 * still enforced when the API is off or unavailable. */
    char nip86_admins[1024];    /* nip86_admins: hex pubkeys allowed to use the NIP-86 API,
                                 * comma/space separated; "" = relay_pubkey */
    char nip86_url[256];        /* nip86_url: the public URL NIP-98 "u" tags must name
                                 * (https:// behind a TLS proxy); "" = relay_url */
} ng_relay_info_t;

/* Rate limits (0 = off) and ban lists; see ratelimit.h. */
typedef struct {
    int event_ip_per_min;       /* rate_events_per_min_ip */
    int event_ip_burst;         /* rate_events_burst_ip */
    int event_pubkey_per_min;   /* rate_events_per_min_pubkey */
    int event_pubkey_burst;     /* rate_events_burst_pubkey */
    int req_ip_per_min;         /* rate_reqs_per_min_ip: REQ + COUNT */
    int req_ip_burst;           /* rate_reqs_burst_ip */
    char banned_pubkeys[480];   /* banned_pubkeys: hex, comma separated */
    char banned_ips[480];       /* banned_ips: comma separated */
    char ban_file[256];         /* ban_file: one npub/hex per line (or "pubkey <hex>" / "ip <addr>"), # comments; default bans.txt, missing = empty; NIP-86 edits it */
    char plain_allow_from[480]; /* plain ws:// / http:// is accepted from loopback and these addresses / CIDRs only (default: loopback only) */
    char trusted_proxies[480];  /* trusted_proxies: addresses / CIDRs whose X-Forwarded-For is believed */
} ng_policy_t;

/* Upstream acquisition (docs/ARCHITECTURE.md 9): the relay also fetches
 * events from a small operator-configured relay set and admits them through
 * the normal pipeline. Off by default; with acquire = 0 nothing below is used
 * and the relay behaves exactly as without these keys. */
#define NG_ACQ_MAX_RELAYS 64    /* acquire_max_connections / list cap */
#define NG_ACQ_MAX_URL 255      /* one ws(s):// entry in a relay list */
/* Default acquisition relays: NIP-77-compatible relays verified in
 * docs/NIP77-LIVE.md (read-only). No connection is opened unless acquire = 1. */
#define NG_DEFAULT_ACQUIRE_RELAYS \
    "wss://offchain.pub,wss://nostr.bitcoiner.social,wss://relay.ditto.pub," \
    "wss://nostr.data.haus,wss://freelay.sovbit.host,wss://relay.angor.io," \
    "wss://relay.nos.social"
#define NG_DEFAULT_ACQUIRE_RELAY_COUNT 7
#define NG_DSHT_PEERS 16
typedef struct {
    char key[65], url[256];
    bool local_only;             /* a local range, never a delivery destination */
} ng_dsht_peer_t;
typedef struct {
    int replicas, count;         /* -1 is unset; replicas are additional clockwise holders */
    int local_replicas, startup_timeout;
    ng_dsht_peer_t peers[NG_DSHT_PEERS];
} ng_dsht_t;

static inline bool ng_dsht_enabled(const ng_dsht_t *dsht) {
    return dsht->count || dsht->replicas >= 0;
}
typedef struct {
    ng_dsht_t dsht;              /* admitted storage peers, independent of public acquisition */
    int enabled;                /* acquire: 0 = off (default), 1 = on; wot = on and no explicit acquire line: 1 (XΞS t91u) */
    bool enabled_set;           /* an acquire line was read: it wins over the wot default */
    char relays[NG_ACQ_MAX_RELAYS * 64]; /* acquire_relays (replace) / acquire_relay (append one): comma- or space-separated URLs */
    const char *filter;         /* acquire_filter: dynamically sized NIP-01 JSON */
    bool filter_owned;          /* true for config-local allocation; snapshots clone it */
    int max_connections;        /* acquire_max_connections: upstream sockets (and relays) */
    int max_subs_per_relay;     /* acquire_max_subs_per_relay: optional cap on open REQs per relay (0 = none: the upstream's NIP-11 max_subscriptions, strfry's 200 when it states none) */
    int queue_max;              /* acquire_queue_max: remote events waiting for the writer */
    size_t max_bytes_per_sec;   /* acquire_max_bytes_per_sec: inbound per relay, 0 = unlimited */
    int backfill_limit;         /* acquire_backfill_limit: "limit" of one backfill page */
    int backfill_jobs;          /* acquire_backfill_jobs: concurrent backfill jobs per relay */
    int history_secs;           /* acquire_history_secs: how far back acquisition reaches (XΞS t95u); 0 = all time */
    int reconnect_min_ms;       /* acquire_reconnect_min_ms: first reconnect delay */
    int reconnect_max_ms;       /* acquire_reconnect_max_ms: backoff cap */
    int cursor_overlap_secs;    /* acquire_cursor_overlap_secs: resume from each upstream's cursor minus overlap */
    /* targeted subscriptions (Phase C): authors of interest = these roots
     * and whom they follow, asked of the relays their relay evidence names */
    char interest[NG_ACQ_MAX_RELAYS * 65]; /* acquire_interest (repeatable): hex pubkeys, comma-separated */
    int interest_max;           /* acquire_interest_max: cap on the authors of interest (0 = none, the default: all of them) */
    int interest_refresh_secs;  /* acquire_interest_refresh_secs: recompute the per-relay author lists */
    int authors_per_req;        /* acquire_authors_per_req: authors in one targeted REQ (also bounded by the upstream's max_message_length) */
    int nip11;                  /* acquire_nip11: 1 (default) = read an upstream's NIP-11 limits (one extra GET per connect, at most hourly) */
    char tls_ca_file[256];      /* acquire_tls_ca_file: PEM CA bundle for wss:// ("" = the system bundle) */
    int tls_insecure;           /* acquire_tls_insecure: 1 = do not verify upstream certificates (tests only) */
    int hinted_relays;          /* acquire_hinted_relays: extra wss:// upstreams discovered in NIP-65 lists (default 8, 0 = off) */
    int ring_replicas;          /* acquire_ring_replicas: relays of the ring asked for each author of interest
                                 * (its successor list, nearest latency ring first; default 3; 0 = off: every
                                 * configured upstream asks for the authors without NIP-65 relays), XΞS t98u */
    int hinted_private;         /* acquire_hinted_private: 1 = hinted relays may resolve to loopback / private addresses (tests, LANs) */
    int firehose;               /* acquire_firehose: the acquire_filter live + backfill streams (1) or only targeted (0, default) */
    int fetch_misses;           /* acquire_fetch_misses: ask the upstreams for ids / profiles a REQ missed locally (1, default) */
    int repair_secs;            /* acquire_repair_secs: NIP-77 repair of the acquire_filter window every N s per upstream (0 = off, default) */
    int repair_window_secs;     /* acquire_repair_window_secs: the window repaired (since = now - window) */
    int repair_max_items;       /* acquire_repair_max_items: local events one repair may reconcile */
} ng_acquire_t;

/* Cross-key check of the acquire block (pure): NG_OK when off, or when on
 * with 1..max_connections seed URLs, each ws:// or wss:// with a host,
 * at most NG_ACQ_MAX_URL bytes, and reconnect_min_ms <= reconnect_max_ms.
 * The seed is acquire_relays. More than NG_ACQ_MAX_RELAYS
 * entries is NG_E_RANGE even when off. *n_relays (may be NULL) gets the
 * effective seed count. */
ng_status_t ng_acquire_check(const ng_acquire_t *a, int *n_relays);

/* Copy the i-th configured acquire_relays URL (0-based, trimmed) into out. false when there is no
 * such entry or it does not fit. */
bool ng_acquire_relay(const ng_acquire_t *a, int i, char *out, size_t cap);

/* NIP-05 verified users (nip05.c), the keys and semantics of nostr-rs-relay's
 * [verified_users] table under a verified_users_ prefix. Off by default. */
enum { NG_VERIFIED_OFF = 0, NG_VERIFIED_PASSIVE = 1, NG_VERIFIED_ENABLED = 2 };
typedef struct {
    int mode;                   /* verified_users_mode: disabled (default) | passive (check, never block) | enabled (only verified authors publish) */
    char domain_whitelist[512]; /* verified_users_domain_whitelist: comma/space separated; when set only these domains verify */
    char domain_blacklist[512]; /* verified_users_domain_blacklist: these domains never verify (ignored when a whitelist is set) */
    int verify_expiration;      /* verified_users_verify_expiration: seconds a success stays valid, "1 week" (default) */
    int verify_update_frequency; /* verified_users_verify_update_frequency: seconds between checks of one author, "24 hours" (default) */
    int max_consecutive_failures; /* verified_users_max_consecutive_failures: failed checks in a row before the record is dropped (20) */
    char tls_ca_file[256];      /* verified_users_tls_ca_file: PEM CA bundle for the https lookups ("" = the system bundle) */
    char connect_to[128];       /* verified_users_connect_to: host:port every lookup connects to instead of the domain (tests, a local proxy) */
    int allow_private;          /* verified_users_allow_private: 1 = a domain may resolve to a loopback / private address (tests, LANs) */
} ng_verified_t;
#define NG_WOT_MAX_DEPTH 1000   /* wot_depth range 0..1000 (XΞS t98u) */
/* Web of trust (src/nips/wot.c, docs/WOT.md): who may publish, from the
 * owner's follow graph as stored here. On by default; it needs the owner
 * key (owner = relay_pubkey): without one the relay refuses to start. */
typedef struct {
    int enabled;                /* wot: on (default) | off */
    int depth;                  /* wot_depth: 0 owner + admins | N rings 0..N, up to NG_WOT_MAX_DEPTH (default 3; 6 generally covers the network, XΞS t98u) */
    int vouches;                /* wot_vouches: depth >= 2, followers needed one hop inward (default 2, 0 = none) */
    int refresh_interval;       /* wot_refresh_interval: seconds between full rebuilds and fetches of missing lists (1 hour) */
} ng_wot_t;
/* Mirroring (docs/ARCHITECTURE.md "Mirroring"): one upstream per `mirror`
 * line, "<ws(s)://url> [push|pull|both] [auth] [from=now|from=start]
 * [<filter JSON object>]" (the filter runs to the end of the line). push
 * (default): forward the stored events matching the filter, in commit
 * order, with a durable per-upstream cursor; pull: subscribe with the
 * filter like acquire; both: the two. auth: answer the upstream's NIP-42
 * challenge with the relay key (relay_secret_key_file). from=start: a new
 * push upstream also gets everything already stored (default: only what is
 * stored after it was first configured). */
#define NG_MIRROR_MAX 16
#define NG_MIRROR_LINE 512
typedef struct {
    char url[NG_ACQ_MAX_URL + 1];
    bool push, pull, auth, from_start;
    char filter[480];           /* the filter object, "" = every event */
} ng_mirror_t;
/* Parse one mirror entry (pure). NG_OK, NG_E_INVALID (syntax) or NG_E_RANGE
 * (a part too long). */
ng_status_t ng_mirror_parse(const char *line, ng_mirror_t *out);
/* The i-th entry of the mirror list (0-based); false past the end. */
bool ng_mirror_get(const char *list, int i, ng_mirror_t *out);
int ng_mirror_count(const char *list);

#define NG_SOFTWARE_URL "https://github.com/Named666/zionrelay"
#define NG_VERSION      "0.01"
/* NIP-11 name / description defaults (relay_name / relay_description). */
#define NG_DEFAULT_NAME        "Zion Relay"
#define NG_DEFAULT_DESCRIPTION "A Nostr DSHT Relay."

typedef struct {
    ng_db_sync_t db_sync;       /* db_sync: full (default) | normal */
    int db_max_mb;              /* db_max_mb: database size cap in MiB (0 = unlimited); past it EVENT -> OK false "error: storage full" */
    int io_threads;             /* io_threads: 0 = auto */
    int workers;                /* workers: 0 = auto */
    int query_threads;          /* query_threads: -1 = auto (2 x workers), 0 = queries inline on the workers */
    int listen_backlog;         /* listen_backlog: 0 = auto (somaxconn) */
    size_t conn_outbound_max;   /* conn_outbound_max: per-connection output budget */
    size_t total_outbound_max;  /* total_outbound_max: process-wide output budget */
    size_t worker_queue_max;    /* worker_queue_max: queued inbound bytes per worker */
    int writer_queue_max;       /* writer_queue_max: EVENTs waiting for the writer */
    int conn_pending_max;       /* conn_pending_max: queued messages per connection */
    int read_pause;             /* read_pause: over budget, queue up to N per conn and pause reads (0: shed) */
    int stats_log_secs;         /* stats_log_secs: log a live "stats:" line every N s (0 = off) */
    int metrics;                /* metrics: 1 = serve Prometheus text at GET /metrics (default 0) */
    int config_reload;          /* config_reload: 1 = re-read the file when it changes (default); SIGHUP always */
    char tls_cert_file[512];    /* tls_cert_file: PEM chain (leaf first) for wss:// / https:// ("" = no TLS) */
    char tls_key_file[512];     /* tls_key_file: PEM private key of the leaf (RSA or EC, unencrypted) */
    ng_limits_t limits;         /* protocol limits (see ng_limits_t) */
    ng_relay_info_t info;       /* identity and policy (see ng_relay_info_t) */
    ng_policy_t policy;         /* rate limits and bans (see ng_policy_t) */
    ng_acquire_t acquire;       /* upstream acquisition (see ng_acquire_t) */
    ng_verified_t verified;     /* NIP-05 verified users (see ng_verified_t) */
    ng_wot_t wot;               /* web of trust (see ng_wot_t) */
    int projections;            /* projections: social projections without acquire (1); acquire = 1 implies on */
    char mirror[NG_MIRROR_MAX * NG_MIRROR_LINE]; /* mirror (repeatable): entries separated by '\n' */
} ng_config_t;

/* The running configuration: one immutable snapshot. ng_config_publish()
 * replaces it whole (at startup, then on every reload); readers load it once
 * per operation with ng_cfg() / ng_lim() / ng_info() and never write
 * through it. Defaults until the first publish. */
extern ng_atomic_ptr ng_config_cur;
static inline const ng_config_t *ng_cfg(void) {
    return (const ng_config_t *) ng_atomic_load_explicit(&ng_config_cur, NG_MO_ACQUIRE);
}
static inline const ng_limits_t *ng_lim(void) { return &ng_cfg()->limits; }
static inline const ng_relay_info_t *ng_info(void) { return &ng_cfg()->info; }

typedef enum {
    NG_PROJ_OFF = 0,
    NG_PROJ_RELAYS = 1, /* NIP-65 kind-10002 author_relay only */
    NG_PROJ_FULL = 2,   /* full social projections (follow_edge, event_ref, author_relay) */
} ng_proj_mode_t;

static inline ng_proj_mode_t ng_config_projection_mode(const ng_config_t *c) {
    if (c->projections) return NG_PROJ_FULL;
    if (c->wot.enabled && (c->acquire.enabled || ng_dsht_enabled(&c->acquire.dsht))) return NG_PROJ_FULL;
    if (c->acquire.enabled && c->acquire.interest[0]) return NG_PROJ_FULL;
    if (c->acquire.enabled && c->acquire.relays[0]) return NG_PROJ_RELAYS;
    return NG_PROJ_OFF;
}

static inline bool ng_config_needs_projections(const ng_config_t *c) {
    return ng_config_projection_mode(c) != NG_PROJ_OFF;
}

/* Copy *cfg, apply the cross-key rules (default_limit <= max_limit,
 * max_event_size <= max_message_length) and make the copy current. A
 * replaced snapshot is never freed (a reader may still hold it; reloads
 * are rare). Call from one thread at a time. false on OOM (the current one
 * stays). */
bool ng_config_publish(const ng_config_t *cfg);

/* Settings read once at startup (threads, budgets, storage, indexes,
 * identity keys): copy them from cur into next so a reload keeps
 * the running values. true if any of them differed (the reload reports
 * that a restart is needed for those). */
bool ng_config_keep_startup(ng_config_t *next, const ng_config_t *cur);

/* Fill *cfg with the defaults (db_sync full, 4M / 1G / 16M budgets,
 * writer queue 65536, 1024 pending per connection, everything else auto). */
void ng_config_defaults(ng_config_t *cfg);

/* Apply one key/value. NG_OK, NG_E_UNKNOWN (no such key), NG_E_INVALID
 * (unparsable) or NG_E_RANGE. On error *cfg is unchanged. */
ng_status_t ng_config_set(ng_config_t *cfg, const char *key, const char *value);

/* Split one line in place: strips the comment and whitespace, NUL-terminates
 * key and value inside line. NG_OK with *key and *value set, NG_E_AGAIN for a
 * blank/comment-only line (nothing to apply), NG_E_INVALID if there is no
 * '=' or the key is empty. */
ng_status_t ng_config_parse_line(char *line, char **key, char **value);
bool ng_config_encode_npub(const char *hex, char out[64]);
/* "npub1..." (63 chars, either case) -> 64 lowercase hex + NUL. */
bool ng_config_decode_npub(const char *npub, char hex[65]);
/* 64 hex (either case), NIP-19 "npub1..." or "nprofile1..." (TLV type 0,
 * length 32) -> canonical raw 32-byte pubkey. */
bool ng_parse_pubkey_32(const char *s, uint8_t out[32]);

/* Decimal integer (strtoull syntax, no '-') with optional K/M/G suffix
 * (x1024^n) in [lo, hi]. false on syntax error, negative input, overflow
 * or out of range;
 * *out is written only on success. */
bool ng_parse_size(const char *text, size_t lo, size_t hi, size_t *out);
/* A duration in seconds: a plain number, or terms of a number and a unit
 * ("1 week", "24 hours", "1h 30m", "90s"; s sec second(s), m min minute(s),
 * h hr hour(s), d day(s), w week(s)), within lo..hi. */
bool ng_parse_duration(const char *text, size_t lo, size_t hi, size_t *out);

/* Where loading stopped. line is 1-based (0: the file itself failed). */
typedef struct {
    unsigned line;
    ng_status_t status;
    char key[64];
} ng_config_error_t;

/* Read path into *cfg (start from ng_config_defaults). A missing file is
 * NG_OK when !required. Stops at the first bad line: returns its status and
 * fills *err (may be NULL); keys before it are already applied. Lines longer
 * than NG_CONFIG_MAX_LINE return NG_E_RANGE. NG_E_IO for open/read errors. */
ng_status_t ng_config_load(ng_config_t *cfg, const char *path, bool required,
                           ng_config_error_t *err);

#endif /* NG_CONFIG_H_ */
