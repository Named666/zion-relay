/* ratelimit - per-IP / per-pubkey rate limits and ban lists.
 *
 * Rate limits are GCRA token buckets ("generic cell rate algorithm": one
 * 64-bit theoretical-arrival time per bucket) updated with a CAS loop, so
 * the hot path takes no lock and every worker shares one budget per key.
 * Keys hash into two rows of a fixed table (count-min): a request is
 * refused only when both of its buckets are exhausted, so a hash collision
 * can never throttle a key that is under its own rate. The hash is seeded
 * at startup (collisions cannot be precomputed).
 *
 * Ban lists (pubkeys, IPs) are sorted arrays built once at startup from
 * zionrelay.conf and the optional ban_file; lookups are lock-free binary
 * searches. IPv6 addresses are limited per /64.
 *
 * Threading: rl_configure from one thread at a time (startup, config
 * reload); it builds a new state and publishes it whole, so every other
 * call is safe from any thread, also during a reconfigure. A failed
 * rl_configure leaves the running state unchanged. rl_shutdown only after
 * every other thread stopped.
 */
#ifndef RATELIMIT_H_
#define RATELIMIT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ng_status.h"

typedef enum { RL_EVENT_IP, RL_EVENT_PUBKEY, RL_REQ_IP, RL_CLASSES } rl_class_t;

typedef struct {
    int per_min[RL_CLASSES];    /* sustained rate per key, 0 = unlimited */
    int burst[RL_CLASSES];      /* bucket depth (>= 1) */
    const char *banned_pubkeys; /* comma/space separated hex pubkeys (or NULL) */
    const char *banned_ips;     /* comma/space separated IPv4/IPv6 addresses (or NULL) */
    const char *ban_file;       /* path: one npub (or hex) per line, or "pubkey <hex>" / "ip <addr>"; # comments; missing = empty */
    /* Reverse proxies whose X-Forwarded-For / X-Real-IP are believed:
     * comma/space separated addresses or CIDR prefixes ("10.0.0.0/8").
     * NULL = RL_TRUSTED_PROXIES_DEFAULT, "" = none. */
    const char *trusted_proxies;
    /* Plain (non-TLS) connections are accepted from loopback and from these
     * addresses / CIDR prefixes only. NULL or "" = loopback only. */
    const char *plain_allow_from;
} rl_config_t;

#define RL_TRUSTED_PROXIES_DEFAULT "127.0.0.1,::1"

/* Startup. NG_E_INVALID (with *bad_line set for the ban file, else 0) on an
 * unparsable entry, NG_E_IO when ban_file cannot be read, NG_E_NOMEM. */
ng_status_t rl_configure(const rl_config_t *cfg, unsigned *bad_line);
void rl_shutdown(void);

bool rl_enabled(rl_class_t c);
/* One unit for key in class c at monotonic time now_ns (rl_allow uses the
 * clock). true = allowed. Always true when the class is unlimited. */
bool rl_allow_at(rl_class_t c, const void *key, size_t len, uint64_t now_ns);
bool rl_allow(rl_class_t c, const void *key, size_t len);

/* The client address of a connection for rate limits and bans. When the
 * TCP peer is a trusted proxy, take the rightmost X-Forwarded-For entry
 * that is not itself a trusted proxy (all of them trusted: the leftmost;
 * an unparsable entry stops the walk at the last good one), else a valid
 * X-Real-IP; otherwise, and when the peer is not trusted, the peer.
 * headers: the raw request header block ("Name: value" lines, may be
 * NULL). Writes the canonical address (no port) or a copy of peer to out;
 * true when a header was used. */
bool rl_client_ip(const char *peer, const char *headers, size_t headers_len, char *out, size_t cap);
bool rl_trusted_proxy(const char *addr);
/* May a client at this TCP peer ("ip:port", "[v6]:port" or a bare ip) talk
 * plain ws:// / http://? Loopback (127.0.0.0/8, ::1, ::ffff:127.x) always;
 * others only inside plain_allow_from. */
bool rl_plain_allowed(const char *peer);
bool rl_is_loopback(const char *peer);     /* 127.0.0.0/8, ::1, ::ffff:127.x */

bool rl_pubkey_banned(const char *hex64);
/* Changes when the configured or file-backed pubkey bans change. */
uint64_t rl_pubkey_ban_generation(void);
/* Connections keep the parsed address, not the string. rl_parse_peer of
 * "ip:port" / "[v6]:port" / bare ip -> 0 (unparsable), 4 (IPv4 in
 * out[0..4), also for ::ffff:a.b.c.d) or 16 (IPv6);
 * the rate-limit key is out[0..4) / out[0..8) (/64). */
int rl_parse_peer(const char *peer, unsigned char out[16]);
bool rl_ip_banned(const unsigned char ip[16], int len);
/* The canonical text of a parsed address (inet_ntop); false if len is 0. */
bool rl_ip_text(const unsigned char ip[16], int len, char *out, size_t cap);
/* Every configured ban (banned_pubkeys, banned_ips, ban_file): pk(hex64)
 * and ip(canonical address) for each, in sorted order; either may be NULL. */
void rl_foreach_banned(void (*pk)(const char *hex64, void *arg), void (*ip)(const char *addr, void *arg), void *arg);

/* Re-run the last successful rl_configure (the ban file is re-read). Any
 * thread; serialized with rl_configure. */
ng_status_t rl_reload(void);
/* The pubkey is in the configured banned_pubkeys (not the ban file). */
bool rl_pubkey_conf_banned(const char *hex64);
/* cb(hex, comment) for each pubkey line of the ban file; false on a read error. */
bool rl_foreach_ban_file(void (*cb)(const char *hex64, const char *reason, void *arg), void *arg);
/* Add (with an optional reason, written as a comment) or remove a pubkey
 * in the ban file: the file is rewritten whole (tmp, fsync, rename, fsync
 * of the directory) and the bans reloaded before it returns. Other lines
 * are kept. NG_E_UNKNOWN when no ban_file is configured, NG_E_IO on a file
 * error. Any thread. */
ng_status_t rl_ban_file_edit(const char *hex64, bool add, const char *reason);

#endif /* RATELIMIT_H_ */
