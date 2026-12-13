/* ring - NIP-666 keyspace, Chord ownership candidates and local virtual
 * shards (docs/ARCHITECTURE-1.md 7.2 / 7.7, Phase E).
 *
 * Every coordinate is an unsigned big-endian 256-bit integer (32 bytes).
 * Keys per logical namespace (independent partitions, 7.7):
 *   author  the raw 32-byte author public key (not rehashed)
 *   event   the raw 32-byte event id
 *   tag     SHA256("nip666:tag:v1" || name || 0x00 || value)
 * Node ring token: SHA256("nip666:node:v1" || database_id[32] || node_pubkey[32]).
 *
 * Chord candidate: the clockwise successor of k among the ring tokens (the
 * first token >= k, wrapping to the smallest); node N covers (pred(N), N].
 *
 * Virtual shards: the 2^bits equal, contiguous ranges of the keyspace named
 * by the key's top `bits` bits (0 <= bits <= 24). A shard is the unit that
 * is exported, transferred and owned; its candidate owner is the successor
 * of the shard's LAST key, so a whole shard always has one candidate and a
 * split (bits + 1) keeps both halves' owners consistent with the parent
 * whenever no token falls inside it.
 *
 * Pure functions, no state, no allocation except ring_build. The acquirer
 * uses the ring to choose which upstreams to ask for each author (below). */
#ifndef RING_H_
#define RING_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RING_MAX_BITS 24

int ring_cmp(const uint8_t a[32], const uint8_t b[32]);
/* k in (lo, hi] on the ring (wraparound); lo == hi is the whole ring. */
bool ring_in_interval(const uint8_t k[32], const uint8_t lo[32], const uint8_t hi[32]);

void ring_node_token(const uint8_t database_id[32], const uint8_t node_pubkey[32], uint8_t out[32]);
void ring_tag_key(const char *name, const char *value, uint8_t out[32]);

typedef struct {
    uint8_t (*tok)[32];   /* sorted ascending, unique */
    int *owner;           /* caller's node index per token */
    size_t n;
} ring_t;

/* Copy and sort n tokens (owner[i] belongs to tokens[i]); false on a
 * duplicate token (two nodes may not share a coordinate) or OOM. */
bool ring_build(ring_t *r, const uint8_t (*tokens)[32], const int *owners, size_t n);
void ring_free(ring_t *r);
/* Index of k's successor token (n must be > 0). */
size_t ring_successor(const ring_t *r, const uint8_t k[32]);
/* Index of the token before token i (its interval is (pred, tok[i]]). */
size_t ring_predecessor(const ring_t *r, size_t i);

/* Virtual shards. */
uint32_t vshard_of(const uint8_t k[32], int bits);
void vshard_range(uint32_t shard, int bits, uint8_t first[32], uint8_t last[32]);
/* Candidate owner index (r->owner[...]) of a virtual shard. */
int vshard_owner(const ring_t *r, uint32_t shard, int bits);

/* Exactly 64 lowercase hex -> 32 bytes (false otherwise). Encode: hex_encode. */
bool ring_from_hex(const char *hex, uint8_t out[32]);

/* ---- the acquisition ring (XΞS t98u, docs/ARCHITECTURE.md 9.1) ----------
 * Nostr relays do not run Chord. Our ring is a consistent-hash view computed
 * locally over the relays we know whose NIP-11 names a relay key ("self",
 * else "pubkey"; 64 hex or npub). One member per relay (canonical URL), at
 * ring_relay_token(key, url) = SHA-256("nip666:relay:v1" || database_id ||
 * key || url) with the public database_id (ring_public_database_id): the URL
 * gives two relays that state the same key (one operator's pubkey) their own
 * positions, as Chord hashes each node's address (XΞS t99u). A key k
 * (an author's raw pubkey) is looked up as in Chord (Stoica et al. 2001):
 * its successor and the next members clockwise, "want" distinct ones (the
 * successor list, our replication factor). Latency rings (CHORD-DSHT.html 4):
 * tier 0 RTT < 36 ms, 1 < 72 ms, 2 < 216 ms, 3 global (also unknown / stale).
 * The views are nested; a lookup walks the tier-0 view clockwise from k's
 * successor, then widens to tier 1, 2 and global until it has "want". */
#define RING_TIERS 4
#define RING_RTT_STALE_S (2 * 86400)     /* an RTT older than this counts as unknown (global) */
/* Tier of a measured RTT in ms (< 0: unknown -> global). */
int ring_tier(int rtt_ms);
/* A relay key as NIP-11 may give it: 64 hex (either case) or npub1...; false otherwise. */
bool ring_key_parse(const char *s, size_t len, uint8_t out[32]);
/* The database_id of the public Nostr network: SHA-256("nip666:database:public-v1"). The design's
 * database_id is the 32 bytes a federation shares to scope its ring (CHORD-DSHT.html 3); the public network
 * is the one dataset every relay is part of, so it gets one fixed, named, domain-separated value that no
 * federation picking a random id can collide with (t99u; not 32 zero bytes). */
void ring_public_database_id(uint8_t out[32]);
/* A relay's ring position: SHA-256("nip666:relay:v1" || public database_id || key || canonical url). */
void ring_relay_token(const uint8_t key[32], const char *url, uint8_t out[32]);
/* Discovered-slot order (t99u): the indexes i with tier[i] >= 0 and demand[i] > 0, nearest latency ring
 * first (tier ascending), then most demand, then lowest index; written to out, returns how many. */
int ring_slot_order(const int *tier, const int *demand, int n, int *out);
/* Up to want distinct owners responsible for k, nearest latency ring first:
 * tier_of[owner] is that owner's tier, or -1 when it may not be chosen. The
 * owners are written to out in choice order; returns how many. */
int ring_lookup(const ring_t *r, const uint8_t k[32], const int *tier_of, int want, int *out);

#endif
