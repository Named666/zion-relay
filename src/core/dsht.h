/* Local shard placement and storage peers. Peer transfers require signed proof. */
#ifndef DSHT_H_
#define DSHT_H_

#include "ng_config.h"
#include "storage.h"
#include "json_util.h"

bool dsht_validate(ng_config_t *cfg);
bool dsht_prepare(const ng_dsht_t *cfg);
bool dsht_start(void);
void dsht_stop(void);

/* Peers 1..count are in config order. Index 0 is this relay. */
bool dsht_peer_token(const char *url, const uint8_t key[32], uint8_t token[32]);
/* Is this admitted relay a primary or backup for the author's range? */
bool dsht_holds_shard(const uint8_t token[32], const uint8_t author[32]);
int dsht_holder_distance(int peer, const uint8_t author[32]);
/* Is key (64 hex) a configured storage peer identity? Any thread. */
bool dsht_is_peer_key(const char *key_hex);
/* Does this relay hold the author's range (owner or one of the R backups)? Any thread. */
bool dsht_local_holds(const uint8_t author[32]);
/* Forward targets for an author this relay does not hold: configured peers
 * (not local-only) clockwise closer to the author than this relay, nearest
 * first, at most 1 + dsht_replicas. Peer indexes 1..count. */
int dsht_forward_targets(const uint8_t author[32], int *peers, int cap);
void dsht_advertise(json_builder_t *b);
bool dsht_verify_endpoint(char *url, const char *doc, size_t len, const uint8_t key[32], uint8_t fingerprint[32]);
bool dsht_verify(int peer, const char *doc, size_t len, const uint8_t key[32], uint8_t fingerprint[32]);
bool dsht_public(const event_t *ev);
int dsht_scan(int peer, int64_t after, int max, storage_seq_cb cb, void *arg);

#endif
