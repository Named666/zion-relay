#ifndef STORAGE_DSHT_H_
#define STORAGE_DSHT_H_
#include <sqlite3.h>
#include "storage.h"
#include "ng_config.h"

/* A view lists the event stores by owner. SQLite connections expose the
 * union of those stores to Nostr queries. */
bool storage_dsht_open(const char **keys, int count, const char *view, char instance[33],
                       bool (*holds)(int, int));
bool storage_dsht_disable(void);
bool storage_dsht_refresh(void);
void storage_dsht_thread_close(void);
bool storage_dsht_sharded(void);
bool storage_dsht_restore_layout(ng_dsht_t *d);
bool storage_dsht_ready(int required);
/* Writer coordinator only. Zero is self and also handles handoff jobs.
 * Positive slots are resident replica writers in this installed view. */
int storage_dsht_writer_count(void);
int storage_dsht_writer(const char *author_hex);
int storage_dsht_writer_for(const char *author_hex);
bool storage_dsht_migrate_legacy(sqlite3 *db);
void storage_dsht_shutdown(void);
sqlite3_stmt *storage_dsht_insert(const uint8_t author[32]);
sqlite3_stmt *storage_dsht_repl_sel(const uint8_t author[32]);
sqlite3_stmt *storage_dsht_addr_del_sel(const uint8_t author[32]);
sqlite3_stmt *storage_dsht_del_id(const uint8_t author[32]);
int storage_dsht_event_changes(void);
bool storage_dsht_public_deletion(const event_t *ev);
void storage_dsht_seq_note(const uint8_t author[32], int64_t seq);
void storage_dsht_seq_commit(void);
void storage_dsht_seq_rollback(void);
bool storage_dsht_max_seq(int64_t *out);
bool storage_dsht_fts_feed(int64_t after, int64_t upto);
int storage_dsht_shard_count(void);
const char *storage_dsht_schema_name(int i, char alias[16]);
const char *storage_dsht_author_table(const char *author_hex, char buf[24]);
int storage_dsht_pubkey_shard(const uint8_t pk[32]);
int storage_dsht_author_shard(const char *author_hex);
sqlite3_stmt *storage_dsht_read_seq(int shard);
sqlite3_stmt *storage_dsht_read_id(int shard);
void storage_dsht_checkpoint(bool idle);
void storage_dsht_checkpoint_shutdown(void);
/* Reader on the acquisition thread. A NULL event advances past a ticket
 * outside this peer's range or removed before transmission. */
int storage_dsht_scan(int peer, int64_t after, int max, storage_seq_cb cb, void *arg);
#endif
