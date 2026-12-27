/* storage_index - directory index event_id -> author (storage/index.sqlite).
 *
 * A separate SQLite database next to the relay database (storage/index.sqlite
 * in DSHT mode), WAL, synchronous=FULL, one writer: its own thread. The
 * event shards never write it and never wait for it.
 *
 *   event_author(event_id PK, pubkey)  + index (pubkey, event_id)
 *
 * Sources: every event stored in the local database files (the standalone
 * database, or every DSHT shard and handoff file next to it), picked up by
 * the index thread polling each file's committed rows past its last seen
 * seq (a full scan on start, so an empty or stale index is backfilled), and
 * events this relay forwards without storing them (storage_index_note).
 * Rows are never removed: the mapping id -> author stays true after a
 * delete, replacement or tombstone, and lookups only use it for routing. */
#ifndef STORAGE_INDEX_H
#define STORAGE_INDEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* After storage init (main thread). Failure only disables the index. */
void storage_index_start(void);
/* Before storage deinit: final scan, drain, TRUNCATE checkpoint, close. */
void storage_index_stop(void);
/* Close the calling thread's reader connection (thread exit). */
void storage_index_thread_close(void);
/* Queue a verified (id, pubkey) pair, 64 lowercase hex each. Any thread. */
void storage_index_note(const char *id_hex, const char *pubkey_hex);
/* Read-only lookup (its own reader connection per thread). */
bool storage_index_author(const char *id_hex, char author_hex[65]);
/* Batch lookup of n 64-hex event ids in a single read transaction. */
void storage_index_authors_batch(const char *const *ids, size_t n, uint8_t (*authors)[32], bool *found);

#endif
