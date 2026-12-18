/* segment - NIP-DSHT shard snapshots as immutable, hash-verified segments
 * (docs/ARCHITECTURE-1.md 7.5 steps 5-6 and 7.8, Phase E2).
 *
 * A segment is a directory:
 *   manifest.json        canonical JSON (fixed key order, no spaces):
 *     {"nip":666,"version":1,"type":"segment","namespace":"author",
 *      "bits":B,"shard":S,"first":"<hex>","last":"<hex>","q0":Q,
 *      "events":N,"id_digest":"<hex>","pieces":[{"sha256":"<hex>",
 *      "bytes":n,"events":k},...]}
 *   <sha256>.piece       newline-delimited NIP-01 event JSON, <= 1 MiB,
 *                        named by its own SHA-256
 * Events are those whose author is in prefix range S of 2^B (ring.h),
 * in canonical order (pubkey, kind, created_at DESC, id), read in ONE
 * read transaction (a consistent snapshot at committed seq q0).
 * id_digest = SHA256 of the 32-byte ids in that order: two segments of the
 * same event set are byte-identical, so replicas can compare digests.
 * Tombstones / replacement state need no separate records: the author's
 * own kind-5 and replaceable events are in the same shard and the
 * importer's normal ingestion path re-derives them.
 * The manifest's own SHA-256 names the segment (a Nostr control event may
 * carry it; the pieces travel over any byte channel and are verified).
 *
 * Nothing here runs unless the CLI or segment_import asks (zero cost). */
#ifndef SEGMENT_H_
#define SEGMENT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ng_status.h"

#define SEGMENT_PIECE_MAX (1u << 20)

typedef struct {
    int bits;
    uint32_t shard;
    long long q0;
    size_t events, pieces, bytes;
    char manifest_sha256[65];
    char id_digest[65];
} segment_info_t;

/* Export shard (bits, shard) of the author namespace of the SQLite store
 * at db_path into dir (created; must not hold a manifest yet). */
ng_status_t segment_export(const char *db_path, int bits, uint32_t shard, const char *dir, segment_info_t *out);

/* Read and verify dir: manifest (and its hash == expect when expect is
 * not NULL/empty), every piece's size and SHA-256, every event's id and
 * signature, every author inside the shard, the counts and id_digest.
 * Each verified event's JSON line goes to cb (may be NULL); cb returning
 * false stops with NG_E_AGAIN. *why names the first failure. */
typedef bool (*segment_event_cb)(const char *json, size_t len, void *arg);
ng_status_t segment_verify(const char *dir, const char *expect, segment_info_t *out,
                           segment_event_cb cb, void *arg, const char **why);

/* Relay startup (after workers and writer): verify dir, then feed its
 * events through the normal ingestion path on a producer connection
 * (bounded in flight), on a thread. false when the segment does not
 * verify (nothing is ingested) or the thread cannot start. */
bool segment_import_start(const char *dir, const char *expect);
/* main: remember a --segment-import request; the server begins it after
 * its workers and writer run (segment_import_begin). */
void segment_import_request(const char *dir, const char *expect);
bool segment_import_requested(void);
/* --import file.jsonl ("-" = stdin): one event per line (strfry export /
 * --export format), ingested while serving through the normal admission
 * path (ids, signatures, policy, replaceable/deletion rules). */
void jsonl_import_request(const char *path);
bool segment_import_begin(void);
/* Wait for the import to finish (or stop it at shutdown) and log a line:
 * "segment: imported=.. duplicate=.. rejected=..". */
void segment_import_stop(void);

#endif
