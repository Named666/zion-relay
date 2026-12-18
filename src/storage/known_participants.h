#ifndef KNOWN_PARTICIPANTS_H_
#define KNOWN_PARTICIPANTS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Resolve the dictionary alongside shard files, or in storage/ next to an
 * explicitly located standalone database. Use the startup connection. */
bool known_participants_path(char *path, size_t cap);

/* Replace the observation for a verified WSS endpoint. Two endpoints may
 * advertise the same key. A NULL key withdraws the entry. */
bool known_participants_record(const char *path, const uint8_t key[32], const char *url);

/* Acquisition writer only. Observations grant no authority on their own. */
bool participant_observe(int64_t id, const uint8_t *key, const uint8_t *owner, bool verified, bool storage);
bool participant_vouched(int64_t id);
bool participant_pin(const char *url, const char *key, bool *error);
typedef void (*participant_fn)(const char *url, const char *key, bool storage, void *arg);
bool participants_refresh(const char *path, participant_fn add, void *arg, bool *changed);

#endif
