#ifndef NG_EVENT_TAGS_H
#define NG_EVENT_TAGS_H
/* event_tags - queries over an event's raw tags JSON (no parse into tag_t,
 * no allocation unless stated): the tag-iteration primitive shared by core,
 * storage and the NIP plugins. */
#include <stdbool.h>
#include <time.h>
#include "json_lite.h"
#include "zionrelay.h"

/* A tag [name, value, ...] (value NULL: any tag named name). */
bool event_has_tag(const event_t *event, const char *name, const char *value);
/* A ["relay", url] tag equal to relay (case-insensitive, trailing '/'
 * ignored). relay == "" matches any ws:// or wss:// URL (relay_url unset). */
bool event_has_relay_tag(const event_t *event, const char *relay);
char *tag_element(jstr_t tag, size_t index);
/* True when tag's first element is the string name; *value is then the
 * second element's raw token (buf NULL if absent). Never allocates. */
bool tag_named(jstr_t tag, const char *name, jstr_t *value);
/* Second element of the first tag named name (malloc'd), NULL if none. */
char *event_tag_value(const event_t *event, const char *name);

/* NIP-40: the earliest valid ["expiration", "<unix time>"] value in *at
 * (false: none). Valid = a string of 1..18 decimal digits, nothing else
 * ("abc", "", "-5", " 5", "1e3" are not an expiration and are ignored).
 * The stored index (storage: event_expiry, NGDB_EXPIRY_FILL_SQL) uses the
 * same rule; tests/test_nip40.c checks they agree. */
bool event_expiration(const event_t *event, time_t *at);

#endif
