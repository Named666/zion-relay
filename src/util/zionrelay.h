#ifndef NOSTROGOTHO_H_
#define NOSTROGOTHO_H_

#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>
#include <time.h>

/* ============================================================================
 * NOSTROGOTHO - C99 Nostr Relay Server
 * 
 * Core data structures and memory management utilities for Nostr events,
 * filters, and tags. All structures using malloc'd memory require explicit
 * cleanup via their corresponding free functions.
 * ============================================================================ */

/* Maximum sizes for string fields - must fit in stack-allocated arrays */
#define MAX_ID_SIZE 64          /* Event ID (SHA256 hex) */
#define MAX_PUBKEY_SIZE 64      /* Public key (hex) */
#define MAX_SIG_SIZE 128        /* Schnorr signature (hex) */
#define MAX_TAG_ELEMENTS 256    /* Maximum elements in a single tag */
/* Content, tag and event sizes are relay limits: ng_lim() (ng_config.h). */

/* ============================================================================
 * event_t - Represents a single Nostr event
 * 
 * A Nostr event is the fundamental data structure containing a message,
 * metadata, and cryptographic proof of authenticity.
 * 
 * Fields:
 *   id[MAX_ID_SIZE+1]      - SHA256 hash of event data (hex string, null-terminated)
 *   pubkey[MAX_PUBKEY_SIZE+1] - Author's public key (hex string, null-terminated)
 *   created_at             - Unix timestamp when event was created
 *   kind                   - Event type code (0-based integer)
 *   tags_json              - Tags as JSON array string (malloc'd, may be NULL)
 *   tags_json_len          - Length of tags JSON (excluding null terminator)
 *   content                - Event content/message (malloc'd, may be NULL)
 *   content_len            - Length of content (excluding null terminator)
 *   sig[MAX_SIG_SIZE+1]    - Schnorr signature proof (hex string, null-terminated)
 * 
 * Memory management:
 *   - tags_json and content are dynamically allocated and must be freed
 *   - Use event_alloc() and event_free() for proper lifecycle management
 *   - Fixed fields (id, pubkey, sig) are stack-allocated (bounded)
 * ============================================================================ */
typedef struct {
    char id[MAX_ID_SIZE + 1];
    char pubkey[MAX_PUBKEY_SIZE + 1];
    time_t created_at;
    int kind;
    char *tags_json;
    size_t tags_json_len;
    char *content;
    size_t content_len;
    char sig[MAX_SIG_SIZE + 1];
    /* Tag-index keys taken on the worker (storage_prepare_event), owned like
     * tags_json; tag_keys_set false: the writer derives them itself. */
    void *tag_keys;
    size_t tag_keys_n;
    size_t tag_count;
    bool tag_keys_set, tag_keys_overflow, tag_count_set;
} event_t;

/* ============================================================================
 * tag_t - Represents a single Nostr tag
 * 
 * Tags are arrays of strings attached to events. A tag is typically:
 *   ["tag_name", "value1", "value2", ...]
 * 
 * Fields:
 *   elements  - Array of string pointers (malloc'd elements array)
 *   count     - Number of elements currently in the tag (0 to MAX_TAG_ELEMENTS)
 * 
 * Memory management:
 *   - Both the elements array and each element string are malloc'd
 *   - Use tag_alloc() and tag_free() for proper lifecycle management
 *   - tag_alloc(n) allocates capacity for n elements but count starts at 0
 * ============================================================================ */
typedef struct {
    char **elements;
    size_t count;
    size_t capacity;
} tag_t;

/* ============================================================================
 * filter_t - Represents a Nostr subscription filter (NIP-01)
 * 
 * Filters specify which events a client wants to receive. Multiple filters
 * in a subscription are OR'd together (send if ANY filter matches).
 * Within a filter, all criteria are AND'd (event must match ALL).
 * 
 * Fields:
 *   ids, ids_count         - Event IDs to match (can be full or prefixes)
 *   authors, authors_count - Author pubkeys to match (can be full or prefixes)
 *   kinds, kinds_count     - Event kinds to match
 *   tags, tags_count       - Tag filters (e.g., tag name "e" with values)
 *   since                  - Minimum created_at (0 = no limit)
 *   until                  - Maximum created_at (0 = no limit)
 *   limit, limit_set       - "limit" (clamped by the relay's max_limit when
 *                            set; the relay's default_limit otherwise)
 *   search                 - Full-text search in content (optional)
 * 
 * Memory management:
 *   - All pointer arrays and strings are malloc'd
 *   - Use filter_alloc() and filter_free() for proper lifecycle management
 * ============================================================================ */
typedef struct {
    char **ids;
    size_t ids_count;
    
    char **authors;
    size_t authors_count;
    
    int *kinds;
    size_t kinds_count;
    
    tag_t *tags;
    size_t tags_count;
    
    time_t since;
    time_t until;
    int limit;              /* meaningful only when limit_set */
    bool limit_set;         /* "limit" present; limit:0 = no stored events */
    bool hide_gift_wraps;   /* relay policy: exclude kinds 1059/21059 (COUNT) */
    
    char *search;
    bool authors_interned;  /* authors[] come from hex64_intern (filter_release drops them) */
} filter_t;

/* ============================================================================
 * tags_array_t - Collection of tags for easier bulk manipulation
 * 
 * A helper structure for storing and iterating over multiple tags,
 * typically used when parsing tags from an event's JSON.
 * 
 * Fields:
 *   tags  - Array of tag_t structures (malloc'd array)
 *   count - Number of tags currently in array (0 to MAX_TAG_ELEMENTS)
 * 
 * Memory management:
 *   - Both array and contained tags are malloc'd
 * ============================================================================ */
typedef struct {
    tag_t *tags;
    size_t count;
} tags_array_t;

/* ============================================================================
 * Memory Management Functions
 * ============================================================================ */

/* event_alloc - Allocate and zero-initialize an event structure
 * Returns: pointer to new event, or NULL on allocation failure
 * Caller: must call event_free() to release */
event_t *event_alloc(void);

/* event_release - Release an event's dynamically allocated fields
 * Args: ev - pointer to event (NULL-safe)
 * Note: Frees tags_json and content if allocated, but does NOT free the
 *       event_t struct itself. Use this for stack-allocated events.
 *       For heap-allocated events (from event_alloc()), use event_free(). */
void event_release(event_t *ev);

/* event_free - Free an event and its dynamically allocated fields
 * Args: ev - pointer to event (NULL-safe)
 * Note: Frees tags_json and content if allocated, then frees the struct.
 *       Only use for heap-allocated events (from event_alloc()). */
void event_free(event_t *ev);

/* filter_alloc - Allocate and zero-initialize a filter structure
 * Returns: pointer to new filter, or NULL on allocation failure
 * Caller: must call filter_free() to release */
filter_t *filter_alloc(void);

/* filter_release - Release a filter's dynamically allocated fields
 * Args: f - pointer to filter (NULL-safe)
 * Note: Frees ids/authors/kinds/tags/search but does NOT free the filter_t
 *       struct itself. Use this for stack-allocated filters (e.g. those
 *       filled by json_parse_filter()). For heap-allocated filters from
 *       filter_alloc(), use filter_free(). */
void filter_release(filter_t *f);

/* filter_free - Free a filter and all its dynamically allocated fields
 * Args: f - pointer to filter (NULL-safe)
 * Note: Recursively frees all string arrays and tag arrays */
void filter_free(filter_t *f);

/* tag_alloc - Allocate a tag structure with capacity for element_count strings
 * Args: element_count - maximum elements this tag can hold
 * Returns: pointer to new tag with count=0, or NULL on failure
 * Note: Allocates the elements array but leaves count at 0 */
tag_t *tag_alloc(size_t element_count);

/* tag_free - Free a tag and all its element strings
 * Args: tag - pointer to tag (NULL-safe)
 * Note: Frees both the elements array and each element string */
void tag_free(tag_t *tag);



/* ============================================================================
 * String Utility Functions
 * ============================================================================ */

/* string_dup - Duplicate a null-terminated string
 * Args: str - string to duplicate (NULL-safe)
 * Returns: malloc'd copy of string, or NULL if str is NULL or allocation fails
 * Caller: must free() the copy */
char *string_dup(const char *str);

/* hex64_intern - Shared, reference-counted copy of a 64-hex string (a pubkey).
 *
 * Live subscriptions name the same authors over and over (follow lists
 * overlap); a filter keeps a pointer to one shared copy per pubkey instead
 * of its own 65-byte string. Thread-safe. NULL on OOM. Every non-NULL
 * result is released exactly once with hex64_release. */
const char *hex64_intern(const char *hex);
void hex64_release(const char *interned);


/* ============================================================================
 * NIP-50 search
 *
 * One tokenizer for both paths: a search string is split on whitespace;
 * `key:value` words are NIP-50 extensions, none supported, so ignored; the
 * rest is cut into terms = maximal runs of ASCII letters/digits and bytes
 * >= 0x80 (SQLite's unicode61 token characters, approximately). A filter
 * matches when every term occurs as a whole word of the content, ASCII
 * case-insensitively. Stored events are searched through the FTS5 index
 * (storage_sqlite.c); live ones with ng_search_match.
 * ============================================================================ */

/* Kinds whose content is indexed and searchable: the ones whose content is
 * human-written text (notes, profiles, threads, comments, articles, wiki,
 * highlights, media and file descriptions, calendar, classifieds,
 * communities, polls, statuses, zap goals). Everything else, from encrypted
 * payloads (4, 1059, 4420, ...) to app JSON (30078) and reposts (6), is not:
 * on a real-traffic sample those made 2/3 of the indexed bytes, and nobody
 * finds them by words (docs/PERF-REFACTOR.md section 7). One list, used by
 * the C check, the SQL fragment and the index signature in meta. */
#define NG_SEARCH_KINDS 0, 1, 11, 20, 21, 22, 1063, 1068, 1111, 9041, 9802, 30023, 30315, 30402, 30403, 30818, 31922, 31923, 34550
#define NG_STR_(...) #__VA_ARGS__
#define NG_STR(...) NG_STR_(__VA_ARGS__)
bool ng_search_kind(int kind);
/* SQL fragment equivalent of ng_search_kind on column `kind`. */
#define NG_SEARCH_KIND_SQL(col) col " IN (" NG_STR(NG_SEARCH_KINDS) ")"

/* true when search has at least one term (else the filter has no search
 * constraint). */
bool ng_search_has_terms(const char *search);
/* The FTS5 MATCH expression for search: the terms as quoted strings, ANDed.
 * malloc'd; NULL on OOM or when there are no terms. */
char *ng_search_fts_query(const char *search);
/* The value of the first `key:value` extension word of search (NIP-50,
 * e.g. key "rank"), copied NUL-terminated into out[cap]. false when absent
 * or longer than cap - 1. */
bool ng_search_ext(const char *search, const char *key, char *out, size_t cap);
/* Live match of one event (see above; kind checked too). */
bool ng_search_match(const char *search, int kind, const char *content, size_t content_len);

#endif /* NOSTROGOTHO_H_ */
