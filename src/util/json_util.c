#include <limits.h>
#include "json_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>

#include "json_lite.h"
#include "ng_config.h"
#include "platform/ng_alloc.h"
#include "platform/ng_platform.h"
#include "hex.h"
#include <pthread.h>

/* ============================================================================
 * JSON Parsing Utilities
 * ============================================================================ */

/* Skip whitespace in JSON string */
static const char *skip_whitespace(const char *p) {
    while (p && *p && isspace((unsigned char)*p)) p++;
    return p;
}

static bool skip_json_string(const char **p) {
    const char *cursor = *p;
    if (!cursor || *cursor != '"') return false;
    cursor++;

    while (*cursor) {
        if ((unsigned char)*cursor < 0x20) return false;
        if (*cursor == '"') {
            *p = cursor + 1;
            return true;
        }
        if (*cursor == '\\') {
            cursor++;
            if (!*cursor || !strchr("\"\\/bfnrtu", *cursor)) return false;
        }
        cursor++;
    }
    return false;
}

static bool skip_json_value(const char **p) {
    const char *cursor = skip_whitespace(*p);
    if (!cursor || !*cursor) return false;

    if (*cursor == '"') {
        if (!skip_json_string(&cursor)) return false;
    } else if (*cursor == '[' || *cursor == '{') {
        const char open = *cursor++;
        const char close = open == '[' ? ']' : '}';
        bool needs_value = false;
        cursor = skip_whitespace(cursor);
        while (*cursor && *cursor != close) {
            if (needs_value) {
                if (*cursor != ',') return false;
                cursor = skip_whitespace(cursor + 1);
                if (*cursor == close) return false;
            }
            if (open == '{') {
                if (*cursor != '"' || !skip_json_string(&cursor)) return false;
                cursor = skip_whitespace(cursor);
                if (*cursor != ':') return false;
                cursor++;
            }
            if (!skip_json_value(&cursor)) return false;
            cursor = skip_whitespace(cursor);
            needs_value = true;
        }
        if (*cursor != close) return false;
        cursor++;
    } else if (strncmp(cursor, "true", 4) == 0) {
        cursor += 4;
    } else if (strncmp(cursor, "false", 5) == 0) {
        cursor += 5;
    } else if (strncmp(cursor, "null", 4) == 0) {
        cursor += 4;
    } else {
        char *end;
        (void)strtod(cursor, &end);
        if (end == cursor) return false;
        cursor = end;
    }

    *p = cursor;
    return true;
}

static char *copy_json_value(const char *start, const char *end) {
    size_t length = (size_t)(end - start);
    char *copy = (char *) ng_malloc_add(length, 1);
    if (!copy) return NULL;
    memcpy(copy, start, length);
    copy[length] = '\0';
    return copy;
}

/* Parse a JSON string value (assumes current position is after opening quote) */
static char *parse_json_string(const char **p) {
    const char *start = *p;
    size_t len = 0;
    bool escape = false;
    
    /* Find string end, accounting for escapes */
    while (start[len] && (escape || start[len] != '"')) {
        if (escape) {
            escape = false;
        } else if (start[len] == '\\') {
            escape = true;
        }
        len++;
    }
    
    if (!start[len]) {
        return NULL;  /* Unterminated string */
    }
    
    /* Unescape string */
    char *result = (char *) ng_malloc_add(len, 1);
    if (!result) return NULL;
    
    size_t out_idx = 0;
    size_t in_idx = 0;
    
    while (in_idx < len) {
        if (start[in_idx] == '\\' && in_idx + 1 < len) {
            in_idx++;
            char c = start[in_idx];
            switch (c) {
                case '"':  result[out_idx++] = '"'; break;
                case '\\': result[out_idx++] = '\\'; break;
                case '/':  result[out_idx++] = '/'; break;
                case 'b':  result[out_idx++] = '\b'; break;
                case 'f':  result[out_idx++] = '\f'; break;
                case 'n':  result[out_idx++] = '\n'; break;
                case 'r':  result[out_idx++] = '\r'; break;
                case 't':  result[out_idx++] = '\t'; break;
                default:   result[out_idx++] = c; break;
            }
        } else {
            result[out_idx++] = start[in_idx];
        }
        in_idx++;
    }
    result[out_idx] = '\0';
    
    *p = start + len + 1;  /* Skip closing quote */
    return result;
}

/* Parse a JSON number */
static bool parse_json_number(const char **p, long long *out) {
    char *end;
    *out = strtoll(*p, &end, 10);
    if (end == *p) {
        return false;
    }
    *p = end;
    return true;
}

/* Parse a JSON value from current position */
static json_type_t parse_json_value(const char **p, json_value_t *value) {
    *p = skip_whitespace(*p);
    
    if (!*p || !**p) {
        value->type = JSON_TYPE_NULL;
        return JSON_TYPE_NULL;
    }
    
    char c = **p;
    
    if (c == '"') {
        (*p)++;  /* Skip opening quote */
        value->value.string_val = parse_json_string(p);
        if (!value->value.string_val) {
            value->type = JSON_TYPE_NULL;
            return JSON_TYPE_NULL;
        }
        value->type = JSON_TYPE_STRING;
        return JSON_TYPE_STRING;
    }
    
    if (c == '[' || c == '{') {
        const char *start = *p;
        if (!skip_json_value(p)) {
            value->type = JSON_TYPE_NULL;
            return JSON_TYPE_NULL;
        }
        value->value.string_val = copy_json_value(start, *p);
        if (!value->value.string_val) {
            value->type = JSON_TYPE_NULL;
            return JSON_TYPE_NULL;
        }
        value->type = c == '[' ? JSON_TYPE_ARRAY : JSON_TYPE_OBJECT;
        return value->type;
    }
    
    if (c == 't' && strncmp(*p, "true", 4) == 0) {
        *p += 4;
        value->value.bool_val = true;
        value->type = JSON_TYPE_BOOL;
        return JSON_TYPE_BOOL;
    }
    
    if (c == 'f' && strncmp(*p, "false", 5) == 0) {
        *p += 5;
        value->value.bool_val = false;
        value->type = JSON_TYPE_BOOL;
        return JSON_TYPE_BOOL;
    }
    
    if (c == 'n' && strncmp(*p, "null", 4) == 0) {
        *p += 4;
        value->type = JSON_TYPE_NULL;
        return JSON_TYPE_NULL;
    }
    
    if (isdigit(c) || c == '-') {
        if (parse_json_number(p, &value->value.number_val)) {
            value->type = JSON_TYPE_NUMBER;
            return JSON_TYPE_NUMBER;
        }
    }
    
    value->type = JSON_TYPE_NULL;
    return JSON_TYPE_NULL;
}

/* ============================================================================
 * JSON Array Parser Implementation
 * ============================================================================ */

size_t json_array_parse(const char *json_str, json_value_t *values, size_t max_values) {
    if (!json_str || !values || max_values == 0) {
        return 0;
    }
    
    const char *p = skip_whitespace(json_str);
    
    if (!p || *p != '[') {
        return 0;  /* Not an array */
    }
    
    p++;  /* Skip opening bracket */
    size_t count = 0;
    
    while (count < max_values) {
        p = skip_whitespace(p);
        
        if (!p || !*p) {
            return 0;  /* Unterminated array */
        }
        
        if (*p == ']') {
            return count;  /* End of array */
        }
        
        if (count > 0) {
            /* Expect comma separator */
            if (*p != ',') {
                return 0;  /* Expected comma */
            }
            p++;
        }
        
        p = skip_whitespace(p);
        
        if (!p || !*p) {
            return 0;  /* Unterminated array */
        }
        
        if (*p == ']') {
            /* Trailing comma edge case */
            return count;
        }
        
        if (parse_json_value(&p, &values[count]) == JSON_TYPE_NULL &&
            strncmp(skip_whitespace(p), "null", 4) != 0) {
            json_array_free(values, count);
            return 0;
        }
        count++;
    }
    
    return count;
}

void json_array_free(json_value_t *values, size_t count) {
    for (size_t i = 0; i < count; i++) {
           if ((values[i].type == JSON_TYPE_STRING ||
               values[i].type == JSON_TYPE_ARRAY ||
               values[i].type == JSON_TYPE_OBJECT) && values[i].value.string_val) {
            free(values[i].value.string_val);
            values[i].value.string_val = NULL;
        }
    }
}

const char *json_array_get_string(const json_value_t *values, size_t count, size_t index) {
    if (index >= count) {
        return NULL;
    }
    if (values[index].type != JSON_TYPE_STRING) {
        return NULL;
    }
    return values[index].value.string_val;
}

/* ============================================================================
 * JSON Builder Implementation
 * ============================================================================ */

/* Make room for `needed` more bytes plus the closing ']' and NUL that
 * json_builder_finish() appends. Errors are sticky: once a reservation
 * fails every later append is a no-op and finish() returns NULL. */
static bool json_builder_reserve(json_builder_t *b, size_t needed) {
    size_t want;
    if (b->status != NG_OK) return false;
    if (!ng_size_add3(b->pos, needed, 2, &want) || want > JSON_BUILDER_MAX) {
        b->status = NG_E_TOOBIG;
        return false;
    }
    if (want <= b->cap) return true;
    size_t cap = ng_grow_cap(b->cap, want, JSON_BUILDER_INLINE);
    if (cap > JSON_BUILDER_MAX) cap = JSON_BUILDER_MAX;
    char *nb;
    if (b->buf == b->inline_buf) {
        nb = (char *) malloc(cap);
        if (nb) memcpy(nb, b->buf, b->pos);
    } else {
        nb = (char *) realloc(b->buf, cap);
    }
    if (!nb) { b->status = NG_E_NOMEM; return false; }
    b->buf = nb;
    b->cap = cap;
    return true;
}

static void json_builder_raw(json_builder_t *b, const char *s, size_t n) {
    if (!json_builder_reserve(b, n)) return;
    memcpy(b->buf + b->pos, s, n);
    b->pos += n;
}

static void json_builder_byte(json_builder_t *b, char c) {
    if (!json_builder_reserve(b, 1)) return;
    b->buf[b->pos++] = c;
}

void json_builder_start(json_builder_t *builder) {
    builder->buf = builder->inline_buf;
    builder->cap = sizeof(builder->inline_buf);
    builder->status = NG_OK;
    builder->buf[0] = '[';
    builder->pos = 1;
}

void json_builder_reset(json_builder_t *builder) {
    if (!builder->buf) { json_builder_start(builder); return; }
    if (builder->buf != builder->inline_buf && builder->cap > JSON_BUILDER_KEEP) {
        free(builder->buf);
        json_builder_start(builder);
        return;
    }
    builder->status = NG_OK;
    builder->buf[0] = '[';
    builder->pos = 1;
}

void json_builder_free(json_builder_t *builder) {
    if (builder->buf && builder->buf != builder->inline_buf) free(builder->buf);
    builder->buf = NULL;
    builder->cap = builder->pos = 0;
}

static NG_THREAD_LOCAL json_builder_t scratch[JSON_SCRATCH_SLOTS];
static NG_THREAD_LOCAL bool scratch_registered;
static pthread_key_t scratch_key;
static pthread_once_t scratch_once = PTHREAD_ONCE_INIT;
static bool scratch_key_ok;

static void scratch_release(void *unused) {
    (void) unused;
    for (int i = 0; i < JSON_SCRATCH_SLOTS; i++) json_builder_free(&scratch[i]);
}

static void scratch_key_init(void) {
    scratch_key_ok = pthread_key_create(&scratch_key, scratch_release) == 0;
}

json_builder_t *json_builder_scratch(json_scratch_t slot) {
    if (!scratch_registered) {
        scratch_registered = true;
        /* The key's value is only a non-NULL marker so its destructor runs
         * (in this thread, while its TLS is still valid) at thread exit. */
        pthread_once(&scratch_once, scratch_key_init);
        if (scratch_key_ok) (void) pthread_setspecific(scratch_key, &scratch[0]);
    }
    json_builder_reset(&scratch[slot]);
    return &scratch[slot];
}

ng_status_t json_builder_status(const json_builder_t *builder) {
    return builder->status;
}

static void json_builder_add_comma(json_builder_t *builder) {
    if (builder->pos == 0) return;
    char last = builder->buf[builder->pos - 1];
    if (builder->pos > 1 && last != '[' && last != '{' && last != ':')
        json_builder_byte(builder, ',');
}

void json_builder_append_bool(json_builder_t *builder, bool value) {
    json_builder_add_comma(builder);
    if (value) json_builder_raw(builder, "true", 4);
    else json_builder_raw(builder, "false", 5);
}

static void json_builder_number(json_builder_t *builder, long long value) {
    char num[24], *e = num + sizeof num, *p = e;
    unsigned long long u = value < 0 ? 0ULL - (unsigned long long) value : (unsigned long long) value;
    do { *--p = (char) ('0' + u % 10); u /= 10; } while (u);
    if (value < 0) *--p = '-';
    json_builder_raw(builder, p, (size_t) (e - p));
}

void json_builder_append_number(json_builder_t *builder, long long value) {
    json_builder_add_comma(builder);
    json_builder_number(builder, value);
}

/* Bytes before the first one JSON must escape ('"', '\\', or below 0x20,
 * NUL included) in s[0..n): eight at a time (SWAR), the rest one by one.
 * Most content has none, so it is copied in one memcpy. */
#define SWAR_ONES  0x0101010101010101ULL
#define SWAR_HIGHS 0x8080808080808080ULL
static size_t plain_prefix(const char *s, size_t n) {
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t x;
        memcpy(&x, s + i, 8);
        uint64_t q = x ^ (SWAR_ONES * '"'), b = x ^ (SWAR_ONES * '\\');
        uint64_t hit = ((x - SWAR_ONES * 0x20) & ~x) | ((q - SWAR_ONES) & ~q) | ((b - SWAR_ONES) & ~b);
        if (hit & SWAR_HIGHS) break;
    }
    for (; i < n; i++) {
        unsigned char c = (unsigned char) s[i];
        if (c < 0x20 || c == '"' || c == '\\') break;
    }
    return i;
}

/* Number of bytes json_builder_escape_n writes for s[0..n) (up to a NUL). */
static size_t escaped_length_n(const char *s, size_t n) {
    size_t out = 0;
    for (size_t i = 0; i < n && s[i]; i++) {
        unsigned char c = (unsigned char) s[i];
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' ||
            c == '\n' || c == '\r' || c == '\t') {
            out += 2;
        } else if (c < 0x20) {
            out += 6;
        } else {
            out += 1;
        }
    }
    return out;
}

/* escaped_length - Number of bytes json_builder_escape_string writes for s */
static size_t escaped_length(const char *s) {
    return s ? escaped_length_n(s, strlen(s)) : 0;
}

/* json_builder_escape_n - Append s[0..n) JSON-escaped (a NUL ends it early,
 * as the C string it also is).
 *
 * Escapes everything the JSON spec requires: `"`, `\` and every control
 * character below 0x20 (\b \f \n \r \t as short escapes, the rest as \u00XX).
 * Bytes >= 0x20 (including UTF-8 sequences and 0x7f) pass through.
 * The plain prefix is copied as is; the rest is sized exactly first (one
 * reservation), then written without per-byte bound checks.
 */
static void json_builder_escape_n(json_builder_t *builder, const char *value, size_t n) {
    static const char hex[] = "0123456789abcdef";
    size_t k = plain_prefix(value, n);
    if (k == n || value[k] == '\0') { json_builder_raw(builder, value, k); return; }
    size_t out = k + escaped_length_n(value + k, n - k);
    if (!json_builder_reserve(builder, out)) return;
    char *w = builder->buf + builder->pos;
    builder->pos += out;
    memcpy(w, value, k);
    w += k;
    for (size_t i = k; i < n && value[i]; i++) {
        unsigned char c = (unsigned char) value[i];
        if (c == '"' || c == '\\') { *w++ = '\\'; *w++ = (char) c; }
        else if (c >= 0x20) *w++ = (char) c;
        else if (c == '\b') { *w++ = '\\'; *w++ = 'b'; }
        else if (c == '\f') { *w++ = '\\'; *w++ = 'f'; }
        else if (c == '\n') { *w++ = '\\'; *w++ = 'n'; }
        else if (c == '\r') { *w++ = '\\'; *w++ = 'r'; }
        else if (c == '\t') { *w++ = '\\'; *w++ = 't'; }
        else { memcpy(w, "\\u00", 4); w[4] = hex[c >> 4]; w[5] = hex[c & 15]; w += 6; }
    }
}

static void json_builder_escape_string(json_builder_t *builder, const char *value) {
    json_builder_escape_n(builder, value, strlen(value));
}

static void json_builder_quoted(json_builder_t *builder, const char *value) {
    json_builder_byte(builder, '"');
    json_builder_escape_string(builder, value ? value : "");
    json_builder_byte(builder, '"');
}

/* "key": -- keys are compile-time literals; escaped anyway for safety. */
static void json_builder_key(json_builder_t *builder, const char *key) {
    json_builder_add_comma(builder);
    json_builder_quoted(builder, key);
    json_builder_byte(builder, ':');
}

void json_builder_object_key(json_builder_t *builder, const char *key) {
    json_builder_key(builder, key);
}

void json_builder_append_string(json_builder_t *builder, const char *value) {
    json_builder_add_comma(builder);
    json_builder_quoted(builder, value);
}

void json_builder_start_array(json_builder_t *builder) {
    json_builder_add_comma(builder);
    json_builder_byte(builder, '[');
}

void json_builder_end_array(json_builder_t *builder) {
    json_builder_byte(builder, ']');
}

void json_builder_start_object(json_builder_t *builder) {
    json_builder_add_comma(builder);
    json_builder_byte(builder, '{');
}

void json_builder_object_key_string(json_builder_t *builder, const char *key, const char *value) {
    json_builder_key(builder, key);
    json_builder_quoted(builder, value);
}

void json_builder_object_key_number(json_builder_t *builder, const char *key, long long value) {
    json_builder_key(builder, key);
    json_builder_number(builder, value);
}

void json_builder_object_key_bool(json_builder_t *builder, const char *key, bool value) {
    json_builder_key(builder, key);
    if (value) json_builder_raw(builder, "true", 4);
    else json_builder_raw(builder, "false", 5);
}

void json_builder_object_start_nested(json_builder_t *builder, const char *key) {
    json_builder_key(builder, key);
    json_builder_byte(builder, '{');
}

void json_builder_end_object(json_builder_t *builder) {
    json_builder_byte(builder, '}');
}

const char *json_builder_finish(json_builder_t *builder) {
    if (builder->status != NG_OK) return NULL;
    /* Every reservation kept 2 spare bytes, so this cannot fail. */
    builder->buf[builder->pos++] = ']';
    builder->buf[builder->pos] = '\0';
    return builder->buf;
}

size_t json_builder_length(const json_builder_t *builder) {
    return builder->pos;
}

/* ============================================================================
 * Filter and Event Parsing
 * ============================================================================ */

static char *json_raw_string(jstr_t value) {
    char *wrapped;
    json_value_t parsed[1] = {{0}};
    size_t length = value.len;
    char *result = NULL;

    if (!value.buf || length > MAX_JSON_STRING_VALUE) return NULL;
    wrapped = (char *) ng_malloc_add(length, 3);
    if (!wrapped) return NULL;
    wrapped[0] = '[';
    memcpy(wrapped + 1, value.buf, length);
    wrapped[length + 1] = ']';
    wrapped[length + 2] = '\0';
    if (json_array_parse(wrapped, parsed, 1) == 1 &&
        parsed[0].type == JSON_TYPE_STRING) {
        result = parsed[0].value.string_val;
        parsed[0].value.string_val = NULL;
    }
    json_array_free(parsed, 1);
    free(wrapped);
    return result;
}

/* is_hex_64 - Check that a string is exactly 64 lowercase hex characters
 *
 * NIP-01 requires the values in the `ids`, `authors`, `#e` and `#p` filter
 * lists to be exact 64-character lowercase hex strings. This rejects short
 * prefixes (which would otherwise match via prefix comparison) and any
 * non-hex or uppercase characters.
 */
static bool is_hex_64(const char *s) {
    return s && hex_is(s, 64) && s[64] == '\0';     /* hex_is stops at the NUL of a short s */
}

/* is_lower_hex - Check that a string is exactly `len` lowercase hex characters
 *
 * Defense-in-depth at the json_parse_event trust boundary: NIP-01 requires
 * `id`/`pubkey` to be 64-char and `sig` to be 128-char lowercase hex. Even
 * though downstream hex_to_bytes/strcmp fail safely on malformed input,
 * validate here so malformed events are rejected at parse time.
 */
static bool is_lower_hex(const char *s, size_t len) { return s && hex_is(s, len); }

/* Number of elements of a JSON array/object token. */
static size_t jl_count(jstr_t raw) {
    jstr_t key, value;
    size_t offset = 0, n = 0;
    while ((offset = jl_next(raw, offset, &key, &value)) != 0) n++;
    return n;
}

/* parse_string_array - A filter's ids / authors: a JSON array of at most
 * max_items strings (64-character lowercase hex when require_hex64). The
 * array is sized once from the element count; each string is owned by it,
 * or with intern a shared hex64_intern copy (authors). On failure nothing
 * is left allocated. */
static void release_strings(char **items, size_t n, bool intern) {
    for (size_t i = 0; i < n; i++) { if (intern) hex64_release(items[i]); else free(items[i]); }
    free(items);
}

static bool parse_string_array(jstr_t raw, char ***items, size_t *count,
                               size_t max_items, bool require_hex64, bool intern) {
    jstr_t key, value;
    size_t offset = 0, n = jl_count(raw), got = 0;
    *items = NULL; *count = 0;
    if (n > max_items) return false;
    char **v = (char **) ng_malloc_array(n ? n : 1, sizeof(*v));
    if (!v) return false;
    while ((offset = jl_next(raw, offset, &key, &value)) != 0) {
        char *string;
        if (key.buf != NULL || got >= n) { release_strings(v, got, intern); return false; }
        if (require_hex64 && value.len == 66 && value.buf[0] == '"' && value.buf[65] == '"') {
            /* The common case: a plain quoted 64-hex token (hex has no
             * escapes). Validate in place; intern from a stack copy, or
             * one owned copy -- instead of json_raw_string's two mallocs. */
            char hex[65];
            memcpy(hex, value.buf + 1, 64); hex[64] = '\0';
            if (!is_hex_64(hex)) { release_strings(v, got, intern); return false; }
            if (intern) {
                const char *shared = hex64_intern(hex);
                if (!shared) { release_strings(v, got, intern); return false; }
                v[got++] = (char *) shared;
                continue;
            }
            string = (char *) ng_malloc_add(64, 1);
            if (!string) { release_strings(v, got, intern); return false; }
            memcpy(string, hex, 65);
            v[got++] = string;
            continue;
        }
        string = json_raw_string(value);
        if (!string || (require_hex64 && !is_hex_64(string))) { free(string); release_strings(v, got, intern); return false; }
        if (intern) {
            const char *shared = hex64_intern(string);
            free(string);
            if (!shared) { release_strings(v, got, intern); return false; }
            string = (char *) shared;
        }
        v[got++] = string;
    }
    *items = v; *count = got;
    return true;
}

static bool append_filter_tag(filter_t *filter, const char *name,
                              jstr_t raw) {
    jstr_t key, value;
    tag_t *tag;
    tag_t *resized;
    size_t offset = 0;

    /* NIP-01: only single-letter (a-z, A-Z) tags are indexed and queryable. */
    if (filter->tags_count >= MAX_TAG_ELEMENTS || !((name[0] >= 'a' && name[0] <= 'z') ||
        (name[0] >= 'A' && name[0] <= 'Z')) || name[1] != '\0') return false;
    tag = tag_alloc(jl_count(raw) + 1);                /* count <= max_filter_items */
    if (!tag) return false;
    tag->elements[tag->count++] = string_dup(name);
    if (!tag->elements[0]) {
        tag_free(tag);
        return false;
    }
    /* NIP-01: values in #e and #p filters must be exact 64-char lowercase hex */
    bool require_hex64 = (strcmp(name, "e") == 0 || strcmp(name, "p") == 0);
    while ((offset = jl_next(raw, offset, &key, &value)) != 0) {
        char *string;
        if (key.buf != NULL || tag->count >= tag->capacity) {
            tag_free(tag);
            return false;
        }
        string = json_raw_string(value);
        if (!string || (require_hex64 && !is_hex_64(string))) {
            free(string);
            tag_free(tag);
            return false;
        }
        tag->elements[tag->count++] = string;
    }
    if (tag->count < 2) {
        tag_free(tag);
        return false;
    }
    resized = (tag_t *) ng_realloc_array(filter->tags, filter->tags_count + 1, sizeof(*resized));
    if (!resized) {
        tag_free(tag);
        return false;
    }
    filter->tags = resized;
    filter->tags[filter->tags_count++] = *tag;
    free(tag);
    return true;
}

static inline size_t scan_ws(const char *s, size_t len, size_t i) {
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++;
    return i;
}

/* Scan a JSON string starting at s[i] == '"'. Returns the offset right after
 * the closing '"', or 0 on error. Sets *has_esc if any backslash was seen. */
static size_t scan_json_str(const char *s, size_t len, size_t i, bool *has_esc) {
    bool esc = false;
    if (i >= len || s[i] != '"') return 0;
    for (i++; i < len; i++) {
        unsigned char c = (unsigned char) s[i];
        if (c == '"') { if (has_esc) *has_esc = esc; return i + 1; }
        if (c == '\\') { esc = true; if (++i >= len) return 0; continue; }
        if (c < 0x20) return 0;
    }
    return 0;
}

/* One tag element: a JSON string that decodes without errors and without
 * an embedded NUL (elements are C strings everywhere downstream). Plain
 * strings (no backslash) were already verified control-free by scan_json_str. */
static bool tag_element_ok(jstr_t el, bool has_esc) {
    if (el.len < 2 || el.buf[0] != '"') return false;
    if (!has_esc) return true;
    char stackbuf[512];
    char *buf = el.len <= sizeof(stackbuf) ? stackbuf : (char *) malloc(el.len);
    size_t n = 0;
    bool ok = buf && jl_unescape(el, buf, &n) && !memchr(buf, 0, n);
    if (buf != stackbuf) free(buf);
    return ok;
}

/* Single-pass validation and counting of a tags array starting at s[0] == '['.
 * On success writes *end_out (offset right after the closing ']') and
 * *count_out (number of tags). Mirrors validate_event_tags: array of arrays
 * of valid NUL-free strings, each tag at most MAX_TAG_ELEMENTS elements. */
static bool parse_and_validate_tags(const char *s, size_t len, size_t *end_out, size_t *count_out) {
    if (!s || len < 2 || s[0] != '[') return false;
    size_t i = scan_ws(s, len, 1);
    size_t tag_count = 0;
    if (i < len && s[i] == ']') {
        *end_out = i + 1;
        *count_out = 0;
        return true;
    }
    for (;;) {
        if (i >= len || s[i] != '[') return false;
        tag_count++;
        i = scan_ws(s, len, i + 1);
        if (i < len && s[i] == ']') {
            i++;
        } else {
            size_t el_count = 0;
            for (;;) {
                if (i >= len || s[i] != '"') return false;
                bool has_esc = false;
                size_t next = scan_json_str(s, len, i, &has_esc);
                if (!next || ++el_count > MAX_TAG_ELEMENTS) return false;
                if (!tag_element_ok(jl_str_n(s + i, next - i), has_esc)) return false;
                i = scan_ws(s, len, next);
                if (i >= len) return false;
                if (s[i] == ']') { i++; break; }
                if (s[i] != ',') return false;
                i = scan_ws(s, len, i + 1);
            }
        }
        i = scan_ws(s, len, i);
        if (i >= len) return false;
        if (s[i] == ']') {
            *end_out = i + 1;
            *count_out = tag_count;
            return true;
        }
        if (s[i] != ',') return false;
        i = scan_ws(s, len, i + 1);
    }
}

size_t json_event_tag_count(const event_t *event) {
    if (!event || !event->tags_json) return 0;
    if (event->tag_count_set) return event->tag_count;
    jstr_t tags = jl_str_n(event->tags_json, event->tags_json_len), key, tag;
    size_t offset = 0, n = 0;
    while ((offset = jl_next(tags, offset, &key, &tag)) != 0) n++;
    return n;
}

/* ---- NIP-91 AND tag filters (nips PR #2252 @ b93bda29) ----
 * "&t": ["a", "b"] keeps events whose t tags include a AND b. A filter's
 * tag entries already AND together (each entry is one OR list), so the AND
 * list becomes one single-value entry per value, and everything downstream
 * (live matching, memidx, SQL, COUNT, the query cache) is unchanged. The
 * rules of the PR: AND takes precedence over OR, and a value listed under
 * "&t" is ignored in "#t" (clients repeat the & values in # so relays
 * without NIP-91 still narrow the result); a "#t" left without values
 * imposes nothing more. nostr-rs-relay's "#t&" spelling is accepted too. */
#define NIP91_MAX_AND_VALUES 32   /* per filter: each value is one more index probe */

static void tag_elements_free(tag_t *t) {
    for (size_t i = 0; i < t->count; i++) free(t->elements[i]);
    free(t->elements);
    t->elements = NULL; t->count = t->capacity = 0;
}

static bool tag_has_value(const tag_t *t, const char *v) {
    for (size_t i = 1; i < t->count; i++) if (strcmp(t->elements[i], v) == 0) return true;
    return false;
}

/* Fold the AND lists of `and` into f (see above). false on OOM or when the
 * filter would hold too many tag entries. */
static bool nip91_fold(filter_t *f, const filter_t *and, const char **why) {
    size_t n_and = 0;
    for (size_t a = 0; a < and->tags_count; a++) n_and += and->tags[a].count - 1;
    if (n_and > NIP91_MAX_AND_VALUES) { *why = "error: too many & tag values in one filter (at most 32)"; return false; }
    /* "#x" values that also appear under "&x" are dropped; an emptied
     * "#x" entry goes away. */
    for (size_t t = 0; t < f->tags_count;) {
        tag_t *tg = &f->tags[t];
        for (size_t j = 1; j < tg->count;) {
            bool in_and = false;
            for (size_t a = 0; a < and->tags_count && !in_and; a++)
                in_and = and->tags[a].elements[0][0] == tg->elements[0][0] && tag_has_value(&and->tags[a], tg->elements[j]);
            if (!in_and) { j++; continue; }
            free(tg->elements[j]);
            memmove(&tg->elements[j], &tg->elements[j + 1], (tg->count - j - 1) * sizeof(char *));
            tg->count--;
        }
        if (tg->count >= 2) { t++; continue; }
        tag_elements_free(tg);
        memmove(&f->tags[t], &f->tags[t + 1], (f->tags_count - t - 1) * sizeof(tag_t));
        f->tags_count--;
    }
    if (f->tags_count + n_and > MAX_TAG_ELEMENTS) { *why = "error: too many tag filters in one filter"; return false; }
    tag_t *grown = (tag_t *) ng_realloc_array(f->tags, f->tags_count + n_and ? f->tags_count + n_and : 1, sizeof(tag_t));
    if (!grown) return false;
    f->tags = grown;
    for (size_t a = 0; a < and->tags_count; a++) {
        const tag_t *at = &and->tags[a];
        for (size_t j = 1; j < at->count; j++) {
            bool seen = false;                          /* the same value twice: one entry */
            for (size_t t = 0; t < f->tags_count && !seen; t++)
                seen = f->tags[t].count == 2 && f->tags[t].elements[0][0] == at->elements[0][0] &&
                       strcmp(f->tags[t].elements[1], at->elements[j]) == 0;
            if (seen) continue;
            tag_t *one = tag_alloc(2);
            if (!one) return false;
            one->elements[0] = string_dup(at->elements[0]);
            one->elements[1] = string_dup(at->elements[j]);
            one->count = 2;
            if (!one->elements[0] || !one->elements[1]) { tag_free(one); return false; }
            f->tags[f->tags_count++] = *one;
            free(one);
        }
    }
    return true;
}

bool json_parse_filter(const char *json_str, filter_t *filter) {
    return json_parse_filter_why(json_str, filter, NULL);
}

bool json_parse_filter_why(const char *json_str, filter_t *filter, const char **why) {
    const char *dummy;
    if (!why) why = &dummy;
    *why = "invalid: malformed filter";
    jstr_t object, key, value;
    size_t offset = 0;
    if (!json_str || !filter) return false;

    *filter = (filter_t) {0};
    object = jl_str(json_str);
    if (object.len < 2 || object.buf[0] != '{') return false;

    const size_t max_items = (size_t) ng_lim()->max_filter_items;   /* one snapshot per filter */
    filter_t and_tags = {0};                                          /* NIP-91 "&x" lists */
    bool ok = true;
    while (ok && (offset = jl_next(object, offset, &key, &value)) != 0) {
        char *field = json_raw_string(key);
        ok = field != NULL;
        if (!ok) break;
        /* NIP-91: "&x", or nostr-rs-relay's "#x&" (rewritten to "&x"). */
        if (field[0] == '#' && field[1] && field[2] == '&' && !field[3]) { field[0] = '&'; field[2] = '\0'; }
        bool listy = strcmp(field, "ids") == 0 || strcmp(field, "authors") == 0 ||
                     strcmp(field, "kinds") == 0 || field[0] == '#' || field[0] == '&';
        if (listy && (value.len < 2 || value.buf[0] != '[')) {
            *why = "invalid: filter values must be arrays";
            ok = false;
        } else if (listy && jl_count(value) > max_items) {
            *why = "error: too many values in one filter field (see NIP-11 limitation)";
            ok = false;
        } else if (strcmp(field, "ids") == 0) {
            release_strings(filter->ids, filter->ids_count, false);     /* a repeated key: last wins */
            ok = parse_string_array(value, &filter->ids, &filter->ids_count, max_items, true, false);
            if (!ok) *why = "invalid: ids must be 64-character lowercase hex";
        } else if (strcmp(field, "authors") == 0) {
            release_strings(filter->authors, filter->authors_count, filter->authors_interned);
            ok = parse_string_array(value, &filter->authors, &filter->authors_count, max_items, true, true);
            filter->authors_interned = ok;
            if (!ok) *why = "invalid: authors must be 64-character lowercase hex";
        } else if (strcmp(field, "kinds") == 0) {
            jstr_t array_key, array_value;
            size_t array_offset = 0;
            while (ok && (array_offset = jl_next(value, array_offset,
                                                       &array_key, &array_value)) != 0) {
                char *number_text, *end = NULL;
                long kind;
                int *resized;
                if (array_key.buf != NULL || filter->kinds_count >= max_items) { ok = false; break; }
                number_text = copy_json_value(array_value.buf, array_value.buf + array_value.len);
                if (!number_text) { ok = false; break; }
                kind = strtol(number_text, &end, 10);
                if (*end != '\0' || kind < INT_MIN || kind > INT_MAX) { free(number_text); ok = false; break; }
                free(number_text);
                resized = (int *) ng_realloc_array(filter->kinds, filter->kinds_count + 1, sizeof(*resized));
                if (!resized) { ok = false; break; }
                filter->kinds = resized;
                filter->kinds[filter->kinds_count++] = (int) kind;
            }
            if (!ok) *why = "invalid: kinds must be integers";
        } else if ((field[0] == '#' || field[0] == '&') && field[1] != '\0') {
            ok = append_filter_tag(field[0] == '#' ? filter : &and_tags, field + 1, value);
            if (!ok) *why = field[2] ? "invalid: only single-letter tag filters are supported"
                                     : "invalid: malformed tag filter (#e/#p values must be 64-character lowercase hex)";
        } else if (strcmp(field, "since") == 0 || strcmp(field, "until") == 0 ||
                   strcmp(field, "limit") == 0) {
            char *number_text = copy_json_value(value.buf, value.buf + value.len);
            char *end = NULL;
            long long number;
            if (!number_text) { ok = false; free(field); break; }
            number = strtoll(number_text, &end, 10);
            ok = *end == '\0';
            if (ok && strcmp(field, "since") == 0) filter->since = (time_t) number;
            if (ok && strcmp(field, "until") == 0) filter->until = (time_t) number;
            if (ok && strcmp(field, "limit") == 0 && number >= 0) {
                filter->limit = number > INT_MAX ? INT_MAX : (int) number;   /* clamped per query */
                filter->limit_set = true;
            }
            else if (strcmp(field, "limit") == 0 && (!ok || number < 0)) ok = false;
            if (!ok) *why = "invalid: since, until and limit must be integers (limit >= 0)";
            free(number_text);
        } else if (strcmp(field, "search") == 0) {
            filter->search = json_raw_string(value);
            ok = filter->search != NULL;
        }
        free(field);
        if (!ok) break;
    }
    if (ok && and_tags.tags_count) ok = nip91_fold(filter, &and_tags, why);
    filter_release(&and_tags);
    if (!ok) filter_release(filter);   /* no partial filter escapes */
    else *why = NULL;
    return ok;
}

bool json_parse_event(const char *json_str, event_t *event) {
    return json_parse_event_why(json_str, event, NULL);
}

bool json_event_id_hint(const char *json_str, char out[MAX_ID_SIZE + 1]) {
    if (!json_str) return false;
    char *id = jl_get_str(jl_str(json_str), "$.id");
    bool ok = id && strlen(id) == MAX_ID_SIZE && is_lower_hex(id, MAX_ID_SIZE);
    if (ok) memcpy(out, id, MAX_ID_SIZE + 1);
    free(id);
    return ok;
}

static bool decode_hex_token(jstr_t tok, bool has_esc, size_t want_len, char *out) {
    if (!tok.buf || tok.len < 2 || tok.buf[0] != '"') return false;
    if (!has_esc) {
        if (tok.len != want_len + 2 || !is_lower_hex(tok.buf + 1, want_len)) return false;
        memcpy(out, tok.buf + 1, want_len);
        out[want_len] = '\0';
        return true;
    }
    /* Rare: escaped characters inside id/pubkey/sig. */
    char stackbuf[512];
    char *buf = tok.len <= sizeof(stackbuf) ? stackbuf : (char *) malloc(tok.len);
    if (!buf) return false;
    size_t n = 0;
    bool ok = jl_unescape(tok, buf, &n) && n == want_len && is_lower_hex(buf, want_len);
    if (ok) { memcpy(out, buf, want_len); out[want_len] = '\0'; }
    if (buf != stackbuf) free(buf);
    return ok;
}

static bool parse_num_token_int64(jstr_t tok, int64_t *out) {
    if (!tok.buf || tok.len == 0) return false;
    const char *s = tok.buf;
    size_t n = tok.len, i = 0;
    bool neg = false;
    if (s[0] == '-') { neg = true; i = 1; }
    else if (s[0] < '0' || s[0] > '9') return false;
    /* Fast path: plain decimal integer with <= 18 digits (no '.', 'e', 'E'). */
    if (i < n && n - i <= 18) {
        bool plain = true;
        int64_t v = 0;
        for (size_t k = i; k < n; k++) {
            char c = s[k];
            if (c < '0' || c > '9') { plain = false; break; }
            v = v * 10 + (c - '0');
        }
        if (plain) {
            *out = neg ? -v : v;
            return true;
        }
    }
    /* Fallback: match jl_get_num's strtod semantics exactly (e.g. 1e2). */
    char tmp[64];
    if (n >= sizeof(tmp)) return false;
    memcpy(tmp, s, n);
    tmp[n] = '\0';
    char *end = NULL;
    double d = strtod(tmp, &end);
    if (!end || *end != '\0' || !(d >= -9223372036854775808.0 && d < 9223372036854775808.0) || d != (double) (time_t) d) return false;
    *out = (int64_t) (time_t) d;
    return true;
}

bool json_parse_event_slice(const char *s, size_t len, size_t *consumed, event_t *event, const char **why) {
    const char *dummy;
    if (!why) why = &dummy;
    *why = NULL;
    if (!s || !event) return false;
    memset(event, 0, sizeof(*event));

    size_t i = scan_ws(s, len, 0);
    if (i >= len || s[i] != '{') {
        *why = "invalid: id must be 64-character lowercase hex";
        return false;
    }
    i = scan_ws(s, len, i + 1);

    enum {
        F_ID = 1 << 0, F_PUBKEY = 1 << 1, F_SIG = 1 << 2,
        F_CONTENT = 1 << 3, F_CREATED = 1 << 4, F_KIND = 1 << 5, F_TAGS = 1 << 6
    };
    unsigned seen = 0, valid = 0;
    jstr_t content_tok = { NULL, 0 };
    bool content_esc = false;
    jstr_t tags_tok = { NULL, 0 };
    size_t tag_count = 0;
    int64_t created_at = 0, kind = 0;
    bool syntax_ok = false;

    if (i < len && s[i] == '}') {
        i++;
        syntax_ok = true;
    } else {
        for (;;) {
            if (i >= len || s[i] != '"') break;
            size_t knext = scan_json_str(s, len, i, NULL);
            if (!knext) break;
            const char *kbuf = s + i + 1;
            size_t klen = knext - i - 2;
            i = scan_ws(s, len, knext);
            if (i >= len || s[i] != ':') break;
            i = scan_ws(s, len, i + 1);
            if (i >= len) break;

            /* Identify known Nostr fields (first occurrence wins, matching jl_get). */
            unsigned field = 0;
            if (klen == 2 && memcmp(kbuf, "id", 2) == 0) field = F_ID;
            else if (klen == 6 && memcmp(kbuf, "pubkey", 6) == 0) field = F_PUBKEY;
            else if (klen == 3 && memcmp(kbuf, "sig", 3) == 0) field = F_SIG;
            else if (klen == 7 && memcmp(kbuf, "content", 7) == 0) field = F_CONTENT;
            else if (klen == 10 && memcmp(kbuf, "created_at", 10) == 0) field = F_CREATED;
            else if (klen == 4 && memcmp(kbuf, "kind", 4) == 0) field = F_KIND;
            else if (klen == 4 && memcmp(kbuf, "tags", 4) == 0) field = F_TAGS;

            if (field == F_TAGS && !(seen & F_TAGS) && s[i] == '[') {
                seen |= F_TAGS;
                size_t tlen = 0, tcnt = 0;
                if (parse_and_validate_tags(s + i, len - i, &tlen, &tcnt)) {
                    tags_tok = jl_str_n(s + i, tlen);
                    tag_count = tcnt;
                    valid |= F_TAGS;
                    i += tlen;
                } else {
                    size_t vl = jl_value_len(s + i, len - i);
                    if (!vl) break;
                    i += vl;
                }
            } else if ((field == F_ID || field == F_PUBKEY || field == F_SIG || field == F_CONTENT) &&
                       !(seen & field) && s[i] == '"') {
                seen |= field;
                bool has_esc = false;
                size_t vnext = scan_json_str(s, len, i, &has_esc);
                if (!vnext) break;
                jstr_t vtok = jl_str_n(s + i, vnext - i);
                if (field == F_ID) {
                    if (decode_hex_token(vtok, has_esc, MAX_ID_SIZE, event->id)) valid |= F_ID;
                } else if (field == F_PUBKEY) {
                    if (decode_hex_token(vtok, has_esc, MAX_PUBKEY_SIZE, event->pubkey)) valid |= F_PUBKEY;
                } else if (field == F_SIG) {
                    if (decode_hex_token(vtok, has_esc, MAX_SIG_SIZE, event->sig)) valid |= F_SIG;
                } else {
                    content_tok = vtok;
                    content_esc = has_esc;
                    valid |= F_CONTENT;
                }
                i = vnext;
            } else if ((field == F_CREATED || field == F_KIND) && !(seen & field)) {
                seen |= field;
                size_t vl = jl_value_len(s + i, len - i);
                if (!vl) break;
                jstr_t vtok = jl_str_n(s + i, vl);
                if (field == F_CREATED) {
                    if (parse_num_token_int64(vtok, &created_at)) valid |= F_CREATED;
                } else {
                    if (parse_num_token_int64(vtok, &kind) && kind >= 0 && kind <= 65535) valid |= F_KIND;
                }
                i += vl;
            } else {
                if (field) seen |= field;
                size_t vl = jl_value_len(s + i, len - i);
                if (!vl) break;
                i += vl;
            }

            i = scan_ws(s, len, i);
            if (i >= len) break;
            if (s[i] == '}') { i++; syntax_ok = true; break; }
            if (s[i] != ',') break;
            i = scan_ws(s, len, i + 1);
        }
    }

    if (consumed && !syntax_ok) return false;

    char *escaped_content = NULL;
    if (!(valid & F_ID))
        *why = "invalid: id must be 64-character lowercase hex";
    else if (!(valid & F_PUBKEY))
        *why = "invalid: pubkey must be 64-character lowercase hex";
    else if (!(valid & F_SIG))
        *why = "invalid: sig must be 128-character lowercase hex";
    else if (!(valid & F_CONTENT))
        *why = "invalid: content must be a string";
    else if (content_esc && !(escaped_content = jl_unquote(content_tok)))
        *why = "invalid: content must be a string";
    else if (!(valid & F_CREATED))
        *why = "invalid: created_at must be an integer";
    else if (!(valid & F_KIND))
        *why = "invalid: kind must be an integer 0-65535";
    else if (!(valid & F_TAGS))
        *why = "invalid: tags must be an array of arrays of strings";
    if (*why) { free(escaped_content); return false; }

    /* Unescape content (zero-escape fast path avoids jl_unquote + strlen). */
    if (!content_esc) {
        size_t clen = content_tok.len - 2;
        event->content = (char *) ng_malloc_add(clen, 1);
        if (!event->content) { *why = "error: out of memory"; return false; }
        if (clen) memcpy(event->content, content_tok.buf + 1, clen);
        event->content[clen] = '\0';
        event->content_len = clen;
    } else {
        event->content = escaped_content;
        event->content_len = strlen(event->content);
    }

    event->created_at = (time_t) created_at;
    event->kind = (int) kind;
    event->tags_json = copy_json_value(tags_tok.buf, tags_tok.buf + tags_tok.len);
    event->tags_json_len = tags_tok.len;
    event->tag_count = tag_count;
    event->tag_count_set = true;
    if (!event->tags_json) {
        event_release(event);
        *why = "error: out of memory";
        return false;
    }
    if (consumed) *consumed = i;
    return true;
}

bool json_parse_event_why(const char *json_str, event_t *event, const char **why) {
    if (!json_str || !event) return false;
    return json_parse_event_slice(json_str, strlen(json_str), NULL, event, why);
}

size_t json_serialized_event_size(const event_t *event) {
    if (!event) return 0;
    /* Mirror json_serialize_event() segment by segment:
     *   {"id":"<id>","pubkey":"<pubkey>","created_at":N,"kind":N,
     *    "tags":<tags>,"content":"<content>","sig":"<sig>"}
     * Each segment is: comma + '"<key>":' + quotes + value length. */
    char num[32];
    int written;

    size_t n = 1; /* '{' */
    n += 5 + 1 + escaped_length(event->id) + 1;           /* "id": */
    n += 1 + 9 + 1 + escaped_length(event->pubkey) + 1;   /* "pubkey": */
    written = snprintf(num, sizeof(num), "%lld", (long long) event->created_at);
    n += 1 + 13 + (size_t) (written > 0 ? written : 20);  /* "created_at": */
    written = snprintf(num, sizeof(num), "%d", event->kind);
    n += 1 + 7 + (size_t) (written > 0 ? written : 11);   /* "kind": */
    n += 1 + 7 + (event->tags_json ? event->tags_json_len : 4); /* "tags": or null */
    n += 1 + 10 + 1 + escaped_length(event->content ? event->content : "") + 1;
    n += 1 + 6 + 1 + escaped_length(event->sig) + 1;      /* "sig": */
    n += 1; /* '}' */
    return n;
}

void json_serialize_event(const event_t *event, json_builder_t *builder) {
    if (!event || !builder) return;
    
    /* Fixed key order and spelling: the punctuation is literal segments. */
#define SEG(lit) json_builder_raw(builder, lit, sizeof(lit) - 1)
    json_builder_add_comma(builder);
    SEG("{\"id\":\"");
    json_builder_escape_string(builder, event->id);
    SEG("\",\"pubkey\":\"");
    json_builder_escape_string(builder, event->pubkey);
    SEG("\",\"created_at\":");
    json_builder_number(builder, (long long) event->created_at);
    SEG(",\"kind\":");
    json_builder_number(builder, event->kind);
    SEG(",\"tags\":");
    if (event->tags_json) json_builder_raw(builder, event->tags_json, event->tags_json_len);
    else SEG("null");
    SEG(",\"content\":\"");
    if (event->content) {
        /* content_len when it agrees with the C string (rows, parsed events) */
        size_t n = event->content_len && event->content[event->content_len] == '\0'
                 ? event->content_len : strlen(event->content);
        json_builder_escape_n(builder, event->content, n);
    }
    SEG("\",\"sig\":\"");
    json_builder_escape_string(builder, event->sig);
    SEG("\"}");
#undef SEG
}
