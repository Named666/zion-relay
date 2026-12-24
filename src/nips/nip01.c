#include "nip01.h"
#include "crypto.h"
#include "ng_config.h"
#include "storage.h"
#include "event_tags.h"
#include "nip_plugin.h"
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>

/* ============================================================================
 * NIP-01: Basic Protocol Flow, Events and Signatures
 * 
 * Implementation of core event validation and the event dispatch system.
 * Each NIP is a plugin that declares the event kinds it cares about; when
 * an event arrives, the dispatcher calls every plugin whose declared kind
 * ranges cover it, in registration order.
 *
 * Consolidated here per the reference specs:
 *   - NIP-16 (Event Treatment) is `final mandatory` and "Moved to NIP-01":
 *     replaceable-event handling for kinds 0, 3, 10000-19999 lives here.
 *   - NIP-33 (Parameterized Replaceable Events) is `final mandatory` and
 *     "Moved to NIP-01": addressable-event handling for kinds 30000-39999
 *     (with the "d" tag) lives here.
 * ============================================================================ */

/* ============================================================================
 * Event Dispatcher
 *
 * The dispatcher walks the plugin registry (nip_plugins()) and invokes each
 * plugin's on_event hook when the event's kind falls inside one of the
 * plugin's declared kind ranges. There is no separate listener registry:
 * a plugin declares its kinds in its nip_plugin_t and nip_plugin_register()
 * is the only registration call.
 * ============================================================================ */

/* Return true if `kind` falls inside any of the plugin's declared ranges. */
static bool plugin_listens_for(const nip_plugin_t *plugin, int kind) {
    for (size_t i = 0; i < plugin->kinds_count; i++) {
        if (kind >= plugin->kinds[i].kind_min && kind <= plugin->kinds[i].kind_max) {
            return true;
        }
    }
    return false;
}

/* A rejection with a formatted OK message. */
static nip01_process_result_t rejectf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static nip01_process_result_t rejectf(const char *fmt, ...) {
    nip01_process_result_t r = {0};
    va_list ap; va_start(ap, fmt);
    vsnprintf(r.response_msg, sizeof(r.response_msg), fmt, ap);
    va_end(ap);
    return r;
}

static size_t utf8_chars(const char *s, size_t len) {
    size_t n = 0;
    for (size_t i = 0; i < len; i++) if (((unsigned char) s[i] & 0xC0) != 0x80) n++;
    return n;
}

/* Stateless, CPU-bound checks (sizes, id/sig, created_at window) against
 * the running limits. Safe on any worker thread; never touches storage.
 * PoW is the nip13 plugin's accept_publish hook. */
nip01_process_result_t nip01_precheck_event(const event_t *event) {
    const ng_config_t *cfg = ng_cfg();
    const ng_limits_t *lim = &cfg->limits;
    if (!event) return rejectf("error: invalid event");
    /* NIP-11 max_content_length counts Unicode characters: only content
     * longer in bytes than the limit can be over it, so count code points
     * (bytes that are not UTF-8 continuation bytes) just then. */
    if (lim->max_content_length > 0 && event->content_len > lim->max_content_length &&
        utf8_chars(event->content, event->content_len) > lim->max_content_length)
        return rejectf("invalid: content is longer than %zu characters", lim->max_content_length);
    if ((event->content_len > lim->max_event_size / 6 || event->tags_json_len > lim->max_event_size ||
         1600 + event->tags_json_len + 6 * event->content_len > lim->max_event_size) &&
        json_serialized_event_size(event) > lim->max_event_size)
        return rejectf("invalid: event is larger than %zu bytes", lim->max_event_size);
    if (json_event_tag_count(event) > (size_t) lim->max_event_tags)
        return rejectf("invalid: more than %d tags", lim->max_event_tags);
    switch (check_event_status(event)) {
    case CHECK_EVENT_OK: break;
    case CHECK_EVENT_BAD_ID: return rejectf("invalid: event id does not match the event hash");
    case CHECK_EVENT_BAD_SIG: return rejectf("invalid: bad signature");
    default: return rejectf("invalid: malformed event");
    }
    const time_t now = time(NULL), lo = cfg->info.created_at_lower_limit, hi = cfg->info.created_at_upper_limit;
    if ((lo && event->created_at < now - lo) || (hi && event->created_at > now + hi))
        return rejectf("invalid: created_at is out of the acceptable range");
    nip01_process_result_t ok = {0};
    ok.accepted = true;
    return ok;
}

/* Kind dispatch (may read/write storage). With the uSockets backend this runs
 * only on the single DB writer thread. */
nip01_process_result_t nip01_dispatch_event(
    relay_conn_t *connection,
    const event_t *event,
    storage_context_t *storage,
    const char *relay_url) {
    nip01_process_result_t result = {0};
    /* Step 5: Call every plugin whose declared kind ranges cover this kind,
     * in registration order. The first listener to accept wins. */
    bool any_listener_matched = false;
    for (nip_plugin_t *plugin = nip_plugins(); plugin; plugin = plugin->next) {
        if (!plugin->on_event || !plugin_listens_for(plugin, event->kind)) {
            continue;
        }
        any_listener_matched = true;
        result = plugin->on_event(connection, event, storage, relay_url);
        if (result.accepted) {
            return result;
        }
    }
    if (any_listener_matched) {
        /* All matching listeners rejected this event */
        if (result.response_msg[0] == '\0') {
            snprintf(result.response_msg, sizeof(result.response_msg),
                    "invalid: event rejected by all handlers");
        }
        return result;
    }
    
    /* Step 6: No listener claimed this kind - fall back to default NIP-01
     * behavior. Ephemeral events (kinds 20000-29999) are broadcast without
     * storage; everything else is stored and broadcast. */
    if (event->kind >= 20000 && event->kind < 30000) {
        return nip_plugin_accept();
    }
    
    return nip_plugin_store_and_broadcast(storage, event);
}

/* ============================================================================
 * NIP-16 (moved to NIP-01): Replaceable Events
 *
 * Kinds 0, 3 and 10000-19999 are replaceable: for each (kind, pubkey) only
 * the latest event is retained. When a newer event arrives, the previous
 * record is deleted before the new one is stored. On equal created_at the
 * storage layer performs the lexical id tie-break (lowest id wins).
 * ============================================================================ */

/* OK answer for a replaceable / addressable event that is not stored. */
static nip01_process_result_t nip01_admit_reject(storage_admit_t v) {
    switch (v) {
    case STORAGE_ADMIT_DUPLICATE: return nip_plugin_duplicate("duplicate: already have this event");
    case STORAGE_ADMIT_STALE:     return nip_plugin_reject("replaced: have newer event");
    case STORAGE_ADMIT_DELETED:   return nip_plugin_reject("blocked: this address was deleted by its author");
    default:                      return nip_plugin_reject("error: failed to replace event");
    }
}

static bool nip01_replace_event(const event_t *event, storage_context_t *storage) {
    return storage->delete_record_by_kind_and_pubkey(event->kind, event->pubkey,
                                                     event->created_at, NULL);
}

static nip01_process_result_t nip01_replaceable_listener(
    relay_conn_t *connection,
    const event_t *event,
    storage_context_t *storage,
    const char *relay_url) {

    (void)connection;
    (void)relay_url;

    if (!storage) {
        return nip_plugin_reject("error: storage unavailable");
    }

    if (storage->replaceable_admit) {
        storage_admit_t v = storage->replaceable_admit(event, NULL);
        if (v == STORAGE_ADMIT_FAILED) return nip_plugin_reject("error: failed to replace event");
        if (v != STORAGE_ADMIT_NEWEST) return nip01_admit_reject(v);
    } else if (!nip01_replace_event(event, storage)) {
        return nip_plugin_reject("error: failed to replace event");
    }

    return nip_plugin_store_and_broadcast(storage, event);
}

/* ============================================================================
 * NIP-33 (moved to NIP-01): Addressable (Parameterized Replaceable) Events
 *
 * Kinds 30000-39999 are addressable: for each (kind, pubkey, "d" tag value)
 * only the latest event is stored. The "d" tag value is the addressable
 * identifier; an event without a "d" tag is treated as having an empty one.
 * ============================================================================ */


static bool nip01_replace_addressable_event(const event_t *event,
                                            storage_context_t *storage) {
    jstr_t key, tag, tags = jl_str(event->tags_json);
    size_t offset = 0;
    char *dvalue = NULL;
    while ((offset = jl_next(tags, offset, &key, &tag)) != 0) {
        char *name = tag_element(tag, 0);
        bool is_d = name && strcmp(name, "d") == 0;
        free(name);
        if (is_d) {
            dvalue = tag_element(tag, 1);
            break;
        }
    }
    /* NIP-01: an event without a "d" tag is treated as having an empty one. */
    tag_t dtag = {(char *[]) {"d", dvalue ? dvalue : ""}, 2, 2};
    bool replaced = storage->delete_record_by_kind_and_pubkey_and_dtag(
                        event->kind, event->pubkey, &dtag,
                        event->created_at, NULL);
    free(dvalue);
    return replaced;
}

static nip01_process_result_t nip01_addressable_listener(
    relay_conn_t *connection,
    const event_t *event,
    storage_context_t *storage,
    const char *relay_url) {

    (void)connection;
    (void)relay_url;

    if (!storage) {
        return nip_plugin_reject("error: storage unavailable");
    }

    if (storage->replaceable_admit) {
        char *d = event_tag_value(event, "d");
        storage_admit_t v = storage->replaceable_admit(event, d ? d : "");
        free(d);
        if (v == STORAGE_ADMIT_FAILED) return nip_plugin_reject("error: failed to replace event");
        if (v != STORAGE_ADMIT_NEWEST) return nip01_admit_reject(v);
    } else if (!nip01_replace_addressable_event(event, storage)) {
        return nip_plugin_reject("error: failed to replace event");
    }

    return nip_plugin_store_and_broadcast(storage, event);
}

/* ============================================================================
 * Built-in plugin registration (NIP-16 / NIP-33 consolidated into NIP-01)
 *
 * The replaceable/addressable semantics are themselves a plugin: it listens
 * for the NIP-16 / NIP-33 kind ranges and handles storage replacement. This
 * keeps the dispatcher purely mechanical — it never special-cases kinds.
 * ============================================================================ */

/* Single on_event entry that routes to the replaceable or addressable
 * handler based on the kind range (NIP-33 kinds are 30000-39999). */
static nip01_process_result_t nip01_builtin_listener(
    relay_conn_t *connection,
    const event_t *event,
    storage_context_t *storage,
    const char *relay_url) {

    if (event->kind >= 30000 && event->kind < 40000) {
        return nip01_addressable_listener(connection, event, storage, relay_url);
    }
    return nip01_replaceable_listener(connection, event, storage, relay_url);
}

static nip_plugin_t nip01_plugin = {
    .name = "nip01",
    .kinds = {
        NIP_PLUGIN_KIND(0),            /* NIP-16 replaceable: metadata */
        NIP_PLUGIN_KIND(3),            /* NIP-16 replaceable: contacts */
        { 10000, 19999 },              /* NIP-16 replaceable: app data */
        { 30000, 39999 },              /* NIP-33 addressable */
    },
    .kinds_count = 4,
    .on_event = nip01_builtin_listener,
};

/* Auto-register the built-in NIP-16 / NIP-33 plugin at program startup,
 * matching the self-registration pattern used by every other NIP module. */
__attribute__((constructor)) static void nip01_register_at_startup(void) {
    nip_plugin_register(&nip01_plugin);
}
