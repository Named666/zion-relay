#include "nip_plugin.h"
#include "nip01.h"
#include <stdio.h>
#include <string.h>

/* ============================================================================
 * NIP Plugin Registry
 *
 * A simple intrusive linked list. Registration happens from per-module
 * constructors, which run before main() on MinGW/GCC, so by the time
 * relay_core_configure() runs the full set of compiled-in plugins is known.
 *
 * nip_plugin_register() is the single registration entry point: it links the
 * plugin into the registry AND wires any declared kinds into the NIP-01
 * event dispatcher. There is no separate kind-listener registry.
 * ============================================================================
 */

static nip_plugin_t *registry;

void nip_plugin_register(nip_plugin_t *plugin) {
    if (!plugin || !plugin->name) return;
    plugin->next = registry;
    registry = plugin;
}

nip_plugin_t *nip_plugins(void) {
    return registry;
}

void nip_plugins_init(storage_context_t *storage) {
    for (nip_plugin_t *plugin = registry; plugin; plugin = plugin->next) {
        if (plugin->init) plugin->init(storage, plugin->ctx);
    }
}

bool nip_plugins_start(void) {
    for (nip_plugin_t *plugin = registry; plugin; plugin = plugin->next)
        if (plugin->start && !plugin->start(plugin->ctx)) return false;
    return true;
}

void nip_plugins_stop(void) {
    for (nip_plugin_t *plugin = registry; plugin; plugin = plugin->next)
        if (plugin->stop) plugin->stop(plugin->ctx);
}

static const nip_https_service_t *https_service;
void nip_plugin_set_https(const nip_https_service_t *service) { https_service = service; }
const nip_https_service_t *nip_plugin_https(void) { return https_service; }
static nip_fetch_authors_fn fetch_authors;
void nip_plugin_set_fetch_authors(nip_fetch_authors_fn fn) { fetch_authors = fn; }
nip_fetch_authors_fn nip_plugin_fetch_authors(void) { return fetch_authors; }
static nip_interest_authors_fn interest_authors;
static unsigned long interest_gen;
void nip_plugin_set_interest_authors(nip_interest_authors_fn fn) { interest_authors = fn; }
nip_interest_authors_fn nip_plugin_interest_authors(void) { return interest_authors; }
void nip_plugin_interest_bump(void) { __atomic_add_fetch(&interest_gen, 1, __ATOMIC_RELAXED); }
unsigned long nip_plugin_interest_gen(void) { return __atomic_load_n(&interest_gen, __ATOMIC_RELAXED); }

void nip_plugin_send_json(relay_conn_t *connection, const char *json) {
    if (connection && json) relay_conn_send(connection, json, strlen(json));
}

void nip_plugin_send_status(relay_conn_t *connection, const char *type,
                            const char *id, bool ok, const char *message) {
    json_builder_t builder;
    json_builder_start(&builder);
    json_builder_append_string(&builder, type);
    if (id) json_builder_append_string(&builder, id);
    if (strcmp(type, "OK") == 0) json_builder_append_bool(&builder, ok);
    json_builder_append_string(&builder, message);
    const char *j = json_builder_finish(&builder);
    /* Only reachable on OOM (inputs are bounded): still answer the client. */
    nip_plugin_send_json(connection, j ? j : "[\"NOTICE\",\"error: server out of memory\"]");
    json_builder_free(&builder);
}

void nip_plugin_reject_event(relay_conn_t *connection, const char *object_json, const char *why) {
    char hint[MAX_ID_SIZE + 1];
    if (!why) why = "invalid: malformed event";
    if (object_json && json_event_id_hint(object_json, hint)) nip_plugin_send_status(connection, "OK", hint, false, why);
    else nip_plugin_send_status(connection, "NOTICE", NULL, false, why);
}

/* ============================================================================
 * Ergonomic result / storage helpers
 * ============================================================================
 */

nip01_process_result_t nip_plugin_accept(void) {
    nip01_process_result_t result = {0};
    result.accepted = true;
    result.should_broadcast = true;
    return result;
}

nip01_process_result_t nip_plugin_duplicate(const char *message) {
    nip01_process_result_t result = {0};
    result.accepted = true;            /* NIP-01: ["OK", id, true, "duplicate: ..."] */
    result.duplicate = true;           /* never broadcast */
    snprintf(result.response_msg, sizeof(result.response_msg), "%s", message);
    return result;
}

nip01_process_result_t nip_plugin_reject(const char *message) {
    nip01_process_result_t result = {0};
    result.accepted = false;
    if (message) {
        snprintf(result.response_msg, sizeof(result.response_msg), "%s", message);
    }
    return result;
}

nip01_process_result_t nip_plugin_store_and_broadcast(storage_context_t *storage,
                                                      const event_t *event) {
    if (!storage || !storage->insert_record) {
        return nip_plugin_reject("error: storage unavailable");
    }
    storage_put_t rc = storage->insert_event ? storage->insert_event(event)
                       : (storage->insert_record(event) ? STORAGE_PUT_INSERTED : STORAGE_PUT_DUPLICATE);
    switch (rc) {
    case STORAGE_PUT_INSERTED:   return nip_plugin_accept();
    case STORAGE_PUT_DUPLICATE:  return nip_plugin_duplicate("duplicate: already have this event");
    case STORAGE_PUT_TOMBSTONED: return nip_plugin_reject("blocked: this event was deleted by its author");
    case STORAGE_PUT_VANISHED: return nip_plugin_reject("blocked: this pubkey requested to vanish from this relay");
    case STORAGE_PUT_FULL:       return nip_plugin_reject("error: storage full");
    case STORAGE_PUT_FAILED:     break;
    }
    return nip_plugin_reject("error: failed to store event");
}

nip01_process_result_t nip_plugin_store_only(storage_context_t *storage,
                                             const event_t *event) {
    nip01_process_result_t result = nip_plugin_store_and_broadcast(storage, event);
    result.should_broadcast = false;
    return result;
}
