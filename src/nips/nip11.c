#include "nip11.h"
#include "nip_plugin.h"
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "json_util.h"
#include "ng_config.h"
#include "crypto.h"
#include "nip86.h"
#include "wot.h"
#include "nip05.h"
#include "nip_registry.h"
#include "dsht.h"

/* ============================================================================
 * NIP-11: Relay Information Document
 *
 * The supported_nips list is derived from the NIPs actually wired into the
 * server and every field from the running config (ng_cfg()), rendered per
 * request (NIP-11 requests are rare), so a config reload shows at once.
 * Keeping protocol claims next to their implementations prevents the
 * document from drifting out of sync with the code.
 * ============================================================================ */

/* supported_nips: the registry rows (nip_registry.c) whose condition holds
 * under the running config. name / description / icon: a NIP-86 change
 * (changerelayname, ...) wins over the config value until it is set back
 * to "". */
static bool nip_when_on(nip_when_t when) {
    const ng_config_t *cfg = ng_cfg();
    switch (when) {
    case NIP_WHEN_ALWAYS:    return true;
    case NIP_WHEN_AUTH:      return cfg->info.nip42 != 0;
    case NIP_WHEN_SEARCH:    return cfg->limits.search != 0;
    case NIP_WHEN_RELAY_KEY: return crypto_relay_pubkey() != NULL;
    case NIP_WHEN_NIP43:     return cfg->info.nip43 && cfg->info.nip42 && crypto_relay_pubkey();
    case NIP_WHEN_SYNC:      return cfg->limits.sync_enabled != 0;
    case NIP_WHEN_NIP86:     return nip86_enabled();
    case NIP_WHEN_VERIFIED:  return nip05_enforced();
    case NIP_WHEN_NEVER:     return false;
    }
    return false;
}

static void key_str(json_builder_t *b, const char *key, const char *value) {
    if (value && *value) json_builder_object_key_string(b, key, value);
}

/* "a, b,c" -> ["a","b","c"] under key (omitted when empty). */
static void key_list(json_builder_t *b, const char *key, const char *csv) {
    if (!csv || !*csv) return;
    json_builder_object_key(b, key);
    json_builder_start_array(b);
    const char *p = csv;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        const char *e = p;
        while (*e && *e != ',') e++;
        const char *t = e;
        while (t > p && t[-1] == ' ') t--;
        if (t > p) {
            char item[256];
            size_t n = (size_t) (t - p) < sizeof(item) ? (size_t) (t - p) : sizeof(item) - 1;
            memcpy(item, p, n); item[n] = '\0';
            json_builder_append_string(b, item);
        }
        p = e;
    }
    json_builder_end_array(b);
}

char *nip11_render(void) {
    const ng_config_t *cfg = ng_cfg();
    const ng_relay_info_t *info = &cfg->info;
    const ng_limits_t *lim = &cfg->limits;
    json_builder_t b;
    json_builder_start(&b);
    json_builder_start_object(&b);
    char *name = nip86_info_override(NIP86_INFO_NAME), *desc = nip86_info_override(NIP86_INFO_DESCRIPTION),
         *icon = nip86_info_override(NIP86_INFO_ICON);
    key_str(&b, "name", name ? name : info->name);
    key_str(&b, "description", desc ? desc : info->description);
    key_str(&b, "banner", info->banner);
    key_str(&b, "icon", icon ? icon : info->icon);
    free(name); free(desc); free(icon);
    key_str(&b, "pubkey", info->pubkey);
    key_str(&b, "self", info->self);
    dsht_advertise(&b);
    key_str(&b, "contact", info->contact);
    json_builder_object_key(&b, "supported_nips");
    json_builder_start_array(&b);
    size_t n_rows;
    const nip_info_t *rows = nip_registry(&n_rows);     /* ascending: the array comes out sorted */
    for (size_t i = 0; i < n_rows; i++)
        if (nip_when_on(rows[i].when)) json_builder_append_number(&b, rows[i].nip);
    json_builder_end_array(&b);
    key_str(&b, "software", info->software);
    key_str(&b, "version", info->version);
    key_str(&b, "terms_of_service", info->terms_of_service);
    key_str(&b, "payments_url", info->payments_url);
    /* Removed from 11.md in nips b914aef (2026-02-14); still rendered when
     * an operator sets them (clients MUST ignore unknown fields). */
    key_str(&b, "privacy_policy", info->privacy_policy);
    key_str(&b, "posting_policy", info->posting_policy);
    key_list(&b, "relay_countries", info->relay_countries);
    key_list(&b, "language_tags", info->language_tags);
    key_list(&b, "tags", info->tags);
    json_builder_object_start_nested(&b, "limitation");
    json_builder_object_key_number(&b, "max_message_length", (long long) lim->max_message_length);
    json_builder_object_key_number(&b, "max_subscriptions", lim->max_subscriptions);
    json_builder_object_key_number(&b, "max_filters", lim->max_filters);   /* enforced; dropped from 11.md in 611b635 */
    json_builder_object_key_number(&b, "max_limit", lim->max_limit);
    json_builder_object_key_number(&b, "max_subid_length", lim->max_subid_length);
    json_builder_object_key_number(&b, "max_event_tags", lim->max_event_tags);
    json_builder_object_key_number(&b, "max_content_length", (long long) lim->max_content_length);
    json_builder_object_key_number(&b, "min_pow_difficulty", info->min_pow_difficulty);
    json_builder_object_key_bool(&b, "auth_required", false);
    json_builder_object_key_bool(&b, "payment_required", false);
    /* 11.md: a condition users must meet to write, "including ...
     * min_pow_difficulty"; ordinary anti-spam does not count. */
    json_builder_object_key_bool(&b, "restricted_writes", (info->nip43 && info->members_only) || nip86_writes_restricted() || nip05_enforced() || wot_enforced() ||
                                                          info->min_pow_difficulty > 0);
    /* Seconds before / after now an accepted created_at may lie; 0 = no
     * limit, so the key is left out (a 0 would read as "now only"). */
    if (info->created_at_lower_limit > 0)
        json_builder_object_key_number(&b, "created_at_lower_limit", info->created_at_lower_limit);
    if (info->created_at_upper_limit > 0)
        json_builder_object_key_number(&b, "created_at_upper_limit", info->created_at_upper_limit);
    json_builder_object_key_number(&b, "default_limit", lim->default_limit);
    json_builder_end_object(&b);
    json_builder_end_object(&b);
    const char *j = json_builder_finish(&b);         /* [{...}]: the builder wraps an array */
    size_t n = j ? json_builder_length(&b) : 0;
    char *out = n >= 2 ? (char *) malloc(n - 1) : NULL;
    if (out) { memcpy(out, j + 1, n - 2); out[n - 2] = '\0'; }
    json_builder_free(&b);
    return out;
}

/* ============================================================================
 * Plugin registration: the core serves this document on HTTP requests with
 * an Accept: application/nostr+json header.
 * ============================================================================ */

static char *nip11_plugin_info_document(void *ctx) {
    (void) ctx;
    return nip11_render();
}

static nip_plugin_t nip11_plugin = {
    .name = "nip11",
    .info_document = nip11_plugin_info_document,
};

__attribute__((constructor)) static void nip11_register_at_startup(void) {
    nip_plugin_register(&nip11_plugin);
}
