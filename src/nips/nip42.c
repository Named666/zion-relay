#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <sys/random.h>
#include <errno.h>
#endif
#include "crypto.h"
#include "nip42.h"
#include "event_tags.h"
#include "nip_plugin.h"
#include "json_lite.h"
#include "json_util.h"
#include "ng_config.h"

typedef struct nip42_client {
    char challenge[17];
    char pubkey[MAX_PUBKEY_SIZE + 1];
} nip42_client_t;

/* Per-connection auth state lives in a relay_conn slot: O(1) lookup and no
 * shared list, so it is safe with connections spread across worker threads
 * (each connection's state is only touched by its pinned worker). */
static int nip42_slot = -1;

__attribute__((constructor)) static void nip42_slot_init(void) {
    nip42_slot = relay_conn_slot_alloc();
}

/* nip42_random_bytes - Fill a buffer with cryptographically-strong random
 * bytes. Uses BCryptGenRandom on Windows, getrandom(2) on Linux, and falls
 * back to /dev/urandom. Returns false if no source is available. */
static bool nip42_random_bytes(unsigned char *buf, size_t len) {
#ifdef _WIN32
    return BCryptGenRandom(NULL, buf, (ULONG)len,
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    size_t filled = 0;
#ifdef __linux__
    while (filled < len) {
        ssize_t n = getrandom(buf + filled, len - filled, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break; /* fall back to /dev/urandom */
        }
        filled += (size_t)n;
    }
#endif
    if (filled < len) {
        FILE *urandom = fopen("/dev/urandom", "rb");
        if (!urandom) return false;
        size_t got = fread(buf + filled, 1, len - filled, urandom);
        fclose(urandom);
        if (got != len - filled) return false;
    }
    return true;
#endif
}

static nip42_client_t *find_client(relay_conn_t *connection) {
    return (nip42_client_t *) relay_conn_get_slot(connection, nip42_slot);
}

bool nip42_open(relay_conn_t *connection, char challenge[17]) {
    unsigned char random[8];
    nip42_client_t *client = find_client(connection);
    bool fresh = client == NULL;
    if (fresh) client = calloc(1, sizeof(*client));
    if (!client || !nip42_random_bytes(random, sizeof(random))) {
        if (fresh) free(client);
        return false;
    }
    for (size_t index = 0; index < sizeof(random); index++) {
        snprintf(client->challenge + index * 2, 3, "%02x", random[index]);
    }
    if (fresh && !relay_conn_set_slot(connection, nip42_slot, client)) { free(client); return false; }
    memcpy(challenge, client->challenge, sizeof(client->challenge));
    return true;
}

void nip42_close(relay_conn_t *connection) {
    free(find_client(connection));
    relay_conn_set_slot(connection, nip42_slot, NULL);
}

bool nip42_has_challenge(relay_conn_t *connection) {
    nip42_client_t *client = find_client(connection);
    return client && client->challenge[0];
}

const char *nip42_authenticated_pubkey(relay_conn_t *connection) {
    nip42_client_t *client = find_client(connection);
    return client && client->pubkey[0] ? client->pubkey : NULL;
}

const char *nip42_authenticate(relay_conn_t *connection, const event_t *event,
                               const char *service_url, time_t now) {
    nip42_client_t *client = find_client(connection);
    if (!client) return "error: connection has no AUTH state";
    if (event->kind != 22242) return "invalid: AUTH event must be kind 22242";
    switch (check_event_status(event)) {
    case CHECK_EVENT_OK: break;
    case CHECK_EVENT_BAD_ID: return "invalid: event id does not match the event hash";
    case CHECK_EVENT_BAD_SIG: return "invalid: bad signature";
    default: return "invalid: malformed event";
    }
    if (llabs((long long) now - (long long) event->created_at) > 600)
        return "invalid: created_at must be within 10 minutes";
    if (!event_has_tag(event, "challenge", client->challenge))
        return "invalid: challenge tag does not match";
    if (!event_has_relay_tag(event, service_url ? service_url : ""))
        return "invalid: relay tag does not match this relay";
    strcpy(client->pubkey, event->pubkey);
    return NULL;
}

/* ============================================================================
 * NIP-42: Authentication of Clients to Relays (plugin registration)
 *
 * Participates in the relay lifecycle via the plugin hooks:
 *   - on_connect / on_disconnect: challenge state per connection
 *   - conn_save / conn_restore: that state across a live restart
 *   - on_message: consumes ["AUTH", <signed event>] messages
 *   - accept_publish: enforces the "-" (auth-required) tag policy
 * The relay URL (for the "relay" tag check) is relay_url of the running
 * config.
 * ============================================================================ */

/* NIP-42 (config nip42). 1 (default, as strfry and khatru): the challenge
 * is sent when something needs it - a refused restricted REQ/COUNT
 * ("auth-required:" CLOSED), a protected event (OK), rows withheld before
 * an EOSE ("auth" hint) - so anonymous clients and connection storms pay
 * nothing. 2: also on connect (nostr-rs-relay, HAVEN's private relays).
 * 0: off - AUTH is answered with a NOTICE, NIP-11 does not list 42, and
 * whatever needs an authenticated pubkey is refused with "restricted:" (a
 * client cannot fix it by authenticating) instead of "auth-required:". */
bool nip42_enabled(void) { return ng_info()->nip42 != 0; }
const char *nip42_deny_prefix(void) { return nip42_enabled() ? "auth-required" : "restricted"; }

/* Sends this connection's challenge, creating it on first need; an open
 * (unanswered) challenge is re-sent unchanged so an AUTH already in flight
 * for it still verifies (strfry does the same). */
void nip42_send_challenge(relay_conn_t *connection) {
    char challenge[17];
    if (!nip42_enabled()) return;
    nip42_client_t *client = find_client(connection);
    if (client && client->challenge[0]) memcpy(challenge, client->challenge, sizeof challenge);
    else if (!nip42_open(connection, challenge)) return;
    json_builder_t builder;
    json_builder_start(&builder);
    json_builder_append_string(&builder, "AUTH");
    json_builder_append_string(&builder, challenge);
    const char *j = json_builder_finish(&builder);
    nip_plugin_send_json(connection, j ? j : "[\"NOTICE\",\"error: server out of memory\"]");
    json_builder_free(&builder);
}

/* The JSON text t (a tags array) contains the tag ["-"] (whitespace allowed). */
static bool tags_text_protected(const char *t, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (t[i] != '[') continue;
        size_t j = i + 1;
        while (j < n && (t[j] == ' ' || t[j] == '\t' || t[j] == '\n' || t[j] == '\r')) j++;
        if (j + 3 > n || memcmp(t + j, "\"-\"", 3) != 0) continue;
        j += 3;
        while (j < n && (t[j] == ' ' || t[j] == '\t' || t[j] == '\n' || t[j] == '\r')) j++;
        if (j < n && t[j] == ']') return true;
    }
    return false;
}

/* NIP-70: a repost (kind 6 / 16) whose content embeds a protected event. */
static bool embeds_protected(const event_t *event) {
    if ((event->kind != 6 && event->kind != 16) || !event->content || !event->content_len) return false;
    jstr_t tags = jl_get_tok(jl_str(event->content), "$.tags");
    return tags.buf && tags_text_protected(tags.buf, tags.len);
}

/* NIP-70 protected events: an event tagged ["-"] is accepted only from an
 * authenticated (NIP-42) connection whose pubkey is the event author. */
static bool nip42_plugin_accept_publish(relay_conn_t *connection,
                                        const event_t *event,
                                        char *reason, size_t reason_size,
                                        void *ctx) {
    (void) ctx;
    if (embeds_protected(event)) {
        snprintf(reason, reason_size, "blocked: reposts must not embed a protected event");
        return false;
    }
    if (!event_has_tag(event, "-", NULL)) return true;

    const char *auth_pubkey = nip42_authenticated_pubkey(connection);
    if (!auth_pubkey && !nip42_enabled()) {
        snprintf(reason, reason_size, "restricted: protected events need NIP-42 AUTH, which this relay does not offer");
        return false;
    }
    if (!auth_pubkey) {
        nip42_send_challenge(connection);
        snprintf(reason, reason_size, "auth-required: this event may only be published by its author");
        return false;
    }
    if (strcmp(auth_pubkey, event->pubkey) != 0) {
        snprintf(reason, reason_size,
                 "restricted: this event may only be published by its author");
        return false;
    }
    return true;
}

static bool nip42_plugin_on_message(relay_conn_t *connection,
                                    json_value_t *values, size_t count,
                                    void *ctx) {
    (void) ctx;
    const char *method = json_array_get_string(values, count, 0);
    if (!method || strcmp(method, "AUTH") != 0) return false;
    if (!nip42_enabled()) {
        nip_plugin_send_status(connection, "NOTICE", NULL, false, "unsupported: this relay does not offer NIP-42 AUTH");
        return true;
    }

    if (count != 2 || values[1].type != JSON_TYPE_OBJECT) {
        nip_plugin_send_status(connection, "NOTICE", NULL, false, "invalid: AUTH needs one event");
        return true;
    }

    event_t event;
    time_t now = time(NULL);
    const char *bad = NULL;
    if (!json_parse_event_why(values[1].value.string_val, &event, &bad)) {
        nip_plugin_reject_event(connection, values[1].value.string_val, bad);
        return true;
    }

    const char *why;
    if (!nip42_authenticated_pubkey(connection) && !nip42_has_challenge(connection)) {
        nip42_send_challenge(connection);              /* lazy mode: none was issued yet */
        why = "invalid: no challenge was issued yet; use the one just sent";
    } else {
        why = nip42_authenticate(connection, &event, ng_info()->relay_url, now);
    }
    nip_plugin_send_status(connection, "OK", event.id, why == NULL, why ? why : "");
    event_release(&event);
    return true;
}

static void nip42_plugin_on_connect(relay_conn_t *connection, void *ctx) {
    (void) ctx;
    char challenge[17];
    if ((ng_info()->nip42 != 2 && !ng_dsht_enabled(&ng_cfg()->acquire.dsht)) ||
        !nip42_enabled() || !nip42_open(connection, challenge)) return;
    json_builder_t builder;
    json_builder_start(&builder);
    json_builder_append_string(&builder, "AUTH");
    json_builder_append_string(&builder, challenge);
    {
        const char *j = json_builder_finish(&builder);
        nip_plugin_send_json(connection, j ? j : "[\"NOTICE\",\"error: server out of memory\"]");
        json_builder_free(&builder);
    }
}

static void nip42_plugin_on_disconnect(relay_conn_t *connection, void *ctx) {
    (void) ctx;
    nip42_close(connection);
}

/* Live restart: the open challenge and the authenticated pubkey. */
static size_t nip42_plugin_conn_save(relay_conn_t *connection, unsigned char *buf, size_t cap, void *ctx) {
    (void) ctx;
    nip42_client_t *client = find_client(connection);
    if (!client || cap < sizeof(*client)) return 0;
    memcpy(buf, client, sizeof(*client));
    return sizeof(*client);
}

static void nip42_plugin_conn_restore(relay_conn_t *connection, const unsigned char *data, size_t len, void *ctx) {
    (void) ctx;
    if (len != sizeof(nip42_client_t) || find_client(connection)) return;
    nip42_client_t *client = malloc(sizeof(*client));
    if (!client) return;                        /* the client authenticates again */
    memcpy(client, data, sizeof(*client));
    client->challenge[sizeof(client->challenge) - 1] = '\0';
    client->pubkey[sizeof(client->pubkey) - 1] = '\0';
    if (!relay_conn_set_slot(connection, nip42_slot, client)) free(client);
}

static bool nip42_plugin_personalized(relay_conn_t *connection, void *ctx) {
    (void) ctx;
    return nip42_authenticated_pubkey(connection) != NULL;
}

static nip_plugin_t nip42_plugin = {
    .name = "nip42",
    .personalized = nip42_plugin_personalized,
    .on_connect = nip42_plugin_on_connect,
    .on_disconnect = nip42_plugin_on_disconnect,
    .conn_save = nip42_plugin_conn_save,
    .conn_restore = nip42_plugin_conn_restore,
    .on_message = nip42_plugin_on_message,
    .accept_publish = nip42_plugin_accept_publish,
};

__attribute__((constructor)) static void nip42_register_at_startup(void) {
    nip_plugin_register(&nip42_plugin);
}
