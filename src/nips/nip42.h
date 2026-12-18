#ifndef NIP42_H_
#define NIP42_H_

#include <stdbool.h>
#include <time.h>
#include "json_lite.h"
#include "relay_conn.h"
#include "zionrelay.h"

/* Create and track a NIP-42 challenge for a newly opened connection. */
bool nip42_open(relay_conn_t *connection, char challenge[17]);
/* Send ["AUTH", <challenge>], opening a challenge if the connection has
 * none (used with auth-required: answers, since the client may have ignored
 * the first challenge). */
void nip42_send_challenge(relay_conn_t *connection);
/* Config nip42 (default 1): AUTH offered. Off: send_challenge is a no-op
 * and no connection ever has an authenticated pubkey. */
bool nip42_enabled(void);
/* "auth-required" when AUTH is offered, else "restricted" (CLOSED/OK prefix). */
const char *nip42_deny_prefix(void);
/* Discard all authentication state when a connection closes. */
void nip42_close(relay_conn_t *connection);
/* Return the authenticated pubkey for a connection, or NULL when unauthenticated. */
const char *nip42_authenticated_pubkey(relay_conn_t *connection);
bool nip42_has_challenge(relay_conn_t *connection);   /* a challenge was issued on this connection */
/* Validate and record a NIP-42 authentication event: NULL on success,
 * else the NIP-01 reason for OK false. service_url "" accepts any ws(s)://
 * relay tag (relay_url unset; the per-connection challenge still binds the
 * event to this relay). */
const char *nip42_authenticate(relay_conn_t *connection, const event_t *event,
                               const char *service_url, time_t now);

#endif /* NIP42_H_ */
