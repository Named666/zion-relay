/* nip86 - NIP-86 relay management API (JSON-RPC over HTTP, NIP-98 auth).
 *
 * See nip86.c for the method set, the precedence of the write policy and
 * the threading. The core reaches it only through the plugin hooks
 * (http_match / http_serve, ip_blocked, commit_check, accept_publish);
 * NIP-11 and NIP-43 consult the management state through the calls below.
 * Every call is safe from any thread unless noted. */
#ifndef NIP86_H_
#define NIP86_H_

#include <stdbool.h>
#include <stddef.h>
#include "zionrelay.h"
#include "nip_plugin.h"

/* The HTTP API is served (nip86 = auto, an admin, and a public URL).
 * Durable management state is still loaded and enforced when this is false. */
bool nip86_enabled(void);

/* ---- HTTP (the backend, through the plugin's http_match / http_serve) ---- */
typedef nip_http_request_t nip86_request_t;
typedef nip_http_reply_fn nip86_reply_fn;

/* ---- policy (NIP-11, NIP-43) ---- */
/* File, config, legacy database and owner-list bans. NULL if admitted. */
const char *nip86_pubkey_ban_reason(const char *pk);
/* NIP-86 lets this event past a members-only gate: its id or author is on
 * the allow list, or the author is a NIP-86 admin. */
bool nip86_write_allowed(const event_t *ev);
/* Some NIP-86 list restricts who or what may publish (NIP-11 restricted_writes). */
bool nip86_writes_restricted(void);

/* ---- NIP-43 ---- */
bool nip86_claim_ok(const char *code);         /* an invite code created with createclaim */
/* cb(role id) for each role assigned to pk (writer thread, NIP-43 lock held). */
void nip86_member_roles(const char *pk, void (*cb)(const char *role, void *arg), void *arg);

/* ---- NIP-11 ---- */
enum { NIP86_INFO_NAME, NIP86_INFO_DESCRIPTION, NIP86_INFO_ICON };
/* The value set by changerelayname / description / icon (malloc'd), or
 * NULL when none is set (the config value applies). */
char *nip86_info_override(int field);

#endif /* NIP86_H_ */
