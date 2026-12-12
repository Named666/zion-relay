#ifndef NIP17_H_
#define NIP17_H_
#include <stdbool.h>
#include "nostrogotho.h"
/* DMs only to the conversation's authenticated participants (kind 4: author
 * and "p" users; wraps: "p" users only). XΞS t93u. */
bool nip17_can_deliver(const event_t *event, const char *authenticated_pubkey);
/* Kinds readable only by an authenticated participant (4, 1059, 21059). */
bool nip17_restricted_kind(int kind);
/* Who may send a DM (XΞS t92u): kinds 4 / 1059 / 21059 only from a NIP-42
 * authenticated sender whom every "p" user follows (stored kind 3), however many
 * (more than one recipient other than the sender: only a trusted sender, XΞS t94u;
 * kind 4 only with allow_kind4 = 1);
 * kinds 13 / 14 refused. true admits; false fills reason (NIP-01 prefix).
 * Other kinds: true. Worker thread (reads the recipients' kind 3). */
struct relay_conn;
bool nip17_dm_admit(struct relay_conn *connection, const event_t *event, char *reason, size_t reason_size);
#endif /* NIP17_H_ */