/* wot - web of trust write policy (see wot.c, docs/WOT.md). */
#ifndef WOT_H_
#define WOT_H_

#include <stdbool.h>
#include <stddef.h>

/* wot = on (the default): only the web of trust (and the exemptions) may publish. */
bool wot_enforced(void);
/* The ring of a 64-hex key in the current graph: 0 the owner and NIP-86
 * admins, 1 their follows, 2..6 vouched, -1 not in it, -2 no snapshot yet. Any thread. */
int wot_level(const char *pk);
/* wot = on and the key's level is within wot_depth. */
bool wot_trusted(const char *pk);
/* A "highly trusted" sender (XΞS t94u): the owner, the relay's own key, a
 * NIP-86 admin or allowed author, a NIP-43 member, and (wot = on) every key
 * the snapshot accepts: rings 0..wot_depth, with wot_vouches. With wot = off
 * only the first group. One snapshot probe, any thread. */
bool wot_sender_trusted(const char *pk);

typedef struct {
    size_t in_graph, level[7], lists, missing, bytes;
    long long built_at;
    unsigned build_ms;
    unsigned long long builds, refused;
} wot_stats_t;
void wot_stats(wot_stats_t *out);

#endif /* WOT_H_ */
