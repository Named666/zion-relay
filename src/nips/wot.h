/* wot - web of trust write policy (see wot.c, docs/WOT.md). */
#ifndef WOT_H_
#define WOT_H_

#include <stdbool.h>
#include <stddef.h>

/* wot_depth > 0: only trusted authors (and the exemptions) may publish. */
bool wot_enforced(void);
/* The hop of a 64-hex key in the current snapshot: 1 root, 2 follow,
 * 3 follow of follows, 0 not trusted, -1 no snapshot. Any thread. */
int wot_hop(const char *pk);

typedef struct {
    size_t trusted, roots, follows, fof, lists, missing, bytes;
    long long built_at;
    unsigned build_ms;
    unsigned long long builds, refused;
} wot_stats_t;
void wot_stats(wot_stats_t *out);

#endif /* WOT_H_ */
