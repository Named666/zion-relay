/* Backup placement uses clockwise distance and never counts the owner
 * against the requested number of other relays. */
#include "ring.h"
#include <stdio.h>

static bool check_ring(size_t members, size_t backups) {
    for (size_t owner = 0; owner < members; owner++) {
        for (size_t peer = 0; peer < members; peer++) {
            bool expected = peer == owner;
            for (size_t i = 1; i <= backups && i < members; i++)
                if (peer == (owner + i) % members) expected = true;
            if (ring_holds_range(members, peer, owner, backups) != expected) {
                fprintf(stderr, "wrong placement: members=%zu backups=%zu owner=%zu peer=%zu\n",
                        members, backups, owner, peer);
                return false;
            }
        }
    }
    return true;
}

int main(void) {
    for (size_t members = 1; members <= 17; members++)
        for (size_t backups = 0; backups <= 16; backups++)
            if (!check_ring(members, backups)) return 1;
    puts("PASS owner and clockwise neighbors for 1–17 members and 0–16 backups");
    return 0;
}
