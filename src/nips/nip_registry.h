#ifndef NIP_REGISTRY_H_
#define NIP_REGISTRY_H_

#include <stddef.h>

/* ============================================================================
 * NIP registry: one row per NIP this relay implements or deliberately
 * handles, with its official title and specification URL. NIP-11
 * supported_nips is generated from it (nip11.c evaluates `when` against the
 * running config) and NIPS.md carries the same table, printed by
 * `nostrogotho --nips-markdown` and checked by tests/test_nip_registry.py,
 * so the code, the info document and the docs cannot drift apart.
 *
 * Plain data (no config access): this file sits in the core layer, so
 * main.c can print it; evaluating a condition is nip11.c's job.
 * ============================================================================ */

typedef enum {
    NIP_WHEN_ALWAYS,        /* advertised unconditionally */
    NIP_WHEN_AUTH,          /* nip42 != 0 */
    NIP_WHEN_SEARCH,        /* search != 0 */
    NIP_WHEN_RELAY_KEY,     /* a relay key loaded (relay_secret_key_file or the generated nsec.key) */
    NIP_WHEN_NIP43,         /* nip43 = 1, nip42 != 0 and a relay key */
    NIP_WHEN_SYNC,          /* sync_enabled = 1 */
    NIP_WHEN_NIP86,         /* the NIP-86 API is active */
    NIP_WHEN_VERIFIED,      /* verified_users_mode = enabled (NIP-05 gates writes) */
    NIP_WHEN_NEVER          /* handled, but not advertised (see note) */
} nip_when_t;

typedef struct {
    int nip;                /* NIP number */
    const char *title;      /* official title (nips README / the file) */
    const char *url;        /* official text */
    nip_when_t when;        /* when it appears in NIP-11 supported_nips */
    const char *note;       /* one line for the docs table */
} nip_info_t;

/* The rows, ascending by NIP number. */
const nip_info_t *nip_registry(size_t *count);

/* Text for a condition, as the docs table shows it. */
const char *nip_when_text(nip_when_t when);

#endif /* NIP_REGISTRY_H_ */
