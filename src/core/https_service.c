#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "https_service.h"
#include "https_get.h"
#include "acquire_tls.h"

#define UA "zionrelay-nip05"

/* Fails closed: with acquire_tls_insecure on, the trust store is shared and
 * would accept any certificate for these lookups too. */
static bool https_prepare(const char *ca_file) {
    if (!aq_tls_init(ca_file, false)) return false;
    if (aq_tls_is_insecure()) {
        fprintf(stderr, "https: acquire_tls_insecure = 1 would also disable certificate checks here; refusing\n");
        aq_tls_cleanup();
        return false;
    }
    return true;
}

static bool https_do_get(const char *host, const char *connect_to, const char *path, int timeout_ms,
                         size_t max_body, bool allow_private, char **body, size_t *len) {
    https_resp_t r;
    char err[96];
    if (!https_get(host, connect_to, path, timeout_ms, max_body, allow_private, UA, &r, err, sizeof err)) {
        fprintf(stderr, "https: GET %s%s: %s\n", host, path, err);
        return false;
    }
    if (r.status != 200) {
        fprintf(stderr, "https: GET %s%s: status %d\n", host, path, r.status);
        free(r.body);
        return false;
    }
    *body = r.body;
    *len = r.len;
    return true;
}

const nip_https_service_t core_https_service = { https_prepare, https_do_get, aq_tls_cleanup };
