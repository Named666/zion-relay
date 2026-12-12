#include "nip_registry.h"

#define NIP_URL(n) "https://github.com/nostr-protocol/nips/blob/master/" n ".md"

/* Ascending by number. A NIP that only constrains clients is not
 * advertised (NIP-11: "Client-side NIPs SHOULD NOT be advertised"); the
 * relay still stores and serves its events like any other. Numbers whose
 * text moved into NIP-01 unchanged (12, 16, 20, 33) stay advertised: the
 * behavior is there and older clients and directories look for them. */
static const nip_info_t rows[] = {
    { 1,  "Basic protocol flow description", NIP_URL("01"), NIP_WHEN_ALWAYS, "" },
    { 2,  "Follow List", NIP_URL("02"), NIP_WHEN_ALWAYS, "kind 3 is replaceable: the newest list per author replaces the older ones" },
    { 3,  "OpenTimestamps Attestations for Events", NIP_URL("03"), NIP_WHEN_NEVER,
      "kind 1040 stored and queryable by #e / #k; proofs are not verified (clients verify). Client-side, unrecommended" },
    { 5,  "Mapping Nostr keys to DNS-based internet identifiers", NIP_URL("05"), NIP_WHEN_VERIFIED,
      "client-side NIP with no relay requirement, so advertised only while the opt-in verified-users policy (nostr-rs-relay's verified_users) gates writes; otherwise kind 0 nip05 fields are stored as published" },
    { 9,  "Event Deletion Request", NIP_URL("09"), NIP_WHEN_ALWAYS, "" },
    { 11, "Relay Information Document", NIP_URL("11"), NIP_WHEN_ALWAYS, "" },
    { 12, "Generic Tag Queries", NIP_URL("12"), NIP_WHEN_ALWAYS, "moved to NIP-01: #<letter> filters on all 52 single-letter tags" },
    { 13, "Proof of Work", NIP_URL("13"), NIP_WHEN_ALWAYS, "min_pow_difficulty" },
    { 15, "Nostr Marketplace", NIP_URL("15"), NIP_WHEN_NEVER,
      "now the client-side Marketplace NIP (unrecommended). The old NIP-15 (EOSE) is NIP-01 EOSE" },
    { 16, "Event Treatment", NIP_URL("16"), NIP_WHEN_ALWAYS, "moved to NIP-01: replaceable and ephemeral kinds" },
    { 17, "Private Direct Messages", NIP_URL("17"), NIP_WHEN_AUTH,
      "gift wraps accepted only from an authenticated sender every p-tag user follows (stored kind 3), served only to the p-tag users; more than one recipient only from a trusted sender; kinds 13 / 14 refused; kind 4 (NIP-04) refused unless allow_kind4 = 1" },
    { 20, "Command Results", NIP_URL("20"), NIP_WHEN_ALWAYS, "moved to NIP-01: OK with machine-readable prefixes" },
    { 22, "Comment", NIP_URL("22"), NIP_WHEN_NEVER,
      "now the client-side Comment NIP (kind 1111; #K/#E/#A/#I filters work). The old NIP-22 (created_at limits) is created_at_lower_limit / created_at_upper_limit" },
    { 28, "Public Chat", NIP_URL("28"), NIP_WHEN_NEVER,
      "kinds 40-44 stored and queryable; every kind 41 is kept (the spec allows, not requires, keeping only the newest). Client-side, unrecommended" },
    { 29, "Relay-based Groups", NIP_URL("29"), NIP_WHEN_RELAY_KEY, "" },
    { 33, "Parameterized Replaceable Events", NIP_URL("33"), NIP_WHEN_ALWAYS, "moved to NIP-01 as addressable events" },
    { 40, "Expiration Timestamp", NIP_URL("40"), NIP_WHEN_ALWAYS, "" },
    { 42, "Authentication of clients to relays", NIP_URL("42"), NIP_WHEN_AUTH, "" },
    { 43, "Relay Access Metadata and Requests", NIP_URL("43"), NIP_WHEN_NIP43, "" },
    { 45, "Counting results", NIP_URL("45"), NIP_WHEN_ALWAYS, "with HyperLogLog" },
    { 50, "Search Capability", NIP_URL("50"), NIP_WHEN_SEARCH, "eventually consistent (docs/PERF-REFACTOR.md 8)" },
    { 59, "Gift Wrap", NIP_URL("59"), NIP_WHEN_AUTH, "the wrap's author is a throwaway key: the authenticated connection is the sender (NIP-17 note)" },
    { 62, "Request to Vanish", NIP_URL("62"), NIP_WHEN_ALWAYS, "" },
    { 67, "EOSE Completeness Hint", NIP_URL("67"), NIP_WHEN_ALWAYS, "" },
    { 70, "Protected Events", NIP_URL("70"), NIP_WHEN_ALWAYS, "" },
    { 77, "Negentropy Syncing", NIP_URL("77"), NIP_WHEN_SYNC, "" },
    { 86, "Relay Management API", NIP_URL("86"), NIP_WHEN_NIP86, "" },
    { 91, "AND filters", "https://github.com/nostr-protocol/nips/pull/2252", NIP_WHEN_ALWAYS,
      "&<letter> filters, at most 32 & values per filter; #<letter>& accepted (nostr-rs-relay). Text: open PR #2252 @ b93bda29 (merged, then reverted, as #1365)" },
};

const nip_info_t *nip_registry(size_t *count) {
    *count = sizeof(rows) / sizeof(rows[0]);
    return rows;
}

const char *nip_when_text(nip_when_t when) {
    switch (when) {
    case NIP_WHEN_ALWAYS:    return "yes";
    case NIP_WHEN_AUTH:      return "when nip42 != 0 (default 1)";
    case NIP_WHEN_SEARCH:    return "when search = 1 (default)";
    case NIP_WHEN_RELAY_KEY: return "with the relay key (relay_secret_key_file, else the nsec.key generated beside the config: always)";
    case NIP_WHEN_NIP43:     return "when nip43 = 1 and nip42 != 0 (the relay key is always there)";
    case NIP_WHEN_SYNC:      return "when sync_enabled = 1 (default 0)";
    case NIP_WHEN_NIP86:     return "when the API is active (nip86 = auto with an admin and a URL)";
    case NIP_WHEN_VERIFIED:  return "when verified_users_mode = enabled (default disabled)";
    case NIP_WHEN_NEVER:     return "no";
    }
    return "no";
}
