#include "nip17.h"
#include "event_tags.h"
#include "nip_plugin.h"
#include "nip42.h"
#include "json_lite.h"
#include "ng_config.h"
#include "wot.h"
#include "ratelimit.h"
#include "storage.h"
#include <stdio.h>
#include <string.h>

/* Restricted-read kinds: NIP-04 DMs (4) and NIP-59 gift wraps (1059,
 * 21059), as strfry's default restrictedReadKinds "4,1059" and
 * nostr-rs-relay's nip42_dms. */
bool nip17_restricted_kind(int kind) { return kind == 4 || kind == 1059 || kind == 21059; }

/* Delivered only to the conversation's participants, authenticated (XΞS t93u:
 * "DMs between User 1 and User 2 should only be retrievable by those two").
 * Kind 4 is signed by its sender: the participants are the author and the
 * "p" recipients. A gift wrap (1059 / 21059) is signed by a throwaway key
 * (NIP-59), which identifies no one: its participants are only the "p"
 * recipients (NIP-17: one wrap per recipient, plus one to the sender). This is
 * strfry restrictReadToInvolvedPubkey for kind 4, and NIP-17's "only serving
 * kind:1059 events to users p-tagged on the event" for the wraps. */
bool nip17_can_deliver(const event_t *event, const char *authenticated_pubkey) {
    if (!nip17_restricted_kind(event->kind)) return true;
    if (!authenticated_pubkey) return false;
    if (event->kind == 4 && strcmp(event->pubkey, authenticated_pubkey) == 0) return true;
    return event_has_tag(event, "p", authenticated_pubkey);
}

/* ============================================================================
 * NIP-17: Private Direct Messages (plugin registration)
 *
 * Gift-wrapped events (kinds 1059 / 21059) are only delivered to the "p"-tag
 * recipient after NIP-42 authentication. Unauthenticated subscribers querying
 * gift-wrap kinds additionally get a fresh NIP-42 AUTH challenge plus the
 * NIP-67 "auth" completeness hint on EOSE.
 * ============================================================================ */

static bool nip17_plugin_can_deliver(const event_t *event, relay_conn_t *connection,
                                     void *ctx) {
    (void) ctx;
    return nip17_can_deliver(event, nip42_authenticated_pubkey(connection));
}

static bool nip17_filter_targets_gift_wraps(const filter_t *filter) {
    for (size_t i = 0; i < filter->kinds_count; i++) {
        if (nip17_restricted_kind(filter->kinds[i])) return true;
    }
    return false;
}

/* The filter's "authors" are exactly [pubkey]. */
static bool nip17_filter_only_author(const filter_t *filter, const char *pubkey) {
    return filter->authors_count == 1 && strcmp(filter->authors[0], pubkey) == 0;
}

/* The filter's "#p" values are exactly [pubkey]. */
static bool nip17_filter_only_p(const filter_t *filter, const char *pubkey) {
    bool found = false;
    for (size_t t = 0; t < filter->tags_count; t++) {
        const tag_t *tag = &filter->tags[t];
        if (strcmp(tag->elements[0], "p") != 0) continue;
        if (tag->count != 2 || strcmp(tag->elements[1], pubkey) != 0) return false;
        found = true;
    }
    return found;
}

/* COUNT is gated like REQ delivery (NIP-45 "Relay refuses to count"):
 * gift wraps are counted only for their authenticated recipient, and a
 * filter without kinds does not count anyone's gift wraps. */
static bool nip17_plugin_accept_query(relay_conn_t *connection, filter_t *filters, size_t count,
                                      bool is_count, char *reason, size_t reason_size, void *ctx) {
    (void) ctx;
    const char *me = nip42_authenticated_pubkey(connection);
    if (!is_count) {
        /* NIP-42 flow: a subscription to gift wraps before AUTH is closed
         * with "auth-required:" and a fresh challenge; after AUTH only the
         * recipient's own wraps are delivered (can_deliver). */
        for (size_t i = 0; i < count && !me; i++) {
            if (!nip17_filter_targets_gift_wraps(&filters[i])) continue;
            nip42_send_challenge(connection);
            snprintf(reason, reason_size, "%s: we can't serve DMs to unauthenticated users", nip42_deny_prefix());
            return false;
        }
        return true;
    }
    for (size_t i = 0; i < count; i++) {
        filter_t *f = &filters[i];
        if (!nip17_filter_targets_gift_wraps(f)) {
            if (f->kinds_count == 0) f->hide_gift_wraps = true;
            continue;
        }
        if (!me) {
            nip42_send_challenge(connection);
            snprintf(reason, reason_size, "%s: cannot count other people's DMs", nip42_deny_prefix());
            return false;
        }
        if (!nip17_filter_only_p(f, me) && !nip17_filter_only_author(f, me)) {
            snprintf(reason, reason_size, "restricted: DMs and gift wraps can only be counted with \"#p\" or \"authors\": [<your pubkey>]");
            return false;
        }
    }
    return true;
}

/* Before EOSE (NIP-67 "auth" hint), called only when rows were withheld:
 * explicit restricted kinds were already refused by accept_query, so this
 * is a kind-less filter from an unauthenticated client. The challenge is
 * sent here, before the EOSE (strfry issue 287, option 1). */
static bool nip17_plugin_eose_auth_hint(relay_conn_t *connection,
                                        const filter_t *filters, size_t count,
                                        void *ctx) {
    (void) ctx;
    if (!nip42_enabled() || nip42_authenticated_pubkey(connection)) return false;
    for (size_t i = 0; i < count; i++) {
        if (filters[i].kinds_count == 0) { nip42_send_challenge(connection); return true; }
    }
    return false;
}

/* ---- who may send a DM (XΞS t92u, t93u) -------------------------------------
 * "Users should ONLY receive DMs from people they follow AFTER they have
 * authenticated the connection." A DM - kind 4 (NIP-04), kind 1059 or
 * 21059 (NIP-59 gift wrap, the NIP-17 transport) - is accepted only when:
 *   1. the publishing connection is NIP-42 authenticated as A (else
 *      "auth-required:" with a challenge: the client AUTHs and retries);
 *   2. kind 4: the event's author is A (a gift wrap's author is a throwaway
 *      key, so the authenticated connection is the only sender identity);
 *   3. it names its recipients in "p" tags, and every "p" user X other than A
 *      follows A (X's stored kind 3 lists A), else "restricted:";
 *   4. kind 4 only when allow_kind4 = 1 (NIP-04 is deprecated, XΞS t94u);
 *   5. more than one "p" user other than A only when A is a trusted sender
 *      (wot_sender_trusted: owner, admin, allowed author, NIP-43 member, and
 *      with wot = on whom the snapshot accepts), else "restricted:" (XΞS t94u).
 * Rule 3 is the base rule applied to each user the event is addressed to:
 * a stored event is served to every "p" user (nip17_can_deliver), and the
 * wrap's author says nothing about the sender, so an event that reached one
 * user who does not follow A would break "receive only from people they
 * follow". NIP-17 and NIP-04 events have exactly one "p" tag (NIP-17 sends
 * one wrap per recipient, plus one to the sender: a group of N is N events),
 * so for them rule 3 is one lookup and no limit on recipients exists. A
 * nonstandard event with several "p" tags is admitted only from a trusted
 * sender and only if all of them qualify; its work is one indexed read per
 * "p" tag, bounded by max_event_tags.
 * The same rule with wot = on or off, for every recipient (not only the
 * owner). The ban list applies to A as to any author. Imported events
 * (acquire, mirror) have no authenticated sender, so DMs are never imported.
 * Kind 13 (seal) and 14 (chat message) only travel inside a gift wrap:
 * refused. docs/RELEASE-NOTES-trust.md section 1 has the reasoning. */

static storage_context_t *store;

static void nip17_plugin_init(storage_context_t *storage, void *ctx) { (void) ctx; store = storage; }

/* scan_records' callback takes no argument: the question lives per thread
 * (accept_publish runs on the connection's worker). */
typedef struct { const char *who; bool listed, has_list; } follow_q_t;
static __thread follow_q_t *fq;

static void on_follow_list(const char *json, const event_t *ev) {
    (void) json;
    if (!fq || !ev || ev->kind != 3) return;
    fq->has_list = true;
    if (event_has_tag(ev, "p", fq->who)) fq->listed = true;
}

/* 1 X's newest stored kind 3 lists A, 0 it does not, -1 X has no stored kind 3, -2 database error. */
static int follows(const char *x, const char *a) {
    if (!store || !store->scan_records) return -2;
    char *authors[1] = { (char *) x };
    int kind = 3;
    filter_t f;
    memset(&f, 0, sizeof f);
    f.kinds = &kind; f.kinds_count = 1;
    f.authors = authors; f.authors_count = 1;
    follow_q_t q = { a, false, false };
    bool over = false;
    fq = &q;
    ng_status_t rc = store->scan_records(&f, 1, on_follow_list, &over);
    fq = NULL;
    if (rc != NG_OK) return -2;
    return q.listed ? 1 : q.has_list ? 0 : -1;
}

/* The next "p" tag of the event's tags at *off (0 at the start): 1 and its value in x, 0 at the end, -1 for a
 * "p" tag whose value is not 64 lowercase hex. */
static jstr_t tags_of(const event_t *event) { return jl_str(event->tags_json); }
static int next_p(jstr_t tags, size_t *off, char x[65]) {
    jstr_t key, tag;
    while ((*off = jl_next(tags, *off, &key, &tag)) != 0) {
        jstr_t el;
        size_t o = jl_next(tag, 0, NULL, &el);
        if (!o || !jl_tok_eq(el, "p")) continue;
        bool hex = jl_next(tag, o, NULL, &el) && el.len == 66 && el.buf[0] == '"';
        for (size_t i = 1; hex && i <= 64; i++) hex = (el.buf[i] >= '0' && el.buf[i] <= '9') || (el.buf[i] >= 'a' && el.buf[i] <= 'f');
        if (!hex) return -1;
        memcpy(x, el.buf + 1, 64); x[64] = '\0';
        return 1;
    }
    return 0;
}

bool nip17_dm_admit(relay_conn_t *connection, const event_t *event, char *reason, size_t reason_size) {
    if (event->kind == 13 || event->kind == 14) {
        snprintf(reason, reason_size, "invalid: kind %d travels only inside a gift wrap (NIP-17, NIP-59); publish the kind 1059 wrap",
                 event->kind);
        return false;
    }
    if (!nip17_restricted_kind(event->kind)) return true;
    if (event->kind == 4 && !ng_info()->allow_kind4) {
        /* haven refuses kind 4 the same way ("only gift wrapped DMs are supported") */
        snprintf(reason, reason_size, "blocked: kind 4 (NIP-04) DMs are deprecated and disabled here; send a NIP-17 gift wrap (kind 1059) instead");
        return false;
    }
    if (!nip42_enabled()) {
        snprintf(reason, reason_size, "restricted: this relay accepts DMs only from authenticated senders, and AUTH is off here");
        return false;
    }
    const char *me = nip42_authenticated_pubkey(connection);
    if (!me) {
        nip42_send_challenge(connection);
        snprintf(reason, reason_size, "auth-required: DMs are accepted only from an authenticated sender; AUTH and send again");
        return false;
    }
    if (event->kind == 4 && strcmp(event->pubkey, me) != 0) {
        snprintf(reason, reason_size, "restricted: a kind 4 DM must be signed by the authenticated sender");
        return false;
    }
    if (rl_pubkey_banned(me)) {
        snprintf(reason, reason_size, "blocked: this pubkey is banned from this relay");
        return false;
    }
    /* pass 1: every "p" tag is 64 lowercase hex; count the recipients other than A */
    int n = 0, others = 0;
    char x[65];
    size_t off = 0;
    int pr;
    while ((pr = next_p(tags_of(event), &off, x)) > 0) {
        n++;
        if (strcmp(x, me) != 0) others++;
    }
    if (pr < 0 || n == 0) {
        snprintf(reason, reason_size, "invalid: a DM names its recipients in \"p\" tags (64-char hex)");
        return false;
    }
    /* more than one recipient is not a standard DM (NIP-17: one wrap per recipient): only a trusted sender (XΞS t94u) */
    if (others > 1 && !wot_sender_trusted(me)) {
        snprintf(reason, reason_size, "restricted: a DM to several recipients in one event is accepted only from a trusted sender; send one gift wrap per recipient (NIP-17)");
        return false;
    }
    /* pass 2: every other "p" user follows A */
    off = 0;
    while (next_p(tags_of(event), &off, x) > 0) {
        if (!strcmp(x, me)) continue;                      /* your own copy (NIP-17 sends one to yourself) */
        int f = follows(x, me);
        if (f == 1) continue;
        if (f == -2) snprintf(reason, reason_size, "error: could not read the recipient's follow list; try again");
        else if (f == -1) snprintf(reason, reason_size, "restricted: recipient %.16s... has no follow list here; they receive DMs only from people they follow", x);
        else snprintf(reason, reason_size, "restricted: recipient %.16s... does not follow you; they receive DMs only from people they follow", x);
        return false;
    }
    return true;
}

static bool nip17_plugin_accept_publish(relay_conn_t *connection, const event_t *event,
                                        char *reason, size_t reason_size, void *ctx) {
    (void) ctx;
    return nip17_dm_admit(connection, event, reason, reason_size);
}

static bool nip17_plugin_cache_unsafe(const event_t *event, void *ctx) {
    (void) ctx;
    return nip17_restricted_kind(event->kind);       /* recipients only */
}

static nip_plugin_t nip17_plugin = {
    .name = "nip17",
    .init = nip17_plugin_init,
    .cache_unsafe = nip17_plugin_cache_unsafe,
    .accept_publish = nip17_plugin_accept_publish,
    .can_deliver = nip17_plugin_can_deliver,
    .accept_query = nip17_plugin_accept_query,
    .eose_auth_hint = nip17_plugin_eose_auth_hint,
};

__attribute__((constructor)) static void nip17_register_at_startup(void) {
    nip_plugin_register(&nip17_plugin);
}