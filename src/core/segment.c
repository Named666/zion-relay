/* segment - see segment.h. */
#include "segment.h"
#include "relay_wire.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "crypto.h"
#include "json_lite.h"
#include "json_util.h"
#include "ngb_conn.h"
#include "ngb_workers.h"
#include "zionrelay.h"
#include "platform/ng_alloc.h"
#include "platform/ng_atomic.h"
#include "relay_conn_internal.h"
#include "ring.h"
#include "sqlite3.h"
#include "hex.h"

/* ------------------------------------------------------------ buffers --- */
typedef struct { char *b; size_t len, cap; bool bad; } sb_t;

static void sb_put(sb_t *s, const void *p, size_t n) {
    if (s->bad) return;
    if (s->len + n + 1 > s->cap) {
        size_t c = s->cap ? s->cap : 4096;
        while (c < s->len + n + 1) c *= 2;
        char *nb = (char *) realloc(s->b, c);
        if (!nb) { s->bad = true; return; }
        s->b = nb; s->cap = c;
    }
    memcpy(s->b + s->len, p, n);
    s->len += n;
    s->b[s->len] = '\0';
}
static void sb_str(sb_t *s, const char *z) { sb_put(s, z, strlen(z)); }
static void sb_num(sb_t *s, long long v) { char t[32]; int n = snprintf(t, sizeof t, "%lld", v); sb_put(s, t, (size_t) n); }
static void sb_hex(sb_t *s, const uint8_t *p, size_t n) {
    char t[129];
    if (n > 64) n = 64;
    hex_encode(p, n, t);
    sb_put(s, t, 2 * n);
}
static void sb_jstr(sb_t *s, const char *z, size_t n) {   /* JSON string (NIP-01 escapes) */
    sb_put(s, "\"", 1);
    size_t run = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char) z[i];
        const char *e = NULL; char u[8];
        if (c == '"') e = "\\\""; else if (c == '\\') e = "\\\\"; else if (c == '\n') e = "\\n";
        else if (c == '\r') e = "\\r"; else if (c == '\t') e = "\\t"; else if (c == '\b') e = "\\b";
        else if (c == '\f') e = "\\f";
        else if (c < 0x20) { snprintf(u, sizeof u, "\\u%04x", c); e = u; }
        if (e) { sb_put(s, z + i - run, run); run = 0; sb_str(s, e); } else run++;
    }
    sb_put(s, z + n - run, run);
    sb_put(s, "\"", 1);
}

static void hex32(const uint8_t k[32], char out[65]) { hex_encode(k, 32, out); }

static bool write_file(const char *path, const void *p, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(p, 1, n, f) == n;
    ok = fflush(f) == 0 && ok;
    return fclose(f) == 0 && ok;
}

static char *read_file(const char *path, size_t max, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    sb_t s = { 0 };
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
        sb_put(&s, buf, n);
        if (s.len > max) s.bad = true;
        if (s.bad) break;
    }
    fclose(f);
    if (s.bad) { free(s.b); return NULL; }
    if (!s.b) sb_put(&s, "", 0);
    *len = s.len;
    return s.b;
}

/* ------------------------------------------------------------- export --- */
typedef struct {
    const char *dir;
    sb_t piece, manifest_pieces, ids;
    size_t piece_events, pieces, bytes;
    bool first_piece, io_bad;
} exp_t;

static void flush_piece(exp_t *x) {
    if (!x->piece.len) return;
    uint8_t h[32]; char hx[65], path[4096];
    sha256((const uint8_t *) x->piece.b, x->piece.len, h);
    hex32(h, hx);
    snprintf(path, sizeof path, "%s/%s.piece", x->dir, hx);
    if (!write_file(path, x->piece.b, x->piece.len)) x->io_bad = true;
    sb_t *m = &x->manifest_pieces;
    if (!x->first_piece) sb_put(m, ",", 1);
    x->first_piece = false;
    sb_str(m, "{\"sha256\":\""); sb_str(m, hx); sb_str(m, "\",\"bytes\":"); sb_num(m, (long long) x->piece.len);
    sb_str(m, ",\"events\":"); sb_num(m, (long long) x->piece_events); sb_str(m, "}");
    x->bytes += x->piece.len;
    x->pieces++;
    x->piece.len = 0; x->piece_events = 0;
}

ng_status_t segment_export(const char *db_path, int bits, uint32_t shard, const char *dir, segment_info_t *out) {
    if (bits < 0 || bits > RING_MAX_BITS || (bits < 32 && shard >= (1u << bits) && !(bits == 0 && shard == 0)))
        return NG_E_RANGE;
    char mpath[4096];
    snprintf(mpath, sizeof mpath, "%s/manifest.json", dir);
    if (mkdir(dir, 0755) != 0 && errno != EEXIST) return NG_E_IO;
    struct stat stt;
    if (stat(mpath, &stt) == 0) return NG_E_INVALID;            /* never overwrite a segment */
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) { sqlite3_close(db); return NG_E_IO; }
    sqlite3_busy_timeout(db, 5000);
    ng_status_t st = NG_OK;
    exp_t x; memset(&x, 0, sizeof x);
    x.dir = dir; x.first_piece = true;
    uint8_t first[32], last[32];
    ring_prefix_range(shard, bits, first, last);
    long long q0 = 0;
    sqlite3_stmt *q = NULL;
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) { st = NG_E_IO; goto done; }
    /* one read transaction: q0 and every row come from the same snapshot */
    if (sqlite3_prepare_v2(db, "SELECT coalesce(max(seq), 0) FROM event", -1, &q, NULL) != SQLITE_OK) { st = NG_E_IO; goto done; }
    if (sqlite3_step(q) == SQLITE_ROW) q0 = sqlite3_column_int64(q, 0);
    sqlite3_finalize(q); q = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT id, pubkey, created_at, kind, tags, content, sig FROM event "
            "WHERE pubkey BETWEEN ?1 AND ?2 ORDER BY pubkey, kind, created_at DESC, id", -1, &q, NULL) != SQLITE_OK) {
        st = NG_E_IO; goto done;
    }
    sqlite3_bind_blob(q, 1, first, 32, SQLITE_STATIC);
    sqlite3_bind_blob(q, 2, last, 32, SQLITE_STATIC);
    size_t events = 0;
    sb_t line = { 0 };
    int rc;
    while ((rc = sqlite3_step(q)) == SQLITE_ROW) {
        if (sqlite3_column_bytes(q, 0) != 32 || sqlite3_column_bytes(q, 1) != 32 || sqlite3_column_bytes(q, 6) != 64) continue;
        const uint8_t *id = (const uint8_t *) sqlite3_column_blob(q, 0);
        line.len = 0;
        sb_str(&line, "{\"id\":\""); sb_hex(&line, id, 32);
        sb_str(&line, "\",\"pubkey\":\""); sb_hex(&line, (const uint8_t *) sqlite3_column_blob(q, 1), 32);
        sb_str(&line, "\",\"created_at\":"); sb_num(&line, sqlite3_column_int64(q, 2));
        sb_str(&line, ",\"kind\":"); sb_num(&line, sqlite3_column_int64(q, 3));
        sb_str(&line, ",\"tags\":"); sb_put(&line, sqlite3_column_text(q, 4), (size_t) sqlite3_column_bytes(q, 4));
        sb_str(&line, ",\"content\":");
        sb_jstr(&line, (const char *) sqlite3_column_text(q, 5), (size_t) sqlite3_column_bytes(q, 5));
        sb_str(&line, ",\"sig\":\""); sb_hex(&line, (const uint8_t *) sqlite3_column_blob(q, 6), 64);
        sb_str(&line, "\"}\n");
        if (line.bad) { st = NG_E_NOMEM; break; }
        if (line.len > SEGMENT_PIECE_MAX) continue;                /* cannot be a valid stored event */
        if (x.piece.len + line.len > SEGMENT_PIECE_MAX) flush_piece(&x);
        sb_put(&x.piece, line.b, line.len);
        sb_put(&x.ids, id, 32);
        x.piece_events++;
        events++;
        if (x.piece.bad || x.ids.bad) { st = NG_E_NOMEM; break; }
    }
    free(line.b);
    if (st == NG_OK && rc != SQLITE_DONE) st = NG_E_IO;
    if (st == NG_OK) flush_piece(&x);
    if (st == NG_OK && (x.io_bad || x.manifest_pieces.bad)) st = x.io_bad ? NG_E_IO : NG_E_NOMEM;
    if (st == NG_OK) {
        uint8_t dg[32], mh[32]; char dgx[65], fx[65], lx[65];
        sha256((const uint8_t *) (x.ids.b ? x.ids.b : ""), x.ids.len, dg);
        hex32(dg, dgx); hex32(first, fx); hex32(last, lx);
        sb_t m = { 0 };
        sb_str(&m, "{\"nip\":666,\"version\":1,\"type\":\"segment\",\"namespace\":\"author\",\"bits\":"); sb_num(&m, bits);
        sb_str(&m, ",\"shard\":"); sb_num(&m, (long long) shard);
        sb_str(&m, ",\"first\":\""); sb_str(&m, fx); sb_str(&m, "\",\"last\":\""); sb_str(&m, lx);
        sb_str(&m, "\",\"q0\":"); sb_num(&m, q0);
        sb_str(&m, ",\"events\":"); sb_num(&m, (long long) events);
        sb_str(&m, ",\"id_digest\":\""); sb_str(&m, dgx);
        sb_str(&m, "\",\"pieces\":["); if (x.manifest_pieces.len) sb_put(&m, x.manifest_pieces.b, x.manifest_pieces.len);
        sb_str(&m, "]}");
        if (m.bad) st = NG_E_NOMEM;
        else if (!write_file(mpath, m.b, m.len)) st = NG_E_IO;
        if (st == NG_OK && out) {
            memset(out, 0, sizeof *out);
            out->bits = bits; out->shard = shard; out->q0 = q0; out->events = events;
            out->pieces = x.pieces; out->bytes = x.bytes;
            sha256((const uint8_t *) m.b, m.len, mh);
            hex32(mh, out->manifest_sha256);
            memcpy(out->id_digest, dgx, 65);
        }
        free(m.b);
    }
done:
    if (q) sqlite3_finalize(q);
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
    sqlite3_close(db);
    free(x.piece.b); free(x.manifest_pieces.b); free(x.ids.b);
    return st;
}

/* ------------------------------------------------------------- verify --- */
static bool hex_ok(const char *s) {
    uint8_t t[32];
    return s && ring_from_hex(s, t);
}

ng_status_t segment_verify(const char *dir, const char *expect, segment_info_t *out,
                           segment_event_cb cb, void *arg, const char **why) {
    const char *w = NULL;
    ng_status_t st = NG_OK;
    char path[4096];
    size_t mlen = 0;
    snprintf(path, sizeof path, "%s/manifest.json", dir);
    char *m = read_file(path, 64u << 20, &mlen);
    char *first = NULL, *last = NULL, *digest = NULL, *type = NULL, *ns = NULL;
    sb_t ids = { 0 };
    char *piece = NULL;
    segment_info_t info; memset(&info, 0, sizeof info);
    if (!m) { if (why) *why = "manifest unreadable"; return NG_E_IO; }
    uint8_t mh[32];
    sha256((const uint8_t *) m, mlen, mh);
    hex32(mh, info.manifest_sha256);
    if (expect && *expect && strcmp(expect, info.manifest_sha256) != 0) { w = "manifest hash differs from the expected one"; st = NG_E_INVALID; goto done; }
    jstr_t mj = jl_str_n(m, mlen);
    double nip = 0, ver = 0, bits = -1, shard = -1, q0 = -1, events = -1;
    type = jl_get_str(mj, "$.type"); ns = jl_get_str(mj, "$.namespace");
    first = jl_get_str(mj, "$.first"); last = jl_get_str(mj, "$.last"); digest = jl_get_str(mj, "$.id_digest");
    if (!jl_get_num(mj, "$.nip", &nip) || nip != 666 || !jl_get_num(mj, "$.version", &ver) || ver != 1 ||
        !type || strcmp(type, "segment") != 0 || !ns || strcmp(ns, "author") != 0 ||
        !jl_get_num(mj, "$.bits", &bits) || bits < 0 || bits > RING_MAX_BITS ||
        !jl_get_num(mj, "$.shard", &shard) || shard < 0 || shard >= (double) (1u << (int) bits) ||
        !jl_get_num(mj, "$.q0", &q0) || !jl_get_num(mj, "$.events", &events) || events < 0 ||
        !hex_ok(first) || !hex_ok(last) || !hex_ok(digest)) {
        w = "manifest: not a NIP-DSHT v1 author segment"; st = NG_E_INVALID; goto done;
    }
    info.bits = (int) bits; info.shard = (uint32_t) shard; info.q0 = (long long) q0;
    uint8_t f[32], l[32], ef[32], el[32];
    ring_prefix_range(info.shard, info.bits, ef, el);
    ring_from_hex(first, f); ring_from_hex(last, l);
    if (memcmp(f, ef, 32) || memcmp(l, el, 32)) { w = "manifest: first/last do not match bits/shard"; st = NG_E_INVALID; goto done; }
    jstr_t pieces = jl_get_tok(mj, "$.pieces");
    if (!pieces.buf || pieces.len < 2 || pieces.buf[0] != '[') { w = "manifest: no pieces list"; st = NG_E_INVALID; goto done; }
    size_t ofs = 0, total = 0;
    jstr_t k, v;
    while ((ofs = jl_next(pieces, ofs, &k, &v)) != 0) {
        char *ph = jl_get_str(v, "$.sha256");
        double pb = -1, pe = -1;
        bool okp = hex_ok(ph) && jl_get_num(v, "$.bytes", &pb) && pb > 0 && pb <= SEGMENT_PIECE_MAX &&
                   jl_get_num(v, "$.events", &pe) && pe >= 0;
        if (!okp) { free(ph); w = "manifest: bad piece entry"; st = NG_E_INVALID; goto done; }
        snprintf(path, sizeof path, "%s/%s.piece", dir, ph);
        size_t plen = 0;
        free(piece);
        piece = read_file(path, SEGMENT_PIECE_MAX, &plen);
        uint8_t h[32]; char hx[65] = "";
        if (piece) { sha256((const uint8_t *) piece, plen, h); hex32(h, hx); }
        bool match = piece && plen == (size_t) pb && strcmp(hx, ph) == 0;
        free(ph);
        if (!match) { w = piece ? "piece size or SHA-256 mismatch" : "piece missing"; st = NG_E_INVALID; goto done; }
        size_t pev = 0;
        char *p = piece, *end = piece + plen;
        while (p < end) {
            char *nl = memchr(p, '\n', (size_t) (end - p));
            if (!nl) { w = "piece: unterminated line"; st = NG_E_INVALID; goto done; }
            *nl = '\0';
            event_t ev; memset(&ev, 0, sizeof ev);
            const char *pw = NULL;
            if (!json_parse_event_why(p, &ev, &pw)) { w = "piece: unparsable event"; st = NG_E_INVALID; goto done; }
            uint8_t pk[32], id[32];
            bool good = check_event_status(&ev) == CHECK_EVENT_OK && ring_from_hex(ev.pubkey, pk) && ring_from_hex(ev.id, id);
            bool inside = good && memcmp(pk, f, 32) >= 0 && memcmp(pk, l, 32) <= 0;
            event_release(&ev);
            if (!good) { w = "piece: event id or signature invalid"; st = NG_E_INVALID; goto done; }
            if (!inside) { w = "piece: event author outside the shard"; st = NG_E_INVALID; goto done; }
            sb_put(&ids, id, 32);
            if (ids.bad) { st = NG_E_NOMEM; goto done; }
            if (cb && !cb(p, (size_t) (nl - p), arg)) { w = "stopped"; st = NG_E_AGAIN; goto done; }
            pev++;
            p = nl + 1;
        }
        if (pev != (size_t) pe) { w = "piece: event count differs from the manifest"; st = NG_E_INVALID; goto done; }
        total += pev;
        info.pieces++; info.bytes += plen;
    }
    if (total != (size_t) events) { w = "event count differs from the manifest"; st = NG_E_INVALID; goto done; }
    {
        uint8_t dg[32];
        sha256((const uint8_t *) (ids.b ? ids.b : ""), ids.len, dg);
        hex32(dg, info.id_digest);
        if (strcmp(info.id_digest, digest) != 0) { w = "id_digest mismatch"; st = NG_E_INVALID; goto done; }
    }
    info.events = total;
done:
    if (out) *out = info;
    if (why) *why = w;
    free(m); free(first); free(last); free(digest); free(type); free(ns); free(ids.b); free(piece);
    return st;
}

/* ------------------------------------------------------------- import --- */
/* A producer connection like acquire's: each verified event goes to a
 * worker as ["EVENT",<event>], answered by OK; in flight is bounded. */
typedef struct {
    ng_conn_t c;                    /* must be first */
    ng_atomic_int inflight;
} imp_conn_t;

static pthread_t imp_th;
static bool imp_started;
static ng_atomic_bool imp_stop;
static ng_atomic_ullong imp_ok, imp_dup, imp_rej, imp_sent;
static char imp_dir[4096], imp_expect[65];
static bool imp_jsonl;              /* --import: imp_dir is a JSONL file ("-" = stdin) */
static imp_conn_t *imp_c;

#define IMP_INFLIGHT 512

static void ic_send(relay_conn_t *rc, const char *json, size_t len) {
    imp_conn_t *c = (imp_conn_t *) (void *) rc;
    relay_reply_t r;
    relay_reply_kind_t k = relay_wire_parse_reply(json, len, &r);
    if (k == RELAY_REPLY_OTHER) return;
    if (k == RELAY_REPLY_OK && relay_reply_is(&r, "duplicate:")) ng_atomic_fetch_add(&imp_dup, 1);
    else ng_atomic_fetch_add(k == RELAY_REPLY_OK && r.ok ? &imp_ok : &imp_rej, 1);
    ng_atomic_fetch_sub(&c->inflight, 1);
}
static void ic_close(relay_conn_t *rc) { ng_atomic_store(&rc->closed, true); }
static void ic_destroy(relay_conn_t *rc) { free(rc); }
static const relay_backend_ops_t ic_ops = { "import", ic_send, ic_close, ic_destroy, NULL };

static bool imp_feed(const char *json, size_t len, void *arg) {
    (void) arg;
    while (ng_atomic_load(&imp_c->inflight) >= IMP_INFLIGHT) {
        if (ng_atomic_load(&imp_stop)) return false;
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    size_t n = 9 + len + 1;
    char *m = (char *) ng_malloc_add(n, 1);
    if (!m) return false;
    memcpy(m, "[\"EVENT\",", 9); memcpy(m + 9, json, len); m[n - 1] = ']'; m[n] = '\0';
    ng_atomic_fetch_add(&imp_c->inflight, 1);
    bool q = ngb_queue_message_direct(&imp_c->c, m, n);
    free(m);
    if (!q) { ng_atomic_fetch_sub(&imp_c->inflight, 1); ng_atomic_fetch_add(&imp_rej, 1); }
    else ng_atomic_fetch_add(&imp_sent, 1);
    return true;
}

/* One event object per line (strfry export / --export format), blank
 * lines skipped. Ids, signatures and policy are checked by the normal
 * admission path, so a bad line is just counted as rejected. */
static ng_status_t jsonl_feed(const char *path, const char **why) {
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
    if (!f) { *why = "cannot open"; return NG_E_IO; }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    ng_status_t st = NG_OK;
    while ((n = getline(&line, &cap, f)) > 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r' || line[n - 1] == ' ' || line[n - 1] == '\t')) n--;
        size_t s0 = 0;
        while ((ssize_t) s0 < n && (line[s0] == ' ' || line[s0] == '\t')) s0++;
        if ((ssize_t) s0 == n) continue;
        if (line[s0] != '{') { ng_atomic_fetch_add(&imp_rej, 1); continue; }
        if (!imp_feed(line + s0, (size_t) n - s0, NULL)) { *why = "stopped"; st = NG_E_AGAIN; break; }
    }
    if (st == NG_OK && ferror(f)) { *why = "read error"; st = NG_E_IO; }
    free(line);
    if (f != stdin) fclose(f);
    return st;
}

static void *imp_run(void *arg) {
    (void) arg;
#ifdef __linux__
    pthread_setname_np(pthread_self(), "ng-segment");
#endif
    segment_info_t info;
    const char *why = NULL;
    ng_status_t st;
    if (imp_jsonl) st = jsonl_feed(imp_dir, &why);
    else st = segment_verify(imp_dir, imp_expect, &info, imp_feed, NULL, &why);
    while (ng_atomic_load(&imp_c->inflight) > 0 && !ng_atomic_load(&imp_stop)) {
        struct timespec ts = { 0, 2000000 };
        nanosleep(&ts, NULL);
    }
    fprintf(stderr, "%s: %s %s: sent=%llu imported=%llu duplicate=%llu rejected=%llu%s%s\n",
            imp_jsonl ? "import" : "segment", st == NG_OK ? "imported" : "import stopped", imp_dir,
            (unsigned long long) ng_atomic_load(&imp_sent), (unsigned long long) ng_atomic_load(&imp_ok),
            (unsigned long long) ng_atomic_load(&imp_dup), (unsigned long long) ng_atomic_load(&imp_rej),
            why ? ": " : "", why ? why : "");
    return NULL;
}

static bool imp_begin(const char *dir, const char *expect, bool jsonl);
static char req_dir[4096], req_expect[65];
void segment_import_request(const char *dir, const char *expect) {
    snprintf(req_dir, sizeof req_dir, "%s", dir ? dir : "");
    snprintf(req_expect, sizeof req_expect, "%s", expect ? expect : "");
}
static char req_jsonl[4096];
void jsonl_import_request(const char *path) { snprintf(req_jsonl, sizeof req_jsonl, "%s", path ? path : ""); }
bool segment_import_requested(void) { return req_dir[0] != '\0' || req_jsonl[0] != '\0'; }
bool segment_import_begin(void) {
    if (req_jsonl[0]) {
        fprintf(stderr, "import: %s: ingesting through the normal admission path\n", req_jsonl);
        return imp_begin(req_jsonl, "", true);
    }
    return segment_import_start(req_dir, req_expect);
}

bool segment_import_start(const char *dir, const char *expect) {
    segment_info_t info;
    const char *why = NULL;
    /* verify everything before ingesting anything */
    if (segment_verify(dir, expect, &info, NULL, NULL, &why) != NG_OK) {
        fprintf(stderr, "segment: %s does not verify: %s\n", dir, why ? why : "error");
        return false;
    }
    fprintf(stderr, "segment: %s verified: manifest %s, shard %u/%d, %zu events in %zu pieces, q0=%lld\n",
            dir, info.manifest_sha256, info.shard, info.bits, info.events, info.pieces, info.q0);
    return imp_begin(dir, info.manifest_sha256, false);   /* the verified manifest, not a later swap */
}

static bool imp_begin(const char *dir, const char *expect, bool jsonl) {
    snprintf(imp_dir, sizeof imp_dir, "%s", dir);
    snprintf(imp_expect, sizeof imp_expect, "%s", expect);
    imp_jsonl = jsonl;
    imp_conn_t *c = (imp_conn_t *) calloc(1, sizeof *c);
    if (!c) return false;
    c->c.base.ops = &ic_ops;
    c->c.base.shard = 0;
    ng_atomic_init(&c->c.base.refs, 1);
    if (!ngb_queue_open_direct(&c->c)) { free(c); return false; }
    imp_c = c;
    ng_atomic_store(&imp_stop, false);
    imp_started = pthread_create(&imp_th, NULL, imp_run, NULL) == 0;
    if (!imp_started) { if (!ngb_queue_close_direct(&c->c)) relay_conn_unref(&c->c.base); imp_c = NULL; }
    return imp_started;
}

void segment_import_stop(void) {
    if (!imp_started) return;
    ng_atomic_store(&imp_stop, true);
    pthread_join(imp_th, NULL);
    imp_started = false;
    if (imp_c && !ngb_queue_close_direct(&imp_c->c)) relay_conn_unref(&imp_c->c.base);
    imp_c = NULL;
}
