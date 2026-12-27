#define NOB_IMPLEMENTATION
#define NOB_STRIP_PREFIX
#include "nob.h"
#include "config.h"
#include "folders.h"
#include <string.h>

/* ============================================================================
 * Linux build target for the zion relay.
 *
 * The NIP set is discovered automatically: every *.c in SRC_FOLDER"nips/" is a
 * self-registering plugin (see src/nips/nip_plugin.h) and is compiled into the
 * binary. Dropping a file into that folder enables a NIP; deleting a file
 * removes it — no edits to this build script or to server.c are needed.
 * ============================================================================ */

static bool append_nips(File_Paths *out)
{
    const char *nips_dir = SRC_FOLDER"nips/";
    File_Paths nips = {0};
    if (!read_entire_dir(nips_dir, &nips)) {
        nob_log(ERROR, "Could not list NIP sources in %s", nips_dir);
        return false;
    }
    for (size_t i = 0; i < nips.count; i++) {
        const char *name = path_name(nips.items[i]);
        size_t len = strlen(name);
        if (len > 2 && strcmp(name + len - 2, ".c") == 0) {
            nob_da_append(out, nob_temp_sprintf("%s%s", nips_dir, name));
        }
    }
    free(nips.items);
    return true;
}

/* Optimization profile: NG_OPT env (default "-O3 -march=native -flto");
 * NG_SAN=address|thread builds a sanitizer variant (-O1 -g). */
static void opt_flags(Cmd *cmd)
{
    const char *san = getenv("NG_SAN");
    if (san && *san) {
        nob_cmd_append(cmd, "-O1", "-g", "-fno-omit-frame-pointer", nob_temp_sprintf("-fsanitize=%s", san));
        return;
    }
    const char *opt = getenv("NG_OPT");
    if (!opt) opt = "-O3 -march=native -flto=auto";
    char *dup = nob_temp_strdup(opt);
    for (char *tok = strtok(dup, " "); tok; tok = strtok(NULL, " ")) nob_cmd_append(cmd, tok);
}

/* Defines shared by first-party and vendored code. */
static void defines(Cmd *cmd)
{
    nob_cmd_append(cmd, "-D_GNU_SOURCE", "-DSECP256K1_STATIC",
                   "-DLIBUS_NO_SSL",
                   "-DENABLE_MODULE_EXTRAKEYS=1", "-DENABLE_MODULE_SCHNORRSIG=1",
                   "-DECMULT_WINDOW_SIZE=15",
                   "-DCOMB_BLOCKS=43", "-DCOMB_TEETH=6");
}

/* First-party code: the platform contract (PLATFORM.md) is C99 + POSIX +
 * GCC/Clang builtins, built as gnu99 with the strict warning set. Vendored
 * headers come in through -isystem so their warnings are not reported as
 * ours. NG_WERROR=1 turns our warnings into errors. */
static void common_flags(Cmd *cmd)
{
    nob_cc(cmd);
    nob_cmd_append(cmd, "-std=gnu99", "-Wall", "-Wextra", "-Wpedantic", "-Wconversion",
                   "-Wshadow", "-Wstrict-prototypes", "-Wmissing-prototypes");
    const char *werror = getenv("NG_WERROR");
    if (werror && strcmp(werror, "1") == 0) nob_cmd_append(cmd, "-Werror");
    opt_flags(cmd);
    defines(cmd);
    nob_cmd_append(cmd, "-I"BUILD_FOLDER, "-I.", "-I"SRC_FOLDER,
                   /* layers (docs/ARCHITECTURE.md): headers are included by name */
                   "-I"SRC_FOLDER"util", "-I"SRC_FOLDER"net", "-I"SRC_FOLDER"storage", "-I"SRC_FOLDER"core",
                   "-isystem", THIRD_PARTY_FOLDER,
                   "-isystem", THIRD_PARTY_FOLDER"usockets/src",
                   "-isystem", THIRD_PARTY_FOLDER"secp256k1/include",
                   "-isystem", THIRD_PARTY_FOLDER"secp256k1",
                   "-isystem", THIRD_PARTY_FOLDER"secp256k1/src",
                   "-isystem", THIRD_PARTY_FOLDER"bearssl/inc");
}

/* Vendored code (thirdparty/, see VENDOR.md): compiled to objects with its
 * own language level and the default warnings, never with ours. */
static void vendor_flags(Cmd *cmd)
{
    nob_cc(cmd);
    nob_cc_flags(cmd);
    opt_flags(cmd);
    nob_cmd_append(cmd, "-std=gnu11");
    defines(cmd);
    /* sqlite3.c: FTS5 for the NIP-50 search index (part of the vendored
     * amalgamation; off unless enabled). Inert for the other vendored TUs. */
    nob_cmd_append(cmd, "-DSQLITE_ENABLE_FTS5=1");
    nob_cmd_append(cmd, "-DSQLITE_MAX_ATTACHED=64");
    nob_cmd_append(cmd, "-DSQLITE_DEFAULT_MEMSTATUS=0");
    nob_cmd_append(cmd, "-I"THIRD_PARTY_FOLDER, "-I"THIRD_PARTY_FOLDER"usockets/src",
                   "-I"THIRD_PARTY_FOLDER"secp256k1/include", "-I"THIRD_PARTY_FOLDER"secp256k1",
                   "-I"THIRD_PARTY_FOLDER"secp256k1/src");
}

/* NG_PGO=gen|use: profile-guided build of the ngws benchmark server.
 * gen: instrumented binary writes profiles to build/pgo (train with
 * tools/bench/pgo_train.sh build/ngws_bench_server); use: rebuild with them. */
static void pgo_flags(Cmd *cmd)
{
    const char *pgo = getenv("NG_PGO");
    if (!pgo || !*pgo) return;
    if (strcmp(pgo, "gen") == 0)
        nob_cmd_append(cmd, "-fprofile-generate", "-fprofile-update=atomic",
                       "-fprofile-dir="BUILD_FOLDER"pgo",
                       "-Wl,-u,__gcov_dump");   /* weak ref in the bench server: pull it from libgcov */
    else if (strcmp(pgo, "use") == 0)
        nob_cmd_append(cmd, "-fprofile-use", "-fprofile-partial-training", "-fprofile-correction",
                       "-fprofile-dir="BUILD_FOLDER"pgo", "-Wno-missing-profile");
}

#define US THIRD_PARTY_FOLDER"usockets/src/"
#define NGWS_SOURCES SRC_FOLDER"net/ngws/ngws.c", SRC_FOLDER"net/ngws/ngws_handshake.c", SRC_FOLDER"net/ngws/ngws_frame.c", \
                     SRC_FOLDER"net/ngws/ngws_send.c", SRC_FOLDER"net/ngws/ngws_tls.c", \
                     SRC_FOLDER"net/ngws/ngws_handover.c", SRC_FOLDER"net/ws_proto.c"

#define CORE_SOURCES \
    SRC_FOLDER"core/main.c", SRC_FOLDER"util/ng_config.c", SRC_FOLDER"core/relay_core.c", SRC_FOLDER"core/relay_conn.c", SRC_FOLDER"util/relay_body.c", \
    SRC_FOLDER"core/backend_ngws.c", SRC_FOLDER"core/landing_assets.c", SRC_FOLDER"core/ngb_outbox.c", SRC_FOLDER"core/ngb_workers.c", \
    SRC_FOLDER"core/ngb_writer.c", SRC_FOLDER"core/relay_wire.c", SRC_FOLDER"util/dedupe.c", SRC_FOLDER"util/pushq.c", \
    SRC_FOLDER"util/json_lite.c", SRC_FOLDER"util/crypto.c", SRC_FOLDER"storage/storage_sqlite.c", \
    SRC_FOLDER"storage/storage_write.c", SRC_FOLDER"storage/memidx.c", SRC_FOLDER"storage/storage_query.c", SRC_FOLDER"storage/storage_read.c", \
    SRC_FOLDER"storage/storage_acquire.c", SRC_FOLDER"core/acquire.c", SRC_FOLDER"net/acquire_tls.c", SRC_FOLDER"net/https_get.c", SRC_FOLDER"core/https_service.c", SRC_FOLDER"storage/storage_project.c", SRC_FOLDER"storage/storage_rank.c", SRC_FOLDER"core/projector.c", SRC_FOLDER"storage/qcache.c", SRC_FOLDER"util/ring.c", SRC_FOLDER"core/segment.c", SRC_FOLDER"util/negentropy.c", \
    SRC_FOLDER"storage/storage_vfs.c", SRC_FOLDER"util/ratelimit.c", SRC_FOLDER"util/keyset.c", \
    SRC_FOLDER"core/dsht.c", SRC_FOLDER"storage/storage_dsht.c", SRC_FOLDER"storage/storage_participants.c", SRC_FOLDER"storage/storage_index.c", \
    SRC_FOLDER"util/zionrelay.c", SRC_FOLDER"util/json_util.c", SRC_FOLDER"util/event_tags.c", \
    SRC_FOLDER"util/schnorr_batch.c" /* includes the vendored secp256k1.c TU (as a system header) */

/* Vendored translation units, built once per variant into BUILD_FOLDER"obj<suffix>/". */
static const char *const US_VENDOR[] = {
    US"bsd.c", US"context.c", US"loop.c", US"socket.c", US"eventing/epoll_kqueue.c",
};
static const char *const CORE_VENDOR[] = {
    THIRD_PARTY_FOLDER"sqlite3.c",
    THIRD_PARTY_FOLDER"secp256k1/src/precomputed_ecmult.c",
    THIRD_PARTY_FOLDER"secp256k1/src/precomputed_ecmult_gen.c",
};

/* ---- incremental, parallel compilation ----------------------------------
 * Every translation unit goes to its own object under an object directory
 * whose name carries a hash of the exact compile flags (so changing NG_OPT,
 * NG_SAN or a define never reuses a stale object). An object is rebuilt only
 * when it is older than its source or than any header listed in its
 * gcc -MMD dependency file. Up to NG_JOBS (default nproc) compiles run at
 * once. The link always runs (with -flto it is where the code is optimised). */
static size_t build_jobs(void)
{
    const char *j = getenv("NG_JOBS");
    long n = j && *j ? strtol(j, NULL, 10) : nob_nprocs();
    return n > 0 ? (size_t) n : 1;
}

/* FNV-1a over the flag words: names the object directory for these flags. */
static const char *flags_dir(const char *base, const Cmd *flags)
{
    unsigned long long h = 1469598103934665603ull;
    /* The same flags can produce incompatible LTO bytecode with different
     * compiler versions. Include the selected compiler in the cache key. */
    const char *cc = getenv("CC");
    if (!cc || !*cc) cc = "cc";
    for (const char *c = cc; ; c++) { h = (h ^ (unsigned char) *c) * 1099511628211ull; if (!*c) break; }
    for (size_t i = 0; i < flags->count; i++)
        for (const char *c = flags->items[i]; ; c++) { h = (h ^ (unsigned char) *c) * 1099511628211ull; if (!*c) break; }
    return nob_temp_sprintf("%s_%08llx", base, h & 0xffffffffull);
}

/* Inputs of obj from its .d file (gcc -MMD), or just src when there is none. */
static int obj_stale(const char *obj, const char *dep, const char *src)
{
    String_Builder sb = {0};
    if (!nob_file_exists(obj) || !nob_file_exists(dep) || !nob_read_entire_file(dep, &sb)) { free(sb.items); return 1; }
    File_Paths in = {0};
    nob_da_append(&in, src);
    char *d = sb.items; size_t n = sb.count;
    size_t i = 0;
    while (i < n && d[i] != ':') i++;               /* skip "obj:" */
    for (i++; i < n; ) {
        while (i < n && (d[i] == ' ' || d[i] == '\\' || d[i] == '\n' || d[i] == '\r' || d[i] == '\t')) i++;
        size_t b = i;
        while (i < n && d[i] != ' ' && d[i] != '\n' && d[i] != '\r' && d[i] != '\t' && !(d[i] == '\\' && i + 1 < n && d[i + 1] == '\n')) i++;
        if (i > b) nob_da_append(&in, nob_temp_sprintf("%.*s", (int) (i - b), d + b));
    }
    int r = nob_needs_rebuild(obj, in.items, in.count);
    free(in.items); free(sb.items);
    return r;
}

/* Compile srcs (each with the flags in base, plus -MMD) into objects under
 * dir, in parallel, and append the objects to out. */
static bool compile_objects(const char *dir, const Cmd *base, const char *const *srcs, size_t n, Cmd *out)
{
    if (!nob_mkdir_if_not_exists(dir)) return false;
    Nob_Procs procs = {0};
    Cmd cmd = {0};
    for (size_t i = 0; i < n; i++) {
        String_Builder name = {0};
        for (const char *c = srcs[i]; *c; c++) nob_da_append(&name, *c == '/' ? '_' : *c);
        const char *obj = nob_temp_sprintf("%s/%.*s.o", dir, (int) name.count - 2, name.items);
        const char *dep = nob_temp_sprintf("%s/%.*s.d", dir, (int) name.count - 2, name.items);
        free(name.items);
        nob_cmd_append(out, obj);
        if (!obj_stale(obj, dep, srcs[i])) continue;
        cmd.count = 0;
        nob_da_append_many(&cmd, base->items, base->count);
        nob_cmd_append(&cmd, "-MMD", "-MF", dep, "-c", srcs[i], "-o", obj);
        if (!nob_cmd_run(&cmd, .async = &procs, .max_procs = build_jobs())) return false;
    }
    bool ok = nob_procs_flush(&procs);
    free(cmd.items); free(procs.items);
    return ok;
}

/* Compile n vendored sources under dir (vendor flags; pgo: also the NG_PGO
 * flags) and append the objects to out. */
static bool vendor_objects(const char *dir, const char *const *srcs, size_t n, bool pgo, Cmd *out)
{
    Cmd flags = {0};
    vendor_flags(&flags);
    if (pgo) pgo_flags(&flags);
    bool ok = compile_objects(flags_dir(dir, &flags), &flags, srcs, n, out);
    free(flags.items);
    return ok;
}

/* First-party sources: common (strict) flags. */
static bool project_objects(const char *dir, bool pgo, const char *const *srcs, size_t n, Cmd *out)
{
    Cmd flags = {0};
    common_flags(&flags);
    if (pgo) pgo_flags(&flags);
    bool ok = compile_objects(flags_dir(dir, &flags), &flags, srcs, n, out);
    free(flags.items);
    return ok;
}

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* BearSSL (TLS client for wss:// upstreams, TLS server in ngws_tls.c): its ~280 TUs compiled once per
 * variant (rebuilt only when a source is newer than its object) into a
 * static archive, so the link keeps only what the client profile uses. */
#include "bearssl_sources.h"
static const char *const BEARSSL_VENDOR[] = { BEARSSL_SOURCES };
static bool bearssl_lib(const char *dir, Cmd *out)
{
    Cmd vf = {0};
    vendor_flags(&vf);
    dir = flags_dir(dir, &vf);         /* objects for exactly these flags */
    free(vf.items);
    const char *bdir = nob_temp_sprintf("%s/bearssl", dir);
    const char *lib = nob_temp_sprintf("%s/libbearssl.a", dir);
    if (!nob_mkdir_if_not_exists(dir) || !nob_mkdir_if_not_exists(bdir)) return false;
    Cmd cmd = {0}, ar = {0};
    nob_cmd_append(&ar, "ar", "rcs", lib);
    bool changed = !nob_file_exists(lib);
    Nob_Procs procs = {0};
    for (size_t i = 0; i < COUNT(BEARSSL_VENDOR); i++) {
        const char *base = path_name(BEARSSL_VENDOR[i]);
        const char *obj = nob_temp_sprintf("%s/%.*s.o", bdir, (int) (strlen(base) - 2), base);
        nob_cmd_append(&ar, obj);
        if (nob_needs_rebuild1(obj, BEARSSL_VENDOR[i]) == 0) continue;
        changed = true;
        cmd.count = 0;
        vendor_flags(&cmd);
        nob_cmd_append(&cmd, "-I"THIRD_PARTY_FOLDER"bearssl/inc", "-I"THIRD_PARTY_FOLDER"bearssl/src",
                       "-c", BEARSSL_VENDOR[i], "-o", obj);
        if (!nob_cmd_run(&cmd, .async = &procs, .max_procs = 8)) return false;
    }
    if (!nob_procs_flush(&procs)) return false;
    if (changed) {
        if (nob_file_exists(lib) && !nob_delete_file(lib)) return false;
        if (!nob_cmd_run(&ar)) return false;
    }
    free(cmd.items); free(ar.items);
    nob_cmd_append(out, lib);
    return true;
}

/* The link line: compiler + optimisation flags (LTO runs here) + objects. */
static void link_start(Cmd *cmd, const char *output)
{
    cmd->count = 0;
    nob_cc(cmd);
    opt_flags(cmd);
    nob_cc_output(cmd, output);
}

/* Run the link unless output is newer than every object in objs (a flag
 * change gives new object paths, hence new objects, hence a relink). */
static bool link_run(Cmd *cmd, const char *output, const Cmd *objs)
{
    if (nob_needs_rebuild(output, objs->items, objs->count) == 0) { cmd->count = 0; return true; }
    return cmd_run(cmd);
}

int main(void)
{
    Cmd cmd = {0}, objs = {0};
    const char *san = getenv("NG_SAN");
    const char *suffix = san && *san ? nob_temp_sprintf("_%s", san) : "";
    const char *objdir = nob_temp_sprintf(BUILD_FOLDER"obj%s", suffix);
    const char *pgodir = nob_temp_sprintf(BUILD_FOLDER"obj%s_pgo", suffix);
    static const char *const core_sources[] = { CORE_SOURCES, NGWS_SOURCES };

    /* build/main: the relay (ngws on uSockets, pure C, TLS on BearSSL).
     * NG_TOOLS_ONLY=1 skips it (fast rebuilds of the bench tools). */
    const char *tools_only = getenv("NG_TOOLS_ONLY");
    if (!(tools_only && strcmp(tools_only, "1") == 0)) {
        File_Paths nips = {0};
        if (!append_nips(&nips)) return 1;
        if (!project_objects(objdir, false, core_sources, COUNT(core_sources), &objs)) return 1;
        if (!project_objects(objdir, false, nips.items, nips.count, &objs)) return 1;
        if (!vendor_objects(objdir, CORE_VENDOR, COUNT(CORE_VENDOR), false, &objs)) return 1;
        if (!vendor_objects(objdir, US_VENDOR, COUNT(US_VENDOR), false, &objs)) return 1;
        if (!bearssl_lib(objdir, &objs)) return 1;
        /* NG_MAIN_OUT: link the relay to this path instead (./nob upgrade builds
         * to a temporary file and renames it over the running binary). */
        const char *main_out = getenv("NG_MAIN_OUT");
        if (!main_out || !*main_out) main_out = nob_temp_sprintf(BUILD_FOLDER"main%s", suffix);
        link_start(&cmd, main_out);
        nob_da_append_many(&cmd, objs.items, objs.count);
        nob_cmd_append(&cmd, "-lpthread", "-lm", "-ldl");
        if (!link_run(&cmd, main_out, &objs)) return 1;
        const char *main_only = getenv("NG_MAIN_ONLY");
        if (main_only && !strcmp(main_only, "1")) return 0;      /* the tools are not needed to upgrade */
    }

    /* tools: ngws benchmark server and the ngload load generator */
    static const char *const bench_sources[] = { "tools/ngws_bench_server.c", NGWS_SOURCES };
    objs.count = 0;
    if (!project_objects(pgodir, true, bench_sources, COUNT(bench_sources), &objs)) return 1;
    if (!vendor_objects(pgodir, US_VENDOR, COUNT(US_VENDOR), true, &objs)) return 1;
    if (!bearssl_lib(objdir, &objs)) return 1;     /* ngws_tls.c */
    link_start(&cmd, nob_temp_sprintf(BUILD_FOLDER"ngws_bench_server%s", suffix));
    pgo_flags(&cmd);
    nob_da_append_many(&cmd, objs.items, objs.count);
    nob_cmd_append(&cmd, "-lpthread");
    if (!link_run(&cmd, nob_temp_sprintf(BUILD_FOLDER"ngws_bench_server%s", suffix), &objs)) return 1;

    static const char *const ngload_sources[] = { "tools/ngload.c" };
    objs.count = 0;
    if (!project_objects(objdir, false, ngload_sources, 1, &objs)) return 1;
    if (!bearssl_lib(objdir, &objs)) return 1;     /* -T: wss:// */
    link_start(&cmd, nob_temp_sprintf(BUILD_FOLDER"ngload%s", suffix));
    nob_da_append_many(&cmd, objs.items, objs.count);
    nob_cmd_append(&cmd, "-lpthread", "-lm");
    if (!link_run(&cmd, nob_temp_sprintf(BUILD_FOLDER"ngload%s", suffix), &objs)) return 1;

    /* negentropy line-protocol harness (tests/test_negentropy.py, the
     * hoytech/negentropy reference harness protocol); reuses the relay's
     * objects for the shared sources */
    static const char *const neg_sources[] = {
        "tools/neg_harness.c", SRC_FOLDER"util/negentropy.c", SRC_FOLDER"util/crypto.c",
        SRC_FOLDER"util/json_lite.c", SRC_FOLDER"util/schnorr_batch.c",
    };
    static const char *const neg_vendor[] = {
        THIRD_PARTY_FOLDER"secp256k1/src/precomputed_ecmult.c",
        THIRD_PARTY_FOLDER"secp256k1/src/precomputed_ecmult_gen.c",
    };
    objs.count = 0;
    if (!project_objects(objdir, false, neg_sources, COUNT(neg_sources), &objs)) return 1;
    if (!vendor_objects(objdir, neg_vendor, COUNT(neg_vendor), false, &objs)) return 1;
    link_start(&cmd, nob_temp_sprintf(BUILD_FOLDER"neg_harness%s", suffix));
    nob_da_append_many(&cmd, objs.items, objs.count);
    nob_cmd_append(&cmd, "-lpthread");
    if (!link_run(&cmd, nob_temp_sprintf(BUILD_FOLDER"neg_harness%s", suffix), &objs)) return 1;
    return 0;
}
