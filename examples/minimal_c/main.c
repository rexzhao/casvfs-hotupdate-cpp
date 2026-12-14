/*
 * A complete casvfs round trip in plain C, with no HTTP and no game engine.
 *
 * What it does:
 *
 *   1. reads a CMNF manifest and the pack volumes the CLI produced
 *   2. plans a download against an empty store
 *   3. "fetches" every range by reading it out of the local pack file - this stands in for your
 *      HTTP layer, and is the only part you have to replace
 *   4. merges and persists the result, then reads one file back out of the mounted view
 *
 * Build (from the repository root, after `make all`):
 *
 *   cc -std=c11 -DCASVFS_STATIC -Iinclude examples/minimal_c/main.c \
 *      build/make/libcasvfs.a -lzstd -lstdc++ -lm -o /tmp/minimal
 *
 * `-DCASVFS_STATIC` is required when linking the static library on Windows: without it the header
 * declares the entry points __declspec(dllimport) and the linker looks for an import library that
 * is not there. Link casvfs.lib / libcasvfs.so for the shared build instead.
 *
 * Run:
 *
 *   /tmp/minimal <cdn-dir> <store-dir> <manifest-path> <key-hex> [file-to-read]
 *
 * where <cdn-dir> is the --out directory the CLI packed into, <manifest-path> is the
 * manifest/<32hex>.bin it printed, and <key-hex> is the 64-character envelope key.
 */

#include <casvfs/casvfs_c.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------------------------
 * Small helpers. Nothing here is casvfs-specific except the error handling.
 * ------------------------------------------------------------------------------------------- */

static void die(const char* what) {
    const char* why = casvfs_last_error();
    if (why != NULL && why[0] != '\0') {
        fprintf(stderr, "%s: %s\n", what, why);
    } else {
        fprintf(stderr, "%s (no detail recorded)\n", what);
    }
    exit(1);
}

static uint8_t* read_whole_file(const char* path, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (f == NULL) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    const long size = ftell(f);
    if (size < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t* buf = (uint8_t*)malloc((size_t)size);
    if (buf == NULL) { fclose(f); return NULL; }
    if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)size;
    return buf;
}

/* "0:<64 hex>" -> key id plus 32 raw bytes. */
static int parse_key(const char* spec, uint32_t* out_id, uint8_t out_key[32]) {
    const char* colon = strchr(spec, ':');
    if (colon == NULL) return 0;
    *out_id = (uint32_t)strtoul(spec, NULL, 10);
    const char* hex = colon + 1;
    /* Tolerate trailing whitespace: keys usually arrive from a config file or a shell capture,
     * where a CRLF or a stray space is the norm rather than the exception. */
    size_t n = strlen(hex);
    while (n > 0) {
        const char c = hex[n - 1];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            --n;
        } else {
            break;
        }
    }
    if (n != 64) return 0;
    for (int i = 0; i < 32; ++i) {
        unsigned byte = 0;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return 0;
        out_key[i] = (uint8_t)byte;
    }
    return 1;
}

/*
 * The only function you replace with real HTTP.
 *
 * A plan hands you a content hash, not a URL: where volumes live is a directory convention shared
 * between the packer and the host. The default template is `pack/<32hex>.bin`, which is what this
 * demo assumes; if you changed `pack-path`, render it the same way here.
 *
 * Real HTTP: send `Range: bytes=<start>-<end>`, require exactly `end - start + 1` bytes back.
 */
static uint8_t* fetch_range(const char* cdn_dir, const char* pack_hash,
                            uint64_t start, uint64_t end, size_t* out_len) {
    char path[4096];
    snprintf(path, sizeof(path), "%s/pack/%s.bin", cdn_dir, pack_hash);

    FILE* f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return NULL;
    }
    const size_t want = (size_t)(end - start + 1);
    uint8_t* buf = (uint8_t*)malloc(want);
    if (buf == NULL) { fclose(f); return NULL; }
    if (fseek(f, (long)start, SEEK_SET) != 0 ||
        fread(buf, 1, want, f) != want) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = want;
    return buf;
}

/* --------------------------------------------------------------------------------------------- */

int main(int argc, char** argv) {
    if (argc < 5) {
        fprintf(stderr,
                "usage: %s <cdn-dir> <store-dir> <manifest-path> <key:hex> [file-to-read]\n",
                argv[0]);
        return 2;
    }
    const char* cdn_dir       = argv[1];
    const char* store_dir     = argv[2];
    const char* manifest_path = argv[3];
    const char* key_spec      = argv[4];
    const char* want_file     = argc > 5 ? argv[5] : NULL;

    uint32_t key_id = 0;
    uint8_t  key[32];
    if (!parse_key(key_spec, &key_id, key)) {
        fprintf(stderr, "key must look like 0:<64 hex characters>\n");
        return 2;
    }

    size_t manifest_len = 0;
    uint8_t* manifest = read_whole_file(manifest_path, &manifest_len);
    if (manifest == NULL) {
        fprintf(stderr, "cannot read %s\n", manifest_path);
        return 2;
    }

    /* 1. An engine over an empty (or existing) store. Volumes are 256 MB, plaintext LRU 32 MB. */
    casvfs_engine_t* engine = casvfs_create(store_dir, 256ull * 1024 * 1024, 32ull * 1024 * 1024);
    if (engine == NULL) die("casvfs_create");
    if (casvfs_add_key(engine, key_id, key) != CASVFS_OK) die("casvfs_add_key");

    /* 2. A target is "the version I want". Patches would be added here with
     *    casvfs_target_add_patch() before planning; this demo starts from a full manifest. */
    casvfs_target_t* target = casvfs_target_create(manifest, manifest_len);
    if (target == NULL) die("casvfs_target_create");
    free(manifest);

    /* 3. Sessions load and pin the local index. Keep one open across many plans and downloads;
     *    it must be paired with an end call, exactly once per begin. */
    if (casvfs_begin_update_session(engine) != CASVFS_OK) die("casvfs_begin_update_session");

    casvfs_plan_t* plan = casvfs_plan_create(engine, target);
    if (plan == NULL) die("casvfs_plan_create");

    size_t   range_count = 0;
    uint64_t total_bytes = 0;
    if (casvfs_plan_build(plan, &range_count, &total_bytes) != CASVFS_OK) die("casvfs_plan_build");

    printf("plan: %zu range(s), %llu byte(s) to fetch\n",
           range_count, (unsigned long long)total_bytes);

    for (size_t i = 0; i < range_count; ++i) {
        const char* pack_hash = NULL;
        uint64_t    start = 0;
        uint64_t    end   = 0;
        if (casvfs_plan_get_range(plan, i, &pack_hash, &start, &end) != CASVFS_OK) {
            die("casvfs_plan_get_range");
        }

        size_t   len = 0;
        uint8_t* bytes = fetch_range(cdn_dir, pack_hash, start, end, &len);
        if (bytes == NULL) {
            fprintf(stderr, "fetch failed for %s [%llu, %llu]\n",
                    pack_hash, (unsigned long long)start, (unsigned long long)end);
            return 1;
        }

        /* commit_range verifies the bytes hash to the chunk they were planned for and refuses a
         * buffer of the wrong length. A failure here means the response was truncated or corrupt:
         * re-fetch that range rather than retrying the whole plan. */
        const int32_t rc = casvfs_plan_commit_range(engine, plan, i, bytes, len);
        free(bytes);
        if (rc != CASVFS_OK) die("casvfs_plan_commit_range");
    }

    /* flush reports whether the last batch reached the disk. Without it, a full disk during the
     * final batch would look like a successful download and fail later, far from the cause. */
    if (casvfs_plan_flush(engine, plan) != CASVFS_OK) die("casvfs_plan_flush");

    casvfs_plan_destroy(plan);

    /* 4. Merge the target - base plus any patches - into a canonical manifest and persist it.
     *    No keys are involved in the merge: it copies shards, it does not decrypt them. The result
     *    is byte-identical to the manifest the packer published, so a restart lands directly on
     *    this version with no patch replay. */
    if (casvfs_activate_target_persist(engine, target) != CASVFS_OK) {
        die("casvfs_activate_target_persist");
    }
    casvfs_target_destroy(target);
    if (casvfs_end_update_session(engine) != CASVFS_OK) die("casvfs_end_update_session");

    printf("mounted version: %u\n", casvfs_mounted_version(engine));

    /* 5. Read a file back. The key stays in memory for the process lifetime; a new process must
     *    add it again, which is why mounting and decrypting are separate steps. */
    if (want_file != NULL) {
        if (!casvfs_is_file_ready(engine, want_file)) {
            uint64_t missing = 0;
            casvfs_file_missing_bytes(engine, want_file, &missing);
            printf("%s is not ready yet (%llu byte(s) still missing)\n",
                   want_file, (unsigned long long)missing);
        } else {
            casvfs_file_t* f = casvfs_open(engine, want_file);
            if (f == NULL) die("casvfs_open");
            const uint64_t size = casvfs_file_size(f);
            uint8_t* buf = (uint8_t*)malloc(size > 0 ? (size_t)size : 1);
            if (buf != NULL) {
                /* read_at returns the number of bytes read - 0 at or past EOF - and a negative
                 * code on failure. It is not an "OK or not" call. */
                const int64_t got = casvfs_read_at(engine, f, 0, buf, (size_t)size);
                if (got < 0) die("casvfs_read_at");
                uint8_t digest[32];
                if (casvfs_blake3(buf, (size_t)got, digest) == CASVFS_OK) {
                    printf("read %s: %lld of %llu byte(s), blake3 ", want_file,
                           (long long)got, (unsigned long long)size);
                    for (int i = 0; i < 8; ++i) printf("%02x", digest[i]);
                    printf("...\n");
                }
                free(buf);
            }
            casvfs_close(f);
        }
    }

    /* A mounted view hashes identically whatever route it took: full pack, delta, or a patch chain.
     * This is the cheap "is the install already current?" check. */
    {
        uint8_t content_hash[32];
        if (casvfs_current_content_hash(engine, content_hash) == CASVFS_OK) {
            printf("content hash: ");
            for (int i = 0; i < 8; ++i) printf("%02x", content_hash[i]);
            printf("...\n");
        }
    }

    casvfs_destroy(engine);
    return 0;
}
