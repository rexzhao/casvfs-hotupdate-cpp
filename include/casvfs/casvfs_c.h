#ifndef CASVFS_C_H
#define CASVFS_C_H

#include "casvfs/export.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct casvfs_engine casvfs_engine_t;
typedef struct casvfs_file   casvfs_file_t;

typedef struct casvfs_gc_stats {
    uint32_t volumes_scanned;
    uint32_t volumes_deleted;
    uint32_t volumes_compacted;
    uint64_t bytes_reclaimed;
    uint64_t bytes_relocated;
} casvfs_gc_stats_t;

/* Download plan: an opaque handle over "what is still missing, as HTTP ranges".
 *
 * A host wants two things and nothing else: which ranges to fetch, and where to hand the bytes
 * back. It has no business slicing a range into chunks, computing offsets within it, or matching
 * a chunk id to a byte span - all three are properties of the pack format, not of the download.
 *
 * Each plan resolves the manifest once. The earlier three-call protocol (size, then headers, then
 * fill) parsed the manifest each time and made every caller walk a nested pointer array to splice
 * the chunks back together.
 *
 * Typical use:
 *
 *     casvfs_plan_t* plan = casvfs_plan_create(engine, manifest, len, nullptr, nullptr,
 *                                              nullptr, 0, 1, 64 << 20, 8 << 20);
 *     size_t n = casvfs_plan_range_count(plan);
 *     for (size_t i = 0; i < n; ++i) {
 *         uint32_t pack; uint64_t start, end;
 *         casvfs_plan_get_range(plan, i, &pack, &start, &end);
 *         fetch(pack, start, end,  buffer, &len);              // the host's HTTP layer
 *         casvfs_plan_commit_range(engine, plan, i, buffer, len);  // slices and verifies
 *     }
 *     casvfs_plan_destroy(plan);
 *
 * The plan is immutable once built, so casvfs_plan_get_range may be called from any thread, and
 * casvfs_plan_commit_range may too. A plan is bound to the engine that created it, and must be
 * destroyed before that engine: the handle keeps buffered bytes that only the engine can write. */
typedef struct casvfs_plan casvfs_plan_t;

/* How many verified bytes casvfs_plan_commit_range may accumulate before writing them out.
 *
 * Committing is not free: each batch fsyncs the volumes it touched and rewrites local_index.bin,
 * measured at about 2 ms per call regardless of index size. A host that downloads in small ranges
 * therefore pays that per range. Buffering a few ranges together was measured at 11% less total
 * time (434 ms -> 384 ms for 24 ranges); beyond roughly this much the gain flattens, because what
 * remains is hashing rather than I/O.
 *
 * The trade is crash granularity: up to this many bytes may have to be downloaded again after a
 * crash, because they never reached the index. They are not corrupt - a restarted host re-plans
 * and finds them missing, which is exactly the state an interrupted download should leave.
 *
 * Override at build time with -DCASVFS_PLAN_FLUSH_BYTES=... . */
#ifndef CASVFS_PLAN_FLUSH_BYTES
#define CASVFS_PLAN_FLUSH_BYTES (32u * 1024u * 1024u)
#endif

/* How many chunks may accumulate before a write, whichever limit is hit first. A release with
 * many tiny chunks would otherwise buffer a huge number of index entries before touching the disk. */
#ifndef CASVFS_PLAN_FLUSH_CHUNKS
#define CASVFS_PLAN_FLUSH_CHUNKS 4096u
#endif

/* Error codes */
#define CASVFS_OK               0
#define CASVFS_ERR_INVALID_ARG -1
#define CASVFS_ERR_IO          -2
#define CASVFS_ERR_NOT_FOUND   -3
#define CASVFS_ERR_CRYPTO      -4
#define CASVFS_ERR_CORRUPT     -5
#define CASVFS_ERR_INTERNAL    -6

/* Library version & active codec info */
CASVFS_API const char* CASVFS_CALL casvfs_version(void);
CASVFS_API const char* CASVFS_CALL casvfs_codec_name(void);

/* Engine lifecycle */
CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create(
    const char* storage_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes);

CASVFS_API void CASVFS_CALL casvfs_destroy(casvfs_engine_t* engine);

/* Attaches the engine to the mounted release's envelopes.
 *
 * The keyring is in memory, so it does NOT survive casvfs_destroy: a re-created engine starts with
 * no keys and therefore an empty file table, even though current_manifest.bin is still mounted.
 * Every read-only entry point then sees nothing (an empty file table), exactly as it would for an
 * envelope whose key was never supplied. A host that wants a re-opened engine to serve the same
 * files hands it the same keys again.
 *
 * Keyring, memory only (32-byte envelope key).
 *
 * Nothing is written to disk: the key dies with the engine. A host that wants its keys back after
 * a restart stores them where it already keeps secrets, and one that must not (an event key
 * delivered by a server response) simply does not. */
CASVFS_API int32_t CASVFS_CALL casvfs_add_key(
    casvfs_engine_t* engine,
    uint32_t key_id,
    const uint8_t key32[32]);

/* Drops a key from memory. Files that were only reachable through that envelope become invisible
 * again (their chunks are untouched). Removing an unknown key returns CASVFS_OK, so cleanup paths
 * are idempotent. */
CASVFS_API int32_t CASVFS_CALL casvfs_remove_key(
    casvfs_engine_t* engine,
    uint32_t key_id);

/* Manifest management. The manifest always arrives as bytes: a host reads the file (or the
 * response body) itself, so one entry point covers both and there is no second path that could
 * validate differently. The switch is recorded by atomically replacing current_manifest.bin, so it
 * survives a crash; there is no "this process only" form (a mount the disk does not know about is
 * a divergence a later casvfs_run_gc settles by deleting one side's chunks). A temporary overlay
 * is casvfs_apply_patch_bytes, which is runtime-only by definition.
 *
 * The mount is all-or-nothing: every envelope the engine can open is authenticated and every chunk
 * of every file in them must already be committed, or the call is refused. There is no filter
 * parameter - "which tags must be downloaded before switching" is the host's policy, decided with
 * casvfs_plan_create before it calls this (a partial mount is not something a reader could act on).
 *
 * A manifest with envelopes but no usable key is refused too: mounting it would publish an empty
 * file table that looks like a store which lost its data. */
CASVFS_API int32_t CASVFS_CALL casvfs_activate_manifest(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len);

/* Builds a download plan for a release manifest.
 *
 * Returns a handle the caller owns, or NULL on failure (malformed manifest, allocation failure).
 * Use casvfs_plan_patch_create for a patch instead. Build a fresh plan after committing or
 * after the keys change; a plan is a snapshot of "missing as of now".
 *
 * tags_nl / files_nl are '\n'-separated UTF-8 lists; NULL or "" means "none". They are a union:
 * a file matching either is included. With both empty, include_all_when_empty decides whether the
 * whole download plan is planned (1, which also reaches chunks behind still-locked envelopes) or
 * nothing is (0).
 *
 * Only files inside an envelope the keyring can open are addressable by tag or path; a locked
 * envelope has no readable file table. locked_key_ids names such envelopes by key_id, and each one
 * named there is planned in full - that is how a host pre-downloads an event before its key is
 * released. The array is a count rather than a list because key ids are integers; NULL with a zero
 * count means "none", and a non-zero count without a pointer is an invalid argument.
 *
 * locked_key_ids applies to *locked* envelopes only. Once the key is in the keyring the envelope is
 * readable and tags/files decide, so pre-downloading an event does not keep pulling the files the
 * host excluded by tag.
 *
 * max_gap_bytes is taken literally: 0 merges only byte-adjacent chunks (no hole at all), and
 * UINT64_MAX disables the limit. Two chunks closer than that are fetched in one request, and the
 * bytes between them are downloaded but ignored - they are not part of any chunk.
 *
 * max_range_bytes bounds one request. A chunk larger than it still gets its own range rather than
 * being dropped. */
CASVFS_API casvfs_plan_t* CASVFS_CALL casvfs_plan_create(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    const char* tags_nl,
    const char* files_nl,
    const uint32_t* locked_key_ids,
    size_t locked_key_id_count,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes);

/* Same, for a hotfix patch instead of a release. Ranges come from the patch's own chunks. */
CASVFS_API casvfs_plan_t* CASVFS_CALL casvfs_plan_create_patch(
    casvfs_engine_t* engine,
    const uint8_t* patch_bytes,
    size_t patch_len,
    const char* tags_nl,
    const char* files_nl,
    const uint32_t* locked_key_ids,
    size_t locked_key_id_count,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes);

/* How many HTTP requests this plan describes. */
CASVFS_API size_t CASVFS_CALL casvfs_plan_range_count(const casvfs_plan_t* plan);

/* The range at `range_index`: which pack to ask for, and an inclusive byte span
 * (HTTP "Range: bytes=start-end"). Returns CASVFS_OK, or CASVFS_ERR_INVALID_ARG for a NULL plan,
 * a NULL output, or an index past the end. Any output pointer may be NULL to skip it.
 *
 * Safe to call concurrently: a plan never changes after it is built. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_get_range(
    const casvfs_plan_t* plan,
    size_t range_index,
    uint32_t* out_pack_id,
    uint64_t* out_start_offset,
    uint64_t* out_end_offset);

/* Hands back the bytes of one fetched range, and lands them.
 *
 * The buffer must hold exactly the range that was asked for: range_len == end - start + 1. A
 * shorter or longer buffer is refused rather than interpreted, because a truncated response would
 * otherwise be sliced into misaligned chunks and fail verification with a confusing cause.
 *
 * The library slices the range into its chunks, checks each one's BLAKE3 against the id the
 * manifest names, and writes it. A mismatch returns CASVFS_ERR_CRYPTO and writes nothing, so the
 * host re-fetches that range and nothing else is affected. Bytes between chunks - the gap
 * max_gap_bytes allowed - are ignored.
 *
 * The write is durable when this returns: no flush step, and nothing kept queued in memory. Each
 * call commits its chunks as one crash-safe batch, so a crash mid-download leaves an index that
 * describes exactly what reached the disk. Committing per range rather than batching is by
 * design: a host may fetch ranges in any order, from any number of threads, and interrupt at any
 * point, and still restart by re-planning from what the store reports.
 *
 * Safe to call from several threads at once on one plan: the store serialises the writes and
 * deduplicates chunks that are already present.
 *
 * Nothing is mounted by this - activating is casvfs_activate_manifest, a separate decision with
 * its own filter. And nothing here protects the bytes from collection: pass the manifest to
 * casvfs_run_gc's extra_manifests, or activate it, before running GC. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_commit_range(
    casvfs_engine_t* engine,
    casvfs_plan_t* plan,
    size_t range_index,
    const uint8_t* range_bytes,
    size_t range_len);

/* Writes anything still buffered and reports whether it landed.
 *
 * Call it after the download loop and check the result. Without this call the same write happens
 * inside casvfs_plan_destroy, which cannot report anything - and a full disk during the last batch
 * would then look like a successful download: the mount succeeds, and every read of those chunks
 * fails later, far from the cause. Checking here turns that into one error at the place that can
 * retry.
 *
 * Not a required step: every range committed before the buffer filled is already durable, and
 * destroy still writes the tail for a host that does not call this.
 *
 * Returns CASVFS_OK, CASVFS_ERR_IO when the write failed (the buffer is kept, so retrying is
 * possible), or CASVFS_ERR_INVALID_ARG. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_flush(casvfs_engine_t* engine, casvfs_plan_t* plan);

/* Releases the handle, writing anything still buffered first.
 *
 * Cannot report a write failure, which is why casvfs_plan_flush exists. Never throws: an exception
 * escaping into C would terminate the process. */
CASVFS_API void CASVFS_CALL casvfs_plan_destroy(casvfs_plan_t* plan);

/* Minimal VFS Stream C ABI (thread-safe for Unity AssetBundle.LoadFromStream) */
CASVFS_API casvfs_file_t* CASVFS_CALL casvfs_open(
    casvfs_engine_t* engine,
    const char* virtual_path);

CASVFS_API uint64_t CASVFS_CALL casvfs_file_size(const casvfs_file_t* file);

/* Returns bytes read (>=0; 0 at/past EOF with graceful truncation), or negative error code */
CASVFS_API int64_t CASVFS_CALL casvfs_read_at(
    casvfs_engine_t* engine,
    const casvfs_file_t* file,
    uint64_t pos,
    void* dst,
    size_t len);

CASVFS_API void CASVFS_CALL casvfs_close(casvfs_file_t* file);

/* Exception helper: materialize physical temp file (e.g., VideoPlayer, SQLite) */
CASVFS_API int32_t CASVFS_CALL casvfs_extract_to_file(
    casvfs_engine_t* engine,
    const char* virtual_path,
    const char* dest_path);

/* Readiness of one virtual file, answered from memory (no disk I/O).
 * Returns 1 ready, 0 not ready or not visible (locked envelope / unknown path), or a
 * negative CASVFS_ERR_* code. */
CASVFS_API int32_t CASVFS_CALL casvfs_is_file_ready(
    casvfs_engine_t* engine,
    const char* virtual_path);

/* Bytes still missing for one virtual file; *out_bytes is set to 0 for a path that is
 * not visible. Returns CASVFS_OK or a negative error code. */
CASVFS_API int32_t CASVFS_CALL casvfs_file_missing_bytes(
    casvfs_engine_t* engine,
    const char* virtual_path,
    uint64_t* out_bytes);

/* Tags of one virtual file, written as a '\n'-separated UTF-8 list (no trailing
 * newline). *out_len always receives the required length excluding the NUL. A buffer
 * that is too small returns CASVFS_ERR_INVALID_ARG without writing, so the caller can
 * size it from a first call with buf == NULL, cap == 0. */
CASVFS_API int32_t CASVFS_CALL casvfs_file_tags(
    casvfs_engine_t* engine,
    const char* virtual_path,
    char* buf,
    size_t cap,
    size_t* out_len);
/* Files of one tag as a '\n'-separated list, same buffer contract. A tag with no local
 * files yields a zero-length list, which is not an error. */
CASVFS_API int32_t CASVFS_CALL casvfs_list_files_by_tag(
    casvfs_engine_t* engine, const char* tag, char* buf, size_t cap, size_t* out_len);

/* ---- Manifest patch (docs/casvfs_patch_design.md) ----
 *
 * A patch is the file-table delta between two releases; the bytes it references are already in
 * the packs those releases describe. Applying one is a manifest operation, so nothing here
 * writes to disk and nothing survives a restart: the merged table lives in memory for this
 * process, and a caller that still wants the hotfix after a restart re-applies it.
 *
 * HOST CONTRACT: on a fresh start, apply the patch BEFORE calling casvfs_run_gc(). GC marks
 * from what is mounted, so a patch applied afterwards has no protection and its chunks may be
 * reclaimed - not corruption, but the next apply downloads them again.
 */

/* Applies a patch on top of the mounted release. Refused (CASVFS_ERR_INVALID_ARG) when the
 * patch targets another release or when a file the filter wants still has missing chunks; the
 * engine is then left exactly as it was. CASVFS_ERR_CORRUPT means the bytes are not a valid
 * patch. Like a mount it authenticates every envelope the engine can open and requires every
 * chunk of the files it carries to be present; a locked layer may still be missing. */
CASVFS_API int32_t CASVFS_CALL casvfs_apply_patch_bytes(
    casvfs_engine_t* engine,
    const uint8_t* patch_bytes,
    size_t patch_len);

/* Drops the applied patch, returning the mounted release's own file table. */
CASVFS_API int32_t CASVFS_CALL casvfs_revert_patch(casvfs_engine_t* engine);

/* Reports the applied patch. No patch writes 0 to both outputs, which is not an error - a host
 * asks this on every start. The ids are identifiers, not sequence numbers: do not compare them
 * to decide which is newer. */
CASVFS_API int32_t CASVFS_CALL casvfs_current_patch_info(
    casvfs_engine_t* engine, uint32_t* out_base_version, uint32_t* out_patch_id);

/* Mark-Sweep-Compact Volume GC.
 *
 * What is always kept: the mounted manifest's files the filter selects, the *entire* plan of every
 * envelope that is not openable - no key, or a key that does not authenticate it - and every entry
 * still held by an open handle.
 *
 * There is deliberately no locked_key_ids parameter here. tags/files can only name readable
 * content, and an unreadable envelope is never partially collectable: the VFS cannot decrypt it,
 * so it cannot know which of its chunks the host would accept losing. All of them stay, and a
 * parameter that suggested otherwise would be a trap.
 *
 * The decision is per envelope. One damaged or spliced envelope protects its own plan and nothing
 * else, so a corrupt event lock cannot keep a whole releasable release alive.
 *
 * extra_manifests are marked wholesale. That is how a host protects something the VFS cannot see:
 * a release it pre-downloaded but has not mounted, or a version it keeps for rollback. Pass 0 for
 * none. The VFS stores no such list, so what survives is exactly what the host says survives. */
CASVFS_API int32_t CASVFS_CALL casvfs_run_gc(
    casvfs_engine_t* engine,
    double compaction_threshold,
    uint32_t max_volumes,
    const char* tags_nl,
    const char* files_nl,
    int32_t include_all_when_empty,
    const uint8_t* const* extra_manifests,
    const size_t* extra_manifest_lens,
    size_t extra_manifest_count,
    casvfs_gc_stats_t* out_stats);

/* Index recovery from vol_XXXX.dat 44B frame headers */
CASVFS_API int32_t CASVFS_CALL casvfs_rebuild_index(casvfs_engine_t* engine);

#ifdef __cplusplus
}
#endif

#endif /* CASVFS_C_H */
