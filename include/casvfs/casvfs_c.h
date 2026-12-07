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

/* Range plan entry: one contiguous HTTP range plus the chunks inside it.
 *
 * The caller sets `chunks` (may be NULL) and `chunks_capacity` on every entry of
 * out_requests; the call fills up to that many chunks and always reports the real count in
 * `chunk_count`, so a host can size its arrays first with max_requests == 0 and read
 * *out_total_chunks. Without the per-chunk list a host cannot map a downloaded slice back to
 * chunk ids, which is what commit needs.
 */
typedef struct casvfs_range_chunk {
    uint8_t  chunk_id[32];
    uint32_t remote_pack_id;
    uint64_t remote_offset;
    uint32_t comp_len;
} casvfs_range_chunk_t;

typedef struct casvfs_range_request {
    uint32_t remote_pack_id;
    uint64_t start_offset;
    uint64_t end_offset;
    uint32_t chunk_count;
    casvfs_range_chunk_t* chunks;
    uint32_t chunks_capacity;
} casvfs_range_request_t;

typedef struct casvfs_chunk_input {
    uint8_t        chunk_id[32];
    const uint8_t* ciphertext;
    uint32_t       comp_len;
} casvfs_chunk_input_t;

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
 * casvfs_plan_ranges before it calls this (a partial mount is not something a reader could act on).
 *
 * A manifest with envelopes but no usable key is refused too: mounting it would publish an empty
 * file table that looks like a store which lost its data. */
CASVFS_API int32_t CASVFS_CALL casvfs_activate_manifest(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len);

/* Sync planning & 3-phase crash-safe chunk commit.
 *
 * tags_nl / files_nl are '\n'-separated UTF-8 lists; NULL or "" means "none". They are a union:
 * a file matching either is included. With both empty, include_all_when_empty decides whether the
 * whole download plan is planned (1, which also reaches chunks behind still-locked envelopes) or
 * nothing is (0). So "everything" and "nothing" are one argument apart rather than one function
 * apart.
 *
 * Only files inside an envelope the keyring can open are addressable by tag or path; a locked
 * envelope has no readable file table. locked_key_ids names such envelopes by key_id: each one
 * named there is planned in full, which is how a host pre-downloads an event before the key is
 * released. The array is a count, not a '
' list, because key ids are integers; NULL with a zero
 * count means "none", and a non-zero count without a pointer is an invalid argument.
 *
 * locked_key_ids applies to *locked* envelopes only. Once the key is in the keyring the envelope is
 * readable, and tags/files decide - so pre-downloading an event does not silently pull the files
 * the host excluded by tag for as long as it keeps passing the argument.
 *
 * max_gap_bytes is taken literally: 0 merges only byte-adjacent chunks (no hole at all), and
 * UINT64_MAX disables the limit entirely.
 *
 * Pass max_requests == 0 for the sizing pass: out_total_requests and out_total_chunks are always
 * written, so the host can allocate both arrays in one go. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_ranges(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    const char* tags_nl,
    const char* files_nl,
    const uint32_t* locked_key_ids,
    size_t locked_key_id_count,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests,
    size_t max_requests,
    size_t* out_total_requests,
    size_t* out_total_chunks);

/* Commits verified chunks. This does one thing: land the bytes and publish the index.
 *
 * Activating is a separate call (casvfs_activate_manifest) because it is a separate decision with
 * its own filter: a commit that also mounted would have to guess which files the caller wants
 * present, and the only filter it could guess with is "everything visible" - which a per-tag
 * download never satisfies. Nothing is protected by the commit alone either: pass the manifest to
 * casvfs_run_gc's extra_manifests (or activate it) before collecting, or those chunks look
 * unreferenced. */
CASVFS_API int32_t CASVFS_CALL casvfs_commit_chunks(
    casvfs_engine_t* engine,
    const casvfs_chunk_input_t* chunks,
    size_t chunk_count);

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

/* Plans the ranges a patch still needs. The filter follows the usual rule: with tags/files
 * given, only files inside envelopes this engine can open are addressable; with no filter and
 * include_all_when_empty, the whole plan is returned. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_patch_ranges_bytes(
    casvfs_engine_t* engine,
    const uint8_t* patch_bytes,
    size_t patch_len,
    const char* tags_nl,
    const char* files_nl,
    const uint32_t* locked_key_ids,
    size_t locked_key_id_count,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests,
    size_t max_requests,
    size_t* out_total_requests,
    size_t* out_total_chunks);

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
