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

/* Keyring management (32-byte envelope key).
 * Adds the key and persists keyring.bin atomically: CASVFS_OK means the key is
 * durable and live, CASVFS_ERR_IO means neither changed (safe to retry). */
CASVFS_API int32_t CASVFS_CALL casvfs_add_key(
    casvfs_engine_t* engine,
    uint32_t key_id,
    const uint8_t key32[32]);

/* Same as casvfs_add_key, with an explicit persistence choice.
 * persist_keyring == 0 keeps the key in memory only (session-scoped: nothing is
 * written to keyring.bin, the key dies with the engine and the host must supply
 * it again after a restart). Any non-zero value behaves like casvfs_add_key. */
CASVFS_API int32_t CASVFS_CALL casvfs_add_key_ex(
    casvfs_engine_t* engine,
    uint32_t key_id,
    const uint8_t key32[32],
    int32_t persist_keyring);

/* Drops a key from memory and from keyring.bin; the file is deleted once no keys
 * remain. Files that were only reachable through that envelope become invisible
 * again (their chunks are untouched). Removing an unknown key returns CASVFS_OK,
 * so cleanup paths are idempotent. CASVFS_ERR_IO means nothing changed. */
CASVFS_API int32_t CASVFS_CALL casvfs_remove_key(
    casvfs_engine_t* engine,
    uint32_t key_id);

/* Manifest management */
CASVFS_API int32_t CASVFS_CALL casvfs_activate_manifest_bytes(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    int32_t persist_atomic);

CASVFS_API int32_t CASVFS_CALL casvfs_activate_manifest_file(
    casvfs_engine_t* engine,
    const char* manifest_path,
    int32_t persist_atomic);

CASVFS_API int32_t CASVFS_CALL casvfs_register_pending_manifest_bytes(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len);

CASVFS_API void CASVFS_CALL casvfs_clear_pending_manifests(casvfs_engine_t* engine);

/* Sync planning & 3-phase crash-safe chunk commit */
/* max_gap_bytes is taken literally: 0 merges only byte-adjacent chunks (no hole at all),
 * and UINT64_MAX disables the limit entirely. An earlier version treated 0 as "use the
 * default", which made "never merge across a hole" impossible to express.
 *
 * Pass max_requests == 0 for the sizing pass: out_total_requests and out_total_chunks are
 * always written, so the host can allocate both arrays in one go. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_ranges(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests,
    size_t max_requests,
    size_t* out_total_requests,
    size_t* out_total_chunks);

/* Tag/path filtered planning (fmt_ver 3 subscriptions).
 *
 * tags_nl / files_nl are '\n'-separated UTF-8 lists; NULL or "" means "none". They are
 * a union: a file matching either is included. With both empty, include_all_when_empty
 * decides whether the whole download plan is synced (1, also reaches chunks behind
 * still-locked envelopes) or nothing is (0).
 *
 * Only files inside an envelope the keyring can open are addressable by tag or path; a
 * locked envelope has no readable file table. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_ranges_filtered(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    const char* tags_nl,
    const char* files_nl,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests,
    size_t max_requests,
    size_t* out_total_requests,
    size_t* out_total_chunks);

CASVFS_API int32_t CASVFS_CALL casvfs_commit_chunks(
    casvfs_engine_t* engine,
    const casvfs_chunk_input_t* chunks,
    size_t chunk_count,
    const uint8_t* optional_manifest_bytes,
    size_t optional_manifest_len);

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

/* Sharded releases (Step 3). A root manifest crosses this boundary as its raw published
 * bytes: the C side never has to model the structure, and a root that fails validation is
 * rejected exactly where it would be on the C++ side.
 *
 * casvfs_plan_shards_bytes answers "which shards does this install need": lines of
 * "<shard_id>	<key_id>	<comp_len>", following the same buffer contract as the list
 * accessors below. include_all takes every shard instead of only the subscribed ones.
 *
 * casvfs_activate_root_* mounts the release; every planned shard's payload must already be
 * in the store (it is a chunk, committed through the normal verified path), otherwise the
 * call fails and publishes nothing. */
/* Lines of "shard_id	key_id	remote_pack_id	remote_offset	comp_len	shard_chunk_id_hex":
 * everything a host needs to fetch the sub-manifest image itself, without a second lookup. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_shards_bytes(
    casvfs_engine_t* engine,
    const uint8_t* root_bytes,
    size_t root_len,
    int32_t include_all,
    char* buf,
    size_t cap,
    size_t* out_len);

/* The same line format for the shards this install asked to prefetch. Only private shards
 * are returned; a public one is covered by the subscription instead. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_prefetch_shards_bytes(
    casvfs_engine_t* engine,
    const uint8_t* root_bytes,
    size_t root_len,
    char* buf,
    size_t cap,
    size_t* out_len);

/* Data range plan of one shard, with the shard-bound envelope AAD applied. The shard's
 * sub-manifest must already be in the store (it is a chunk, committed like any other). */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_shard_ranges_bytes(
    casvfs_engine_t* engine,
    const uint8_t* root_bytes,
    size_t root_len,
    const char* shard_id,
    const char* tags_nl,
    const char* files_nl,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests,
    size_t max_requests,
    size_t* out_total_requests,
    size_t* out_total_chunks);

/* Registers a sharded release as pending, naming the shards this run staged ('
'-separated
 * ids). Nothing is mounted; GC protects those shards until activation. */
CASVFS_API int32_t CASVFS_CALL casvfs_register_pending_root_bytes(
    casvfs_engine_t* engine,
    const uint8_t* root_bytes,
    size_t root_len,
    const char* shard_ids_nl);

/* The mounted release's root, serialized as published, so a host can persist or inspect it.
 * Zero length means the mounted release is monolithic. */
CASVFS_API int32_t CASVFS_CALL casvfs_current_root_bytes(
    casvfs_engine_t* engine, uint8_t* buf, size_t cap, size_t* out_len);

CASVFS_API int32_t CASVFS_CALL casvfs_activate_root_bytes(
    casvfs_engine_t* engine,
    const uint8_t* root_bytes,
    size_t root_len,
    int32_t persist_atomic);

CASVFS_API int32_t CASVFS_CALL casvfs_activate_root_file(
    casvfs_engine_t* engine,
    const char* root_path,
    int32_t persist_atomic);

/* Subscription management (mode B). The record is the single source of truth for
 * activation preflight, planning and GC; every call writes it durably before touching
 * memory, so a failed call (CASVFS_ERR_IO) leaves both unchanged. All are idempotent.
 * casvfs_unsubscribe_tag refuses "core" with CASVFS_ERR_INVALID_ARG (an argument error,
 * never conflated with a failed write). */
CASVFS_API int32_t CASVFS_CALL casvfs_subscribe_tag(casvfs_engine_t* engine, const char* tag);
CASVFS_API int32_t CASVFS_CALL casvfs_unsubscribe_tag(casvfs_engine_t* engine, const char* tag);
CASVFS_API int32_t CASVFS_CALL casvfs_pin_file(casvfs_engine_t* engine, const char* virtual_path);
CASVFS_API int32_t CASVFS_CALL casvfs_unpin_file(casvfs_engine_t* engine, const char* virtual_path);

/* Subscribed tags / pinned files as a '\n'-separated list, same buffer contract as
 * casvfs_file_tags. */
CASVFS_API int32_t CASVFS_CALL casvfs_subscribed_tags(
    casvfs_engine_t* engine, char* buf, size_t cap, size_t* out_len);
CASVFS_API int32_t CASVFS_CALL casvfs_pinned_files(
    casvfs_engine_t* engine, char* buf, size_t cap, size_t* out_len);

/* Applies a named profile from a root manifest to the subscription. Pinned files are kept;
 * the per-tag subscription stays the single source of truth afterwards. An unknown profile
 * is CASVFS_ERR_INVALID_ARG, a failed write is CASVFS_ERR_IO. */
CASVFS_API int32_t CASVFS_CALL casvfs_set_download_profile(
    casvfs_engine_t* engine,
    const uint8_t* root_bytes,
    size_t root_len,
    const char* profile_name);

/* Private shards to download before their release key exists. Both mutators write
 * subscriptions.bin durably, so the set survives a restart and GC protects it. */
CASVFS_API int32_t CASVFS_CALL casvfs_subscribe_prefetch_shard(
    casvfs_engine_t* engine, const char* shard_id);
CASVFS_API int32_t CASVFS_CALL casvfs_unsubscribe_prefetch_shard(
    casvfs_engine_t* engine, const char* shard_id);
CASVFS_API int32_t CASVFS_CALL casvfs_prefetch_shards(
    casvfs_engine_t* engine, char* buf, size_t cap, size_t* out_len);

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
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests,
    size_t max_requests,
    size_t* out_total_requests,
    size_t* out_total_chunks);

/* Applies a patch on top of the mounted release. Refused (CASVFS_ERR_INVALID_ARG) when the
 * patch targets another release or when a subscribed file's chunks are still missing; the engine
 * is then left exactly as it was. CASVFS_ERR_CORRUPT means the bytes are not a valid patch. */
CASVFS_API int32_t CASVFS_CALL casvfs_apply_patch_bytes(
    casvfs_engine_t* engine, const uint8_t* patch_bytes, size_t patch_len);

/* Drops the applied patch, returning the mounted release's own file table. */
CASVFS_API int32_t CASVFS_CALL casvfs_revert_patch(casvfs_engine_t* engine);

/* Reports the applied patch. No patch writes 0 to both outputs, which is not an error - a host
 * asks this on every start. The ids are identifiers, not sequence numbers: do not compare them
 * to decide which is newer. */
CASVFS_API int32_t CASVFS_CALL casvfs_current_patch_info(
    casvfs_engine_t* engine, uint32_t* out_base_version, uint32_t* out_patch_id);

/* Mark-Sweep-Compact Volume GC */
CASVFS_API int32_t CASVFS_CALL casvfs_run_gc(
    casvfs_engine_t* engine,
    double compaction_threshold,
    uint32_t max_volumes,
    casvfs_gc_stats_t* out_stats);

/* Index recovery from vol_XXXX.dat 44B frame headers */
CASVFS_API int32_t CASVFS_CALL casvfs_rebuild_index(casvfs_engine_t* engine);

#ifdef __cplusplus
}
#endif

#endif /* CASVFS_C_H */
