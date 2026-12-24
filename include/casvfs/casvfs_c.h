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

typedef struct casvfs_scrub_stats {
    uint32_t volumes_scanned;
    uint32_t volumes_truncated;
    uint64_t chunks_checked;
    uint64_t chunks_valid;
    uint64_t chunks_corrupt;
    uint64_t bytes_scanned;
    uint64_t bytes_corrupt;
    uint32_t ext_files_removed;
} casvfs_scrub_stats_t;

typedef struct casvfs_scrub_progress {
    uint32_t volumes_done;
    uint32_t volumes_total;
    uint64_t bytes_scanned;
    uint64_t bytes_total;
    uint64_t chunks_corrupt;
} casvfs_scrub_progress_t;

/* Return non-zero to continue scanning, or 0 to cancel safely without mutating the store. */
typedef int32_t (CASVFS_CALL *casvfs_scrub_progress_cb)(
    const casvfs_scrub_progress_t* progress,
    void* user_data);

/* Engine lifecycle */
/* Creates an engine over a writable store plus a read-only seed layer.
 *
 * seed_dir is a complete store shipped inside the installer. Chunks it holds are read from there
 * and never copied into storage_dir, so a fresh install serves its starter content without
 * allocating a second copy. init() refuses to start if the seed's local_index.bin is missing or
 * unreadable, or if any volume it names is absent or truncated - a seed that cannot be trusted
 * must not silently fall back to re-downloading everything it was meant to supply.
 *
 * Neither this call nor anything the engine does later writes, truncates, renames or deletes
 * anything under seed_dir.
 *
 * The writable manifest wins. Only a missing manifest falls back to the seed.
 * Use casvfs_target_from_seed to explicitly select a different seed release.
 *
 * seed_dir NULL or "" behaves exactly like casvfs_create. Returns NULL on any failure. */
CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_seed(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes);

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create(
    const char* storage_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes);

typedef struct casvfs_key {
    uint32_t key_id;
    uint8_t  key32[32];
} casvfs_key_t;

/* Like casvfs_create_with_seed, registering all initial keys before the first mount so a
 * restart reads the manifest and builds the file table only once. seed_dir is optional.
 * Keys are copied during the call, in order (last key for an ID wins). NULL keys requires
 * key_count == 0. Additional keys may still be registered later with casvfs_add_key. */
CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_keys(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes,
    const casvfs_key_t* keys,
    size_t key_count);

enum { CASVFS_READ_AUTO = 0, CASVFS_READ_PREAD = 1, CASVFS_READ_MMAP = 2 };

/* Zero-init for defaults (Auto, 16 MiB windows, 64 MiB per engine).
 * Android only: supply both JavaVM* and an AssetManager jobject on a JNI-attached
 * thread to read seed_dir relative to assets/. The engine retains a global ref.
 * Leave both NULL for ordinary filesystem paths on all platforms. */
typedef struct casvfs_read_options {
    int backend;
    size_t mmap_window_bytes;
    size_t mmap_cache_bytes;
    void* android_java_vm;
    void* android_asset_manager;
    int seed_chunks_only; /* Skip even the initial seed manifest fallback. */
} casvfs_read_options_t;

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_options(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes,
    const casvfs_key_t* keys,
    size_t key_count,
    const casvfs_read_options_t* options);

/* Existing create functions use BALANCED (bounded pathless shard pipeline).
 * PARALLEL also overlaps store initialization with manifest loading.
 * SERIAL uses no mount worker. All three complete synchronously. */
enum { CASVFS_MOUNT_BALANCED = 0, CASVFS_MOUNT_PARALLEL = 1, CASVFS_MOUNT_SERIAL = 2 };

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_mount_mode(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes,
    const casvfs_key_t* keys,
    size_t key_count,
    const casvfs_read_options_t* options,
    int mount_mode);

/* Releases the engine and everything it owns.
 *
 * Threading contract, stated because it cannot be enforced without reference counting every handle
 * and is not worth that cost: casvfs_destroy() must be the last call on this engine. No other thread
 * may be inside *any* call taking this engine, this engine's targets or this engine's plans when it
 * runs - reads included (casvfs_open, casvfs_read_at, casvfs_is_file_ready, casvfs_run_gc,
 * casvfs_add_key / casvfs_remove_key, casvfs_begin_update_session / casvfs_end_update_session,
 * every casvfs_target_* and every casvfs_plan_*). This is the same rule a C library has for
 * free(): the handle is released, and anything still holding it is a caller bug.
 *
 * Plans created on the engine may be destroyed after it - their engine back-pointer is cleared
 * first, so casvfs_plan_destroy() sees a dead engine rather than freed memory - but they must not
 * be *used* after it, since a plan's chunk ids, ranges and impl all belong to the engine.
 *
 * On concurrency in general: calls on *different* objects may run at the same time, and the engine
 * serializes what it shares (the mounted state, the store, the update session). What this library
 * does not do is protect a target or a plan from concurrent use of that same object - a target or
 * plan is a C struct, not a synchronized container. Concretely:
 *
 *   - one target: casvfs_target_add_patch() must not run while another thread is inside
 *     casvfs_plan_create(), casvfs_target_manifest() or casvfs_target_add_patch() on it;
 *   - one plan: the configuration calls (casvfs_plan_add_tag, casvfs_plan_exclude_tag, ...) must
 *     finish before casvfs_plan_build(), and casvfs_plan_destroy() must not run while another
 *     thread is inside any other call on that plan - including casvfs_plan_get_range(), which is
 *     pure but reads memory the plan owns;
 *   - casvfs_plan_commit_range() and casvfs_plan_flush() on the same plan are serialized against
 *     each other and against session teardown, but see their own notes for what that does and does
 *     not cover.
 * The short version: share the engine between threads, not the target or the plan. */
CASVFS_API void CASVFS_CALL casvfs_destroy(casvfs_engine_t* engine);

/* Adjust the plaintext LRU budget (zero disables it), clear its contents, or
 * trim both plaintext and idle mmap windows. Open handles and plans stay valid.
 * trim_memory also requests process-wide unused heap page reclamation on glibc
 * and Android API 28+. Use it on memory pressure, outside latency-sensitive code.
 * A target owns a separate decoded cache, released by casvfs_target_release_cache. */
CASVFS_API int32_t CASVFS_CALL casvfs_set_cache_capacity(casvfs_engine_t* engine, size_t bytes);
CASVFS_API int32_t CASVFS_CALL casvfs_clear_read_cache(casvfs_engine_t* engine);
CASVFS_API int32_t CASVFS_CALL casvfs_trim_memory(casvfs_engine_t* engine);

/* Reports the library version, for a host that logs what it loaded. */
CASVFS_API const char* CASVFS_CALL casvfs_version(void);

/* Reports the active compression codec. Useful when a host wants to confirm zstd linkage. */
CASVFS_API const char* CASVFS_CALL casvfs_codec_name(void);

/* Configures the engine's default external materialization rule.
 *
 * path_globs_nl and tag_globs_nl are '\n'-separated UTF-8 lists (NULL or "" clears that list).
 * Union matching: unlocked files matching any path glob (*, ?, **) or any tag glob (*, ?) bypass
 * local vol_XXXX.dat for their exclusive chunks and are materialized directly under
 * <storage_dir>/ext/.
 *
 * Takes effect for subsequent casvfs_plan_build() calls that do not specify their own plan-level
 * external globs. */
CASVFS_API int32_t CASVFS_CALL casvfs_set_default_external_rule(
    casvfs_engine_t* engine,
    const char* path_globs_nl,
    const char* tag_globs_nl);

/* Attaches a key to the engine's keyring, so the envelopes for that key_id can be opened.
 *
 * The keyring is memory only, so it does NOT survive casvfs_destroy: a re-created engine starts
 * with no keys and therefore an empty file table, even though current_manifest.bin is still
 * mounted. Every read-only entry point then sees nothing, exactly as it would for an envelope whose
 * key was never supplied. A host that wants a re-opened engine to serve the same files hands it the
 * same keys again.
 *
 * Nothing is written to disk: the key dies with the engine. A host that wants its keys back after
 * a restart stores them where it already keeps secrets, and one that must not (an event key
 * delivered by a server response) simply does not. */
CASVFS_API int32_t CASVFS_CALL casvfs_add_key(
    casvfs_engine_t* engine,
    uint32_t key_id,
    const uint8_t key32[32]);

/* Drops a key from memory, clears the plaintext chunk cache, and invalidates any open file
 * handles that were opened under that key_id. Files that were only reachable through that
 * envelope become invisible again (their chunks are untouched). Removing an unknown key returns
 * CASVFS_OK, so cleanup paths are idempotent. */
CASVFS_API int32_t CASVFS_CALL casvfs_remove_key(
    casvfs_engine_t* engine,
    uint32_t key_id);

/* A release plus the patches that lead away from it.
 *
 * A patch is a step: it edits one release into the next. Two of them chain when the first's target
 * equals the second's base, which is how "v100 -> v101 -> v102" is expressible without publishing a
 * v102 release. A target holds that whole chain and expands nothing: building one is cheap, so a
 * host can assemble the target for a version it is not serving, plan what that version still needs,
 * download it, and switch once - all while readers keep seeing the old version.
 *
 * Add patches in order, starting from the base. Each must land where the previous ended; that check
 * is what keeps a chain from describing a release nobody produced.
 *
 * The handle copies what it needs, so it may be destroyed independently of any plan built from it. */
typedef struct casvfs_target casvfs_target_t;

/* Creates a target from a CMNF fmt 13 Manifest (either a CDN manifest/<hash>.bin or a persisted
 * local current_manifest.bin -- both use the exact same wire format). Returns NULL when the bytes
 * do not parse. */
CASVFS_API casvfs_target_t* CASVFS_CALL casvfs_target_create(const uint8_t* manifest_bytes,
                                                             size_t manifest_len);

/* The version of the mounted release plus its applied patches, or 0 when nothing is mounted.
 *
 * Prefer this to reading the version off casvfs_target_from_mounted(): that call has to reload and
 * parse the whole manifest to build a target, which on a 250k-file release costs a few hundred ms
 * and a full copy of the manifest in memory. This answers from state the engine already holds. */
CASVFS_API uint32_t CASVFS_CALL casvfs_mounted_version(casvfs_engine_t* engine);

/* The mounted release plus whatever patches are applied, as a target. Returns NULL when nothing is
 * mounted. The result is independent: destroying it does not affect the engine.
 *
 * Reloads and parses the manifest. Do not call this only to learn the version - use
 * casvfs_mounted_version() for that. */
CASVFS_API casvfs_target_t* CASVFS_CALL casvfs_target_from_mounted(casvfs_engine_t* engine);

/* Appends one unified shard-delta patch ("CPAT" fmt 4, covering all key_ids). `patch.base_version`
 * must equal `casvfs_target_tip_version(target)`.
 *
 * Returns CASVFS_OK, CASVFS_ERR_INVALID_ARG when the chain would break, or CASVFS_ERR_CORRUPT
 * when the bytes are not a valid CPAT fmt 4 patch. */
CASVFS_API int32_t CASVFS_CALL casvfs_target_add_patch(casvfs_target_t* target,
                                                       const uint8_t* patch_bytes,
                                                       size_t patch_len);

/* The version the chain starts from. */
CASVFS_API uint32_t CASVFS_CALL casvfs_target_base_version(const casvfs_target_t* target);

/* The version the chain ends at: the base when no patch was added, otherwise the last step's
 * target. This is what a plan describes and what activation serves. */
CASVFS_API uint32_t CASVFS_CALL casvfs_target_tip_version(const casvfs_target_t* target);

/* How many patches the chain carries. 0 means "the base release alone", which is what a host
 * checks to decide whether an undo is worth offering. */
CASVFS_API size_t CASVFS_CALL casvfs_target_patch_count(const casvfs_target_t* target);

/* Releases any cached decrypted file table held inside `target` (populated lazily on the first
 * casvfs_plan_build() to accelerate repeated streaming plans on the same target). Safe to call at
 * any time; the next build repopulates the cache on demand. */
CASVFS_API void CASVFS_CALL casvfs_target_release_cache(casvfs_target_t* target);

CASVFS_API void CASVFS_CALL casvfs_target_destroy(casvfs_target_t* target);

/* Update session lifecycle (reference-counted; calls may be nested).
 *
 * Entering a session loads the local chunk hash index needed for planning and committing
 * downloads. Outside an active update session, casvfs_plan_create(), casvfs_plan_build(),
 * casvfs_plan_commit_range() and casvfs_plan_flush() fail (NULL / CASVFS_ERR_INVALID_ARG).
 * Runtime reads and casvfs_activate_target() work both inside and outside a session;
 * casvfs_run_gc() returns CASVFS_ERR_BUSY while a session is active so uncommitted/unactivated
 * downloads cannot be reclaimed out from under the updater.
 *
 * For high-frequency streaming downloads, keep one session open and reuse one casvfs_target_t
 * across a burst of small plans so both the local chunk index and the target's decrypted file
 * table stay warm, then call casvfs_end_update_session() and casvfs_target_destroy() when idle
 * to return to minimal runtime memory.
 *
 * Every successful casvfs_begin_update_session() MUST be paired with a matching
 * casvfs_end_update_session() (e.g., in a finally / RAII block): a leaked session keeps the local
 * chunk index pinned in RAM and causes casvfs_run_gc() to keep returning CASVFS_ERR_BUSY. */
CASVFS_API int32_t CASVFS_CALL casvfs_begin_update_session(casvfs_engine_t* engine);

/* Leaves an update session. When the outermost session ends, pending runtime bindings are
 * synchronized and the local chunk hash index is unloaded. Returns CASVFS_ERR_INVALID_ARG if no
 * session is active.
 *
 * Order matters with plans and downloads:
 *   1. casvfs_plan_build() a plan, and keep it alive while its ranges are being downloaded.
 *   2. casvfs_plan_commit_range() for each range whose bytes came back.
 *   3. casvfs_plan_flush() to push the buffered chunks to the store.
 *   4. casvfs_plan_destroy().
 *   5. casvfs_end_update_session().
 *
 * Steps 3 and 4 overlap by design. casvfs_plan_commit_range() verifies each chunk's hash and keeps
 * the verified bytes in the plan, writing them to the store once about CASVFS_PLAN_FLUSH_BYTES has
 * accumulated or the caller asks. That buffering is what makes a burst of small ranges cost one
 * write instead of thousands - but it means a plan can hold data after the last commit.
 *
 * A live plan with a pending buffer blocks session end (CASVFS_ERR_BUSY).
 * Flush to commit or destroy to discard the remaining buffer.
 *
 * A plan that has not been built refuses to build after the session ends, returning
 * CASVFS_ERR_INVALID_ARG with casvfs_last_error() naming the reason. A plan that was already built
 * keeps serving its range list, which is plain data and stays valid until casvfs_plan_destroy(). */
CASVFS_API int32_t CASVFS_CALL casvfs_end_update_session(casvfs_engine_t* engine);

/* Inspect the read-only seed, including APK assets. The returned target is caller-owned.
 * A missing seed/manifest returns NULL. Binding change returns 1 on mismatch, 0 if
 * unchanged or no binding exists, or a negative error. Persisting an unchanged
 * writable manifest keeps the previous binding. Neither query switches versions. */
CASVFS_API casvfs_target_t* CASVFS_CALL casvfs_target_from_seed(casvfs_engine_t* engine);
CASVFS_API int32_t CASVFS_CALL casvfs_seed_binding_changed(casvfs_engine_t* engine);

/* Mount only, or install only for restart. Fully locked targets are supported.
 * The GC protects a distinct installed release until it is replaced. */
CASVFS_API int32_t CASVFS_CALL casvfs_mount_target(casvfs_engine_t* engine,
                                                 const casvfs_target_t* target);
CASVFS_API int32_t CASVFS_CALL casvfs_persist_target(casvfs_engine_t* engine,
                                                   const casvfs_target_t* target);

/* Enumerate readable files of a target before mounting. Path is NULL for pathless
 * targets. All pointers are borrowed during the callback, which runs without
 * engine locks. Return 0 to stop with CASVFS_ERR_CANCELLED. */
typedef int32_t (CASVFS_CALL *casvfs_target_file_cb)(
    void* context, uint32_t file_id, uint32_t key_id, const char* path,
    uint64_t size, const char* const* tags, size_t tag_count);
CASVFS_API int32_t CASVFS_CALL casvfs_target_visit_files(
    casvfs_engine_t* engine, const casvfs_target_t* target,
    casvfs_target_file_cb visit, void* context);

/* Publishes a target: its base becomes the mounted release and its patches become the runtime
 * overlay (casvfs_mounted_version() returns target's tip version; restarts return to the persisted
 * base unless casvfs_activate_target_persist() is used).
 *
 * Atomic from a reader's point of view - the file table is built from the merged chain and swapped
 * in once, so an open handle keeps the bytes it opened and only lookup changes.
 *
 * Like mounting, it does not audit the store: whether every chunk is present is the host's
 * decision, made by planning first. It does authenticate - a chain that is not contiguous, or an
 * envelope whose key is held and which still will not open, is refused and the engine is left
 * exactly as it was. */
CASVFS_API int32_t CASVFS_CALL casvfs_activate_target(casvfs_engine_t* engine,
                                                      const casvfs_target_t* target);

/* Persistently activates a target: folds the patch chain via keyless shard merge into a single
 * canonical CMNF fmt 13 Manifest (enforcing BLAKE3 == target_manifest_blake3, requiring ZERO keys
 * for locked envelopes), atomically writes it to current_manifest.bin, and clears the runtime
 * patch overlay. For an unpatched target this may release the planning cache before mounting.
 * Existing plans remain valid and the next plan rebuilds the cache on demand.
 *
 * The persisted current_manifest.bin is byte-for-byte identical (same BLAKE3) to the CDN's
 * manifest/<hash>.bin for tip_version(). After a restart, the engine boots directly at
 * tip_version() with zero patch replay, and GC marks only chunks referenced by the merged
 * tip (including reclaiming old chunks of deleted files inside locked envelopes).
 *
 * On any failure (invalid/non-contiguous chain, BLAKE3 mismatch, unlocked shard auth failure,
 * cross-shard duplicate virtual_path, or I/O error), the previously mounted version, file table,
 * and on-disk current_manifest.bin are left untouched.
 *
 * Returns CASVFS_OK, CASVFS_ERR_INVALID_ARG, CASVFS_ERR_CRYPTO, CASVFS_ERR_CORRUPT, or
 * CASVFS_ERR_IO. */
CASVFS_API int32_t CASVFS_CALL casvfs_activate_target_persist(casvfs_engine_t* engine,
                                                              const casvfs_target_t* target);

/* Keylessly merges `target`'s base CMNF fmt 13 Manifest and CPAT fmt 4 patch chain and serializes
 * the resulting canonical CMNF fmt 13 bytes into `out_buf` without needing any engine or keys.
 *
 * The returned bytes are byte-for-byte identical (same BLAKE3) to the server-published CDN
 * manifest/<hash>.bin for tip_version(), and can be passed directly to casvfs_target_create() or
 * casvfs_run_gc() extra_manifests.
 *
 * Two-call sizing contract:
 *   - *out_len always receives the required byte length on valid inputs.
 *   - Pass out_buf == NULL, cap == 0 to query the required length (returns CASVFS_OK).
 *   - If cap < required length (with out_buf != NULL), writes nothing to out_buf and returns
 *     CASVFS_ERR_INVALID_ARG (-1). */
CASVFS_API int32_t CASVFS_CALL casvfs_target_manifest(const casvfs_target_t* target,
                                                      uint8_t* out_buf,
                                                      size_t cap,
                                                      size_t* out_len);

/* Download plan: an opaque handle over "what is still missing, as HTTP ranges".
 *
 * Two phases: configure, build once, then fetch and commit. Nothing about the pack format reaches
 * the caller - no chunk ids, no offsets within a range, no nested pointer arrays.
 *
 *     casvfs_begin_update_session(engine);
 *     casvfs_plan_t* plan = casvfs_plan_create(engine, target);
 *     casvfs_plan_add_tag(plan, "core");
 *     size_t n = 0;
 *     casvfs_plan_build(plan, &n, NULL);
 *     for (size_t i = 0; i < n; ++i) {
 *         const char* pack_hash; uint64_t start, end;
 *         casvfs_plan_get_range(plan, i, &pack_hash, &start, &end);
 *         fetch(pack_url(pack_hash), start, end, &buf, &len); // the host's HTTP layer
 *         casvfs_plan_commit_range(engine, plan, i, buf, len);
 *     }
 *     casvfs_plan_flush(engine, plan);
 *     casvfs_plan_destroy(plan);
 *     casvfs_end_update_session(engine);
 *
 * A plan is bound to the engine that created it and copies the target, so the target may be
 * destroyed first. Plans should be destroyed before their engine; if an engine is destroyed first,
 * casvfs_plan_destroy() safely releases the plan without flushing pending chunks. get_range is pure
 * reads and may be called from several download threads; commit_range and flush must not run
 * concurrently with each other. */
typedef struct casvfs_plan casvfs_plan_t;

/* How many verified bytes casvfs_plan_commit_range may accumulate before writing them out.
 *
 * Each commit syncs the affected volumes and a local index delta or snapshot.
 * Buffering ranges amortizes those syncs across multiple downloads.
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

/* Creates a plan for `target`. Defaults: unfiltered (whole tip), max_gap = 64 KiB,
 * max_range = 4 MiB. Returns NULL when the engine or target is unusable. */
CASVFS_API casvfs_plan_t* CASVFS_CALL casvfs_plan_create(casvfs_engine_t* engine,
                                                         const casvfs_target_t* target);

/* ---- configuration, before casvfs_plan_build ---- */

/* Each returns CASVFS_OK, or CASVFS_ERR_INVALID_ARG after the plan has been built (the range list
 * is frozen by then) or for a NULL plan or empty string. */

/* Include files carrying this tag. Tags and files are a union: a file matching either is taken. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_tag(casvfs_plan_t* plan, const char* tag);

/* Leave out files carrying this tag. Exclusion beats inclusion, so a file tagged both "main" and
 * "starter" is not taken by add_tag("main") + exclude_tag("starter"); add_file() of its path still
 * is, because naming a file says more than a tag list can.
 *
 * A plan with exclusions and no inclusions selects everything unlocked except them - the shape a
 * host wants when it downloads a release minus a chapter that has not been released. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_exclude_tag(casvfs_plan_t* plan, const char* tag);

/* Include this exact virtual path. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_file(casvfs_plan_t* plan,
                                                    const char* virtual_path);

/* Take this envelope wholesale without holding its key - "pre-download this event before it goes
 * live". Applies to locked envelopes only: once the key is in the keyring, tags and files decide,
 * so a host that unlocked an event does not keep pulling the tags it excluded. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_locked_key_id(casvfs_plan_t* plan,
                                                             uint32_t key_id);

/* Adds a path glob (*, ?, **) to this plan's external materialization rule. Must be called
 * before casvfs_plan_build(). When any external glob is configured on the plan, it overrides
 * the engine's default external rule for this plan. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_external_path_glob(casvfs_plan_t* plan,
                                                                  const char* path_glob);

/* Adds a tag glob (*, ?) to this plan's external materialization rule. Must be called before
 * casvfs_plan_build(). */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_external_tag_glob(casvfs_plan_t* plan,
                                                                 const char* tag_glob);

/* Clear all selectors, including exclusions and locked keys. The plan selects
 * nothing until new selectors are added. Storage and range options are unchanged. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_select_none(casvfs_plan_t* plan);

/* VOLUME ignores external copies. BOTH also writes matched files under ext/.
 * With no plan globs BOTH uses the engine's globs. */
enum { CASVFS_STORAGE_AUTO = 0, CASVFS_STORAGE_VOLUME = 1, CASVFS_STORAGE_BOTH = 2 };
CASVFS_API int32_t CASVFS_CALL casvfs_plan_set_storage(casvfs_plan_t* plan, int storage);

/* max_gap_bytes: merge two chunks into one request when the hole between them is at most this
 * (0 merges only byte-adjacent chunks, UINT64_MAX disables the limit). The bytes in the hole are
 * downloaded but ignored - they belong to no chunk.
 * max_range_bytes: cap on one request. A chunk larger than it still gets its own range. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_set_range_limits(casvfs_plan_t* plan,
                                                            uint64_t max_gap_bytes,
                                                            uint64_t max_range_bytes);

/* ---- build ---- */

/* Resolves the chain and computes the range list. Call once; a second call returns
 * CASVFS_ERR_INVALID_ARG. `out_range_count` and `out_total_bytes` may be NULL.
 *
 * This is where the merge happens, so a chained target asks only for what its tip needs: a file a
 * later patch overwrote or deleted contributes nothing from the earlier step. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_build(casvfs_plan_t* plan,
                                                 size_t* out_range_count,
                                                 uint64_t* out_total_bytes);

/* ---- query and commit, after build ---- */

/* How many HTTP requests this plan describes. 0 before the plan is built. */
CASVFS_API size_t CASVFS_CALL casvfs_plan_range_count(const casvfs_plan_t* plan);

/* The range at `range_index`: which pack to ask for and an inclusive byte span (HTTP
 * "Range: bytes=start-end"). Returns CASVFS_ERR_INVALID_ARG for a NULL plan, an index past the
 * end, or a plan that has not been built. Any output pointer may be NULL to skip it.
 *
 * `out_pack_hash_hex` receives a read-only NUL-terminated string owned by `plan`: 32 lowercase hex
 * characters naming the pack by a hash of its own bytes. It stays valid until the plan is
 * destroyed; do not free it.
 *
 * The engine deliberately does not return a path. Where packs live on the CDN is a project-level
 * convention (a path template shared by the packer and the host), not something the wire should
 * carry twice - a copy on the wire is a copy that can drift from the one that produced the
 * files. Turn the hash into a URL with that same template: for the default layout that is
 * "pack/<hex>.bin". */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_get_range(const casvfs_plan_t* plan,
                                                     size_t range_index,
                                                     const char** out_pack_hash_hex,
                                                     uint64_t* out_start_offset,
                                                     uint64_t* out_end_offset);

/* Hands back the bytes of one fetched range, and lands them.
 *
 * The buffer must hold exactly the range that was asked for: range_len == end - start + 1. A
 * shorter or longer buffer is refused rather than interpreted, because a truncated response would
 * otherwise be sliced into misaligned chunks and fail verification with a confusing cause.
 *
 * The library slices the range, checks each chunk's BLAKE3 against the id the chain names, and
 * writes it. A mismatch returns CASVFS_ERR_CRYPTO with nothing written, so the host re-fetches that
 * range and nothing else is affected. Bytes between chunks are ignored. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_commit_range(casvfs_engine_t* engine,
                                                        casvfs_plan_t* plan,
                                                        size_t range_index,
                                                        const uint8_t* range_bytes,
                                                        size_t range_len);

/* Writes anything still buffered and reports whether it landed.
 *
 * Call it after the loop and check the result before destroying the plan. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_flush(casvfs_engine_t* engine, casvfs_plan_t* plan);

/* Discards buffered chunks and releases the plan without I/O. Previously flushed
 * batches, including automatic threshold flushes, remain committed. */
CASVFS_API void CASVFS_CALL casvfs_plan_destroy(casvfs_plan_t* plan);

/* Error codes */
#define CASVFS_OK               0
#define CASVFS_ERR_INVALID_ARG -1
#define CASVFS_ERR_IO          -2
#define CASVFS_ERR_NOT_FOUND   -3
#define CASVFS_ERR_CRYPTO      -4
#define CASVFS_ERR_CORRUPT     -5
#define CASVFS_ERR_INTERNAL    -6
#define CASVFS_ERR_BUSY        -7
#define CASVFS_ERR_CANCELLED   -8
// These values are part of the ABI: a host switches on them. -6 was internal and stays internal;
// nothing may be inserted above without a documented version bump on the binding side.

/* Minimal VFS Stream C ABI (thread-safe for Unity AssetBundle.LoadFromStream) */
/* Zero-based IDs are local to one mapping. UINT32_MAX is invalid. Locked
 * shards reserve IDs. The 32-byte mapping digest includes the release version.
 * Use checked open for cached IDs. list_file_ids measures cap/count in IDs,
 * and accepts a NULL tag for all accessible files. */
CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_file_id(casvfs_plan_t* plan, uint32_t id);
CASVFS_API int32_t CASVFS_CALL casvfs_load_file_index(casvfs_engine_t* engine, const uint8_t* data, size_t len);
/* Includes all patches and locked shards. Both hash queries write exactly 32 bytes. */
CASVFS_API int32_t CASVFS_CALL casvfs_target_file_mapping_hash(const casvfs_target_t* target, uint8_t* out_hash32);
CASVFS_API int32_t CASVFS_CALL casvfs_current_file_mapping_hash(casvfs_engine_t* engine, uint8_t* out_hash32);
CASVFS_API int32_t CASVFS_CALL casvfs_resolve_file_id(casvfs_engine_t* engine, const char* path, uint32_t* out_id);
CASVFS_API casvfs_file_t* CASVFS_CALL casvfs_open_by_id_checked(
    casvfs_engine_t* engine, uint32_t id, const uint8_t* expected_hash32);
CASVFS_API casvfs_file_t* CASVFS_CALL casvfs_open_by_id(casvfs_engine_t* engine, uint32_t id);
CASVFS_API int32_t CASVFS_CALL casvfs_file_size_by_id(casvfs_engine_t* engine, uint32_t id, uint64_t* out_size);
CASVFS_API int32_t CASVFS_CALL casvfs_file_exists_by_id(casvfs_engine_t* engine, uint32_t id);
CASVFS_API int32_t CASVFS_CALL casvfs_is_file_ready_by_id(casvfs_engine_t* engine, uint32_t id);
CASVFS_API int32_t CASVFS_CALL casvfs_file_missing_bytes_by_id(casvfs_engine_t* engine, uint32_t id, uint64_t* out_bytes);
CASVFS_API int32_t CASVFS_CALL casvfs_extract_to_file_by_id(casvfs_engine_t* engine, uint32_t id, const char* dest_path);
CASVFS_API int32_t CASVFS_CALL casvfs_get_external_path_by_id(casvfs_engine_t* engine, uint32_t id, char* buf, size_t cap, size_t* out_len);
CASVFS_API int32_t CASVFS_CALL casvfs_file_tags_by_id(casvfs_engine_t* engine, uint32_t id, char* buf, size_t cap, size_t* out_len);
CASVFS_API int32_t CASVFS_CALL casvfs_list_file_ids(casvfs_engine_t* engine, const char* tag, uint32_t* buf, size_t cap, size_t* count);
CASVFS_API int32_t CASVFS_CALL casvfs_ensure_external_by_id(casvfs_engine_t* engine, uint32_t id,
    char* buf, size_t cap, size_t* out_len);

CASVFS_API casvfs_file_t* CASVFS_CALL casvfs_open(
    casvfs_engine_t* engine,
    const char* virtual_path);

/* Size of the file `file` was opened for. 0 for a NULL or closed handle. */
CASVFS_API uint64_t CASVFS_CALL casvfs_file_size(const casvfs_file_t* file);

/* Size of a served file, without opening it.
 *
 * Same answer as casvfs_open + casvfs_file_size + casvfs_close, minus the handle: opening allocates
 * a reference-counted node for a value the file table already holds. Callers that poll a batch of
 * paths per frame should use this one.
 *
 *   CASVFS_OK             - *out_size written
 *   CASVFS_ERR_INVALID_ARG - engine, virtual_path or out_size is NULL
 *   CASVFS_ERR_NOT_FOUND  - this engine serves no such path (locked envelope, not in this release,
 *                           or never activated)
 */
CASVFS_API int32_t CASVFS_CALL casvfs_file_size_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    uint64_t* out_size);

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

/* Read-only query for an already-materialized external file under <storage_dir>/ext/ or
 * <seed_dir>/ext/. Never triggers writes. Callers MUST open the returned file read-only.
 *
 * Two-call sizing contract (same as casvfs_file_tags):
 *   - *out_len receives the required UTF-8 byte length excluding the NUL terminator.
 *   - Pass buf == NULL, cap == 0 to query length (returns CASVFS_OK when materialized).
 *   - Returns CASVFS_ERR_NOT_FOUND if the file is unknown, locked, or not materialized in ext/.
 *   - Returns CASVFS_ERR_INVALID_ARG if cap < *out_len + 1 when buf != NULL. */
CASVFS_API int32_t CASVFS_CALL casvfs_get_external_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    char* buf,
    size_t cap,
    size_t* out_len);

/* On-demand materialization: if already ready under ext/, returns its OS path; otherwise if all
 * chunks are present in vol_XXXX.dat / seed_dir, streams plaintext into .part and atomically
 * promotes it to <storage_dir>/ext/. Same two-call sizing contract as casvfs_get_external_path.
 * Callers MUST open the returned file read-only.
 *
 * Returns CASVFS_OK, CASVFS_ERR_INVALID_ARG, CASVFS_ERR_NOT_FOUND (missing/locked/incomplete),
 * CASVFS_ERR_CRYPTO (decrypt/decompress failure), CASVFS_ERR_CORRUPT (manifest error), or
 * CASVFS_ERR_IO (external file write/sync/rename failure). */
CASVFS_API int32_t CASVFS_CALL casvfs_ensure_external(
    casvfs_engine_t* engine,
    const char* virtual_path,
    char* buf,
    size_t cap,
    size_t* out_len);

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

/* Drops every applied patch at once, returning the mounted release's own file table - the undo of
 * casvfs_activate_target, back to the base. */
CASVFS_API int32_t CASVFS_CALL casvfs_revert_patch(casvfs_engine_t* engine);

/* All arrays are borrowed for the call. Tags are literal, including leading '-'.
 * NULL or zero-initialization selects all readable files and all locked keys.
 * select_files and select_locked_keys make an empty selection explicit.
 * keep_seed_copies retains only live writable duplicates of seed chunks and files.
 * Open handles and unreadable shards remain protected. Extra manifests are
 * protected wholesale. Active update sessions return CASVFS_ERR_BUSY. */
typedef struct casvfs_gc_options {
    const char* const* tags;
    size_t tag_count;
    const char* const* exclude_tags;
    size_t exclude_tag_count;
    const char* const* files;
    size_t file_count;
    const uint32_t* file_ids;
    size_t file_id_count;
    const uint32_t* locked_key_ids;
    size_t locked_key_count;
    int select_files;
    int select_locked_keys;
    int keep_seed_copies;
    int keep_volume_copies;
} casvfs_gc_options_t;

CASVFS_API int32_t CASVFS_CALL casvfs_run_gc(
    casvfs_engine_t* engine,
    double compaction_threshold,
    uint32_t max_volumes,
    const casvfs_gc_options_t* options,
    const uint8_t* const* extra_manifests,
    const size_t* extra_manifest_lens,
    size_t extra_manifest_count,
    casvfs_gc_stats_t* out_stats);

/* Index recovery from vol_XXXX.dat 44B frame headers */
CASVFS_API int32_t CASVFS_CALL casvfs_rebuild_index(casvfs_engine_t* engine);

/* Scans writable vol_XXXX.dat volumes, evicts corrupt chunks from local_index.bin while
 * preserving healthy data after damaged regions, cleans corrupt writable ext/ files,
 * clears plaintext cache, and refreshes the mounted file table. Never modifies seed_dir.
 * Nonempty external files without .auth.bin metadata (including legacy copies) cannot
 * be verified and are evicted by scrub. They may need to be downloaded again.
 *
 * progress_cb may be NULL; when provided, returning 0 cancels safely without mutating the
 * store (returns CASVFS_ERR_CANCELLED). out_stats may be NULL. The callback runs without
 * engine locks. Concurrent writes invalidate the scan. After an I/O failure retry scrub
 * successfully before appending more chunks.
 *
 * Returns CASVFS_OK, CASVFS_ERR_INVALID_ARG, CASVFS_ERR_BUSY, CASVFS_ERR_CANCELLED, or
 * CASVFS_ERR_IO. */
CASVFS_API int32_t CASVFS_CALL casvfs_scrub_store(
    casvfs_engine_t* engine,
    casvfs_scrub_progress_cb progress_cb,
    void* user_data,
    casvfs_scrub_stats_t* out_stats);

/* BLAKE3 over arbitrary bytes, for verifying a downloaded artifact before trusting it.
 *
 * A release index names the manifest and every patch by its BLAKE3 digest and byte size. A client
 * that has fetched one of those can check it here before handing the bytes to the engine, which
 * turns "the file arrived" into "the file arrived intact". Size alone does not: a truncated or
 * rewritten file of the right length passes that test.
 *
 * Same algorithm and same lowercase-hex representation as `manifest.blake3` and `patches[].blake3`
 * in release_vNNNN.json, so the two compare directly with no re-encoding step.
 *
 * Writes 32 bytes to out_hash32. `len` may be 0, which hashes the empty input.
 *   CASVFS_OK              - hash written
 *   CASVFS_ERR_INVALID_ARG - out_hash32 is NULL, or data is NULL with len > 0
 */
CASVFS_API int32_t CASVFS_CALL casvfs_blake3(const uint8_t* data, size_t len,
                                            uint8_t out_hash32[32]);

/* Canonical content digest of the currently mounted view.
 *
 * The same final file set hashes identically whether it arrived as a fresh base pack, a complete
 * delta manifest, or a base with a patch chain on top - provided the caller holds the same keys.
 * Transport details (which pack, which volume, which offset, the release version, patch ids) are
 * deliberately outside the digest, so moving packs or republishing the same content does not
 * change the answer. Use it to answer "is this install already up to date?" without downloading.
 *
 * Only unlocked envelopes contribute, so the digest describes what *this* client can see. Unlock
 * another key and it changes; hold one key and it matches what any other client holding that key
 * would compute for the same release.
 *
 * Writes 32 bytes to out_hash32.
 *   CASVFS_OK            - hash written
 *   CASVFS_ERR_INVALID_ARG - engine or out_hash32 is NULL
 *   CASVFS_ERR_NOT_FOUND - nothing is mounted, or no envelope is unlocked
 */
CASVFS_API int32_t CASVFS_CALL casvfs_current_content_hash(
    casvfs_engine_t* engine, uint8_t out_hash32[32]);

/* Canonical content digest of one envelope's published files.
 *
 * False with CASVFS_ERR_NOT_FOUND when that key_id holds no *published* file: locked, or every
 * file it carried was deleted by a patch or overwritten by a later layer. That is intentional -
 * the digest describes the mounted view, not what an envelope once contained.
 *
 * Returns CASVFS_OK and 32 bytes, or CASVFS_ERR_INVALID_ARG / CASVFS_ERR_NOT_FOUND. */
CASVFS_API int32_t CASVFS_CALL casvfs_current_envelope_content_hash(
    casvfs_engine_t* engine, uint32_t key_id, uint8_t out_hash32[32]);

/* Why the last call on this thread failed, or "" when it did not.
 *
 * The integer codes are deliberately coarse: CASVFS_ERR_CORRUPT covers a truncated volume, a
 * manifest that does not match its patch's base, a duplicate path across shards and an
 * unrecognised format version alike. The library knows which one it was - this is how it says so.
 *
 * The string is valid until the thread's next casvfs_* call, which clears it, and it is never
 * NULL. It is diagnostic only: switch on the return code, never parse this text.
 *
 *   casvfs_engine_t* e = casvfs_create(dir, vol_bytes, cache_bytes);
 *   casvfs_target_t* t = casvfs_target_create(bytes, len);
 *   if (casvfs_activate_target_persist(e, t) != CASVFS_OK) {
 *       log("%s", casvfs_last_error());   // e.g. "patch p1 applies to v100 but the chain is at v101"
 *   }
 */
CASVFS_API const char* CASVFS_CALL casvfs_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* CASVFS_C_H */
