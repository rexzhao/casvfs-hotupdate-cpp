#pragma once

#include "casvfs/lru_cache.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/patch.hpp"
#include "casvfs/types.hpp"
#include "casvfs/volume_store.hpp"
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace casvfs {

// Rule deciding which unlocked virtual files are materialized as plaintext physical files under
// <storage_dir>/ext/ (bypassing local vol_XXXX.dat for their exclusive chunks).
//
// Union matching: a file matches if ANY path_glob matches virtual_path OR ANY tag_glob matches any
// of its tags (untagged files normalize to kDefaultTag). Empty rule matches nothing.
struct ExternalRule {
    std::vector<std::string> path_globs; // POSIX path boundaries: *, ?, **
    std::vector<std::string> tag_globs;  // flat string matching: *, ?
    bool empty() const noexcept { return path_globs.empty() && tag_globs.empty(); }
};

// Non-recursive O(N*M) glob helpers (zero external dependencies, no ReDoS).
bool glob_match_simple(std::string_view pattern, std::string_view text) noexcept;
bool glob_match_path(std::string_view pattern, std::string_view path) noexcept;
bool external_rule_matches(const ExternalRule& rule,
                           std::string_view virtual_path,
                           const std::vector<std::string>& tags) noexcept;

// A raw ID is scoped to one target mapping. Pass the mapping too when retaining
// an ID across an activation, so lookup and validation occur under the same lock.
struct FileRef {
    std::string_view path;
    FileId id = kInvalidFileId;
    const Hash32* expected_mapping = nullptr;
    FileRef(const std::string& name) : path(name) {}
    FileRef(const char* name) : path(name ? name : "") {}
    FileRef(int value) : id(value < 0 ? kInvalidFileId : static_cast<FileId>(value)) {}
    FileRef(FileId value, const Hash32* mapping = nullptr) : id(value), expected_mapping(mapping) {}
};

// Balanced pipelines pathless shards. Parallel also overlaps index and manifest loading.
enum class MountMode { Balanced, Parallel, Serial };

struct VfsConfig {
    std::string storage_dir;
    uint64_t    max_volume_size = kDefaultMaxVolumeSize; // 256MB
    size_t      lru_cache_bytes = 32u * 1024u * 1024u;   // 32MB plaintext cache
    // Read-only lower layer shipped inside the installer, mounted underneath storage_dir.
    // With reads.android_assets, use an assets-relative prefix such as "seed".
    //
    // Two things it buys: a fresh install reads its starter content without copying anything, and
    // a store that was hot-updated to a version the installer now also ships is superseded by it
    // on the next start (see init()). Nothing here ever writes to this directory.
    //
    // Empty means "no seed", which is the behaviour every caller had before it existed.
    std::string seed_dir;
    // Optional default external materialization rule used when callers pass an empty ExternalRule
    // or use the legacy overloads. Kept at the end with default member initializer so existing
    // brace-initialisation stays warning-free under -Wextra.
    ExternalRule default_external_rule{};
    // Check public chunks against their on-disk frame ID on cache misses. This
    // opts out of direct partial reads. Downloads and scrub always verify IDs.
    bool verify_plaintext_reads = false;
    ReadOptions reads{};
    MountMode mount_mode = MountMode::Balanced;
};

struct SyncPlanOptions {
    uint64_t max_gap_bytes   = 64ULL * 1024ULL;        // Merge adjacent ranges if hole <= 64KB
    uint64_t max_range_bytes = 4ULL * 1024ULL * 1024ULL; // Cap single HTTP Range request at 4MB
};

// Tags, virtual paths and target FileIds form a union. Without selectors all files match.
// For targets without embedded paths, use FileIds or tags when planning downloads.
//
// Stateless and passed per call: what an install owns is the host's business, not the VFS's. The
// same filter drives planning, activation readiness and GC, so the three cannot disagree about
// which files this operation is responsible for.
//
// Only files inside an envelope the keyring can open are addressable by tag or path: a locked
// envelope hides its file table, so its chunks are reachable only through the unfiltered form or
// through locked_key_ids - which is how content behind a not-yet-delivered key gets pre-downloaded.
struct SyncFilter {
    std::vector<std::string> tags;
    // Tags to leave out. Exclusion beats inclusion, so a file carrying both "main" and "starter"
    // is not selected by tags={"main"} + exclude_tags={"starter"}; naming its path still is.
    //
    // A filter with only exclusions is meaningful on its own: it means "everything I can read
    // except these", which is how a host downloads a release without a chapter it has not
    // unlocked yet. That is why it counts as a selector.
    std::vector<std::string> exclude_tags;
    std::vector<std::string> virtual_paths;
    // Envelopes to take wholesale without holding their key: "pre-download this event before it
    // goes live". A locked envelope has no readable file table, so tags/paths cannot address it -
    // this names it by key_id instead, and its own download_plan is what gets planned.
    //
    // It applies to locked envelopes only. Once the key is in the keyring the envelope is
    // readable, and tags/paths decide which of its files to take - otherwise a host that
    // pre-downloaded an event would keep pulling files it deliberately excluded (an hd_tex tag)
    // for as long as it kept passing the same argument.
    std::vector<uint32_t> locked_key_ids;
    std::vector<FileId> file_ids{};

    // A filter that names something, regardless of which selector did.
    bool has_selector() const {
        return !tags.empty() || !exclude_tags.empty() || !virtual_paths.empty() ||
               !locked_key_ids.empty() || !file_ids.empty();
    }
};

// A release plus the patches that lead away from it, as one downloadable/publishable unit.
//
// A patch is a step: it edits one release into another. Two of them chain when the first's target
// equals the second's base, which is what makes "v100 -> v101 -> v102" expressible without
// shipping a v102 release. `patches` is stored in that order - the one touching `base` first - and
// every operation here assumes it: merging is sequential, and an out-of-order list would produce a
// file table no release ever had.
//
// Nothing is expanded here. Building a target is cheap, so a host can assemble one for a version
// it is not serving, plan what that version still needs, download it, and only then switch. The
// file table is materialised once, at activation.
struct ReleaseTarget {
    // Base CMNF fmt 13 Manifest (version == 0 means empty).
    Manifest                   base;
    // Digest of `base` as it was read off the wire, when the caller knows it.
    // Leave zero for hand-built targets to hash the canonical image on demand.
    // Clear this field if the base is modified.
    Hash32                     base_digest{};
    // Contiguous CPAT fmt 4 shard-delta patch chain starting at `base`.
    std::vector<PatchManifest> patches;

    // Overall release version represented by this target.
    uint32_t tip_version() const {
        return patches.empty() ? base.version : patches.back().target_version;
    }

    // Fast version-contiguity check (does not run BLAKE3 verification).
    bool is_contiguous() const;
    // Keyless merge: folds `base` + `patches` sequentially via merge_patch() into a single
    // canonical CMNF fmt 13 Manifest, enforcing base_manifest_blake3 and target_manifest_blake3.
    // When `out_bytes` is non-null, returns the already-verified canonical CMNF fmt 13 bytes
    // without re-serializing.
    bool resolve_merged(Manifest& out,
                        std::string* why = nullptr,
                        std::vector<uint8_t>* out_bytes = nullptr) const;
    // Full validation (runs keyless resolve_merged).
    bool validate(std::string* why = nullptr) const;
};

// Keyless serialization of a ReleaseTarget's merged CMNF fmt 13 Manifest.
// The returned bytes are byte-for-byte identical to the CDN manifest/<hash>.bin of tip_version().
bool serialize_release_target_manifest(const ReleaseTarget& target,
                                       std::vector<uint8_t>& out_bytes,
                                       std::string* why = nullptr,
                                       int32_t* out_err_code = nullptr);

struct FileTableSnapshot;
struct OpenEntryBox;
struct CompactEnvelopeData;
struct CompactFileRef;
struct ResolvedTargetCache;
struct TargetPlanCache;

// Resolves (or reuses) a keyless-merged CMNF fmt 13 snapshot cached by the caller (e.g.
// casvfs_target_t). Immutable once published; cleared when the target is mutated or its cache is
// explicitly released.
bool resolve_target_cached(const ReleaseTarget& target,
                           bool require_bytes,
                           std::shared_ptr<const ResolvedTargetCache>& cache_slot,
                           std::mutex& cache_mu,
                           std::shared_ptr<const ResolvedTargetCache>& out,
                           std::string* why = nullptr,
                           int32_t* out_err_code = nullptr);

// Immutable file snapshot. Its chunks stay GC-live while any copy of entry exists.
// Handles may be destroyed after the VFS, but reads require a live originating VFS.
// Handles created by CasVfs::open() carry an internal OpenEntryBox pin that enforces both GC
// pinning and remove_key() revocation; externally fabricated handles without a pin bypass
// key revocation checks.
struct VirtualFileHandle {
    std::shared_ptr<const FileEntry> entry;
    // Non-owning handle to internal OpenEntryBox (same control block as `entry` via aliasing),
    // so resetting `entry` releases the GC pin immediately.
    std::weak_ptr<const void>        pin;
};

class CasVfs {
public:
    explicit CasVfs(const VfsConfig& cfg);
    ~CasVfs();

    CasVfs(const CasVfs&) = delete;
    CasVfs& operator=(const CasVfs&) = delete;

    // Initializes VolumeStore and loads current_manifest.bin if present. Returns false when the
    // on-disk state exists but cannot be read: starting empty would let GC reclaim everything the
    // file still references. Keys are not on disk and never were, so init() knows nothing about
    // them unless the host calls add_key() before init(). Register known keys up front to
    // avoid reading the same manifest and rebuilding the file table for each key.
    // Opens the store and adopts whatever release is already present. `why`, when given, receives a
    // specific reason on failure - the C ABI surfaces it through casvfs_last_error(), and a host
    // that gets a null engine back with an empty reason has nothing to log or to act on.
    bool init(std::string* why = nullptr);

    // Keyring, memory only. There is no keyring file: a host that wants keys back after a restart
    // writes them where it already keeps secrets, and one that must not (an event key) simply
    // keeps the engine alive.
    // key_id 0 is the public base key; others are pre-release/event keys.
    void add_key(uint32_t key_id, const Key32& key);
    // Drops a key, clears the plaintext chunk cache, and invalidates any open handles belonging
    // to that key_id. Files locked by that envelope disappear from the file table immediately, as
    // if the key had never been added.
    void remove_key(uint32_t key_id);
    // Diagnostics: key ids currently held (ascending).
    std::vector<uint32_t> key_ids() const;

    // Mounts a manifest as the active version, recording it by atomically replacing
    // current_manifest.bin so the mount survives a restart. There is no "this process only" form:
    // a mount that memory remembers and the disk does not is a state divergence that a later GC
    // settles by deleting one side's chunks. A temporary overlay is apply_patch(), which is
    // already runtime-only and says so.
    //
    // Mounting is all-or-nothing: every envelope this keyring can open is authenticated and every
    // chunk of every file in them must already be here, or the switch is refused. There is no
    // filter parameter, because a partial mount is not something a reader could act on - "which
    // tags must be present first" is the host's policy, decided with compute_missing_chunks()
    // before it calls this.
    //
    // `why`, when given, says which check refused the mount: missing chunks (a download that has
    // not finished) or an envelope that would not authenticate (a damaged manifest).
    bool activate_manifest(const Manifest& manifest, std::string* why = nullptr);

    // ---- Manifest patch (docs/casvfs_patch_design.md) ----
    //
    // A patch is the file-table delta between two releases; the bytes it references are already
    // in the packs those releases describe. Applying one is therefore a manifest operation, not a
    // storage one: the merged file table lives in memory for this process, and nothing about the
    // patch is written to disk. A restart returns to the release current_root.bin names, and the
    // caller re-applies if it still wants the hotfix.
    //
    // That is the whole point of the model: no stack file, no per-layer GC rules, no ordering to
    // keep consistent between client and server. A client is either on a release or on
    // "that release plus the one patch it just applied".

    // Appends one step to the mounted chain: a convenience for activate_target() with the current
    // release plus this patch. `patch.base_version` must equal the chain's tip.
    //
    // On success the merged table is live for this process. `why`, when given, says which check
    // failed. A patch whose envelopes this keyring cannot open still applies - the entries it
    // hides are simply not visible yet, exactly as content behind a locked envelope behaves.
    bool apply_patch(const PatchManifest& patch, std::string* why = nullptr);

    // Drops every applied patch at once, returning the mounted release's own file table. Same as
    // activate_target() with the release and no patches.
    bool revert_patch();

    // Chunks a patch still needs, computed against this store. The patch's own plan names where
    // every chunk lives, so this is settled without touching the network.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const PatchManifest& patch) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks(const PatchManifest& patch,
                                                         const SyncFilter& filter) const;

    // Computes missing chunks and merges them into HTTP Range requests.
    //
    // The unfiltered overload syncs the whole download plan (including chunks behind
    // envelopes this client cannot open yet, which is what makes a silent pre-download
    // of a pre-release payload possible). The filtered overload resolves tags/paths
    // against the target manifest's openable envelopes.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const Manifest& target_manifest) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks(const Manifest& target_manifest,
                                                          const SyncFilter& filter) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const Manifest& target_manifest,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const Manifest& target_manifest,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;

    // ---- Release target: a base plus the patches that lead away from it ----
    //
    // Planning and activating against a ReleaseTarget is what lets a host assemble "v100 plus the
    // two patches that make it v102", download only what v102 still needs, and switch once - all
    // while readers keep seeing v100. Nothing below touches the mounted state.

    // One file of the merged view, with the envelope it will be published under.
    struct TargetEntry {
        uint32_t  key_id = 0;
        FileEntry entry;
    };

    // Folds `target.base` and every patch in order into the file view `tip_version` describes.
    //
    // Sequentially and unconditionally: each patch first hides its tombstones, then overwrites
    // what it carries, so a file changed twice ends up as the last patch left it and a file added
    // then deleted is simply absent. That is why a chain costs no more than its last step - the
    // intermediate versions never exist as files.
    //
    // Only envelopes this keyring can open contribute. A locked one has no readable file table, so
    // its files are absent here and are planned wholesale instead (see compute_missing_chunks).
    // Returns false when a chain is not contiguous or an envelope that had a key fails to
    // authenticate; `why` says which. Takes state_mu_ itself, so it is safe to call from any
    // thread; internal callers that already hold the lock use merge_target_locked().
    bool merge_target(const ReleaseTarget& target, std::vector<TargetEntry>& out,
                      std::string* why = nullptr) const;

    // What `target` still needs from the network. Files the chain's later patches overwrite or
    // delete contribute nothing, which is the whole point of merging first.
    //
    // `why`, when given, receives a reason when the target cannot be planned at all: a chain that
    // is not contiguous, or an envelope whose key is held and which still will not authenticate.
    // The empty vector is then not "nothing is missing" - it is "this question has no answer", and
    // a caller that only looks at the size cannot tell the two apart. That is why the C ABI
    // checks it: planning a damaged release must not hand back a plan that downloads nothing.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const ReleaseTarget& target,
                                                          const SyncFilter& filter,
                                                          std::string* why = nullptr) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks_with_external_rule(
        const ReleaseTarget& target,
        const SyncFilter& filter,
        const ExternalRule& external_rule,
        std::string* why = nullptr) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const ReleaseTarget& target,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{},
        std::string* why = nullptr) const;
    std::vector<MergedRangeRequest> build_range_sync_plan_with_external_rule(
        const ReleaseTarget& target,
        const SyncFilter& filter,
        const ExternalRule& external_rule,
        const SyncPlanOptions& opts = SyncPlanOptions{},
        std::string* why = nullptr) const;
    // Same as build_range_sync_plan(), reusing (or lazily populating) a TargetPlanCache owned by
    // the caller (e.g., casvfs_target_t) so repeated single-file / small-tag plans on the same
    // target skip re-decrypting the manifest (< 0.1 ms per single-file plan).
    std::vector<MergedRangeRequest> build_range_sync_plan_cached(
        const ReleaseTarget& target,
        std::shared_ptr<TargetPlanCache>& cache_slot,
        std::mutex& cache_mu,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{},
        std::string* why = nullptr) const;
    std::vector<MergedRangeRequest> build_range_sync_plan_cached(
        const ReleaseTarget& target,
        std::shared_ptr<TargetPlanCache>& cache_slot,
        std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
        std::mutex& cache_mu,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{},
        std::string* why = nullptr) const;
    std::vector<MergedRangeRequest> build_range_sync_plan_cached_with_external_rule(
        const ReleaseTarget& target,
        std::shared_ptr<TargetPlanCache>& cache_slot,
        std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
        std::mutex& cache_mu,
        const SyncFilter& filter,
        const ExternalRule& external_rule,
        const SyncPlanOptions& opts = SyncPlanOptions{},
        std::string* why = nullptr) const;

    // Publishes a target: the base becomes the mounted release and the patches become its overlay.
    // Atomic from a reader's point of view - the table is built from the merged view and swapped
    // in once, so an open handle keeps the bytes it opened.
    //
    // Like activation, this does not audit the store: whether every chunk is present is the host's
    // decision, made with build_range_sync_plan first. It does authenticate: a chain that is not
    // contiguous, or an envelope that had a key and still would not open, is refused.
    bool activate_target(const ReleaseTarget& target, std::string* why = nullptr);
    bool activate_target_cached(const ReleaseTarget& target,
                                std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
                                std::mutex& cache_mu,
                                std::string* why = nullptr);

    // Persistently activates a target: folds `target` via keyless merge_patch() into a single
    // canonical CMNF fmt 13 Manifest (byte-identical to CDN manifest/<hash>.bin, requiring ZERO
    // keys for locked envelopes), atomically writes it to current_manifest.bin, and clears
    // applied_patches_.
    // On any failure, the previously mounted state and on-disk current_manifest.bin are untouched.
    // `out_err_code`, when provided, receives CASVFS_OK / CASVFS_ERR_INVALID_ARG / CASVFS_ERR_CRYPTO /
    // CASVFS_ERR_CORRUPT / CASVFS_ERR_IO.
    bool activate_target_persist(const ReleaseTarget& target,
                                 std::string* why = nullptr,
                                 int32_t* out_err_code = nullptr);
    bool activate_target_persist_cached(const ReleaseTarget& target,
                                        std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
                                        std::mutex& cache_mu,
                                        std::string* why = nullptr,
                                        int32_t* out_err_code = nullptr);

    // Keyless serialization of the merged CMNF fmt 13 Manifest for `target` without modifying the
    // mounted engine or touching disk. Returned bytes are byte-for-byte identical to CDN's
    // manifest/<hash>.bin (BLAKE3 == target_manifest_blake3).
    bool serialize_target_manifest(const ReleaseTarget& target,
                                   std::vector<uint8_t>& out_bytes,
                                   std::string* why = nullptr,
                                   int32_t* out_err_code = nullptr) const;

    // The mounted release plus its applied patches, as a target.
    ReleaseTarget current_target() const;

    // Readiness of one virtual file, answered from memory (no disk I/O).
    // Only files whose envelope is currently unlocked are visible: a locked file
    // reports "not found" by returning false / 0 / an empty tag list, exactly like
    // open() would.
    bool     is_file_ready(FileRef file) const;
    uint64_t file_missing_bytes(FileRef file) const;
    std::vector<std::string> file_tags(FileRef file) const;
    std::vector<std::string> list_files_by_tag(const std::string& tag) const;

    // Writes verified ciphertext chunks: append to volume + fsync, then commit the index. One
    // thing only.
    //
    // Mounting is a separate decision with its own filter and its own refusals, so it is a
    // separate call (activate_manifest / activate_target). A commit that also mounted would have
    // to guess which files the caller wanted present, and a commit that failed to mount would have
    // to report two different things through one return value.
    //
    // The chunks land unreferenced, so a later GC would reclaim them unless the caller protects
    // them: pass the manifest to `run_gc`'s extra_live_manifests, or activate it.
    bool commit_downloaded_chunks(const std::vector<VolumeStore::PendingChunk>& chunks,
                                  bool verify_hash = true,
                                  VolumeStore::CommitError* out_error = nullptr);

    // Target-aware commit supporting external materialization under <storage_dir>/ext/.
    // Must be called inside an active update session. If `external_rule.empty()`, falls back to
    // the engine's default_external_rule. Chunks exclusively referenced by matching unlocked files
    // bypass vol_XXXX.dat and are written directly as decrypted+decompressed plaintext into .part.
    bool commit_downloaded_chunks_for_target(
        const ReleaseTarget& target,
        const std::vector<VolumeStore::PendingChunk>& chunks,
        const ExternalRule& external_rule,
        bool verify_hash = true,
        VolumeStore::CommitError* out_error = nullptr);
    bool commit_downloaded_chunks_for_target_cached(
        const ReleaseTarget& target,
        std::shared_ptr<TargetPlanCache>& cache_slot,
        std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
        std::mutex& cache_mu,
        const std::vector<VolumeStore::PendingChunk>& chunks,
        const ExternalRule& external_rule,
        bool verify_hash = true,
        VolumeStore::CommitError* out_error = nullptr);

    // Completes any matching external files in `target` (selected by `filter`) that can be
    // assembled purely from local chunks (vol_XXXX.dat, seed_dir, or currently mounted ext/ files)
    // as well as 0-byte external files. Must be called inside an active update session.
    bool materialize_external_files(const ReleaseTarget& target,
                                    const SyncFilter& filter,
                                    const ExternalRule& external_rule,
                                    VolumeStore::CommitError* out_error = nullptr);
    bool materialize_external_files_cached(
        const ReleaseTarget& target,
        std::shared_ptr<TargetPlanCache>& cache_slot,
        std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
        std::mutex& cache_mu,
        const SyncFilter& filter,
        const ExternalRule& external_rule,
        VolumeStore::CommitError* out_error = nullptr);

    // Updates or queries the engine's default external materialization rule (thread-safe).
    void set_default_external_rule(const ExternalRule& rule);
    ExternalRule default_external_rule() const;

    // Read-only query: returns true and the OS path if `virtual_path` is unlocked in the mounted
    // table and already fully materialized under <storage_dir>/ext/ or <seed_dir>/ext/.
    // Callers MUST open the returned file read-only (mutating it corrupts VFS content).
    bool get_external_path(FileRef file, std::string& out_os_path) const;

    // On-demand materialization: if already ready under ext/, returns its path immediately;
    // otherwise if all chunks exist in vol_XXXX.dat / seed_dir, streams plaintext into .part and
    // atomically promotes it to <storage_dir>/ext/ before returning its path.
    // On failure, `out_error` distinguishes I/O/crypto failures from "not found / not ready"
    // (CommitFailure::None), and `why` receives a diagnostic message when provided.
    bool ensure_external(FileRef file,
                         std::string& out_os_path,
                         VolumeStore::CommitError* out_error = nullptr,
                         std::string* why = nullptr);

    // Optional CFI1 index for pathless releases. The index never unlocks files.
    bool load_file_index(const uint8_t* bytes, size_t len);
    Hash32 current_file_mapping_hash() const;
    size_t unlocked_file_count() const;
    FileId resolve_file_id(const std::string& path) const;
    std::vector<FileId> list_file_ids(const std::string& tag = {}) const;

    // Runtime VFS read API (thread-safe, suitable for Unity background loading threads)
    std::shared_ptr<VirtualFileHandle> open(FileRef file) const;
    // Graceful EOF truncation: returns 0 at/past EOF, clamps to raw_size - pos, <0 on error
    int64_t read_at(const VirtualFileHandle& handle, uint64_t pos, void* dst, size_t len) const;
    bool file_exists(FileRef file) const;
    // Size of a served file, without opening it. Returns false for a path this engine does not
    // serve - the same answer open() gives by returning null, but without the handle allocation.
    // Callers that poll for readiness do this thousands of times per frame; open() there would be
    // a make_shared per file for a value the table already holds.
    bool file_size(FileRef file, uint64_t& out_size) const;
    std::vector<std::string> list_files() const;

    // Exception helper for VideoPlayer / SQLite native plugins requiring a physical file path
    bool extract_to_file(FileRef file, const std::string& dest_path) const;

    // Mark-Sweep-Compact GC.
    //
    // What is always live: the mounted manifest's files the `keep_filter` selects, every plan
    // chunk no openable envelope accounts for (a locked envelope's content must survive until its
    // key arrives), and every entry still held by an open handle - a track that is playing keeps
    // its chunks even if its tag is no longer wanted.
    //
    // `extra_live_manifests` are marked wholesale. That is how a caller protects something the VFS
    // cannot see: a manifest it pre-downloaded but has not mounted, or a version it keeps for
    // rollback. The VFS stores no such list, so what survives a GC is exactly what the caller says
    // survives - which is the point of moving that state out of the store.
    // Refuses to sweep while an update session is active (returning empty stats and setting
    // *out_rejected_busy = true when provided) so chunks downloaded inside a session before
    // activation cannot be reclaimed.
    GcStats run_gc(double compaction_threshold = 0.35,
                   uint32_t max_volumes = 3,
                   const SyncFilter& keep_filter = SyncFilter{},
                   const std::vector<Manifest>& extra_live_manifests = {},
                   bool* out_rejected_busy = nullptr);

    // Maintenance & diagnostics
    bool rebuild_index();
    // Scans writable vol_XXXX.dat volumes, evicts corrupt chunks from local_index.bin while
    // preserving healthy data, cleans corrupt or unverifiable writable ext/ files, clears plaintext cache,
    // and refreshes the mounted file table. Never modifies seed_dir.
    // Refuses with *out_rejected_busy = true while an update session is active.
    bool scrub_store(ScrubStats& out_stats,
                     const std::function<bool(const ScrubProgress&)>& progress_cb = {},
                     bool* out_rejected_busy = nullptr,
                     bool* out_cancelled = nullptr);
    size_t indexed_chunk_count() const;
    // Active open-handle snapshots retained for GC pinning (pruned on GC).
    size_t tracked_snapshot_count() const;
    uint32_t current_version() const;
    // Explicit update session lifecycle. Calls may be nested (reference-counted).
    // Outside an active session, compute_missing_chunks(), build_range_sync_plan() and
    // commit_downloaded_chunks() fail; runtime reads and activate_target() remain available both
    // inside and outside a session. run_gc() refuses to sweep while a session is active.
    bool begin_update_session() const;
    bool end_update_session(bool rebind_if_stale = true) const;
    bool in_update_session() const noexcept {
        return active_update_sessions_.load(std::memory_order_acquire) > 0;
    }

    // RAII guard for C++ callers around plan/commit work.
    class UpdateSessionGuard {
    public:
        explicit UpdateSessionGuard(const CasVfs& vfs)
            : vfs_(&vfs), active_(vfs.begin_update_session()) {}
        ~UpdateSessionGuard() { release(); }
        UpdateSessionGuard(const UpdateSessionGuard&) = delete;
        UpdateSessionGuard& operator=(const UpdateSessionGuard&) = delete;
        explicit operator bool() const noexcept { return active_; }
        void release() {
            if (active_ && vfs_) {
                vfs_->end_update_session(true);
                active_ = false;
            }
        }
    private:
        const CasVfs* vfs_ = nullptr;
        bool          active_ = false;
    };

    // Forces a one-time rebind if new chunks landed while the mounted table still has missing chunks.
    void sync_runtime_bindings(bool unload_after = true) const;
    // Low-level access: callers must externally serialize direct store mutations
    // with VFS updates/GC. Prefer the coordinated CasVfs methods below/above.
    VolumeStore& store() noexcept { return store_; }
    // These operations retain the mounted table, live file handles and active download state.
    void set_cache_capacity(size_t bytes) { cache_.set_capacity(bytes); }
    void clear_read_cache();
    void trim_memory();
    const ChunkLruCache& cache() const noexcept { return cache_; }

private:
    bool matches_mounted_locked(const ReleaseTarget& target, const Hash32& digest) const;
    void discard_file_table_locked();
    bool refresh_after_repair_locked(ScrubStats* scrub);
    // Reads a persisted manifest back from current_manifest_source_path_.
    bool load_current_manifest_locked(Manifest& out) const;
    bool save_release_file(const std::string& path, const Manifest& manifest);
    bool rebuild_file_table_locked(ScrubStats* scrub = nullptr) const;
    bool rebuild_file_table_from_manifest_locked(const Manifest& base_manifest,
                                                 ScrubStats* scrub = nullptr) const;
    bool scrub_external_locked(const std::vector<CompactEnvelopeData>& shards, ScrubStats& stats) const;
    bool ensure_fresh_binding_for_missing() const;
    // Already-decrypted shards of a single unified CMNF fmt 13 Manifest.
    struct CompactOpenedManifest {
        Hash32 mapping_hash{};
        const Manifest* stream = nullptr; // borrowed only during synchronous table construction
        std::vector<CompactEnvelopeData> shards;
        // key_ids for which at least one shard had a key and failed to authenticate.
        std::unordered_set<uint32_t>     unreadable_keys;
        // key_ids for which no key was held (locked).
        std::unordered_set<uint32_t>     locked_keys;
    };
    void publish_compact_manifest_locked(CompactOpenedManifest opened,
        std::shared_ptr<FileTableSnapshot> snap = {},
        std::map<uint32_t, Hash32> hashes = {}) const;
    // Builds a FileTableSnapshot from already-opened shards of one CMNF fmt 13 Manifest without
    // requiring state_mu_. Rejects cross-shard duplicate virtual_path (returns nullptr and sets
    // `out_dup_path` if provided).
    std::shared_ptr<FileTableSnapshot> build_snapshot_from_shards(
        const std::vector<CompactEnvelopeData>& shards,
        std::map<uint32_t, Hash32>* out_env_hashes,
        std::string* out_dup_path = nullptr) const;
    std::shared_ptr<FileTableSnapshot> build_pathless_snapshot(
        const Manifest& manifest, const Keyring& keys,
        std::map<uint32_t, Hash32>* hashes, std::string* why) const;
    bool bind_snapshot(FileTableSnapshot& table, size_t plan_count,
                       const std::vector<CompactEnvelopeData>& shards,
                       const std::vector<CompactFileRef>& ordered,
                       const Manifest* stream, const Keyring& keys,
                       std::map<uint32_t, Hash32>* hashes, std::string* why) const;
    // Clears transient plan-to-table rebind hints.
    void clear_rebind_hints() const;
    // merge_target's body. Requires state_mu_: it reads keyring_, which add_key/remove_key mutate
    // under the same lock.
    bool merge_target_locked(const ReleaseTarget& target, std::vector<TargetEntry>& out,
                             std::string* why) const;
    bool read_chunk_slice(const FileEntry& file, bool is_seed, uint32_t vol_id,
                          uint64_t offset, uint32_t comp_len, uint32_t raw_len, uint8_t flags,
                          size_t start, uint8_t* dst, size_t len) const;

    // Digest of what the currently published table serves, valid only when has_current_release_.
    mutable std::map<uint32_t, Hash32> current_envelope_content_hashes_;
    mutable Hash32                     current_content_hash_{};
    mutable bool                       has_current_content_hash_ = false;

public:
    // Canonical content digest of the currently mounted view. False when nothing is mounted, or
    // when no envelope is unlocked (there is nothing to describe).
    bool current_content_hash(Hash32& out) const;
    // Same, for one envelope. False when no *published file* belongs to that key_id, which covers
    // both "locked" and "every file it carried was deleted or covered by a later layer".
    bool current_envelope_content_hash(uint32_t key_id, Hash32& out) const;

private:
    struct LocatedMissingChunk {
        // Borrowed until range construction finishes. Public results own their entries.
        const DownloadPlanEntry* dp;
        PackHash16               pack_hash{};
    };
    ExternalRule effective_external_rule_locked(const ExternalRule& rule) const;
    std::shared_ptr<TargetPlanCache> get_or_build_plan_cache_locked(
        const ReleaseTarget& target,
        std::shared_ptr<TargetPlanCache>& cache_slot,
        std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
        std::mutex& cache_mu,
        std::string* why, FileId only = kInvalidFileId) const;
    std::vector<LocatedMissingChunk> compute_missing_located_chunks(
        const ReleaseTarget& target,
        Manifest& merged,
        const SyncFilter& filter,
        const ExternalRule& external_rule,
        std::string* why = nullptr) const;
    bool commit_for_target_with_cache(
        const ReleaseTarget& target,
        std::shared_ptr<TargetPlanCache>& cache_slot,
        std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
        std::mutex& cache_mu,
        const std::vector<VolumeStore::PendingChunk>& chunks,
        const ExternalRule& external_rule,
        bool verify_hash,
        VolumeStore::CommitError* out_error);
    bool materialize_external_with_cache(
        const ReleaseTarget& target,
        std::shared_ptr<TargetPlanCache>& cache_slot,
        std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
        std::mutex& cache_mu,
        const SyncFilter& filter,
        const ExternalRule& external_rule,
        VolumeStore::CommitError* out_error);
    // Requires state_mu_. Returns either the pinned plan's shards or freshly opened ones.
    const std::vector<CompactEnvelopeData>* activation_shards_locked(
        const ReleaseTarget& target, const Manifest& merged, const TargetPlanCache* plan,
        CompactOpenedManifest& opened, std::string* why) const;
    bool activate_target_with_resolved(const ReleaseTarget& target,
                                       const Manifest& merged,
                                       std::string* why,
                                       const TargetPlanCache* plan = nullptr);
    bool activate_target_persist_with_resolved(const ReleaseTarget& target,
                                               const Manifest& merged,
                                               const std::vector<uint8_t>& merged_bytes,
                                               const Hash32& merged_hash,
                                               std::string* why,
                                               int32_t* out_err_code,
                                               const TargetPlanCache* plan = nullptr);
    // Sorted entries in, merged requests out. Shared by every plan flavour so a patch's ranges
    // are shaped exactly like a release's.
    static std::vector<MergedRangeRequest> merge_missing_into_ranges(
        std::vector<LocatedMissingChunk> missing, const SyncPlanOptions& opts);

    // A SyncFilter indexed once, so matching a file is a couple of hash lookups instead of a
    // scan. Every place that filters a manifest builds one before its loop: the expensive shape
    // was O(files x filter), which on a real line (200k files, 700 tags) is ~1.4e8 string
    // comparisons per activate or GC - and a GC holds the state lock the whole time.
    struct CompiledFilter {
        explicit CompiledFilter(const SyncFilter& filter);
        // True when the entry is selected. Untagged entries answer for kDefaultTag: a filter
        // asking for that tag means the unclassified content too.
        //
        // Order is fixed and matters: an explicit path wins outright, then any excluded tag
        // rejects, then inclusion decides. A path beating exclusion is deliberate - a caller that
        // named the file has said what it wants more precisely than a tag list can.
        bool matches(const FileEntry& entry) const;

        struct EnvelopeMask {
            bool                 all          = false;
            bool                 exclude_only = false;
            bool                 has_paths    = false;
            bool                 has_tags     = false;
            bool                 default_inc  = false;
            bool                 default_exc  = false;
            std::vector<uint8_t> tag_inc;
            std::vector<uint8_t> tag_exc;
        };
        EnvelopeMask compile_for_envelope(const std::vector<std::string>& env_tag_names) const;
        bool matches_compact(const EnvelopeMask& mask,
                             const std::string& virtual_path,
                             const CompactEnvelopeData& env,
                             uint32_t file_idx) const;

        bool all = false;  // empty selectors: matches everything
        bool exclude_only = false;  // exclusions but no inclusions: everything else is in
        std::unordered_set<std::string> tags;
        std::unordered_set<std::string> exclude;
        std::unordered_set<std::string> paths;
        std::unordered_set<FileId> ids;
    };

    uint32_t lookup_locked(FileRef ref) const;
    struct LoadedIndex;
    mutable std::shared_ptr<const LoadedIndex> file_index_;
    VfsConfig cfg_;
    mutable VolumeStore store_;
    mutable ChunkLruCache cache_;

    // Lock order: update_mu_ -> session_mu_ -> rebind_mu_ -> state_mu_ -> VolumeStore's mutex.
    // update_mu_ spans all commit phases and the complete GC mark/sweep transaction.
    mutable std::mutex update_mu_;
    mutable std::mutex rebind_mu_; // Serialize off-lock rebuilds for missing chunks.
    bool manifest_persistence_uncertain_ = false; // guarded by update_mu_
    bool init_failed_ = false; // guarded by update_mu_
    mutable std::shared_mutex state_mu_;
    Keyring keyring_;
    // Per-key_id revocation/replacement counter, guarded by state_mu_. Bumped on remove_key() and
    // when add_key() replaces an existing key with different bytes so open handles from a revoked
    // key stay invalid even if the same key_id is added again later.
    std::unordered_map<uint32_t, uint64_t> key_epochs_;
    // Lightweight metadata for the mounted release:
    // - current_version_ is the logical tip version (mounted release + applied patches).
    // - current_base_version_ is the version of the on-disk LocalBundle (current_manifest.bin),
    //   kept separate so same_base checks and rebind hints never break when patches are applied.
    uint32_t    current_version_      = 0;
    uint32_t    current_base_version_ = 0;
    Hash32      current_manifest_image_hash_{};
    std::string current_manifest_source_path_;
    bool        has_current_release_ = false;
    // Compact runtime file table (P1 Front-Coding + 12B CompactFileRecord + 8B CompactChunkLoc).
    mutable std::shared_ptr<FileTableSnapshot> table_;
    mutable std::unordered_set<uint32_t> current_unreadable_keys_;
    mutable std::unordered_set<uint32_t> current_locked_keys_;
    std::vector<PatchManifest> applied_patches_;
    // Only currently open VirtualFileHandles are pinned here (0 bytes for unopened files).
    mutable std::mutex open_pins_mu_;
    mutable std::vector<std::weak_ptr<OpenEntryBox>> open_pins_;
    // Serializes begin_update_session() / end_update_session() transitions and holds off new
    // sessions during run_gc() (lock order: update_mu_ -> session_mu_ -> state_mu_ ->
    // VolumeStore::mu_).
    mutable std::mutex session_mu_;
    mutable std::atomic<uint32_t> active_update_sessions_{0};
    mutable std::atomic<uint64_t> table_generation_{0};
    // Monotonic counter bumped whenever an external file is promoted/materialized under ext/.
    mutable std::atomic<uint64_t> ext_commit_epoch_{0};
    // Monotonic counter bumped only when the logical mounted view changes (init, activate_target,
    // add_key, remove_key), NOT on pure chunk-location rebinds. Guarded by state_mu_.
    mutable uint64_t view_epoch_ = 0;
    // Leaf-locked transient hints mapping planned missing chunk_id -> table slot for <0.1 ms
    // incremental binding in commit_downloaded_chunks() without re-decrypting current_manifest.bin.
    mutable std::mutex rebind_hints_mu_;
    mutable uint64_t rebind_hints_gen_ = 0;
    mutable std::unordered_map<Hash32, uint32_t, Hash32Hash> rebind_hints_;
};

} // namespace casvfs
