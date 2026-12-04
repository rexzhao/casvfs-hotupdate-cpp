#pragma once

#include "casvfs/lru_cache.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/patch.hpp"
#include "casvfs/root_manifest.hpp"
#include "casvfs/subscriptions.hpp"
#include "casvfs/types.hpp"
#include "casvfs/volume_store.hpp"
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace casvfs {

struct VfsConfig {
    std::string storage_dir;
    uint64_t    max_volume_size = kDefaultMaxVolumeSize; // 256MB
    size_t      lru_cache_bytes = 32u * 1024u * 1024u;   // 32MB plaintext cache
};

struct SyncPlanOptions {
    uint64_t max_gap_bytes   = 64ULL * 1024ULL;        // Merge adjacent ranges if hole <= 64KB
    uint64_t max_range_bytes = 4ULL * 1024ULL * 1024ULL; // Cap single HTTP Range request at 4MB
};

// Which files of a target manifest to sync. Tags and virtual_paths are a union (a file
// matching either is included); with both empty the filter either means "everything"
// or "nothing", decided by include_all_when_empty.
//
// Only files inside an envelope the keyring can open are addressable by tag or path:
// a locked envelope hides its file table, so its chunks are reachable only through the
// unfiltered form (which is how a pre-release shard is pre-downloaded).
struct SyncFilter {
    std::vector<std::string> tags;
    std::vector<std::string> virtual_paths;
    bool include_all_when_empty = true;
};

// Immutable file snapshot. Its chunks stay GC-live while any copy of entry exists.
// Handles may be destroyed after the VFS, but reads require a live originating VFS.
struct VirtualFileHandle {
    std::shared_ptr<const FileEntry> entry;
};

// One manifest of a release, together with the identity its envelopes are bound to.
// A monolithic release (everything produced before Step 3) is a single shard with an
// empty id, so every existing store keeps loading unchanged.
struct MountedShard {
    // Empty => monolithic. Its envelope AAD stays "v<version>:key<key_id>", which is
    // what every manifest on disk today was sealed with.
    std::string shard_id;
    // BLAKE3 of the compressed sub-manifest image, which is how this shard's bytes are
    // stored in VolumeStore and referenced from the root. Zero for a monolithic shard,
    // whose manifest is kept in its own file instead.
    Hash32 shard_chunk_id{};
    // The sub-manifest itself. Its own version field carries no meaning for a real
    // shard: the release version lives in MountedRelease::version.
    Manifest manifest;
};

// One activated version: the set of manifests it is made of. Today that is always one
// shard; Step 3 makes it several, and the operations around it stay the same either way.
struct MountedRelease {
    uint32_t version = 0;
    std::vector<MountedShard> shards;
    // The root this release came from, empty for a monolithic one. Kept so the release
    // can be persisted and reported back exactly as the server published it.
    RootManifest root;

    bool empty() const { return shards.empty(); }
    bool sharded() const { return !root.shards.empty(); }
};

// Which shards of a release to download. The default follows the subscription: a client
// that subscribes to `main` must not be told to fetch `download` or `dynamic`.
struct ShardPlanOptions {
    // Take every shard regardless of subscription. For a first install that wants the
    // whole release, or for a caller holding pinned paths it cannot map to shards without
    // the envelopes they live in.
    bool include_all = false;
};

class CasVfs {
public:
    explicit CasVfs(const VfsConfig& cfg);
    ~CasVfs();

    CasVfs(const CasVfs&) = delete;
    CasVfs& operator=(const CasVfs&) = delete;

    // Initializes VolumeStore and loads current_manifest.bin / keyring.bin if present.
    // Returns false on a corrupt/unreadable keyring rather than silently starting
    // with no keys, which would present every envelope as locked.
    bool init();

    // Keyring management (key_id=0 is public base key; others are pre-release/event keys)
    // add_key()/remove_key() only update memory; call save_keyring() to publish.
    void add_key(uint32_t key_id, const Key32& key);
    // Adds a key and publishes keyring.bin in one step: the file is written
    // first and memory is only updated once the durable write succeeded, so a
    // failed save never leaves the in-memory keyring ahead of the disk.
    bool add_key_and_save(uint32_t key_id, const Key32& key);
    // Adds a key that must never reach keyring.bin (session-scoped: supplied by
    // the host per run, e.g. from a server response). Later save/persist calls
    // keep it out of the file; removing it from memory drops it for good.
    void add_key_session(uint32_t key_id, const Key32& key);
    // Drops a key from memory only. Files locked by that envelope disappear from
    // the file table immediately, as if the key had never been added.
    void remove_key(uint32_t key_id);
    // Drops a key and updates keyring.bin in one step. keyring.bin is deleted when
    // no keys remain, so "no keys on disk" has a single representation.
    bool remove_key_and_save(uint32_t key_id);
    bool save_keyring() const;
    // Diagnostics: key ids currently held in memory (ascending).
    std::vector<uint32_t> key_ids() const;

    // Mounts a manifest as the active version (atomically switches current_manifest.bin)
    // Decrypts all envelopes whose key_id is currently present in Keyring.
    bool activate_manifest(const Manifest& manifest, bool persist_atomic = true);

    // Which shards of a sharded release this install needs. A shard is needed when one of
    // its routing tags is subscribed (so the default `core` subscription keeps the core
    // shard), or when `include_all` is set.
    std::vector<RootShard> plan_shards(const RootManifest& root,
                                       const ShardPlanOptions& opts = {}) const;

    // Mounts a sharded release (atomically switches current_root.bin).
    //
    // Each needed shard's payload has to be in the store already: it is a chunk, so the
    // caller fetches it with the same range machinery as the data, verifies it with
    // commit_downloaded_chunks() and only then activates. Shards outside the subscription
    // are not mounted at all, so their files stay invisible and their tags stay unowned.
    // Returns false when a needed payload is missing, does not match its hash in the root,
    // or does not decompress into a manifest - never a partially mounted version.
    bool activate_root(const RootManifest& root, bool persist_atomic = true);

    // Registers a sharded release as pending, naming exactly the shards this run downloaded
    // (the caller passes what it fetched - subscribed, filtered with --tag/--file, or
    // prefetched). Nothing is mounted, which is the point: a client downloads first and
    // switches later, and until it switches GC has to leave those chunks alone. Returns
    // false when an id is not in the root, or none of them is in the store yet.
    bool register_pending_root(const RootManifest& root,
                               const std::vector<std::string>& shard_ids);

    // Root of a pending sharded release, so `activate` can mount it by version without the
    // caller keeping a copy. False when there is no pending file, it is unreadable, or it
    // holds the older monolithic manifest form.
    bool pending_root(uint32_t version, RootManifest& out) const;

    // Mounts the shards a pending record names, instead of re-selecting by subscription.
    // That is what makes a filtered pre-download usable: `sync --tag hd --pending` then
    // `activate --version N` must mount the shard the operator actually downloaded, even
    // though they never subscribed to its tag.
    bool activate_pending_root(uint32_t version, bool persist_atomic = true);

    // Reads the sub-manifests of `shards` back out of the store, verified against the
    // hashes in the root. A caller needs this between "shard payloads downloaded" and
    // "activate": without the manifests it cannot tell which data chunks to fetch, and
    // activation refuses a release whose subscribed files are still incomplete.
    // The result carries the shard id with each manifest: a caller that passes a bare
    // Manifest to compute_missing_chunks()/build_range_sync_plan() would read every
    // envelope as unopenable (the AAD is bound to the shard) and plan nothing.
    // `why`, when given, names the first shard that failed and the reason it failed.
    bool load_shard_manifests(const std::vector<RootShard>& shards,
                              std::vector<MountedShard>& out,
                              std::string* why = nullptr) const;

    // Root of the mounted release, when it is sharded. Returns false for a monolithic one,
    // which is what a caller needs to tell "this install is sharded" from "it is not".
    bool current_root(RootManifest& out) const;

    // ---- Patch hotfix stack (docs/casvfs_patch_design.md) ----
    //
    // A patch is an edit to the release that is currently mounted: its envelopes are bound to
    // (base_version, patch_id), and its tombstones hide files that release still contains. A
    // stack applies in order, each layer overwriting the previous one. The list is declared
    // whole on every activation - there is no push/pop - so the server's view and the client's
    // can never drift apart by accumulating half-applied steps.

    // Replaces the active stack in one step. An empty vector is `clear_patches()`.
    // Refuses when the stack is not valid (see patch_stack_is_valid), when any layer targets a
    // different release than the one mounted, or when a chunk a subscribed file needs is still
    // missing - mounting a half-downloaded patch would publish files that read back as
    // truncated. `why`, when given, says which of those it was.
    bool activate_patches(const std::vector<PatchManifest>& patches, bool persist_atomic = true,
                          std::string* why = nullptr);

    // Drops the whole stack, returning the install to the untouched release. Used both to roll
    // a hotfix back and to clean up after a release switch.
    bool clear_patches(bool persist_atomic = true);

    // The active stack, in coverage order. Empty when none is mounted.
    std::vector<PatchManifest> current_patches() const;
    // True when every envelope of every layer can be opened. When false, GC protects those
    // layers' whole download plans: the key may still arrive.
    bool current_patches_unlocked() const;

    // Records a stack as pending (downloaded, not yet mounted) so GC leaves its chunks alone.
    // Nothing is mounted and the active stack is untouched: download and switch stay separate.
    bool register_pending_patches(const std::vector<PatchManifest>& patches, std::string* why = nullptr);

    // Computes the chunks a stack still needs, merging every layer's plan into one view before
    // filtering and range-merging. Calling the single-manifest overload once per layer and
    // concatenating would count a shared chunk twice and defeat range merging across layers.
    std::vector<DownloadPlanEntry> compute_missing_chunks(
        const std::vector<PatchManifest>& patches) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks(
        const std::vector<PatchManifest>& patches, const SyncFilter& filter) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const std::vector<PatchManifest>& patches,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const std::vector<PatchManifest>& patches,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;

    // Registers a pending (pre-downloaded, not yet unlocked) manifest so GC protects its chunks.
    bool register_pending_manifest(const Manifest& manifest);
    // Filesystem location of a pending manifest, so hosts can activate by version
    // instead of guessing "<store>/pending_manifests/pending_vNNNN.bin".
    static std::string pending_manifest_file(const std::string& storage_dir, uint32_t version);
    // Drops every pending manifest and durably unlinks its pending_vNNNN.bin file.
    // A failed directory sync marks manifest persistence uncertain (GC pauses)
    // because an unconfirmed unlink could resurrect a manifest after a crash.
    void clear_pending_manifests();

    // Computes missing chunks and merges them into HTTP Range requests.
    //
    // The unfiltered overload syncs the whole download plan (including chunks behind
    // envelopes this client cannot open yet, which is what makes a silent pre-download
    // of a pre-release shard possible). The filtered overload resolves tags/paths
    // against the target manifest's openable envelopes.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const Manifest& target_manifest) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks(const Manifest& target_manifest,
                                                          const SyncFilter& filter) const;
    // Same, for one shard of a sharded release. A sub-manifest's envelopes are bound to
    // "shard:<id>:key<kid>", so the plain overload would reject every one of them and
    // report a release that still needs downloading as complete.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const MountedShard& shard) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks(const MountedShard& shard,
                                                          const SyncFilter& filter) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const Manifest& target_manifest,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const Manifest& target_manifest,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const MountedShard& shard,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const MountedShard& shard,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;

    // Readiness of one virtual file, answered from memory (no disk I/O).
    // Only files whose envelope is currently unlocked are visible: a locked file
    // reports "not found" by returning false / 0 / an empty tag list, exactly like
    // open() would.
    bool     is_file_ready(const std::string& virtual_path) const;
    uint64_t file_missing_bytes(const std::string& virtual_path) const;
    std::vector<std::string> file_tags(const std::string& virtual_path) const;
    std::vector<std::string> list_files_by_tag(const std::string& tag) const;

    // Subscription management (mode B). The on-disk record is the single source of
    // truth for activation preflight, download planning and GC; every mutator writes
    // subscriptions.bin first and only then updates memory, so a failed write leaves
    // both in agreement. All of them are idempotent.
    // Replaces the subscription with the tags of a named profile in `root`, always
    // including the default tag. Pinned files are kept: a profile says which content class
    // an install owns, not which individual files the player asked for. The caller can keep
    // fine-tuning with subscribe_tag()/unsubscribe_tag() afterwards, because
    // subscriptions.bin stays the single source of truth for activation, planning and GC.
    // False when the profile does not exist in this root or the record cannot be published.
    bool set_download_profile(const RootManifest& root, const std::string& profile_name);

    // Private shards to download before their release key arrives (Step 3). The list is
    // kept in subscriptions.bin, so it survives a restart and GC protects what it names.
    bool subscribe_prefetch_shard(const std::string& shard_id);
    bool unsubscribe_prefetch_shard(const std::string& shard_id);
    std::vector<std::string> prefetch_shards() const;
    // The prefetch list resolved against `root`: only shards that exist there and need a
    // key are returned. A public shard needs no prefetching - it is part of the normal
    // subscription flow, and pretending otherwise would download it twice.
    std::vector<RootShard> plan_prefetch_shards(const RootManifest& root) const;

    bool subscribe_tag(const std::string& tag);
    // Refuses kDefaultTag: an install that subscribes to nothing would let GC reclaim
    // the very content it is still listing.
    bool unsubscribe_tag(const std::string& tag);
    bool pin_file(const std::string& virtual_path);
    bool unpin_file(const std::string& virtual_path);
    std::vector<std::string> subscribed_tags() const;
    std::vector<std::string> pinned_files() const;

    // 3-phase crash-safe commit:
    // 1. Append verified ciphertext chunks to volume + fsync
    // 2. Commit local index
    // 3. Optionally atomically switch current_manifest.
    // For chunks-only pre-download, register the pending manifest BEFORE committing;
    // otherwise unreferenced chunks may be collected after this call returns.
    // out_error (optional) says why a false return happened, except when the chunks
    // committed and the subsequent activation was refused - that is reported only by the
    // return value, because the data really is on disk.
    bool commit_downloaded_chunks(const std::vector<VolumeStore::PendingChunk>& chunks,
                                  const Manifest* manifest_to_activate = nullptr,
                                  bool verify_hash = true,
                                  VolumeStore::CommitError* out_error = nullptr);

    // Runtime VFS read API (thread-safe, suitable for Unity background loading threads)
    std::shared_ptr<VirtualFileHandle> open(const std::string& virtual_path) const;
    // Graceful EOF truncation: returns 0 at/past EOF, clamps to raw_size - pos, <0 on error
    int64_t read_at(const VirtualFileHandle& handle, uint64_t pos, void* dst, size_t len) const;
    bool file_exists(const std::string& virtual_path) const;
    std::vector<std::string> list_files() const;

    // Exception helper for VideoPlayer / SQLite native plugins requiring a physical file path
    bool extract_to_file(const std::string& virtual_path, const std::string& dest_path) const;

    // Mark-Sweep-Compact GC protecting current/rollback/pending manifests and
    // all still-referenced file snapshots, including handles from older versions.
    // With subscriptions, only the subscribed/pinned files of the mounted manifest are
    // marked live, plus every plan chunk no openable envelope accounts for: chunks that
    // belong to a still-locked envelope must survive so the release key can still be
    // delivered later.
    GcStats run_gc(double compaction_threshold = 0.35, uint32_t max_volumes = 3);

    // Maintenance & diagnostics
    bool rebuild_index();
    size_t indexed_chunk_count() const;
    // Weak file snapshots retained for GC pinning (pruned on rebuild and GC).
    size_t tracked_snapshot_count() const;
    uint32_t current_version() const;
    // Low-level access: callers must externally serialize direct store mutations
    // with VFS updates/GC. Prefer the coordinated CasVfs methods below/above.
    VolumeStore& store() noexcept { return store_; }
    const ChunkLruCache& cache() const noexcept { return cache_; }

private:
    // Requires update_mu_; acquires state_mu_ internally.
    bool activate_manifest_locked(const Manifest& manifest, bool persist_atomic);
    bool activate_release_locked(const MountedRelease& release, bool persist_atomic);
    // Reads one shard back out of the store and appends it, or reports why it cannot.
    bool stage_shard_locked(const RootShard& shard, MountedRelease& out) const;
    // True when the shard is private and the operator asked to prefetch it.
    bool shard_is_prefetched_locked(const RootShard& shard) const;
    // Requires update_mu_: the public entries that call it (register_pending_manifest,
    // register_pending_root) hold it already, and update_mu_ is not recursive.
    bool register_pending_release_locked(const MountedRelease& release);
    // True when the shard carries a tag this install subscribes to.
    bool shard_wanted_locked(const RootShard& shard) const;
    // Reads one shard back out of the store and rehydrates it. Used by activate_root() and
    // by the restart path, which has the root but not the manifests.
    bool load_mounted_shard(const RootShard& shard, MountedShard& out, std::string* why) const;
    // Restores a release from current_root.bin/rollback_root.bin: root plus the ids that
    // were mounted, so a client that only subscribed to one shard does not start reading
    // the others after a restart.
    bool load_release_file(const std::string& path, MountedRelease& out) const;
    bool save_release_file(const std::string& path, const MountedRelease& release);
    // Caller holds update_mu_; takes state_mu_ internally.
    // Returns whole releases, not bare manifests: a sharded one also owns its shard
    // images, which are chunks in this store and must not be collected.
    bool read_persisted_live_roots(std::vector<MountedRelease>& out) const;
    void rebuild_file_table_locked();
    // `content_key` comes from the FileEntry: it is derived from the envelope key that
    // opened that entry, so the chunk itself carries no key.
    std::shared_ptr<const std::vector<uint8_t>> load_plaintext_chunk(const ChunkRef& ref,
                                                                     const Key32& content_key) const;

    // Activation preflight: every chunk of a subscribed or pinned file in an envelope
    // the keyring can open must already be here. Files of unsubscribed tags and chunks
    // behind still-locked envelopes are allowed to be missing. Every shard must pass.
    bool release_ready_locked(const MountedRelease& release) const;
    // Shared implementation of the two compute_missing_chunks() flavours: `shard_id` is
    // empty for a monolithic manifest and selects the shard AAD otherwise.
    std::vector<DownloadPlanEntry> missing_chunks_for(const Manifest& target_manifest,
                                                     uint32_t version,
                                                     const std::string& shard_id,
                                                     const SyncFilter& filter) const;
    std::vector<MergedRangeRequest> build_range_sync_plan_for(
        const Manifest& target_manifest, uint32_t version, const std::string& shard_id,
        const SyncFilter& filter, const SyncPlanOptions& opts) const;
    // clear_patches() without taking update_mu_. For callers that already hold it.
    bool clear_patches_locked(bool persist_atomic);
    // Sorted entries in, merged requests out. Shared by every plan flavour so a patch stack's
    // ranges are shaped exactly like a release's.
    static std::vector<MergedRangeRequest> merge_missing_into_ranges(
        std::vector<DownloadPlanEntry> missing, const SyncPlanOptions& opts);
    // Requires state_mu_. Merges every layer's plan into one view before filtering, which is
    // what keeps a chunk shared by two layers from being counted twice.
    std::vector<DownloadPlanEntry> compute_missing_chunks_locked(
        const std::vector<PatchManifest>& patches, const SyncFilter& filter) const;
    // Requires state_mu_. True when the file is subscribed by tag or pinned by path.
    bool file_wanted_locked(const FileEntry& entry) const;
    // Read-modify-write of the subscription record under update_mu_: the mutation, the
    // comparison against the current state and the durable publish are one critical
    // section, so concurrent mutators cannot drop each other's change. `mutate` returns
    // false when it changed nothing (an idempotent request), which is not a failure.
    // False is only returned when the record could not be published.
    bool mutate_subscriptions(const std::function<bool(SubscriptionState&)>& mutate);

    VfsConfig cfg_;
    VolumeStore store_;
    mutable ChunkLruCache cache_;

    // Lock order: update_mu_ -> keyring_io_mu_ -> state_mu_ -> VolumeStore's
    // mutex. update_mu_ spans all commit phases and the complete GC
    // mark/sweep transaction; keyring_io_mu_ only serializes keyring.bin
    // publications and is never held together with update_mu_, so a long GC
    // pass cannot block key delivery (and vice versa).
    mutable std::mutex update_mu_;
    mutable std::mutex keyring_io_mu_;
    // A manifest rename may succeed before its directory fsync fails. The disk state
    // itself is then unknown, so only a fresh init() re-reading it may clear this.
    bool manifest_persistence_uncertain_ = false; // guarded by update_mu_
    // The in-memory current/rollback pair no longer matches the (intact) manifests on
    // disk, because a runtime-only activate bypassed them. GC must not mark from
    // memory, but the disk is still a trustworthy source: reloading it - which a
    // later persisted activate does on its own - restores agreement and clears this.
    bool runtime_mount_diverged_ = false; // guarded by update_mu_
    // init() could not load an on-disk manifest. The in-memory live set is then
    // incomplete, so GC must never run: it would reclaim chunks the disk still
    // references. Callers are expected to stop on a failed init(); this flag keeps
    // a caller that ignores the return value from destroying data anyway.
    bool init_failed_ = false; // guarded by update_mu_
    mutable std::shared_mutex state_mu_;
    Keyring keyring_;
    // Key ids that must never be written to keyring.bin (add_key_session).
    std::unordered_set<uint32_t> session_keys_; // guarded by state_mu_
    MountedRelease current_release_;
    bool has_current_release_ = false;
    MountedRelease rollback_release_;
    bool has_rollback_release_ = false;
    std::vector<MountedRelease> pending_releases_;
    // What this install asked to keep on disk. Sorted, and never without kDefaultTag.
    SubscriptionState subscriptions_;           // guarded by state_mu_
    std::unordered_map<std::string, std::shared_ptr<const FileEntry>> file_table_;
    // Per shard of current_release_: true while at least one envelope could not be opened
    // (missing key, or a key that does not authenticate it). Filled by
    // rebuild_file_table_locked() and read by GC, which must then protect the whole shard.
    std::vector<bool> current_shard_locked_;
    // The active patch stack, in coverage order (later layers win). Guarded by state_mu_.
    std::vector<PatchManifest> current_patches_;
    // Parallel to current_patches_: true while at least one envelope of that layer cannot be
    // opened, which makes GC protect the whole layer rather than a subscribed subset.
    std::vector<bool> current_patch_locked_;
    // Downloaded but not yet mounted. GC protects every layer's whole plan: without the key we
    // cannot tell which of its files would be wanted, and dropping a chunk here is unrecoverable.
    std::vector<PatchManifest> pending_patches_;
    // Weak references do not prolong handle lifetimes or require callbacks into
    // a potentially destroyed VFS. GC prunes expired snapshots under state_mu_.
    std::vector<std::weak_ptr<const FileEntry>> file_snapshots_;
};

} // namespace casvfs
