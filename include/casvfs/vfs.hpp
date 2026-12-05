#pragma once

#include "casvfs/lru_cache.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/patch.hpp"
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
// unfiltered form, which is how content behind a not-yet-delivered key is pre-downloaded.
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

    // Applies `patch` on top of the mounted release. Every layer of the patch must name that
    // release (`base_version == current_version()`), and every chunk a subscribed file needs
    // must already be in the store: publishing a file whose bytes are missing reads back as
    // truncation, which is indistinguishable from corruption.
    //
    // On success the merged table is live for this process. `why`, when given, says which check
    // failed. A patch whose envelopes this keyring cannot open still applies - the entries it
    // hides are simply not visible yet, exactly as content behind a locked envelope behaves.
    bool apply_patch(const PatchManifest& patch, std::string* why = nullptr);

    // Drops the applied patch, returning the mounted release's own file table.
    bool revert_patch();

    // The patch currently applied, if any. Empty base_version means none.
    PatchManifest current_patch() const;

    // Chunks a patch still needs, computed against this store. The patch's own plan names where
    // every chunk lives, so this is settled without touching the network.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const PatchManifest& patch) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks(const PatchManifest& patch,
                                                         const SyncFilter& filter) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const PatchManifest& patch,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const PatchManifest& patch,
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
    // False when the profile does not exist in this manifest or the record cannot be published.
    bool set_download_profile(const Manifest& manifest, const std::string& profile_name);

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
    // Requires update_mu_: the public entries that call it hold it already, and update_mu_ is
    // not recursive.
    bool register_pending_release_locked(const Manifest& manifest);
    // Reads a persisted manifest back. A v6 release is one file, so this is just a load - the
    // CVLS container and the root-plus-shard-ids record it used to carry are gone.
    bool load_release_file(const std::string& path, Manifest& out) const;
    bool save_release_file(const std::string& path, const Manifest& manifest);
    // Caller holds update_mu_; takes state_mu_ internally.
    bool read_persisted_live_roots(std::vector<Manifest>& out) const;
    void rebuild_file_table_locked();
    // `content_key` comes from the FileEntry: it is derived from the envelope key that
    // opened that entry, so the chunk itself carries no key.
    std::shared_ptr<const std::vector<uint8_t>> load_plaintext_chunk(const ChunkRef& ref,
                                                                     const Key32& content_key) const;

    // Activation preflight: every chunk of a subscribed or pinned file in an envelope
    // the keyring can open must already be here. Files of unsubscribed tags and chunks
    // behind still-locked envelopes are allowed to be missing. Every shard must pass.
    bool release_ready_locked(const Manifest& manifest) const;
    // Requires state_mu_. `pre_wanted` is true when the caller subscribed to the release's
    // pre-tag: only then may plaintext plan entries flagged kPlanFlagPre be pulled in for
    // content behind a locked envelope.
    std::vector<DownloadPlanEntry> missing_chunks_for(const Manifest& target_manifest,
                                                     const SyncFilter& filter,
                                                     bool pre_wanted) const;
    // Same, for a patch. Separate from the public overload so a caller that already holds
    // state_mu_ (apply_patch, doing a readiness check before it swaps in the new table) can ask
    // without releasing the lock.
    std::vector<DownloadPlanEntry> patch_missing_chunks_locked(const PatchManifest& patch,
                                                             const SyncFilter& filter,
                                                             bool pre_wanted) const;
    // Requires state_mu_. True when 'pre' is wanted, either by this call's filter or by the
    // standing subscription.
    bool pre_download_wanted_locked(const SyncFilter& filter) const;
    // Applies the release's pre-download subscription, then asks missing_chunks_for.
    std::vector<DownloadPlanEntry> compute_missing_chunks_for(const Manifest& target_manifest,
                                                             const SyncFilter& filter) const;
    std::vector<MergedRangeRequest> build_range_sync_plan_for(
        const Manifest& target_manifest, uint32_t version, const std::string& shard_id,
        const SyncFilter& filter, const SyncPlanOptions& opts) const;

    // Sorted entries in, merged requests out. Shared by every plan flavour so a patch stack's
    // ranges are shaped exactly like a release's.
    static std::vector<MergedRangeRequest> merge_missing_into_ranges(
        std::vector<DownloadPlanEntry> missing, const SyncPlanOptions& opts);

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
    // One manifest describes the whole release now, so these are the manifests themselves.
    Manifest current_manifest_;
    bool has_current_release_ = false;
    Manifest rollback_manifest_;
    bool has_rollback_release_ = false;
    std::vector<Manifest> pending_releases_;
    // What this install asked to keep on disk. Sorted, and never without kDefaultTag.
    SubscriptionState subscriptions_;           // guarded by state_mu_
    std::unordered_map<std::string, std::shared_ptr<const FileEntry>> file_table_;
    // True when an envelope whose key IS present still failed to authenticate. The manifest is
    // then damaged or spliced, so file_table_ is not a faithful view of its plan and GC protects
    // the whole plan. A merely locked envelope does not set this: its files are simply absent
    // from file_table_, so its chunks fall under the ordinary "not visible" rule.
    bool current_manifest_unreadable_ = false;
    // The patch applied on top of current_release_, if any. Guarded by state_mu_. Runtime only:
    // the merged file table is rebuilt by rebuild_file_table_locked() from this plus the release,
    // and nothing about it is persisted.
    PatchManifest applied_patch_;
    bool          has_applied_patch_ = false;
    // Same rule as current_manifest_unreadable_: set only when a key was present but the
    // envelope still would not open, which is the only case where its contents are unknown.
    bool          applied_patch_unreadable_ = false;
    // Weak references do not prolong handle lifetimes or require callbacks into
    // a potentially destroyed VFS. GC prunes expired snapshots under state_mu_.
    std::vector<std::weak_ptr<const FileEntry>> file_snapshots_;
};

} // namespace casvfs
