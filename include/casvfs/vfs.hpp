#pragma once

#include "casvfs/lru_cache.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/types.hpp"
#include "casvfs/volume_store.hpp"
#include <cstdint>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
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
    // add_key() only updates memory; call save_keyring() to publish it.
    void add_key(uint32_t key_id, const Key32& key);
    // Adds a key and publishes keyring.bin in one step: the file is written
    // first and memory is only updated once the durable write succeeded, so a
    // failed save never leaves the in-memory keyring ahead of the disk.
    bool add_key_and_save(uint32_t key_id, const Key32& key);
    bool save_keyring() const;

    // Mounts a manifest as the active version (atomically switches current_manifest.bin)
    // Decrypts all envelopes whose key_id is currently present in Keyring.
    bool activate_manifest(const Manifest& manifest, bool persist_atomic = true);

    // Registers a pending (pre-downloaded, not yet unlocked) manifest so GC protects its chunks.
    bool register_pending_manifest(const Manifest& manifest);
    // Drops every pending manifest and durably unlinks its pending_vNNNN.bin file.
    // A failed directory sync marks manifest persistence uncertain (GC pauses)
    // because an unconfirmed unlink could resurrect a manifest after a crash.
    void clear_pending_manifests();

    // Computes missing chunks and merges them into HTTP Range requests
    std::vector<DownloadPlanEntry> compute_missing_chunks(const Manifest& target_manifest) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const Manifest& target_manifest,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;

    // 3-phase crash-safe commit:
    // 1. Append verified ciphertext chunks to volume + fsync
    // 2. Commit local index
    // 3. Optionally atomically switch current_manifest.
    // For chunks-only pre-download, register the pending manifest BEFORE committing;
    // otherwise unreferenced chunks may be collected after this call returns.
    bool commit_downloaded_chunks(const std::vector<VolumeStore::PendingChunk>& chunks,
                                  const Manifest* manifest_to_activate = nullptr,
                                  bool verify_hash = true);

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
    void rebuild_file_table_locked();
    std::shared_ptr<const std::vector<uint8_t>> load_plaintext_chunk(const ChunkRef& ref) const;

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
    // A manifest rename may succeed before its directory fsync fails. Until a
    // fresh init reconciles disk state, do not GC using possibly stale metadata.
    bool manifest_persistence_uncertain_ = false; // guarded by update_mu_
    mutable std::shared_mutex state_mu_;
    Keyring keyring_;
    Manifest current_manifest_;
    bool has_current_manifest_ = false;
    Manifest rollback_manifest_;
    bool has_rollback_manifest_ = false;
    std::vector<Manifest> pending_manifests_;
    std::unordered_map<std::string, std::shared_ptr<const FileEntry>> file_table_;
    // Weak references do not prolong handle lifetimes or require callbacks into
    // a potentially destroyed VFS. GC prunes expired snapshots under state_mu_.
    std::vector<std::weak_ptr<const FileEntry>> file_snapshots_;
};

} // namespace casvfs
