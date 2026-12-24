#pragma once

#include "casvfs/types.hpp"
#include <atomic>
#include <cstdint>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(__ANDROID__)
struct AAssetManager;
struct AAsset;
#endif

namespace casvfs {

enum class ReadBackend { Auto, Pread, Mmap };

struct ReadOptions {
    ReadBackend backend = ReadBackend::Auto; // mmap on Android/iOS, positional reads elsewhere
    size_t mmap_window_bytes = 16u << 20;
    size_t mmap_cache_bytes = 64u << 20;
#if defined(__ANDROID__)
    // With a manager, seed_dir is an assets-relative prefix. Keep the Java owner alive.
    std::shared_ptr<AAssetManager> android_assets;
#endif
    bool packaged_seed() const noexcept {
#if defined(__ANDROID__)
        return android_assets != nullptr;
#else
        return false;
#endif
    }
};

struct VolumeStoreConfig {
    std::string root_dir;
    uint64_t    max_volume_size = kDefaultMaxVolumeSize; // Default 256MB
    // Read-only lower layer: a store shipped inside the installer. Chunks present here are served
    // from it and never copied into root_dir. Empty means "no seed layer", which is the old
    // behaviour exactly.
    //
    // Nothing in this class ever writes, truncates, renames or deletes anything under seed_dir.
    // That is a hard requirement, not a convention: on a shipped build it may be a read-only
    // mount or a signed image.
    std::string seed_dir;
    ReadOptions reads{};
};

class CompactChunkMap;
class CompactSeedIndex;

// Append-only chunk volume container (vol_XXXX.dat) + compact in-memory index + persistence & scan rebuild.
class VolumeStore {
public:
    explicit VolumeStore(const VolumeStoreConfig& cfg);
    ~VolumeStore();

    VolumeStore(const VolumeStore&) = delete;
    VolumeStore& operator=(const VolumeStore&) = delete;

    // Initializes directory, validates index/volume lengths, and recovers unindexed
    // frames or partial tails even when the previous index snapshot is intact.
    bool init();

    // Thread-safe lookup (lazily reloads the index if it was unloaded for runtime mode)
    bool has_chunk(const Hash32& chunk_id) const;
    bool lookup(const Hash32& chunk_id, IndexRecord& out) const;
    // Looks up in seed layer first (immutable, lock-free reads), then writable layer.
    bool lookup_any(const Hash32& chunk_id, bool& out_is_seed, IndexRecord& out) const;
    size_t chunk_count() const;

    // Releases the in-memory Hash32 -> IndexRecord tables to reclaim runtime RAM. Subsequent
    // hash-based lookups, commits or GC transparently reload local_index.bin on demand.
    // Direct reads via read_chunk_by_loc() never trigger a reload.
    void unload_index();
    void release_read_mappings() const;
    // Eagerly loads local_index.bin (and seed/local_index.bin if configured). Returns false if
    // an existing index file on disk cannot be parsed.
    bool ensure_index_loaded() const;
    bool is_index_loaded() const;
    // Monotonic counter bumped whenever new chunks are durably committed or the index is rebuilt.
    uint64_t commit_epoch() const noexcept {
        return commit_epoch_.load(std::memory_order_acquire);
    }

    // Thread-safe pread of raw ciphertext payload from volume container
    bool read_chunk_ciphertext(const Hash32& chunk_id, std::vector<uint8_t>& out_cipher) const;
    // Low-level record read: caller must ensure rec has not been invalidated by
    // GC since lookup. Prefer read_chunk_ciphertext for atomic lookup + read.
    bool read_chunk_by_record(const IndexRecord& rec, std::vector<uint8_t>& out_cipher) const;
    // Direct-bound read by (is_seed, vol_id, offset, comp_len). Does not touch the hash index.
    bool read_chunk_by_loc(bool is_seed, uint32_t vol_id, uint64_t offset, uint32_t comp_len,
                           std::vector<uint8_t>& out_cipher) const;

    // Phase 1 & 2 of 3-phase crash-safe commit:
    // Verifies BLAKE3(cipher) == chunk_id, appends to active volume (rolling over at max_volume_size),
    // fsyncs volume, updates in-memory index, and syncs an index delta or atomically replaces the snapshot.
    struct PendingChunk {
        Hash32               chunk_id{};
        std::vector<uint8_t> ciphertext;
    };
    // Why a commit failed. A bool cannot separate "the bytes are wrong" from "the store
    // could not be written", and those need opposite reactions: re-download versus free up
    // disk / fix permissions. sys_errno is best effort - set only where a system call's
    // errno is meaningful (0 = unknown).
    enum class CommitFailure {
        None = 0,
        HashMismatch,    // a chunk's ciphertext does not hash to its chunk_id
        VolumeWrite,     // appending a frame or fsyncing a volume failed
        IndexPersist,    // the chunks landed but local_index.bin could not be saved
        SessionInactive, // CasVfs::commit_downloaded_chunks called outside an update session
        InvalidTarget,   // target patch chain or manifest could not be resolved/authenticated
        CryptoOrCodec,   // decrypting or decompressing a chunk for external output failed
        ExternalWrite,   // writing, syncing, or finalizing an external file failed
    };
    struct CommitError {
        CommitFailure reason = CommitFailure::None;
        int           sys_errno = 0;
    };

    bool append_and_commit_chunks(const std::vector<PendingChunk>& chunks,
                                  bool verify_hash = true,
                                  CommitError* out_error = nullptr);

    // Rebuild index from scratch by scanning all vol_XXXX.dat 44-byte frame headers + CRC32
    bool rebuild_index_from_volumes();
    // Offline seed preparation. Atomically checkpoint the deduplicated index in ID order.
    bool prepare_seed_index();

    // Scan writable vol_XXXX.dat volumes, evict corrupt chunks from local_index.bin while
    // preserving all healthy chunks after damaged regions, and truncate only unrecoverable
    // corrupt/partial tails. Never modifies seed_dir.
    // progress_cb returning false cancels safely without modifying index_, volumes, or local_index.bin.
    bool scrub_volumes(ScrubStats& out_stats,
                       const std::function<bool(const ScrubProgress&)>& progress_cb = {},
                       bool* out_cancelled = nullptr);

    struct GcLocKey {
        uint32_t vol_id = 0;
        bool is_seed = false;
        uint64_t offset = 0;

        GcLocKey() = default;
        GcLocKey(uint32_t vol, uint64_t off, bool seed = false) noexcept
            : vol_id(vol), is_seed(seed), offset(off) {}
        bool operator==(const GcLocKey& o) const noexcept {
            return vol_id == o.vol_id && offset == o.offset && is_seed == o.is_seed;
        }
    };
    struct GcLocKeyHash {
        size_t operator()(const GcLocKey& k) const noexcept {
            size_t h = std::hash<uint64_t>{}(k.offset);
            h ^= std::hash<uint32_t>{}(k.vol_id) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            return h ^ static_cast<size_t>(k.is_seed);
        }
    };
    struct GcRelocation {
        uint32_t old_vol_id  = 0;
        uint64_t old_offset  = 0;
        uint32_t new_vol_id  = 0;
        uint64_t new_offset  = 0;
        bool     new_is_seed = false;
    };

    // Mark-Sweep-Compact GC:
    // live_set must be the union of current_manifest (+ optional rollback) AND all pending manifests' download_plan.
    GcStats run_gc(const std::unordered_set<Hash32, Hash32Hash>& live_set,
                   double compaction_dead_ratio_threshold = 0.35,
                   uint32_t max_volumes_to_compact = 3);

    // Extended GC supporting direct location marking and reporting relocations/deletions back to
    // CasVfs's direct-bound runtime file table.
    GcStats run_gc_with_locs(const std::unordered_set<Hash32, Hash32Hash>& live_hashes,
                             const std::unordered_set<GcLocKey, GcLocKeyHash>& live_locs,
                             double compaction_dead_ratio_threshold = 0.35,
                             uint32_t max_volumes_to_compact = 3,
                             std::vector<GcRelocation>* out_relocations = nullptr,
                             std::unordered_set<GcLocKey, GcLocKeyHash>* out_deleted_locs = nullptr,
                             bool keep_seed_copies = false);

    // Create the directory tree and persist newly created entries on POSIX.
    // Already-existing ancestors are assumed to have been prepared by the caller/OS.
    static bool create_directories_durable(const std::string& path);

    // Durable file replacement: write temp -> fsync -> rename -> fsync parent.
    // A false return after rename means the visible replacement is not confirmed
    // durable; callers must not delete data protected by the previous snapshot.
    static bool atomic_write_file(const std::string& path, const uint8_t* data, size_t len);

    // Unique staging path next to `dst_path`. Concurrent writers of the same
    // destination must never share one "<dst>.tmp": interleaved truncation would
    // publish a torn file and make the loser's rename fail.
    static std::string staging_path_for(const std::string& dst_path);

    // Publish an already-written staging file durably: fsync(staging) -> atomic
    // rename -> fsync parent. The staging file is removed on failure. A false
    // return after the rename means only the directory entry is unconfirmed.
    static bool atomic_replace_file(const std::string& staging_path,
                                    const std::string& dst_path);

    // Persist a directory entry mutation (file create/unlink) of `dir_path`.
    // No-op on Windows, where replacement is MOVEFILE_WRITE_THROUGH.
    static bool fsync_directory(const std::string& dir_path);

    std::string volume_path(uint32_t vol_id) const;
    std::string index_path() const;
    // Same two, resolved against an arbitrary directory - the seed layer reuses the index and
    // volume formats verbatim, so the loader takes the directory rather than duplicating itself.
    static std::string volume_path_in(const std::string& dir, uint32_t vol_id);
    static std::string index_path_in(const std::string& dir);
    const std::string& root_dir() const noexcept { return cfg_.root_dir; }
    const std::string& seed_dir() const noexcept { return cfg_.seed_dir; }
    bool has_seed() const noexcept { return seed_loaded_; }
    const Hash32& seed_fingerprint() const noexcept { return seed_fingerprint_; }

private:
    friend class CasVfs;
    void exclude_indexed_locations(std::unordered_set<GcLocKey, GcLocKeyHash>& locations) const;
    bool repair_pending_ = false;
    uint64_t mutation_epoch_ = 0; // guarded by mu_, including across unlocked scrub callbacks
    // Requires mu_ (shared for readers, exclusive for GC).
    bool read_chunk_by_record_locked(const IndexRecord& rec, std::vector<uint8_t>& out_cipher) const;
    // Reads through a cached per-volume read handle. The handle is invalidated by
    // volume_generation_, which any operation that deletes, compacts or truncates a volume
    // must bump first: on Windows a deleted file keeps serving bytes through an open handle.
    //
    // The handle is taken out of the cache under read_handles_mu_ and the I/O itself happens
    // after that lock is released, so concurrent reads of different volumes do not serialise on
    // one mutex. Safety does not rest on the callers' mu_ (which happens to be held shared here
    // and exclusive in GC): the cached handle is a shared_ptr, so a reader that already has one
    // keeps the descriptor alive even if invalidate_read_handles() drops the last reference to it
    // meanwhile. Without that, the fd number could be closed and reused by an unrelated open()
    // between the lookup and the pread.
    bool pread_volume(uint32_t vol_id, uint64_t offset, uint8_t* dst, size_t len,
                      bool raw = false) const;
    void invalidate_read_handles() const;
    void close_read_handles();
    bool scan_volumes_locked(std::unique_lock<std::shared_mutex>& lock, ScrubStats& out_stats,
                             const std::function<bool(const ScrubProgress&)>& progress_cb,
                             bool* out_cancelled, bool use_prefix, bool torn_tail);
    enum class PersistResult { Ok, FailedBeforeRename, Unconfirmed };
    PersistResult save_index_file_detailed_locked(size_t added = 0, bool prepare_seed = false);
    bool save_index_file_locked();
    bool ensure_active_volume_locked(uint64_t incoming_frame_bytes);
    bool append_frame_locked(const Hash32& chunk_id, const uint8_t* cipher, uint32_t comp_len,
                             IndexRecord& out_rec);
    // Keeps one append handle open for the active volume instead of reopening the file per
    // frame: a committed batch is hundreds of chunks, and each open/close is a handle plus a
    // path conversion. Closed when the volume rotates, before a volume is deleted, compacted
    // or truncated, and on destruction - every one of those needs the handle gone, because
    // Windows refuses to delete or truncate a file that is still open.
    bool write_stream_locked(uint32_t vol_id, std::ofstream*& out);
    void close_write_stream_locked();
    bool fsync_volume_locked(uint32_t vol_id);
    bool list_volume_ids_locked(std::vector<uint32_t>& ids) const;
    uint64_t get_file_size_bytes(const std::string& path) const;

    VolumeStoreConfig cfg_;
    mutable std::shared_mutex mu_;
    // Owns a read handle for as long as anything might still be using it.
    //
    // Closing in the destructor rather than at the point of invalidation is what lets
    // pread_volume() do its I/O outside read_handles_mu_: invalidate_read_handles() drops the
    // cache's reference, and a reader that already copied the shared_ptr keeps the descriptor
    // (or HANDLE) valid until its own read finishes. On POSIX that also keeps the unlinked
    // file's blocks alive for the duration, which is the honest answer - the bytes are in use.
    struct ReadHandle {
#if defined(_WIN32)
        void* handle = nullptr; // HANDLE
#else
        int fd = -1;
        uint64_t base = 0;
        uint64_t length = UINT64_MAX;
#if defined(__ANDROID__)
        AAsset* compressed = nullptr;
        mutable std::mutex asset_mu;
#endif
#endif
        uint32_t generation = 0;
        ~ReadHandle();
    };
    // Opens a fresh handle, or returns nullptr. Static so the .cpp can build one without the
    // reader path having to know the platform detail.
    static std::shared_ptr<ReadHandle> open_read_handle(const std::string& path);
    std::shared_ptr<ReadHandle> open_seed_handle(const std::string& path) const;
    struct MappingCache;
    std::unique_ptr<MappingCache> mappings_;
    // Leaf lock, and now held only for the lookup: nothing else is acquired while it is held,
    // and no I/O happens under it.
    mutable std::mutex read_handles_mu_;
    mutable std::unordered_map<uint32_t, std::shared_ptr<ReadHandle>> read_handles_;

    // ---- read-only seed layer ----
    //
    // Loaded by init() and may be unloaded by unload_index() once CasVfs has direct-bound its
    // runtime table; transparently reloaded under mu_ on the next hash lookup / update / GC.
    mutable std::unique_ptr<CompactSeedIndex> seed_index_;
    bool   seed_loaded_ = false;
    mutable bool seed_index_loaded_ = false;
    // BLAKE3 of the seed's local_index.bin, as read. Identifies the seed directory's contents
    // without hashing gigabytes of volumes: swapping the seed changes this, and a caller that
    // recorded it can tell that the store was built against a different one.
    Hash32 seed_fingerprint_{};
    mutable std::mutex seed_read_handles_mu_;
    mutable std::unordered_map<uint32_t, std::shared_ptr<ReadHandle>> seed_read_handles_;

    // Loads seed_index_ from cfg_.seed_dir and verifies every volume it names is present and long
    // enough. Returns false with `err` set on any problem: a seed layer that cannot be trusted must
    // stop init, because the alternative is silently re-downloading everything it was meant to
    // supply.
    bool pread_handle(const ReadHandle& handle, uint64_t offset, uint8_t* dst, size_t len,
                      uint32_t vol_id) const;
    bool ensure_index_loaded_locked() const;
    void update_cached_chunk_count_locked() const;
    bool load_seed_layer(std::string& err);

    // Why init() failed, for the caller that wants to say which directory is wrong.
    std::string last_init_error_;

public:
    const std::string& last_init_error() const noexcept { return last_init_error_; }

private:
    // Called under the VFS binding lock, so GC cannot relocate the frame.
    bool read_stored_range(bool seed, uint32_t vol_id, uint64_t offset,
                           uint8_t* dst, size_t len, bool raw = false) const;
    bool pread_seed_volume(uint32_t vol_id, uint64_t offset, uint8_t* dst, size_t len) const;
    bool read_seed_chunk(const IndexRecord& rec, std::vector<uint8_t>& out_cipher) const;
    mutable std::atomic<uint32_t> volume_generation_{0};
    mutable std::atomic<uint64_t> commit_epoch_{0};
    mutable std::unique_ptr<CompactChunkMap> index_;
    mutable bool index_loaded_ = false;
    // End of the validated snapshot and complete deltas. Never append beyond a failed write.
    mutable size_t index_bytes_ = 0;
    mutable size_t cached_chunk_count_ = 0;
    uint32_t active_vol_id_   = 0;
    uint64_t active_vol_size_ = 0;
    // Only used while mu_ is held exclusively (the append path). write_stream_vol_ names the
    // volume the stream is open on; UINT32_MAX means closed.
    std::ofstream write_stream_;
    uint32_t      write_stream_vol_ = UINT32_MAX;
};

} // namespace casvfs
