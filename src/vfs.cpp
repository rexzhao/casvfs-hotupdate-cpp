#include "casvfs/vfs.hpp"
#include "casvfs/casvfs_c.h"
#include "compact_file_table.hpp"
#include "external_store.hpp"
#include "manifest_internal.hpp"
#include "fs_utf8.hpp"
#include "seed_io.hpp"
#include "bin_io.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/path_layout.hpp"
#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <future>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <set>
#include <sstream>
#include <unordered_set>
#if defined(__ANDROID__)
#include <dlfcn.h>
#include <malloc.h>
#elif defined(__GLIBC__)
#include <malloc.h>
#endif

namespace fs = std::filesystem;

namespace casvfs {

namespace {

std::string current_manifest_path(const std::string& storage_dir) {
    return storage_dir + "/current_manifest.bin";
}

bool patches_version_contiguous(const Manifest& base, const std::vector<PatchManifest>& patches,
                                std::string* why = nullptr) {
    if (base.version == 0) {
        if (why) *why = "the target has no base release";
        return false;
    }
    uint32_t cur_ver = base.version;
    for (const auto& p : patches) {
        if (p.base_version != cur_ver) {
            if (why) {
                *why = "patch p" + std::to_string(p.patch_id) + " applies to v" +
                       std::to_string(p.base_version) + " but the chain is at v" +
                       std::to_string(cur_ver);
            }
            return false;
        }
        if (p.target_version == p.base_version) {
            if (why) *why = "patch target_version must differ from base_version";
            return false;
        }
        cur_ver = p.target_version;
    }
    return true;
}

Hash32 base_image_digest(const ReleaseTarget& target) {
    if (target.base_digest != Hash32{}) return target.base_digest;
    const auto bytes = serialize_manifest(target.base);
    return bytes.empty() ? Hash32{} : blake3_hash(bytes.data(), bytes.size());
}

ImageLoad read_manifest_file_with_hash(const VfsConfig& cfg, const std::string& path,
                                        Manifest& out, Hash32& out_hash) {
    std::vector<uint8_t> buf;
    // The source is saved for key changes and lazy reloads. Keep APK and disk names distinct.
    const bool asset = cfg.reads.packaged_seed() && path.compare(0, 8, "asset://") == 0;
    const auto result = asset ? read_image(path.substr(8), kMaxManifestFileBytes, buf, &cfg.reads)
                              : read_image(path, kMaxManifestFileBytes, buf);
    if (result != ImageLoad::Loaded) return result;
    if (!deserialize_manifest(buf.data(), buf.size(), out)) return ImageLoad::Unreadable;
    out_hash = blake3_hash(buf.data(), buf.size());
    return ImageLoad::Loaded;
}

std::string seed_binding_path(const std::string& storage_dir) {
    return storage_dir + "/seed_binding.bin";
}

enum class BindingState {
    Missing,
    Match,
    Mismatch
};

BindingState read_seed_binding(const std::string& storage_dir, const Hash32& expected) {
    const std::string path = seed_binding_path(storage_dir);
    std::error_code ec;
    if (!fs::exists(fsutf8::path_from_utf8(path), ec) && !ec) return BindingState::Missing;
    if (ec) return BindingState::Mismatch;

    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary);
    if (!ifs) return BindingState::Mismatch;

    Hash32 recorded{};
    ifs.read(reinterpret_cast<char*>(recorded.data()), static_cast<std::streamsize>(recorded.size()));
    if (ifs.gcount() != static_cast<std::streamsize>(recorded.size())) return BindingState::Mismatch;
    char extra = 0;
    if (ifs.read(&extra, 1)) return BindingState::Mismatch;
    return recorded == expected ? BindingState::Match : BindingState::Mismatch;
}

std::string describe_key_ids(const Manifest& manifest) {
    std::string out;
    bool first = true;
    uint32_t prev = 0;
    for (const auto& sh : manifest.shards) {
        if (!first && sh.key_id == prev) continue;
        if (!first) out += ", ";
        first = false;
        prev  = sh.key_id;
        out += std::to_string(sh.key_id);
    }
    return out;
}

// Helper to iterate a file's chunks in FileTableSnapshot regardless of 0-chunk / 1-chunk / multi-chunk.
template <typename Fn>
void for_each_file_chunk(const FileTableSnapshot& snap, uint32_t file_idx, Fn&& fn) {
    const auto& rec = snap.files[file_idx];
    if (rec.is_empty_file()) return;
    if (rec.is_single_chunk()) {
        const uint32_t rlen = rec.raw_size_lo;
        fn(rec.chunk_or_span, rlen, rec.single_flags());
        return;
    }
    const uint32_t begin = snap.multi_spans[rec.chunk_or_span];
    const uint32_t end   = snap.multi_spans[rec.chunk_or_span + 1u];
    for (uint32_t i = begin; i < end; ++i) {
        const auto& c = snap.multi_chunks[i];
        fn(c.loc_or_missing, c.raw_len(), c.flags());
    }
}

// Helper to fetch the j-th chunk's `loc_or_missing` in FileTableSnapshot in O(1).
bool get_file_chunk_slot(const FileTableSnapshot& snap, uint32_t file_idx, uint32_t chunk_pos,
                         uint32_t& out_loc_or_missing) noexcept {
    const auto& rec = snap.files[file_idx];
    if (rec.is_empty_file()) return false;
    if (rec.is_single_chunk()) {
        if (chunk_pos != 0) return false;
        out_loc_or_missing = rec.chunk_or_span;
        return true;
    }
    const uint32_t begin = snap.multi_spans[rec.chunk_or_span];
    const uint32_t end   = snap.multi_spans[rec.chunk_or_span + 1u];
    if (chunk_pos >= end - begin) return false;
    out_loc_or_missing = snap.multi_chunks[begin + chunk_pos].loc_or_missing;
    return true;
}

struct MountedExtChunkSource {
    std::string os_path;
    uint64_t    raw_offset = 0;
    uint32_t    raw_len    = 0;
    Hash32      tag{};
};

using MountedExtChunkMap = std::unordered_map<Hash32, MountedExtChunkSource, Hash32Hash>;

MountedExtChunkMap collect_mounted_ext_chunks(const std::shared_ptr<FileTableSnapshot>& table) {
    MountedExtChunkMap out;
    if (!table || table->external_files.empty()) return out;
    for (const auto& kv : table->external_files) {
        const auto& meta = kv.second;
        extstore::PartMeta auth;
        if (!extstore::load_part_meta(meta.os_path + ".auth.bin", auth) ||
            auth.tags.size() != meta.chunks.size() || !auth.all_complete()) continue;
        for (size_t j = 0; j < meta.chunks.size(); ++j) {
            const auto& c = meta.chunks[j];
            out.emplace(c.chunk_id, MountedExtChunkSource{meta.os_path, c.raw_offset, c.raw_len,
                                                          auth.tags[j]});
        }
    }
    return out;
}

std::unordered_set<uint64_t> build_ready_size_set(const extstore::ExtDirSnapshot& snap) {
    std::unordered_set<uint64_t> sizes;
    sizes.reserve(snap.writable_ready.size() + snap.seed_ready.size());
    for (const auto& kv : snap.writable_ready) {
        sizes.insert(kv.second.file_size);
    }
    for (const auto& kv : snap.seed_ready) {
        sizes.insert(kv.second.file_size);
    }
    return sizes;
}

std::vector<ChunkRef> build_compact_file_chunks(const CompactEnvelopeData& env,
                                                const CompactEnvelopeData::RawFile& rf) {
    std::vector<ChunkRef> chunks;
    chunks.reserve(rf.chunk_count);
    if (env.download_plan == nullptr) return chunks;
    const auto& plan = *env.download_plan;
    uint64_t raw_off = 0;
    for (uint32_t j = 0; j < rf.chunk_count; ++j) {
        const auto& rc = env.chunks[rf.chunk_begin + j];
        const auto& dp = plan[rc.plan_pos];
        ChunkRef cref{};
        cref.chunk_id   = dp.chunk_id;
        cref.raw_offset = raw_off;
        cref.raw_len    = rc.raw_len;
        cref.comp_len   = dp.comp_len;
        cref.flags      = rc.flags;
        chunks.push_back(cref);
        raw_off += rc.raw_len;
    }
    return chunks;
}

bool decode_chunk(bool unencrypted, const Key32& content_key,
                  const uint8_t* stored, size_t stored_len, uint8_t flags,
                  uint32_t expected_raw_len, std::vector<uint8_t>& out_raw) {
    if (unencrypted) {
        return smart_decompress(stored, stored_len, flags, expected_raw_len, out_raw, kMaxChunkRawBytes);
    }
    std::vector<uint8_t> payload;
    if (!mle_decrypt_chunk(content_key, stored, stored_len, payload)) {
        return false;
    }
    return smart_decompress(payload.data(), payload.size(), flags, expected_raw_len,
                            out_raw, kMaxChunkRawBytes);
}

struct ExtFileTarget {
    uint32_t              key_id = 0;
    Key32                 content_key{};
    FileId                file_id = kInvalidFileId;
    std::string           virtual_path;
    uint64_t              raw_size = 0;
    extstore::FileFp16    fp16{};
    std::string           ext_name;
    std::vector<ChunkRef> chunks;

    ~ExtFileTarget() {
        secure_zero(content_key.data(), content_key.size());
    }
};

struct PromotedExtFile {
    FileId                file_id = kInvalidFileId;
    std::string           virtual_path;
    uint64_t              raw_size = 0;
    uint32_t              key_id   = 0;
    bool                  is_seed  = false;
    std::string           ext_name;
    std::string           os_path;
    std::vector<ChunkRef> chunks;
};

} // namespace

bool ReleaseTarget::is_contiguous() const {
    return patches_version_contiguous(base, patches, nullptr);
}

bool ReleaseTarget::resolve_merged(Manifest& out,
                                   std::string* why,
                                   std::vector<uint8_t>* out_bytes) const {
    out = Manifest{};
    if (out_bytes) out_bytes->clear();
    if (!patches_version_contiguous(base, patches, why)) {
        return false;
    }
    if (patches.empty()) {
        if (out_bytes) {
            std::vector<uint8_t> bytes = serialize_manifest(base);
            if (bytes.empty()) {
                if (why) *why = "base manifest could not be serialized canonically";
                return false;
            }
            *out_bytes = std::move(bytes);
        }
        out = base;
        return assign_file_ids(out);
    }
    Manifest cur{};
    std::vector<uint8_t> scratch_bytes;
    for (size_t i = 0; i < patches.size(); ++i) {
        Manifest next{};
        std::vector<uint8_t>* step_bytes = (i + 1 == patches.size()) ? out_bytes : nullptr;
        const Manifest& src = (i == 0) ? base : cur;
        Manifest* movable_src = (i == 0) ? nullptr : &cur;
        const Hash32* prev_hash = (i == 0) ? nullptr : &patches[i - 1].target_manifest_blake3;
        const std::vector<ShardKey16>* prev_keys =
            (i == 0) ? nullptr : &patches[i - 1].target_shard_keys;
        if (!detail::merge_patch_step(src, movable_src, prev_hash, prev_keys, patches[i], next,
                                      why, step_bytes, &scratch_bytes)) {
            return false;
        }
        cur = std::move(next);
    }
    out = std::move(cur);
    return true;
}

bool ReleaseTarget::validate(std::string* why) const {
    Manifest tmp{};
    return resolve_merged(tmp, why);
}

bool resolve_target_cached(const ReleaseTarget& target,
                           bool require_bytes,
                           std::shared_ptr<const ResolvedTargetCache>& cache_slot,
                           std::mutex& cache_mu,
                           std::shared_ptr<const ResolvedTargetCache>& out,
                           std::string* why,
                           int32_t* out_err_code) {
    out.reset();
    auto fail = [&](int32_t code, std::string msg) {
        if (out_err_code) *out_err_code = code;
        if (why) *why = std::move(msg);
        return false;
    };
    if (!target.is_contiguous()) {
        std::string cwhy;
        patches_version_contiguous(target.base, target.patches, &cwhy);
        return fail(CASVFS_ERR_INVALID_ARG, std::move(cwhy));
    }

    const uint32_t tip_ver = target.tip_version();
    const Hash32 digest = base_image_digest(target);
    if (digest == Hash32{}) return fail(CASVFS_ERR_CORRUPT, "invalid base manifest");
    auto matches_target = [&](const std::shared_ptr<const ResolvedTargetCache>& r) -> bool {
        if (!r) return false;
        if (r->base_version != target.base.version || r->tip_version != tip_ver ||
            r->shard_count != target.base.shards.size() ||
            r->patch_count != target.patches.size()) {
            return false;
        }
        if (r->base_digest != digest) return false;
        if (!target.patches.empty()) {
            if (!r->has_merged_bytes || r->merged_hash != target.patches.back().target_manifest_blake3) {
                return false;
            }
        }
        return true;
    };

    std::shared_ptr<const ResolvedTargetCache> base;
    {
        std::lock_guard<std::mutex> cg(cache_mu);
        if (matches_target(cache_slot)) {
            if (!require_bytes || cache_slot->has_merged_bytes) {
                out = cache_slot;
                if (out_err_code) *out_err_code = CASVFS_OK;
                return true;
            }
            base = cache_slot; // Upgrade a planned base to include its canonical bytes.
        }
    }

    auto built = std::make_shared<ResolvedTargetCache>();
    built->base_digest  = digest;
    built->base_version = target.base.version;
    built->tip_version  = tip_ver;
    built->shard_count  = target.base.shards.size();
    built->patch_count  = target.patches.size();

    if (target.patches.empty()) {
        if (require_bytes) {
            std::vector<uint8_t> bytes = serialize_manifest(target.base);
            if (bytes.empty()) {
                return fail(CASVFS_ERR_CORRUPT,
                            "base manifest could not be serialized canonically");
            }
            built->merged_hash      = blake3_hash(bytes.data(), bytes.size());
            built->merged_bytes     = std::move(bytes);
            built->has_merged_bytes = true;
        }
        if (base && base->base_digest == built->merged_hash) {
            built->merged_manifest = base->merged_manifest;
            built->remember_plan(base->decoded_plan());
        } else {
            auto copy = std::make_shared<Manifest>(target.base);
            if (!assign_file_ids(*copy)) return fail(CASVFS_ERR_CORRUPT, "inconsistent file ID layout");
            built->merged_manifest = std::move(copy);
        }
    } else {
        std::string mwhy;
        auto merged = std::make_shared<Manifest>();
        if (!target.resolve_merged(*merged, &mwhy, &built->merged_bytes)) {
            return fail(CASVFS_ERR_CORRUPT, std::move(mwhy));
        }
        if (built->merged_bytes.empty()) {
            return fail(CASVFS_ERR_INTERNAL,
                        "failed to serialize merged CMNF fmt 13 manifest");
        }
        built->merged_manifest  = std::move(merged);
        built->merged_hash      = target.patches.back().target_manifest_blake3;
        built->has_merged_bytes = true;
    }

    {
        std::lock_guard<std::mutex> cg(cache_mu);
        if (!matches_target(cache_slot) ||
            (built->has_merged_bytes && !cache_slot->has_merged_bytes)) {
            cache_slot = built;
            out        = std::move(built);
        } else {
            out = cache_slot;
        }
    }

    if (out_err_code) *out_err_code = CASVFS_OK;
    return true;
}

bool serialize_release_target_manifest(const ReleaseTarget& target,
                                       std::vector<uint8_t>& out_bytes,
                                       std::string* why,
                                       int32_t* out_err_code) {
    out_bytes.clear();
    auto fail = [&](int32_t code, std::string msg) {
        if (out_err_code) *out_err_code = code;
        if (why) *why = std::move(msg);
        return false;
    };
    if (!target.is_contiguous()) {
        std::string cwhy;
        patches_version_contiguous(target.base, target.patches, &cwhy);
        return fail(CASVFS_ERR_INVALID_ARG, std::move(cwhy));
    }
    Manifest merged{};
    std::vector<uint8_t> bytes;
    std::string mwhy;
    if (!target.resolve_merged(merged, &mwhy, &bytes)) {
        return fail(CASVFS_ERR_CORRUPT, std::move(mwhy));
    }
    if (bytes.empty()) {
        return fail(CASVFS_ERR_INTERNAL, "failed to serialize merged CMNF fmt 13 manifest");
    }
    out_bytes = std::move(bytes);
    if (out_err_code) *out_err_code = CASVFS_OK;
    return true;
}

CasVfs::CasVfs(const VfsConfig& cfg)
    : cfg_(cfg),
      store_(VolumeStoreConfig{cfg.storage_dir, cfg.max_volume_size, cfg.seed_dir, cfg.reads}),
      cache_(cfg.lru_cache_bytes),
      table_(std::make_shared<FileTableSnapshot>()) {
    // ext/ lookups require real OS paths. Packaged chunks are materialized into storage_dir.
    if (cfg_.reads.packaged_seed()) cfg_.seed_dir.clear();
}

CasVfs::~CasVfs() = default;

bool CasVfs::load_current_manifest_locked(Manifest& out) const {
    if (!has_current_release_ || current_manifest_source_path_.empty()) return false;
    Hash32 hash{};
    return read_manifest_file_with_hash(cfg_, current_manifest_source_path_, out, hash) == ImageLoad::Loaded &&
           hash == current_manifest_image_hash_;
}

bool CasVfs::init(std::string* why) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    init_failed_ = true;
    auto fail = [why](std::string reason) {
        if (why != nullptr) *why = std::move(reason);
        return false;
    };

    Manifest next_release{}, seed_release{};
    Hash32 next_hash{}, seed_hash{};
    const auto p = current_manifest_path(cfg_.storage_dir);
    const auto seed_p = (cfg_.reads.packaged_seed() ? "asset://" : "") +
                        current_manifest_path(store_.seed_dir());
    ImageLoad st = ImageLoad::Missing, seed_st = ImageLoad::Missing;
    auto load_images = [&] {
        st = read_manifest_file_with_hash(cfg_, p, next_release, next_hash);
        if (st != ImageLoad::Unreadable && !store_.seed_dir().empty())
            seed_st = read_manifest_file_with_hash(cfg_, seed_p, seed_release, seed_hash);
    };

    // Only speculate on reads. Keep seed selection, recovery errors and publication ordered.
    // A deferred launch also works when the platform cannot start another thread.
    std::future<void> images;
    if (cfg_.mount_mode == MountMode::Parallel)
        images = std::async(std::launch::async | std::launch::deferred, load_images);
    if (!store_.init()) {
        if (!store_.last_init_error().empty()) return fail(store_.last_init_error());
        return fail("cannot open the storage directory '" + cfg_.storage_dir +
                    "' for writing; check that it exists and is writable");
    }
    if (images.valid()) images.get();
    else load_images();
    if (st == ImageLoad::Unreadable) {
        return fail("'" + p +
                    "' is present but cannot be read as a manifest; it is damaged or was "
                    "written by an incompatible build");
    }
    bool has_next_release = st == ImageLoad::Loaded;
    std::string next_source_path = has_next_release ? p : std::string{};
    bool persistence_uncertain = false;
    if (!store_.seed_dir().empty()) {
        if (seed_st == ImageLoad::Unreadable) {
            return fail("'" + seed_p +
                        "' is present but cannot be read as a manifest; the seed directory is "
                        "damaged or was written by an incompatible build");
        }

        bool adopt_seed = false;
        if (seed_st == ImageLoad::Loaded) {
            if (!has_next_release) {
                adopt_seed = true;
            } else {
                switch (read_seed_binding(cfg_.storage_dir, store_.seed_fingerprint())) {
                    case BindingState::Mismatch:
                        adopt_seed = true;
                        break;
                    case BindingState::Match:
                        adopt_seed = seed_release.version > next_release.version;
                        break;
                    case BindingState::Missing:
                        adopt_seed = seed_release.version > next_release.version;
                        break;
                }
            }
        }
        if (adopt_seed) {
            next_release     = std::move(seed_release);
            next_hash        = seed_hash;
            next_source_path = seed_p;
            has_next_release = true;

            std::error_code rm_ec;
            bool removed = false;
            removed |= fs::remove(fsutf8::path_from_utf8(current_manifest_path(cfg_.storage_dir)),
                                  rm_ec);
            rm_ec.clear();
            removed |= fs::remove(fsutf8::path_from_utf8(seed_binding_path(cfg_.storage_dir)),
                                  rm_ec);
            std::error_code ex1;
            std::error_code ex2;
            const bool still_there =
                fs::exists(fsutf8::path_from_utf8(current_manifest_path(cfg_.storage_dir)), ex1) ||
                ex1 ||
                fs::exists(fsutf8::path_from_utf8(seed_binding_path(cfg_.storage_dir)), ex2) ||
                ex2;
            if ((removed && !VolumeStore::fsync_directory(cfg_.storage_dir)) || still_there) {
                persistence_uncertain = true;
            }
        }
    }

    seed_release = {};
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        ++view_epoch_;
        cache_.clear();
        current_version_              = has_next_release ? next_release.version : 0u;
        current_base_version_         = current_version_;
        current_manifest_image_hash_  = next_hash;
        current_manifest_source_path_ = std::move(next_source_path);
        has_current_release_          = has_next_release;
        applied_patches_.clear();
        if (has_current_release_) {
            rebuild_file_table_from_manifest_locked(next_release);
        } else {
            publish_compact_manifest_locked(CompactOpenedManifest{});
        }
    }
    init_failed_ = false;
    manifest_persistence_uncertain_ = persistence_uncertain;
    return true;
}

void CasVfs::add_key(uint32_t key_id, const Key32& key) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    ++view_epoch_;
    Key32 prev{};
    if (keyring_.get_key(key_id, prev) && prev != key) {
        ++key_epochs_[key_id];
        cache_.clear();
    }
    secure_zero(prev.data(), prev.size());
    keyring_.set_key(key_id, key);
    if (has_current_release_ && !rebuild_file_table_locked()) discard_file_table_locked();
}

void CasVfs::remove_key(uint32_t key_id) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    ++view_epoch_;
    ++key_epochs_[key_id];
    keyring_.remove_key(key_id);
    cache_.clear();
    if (has_current_release_ && !rebuild_file_table_locked()) discard_file_table_locked();
}

void CasVfs::clear_read_cache() {
    // Wait for in-flight decoders before clearing so they cannot repopulate stale data.
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    cache_.clear();
}

void CasVfs::trim_memory() {
    {
        std::lock_guard<std::mutex> session_lock(session_mu_);
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        cache_.clear();
        store_.release_read_mappings();
        if (!in_update_session() && table_ && !table_->files.empty()) store_.unload_index();
    }
    // Explicit memory pressure only. Never call the process allocator under VFS locks.
#if defined(__ANDROID__) && defined(M_PURGE)
    if (__builtin_available(android 28, *)) {
        // Keep the library loadable on API 21, where mallopt is not exported.
        auto purge = reinterpret_cast<int (*)(int, int)>(dlsym(RTLD_DEFAULT, "mallopt"));
        if (purge) purge(M_PURGE, 0);
    }
#elif defined(__GLIBC__)
    malloc_trim(0);
#endif
}

void CasVfs::discard_file_table_locked() {
    // Fail closed until the manifest can be reopened. GC must not sweep an unknown live set.
    table_.reset();
    file_index_.reset();
    current_envelope_content_hashes_.clear();
    has_current_content_hash_ = false;
    clear_rebind_hints();
}

std::vector<uint32_t> CasVfs::key_ids() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    auto ids = keyring_.list_key_ids();
    std::sort(ids.begin(), ids.end());
    return ids;
}

bool CasVfs::rebuild_file_table_locked(ScrubStats* scrub) const {
    if (!has_current_release_) {
        publish_compact_manifest_locked(CompactOpenedManifest{});
        return true;
    }
    Manifest base_manifest{};
    if (!load_current_manifest_locked(base_manifest)) {
        // Keep the previous table intact on a transient disk-read error rather than wiping it
        // (which would make a subsequent GC treat all live chunks as garbage).
        return false;
    }
    return rebuild_file_table_from_manifest_locked(base_manifest, scrub);
}

bool CasVfs::rebuild_file_table_from_manifest_locked(const Manifest& base_manifest,
                                                      ScrubStats* scrub) const {
    CompactOpenedManifest opened{};
    // Must outlive publish_compact_manifest_locked() because CompactEnvelopeData holds raw
    // pointers into active->pack_table and active->shards[i].download_plan.
    Manifest active_storage{};
    current_unreadable_keys_.clear();
    current_locked_keys_.clear();

    if (has_current_release_) {
        const Manifest* active = &base_manifest;
        if (!applied_patches_.empty()) {
            ReleaseTarget t{};
            t.base    = base_manifest;
            t.patches = applied_patches_;
            if (!t.resolve_merged(active_storage, nullptr)) return false;
            active = &active_storage;
        }
        opened.mapping_hash = file_mapping_hash(*active);
        if (!scrub && !active->shards.empty() && !active->shards.front().stores_paths()) {
            std::map<uint32_t, Hash32> hashes;
            auto snap = build_pathless_snapshot(*active, keyring_, &hashes, nullptr);
            if (snap) {
                for (const auto& sh : active->shards)
                    if (!keyring_.has_key(sh.key_id)) opened.locked_keys.insert(sh.key_id);
                publish_compact_manifest_locked(std::move(opened), std::move(snap), std::move(hashes));
                return true;
            }
            // Reload tolerates unreadable shards. Recover the readable subset below.
        }
        for (const auto& sh : active->shards) {
            Key32 k{};
            if (!keyring_.get_key(sh.key_id, k)) {
                opened.locked_keys.insert(sh.key_id);
                continue;
            }
            CompactEnvelopeData data;
            if (!open_shard_compact(sh, active->pack_table, k, data)) {
                opened.unreadable_keys.insert(sh.key_id);
                continue;
            }
            opened.shards.push_back(std::move(data));
        }
    }
    if (scrub && !scrub_external_locked(opened.shards, *scrub)) return false;
    publish_compact_manifest_locked(std::move(opened));
    return true;
}

void CasVfs::clear_rebind_hints() const {
    std::lock_guard<std::mutex> guard(rebind_hints_mu_);
    rebind_hints_.clear();
    rebind_hints_gen_ = 0;
}

std::shared_ptr<FileTableSnapshot> CasVfs::build_snapshot_from_shards(
    const std::vector<CompactEnvelopeData>& shards,
    std::map<uint32_t, Hash32>* out_env_hashes,
    std::string* out_dup_path) const {
    auto snap = std::make_shared<FileTableSnapshot>();
    snap->bound_commit_epoch = store_.commit_epoch();
    snap->bound_ext_epoch    = ext_commit_epoch_.load(std::memory_order_acquire);

    if (shards.empty()) return snap;

    // Collect all files across all unlocked shards and sort ascending by virtual_path.
    size_t total_files = 0;
    size_t est_total_plan = 0;
    for (const auto& env : shards) {
        total_files += env.files.size();
        if (env.download_plan) est_total_plan += env.download_plan->size();
    }
    std::vector<CompactFileRef> final_files;
    final_files.reserve(total_files);
    for (const auto& env : shards) {
        const uint32_t n = static_cast<uint32_t>(env.files.size());
        for (uint32_t i = 0; i < n; ++i) {
            final_files.push_back(CompactFileRef{&env, i});
        }
    }

    if (final_files.empty()) return snap;

    const bool named = shards.front().stores_paths;
    if (named) {
        std::sort(final_files.begin(), final_files.end(),
                  [](const CompactFileRef& a, const CompactFileRef& b) {
                      return a.env->file_path(a.env->files[a.file_idx]) <
                             b.env->file_path(b.env->files[b.file_idx]);
                  });

        // Enforce zero duplicate virtual_path across shards (and within any shard).
        for (size_t i = 1; i < final_files.size(); ++i) {
            const std::string_view prev =
                final_files[i - 1].env->file_path(final_files[i - 1].env->files[final_files[i - 1].file_idx]);
            const std::string_view cur =
                final_files[i].env->file_path(final_files[i].env->files[final_files[i].file_idx]);
            if (prev == cur) {
                if (out_dup_path) out_dup_path->assign(cur.data(), cur.size());
                return nullptr;
            }
        }
    }

    // Visible files may have gaps (locked shards) or be sorted globally by path.
    // Keep identity mapping allocation-free for fully unlocked, ordinal-ordered tables.
    snap->has_ids = shards.front().first_file_id != kInvalidFileId;
    if (snap->has_ids) {
        uint32_t max_id = 0;
        bool identity = true;
        for (uint32_t i = 0; i < final_files.size(); ++i) {
            const auto& ref = final_files[i];
            const auto id = ref.env->id(ref.file_idx);
            if (id == kInvalidFileId) return nullptr;
            max_id = std::max(max_id, id);
            if (id != i) identity = false;
        }
        if (!identity) {
            snap->id_to_index.assign(size_t(max_id) + 1, kInvalidFileId);
            snap->index_to_id.reserve(final_files.size());
            for (const auto& ref : final_files) {
                const auto id = ref.env->id(ref.file_idx);
                snap->id_to_index[id] = static_cast<uint32_t>(snap->index_to_id.size());
                snap->index_to_id.push_back(id);
            }
        }
    }

    // 1. Canonical content hashes (only when requested, skipped on pure chunk-location rebinds).
    if (out_env_hashes != nullptr) {
        bool single_key = true;
        const uint32_t first_kid = shards[0].key_id;
        for (size_t i = 1; i < shards.size(); ++i) {
            if (shards[i].key_id != first_kid) {
                single_key = false;
                break;
            }
        }
        if (single_key) {
            (*out_env_hashes)[first_kid] =
                compute_compact_envelope_content_hash(first_kid, final_files);
        } else {
            std::map<uint32_t, std::vector<CompactFileRef>> by_key;
            for (const auto& ref : final_files) {
                by_key[ref.env->key_id].push_back(ref);
            }
            for (const auto& kv : by_key) {
                if (kv.second.empty()) continue;
                (*out_env_hashes)[kv.first] =
                    compute_compact_envelope_content_hash(kv.first, kv.second);
            }
        }
    }

    // 2. Build the optional front-coded path table.
    if (named) {
        std::vector<std::string_view> path_views;
        path_views.reserve(final_files.size());
        for (const auto& ref : final_files) {
            path_views.push_back(ref.env->file_path(ref.env->files[ref.file_idx]));
        }
        snap->paths.build(path_views);
    }

    if (!bind_snapshot(*snap, est_total_plan, shards, final_files, nullptr, keyring_, nullptr, nullptr))
        return nullptr;
    return snap;
}

namespace {

// One ordered producer owns authentication and per-key digests. Only the caller
// touches the snapshot. Either side must wake its peer on cancellation or exception.
template<class Produce, class Consume>
bool pipeline_shards(size_t capacity, Produce produce, Consume consume) {
    std::mutex mu;
    std::condition_variable ready;
    std::deque<CompactEnvelopeData> queue;
    bool closed = false;
    auto close = [&] {
        std::lock_guard<std::mutex> lock(mu);
        closed = true;
        ready.notify_one();
    };
    auto push = [&](CompactEnvelopeData&& env) {
        std::unique_lock<std::mutex> lock(mu);
        ready.wait(lock, [&] { return closed || queue.size() < capacity; });
        if (closed) return false;
        queue.push_back(std::move(env));
        ready.notify_one();
        return true;
    };

    std::future<bool> worker;
    try {
        worker = std::async(std::launch::async, [&] {
            try {
                const bool ok = produce(push);
                close();
                return ok;
            } catch (...) {
                close();
                throw;
            }
        });
    } catch (const std::system_error&) {
        return produce(consume);
    }

    try {
        for (;;) {
            std::unique_lock<std::mutex> lock(mu);
            ready.wait(lock, [&] { return closed || !queue.empty(); });
            if (queue.empty()) break;
            auto env = std::move(queue.front());
            queue.pop_front();
            lock.unlock();
            ready.notify_one();
            if (!consume(std::move(env))) {
                close();
                return false;
            }
        }
    } catch (...) {
        close();
        throw;
    }
    return worker.get();
}

} // namespace

// Pathless manifests are already in file ID order. Counts and plans are authenticated
// when each shard is opened. Do not publish any records before all selected shards pass.
std::shared_ptr<FileTableSnapshot> CasVfs::build_pathless_snapshot(
    const Manifest& manifest, const Keyring& keys,
    std::map<uint32_t, Hash32>* hashes, std::string* why) const {
    auto snap = std::make_shared<FileTableSnapshot>();
    snap->bound_commit_epoch = store_.commit_epoch();
    snap->bound_ext_epoch = ext_commit_epoch_.load(std::memory_order_acquire);
    size_t plan_count = 0;
    size_t count = 0;
    bool identity = true;
    for (const auto& sh : manifest.shards) {
        if (!keys.has_key(sh.key_id)) continue;
        if (sh.first_file_id != count) identity = false;
        plan_count += sh.download_plan.size();
        count += sh.file_count;
    }
    snap->has_ids = count != 0;
    if (!identity) {
        const auto& last = manifest.shards.back();
        snap->id_to_index.assign(last.first_file_id + last.file_count, kInvalidFileId);
        snap->index_to_id.reserve(count);
    }
    snap->files.resize(count);
    if (!bind_snapshot(*snap, plan_count, {}, {}, &manifest, keys, hashes, why)) return nullptr;
    return snap;
}

bool CasVfs::bind_snapshot(FileTableSnapshot& table, size_t est_total_plan,
                           const std::vector<CompactEnvelopeData>& shards,
                           const std::vector<CompactFileRef>& final_files,
                           const Manifest* stream, const Keyring& keys,
                           std::map<uint32_t, Hash32>* hashes, std::string* why) const {
    auto* snap = &table;
    struct Binding {
        uint32_t slot;
        std::vector<uint16_t> tags;
    };
    std::unordered_map<uint32_t, uint32_t> key_id_to_slot;
    CompactTagStore::Builder tag_builder(snap->tags);
    auto register_shard = [&](const CompactEnvelopeData& env, Binding& binding) {
        auto kit = key_id_to_slot.find(env.key_id);
        uint32_t slot = 0;
        if (kit == key_id_to_slot.end()) {
            slot = static_cast<uint32_t>(snap->envelope_content_keys.size());
            snap->envelope_content_keys.push_back(env.content_key);
            snap->envelope_key_ids.push_back(env.key_id);
            key_id_to_slot.emplace(env.key_id, slot);
        } else {
            slot = kit->second;
        }
        binding.slot = slot;

        auto& remap = binding.tags;
        remap.reserve(env.tag_names.size());
        for (const auto& t : env.tag_names) {
            uint16_t id = 0;
            // Exhausting the 16-bit id space has to fail the mount. Wrapping here would give the
            // next tag the id of an earlier one, so every later lookup would answer with the
            // wrong file's tags - silently, because both ids are valid.
            if (!snap->tags.intern_tag(t, id)) return false;
            remap.push_back(id);
        }
        return true;
    };

    // 4. Bind chunks directly to VolumeStore locations (or missing_slots) and pack files.
    // Ensure the volume index is loaded before looking up chunk locations (callers unload it
    // after publishing the snapshot when no update session is active).
    (void)store_.ensure_index_loaded();
    if (!stream) snap->files.resize(final_files.size());

    size_t est_multi_files = 0;
    size_t est_multi_chunks = 0;
    for (const auto& ref : final_files) {
        const uint32_t cc = ref.env->files[ref.file_idx].chunk_count;
        if (cc > 1) {
            ++est_multi_files;
            est_multi_chunks += cc;
        }
    }
    snap->multi_spans.reserve(est_multi_files + 1u);
    snap->multi_chunks.reserve(est_multi_chunks);

    // Each distinct binding comes from a plan row. At most 2/3 of the slots can be
    // occupied, so linear probing always finds an empty slot. The plans stay immutable
    // throughout the build; only the encoded locations escape into the snapshot.
    const size_t bind_slots = est_total_plan + est_total_plan / 2 + 1;
    std::vector<const Hash32*> bind_keys(bind_slots);
    std::vector<uint32_t> bind_values(bind_slots);

    const extstore::ExtDirSnapshot ext_snap =
        extstore::scan_external_dirs(cfg_.storage_dir, cfg_.seed_dir);
    const std::unordered_set<uint64_t> ready_ext_sizes =
        ext_snap.has_any_ready() ? build_ready_size_set(ext_snap) : std::unordered_set<uint64_t>{};

    auto bind_chunk = [&](const DownloadPlanEntry& dp) -> uint32_t {
        size_t slot = Hash32Hash{}(dp.chunk_id) % bind_slots;
        while (bind_keys[slot]) {
            if (*bind_keys[slot] == dp.chunk_id) return bind_values[slot];
            if (++slot == bind_slots) slot = 0;
        }
        bool is_seed = false;
        IndexRecord rec{};
        uint32_t encoded = 0;
        if (store_.lookup_any(dp.chunk_id, is_seed, rec)) {
            const uint32_t loc_idx = static_cast<uint32_t>(snap->chunk_locs.size());
            snap->chunk_locs.push_back(CompactChunkLoc{});
            snap->set_loc(loc_idx, true, is_seed, rec.vol_id, rec.offset, dp.comp_len);
            encoded = loc_idx;
        } else {
            const uint32_t miss_idx = static_cast<uint32_t>(snap->missing_slots.size());
            snap->missing_slots.push_back(dp.comp_len);
            snap->has_missing_chunks = true;
            encoded = CompactChunkRef::kMissingBit | miss_idx;
        }
        bind_keys[slot]   = &dp.chunk_id;
        bind_values[slot] = encoded;
        return encoded;
    };

    std::vector<uint16_t> tag_scratch;
    auto add_file = [&](uint32_t fi, const CompactEnvelopeData& env, uint32_t index,
                        const Binding& binding) {
        const auto& rf = env.files[index];
        const auto& plan = *env.download_plan;

        CompactFileRecord out{};
        const uint64_t hi = rf.raw_size >> 32;
        uint8_t hi_field = 0;
        if (hi < CompactFileRecord::kRawSizeHiMask) {
            out.raw_size_lo = static_cast<uint32_t>(rf.raw_size & 0xFFFFFFFFull);
            hi_field        = static_cast<uint8_t>(hi);
        } else {
            out.raw_size_lo = 0;
            hi_field        = CompactFileRecord::kRawSizeHiMask;
            snap->raw_size_overflow[fi] = rf.raw_size;
        }

        const uint32_t kslot = binding.slot;
        uint8_t kslot_field = 0;
        if (kslot < CompactFileRecord::kKeySlotMask) {
            kslot_field = static_cast<uint8_t>(kslot);
        } else {
            kslot_field = CompactFileRecord::kKeySlotMask;
            snap->key_slot_overflow[fi] = kslot;
        }

        tag_scratch.clear();
        if (rf.tag_count > 0) {
            const auto& remap = binding.tags;
            tag_scratch.reserve(rf.tag_count);
            for (uint16_t j = 0; j < rf.tag_count; ++j) {
                tag_scratch.push_back(remap[env.tag_indices[rf.tag_begin + j]]);
            }
        }
        {
            uint16_t set_id = 0;
            if (!tag_builder.assign_file_tags(fi, tag_scratch, set_id)) return false;
            out.tag_set_id = set_id;
        }

        uint16_t meta = static_cast<uint16_t>(
            (static_cast<uint16_t>(kslot_field) << CompactFileRecord::kKeySlotShift) |
            static_cast<uint16_t>(hi_field));
        if (rf.chunk_count == 0) {
            out.chunk_or_span = CompactFileRecord::kEmptyChunks;
        } else if (rf.chunk_count == 1) {
            const auto& rc = env.chunks[rf.chunk_begin];
            const uint32_t bound = bind_chunk(plan[rc.plan_pos]);
            out.chunk_or_span = bound;
            meta |= CompactFileRecord::kSingleChunkBit;
            meta |= static_cast<uint16_t>(
                (static_cast<uint16_t>(rc.flags) & CompactFileRecord::kSingleFlagsMask)
                << CompactFileRecord::kSingleFlagsShift);
        } else {
            const uint32_t span_idx = static_cast<uint32_t>(snap->multi_spans.size());
            snap->multi_spans.push_back(static_cast<uint32_t>(snap->multi_chunks.size()));
            for (uint32_t j = 0; j < rf.chunk_count; ++j) {
                const auto& rc = env.chunks[rf.chunk_begin + j];
                const uint32_t bound = bind_chunk(plan[rc.plan_pos]);
                snap->multi_chunks.push_back(CompactChunkRef::make(bound, rc.raw_len, rc.flags));
            }
            out.chunk_or_span = span_idx;
        }
        out.meta = meta;
        snap->files[fi] = out;

        if (ext_snap.has_any_ready() &&
            ready_ext_sizes.find(rf.raw_size) != ready_ext_sizes.end()) {
            const extstore::FileFp16 fp16 = extstore::compute_file_fp16_compact(env, rf);
            const std::string ext_name =
                extstore::make_external_filename(env.key_id, fp16, env.file_path(rf));
            if (const auto* re = ext_snap.find_ready(ext_name, rf.raw_size)) {
                FileTableSnapshot::ExternalFileMeta emeta{};
                emeta.ext_name = ext_name;
                emeta.os_path  = re->os_path;
                emeta.is_seed  = re->is_seed;
                emeta.chunks   = build_compact_file_chunks(env, rf);
                snap->external_files.emplace(fi, std::move(emeta));
            }
        }
        return true;
    };

    if (stream) {
        uint32_t fi = 0;
        const auto& groups = stream->shards;
        auto consume = [&](CompactEnvelopeData&& env) {
            Binding binding{};
            if (!register_shard(env, binding)) return false;
            for (uint32_t j = 0; j < env.files.size(); ++j, ++fi) {
                if (!snap->id_to_index.empty()) {
                    snap->id_to_index[env.id(j)] = fi;
                    snap->index_to_id.push_back(env.id(j));
                }
                if (!add_file(fi, env, j, binding)) return false;
            }
            return true;
        };
        auto produce = [&](auto& emit) {
            for (size_t begin = 0; begin < groups.size();) {
                const uint32_t kid = groups[begin].key_id;
                size_t end = begin;
                uint64_t count = 0;
                while (end < groups.size() && groups[end].key_id == kid)
                    count += groups[end++].file_count;
                if (keys.has_key(kid)) {
                    CompactContentHasher digest(kid, count);
                    for (size_t i = begin; i < end; ++i) {
                        Key32 key{};
                        CompactEnvelopeData env;
                        const bool ok = keys.get_key(kid, key) &&
                            open_shard_compact(groups[i], stream->pack_table, key, env);
                        secure_zero(key.data(), key.size());
                        if (!ok) {
                            if (why) *why = "shard for key_id=" + std::to_string(kid) +
                                            " failed to authenticate";
                            return false;
                        }
                        if (hashes) {
                            for (uint32_t j = 0; j < env.files.size(); ++j) digest.append(env, j);
                        }
                        if (!emit(std::move(env))) return false;
                    }
                    if (hashes && count) (*hashes)[kid] = digest.hash.finalize();
                }
                begin = end;
            }
            return true;
        };

        // Budget the queued plaintext separately from the two in-flight shards.
        // Never queue an oversized shard or start a worker for just one unlocked shard.
        size_t capacity = 0;
        if (cfg_.mount_mode != MountMode::Serial && groups.size() > 1) {
            size_t unlocked = 0;
            size_t largest = 1;
            for (const auto& sh : groups) {
                if (!keys.has_key(sh.key_id)) continue;
                ++unlocked;
                largest = std::max<size_t>(largest, sh.plain_raw_len);
            }
            if (unlocked > 1) capacity = std::min<size_t>(8, (2u << 20) / largest);
        }
        if (capacity) {
            if (!pipeline_shards(capacity, produce, consume)) return false;
        } else if (!produce(consume)) {
            return false;
        }
    } else {
        std::vector<Binding> bindings(shards.size());
        for (size_t i = 0; i < shards.size(); ++i)
            if (!register_shard(shards[i], bindings[i])) return false;
        for (uint32_t fi = 0; fi < final_files.size(); ++fi) {
            const auto& ref = final_files[fi];
            if (!add_file(fi, *ref.env, ref.file_idx, bindings[ref.env - shards.data()])) return false;
        }
    }
    snap->multi_spans.push_back(static_cast<uint32_t>(snap->multi_chunks.size()));

    // No more lookups. Free the temporary hash table before compacting growing vectors.
    decltype(bind_keys){}.swap(bind_keys);
    decltype(bind_values){}.swap(bind_values);
    snap->files.shrink_to_fit();
    snap->multi_spans.shrink_to_fit();
    snap->multi_chunks.shrink_to_fit();
    snap->chunk_locs.shrink_to_fit();
    snap->missing_slots.shrink_to_fit();
    snap->envelope_content_keys.shrink_to_fit();
    snap->envelope_key_ids.shrink_to_fit();
    snap->tags.shrink_to_fit();

    // Keep bound_commit_epoch and bound_ext_epoch captured BEFORE scanning volumes/ext/ so any
    // concurrent commit or external promotion during snapshot construction stays observable.
    return true;
}

void CasVfs::publish_compact_manifest_locked(CompactOpenedManifest opened,
    std::shared_ptr<FileTableSnapshot> snap, std::map<uint32_t, Hash32> hashes) const {
    current_envelope_content_hashes_ = std::move(hashes);
    current_content_hash_     = Hash32{};
    has_current_content_hash_ = false;
    current_locked_keys_.clear();
    current_unreadable_keys_.clear();
    clear_rebind_hints();

    {
        std::lock_guard<std::mutex> guard(open_pins_mu_);
        auto expired = std::remove_if(open_pins_.begin(), open_pins_.end(),
            [](const std::weak_ptr<OpenEntryBox>& w) { return w.expired(); });
        open_pins_.erase(expired, open_pins_.end());
    }

    if (!has_current_release_) {
        auto empty_snap = std::make_shared<FileTableSnapshot>();
        empty_snap->table_generation   = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
        empty_snap->bound_commit_epoch = store_.commit_epoch();
        file_index_.reset();
        table_ = std::move(empty_snap);
        return;
    }

    current_locked_keys_     = std::move(opened.locked_keys);
    current_unreadable_keys_ = std::move(opened.unreadable_keys);

    std::string dup_path;
    if (!snap) snap = build_snapshot_from_shards(opened.shards, &current_envelope_content_hashes_,
                                                  &dup_path);
    if (!snap) {
        // Cross-shard duplicate virtual_path detected during reload: refuse to serve partial/ambiguous
        // files and mark every opened key_id unreadable so GC conservatively preserves their chunks.
        current_envelope_content_hashes_.clear();
        for (const auto& env : opened.shards) {
            current_unreadable_keys_.insert(env.key_id);
        }
        snap = std::make_shared<FileTableSnapshot>();
        snap->bound_commit_epoch = store_.commit_epoch();
    } else if (!current_envelope_content_hashes_.empty()) {
        current_content_hash_     = compute_view_content_hash(current_envelope_content_hashes_);
        has_current_content_hash_ = true;
    }
    snap->table_generation = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    snap->mapping_hash = opened.mapping_hash;
    const bool has_files = !snap->files.empty();
    if (!table_ || table_->mapping_hash != snap->mapping_hash) file_index_.reset();
    table_ = std::move(snap);

    if (has_files && active_update_sessions_.load(std::memory_order_acquire) == 0) {
        store_.unload_index();
    }
}

bool CasVfs::ensure_fresh_binding_for_missing() const {
    // Only one reader rebuilds a stale table. Waiters recheck it before doing any I/O.
    // Reads of already bound chunks never take this lock.
    std::lock_guard<std::mutex> rebind_lock(rebind_mu_);
    uint64_t expected_gen = 0;
    uint32_t snap_version = 0;
    uint32_t snap_base_version = 0;
    Hash32 snap_hash{};
    std::string snap_source;
    std::vector<PatchManifest> snap_patches;
    Keyring snap_keyring;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        if (!has_current_release_ || !table_) return false;
        if (!table_->has_missing_chunks ||
            (store_.commit_epoch() == table_->bound_commit_epoch &&
             ext_commit_epoch_.load(std::memory_order_acquire) == table_->bound_ext_epoch)) {
            return true; // Another thread refreshed the binding. Retry the lookup.
        }
        expected_gen      = table_->table_generation;
        snap_version      = current_version_;
        snap_base_version = current_base_version_;
        snap_hash         = current_manifest_image_hash_;
        snap_source       = current_manifest_source_path_;
        snap_patches      = applied_patches_;
        snap_keyring      = keyring_;
    }

    if (snap_source.empty()) return false;
    Manifest base_manifest{};
    Hash32 disk_hash{};
    if (read_manifest_file_with_hash(cfg_, snap_source, base_manifest, disk_hash) != ImageLoad::Loaded ||
        disk_hash != snap_hash) return false;

    Manifest active_storage{};
    const Manifest* active = &base_manifest;
    if (!snap_patches.empty()) {
        ReleaseTarget t{};
        t.base    = std::move(base_manifest);
        t.patches = std::move(snap_patches);
        if (!t.resolve_merged(active_storage, nullptr)) return false;
        active = &active_storage;
    }

    std::shared_ptr<FileTableSnapshot> new_snap;
    if (!active->shards.empty() && !active->shards.front().stores_paths())
        new_snap = build_pathless_snapshot(*active, snap_keyring, nullptr, nullptr);
    if (!new_snap) {
        std::vector<CompactEnvelopeData> shards;
        shards.reserve(active->shards.size());
        for (const auto& sh : active->shards) {
            Key32 k{};
            if (!snap_keyring.get_key(sh.key_id, k)) continue;
            CompactEnvelopeData data;
            if (!open_shard_compact(sh, active->pack_table, k, data)) continue;
            shards.push_back(std::move(data));
        }

        // Pure chunk-location rebind: manifest content did not change, so skip recomputing content hashes.
        new_snap = build_snapshot_from_shards(shards, nullptr, nullptr);
    }
    if (new_snap) new_snap->mapping_hash = file_mapping_hash(*active);
    if (!new_snap) return false;

    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        if (!has_current_release_ || !table_) return false;
        if (table_->table_generation != expected_gen ||
            current_version_ != snap_version ||
            current_base_version_ != snap_base_version ||
            current_manifest_image_hash_ != snap_hash) {
            return true; // Discard this snapshot and look up the path in the newer view.
        }
        new_snap->table_generation = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
        table_ = std::move(new_snap);
        clear_rebind_hints();
        if (active_update_sessions_.load(std::memory_order_acquire) == 0 && !table_->files.empty()) {
            store_.unload_index();
        }
    }
    return true;
}

bool CasVfs::begin_update_session() const {
    std::lock_guard<std::mutex> session_lock(session_mu_);
    if (active_update_sessions_.load(std::memory_order_acquire) == 0) {
        if (!store_.ensure_index_loaded()) return false;
    }
    active_update_sessions_.fetch_add(1, std::memory_order_acq_rel);
    return true;
}

bool CasVfs::end_update_session(bool rebind_if_stale) const {
    std::lock_guard<std::mutex> session_lock(session_mu_);
    if (active_update_sessions_.load(std::memory_order_acquire) == 0) {
        return false;
    }
    const uint32_t prev = active_update_sessions_.fetch_sub(1, std::memory_order_acq_rel);
    if (prev == 1) {
        if (rebind_if_stale) {
            sync_runtime_bindings(true);
        } else {
            clear_rebind_hints();
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (table_ && !table_->files.empty()) store_.unload_index();
        }
    }
    return true;
}

void CasVfs::sync_runtime_bindings(bool unload_after) const {
    ensure_fresh_binding_for_missing();
    if (unload_after && active_update_sessions_.load(std::memory_order_acquire) == 0) {
        clear_rebind_hints();
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        if (table_ && !table_->files.empty()) {
            store_.unload_index();
        }
    }
}

bool CasVfs::current_content_hash(Hash32& out) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    if (!has_current_content_hash_) return false;
    out = current_content_hash_;
    return true;
}

bool CasVfs::current_envelope_content_hash(uint32_t key_id, Hash32& out) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    const auto it = current_envelope_content_hashes_.find(key_id);
    if (it == current_envelope_content_hashes_.end()) return false;
    out = it->second;
    return true;
}

static FileId single_file_selector(const SyncFilter& filter) {
    return filter.file_ids.size() == 1 && filter.tags.empty() && filter.virtual_paths.empty() &&
           filter.locked_key_ids.empty() ? filter.file_ids.front() : kInvalidFileId;
}

static const EnvelopeShard* shard_for_id(const Manifest& m, FileId id) {
    auto it = std::upper_bound(m.shards.begin(), m.shards.end(), id,
        [](FileId value, const EnvelopeShard& sh) { return value < sh.first_file_id; });
    if (it == m.shards.begin()) return nullptr;
    --it;
    return id - it->first_file_id < it->file_count ? &*it : nullptr;
}

static bool valid_file_selectors(const Manifest& m, const SyncFilter& filter, std::string* why) {
    if (!filter.virtual_paths.empty() && !m.shards.empty() && !m.shards.front().stores_paths()) {
        if (why) *why = "pathless target requires FileId or tag selectors";
        return false;
    }
    if (filter.file_ids.empty()) return true;
    const auto* last = m.shards.empty() ? nullptr : &m.shards.back();
    for (FileId id : filter.file_ids) {
        if (!last || last->first_file_id == kInvalidFileId ||
            id >= last->first_file_id + last->file_count) {
            if (why) *why = "FileId outside the target's mapping";
            return false;
        }
    }
    return true;
}

CasVfs::CompiledFilter::CompiledFilter(const SyncFilter& filter) {
    if (!filter.has_selector()) {
        all = true;
        return;
    }
    tags.insert(filter.tags.begin(), filter.tags.end());
    exclude.insert(filter.exclude_tags.begin(), filter.exclude_tags.end());
    paths.insert(filter.virtual_paths.begin(), filter.virtual_paths.end());
    ids.insert(filter.file_ids.begin(), filter.file_ids.end());
    ids.erase(kInvalidFileId);
    exclude_only = tags.empty() && paths.empty() && filter.file_ids.empty() && !exclude.empty();
}

bool CasVfs::CompiledFilter::matches(const FileEntry& entry) const {
    if (all) return true;
    if (ids.count(entry.file_id)) return true;
    if (!entry.virtual_path.empty() && paths.find(entry.virtual_path) != paths.end()) return true;

    const auto tag_present = [&](const std::unordered_set<std::string>& set) {
        if (entry.tags.empty()) return set.find(kDefaultTag) != set.end();
        for (const auto& tag : entry.tags) {
            if (set.find(tag) != set.end()) return true;
        }
        return false;
    };

    if (!exclude.empty() && tag_present(exclude)) return false;
    if (!tags.empty()) return tag_present(tags);
    return exclude_only;
}

CasVfs::CompiledFilter::EnvelopeMask CasVfs::CompiledFilter::compile_for_envelope(
    const std::vector<std::string>& env_tag_names) const {
    EnvelopeMask m{};
    m.all          = all;
    m.exclude_only = exclude_only;
    m.has_paths    = !paths.empty();
    m.has_tags     = !tags.empty();
    if (all) return m;

    m.default_inc = tags.find(kDefaultTag) != tags.end();
    m.default_exc = exclude.find(kDefaultTag) != exclude.end();
    m.tag_inc.assign(env_tag_names.size(), 0u);
    m.tag_exc.assign(env_tag_names.size(), 0u);
    for (size_t tid = 0; tid < env_tag_names.size(); ++tid) {
        if (tags.find(env_tag_names[tid]) != tags.end()) m.tag_inc[tid] = 1u;
        if (exclude.find(env_tag_names[tid]) != exclude.end()) m.tag_exc[tid] = 1u;
    }
    return m;
}

bool CasVfs::CompiledFilter::matches_compact(const EnvelopeMask& mask,
                                             const std::string& virtual_path,
                                             const CompactEnvelopeData& env,
                                             uint32_t file_idx) const {
    if (mask.all) return true;
    if (!ids.empty() && ids.count(env.id(file_idx))) return true;
    if (env.stores_paths && mask.has_paths && paths.find(virtual_path) != paths.end()) return true;

    const auto& rf = env.files[file_idx];
    bool excluded = false;
    bool included = false;
    if (rf.tag_count == 0) {
        excluded = mask.default_exc;
        included = mask.default_inc;
    } else {
        for (uint16_t j = 0; j < rf.tag_count; ++j) {
            const uint16_t tid = env.tag_indices[rf.tag_begin + j];
            if (mask.tag_exc[tid]) {
                excluded = true;
                break;
            }
            if (mask.tag_inc[tid]) included = true;
        }
    }
    if (excluded) return false;
    if (mask.has_tags) return included;
    return mask.exclude_only;
}

static Hash32 target_keyring_digest(const ReleaseTarget& target, const Keyring& keyring) {
    std::set<uint32_t> target_key_ids;
    for (const auto& sh : target.base.shards) target_key_ids.insert(sh.key_id);
    for (const auto& p : target.patches) {
        for (const auto& sh : p.new_shards) target_key_ids.insert(sh.key_id);
    }
    Blake3Hasher h;
    for (uint32_t kid : target_key_ids) {
        const uint8_t le[4] = {
            static_cast<uint8_t>(kid & 0xFFu),
            static_cast<uint8_t>((kid >> 8) & 0xFFu),
            static_cast<uint8_t>((kid >> 16) & 0xFFu),
            static_cast<uint8_t>((kid >> 24) & 0xFFu),
        };
        h.update(le, sizeof(le));
        Key32 k{};
        if (keyring.get_key(kid, k)) {
            const uint8_t one = 1;
            h.update(&one, 1);
            h.update(k.data(), k.size());
            secure_zero(k.data(), k.size());
        } else {
            const uint8_t zero = 0;
            h.update(&zero, 1);
        }
    }
    return h.finalize();
}

const std::vector<CompactEnvelopeData>* CasVfs::activation_shards_locked(
    const ReleaseTarget& target, const Manifest& merged, const TargetPlanCache* plan,
    CompactOpenedManifest& opened, std::string* why) const {
    // Plan rows borrow pointers into this exact manifest. Check the active keys
    // under state_mu_ even when the target was planned on a different engine.
    if (plan && &plan->merged_manifest() == &merged &&
        plan->keyring_digest == target_keyring_digest(target, keyring_)) {
        for (const auto& sh : merged.shards) {
            if (!keyring_.has_key(sh.key_id)) opened.locked_keys.insert(sh.key_id);
        }
        if (!plan->envelopes.empty() || merged.shards.empty()) return &plan->envelopes;
    } else if (!merged.shards.empty() && !merged.shards.front().stores_paths()) {
        bool unlocked = false;
        for (const auto& sh : merged.shards) {
            if (keyring_.has_key(sh.key_id)) unlocked = true;
            else opened.locked_keys.insert(sh.key_id);
        }
        if (unlocked) {
            opened.stream = &merged;
            return &opened.shards;
        }
    } else {
        for (const auto& sh : merged.shards) {
            Key32 key{};
            if (!keyring_.get_key(sh.key_id, key)) {
                opened.locked_keys.insert(sh.key_id);
                continue;
            }
            CompactEnvelopeData data;
            const bool ok = open_shard_compact(sh, merged.pack_table, key, data);
            secure_zero(key.data(), key.size());
            if (!ok) {
                if (why) *why = "shard for key_id=" + std::to_string(sh.key_id) +
                                " failed to authenticate";
                return nullptr;
            }
            opened.shards.push_back(std::move(data));
        }
        if (!opened.shards.empty() || merged.shards.empty()) return &opened.shards;
    }
    if (why) *why = "no usable envelope key: none of the target's key ids (" +
                    describe_key_ids(merged) + ") is in the keyring";
    return nullptr;
}

bool CasVfs::activate_target(const ReleaseTarget& target, std::string* why) {
    Manifest merged{};
    if (!target.resolve_merged(merged, why)) return false;
    return activate_target_with_resolved(target, merged, why);
}

bool CasVfs::activate_target_cached(const ReleaseTarget& target,
                                    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
                                    std::mutex& cache_mu,
                                    std::string* why) {
    std::shared_ptr<const ResolvedTargetCache> resolved;
    if (!resolve_target_cached(target, false, resolved_slot, cache_mu, resolved, why)) {
        return false;
    }
    const auto plan = resolved->decoded_plan();
    return activate_target_with_resolved(target, *resolved->merged_manifest, why, plan.get());
}

bool CasVfs::activate_target_with_resolved(const ReleaseTarget& target,
                                           const Manifest& merged,
                                           std::string* why,
                                           const TargetPlanCache* plan) {
    std::lock_guard<std::mutex> update_lock(update_mu_);

    const auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };

    std::unique_lock<std::shared_mutex> lock(state_mu_);

    CompactOpenedManifest opened{};

    // The merge composes shards from the base manifest and from every patch in the chain, and the
    // per-manifest bounds each of those passed do not bound the sum. This is the last point before
    // the shards are inflated, so it is where the composite budget has to be applied.
    if (!manifest_plain_total_within_budget(merged.shards)) {
        return fail("the merged target declares more than " +
                    std::to_string(kMaxManifestPlainTotalBytes / (1024ull * 1024ull)) +
                    " MiB of plaintext across its shards");
    }

    const auto* shards = activation_shards_locked(target, merged, plan, opened, why);
    if (!shards) return false;

    // Build and validate snapshot (including cross-shard duplicate virtual_path check) BEFORE
    // touching disk or mutating mounted state.
    std::map<uint32_t, Hash32> env_hashes;
    std::string dup_path;
    auto snap = opened.stream
        ? build_pathless_snapshot(*opened.stream, keyring_, &env_hashes, why)
        : build_snapshot_from_shards(*shards, &env_hashes, &dup_path);
    if (snap) snap->mapping_hash = file_mapping_hash(merged);
    if (!snap) {
        if (opened.stream) return false;
        return fail("manifest contains duplicate virtual_path across shards: " + dup_path);
    }

    const std::vector<uint8_t> target_base_bytes = serialize_manifest(target.base);
    if (target_base_bytes.empty()) {
        return fail("target base manifest could not be serialized");
    }
    const Hash32 target_base_hash = blake3_hash(target_base_bytes.data(), target_base_bytes.size());

    const bool same_base =
        has_current_release_ && current_base_version_ == target.base.version &&
        current_manifest_image_hash_ == target_base_hash;
    if (!same_base) {
        if (store_.has_seed()) {
            const Hash32& fp = store_.seed_fingerprint();
            if (read_seed_binding(cfg_.storage_dir, fp) != BindingState::Match) {
                if (!VolumeStore::atomic_write_file(seed_binding_path(cfg_.storage_dir), fp.data(),
                                                    fp.size())) {
                    manifest_persistence_uncertain_ = true;
                    return fail("seed_binding.bin could not be written");
                }
            }
        }
        const std::string dst = current_manifest_path(cfg_.storage_dir);
        if (!VolumeStore::atomic_write_file(dst, target_base_bytes.data(), target_base_bytes.size())) {
            manifest_persistence_uncertain_ = true;
            return fail("current_manifest.bin could not be written");
        }
        current_base_version_         = target.base.version;
        current_manifest_image_hash_  = target_base_hash;
        current_manifest_source_path_ = dst;
        has_current_release_          = true;
    }

    current_version_ = merged.version;
    ++view_epoch_;
    applied_patches_ = target.patches;

    current_envelope_content_hashes_ = std::move(env_hashes);
    if (!current_envelope_content_hashes_.empty()) {
        current_content_hash_     = compute_view_content_hash(current_envelope_content_hashes_);
        has_current_content_hash_ = true;
    } else {
        current_content_hash_     = Hash32{};
        has_current_content_hash_ = false;
    }
    current_locked_keys_     = std::move(opened.locked_keys);
    current_unreadable_keys_.clear();
    clear_rebind_hints();
    {
        std::lock_guard<std::mutex> guard(open_pins_mu_);
        auto expired = std::remove_if(open_pins_.begin(), open_pins_.end(),
            [](const std::weak_ptr<OpenEntryBox>& w) { return w.expired(); });
        open_pins_.erase(expired, open_pins_.end());
    }
    snap->table_generation = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    const bool has_files = !snap->files.empty();
    if (!table_ || table_->mapping_hash != snap->mapping_hash) file_index_.reset();
    table_ = std::move(snap);
    if (has_files && active_update_sessions_.load(std::memory_order_acquire) == 0) {
        store_.unload_index();
    }
    return true;
}

bool CasVfs::serialize_target_manifest(const ReleaseTarget& target,
                                       std::vector<uint8_t>& out_bytes,
                                       std::string* why,
                                       int32_t* out_err_code) const {
    return serialize_release_target_manifest(target, out_bytes, why, out_err_code);
}

bool CasVfs::activate_target_persist(const ReleaseTarget& target,
                                     std::string* why,
                                     int32_t* out_err_code) {
    auto fail = [&](int32_t code, std::string msg) {
        if (out_err_code) *out_err_code = code;
        if (why) *why = std::move(msg);
        return false;
    };

    if (!target.is_contiguous()) {
        std::string cwhy;
        patches_version_contiguous(target.base, target.patches, &cwhy);
        return fail(CASVFS_ERR_INVALID_ARG, std::move(cwhy));
    }

    Manifest merged{};
    std::vector<uint8_t> merged_bytes;
    std::string merge_why;
    if (!target.resolve_merged(merged, &merge_why, &merged_bytes)) {
        return fail(CASVFS_ERR_CORRUPT, std::move(merge_why));
    }
    if (merged_bytes.empty()) {
        return fail(CASVFS_ERR_INTERNAL, "merged CMNF fmt 13 manifest could not be serialized");
    }
    const Hash32 merged_hash = target.patches.empty()
        ? blake3_hash(merged_bytes.data(), merged_bytes.size())
        : target.patches.back().target_manifest_blake3;
    return activate_target_persist_with_resolved(target, merged, merged_bytes, merged_hash, why,
                                                 out_err_code);
}

bool CasVfs::activate_target_persist_cached(
    const ReleaseTarget& target,
    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
    std::mutex& cache_mu,
    std::string* why,
    int32_t* out_err_code) {
    std::shared_ptr<const ResolvedTargetCache> resolved;
    if (!resolve_target_cached(target, true, resolved_slot, cache_mu, resolved, why,
                               out_err_code)) {
        return false;
    }
    const auto plan = resolved->decoded_plan();
    return activate_target_persist_with_resolved(
        target, *resolved->merged_manifest, resolved->merged_bytes, resolved->merged_hash, why,
        out_err_code, plan.get());
}

bool CasVfs::activate_target_persist_with_resolved(const ReleaseTarget& target,
                                                   const Manifest& merged,
                                                   const std::vector<uint8_t>& merged_bytes,
                                                   const Hash32& merged_hash,
                                                   std::string* why,
                                                   int32_t* out_err_code,
                                                   const TargetPlanCache* plan) {
    std::lock_guard<std::mutex> update_lock(update_mu_);

    auto fail = [&](int32_t code, std::string msg) {
        if (out_err_code) *out_err_code = code;
        if (why) *why = std::move(msg);
        return false;
    };

    std::unique_lock<std::shared_mutex> lock(state_mu_);

    CompactOpenedManifest opened{};
    const auto* shards = activation_shards_locked(target, merged, plan, opened, why);
    if (!shards) {
        if (out_err_code) *out_err_code = CASVFS_ERR_CRYPTO;
        return false;
    }

    std::map<uint32_t, Hash32> env_hashes;
    std::string dup_path;
    auto snap = opened.stream
        ? build_pathless_snapshot(*opened.stream, keyring_, &env_hashes, why)
        : build_snapshot_from_shards(*shards, &env_hashes, &dup_path);
    if (snap) snap->mapping_hash = file_mapping_hash(merged);
    if (!snap) {
        if (opened.stream) {
            if (out_err_code) *out_err_code = CASVFS_ERR_CRYPTO;
            return false;
        }
        return fail(CASVFS_ERR_CORRUPT,
                    "manifest contains duplicate virtual_path across shards: " + dup_path);
    }

    if (merged_bytes.empty()) {
        return fail(CASVFS_ERR_INTERNAL, "merged CMNF fmt 13 manifest could not be serialized");
    }

    const bool same_base =
        has_current_release_ && current_base_version_ == merged.version &&
        current_manifest_image_hash_ == merged_hash;
    if (!same_base) {
        if (store_.has_seed()) {
            const Hash32& fp = store_.seed_fingerprint();
            if (read_seed_binding(cfg_.storage_dir, fp) != BindingState::Match) {
                if (!VolumeStore::atomic_write_file(seed_binding_path(cfg_.storage_dir), fp.data(),
                                                    fp.size())) {
                    manifest_persistence_uncertain_ = true;
                    return fail(CASVFS_ERR_IO, "seed_binding.bin could not be written");
                }
            }
        }
        const std::string dst = current_manifest_path(cfg_.storage_dir);
        if (!VolumeStore::atomic_write_file(dst, merged_bytes.data(), merged_bytes.size())) {
            manifest_persistence_uncertain_ = true;
            return fail(CASVFS_ERR_IO, "current_manifest.bin could not be written");
        }
        current_base_version_         = merged.version;
        current_manifest_image_hash_  = merged_hash;
        current_manifest_source_path_ = dst;
        has_current_release_          = true;
    }

    current_version_ = merged.version;
    ++view_epoch_;
    applied_patches_.clear();

    current_envelope_content_hashes_ = std::move(env_hashes);
    if (!current_envelope_content_hashes_.empty()) {
        current_content_hash_     = compute_view_content_hash(current_envelope_content_hashes_);
        has_current_content_hash_ = true;
    } else {
        current_content_hash_     = Hash32{};
        has_current_content_hash_ = false;
    }
    current_locked_keys_     = std::move(opened.locked_keys);
    current_unreadable_keys_.clear();
    clear_rebind_hints();
    {
        std::lock_guard<std::mutex> guard(open_pins_mu_);
        auto expired = std::remove_if(open_pins_.begin(), open_pins_.end(),
            [](const std::weak_ptr<OpenEntryBox>& w) { return w.expired(); });
        open_pins_.erase(expired, open_pins_.end());
    }
    snap->table_generation = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    const bool has_files = !snap->files.empty();
    if (!table_ || table_->mapping_hash != snap->mapping_hash) file_index_.reset();
    table_ = std::move(snap);
    if (has_files && active_update_sessions_.load(std::memory_order_acquire) == 0) {
        store_.unload_index();
    }
    if (out_err_code) *out_err_code = CASVFS_OK;
    return true;
}

bool CasVfs::activate_manifest(const Manifest& manifest, std::string* why) {
    ReleaseTarget target{};
    target.base = manifest;
    return activate_target(target, why);
}

bool CasVfs::save_release_file(const std::string& path, const Manifest& manifest) {
    const auto bytes = serialize_manifest(manifest);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

// ============================================================================
// Release target: base plus a chain of patches
// ============================================================================

bool CasVfs::merge_target(const ReleaseTarget& target, std::vector<TargetEntry>& out,
                          std::string* why) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return merge_target_locked(target, out, why);
}

bool CasVfs::merge_target_locked(const ReleaseTarget& target, std::vector<TargetEntry>& out,
                                 std::string* why) const {
    out.clear();
    const auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };

    Manifest merged_manifest{};
    if (!target.resolve_merged(merged_manifest, why)) return false;

    std::map<std::string, TargetEntry> merged;
    for (const auto& sh : merged_manifest.shards) {
        Key32 key{};
        if (!keyring_.get_key(sh.key_id, key)) continue;
        std::vector<FileEntry> entries;
        if (!open_shard(sh, key, entries)) {
            return fail("shard for key_id=" + std::to_string(sh.key_id) +
                        " failed to authenticate");
        }
        for (auto& fe : entries) {
            if (!sh.stores_paths()) {
                out.push_back(TargetEntry{sh.key_id, std::move(fe)});
                continue;
            }
            const std::string path = fe.virtual_path;
            auto ins = merged.emplace(path, TargetEntry{sh.key_id, std::move(fe)});
            if (!ins.second) {
                return fail("manifest contains duplicate virtual_path across shards: " + path);
            }
        }
    }

    out.reserve(merged.size());
    for (auto& kv : merged) out.push_back(std::move(kv.second));
    return true;
}

void CasVfs::set_default_external_rule(const ExternalRule& rule) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    cfg_.default_external_rule = rule;
}

ExternalRule CasVfs::default_external_rule() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return cfg_.default_external_rule;
}

ExternalRule CasVfs::effective_external_rule_locked(const ExternalRule& rule) const {
    return rule.empty() ? cfg_.default_external_rule : rule;
}

bool CasVfs::matches_mounted_locked(const ReleaseTarget& target, const Hash32& digest) const {
    return has_current_release_ && table_ && digest == current_manifest_image_hash_ &&
           target.base.version == current_base_version_ && target.tip_version() == current_version_ &&
           target.patches.size() == applied_patches_.size() &&
           (target.patches.empty() || target.patches.back().target_manifest_blake3 ==
                                      applied_patches_.back().target_manifest_blake3);
}

std::shared_ptr<TargetPlanCache> CasVfs::get_or_build_plan_cache_locked(
    const ReleaseTarget& target,
    std::shared_ptr<TargetPlanCache>& cache_slot,
    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
    std::mutex& cache_mu,
    std::string* why, FileId only) const {
    auto fail = [&](std::string msg) -> std::shared_ptr<TargetPlanCache> {
        if (why) *why = std::move(msg);
        return nullptr;
    };
    if (!patches_version_contiguous(target.base, target.patches, why)) return nullptr;

    const Hash32 keyring_digest = target_keyring_digest(target, keyring_);
    const uint32_t tip_ver = target.tip_version();
    const Hash32 digest = base_image_digest(target);
    {
        std::lock_guard<std::mutex> cg(cache_mu);
        if (cache_slot &&
            cache_slot->resolved->base_digest == digest &&
            (target.patches.empty() ||
             cache_slot->resolved->merged_hash == target.patches.back().target_manifest_blake3) &&
            cache_slot->base_version == target.base.version &&
            cache_slot->tip_version == tip_ver &&
            cache_slot->shard_count == target.base.shards.size() &&
            cache_slot->patch_count == target.patches.size() &&
            cache_slot->keyring_digest == keyring_digest &&
            (cache_slot->first_id == kInvalidFileId ||
             (only != kInvalidFileId && only >= cache_slot->first_id &&
              only - cache_slot->first_id < cache_slot->id_count))) {
            return cache_slot;
        }
    }

    std::shared_ptr<const ResolvedTargetCache> resolved;
    if (!resolve_target_cached(target, false, resolved_slot, cache_mu, resolved, why)) {
        return nullptr;
    }

    auto built = std::make_shared<TargetPlanCache>();
    built->base_version   = target.base.version;
    built->tip_version    = tip_ver;
    built->shard_count    = target.base.shards.size();
    built->patch_count    = target.patches.size();
    built->keyring_digest = keyring_digest;
    built->resolved       = std::move(resolved);

    const Manifest& merged_m = built->merged_manifest();
    auto begin = merged_m.shards.begin();
    auto end = merged_m.shards.end();
    if (only != kInvalidFileId) {
        const auto* sh = shard_for_id(merged_m, only);
        if (!sh) return fail("FileId outside the target's mapping");
        built->first_id = sh->first_file_id;
        built->id_count = sh->file_count;
        begin += sh - merged_m.shards.data();
        end = begin + 1;
    }
    built->envelopes.reserve(end - begin);
    for (auto it = begin; it != end; ++it) {
        const auto& sh = *it;
        Key32 k{};
        if (!keyring_.get_key(sh.key_id, k)) continue;
        CompactEnvelopeData data;
        const bool ok = open_shard_compact(sh, merged_m.pack_table, k, data);
        secure_zero(k.data(), k.size());
        if (!ok) {
            return fail("shard for key_id=" + std::to_string(sh.key_id) +
                        " failed to authenticate");
        }
        built->envelopes.push_back(std::move(data));
    }

    size_t total_files = 0;
    for (const auto& env : built->envelopes) total_files += env.files.size();
    built->sorted_files.reserve(total_files);
    for (uint32_t ei = 0; ei < static_cast<uint32_t>(built->envelopes.size()); ++ei) {
        const uint32_t n = static_cast<uint32_t>(built->envelopes[ei].files.size());
        for (uint32_t fi = 0; fi < n; ++fi) {
            built->sorted_files.push_back(TargetPlanCache::MergedEntry{ei, fi});
        }
    }

    if (!built->envelopes.empty() && built->envelopes.front().stores_paths) {
        std::sort(built->sorted_files.begin(), built->sorted_files.end(),
                  [&](const TargetPlanCache::MergedEntry& a, const TargetPlanCache::MergedEntry& b) {
                      return built->entry_path(a) < built->entry_path(b);
                  });

        for (size_t i = 1; i < built->sorted_files.size(); ++i) {
            if (built->entry_path(built->sorted_files[i - 1]) ==
                built->entry_path(built->sorted_files[i])) {
                const std::string_view dup = built->entry_path(built->sorted_files[i]);
                return fail("manifest contains duplicate virtual_path across shards: " +
                            std::string(dup.data(), dup.size()));
            }
        }
    }

    {
        std::lock_guard<std::mutex> cg(cache_mu);
        cache_slot = built;
        if (only == kInvalidFileId) built->resolved->remember_plan(built);
    }
    return built;
}

std::vector<CasVfs::LocatedMissingChunk> CasVfs::compute_missing_located_chunks(
    const ReleaseTarget& target,
    Manifest& merged,
    const SyncFilter& filter,
    const ExternalRule& external_rule,
    std::string* why) const {
    std::vector<LocatedMissingChunk> missing;
    if (!in_update_session()) {
        if (why) *why = "update session is not active";
        return missing;
    }

    if (!target.resolve_merged(merged, why) || !valid_file_selectors(merged, filter, why)) return missing;

    // Missing chunk IDs already scheduled for download. Important: chunks skipped for an external
    // file (via .part.meta or old ext/ reuse) are NOT inserted here, so a normal/locked file that
    // shares the same chunk still schedules it for vol_XXXX.dat.
    std::unordered_set<Hash32, Hash32Hash> missing_seen;
    const bool has_selector = filter.has_selector();
    const CompiledFilter compiled(filter);
    std::unordered_set<uint32_t> locked_wanted(filter.locked_key_ids.begin(),
                                               filter.locked_key_ids.end());

    std::shared_lock<std::shared_mutex> lock(state_mu_);
    const ExternalRule eff_rule = effective_external_rule_locked(external_rule);
    const extstore::ExtDirSnapshot ext_snap =
        extstore::scan_external_dirs(cfg_.storage_dir, cfg_.seed_dir);
    const std::unordered_set<uint64_t> ready_ext_sizes =
        ext_snap.has_any_ready() ? build_ready_size_set(ext_snap) : std::unordered_set<uint64_t>{};
    const MountedExtChunkMap mounted_ext_chunks =
        eff_rule.empty() ? MountedExtChunkMap{} : collect_mounted_ext_chunks(table_);

    const bool can_record_hints = table_ && table_->has_missing_chunks &&
                                  matches_mounted_locked(target, base_image_digest(target));
    const uint64_t hint_gen = can_record_hints ? table_->table_generation : 0u;
    std::vector<std::pair<Hash32, uint32_t>> new_hints;

    std::unordered_set<std::string> seen_paths;
    auto begin = merged.shards.begin();
    auto end = merged.shards.end();
    const auto only = single_file_selector(filter);
    if (only != kInvalidFileId) {
        const auto* sh = shard_for_id(merged, only);
        if (!sh) return missing;
        begin += sh - merged.shards.data();
        end = begin + 1;
    }
    for (auto it = begin; it != end; ++it) {
        const auto& sh = *it;
        Key32 key{};
        if (!keyring_.get_key(sh.key_id, key)) {
            const bool take_locked =
                !has_selector || locked_wanted.find(sh.key_id) != locked_wanted.end();
            if (!take_locked) continue;
            for (const auto& dp : sh.download_plan) {
                if (dp.remote_pack_idx >= merged.pack_table.size()) continue;
                if (missing_seen.find(dp.chunk_id) != missing_seen.end()) continue;
                if (!store_.has_chunk(dp.chunk_id)) {
                    missing_seen.insert(dp.chunk_id);
                    missing.push_back(
                        LocatedMissingChunk{&dp, merged.pack_table[dp.remote_pack_idx].pack_hash});
                }
            }
            continue;
        }

        CompactEnvelopeData data;
        const bool ok = open_shard_compact(sh, merged.pack_table, key, data);
        secure_zero(key.data(), key.size());
        if (!ok) {
            if (why) {
                *why = "shard for key_id=" + std::to_string(sh.key_id) +
                       " failed to authenticate";
            }
            missing.clear();
            return missing;
        }

        const CompiledFilter::EnvelopeMask filter_mask =
            (has_selector && !compiled.all) ? compiled.compile_for_envelope(data.tag_names)
                                            : CompiledFilter::EnvelopeMask{};

        const extstore::EnvelopeExternalMatcher ext_matcher =
            eff_rule.empty()
                ? extstore::EnvelopeExternalMatcher{}
                : extstore::EnvelopeExternalMatcher::compile(eff_rule, data.tag_names);

        std::string path_probe;
        for (uint32_t fi_in_env = 0; fi_in_env < static_cast<uint32_t>(data.files.size()); ++fi_in_env) {
            const auto& rf = data.files[fi_in_env];
            const std::string_view psv = data.file_path(rf);
            path_probe.assign(psv.data(), psv.size());
            if (data.stores_paths && !seen_paths.insert(path_probe).second) {
                if (why) *why = "manifest contains duplicate virtual_path across shards: " + path_probe;
                missing.clear();
                return missing;
            }

            if (has_selector && !compiled.all &&
                !compiled.matches_compact(filter_mask, path_probe, data, fi_in_env)) {
                continue;
            }

            const bool is_ext_rule = !eff_rule.empty() && ext_matcher.matches(eff_rule, psv, data, rf);
            const bool might_be_ready_ext =
                ext_snap.has_any_ready() &&
                ready_ext_sizes.find(rf.raw_size) != ready_ext_sizes.end();

            bool has_part_meta = false;
            extstore::PartMeta part_meta{};
            if (is_ext_rule || might_be_ready_ext) {
                const extstore::FileFp16 fp16 = extstore::compute_file_fp16_compact(data, rf);
                const std::string ext_name =
                    extstore::make_external_filename(data.key_id, fp16, psv);
                if (ext_snap.find_ready(ext_name, rf.raw_size) != nullptr) {
                    // Already completely materialized under ext/ (or seed_dir/ext/).
                    continue;
                }
                if (is_ext_rule && ext_snap.part_meta_names.find(ext_name) != ext_snap.part_meta_names.end()) {
                    has_part_meta = extstore::load_validated_part_meta_compact(
                        cfg_.storage_dir, ext_name, data, rf, fp16, part_meta);
                }
            }

            uint32_t fi = FrontCodedPaths::kNotFound;
            if (can_record_hints && !is_ext_rule) fi = data.stores_paths ? table_->paths.find(psv) : table_->index_of(data.id(fi_in_env));

            for (uint32_t j = 0; j < rf.chunk_count; ++j) {
                const auto& rc = data.chunks[rf.chunk_begin + j];
                const auto& dp = sh.download_plan[rc.plan_pos];
                if (dp.remote_pack_idx >= merged.pack_table.size()) continue;
                if (missing_seen.find(dp.chunk_id) != missing_seen.end()) continue;

                if (is_ext_rule) {
                    if (has_part_meta && part_meta.has_chunk(j)) continue;
                    if (store_.has_chunk(dp.chunk_id)) continue;
                    const auto mit = mounted_ext_chunks.find(dp.chunk_id);
                    if (mit != mounted_ext_chunks.end() && mit->second.raw_len == rc.raw_len) {
                        continue;
                    }
                    missing_seen.insert(dp.chunk_id);
                    missing.push_back(
                        LocatedMissingChunk{&dp, merged.pack_table[dp.remote_pack_idx].pack_hash});
                } else {
                    if (store_.has_chunk(dp.chunk_id)) continue;
                    missing_seen.insert(dp.chunk_id);
                    missing.push_back(
                        LocatedMissingChunk{&dp, merged.pack_table[dp.remote_pack_idx].pack_hash});
                    if (fi != FrontCodedPaths::kNotFound) {
                        uint32_t slot = 0;
                        if (get_file_chunk_slot(*table_, fi, j, slot)) {
                            new_hints.emplace_back(dp.chunk_id, slot);
                        }
                    }
                }
            }
        }
    }

    if (can_record_hints && !new_hints.empty()) {
        std::lock_guard<std::mutex> guard(rebind_hints_mu_);
        if (rebind_hints_gen_ != hint_gen) {
            rebind_hints_.clear();
            rebind_hints_gen_ = hint_gen;
        }
        constexpr size_t kMaxHints = 262144u;
        for (const auto& kv : new_hints) {
            if (rebind_hints_.size() >= kMaxHints) break;
            rebind_hints_[kv.first] = kv.second;
        }
    }
    return missing;
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const ReleaseTarget& target,
                                                              const SyncFilter& filter,
                                                              std::string* why) const {
    return compute_missing_chunks_with_external_rule(target, filter, ExternalRule{}, why);
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks_with_external_rule(
    const ReleaseTarget& target,
    const SyncFilter& filter,
    const ExternalRule& external_rule,
    std::string* why) const {
    Manifest merged{};
    auto located = compute_missing_located_chunks(target, merged, filter, external_rule, why);
    std::vector<DownloadPlanEntry> out;
    out.reserve(located.size());
    for (const auto& lc : located) out.push_back(*lc.dp);
    return out;
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(const ReleaseTarget& target,
                                                              const SyncFilter& filter,
                                                              const SyncPlanOptions& opts,
                                                              std::string* why) const {
    return build_range_sync_plan_with_external_rule(target, filter, ExternalRule{}, opts, why);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan_with_external_rule(
    const ReleaseTarget& target,
    const SyncFilter& filter,
    const ExternalRule& external_rule,
    const SyncPlanOptions& opts,
    std::string* why) const {
    Manifest merged{};
    auto missing = compute_missing_located_chunks(target, merged, filter, external_rule, why);
    if (why != nullptr && !why->empty()) return {};
    if (missing.empty()) return {};
    return merge_missing_into_ranges(std::move(missing), opts);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan_cached(
    const ReleaseTarget& target,
    std::shared_ptr<TargetPlanCache>& cache_slot,
    std::mutex& cache_mu,
    const SyncFilter& filter,
    const SyncPlanOptions& opts,
    std::string* why) const {
    std::shared_ptr<const ResolvedTargetCache> local_resolved;
    return build_range_sync_plan_cached_with_external_rule(
        target, cache_slot, local_resolved, cache_mu, filter, ExternalRule{}, opts, why);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan_cached(
    const ReleaseTarget& target,
    std::shared_ptr<TargetPlanCache>& cache_slot,
    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
    std::mutex& cache_mu,
    const SyncFilter& filter,
    const SyncPlanOptions& opts,
    std::string* why) const {
    return build_range_sync_plan_cached_with_external_rule(
        target, cache_slot, resolved_slot, cache_mu, filter, ExternalRule{}, opts, why);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan_cached_with_external_rule(
    const ReleaseTarget& target,
    std::shared_ptr<TargetPlanCache>& cache_slot,
    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
    std::mutex& cache_mu,
    const SyncFilter& filter,
    const ExternalRule& external_rule,
    const SyncPlanOptions& opts,
    std::string* why) const {
    auto fail = [&](std::string msg) -> std::vector<MergedRangeRequest> {
        if (why) *why = std::move(msg);
        return {};
    };
    if (!in_update_session()) return fail("update session is not active");

    std::shared_lock<std::shared_mutex> lock(state_mu_);
    auto cache = get_or_build_plan_cache_locked(target, cache_slot, resolved_slot, cache_mu, why,
                                                single_file_selector(filter));
    if (!cache || !valid_file_selectors(cache->merged_manifest(), filter, why)) return {};

    // Query the warm TargetPlanCache.
    std::vector<LocatedMissingChunk> missing;
    std::unordered_set<Hash32, Hash32Hash> missing_seen;
    const bool has_selector = filter.has_selector();
    const CompiledFilter compiled(filter);
    std::unordered_set<uint32_t> locked_wanted(filter.locked_key_ids.begin(),
                                               filter.locked_key_ids.end());

    const ExternalRule eff_rule = effective_external_rule_locked(external_rule);
    const extstore::ExtDirSnapshot ext_snap =
        extstore::scan_external_dirs(cfg_.storage_dir, cfg_.seed_dir);
    const std::unordered_set<uint64_t> ready_ext_sizes =
        ext_snap.has_any_ready() ? build_ready_size_set(ext_snap) : std::unordered_set<uint64_t>{};
    const MountedExtChunkMap mounted_ext_chunks =
        eff_rule.empty() ? MountedExtChunkMap{} : collect_mounted_ext_chunks(table_);

    std::vector<extstore::EnvelopeExternalMatcher> env_ext_matchers;
    if (!eff_rule.empty()) {
        env_ext_matchers.reserve(cache->envelopes.size());
        for (const auto& env : cache->envelopes) {
            env_ext_matchers.push_back(
                extstore::EnvelopeExternalMatcher::compile(eff_rule, env.tag_names));
        }
    }

    const bool can_record_hints = table_ && table_->has_missing_chunks &&
                                  matches_mounted_locked(target, cache->resolved->base_digest);
    const uint64_t hint_gen = can_record_hints ? table_->table_generation : 0u;
    std::vector<std::pair<Hash32, uint32_t>> new_hints;

    auto collect_file_chunks = [&](const TargetPlanCache::MergedEntry& me) {
        const auto& env  = cache->envelopes[me.env_idx];
        const auto& rf   = env.files[me.file_idx];
        const auto& plan = *env.download_plan;
        const std::string_view psv = env.file_path(rf);

        const bool is_ext_rule =
            !eff_rule.empty() && env_ext_matchers[me.env_idx].matches(eff_rule, psv, env, rf);
        const bool might_be_ready_ext =
            ext_snap.has_any_ready() &&
            ready_ext_sizes.find(rf.raw_size) != ready_ext_sizes.end();

        bool has_part_meta = false;
        extstore::PartMeta part_meta{};
        if (is_ext_rule || might_be_ready_ext) {
            const extstore::FileFp16 fp16 = extstore::compute_file_fp16_compact(env, rf);
            const std::string ext_name = extstore::make_external_filename(env.key_id, fp16, psv);
            if (ext_snap.find_ready(ext_name, rf.raw_size) != nullptr) {
                return;
            }
            if (is_ext_rule &&
                ext_snap.part_meta_names.find(ext_name) != ext_snap.part_meta_names.end()) {
                has_part_meta = extstore::load_validated_part_meta_compact(
                    cfg_.storage_dir, ext_name, env, rf, fp16, part_meta);
            }
        }

        uint32_t table_fi = FrontCodedPaths::kNotFound;
        if (can_record_hints && !is_ext_rule) table_fi = env.stores_paths ? table_->paths.find(psv) : table_->index_of(env.id(me.file_idx));

        for (uint32_t j = 0; j < rf.chunk_count; ++j) {
            const auto& rc = env.chunks[rf.chunk_begin + j];
            const DownloadPlanEntry& dp = plan[rc.plan_pos];
            if (env.pack_table == nullptr || dp.remote_pack_idx >= env.pack_table->size()) {
                continue;
            }
            if (missing_seen.find(dp.chunk_id) != missing_seen.end()) continue;
            const PackHash16 ph = (*env.pack_table)[dp.remote_pack_idx].pack_hash;

            if (is_ext_rule) {
                if (has_part_meta && part_meta.has_chunk(j)) continue;
                if (store_.has_chunk(dp.chunk_id)) continue;
                const auto mit = mounted_ext_chunks.find(dp.chunk_id);
                if (mit != mounted_ext_chunks.end() && mit->second.raw_len == rc.raw_len) {
                    continue;
                }
                missing_seen.insert(dp.chunk_id);
                missing.push_back(LocatedMissingChunk{&dp, ph});
            } else {
                if (store_.has_chunk(dp.chunk_id)) continue;
                missing_seen.insert(dp.chunk_id);
                missing.push_back(LocatedMissingChunk{&dp, ph});
                if (table_fi != FrontCodedPaths::kNotFound) {
                    uint32_t slot = 0;
                    if (get_file_chunk_slot(*table_, table_fi, j, slot)) {
                        new_hints.emplace_back(dp.chunk_id, slot);
                    }
                }
            }
        }
    };

    const bool pure_path_query =
        has_selector && !compiled.all && compiled.tags.empty() &&
        compiled.exclude.empty() && compiled.ids.empty() && !compiled.paths.empty() &&
        !cache->envelopes.empty() && cache->envelopes.front().stores_paths;

    if (!compiled.ids.empty() && compiled.paths.empty() && compiled.tags.empty()) {
        // Unlocked envelopes remain in manifest order even if sorted_files is path-sorted.
        for (FileId id : compiled.ids) {
            auto it = std::upper_bound(cache->envelopes.begin(), cache->envelopes.end(), id,
                [](FileId value, const CompactEnvelopeData& env) { return value < env.first_file_id; });
            if (it == cache->envelopes.begin()) continue;
            --it;
            const uint32_t fi = id - it->first_file_id;
            if (fi < it->files.size())
                collect_file_chunks({static_cast<uint32_t>(it - cache->envelopes.begin()), fi});
        }
    } else if (pure_path_query) {
        // O(K * log N) binary search over sorted_files: < 0.05 ms for 1-50 files!
        for (const auto& vp : filter.virtual_paths) {
            const std::string_view q(vp);
            auto it = std::lower_bound(
                cache->sorted_files.begin(), cache->sorted_files.end(), q,
                [&](const TargetPlanCache::MergedEntry& me, std::string_view target_sv) {
                    return cache->entry_path(me) < target_sv;
                });
            if (it != cache->sorted_files.end() && cache->entry_path(*it) == q) {
                collect_file_chunks(*it);
            }
        }
    } else if (!has_selector || compiled.all) {
        for (const auto& me : cache->sorted_files) collect_file_chunks(me);
    } else {
        std::vector<CompiledFilter::EnvelopeMask> env_masks;
        env_masks.reserve(cache->envelopes.size());
        for (const auto& env : cache->envelopes) {
            env_masks.push_back(compiled.compile_for_envelope(env.tag_names));
        }

        std::string path_probe;
        for (const auto& me : cache->sorted_files) {
            const auto& env = cache->envelopes[me.env_idx];
            const auto& rf  = env.files[me.file_idx];
            if (!compiled.paths.empty()) {
                const std::string_view psv = env.file_path(rf);
                path_probe.assign(psv.data(), psv.size());
            } else {
                path_probe.clear();
            }
            if (!compiled.matches_compact(env_masks[me.env_idx], path_probe, env, me.file_idx)) {
                continue;
            }
            collect_file_chunks(me);
        }
    }

    // Locked shards from the keyless-merged CMNF fmt 13 Manifest (wholesale when unfiltered, or
    // named in locked_key_ids). Deleted locked files are already absent from merged_manifest.
    const Manifest& merged_m = cache->merged_manifest();
    for (const auto& sh : merged_m.shards) {
        if (has_selector && locked_wanted.empty()) break;
        Key32 key{};
        if (keyring_.get_key(sh.key_id, key)) continue;
        if (has_selector && locked_wanted.find(sh.key_id) == locked_wanted.end()) continue;
        for (const auto& dp : sh.download_plan) {
            if (dp.remote_pack_idx >= merged_m.pack_table.size()) continue;
            if (missing_seen.find(dp.chunk_id) != missing_seen.end()) continue;
            if (!store_.has_chunk(dp.chunk_id)) {
                missing_seen.insert(dp.chunk_id);
                missing.push_back(LocatedMissingChunk{
                    &dp, merged_m.pack_table[dp.remote_pack_idx].pack_hash});
            }
        }
    }

    if (can_record_hints && !new_hints.empty()) {
        std::lock_guard<std::mutex> guard(rebind_hints_mu_);
        if (rebind_hints_gen_ != hint_gen) {
            rebind_hints_.clear();
            rebind_hints_gen_ = hint_gen;
        }
        constexpr size_t kMaxHints = 262144u;
        for (const auto& kv : new_hints) {
            if (rebind_hints_.size() >= kMaxHints) break;
            rebind_hints_[kv.first] = kv.second;
        }
    }

    if (missing.empty()) return {};
    // The cache pins the plan rows until the merge copies them into the returned ranges.
    // Release the deduplication buckets before allocating those ranges.
    decltype(missing_seen){}.swap(missing_seen);
    return merge_missing_into_ranges(std::move(missing), opts);
}

ReleaseTarget CasVfs::current_target() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    ReleaseTarget t{};
    if (has_current_release_) {
        if (!load_current_manifest_locked(t.base)) {
            return ReleaseTarget{};
        }
        // Already recorded when the release was mounted: the canonical bytes of current_manifest.bin.
        t.base_digest = current_manifest_image_hash_;
    }
    t.patches = applied_patches_;
    return t;
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const PatchManifest& patch) const {
    return compute_missing_chunks(patch, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const PatchManifest& patch,
                                                              const SyncFilter& filter) const {
    ReleaseTarget target = current_target();
    target.patches.push_back(patch);
    return compute_missing_chunks(target, filter);
}

bool CasVfs::apply_patch(const PatchManifest& patch, std::string* why) {
    ReleaseTarget target = current_target();
    if (target.base.version == 0) {
        if (why) *why = "no release is mounted to patch";
        return false;
    }
    const uint32_t expected_base = target.tip_version();
    if (patch.base_version != expected_base) {
        if (why) {
            *why = "the patch applies to v" + std::to_string(patch.base_version) +
                   " but the chain is at v" + std::to_string(expected_base);
        }
        return false;
    }
    target.patches.push_back(patch);
    return activate_target(target, why);
}

bool CasVfs::revert_patch() {
    ReleaseTarget target = current_target();
    if (target.base.version == 0) return true;
    target.patches.clear();
    return activate_target(target, nullptr);
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const Manifest& target_manifest) const {
    return compute_missing_chunks(target_manifest, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const Manifest& target_manifest,
                                                              const SyncFilter& filter) const {
    ReleaseTarget target{};
    target.base = target_manifest;
    return compute_missing_chunks(target, filter);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const Manifest& target_manifest,
    const SyncPlanOptions& opts) const {
    return build_range_sync_plan(target_manifest, SyncFilter{}, opts);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const Manifest& target_manifest,
    const SyncFilter& filter,
    const SyncPlanOptions& opts) const {
    ReleaseTarget target{};
    target.base = target_manifest;
    return build_range_sync_plan(target, filter, opts);
}

std::vector<MergedRangeRequest> CasVfs::merge_missing_into_ranges(
    std::vector<LocatedMissingChunk> missing, const SyncPlanOptions& opts) {
    if (missing.empty()) return {};
    std::sort(missing.begin(), missing.end(),
              [](const LocatedMissingChunk& a, const LocatedMissingChunk& b) {
                  if (a.pack_hash != b.pack_hash) {
                      return a.pack_hash < b.pack_hash;
                  }
                  return a.dp->remote_offset < b.dp->remote_offset;
              });

    std::vector<MergedRangeRequest> ranges;
    for (const auto& item : missing) {
        const auto& c = *item.dp;
        if (c.comp_len == 0) continue;
        if (c.remote_offset > std::numeric_limits<uint64_t>::max() - c.comp_len) return {};
        const uint64_t c_start = c.remote_offset;
        const uint64_t c_end   = c.remote_offset + c.comp_len - 1;

        if (!ranges.empty() && ranges.back().remote_pack_hash == item.pack_hash) {
            auto& cur = ranges.back();
            const uint64_t gap =
                (cur.end_offset == std::numeric_limits<uint64_t>::max() || c_start <= cur.end_offset + 1)
                    ? 0
                    : (c_start - (cur.end_offset + 1));
            const uint64_t merged_end = std::max(cur.end_offset, c_end);
            const uint64_t merged_len = merged_end - cur.start_offset + 1;
            if (gap <= opts.max_gap_bytes && merged_len <= opts.max_range_bytes) {
                cur.end_offset = merged_end;
                cur.chunks.push_back(c);
                continue;
            }
        }
        MergedRangeRequest req{};
        req.remote_pack_hash = item.pack_hash;
        req.start_offset     = c_start;
        req.end_offset       = c_end;
        req.chunks.push_back(c);
        ranges.push_back(std::move(req));
    }
    return ranges;
}

bool CasVfs::commit_downloaded_chunks(const std::vector<VolumeStore::PendingChunk>& chunks,
                                      bool verify_hash,
                                      VolumeStore::CommitError* out_error) {
    if (!in_update_session()) {
        if (out_error != nullptr) {
            out_error->reason    = VolumeStore::CommitFailure::SessionInactive;
            out_error->sys_errno = 0;
        }
        return false;
    }
    std::lock_guard<std::mutex> update_lock(update_mu_);
    const uint64_t prev_epoch = store_.commit_epoch();
    if (!store_.append_and_commit_chunks(chunks, verify_hash, out_error)) {
        return false;
    }
    const uint64_t new_epoch = store_.commit_epoch();
    if (new_epoch == prev_epoch || chunks.empty()) {
        return true;
    }

    // Fast incremental rebind (<0.1 ms, 0 disk manifest read): if compute_missing_chunks()
    // recorded table-slot hints for these chunks on the currently mounted table, patch only
    // those missing slots in place and advance bound_commit_epoch so readers never trigger a
    // full manifest re-decrypt.
    struct PatchOp {
        Hash32      chunk_id;
        uint32_t    slot;
        bool        is_seed;
        IndexRecord rec;
    };
    std::vector<PatchOp> patch_ops;
    uint64_t hints_gen = 0;
    bool all_covered = true;
    {
        std::lock_guard<std::mutex> guard(rebind_hints_mu_);
        if (rebind_hints_.empty()) {
            all_covered = false;
        } else {
            hints_gen = rebind_hints_gen_;
            patch_ops.reserve(chunks.size());
            for (const auto& c : chunks) {
                const auto it = rebind_hints_.find(c.chunk_id);
                if (it != rebind_hints_.end()) {
                    patch_ops.push_back(PatchOp{c.chunk_id, it->second, false, IndexRecord{}});
                } else {
                    all_covered = false;
                }
            }
        }
    }

    if (!patch_ops.empty()) {
        for (auto& op : patch_ops) {
            if (!store_.lookup_any(op.chunk_id, op.is_seed, op.rec)) {
                all_covered = false;
                op.slot = CompactFileRecord::kEmptyChunks;
            }
        }

        bool applied_to_table = false;
        {
            std::unique_lock<std::shared_mutex> lock(state_mu_);
            if (table_ && table_->table_generation == hints_gen) {
                for (const auto& op : patch_ops) {
                    if (op.slot == CompactFileRecord::kEmptyChunks) continue;
                    table_->bind_download(op.slot, op.is_seed, op.rec);
                }
                if (all_covered && table_->bound_commit_epoch == prev_epoch) {
                    table_->bound_commit_epoch = new_epoch;
                }
                applied_to_table = true;
            }
        }

        if (applied_to_table) {
            bool hints_now_empty = false;
            {
                std::lock_guard<std::mutex> guard(rebind_hints_mu_);
                if (rebind_hints_gen_ == hints_gen) {
                    for (const auto& op : patch_ops) rebind_hints_.erase(op.chunk_id);
                    hints_now_empty = rebind_hints_.empty();
                }
            }
            if (hints_now_empty && all_covered &&
                active_update_sessions_.load(std::memory_order_acquire) == 0) {
                store_.unload_index();
            }
        }
    }
    return true;
}

namespace {

bool assemble_external_file(
    const std::string& storage_dir,
    const std::string& seed_dir,
    const VolumeStore& store,
    const MountedExtChunkMap& mounted_ext_chunks,
    const ExtFileTarget& ef,
    const std::unordered_map<Hash32, const VolumeStore::PendingChunk*, Hash32Hash>* incoming_map,
    bool allow_partial_write,
    PromotedExtFile* out_promoted,
    bool* out_did_promote,
    VolumeStore::CommitError* out_error) {
    if (out_did_promote) *out_did_promote = false;

    auto set_err = [&](VolumeStore::CommitFailure r, int sys_e = 0) {
        if (out_error) {
            out_error->reason    = r;
            out_error->sys_errno = sys_e;
        }
        return false;
    };

    // Already materialized in writable or read-only seed ext/.
    const std::string final_path = extstore::ext_file_path(storage_dir, ef.ext_name);
    if (extstore::verify_external_file_size(final_path, ef.raw_size)) {
        if (out_promoted) {
            out_promoted->file_id = ef.file_id;
            out_promoted->virtual_path = ef.virtual_path;
            out_promoted->raw_size     = ef.raw_size;
            out_promoted->key_id       = ef.key_id;
            out_promoted->is_seed      = false;
            out_promoted->ext_name     = ef.ext_name;
            out_promoted->os_path      = final_path;
            out_promoted->chunks       = ef.chunks;
        }
        if (out_did_promote) *out_did_promote = true;
        return true;
    }
    if (!seed_dir.empty()) {
        const std::string seed_path = extstore::ext_file_path(seed_dir, ef.ext_name);
        if (extstore::verify_external_file_size(seed_path, ef.raw_size)) {
            if (out_promoted) {
                out_promoted->file_id = ef.file_id;
                out_promoted->virtual_path = ef.virtual_path;
                out_promoted->raw_size     = ef.raw_size;
                out_promoted->key_id       = ef.key_id;
                out_promoted->is_seed      = true;
                out_promoted->ext_name     = ef.ext_name;
                out_promoted->os_path      = seed_path;
                out_promoted->chunks       = ef.chunks;
            }
            if (out_did_promote) *out_did_promote = true;
            return true;
        }
    }

    // Empty (0-byte) external file: atomically materialize directly.
    if (ef.raw_size == 0 || ef.chunks.empty()) {
        int err = 0;
        if (!extstore::create_empty_external_file(storage_dir, ef.ext_name, &err)) {
            return set_err(VolumeStore::CommitFailure::ExternalWrite, err);
        }
        if (out_promoted) {
            out_promoted->file_id = ef.file_id;
            out_promoted->virtual_path = ef.virtual_path;
            out_promoted->raw_size     = ef.raw_size;
            out_promoted->key_id       = ef.key_id;
            out_promoted->is_seed      = false;
            out_promoted->ext_name     = ef.ext_name;
            out_promoted->os_path      = final_path;
            out_promoted->chunks       = ef.chunks;
        }
        if (out_did_promote) *out_did_promote = true;
        return true;
    }

    const uint32_t ccount = static_cast<uint32_t>(ef.chunks.size());
    const std::string part_path = extstore::ext_part_path(storage_dir, ef.ext_name);
    const std::string meta_path = extstore::ext_meta_path(storage_dir, ef.ext_name);

    extstore::PartMeta meta{};
    bool reset_part_file = false;
    if (!extstore::load_validated_part_meta(storage_dir, ef.ext_name, ef.key_id, ef.fp16,
                                            ef.raw_size, ccount, ef.chunks.data(), meta)) {
        meta.init(ef.key_id, ef.fp16, ef.raw_size, ccount);
        reset_part_file = true;
        // Discard any stale, truncated, or oversized .part/.part.meta before starting fresh.
        (void)extstore::try_remove_ext_file(part_path);
        (void)extstore::try_remove_ext_file(meta_path);
    }

    // Group chunk indices that are not yet written in `meta`.
    std::vector<uint32_t> incoming_indices;
    std::vector<uint32_t> remaining_indices;
    for (uint32_t j = 0; j < ccount; ++j) {
        if (meta.has_chunk(j)) continue;
        if (incoming_map != nullptr &&
            incoming_map->find(ef.chunks[j].chunk_id) != incoming_map->end()) {
            incoming_indices.push_back(j);
        } else {
            remaining_indices.push_back(j);
        }
    }

    // Check if every remaining chunk can be filled locally (from VolumeStore or mounted ext/).
    bool all_remaining_local = true;
    for (uint32_t j : remaining_indices) {
        const auto& c = ef.chunks[j];
        if (store.has_chunk(c.chunk_id)) continue;
        const auto mit = mounted_ext_chunks.find(c.chunk_id);
        if (mit != mounted_ext_chunks.end() && mit->second.raw_len == c.raw_len) continue;
        all_remaining_local = false;
        break;
    }

    if (!allow_partial_write && !all_remaining_local) {
        // Nothing to do in materialize-only mode when chunks are still missing from local storage.
        return true;
    }

    if (incoming_indices.empty() && !all_remaining_local && !meta.all_complete()) {
        return true;
    }

    extstore::ExtPartWriter writer;
    bool writer_opened = false;
    bool wrote_any = false;
    auto ensure_writer = [&]() -> bool {
        if (writer_opened) return true;
        int err = 0;
        if (!writer.open(part_path, reset_part_file, &err)) {
            return set_err(VolumeStore::CommitFailure::ExternalWrite, err);
        }
        writer_opened = true;
        return true;
    };

    // 1. Write incoming chunks (deduplicating decrypt/decompress if the same chunk_id appears
    //    at multiple offsets within this file).
    if (!incoming_indices.empty()) {
        if (!ensure_writer()) return false;
        std::unordered_map<Hash32, std::vector<uint32_t>, Hash32Hash> by_id;
        for (uint32_t j : incoming_indices) {
            by_id[ef.chunks[j].chunk_id].push_back(j);
        }
        std::vector<uint8_t> plain;
        for (const auto& kv : by_id) {
            const auto it = incoming_map->find(kv.first);
            if (it == incoming_map->end()) continue;
            const auto& first_ref = ef.chunks[kv.second.front()];
            plain.clear();
            if (!decode_chunk(ef.key_id == kPlainKeyId, ef.content_key,
                              it->second->ciphertext.data(), it->second->ciphertext.size(),
                              first_ref.flags, first_ref.raw_len, plain) ||
                plain.size() != first_ref.raw_len) {
                return set_err(VolumeStore::CommitFailure::CryptoOrCodec, 0);
            }
            for (uint32_t j : kv.second) {
                const auto& cref = ef.chunks[j];
                if (cref.raw_len != plain.size()) {
                    return set_err(VolumeStore::CommitFailure::CryptoOrCodec, 0);
                }
                int err = 0;
                if (!writer.write_at(cref.raw_offset, plain.data(), plain.size(), &err)) {
                    return set_err(VolumeStore::CommitFailure::ExternalWrite, err);
                }
                meta.tags[j] = extstore::plaintext_tag(ef.content_key, cref, plain);
                meta.set_chunk(j);
                wrote_any = true;
            }
        }
    }

    // 2. If all remaining chunks are available locally, fill them now so the file can be promoted.
    if (all_remaining_local && !remaining_indices.empty()) {
        if (!ensure_writer()) return false;
        std::unordered_map<Hash32, std::vector<uint32_t>, Hash32Hash> by_id;
        for (uint32_t j : remaining_indices) {
            by_id[ef.chunks[j].chunk_id].push_back(j);
        }
        std::vector<uint8_t> cipher;
        std::vector<uint8_t> plain;
        // Cache read handles by os_path across all reused chunks so a multi-thousand-chunk
        // cross-version copy opens each old external file once instead of per chunk.
        std::unordered_map<std::string, std::shared_ptr<extstore::ExtReadHandle>> ext_read_cache;
        for (const auto& kv : by_id) {
            const auto& first_ref = ef.chunks[kv.second.front()];
            plain.clear();
            bool filled = false;
            if (store.has_chunk(kv.first)) {
                cipher.clear();
                if (!store.read_chunk_ciphertext(kv.first, cipher)) {
                    return set_err(VolumeStore::CommitFailure::ExternalWrite, EIO);
                }
                if ((ef.key_id == kPlainKeyId && blake3_hash(cipher.data(), cipher.size()) != kv.first) ||
                    !decode_chunk(ef.key_id == kPlainKeyId, ef.content_key,
                                  cipher.data(), cipher.size(), first_ref.flags, first_ref.raw_len, plain) ||
                    plain.size() != first_ref.raw_len) {
                    return set_err(VolumeStore::CommitFailure::CryptoOrCodec, 0);
                }
                filled = true;
            } else {
                const auto mit = mounted_ext_chunks.find(kv.first);
                if (mit != mounted_ext_chunks.end() && mit->second.raw_len == first_ref.raw_len) {
                    auto& rh = ext_read_cache[mit->second.os_path];
                    if (!rh) {
                        rh = extstore::open_ext_read_handle(mit->second.os_path);
                        if (!rh) {
                            return set_err(VolumeStore::CommitFailure::ExternalWrite, EIO);
                        }
                    }
                    plain.resize(first_ref.raw_len);
                    if (!extstore::pread_ext_handle(*rh, mit->second.raw_offset,
                                                    plain.data(), plain.size())) {
                        return set_err(VolumeStore::CommitFailure::ExternalWrite, EIO);
                    }
                    if (extstore::plaintext_tag(ef.content_key, first_ref, plain) != mit->second.tag) {
                        return set_err(VolumeStore::CommitFailure::CryptoOrCodec);
                    }
                    filled = true;
                }
            }
            if (!filled) {
                return set_err(VolumeStore::CommitFailure::ExternalWrite, EIO);
            }
            for (uint32_t j : kv.second) {
                const auto& cref = ef.chunks[j];
                if (cref.raw_len != plain.size()) {
                    return set_err(VolumeStore::CommitFailure::CryptoOrCodec, 0);
                }
                int err = 0;
                if (!writer.write_at(cref.raw_offset, plain.data(), plain.size(), &err)) {
                    return set_err(VolumeStore::CommitFailure::ExternalWrite, err);
                }
                meta.tags[j] = extstore::plaintext_tag(ef.content_key, cref, plain);
                meta.set_chunk(j);
                wrote_any = true;
            }
        }
    }

    // 3. Durability barrier: fsync .part BEFORE updating .part.meta or renaming.
    if (writer_opened) {
        if (wrote_any) {
            int err = 0;
            if (!writer.sync(&err)) {
                return set_err(VolumeStore::CommitFailure::ExternalWrite, err);
            }
        }
        writer.close();
    }

    if (meta.all_complete()) {
        int err = 0;
        // Tags originate from authenticated chunks, never from rereading untrusted partial data.
        if (!reset_part_file && !extstore::verify_external_chunks(part_path, ef.content_key, ef.chunks, meta)) {
            (void)extstore::try_remove_ext_file(meta_path);
            return set_err(VolumeStore::CommitFailure::CryptoOrCodec);
        }
        if (!extstore::save_part_meta_atomic(final_path + ".auth.bin", meta)) {
            return set_err(VolumeStore::CommitFailure::ExternalWrite, EIO);
        }
        if (!extstore::finalize_part_file(part_path, final_path, meta_path, ef.raw_size, &err)) {
            return set_err(VolumeStore::CommitFailure::ExternalWrite, err);
        }
        if (out_promoted) {
            out_promoted->file_id = ef.file_id;
            out_promoted->virtual_path = ef.virtual_path;
            out_promoted->raw_size     = ef.raw_size;
            out_promoted->key_id       = ef.key_id;
            out_promoted->is_seed      = false;
            out_promoted->ext_name     = ef.ext_name;
            out_promoted->os_path      = final_path;
            out_promoted->chunks       = ef.chunks;
        }
        if (out_did_promote) *out_did_promote = true;
    } else if (wrote_any) {
        if (!extstore::save_part_meta_atomic(meta_path, meta)) {
            return set_err(VolumeStore::CommitFailure::ExternalWrite, EIO);
        }
    }
    return true;
}

} // namespace

bool CasVfs::commit_downloaded_chunks_for_target(
    const ReleaseTarget& target,
    const std::vector<VolumeStore::PendingChunk>& chunks,
    const ExternalRule& external_rule,
    bool verify_hash,
    VolumeStore::CommitError* out_error) {
    std::shared_ptr<TargetPlanCache> local_cache;
    std::shared_ptr<const ResolvedTargetCache> local_resolved;
    std::mutex local_mu;
    return commit_for_target_with_cache(target, local_cache, local_resolved, local_mu,
                                        chunks, external_rule, verify_hash, out_error);
}

bool CasVfs::commit_downloaded_chunks_for_target_cached(
    const ReleaseTarget& target,
    std::shared_ptr<TargetPlanCache>& cache_slot,
    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
    std::mutex& cache_mu,
    const std::vector<VolumeStore::PendingChunk>& chunks,
    const ExternalRule& external_rule,
    bool verify_hash,
    VolumeStore::CommitError* out_error) {
    return commit_for_target_with_cache(target, cache_slot, resolved_slot, cache_mu,
                                        chunks, external_rule, verify_hash, out_error);
}

bool CasVfs::materialize_external_files(const ReleaseTarget& target,
                                        const SyncFilter& filter,
                                        const ExternalRule& external_rule,
                                        VolumeStore::CommitError* out_error) {
    std::shared_ptr<TargetPlanCache> local_cache;
    std::shared_ptr<const ResolvedTargetCache> local_resolved;
    std::mutex local_mu;
    return materialize_external_with_cache(target, local_cache, local_resolved, local_mu,
                                           filter, external_rule, out_error);
}

bool CasVfs::materialize_external_files_cached(
    const ReleaseTarget& target,
    std::shared_ptr<TargetPlanCache>& cache_slot,
    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
    std::mutex& cache_mu,
    const SyncFilter& filter,
    const ExternalRule& external_rule,
    VolumeStore::CommitError* out_error) {
    return materialize_external_with_cache(target, cache_slot, resolved_slot, cache_mu,
                                           filter, external_rule, out_error);
}

bool CasVfs::commit_for_target_with_cache(
    const ReleaseTarget& target,
    std::shared_ptr<TargetPlanCache>& cache_slot,
    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
    std::mutex& cache_mu,
    const std::vector<VolumeStore::PendingChunk>& chunks,
    const ExternalRule& external_rule,
    bool verify_hash,
    VolumeStore::CommitError* out_error) {
    if (out_error != nullptr) *out_error = VolumeStore::CommitError{};
    auto set_err = [&](VolumeStore::CommitFailure r, int sys_e = 0) {
        if (out_error != nullptr) {
            out_error->reason    = r;
            out_error->sys_errno = sys_e;
        }
        return false;
    };

    if (!in_update_session()) {
        return set_err(VolumeStore::CommitFailure::SessionInactive, 0);
    }

    // Verify all incoming hashes before mutating either vol_XXXX.dat or ext/.
    for (const auto& c : chunks) {
        if (c.ciphertext.size() > kMaxChunkCipherBytes) return set_err(VolumeStore::CommitFailure::InvalidTarget);
        if (verify_hash && blake3_hash(c.ciphertext.data(), c.ciphertext.size()) != c.chunk_id) {
            return set_err(VolumeStore::CommitFailure::HashMismatch);
        }
    }

    ExternalRule eff_rule;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        eff_rule = effective_external_rule_locked(external_rule);
    }
    if (eff_rule.empty()) {
        return commit_downloaded_chunks(chunks, false, out_error);
    }

    std::unique_lock<std::mutex> update_lock(update_mu_);

    // Build lookup table of incoming chunks (first occurrence wins for duplicates in the batch).
    std::unordered_map<Hash32, const VolumeStore::PendingChunk*, Hash32Hash> incoming_map;
    incoming_map.reserve(chunks.size());
    for (const auto& c : chunks) {
        incoming_map.emplace(c.chunk_id, &c);
    }

    std::unordered_set<Hash32, Hash32Hash> needs_volume_ids;
    std::unordered_set<Hash32, Hash32Hash> used_by_ext_ids;
    std::vector<ExtFileTarget> ext_targets;
    MountedExtChunkMap mounted_ext_chunks;
    bool matches_mounted_target = false;
    uint64_t expected_view_epoch = 0;

    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        eff_rule = effective_external_rule_locked(external_rule);
        if (eff_rule.empty()) {
            // Default rule was cleared concurrently: delegate to commit_downloaded_chunks() so
            // incremental rebind_hints_ fast path still runs without releasing coverage.
            lock.unlock();
            update_lock.unlock();
            return commit_downloaded_chunks(chunks, false, out_error);
        }

        std::string why;
        auto cache = get_or_build_plan_cache_locked(target, cache_slot, resolved_slot, cache_mu, &why);
        if (!cache) {
            return set_err(VolumeStore::CommitFailure::InvalidTarget, 0);
        }

        mounted_ext_chunks = collect_mounted_ext_chunks(table_);
        expected_view_epoch = view_epoch_;
        matches_mounted_target = matches_mounted_locked(target, cache->resolved->base_digest);

        // Any incoming chunk referenced by a locked shard must go to vol_XXXX.dat.
        const Manifest& merged_m = cache->merged_manifest();
        for (const auto& sh : merged_m.shards) {
            Key32 key{};
            if (keyring_.get_key(sh.key_id, key)) {
                secure_zero(key.data(), key.size());
                continue;
            }
            for (const auto& dp : sh.download_plan) {
                if (incoming_map.find(dp.chunk_id) != incoming_map.end()) {
                    needs_volume_ids.insert(dp.chunk_id);
                }
            }
        }

        // Classify unlocked files and collect external files touched by this batch (or eligible
        // for local-only completion when chunks is empty).
        const bool collect_all_ext = chunks.empty();
        for (const auto& env : cache->envelopes) {
            const auto matcher = extstore::EnvelopeExternalMatcher::compile(eff_rule, env.tag_names);
            const auto& plan = *env.download_plan;
            for (const auto& rf : env.files) {
                const std::string_view psv = env.file_path(rf);
                const bool is_ext = matcher.matches(eff_rule, psv, env, rf);
                if (!is_ext) {
                    if (!incoming_map.empty()) {
                        for (uint32_t j = 0; j < rf.chunk_count; ++j) {
                            const auto& rc = env.chunks[rf.chunk_begin + j];
                            const auto& dp = plan[rc.plan_pos];
                            if (incoming_map.find(dp.chunk_id) != incoming_map.end()) {
                                needs_volume_ids.insert(dp.chunk_id);
                            }
                        }
                    }
                    continue;
                }

                bool touched = collect_all_ext || rf.chunk_count == 0;
                if (!incoming_map.empty()) {
                    for (uint32_t j = 0; j < rf.chunk_count; ++j) {
                        const auto& rc = env.chunks[rf.chunk_begin + j];
                        const auto& dp = plan[rc.plan_pos];
                        if (incoming_map.find(dp.chunk_id) != incoming_map.end()) {
                            used_by_ext_ids.insert(dp.chunk_id);
                            touched = true;
                        }
                    }
                }
                if (!touched) continue;

                ExtFileTarget eft{};
                eft.key_id       = env.key_id;
                eft.content_key  = env.content_key;
                eft.file_id      = env.id(static_cast<uint32_t>(&rf - env.files.data()));
                eft.virtual_path.assign(psv.data(), psv.size());
                eft.raw_size     = rf.raw_size;
                eft.fp16         = extstore::compute_file_fp16_compact(env, rf);
                eft.ext_name     = extstore::make_external_filename(env.key_id, eft.fp16, psv);
                eft.chunks       = build_compact_file_chunks(env, rf);
                ext_targets.push_back(std::move(eft));
            }
        }
    }

    // 1. Commit chunks required by non-external files, locked envelopes, or unrecognized callers
    //    into vol_XXXX.dat (chunks exclusively used by matching external files skip vol_XXXX.dat).
    std::vector<VolumeStore::PendingChunk> vol_chunks;
    vol_chunks.reserve(chunks.size());
    for (const auto& c : chunks) {
        const bool only_ext =
            (used_by_ext_ids.find(c.chunk_id) != used_by_ext_ids.end()) &&
            (needs_volume_ids.find(c.chunk_id) == needs_volume_ids.end());
        if (!only_ext) {
            vol_chunks.push_back(c);
        }
    }

    if (!vol_chunks.empty()) {
        const uint64_t prev_epoch = store_.commit_epoch();
        if (!store_.append_and_commit_chunks(vol_chunks, false, out_error)) {
            return false;
        }
        const uint64_t new_epoch = store_.commit_epoch();
        if (new_epoch != prev_epoch) {
            // Apply incremental rebind hints for volume chunks if applicable.
            struct PatchOp {
                Hash32      chunk_id;
                uint32_t    slot;
                bool        is_seed;
                IndexRecord rec;
            };
            std::vector<PatchOp> patch_ops;
            uint64_t hints_gen = 0;
            bool all_covered = true;
            {
                std::lock_guard<std::mutex> guard(rebind_hints_mu_);
                if (rebind_hints_.empty()) {
                    all_covered = false;
                } else {
                    hints_gen = rebind_hints_gen_;
                    patch_ops.reserve(vol_chunks.size());
                    for (const auto& c : vol_chunks) {
                        const auto it = rebind_hints_.find(c.chunk_id);
                        if (it != rebind_hints_.end()) {
                            patch_ops.push_back(PatchOp{c.chunk_id, it->second, false, IndexRecord{}});
                        } else {
                            all_covered = false;
                        }
                    }
                }
            }
            if (!patch_ops.empty()) {
                for (auto& op : patch_ops) {
                    if (!store_.lookup_any(op.chunk_id, op.is_seed, op.rec)) {
                        all_covered = false;
                        op.slot = CompactFileRecord::kEmptyChunks;
                    }
                }
                bool applied = false;
                {
                    std::unique_lock<std::shared_mutex> lock(state_mu_);
                    if (table_ && table_->table_generation == hints_gen) {
                        for (const auto& op : patch_ops) {
                            if (op.slot == CompactFileRecord::kEmptyChunks) continue;
                            table_->bind_download(op.slot, op.is_seed, op.rec);
                        }
                        if (all_covered && table_->bound_commit_epoch == prev_epoch) {
                            table_->bound_commit_epoch = new_epoch;
                        }
                        applied = true;
                    }
                }
                if (applied) {
                    std::lock_guard<std::mutex> guard(rebind_hints_mu_);
                    if (rebind_hints_gen_ == hints_gen) {
                        for (const auto& op : patch_ops) rebind_hints_.erase(op.chunk_id);
                    }
                }
            }
        }
    }

    // 2. Write plaintext chunks into matching external .part files and promote completed ones.
    std::vector<PromotedExtFile> promoted;
    for (const auto& ef : ext_targets) {
        PromotedExtFile pef{};
        bool did_promote = false;
        if (!assemble_external_file(cfg_.storage_dir, cfg_.seed_dir, store_, mounted_ext_chunks,
                                    ef, &incoming_map, true, &pef, &did_promote, out_error)) {
            return false;
        }
        if (did_promote) {
            promoted.push_back(std::move(pef));
        }
    }

    if (!promoted.empty()) {
        const uint64_t new_ext_epoch =
            ext_commit_epoch_.fetch_add(1, std::memory_order_acq_rel) + 1;
        if (matches_mounted_target) {
            std::unique_lock<std::shared_mutex> lock(state_mu_);
            if (table_ && view_epoch_ == expected_view_epoch) {
                for (auto& pef : promoted) {
                    const uint32_t fi = pef.file_id != kInvalidFileId ? table_->index_of(pef.file_id) : table_->paths.find(pef.virtual_path);
                    if (fi == FrontCodedPaths::kNotFound) continue;
                    if (table_->file_raw_size(fi) != pef.raw_size ||
                        table_->file_key_id(fi) != pef.key_id) {
                        continue;
                    }
                    FileTableSnapshot::ExternalFileMeta meta{};
                    meta.ext_name = std::move(pef.ext_name);
                    meta.os_path  = std::move(pef.os_path);
                    meta.is_seed  = pef.is_seed;
                    meta.chunks   = std::move(pef.chunks);
                    table_->external_files[fi] = std::move(meta);
                }
                table_->bound_ext_epoch  = new_ext_epoch;
                table_->table_generation = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
            }
        }
    }
    return true;
}

bool CasVfs::materialize_external_with_cache(
    const ReleaseTarget& target,
    std::shared_ptr<TargetPlanCache>& cache_slot,
    std::shared_ptr<const ResolvedTargetCache>& resolved_slot,
    std::mutex& cache_mu,
    const SyncFilter& filter,
    const ExternalRule& external_rule,
    VolumeStore::CommitError* out_error) {
    if (out_error != nullptr) *out_error = VolumeStore::CommitError{};
    auto set_err = [&](VolumeStore::CommitFailure r, int sys_e = 0) {
        if (out_error != nullptr) {
            out_error->reason    = r;
            out_error->sys_errno = sys_e;
        }
        return false;
    };

    if (!in_update_session()) {
        return set_err(VolumeStore::CommitFailure::SessionInactive, 0);
    }

    std::lock_guard<std::mutex> update_lock(update_mu_);

    std::vector<ExtFileTarget> ext_targets;
    MountedExtChunkMap mounted_ext_chunks;
    bool matches_mounted_target = false;
    uint64_t expected_view_epoch = 0;

    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        const ExternalRule eff_rule = effective_external_rule_locked(external_rule);
        if (eff_rule.empty()) return true;

        std::string why;
        auto cache = get_or_build_plan_cache_locked(target, cache_slot, resolved_slot, cache_mu, &why);
        if (!cache) {
            return set_err(VolumeStore::CommitFailure::InvalidTarget, 0);
        }

        mounted_ext_chunks = collect_mounted_ext_chunks(table_);
        expected_view_epoch = view_epoch_;
        matches_mounted_target = matches_mounted_locked(target, cache->resolved->base_digest);

        const extstore::ExtDirSnapshot ext_snap =
            extstore::scan_external_dirs(cfg_.storage_dir, cfg_.seed_dir);
        const bool has_selector = filter.has_selector();
        const CompiledFilter compiled(filter);

        for (const auto& env : cache->envelopes) {
            const auto ext_matcher = extstore::EnvelopeExternalMatcher::compile(eff_rule, env.tag_names);
            const CompiledFilter::EnvelopeMask filter_mask =
                (has_selector && !compiled.all) ? compiled.compile_for_envelope(env.tag_names)
                                                : CompiledFilter::EnvelopeMask{};

            std::string path_probe;
            for (uint32_t fi_in_env = 0; fi_in_env < static_cast<uint32_t>(env.files.size()); ++fi_in_env) {
                const auto& rf = env.files[fi_in_env];
                const std::string_view psv = env.file_path(rf);
                if (!ext_matcher.matches(eff_rule, psv, env, rf)) continue;

                if (has_selector && !compiled.all) {
                    if (!compiled.paths.empty()) {
                        path_probe.assign(psv.data(), psv.size());
                    } else {
                        path_probe.clear();
                    }
                    if (!compiled.matches_compact(filter_mask, path_probe, env, fi_in_env)) {
                        continue;
                    }
                }

                const extstore::FileFp16 fp16 = extstore::compute_file_fp16_compact(env, rf);
                const std::string ext_name = extstore::make_external_filename(env.key_id, fp16, psv);
                if (ext_snap.find_ready(ext_name, rf.raw_size) != nullptr) continue;

                ExtFileTarget eft{};
                eft.key_id       = env.key_id;
                eft.content_key  = env.content_key;
                eft.file_id      = env.id(static_cast<uint32_t>(&rf - env.files.data()));
                eft.virtual_path.assign(psv.data(), psv.size());
                eft.raw_size     = rf.raw_size;
                eft.fp16         = fp16;
                eft.ext_name     = ext_name;
                eft.chunks       = build_compact_file_chunks(env, rf);
                ext_targets.push_back(std::move(eft));
            }
        }
    }

    std::vector<PromotedExtFile> promoted;
    for (const auto& ef : ext_targets) {
        PromotedExtFile pef{};
        bool did_promote = false;
        if (!assemble_external_file(cfg_.storage_dir, cfg_.seed_dir, store_, mounted_ext_chunks,
                                    ef, nullptr, false, &pef, &did_promote, out_error)) {
            return false;
        }
        if (did_promote) {
            promoted.push_back(std::move(pef));
        }
    }

    if (!promoted.empty()) {
        const uint64_t new_ext_epoch =
            ext_commit_epoch_.fetch_add(1, std::memory_order_acq_rel) + 1;
        if (matches_mounted_target) {
            std::unique_lock<std::shared_mutex> lock(state_mu_);
            if (table_ && view_epoch_ == expected_view_epoch) {
                for (auto& pef : promoted) {
                    const uint32_t fi = pef.file_id != kInvalidFileId ? table_->index_of(pef.file_id) : table_->paths.find(pef.virtual_path);
                    if (fi == FrontCodedPaths::kNotFound) continue;
                    if (table_->file_raw_size(fi) != pef.raw_size ||
                        table_->file_key_id(fi) != pef.key_id) {
                        continue;
                    }
                    FileTableSnapshot::ExternalFileMeta meta{};
                    meta.ext_name = std::move(pef.ext_name);
                    meta.os_path  = std::move(pef.os_path);
                    meta.is_seed  = pef.is_seed;
                    meta.chunks   = std::move(pef.chunks);
                    table_->external_files[fi] = std::move(meta);
                }
                table_->bound_ext_epoch  = new_ext_epoch;
                table_->table_generation = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
            }
        }
    }
    return true;
}

struct CasVfs::LoadedIndex {
    Hash32 digest{};
    FrontCodedPaths paths;
    std::vector<FileId> ids;
};

bool CasVfs::load_file_index(const uint8_t* bytes, size_t len) {
    auto index = std::make_shared<LoadedIndex>();
    std::vector<std::string> names;
    if (!decode_file_index(bytes, len, index->digest, names)) return false;
    auto& ids = index->ids;
    ids.reserve(names.size());
    for (FileId i = 0; i < names.size(); ++i) ids.push_back(i);
    std::sort(ids.begin(), ids.end(), [&](FileId a, FileId b) { return names[a] < names[b]; });
    std::vector<std::string_view> sorted;
    sorted.reserve(names.size());
    for (auto id : ids) {
        if (!sorted.empty() && sorted.back() == names[id]) return false;
        sorted.push_back(names[id]);
    }
    index->paths.build(sorted);
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    if (!table_ || table_->mapping_hash != index->digest) return false;
    if (table_->paths.empty()) file_index_ = std::move(index);
    return true;
}

uint32_t CasVfs::lookup_locked(FileRef ref) const {
    if (!table_ || (ref.expected_mapping && table_->mapping_hash != *ref.expected_mapping))
        return kInvalidFileId;
    if (ref.path.empty()) return table_->index_of(ref.id);
    if (!table_->paths.empty()) return table_->paths.find(ref.path);
    if (!file_index_ || file_index_->digest != table_->mapping_hash) return kInvalidFileId;
    auto i = file_index_->paths.find(ref.path);
    return i == kInvalidFileId ? i : table_->index_of(file_index_->ids[i]);
}

Hash32 CasVfs::current_file_mapping_hash() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return table_ ? table_->mapping_hash : Hash32{};
}

size_t CasVfs::unlocked_file_count() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return table_ ? table_->files.size() : 0;
}

FileId CasVfs::resolve_file_id(const std::string& path) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return table_ ? table_->file_id(lookup_locked(path)) : kInvalidFileId;
}

std::vector<FileId> CasVfs::list_file_ids(const std::string& tag) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<FileId> ids;
    if (!table_ || !table_->has_ids) return ids;
    const auto mask = table_->tags.build_single_tag_mask(tag);
    for (uint32_t i = 0; i < table_->files.size(); ++i) {
        const auto sid = table_->tags.resolve_set_id(i, table_->files[i].tag_set_id);
        if (tag.empty() || (sid < mask.size() && mask[sid])) ids.push_back(table_->file_id(i));
    }
    if (!table_->index_to_id.empty()) std::sort(ids.begin(), ids.end());
    return ids;
}

std::shared_ptr<VirtualFileHandle> CasVfs::open(FileRef file) const {
    for (int attempt = 0; attempt < 2; ++attempt) {
        bool need_rebind = false;
        {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!table_ || table_->files.empty()) return nullptr;
            const uint32_t fi = lookup_locked(file);
            if (fi == FrontCodedPaths::kNotFound) return nullptr;

            const auto ext_it = table_->external_files.find(fi);
            const bool is_ext = (ext_it != table_->external_files.end());

            // Check if any chunk of this file is marked missing while newer commits landed.
            if (!is_ext && attempt == 0 && table_->has_missing_chunks &&
                (store_.commit_epoch() != table_->bound_commit_epoch ||
                 ext_commit_epoch_.load(std::memory_order_acquire) != table_->bound_ext_epoch)) {
                for_each_file_chunk(*table_, fi, [&](uint32_t loc_or_miss, uint32_t, uint8_t) {
                    uint32_t loc_idx = 0, miss_clen = 0;
                    if (!table_->resolve_chunk_slot(loc_or_miss, loc_idx, miss_clen) ||
                        !table_->chunk_locs[loc_idx].is_present()) {
                        need_rebind = true;
                    }
                });
            }
            if (!need_rebind) {
                auto box = std::make_shared<OpenEntryBox>();
                box->entry.file_id = table_->file_id(fi);
                if (!file.path.empty()) box->entry.virtual_path.assign(file.path.data(), file.path.size());
                box->entry.raw_size     = table_->file_raw_size(fi);
                box->entry.tags         = table_->tags.get_tags(fi, table_->files[fi].tag_set_id);
                box->entry.content_key  = table_->file_content_key(fi);
                box->bound_commit_epoch = table_->bound_commit_epoch;
                box->view_epoch         = view_epoch_;
                box->key_id             = table_->file_key_id(fi);
                box->entry.unencrypted  = box->key_id == kPlainKeyId;
                box->has_key_id         = !box->entry.unencrypted;
                const auto ke_it        = key_epochs_.find(box->key_id);
                box->key_epoch          = (ke_it != key_epochs_.end()) ? ke_it->second : 0u;

                if (is_ext) {
                    box->is_external  = true;
                    box->ext_name     = ext_it->second.ext_name;
                    box->ext_os_path  = ext_it->second.os_path;
                    box->entry.chunks = ext_it->second.chunks;
                    if (box->entry.raw_size > 0) {
                        auto rh = extstore::open_ext_read_handle(box->ext_os_path);
                        if (!rh) return nullptr;
                        box->ext_read_handle = std::move(rh);
                    }
                } else {
                    uint64_t raw_offset = 0;
                    for_each_file_chunk(*table_, fi, [&](uint32_t loc_or_miss, uint32_t rlen, uint8_t flags) {
                        OpenEntryBox::ChunkState cs{};
                        cs.raw_len    = rlen;
                        cs.flags      = flags;
                        cs.raw_offset = raw_offset;

                        ChunkRef cref{};
                        cref.raw_offset = raw_offset;
                        cref.raw_len    = rlen;
                        cref.flags      = flags;

                        uint32_t loc_idx = 0, miss_clen = 0;
                        if (!table_->resolve_chunk_slot(loc_or_miss, loc_idx, miss_clen)) {
                            cs.present    = false;
                            cs.comp_len   = miss_clen;
                            cref.comp_len = miss_clen;
                        } else {
                            table_->resolve_loc(loc_idx, cs.present, cs.is_seed,
                                                cs.vol_id, cs.offset, cs.comp_len);
                            cref.comp_len = cs.comp_len;
                        }
                        box->chunks.push_back(cs);
                        box->entry.chunks.push_back(cref);
                        raw_offset += rlen;
                    });
                }

                {
                    std::lock_guard<std::mutex> guard(open_pins_mu_);
                    if (open_pins_.size() >= 256u) {
                        auto expired = std::remove_if(open_pins_.begin(), open_pins_.end(),
                            [](const std::weak_ptr<OpenEntryBox>& w) { return w.expired(); });
                        open_pins_.erase(expired, open_pins_.end());
                    }
                    open_pins_.emplace_back(box);
                }

                auto h = std::make_shared<VirtualFileHandle>();
                h->entry = std::shared_ptr<const FileEntry>(box, &box->entry);
                h->pin   = box;
                return h;
            }
        }
        if (!ensure_fresh_binding_for_missing()) break;
    }
    return nullptr;
}

bool CasVfs::file_exists(FileRef file) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    if (!table_ || table_->files.empty()) return false;
    return lookup_locked(file) != FrontCodedPaths::kNotFound;
}

bool CasVfs::file_size(FileRef file, uint64_t& out_size) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    if (!table_ || table_->files.empty()) return false;
    const uint32_t fi = lookup_locked(file);
    if (fi == FrontCodedPaths::kNotFound) return false;
    out_size = table_->file_raw_size(fi);
    return true;
}

std::vector<std::string> CasVfs::list_files() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<std::string> out;
    if (!table_ || table_->files.empty()) return out;
    const auto* index = table_->paths.empty() ? file_index_.get() : nullptr;
    const auto& paths = index ? index->paths : table_->paths;
    if (!paths.empty()) out.reserve(table_->files.size());
    paths.for_each_path([&](uint32_t i, std::string_view p) {
        if (!index || table_->index_of(index->ids[i]) != kInvalidFileId)
            out.emplace_back(p.data(), p.size());
    });
    return out;
}

bool CasVfs::is_file_ready(FileRef file) const {
    for (int attempt = 0; attempt < 2; ++attempt) {
        bool ready = true;
        bool need_rebind = false;
        {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!table_ || table_->files.empty()) return false;
            const uint32_t fi = lookup_locked(file);
            if (fi == FrontCodedPaths::kNotFound) return false;

            if (table_->external_files.find(fi) != table_->external_files.end()) {
                return true;
            }

            for_each_file_chunk(*table_, fi, [&](uint32_t loc_or_miss, uint32_t, uint8_t) {
                if (!ready) return;
                uint32_t loc_idx = 0, miss_clen = 0;
                if (!table_->resolve_chunk_slot(loc_or_miss, loc_idx, miss_clen) ||
                    !table_->chunk_locs[loc_idx].is_present()) {
                    ready = false;
                }
            });
            if (ready) return true;
            if (attempt == 0 && table_->has_missing_chunks &&
                (store_.commit_epoch() != table_->bound_commit_epoch ||
                 ext_commit_epoch_.load(std::memory_order_acquire) != table_->bound_ext_epoch)) {
                need_rebind = true;
            }
        }
        if (!need_rebind || !ensure_fresh_binding_for_missing()) return false;
    }
    return false;
}

uint64_t CasVfs::file_missing_bytes(FileRef file) const {
    for (int attempt = 0; attempt < 2; ++attempt) {
        uint64_t missing = 0;
        bool need_rebind = false;
        {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!table_ || table_->files.empty()) return 0;
            const uint32_t fi = lookup_locked(file);
            if (fi == FrontCodedPaths::kNotFound) return 0;

            if (table_->external_files.find(fi) != table_->external_files.end()) {
                return 0;
            }

            // A file can reference the same missing chunk many times (a repeated block, or a
            // deliberately duplicated one), and the linear scan this replaces was O(k^2) in the
            // number of missing chunks: a 200k-chunk file whose chunks are all absent spent
            // billions of comparisons inside a call whose whole job is to answer a byte count.
            // The set is built lazily: most files are complete or miss one or two chunks, where a
            // few inline comparisons are cheaper than allocating.
            std::vector<uint32_t> seen_small;
            std::unordered_set<uint32_t> seen_large;
            constexpr size_t kLinearLimit = 16;
            auto already_counted = [&](uint32_t key) {
                if (seen_large.empty()) {
                    if (std::find(seen_small.begin(), seen_small.end(), key) != seen_small.end()) {
                        return true;
                    }
                    seen_small.push_back(key);
                    if (seen_small.size() > kLinearLimit) {
                        seen_large.reserve(kLinearLimit * 4);
                        seen_large.insert(seen_small.begin(), seen_small.end());
                        seen_small.clear();
                        seen_small.shrink_to_fit();
                    }
                    return false;
                }
                return !seen_large.insert(key).second;
            };
            for_each_file_chunk(*table_, fi, [&](uint32_t loc_or_miss, uint32_t, uint8_t) {
                uint32_t loc_idx = 0, miss_clen = 0;
                uint32_t clen = 0;
                bool is_miss = false;
                if (!table_->resolve_chunk_slot(loc_or_miss, loc_idx, miss_clen)) {
                    is_miss = true;
                    clen = miss_clen;
                } else if (!table_->chunk_locs[loc_idx].is_present()) {
                    is_miss = true;
                    clen = table_->stored_length(loc_idx);
                }
                if (!is_miss) return;
                if (already_counted(loc_or_miss)) return;
                missing += clen;
            });
            if (missing == 0) return 0;
            if (attempt == 0 && table_->has_missing_chunks &&
                (store_.commit_epoch() != table_->bound_commit_epoch ||
                 ext_commit_epoch_.load(std::memory_order_acquire) != table_->bound_ext_epoch)) {
                need_rebind = true;
            }
        }
        if (!need_rebind || !ensure_fresh_binding_for_missing()) return missing;
    }
    return 0;
}

std::vector<std::string> CasVfs::file_tags(FileRef file) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    if (!table_ || table_->files.empty()) return {};
    const uint32_t fi = lookup_locked(file);
    if (fi == FrontCodedPaths::kNotFound) return {};
    return table_->tags.get_tags(fi, table_->files[fi].tag_set_id);
}

std::vector<std::string> CasVfs::list_files_by_tag(const std::string& tag) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<std::string> out;
    if (!table_ || table_->files.empty()) return out;
    const auto mask = table_->tags.build_single_tag_mask(tag);
    if (mask.empty()) return out;

    bool any_match = false;
    for (uint8_t m : mask) {
        if (m) {
            any_match = true;
            break;
        }
    }
    if (!any_match) return out;

    const auto* index = table_->paths.empty() ? file_index_.get() : nullptr;
    const auto& paths = index ? index->paths : table_->paths;
    paths.for_each_path([&](uint32_t i, std::string_view p) {
        const auto fi = index ? table_->index_of(index->ids[i]) : i;
        if (fi == kInvalidFileId) return;
        const uint32_t sid = table_->tags.resolve_set_id(fi, table_->files[fi].tag_set_id);
        if (sid < mask.size() && mask[sid]) {
            out.emplace_back(p.data(), p.size());
        }
    });
    return out;
}

bool CasVfs::read_chunk_slice(const FileEntry& file, bool is_seed, uint32_t vol_id,
                              uint64_t offset, uint32_t comp_len, uint32_t raw_len, uint8_t flags,
                              size_t start, uint8_t* dst, size_t len) const {
    if (start > raw_len || len > raw_len - start || !comp_len || raw_len > kMaxChunkRawBytes ||
        comp_len > kMaxChunkCipherBytes || offset > UINT64_MAX - kVolumeFrameHeaderSize - comp_len) {
        return false;
    }
    if (file.unencrypted && !(flags & kChunkFlagCompressed) && !cfg_.verify_plaintext_reads) {
        // Raw frames are already in caller format. Don't allocate or populate the LRU.
        return raw_len == comp_len && store_.read_stored_range(
            is_seed, vol_id, offset + kVolumeFrameHeaderSize + start, dst, len, true);
    }

    // The same stored bytes may have different decoding rules in different releases.
    const ChunkLruCache::Key cache_key{offset, vol_id, raw_len,
                                       static_cast<uint8_t>(is_seed ? 1 : 0),
                                       static_cast<uint8_t>(flags | (file.unencrypted ? 0x80 : 0))};
    auto plain = cache_.get(cache_key);
    if (!plain) {
        std::vector<uint8_t> stored;
        const size_t header = file.unencrypted && cfg_.verify_plaintext_reads ? kVolumeFrameHeaderSize : 0;
        stored.resize(header + comp_len);
        if (!store_.read_stored_range(is_seed, vol_id, offset + kVolumeFrameHeaderSize - header,
                                      stored.data(), stored.size())) return false;
        const auto* payload = stored.data() + header;
        if (header) {
            const auto id = blake3_hash(payload, comp_len);
            if (std::memcmp(id.data(), stored.data() + 4, id.size()) != 0) return false;
        }
        auto raw = std::make_shared<std::vector<uint8_t>>();
        if (!decode_chunk(file.unencrypted, file.content_key, payload, comp_len,
                          flags, raw_len, *raw)) return false;
        cache_.put(cache_key, raw);
        plain = std::move(raw);
    }
    if (plain->size() != raw_len) return false;
    std::memcpy(dst, plain->data() + start, len);
    return true;
}

int64_t CasVfs::read_at(const VirtualFileHandle& handle, uint64_t pos, void* dst, size_t len) const {
    if (!handle.entry || (!dst && len > 0)) return -1;
    const FileEntry& fe = *handle.entry;

    auto box = std::static_pointer_cast<const OpenEntryBox>(handle.pin.lock());
    auto key_still_valid_locked = [&](const OpenEntryBox& b) -> bool {
        if (b.invalidated) return false;
        if (!b.has_key_id) return true;
        if (!keyring_.has_key(b.key_id)) return false;
        const auto ke_it = key_epochs_.find(b.key_id);
        const uint64_t cur_epoch = (ke_it != key_epochs_.end()) ? ke_it->second : 0u;
        return cur_epoch == b.key_epoch;
    };

    if (pos >= fe.raw_size || len == 0 ||
        (fe.chunks.empty() && !(box != nullptr && box->is_external))) {
        if (box != nullptr && box->has_key_id) {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!key_still_valid_locked(*box)) return -1;
        }
        return 0;
    }
    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(
        std::min<uint64_t>(len, fe.raw_size - pos),
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
    uint8_t* out_ptr = static_cast<uint8_t*>(dst);
    size_t remaining = to_read;
    uint64_t cur_pos = pos;

    if (box != nullptr && box->is_external) {
        {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!key_still_valid_locked(*box)) return -1;
        }
        auto rh = std::static_pointer_cast<const extstore::ExtReadHandle>(box->ext_read_handle);
        if (!rh) return -1;
        if (!extstore::pread_ext_handle(*rh, pos, out_ptr, to_read)) return -1;
        return static_cast<int64_t>(to_read);
    }

    if (box != nullptr && !box->chunks.empty()) {
        auto it = std::upper_bound(
            box->chunks.begin(), box->chunks.end(), pos,
            [](uint64_t target, const OpenEntryBox::ChunkState& c) { return target < c.raw_offset; });
        if (it != box->chunks.begin()) --it;

        size_t chunk_idx = static_cast<size_t>(it - box->chunks.begin());
        while (remaining > 0 && chunk_idx < box->chunks.size()) {
            size_t in_chunk_off = 0;
            size_t copy_n = 0;
            bool need_rebind = false;
            {
                // Shared lock against GC relocating box->chunks or deleting volumes mid-read,
                // and against remove_key() revoking this handle's key mid-read.
                std::shared_lock<std::shared_mutex> lock(state_mu_);
                if (!key_still_valid_locked(*box)) return -1;
                const auto& c = box->chunks[chunk_idx];
                if (cur_pos < c.raw_offset || cur_pos - c.raw_offset >= c.raw_len) return -1;
                in_chunk_off = static_cast<size_t>(cur_pos - c.raw_offset);
                copy_n = std::min<size_t>(remaining, c.raw_len - in_chunk_off);
                if (c.present) {
                    if (!read_chunk_slice(box->entry, c.is_seed, c.vol_id, c.offset, c.comp_len,
                                          c.raw_len, c.flags, in_chunk_off, out_ptr, copy_n)) return -1;
                } else if (view_epoch_ == box->view_epoch &&
                           store_.commit_epoch() != box->bound_commit_epoch) {
                    need_rebind = true;
                } else {
                    return -1;
                }
            }
            if (need_rebind) {
                ensure_fresh_binding_for_missing();
                std::shared_lock<std::shared_mutex> lock(state_mu_);
                if (!key_still_valid_locked(*box)) return -1;
                // Refuse cross-version rebind: if another release/patch/key view was published
                // since this handle was opened, the path in `table_` may point to different bytes.
                if (!table_ || view_epoch_ != box->view_epoch) return -1;
                const uint32_t fi = box->entry.file_id == kInvalidFileId
                    ? table_->paths.find(box->entry.virtual_path) : table_->index_of(box->entry.file_id);
                if (fi == FrontCodedPaths::kNotFound) return -1;
                bool found = false;
                size_t cur_ci = 0;
                bool p = false, s = false;
                uint32_t vid = 0, clen = 0, rlen = 0;
                uint64_t off = 0;
                uint8_t flg = 0;
                for_each_file_chunk(*table_, fi, [&](uint32_t loc_or_miss, uint32_t rl, uint8_t f) {
                    if (cur_ci++ != chunk_idx) return;
                    rlen = rl;
                    flg  = f;
                    uint32_t loc_idx = 0, miss_clen = 0;
                    if (table_->resolve_chunk_slot(loc_or_miss, loc_idx, miss_clen)) {
                        table_->resolve_loc(loc_idx, p, s, vid, off, clen);
                        found = p;
                    }
                });
                if (!found || rlen != box->chunks[chunk_idx].raw_len ||
                    !read_chunk_slice(box->entry, s, vid, off, clen, rlen, flg,
                                      in_chunk_off, out_ptr, copy_n)) return -1;
            }

            out_ptr   += copy_n;
            cur_pos   += copy_n;
            remaining -= copy_n;
            ++chunk_idx;
        }
        return static_cast<int64_t>(to_read - remaining);
    }

    // Fallback for externally constructed VirtualFileHandles without an OpenEntryBox pin.
    // Note: handles constructed outside open() carry no key_id/key_epoch pin, so they are not
    // subject to remove_key() handle revocation; always prefer handles returned by open().
    auto it = std::upper_bound(
        fe.chunks.begin(), fe.chunks.end(), pos,
        [](uint64_t target, const ChunkRef& c) { return target < c.raw_offset; });
    if (it != fe.chunks.begin()) --it;

    while (remaining > 0 && it != fe.chunks.end()) {
        const ChunkRef& c = *it;
        if (cur_pos < c.raw_offset || cur_pos >= c.raw_offset + c.raw_len) {
            return -1;
        }
        bool is_seed = false;
        IndexRecord rec{};
        if (!store_.lookup_any(c.chunk_id, is_seed, rec) || rec.comp_len != c.comp_len) {
            return -1;
        }
        const size_t in_chunk_off = static_cast<size_t>(cur_pos - c.raw_offset);
        const size_t copy_n = std::min<size_t>(remaining, c.raw_len - in_chunk_off);
        if (!read_chunk_slice(fe, is_seed, rec.vol_id, rec.offset, rec.comp_len,
                              c.raw_len, c.flags, in_chunk_off, out_ptr, copy_n)) return -1;

        out_ptr   += copy_n;
        cur_pos   += copy_n;
        remaining -= copy_n;
        ++it;
    }

    return static_cast<int64_t>(to_read - remaining);
}

bool CasVfs::extract_to_file(FileRef file, const std::string& dest_path) const {
    auto h = open(file);
    if (!h) return false;

    std::error_code ec;
    auto parent = fsutf8::path_from_utf8(dest_path).parent_path();
    if (!parent.empty()) {
        if (!VolumeStore::create_directories_durable(fsutf8::utf8_from_path(parent))) {
            return false;
        }
    }

    const std::string tmp_path = VolumeStore::staging_path_for(dest_path);
    {
        std::ofstream ofs(fsutf8::path_from_utf8(tmp_path), std::ios::binary | std::ios::trunc);
        if (!ofs) {
            fs::remove(fsutf8::path_from_utf8(tmp_path), ec);
            return false;
        }

        constexpr size_t kBufSize = 256 * 1024;
        std::vector<uint8_t> buf(kBufSize);
        uint64_t pos = 0;
        const uint64_t total = h->entry->raw_size;
        while (pos < total) {
            int64_t n = read_at(*h, pos, buf.data(), kBufSize);
            if (n < 0) {
                ofs.close();
                fs::remove(fsutf8::path_from_utf8(tmp_path), ec);
                return false;
            }
            if (n == 0) break;
            ofs.write(reinterpret_cast<const char*>(buf.data()), n);
            if (!ofs) {
                ofs.close();
                fs::remove(fsutf8::path_from_utf8(tmp_path), ec);
                return false;
            }
            pos += static_cast<uint64_t>(n);
        }
        ofs.flush();
        if (!ofs || pos != total) {
            ofs.close();
            fs::remove(fsutf8::path_from_utf8(tmp_path), ec);
            return false;
        }
    }

    return VolumeStore::atomic_replace_file(tmp_path, dest_path);
}

bool CasVfs::get_external_path(FileRef file, std::string& out_os_path) const {
    out_os_path.clear();
    for (int attempt = 0; attempt < 2; ++attempt) {
        bool need_rebind = false;
        std::string candidate_path;
        uint64_t expected_size = 0;
        {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!table_ || table_->files.empty()) return false;
            const uint32_t fi = lookup_locked(file);
            if (fi == FrontCodedPaths::kNotFound) return false;
            const auto it = table_->external_files.find(fi);
            if (it != table_->external_files.end()) {
                candidate_path = it->second.os_path;
                expected_size  = table_->file_raw_size(fi);
            } else if (attempt == 0 &&
                       ext_commit_epoch_.load(std::memory_order_acquire) != table_->bound_ext_epoch) {
                need_rebind = true;
            } else {
                return false;
            }
        }
        if (!candidate_path.empty()) {
            if (extstore::verify_external_file_size(candidate_path, expected_size)) {
                out_os_path = std::move(candidate_path);
                return true;
            }
            return false;
        }
        if (!need_rebind || !ensure_fresh_binding_for_missing()) return false;
    }
    return false;
}

bool CasVfs::ensure_external(FileRef file,
                             std::string& out_os_path,
                             VolumeStore::CommitError* out_error,
                             std::string* why) {
    out_os_path.clear();
    if (out_error != nullptr) *out_error = VolumeStore::CommitError{};
    auto fail = [&](VolumeStore::CommitFailure reason, int sys_e, std::string msg) {
        if (out_error != nullptr) {
            out_error->reason    = reason;
            out_error->sys_errno = sys_e;
        }
        if (why != nullptr) *why = std::move(msg);
        return false;
    };

    if (get_external_path(file, out_os_path)) {
        return true;
    }

    std::lock_guard<std::mutex> update_lock(update_mu_);
    if (init_failed_) {
        return fail(VolumeStore::CommitFailure::ExternalWrite, EIO,
                    "engine initialization failed");
    }

    uint64_t expected_view_epoch = 0;
    const auto virtual_path = file.path.empty() ? "FileId " + std::to_string(file.id) : std::string(file.path);
    FileId requested = kInvalidFileId;
    uint32_t file_key_id = 0;
    uint64_t raw_size = 0;
    Hash32 expected_hash{};
    std::string manifest_source;
    std::vector<PatchManifest> patches_copy;
    Key32 env_key{};

    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        if (!has_current_release_ || !table_ || table_->files.empty()) {
            return fail(VolumeStore::CommitFailure::None, 0, "no release is mounted");
        }
        const uint32_t fi = lookup_locked(file);
        if (fi == FrontCodedPaths::kNotFound) {
            return fail(VolumeStore::CommitFailure::None, 0,
                        "no readable file at path: " + virtual_path);
        }

        raw_size = table_->file_raw_size(fi);
        const auto ext_it = table_->external_files.find(fi);
        if (ext_it != table_->external_files.end() &&
            extstore::verify_external_file_size(ext_it->second.os_path, raw_size)) {
            out_os_path = ext_it->second.os_path;
            return true;
        }

        // Verify all chunks exist in VolumeStore/seed_dir before materializing.
        bool all_in_vol = true;
        for_each_file_chunk(*table_, fi, [&](uint32_t loc_or_miss, uint32_t, uint8_t) {
            if (!all_in_vol) return;
            uint32_t loc_idx = 0, miss_clen = 0;
            if (!table_->resolve_chunk_slot(loc_or_miss, loc_idx, miss_clen) ||
                !table_->chunk_locs[loc_idx].is_present()) {
                all_in_vol = false;
            }
        });
        if (!all_in_vol) {
            return fail(VolumeStore::CommitFailure::None, 0,
                        "chunks for '" + virtual_path + "' are missing from local storage");
        }

        expected_view_epoch = view_epoch_;
        requested = table_->file_id(fi);
        file_key_id         = table_->file_key_id(fi);
        manifest_source     = current_manifest_source_path_;
        expected_hash       = current_manifest_image_hash_;
        patches_copy        = applied_patches_;
        if (!keyring_.get_key(file_key_id, env_key)) {
            return fail(VolumeStore::CommitFailure::None, 0,
                        "envelope key for '" + virtual_path + "' is not in the keyring");
        }
    }

    // Resolve the FileEntry (including chunk_ids needed for file_fp) from the active manifest.
    if (manifest_source.empty()) {
        secure_zero(env_key.data(), env_key.size());
        return fail(VolumeStore::CommitFailure::InvalidTarget, 0,
                    "mounted manifest source path is unavailable");
    }
    Manifest base_manifest{};
    Hash32 disk_hash{};
    if (read_manifest_file_with_hash(cfg_, manifest_source, base_manifest, disk_hash) != ImageLoad::Loaded ||
        disk_hash != expected_hash) {
        secure_zero(env_key.data(), env_key.size());
        return fail(VolumeStore::CommitFailure::ExternalWrite, EIO,
                    "failed to read current_manifest.bin");
    }
    Manifest active_storage{};
    const Manifest* active = &base_manifest;
    if (!patches_copy.empty()) {
        ReleaseTarget t{};
        t.base    = std::move(base_manifest);
        t.patches = std::move(patches_copy);
        std::string mwhy;
        if (!t.resolve_merged(active_storage, &mwhy)) {
            secure_zero(env_key.data(), env_key.size());
            return fail(VolumeStore::CommitFailure::InvalidTarget, 0,
                        mwhy.empty() ? "failed to resolve mounted patch chain" : mwhy);
        }
        active = &active_storage;
    }

    ExtFileTarget eft{};
    bool found = false;
    for (const auto& sh : active->shards) {
        if (sh.key_id != file_key_id) continue;
        if (requested != kInvalidFileId &&
            (requested < sh.first_file_id || requested - sh.first_file_id >= sh.file_count)) continue;
        CompactEnvelopeData data;
        if (!open_shard_compact(sh, active->pack_table, env_key, data)) continue;
        auto it = requested != kInvalidFileId
            ? data.files.begin() + (requested - sh.first_file_id)
            : std::lower_bound(data.files.begin(), data.files.end(), file.path,
                [&](const CompactEnvelopeData::RawFile& rf, std::string_view path) {
                    return data.file_path(rf) < path;
                });
        if (it != data.files.end() && (requested != kInvalidFileId || data.file_path(*it) == file.path)) {
            eft.key_id       = data.key_id;
            eft.content_key  = data.content_key;
            eft.virtual_path = virtual_path;
            eft.raw_size     = it->raw_size;
            eft.fp16         = extstore::compute_file_fp16_compact(data, *it);
            eft.ext_name     = extstore::make_external_filename(data.key_id, eft.fp16, data.file_path(*it));
            eft.chunks       = build_compact_file_chunks(data, *it);
            found = true;
            break;
        }
    }
    secure_zero(env_key.data(), env_key.size());
    if (!found) {
        return fail(VolumeStore::CommitFailure::None, 0,
                    "file '" + virtual_path + "' not found in active manifest");
    }

    // Ensure volume index is loaded so assemble_external_file can read chunks via store_.
    if (!store_.ensure_index_loaded()) {
        return fail(VolumeStore::CommitFailure::ExternalWrite, EIO,
                    "failed to load local chunk index");
    }

    PromotedExtFile pef{};
    bool did_promote = false;
    VolumeStore::CommitError cerr{};
    const MountedExtChunkMap no_ext_chunks;
    const bool ok = assemble_external_file(cfg_.storage_dir, cfg_.seed_dir, store_, no_ext_chunks,
                                           eft, nullptr, false, &pef, &did_promote, &cerr);
    if (active_update_sessions_.load(std::memory_order_acquire) == 0) {
        store_.unload_index();
    }
    if (!ok) {
        std::string msg = "failed to materialize external file '" + virtual_path + "'";
        if (cerr.reason == VolumeStore::CommitFailure::CryptoOrCodec) {
            msg += ": chunk decryption or decompression failed";
        } else if (cerr.reason == VolumeStore::CommitFailure::ExternalWrite) {
            msg += ": external file I/O error";
            if (cerr.sys_errno != 0) msg += " (errno " + std::to_string(cerr.sys_errno) + ")";
        }
        return fail(cerr.reason, cerr.sys_errno, std::move(msg));
    }
    if (!did_promote) {
        return fail(VolumeStore::CommitFailure::None, 0,
                    "chunks for '" + virtual_path + "' are incomplete in local storage");
    }

    const uint64_t new_ext_epoch = ext_commit_epoch_.fetch_add(1, std::memory_order_acq_rel) + 1;
    out_os_path = pef.os_path;
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        if (table_ && view_epoch_ == expected_view_epoch) {
            const uint32_t fi = lookup_locked(file);
            if (fi != FrontCodedPaths::kNotFound && table_->file_raw_size(fi) == pef.raw_size) {
                FileTableSnapshot::ExternalFileMeta meta{};
                meta.ext_name = std::move(pef.ext_name);
                meta.os_path  = std::move(pef.os_path);
                meta.is_seed  = pef.is_seed;
                meta.chunks   = std::move(pef.chunks);
                table_->external_files[fi] = std::move(meta);
                table_->bound_ext_epoch    = new_ext_epoch;
                table_->table_generation   = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
            }
        }
    }
    return true;
}

GcStats CasVfs::run_gc(double compaction_threshold, uint32_t max_volumes,
                       const SyncFilter& keep_filter,
                       const std::vector<Manifest>& extra_live_manifests,
                       bool* out_rejected_busy) {
    if (out_rejected_busy != nullptr) *out_rejected_busy = false;
    std::lock_guard<std::mutex> update_lock(update_mu_);
    if (init_failed_) return {};
    if (manifest_persistence_uncertain_) return {};
    // Hold session_mu_ across the entire GC sweep (lock order: update_mu_ -> session_mu_ ->
    // state_mu_ -> VolumeStore::mu_). Releasing it after the check would let another thread call
    // begin_update_session() + compute_missing_chunks() against the pre-sweep index and plan
    // against chunks this pass is about to reclaim.
    std::lock_guard<std::mutex> session_lock(session_mu_);
    if (active_update_sessions_.load(std::memory_order_acquire) > 0) {
        if (out_rejected_busy != nullptr) *out_rejected_busy = true;
        return {};
    }

    CompiledFilter compiled(keep_filter);
    std::unordered_set<Hash32, Hash32Hash> live_hashes;
    std::unordered_set<VolumeStore::GcLocKey, VolumeStore::GcLocKeyHash> live_locs;
    std::unordered_map<std::string, uint64_t> live_ext_sizes;
    std::unordered_set<std::string> pending_ext_names;
    std::unordered_set<uint32_t> locked_ext_key_ids;

    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        if (has_current_release_ && !table_ && !rebuild_file_table_locked()) return {};

        // If chunks or external files were committed since the table was last bound, rebind first
        // so live_locs / live_ext_names see every kept file in the mounted table. Abort GC if the
        // on-disk manifest cannot be read rather than sweeping with an incomplete live set.
        if (has_current_release_ && table_ &&
            ((table_->has_missing_chunks && store_.commit_epoch() != table_->bound_commit_epoch) ||
             ext_commit_epoch_.load(std::memory_order_acquire) != table_->bound_ext_epoch)) {
            if (!rebuild_file_table_locked()) return {};
        }

        const extstore::ExtDirSnapshot ext_snap =
            extstore::scan_external_dirs(cfg_.storage_dir, cfg_.seed_dir);

        for (uint32_t kid : current_locked_keys_) locked_ext_key_ids.insert(kid);
        for (uint32_t kid : current_unreadable_keys_) locked_ext_key_ids.insert(kid);

        if (has_current_release_ && table_ && !table_->files.empty()) {
            const auto tag_mask = table_->tags.build_filter_mask(
                compiled.tags, compiled.exclude, compiled.all, compiled.exclude_only);

            // Never reclaim data based on a selector this view cannot resolve.
            for (FileId id : keep_filter.file_ids)
                if (table_->index_of(id) == kInvalidFileId) return {};
            if (!compiled.paths.empty() && table_->paths.empty() && !file_index_) return {};
            std::unordered_set<uint32_t> explicit_path_indices;
            if (!compiled.all && !compiled.paths.empty()) {
                for (const auto& p : compiled.paths) {
                    const uint32_t fi = lookup_locked(p);
                    if (fi != FrontCodedPaths::kNotFound) {
                        explicit_path_indices.insert(fi);
                        if (table_->paths.empty()) compiled.ids.insert(table_->file_id(fi));
                    }
                }
            }

            const uint32_t nfiles = static_cast<uint32_t>(table_->files.size());
            for (uint32_t fi = 0; fi < nfiles; ++fi) {
                bool keep = compiled.all || compiled.ids.count(table_->file_id(fi));
                if (!keep && !explicit_path_indices.empty() &&
                    explicit_path_indices.find(fi) != explicit_path_indices.end()) {
                    keep = true;
                }
                if (!keep) {
                    const uint32_t sid = table_->tags.resolve_set_id(fi, table_->files[fi].tag_set_id);
                    keep = (sid < tag_mask.size() && tag_mask[sid] != 0);
                }
                if (!keep) continue;

                // If this unlocked file is already completely materialized under ext/, keep its
                // external file alive and do NOT pin its chunks in vol_XXXX.dat (unless another
                // non-external file, locked envelope, extra_live_manifest, or open handle needs them).
                const auto ext_it = table_->external_files.find(fi);
                const uint64_t expected_rsize = table_->file_raw_size(fi);
                if (ext_it != table_->external_files.end() &&
                    extstore::verify_external_file_size(ext_it->second.os_path, expected_rsize)) {
                    live_ext_sizes[ext_it->second.ext_name] = expected_rsize;
                    continue;
                }

                for_each_file_chunk(*table_, fi, [&](uint32_t loc_or_miss, uint32_t, uint8_t) {
                    uint32_t loc_idx = 0, miss_clen = 0;
                    if (!table_->resolve_chunk_slot(loc_or_miss, loc_idx, miss_clen)) return;
                    bool present = false, is_seed = false;
                    uint32_t vol_id = 0, comp_len = 0;
                    uint64_t offset = 0;
                    table_->resolve_loc(loc_idx, present, is_seed, vol_id, offset, comp_len);
                    if (present && !is_seed) {
                        live_locs.insert(VolumeStore::GcLocKey{vol_id, offset});
                    }
                });
            }
        }

        // Reload current_manifest.bin when there are locked/unreadable shards, an active
        // unpersisted runtime patch overlay, or in-progress .part files that may belong to the
        // mounted release (to keep resumable downloads alive).
        const bool chain_on_release = has_current_release_ && !applied_patches_.empty();
        const bool need_disk_manifest =
            has_current_release_ &&
            (!current_locked_keys_.empty() || !current_unreadable_keys_.empty() ||
             chain_on_release || ext_snap.has_any_parts());

        if (need_disk_manifest) {
            Manifest base_manifest{};
            if (!load_current_manifest_locked(base_manifest)) return {};

            Manifest active_storage{};
            const Manifest* active = &base_manifest;
            if (chain_on_release) {
                ReleaseTarget t{};
                t.base    = base_manifest;
                t.patches = applied_patches_;
                if (!t.resolve_merged(active_storage, nullptr)) {
                    // Abort GC conservatively rather than sweeping with an unresolvable overlay.
                    return {};
                }
                active = &active_storage;
            }

            // Protect every locked or unreadable shard in the active (merged) manifest, and
            // collect pending .part targets for kept unlocked files when parts exist.
            for (const auto& sh : active->shards) {
                Key32 key{};
                const bool locked = !keyring_.get_key(sh.key_id, key);
                if (locked || current_unreadable_keys_.find(sh.key_id) !=
                                  current_unreadable_keys_.end()) {
                    secure_zero(key.data(), key.size());
                    locked_ext_key_ids.insert(sh.key_id);
                    for (const auto& dp : sh.download_plan) live_hashes.insert(dp.chunk_id);
                    continue;
                }
                if (ext_snap.has_any_parts()) {
                    std::vector<FileEntry> entries;
                    const bool opened_ok = open_shard(sh, key, entries);
                    secure_zero(key.data(), key.size());
                    if (!opened_ok) {
                        locked_ext_key_ids.insert(sh.key_id);
                        for (const auto& dp : sh.download_plan) live_hashes.insert(dp.chunk_id);
                        continue;
                    }
                    for (const auto& fe : entries) {
                        if (!compiled.matches(fe)) continue;
                        const auto fp16 = extstore::compute_file_fp16(
                            fe.raw_size, fe.chunks.data(), fe.chunks.size());
                        const std::string ename =
                            extstore::make_external_filename(sh.key_id, fp16, sh.stores_paths() ? fe.virtual_path : "_" + fe.external_suffix);
                        if (ext_snap.part_meta_names.find(ename) != ext_snap.part_meta_names.end() &&
                            live_ext_sizes.find(ename) == live_ext_sizes.end()) {
                            pending_ext_names.insert(ename);
                        }
                    }
                } else {
                    secure_zero(key.data(), key.size());
                }
            }

            // When an unpersisted runtime patch overlay is active, also keep the on-disk base
            // release's chunks (or ready ext/ files) alive so a restart back to
            // current_manifest.bin never loses data.
            if (chain_on_release) {
                for (const auto& sh : base_manifest.shards) {
                    Key32 key{};
                    if (!keyring_.get_key(sh.key_id, key)) {
                        locked_ext_key_ids.insert(sh.key_id);
                        for (const auto& dp : sh.download_plan) live_hashes.insert(dp.chunk_id);
                        continue;
                    }
                    std::vector<FileEntry> entries;
                    const bool opened_ok = open_shard(sh, key, entries);
                    secure_zero(key.data(), key.size());
                    if (!opened_ok) {
                        locked_ext_key_ids.insert(sh.key_id);
                        for (const auto& dp : sh.download_plan) live_hashes.insert(dp.chunk_id);
                        continue;
                    }
                    for (const auto& fe : entries) {
                        // Target IDs cannot be applied to the rollback base. Keep it intact
                        // until the overlay has been persisted or reverted.
                        if (compiled.ids.empty() && !compiled.matches(fe)) continue;
                        if (ext_snap.has_any_ready()) {
                            const auto fp16 = extstore::compute_file_fp16(
                                fe.raw_size, fe.chunks.data(), fe.chunks.size());
                            const std::string ename =
                                extstore::make_external_filename(sh.key_id, fp16, sh.stores_paths() ? fe.virtual_path : "_" + fe.external_suffix);
                            if (ext_snap.find_ready(ename, fe.raw_size) != nullptr) {
                                live_ext_sizes[ename] = fe.raw_size;
                                continue;
                            }
                        }
                        for (const auto& c : fe.chunks) live_hashes.insert(c.chunk_id);
                    }
                }
            }
        }

        // Pin chunks and external files held by any currently open VirtualFileHandle (even from
        // evicted versions or unsubscribed tags).
        std::vector<std::shared_ptr<OpenEntryBox>> live_boxes;
        {
            std::lock_guard<std::mutex> guard(open_pins_mu_);
            auto expired = std::remove_if(open_pins_.begin(), open_pins_.end(),
                [&](const std::weak_ptr<OpenEntryBox>& weak) {
                    auto box = weak.lock();
                    if (!box) return true;
                    live_boxes.push_back(std::move(box));
                    return false;
                });
            open_pins_.erase(expired, open_pins_.end());
        }
        for (const auto& box : live_boxes) {
            if (box->is_external) {
                if (!box->ext_name.empty()) live_ext_sizes[box->ext_name] = box->entry.raw_size;
                continue;
            }
            for (const auto& c : box->chunks) {
                if (c.present && !c.is_seed) {
                    live_locs.insert(VolumeStore::GcLocKey{c.vol_id, c.offset});
                }
            }
        }

        const bool inspect_extra_ext = ext_snap.has_any_ready() || ext_snap.has_any_parts();
        for (const auto& m : extra_live_manifests) {
            m.for_each_plan_entry(
                [&](const DownloadPlanEntry& dp) { live_hashes.insert(dp.chunk_id); });
            if (!inspect_extra_ext) continue;
            for (const auto& sh : m.shards) {
                Key32 key{};
                if (!keyring_.get_key(sh.key_id, key)) {
                    locked_ext_key_ids.insert(sh.key_id);
                    continue;
                }
                CompactEnvelopeData data;
                const bool opened_ok = open_shard_compact(sh, m.pack_table, key, data);
                secure_zero(key.data(), key.size());
                if (!opened_ok) {
                    locked_ext_key_ids.insert(sh.key_id);
                    continue;
                }
                for (const auto& rf : data.files) {
                    const auto fp16 = extstore::compute_file_fp16_compact(data, rf);
                    const std::string ename =
                        extstore::make_external_filename(sh.key_id, fp16, data.file_path(rf));
                    if (ext_snap.find_ready(ename, rf.raw_size) != nullptr) {
                        live_ext_sizes[ename] = rf.raw_size;
                    } else if (ext_snap.part_meta_names.find(ename) !=
                               ext_snap.part_meta_names.end()) {
                        pending_ext_names.insert(ename);
                    }
                }
            }
        }

        std::vector<VolumeStore::GcRelocation> relocations;
        std::unordered_set<VolumeStore::GcLocKey, VolumeStore::GcLocKeyHash> deleted_locs;
        GcStats stats = store_.run_gc_with_locs(
            live_hashes, live_locs, compaction_threshold, max_volumes,
            &relocations, &deleted_locs);

        // Apply relocations and deletions in place to the mounted table and all open handles.
        if (!relocations.empty() || !deleted_locs.empty()) {
            std::unordered_map<VolumeStore::GcLocKey, VolumeStore::GcRelocation,
                               VolumeStore::GcLocKeyHash> reloc_map;
            reloc_map.reserve(relocations.size());
            for (const auto& r : relocations) {
                reloc_map.emplace(VolumeStore::GcLocKey{r.old_vol_id, r.old_offset}, r);
            }

            if (table_ && !table_->chunk_locs.empty()) {
                const uint32_t nlocs = static_cast<uint32_t>(table_->chunk_locs.size());
                for (uint32_t li = 0; li < nlocs; ++li) {
                    bool present = false, is_seed = false;
                    uint32_t vol_id = 0, comp_len = 0;
                    uint64_t offset = 0;
                    table_->resolve_loc(li, present, is_seed, vol_id, offset, comp_len);
                    if (!present || is_seed) continue;

                    const VolumeStore::GcLocKey key{vol_id, offset};
                    const auto rit = reloc_map.find(key);
                    if (rit != reloc_map.end()) {
                        table_->set_loc(li, true, rit->second.new_is_seed,
                                        rit->second.new_vol_id, rit->second.new_offset, comp_len);
                    } else if (deleted_locs.find(key) != deleted_locs.end()) {
                        table_->chunk_locs[li].mark_missing();
                        table_->has_missing_chunks = true;
                    }
                }
            }

            for (const auto& box : live_boxes) {
                if (box->is_external) continue;
                for (auto& c : box->chunks) {
                    if (!c.present || c.is_seed) continue;
                    const VolumeStore::GcLocKey key{c.vol_id, c.offset};
                    const auto rit = reloc_map.find(key);
                    if (rit != reloc_map.end()) {
                        c.is_seed = rit->second.new_is_seed;
                        c.vol_id  = rit->second.new_vol_id;
                        c.offset  = rit->second.new_offset;
                    } else if (deleted_locs.find(key) != deleted_locs.end()) {
                        c.present = false;
                    }
                }
            }

            cache_.clear();
        }

        // Sweep <storage_dir>/ext/:
        //   1. Remove dead finalized files (and writable copies already served by seed_dir/ext/).
        //      Conservatively keep files belonging to locked/unreadable key_ids.
        //   2. Remove orphan .part / .part.meta files not belonging to any live pending target.
        //   3. Tolerate EACCES/EBUSY (e.g. external player holding a handle on Windows).
        bool any_ext_removed = false;
        std::unordered_set<std::string> removed_ext_names;
        std::unordered_set<std::string> moved_to_seed_names;

        for (const auto& kv : ext_snap.writable_ready) {
            const std::string& ename = kv.first;
            const uint64_t wsize = kv.second.file_size;

            const auto lit = live_ext_sizes.find(ename);
            const auto sit = ext_snap.seed_ready.find(ename);
            const bool duplicated_in_seed =
                (sit != ext_snap.seed_ready.end() && sit->second.file_size == wsize);
            const bool mismatched_corrupt =
                (lit != live_ext_sizes.end() && lit->second != wsize);

            bool should_remove = false;
            if (duplicated_in_seed || mismatched_corrupt) {
                should_remove = true;
            } else {
                uint32_t kid = 0;
                const bool known_kid = extstore::parse_external_filename_key_id(ename, kid);
                if (known_kid && locked_ext_key_ids.find(kid) != locked_ext_key_ids.end()) {
                    should_remove = false;
                } else if (lit == live_ext_sizes.end()) {
                    should_remove = true;
                }
            }

            if (should_remove) {
                uint64_t freed = 0;
                bool busy = false;
                const std::string full = extstore::ext_file_path(cfg_.storage_dir, ename);
                if (extstore::try_remove_ext_file(full, &freed, &busy)) {
                    (void)extstore::try_remove_ext_file(full + ".auth.bin");
                    stats.bytes_reclaimed += freed;
                    any_ext_removed = true;
                    if (duplicated_in_seed) {
                        moved_to_seed_names.insert(ename);
                    } else if (!mismatched_corrupt) {
                        removed_ext_names.insert(ename);
                    }
                }
            }
        }

        // Clean up orphan .part and .part.meta files.
        std::unordered_set<std::string> all_part_bases = ext_snap.part_names;
        all_part_bases.insert(ext_snap.part_meta_names.begin(), ext_snap.part_meta_names.end());
        for (const auto& base : all_part_bases) {
            bool keep_part = false;
            uint32_t kid = 0;
            if (extstore::parse_external_filename_key_id(base, kid) &&
                locked_ext_key_ids.find(kid) != locked_ext_key_ids.end()) {
                keep_part = true;
            } else if (pending_ext_names.find(base) != pending_ext_names.end() &&
                       live_ext_sizes.find(base) == live_ext_sizes.end()) {
                extstore::PartMeta pm{};
                if (extstore::load_part_meta(extstore::ext_meta_path(cfg_.storage_dir, base), pm)) {
                    keep_part = true;
                }
            }
            if (!keep_part) {
                uint64_t freed = 0;
                if (extstore::try_remove_ext_file(extstore::ext_part_path(cfg_.storage_dir, base),
                                                  &freed, nullptr)) {
                    stats.bytes_reclaimed += freed;
                    any_ext_removed = true;
                }
                freed = 0;
                if (extstore::try_remove_ext_file(extstore::ext_meta_path(cfg_.storage_dir, base),
                                                  &freed, nullptr)) {
                    stats.bytes_reclaimed += freed;
                    any_ext_removed = true;
                }
            }
        }

        for (const auto& tmp_name : ext_snap.stale_tmp_names) {
            uint64_t freed = 0;
            if (extstore::try_remove_ext_file(extstore::ext_file_path(cfg_.storage_dir, tmp_name),
                                              &freed, nullptr)) {
                stats.bytes_reclaimed += freed;
                any_ext_removed = true;
            }
        }

        if (any_ext_removed) {
            (void)VolumeStore::fsync_directory(extstore::ext_dir_path(cfg_.storage_dir));
        }

        // Keep mounted table_->external_files consistent with swept/rebound files.
        if (table_ && !table_->external_files.empty() &&
            (!removed_ext_names.empty() || !moved_to_seed_names.empty())) {
            bool table_ext_changed = false;
            for (auto it = table_->external_files.begin(); it != table_->external_files.end();) {
                if (!it->second.is_seed &&
                    removed_ext_names.find(it->second.ext_name) != removed_ext_names.end()) {
                    it = table_->external_files.erase(it);
                    table_->has_missing_chunks = true;
                    table_ext_changed = true;
                } else if (!it->second.is_seed &&
                           moved_to_seed_names.find(it->second.ext_name) !=
                               moved_to_seed_names.end()) {
                    it->second.os_path = extstore::ext_file_path(cfg_.seed_dir, it->second.ext_name);
                    it->second.is_seed = true;
                    table_ext_changed = true;
                    ++it;
                } else {
                    ++it;
                }
            }
            if (table_ext_changed) {
                table_->table_generation = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
            }
        }

        clear_rebind_hints();

        if (active_update_sessions_.load(std::memory_order_acquire) == 0 &&
            table_ && !table_->files.empty()) {
            store_.unload_index();
        }
        return stats;
    }
}

bool CasVfs::scrub_external_locked(const std::vector<CompactEnvelopeData>& shards,
                                    ScrubStats& stats) const {
    // A truncated file may have been rejected at mount time, so enumerate the manifest.
    const auto ext = extstore::scan_external_dirs(cfg_.storage_dir, {});
    if (ext.writable_ready.empty()) return true;
    std::unordered_set<std::string> checked;
    for (const auto& env : shards) {
        for (const auto& rf : env.files) {
            const auto fp = extstore::compute_file_fp16_compact(env, rf);
            const auto name = extstore::make_external_filename(env.key_id, fp, env.file_path(rf));
            const auto it = ext.writable_ready.find(name);
            if (it == ext.writable_ready.end() || !checked.insert(name).second) continue;
            const auto& path = it->second.os_path;
            extstore::PartMeta auth;
            if (it->second.file_size == rf.raw_size &&
                (!rf.raw_size || (extstore::load_part_meta(path + ".auth.bin", auth) &&
                 extstore::verify_external_chunks(path, env.content_key,
                                                  build_compact_file_chunks(env, rf), auth)))) continue;
            if (!extstore::try_remove_ext_file(path)) return false;
            (void)extstore::try_remove_ext_file(path + ".auth.bin");
            ++stats.ext_files_removed;
            for (const auto& weak : open_pins_) {
                if (auto box = weak.lock(); box && box->ext_os_path == path) box->invalidated = true;
            }
        }
    }
    if (!stats.ext_files_removed) return true;
    ext_commit_epoch_.fetch_add(1, std::memory_order_acq_rel);
    return VolumeStore::fsync_directory(extstore::ext_dir_path(cfg_.storage_dir));
}

// state_mu_ is exclusive here. Preserve healthy pins (including previous versions), but
// never let a handle keep reading an offset a future append may reuse.
bool CasVfs::refresh_after_repair_locked(ScrubStats* scrub) {
    cache_.clear();
    std::unordered_set<VolumeStore::GcLocKey, VolumeStore::GcLocKeyHash> missing;
    for (const auto& weak : open_pins_) {
        if (auto box = weak.lock()) {
            for (const auto& c : box->chunks) {
                if (c.present && !c.is_seed) missing.insert({c.vol_id, c.offset});
            }
        }
    }
    store_.exclude_indexed_locations(missing);
    for (const auto& weak : open_pins_) {
        if (auto box = weak.lock()) {
            for (auto& c : box->chunks) {
                if (!c.is_seed && missing.count({c.vol_id, c.offset})) c.present = false;
            }
        }
    }
    if (has_current_release_ && !rebuild_file_table_locked(scrub)) {
        discard_file_table_locked();
        return false;
    }
    return true;
}

bool CasVfs::rebuild_index() {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    const bool ok = store_.rebuild_index_from_volumes();
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    return refresh_after_repair_locked(nullptr) && ok;
}

bool CasVfs::scrub_store(ScrubStats& out_stats,
                         const std::function<bool(const ScrubProgress&)>& progress_cb,
                         bool* out_rejected_busy,
                         bool* out_cancelled) {
    out_stats = ScrubStats{};
    if (out_rejected_busy != nullptr) *out_rejected_busy = false;
    if (out_cancelled != nullptr) *out_cancelled = false;

    std::unique_lock<std::mutex> update_lock(update_mu_);
    if (init_failed_) return false;
    // Match run_gc() lock order strictly: update_mu_ -> session_mu_ -> state_mu_ -> VolumeStore::mu_.
    std::unique_lock<std::mutex> session_lock(session_mu_);
    if (active_update_sessions_.load(std::memory_order_acquire) > 0) {
        if (out_rejected_busy != nullptr) *out_rejected_busy = true;
        return false;
    }

    // VolumeStore releases its own lock and checks the mutation epoch around this callback.
    std::function<bool(const ScrubProgress&)> report;
    if (progress_cb) {
        report = [&](const ScrubProgress& p) {
            session_lock.unlock();
            update_lock.unlock();
            const bool proceed = progress_cb(p);
            update_lock.lock();
            session_lock.lock();
            if (in_update_session()) {
                if (out_rejected_busy) *out_rejected_busy = true;
                return false;
            }
            return proceed;
        };
    }
    const uint64_t before = store_.commit_epoch();
    const bool ok = store_.scrub_volumes(out_stats, report, out_cancelled);
    if (!ok && before == store_.commit_epoch()) return false;
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    return refresh_after_repair_locked(ok ? &out_stats : nullptr) && ok;
}

size_t CasVfs::indexed_chunk_count() const {
    return store_.chunk_count();
}

size_t CasVfs::tracked_snapshot_count() const {
    std::lock_guard<std::mutex> guard(open_pins_mu_);
    size_t alive = 0;
    for (const auto& w : open_pins_) {
        if (!w.expired()) ++alive;
    }
    return alive;
}

uint32_t CasVfs::current_version() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return has_current_release_ ? current_version_ : 0;
}

} // namespace casvfs
