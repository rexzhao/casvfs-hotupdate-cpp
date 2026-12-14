#include "casvfs/vfs.hpp"
#include "casvfs/casvfs_c.h"
#include "compact_file_table.hpp"
#include "fs_utf8.hpp"
#include "bin_io.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/path_layout.hpp"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <set>
#include <sstream>

namespace fs = std::filesystem;

namespace casvfs {

namespace {

std::string current_manifest_path(const std::string& storage_dir) {
    return storage_dir + "/current_manifest.bin";
}

bool patches_contiguous_on_base(const Manifest& base, const std::vector<PatchManifest>& patches,
                                std::string* why = nullptr) {
    std::unordered_map<uint32_t, uint32_t> expected;
    expected.reserve(base.submanifests.size());
    for (const auto& sm : base.submanifests) {
        expected[sm.key_id] = sm.sub_version;
    }
    for (const auto& p : patches) {
        const auto it = expected.find(p.key_id);
        if (it == expected.end()) {
            if (why) {
                *why = "patch p" + std::to_string(p.patch_id) + " targets key_id=" +
                       std::to_string(p.key_id) + " which is absent from the base release";
            }
            return false;
        }
        if (p.base_version != it->second) {
            if (why) {
                *why = "patch p" + std::to_string(p.patch_id) + " for key_id=" +
                       std::to_string(p.key_id) + " applies to v" +
                       std::to_string(p.base_version) + " but the chain is at v" +
                       std::to_string(it->second);
            }
            return false;
        }
        if (p.target_version == p.base_version) {
            if (why) *why = "patch target_version must differ from base_version";
            return false;
        }
        it->second = p.target_version;
    }
    return true;
}

enum class ManifestLoad { Missing, Loaded, Unreadable };

ManifestLoad read_manifest_file_with_hash(const std::string& path, Manifest& out, Hash32& out_hash) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) {
        std::error_code ec;
        if (!fs::exists(fsutf8::path_from_utf8(path), ec) && !ec) return ManifestLoad::Missing;
        return ManifestLoad::Unreadable;
    }
    const std::streamoff sz = ifs.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > kMaxManifestFileBytes) return ManifestLoad::Unreadable;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz))) {
        return ManifestLoad::Unreadable;
    }
    if (!deserialize_manifest(buf.data(), buf.size(), out)) return ManifestLoad::Unreadable;
    out_hash = blake3_hash(buf.data(), buf.size());
    return ManifestLoad::Loaded;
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
    for (size_t i = 0; i < manifest.submanifests.size(); ++i) {
        if (i != 0) out += ", ";
        out += std::to_string(manifest.submanifests[i].key_id);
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

} // namespace

bool ReleaseTarget::validate(std::string* why) const {
    auto fail = [&](std::string msg) {
        if (why) *why = std::move(msg);
        return false;
    };
    if (base.version == 0 && (!has_target_root || target_root.version == 0)) {
        return fail("the target has no base release");
    }
    if (!patches_contiguous_on_base(base, patches, why)) {
        return false;
    }
    if (has_target_root) {
        std::unordered_set<uint32_t> patched_keys;
        for (const auto& p : patches) patched_keys.insert(p.key_id);

        if (base.submanifests.size() != target_root.submanifests.size()) {
            // Find the specific missing or unexpected key_id for a clear error message.
            for (const auto& ref : target_root.submanifests) {
                if (base.find_submanifest(ref.key_id) == nullptr) {
                    return fail("missing submanifest for key_id=" + std::to_string(ref.key_id) +
                                " required by root manifest");
                }
            }
            return fail("target contains extra submanifest not listed in root manifest");
        }
        for (const auto& ref : target_root.submanifests) {
            const SubManifest* sub = base.find_submanifest(ref.key_id);
            if (sub == nullptr) {
                return fail("missing submanifest for key_id=" + std::to_string(ref.key_id) +
                            " required by root manifest");
            }
            if (patched_keys.find(ref.key_id) != patched_keys.end()) {
                const uint32_t tip_sub = tip_sub_version(ref.key_id);
                if (tip_sub != ref.sub_version) {
                    return fail("patch chain for key_id=" + std::to_string(ref.key_id) +
                                " ends at sub_version=" + std::to_string(tip_sub) +
                                " but root manifest requires sub_version=" +
                                std::to_string(ref.sub_version));
                }
            } else {
                if (sub->sub_version != ref.sub_version) {
                    return fail("submanifest for key_id=" + std::to_string(ref.key_id) +
                                " has sub_version=" + std::to_string(sub->sub_version) +
                                " but root manifest requires sub_version=" +
                                std::to_string(ref.sub_version));
                }
                if ((sub->local_flags & kLocalSubFlagMerged) == 0) {
                    const std::vector<uint8_t> raw = serialize_submanifest(*sub);
                    if (raw.size() != ref.sub_bytes ||
                        blake3_hash(raw.data(), raw.size()) != ref.sub_blake3) {
                        return fail("submanifest for key_id=" + std::to_string(ref.key_id) +
                                    " does not match root manifest digest");
                    }
                }
            }
        }
    }
    return true;
}

bool ReleaseTarget::is_contiguous() const {
    return validate(nullptr);
}

CasVfs::CasVfs(const VfsConfig& cfg)
    : cfg_(cfg),
      store_(VolumeStoreConfig{cfg.storage_dir, cfg.max_volume_size, cfg.seed_dir}),
      cache_(cfg.lru_cache_bytes),
      table_(std::make_shared<FileTableSnapshot>()) {}

CasVfs::~CasVfs() = default;

bool CasVfs::load_current_manifest_locked(Manifest& out) const {
    if (!has_current_release_ || current_manifest_source_path_.empty()) return false;
    return load_manifest_file(current_manifest_source_path_, out);
}

bool CasVfs::init() {
    bool store_ok = store_.init();

    std::lock_guard<std::mutex> update_lock(update_mu_);
    auto fail = [this]() {
        init_failed_ = true;
        return false;
    };
    if (!store_ok) return fail();

    Manifest next_release{};
    Hash32 next_hash{};
    std::string next_source_path;
    bool has_next_release = false;
    bool persistence_uncertain = false;
    {
        const std::string p = current_manifest_path(cfg_.storage_dir);
        const ManifestLoad st = read_manifest_file_with_hash(p, next_release, next_hash);
        if (st == ManifestLoad::Unreadable) return fail();
        if (st == ManifestLoad::Loaded) {
            has_next_release = true;
            next_source_path = p;
        }
    }

    if (!cfg_.seed_dir.empty()) {
        Manifest seed_release{};
        Hash32 seed_hash{};
        const std::string seed_p = current_manifest_path(cfg_.seed_dir);
        const ManifestLoad seed_st = read_manifest_file_with_hash(seed_p, seed_release, seed_hash);
        if (seed_st == ManifestLoad::Unreadable) return fail();

        bool adopt_seed = false;
        if (seed_st == ManifestLoad::Loaded) {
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
        applied_patch_unreadable_keys_.clear();
        if (has_current_release_) {
            rebuild_file_table_from_manifest_locked(next_release);
        } else {
            publish_compact_layers_locked({});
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
    if (has_current_release_) {
        rebuild_file_table_locked();
    }
}

void CasVfs::remove_key(uint32_t key_id) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    ++view_epoch_;
    ++key_epochs_[key_id];
    keyring_.remove_key(key_id);
    cache_.clear();
    if (has_current_release_) {
        rebuild_file_table_locked();
    }
}

std::vector<uint32_t> CasVfs::key_ids() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    auto ids = keyring_.list_key_ids();
    std::sort(ids.begin(), ids.end());
    return ids;
}

bool CasVfs::rebuild_file_table_locked() const {
    if (!has_current_release_) {
        publish_compact_layers_locked({});
        return true;
    }
    Manifest base_manifest{};
    if (!load_current_manifest_locked(base_manifest)) {
        // Keep the previous table intact on a transient disk-read error rather than wiping it
        // (which would make a subsequent GC treat all live chunks as garbage).
        return false;
    }
    rebuild_file_table_from_manifest_locked(base_manifest);
    return true;
}

void CasVfs::rebuild_file_table_from_manifest_locked(const Manifest& base_manifest) const {
    std::vector<CompactOpenedLayer> layers;
    current_unreadable_keys_.clear();
    current_locked_keys_.clear();

    if (has_current_release_) {
        CompactOpenedLayer base;
        for (const auto& sub : base_manifest.submanifests) {
            Key32 k{};
            if (!keyring_.get_key(sub.key_id, k)) {
                base.locked_keys.insert(sub.key_id);
                continue;
            }
            CompactEnvelopeData data;
            if (!open_submanifest_compact(sub, k, data)) {
                current_unreadable_keys_.insert(sub.key_id);
                base.unreadable_keys.insert(sub.key_id);
                continue;
            }
            base.envelopes.push_back(std::move(data));
        }
        layers.push_back(std::move(base));

        if (!applied_patches_.empty() &&
            patches_contiguous_on_base(base_manifest, applied_patches_)) {
            for (const auto& patch : applied_patches_) {
                CompactOpenedLayer layer;
                layer.is_patch     = true;
                layer.patch_key_id = patch.key_id;
                Key32 key{};
                if (!keyring_.get_key(patch.key_id, key)) {
                    layer.locked_keys.insert(patch.key_id);
                } else {
                    CompactEnvelopeData data;
                    if (!open_patch_envelope_compact(patch, key, layer.tombstones, data)) {
                        layer.unreadable_keys.insert(patch.key_id);
                    } else {
                        layer.envelopes.push_back(std::move(data));
                    }
                }
                layers.push_back(std::move(layer));
            }
        }
    }
    publish_compact_layers_locked(std::move(layers));
}

void CasVfs::clear_rebind_hints() const {
    std::lock_guard<std::mutex> guard(rebind_hints_mu_);
    rebind_hints_.clear();
    rebind_hints_gen_ = 0;
}

std::shared_ptr<FileTableSnapshot> CasVfs::build_snapshot_from_layers(
    const std::vector<CompactOpenedLayer>& layers,
    std::map<uint32_t, Hash32>* out_env_hashes) const {
    auto snap = std::make_shared<FileTableSnapshot>();
    snap->bound_commit_epoch = store_.commit_epoch();

    if (layers.empty()) return snap;

    // Collect final surviving files as CompactFileRef sorted by virtual_path.
    std::vector<CompactFileRef> final_files;
    if (layers.size() == 1 && layers[0].envelopes.size() == 1) {
        const auto& env = layers[0].envelopes[0];
        const uint32_t n = static_cast<uint32_t>(env.files.size());
        final_files.resize(n);
        for (uint32_t i = 0; i < n; ++i) {
            final_files[i] = CompactFileRef{&env, i};
        }
    } else {
        size_t est = 0;
        for (const auto& layer : layers) {
            for (const auto& env : layer.envelopes) est += env.files.size();
        }
        std::unordered_map<std::string_view, CompactFileRef> merged;
        merged.reserve(est);
        for (const auto& layer : layers) {
            if (layer.is_patch) {
                for (const auto& del : layer.tombstones) {
                    const auto it = merged.find(std::string_view(del));
                    if (it != merged.end() && it->second.env->key_id == layer.patch_key_id) {
                        merged.erase(it);
                    }
                }
            }
            for (const auto& env : layer.envelopes) {
                const uint32_t n = static_cast<uint32_t>(env.files.size());
                for (uint32_t i = 0; i < n; ++i) {
                    const std::string_view p = env.file_path(env.files[i]);
                    merged[p] = CompactFileRef{&env, i};
                }
            }
        }
        final_files.reserve(merged.size());
        for (const auto& kv : merged) {
            final_files.push_back(kv.second);
        }
    }

    if (final_files.empty()) return snap;

    std::sort(final_files.begin(), final_files.end(),
              [](const CompactFileRef& a, const CompactFileRef& b) {
                  return a.env->file_path(a.env->files[a.file_idx]) <
                         b.env->file_path(b.env->files[b.file_idx]);
              });

    // 1. Canonical content hashes (only when requested, skipped on pure chunk-location rebinds).
    if (out_env_hashes != nullptr) {
        if (layers.size() == 1 && layers[0].envelopes.size() == 1) {
            const uint32_t kid = layers[0].envelopes[0].key_id;
            (*out_env_hashes)[kid] = compute_compact_envelope_content_hash(kid, final_files);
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

    // 2. Build P1 Front-Coded sorted path store.
    {
        std::vector<std::string_view> path_views;
        path_views.reserve(final_files.size());
        for (const auto& ref : final_files) {
            path_views.push_back(ref.env->file_path(ref.env->files[ref.file_idx]));
        }
        snap->paths.build(path_views);
    }

    // 3. Map each unique envelope key_id -> content_key slot, and pre-remap each envelope's
    //    local tag IDs into the global CompactTagStore (zero per-file string hashing).
    std::unordered_map<uint32_t, uint32_t> key_id_to_slot;
    std::unordered_map<const CompactEnvelopeData*, uint32_t> env_to_key_slot;
    std::unordered_map<const CompactEnvelopeData*, std::vector<uint16_t>> env_tag_remaps;
    CompactTagStore::Builder tag_builder(snap->tags);

    for (const auto& layer : layers) {
        for (const auto& env : layer.envelopes) {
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
            env_to_key_slot.emplace(&env, slot);

            std::vector<uint16_t> remap;
            remap.reserve(env.tag_names.size());
            for (const auto& t : env.tag_names) {
                remap.push_back(snap->tags.intern_tag(t));
            }
            env_tag_remaps.emplace(&env, std::move(remap));
        }
    }

    // 4. Bind chunks directly to VolumeStore locations (or missing_comp_lens) and pack files.
    const uint32_t nfiles = static_cast<uint32_t>(final_files.size());
    snap->files.resize(nfiles);

    size_t est_multi_files = 0;
    size_t est_multi_chunks = 0;
    size_t est_total_plan = 0;
    for (const auto& layer : layers) {
        for (const auto& env : layer.envelopes) {
            if (env.download_plan) est_total_plan += env.download_plan->size();
        }
    }
    for (const auto& ref : final_files) {
        const uint32_t cc = ref.env->files[ref.file_idx].chunk_count;
        if (cc > 1) {
            ++est_multi_files;
            est_multi_chunks += cc;
        }
    }
    snap->multi_spans.reserve(est_multi_files + 1u);
    snap->multi_chunks.reserve(est_multi_chunks);

    std::unordered_map<Hash32, uint32_t, Hash32Hash> chunk_bind_map;
    chunk_bind_map.reserve(est_total_plan);

    auto bind_chunk = [&](const DownloadPlanEntry& dp) -> uint32_t {
        auto it = chunk_bind_map.find(dp.chunk_id);
        if (it != chunk_bind_map.end()) return it->second;
        bool is_seed = false;
        IndexRecord rec{};
        uint32_t encoded = 0;
        if (store_.lookup_any(dp.chunk_id, is_seed, rec)) {
            const uint32_t loc_idx = static_cast<uint32_t>(snap->chunk_locs.size());
            snap->chunk_locs.push_back(CompactChunkLoc{});
            snap->set_loc(loc_idx, true, is_seed, rec.vol_id, rec.offset, dp.comp_len);
            encoded = loc_idx;
        } else {
            const uint32_t miss_idx = static_cast<uint32_t>(snap->missing_comp_lens.size());
            snap->missing_comp_lens.push_back(dp.comp_len);
            snap->has_missing_chunks = true;
            encoded = CompactChunkRef::kMissingBit | miss_idx;
        }
        chunk_bind_map.emplace(dp.chunk_id, encoded);
        return encoded;
    };

    std::vector<uint16_t> tag_scratch;
    for (uint32_t fi = 0; fi < nfiles; ++fi) {
        const auto& ref = final_files[fi];
        const auto& env = *ref.env;
        const auto& rf  = env.files[ref.file_idx];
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

        const uint32_t kslot = env_to_key_slot[&env];
        uint8_t kslot_field = 0;
        if (kslot < CompactFileRecord::kKeySlotMask) {
            kslot_field = static_cast<uint8_t>(kslot);
        } else {
            kslot_field = CompactFileRecord::kKeySlotMask;
            snap->key_slot_overflow[fi] = kslot;
        }

        tag_scratch.clear();
        if (rf.tag_count > 0) {
            const auto& remap = env_tag_remaps[&env];
            tag_scratch.reserve(rf.tag_count);
            for (uint16_t j = 0; j < rf.tag_count; ++j) {
                tag_scratch.push_back(remap[env.tag_indices[rf.tag_begin + j]]);
            }
        }
        out.tag_set_id = tag_builder.assign_file_tags(fi, tag_scratch);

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
    }
    snap->multi_spans.push_back(static_cast<uint32_t>(snap->multi_chunks.size()));

    snap->files.shrink_to_fit();
    snap->multi_spans.shrink_to_fit();
    snap->multi_chunks.shrink_to_fit();
    snap->chunk_locs.shrink_to_fit();
    snap->missing_comp_lens.shrink_to_fit();
    snap->envelope_content_keys.shrink_to_fit();
    snap->envelope_key_ids.shrink_to_fit();
    snap->tags.shrink_to_fit();

    snap->bound_commit_epoch = store_.commit_epoch();
    return snap;
}

void CasVfs::publish_compact_layers_locked(std::vector<CompactOpenedLayer> layers) const {
    current_envelope_content_hashes_.clear();
    current_content_hash_     = Hash32{};
    has_current_content_hash_ = false;
    applied_patch_unreadable_keys_.clear();
    current_locked_keys_.clear();
    current_unreadable_keys_.clear();
    clear_rebind_hints();

    {
        std::lock_guard<std::mutex> guard(open_pins_mu_);
        auto expired = std::remove_if(open_pins_.begin(), open_pins_.end(),
            [](const std::weak_ptr<OpenEntryBox>& w) { return w.expired(); });
        open_pins_.erase(expired, open_pins_.end());
    }

    if (layers.empty() || !has_current_release_) {
        auto empty_snap = std::make_shared<FileTableSnapshot>();
        empty_snap->table_generation   = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
        empty_snap->bound_commit_epoch = store_.commit_epoch();
        table_ = std::move(empty_snap);
        return;
    }

    current_locked_keys_     = layers[0].locked_keys;
    current_unreadable_keys_ = layers[0].unreadable_keys;
    for (size_t i = 1; i < layers.size(); ++i) {
        applied_patch_unreadable_keys_.push_back(std::move(layers[i].unreadable_keys));
    }

    auto snap = build_snapshot_from_layers(layers, &current_envelope_content_hashes_);
    if (!current_envelope_content_hashes_.empty()) {
        current_content_hash_     = compute_view_content_hash(current_envelope_content_hashes_);
        has_current_content_hash_ = true;
    }
    snap->table_generation = table_generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    const bool has_files = !snap->files.empty();
    table_ = std::move(snap);

    if (has_files && active_update_sessions_.load(std::memory_order_acquire) == 0) {
        store_.unload_index();
    }
}

bool CasVfs::ensure_fresh_binding_for_missing() const {
    // Snapshot lightweight state under shared_lock, then perform all disk I/O, decryption and
    // table construction OFF state_mu_ so concurrent open()/read_at()/file_size() never block.
    uint64_t expected_gen = 0;
    uint32_t snap_version = 0;
    uint32_t snap_base_version = 0;
    Hash32 snap_hash{};
    std::string snap_source;
    std::vector<PatchManifest> snap_patches;
    Keyring snap_keyring;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        if (!has_current_release_ || !table_ || !table_->has_missing_chunks) return false;
        if (store_.commit_epoch() == table_->bound_commit_epoch) return false;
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
    if (!load_manifest_file(snap_source, base_manifest)) return false;

    std::vector<CompactOpenedLayer> layers;
    {
        CompactOpenedLayer base;
        for (const auto& sub : base_manifest.submanifests) {
            Key32 k{};
            if (!snap_keyring.get_key(sub.key_id, k)) {
                base.locked_keys.insert(sub.key_id);
                continue;
            }
            CompactEnvelopeData data;
            if (!open_submanifest_compact(sub, k, data)) {
                base.unreadable_keys.insert(sub.key_id);
                continue;
            }
            base.envelopes.push_back(std::move(data));
        }
        layers.push_back(std::move(base));

        if (!snap_patches.empty() && patches_contiguous_on_base(base_manifest, snap_patches)) {
            for (const auto& patch : snap_patches) {
                CompactOpenedLayer layer;
                layer.is_patch     = true;
                layer.patch_key_id = patch.key_id;
                Key32 key{};
                if (!snap_keyring.get_key(patch.key_id, key)) {
                    layer.locked_keys.insert(patch.key_id);
                } else {
                    CompactEnvelopeData data;
                    if (!open_patch_envelope_compact(patch, key, layer.tombstones, data)) {
                        layer.unreadable_keys.insert(patch.key_id);
                    } else {
                        layer.envelopes.push_back(std::move(data));
                    }
                }
                layers.push_back(std::move(layer));
            }
        }
    }

    // Pure chunk-location rebind: manifest content did not change, so skip recomputing content hashes.
    auto new_snap = build_snapshot_from_layers(layers, nullptr);

    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        if (!has_current_release_ || !table_ ||
            table_->table_generation != expected_gen ||
            current_version_ != snap_version ||
            current_base_version_ != snap_base_version ||
            current_manifest_image_hash_ != snap_hash) {
            return false;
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

CasVfs::CompiledFilter::CompiledFilter(const SyncFilter& filter) {
    if (!filter.has_selector()) {
        all = true;
        return;
    }
    tags.insert(filter.tags.begin(), filter.tags.end());
    exclude.insert(filter.exclude_tags.begin(), filter.exclude_tags.end());
    paths.insert(filter.virtual_paths.begin(), filter.virtual_paths.end());
    exclude_only = tags.empty() && paths.empty() && !exclude.empty();
}

bool CasVfs::CompiledFilter::matches(const FileEntry& entry) const {
    if (all) return true;
    if (paths.find(entry.virtual_path) != paths.end()) return true;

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

bool CasVfs::activate_target(const ReleaseTarget& target, std::string* why) {
    std::lock_guard<std::mutex> update_lock(update_mu_);

    const auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    if (!target.validate(why)) return false;

    std::unique_lock<std::shared_mutex> lock(state_mu_);

    std::vector<CompactOpenedLayer> layers;
    size_t envelopes_seen   = 0;
    size_t envelopes_opened = 0;

    CompactOpenedLayer base;
    for (const auto& sub : target.base.submanifests) {
        ++envelopes_seen;
        Key32 key{};
        if (!keyring_.get_key(sub.key_id, key)) {
            base.locked_keys.insert(sub.key_id);
            continue;
        }
        CompactEnvelopeData data;
        if (!open_submanifest_compact(sub, key, data)) {
            return fail("the base release has a submanifest for key " + std::to_string(sub.key_id) +
                        " that failed to authenticate");
        }
        ++envelopes_opened;
        base.envelopes.push_back(std::move(data));
    }
    layers.push_back(std::move(base));

    for (const auto& p : target.patches) {
        CompactOpenedLayer layer;
        layer.is_patch     = true;
        layer.patch_key_id = p.key_id;
        ++envelopes_seen;
        Key32 key{};
        if (!keyring_.get_key(p.key_id, key)) {
            layer.locked_keys.insert(p.key_id);
        } else {
            CompactEnvelopeData data;
            if (!open_patch_envelope_compact(p, key, layer.tombstones, data)) {
                return fail("patch p" + std::to_string(p.patch_id) + " for key " +
                            std::to_string(p.key_id) + " failed to authenticate");
            }
            ++envelopes_opened;
            layer.envelopes.push_back(std::move(data));
        }
        layers.push_back(std::move(layer));
    }

    if (envelopes_seen > 0 && envelopes_opened == 0) {
        return fail("no usable envelope key: none of the target's key ids (" +
                    describe_key_ids(target.base) + ") is in the keyring");
    }

    Manifest disk_base = target.base;
    if (target.has_target_root && target.patches.empty()) {
        disk_base.version = target.target_root.version;
        disk_base.salt_id = target.target_root.salt_id;
    }

    const std::vector<uint8_t> target_base_bytes = serialize_manifest(disk_base);
    if (target_base_bytes.empty()) {
        return fail("target base manifest could not be serialized");
    }
    const Hash32 target_base_hash = blake3_hash(target_base_bytes.data(), target_base_bytes.size());

    const bool same_base =
        has_current_release_ && current_base_version_ == disk_base.version &&
        current_manifest_image_hash_ == target_base_hash;
    if (!same_base) {
        if (store_.has_seed()) {
            const Hash32& fp = store_.seed_fingerprint();
            if (!VolumeStore::atomic_write_file(seed_binding_path(cfg_.storage_dir), fp.data(),
                                                fp.size())) {
                manifest_persistence_uncertain_ = true;
                return fail("seed_binding.bin could not be written");
            }
        }
        const std::string dst = current_manifest_path(cfg_.storage_dir);
        if (!VolumeStore::atomic_write_file(dst, target_base_bytes.data(), target_base_bytes.size())) {
            manifest_persistence_uncertain_ = true;
            return fail("current_manifest.bin could not be written");
        }
        current_base_version_         = disk_base.version;
        current_manifest_image_hash_  = target_base_hash;
        current_manifest_source_path_ = dst;
        has_current_release_          = true;
    }

    current_version_ = target.tip_version();
    ++view_epoch_;
    applied_patches_ = target.patches;
    publish_compact_layers_locked(std::move(layers));
    return true;
}

bool CasVfs::merge_target_to_local_bundle_locked(const ReleaseTarget& target,
                                                 Manifest& out_bundle,
                                                 std::string* why,
                                                 int32_t* out_err_code) const {
    auto fail = [&](int32_t code, std::string msg) {
        if (out_err_code) *out_err_code = code;
        if (why) *why = std::move(msg);
        return false;
    };
    std::string val_why;
    if (!target.validate(&val_why)) {
        return fail(CASVFS_ERR_INVALID_ARG, std::move(val_why));
    }

    std::map<uint32_t, std::vector<const PatchManifest*>> patches_by_key;
    for (const auto& p : target.patches) {
        patches_by_key[p.key_id].push_back(&p);
    }

    Manifest bundle{};
    bundle.version = target.tip_version();
    bundle.salt_id = target.has_target_root ? target.target_root.salt_id : target.base.salt_id;
    bundle.submanifests.reserve(target.base.submanifests.size());

    for (const auto& base_sub : target.base.submanifests) {
        const auto pit = patches_by_key.find(base_sub.key_id);
        if (pit == patches_by_key.end() || pit->second.empty()) {
            // Unpatched SubManifest (including locked event envelopes): carry verbatim with zero
            // key requirement.
            bundle.submanifests.push_back(base_sub);
            continue;
        }

        // Patched SubManifest: requires this key_id's key to decrypt, fold tombstones/overrides,
        // and re-seal into a single local SubManifest (kLocalSubFlagMerged).
        Key32 key{};
        if (!keyring_.get_key(base_sub.key_id, key)) {
            return fail(CASVFS_ERR_CRYPTO,
                        "key_id=" + std::to_string(base_sub.key_id) +
                            " is locked; cannot merge its patch chain");
        }

        std::vector<FileEntry> base_entries;
        if (!open_submanifest(base_sub, key, base_entries)) {
            return fail(CASVFS_ERR_CRYPTO,
                        "base submanifest for key_id=" + std::to_string(base_sub.key_id) +
                            " failed to authenticate");
        }

        std::map<std::string, FileEntry> merged_files;
        for (auto& fe : base_entries) {
            std::string path = fe.virtual_path;
            merged_files[std::move(path)] = std::move(fe);
        }

        struct ChunkLocWithPack {
            DownloadPlanEntry dp;
            PackVolumeEntry   pv;
        };
        std::unordered_map<Hash32, ChunkLocWithPack, Hash32Hash> chunk_locs;
        chunk_locs.reserve(base_sub.envelope.download_plan.size());
        for (const auto& dp : base_sub.envelope.download_plan) {
            if (dp.remote_pack_idx < base_sub.pack_table.size()) {
                chunk_locs[dp.chunk_id] = ChunkLocWithPack{dp, base_sub.pack_table[dp.remote_pack_idx]};
            }
        }

        uint32_t final_sub_version = base_sub.sub_version;
        uint32_t final_salt_id     = base_sub.salt_id;
        for (const PatchManifest* p : pit->second) {
            std::vector<std::string> deletes;
            std::vector<FileEntry> patch_entries;
            if (!open_patch_envelope(*p, key, deletes, patch_entries)) {
                return fail(CASVFS_ERR_CRYPTO,
                            "patch p" + std::to_string(p->patch_id) + " for key_id=" +
                                std::to_string(p->key_id) + " failed to authenticate");
            }
            for (const auto& dp : p->envelope.download_plan) {
                if (dp.remote_pack_idx < p->pack_table.size()) {
                    chunk_locs[dp.chunk_id] = ChunkLocWithPack{dp, p->pack_table[dp.remote_pack_idx]};
                }
            }
            for (const auto& del : deletes) merged_files.erase(del);
            for (auto& fe : patch_entries) {
                std::string path = fe.virtual_path;
                merged_files[std::move(path)] = std::move(fe);
            }
            final_sub_version = p->target_version;
            if (p->salt_id != 0) final_salt_id = p->salt_id;
        }

        std::vector<FileEntry> final_entries;
        final_entries.reserve(merged_files.size());
        std::map<PackHash16, PackVolumeEntry> used_packs;
        std::vector<Hash32> chunk_order;
        std::unordered_set<Hash32, Hash32Hash> chunk_seen;
        for (auto& kv : merged_files) {
            for (const auto& c : kv.second.chunks) {
                if (chunk_seen.insert(c.chunk_id).second) {
                    const auto lit = chunk_locs.find(c.chunk_id);
                    if (lit == chunk_locs.end()) {
                        return fail(CASVFS_ERR_CORRUPT,
                                    "merged file " + kv.second.virtual_path +
                                        " references chunk missing from download_plan");
                    }
                    used_packs[lit->second.pv.pack_hash] = lit->second.pv;
                    chunk_order.push_back(c.chunk_id);
                }
            }
            final_entries.push_back(std::move(kv.second));
        }

        std::vector<PackVolumeEntry> merged_pack_table;
        merged_pack_table.reserve(used_packs.size());
        std::unordered_map<PackHash16, uint32_t, PackHash16Hash> pack_idx;
        pack_idx.reserve(used_packs.size());
        for (const auto& kv : used_packs) {
            pack_idx[kv.first] = static_cast<uint32_t>(merged_pack_table.size());
            merged_pack_table.push_back(kv.second);
        }

        std::vector<DownloadPlanEntry> merged_plan;
        merged_plan.reserve(chunk_order.size());
        for (const Hash32& cid : chunk_order) {
            const auto& loc = chunk_locs.at(cid);
            DownloadPlanEntry dp = loc.dp;
            dp.remote_pack_idx   = pack_idx.at(loc.pv.pack_hash);
            merged_plan.push_back(dp);
        }

        SubManifest merged_sub = seal_submanifest(
            base_sub.key_id, final_sub_version, final_salt_id, key,
            final_entries, merged_pack_table, merged_plan, 3);
        if (merged_sub.envelope.cipher_blob.empty()) {
            return fail(CASVFS_ERR_INTERNAL,
                        "failed to re-seal merged submanifest for key_id=" +
                            std::to_string(base_sub.key_id));
        }
        merged_sub.local_flags = kLocalSubFlagMerged;
        bundle.submanifests.push_back(std::move(merged_sub));
    }

    out_bundle = std::move(bundle);
    if (out_err_code) *out_err_code = CASVFS_OK;
    return true;
}

bool CasVfs::serialize_target_manifest(const ReleaseTarget& target,
                                       std::vector<uint8_t>& out_bytes,
                                       std::string* why,
                                       int32_t* out_err_code) const {
    out_bytes.clear();
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    Manifest merged_bundle{};
    if (!merge_target_to_local_bundle_locked(target, merged_bundle, why, out_err_code)) {
        return false;
    }
    std::vector<uint8_t> bytes = serialize_manifest(merged_bundle);
    if (bytes.empty()) {
        if (out_err_code) *out_err_code = CASVFS_ERR_INTERNAL;
        if (why) *why = "failed to serialize merged local bundle";
        return false;
    }
    out_bytes = std::move(bytes);
    if (out_err_code) *out_err_code = CASVFS_OK;
    return true;
}

bool CasVfs::activate_target_persist(const ReleaseTarget& target,
                                     std::string* why,
                                     int32_t* out_err_code) {
    std::lock_guard<std::mutex> update_lock(update_mu_);

    auto fail = [&](int32_t code, std::string msg) {
        if (out_err_code) *out_err_code = code;
        if (why) *why = std::move(msg);
        return false;
    };

    std::unique_lock<std::shared_mutex> lock(state_mu_);

    Manifest merged_bundle{};
    if (!merge_target_to_local_bundle_locked(target, merged_bundle, why, out_err_code)) {
        return false;
    }

    std::vector<CompactOpenedLayer> layers;
    size_t envelopes_seen   = 0;
    size_t envelopes_opened = 0;

    CompactOpenedLayer base;
    for (const auto& sub : merged_bundle.submanifests) {
        ++envelopes_seen;
        Key32 key{};
        if (!keyring_.get_key(sub.key_id, key)) {
            base.locked_keys.insert(sub.key_id);
            continue;
        }
        CompactEnvelopeData data;
        if (!open_submanifest_compact(sub, key, data)) {
            return fail(CASVFS_ERR_CRYPTO,
                        "submanifest for key_id=" + std::to_string(sub.key_id) +
                            " failed to authenticate");
        }
        ++envelopes_opened;
        base.envelopes.push_back(std::move(data));
    }
    layers.push_back(std::move(base));

    if (envelopes_seen > 0 && envelopes_opened == 0) {
        return fail(CASVFS_ERR_CRYPTO,
                    "no usable envelope key: none of the target's key ids (" +
                        describe_key_ids(merged_bundle) + ") is in the keyring");
    }

    const std::vector<uint8_t> bundle_bytes = serialize_manifest(merged_bundle);
    if (bundle_bytes.empty()) {
        return fail(CASVFS_ERR_INTERNAL, "merged local bundle could not be serialized");
    }
    const Hash32 bundle_hash = blake3_hash(bundle_bytes.data(), bundle_bytes.size());

    const bool same_base =
        has_current_release_ && current_base_version_ == merged_bundle.version &&
        current_manifest_image_hash_ == bundle_hash;
    if (!same_base) {
        if (store_.has_seed()) {
            const Hash32& fp = store_.seed_fingerprint();
            if (!VolumeStore::atomic_write_file(seed_binding_path(cfg_.storage_dir), fp.data(),
                                                fp.size())) {
                manifest_persistence_uncertain_ = true;
                return fail(CASVFS_ERR_IO, "seed_binding.bin could not be written");
            }
        }
        const std::string dst = current_manifest_path(cfg_.storage_dir);
        if (!VolumeStore::atomic_write_file(dst, bundle_bytes.data(), bundle_bytes.size())) {
            manifest_persistence_uncertain_ = true;
            return fail(CASVFS_ERR_IO, "current_manifest.bin could not be written");
        }
        current_base_version_         = merged_bundle.version;
        current_manifest_image_hash_  = bundle_hash;
        current_manifest_source_path_ = dst;
        has_current_release_          = true;
    }

    current_version_ = merged_bundle.version;
    ++view_epoch_;
    applied_patches_.clear();
    applied_patch_unreadable_keys_.clear();
    publish_compact_layers_locked(std::move(layers));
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
    if (!target.validate(why)) return false;

    std::map<std::string, TargetEntry> merged;
    for (const auto& sub : target.base.submanifests) {
        Key32 key{};
        if (!keyring_.get_key(sub.key_id, key)) continue;
        std::vector<FileEntry> entries;
        if (!open_submanifest(sub, key, entries)) {
            return fail("the base release has a submanifest that failed to authenticate");
        }
        for (auto& fe : entries) {
            std::string path = fe.virtual_path;
            merged[std::move(path)] = TargetEntry{sub.key_id, std::move(fe)};
        }
    }
    for (const auto& p : target.patches) {
        Key32 key{};
        if (!keyring_.get_key(p.key_id, key)) continue;
        std::vector<std::string> deletes;
        std::vector<FileEntry> entries;
        if (!open_patch_envelope(p, key, deletes, entries)) {
            return fail("patch p" + std::to_string(p.patch_id) +
                        " has an envelope that failed to authenticate");
        }
        for (const auto& path : deletes) {
            const auto it = merged.find(path);
            if (it != merged.end() && it->second.key_id == p.key_id) {
                merged.erase(it);
            }
        }
        for (auto& fe : entries) {
            std::string path = fe.virtual_path;
            merged[std::move(path)] = TargetEntry{p.key_id, std::move(fe)};
        }
    }

    out.reserve(merged.size());
    for (auto& kv : merged) out.push_back(std::move(kv.second));
    return true;
}

std::vector<CasVfs::LocatedMissingChunk> CasVfs::compute_missing_located_chunks(
    const ReleaseTarget& target,
    const SyncFilter& filter,
    std::string* why) const {
    std::vector<LocatedMissingChunk> missing;
    if (!in_update_session()) {
        if (why) *why = "update session is not active";
        return missing;
    }
    if (!target.validate(why)) return missing;
    std::unordered_set<Hash32, Hash32Hash> seen;

    auto resolve_pack_hash = [](const std::vector<PackVolumeEntry>& pack_table,
                                const DownloadPlanEntry& dp,
                                PackHash16& out_hash) -> bool {
        if (dp.remote_pack_idx >= pack_table.size()) return false;
        out_hash = pack_table[dp.remote_pack_idx].pack_hash;
        return true;
    };

    // Fast compact path when planning a base release without patches.
    if (target.patches.empty()) {
        const bool has_selector = filter.has_selector();
        const CompiledFilter compiled(filter);
        std::unordered_set<uint32_t> locked_wanted(filter.locked_key_ids.begin(),
                                                   filter.locked_key_ids.end());

        std::shared_lock<std::shared_mutex> lock(state_mu_);
        const bool can_record_hints =
            has_current_release_ && applied_patches_.empty() && table_ &&
            table_->has_missing_chunks && target.base.version == current_base_version_ &&
            target.tip_version() == current_version_;
        const uint64_t hint_gen = can_record_hints ? table_->table_generation : 0u;
        std::vector<std::pair<Hash32, uint32_t>> new_hints;

        for (const auto& sub : target.base.submanifests) {
            Key32 key{};
            if (!keyring_.get_key(sub.key_id, key)) {
                const bool take_locked =
                    !has_selector || locked_wanted.find(sub.key_id) != locked_wanted.end();
                if (!take_locked) continue;
                for (const auto& dp : sub.envelope.download_plan) {
                    if (!seen.insert(dp.chunk_id).second) continue;
                    PackHash16 ph{};
                    if (!resolve_pack_hash(sub.pack_table, dp, ph)) continue;
                    if (!store_.has_chunk(dp.chunk_id)) {
                        missing.push_back(LocatedMissingChunk{dp, ph});
                    }
                }
                continue;
            }

            CompactEnvelopeData data;
            if (!open_submanifest_compact(sub, key, data)) {
                if (why) *why = "the base release has a submanifest that failed to authenticate";
                missing.clear();
                return missing;
            }

            std::vector<uint8_t> tag_inc;
            std::vector<uint8_t> tag_exc;
            const bool default_inc = has_selector && compiled.tags.find(kDefaultTag) != compiled.tags.end();
            const bool default_exc = has_selector && compiled.exclude.find(kDefaultTag) != compiled.exclude.end();
            if (has_selector && !compiled.all) {
                tag_inc.assign(data.tag_names.size(), 0u);
                tag_exc.assign(data.tag_names.size(), 0u);
                for (size_t tid = 0; tid < data.tag_names.size(); ++tid) {
                    if (compiled.tags.find(data.tag_names[tid]) != compiled.tags.end()) {
                        tag_inc[tid] = 1u;
                    }
                    if (compiled.exclude.find(data.tag_names[tid]) != compiled.exclude.end()) {
                        tag_exc[tid] = 1u;
                    }
                }
            }

            std::string path_probe;
            for (const auto& rf : data.files) {
                const std::string_view psv = data.file_path(rf);
                if (has_selector && !compiled.all) {
                    bool matched = false;
                    if (!compiled.paths.empty()) {
                        path_probe.assign(psv.data(), psv.size());
                        if (compiled.paths.find(path_probe) != compiled.paths.end()) {
                            matched = true;
                        }
                    }
                    if (!matched) {
                        bool excluded = false;
                        bool included = false;
                        if (rf.tag_count == 0) {
                            excluded = default_exc;
                            included = default_inc;
                        } else {
                            for (uint16_t j = 0; j < rf.tag_count; ++j) {
                                const uint16_t tid = data.tag_indices[rf.tag_begin + j];
                                if (tag_exc[tid]) {
                                    excluded = true;
                                    break;
                                }
                                if (tag_inc[tid]) included = true;
                            }
                        }
                        if (excluded) continue;
                        if (!compiled.tags.empty()) {
                            if (!included) continue;
                        } else if (!compiled.exclude_only) {
                            continue;
                        }
                    }
                }

                uint32_t fi = FrontCodedPaths::kNotFound;
                if (can_record_hints) fi = table_->paths.find(psv);

                for (uint32_t j = 0; j < rf.chunk_count; ++j) {
                    const auto& rc = data.chunks[rf.chunk_begin + j];
                    const auto& dp = sub.envelope.download_plan[rc.plan_pos];
                    if (!seen.insert(dp.chunk_id).second) continue;
                    PackHash16 ph{};
                    if (!resolve_pack_hash(sub.pack_table, dp, ph)) continue;
                    if (!store_.has_chunk(dp.chunk_id)) {
                        missing.push_back(LocatedMissingChunk{dp, ph});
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

    std::unordered_map<Hash32, LocatedMissingChunk, Hash32Hash> locations;
    for (const auto& sub : target.base.submanifests) {
        for (const auto& dp : sub.envelope.download_plan) {
            PackHash16 ph{};
            if (!resolve_pack_hash(sub.pack_table, dp, ph)) continue;
            locations[dp.chunk_id] = LocatedMissingChunk{dp, ph};
        }
    }
    for (const auto& p : target.patches) {
        for (const auto& dp : p.envelope.download_plan) {
            PackHash16 ph{};
            if (!resolve_pack_hash(p.pack_table, dp, ph)) continue;
            locations[dp.chunk_id] = LocatedMissingChunk{dp, ph};
        }
    }

    std::shared_lock<std::shared_mutex> lock(state_mu_);
    const bool can_record_hints =
        has_current_release_ && table_ && table_->has_missing_chunks &&
        target.base.version == current_base_version_ &&
        target.tip_version() == current_version_ &&
        target.patches.size() == applied_patches_.size();
    const uint64_t hint_gen = can_record_hints ? table_->table_generation : 0u;
    std::vector<std::pair<Hash32, uint32_t>> new_hints;

    auto flush_hints = [&]() {
        if (!can_record_hints || new_hints.empty()) return;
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
    };

    if (!filter.has_selector()) {
        std::vector<TargetEntry> all;
        if (!merge_target_locked(target, all, why)) return missing;
        for (const auto& te : all) {
            uint32_t fi = FrontCodedPaths::kNotFound;
            if (can_record_hints) fi = table_->paths.find(te.entry.virtual_path);
            for (uint32_t j = 0; j < static_cast<uint32_t>(te.entry.chunks.size()); ++j) {
                const auto& c = te.entry.chunks[j];
                if (!seen.insert(c.chunk_id).second) continue;
                const auto it = locations.find(c.chunk_id);
                if (it == locations.end()) continue;
                if (!store_.has_chunk(c.chunk_id)) {
                    missing.push_back(it->second);
                    if (fi != FrontCodedPaths::kNotFound) {
                        uint32_t slot = 0;
                        if (get_file_chunk_slot(*table_, fi, j, slot)) {
                            new_hints.emplace_back(c.chunk_id, slot);
                        }
                    }
                }
            }
        }
        auto add_locked_plan = [&](uint32_t kid, const std::vector<PackVolumeEntry>& ptab,
                                   const std::vector<DownloadPlanEntry>& plan) {
            Key32 key{};
            if (keyring_.get_key(kid, key)) return;
            for (const auto& dp : plan) {
                if (!seen.insert(dp.chunk_id).second) continue;
                PackHash16 ph{};
                if (!resolve_pack_hash(ptab, dp, ph)) continue;
                if (!store_.has_chunk(dp.chunk_id)) {
                    missing.push_back(LocatedMissingChunk{dp, ph});
                }
            }
        };
        for (const auto& sub : target.base.submanifests) {
            add_locked_plan(sub.key_id, sub.pack_table, sub.envelope.download_plan);
        }
        for (const auto& p : target.patches) {
            add_locked_plan(p.key_id, p.pack_table, p.envelope.download_plan);
        }
        flush_hints();
        return missing;
    }

    const CompiledFilter compiled(filter);
    std::unordered_set<uint32_t> locked_wanted(filter.locked_key_ids.begin(),
                                               filter.locked_key_ids.end());

    std::vector<TargetEntry> view;
    if (!merge_target_locked(target, view, why)) return missing;
    for (const auto& te : view) {
        if (!compiled.matches(te.entry)) continue;
        uint32_t fi = FrontCodedPaths::kNotFound;
        if (can_record_hints) fi = table_->paths.find(te.entry.virtual_path);
        for (uint32_t j = 0; j < static_cast<uint32_t>(te.entry.chunks.size()); ++j) {
            const auto& c = te.entry.chunks[j];
            if (!seen.insert(c.chunk_id).second) continue;
            const auto it = locations.find(c.chunk_id);
            if (it == locations.end()) continue;
            if (!store_.has_chunk(c.chunk_id)) {
                missing.push_back(it->second);
                if (fi != FrontCodedPaths::kNotFound) {
                    uint32_t slot = 0;
                    if (get_file_chunk_slot(*table_, fi, j, slot)) {
                        new_hints.emplace_back(c.chunk_id, slot);
                    }
                }
            }
        }
    }

    auto add_locked = [&](uint32_t kid, const std::vector<PackVolumeEntry>& ptab,
                          const std::vector<DownloadPlanEntry>& plan) {
        Key32 key{};
        if (keyring_.get_key(kid, key)) return;
        if (locked_wanted.find(kid) == locked_wanted.end()) return;
        for (const auto& dp : plan) {
            if (!seen.insert(dp.chunk_id).second) continue;
            PackHash16 ph{};
            if (!resolve_pack_hash(ptab, dp, ph)) continue;
            if (!store_.has_chunk(dp.chunk_id)) {
                missing.push_back(LocatedMissingChunk{dp, ph});
            }
        }
    };
    for (const auto& sub : target.base.submanifests) {
        add_locked(sub.key_id, sub.pack_table, sub.envelope.download_plan);
    }
    for (const auto& p : target.patches) {
        add_locked(p.key_id, p.pack_table, p.envelope.download_plan);
    }
    flush_hints();

    return missing;
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const ReleaseTarget& target,
                                                              const SyncFilter& filter,
                                                              std::string* why) const {
    auto located = compute_missing_located_chunks(target, filter, why);
    std::vector<DownloadPlanEntry> out;
    out.reserve(located.size());
    for (auto& lc : located) out.push_back(std::move(lc.dp));
    return out;
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(const ReleaseTarget& target,
                                                              const SyncFilter& filter,
                                                              const SyncPlanOptions& opts,
                                                              std::string* why) const {
    auto missing = compute_missing_located_chunks(target, filter, why);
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
    auto fail = [&](std::string msg) -> std::vector<MergedRangeRequest> {
        if (why) *why = std::move(msg);
        return {};
    };
    if (!in_update_session()) return fail("update session is not active");
    if (!target.validate(why)) return {};

    std::shared_lock<std::shared_mutex> lock(state_mu_);

    // Compute a digest of the keyring state for every key_id present in `target`.
    std::set<uint32_t> target_key_ids;
    for (const auto& sub : target.base.submanifests) target_key_ids.insert(sub.key_id);
    for (const auto& p : target.patches) target_key_ids.insert(p.key_id);
    Hash32 keyring_digest{};
    {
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
            if (keyring_.get_key(kid, k)) {
                const uint8_t one = 1;
                h.update(&one, 1);
                h.update(k.data(), k.size());
            } else {
                const uint8_t zero = 0;
                h.update(&zero, 1);
            }
        }
        keyring_digest = h.finalize();
    }

    const uint32_t tip_ver = target.tip_version();

    // Fetch or lazily build the decoded TargetPlanCache.
    std::shared_ptr<TargetPlanCache> cache;
    {
        std::lock_guard<std::mutex> cg(cache_mu);
        if (cache_slot &&
            cache_slot->base_version == target.base.version &&
            cache_slot->tip_version == tip_ver &&
            cache_slot->sub_count == target.base.submanifests.size() &&
            cache_slot->patch_count == target.patches.size() &&
            cache_slot->keyring_digest == keyring_digest) {
            cache = cache_slot;
        }
    }

    if (!cache) {
        auto built = std::make_shared<TargetPlanCache>();
        built->base_version   = target.base.version;
        built->tip_version    = tip_ver;
        built->sub_count      = target.base.submanifests.size();
        built->patch_count    = target.patches.size();
        built->keyring_digest = keyring_digest;

        struct LayerSpan {
            uint32_t                 env_begin    = 0;
            uint32_t                 env_end      = 0;
            uint32_t                 patch_key_id = 0;
            bool                     is_patch     = false;
            std::vector<std::string> tombstones;
        };
        std::vector<LayerSpan> layer_spans;
        layer_spans.reserve(1 + target.patches.size());

        // Open base SubManifests.
        {
            LayerSpan sp{};
            sp.env_begin = static_cast<uint32_t>(built->envelopes.size());
            for (const auto& sub : target.base.submanifests) {
                Key32 k{};
                if (!keyring_.get_key(sub.key_id, k)) continue;
                CompactEnvelopeData data;
                if (!open_submanifest_compact(sub, k, data)) {
                    return fail("the base release has a submanifest that failed to authenticate");
                }
                built->envelopes.push_back(std::move(data));
            }
            sp.env_end = static_cast<uint32_t>(built->envelopes.size());
            layer_spans.push_back(std::move(sp));
        }

        // Open SubPatch envelopes.
        for (const auto& p : target.patches) {
            LayerSpan sp{};
            sp.env_begin    = static_cast<uint32_t>(built->envelopes.size());
            sp.is_patch     = true;
            sp.patch_key_id = p.key_id;
            Key32 k{};
            if (keyring_.get_key(p.key_id, k)) {
                CompactEnvelopeData data;
                if (!open_patch_envelope_compact(p, k, sp.tombstones, data)) {
                    return fail("patch p" + std::to_string(p.patch_id) +
                                " has an envelope that failed to authenticate");
                }
                built->envelopes.push_back(std::move(data));
            }
            sp.env_end = static_cast<uint32_t>(built->envelopes.size());
            layer_spans.push_back(std::move(sp));
        }

        // Merge surviving files and sort by virtual_path for O(log N) single-file queries.
        if (layer_spans.size() == 1 && built->envelopes.size() == 1) {
            const uint32_t n = static_cast<uint32_t>(built->envelopes[0].files.size());
            built->sorted_files.resize(n);
            for (uint32_t i = 0; i < n; ++i) {
                built->sorted_files[i] = TargetPlanCache::MergedEntry{0u, i};
            }
        } else if (!built->envelopes.empty()) {
            size_t est = 0;
            for (const auto& env : built->envelopes) est += env.files.size();
            std::unordered_map<std::string_view, TargetPlanCache::MergedEntry> merged;
            merged.reserve(est);
            for (const auto& sp : layer_spans) {
                if (sp.is_patch) {
                    for (const auto& del : sp.tombstones) {
                        const auto it = merged.find(std::string_view(del));
                        if (it != merged.end() &&
                            built->envelopes[it->second.env_idx].key_id == sp.patch_key_id) {
                            merged.erase(it);
                        }
                    }
                }
                for (uint32_t ei = sp.env_begin; ei < sp.env_end; ++ei) {
                    const auto& env = built->envelopes[ei];
                    const uint32_t n = static_cast<uint32_t>(env.files.size());
                    for (uint32_t fi = 0; fi < n; ++fi) {
                        merged[env.file_path(env.files[fi])] = TargetPlanCache::MergedEntry{ei, fi};
                    }
                }
            }
            built->sorted_files.reserve(merged.size());
            for (const auto& kv : merged) built->sorted_files.push_back(kv.second);
        }

        std::sort(built->sorted_files.begin(), built->sorted_files.end(),
                  [&](const TargetPlanCache::MergedEntry& a, const TargetPlanCache::MergedEntry& b) {
                      return built->entry_path(a) < built->entry_path(b);
                  });

        if (!target.patches.empty()) {
            for (const auto& sub : target.base.submanifests) {
                for (const auto& dp : sub.envelope.download_plan) {
                    if (dp.remote_pack_idx >= sub.pack_table.size()) continue;
                    built->patch_locations[dp.chunk_id] = TargetPlanCache::LocatedPlanEntry{
                        dp, sub.pack_table[dp.remote_pack_idx].pack_hash};
                }
            }
            for (const auto& p : target.patches) {
                for (const auto& dp : p.envelope.download_plan) {
                    if (dp.remote_pack_idx >= p.pack_table.size()) continue;
                    built->patch_locations[dp.chunk_id] = TargetPlanCache::LocatedPlanEntry{
                        dp, p.pack_table[dp.remote_pack_idx].pack_hash};
                }
            }
        }

        {
            std::lock_guard<std::mutex> cg(cache_mu);
            cache_slot = built;
        }
        cache = std::move(built);
    }

    // Query the warm TargetPlanCache.
    std::vector<LocatedMissingChunk> missing;
    std::unordered_set<Hash32, Hash32Hash> seen;
    const bool has_selector = filter.has_selector();
    const CompiledFilter compiled(filter);
    std::unordered_set<uint32_t> locked_wanted(filter.locked_key_ids.begin(),
                                               filter.locked_key_ids.end());

    const bool can_record_hints =
        has_current_release_ && table_ && table_->has_missing_chunks &&
        target.base.version == current_base_version_ &&
        target.tip_version() == current_version_ &&
        target.patches.size() == applied_patches_.size();
    const uint64_t hint_gen = can_record_hints ? table_->table_generation : 0u;
    std::vector<std::pair<Hash32, uint32_t>> new_hints;

    auto collect_file_chunks = [&](const TargetPlanCache::MergedEntry& me) {
        const auto& env  = cache->envelopes[me.env_idx];
        const auto& rf   = env.files[me.file_idx];
        const auto& plan = *env.download_plan;
        uint32_t table_fi = FrontCodedPaths::kNotFound;
        if (can_record_hints) table_fi = table_->paths.find(env.file_path(rf));

        for (uint32_t j = 0; j < rf.chunk_count; ++j) {
            const auto& rc = env.chunks[rf.chunk_begin + j];
            const DownloadPlanEntry* dp_ptr = &plan[rc.plan_pos];
            PackHash16 ph{};
            if (!cache->patch_locations.empty()) {
                const auto lit = cache->patch_locations.find(dp_ptr->chunk_id);
                if (lit == cache->patch_locations.end()) continue;
                dp_ptr = &lit->second.dp;
                ph     = lit->second.pack_hash;
            } else {
                if (env.pack_table == nullptr ||
                    dp_ptr->remote_pack_idx >= env.pack_table->size()) {
                    continue;
                }
                ph = (*env.pack_table)[dp_ptr->remote_pack_idx].pack_hash;
            }
            if (!seen.insert(dp_ptr->chunk_id).second) continue;
            if (!store_.has_chunk(dp_ptr->chunk_id)) {
                missing.push_back(LocatedMissingChunk{*dp_ptr, ph});
                if (table_fi != FrontCodedPaths::kNotFound) {
                    uint32_t slot = 0;
                    if (get_file_chunk_slot(*table_, table_fi, j, slot)) {
                        new_hints.emplace_back(dp_ptr->chunk_id, slot);
                    }
                }
            }
        }
    };

    const bool pure_path_query =
        has_selector && !compiled.all && compiled.tags.empty() &&
        compiled.exclude.empty() && !compiled.paths.empty();

    if (pure_path_query) {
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
        // Precompute tag inclusion/exclusion masks once per envelope (~711 tags).
        std::vector<std::vector<uint8_t>> env_tag_inc(cache->envelopes.size());
        std::vector<std::vector<uint8_t>> env_tag_exc(cache->envelopes.size());
        const bool default_inc = compiled.tags.find(kDefaultTag) != compiled.tags.end();
        const bool default_exc = compiled.exclude.find(kDefaultTag) != compiled.exclude.end();
        for (size_t ei = 0; ei < cache->envelopes.size(); ++ei) {
            const auto& tnames = cache->envelopes[ei].tag_names;
            env_tag_inc[ei].assign(tnames.size(), 0u);
            env_tag_exc[ei].assign(tnames.size(), 0u);
            for (size_t tid = 0; tid < tnames.size(); ++tid) {
                if (compiled.tags.find(tnames[tid]) != compiled.tags.end()) env_tag_inc[ei][tid] = 1u;
                if (compiled.exclude.find(tnames[tid]) != compiled.exclude.end()) env_tag_exc[ei][tid] = 1u;
            }
        }

        std::string path_probe;
        for (const auto& me : cache->sorted_files) {
            const auto& env = cache->envelopes[me.env_idx];
            const auto& rf  = env.files[me.file_idx];
            bool matched = false;
            if (!compiled.paths.empty()) {
                const std::string_view psv = env.file_path(rf);
                path_probe.assign(psv.data(), psv.size());
                if (compiled.paths.find(path_probe) != compiled.paths.end()) matched = true;
            }
            if (!matched) {
                bool excluded = false;
                bool included = false;
                if (rf.tag_count == 0) {
                    excluded = default_exc;
                    included = default_inc;
                } else {
                    const auto& inc = env_tag_inc[me.env_idx];
                    const auto& exc = env_tag_exc[me.env_idx];
                    for (uint16_t j = 0; j < rf.tag_count; ++j) {
                        const uint16_t tid = env.tag_indices[rf.tag_begin + j];
                        if (exc[tid]) {
                            excluded = true;
                            break;
                        }
                        if (inc[tid]) included = true;
                    }
                }
                if (excluded) continue;
                if (!compiled.tags.empty()) {
                    if (!included) continue;
                } else if (!compiled.exclude_only) {
                    continue;
                }
            }
            collect_file_chunks(me);
        }
    }

    // Locked envelopes (wholesale when unfiltered, or named in locked_key_ids).
    auto add_locked = [&](uint32_t kid, const std::vector<PackVolumeEntry>& ptab,
                          const std::vector<DownloadPlanEntry>& plan) {
        Key32 key{};
        if (keyring_.get_key(kid, key)) return;
        if (has_selector && locked_wanted.find(kid) == locked_wanted.end()) return;
        for (const auto& dp : plan) {
            if (!seen.insert(dp.chunk_id).second) continue;
            if (dp.remote_pack_idx >= ptab.size()) continue;
            if (!store_.has_chunk(dp.chunk_id)) {
                missing.push_back(LocatedMissingChunk{dp, ptab[dp.remote_pack_idx].pack_hash});
            }
        }
    };
    for (const auto& sub : target.base.submanifests) {
        add_locked(sub.key_id, sub.pack_table, sub.envelope.download_plan);
    }
    for (const auto& p : target.patches) {
        add_locked(p.key_id, p.pack_table, p.envelope.download_plan);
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
    return merge_missing_into_ranges(std::move(missing), opts);
}

ReleaseTarget CasVfs::current_target() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    ReleaseTarget t{};
    if (has_current_release_) {
        if (!load_current_manifest_locked(t.base)) {
            return ReleaseTarget{};
        }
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
    const uint32_t expected_sub = target.tip_sub_version(patch.key_id);
    if (expected_sub == 0 || patch.base_version != expected_sub) {
        if (why) {
            *why = "the patch for key_id=" + std::to_string(patch.key_id) + " applies to v" +
                   std::to_string(patch.base_version) + " but the chain is at v" +
                   std::to_string(expected_sub);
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
    auto missing = compute_missing_located_chunks(target, filter);
    if (missing.empty()) return {};
    return merge_missing_into_ranges(std::move(missing), opts);
}

std::vector<MergedRangeRequest> CasVfs::merge_missing_into_ranges(
    std::vector<LocatedMissingChunk> missing, const SyncPlanOptions& opts) {
    if (missing.empty()) return {};
    std::sort(missing.begin(), missing.end(),
              [](const LocatedMissingChunk& a, const LocatedMissingChunk& b) {
                  if (a.pack_hash != b.pack_hash) {
                      return a.pack_hash < b.pack_hash;
                  }
                  return a.dp.remote_offset < b.dp.remote_offset;
              });

    std::vector<MergedRangeRequest> ranges;
    for (const auto& item : missing) {
        const auto& c = item.dp;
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
                    if ((op.slot & CompactChunkRef::kMissingBit) != 0) {
                        const uint32_t midx = op.slot & ~CompactChunkRef::kMissingBit;
                        const auto mit = table_->missing_to_loc.find(midx);
                        if (mit != table_->missing_to_loc.end()) {
                            table_->set_loc(mit->second, true, op.is_seed,
                                            op.rec.vol_id, op.rec.offset, op.rec.comp_len);
                        } else {
                            const uint32_t loc_idx = static_cast<uint32_t>(table_->chunk_locs.size());
                            table_->chunk_locs.push_back(CompactChunkLoc{});
                            table_->set_loc(loc_idx, true, op.is_seed,
                                            op.rec.vol_id, op.rec.offset, op.rec.comp_len);
                            table_->missing_to_loc[midx] = loc_idx;
                        }
                    } else if (op.slot < table_->chunk_locs.size()) {
                        table_->set_loc(op.slot, true, op.is_seed,
                                        op.rec.vol_id, op.rec.offset, op.rec.comp_len);
                    }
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

std::shared_ptr<VirtualFileHandle> CasVfs::open(const std::string& virtual_path) const {
    for (int attempt = 0; attempt < 2; ++attempt) {
        bool need_rebind = false;
        {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!table_ || table_->paths.empty()) return nullptr;
            const uint32_t fi = table_->paths.find(virtual_path);
            if (fi == FrontCodedPaths::kNotFound) return nullptr;

            // Check if any chunk of this file is marked missing while newer commits landed.
            if (attempt == 0 && table_->has_missing_chunks &&
                store_.commit_epoch() != table_->bound_commit_epoch) {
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
                box->entry.virtual_path = virtual_path;
                box->entry.raw_size     = table_->file_raw_size(fi);
                box->entry.tags         = table_->tags.get_tags(fi, table_->files[fi].tag_set_id);
                box->entry.content_key  = table_->file_content_key(fi);
                box->bound_commit_epoch = table_->bound_commit_epoch;
                box->view_epoch         = view_epoch_;
                box->key_id             = table_->file_key_id(fi);
                box->has_key_id         = true;
                const auto ke_it        = key_epochs_.find(box->key_id);
                box->key_epoch          = (ke_it != key_epochs_.end()) ? ke_it->second : 0u;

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

bool CasVfs::file_exists(const std::string& virtual_path) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    if (!table_ || table_->paths.empty()) return false;
    return table_->paths.find(virtual_path) != FrontCodedPaths::kNotFound;
}

bool CasVfs::file_size(const std::string& virtual_path, uint64_t& out_size) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    if (!table_ || table_->paths.empty()) return false;
    const uint32_t fi = table_->paths.find(virtual_path);
    if (fi == FrontCodedPaths::kNotFound) return false;
    out_size = table_->file_raw_size(fi);
    return true;
}

std::vector<std::string> CasVfs::list_files() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<std::string> out;
    if (!table_ || table_->paths.empty()) return out;
    out.reserve(table_->paths.size());
    table_->paths.for_each_path([&](uint32_t, std::string_view p) {
        out.emplace_back(p.data(), p.size());
    });
    return out;
}

bool CasVfs::is_file_ready(const std::string& virtual_path) const {
    for (int attempt = 0; attempt < 2; ++attempt) {
        bool ready = true;
        bool need_rebind = false;
        {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!table_ || table_->paths.empty()) return false;
            const uint32_t fi = table_->paths.find(virtual_path);
            if (fi == FrontCodedPaths::kNotFound) return false;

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
                store_.commit_epoch() != table_->bound_commit_epoch) {
                need_rebind = true;
            }
        }
        if (!need_rebind || !ensure_fresh_binding_for_missing()) return false;
    }
    return false;
}

uint64_t CasVfs::file_missing_bytes(const std::string& virtual_path) const {
    for (int attempt = 0; attempt < 2; ++attempt) {
        uint64_t missing = 0;
        bool need_rebind = false;
        {
            std::shared_lock<std::shared_mutex> lock(state_mu_);
            if (!table_ || table_->paths.empty()) return 0;
            const uint32_t fi = table_->paths.find(virtual_path);
            if (fi == FrontCodedPaths::kNotFound) return 0;

            std::vector<uint32_t> seen_missing;
            for_each_file_chunk(*table_, fi, [&](uint32_t loc_or_miss, uint32_t, uint8_t) {
                uint32_t loc_idx = 0, miss_clen = 0;
                uint32_t clen = 0;
                bool is_miss = false;
                if (!table_->resolve_chunk_slot(loc_or_miss, loc_idx, miss_clen)) {
                    is_miss = true;
                    clen = miss_clen;
                } else if (!table_->chunk_locs[loc_idx].is_present()) {
                    is_miss = true;
                    clen = table_->chunk_locs[loc_idx].comp_len;
                }
                if (!is_miss) return;
                // Deduplicate repeated chunk references within the same file.
                if (std::find(seen_missing.begin(), seen_missing.end(), loc_or_miss) !=
                    seen_missing.end()) {
                    return;
                }
                seen_missing.push_back(loc_or_miss);
                missing += clen;
            });
            if (missing == 0) return 0;
            if (attempt == 0 && table_->has_missing_chunks &&
                store_.commit_epoch() != table_->bound_commit_epoch) {
                need_rebind = true;
            }
        }
        if (!need_rebind || !ensure_fresh_binding_for_missing()) return missing;
    }
    return 0;
}

std::vector<std::string> CasVfs::file_tags(const std::string& virtual_path) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    if (!table_ || table_->paths.empty()) return {};
    const uint32_t fi = table_->paths.find(virtual_path);
    if (fi == FrontCodedPaths::kNotFound) return {};
    return table_->tags.get_tags(fi, table_->files[fi].tag_set_id);
}

std::vector<std::string> CasVfs::list_files_by_tag(const std::string& tag) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<std::string> out;
    if (!table_ || table_->paths.empty()) return out;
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

    table_->paths.for_each_path([&](uint32_t fi, std::string_view p) {
        const uint32_t sid = table_->tags.resolve_set_id(fi, table_->files[fi].tag_set_id);
        if (sid < mask.size() && mask[sid]) {
            out.emplace_back(p.data(), p.size());
        }
    });
    return out;
}

std::shared_ptr<const std::vector<uint8_t>> CasVfs::load_plaintext_chunk_by_loc(
    bool is_seed, uint32_t vol_id, uint64_t offset, uint32_t comp_len,
    uint32_t raw_len, uint8_t flags, const Key32& content_key) const {
    const ChunkLruCache::Key cache_key{offset, vol_id, raw_len,
                                       static_cast<uint8_t>(is_seed ? 1 : 0), flags};
    if (auto cached = cache_.get(cache_key)) {
        return cached;
    }

    std::vector<uint8_t> cipher;
    if (!store_.read_chunk_by_loc(is_seed, vol_id, offset, comp_len, cipher) ||
        cipher.size() != comp_len) {
        return nullptr;
    }

    std::vector<uint8_t> payload;
    if (!mle_decrypt_chunk(content_key, cipher.data(), cipher.size(), payload)) {
        return nullptr;
    }

    auto raw = std::make_shared<std::vector<uint8_t>>();
    if (!smart_decompress(payload.data(), payload.size(), flags, raw_len, *raw,
                          kMaxChunkRawBytes)) {
        return nullptr;
    }

    cache_.put(cache_key, raw);
    return raw;
}

int64_t CasVfs::read_at(const VirtualFileHandle& handle, uint64_t pos, void* dst, size_t len) const {
    if (!handle.entry || (!dst && len > 0)) return -1;
    const FileEntry& fe = *handle.entry;

    auto box = std::static_pointer_cast<const OpenEntryBox>(handle.pin.lock());
    auto key_still_valid_locked = [&](const OpenEntryBox& b) -> bool {
        if (!b.has_key_id) return true;
        if (!keyring_.has_key(b.key_id)) return false;
        const auto ke_it = key_epochs_.find(b.key_id);
        const uint64_t cur_epoch = (ke_it != key_epochs_.end()) ? ke_it->second : 0u;
        return cur_epoch == b.key_epoch;
    };

    if (pos >= fe.raw_size || len == 0 || fe.chunks.empty()) {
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

    if (box != nullptr && !box->chunks.empty()) {
        auto it = std::upper_bound(
            box->chunks.begin(), box->chunks.end(), pos,
            [](uint64_t target, const OpenEntryBox::ChunkState& c) { return target < c.raw_offset; });
        if (it != box->chunks.begin()) --it;

        size_t chunk_idx = static_cast<size_t>(it - box->chunks.begin());
        while (remaining > 0 && chunk_idx < box->chunks.size()) {
            std::shared_ptr<const std::vector<uint8_t>> plain;
            uint64_t c_raw_offset = 0;
            uint32_t c_raw_len    = 0;

            bool need_rebind = false;
            {
                // Shared lock against GC relocating box->chunks or deleting volumes mid-read,
                // and against remove_key() revoking this handle's key mid-read.
                std::shared_lock<std::shared_mutex> lock(state_mu_);
                if (!key_still_valid_locked(*box)) return -1;
                const auto& c = box->chunks[chunk_idx];
                c_raw_offset = c.raw_offset;
                c_raw_len    = c.raw_len;
                if (cur_pos < c_raw_offset || cur_pos >= c_raw_offset + c_raw_len) {
                    return -1;
                }
                if (c.present) {
                    plain = load_plaintext_chunk_by_loc(c.is_seed, c.vol_id, c.offset,
                                                        c.comp_len, c.raw_len, c.flags,
                                                        box->entry.content_key);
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
                const uint32_t fi = table_->paths.find(box->entry.virtual_path);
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
                if (!found) return -1;
                plain = load_plaintext_chunk_by_loc(s, vid, off, clen, rlen, flg,
                                                    box->entry.content_key);
            }

            if (!plain || plain->size() != c_raw_len) {
                return -1;
            }
            const size_t in_chunk_off = static_cast<size_t>(cur_pos - c_raw_offset);
            const size_t copy_n = std::min<size_t>(remaining, c_raw_len - in_chunk_off);
            std::memcpy(out_ptr, plain->data() + in_chunk_off, copy_n);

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
        auto plain = load_plaintext_chunk_by_loc(is_seed, rec.vol_id, rec.offset,
                                                 rec.comp_len, c.raw_len, c.flags,
                                                 fe.content_key);
        if (!plain || plain->size() != c.raw_len) {
            return -1;
        }
        const size_t in_chunk_off = static_cast<size_t>(cur_pos - c.raw_offset);
        const size_t copy_n = std::min<size_t>(remaining, c.raw_len - in_chunk_off);
        std::memcpy(out_ptr, plain->data() + in_chunk_off, copy_n);

        out_ptr   += copy_n;
        cur_pos   += copy_n;
        remaining -= copy_n;
        ++it;
    }

    return static_cast<int64_t>(to_read - remaining);
}

bool CasVfs::extract_to_file(const std::string& virtual_path, const std::string& dest_path) const {
    auto h = open(virtual_path);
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

    const CompiledFilter compiled(keep_filter);
    std::unordered_set<Hash32, Hash32Hash> live_hashes;
    std::unordered_set<VolumeStore::GcLocKey, VolumeStore::GcLocKeyHash> live_locs;

    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);

        // If chunks were committed since the table was last bound, rebind first so live_locs
        // sees every chunk belonging to kept files in the mounted table. Abort GC if the
        // on-disk manifest cannot be read rather than sweeping with an incomplete live set.
        if (has_current_release_ && table_ && table_->has_missing_chunks &&
            store_.commit_epoch() != table_->bound_commit_epoch) {
            if (!rebuild_file_table_locked()) return {};
        }

        if (has_current_release_ && table_ && !table_->files.empty()) {
            const auto tag_mask = table_->tags.build_filter_mask(
                compiled.tags, compiled.exclude, compiled.all, compiled.exclude_only);

            std::unordered_set<uint32_t> explicit_path_indices;
            if (!compiled.all && !compiled.paths.empty()) {
                for (const auto& p : compiled.paths) {
                    const uint32_t fi = table_->paths.find(p);
                    if (fi != FrontCodedPaths::kNotFound) explicit_path_indices.insert(fi);
                }
            }

            const uint32_t nfiles = static_cast<uint32_t>(table_->files.size());
            for (uint32_t fi = 0; fi < nfiles; ++fi) {
                bool keep = compiled.all;
                if (!keep && !explicit_path_indices.empty() &&
                    explicit_path_indices.find(fi) != explicit_path_indices.end()) {
                    keep = true;
                }
                if (!keep) {
                    const uint32_t sid = table_->tags.resolve_set_id(fi, table_->files[fi].tag_set_id);
                    keep = (sid < tag_mask.size() && tag_mask[sid] != 0);
                }
                if (!keep) continue;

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

        // Only reload current_manifest.bin when there are locked/unreadable envelopes or applied
        // patches that need base-release / plan-level marking.
        const bool chain_on_release = has_current_release_ && !applied_patches_.empty();
        const bool need_disk_manifest =
            has_current_release_ &&
            (!current_locked_keys_.empty() || !current_unreadable_keys_.empty() || chain_on_release);

        if (need_disk_manifest) {
            Manifest base_manifest{};
            if (!load_current_manifest_locked(base_manifest)) return {};
            for (const auto& sub : base_manifest.submanifests) {
                Key32 key{};
                const bool locked = !keyring_.get_key(sub.key_id, key);
                if (!locked && current_unreadable_keys_.find(sub.key_id) ==
                                   current_unreadable_keys_.end()) {
                    continue;
                }
                for (const auto& dp : sub.envelope.download_plan) live_hashes.insert(dp.chunk_id);
            }

            if (chain_on_release && patches_contiguous_on_base(base_manifest, applied_patches_)) {
                for (const auto& sub : base_manifest.submanifests) {
                    Key32 key{};
                    if (!keyring_.get_key(sub.key_id, key)) continue;
                    std::vector<FileEntry> entries;
                    if (!open_submanifest(sub, key, entries)) continue;
                    for (const auto& fe : entries) {
                        if (!compiled.matches(fe)) continue;
                        for (const auto& c : fe.chunks) live_hashes.insert(c.chunk_id);
                    }
                }
            }
        }

        if (chain_on_release) {
            for (size_t layer = 0; layer < applied_patches_.size(); ++layer) {
                const bool layer_unknown = layer >= applied_patch_unreadable_keys_.size();
                const auto& p = applied_patches_[layer];
                Key32 key{};
                const bool locked = !keyring_.get_key(p.key_id, key);
                const bool unreadable =
                    layer_unknown ||
                    applied_patch_unreadable_keys_[layer].find(p.key_id) !=
                        applied_patch_unreadable_keys_[layer].end();
                if (!locked && !unreadable) continue;
                for (const auto& dp : p.envelope.download_plan) live_hashes.insert(dp.chunk_id);
            }
        }

        // Pin chunks held by any currently open VirtualFileHandle (even from evicted versions or
        // unsubscribed tags).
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
            for (const auto& c : box->chunks) {
                if (c.present && !c.is_seed) {
                    live_locs.insert(VolumeStore::GcLocKey{c.vol_id, c.offset});
                }
            }
        }

        for (const auto& m : extra_live_manifests) {
            m.for_each_plan_entry(
                [&](const DownloadPlanEntry& dp) { live_hashes.insert(dp.chunk_id); });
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
        clear_rebind_hints();

        if (active_update_sessions_.load(std::memory_order_acquire) == 0 &&
            table_ && !table_->files.empty()) {
            store_.unload_index();
        }
        return stats;
    }
}

bool CasVfs::rebuild_index() {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    const bool ok = store_.rebuild_index_from_volumes();
    if (ok) {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        // Truncating corrupt volume tails allows subsequent appends to reuse the same
        // (vol_id, offset), so drop location-keyed plaintext cache entries.
        cache_.clear();
        if (has_current_release_ && table_ && !table_->files.empty()) {
            rebuild_file_table_locked();
        }
    }
    return ok;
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
