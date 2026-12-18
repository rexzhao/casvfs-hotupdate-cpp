// CPAT fmt 4: keyless Sorted-CDC shard-delta patch serialization, verification, and merging.
#include "casvfs/patch.hpp"
#include "bin_io.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"
#include "manifest_internal.hpp"
#include <fstream>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace casvfs {

namespace {

using binio::BinReader;
using binio::BinWriter;

// Minimum serialized EnvelopeShard = key_id(4) + shard_version(4) + dp_count(4) + plain_flags(1) +
// plain_raw_len(4) + blob_len(4) + nonce(12) + tag(16).
constexpr size_t kMinEnvelopeShardBytes = 4 + 4 + 4 + 1 + 4 + 4 + 12 + 16;

bool read_whole_patch_file(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const std::streamoff sz = ifs.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > kMaxPatchFileBytes) return false;
    ifs.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(sz));
    return static_cast<bool>(
        ifs.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(sz)));
}

bool validate_patch_structure(const PatchManifest& p,
                              std::vector<ShardKey16>* out_new_shard_keys = nullptr) {
    if (out_new_shard_keys) out_new_shard_keys->clear();
    if (p.base_version == 0 || p.target_version == 0 || p.base_version == p.target_version ||
        p.patch_id == 0) {
        return false;
    }
    if (p.target_shard_keys.size() > kMaxManifestShards) return false;
    if (p.new_shards.size() > p.target_shard_keys.size()) return false;
    if (!detail::validate_pack_table(p.target_pack_table)) return false;

    std::unordered_map<ShardKey16, size_t, ShardKey16Hash> key_pos;
    key_pos.reserve(p.target_shard_keys.size());
    for (size_t i = 0; i < p.target_shard_keys.size(); ++i) {
        if (!key_pos.emplace(p.target_shard_keys[i], i).second) {
            return false; // duplicate ShardKey16 in target_shard_keys
        }
    }

    std::vector<ShardKey16> new_keys;
    if (out_new_shard_keys) new_keys.reserve(p.new_shards.size());
    size_t prev_pos = 0;
    bool have_prev = false;
    for (const auto& sh : p.new_shards) {
        if (!detail::validate_plan_against_pack_table(p.target_pack_table, sh.download_plan)) {
            return false;
        }
        const ShardKey16 sk = compute_shard_key(sh, p.target_pack_table);
        const auto it = key_pos.find(sk);
        if (it == key_pos.end()) return false; // unreferenced/redundant shard in new_shards
        if (have_prev && it->second <= prev_pos) {
            return false; // duplicate or out-of-order new_shard relative to target_shard_keys
        }
        if (out_new_shard_keys) new_keys.push_back(sk);
        prev_pos = it->second;
        have_prev = true;
    }
    if (out_new_shard_keys) *out_new_shard_keys = std::move(new_keys);
    return true;
}

} // namespace

std::vector<uint8_t> serialize_patch_manifest(const PatchManifest& p) {
    if (!validate_patch_structure(p)) return {};

    size_t est = 24u + 64u + detail::estimate_pack_table_bytes(p.target_pack_table) +
                 4u + p.target_shard_keys.size() * sizeof(ShardKey16) + 4u;
    for (const auto& sh : p.new_shards) {
        est += detail::estimate_envelope_shard_bytes(sh);
    }

    BinWriter w;
    w.reserve(est);
    w.write_u32(kPatchMagic);
    w.write_u32(kPatchFmtVer);
    w.write_u32(p.base_version);
    w.write_u32(p.target_version);
    w.write_u32(p.patch_id);
    w.write_u32(p.salt_id);
    w.write_bytes(p.base_manifest_blake3.data(), p.base_manifest_blake3.size());
    w.write_bytes(p.target_manifest_blake3.data(), p.target_manifest_blake3.size());

    if (!detail::write_pack_table(w, p.target_pack_table)) return {};

    w.write_u32(static_cast<uint32_t>(p.target_shard_keys.size()));
    for (const auto& sk : p.target_shard_keys) {
        w.write_bytes(sk.data(), sk.size());
    }

    w.write_u32(static_cast<uint32_t>(p.new_shards.size()));
    for (const auto& sh : p.new_shards) {
        if (!detail::write_envelope_shard(w, sh, p.target_pack_table)) return {};
    }
    return w.take();
}

bool deserialize_patch_manifest(const uint8_t* data, size_t len, PatchManifest& out) {
    if (!data && len > 0) return false;
    BinReader r(data, len);

    uint32_t magic = 0, fmt = 0;
    if (!r.read_u32(magic) || magic != kPatchMagic ||
        !r.read_u32(fmt) || fmt != kPatchFmtVer) {
        return false;
    }

    PatchManifest p{};
    if (!r.read_u32(p.base_version) ||
        !r.read_u32(p.target_version) ||
        !r.read_u32(p.patch_id) ||
        !r.read_u32(p.salt_id) ||
        !r.read_bytes(p.base_manifest_blake3.data(), p.base_manifest_blake3.size()) ||
        !r.read_bytes(p.target_manifest_blake3.data(), p.target_manifest_blake3.size())) {
        return false;
    }
    if (p.base_version == 0 || p.target_version == 0 || p.base_version == p.target_version ||
        p.patch_id == 0) {
        return false;
    }

    if (!detail::read_pack_table(r, p.target_pack_table)) return false;

    uint32_t key_count = 0;
    if (!r.read_u32(key_count)) return false;
    if (key_count > kMaxManifestShards ||
        static_cast<size_t>(key_count) > r.remaining() / sizeof(ShardKey16)) {
        return false;
    }
    p.target_shard_keys.resize(key_count);
    for (uint32_t i = 0; i < key_count; ++i) {
        if (!r.read_bytes(p.target_shard_keys[i].data(), p.target_shard_keys[i].size())) {
            return false;
        }
    }

    uint32_t new_count = 0;
    if (!r.read_u32(new_count)) return false;
    if (new_count > key_count ||
        static_cast<size_t>(new_count) > r.remaining() / kMinEnvelopeShardBytes) {
        return false;
    }
    p.new_shards.resize(new_count);
    for (uint32_t i = 0; i < new_count; ++i) {
        if (!detail::read_envelope_shard(r, p.target_pack_table, p.new_shards[i])) {
            return false;
        }
    }
    // A patch carries shards of its own, and those never pass through the CMNF reader - so this is
    // the only place a bound on their aggregate plaintext can be applied before a merge composes
    // them with the base. Without it a small CPAT can name a large amount of compressed data and
    // have it inflated during activation.
    if (!manifest_plain_total_within_budget(p.new_shards)) return false;
    if (!r.at_end()) return false;
    if (!validate_patch_structure(p)) return false;

    out = std::move(p);
    return true;
}

bool save_patch_manifest_file(const std::string& path, const PatchManifest& patch) {
    const auto bytes = serialize_patch_manifest(patch);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool load_patch_manifest_file(const std::string& path, PatchManifest& out) {
    std::vector<uint8_t> buf;
    if (!read_whole_patch_file(path, buf)) return false;
    return deserialize_patch_manifest(buf.data(), buf.size(), out);
}

bool peek_patch_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver) {
    if (!data || len < 8) return false;
    BinReader r(data, len);
    uint32_t magic = 0, fmt = 0;
    if (!r.read_u32(magic) || magic != kPatchMagic) return false;
    if (!r.read_u32(fmt)) return false;
    out_fmt_ver = fmt;
    return true;
}

namespace detail {

bool merge_patch_step(const Manifest& base,
                      Manifest* movable_base,
                      const Hash32* precomputed_base_hash,
                      const std::vector<ShardKey16>* precomputed_base_keys,
                      const PatchManifest& patch,
                      Manifest& out,
                      std::string* why,
                      std::vector<uint8_t>* out_bytes,
                      std::vector<uint8_t>* scratch_buf) {
    if (out_bytes) out_bytes->clear();
    auto fail = [&](std::string msg) {
        if (why) *why = std::move(msg);
        return false;
    };

    if (base.version != patch.base_version) {
        return fail("patch expects base v" + std::to_string(patch.base_version) +
                    " but base manifest is v" + std::to_string(base.version));
    }
    if (patch.target_version == 0 || patch.base_version == patch.target_version) {
        return fail("patch has invalid base/target version endpoints");
    }

    std::vector<uint8_t> local_scratch;
    std::vector<uint8_t>* scratch = scratch_buf ? scratch_buf : &local_scratch;

    // 1. Authenticate base manifest exact BLAKE3 and collect its ShardKey16s in a single pass
    //    (or reuse the verified hash & keys carried forward from the previous step of a chain).
    std::vector<ShardKey16> computed_base_keys;
    const std::vector<ShardKey16>* base_keys = nullptr;
    if (precomputed_base_hash != nullptr && precomputed_base_keys != nullptr &&
        precomputed_base_keys->size() == base.shards.size()) {
        if (*precomputed_base_hash != patch.base_manifest_blake3) {
            return fail("base manifest BLAKE3 does not match patch.base_manifest_blake3");
        }
        base_keys = precomputed_base_keys;
    } else {
        std::vector<uint8_t> base_bytes =
            serialize_manifest_internal(base, &computed_base_keys, true, scratch);
        if (base_bytes.empty()) {
            return fail("base manifest cannot be serialized canonically");
        }
        const Hash32 base_hash = blake3_hash(base_bytes.data(), base_bytes.size());
        // Recycle the serialized base buffer for the merged output below.
        *scratch = std::move(base_bytes);
        if (base_hash != patch.base_manifest_blake3) {
            return fail("base manifest BLAKE3 does not match patch.base_manifest_blake3");
        }
        base_keys = &computed_base_keys;
    }

    std::vector<ShardKey16> new_shard_keys;
    if (!validate_patch_structure(patch, &new_shard_keys)) {
        return fail("patch structure validation failed");
    }

    // 2. Build target pack_hash -> new_idx mapping.
    std::unordered_map<PackHash16, uint32_t, PackHash16Hash> target_pack_idx;
    target_pack_idx.reserve(patch.target_pack_table.size());
    for (size_t i = 0; i < patch.target_pack_table.size(); ++i) {
        target_pack_idx[patch.target_pack_table[i].pack_hash] = static_cast<uint32_t>(i);
    }

    // 3. Index base shards and patch new_shards by their already-computed ShardKey16s.
    std::unordered_map<ShardKey16, size_t, ShardKey16Hash> base_shard_map;
    base_shard_map.reserve(base_keys->size());
    for (size_t i = 0; i < base_keys->size(); ++i) {
        base_shard_map[(*base_keys)[i]] = i;
    }

    std::unordered_map<ShardKey16, size_t, ShardKey16Hash> new_shard_map;
    new_shard_map.reserve(new_shard_keys.size());
    for (size_t i = 0; i < new_shard_keys.size(); ++i) {
        new_shard_map[new_shard_keys[i]] = i;
    }

    // 4. Assemble target shards in exact target_shard_keys order, remapping remote_pack_idx for
    //    reused base shards without decrypting anything.
    //    Because validate_patch_structure proved target_shard_keys has no duplicates, each base
    //    shard is referenced at most once and can be moved directly when movable_base is provided.
    Manifest merged{};
    merged.version    = patch.target_version;
    merged.salt_id    = patch.salt_id;
    merged.pack_table = patch.target_pack_table;
    merged.shards.reserve(patch.target_shard_keys.size());

    for (size_t i = 0; i < patch.target_shard_keys.size(); ++i) {
        const ShardKey16& sk = patch.target_shard_keys[i];
        EnvelopeShard sh{};
        const auto nit = new_shard_map.find(sk);
        if (nit != new_shard_map.end()) {
            sh = patch.new_shards[nit->second];
        } else {
            const auto bit = base_shard_map.find(sk);
            if (bit == base_shard_map.end()) {
                return fail("missing shard referenced by patch.target_shard_keys[" +
                            std::to_string(i) + "]");
            }
            if (movable_base != nullptr) {
                sh = std::move(movable_base->shards[bit->second]);
            } else {
                sh = base.shards[bit->second];
            }
            for (auto& dp : sh.download_plan) {
                if (dp.remote_pack_idx >= base.pack_table.size()) {
                    return fail("base shard has out-of-range remote_pack_idx");
                }
                const PackHash16& ph = base.pack_table[dp.remote_pack_idx].pack_hash;
                const auto pit = target_pack_idx.find(ph);
                if (pit == target_pack_idx.end()) {
                    return fail("reused base shard references pack absent from target_pack_table");
                }
                dp.remote_pack_idx = pit->second;
            }
        }
        if (!merged.shards.empty() && sh.key_id < merged.shards.back().key_id) {
            return fail("merged shards violate non-decreasing key_id invariant");
        }
        merged.shards.push_back(std::move(sh));
    }

    // 5. Serialize merged CMNF v13 and enforce exact byte-for-byte BLAKE3 identity.
    //    ShardKey16 uniqueness is already guaranteed because target_shard_keys is unique and
    //    pack_hash-preserving index remapping leaves ShardKey16 invariant.
    std::vector<uint8_t> merged_bytes = serialize_manifest_internal(merged, nullptr, false, scratch);
    if (merged_bytes.empty()) {
        return fail("merged manifest failed canonical serialization");
    }
    const Hash32 merged_hash = blake3_hash(merged_bytes.data(), merged_bytes.size());
    if (merged_hash != patch.target_manifest_blake3) {
        *scratch = std::move(merged_bytes);
        return fail("merged manifest BLAKE3 mismatch (tampered or mismatched target_manifest_blake3)");
    }

    if (!assign_file_ids(merged)) return fail("inconsistent target file ID layout");
    out = std::move(merged);
    if (out_bytes) {
        *out_bytes = std::move(merged_bytes);
    } else if (scratch_buf) {
        *scratch_buf = std::move(merged_bytes);
    }
    return true;
}

} // namespace detail

bool merge_patch(const Manifest& base,
                 const PatchManifest& patch,
                 Manifest& out,
                 std::string* why,
                 std::vector<uint8_t>* out_bytes) {
    return detail::merge_patch_step(base, nullptr, nullptr, nullptr, patch, out, why, out_bytes,
                                    nullptr);
}

bool load_release_snapshot(const std::string& manifest_path,
                           const PathLayout& layout,
                           const std::unordered_map<uint32_t, Key32>& keys,
                           ReleaseSnapshot& out,
                           std::string& err) {
    out = ReleaseSnapshot{};
    Manifest m{};
    if (!load_manifest_file(manifest_path, layout, m)) {
        err = "cannot load manifest: " + manifest_path;
        return false;
    }

    out.version    = m.version;
    out.salt_id    = m.salt_id;
    out.pack_table = m.pack_table;

    std::unordered_set<uint32_t> seen_kids;
    for (const auto& sh : m.shards) {
        if (!sh.stores_paths()) {
            err = "a path-keyed release snapshot requires a manifest with paths";
            return false;
        }
        if (!seen_kids.insert(sh.key_id).second) continue;
        const auto kit = keys.find(sh.key_id);
        if (sh.key_id != kPlainKeyId && kit == keys.end()) {
            err = "missing key for key_id=" + std::to_string(sh.key_id) +
                  " in " + manifest_path;
            return false;
        }
        std::vector<FileEntry> entries;
        if (!open_key_shards(m, sh.key_id, sh.key_id == kPlainKeyId ? Key32{} : kit->second, entries)) {
            err = "cannot open shards for key_id=" + std::to_string(sh.key_id) +
                  " in " + manifest_path;
            return false;
        }
        for (auto& fe : entries) {
            const std::string vp = fe.virtual_path;
            if (out.files.find(vp) != out.files.end()) {
                err = "duplicate virtual path across envelopes: " + vp;
                return false;
            }
            out.files.emplace(vp, ReleaseFile{sh.key_id, std::move(fe)});
        }
    }
    return true;
}

bool load_release_snapshot(const std::string& manifest_path,
                           const std::unordered_map<uint32_t, Key32>& keys,
                           ReleaseSnapshot& out,
                           std::string& err) {
    static const PathLayout kDefaultLayout{};
    return load_release_snapshot(manifest_path, kDefaultLayout, keys, out, err);
}

} // namespace casvfs
