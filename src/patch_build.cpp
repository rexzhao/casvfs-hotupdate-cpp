// Building a keyless Sorted-CDC shard-delta PatchManifest (CPAT fmt 4) from two CMNF fmt 13
// releases — offline only, zero keys required.
#include "casvfs/patch.hpp"

#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"
#include "pack_name.hpp"

#include <fstream>
#include <unordered_set>
#include <vector>

namespace casvfs {

namespace {

bool pack_tables_equal(const std::vector<PackVolumeEntry>& a,
                       const std::vector<PackVolumeEntry>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].pack_hash != b[i].pack_hash || a[i].byte_size != b[i].byte_size ||
            a[i].flags != b[i].flags) {
            return false;
        }
    }
    return true;
}

std::string patch_file_path_for(const std::string& out_dir, const PathLayout& layout,
                                const PackHash16& hash) {
    return join_layout_path(out_dir, patch_rel_path(layout, hash));
}

bool read_back_and_verify(const std::string& path, size_t expected_size, const Hash32& expected_hash,
                          std::string& err) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) {
        err = "cannot read back " + path;
        return false;
    }
    const std::streamoff sz = ifs.tellg();
    if (sz < 0 || static_cast<size_t>(sz) != expected_size) {
        err = "read-back size mismatch for " + path;
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(expected_size);
    if (expected_size > 0 &&
        !ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(expected_size))) {
        err = "short read-back for " + path;
        return false;
    }
    if (blake3_hash(buf.data(), buf.size()) != expected_hash) {
        err = "read-back blake3 mismatch for " + path;
        return false;
    }
    return true;
}

} // namespace

bool build_patch_in_memory(const Manifest& from,
                           const Manifest& to,
                           uint32_t patch_id,
                           uint32_t max_shards,
                           PatchManifest& out_patch,
                           PatchBuildReport& out_report,
                           std::string& out_error) {
    out_patch  = PatchManifest{};
    out_report = PatchBuildReport{};
    out_error.clear();

    if (from.version == to.version) {
        out_error = "the two releases are the same version (v" + std::to_string(from.version) + ")";
        return false;
    }

    const std::vector<uint8_t> from_bytes = serialize_manifest(from);
    if (from_bytes.empty()) {
        out_error = "from release: cannot serialize CMNF v13 manifest";
        return false;
    }
    const std::vector<uint8_t> to_bytes = serialize_manifest(to);
    if (to_bytes.empty()) {
        out_error = "to release: cannot serialize CMNF v13 manifest";
        return false;
    }

    const Hash32 base_hash   = blake3_hash(from_bytes.data(), from_bytes.size());
    const Hash32 target_hash = blake3_hash(to_bytes.data(), to_bytes.size());

    std::vector<ShardKey16> base_keys;
    base_keys.reserve(from.shards.size());
    std::unordered_set<ShardKey16, ShardKey16Hash> base_key_set;
    base_key_set.reserve(from.shards.size());
    for (const auto& sh : from.shards) {
        const ShardKey16 sk = compute_shard_key(sh, from.pack_table);
        if (!base_key_set.insert(sk).second) {
            out_error = "from release: duplicate ShardKey16";
            return false;
        }
        base_keys.push_back(sk);
    }

    std::vector<ShardKey16> target_keys;
    target_keys.reserve(to.shards.size());
    std::unordered_set<ShardKey16, ShardKey16Hash> target_key_set;
    target_key_set.reserve(to.shards.size());
    std::vector<EnvelopeShard> new_shards;

    uint64_t reused_count = 0;
    for (const auto& sh : to.shards) {
        const ShardKey16 sk = compute_shard_key(sh, to.pack_table);
        if (!target_key_set.insert(sk).second) {
            out_error = "to release: duplicate ShardKey16";
            return false;
        }
        target_keys.push_back(sk);
        if (base_key_set.find(sk) != base_key_set.end()) {
            ++reused_count;
        } else {
            new_shards.push_back(sh);
        }
    }

    const uint32_t effective_pid = (patch_id != 0) ? patch_id : 1u;
    out_report.base_version   = from.version;
    out_report.target_version = to.version;
    out_report.patch_id       = effective_pid;
    out_report.shards_total   = to.shards.size();
    out_report.shards_reused  = reused_count;
    out_report.shards_changed = new_shards.size();

    if (new_shards.empty() && target_keys == base_keys &&
        pack_tables_equal(from.pack_table, to.pack_table) && from.salt_id == to.salt_id) {
        out_report.identical      = true;
        out_report.skipped_reason = "the two releases have identical shards and pack table";
        return true;
    }

    const uint64_t removed_shards =
        (from.shards.size() >= reused_count) ? (from.shards.size() - reused_count) : 0u;
    if (max_shards > 0 && new_shards.size() + removed_shards > max_shards) {
        out_report.skipped_reason =
            std::to_string(new_shards.size() + removed_shards) +
            " shard(s) differ, over the --max-shards limit of " +
            std::to_string(max_shards) + "; this is a release, not a hotfix";
        return true;
    }

    PatchManifest patch{};
    patch.base_version           = from.version;
    patch.target_version         = to.version;
    patch.patch_id               = effective_pid;
    patch.salt_id                = to.salt_id;
    patch.base_manifest_blake3   = base_hash;
    patch.target_manifest_blake3 = target_hash;
    patch.target_pack_table      = to.pack_table;
    patch.target_shard_keys      = std::move(target_keys);
    patch.new_shards             = std::move(new_shards);

    out_patch = std::move(patch);
    return true;
}

bool build_patch_between(const PatchBuildOptions& opts,
                         PatchBuildReport& out,
                         std::string& err) {
    out = PatchBuildReport{};
    err.clear();
    if (!validate_layout(opts.path_layout, err)) return false;

    Manifest from_m{};
    Manifest to_m{};
    if (!load_manifest_file(opts.from_manifest, opts.path_layout, from_m)) {
        err = "from release: cannot read manifest " + opts.from_manifest;
        return false;
    }
    if (!load_manifest_file(opts.to_manifest, opts.path_layout, to_m)) {
        err = "to release: cannot read manifest " + opts.to_manifest;
        return false;
    }

    PatchManifest patch{};
    if (!build_patch_in_memory(from_m, to_m, opts.patch_id, opts.max_shards, patch, out, err)) {
        return false;
    }
    if (!out.skipped_reason.empty()) {
        return true;
    }

    const std::vector<uint8_t> serialized = serialize_patch_manifest(patch);
    if (serialized.empty()) {
        err = "failed to serialize patch";
        return false;
    }
    out.patch_bytes = serialized.size();
    out.patch_hash  = blake3_hash(serialized.data(), serialized.size());

    if (opts.max_patch_bytes > 0 && serialized.size() >= opts.max_patch_bytes) {
        out.exceeded_max_bytes = true;
        out.skipped_reason = "patch size (" + std::to_string(serialized.size()) +
                             " bytes) reached max_patch_bytes (" +
                             std::to_string(opts.max_patch_bytes) + ")";
        return true;
    }

    std::string out_dir = opts.output_dir;
    if (out_dir.empty()) {
        out_dir = infer_root_from_manifest_path(opts.path_layout, opts.to_manifest);
    }
    const std::string path =
        patch_file_path_for(out_dir, opts.path_layout, hash32_to_pack_hash16(out.patch_hash));
    if (!ensure_parent_dir(path, err)) return false;
    if (!VolumeStore::atomic_write_file(path, serialized.data(), serialized.size())) {
        err = "cannot write " + path;
        return false;
    }
    if (!read_back_and_verify(path, serialized.size(), out.patch_hash, err)) {
        return false;
    }
    out.patch_path = path;
    return true;
}

} // namespace casvfs
