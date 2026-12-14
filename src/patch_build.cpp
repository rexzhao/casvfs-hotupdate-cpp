// Building a single-key_id SubPatch (CPAT fmt 3) from two published releases - offline only.
#include "casvfs/patch.hpp"

#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"
#include "pack_name.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace casvfs {

namespace {

bool same_file(const FileEntry& a, const FileEntry& b) {
    if (a.raw_size != b.raw_size) return false;
    if (a.tags != b.tags) return false;
    if (a.chunks.size() != b.chunks.size()) return false;
    for (size_t i = 0; i < a.chunks.size(); ++i) {
        if (a.chunks[i].chunk_id != b.chunks[i].chunk_id) return false;
        if (a.chunks[i].raw_offset != b.chunks[i].raw_offset) return false;
        if (a.chunks[i].raw_len != b.chunks[i].raw_len) return false;
        if (a.chunks[i].flags != b.chunks[i].flags) return false;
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

bool build_patch_between(const PatchBuildOptions& opts, PatchBuildReport& out, std::string& err) {
    out = PatchBuildReport{};
    out.key_id = opts.key_id;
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
    if (from_m.version == to_m.version) {
        err = "the two releases are the same version (v" + std::to_string(from_m.version) + ")";
        return false;
    }

    const SubManifest* from_sub = from_m.find_submanifest(opts.key_id);
    const SubManifest* to_sub   = to_m.find_submanifest(opts.key_id);
    if (from_sub == nullptr) {
        err = "from release has no submanifest for key_id=" + std::to_string(opts.key_id);
        return false;
    }
    if (to_sub == nullptr) {
        err = "to release has no submanifest for key_id=" + std::to_string(opts.key_id);
        return false;
    }

    out.version_from = from_sub->sub_version;
    out.version_to   = to_sub->sub_version;

    const auto kit = opts.keys.find(opts.key_id);
    if (kit == opts.keys.end()) {
        err = "no --key provided for key_id=" + std::to_string(opts.key_id);
        return false;
    }

    std::vector<FileEntry> from_entries;
    std::vector<FileEntry> to_entries;
    if (!open_submanifest(*from_sub, kit->second, from_entries)) {
        err = "from release: key_id=" + std::to_string(opts.key_id) +
              " does not open its submanifest";
        return false;
    }
    if (!open_submanifest(*to_sub, kit->second, to_entries)) {
        err = "to release: key_id=" + std::to_string(opts.key_id) +
              " does not open its submanifest";
        return false;
    }

    std::map<std::string, const FileEntry*> from_map;
    for (const auto& fe : from_entries) from_map[fe.virtual_path] = &fe;
    std::map<std::string, const FileEntry*> to_map;
    for (const auto& fe : to_entries) to_map[fe.virtual_path] = &fe;

    std::vector<FileEntry> changed;
    std::vector<std::string> deleted;
    for (const auto& kv : to_map) {
        const auto it = from_map.find(kv.first);
        if (it == from_map.end()) {
            ++out.files_added;
            changed.push_back(*kv.second);
            continue;
        }
        if (!same_file(*it->second, *kv.second)) {
            ++out.files_changed;
            changed.push_back(*kv.second);
        } else {
            ++out.files_unchanged;
        }
    }
    for (const auto& kv : from_map) {
        if (to_map.find(kv.first) == to_map.end()) {
            ++out.files_deleted;
            deleted.push_back(kv.first);
        }
    }
    std::sort(deleted.begin(), deleted.end());

    if (changed.empty() && deleted.empty()) {
        out.skipped_reason = "the two releases have identical file tables for key_id=" +
                             std::to_string(opts.key_id);
        return true;
    }
    if (from_sub->sub_version == to_sub->sub_version) {
        err = "key_id=" + std::to_string(opts.key_id) +
              " differs between releases but both declare sub_version=" +
              std::to_string(from_sub->sub_version);
        return false;
    }
    if (opts.max_files > 0 && changed.size() + deleted.size() > opts.max_files) {
        out.skipped_reason = std::to_string(changed.size() + deleted.size()) +
                             " file(s) differ, over the --max-files limit of " +
                             std::to_string(opts.max_files) +
                             "; this is a release, not a hotfix";
        return true;
    }

    const uint32_t patch_id = opts.patch_id != 0 ? opts.patch_id : 1u;

    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> to_locations;
    to_locations.reserve(to_sub->envelope.download_plan.size());
    for (const auto& dp : to_sub->envelope.download_plan) to_locations[dp.chunk_id] = dp;

    std::unordered_set<Hash32, Hash32Hash> from_chunks;
    from_chunks.reserve(from_sub->envelope.download_plan.size());
    for (const auto& dp : from_sub->envelope.download_plan) from_chunks.insert(dp.chunk_id);

    std::vector<PackVolumeEntry> patch_pack_table;
    std::unordered_map<PackHash16, uint32_t, PackHash16Hash> patch_pack_idx;
    std::vector<DownloadPlanEntry> patch_plan;
    std::unordered_set<Hash32, Hash32Hash> patch_plan_seen;

    auto locate = [&](const Hash32& id) -> bool {
        if (!patch_plan_seen.insert(id).second) return true;
        const auto it = to_locations.find(id);
        if (it == to_locations.end()) return false;
        DownloadPlanEntry dp = it->second;
        if (dp.remote_pack_idx >= to_sub->pack_table.size()) return false;
        const PackVolumeEntry& pv = to_sub->pack_table[dp.remote_pack_idx];
        auto pit = patch_pack_idx.find(pv.pack_hash);
        if (pit == patch_pack_idx.end()) {
            const uint32_t new_idx = static_cast<uint32_t>(patch_pack_table.size());
            patch_pack_table.push_back(pv);
            pit = patch_pack_idx.emplace(pv.pack_hash, new_idx).first;
        }
        dp.remote_pack_idx = pit->second;
        patch_plan.push_back(dp);
        if (from_chunks.find(id) == from_chunks.end()) out.new_bytes += dp.comp_len;
        return true;
    };

    for (const auto& fe : changed) {
        for (const auto& c : fe.chunks) {
            if (!locate(c.chunk_id)) {
                err = "chunk of " + fe.virtual_path +
                      " is not described by the target submanifest's plan";
                return false;
            }
        }
    }
    out.chunk_count = patch_plan.size();

    const PatchManifest patch = seal_patch_manifest(
        opts.key_id, from_sub->sub_version, to_sub->sub_version, patch_id, to_sub->salt_id,
        kit->second, deleted, changed, patch_pack_table, patch_plan, opts.compression_level);
    if (patch.envelope.cipher_blob.empty()) {
        err = "failed to seal patch envelope for key_id=" + std::to_string(opts.key_id);
        return false;
    }

    const std::vector<uint8_t> serialized = serialize_patch_manifest(patch);
    if (serialized.empty()) {
        err = "failed to serialize patch";
        return false;
    }
    out.patch_bytes = serialized.size();
    out.patch_hash  = blake3_hash(serialized.data(), serialized.size());

    if (opts.max_patch_bytes > 0 && serialized.size() >= opts.max_patch_bytes) {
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
