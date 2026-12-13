// Building a patch from two published releases - offline only.
//
// Split out of patch.cpp so a client library does not have to carry it. Reading and applying a
// patch is runtime work (patch.cpp); deriving one needs both releases' manifests, every envelope
// key, and a pack writer, and nothing in a player ever calls it. Keeping the two in one
// translation unit meant the packer's dependencies came along in every shared library build.
#include "casvfs/patch.hpp"

#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"
#include "pack_name.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace casvfs {

namespace fs = std::filesystem;

namespace {

// Two entries are the same file when a client would read the same bytes: same size, same tags,
// and the same chunk sequence. Comparing chunk ids (not offsets) is what makes this independent
// of where the blocks happen to live - a delta repack that moved a chunk keeps it unchanged.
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

// Naming lives in path_layout.hpp so the packer, retain and CLI all agree; this wrapper only
// joins the content-addressed relative path onto the output directory.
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
    if (!validate_layout(opts.path_layout, err)) return false;

    ReleaseSnapshot from{};
    ReleaseSnapshot to{};
    if (!load_release_snapshot(opts.from_manifest, opts.keys, from, err)) {
        err = "from release: " + err;
        return false;
    }
    if (!load_release_snapshot(opts.to_manifest, opts.keys, to, err)) {
        err = "to release: " + err;
        return false;
    }
    out.version_from = from.version;
    out.version_to   = to.version;
    if (from.version == to.version) {
        // Same version twice would produce a patch whose base_version equals the release it
        // targets, which no client can apply meaningfully. Comparing file counts as well would
        // let a same-version pair through whenever the two happened to differ, and the default
        // patch id (the target version) would then collide with its own base.
        err = "the two releases are the same version (v" + std::to_string(from.version) + ")";
        return false;
    }

    // Patches are content-addressed (<32hex>.bin), so identical (from, to) content must serialize
    // to identical bytes and hash; default patch_id is fixed at 1u rather than scanning or
    // incrementing.
    const uint32_t patch_id = opts.patch_id != 0 ? opts.patch_id : 1u;

    // The diff. "changed" means "a client holding the from-release needs this entry from the
    // patch"; everything else is already on its disk.
    std::vector<ReleaseFile> changed;
    std::vector<std::string> deleted;
    for (const auto& kv : to.files) {
        const auto it = from.files.find(kv.first);
        if (it == from.files.end()) {
            ++out.files_added;
            changed.push_back(kv.second);
            continue;
        }
        // key_id is part of "the same file": a file re-sealed under another key is served from a
        // different envelope, so a client holding the old release must be given it again. It
        // matters most for an empty file, where the chunk comparison has nothing to look at.
        if (it->second.key_id != kv.second.key_id ||
            !same_file(it->second.entry, kv.second.entry)) {
            ++out.files_changed;
            changed.push_back(kv.second);
        } else {
            ++out.files_unchanged;
        }
    }
    for (const auto& kv : from.files) {
        if (to.files.find(kv.first) == to.files.end()) {
            ++out.files_deleted;
            deleted.push_back(kv.first);
        }
    }
    std::sort(deleted.begin(), deleted.end());

    if (changed.empty() && deleted.empty()) {
        out.skipped_reason = "the two releases have identical file tables";
        return true;
    }
    if (opts.max_files > 0 && changed.size() + deleted.size() > opts.max_files) {
        out.skipped_reason = std::to_string(changed.size() + deleted.size()) +
                             " file(s) differ, over the --max-files limit of " +
                             std::to_string(opts.max_files) +
                             "; this is a release, not a hotfix";
        return true;
    }

    // The plan. Every chunk the changed entries reference is located where the TO release says
    // it lives - in this release's own pack or in a historical one - so the patch adds no bytes
    // and no new pack.
    PatchManifest patch{};
    patch.base_version     = from.version;
    // The version this patch lands on, taken from the release it was derived against. Chaining
    // depends on it: a patch that does not name its endpoint cannot be checked against the step it
    // is being attached to.
    patch.target_version   = to.version;
    patch.patch_id         = patch_id;
    patch.deleted_paths    = deleted;
    patch.manifest.version = from.version;
    patch.manifest.salt_id = to.salt_id;

    // The target release's own plan is the authority for where a chunk lives. It came out of the
    // snapshot read above, so this does not touch the packs a second time.
    //
    // fmt 9: the plan is per envelope, so each chunk is routed back to the key_id whose envelope
    // carries it. The chunk itself does not publish that, but ReleaseFile does - `locate()` is
    // always called for a chunk of a known file, so the key_id travels with the entry instead of
    // needing a separate chunk -> key_id index.

    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> to_locations;
    to_locations.reserve(to.download_plan.size());
    for (const auto& dp : to.download_plan) to_locations[dp.chunk_id] = dp;

    // Per-key_id plan and index: plan_pos is an index into the payload envelope's own plan now,
    // so one shared vector would make every envelope's indices ambiguous.
    std::map<uint32_t, std::vector<DownloadPlanEntry>> plan_by_key;
    std::map<uint32_t, std::unordered_map<Hash32, size_t, Hash32Hash>> index_by_key;
    // What a client holding the from-release already has on disk. Reusing a chunk it already
    // stores costs no download, so it must not be counted in new_bytes - that field is what the
    // release script quotes as "this hotfix costs N bytes", and counting shared chunks inflated
    // it by everything the two releases have in common.
    std::unordered_set<Hash32, Hash32Hash> from_chunks;
    from_chunks.reserve(from.download_plan.size());
    for (const auto& dp : from.download_plan) from_chunks.insert(dp.chunk_id);

    std::unordered_map<PackHash16, uint32_t, PackHash16Hash> patch_pack_idx;
    auto locate = [&](const Hash32& id, uint32_t key_id) -> bool {
        auto& plan  = plan_by_key[key_id];
        auto& index = index_by_key[key_id];
        if (index.find(id) != index.end()) return true;
        const auto it = to_locations.find(id);
        if (it == to_locations.end()) return false;
        DownloadPlanEntry dp = it->second;
        if (dp.remote_pack_idx >= to.pack_table.size()) return false;
        const PackVolumeEntry& pv = to.pack_table[dp.remote_pack_idx];
        auto pit = patch_pack_idx.find(pv.pack_hash);
        if (pit == patch_pack_idx.end()) {
            const uint32_t new_idx = static_cast<uint32_t>(patch.manifest.pack_table.size());
            patch.manifest.pack_table.push_back(pv);
            pit = patch_pack_idx.emplace(pv.pack_hash, new_idx).first;
        }
        dp.remote_pack_idx = pit->second;
        index[id] = plan.size();
        plan.push_back(dp);
        if (from_chunks.find(id) == from_chunks.end()) out.new_bytes += dp.comp_len;
        return true;
    };

    std::map<uint32_t, std::vector<FileEntry>> by_key;
    for (auto& rf : changed) {
        for (const auto& c : rf.entry.chunks) {
            // Owned by the envelope the entry came out of, not inferred from the chunk.
            if (!locate(c.chunk_id, rf.key_id)) {
                err = "chunk " + std::string("of ") + rf.entry.virtual_path +
                      " is not described by the target release's plan";
                return false;
            }
        }
        by_key[rf.key_id].push_back(std::move(rf.entry));
    }
    for (const auto& kv : plan_by_key) out.chunk_count += kv.second.size();

    // Seal one envelope per key_id, under the patch AAD so it cannot be moved into a manifest.
    for (auto& kv : by_key) {
        const auto kit = opts.keys.find(kv.first);
        if (kit == opts.keys.end()) {
            err = "no --key for key_id=" + std::to_string(kv.first);
            return false;
        }
        ManifestEnvelope env = seal_envelope(
            kv.first, patch_envelope_aad(from.version, to.version, patch_id, kv.first),
            kit->second, kv.second,
            plan_by_key[kv.first], opts.compression_level);
        if (env.cipher_blob.empty()) {
            err = "failed to seal the patch envelope for key_id=" + std::to_string(kv.first);
            return false;
        }
        patch.manifest.envelopes.push_back(std::move(env));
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

    // Default to the CDN root the target manifest lives under: a release script that names
    // --to but not --out means "put the patch under the same root", not "write to the current
    // directory" (and definitely not to an empty path).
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
