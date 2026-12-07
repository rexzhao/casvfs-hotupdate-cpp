#include "casvfs/patch.hpp"

#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "bin_io.hpp"
#include "fs_utf8.hpp"
#include "virtual_path.hpp"

#include <algorithm>
#include <iomanip>
#include <map>
#include <sstream>
#include <unordered_map>
#include <cstring>
#include <fstream>
#include <set>

namespace casvfs {

namespace fs = std::filesystem;

namespace {

// CPAT header: magic + fmt + base_version + patch_id + deleted_count = 20 bytes.
constexpr size_t kPatchHeaderBytes = 4 + 4 + 4 + 4 + 4;

// The manifest format's own reader/writer, not a second copy of it: two byte-order
// implementations in one library is how a patch and a manifest end up disagreeing about an
// integer.
using binio::BinReader;
using binio::BinWriter;

// Shared by both containers: the delete list has to be identical in a single patch and inside
// a stack, or a patch would change meaning depending on how it was transported.
bool read_deletes(BinReader& r, uint32_t count, std::vector<std::string>& out) {
    if (count > kMaxPatchDeletes) return false;
    // Each tombstone costs at least its 4-byte length, so a count that cannot fit the remaining
    // bytes is rejected before any allocation.
    if (static_cast<size_t>(count) > r.remaining() / 4) return false;
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t plen = 0;
        if (!r.read_u32(plen)) return false;
        if (plen == 0 || plen > kMaxVirtualPathBytes || r.remaining() < plen) return false;
        std::string p(plen, '\0');
        if (!r.read_bytes(reinterpret_cast<uint8_t*>(&p[0]), plen)) return false;
        if (!is_valid_patch_delete_path(p)) return false;
        out.push_back(std::move(p));
    }
    // Sorted and unique is what the writer emits. Accepting an unsorted list would let two
    // equivalent patches have different bytes, which breaks any comparison done on the image.
    for (size_t i = 1; i < out.size(); ++i) {
        if (out[i - 1] >= out[i]) return false;
    }
    return true;
}

std::vector<std::string> normalized_deletes(const std::vector<std::string>& deletes) {
    std::vector<std::string> v = deletes;
    std::sort(v.begin(), v.end());
    return v;
}

bool deletes_are_acceptable(const std::vector<std::string>& deletes) {
    if (deletes.size() > kMaxPatchDeletes) return false;
    for (const auto& p : deletes) {
        if (!is_valid_patch_delete_path(p)) return false;
    }
    return true;
}

} // namespace

std::string patch_envelope_aad(uint32_t base_version, uint32_t patch_id, uint32_t key_id) {
    // Same shape as "v<n>:key<id>" and distinct from it: nothing produced by a plain manifest can
    // collide with this prefix.
    return "patch:v" + std::to_string(base_version) + ":p" + std::to_string(patch_id) + ":key" +
           std::to_string(key_id);
}

bool is_valid_patch_delete_path(const std::string& path) {
    // A tombstone is matched against FileEntry::virtual_path, so it has to obey exactly the rules
    // an entry's path does - hence one implementation for both. Accepting anything else would at
    // best be useless and at worst hide a caller's mistake ("/a/b" silently failing to delete
    // "a/b" shows up as "the hotfix did not take effect").
    return is_valid_virtual_path(path);
}

// ============================================================================
// Single patch ("CPAT")
// ============================================================================

std::vector<uint8_t> serialize_patch_manifest(const PatchManifest& patch) {
    // Every precondition a reader would enforce, enforced here too: producing an image that
    // cannot be parsed back is worse than failing at pack time with a message.
    if (patch.base_version == 0 || patch.patch_id == 0) return {};
    if (patch.manifest.version != patch.base_version) return {};
    if (!deletes_are_acceptable(patch.deleted_paths)) return {};

    const std::vector<std::string> deletes = normalized_deletes(patch.deleted_paths);
    if (std::adjacent_find(deletes.begin(), deletes.end()) != deletes.end()) return {};

    const std::vector<uint8_t> manifest_bytes = serialize_manifest(patch.manifest);
    if (manifest_bytes.empty()) return {};

    BinWriter w;
    w.write_u32(kPatchMagic);
    w.write_u32(kPatchFmtVer);
    w.write_u32(patch.base_version);
    w.write_u32(patch.patch_id);
    w.write_u32(static_cast<uint32_t>(deletes.size()));
    for (const auto& p : deletes) {
        w.write_u32(static_cast<uint32_t>(p.size()));
        w.write_bytes(reinterpret_cast<const uint8_t*>(p.data()), p.size());
    }
    w.write_u32(static_cast<uint32_t>(manifest_bytes.size()));
    w.write_bytes(manifest_bytes.data(), manifest_bytes.size());
    return w.take();
}

bool deserialize_patch_manifest(const uint8_t* data, size_t len, PatchManifest& out) {
    if (!data || len < kPatchHeaderBytes) return false;
    BinReader r(data, len);

    uint32_t magic = 0, fmt = 0, base_version = 0, patch_id = 0, delete_count = 0;
    if (!r.read_u32(magic) || magic != kPatchMagic) return false;
    if (!r.read_u32(fmt) || fmt != kPatchFmtVer) return false;
    if (!r.read_u32(base_version) || !r.read_u32(patch_id) || !r.read_u32(delete_count)) {
        return false;
    }
    if (base_version == 0 || patch_id == 0) return false;

    PatchManifest patch{};
    patch.base_version = base_version;
    patch.patch_id     = patch_id;
    if (!read_deletes(r, delete_count, patch.deleted_paths)) return false;

    uint32_t manifest_len = 0;
    if (!r.read_u32(manifest_len)) return false;
    if (r.remaining() < manifest_len) return false;
    // Trailing bytes mean the writer and reader disagree about the layout, which is what a
    // format-version bump exists to signal.
    if (r.remaining() != manifest_len) return false;

    Manifest manifest{};
    if (!deserialize_manifest(r.current(), manifest_len, manifest)) return false;
    // The whole identity of a patch is "an edit to this one release". A manifest carrying
    // another version number can only have been built wrong, so treat it as corrupt.
    if (manifest.version != base_version) return false;
    patch.manifest = std::move(manifest);

    out = std::move(patch);
    return true;
}

// ============================================================================
// Files and probes
// ============================================================================

bool peek_patch_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver) {
    if (!data || len < 8) return false;
    BinReader r(data, len);
    uint32_t magic = 0, fmt = 0;
    if (!r.read_u32(magic) || magic != kPatchMagic) return false;
    if (!r.read_u32(fmt)) return false;
    out_fmt_ver = fmt;
    return true;
}

bool read_whole_file(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream in(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streamoff end = in.tellg();
    if (end < 0) return false;
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(end));
    if (end > 0 && !in.read(reinterpret_cast<char*>(out.data()), end)) return false;
    return true;
}

bool save_patch_manifest_file(const std::string& path, const PatchManifest& patch) {
    const std::vector<uint8_t> bytes = serialize_patch_manifest(patch);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool load_patch_manifest_file(const std::string& path, PatchManifest& out) {
    std::vector<uint8_t> bytes;
    if (!read_whole_file(path, bytes)) return false;
    return deserialize_patch_manifest(bytes.data(), bytes.size(), out);
}

// Deriving a patch from two published releases

// Opens every envelope of one manifest and merges its entries into `files`.
bool absorb_manifest(const Manifest& manifest, const std::unordered_map<uint32_t, Key32>& keys,
                     ReleaseSnapshot& out, std::string& err) {
    for (const auto& env : manifest.envelopes) {
        const auto kit = keys.find(env.key_id);
        if (kit == keys.end()) {
            // Every envelope has to open: a patch built from a partial table would ship a
            // tombstone list that hides files the release still has, or miss deletions entirely.
            // The server owns all the keys, so asking for them is the right answer here.
            err = "the release has an envelope for key_id=" + std::to_string(env.key_id) +
                  " but no --key was provided for it";
            return false;
        }
        std::vector<FileEntry> entries;
        const std::string aad = "v" + std::to_string(manifest.version) + ":key" +
                                std::to_string(env.key_id);
        if (!open_envelope(env, kit->second, aad, entries)) {
            err = "key_id=" + std::to_string(env.key_id) +
                  " does not open its envelope (wrong key, or the envelope was sealed for "
                  "another release)";
            return false;
        }
        for (auto& fe : entries) {
            ReleaseFile rf{};
            rf.key_id = env.key_id;
            const std::string path = fe.virtual_path;
            rf.entry = std::move(fe);
            out.files[path] = std::move(rf);
        }
    }
    return true;
}

bool load_release_snapshot(const std::string& manifest_path,
                           const std::unordered_map<uint32_t, Key32>& keys, ReleaseSnapshot& out,
                           std::string& err) {
    out = ReleaseSnapshot{};

    // A v6 release is one file, so this is the whole of it: no root to follow, no sub-manifest
    // images to pull out of a pack. That is why patch generation no longer needs --cdn.
    Manifest m{};
    if (!load_manifest_file(manifest_path, m)) {
        err = "cannot read manifest " + manifest_path;
        return false;
    }
    out.version = m.version;
    out.salt_id = m.salt_id;
    m.for_each_plan_entry(
        [&](const DownloadPlanEntry& dp) { out.download_plan.push_back(dp); });
    return absorb_manifest(m, keys, out, err);
}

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

std::string patch_file_path_for(const std::string& out_dir, uint32_t base, uint32_t id) {
    std::ostringstream oss;
    oss << out_dir << "/patch_v" << std::setw(4) << std::setfill('0') << base << "_p"
        << std::setw(4) << std::setfill('0') << id << ".bin";
    return oss.str();
}

} // namespace

bool build_patch_between(const PatchBuildOptions& opts, PatchBuildReport& out, std::string& err) {
    out = PatchBuildReport{};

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

    const uint32_t patch_id = opts.patch_id != 0 ? opts.patch_id : to.version;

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
    patch.patch_id         = patch_id;
    patch.deleted_paths    = deleted;
    patch.manifest.version = from.version;
    patch.manifest.salt_id = to.salt_id;

    // The target release's own plan is the authority for where a chunk lives. It came out of the
    // snapshot read above, so this does not touch the packs a second time.
    //
    // fmt 9: the plan is per envelope, so each chunk is routed back to the key_id whose envelope
    // carries it. The chunk itself does not publish that - it is BLAKE3 of a blob sealed with
    // derive_content_key(envelope_key[key_id]) - so the file entries, which do know their
    // envelope, are indexed by chunk id in the same pass that reads the snapshot.
    std::unordered_map<Hash32, uint32_t, Hash32Hash> chunk_owner;
    chunk_owner.reserve(to.download_plan.size());
    for (const auto& kv : to.files) {
        for (const auto& c : kv.second.entry.chunks) chunk_owner.emplace(c.chunk_id, kv.second.key_id);
    }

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

    auto locate = [&](const Hash32& id, uint32_t key_id) -> bool {
        auto& plan  = plan_by_key[key_id];
        auto& index = index_by_key[key_id];
        if (index.find(id) != index.end()) return true;
        const auto it = to_locations.find(id);
        if (it == to_locations.end()) return false;
        index[id] = plan.size();
        plan.push_back(it->second);
        if (from_chunks.find(id) == from_chunks.end()) out.new_bytes += it->second.comp_len;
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
            kv.first, patch_envelope_aad(from.version, patch_id, kv.first), kit->second, kv.second,
            plan_by_key[kv.first], opts.compression_level);
        if (env.cipher_blob.empty()) {
            err = "failed to seal the patch envelope for key_id=" + std::to_string(kv.first);
            return false;
        }
        patch.manifest.envelopes.push_back(std::move(env));
    }

    // Default to the directory the target manifest lives in: a release script that names
    // --to but not --out means "put the patch next to it", not "write to the current
    // directory" (and definitely not to an empty path).
    std::string out_dir = opts.output_dir;
    if (out_dir.empty()) {
        out_dir = fsutf8::utf8_from_path(fsutf8::path_from_utf8(opts.to_manifest).parent_path());
        if (out_dir.empty()) out_dir = ".";
    }
    std::error_code dir_ec;
    fs::create_directories(fsutf8::path_from_utf8(out_dir), dir_ec);
    if (dir_ec) {
        err = "cannot create " + out_dir + ": " + dir_ec.message();
        return false;
    }
    const std::string path = patch_file_path_for(out_dir, from.version, patch_id);
    if (!save_patch_manifest_file(path, patch)) {
        err = "cannot write " + path;
        return false;
    }
    out.patch_path = path;
    return true;
}

} // namespace casvfs