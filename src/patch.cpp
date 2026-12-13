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

// CPAT header: magic + fmt + base_version + target_version + patch_id + deleted_count = 24 bytes.
constexpr size_t kPatchHeaderBytes = 4 + 4 + 4 + 4 + 4 + 4;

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

std::string patch_envelope_aad(uint32_t base_version, uint32_t target_version, uint32_t patch_id,
                               uint32_t key_id) {
    // Same shape as "v<n>:key<id>" and distinct from it: nothing produced by a plain manifest can
    // collide with this prefix. Both endpoints are named because a patch is a step, not a set of
    // entries: reusing it for a different step out of the same base would otherwise verify.
    return "patch:v" + std::to_string(base_version) + "-v" + std::to_string(target_version) + ":p" +
           std::to_string(patch_id) + ":key" + std::to_string(key_id);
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
    if (patch.base_version == 0 || patch.target_version == 0 || patch.patch_id == 0) return {};
    if (patch.target_version == patch.base_version) return {};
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
    w.write_u32(patch.target_version);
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

    uint32_t magic = 0, fmt = 0, base_version = 0, target_version = 0, patch_id = 0,
             delete_count = 0;
    if (!r.read_u32(magic) || magic != kPatchMagic) return false;
    if (!r.read_u32(fmt) || fmt != kPatchFmtVer) return false;
    if (!r.read_u32(base_version) || !r.read_u32(target_version) || !r.read_u32(patch_id) ||
        !r.read_u32(delete_count)) {
        return false;
    }
    if (base_version == 0 || target_version == 0 || patch_id == 0) return false;
    // A patch that changes nothing is not a step: chaining relies on this to reject a self-loop
    // before it can attach a patch forever.
    if (target_version == base_version) return false;

    PatchManifest patch{};
    patch.base_version   = base_version;
    patch.target_version = target_version;
    patch.patch_id       = patch_id;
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

// Internal: not part of the patch API. Taking a path and returning bytes is a shape several
// modules need, and each grows its own copy when it is exported - this one stayed a helper.
static bool read_whole_file(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream in(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streamoff end = in.tellg();
    if (end < 0 || static_cast<uint64_t>(end) > kMaxPatchFileBytes) return false;
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(end));
    if (end > 0 && !in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(end))) {
        return false;
    }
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

// Opens every envelope of one manifest and merges its entries into `files`. Internal to the
// snapshot readers below: it exists only to be shared by them.
static bool absorb_manifest(const Manifest& manifest,
                            const std::unordered_map<uint32_t, Key32>& keys,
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
    out.version    = m.version;
    out.salt_id    = m.salt_id;
    out.pack_table = m.pack_table;
    m.for_each_plan_entry(
        [&](const DownloadPlanEntry& dp) { out.download_plan.push_back(dp); });
    return absorb_manifest(m, keys, out, err);
}

} // namespace casvfs
