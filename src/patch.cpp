#include "casvfs/patch.hpp"

#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "bin_io.hpp"
#include "compact_file_table.hpp"
#include "fs_utf8.hpp"
#include "manifest_internal.hpp"
#include "virtual_path.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <unordered_map>

namespace casvfs {

namespace {

// CPAT v3 header: magic(4) + fmt(4) + key_id(4) + base_version(4) + target_version(4)
//               + patch_id(4) + salt_id(4) = 28 bytes.
constexpr size_t kPatchHeaderBytes = 4 * 7;

using binio::BinReader;
using binio::BinWriter;

bool read_deletes(BinReader& r, uint32_t count, std::vector<std::string>& out) {
    if (count > kMaxPatchDeletes) return false;
    if (static_cast<size_t>(count) > r.remaining() / 4) return false;
    out.clear();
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
    for (size_t i = 1; i < out.size(); ++i) {
        if (out[i - 1] >= out[i]) return false;
    }
    return true;
}

bool deletes_are_acceptable(const std::vector<std::string>& deletes) {
    if (deletes.size() > kMaxPatchDeletes) return false;
    for (const auto& p : deletes) {
        if (!is_valid_patch_delete_path(p)) return false;
    }
    return true;
}

bool read_whole_file(const std::string& path, std::vector<uint8_t>& out) {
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

} // namespace

std::string patch_envelope_aad(uint32_t base_version, uint32_t target_version, uint32_t patch_id,
                               uint32_t key_id) {
    return "subpatch:v" + std::to_string(base_version) + "-v" + std::to_string(target_version) +
           ":p" + std::to_string(patch_id) + ":key" + std::to_string(key_id);
}

bool is_valid_patch_delete_path(const std::string& path) {
    return is_valid_virtual_path(path);
}

// ============================================================================
// Sealing & Opening CPAT v3 Envelopes (with encrypted deleted_paths)
// ============================================================================

PatchManifest seal_patch_manifest(uint32_t key_id,
                                  uint32_t base_version,
                                  uint32_t target_version,
                                  uint32_t patch_id,
                                  uint32_t salt_id,
                                  const Key32& key,
                                  const std::vector<std::string>& deleted_paths,
                                  const std::vector<FileEntry>& entries,
                                  const std::vector<PackVolumeEntry>& pack_table,
                                  const std::vector<DownloadPlanEntry>& download_plan,
                                  int compression_level) {
    PatchManifest patch{};
    if (base_version == 0 || target_version == 0 || patch_id == 0) return patch;
    if (target_version == base_version) return patch;
    if (!deletes_are_acceptable(deleted_paths)) return patch;
    if (!detail::validate_pack_table_and_plan(pack_table, download_plan)) return patch;

    std::vector<std::string> deletes = deleted_paths;
    std::sort(deletes.begin(), deletes.end());
    if (std::adjacent_find(deletes.begin(), deletes.end()) != deletes.end()) return patch;

    std::vector<uint8_t> entries_plain;
    if (!serialize_file_entries(entries, download_plan, entries_plain)) return patch;

    BinWriter w;
    w.write_u32(static_cast<uint32_t>(deletes.size()));
    for (const auto& p : deletes) {
        w.write_u32(static_cast<uint32_t>(p.size()));
        w.write_bytes(reinterpret_cast<const uint8_t*>(p.data()), p.size());
    }
    w.write_bytes(entries_plain.data(), entries_plain.size());
    const std::vector<uint8_t> plain = w.take();
    if (plain.size() < kMinPatchEnvelopePlainBytes || plain.size() > kMaxEnvelopePlainBytes) {
        return patch;
    }

    patch.key_id                 = key_id;
    patch.base_version           = base_version;
    patch.target_version         = target_version;
    patch.patch_id               = patch_id;
    patch.salt_id                = salt_id;
    patch.pack_table             = pack_table;
    patch.envelope.key_id        = key_id;
    patch.envelope.aad           = patch_envelope_aad(base_version, target_version, patch_id, key_id);
    patch.envelope.download_plan = download_plan;

    if (!detail::seal_raw_envelope_payload(plain, key, compression_level, patch.envelope)) {
        patch.envelope.cipher_blob.clear();
    }
    return patch;
}

bool open_patch_envelope(const PatchManifest& patch,
                         const Key32& key,
                         std::vector<std::string>& out_deleted_paths,
                         std::vector<FileEntry>& out_entries) {
    if (patch.base_version == 0 || patch.target_version == 0 || patch.patch_id == 0) return false;
    if (patch.target_version == patch.base_version) return false;
    if (patch.envelope.key_id != patch.key_id) return false;

    const std::string expected_aad =
        patch_envelope_aad(patch.base_version, patch.target_version, patch.patch_id, patch.key_id);
    std::vector<uint8_t> plain;
    if (!detail::decrypt_raw_envelope_payload(patch.envelope, key, expected_aad,
                                              kMinPatchEnvelopePlainBytes, plain)) {
        return false;
    }

    BinReader r(plain.data(), plain.size());
    uint32_t delete_count = 0;
    if (!r.read_u32(delete_count)) return false;
    std::vector<std::string> deletes;
    if (!read_deletes(r, delete_count, deletes)) return false;

    std::vector<FileEntry> entries;
    if (!deserialize_file_entries(r.current(), r.remaining(), patch.envelope.download_plan,
                                  entries)) {
        return false;
    }
    const Key32 content_key = derive_content_key(key);
    for (auto& fe : entries) fe.content_key = content_key;
    out_deleted_paths = std::move(deletes);
    out_entries       = std::move(entries);
    return true;
}

bool open_patch_envelope_compact(const PatchManifest& patch,
                                 const Key32& key,
                                 std::vector<std::string>& out_deleted_paths,
                                 CompactEnvelopeData& out) {
    if (patch.base_version == 0 || patch.target_version == 0 || patch.patch_id == 0) return false;
    if (patch.target_version == patch.base_version) return false;
    if (patch.envelope.key_id != patch.key_id) return false;

    const std::string expected_aad =
        patch_envelope_aad(patch.base_version, patch.target_version, patch.patch_id, patch.key_id);
    std::vector<uint8_t> plain;
    if (!detail::decrypt_raw_envelope_payload(patch.envelope, key, expected_aad,
                                              kMinPatchEnvelopePlainBytes, plain)) {
        return false;
    }

    BinReader r(plain.data(), plain.size());
    uint32_t delete_count = 0;
    if (!r.read_u32(delete_count)) return false;
    std::vector<std::string> deletes;
    if (!read_deletes(r, delete_count, deletes)) return false;

    if (!detail::deserialize_file_entries_compact(r.current(), r.remaining(),
                                                  patch.envelope.download_plan, out)) {
        return false;
    }
    out.key_id        = patch.key_id;
    out.content_key   = derive_content_key(key);
    out.download_plan = &patch.envelope.download_plan;
    out.pack_table    = &patch.pack_table;
    out_deleted_paths = std::move(deletes);
    return true;
}

// ============================================================================
// Single patch ("CPAT" fmt 3)
// ============================================================================

std::vector<uint8_t> serialize_patch_manifest(const PatchManifest& patch) {
    if (patch.base_version == 0 || patch.target_version == 0 || patch.patch_id == 0) return {};
    if (patch.target_version == patch.base_version) return {};
    if (patch.envelope.key_id != patch.key_id) return {};
    const std::string expected_aad =
        patch_envelope_aad(patch.base_version, patch.target_version, patch.patch_id, patch.key_id);
    if (!patch.envelope.aad.empty() && patch.envelope.aad != expected_aad) return {};

    BinWriter w;
    w.write_u32(kPatchMagic);
    w.write_u32(kPatchFmtVer);
    w.write_u32(patch.key_id);
    w.write_u32(patch.base_version);
    w.write_u32(patch.target_version);
    w.write_u32(patch.patch_id);
    w.write_u32(patch.salt_id);
    if (!detail::write_pack_table_and_envelope(w, patch.pack_table, patch.envelope,
                                               kMinPatchEnvelopePlainBytes)) {
        return {};
    }
    return w.take();
}

bool deserialize_patch_manifest(const uint8_t* data, size_t len, PatchManifest& out) {
    if (!data || len < kPatchHeaderBytes) return false;
    BinReader r(data, len);

    uint32_t magic = 0, fmt = 0;
    PatchManifest patch{};
    if (!r.read_u32(magic) || magic != kPatchMagic) return false;
    if (!r.read_u32(fmt) || fmt != kPatchFmtVer) return false;
    if (!r.read_u32(patch.key_id) ||
        !r.read_u32(patch.base_version) ||
        !r.read_u32(patch.target_version) ||
        !r.read_u32(patch.patch_id) ||
        !r.read_u32(patch.salt_id)) {
        return false;
    }
    if (patch.base_version == 0 || patch.target_version == 0 || patch.patch_id == 0) return false;
    if (patch.target_version == patch.base_version) return false;

    if (!detail::read_pack_table_and_envelope(r, patch.pack_table, patch.envelope,
                                              kMinPatchEnvelopePlainBytes)) {
        return false;
    }
    if (!r.at_end()) return false;

    patch.envelope.key_id = patch.key_id;
    patch.envelope.aad    =
        patch_envelope_aad(patch.base_version, patch.target_version, patch.patch_id, patch.key_id);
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

// ============================================================================
// ReleaseSnapshot
// ============================================================================

bool load_release_snapshot(const std::string& manifest_path,
                           const PathLayout& layout,
                           const std::unordered_map<uint32_t, Key32>& keys,
                           ReleaseSnapshot& out,
                           std::string& err) {
    out = ReleaseSnapshot{};
    Manifest m{};
    if (!load_manifest_file(manifest_path, layout, m)) {
        err = "cannot read manifest " + manifest_path;
        return false;
    }
    out.version = m.version;
    out.salt_id = m.salt_id;
    for (const auto& sub : m.submanifests) {
        const auto kit = keys.find(sub.key_id);
        if (kit == keys.end()) {
            err = "the release has a submanifest for key_id=" + std::to_string(sub.key_id) +
                  " but no --key was provided for it";
            return false;
        }
        std::vector<FileEntry> entries;
        if (!open_submanifest(sub, kit->second, entries)) {
            err = "key_id=" + std::to_string(sub.key_id) +
                  " does not open its submanifest (wrong key, or submanifest corrupted)";
            return false;
        }
        out.sub_versions[sub.key_id]   = sub.sub_version;
        out.pack_tables[sub.key_id]    = sub.pack_table;
        out.download_plans[sub.key_id] = sub.envelope.download_plan;
        for (auto& fe : entries) {
            ReleaseFile rf{};
            rf.key_id = sub.key_id;
            const std::string path = fe.virtual_path;
            rf.entry = std::move(fe);
            out.files[path] = std::move(rf);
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
