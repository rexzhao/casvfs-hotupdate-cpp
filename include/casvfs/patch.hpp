// Patch hotfix: keyless Sorted-CDC shard delta between two CMNF fmt 13 releases.
//
// Design: docs/casvfs_patch_design.md.
//
// CPAT fmt 4: unified shard-level delta covering ALL key_ids with zero keys needed for building
// or merging, zero plaintext deleted_paths, and mandatory byte-identical BLAKE3 verification
// against target_manifest_blake3.
#pragma once

#include "casvfs/path_layout.hpp"
#include "casvfs/types.hpp"
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace casvfs {

constexpr uint32_t kPatchMagic  = 0x54415043u; // "CPAT" little-endian
// 4: keyless Sorted-CDC shard-delta patch covering all key_ids (base/target BLAKE3 +
//    target_pack_table + ordered target_shard_keys + new_shards). Earlier CPAT versions (<= 3)
//    are refused as version mismatch.
constexpr uint32_t kPatchFmtVer = 4u;

// One keyless shard-delta patch ("CPAT" fmt 4, CDN file patch/<32hex>.bin).
struct PatchManifest {
    uint32_t base_version   = 0;
    uint32_t target_version = 0; // must differ from base_version
    uint32_t patch_id       = 0; // defaults to 1u for content-addressed builds
    uint32_t salt_id        = 0;
    Hash32   base_manifest_blake3{};   // exact BLAKE3 of serialized base CMNF v13
    Hash32   target_manifest_blake3{}; // exact BLAKE3 of serialized target CMNF v13
    // Canonical sorted pack_table of the target CMNF v13.
    std::vector<PackVolumeEntry> target_pack_table;
    // Ordered, unique ShardKey16 sequence of all shards in the target CMNF v13.
    std::vector<ShardKey16> target_shard_keys;
    // Only shards whose ShardKey16 is absent from base_manifest, stored in first-appearance order
    // matching target_shard_keys. Each shard's download_plan indexes target_pack_table.
    std::vector<EnvelopeShard> new_shards;
};

// Keyless merge: applies `patch` onto `base` (CMNF v13) without any decryption keys, remaps
// remote_pack_idx for reused shards, constructs `out`, and enforces
// BLAKE3(serialize_manifest(out)) == patch.target_manifest_blake3.
bool merge_patch(const Manifest& base,
                 const PatchManifest& patch,
                 Manifest& out,
                 std::string* why = nullptr,
                 std::vector<uint8_t>* out_bytes = nullptr);

// ---- single patch ("CPAT" fmt 4) ----

std::vector<uint8_t> serialize_patch_manifest(const PatchManifest& patch);
bool deserialize_patch_manifest(const uint8_t* data, size_t len, PatchManifest& out);

// ---- files ----

bool save_patch_manifest_file(const std::string& path, const PatchManifest& patch);
bool load_patch_manifest_file(const std::string& path, PatchManifest& out);
// Cheap magic probe so a caller can tell CPAT / CMNF apart before parsing.
bool peek_patch_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);

// ---- Opening a release snapshot (for tests/tools that hold keys) ----

struct ReleaseFile {
    uint32_t  key_id = 0;
    FileEntry entry;
};

struct ReleaseSnapshot {
    uint32_t                            version = 0;
    uint32_t                            salt_id = 0;
    std::vector<PackVolumeEntry>        pack_table;
    std::map<std::string, ReleaseFile>  files;
};

// Reads a release's complete file table out of a CMNF v13 manifest. Every shard must open with
// `keys` and have no cross-shard duplicate virtual_path.
bool load_release_snapshot(const std::string& manifest_path,
                           const std::unordered_map<uint32_t, Key32>& keys,
                           ReleaseSnapshot& out,
                           std::string& err);
bool load_release_snapshot(const std::string& manifest_path,
                           const PathLayout& layout,
                           const std::unordered_map<uint32_t, Key32>& keys,
                           ReleaseSnapshot& out,
                           std::string& err);

// ---- Keyless offline patch building (src/patch_build.cpp) ----

struct PatchBuildOptions {
    std::string from_manifest;
    std::string to_manifest;
    std::string output_dir;
    uint32_t    patch_id        = 1;
    // Refuse to emit a patch when changed shards exceed this cap; 0 disables the cap.
    uint32_t    max_shards      = 0;
    // Hard serialized byte cap (in-memory gate before touching disk; 0 disables).
    // When serialized CPAT bytes >= max_patch_bytes, build_patch_between returns true with
    // out_report.exceeded_max_bytes = true and writes nothing to disk.
    uint64_t    max_patch_bytes = 0;
    PathLayout  path_layout{};
};

struct PatchBuildReport {
    std::string patch_path;
    uint32_t    base_version       = 0;
    uint32_t    target_version     = 0;
    uint32_t    patch_id           = 0;
    uint64_t    shards_total       = 0;
    uint64_t    shards_reused      = 0;
    uint64_t    shards_changed     = 0;
    uint64_t    patch_bytes        = 0;
    Hash32      patch_hash{};
    bool        identical          = false;
    bool        exceeded_max_bytes = false;
    std::string skipped_reason;
};

// Builds a keyless CPAT v4 patch between two in-memory CMNF v13 manifests.
// When `from` and `to` are identical (same pack_table, salt_id, and ShardKey16 sequence) or exceed
// `max_shards`, returns true with `out_report.skipped_reason` non-empty and leaves `out_patch` empty.
bool build_patch_in_memory(const Manifest& from,
                           const Manifest& to,
                           uint32_t patch_id,
                           uint32_t max_shards,
                           PatchManifest& out_patch,
                           PatchBuildReport& out_report,
                           std::string& out_error);

// Loads `from_manifest` and `to_manifest` (CMNF v13), builds the keyless CPAT v4 shard delta,
// and atomically publishes patch/<32hex>.bin (unless max_patch_bytes is exceeded).
bool build_patch_between(const PatchBuildOptions& opts,
                         PatchBuildReport& out_report,
                         std::string& out_error);

} // namespace casvfs
