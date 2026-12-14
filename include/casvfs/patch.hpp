// Patch hotfix: lightweight emergency releases between two official ones.
//
// Design: docs/casvfs_patch_design.md. A patch changes a handful of files within a single key_id
// SubManifest without shipping a new full SubManifest.
//
// CPAT fmt 3: self-contained per-key_id SubPatch carrying its own pack_table, download_plan, and
// AEAD-sealed envelope whose plaintext stores both the sorted deleted_paths tombstones and the
// added/modified FileEntries (zero plaintext filename leakage).
#pragma once

#include "casvfs/path_layout.hpp"
#include "casvfs/types.hpp"
#include <map>
#include <unordered_map>
#include <string>
#include <vector>

namespace casvfs {

constexpr uint32_t kPatchMagic      = 0x54415043u; // "CPAT" little-endian
// 3: per-key_id SubPatch with own pack_table + ManifestEnvelope and encrypted deleted_paths inside
//    the AEAD ciphertext. Earlier CPAT versions (1, 2) are refused as version mismatch.
constexpr uint32_t kPatchFmtVer     = 3u;

// A tombstone list costs ~4 bytes per path plus the path, so hitting this bound means something
// is wrong rather than that a legitimate hotfix was refused.
constexpr size_t kMaxPatchDeletes = 65535u;
// Minimum plaintext inside a CPAT v3 envelope: u32 delete_count (4) + u16 tag_count (2) + u32 file_count (4).
constexpr uint32_t kMinPatchEnvelopePlainBytes = 10u;

// One per-key_id hotfix ("CPAT" fmt 3, CDN file patch/<32hex>.bin).
struct PatchManifest {
    // Which SubManifest key_id this patch edits (0 = public main package).
    uint32_t key_id = 0;
    // Must equal the current sub_version of this key_id's SubManifest (or previous patch tip).
    uint32_t base_version = 0;
    // The sub_version this patch advances key_id to. Must differ from base_version.
    uint32_t target_version = 0;
    // Patch identifier bound into the AEAD AAD (defaults to 1u for content-addressed builds).
    uint32_t patch_id = 0;
    uint32_t salt_id  = 0;
    // Pack volumes referenced by envelope.download_plan.
    std::vector<PackVolumeEntry> pack_table;
    // AEAD-sealed envelope whose plaintext is:
    //   u32 delete_count + sorted unique deleted_paths[] + tag_table + FileEntry[].
    // Its download_plan indexes into `pack_table`.
    ManifestEnvelope envelope;
};

// "subpatch:v<base>-v<target>:p<id>:key<key_id>". Distinct from SubManifest's "sub:v<ver>:key<id>"
// so an envelope cannot be spliced between a SubManifest and a SubPatch or moved across steps.
std::string patch_envelope_aad(uint32_t base_version, uint32_t target_version, uint32_t patch_id,
                               uint32_t key_id);

// Seal a complete CPAT v3 PatchManifest for a single key_id.
// Returns an empty-cipher PatchManifest on validation/serialization error.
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
                                  int compression_level = 3);

// Open a CPAT v3 PatchManifest, decrypting both its sorted deleted_paths and FileEntries.
bool open_patch_envelope(const PatchManifest& patch,
                         const Key32& key,
                         std::vector<std::string>& out_deleted_paths,
                         std::vector<FileEntry>& out_entries);

// ---- single patch ("CPAT" fmt 3) ----

std::vector<uint8_t> serialize_patch_manifest(const PatchManifest& patch);
bool deserialize_patch_manifest(const uint8_t* data, size_t len, PatchManifest& out);

// ---- files ----

bool save_patch_manifest_file(const std::string& path, const PatchManifest& patch);
bool load_patch_manifest_file(const std::string& path, PatchManifest& out);
// Cheap magic probe so a caller can tell CPAT / CMNF / CSUB / CLOC apart before parsing.
bool peek_patch_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);

// Tombstone path rules, shared by the parser and the packer so both reject the same inputs.
bool is_valid_patch_delete_path(const std::string& path);

// ---- Deriving a patch from two published releases ----

// One file of a release, as read back from its SubManifest.
struct ReleaseFile {
    uint32_t  key_id = 0;
    FileEntry entry;
};

// A release's complete file table, keyed by virtual path.
struct ReleaseSnapshot {
    uint32_t version = 0;
    uint32_t salt_id = 0;
    std::map<uint32_t, uint32_t>                     sub_versions; // key_id -> sub_version
    std::map<uint32_t, std::vector<PackVolumeEntry>> pack_tables;  // key_id -> pack_table
    std::map<uint32_t, std::vector<DownloadPlanEntry>> download_plans; // key_id -> download_plan
    std::map<std::string, ReleaseFile>               files;
};

// Reads a release's complete file table out of a RootManifest (CMNF v12 + submanifest/) or
// LocalBundle (CLOC v1). Every SubManifest in the release must open with `keys`.
bool load_release_snapshot(const std::string& manifest_path,
                           const std::unordered_map<uint32_t, Key32>& keys,
                           ReleaseSnapshot& out,
                           std::string& err);
bool load_release_snapshot(const std::string& manifest_path,
                           const PathLayout& layout,
                           const std::unordered_map<uint32_t, Key32>& keys,
                           ReleaseSnapshot& out,
                           std::string& err);

struct PatchBuildOptions {
    // The release the patch is applied to. Its file table is the "before" side.
    std::string from_manifest;
    // The release the patch turns it into. Its file table is the "after" side.
    std::string to_manifest;
    // Where the patch file is written. Defaults to the CDN root inferred from to_manifest.
    std::string output_dir;
    // Which SubManifest key_id to diff (default 0 = public main package).
    uint32_t    key_id = 0;
    // Identifies the patch. Defaults to 1u when 0 for deterministic content addressing.
    uint32_t    patch_id = 0;
    // Envelope keys, by key_id. Only opts.key_id is required to build a single-key SubPatch.
    std::unordered_map<uint32_t, Key32> keys;
    int         compression_level = 3;
    // Safety valve: 0 disables the check.
    size_t      max_files = 0;
    // Hard byte ceiling: when > 0 and serialized size >= max_patch_bytes, skip writing to disk.
    uint64_t    max_patch_bytes = 0;
    // Output path templates (uses patch for destination path, manifest/submanifest to load inputs).
    PathLayout  path_layout{};
};

struct PatchBuildReport {
    uint32_t key_id       = 0;
    uint32_t version_from = 0; // base SubManifest::sub_version
    uint32_t version_to   = 0; // target SubManifest::sub_version
    size_t   files_added   = 0;
    size_t   files_changed = 0;
    size_t   files_deleted = 0;
    size_t   files_unchanged = 0;
    uint64_t chunk_count   = 0;
    uint64_t new_bytes     = 0;
    uint64_t patch_bytes   = 0;
    Hash32   patch_hash{};
    std::string patch_path;
    std::string skipped_reason;
};

// Builds patch/<32hex>.bin (CPAT fmt 3) by diffing opts.key_id between two releases.
bool build_patch_between(const PatchBuildOptions& opts, PatchBuildReport& out, std::string& err);

} // namespace casvfs