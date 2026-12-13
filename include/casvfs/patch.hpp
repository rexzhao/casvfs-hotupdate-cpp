// Patch hotfix: lightweight emergency releases between two official ones.
//
// Design: docs/casvfs_patch_design.md. A patch changes a handful of files without shipping a new
// manifest - for a small change, the manifest is most of the download.
//
// A patch wraps a standard Manifest in its own outer header, so download_plan, sealed envelopes,
// derive_content_key and tag filtering are all reused verbatim. Patches follow kManifestFmtVer
// (their embedded manifest is parsed by the same reader), so a fmt bump applies to both.
#pragma once

#include "casvfs/path_layout.hpp"
#include "casvfs/types.hpp"
#include <map>
#include <unordered_map>
#include <string>
#include <vector>

namespace casvfs {

constexpr uint32_t kPatchMagic      = 0x54415043u; // "CPAT" little-endian
// 2: a patch names the version it produces (`target_version`), so patches can be chained and the
//    step they represent is part of what they authenticate. A v1 image is refused at the version
//    check instead of being read as one that forgets where it lands.
constexpr uint32_t kPatchFmtVer     = 2u;

// A tombstone list costs ~4 bytes per path plus the path, so hitting this bound means something
// is wrong rather than that a legitimate hotfix was refused.
constexpr size_t kMaxPatchDeletes = 65535u;


// One hotfix. (base_version, patch_id) identifies it; that identity is the release script's
// business and is never compared or ordered here.
struct PatchManifest {
    // Must equal the version the client currently has mounted. A patch is an edit to one
    // specific release; applying it to a different one is meaningless, not "close enough".
    uint32_t base_version = 0;
    // Assigned by the release script (usually an auto-increment id). Two different contents
    // must never share an id under one base_version: the envelope AAD includes it, so a
    // collision would let one patch's envelopes be spliced into another. Ordering carries no
    // meaning - installing p1 after p3 is legitimate and means "make it p1's content".
    uint32_t patch_id = 0;
    // The version this patch lands on. Requiring it is what makes a chain expressible: v100 ->
    // v101 -> v102 is two patches whose (base, target) pairs meet, and a patch handed to the wrong
    // step is detected before anything is merged rather than producing a plausible wrong table.
    //
    // The packer fills it from the release it was built against, so it always equals the version
    // whose content the patch describes; hand-built patches must do the same.
    uint32_t target_version = 0;
    // Tombstones, sorted and unique. Applied before `manifest`'s entries of the SAME layer, so a
    // path both deleted and present in one patch means "present". A later layer can also delete
    // a path an earlier layer added.
    std::vector<std::string> deleted_paths;
    // A standard fmt_ver 5 manifest whose envelopes are bound to the patch AAD below.
    Manifest manifest;
};

// "patch:v<base>-v<target>:p<id>:key<key_id>". Distinct from the release form so an envelope
// cannot be moved between a patch and a plain manifest, and bound to both endpoints so it cannot
// be reused for a different step out of the same base.
std::string patch_envelope_aad(uint32_t base_version, uint32_t target_version, uint32_t patch_id,
                               uint32_t key_id);

// ---- single patch ("CPAT") ----

std::vector<uint8_t> serialize_patch_manifest(const PatchManifest& patch);
bool deserialize_patch_manifest(const uint8_t* data, size_t len, PatchManifest& out);

// ---- files ----

bool save_patch_manifest_file(const std::string& path, const PatchManifest& patch);
bool load_patch_manifest_file(const std::string& path, PatchManifest& out);
// Cheap magic probes so a caller can tell CPAT / CMNF apart before parsing.
bool peek_patch_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);

// Tombstone path rules, shared by the parser and the packer so both reject the same inputs.
// Must stay in sync with the whitelist rules the packer applies to virtual paths.
bool is_valid_patch_delete_path(const std::string& path);

// ---- Deriving a patch from two published releases ----
//
// A patch is the file-table delta between two releases; the bytes it references are already on
// the CDN. So building one needs no inputs, no chunking and no encryption beyond sealing the
// entries it carries - the two manifests say everything.

// One file of a release, as read back from its manifest.
struct ReleaseFile {
    uint32_t              key_id = 0;   // which envelope it came out of, so it is re-sealed into
                                        // the same one in the patch
    FileEntry             entry;
};

// A release's complete file table, keyed by virtual path.
struct ReleaseSnapshot {
    uint32_t version = 0;
    uint32_t salt_id = 0;
    std::vector<PackVolumeEntry> pack_table;
    std::map<std::string, ReleaseFile> files;
    // The release's chunk -> location map, read in the same pass as the file table so a caller
    // pays for one manifest parse rather than two.
    std::vector<DownloadPlanEntry> download_plan;
};

// Reads a release's file table out of its manifest. A v6 release is one file, so this needs no
// CDN access at all - just the keys its envelopes were sealed with.
//
// An envelope that cannot be opened is an error, never a silent gap: a patch built from a
// partial table would ship a tombstone list that hides files the release still has, or miss
// deletions entirely. `err` names the key_id.
bool load_release_snapshot(const std::string& manifest_path,
                           const std::unordered_map<uint32_t, Key32>& keys,
                           ReleaseSnapshot& out,
                           std::string& err);

struct PatchBuildOptions {
    // The release the patch is applied to. Its file table is the "before" side.
    std::string from_manifest;
    // The release the patch turns it into. Its file table is the "after" side.
    std::string to_manifest;
    // Where the patch file is written. Defaults to the directory of to_manifest.
    std::string output_dir;
    // Identifies the patch. Defaults to 1u when 0: patches are content-addressed (<32hex>.bin),
    // so identical (from, to) content must serialize to the same bytes and hash rather than
    // incrementing a counter per attempt.
    uint32_t    patch_id = 0;
    // Envelope keys, by key_id. Only the ids the two releases use are required.
    std::unordered_map<uint32_t, Key32> keys;
    int         compression_level = 3;
    // Safety valve: a "patch" touching more files than this is really a release, and shipping it
    // as a hotfix would hide that. 0 disables the check.
    size_t      max_files = 0;
    // Hard byte ceiling: when > 0 and the serialized patch is >= max_patch_bytes, skip writing to
    // disk (sets skipped_reason and leaves patch_path empty, patch_bytes set to serialized size).
    // Used by epoch roll-up so pure-append pack never writes and deletes an oversized patch.
    uint64_t    max_patch_bytes = 0;
    // Output path templates (uses patch for destination path, manifest to infer root when output_dir
    // is omitted).
    PathLayout  path_layout{};
};

struct PatchBuildReport {
    uint32_t version_from = 0;
    uint32_t version_to   = 0;
    size_t   files_added   = 0;  // present in "to", absent in "from"
    size_t   files_changed = 0;  // present in both, different content
    size_t   files_deleted = 0;  // present in "from", absent in "to"
    size_t   files_unchanged = 0;
    uint64_t chunk_count   = 0;  // chunks the patch's plan describes
    uint64_t new_bytes     = 0;  // bytes the client would fetch that it did not already have
    uint64_t patch_bytes   = 0;  // serialized byte size of the patch (even when skipped by max_patch_bytes)
    Hash32   patch_hash{};       // BLAKE3 of the serialized patch bytes
    std::string patch_path;
    // Set when no patch was written, and why. Not an error: "nothing changed" and "too many
    // files" are both legitimate answers a release script wants to see.
    std::string skipped_reason;
};

// Builds patch/<32hex>.bin by diffing the two releases' file tables.
//
// Returns false only for a real failure (unreadable input, a key that does not open its
// envelope, a malformed tombstone, I/O). A skipped patch returns true with `skipped_reason`
// filled and `patch_path` empty.
bool build_patch_between(const PatchBuildOptions& opts, PatchBuildReport& out, std::string& err);

} // namespace casvfs