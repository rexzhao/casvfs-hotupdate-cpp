// Patch hotfix: lightweight emergency releases between two official ones.
//
// Design: docs/casvfs_patch_design.md. A patch changes a handful of files without touching the
// RootManifest or any shard, so a small hotfix does not have to ship a new sub-manifest image -
// which, for a small change, is most of the download.
//
// Two containers live here:
//   "CPAT"  one patch, as published to the CDN
//   "CPTS"  an ordered stack of patches, as persisted locally
// A single patch is the count == 1 case of a stack everywhere else, so nothing downstream has
// to special-case it.
//
// Patches do not change kManifestFmtVer: each wraps a standard fmt_ver 5 Manifest in its own
// outer header, so download_plan, sealed envelopes, derive_content_key and tag filtering are all
// reused verbatim.
#pragma once

#include "casvfs/types.hpp"
#include <string>
#include <vector>

namespace casvfs {

constexpr uint32_t kPatchMagic      = 0x54415043u; // "CPAT" little-endian
constexpr uint32_t kPatchFmtVer     = 1u;
constexpr uint32_t kPatchStackMagic = 0x53545043u; // "CPTS" little-endian
constexpr uint32_t kPatchStackFmtVer = 1u;

// A tombstone list costs ~4 bytes per path plus the path, so hitting this bound means something
// is wrong rather than that a legitimate hotfix was refused.
constexpr size_t kMaxPatchDeletes = 65535u;

// Past this many stacked patches the right answer is a real delta release, not another layer.
// The bound exists so "keep stacking" cannot become the permanent way of shipping changes.
constexpr size_t kMaxActivePatches = 32u;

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
    // Tombstones, sorted and unique. Applied before `manifest`'s entries of the SAME layer, so a
    // path both deleted and present in one patch means "present". A later layer can also delete
    // a path an earlier layer added.
    std::vector<std::string> deleted_paths;
    // A standard fmt_ver 5 manifest whose envelopes are bound to the patch AAD below.
    Manifest manifest;
};

// An ordered stack of patches, each overwriting the ones before it.
struct PatchStack {
    uint32_t base_version = 0;
    // Coverage order: patches[0] applies first, patches.back() wins.
    std::vector<PatchManifest> patches;
};

// "patch:v<base>:p<id>:key<key_id>". Distinct from every other AAD form so an envelope cannot be
// moved between a patch, a shard and a plain manifest.
std::string patch_envelope_aad(uint32_t base_version, uint32_t patch_id, uint32_t key_id);

// ---- single patch ("CPAT") ----

std::vector<uint8_t> serialize_patch_manifest(const PatchManifest& patch);
bool deserialize_patch_manifest(const uint8_t* data, size_t len, PatchManifest& out);

// ---- ordered stack ("CPTS") ----

// Serializes the stack. An empty stack has no representation: `clear_patches` deletes the file
// instead, so "no patches" can never be confused with "a file someone truncated".
std::vector<uint8_t> serialize_patch_stack(const PatchStack& stack);
bool deserialize_patch_stack(const uint8_t* data, size_t len, PatchStack& out);

// ---- files ----

bool save_patch_manifest_file(const std::string& path, const PatchManifest& patch);
bool load_patch_manifest_file(const std::string& path, PatchManifest& out);
bool save_patch_stack_file(const std::string& path, const PatchStack& stack);
bool load_patch_stack_file(const std::string& path, PatchStack& out);

// True when the stack is internally consistent: non-empty, within kMaxActivePatches, every layer
// on the same base_version, and no duplicate patch_id. `why` names the first violation.
bool patch_stack_is_valid(const PatchStack& stack, std::string* why = nullptr);

// Cheap magic probes so a caller can tell CPAT / CPTS / CRMN / CMNF apart before parsing.
bool peek_patch_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);
bool peek_patch_stack_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);

// Tombstone path rules, shared by the parser and the packer so both reject the same inputs.
// Must stay in sync with the whitelist rules the packer applies to virtual paths.
bool is_valid_patch_delete_path(const std::string& path);

} // namespace casvfs