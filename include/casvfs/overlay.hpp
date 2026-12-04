// Overlay hotfix: a lightweight outer container wrapping a standard Manifest.
//
// Design: docs/casvfs_overlay_hotfix_design.md. The point is to publish a small emergency
// patch between two official releases without touching the RootManifest or any shard, so a
// hotfix that changes a handful of files does not need a new sub-manifest image (which, for a
// small change, is most of the download).
//
// Overlay does not change kManifestFmtVer: it is an independent outer header around a normal
// fmt_ver 5 Manifest, so download_plan, sealed envelopes, derive_content_key and tag filtering
// are all reused verbatim.
#pragma once

#include "casvfs/types.hpp"
#include <string>
#include <vector>

namespace casvfs {

// "COVL" little-endian.
constexpr uint32_t kOverlayMagic  = 0x4C564F43u;
constexpr uint32_t kOverlayFmtVer = 1u;

// A tombstone list is a per-file cost of ~4 bytes plus the path, so this bound is generous
// enough that hitting it means something is wrong, not that a legitimate hotfix was refused.
constexpr uint32_t kMaxOverlayDeletes = 65535u;

// One hotfix. `(base_version, patch_seq)` identifies it, and that identity is the release
// script's business: this type never compares versions or sequences.
struct OverlayManifest {
    // Must equal the version the client currently has mounted. An overlay is a patch on
    // one specific release; mounting it on a different one is meaningless, not "close enough".
    uint32_t base_version = 0;
    // Assigned by the release script (usually an auto-increment id). Two different contents
    // must never share a sequence under one base_version: the envelope AAD includes it, so a
    // collision would let one patch's envelopes be spliced into another. Ordering carries no
    // meaning - installing p1 after p3 is legitimate and means "make it p1's content".
    uint32_t patch_seq = 0;
    // Tombstones, sorted and unique. Applied before `manifest`'s entries, so a path that is
    // both deleted and present means "present" (the later patch re-added it).
    std::vector<std::string> deleted_paths;
    // A standard fmt_ver 5 manifest whose envelopes are bound to the overlay AAD below.
    Manifest manifest;
};

// "overlay:v<base>:p<seq>:key<key_id>". Distinct from every other AAD form so an envelope
// cannot be moved between an overlay, a shard and a plain manifest.
std::string overlay_envelope_aad(uint32_t base_version, uint32_t patch_seq, uint32_t key_id);

// Serialize / parse the COVL container. Both reject a manifest whose version does not match
// base_version, an out-of-range or malformed tombstone, and trailing bytes.
std::vector<uint8_t> serialize_overlay(const OverlayManifest& overlay);
bool deserialize_overlay(const uint8_t* data, size_t len, OverlayManifest& out);

// Cheap magic probe so a caller can tell a COVL file from CMNF (plain) and CRMN (root)
// before committing to a parser.
bool peek_overlay_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);

bool save_overlay_file(const std::string& path, const OverlayManifest& overlay);
bool load_overlay_file(const std::string& path, OverlayManifest& out);

// Tombstone path rules, shared by the parser and the packer so both reject the same inputs.
// Must stay in sync with the whitelist rules the packer already applies to virtual paths.
bool is_valid_overlay_delete_path(const std::string& path);

} // namespace casvfs