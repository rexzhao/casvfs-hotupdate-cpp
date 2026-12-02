#pragma once
// Root manifest: the small index a Step 3 client fetches first.
//
// A sharded release is a set of sub-manifests (each a normal fmt_ver 3 Manifest) plus
// this root. The root stays under a few tens of kilobytes so a client can decide what it
// needs from one GET: which shards exist, which tags route to them, and where each
// sub-manifest image sits in a pack.
//
// What the root deliberately exposes (see docs/casvfs_tag_and_manifest_v2_design.md
// §3.1): shard ids, their routing tags, key ids and the opaque location/hash of each
// sub-manifest image. File names, file counts, plaintext sizes and per-chunk keys stay
// inside the AEAD envelopes of the sub-manifests they belong to.
//
// What it must never expose: for a private shard (key_id != 0) the file count and
// total_raw are forced to zero, because those two numbers alone describe unreleased
// content. deserialize_root_manifest() rejects a root that fills them in.
#include <cstdint>
#include <string>
#include <vector>

#include "casvfs/types.hpp"

namespace casvfs {

// One sub-manifest image, located in a CDN pack exactly like a chunk: the pack is a bare
// concatenation of payloads, so remote_offset points at the payload itself and comp_len
// is its length. shard_chunk_id is BLAKE3 of those stored bytes (the compressed image),
// which is what lets a client verify the download and dedupe it in VolumeStore.
struct RootShard {
    std::string shard_id;         // public routing id, e.g. "main_03"
    std::vector<std::string> tags;// tags this shard actually contains (sorted, unique)
    uint32_t    key_id  = 0;      // 0 = public shard, != 0 = private/release-locked
    uint32_t    file_count = 0;   // 0 for private shards
    uint64_t    total_raw  = 0;   // 0 for private shards
    Hash32      shard_chunk_id{}; // BLAKE3(compressed sub-manifest image)
    uint32_t    remote_pack_id = 0;
    uint64_t    remote_offset  = 0;
    uint32_t    comp_len = 0;     // bytes stored in the pack
    uint32_t    raw_len  = 0;     // bytes after decompression (the plain manifest image)
    uint8_t     flags    = 0;     // smart_compress() flags for the image
};

// A named download profile: a fixed set of shards a client can pick as a whole.
struct RootProfile {
    std::string name;             // e.g. "minimal", "standard", "full_hd"
    std::vector<std::string> shard_ids;
};

struct RootManifest {
    uint32_t version = 0;         // release version; CasVfs::current_version() returns it
    uint32_t salt_id = 0;
    std::vector<RootProfile> profiles;
    std::vector<RootShard>   shards;

    const RootShard* find_shard(const std::string& shard_id) const;
    const RootProfile* find_profile(const std::string& name) const;
};

// Wire format: magic "CRMN" + fmt_ver(1) + version + salt_id + profiles[] + shards[].
// Deterministic: the same RootManifest always serializes to the same bytes.
std::vector<uint8_t> serialize_root_manifest(const RootManifest& root);

// Rejects anything that would make a client route wrongly or read out of bounds:
// wrong magic/fmt_ver, truncation, trailing bytes, duplicate shard ids, a profile naming
// a shard that does not exist, a private shard with file_count/total_raw set, a zero
// comp_len, or more shards than the routing table can address.
bool deserialize_root_manifest(const uint8_t* data, size_t len, RootManifest& out);

// Cheap probe so a caller can tell "this is a root from another format version" apart
// from "this is not a root at all". Returns false when the image is too short or does
// not start with "CRMN"; out_fmt_ver is then meaningless.
bool peek_root_manifest_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);

bool save_root_manifest_file(const std::string& path, const RootManifest& root);
bool load_root_manifest_file(const std::string& path, RootManifest& out);

} // namespace casvfs
