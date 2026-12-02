#include "casvfs/root_manifest.hpp"
#include "fs_utf8.hpp"

#include "bin_io.hpp"

#include <algorithm>
#include <fstream>
#include <set>

namespace casvfs {

namespace {

using binio::BinReader;
using binio::BinWriter;

constexpr uint32_t kRootMagic  = 0x4E4D5243u; // "CRMN"
constexpr uint32_t kRootFmtVer = 1;

// A root that grew past this is not a routing index any more: it means the shard split
// degenerated (one shard per file) and the client would be paying the full manifest
// download again. Refusing here keeps that a packing-side bug, not a client-side mystery.
constexpr size_t kMaxShards   = 4096;
constexpr size_t kMaxProfiles = 256;
constexpr size_t kMaxShardIdLen = 128;
constexpr size_t kMaxTagsPerShard = 4096;
// Shard images are compressed manifests; the manifest reader already caps an envelope's
// plaintext at 256 MB, so the compressed side cannot plausibly exceed that either.
constexpr uint32_t kMaxImageBytes = 256u * 1024u * 1024u;
// Profiles and tags can legitimately be long, but a length field read from disk must
// never be used to allocate blindly.
constexpr uint32_t kMaxStringBytes = 4096;

bool valid_shard_id(const std::string& id) {
    if (id.empty() || id.size() > kMaxShardIdLen) return false;
    for (char c : id) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false; // no '/', no whitespace: the id ends up in an AAD string
    }
    return true;
}

} // namespace

const RootShard* RootManifest::find_shard(const std::string& shard_id) const {
    for (const auto& s : shards) {
        if (s.shard_id == shard_id) return &s;
    }
    return nullptr;
}

const RootProfile* RootManifest::find_profile(const std::string& name) const {
    for (const auto& p : profiles) {
        if (p.name == name) return &p;
    }
    return nullptr;
}

std::vector<uint8_t> serialize_root_manifest(const RootManifest& root) {
    // The reader enforces these limits, so a writer that exceeds them would emit a root this
    // library cannot load back. Counts are u16 on the wire as well: never truncate silently.
    if (root.shards.size() > kMaxShards || root.profiles.size() > kMaxProfiles ||
        root.shards.size() > 0xFFFFu || root.profiles.size() > 0xFFFFu) {
        return {};
    }
    for (const auto& p : root.profiles) {
        if (p.shard_ids.size() > 0xFFFFu || p.shard_ids.size() > kMaxShards) return {};
    }
    for (const auto& s : root.shards) {
        if (s.tags.size() > 0xFFFFu || s.tags.size() > kMaxTagsPerShard) return {};
    }

    BinWriter w;
    w.write_u32(kRootMagic);
    w.write_u32(kRootFmtVer);
    w.write_u32(root.version);
    w.write_u32(root.salt_id);

    w.write_u16(static_cast<uint16_t>(root.profiles.size()));
    for (const auto& p : root.profiles) {
        w.write_string(p.name);
        w.write_u16(static_cast<uint16_t>(p.shard_ids.size()));
        for (const auto& id : p.shard_ids) w.write_string(id);
    }

    w.write_u16(static_cast<uint16_t>(root.shards.size()));
    for (const auto& s : root.shards) {
        w.write_string(s.shard_id);
        w.write_u16(static_cast<uint16_t>(s.tags.size()));
        for (const auto& t : s.tags) w.write_string(t);
        w.write_u32(s.key_id);
        w.write_u32(s.file_count);
        w.write_u64(s.total_raw);
        w.write_bytes(s.shard_chunk_id.data(), s.shard_chunk_id.size());
        w.write_u32(s.remote_pack_id);
        w.write_u64(s.remote_offset);
        w.write_u32(s.comp_len);
        w.write_u32(s.raw_len);
        w.write_u8(s.flags);
    }
    return w.take();
}

bool deserialize_root_manifest(const uint8_t* data, size_t len, RootManifest& out) {
    if (!data && len > 0) return false;
    BinReader r(data, len);

    uint32_t magic = 0, fmt = 0;
    if (!r.read_u32(magic) || magic != kRootMagic) return false;
    if (!r.read_u32(fmt) || fmt != kRootFmtVer) return false;

    RootManifest parsed{};
    if (!r.read_u32(parsed.version) || !r.read_u32(parsed.salt_id)) return false;

    uint16_t profile_count = 0;
    if (!r.read_u16(profile_count)) return false;
    if (profile_count > kMaxProfiles) return false;
    parsed.profiles.reserve(profile_count);
    std::set<std::string> profile_names;
    for (uint16_t i = 0; i < profile_count; ++i) {
        RootProfile p{};
        if (!r.read_string(p.name)) return false;
        if (p.name.empty() || p.name.size() > kMaxStringBytes) return false;
        uint16_t id_count = 0;
        if (!r.read_u16(id_count)) return false;
        // A profile lists shard ids, so its length is bounded by the shard table, not by
        // a separate limit: a larger count cannot resolve anyway and would only give a
        // crafted file room to allocate.
        if (id_count == 0 || id_count > kMaxShards) return false;
        p.shard_ids.reserve(id_count);
        for (uint16_t k = 0; k < id_count; ++k) {
            std::string id;
            if (!r.read_string(id)) return false;
            p.shard_ids.push_back(std::move(id));
        }
        // A duplicated profile name makes set_download_profile() ambiguous: the second
        // occurrence would silently win, subscribing to shards the caller did not pick.
        if (!profile_names.insert(p.name).second) return false;
        parsed.profiles.push_back(std::move(p));
    }

    uint16_t shard_count = 0;
    if (!r.read_u16(shard_count)) return false;
    if (shard_count == 0 || shard_count > kMaxShards) return false;
    parsed.shards.reserve(shard_count);
    std::set<std::string> seen_ids;
    for (uint16_t i = 0; i < shard_count; ++i) {
        RootShard s{};
        if (!r.read_string(s.shard_id)) return false;
        if (!valid_shard_id(s.shard_id)) return false;
        // The id is what a client routes on and what goes into the envelope AAD, so a
        // duplicate would make two shards indistinguishable - reject the whole root.
        if (!seen_ids.insert(s.shard_id).second) return false;

        uint16_t tag_count = 0;
        if (!r.read_u16(tag_count)) return false;
        if (tag_count == 0 || tag_count > kMaxTagsPerShard) return false;
        s.tags.reserve(tag_count);
        for (uint16_t k = 0; k < tag_count; ++k) {
            std::string tag;
            if (!r.read_string(tag)) return false;
            if (tag.empty() || tag.size() > kMaxStringBytes) return false;
            s.tags.push_back(std::move(tag));
        }

        if (!r.read_u32(s.key_id) || !r.read_u32(s.file_count) || !r.read_u64(s.total_raw)) {
            return false;
        }
        if (!r.read_bytes(s.shard_chunk_id.data(), s.shard_chunk_id.size())) return false;
        if (!r.read_u32(s.remote_pack_id) || !r.read_u64(s.remote_offset)) return false;
        if (!r.read_u32(s.comp_len) || !r.read_u32(s.raw_len) || !r.read_u8(s.flags)) {
            return false;
        }
        // A private shard must not describe unreleased content, and a public one must
        // not pretend to be empty (that would hide its size from the profile picker).
        if (s.key_id != 0 && (s.file_count != 0 || s.total_raw != 0)) return false;
        // An image has to be fetchable and decompress to something: a zero compressed
        // length cannot be a manifest, and a fmt_ver 3 manifest is never empty once
        // decompressed (it carries at least the tag table and a file count).
        if (s.comp_len == 0 || s.comp_len > kMaxImageBytes) return false;
        if (s.raw_len == 0 || s.raw_len > kMaxImageBytes) return false;
        parsed.shards.push_back(std::move(s));
    }

    // No trailing bytes: a root that grew a field must be rejected by older readers
    // rather than silently parsed with the new part ignored.
    if (!r.at_end()) return false;

    // A profile naming a missing shard would make set_download_profile() subscribe to
    // nothing and then let GC reclaim what it promised to keep.
    //
    // Checked against the id set built above, not find_shard(): that is a linear scan, and
    // with the limits this format allows (256 profiles x 4096 ids x 4096 shards) a ~5 MB
    // root would cost billions of string comparisons before anything else ran.
    for (const auto& p : parsed.profiles) {
        if (p.shard_ids.empty()) return false;
        for (const auto& id : p.shard_ids) {
            if (seen_ids.find(id) == seen_ids.end()) return false;
        }
    }

    out = std::move(parsed);
    return true;
}

bool peek_root_manifest_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver) {
    if (!data || len < 8) return false;
    BinReader r(data, len);
    uint32_t magic = 0, fmt = 0;
    if (!r.read_u32(magic) || magic != kRootMagic) return false;
    if (!r.read_u32(fmt)) return false;
    out_fmt_ver = fmt;
    return true;
}

bool save_root_manifest_file(const std::string& path, const RootManifest& root) {
    const auto bytes = serialize_root_manifest(root);
    // An empty result means the release exceeded a limit: do not create a 0-byte root that
    // would then be "successfully" published.
    if (bytes.empty()) return false;
    std::ofstream ofs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    ofs.flush();
    return static_cast<bool>(ofs);
}

bool load_root_manifest_file(const std::string& path, RootManifest& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0) return false;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return false;
    return deserialize_root_manifest(buf.data(), buf.size(), out);
}

} // namespace casvfs
