#pragma once
// Root-manifest helpers shared by both CLIs.
//
// Both binaries can inspect a root, and keeping two copies of "peek the magic, print the
// shards" is how the two tools end up describing the same file differently.
#include "casvfs/manifest.hpp"
#include "../src/fs_utf8.hpp"
#include "casvfs/root_manifest.hpp"

#include <cstdio>
#include <fstream>
#include <ostream>
#include <string>
#include <vector>

namespace root_manifest_util {

// True when the file starts with the "CRMN" magic. Cheap probe: it never parses the body, so
// an unreadable or truncated file is reported by the caller's loader instead.
inline bool looks_like_root(const std::string& path) {
    std::ifstream ifs(casvfs::fsutf8::path_from_utf8(path), std::ios::binary);
    if (!ifs) return false;
    uint8_t head[8] = {0};
    ifs.read(reinterpret_cast<char*>(head), sizeof(head));
    if (ifs.gcount() != static_cast<std::streamsize>(sizeof(head))) return false;
    uint32_t fmt = 0;
    return casvfs::peek_root_manifest_fmt_ver(head, sizeof(head), fmt);
}

inline void print(std::ostream& os, const casvfs::RootManifest& root) {
    os << "Root v" << root.version << " (salt_id=" << root.salt_id
       << ", shards=" << root.shards.size() << ", profiles=" << root.profiles.size()
       << ")\n";
    for (const auto& p : root.profiles) {
        os << "  Profile \"" << p.name << "\": " << p.shard_ids.size() << " shard(s)";
        for (const auto& id : p.shard_ids) os << ' ' << id;
        os << "\n";
    }
    for (const auto& s : root.shards) {
        os << "  Shard \"" << s.shard_id << "\" key_id=" << s.key_id << " tags=";
        for (const auto& t : s.tags) os << t << ' ';
        os << "\n    size: ";
        if (s.key_id == 0) {
            os << s.file_count << " files, " << s.total_raw << " B";
        } else {
            // The root zeroes these for a private shard; printing 0 without saying why
            // would look like a packing bug.
            os << "hidden (private shard)";
        }
        os << "\n    image: pack v" << s.remote_pack_id << " @ " << s.remote_offset << " + "
           << s.comp_len << " B -> " << s.raw_len << " B, blake3=";
        char hex[17] = {0};
        for (size_t i = 0; i < 8; ++i) {
            std::snprintf(hex + i * 2, 3, "%02x", s.shard_chunk_id[i]);
        }
        os << hex << "...\n";
    }
}

} // namespace root_manifest_util
