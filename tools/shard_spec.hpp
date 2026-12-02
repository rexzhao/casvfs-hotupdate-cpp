#pragma once
// Parsing for the two sharding options a release build takes:
//
//   shard   = <group>:<tag,tag|*>:<buckets>
//   profile = <name>:<group|shard,...>
//
// Shared by both CLIs so a config file cannot mean two different things depending on
// which binary reads it. Header-only; the error strings are user-facing, so they say what
// the expected form is instead of just rejecting.
#include <cstdint>
#include <string>
#include <vector>

#include "casvfs/ingest.hpp"

// "shard = <group>:<tags|*>:<buckets>" and "profile = <name>:<group|shard,...>".
// One parser for both CLIs so a config file cannot mean two things depending on which
// binary reads it.
namespace shard_spec {

inline std::vector<std::string> split(const std::string& raw, char sep) {
    std::vector<std::string> out;
    size_t start = 0;
    while (true) {
        const size_t at = raw.find(sep, start);
        std::string piece = raw.substr(start, at == std::string::npos ? std::string::npos
                                                                      : at - start);
        const size_t b = piece.find_first_not_of(" \t");
        const size_t e = piece.find_last_not_of(" \t");
        piece = b == std::string::npos ? std::string{} : piece.substr(b, e - b + 1);
        out.push_back(piece);
        if (at == std::string::npos) break;
        start = at + 1;
    }
    return out;
}

// "<group>:<tags|*>:<buckets>". A tag list is comma separated; "*" means fallback.
inline bool parse_group(const std::string& raw, casvfs::ShardGroup& out, std::string& err) {
    const auto parts = split(raw, ':');
    if (parts.size() != 3) {
        err = "--shard expects <group>:<tag,tag|*>:<buckets>, got '" + raw + "'";
        return false;
    }
    if (parts[0].empty()) {
        err = "--shard needs a group name: '" + raw + "'";
        return false;
    }
    out = casvfs::ShardGroup{};
    out.name = parts[0];
    if (parts[1] != "*") {
        for (const auto& tag : split(parts[1], ',')) {
            if (tag.empty()) {
                err = "--shard '" + raw + "' has an empty tag in its list";
                return false;
            }
            out.tags.push_back(tag);
        }
        if (out.tags.empty()) {
            err = "--shard '" + raw + "' needs at least one tag (or *)";
            return false;
        }
    }
    if (parts[2].empty()) {
        err = "--shard '" + raw + "' needs a bucket count";
        return false;
    }
    uint64_t buckets = 0;
    for (char c : parts[2]) {
        if (c < '0' || c > '9') {
            err = "--shard '" + raw + "' has a non-numeric bucket count";
            return false;
        }
        buckets = buckets * 10 + static_cast<uint64_t>(c - '0');
        if (buckets > 4096) {
            err = "--shard '" + raw + "' asks for more than 4096 buckets";
            return false;
        }
    }
    if (buckets == 0) {
        err = "--shard '" + raw + "' needs at least one bucket";
        return false;
    }
    out.buckets = static_cast<uint32_t>(buckets);
    return true;
}

// "<name>:<group|shard,...>". Group names are expanded by the packer, which is where the
// bucket count is known; this only has to keep the order the operator wrote.
inline bool parse_profile(const std::string& raw, casvfs::ShardProfile& out, std::string& err) {
    const size_t colon = raw.find(':');
    if (colon == std::string::npos) {
        err = "--profile expects <name>:<group|shard,...>, got '" + raw + "'";
        return false;
    }
    out = casvfs::ShardProfile{};
    out.name = raw.substr(0, colon);
    if (out.name.empty()) {
        err = "--profile needs a name: '" + raw + "'";
        return false;
    }
    for (const auto& item : split(raw.substr(colon + 1), ',')) {
        if (item.empty()) {
            err = "--profile '" + raw + "' has an empty entry";
            return false;
        }
        out.shards.push_back(item);
    }
    if (out.shards.empty()) {
        err = "--profile '" + raw + "' names no shard";
        return false;
    }
    return true;
}

} // namespace shard_spec
