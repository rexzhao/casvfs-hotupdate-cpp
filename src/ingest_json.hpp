#pragma once
// The release index the packer publishes, and the small readers for it.
//
// Split out of ingest.cpp: this is the one place the packer speaks JSON, and everything in it is
// about that document - writing the "go live" switch a host consumes, naming the files it points
// at, and reading back the two fields a later run needs (the base versions a delta was built from).
//
// Internal to the library (src/, not include/).
//
// Why hand-rolled instead of a JSON library: the document has a fixed shape this file owns, and the
// readers only ever read what this writer wrote. Pulling in a parser to round-trip one integer array
// would add a dependency the client libraries do not otherwise need.
//
// The readers are deliberately shallow: they find a key and scan to its closing bracket. That is
// sound for a document with no nested objects under those keys and no string containing "]", which
// is true of everything build_release_index emits.

#include "casvfs/ingest.hpp"
#include "fs_utf8.hpp"

#include <cctype>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace casvfs {
namespace detail {

namespace fs = std::filesystem;

inline std::string file_name_of(const std::string& path) {
    return fsutf8::utf8_from_path(fsutf8::path_from_utf8(path).filename());
}

inline std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out += c; break;
        }
    }
    return out;
}

// The authoritative "go live" switch that tells a host which manifest and pack to consume. A
// release publishes exactly one pair, so the index describes it directly instead of a full/delta
// split.
// Wall-clock UTC in the ISO 8601 shape a build system and a CDN both parse without guessing a
// locale: "2026-12-04T09:15:30Z". Empty options means "now", which is what an interactive pack
// run wants; a reproducible build passes an explicit value, because a clock reading makes the
// same inputs produce a different document every time.
inline std::string published_at_or_now(const IngestOptions& opts) {
    if (!opts.published_at.empty()) return opts.published_at;
    const std::time_t now = std::time(nullptr);
    std::tm tm_utc{};
#if defined(_WIN32)
    gmtime_s(&tm_utc, &now);
#else
    gmtime_r(&now, &tm_utc);
#endif
    char buf[32];
    const size_t n = std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return std::string(buf, n);
}

// The client-facing release entry point.
//
// Two audiences read this file, and they want different things.
//
// A *client* deciding how to get from the version it has to the one being announced needs three
// things: which manifest to fetch and how big it is, which patches bridge the gap, and what the
// result should look like. File names and volume lists are the packer's business - a client never
// addresses a pack directly, it asks the engine for ranges.
//
// An *operator* checking a mirror before pointing clients at it needs the opposite: the exact set
// of files and byte sizes that must be present. `packs` exists for that, not for download logic.
//
// "base_version" and "retained_versions" answer different questions and are deliberately named
// apart:
//   base_version      - the release this one was packed as a delta against. A packing fact.
//   retained_versions - the historical manifests this release's own manifest still references, so
//                       a future delta can reuse their chunks. A retention fact.
// Neither is a client contract. A client finds its own version among `patches[].from` and fetches
// the manifest when it is not there. `retained_versions` is emitted for every release, empty
// included, so a reader never has to test for the key's presence.
inline std::string build_release_index(const IngestOptions& opts,
                                       const IngestReport& report) {
    std::ostringstream js;
    js << "{\n"
       << "  \"version\": " << opts.version << ",\n"
       << "  \"base_version\": " << report.base_version << ",\n"
       << "  \"salt_id\": " << opts.salt_id << ",\n"
       << "  \"published_at\": \""
       << json_escape(published_at_or_now(opts)) << "\",\n"
       // Size and digest travel together: a client that only has bytes has to decide whether to
       // spend them, and a digest without a size (or the reverse) does not answer that.
       << "  \"manifest\": {\n"
       << "    \"bytes\": " << report.manifest_bytes << ",\n"
       << "    \"blake3\": \"" << to_hex(report.manifest_hash) << "\"\n"
       << "  },\n"
       << "  \"content_hash\": \"" << to_hex(report.content_hash) << "\",\n"
       // What this release wrote and its volume lifecycle stats.
       << "  \"packs\": {\n"
       << "    \"bytes\": " << report.published_pack_bytes << ",\n"
       << "    \"chunks\": " << report.new_unique_chunks << ",\n"
       << "    \"volume_count\": " << report.pack_paths.size() << ",\n"
       << "    \"sealed_pack_count\": " << report.sealed_pack_count << ",\n"
       << "    \"has_unsealed_tail\": " << (report.has_unsealed_tail ? "true" : "false") << ",\n"
       << "    \"tail_carried_chunks\": " << report.tail_carried_chunks << ",\n"
       << "    \"tail_carried_bytes\": " << report.tail_carried_bytes << ",\n"
       << "    \"compacted_volumes\": " << report.compacted_volumes << ",\n"
       << "    \"compacted_chunks\": " << report.compacted_chunks << ",\n"
       << "    \"compacted_bytes\": " << report.compacted_bytes << "\n"
       << "  },\n"
       << "  \"envelope_content_hashes\": {";
    // Keyed by key_id as a string: JSON object keys are strings anyway, and a numeric key here
    // would only invite a reader to parse it back into a number to compare.
    {
        bool first_hash = true;
        for (const auto& kv : report.envelope_content_hashes) {
            if (!first_hash) js << ", ";
            first_hash = false;
            js << "\"" << kv.first << "\": \"" << to_hex(kv.second) << "\"";
        }
    }
    js << "},\n"
       << "  \"patches\": [";
    // Contiguous by construction (see run_ingest): every step starts where the previous ended and
    // the last ends at this version. A client can therefore walk the array without checking.
    for (size_t i = 0; i < report.release_patches.size(); ++i) {
        const auto& p = report.release_patches[i];
        js << (i == 0 ? "\n" : ",\n")
           << "    { \"from\": " << p.from << ", \"to\": " << p.to
           << ", \"patch_id\": " << p.patch_id << ", \"bytes\": " << p.bytes
           << ", \"blake3\": \"" << to_hex(p.blake3) << "\" }";
    }
    js << (report.release_patches.empty() ? "]" : "\n  ]") << ",\n"
       << "  \"patch_anchor\": " << report.patch_anchor << ",\n"
       << "  \"rollup_patches\": [";
    for (size_t i = 0; i < report.rollup_patches.size(); ++i) {
        const auto& r = report.rollup_patches[i];
        js << (i == 0 ? "\n" : ",\n")
           << "    { \"from\": " << r.from << ", \"to\": " << r.to
           << ", \"patch_id\": " << r.patch_id << ", \"bytes\": " << r.bytes
           << ", \"blake3\": \"" << to_hex(r.blake3) << "\""
           << ", \"sealed\": " << (r.sealed ? "true" : "false") << " }";
    }
    js << (report.rollup_patches.empty() ? "]" : "\n  ]") << ",\n"
       // Emitted for every release, including base ones where it is empty: a reader that has to
       // test for the key's presence is a reader that will get it wrong on the one release that
       // omits it.
       << "  \"retained_versions\": [";
    {
        bool first_base = true;
        // De-duplicated: a caller that passed the same manifest twice would otherwise publish a
        // version twice, which tells a reader nothing.
        std::set<uint32_t> emitted_versions;
        for (const auto& pm : opts.previous_manifests) {
            // Re-packing a version must not list itself as its own base.
            if (pm.version == opts.version) continue;
            if (!emitted_versions.insert(pm.version).second) continue;
            if (!first_base) js << ", ";
            first_base = false;
            js << pm.version;
        }
    }
    js << "]\n}\n";
    return js.str();
}

// "manifest_vNNNN.bin" -> version. Anything else, including the retired ".full.bin" form, is not
// a manifest name this writer produces.
inline bool parse_manifest_filename(const std::string& name, uint32_t& version) {
    static const std::string kPrefix = "manifest_v";
    if (name.rfind(kPrefix, 0) != 0) return false;
    size_t i = kPrefix.size();
    if (i >= name.size() || !std::isdigit(static_cast<unsigned char>(name[i]))) return false;
    uint64_t parsed = 0;
    while (i < name.size() && std::isdigit(static_cast<unsigned char>(name[i]))) {
        parsed = parsed * 10 + static_cast<uint64_t>(name[i] - '0');
        if (parsed > std::numeric_limits<uint32_t>::max()) return false;
        ++i;
    }
    if (name.compare(i, std::string::npos, ".bin") != 0) return false;
    version = static_cast<uint32_t>(parsed);
    return true;
}

// Minimal reader for the retained_versions array of a release index we wrote ourselves.
inline bool read_index_base_versions(const std::string& index_path, std::vector<uint32_t>& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(index_path), std::ios::binary);
    if (!ifs) return false;
    const std::string text((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    // "retained_versions" is what this writer emits now; "base_versions" is the name it used
    // before it was renamed away from base_version. Both are read so a build directory packed by
    // either version keeps working - this reader only feeds load_previous_manifest_chain().
    auto key_pos = text.find("\"retained_versions\"");
    if (key_pos == std::string::npos) key_pos = text.find("\"base_versions\"");
    if (key_pos == std::string::npos) return true; // no delta section
    const auto open_pos = text.find('[', key_pos);
    const auto close_pos =
        open_pos == std::string::npos ? std::string::npos : text.find(']', open_pos);
    if (close_pos == std::string::npos) return false;
    size_t i = open_pos + 1;
    while (i < close_pos) {
        if (!std::isdigit(static_cast<unsigned char>(text[i]))) { ++i; continue; }
        uint64_t parsed = 0;
        while (i < close_pos && std::isdigit(static_cast<unsigned char>(text[i]))) {
            parsed = parsed * 10 + static_cast<uint64_t>(text[i] - '0');
            if (parsed > std::numeric_limits<uint32_t>::max()) return false;
            ++i;
        }
        out.push_back(static_cast<uint32_t>(parsed));
    }
    return true;
}

inline bool parse_hex_hash32(const std::string& hex, Hash32& out) {
    if (hex.size() != 64) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    Hash32 h{};
    for (size_t i = 0; i < 32; ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        h[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    out = h;
    return true;
}

// Minimal reader for the `patch_anchor` integer field of a release index we wrote ourselves.
// Returns false if the file cannot be read or the key is absent/malformed.
inline bool read_patch_anchor(const std::string& index_path, uint32_t& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(index_path), std::ios::binary);
    if (!ifs) return false;
    const std::string text((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    const auto key_pos = text.find("\"patch_anchor\"");
    if (key_pos == std::string::npos) return false;
    const auto colon_pos = text.find(':', key_pos + 14);
    if (colon_pos == std::string::npos) return false;
    size_t i = colon_pos + 1;
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) ++i;
    if (i >= text.size() || !std::isdigit(static_cast<unsigned char>(text[i]))) return false;
    uint64_t parsed = 0;
    while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i]))) {
        parsed = parsed * 10 + static_cast<uint64_t>(text[i] - '0');
        if (parsed > std::numeric_limits<uint32_t>::max()) return false;
        ++i;
    }
    out = static_cast<uint32_t>(parsed);
    return true;
}

// Minimal reader for the `rollup_patches` array of a release index we wrote ourselves.
// Returns false only if the file cannot be opened or the array is syntactically malformed;
// an older release index lacking the key succeeds with `out` unchanged.
inline bool read_rollup_patches(const std::string& index_path,
                                std::vector<IngestReport::ReleasePatchEntry>& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(index_path), std::ios::binary);
    if (!ifs) return false;
    const std::string text((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    const auto key_pos = text.find("\"rollup_patches\"");
    if (key_pos == std::string::npos) return true;
    const auto open_pos = text.find('[', key_pos + 16);
    const auto close_pos =
        open_pos == std::string::npos ? std::string::npos : text.find(']', open_pos);
    if (close_pos == std::string::npos) return false;

    auto extract_u64 = [](const std::string& obj, const char* key, uint64_t& val) -> bool {
        const std::string needle = std::string("\"") + key + "\"";
        const auto pos = obj.find(needle);
        if (pos == std::string::npos) return false;
        const auto colon = obj.find(':', pos + needle.size());
        if (colon == std::string::npos) return false;
        size_t i = colon + 1;
        while (i < obj.size() && std::isspace(static_cast<unsigned char>(obj[i]))) ++i;
        if (i >= obj.size() || !std::isdigit(static_cast<unsigned char>(obj[i]))) return false;
        uint64_t parsed = 0;
        while (i < obj.size() && std::isdigit(static_cast<unsigned char>(obj[i]))) {
            const uint64_t digit = static_cast<uint64_t>(obj[i] - '0');
            if (parsed > (std::numeric_limits<uint64_t>::max() - digit) / 10) return false;
            parsed = parsed * 10 + digit;
            ++i;
        }
        val = parsed;
        return true;
    };

    auto extract_str = [](const std::string& obj, const char* key, std::string& val) -> bool {
        const std::string needle = std::string("\"") + key + "\"";
        const auto pos = obj.find(needle);
        if (pos == std::string::npos) return false;
        const auto colon = obj.find(':', pos + needle.size());
        if (colon == std::string::npos) return false;
        const auto q1 = obj.find('"', colon + 1);
        if (q1 == std::string::npos) return false;
        const auto q2 = obj.find('"', q1 + 1);
        if (q2 == std::string::npos) return false;
        val = obj.substr(q1 + 1, q2 - (q1 + 1));
        return true;
    };

    auto extract_bool = [](const std::string& obj, const char* key, bool& val) -> bool {
        const std::string needle = std::string("\"") + key + "\"";
        const auto pos = obj.find(needle);
        if (pos == std::string::npos) return false;
        const auto colon = obj.find(':', pos + needle.size());
        if (colon == std::string::npos) return false;
        size_t i = colon + 1;
        while (i < obj.size() && std::isspace(static_cast<unsigned char>(obj[i]))) ++i;
        if (obj.compare(i, 4, "true") == 0) { val = true; return true; }
        if (obj.compare(i, 5, "false") == 0) { val = false; return true; }
        return false;
    };

    size_t pos = open_pos + 1;
    while (pos < close_pos) {
        const auto obj_open = text.find('{', pos);
        if (obj_open == std::string::npos || obj_open >= close_pos) break;
        const auto obj_close = text.find('}', obj_open + 1);
        if (obj_close == std::string::npos || obj_close > close_pos) return false;
        const std::string obj = text.substr(obj_open, obj_close - obj_open + 1);

        uint64_t from_v = 0, to_v = 0, pid_v = 0, bytes_v = 0;
        std::string hex_str;
        bool sealed_v = false;
        if (extract_u64(obj, "from", from_v) &&
            extract_u64(obj, "to", to_v) &&
            extract_u64(obj, "patch_id", pid_v) &&
            extract_u64(obj, "bytes", bytes_v) &&
            extract_str(obj, "blake3", hex_str) &&
            extract_bool(obj, "sealed", sealed_v) &&
            from_v <= std::numeric_limits<uint32_t>::max() &&
            to_v <= std::numeric_limits<uint32_t>::max() &&
            pid_v <= std::numeric_limits<uint32_t>::max() &&
            from_v < to_v) {
            IngestReport::ReleasePatchEntry e{};
            e.from     = static_cast<uint32_t>(from_v);
            e.to       = static_cast<uint32_t>(to_v);
            e.patch_id = static_cast<uint32_t>(pid_v);
            e.bytes    = bytes_v;
            e.sealed   = sealed_v;
            if (parse_hex_hash32(hex_str, e.blake3)) {
                out.push_back(e);
            }
        }
        pos = obj_close + 1;
    }
    return true;
}

} // namespace detail
} // namespace casvfs