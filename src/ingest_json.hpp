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

// Directory of `artifact` relative to the directory holding the release index, so a host can
// resolve an artifact that lives on another CDN path or bucket. Generic separators, "." when both
// live in the same directory.
inline std::string index_relative_dir(const std::string& index_dir, const std::string& artifact) {
    std::error_code ec;
    auto rel = fs::relative(fsutf8::path_from_utf8(artifact).parent_path(),
                            fsutf8::path_from_utf8(index_dir), ec);
    if (ec) return fsutf8::utf8_from_path(fsutf8::path_from_utf8(artifact).parent_path());
    std::string text = fsutf8::utf8_from_path(rel);
    return text.empty() ? "." : text;
}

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
inline std::string build_release_index(const IngestOptions& opts,
                                       const IngestReport& report,
                                       const std::string& index_dir) {
    const bool base = opts.pack_mode == PackMode::Base;
    const char* kind_str = base ? "base" : "delta";
    std::ostringstream js;
    js << "{\n"
       << "  \"version\": " << opts.version << ",\n"
       << "  \"mode\": \"" << kind_str << "\",\n"
       << "  \"salt_id\": " << opts.salt_id << ",\n"
       << "  \"chunking\": {\"min\": " << opts.cdc_config.min_size
       << ", \"avg\": " << opts.cdc_config.avg_size
       << ", \"max\": " << opts.cdc_config.max_size << "},\n"
       << "  \"dir\": \"" << json_escape(index_relative_dir(index_dir, report.manifest_path))
       << "\",\n"
       << "  \"manifest\": \"" << json_escape(file_name_of(report.manifest_path)) << "\",\n"
       << "  \"pack_id\": " << opts.pack_id << ",\n"
       << "  \"pack_kind\": \"" << kind_str << "\",\n"
       << "  \"pack\": \"" << json_escape(file_name_of(report.pack_path)) << "\",\n"
       << "  \"packs\": [";
    for (size_t i = 0; i < report.pack_paths.size(); ++i) {
        if (i > 0) js << ", ";
        js << "\"" << json_escape(file_name_of(report.pack_paths[i])) << "\"";
    }
    js << "],\n"
       << "  \"pack_bytes\": " << report.new_pack_bytes << ",\n"
       << "  \"chunks\": " << report.new_unique_chunks << ",\n"
       << "  \"content_hash\": \"" << to_hex(report.content_hash) << "\",\n"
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
    js << "}";
    if (!base) {
        // Which historical packs this manifest still references: the retention contract, and the
        // answer to "can a client that skipped these versions still update".
        js << ",\n  \"base_versions\": [";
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
        js << "]";
    }
    js << "\n}\n";
    return js.str();
}

// "manifest_vNNNN.bin" / "...full.bin" -> version and whether it is the full form.
inline bool parse_manifest_filename(const std::string& name, uint32_t& version, bool& full) {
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
    version = static_cast<uint32_t>(parsed);
    const std::string rest = name.substr(i);
    if (rest == ".bin") { full = false; return true; }
    if (rest == ".full.bin") { full = true; return true; }
    return false;
}

// Minimal reader for the base_versions array of a release index we wrote ourselves.
inline bool read_index_base_versions(const std::string& index_path, std::vector<uint32_t>& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(index_path), std::ios::binary);
    if (!ifs) return false;
    const std::string text((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    const auto key_pos = text.find("\"base_versions\"");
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

} // namespace detail
} // namespace casvfs