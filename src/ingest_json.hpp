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
// The client-facing release entry point.
//
// Deliberately small. A client deciding how to get from the version it has to the one being
// announced needs three things: which manifest to fetch and how big it is, which patches bridge the
// gap, and what the result should look like. File names and volume lists are the *packer's*
// business - a client never addresses a pack directly, it asks the engine for ranges - so they are
// not here. Neither is the chunking configuration, which describes a decision already baked into
// the manifest.
//
// "base_versions" is retained because two readers depend on it: detail::read_index_base_versions()
// and load_previous_manifest_chain() both decide which manifests a delta may reference by reading
// it. Removing it would silently change how a later release is packed.
inline std::string build_release_index(const IngestOptions& opts,
                                       const IngestReport& report,
                                       const std::string& /*index_dir*/) {
    const bool base = opts.pack_mode == PackMode::Base;
    std::ostringstream js;
    js << "{\n"
       << "  \"version\": " << opts.version << ",\n"
       << "  \"base_version\": " << report.base_version << ",\n"
       << "  \"mode\": \"" << (base ? "base" : "delta") << "\",\n"
       << "  \"salt_id\": " << opts.salt_id << ",\n"
       // Size and digest travel together: a client that only has bytes has to decide whether to
       // spend them, and a digest without a size (or the reverse) does not answer that.
       << "  \"manifest\": {\n"
       << "    \"bytes\": " << report.manifest_bytes << ",\n"
       << "    \"blake3\": \"" << to_hex(report.manifest_hash) << "\"\n"
       << "  },\n"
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
    js << (report.release_patches.empty() ? "]" : "\n  ]");
    if (!base) {
        // Which historical manifests this one still references: the retention contract, and the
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
// Pulls "base_version": <n> out of base.json. Returns false when the file is missing or the field
// is absent, which callers treat as "no recorded baseline" rather than as an error: a delta-only
// build directory legitimately has no base.json.
inline bool read_base_json_version(const std::string& path, uint32_t& out_version) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary);
    if (!ifs) return false;
    const std::string text((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    const auto key_pos = text.find("\"base_version\"");
    if (key_pos == std::string::npos) return false;
    const auto colon = text.find(':', key_pos);
    if (colon == std::string::npos) return false;
    size_t i = colon + 1;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
    if (i >= text.size() || !std::isdigit(static_cast<unsigned char>(text[i]))) return false;
    uint64_t parsed = 0;
    while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i]))) {
        parsed = parsed * 10 + static_cast<uint64_t>(text[i] - '0');
        if (parsed > 0xFFFFFFFFull) return false;
        ++i;
    }
    out_version = static_cast<uint32_t>(parsed);
    return true;
}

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