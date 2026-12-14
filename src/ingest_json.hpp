#pragma once
// The release index the packer publishes, and the strict hand-rolled parser for it.
//
// Split out of ingest.cpp: this is the one place the packer speaks JSON. Every CDN object
// (pack, manifest, patch) is content-addressed by <32hex>.bin, so release/release_v<version>.json
// is the sole versioned entry point and the sole GC root for retain.
//
// Internal to the library (src/, not include/). No external JSON dependency.

#include "casvfs/ingest.hpp"
#include "fs_utf8.hpp"
#include "pack_name.hpp"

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

// Emits release/release_v<version>.json.
inline std::string build_release_index(const IngestOptions& opts,
                                       const IngestReport& report) {
    std::ostringstream js;
    js << "{\n"
       << "  \"version\": " << opts.version << ",\n"
       << "  \"base_version\": " << report.base_version << ",\n"
       << "  \"salt_id\": " << opts.salt_id << ",\n"
       << "  \"published_at\": \""
       << json_escape(published_at_or_now(opts)) << "\",\n"
       << "  \"manifest\": {\n"
       << "    \"bytes\": " << report.manifest_bytes << ",\n"
       << "    \"blake3\": \"" << to_hex(report.manifest_hash) << "\",\n"
       // true: every SubManifest is inlined in this one object, so the entries in
       // "submanifests" below describe embedded images rather than separate files. A reader that
       // skips this would go looking for submanifest/<hash>.bin and find nothing.
       << "    \"container\": true\n"
       << "  },\n"
       << "  \"content_hash\": \"" << to_hex(report.content_hash) << "\",\n"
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
    for (size_t i = 0; i < report.release_patches.size(); ++i) {
        const auto& p = report.release_patches[i];
        js << (i == 0 ? "\n" : ",\n")
           << "    { \"key_id\": " << p.key_id << ", \"from\": " << p.from << ", \"to\": " << p.to
           << ", \"patch_id\": " << p.patch_id << ", \"bytes\": " << p.bytes
           << ", \"blake3\": \"" << to_hex(p.blake3) << "\" }";
    }
    js << (report.release_patches.empty() ? "]" : "\n  ]") << ",\n"
       << "  \"patch_anchor\": " << report.patch_anchor << ",\n"
       << "  \"rollup_patches\": [";
    for (size_t i = 0; i < report.rollup_patches.size(); ++i) {
        const auto& r = report.rollup_patches[i];
        js << (i == 0 ? "\n" : ",\n")
           << "    { \"key_id\": " << r.key_id << ", \"from\": " << r.from << ", \"to\": " << r.to
           << ", \"patch_id\": " << r.patch_id << ", \"bytes\": " << r.bytes
           << ", \"blake3\": \"" << to_hex(r.blake3) << "\""
           << ", \"sealed\": " << (r.sealed ? "true" : "false") << " }";
    }
    js << (report.rollup_patches.empty() ? "]" : "\n  ]") << ",\n"
       << "  \"retained_versions\": [";
    {
        bool first_base = true;
        std::set<uint32_t> emitted_versions;
        for (const auto& pm : opts.previous_manifests) {
            if (pm.version == opts.version) continue;
            if (!emitted_versions.insert(pm.version).second) continue;
            if (!first_base) js << ", ";
            first_base = false;
            js << pm.version;
        }
    }
    js << "],\n"
       << "  \"upload_files\": [";
    for (size_t i = 0; i < report.upload_files.size(); ++i) {
        js << (i == 0 ? "\n" : ",\n")
           << "    \"" << json_escape(report.upload_files[i]) << "\"";
    }
    js << (report.upload_files.empty() ? "]" : "\n  ]") << "\n}\n";
    return js.str();
}

// Parsed contents of release/release_v<version>.json.
struct ReleaseIndexData {
    uint32_t                                     version        = 0;
    uint32_t                                     base_version   = 0;
    uint32_t                                     salt_id        = 0;
    uint64_t                                     manifest_bytes = 0;
    Hash32                                       manifest_blake3{};
    // True when "submanifests" describes images embedded in the manifest object, not separate
    // submanifest/<hash>.bin files. Absent in releases packed before the container change.
    bool                                         manifest_container = false;
    std::vector<SubManifestRef>                  submanifests;
    uint32_t                                     patch_anchor   = 0;
    std::vector<IngestReport::ReleasePatchEntry> patches;
    std::vector<IngestReport::ReleasePatchEntry> rollup_patches;
    std::vector<uint32_t>                        retained_versions;
    std::vector<std::string>                     upload_files;
};

namespace json_detail {

class StrictJsonReader {
public:
    explicit StrictJsonReader(const std::string& src) : s_(src) {}

    void skip_ws() {
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool at_end() {
        skip_ws();
        return pos_ == s_.size();
    }

    bool consume(char expected) {
        skip_ws();
        if (pos_ >= s_.size() || s_[pos_] != expected) return false;
        ++pos_;
        return true;
    }

    bool peek(char& out) {
        skip_ws();
        if (pos_ >= s_.size()) return false;
        out = s_[pos_];
        return true;
    }

    bool parse_string(std::string& out) {
        if (!consume('"')) return false;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20u) return false;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                const char esc = s_[pos_++];
                switch (esc) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > s_.size()) return false;
                        uint32_t cp = 0;
                        for (int k = 0; k < 4; ++k) {
                            const char h = s_[pos_++];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(10 + (h - 'a'));
                            else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(10 + (h - 'A'));
                            else return false;
                        }
                        if (cp < 0x80u) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800u) {
                            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                        } else {
                            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                        }
                        break;
                    }
                    default: return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false; // unterminated string
    }

    bool parse_u64(uint64_t& out) {
        skip_ws();
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) return false;
        if (s_[pos_] == '0' && pos_ + 1 < s_.size() &&
            std::isdigit(static_cast<unsigned char>(s_[pos_ + 1]))) {
            return false; // leading zero forbidden in JSON
        }
        uint64_t val = 0;
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            const uint64_t d = static_cast<uint64_t>(s_[pos_++] - '0');
            if (val > (std::numeric_limits<uint64_t>::max() - d) / 10) return false;
            val = val * 10 + d;
        }
        // Reject fractional / exponent suffix for integer fields.
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
            return false;
        }
        out = val;
        return true;
    }

    bool parse_u32(uint32_t& out) {
        uint64_t v = 0;
        if (!parse_u64(v) || v > std::numeric_limits<uint32_t>::max()) return false;
        out = static_cast<uint32_t>(v);
        return true;
    }

    bool parse_bool(bool& out) {
        skip_ws();
        if (s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = true;
            return true;
        }
        if (s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = false;
            return true;
        }
        return false;
    }

    // Skips any syntactically valid JSON value (with nesting depth cap).
    bool skip_value(int depth = 0) {
        if (depth > 32) return false;
        char c = 0;
        if (!peek(c)) return false;
        if (c == '"') {
            std::string dummy;
            return parse_string(dummy);
        }
        if (c == '{') {
            ++pos_;
            if (consume('}')) return true;
            for (;;) {
                std::string k;
                if (!parse_string(k)) return false;
                if (!consume(':')) return false;
                if (!skip_value(depth + 1)) return false;
                if (consume('}')) return true;
                if (!consume(',')) return false;
            }
        }
        if (c == '[') {
            ++pos_;
            if (consume(']')) return true;
            for (;;) {
                if (!skip_value(depth + 1)) return false;
                if (consume(']')) return true;
                if (!consume(',')) return false;
            }
        }
        if (c == 't') {
            if (s_.compare(pos_, 4, "true") != 0) return false;
            pos_ += 4;
            return true;
        }
        if (c == 'f') {
            if (s_.compare(pos_, 5, "false") != 0) return false;
            pos_ += 5;
            return true;
        }
        if (c == 'n') {
            if (s_.compare(pos_, 4, "null") != 0) return false;
            pos_ += 4;
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            if (s_[pos_] == '-') ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) return false;
            if (s_[pos_] == '0') {
                ++pos_;
            } else {
                while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
            }
            if (pos_ < s_.size() && s_[pos_] == '.') {
                ++pos_;
                if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) return false;
                while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
            }
            if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
                ++pos_;
                if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
                if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) return false;
                while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
            }
            return true;
        }
        return false;
    }

    size_t pos() const noexcept { return pos_; }

private:
    const std::string& s_;
    size_t             pos_ = 0;
};

inline bool parse_patch_entry(StrictJsonReader& r, bool require_sealed,
                              IngestReport::ReleasePatchEntry& out, std::string& err) {
    if (!r.consume('{')) {
        err = "expected '{' in patch entry";
        return false;
    }
    bool have_from = false, have_to = false, have_pid = false;
    bool have_bytes = false, have_blake3 = false, have_sealed = false;
    IngestReport::ReleasePatchEntry e{};

    if (r.consume('}')) {
        err = "empty patch entry";
        return false;
    }
    for (;;) {
        std::string key;
        if (!r.parse_string(key) || !r.consume(':')) {
            err = "malformed key in patch entry";
            return false;
        }
        if (key == "key_id") {
            if (!r.parse_u32(e.key_id)) { err = "invalid 'key_id' in patch entry"; return false; }
        } else if (key == "from") {
            if (!r.parse_u32(e.from)) { err = "invalid 'from' in patch entry"; return false; }
            have_from = true;
        } else if (key == "to") {
            if (!r.parse_u32(e.to)) { err = "invalid 'to' in patch entry"; return false; }
            have_to = true;
        } else if (key == "patch_id") {
            if (!r.parse_u32(e.patch_id)) { err = "invalid 'patch_id' in patch entry"; return false; }
            have_pid = true;
        } else if (key == "bytes") {
            if (!r.parse_u64(e.bytes)) { err = "invalid 'bytes' in patch entry"; return false; }
            have_bytes = true;
        } else if (key == "blake3") {
            std::string hex;
            if (!r.parse_string(hex) || !parse_hex_hash32(hex, e.blake3)) {
                err = "invalid 'blake3' in patch entry";
                return false;
            }
            have_blake3 = true;
        } else if (key == "sealed") {
            if (!r.parse_bool(e.sealed)) { err = "invalid 'sealed' in patch entry"; return false; }
            have_sealed = true;
        } else {
            if (!r.skip_value()) { err = "malformed value in patch entry"; return false; }
        }
        if (r.consume('}')) break;
        if (!r.consume(',')) { err = "expected ',' or '}' in patch entry"; return false; }
    }

    if (!have_from || !have_to || !have_pid || !have_bytes || !have_blake3 ||
        (require_sealed && !have_sealed)) {
        err = "missing required field in patch entry";
        return false;
    }
    if (e.from == 0 || e.from >= e.to || e.patch_id == 0 || e.bytes == 0) {
        err = "invalid field range in patch entry";
        return false;
    }
    out = e;
    return true;
}

inline bool parse_submanifest_entry(StrictJsonReader& r, SubManifestRef& out, std::string& err) {
    if (!r.consume('{')) {
        err = "expected '{' in submanifest entry";
        return false;
    }
    bool have_kid = false, have_sub_ver = false, have_bytes = false, have_blake3 = false;
    SubManifestRef ref{};
    if (r.consume('}')) {
        err = "empty submanifest entry";
        return false;
    }
    for (;;) {
        std::string key;
        if (!r.parse_string(key) || !r.consume(':')) {
            err = "malformed key in submanifest entry";
            return false;
        }
        if (key == "key_id") {
            if (!r.parse_u32(ref.key_id)) { err = "invalid 'key_id' in submanifest entry"; return false; }
            have_kid = true;
        } else if (key == "sub_version") {
            if (!r.parse_u32(ref.sub_version)) { err = "invalid 'sub_version' in submanifest entry"; return false; }
            have_sub_ver = true;
        } else if (key == "bytes") {
            if (!r.parse_u64(ref.sub_bytes) || ref.sub_bytes == 0) {
                err = "invalid 'bytes' in submanifest entry";
                return false;
            }
            have_bytes = true;
        } else if (key == "blake3") {
            std::string hex;
            if (!r.parse_string(hex) || !parse_hex_hash32(hex, ref.sub_blake3)) {
                err = "invalid 'blake3' in submanifest entry";
                return false;
            }
            have_blake3 = true;
        } else {
            if (!r.skip_value()) { err = "malformed value in submanifest entry"; return false; }
        }
        if (r.consume('}')) break;
        if (!r.consume(',')) { err = "expected ',' or '}' in submanifest entry"; return false; }
    }
    if (!have_kid || !have_sub_ver || !have_bytes || !have_blake3) {
        err = "missing required field in submanifest entry";
        return false;
    }
    out = ref;
    return true;
}

} // namespace json_detail

// Strict full parser for release/release_v<version>.json.
// Returns false on any I/O error, JSON syntax error, missing required field (`version`, `manifest`),
// or malformed patch/rollup/retained_versions/upload_files entry.
inline bool read_release_index(const std::string& index_path, ReleaseIndexData& out,
                               std::string* out_err = nullptr) {
    out = ReleaseIndexData{};
    auto fail = [&](const std::string& msg) {
        if (out_err) *out_err = msg;
        return false;
    };

    std::ifstream ifs(fsutf8::path_from_utf8(index_path), std::ios::binary | std::ios::ate);
    if (!ifs) return fail("cannot open release index: " + index_path);
    const std::streamoff sz = ifs.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > 64ull * 1024ull * 1024ull) {
        return fail("empty or oversized release index: " + index_path);
    }
    ifs.seekg(0, std::ios::beg);
    std::string text(static_cast<size_t>(sz), '\0');
    if (!ifs.read(&text[0], static_cast<std::streamsize>(sz))) {
        return fail("cannot read release index: " + index_path);
    }

    json_detail::StrictJsonReader r(text);
    if (!r.consume('{')) return fail("expected '{' at start of " + index_path);

    ReleaseIndexData data{};
    bool have_version = false;
    bool have_manifest = false;
    // A repeated key is hand-edited JSON, not something this writer produces. Taking the last one
    // silently would let a duplicated "patches" array hide objects from collection, so refuse the
    // file instead - retain treats an unreadable index as a reason to delete nothing.
    std::set<std::string> seen_keys;

    if (!r.consume('}')) {
        for (;;) {
            std::string key;
            if (!r.parse_string(key) || !r.consume(':')) {
                return fail("malformed top-level key in " + index_path);
            }
            if (!seen_keys.insert(key).second) {
                return fail("duplicate key \"" + key + "\" in " + index_path);
            }
            if (key == "version") {
                if (!r.parse_u32(data.version) || data.version == 0) {
                    return fail("invalid 'version' in " + index_path);
                }
                have_version = true;
            } else if (key == "base_version") {
                if (!r.parse_u32(data.base_version)) {
                    return fail("invalid 'base_version' in " + index_path);
                }
            } else if (key == "salt_id") {
                if (!r.parse_u32(data.salt_id)) {
                    return fail("invalid 'salt_id' in " + index_path);
                }
            } else if (key == "patch_anchor") {
                if (!r.parse_u32(data.patch_anchor)) {
                    return fail("invalid 'patch_anchor' in " + index_path);
                }
            } else if (key == "manifest") {
                if (!r.consume('{')) return fail("expected '{' for 'manifest' in " + index_path);
                bool have_mbytes = false, have_mhash = false;
                if (!r.consume('}')) {
                    for (;;) {
                        std::string mk;
                        if (!r.parse_string(mk) || !r.consume(':')) {
                            return fail("malformed key in 'manifest' of " + index_path);
                        }
                        if (mk == "bytes") {
                            if (!r.parse_u64(data.manifest_bytes) || data.manifest_bytes == 0) {
                                return fail("invalid 'manifest.bytes' in " + index_path);
                            }
                            have_mbytes = true;
                        } else if (mk == "blake3") {
                            std::string hex;
                            if (!r.parse_string(hex) || !parse_hex_hash32(hex, data.manifest_blake3)) {
                                return fail("invalid 'manifest.blake3' in " + index_path);
                            }
                            have_mhash = true;
                        } else if (mk == "container") {
                            if (!r.parse_bool(data.manifest_container)) {
                                return fail("invalid 'manifest.container' in " + index_path);
                            }
                        } else {
                            if (!r.skip_value()) {
                                return fail("malformed value in 'manifest' of " + index_path);
                            }
                        }
                        if (r.consume('}')) break;
                        if (!r.consume(',')) {
                            return fail("expected ',' or '}' in 'manifest' of " + index_path);
                        }
                    }
                }
                if (!have_mbytes || !have_mhash) {
                    return fail("missing bytes/blake3 in 'manifest' of " + index_path);
                }
                have_manifest = true;
            } else if (key == "submanifests") {
                if (!r.consume('[')) return fail("expected '[' for 'submanifests' in " + index_path);
                if (!r.consume(']')) {
                    for (;;) {
                        SubManifestRef ref{};
                        std::string serr;
                        if (!json_detail::parse_submanifest_entry(r, ref, serr)) {
                            return fail(serr + " in " + index_path);
                        }
                        if (!data.submanifests.empty() &&
                            ref.key_id <= data.submanifests.back().key_id) {
                            return fail("non-ascending or duplicate key_id in 'submanifests' of " +
                                        index_path);
                        }
                        data.submanifests.push_back(ref);
                        if (r.consume(']')) break;
                        if (!r.consume(',')) {
                            return fail("expected ',' or ']' in 'submanifests' of " + index_path);
                        }
                    }
                }
            } else if (key == "patches") {
                if (!r.consume('[')) return fail("expected '[' for 'patches' in " + index_path);
                if (!r.consume(']')) {
                    for (;;) {
                        IngestReport::ReleasePatchEntry e{};
                        std::string perr;
                        if (!json_detail::parse_patch_entry(r, false, e, perr)) {
                            return fail(perr + " in " + index_path);
                        }
                        data.patches.push_back(e);
                        if (r.consume(']')) break;
                        if (!r.consume(',')) {
                            return fail("expected ',' or ']' in 'patches' of " + index_path);
                        }
                    }
                }
            } else if (key == "rollup_patches") {
                if (!r.consume('[')) return fail("expected '[' for 'rollup_patches' in " + index_path);
                if (!r.consume(']')) {
                    for (;;) {
                        IngestReport::ReleasePatchEntry e{};
                        std::string perr;
                        if (!json_detail::parse_patch_entry(r, true, e, perr)) {
                            return fail(perr + " in " + index_path);
                        }
                        data.rollup_patches.push_back(e);
                        if (r.consume(']')) break;
                        if (!r.consume(',')) {
                            return fail("expected ',' or ']' in 'rollup_patches' of " + index_path);
                        }
                    }
                }
            } else if (key == "retained_versions") {
                if (!r.consume('[')) {
                    return fail("expected '[' for 'retained_versions' in " + index_path);
                }
                if (!r.consume(']')) {
                    for (;;) {
                        uint32_t v = 0;
                        if (!r.parse_u32(v)) {
                            return fail("invalid entry in 'retained_versions' of " + index_path);
                        }
                        data.retained_versions.push_back(v);
                        if (r.consume(']')) break;
                        if (!r.consume(',')) {
                            return fail("expected ',' or ']' in 'retained_versions' of " + index_path);
                        }
                    }
                }
            } else if (key == "upload_files") {
                if (!r.consume('[')) {
                    return fail("expected '[' for 'upload_files' in " + index_path);
                }
                if (!r.consume(']')) {
                    for (;;) {
                        std::string u;
                        if (!r.parse_string(u) || u.empty()) {
                            return fail("invalid entry in 'upload_files' of " + index_path);
                        }
                        data.upload_files.push_back(std::move(u));
                        if (r.consume(']')) break;
                        if (!r.consume(',')) {
                            return fail("expected ',' or ']' in 'upload_files' of " + index_path);
                        }
                    }
                }
            } else {
                if (!r.skip_value()) {
                    return fail("malformed value for '" + key + "' in " + index_path);
                }
            }

            if (r.consume('}')) break;
            if (!r.consume(',')) {
                return fail("expected ',' or '}' in " + index_path);
            }
        }
    }

    if (!r.at_end()) return fail("trailing garbage in " + index_path);
    if (!have_version) return fail("missing 'version' in " + index_path);
    if (!have_manifest) return fail("missing 'manifest' in " + index_path);

    out = std::move(data);
    return true;
}

// Finds and reads release_v<version>.json in meta_dir (first, if non-empty) then cdn_dir.
// Returns true on success; sets `out_not_found = true` when no release file exists (distinguishing
// a pruned/absent version from a corrupt JSON file).
inline bool load_release_index_for_version(const std::string& cdn_dir,
                                           const std::string& meta_dir,
                                           const PathLayout& layout,
                                           uint32_t version,
                                           ReleaseIndexData& out,
                                           std::string& out_error,
                                           bool* out_not_found = nullptr) {
    if (out_not_found) *out_not_found = false;
    out_error.clear();
    const std::string rel = release_rel_path(layout, version);
    std::vector<std::string> tried;
    for (const std::string& dir : {meta_dir, cdn_dir}) {
        if (dir.empty()) continue;
        const std::string cand = join_layout_path(dir, rel);
        if (std::find(tried.begin(), tried.end(), cand) != tried.end()) continue;
        tried.push_back(cand);
        std::error_code ec;
        if (fs::is_regular_file(fsutf8::path_from_utf8(cand), ec) && !ec) {
            if (!read_release_index(cand, out, &out_error)) return false;
            if (out.version != version) {
                out_error = "release index " + cand + " declares version " +
                            std::to_string(out.version) + ", expected " + std::to_string(version);
                return false;
            }
            return true;
        }
    }
    if (out_not_found) *out_not_found = true;
    out_error = "No release record for version " + std::to_string(version) + " (" + rel + ")";
    if (tried.empty()) {
        out_error += ": neither --cdn nor --meta-dir is set";
    } else {
        out_error += " in " + tried.front();
        for (size_t i = 1; i < tried.size(); ++i) out_error += ", " + tried[i];
        out_error += "; this version may have been pruned by retain";
    }
    return false;
}

// Resolves version -> release json -> manifest/<32hex>.bin path under cdn_dir.
inline bool resolve_manifest_path_for_version(const std::string& cdn_dir,
                                              const std::string& meta_dir,
                                              const PathLayout& layout,
                                              uint32_t version,
                                              std::string& out_manifest_path,
                                              std::string& out_error,
                                              ReleaseIndexData* out_data = nullptr,
                                              bool* out_release_missing = nullptr) {
    out_manifest_path.clear();
    ReleaseIndexData idx{};
    if (!load_release_index_for_version(cdn_dir, meta_dir, layout, version, idx, out_error,
                                        out_release_missing)) {
        return false;
    }
    const std::string rel = manifest_rel_path(layout, hash32_to_pack_hash16(idx.manifest_blake3));
    const std::string base_dir = cdn_dir.empty() ? meta_dir : cdn_dir;
    out_manifest_path = join_layout_path(base_dir, rel);
    if (out_data) *out_data = std::move(idx);
    return true;
}

} // namespace detail
} // namespace casvfs
