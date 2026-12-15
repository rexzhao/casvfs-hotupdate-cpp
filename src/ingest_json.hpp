#pragma once
// The release index the packer publishes, and the reader for it.
//
// Split out of ingest.cpp: this is the one place the packer speaks JSON. Every CDN object
// (pack, manifest, patch) is content-addressed by <32hex>.bin, so release/release_v<version>.json
// is the sole versioned entry point and the sole GC root for retain.
//
// Internal to the library (src/, not include/), and offline-only: it is compiled into
// casvfs_static, the CLI and the tests, never into the client runtime. A game client reads release
// indexes with whatever JSON parser its own platform ships.
//
// Parsing used to be a hand-written recursive-descent reader. cJSON is permissive where that reader
// was strict, so the strictness is re-imposed below and each rule has a test: no trailing garbage,
// no embedded NUL, no duplicate keys, and integers must be actual non-negative whole numbers.

#include "casvfs/ingest.hpp"
#include "fs_utf8.hpp"
#include "pack_name.hpp"

#include <cJSON.h>

#include <cmath>
#include <cctype>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <limits>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <unordered_set>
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
       << "    \"blake3\": \"" << to_hex(report.manifest_hash) << "\"\n"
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
    uint32_t                                     patch_anchor   = 0;
    std::vector<IngestReport::ReleasePatchEntry> patches;
    std::vector<IngestReport::ReleasePatchEntry> rollup_patches;
    std::vector<uint32_t>                        retained_versions;
    std::vector<std::string>                     upload_files;
};

// Strict accessors over cJSON.
//
// cJSON is a permissive parser: it keeps the last of a repeated key, stores every number as a
// double, and stops at the first byte it cannot use. Each of those is a behaviour change from the
// reader this replaced, and each undo is a test.
namespace json_detail {

// RAII: every early return below leaves a cJSON tree behind, and an index parse happens on every
// retain and every pack, so a leak here would accumulate.
using JsonTree = std::unique_ptr<cJSON, decltype(&cJSON_Delete)>;

inline JsonTree own(cJSON* tree) { return JsonTree(tree, &cJSON_Delete); }

// cJSON keeps duplicates silently, so a repeated "patches" key would hide objects from the
// reachability walk that decides what retain may delete.
inline bool find_duplicate_key(const cJSON* object, std::string& out_key) {
    std::unordered_set<std::string> seen;
    for (const cJSON* item = object->child; item != nullptr; item = item->next) {
        if (item->string == nullptr) return false;
        if (!seen.insert(item->string).second) {
            out_key = item->string;
            return true;
        }
    }
    return false;
}

// A whole number in [0, limit]. cJSON stores 1.5, -1 and 1e30 as doubles just as happily as 100,
// and truncating them into a version or a byte count would be silent corruption.
//
// The 2^53 ceiling is not arbitrary. A double holds integers exactly only up to 2^53; above that a
// JSON number is rounded to a neighbour and cannot be told apart from it. Worse, casting a rounded
// value at or above 2^64 is undefined behaviour - and `static_cast<double>(UINT64_MAX)` itself
// rounds *up* to 2^64, so a limit of UINT64_MAX would let exactly that value through. Every field
// this reads (byte counts, versions, patch ids) is many orders of magnitude below 2^53, so refusing
// anything larger costs nothing and closes the hole.
inline constexpr double kMaxExactJsonInteger = 9007199254740992.0;  // 2^53

inline bool as_u64(const cJSON* item, uint64_t limit, uint64_t& out,
                   const std::string& where, std::string& err) {
    if (item == nullptr) {
        err = "missing " + where;
        return false;
    }
    if (!cJSON_IsNumber(item)) {
        err = where + " must be a number";
        return false;
    }
    const double v = item->valuedouble;
    if (!std::isfinite(v) || v < 0.0 || std::floor(v) != v) {
        err = where + " must be a non-negative whole number";
        return false;
    }
    if (v >= kMaxExactJsonInteger) {
        err = where + " is too large to be represented exactly";
        return false;
    }
    if (v > static_cast<double>(limit)) {
        err = where + " is out of range";
        return false;
    }
    out = static_cast<uint64_t>(v);
    return true;
}

inline bool as_u32(const cJSON* item, uint32_t& out, const std::string& where, std::string& err) {
    uint64_t v = 0;
    if (!as_u64(item, std::numeric_limits<uint32_t>::max(), v, where, err)) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

// A non-empty string, referenced rather than copied; the tree outlives every use below.
inline bool as_string(const cJSON* item, const char*& out, const std::string& where,
                      std::string& err) {
    if (item == nullptr) {
        err = "missing " + where;
        return false;
    }
    if (!cJSON_IsString(item) || item->valuestring == nullptr || item->valuestring[0] == '\0') {
        err = where + " must be a non-empty string";
        return false;
    }
    out = item->valuestring;
    return true;
}

inline bool as_bool(const cJSON* item, bool& out, const std::string& where, std::string& err) {
    if (item == nullptr) {
        err = "missing " + where;
        return false;
    }
    if (cJSON_IsBool(item)) {
        out = cJSON_IsTrue(item) != 0;
        return true;
    }
    // The writer emits true/false; a hand-edited 0/1 is refused rather than guessed at.
    err = where + " must be true or false";
    return false;
}

// One entry of "patches" or "rollup_patches".
inline bool read_patch_entry(const cJSON* item, bool require_sealed,
                             IngestReport::ReleasePatchEntry& out, std::string& err) {
    if (!cJSON_IsObject(item)) {
        err = "patch entry must be an object";
        return false;
    }
    std::string dup;
    if (find_duplicate_key(item, dup)) {
        err = "duplicate key \"" + dup + "\" in a patch entry";
        return false;
    }

    const std::string where = "patch entry";
    if (!as_u32(cJSON_GetObjectItemCaseSensitive(item, "from"), out.from,
                where + " 'from'", err)) {
        return false;
    }
    if (!as_u32(cJSON_GetObjectItemCaseSensitive(item, "to"), out.to, where + " 'to'", err)) {
        return false;
    }
    if (!as_u32(cJSON_GetObjectItemCaseSensitive(item, "patch_id"), out.patch_id,
                where + " 'patch_id'", err)) {
        return false;
    }
    if (!as_u64(cJSON_GetObjectItemCaseSensitive(item, "bytes"),
                std::numeric_limits<uint64_t>::max(), out.bytes, where + " 'bytes'", err)) {
        return false;
    }
    const char* hex = nullptr;
    if (!as_string(cJSON_GetObjectItemCaseSensitive(item, "blake3"), hex,
                   where + " 'blake3'", err)) {
        return false;
    }
    if (!parse_hex_hash32(hex, out.blake3)) {
        err = where + " 'blake3' is not 64 hex characters";
        return false;
    }

    // "sealed" only exists on roll-up entries; its absence on a single step is not an error.
    const cJSON* sealed = cJSON_GetObjectItemCaseSensitive(item, "sealed");
    if (sealed != nullptr) {
        if (!as_bool(sealed, out.sealed, where + " 'sealed'", err)) return false;
    } else if (require_sealed) {
        err = where + " is missing 'sealed'";
        return false;
    }
    return true;
}

} // namespace json_detail

// Strict full reader for release/release_v<version>.json.
// Returns false on any I/O error, JSON syntax error, missing required field (`version`, `manifest`),
// malformed entry, or a document this writer could not have produced (trailing bytes, duplicate
// keys, a non-integer where an integer belongs).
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

    // cJSON works on NUL-terminated input; an embedded NUL would truncate the document silently and
    // leave the remainder looking like trailing garbage.
    if (text.find('\0') != std::string::npos) {
        return fail("release index contains an embedded NUL: " + index_path);
    }

    const char* parse_end = nullptr;
    // Length-bounded parse (require_null_terminated = 0): the buffer is not NUL-terminated, and
    // asking cJSON to require one would read past it.
    auto tree = json_detail::own(
        cJSON_ParseWithLengthOpts(text.data(), text.size(), &parse_end, 0));
    if (tree == nullptr) {
        return fail("malformed JSON in " + index_path);
    }
    // Anything other than whitespace after the root object means the file is not what this writer
    // produced - a second document appended, or a truncation that happened to parse.
    for (const char* p = parse_end; p != nullptr && p < text.data() + text.size(); ++p) {
        if (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
            return fail("trailing garbage in " + index_path);
        }
    }
    if (tree.get() == nullptr || !cJSON_IsObject(tree.get())) {
        return fail("release index is not a JSON object: " + index_path);
    }

    std::string dup;
    if (json_detail::find_duplicate_key(tree.get(), dup)) {
        return fail("duplicate key \"" + dup + "\" in " + index_path);
    }
    std::string perr;  // why a single field was rejected

    ReleaseIndexData data{};
    bool have_version = false;
    bool have_manifest = false;

    for (const cJSON* item = tree->child; item != nullptr; item = item->next) {
        const std::string key = item->string != nullptr ? item->string : "";

        if (key == "version") {
            if (!json_detail::as_u32(item, data.version, "'version'", perr) ||
                data.version == 0) {
                return fail("invalid 'version' in " + index_path +
                            (perr.empty() ? std::string(": must be non-zero") : ": " + perr));
            }
            have_version = true;
        } else if (key == "base_version") {
            if (!json_detail::as_u32(item, data.base_version, "'base_version'", perr)) {
                return fail("invalid 'base_version' in " + index_path + ": " + perr);
            }
        } else if (key == "salt_id") {
            if (!json_detail::as_u32(item, data.salt_id, "'salt_id'", perr)) {
                return fail("invalid 'salt_id' in " + index_path + ": " + perr);
            }
        } else if (key == "patch_anchor") {
            if (!json_detail::as_u32(item, data.patch_anchor, "'patch_anchor'", perr)) {
                return fail("invalid 'patch_anchor' in " + index_path + ": " + perr);
            }
        } else if (key == "manifest") {
            if (!cJSON_IsObject(item)) {
                return fail("'manifest' must be an object in " + index_path);
            }
            if (json_detail::find_duplicate_key(item, dup)) {
                return fail("duplicate key \"" + dup + "\" in 'manifest' of " + index_path);
            }
            const cJSON* mbytes = cJSON_GetObjectItemCaseSensitive(item, "bytes");
            const cJSON* mhash = cJSON_GetObjectItemCaseSensitive(item, "blake3");
            if (!json_detail::as_u64(mbytes, std::numeric_limits<uint64_t>::max(),
                                     data.manifest_bytes, "'manifest.bytes'", perr) ||
                data.manifest_bytes == 0) {
                return fail("invalid 'manifest.bytes' in " + index_path +
                            (perr.empty() ? std::string(": must be non-zero") : ": " + perr));
            }
            const char* hex = nullptr;
            if (!json_detail::as_string(mhash, hex, "'manifest.blake3'", perr) ||
                !parse_hex_hash32(hex, data.manifest_blake3)) {
                return fail("invalid 'manifest.blake3' in " + index_path);
            }
            have_manifest = true;
        } else if (key == "patches" || key == "rollup_patches") {
            const bool rollup = (key == "rollup_patches");
            if (!cJSON_IsArray(item)) {
                return fail("'" + key + "' must be an array in " + index_path);
            }
            auto& target = rollup ? data.rollup_patches : data.patches;
            for (const cJSON* pe = item->child; pe != nullptr; pe = pe->next) {
                IngestReport::ReleasePatchEntry e{};
                if (!json_detail::read_patch_entry(pe, rollup, e, perr)) {
                    return fail(perr + " in '" + key + "' of " + index_path);
                }
                target.push_back(e);
            }
        } else if (key == "retained_versions") {
            if (!cJSON_IsArray(item)) {
                return fail("'retained_versions' must be an array in " + index_path);
            }
            for (const cJSON* ve = item->child; ve != nullptr; ve = ve->next) {
                uint32_t v = 0;
                if (!json_detail::as_u32(ve, v, "retained_versions entry", perr)) {
                    return fail("invalid entry in 'retained_versions' of " + index_path + ": " +
                                perr);
                }
                data.retained_versions.push_back(v);
            }
        } else if (key == "upload_files") {
            if (!cJSON_IsArray(item)) {
                return fail("'upload_files' must be an array in " + index_path);
            }
            for (const cJSON* ue = item->child; ue != nullptr; ue = ue->next) {
                const char* u = nullptr;
                if (!json_detail::as_string(ue, u, "upload_files entry", perr)) {
                    return fail("invalid entry in 'upload_files' of " + index_path);
                }
                data.upload_files.emplace_back(u);
            }
        }
        // Unknown keys are ignored: a release index written by a newer packer must still be
        // readable by an older tool, and every field above has a defined absence.
    }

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
