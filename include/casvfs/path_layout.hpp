#pragma once
// Configurable CDN & metadata output path templates (offline packer / CLI tooling only).
//
// Clients never read this layout from the wire: it is a project-level convention shared via
// common.conf across pack, make-patch, retain, verify, sync and plan.
//
// Built-in defaults keep the original flat layout for full backward compatibility:
//
//   pack      pack_v<version>_<kind>_<vol>.bin
//   manifest  manifest_v<version>.bin
//   release   release_v<version>.json
//   build     build_v<version>.conf
//   patch     manifest_patch_v<from>_to_v<to>_p<patch>.bin
//
// MD5 digest sidecars are derived directly from the manifest template:
//   <meta_dir>/<manifest_rel_path>.md5.zst  (legacy read fallback: .md5)
//
// Placeholders:
//   <version>  release version      (default min width 4, e.g. 0100, 261029)
//   <vol>      pack volume index    (default min width 3, e.g. 000)
//   <kind>     "base" or "delta"    (optional in pack template; no width specifier)
//   <from>     patch base version   (default min width 4)
//   <to>       patch target version (default min width 4)
//   <patch>    patch counter id     (default min width 4)
//
// Optional width override: <name:N> (N in 0..16). N=0 or N=1 disables zero-padding; N>=2
// zero-pads to at least N digits without truncating wider values.
//
// Both directions are strict: every parser re-renders from the extracted values and demands an
// exact match, so non-canonical spellings (e.g. "001" vs "0001") cannot slip through.

#include "casvfs/types.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <initializer_list>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace casvfs {

constexpr int kPackVersionDigits = 4;
constexpr int kPackVolumeDigits  = 3;
constexpr int kMaxPadWidth       = 16;

inline const char* pack_kind_tag(uint8_t pack_kind) {
    return pack_kind == kPackKindBase ? "base" : "delta";
}

// Relative path templates under --out (pack/manifest/patch) and --meta-dir (release/build/md5).
struct PathLayout {
    std::string pack     = "pack_v<version>_<kind>_<vol>.bin";
    std::string manifest = "manifest_v<version>.bin";
    std::string release  = "release_v<version>.json";
    std::string build    = "build_v<version>.conf";
    std::string patch    = "manifest_patch_v<from>_to_v<to>_p<patch>.bin";
};

namespace detail {

struct PathToken {
    bool        is_placeholder = false;
    std::string text;       // normalized literal ('\' -> '/'), or placeholder name
    int         width = -1; // -1 = default for placeholder, >= 0 = explicit min width
};

inline int default_placeholder_width(const std::string& name) {
    if (name == "vol") return kPackVolumeDigits;
    return kPackVersionDigits;
}

inline bool is_numeric_placeholder(const std::string& name) {
    return name == "version" || name == "vol" ||
           name == "from" || name == "to" || name == "patch";
}

inline std::string normalize_template_slashes(const std::string& tmpl) {
    std::string norm = tmpl;
    for (char& c : norm) {
        if (c == '\\') c = '/';
    }
    return norm;
}

inline bool tokenize_path_template(const std::string& raw_tmpl, std::vector<PathToken>& out,
                                   std::string& err) {
    out.clear();
    if (raw_tmpl.empty()) {
        err = "path template must not be empty";
        return false;
    }
    const std::string tmpl = normalize_template_slashes(raw_tmpl);

    // Reject control characters.
    for (unsigned char c : tmpl) {
        if (c < 0x20u) {
            err = "path template contains control characters: " + raw_tmpl;
            return false;
        }
    }

    // Reject absolute paths and Windows drive prefixes.
    if (tmpl.front() == '/' ||
        (tmpl.size() >= 2 && std::isalpha(static_cast<unsigned char>(tmpl[0])) && tmpl[1] == ':')) {
        err = "path template must be a relative path: " + raw_tmpl;
        return false;
    }
    if (tmpl.back() == '/') {
        err = "path template must name a file, not a directory: " + raw_tmpl;
        return false;
    }

    // Reject empty segments ("//") and "." / ".." path traversal segments.
    {
        size_t seg_start = 0;
        while (seg_start <= tmpl.size()) {
            const size_t slash = tmpl.find('/', seg_start);
            const size_t seg_end = (slash == std::string::npos) ? tmpl.size() : slash;
            const std::string seg = tmpl.substr(seg_start, seg_end - seg_start);
            if (seg.empty()) {
                err = "path template contains an empty path segment: " + raw_tmpl;
                return false;
            }
            if (seg == "." || seg == "..") {
                err = "path template must not contain '.' or '..' segments: " + raw_tmpl;
                return false;
            }
            if (slash == std::string::npos) break;
            seg_start = slash + 1;
        }
    }

    size_t pos = 0;
    while (pos < tmpl.size()) {
        const size_t open = tmpl.find('<', pos);
        const size_t stray_close = tmpl.find('>', pos);
        if (stray_close != std::string::npos && (open == std::string::npos || stray_close < open)) {
            err = "unexpected '>' in path template: " + raw_tmpl;
            return false;
        }
        if (open == std::string::npos) {
            out.push_back(PathToken{false, tmpl.substr(pos), -1});
            return true;
        }
        if (open > pos) out.push_back(PathToken{false, tmpl.substr(pos, open - pos), -1});
        const size_t close = tmpl.find('>', open + 1);
        if (close == std::string::npos) {
            err = "unterminated placeholder in path template: " + raw_tmpl;
            return false;
        }
        const std::string raw_spec = tmpl.substr(open + 1, close - open - 1);
        if (raw_spec.empty()) {
            err = "empty placeholder in path template: " + raw_tmpl;
            return false;
        }
        if (raw_spec.find('<') != std::string::npos || raw_spec.find('/') != std::string::npos) {
            err = "malformed placeholder <" + raw_spec + "> in path template: " + raw_tmpl;
            return false;
        }

        std::string name = raw_spec;
        int width = -1;
        const size_t colon = raw_spec.find(':');
        if (colon != std::string::npos) {
            name = raw_spec.substr(0, colon);
            const std::string wspec = raw_spec.substr(colon + 1);
            if (name.empty() || wspec.empty()) {
                err = "malformed placeholder width <" + raw_spec + "> in path template: " + raw_tmpl;
                return false;
            }
            int parsed_w = 0;
            for (char c : wspec) {
                if (c < '0' || c > '9') {
                    err = "non-numeric placeholder width <" + raw_spec + "> in path template: " + raw_tmpl;
                    return false;
                }
                parsed_w = parsed_w * 10 + (c - '0');
                if (parsed_w > kMaxPadWidth) {
                    err = "placeholder width exceeds " + std::to_string(kMaxPadWidth) +
                          " in <" + raw_spec + ">: " + raw_tmpl;
                    return false;
                }
            }
            width = parsed_w;
        }

        out.push_back(PathToken{true, std::move(name), width});
        pos = close + 1;
    }
    return true;
}

inline std::string pad_number(uint32_t value, int width) {
    if (width <= 1) return std::to_string(value);
    std::ostringstream oss;
    oss << std::setw(width) << std::setfill('0') << value;
    return oss.str();
}

inline bool read_digits(const std::string& s, size_t begin, size_t end, uint64_t& out) {
    if (end <= begin) return false;
    uint64_t v = 0;
    for (size_t i = begin; i < end; ++i) {
        const char c = s[i];
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<uint64_t>(c - '0');
        if (v > 0xFFFFFFFFull) return false;
    }
    out = v;
    return true;
}

inline std::string render_path_template(
    const std::string& tmpl,
    const std::vector<std::pair<std::string, uint32_t>>& num_vars,
    const std::vector<std::pair<std::string, std::string>>& str_vars = {}) {
    std::vector<PathToken> tokens;
    std::string ignored;
    if (!tokenize_path_template(tmpl, tokens, ignored)) return {};
    std::string out;
    for (const auto& t : tokens) {
        if (!t.is_placeholder) {
            out += t.text;
            continue;
        }
        bool matched = false;
        for (const auto& kv : str_vars) {
            if (kv.first == t.text) {
                out += kv.second;
                matched = true;
                break;
            }
        }
        if (matched) continue;
        for (const auto& kv : num_vars) {
            if (kv.first == t.text) {
                const int w = t.width >= 0 ? t.width : default_placeholder_width(t.text);
                out += pad_number(kv.second, w);
                break;
            }
        }
    }
    return out;
}

inline bool match_tokens_from(const std::vector<PathToken>& tokens, size_t tok_idx,
                              const std::string& path, size_t pos,
                              std::vector<std::pair<std::string, std::string>>& out) {
    if (tok_idx == tokens.size()) return pos == path.size();
    const auto& t = tokens[tok_idx];
    if (!t.is_placeholder) {
        if (pos + t.text.size() > path.size()) return false;
        if (path.compare(pos, t.text.size(), t.text) != 0) return false;
        return match_tokens_from(tokens, tok_idx + 1, path, pos + t.text.size(), out);
    }

    if (t.text == "kind") {
        for (const char* tag : {"base", "delta"}) {
            const size_t len = (tag[0] == 'b') ? 4u : 5u;
            if (pos + len <= path.size() && path.compare(pos, len, tag) == 0) {
                const size_t saved = out.size();
                out.emplace_back(t.text, std::string(tag, len));
                if (match_tokens_from(tokens, tok_idx + 1, path, pos + len, out)) return true;
                out.resize(saved);
            }
        }
        return false;
    }

    // Numeric placeholder: consumes one or more ASCII digits (never '/').
    // Fast path: when the next token is absent or starts with a non-digit (the 99.9% case),
    // consume all contiguous digits in one step with no backtracking.
    size_t max_end = pos;
    while (max_end < path.size() && path[max_end] >= '0' && path[max_end] <= '9') ++max_end;
    if (max_end == pos) return false;

    const bool next_starts_with_digit =
        (tok_idx + 1 < tokens.size()) &&
        !tokens[tok_idx + 1].is_placeholder &&
        !tokens[tok_idx + 1].text.empty() &&
        tokens[tok_idx + 1].text[0] >= '0' && tokens[tok_idx + 1].text[0] <= '9';

    if (!next_starts_with_digit) {
        const size_t saved = out.size();
        out.emplace_back(t.text, path.substr(pos, max_end - pos));
        if (match_tokens_from(tokens, tok_idx + 1, path, max_end, out)) return true;
        out.resize(saved);
        return false;
    }

    // Rare fallback when a literal right after a numeric placeholder starts with a digit
    // (e.g. "<version>0<vol>"): try longest-to-shortest digit splits.
    for (size_t end = max_end; end > pos; --end) {
        const size_t saved = out.size();
        out.emplace_back(t.text, path.substr(pos, end - pos));
        if (match_tokens_from(tokens, tok_idx + 1, path, end, out)) return true;
        out.resize(saved);
    }
    return false;
}

inline bool match_path_template(const std::string& tmpl, const std::string& raw_path,
                                std::vector<std::pair<std::string, std::string>>& out) {
    std::vector<PathToken> tokens;
    std::string ignored;
    if (!tokenize_path_template(tmpl, tokens, ignored)) return false;
    const std::string path = normalize_template_slashes(raw_path);
    out.clear();
    return match_tokens_from(tokens, 0, path, 0, out);
}

} // namespace detail

// Validates a single template:
// - relative, safe path with no traversal/empty segments
// - every required placeholder appears at least once
// - only required or optional placeholders are allowed
// - width specifiers (:N) only on numeric placeholders
// - no two placeholders immediately adjacent (must be separated by a literal)
inline bool validate_path_template(const std::string& tmpl,
                                   std::initializer_list<const char*> required,
                                   std::initializer_list<const char*> optional,
                                   std::string& err) {
    std::vector<detail::PathToken> tokens;
    if (!detail::tokenize_path_template(tmpl, tokens, err)) return false;

    auto contains = [](std::initializer_list<const char*> list, const std::string& target) {
        for (const char* s : list) {
            if (target == s) return true;
        }
        return false;
    };

    for (size_t i = 0; i < tokens.size(); ++i) {
        const auto& t = tokens[i];
        if (!t.is_placeholder) continue;
        if (i + 1 < tokens.size() && tokens[i + 1].is_placeholder) {
            err = "adjacent placeholders <" + t.text + "><" + tokens[i + 1].text +
                  "> must be separated by literal text: " + tmpl;
            return false;
        }
        if (!contains(required, t.text) && !contains(optional, t.text)) {
            err = "unknown placeholder <" + t.text + "> in path template: " + tmpl;
            return false;
        }
        if (t.width >= 0 && !detail::is_numeric_placeholder(t.text)) {
            err = "placeholder <" + t.text + "> does not accept a width specifier: " + tmpl;
            return false;
        }
    }

    for (const char* name : required) {
        size_t count = 0;
        for (const auto& t : tokens) {
            if (t.is_placeholder && t.text == name) ++count;
        }
        if (count == 0) {
            err = std::string("path template must contain <") + name + ">: " + tmpl;
            return false;
        }
    }
    return true;
}

inline bool pack_layout_has_kind(const PathLayout& layout) {
    std::vector<detail::PathToken> tokens;
    std::string ignored;
    if (!detail::tokenize_path_template(layout.pack, tokens, ignored)) return false;
    for (const auto& t : tokens) {
        if (t.is_placeholder && t.text == "kind") return true;
    }
    return false;
}

inline std::string pack_rel_path(const PathLayout& layout, uint8_t pack_kind, uint32_t version,
                                 uint16_t vol_id) {
    return detail::render_path_template(
        layout.pack,
        {{"version", version}, {"vol", static_cast<uint32_t>(vol_id)}},
        {{"kind", pack_kind_tag(pack_kind)}});
}

inline std::string manifest_rel_path(const PathLayout& layout, uint32_t version) {
    return detail::render_path_template(layout.manifest, {{"version", version}});
}

inline std::string release_rel_path(const PathLayout& layout, uint32_t version) {
    return detail::render_path_template(layout.release, {{"version", version}});
}

inline std::string build_record_rel_path(const PathLayout& layout, uint32_t version) {
    return detail::render_path_template(layout.build, {{"version", version}});
}

inline std::string patch_rel_path(const PathLayout& layout, uint32_t from_version,
                                  uint32_t to_version, uint32_t patch_id) {
    return detail::render_path_template(
        layout.patch,
        {{"from", from_version}, {"to", to_version}, {"patch", patch_id}});
}

inline std::string md5_sidecar_rel_path(const PathLayout& layout, uint32_t version) {
    return manifest_rel_path(layout, version) + ".md5.zst";
}

inline std::string legacy_md5_sidecar_rel_path(const PathLayout& layout, uint32_t version) {
    return manifest_rel_path(layout, version) + ".md5";
}

inline bool validate_layout(const PathLayout& layout, std::string& err) {
    if (!validate_path_template(layout.pack, {"version", "vol"}, {"kind"}, err)) {
        err = "invalid pack-path: " + err;
        return false;
    }
    if (!validate_path_template(layout.manifest, {"version"}, {}, err)) {
        err = "invalid manifest-path: " + err;
        return false;
    }
    if (!validate_path_template(layout.release, {"version"}, {}, err)) {
        err = "invalid release-path: " + err;
        return false;
    }
    if (!validate_path_template(layout.build, {"version"}, {}, err)) {
        err = "invalid build-path: " + err;
        return false;
    }
    if (!validate_path_template(layout.patch, {"from", "to", "patch"}, {}, err)) {
        err = "invalid patch-path: " + err;
        return false;
    }

    // Catch accidental copy-paste collisions between distinct artifact types.
    // (pack base vs pack delta colliding is intentional when <kind> is omitted.)
    const std::vector<std::pair<const char*, std::string>> samples = {
        {"pack-path",     pack_rel_path(layout, kPackKindBase, 100, 0)},
        {"manifest-path", manifest_rel_path(layout, 100)},
        {"release-path",  release_rel_path(layout, 100)},
        {"build-path",    build_record_rel_path(layout, 100)},
        {"patch-path",    patch_rel_path(layout, 100, 101, 1)},
    };
    for (size_t i = 0; i < samples.size(); ++i) {
        for (size_t j = i + 1; j < samples.size(); ++j) {
            if (samples[i].second == samples[j].second) {
                err = std::string(samples[i].first) + " and " + samples[j].first +
                      " resolve to the same path: " + samples[i].second;
                return false;
            }
        }
    }
    return true;
}

// Default-layout overloads.
inline std::string pack_rel_path(uint8_t pack_kind, uint32_t version, uint16_t vol_id) {
    static const PathLayout layout{};
    return pack_rel_path(layout, pack_kind, version, vol_id);
}
inline std::string manifest_rel_path(uint32_t version) {
    static const PathLayout layout{};
    return manifest_rel_path(layout, version);
}
inline std::string release_rel_path(uint32_t version) {
    static const PathLayout layout{};
    return release_rel_path(layout, version);
}
inline std::string build_record_rel_path(uint32_t version) {
    static const PathLayout layout{};
    return build_record_rel_path(layout, version);
}
inline std::string patch_rel_path(uint32_t from_version, uint32_t to_version, uint32_t patch_id) {
    static const PathLayout layout{};
    return patch_rel_path(layout, from_version, to_version, patch_id);
}

// ---------------------------------------------------------------------------------------------
// Strict reverse parsing.
//
// When a placeholder appears more than once (e.g. "v<version>/manifest_v<version>.bin"), every
// occurrence must parse to the same value, and re-rendering the template from the parsed values
// must reproduce the input path byte-for-byte.

inline bool parse_pack_rel_path(const PathLayout& layout, const std::string& raw_path,
                                uint8_t& out_kind, uint32_t& out_version, uint16_t& out_vol_id,
                                bool* out_has_kind = nullptr) {
    const std::string path = detail::normalize_template_slashes(raw_path);
    std::vector<std::pair<std::string, std::string>> fields;
    if (!detail::match_path_template(layout.pack, path, fields)) return false;

    uint64_t version = 0, vol = 0;
    uint8_t  kind = kPackKindDelta;
    bool have_version = false, have_vol = false, have_kind = false;
    for (const auto& kv : fields) {
        if (kv.first == "version") {
            uint64_t parsed = 0;
            if (!detail::read_digits(kv.second, 0, kv.second.size(), parsed)) return false;
            if (have_version && parsed != version) return false;
            version = parsed;
            have_version = true;
        } else if (kv.first == "vol") {
            uint64_t parsed = 0;
            if (!detail::read_digits(kv.second, 0, kv.second.size(), parsed)) return false;
            if (parsed > std::numeric_limits<uint16_t>::max()) return false;
            if (have_vol && parsed != vol) return false;
            vol = parsed;
            have_vol = true;
        } else if (kv.first == "kind") {
            uint8_t parsed = kPackKindDelta;
            if (kv.second == "base") parsed = kPackKindBase;
            else if (kv.second == "delta") parsed = kPackKindDelta;
            else return false;
            if (have_kind && parsed != kind) return false;
            kind = parsed;
            have_kind = true;
        } else {
            return false;
        }
    }
    if (!have_version || !have_vol) return false;

    const auto v = static_cast<uint32_t>(version);
    const auto vid = static_cast<uint16_t>(vol);
    if (pack_rel_path(layout, kind, v, vid) != path) return false;

    out_kind    = have_kind ? kind : kPackKindDelta;
    out_version = v;
    out_vol_id  = vid;
    if (out_has_kind != nullptr) *out_has_kind = have_kind;
    return true;
}

inline bool parse_pack_rel_path(const std::string& path, uint8_t& out_kind, uint32_t& out_version,
                                uint16_t& out_vol_id) {
    static const PathLayout layout{};
    return parse_pack_rel_path(layout, path, out_kind, out_version, out_vol_id);
}

namespace detail {

inline bool parse_single_version_template(const std::string& tmpl, const std::string& raw_path,
                                          uint32_t& out_version) {
    const std::string path = normalize_template_slashes(raw_path);
    std::vector<std::pair<std::string, std::string>> fields;
    if (!match_path_template(tmpl, path, fields)) return false;
    uint64_t version = 0;
    bool have_version = false;
    for (const auto& kv : fields) {
        if (kv.first != "version") return false;
        uint64_t parsed = 0;
        if (!read_digits(kv.second, 0, kv.second.size(), parsed)) return false;
        if (have_version && parsed != version) return false;
        version = parsed;
        have_version = true;
    }
    if (!have_version) return false;
    const auto v = static_cast<uint32_t>(version);
    if (render_path_template(tmpl, {{"version", v}}) != path) return false;
    out_version = v;
    return true;
}

} // namespace detail

inline bool parse_manifest_rel_path(const PathLayout& layout, const std::string& path,
                                    uint32_t& out_version) {
    return detail::parse_single_version_template(layout.manifest, path, out_version);
}

inline bool parse_manifest_rel_path(const std::string& path, uint32_t& out_version) {
    static const PathLayout layout{};
    return parse_manifest_rel_path(layout, path, out_version);
}

inline bool parse_release_rel_path(const PathLayout& layout, const std::string& path,
                                   uint32_t& out_version) {
    return detail::parse_single_version_template(layout.release, path, out_version);
}

inline bool parse_build_record_rel_path(const PathLayout& layout, const std::string& path,
                                        uint32_t& out_version) {
    return detail::parse_single_version_template(layout.build, path, out_version);
}

inline bool parse_build_record_rel_path(const std::string& path, uint32_t& out_version) {
    static const PathLayout layout{};
    return parse_build_record_rel_path(layout, path, out_version);
}

inline bool parse_patch_rel_path(const PathLayout& layout, const std::string& raw_path,
                                 uint32_t& out_from, uint32_t& out_to, uint32_t& out_patch_id) {
    const std::string path = detail::normalize_template_slashes(raw_path);
    std::vector<std::pair<std::string, std::string>> fields;
    if (!detail::match_path_template(layout.patch, path, fields)) return false;

    uint64_t from = 0, to = 0, pid = 0;
    bool have_from = false, have_to = false, have_patch = false;
    for (const auto& kv : fields) {
        uint64_t value = 0;
        if (!detail::read_digits(kv.second, 0, kv.second.size(), value)) return false;
        if (kv.first == "from") {
            if (have_from && value != from) return false;
            from = value;
            have_from = true;
        } else if (kv.first == "to") {
            if (have_to && value != to) return false;
            to = value;
            have_to = true;
        } else if (kv.first == "patch") {
            if (have_patch && value != pid) return false;
            pid = value;
            have_patch = true;
        } else {
            return false;
        }
    }
    if (!have_from || !have_to || !have_patch) return false;

    const auto f = static_cast<uint32_t>(from);
    const auto t = static_cast<uint32_t>(to);
    const auto p = static_cast<uint32_t>(pid);
    if (patch_rel_path(layout, f, t, p) != path) return false;

    out_from     = f;
    out_to       = t;
    out_patch_id = p;
    return true;
}

inline bool parse_patch_rel_path(const std::string& path, uint32_t& out_from, uint32_t& out_to,
                                 uint32_t& out_patch_id) {
    static const PathLayout layout{};
    return parse_patch_rel_path(layout, path, out_from, out_to, out_patch_id);
}

// Compatibility aliases for existing flat-default callers and tests.
inline std::string pack_name_for(uint8_t pack_kind, uint32_t version, uint16_t vol_id) {
    return pack_rel_path(pack_kind, version, vol_id);
}
inline bool parse_pack_name(const std::string& name, uint8_t& out_kind, uint32_t& out_version,
                            uint16_t& out_vol_id) {
    return parse_pack_rel_path(name, out_kind, out_version, out_vol_id);
}
inline std::string patch_name_for(uint32_t from_version, uint32_t to_version, uint32_t patch_id) {
    return patch_rel_path(from_version, to_version, patch_id);
}
inline bool parse_patch_name(const std::string& name, uint32_t& out_from, uint32_t& out_to,
                             uint32_t& out_patch_id) {
    return parse_patch_rel_path(name, out_from, out_to, out_patch_id);
}

} // namespace casvfs
