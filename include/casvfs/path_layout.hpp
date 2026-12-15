#pragma once
// Configurable CDN & metadata output path templates (offline packer / CLI tooling only).
//
// Clients never read this layout from the wire: it is a project-level convention shared via
// common.conf across pack, make-patch, retain, verify, sync, activate and plan.
//
// Built-in defaults place every artifact kind in its own directory, with all three immutable CDN
// object kinds content-addressed by the first 16 bytes of their BLAKE3 digest (32 lowercase hex):
//
//   pack        pack/<hash>.bin                              (CDN object, immutable)
//   manifest    manifest/<hash>.bin                          (CDN object, immutable CMNF v13)
//   patch       patch/<hash>.bin                             (CDN object, immutable CPAT v4)
//   release     release/<channel>/release_v<version>.json    (versioned entry pointer & sole GC root)
//   build       build/<channel>/build_v<version>.conf        (CI metadata, per version)
//   md5         md5/<channel>/manifest_v<version>.md5.zst    (CI digest sidecar, per version)
//
// Placeholders:
//   <hash>     content-addressed object hash (32 lowercase hex chars, no width specifier)
//              required and sole placeholder for pack, manifest, patch
//   <version>  release version (default min width 4, e.g. 0100, 261029)
//              required placeholder for release, build, md5
//   <channel>  optional channel name ([A-Za-z0-9._-], neither "." nor "..") for release, build, md5.
//              When no channel is specified (empty), a standalone `<channel>` directory segment
//              collapses cleanly (e.g. `release/<channel>/release_v<version>.json` ->
//              `release/release_v<version>.json`). Templates without `<channel>` never have a
//              channel segment forcibly inserted.
//
// Optional width override: <version:N> (N in 0..16). N=0 or N=1 disables zero-padding; N>=2
// zero-pads to at least N digits without truncating wider values.
//
// Both directions are strict: every parser re-renders from the extracted values and demands an
// exact match, so non-canonical spellings (e.g. "001" vs "0001") cannot slip through.

#include "casvfs/types.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace casvfs {

constexpr int kPackVersionDigits = 4;
constexpr int kMaxPadWidth       = 16;

inline PackHash16 hash32_to_pack_hash16(const Hash32& h) noexcept {
    PackHash16 out{};
    std::memcpy(out.data(), h.data(), out.size());
    return out;
}

inline std::string pack_hash_hex(const PackHash16& hash) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(32, '0');
    for (size_t i = 0; i < 16; ++i) {
        out[2 * i]     = kHex[hash[i] >> 4];
        out[2 * i + 1] = kHex[hash[i] & 0x0Fu];
    }
    return out;
}

inline bool parse_pack_hash_hex(const std::string& hex, PackHash16& out_hash) {
    if (hex.size() != 32) return false;
    auto hex_nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        return -1; // strictly lowercase [0-9a-f]
    };
    PackHash16 h{};
    for (size_t i = 0; i < 16; ++i) {
        const int hi = hex_nibble(hex[2 * i]);
        const int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        h[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    out_hash = h;
    return true;
}

// Relative path templates under --out (pack/manifest/patch) and --meta-dir
// (release/build/md5).
//
// Each kind lands in its own directory because they are published and swept on different
// schedules: pack, manifest and patch are immutable content-addressed CDN objects;
// release, build and md5 are per-version CI records where release/ is the sole GC root.
struct PathLayout {
    std::string pack     = "pack/<hash>.bin";
    std::string manifest = "manifest/<hash>.bin";
    std::string release  = "release/<channel>/release_v<version>.json";
    std::string build    = "build/<channel>/build_v<version>.conf";
    std::string patch    = "patch/<hash>.bin";
    std::string md5      = "md5/<channel>/manifest_v<version>.md5.zst";
};

// Validates a non-empty channel name: only [A-Za-z0-9._-] and neither "." nor "..".
inline bool validate_channel_name(const std::string& channel, std::string& err) {
    if (channel.empty()) {
        err = "channel name must not be empty";
        return false;
    }
    if (channel == "." || channel == "..") {
        err = "channel name must not be '.' or '..': " + channel;
        return false;
    }
    for (unsigned char c : channel) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) {
            err = "invalid channel name '" + channel +
                  "' (only [A-Za-z0-9._-] allowed, and neither '.' nor '..')";
            return false;
        }
    }
    return true;
}

inline bool is_valid_channel_name(const std::string& channel) {
    std::string ignored;
    return validate_channel_name(channel, ignored);
}

namespace detail {

struct PathToken {
    bool        is_placeholder = false;
    std::string text;       // normalized literal ('\' -> '/'), or placeholder name
    int         width = -1; // -1 = default for placeholder, >= 0 = explicit min width
};

inline int default_placeholder_width(const std::string&) {
    return kPackVersionDigits;
}

inline bool is_numeric_placeholder(const std::string& name) {
    return name == "version";
}

inline std::string normalize_template_slashes(const std::string& tmpl) {
    std::string norm = tmpl;
    for (char& c : norm) {
        if (c == '\\') c = '/';
    }
    return norm;
}

// Resolves `<channel>` placeholders in a path template according to the single template rule:
// - If the template has no `<channel>` placeholder, it is returned (slash-normalized) untouched:
//   channel names are never forcibly inserted.
// - If `channel` is non-empty, every `<channel>` occurrence is replaced with `channel`.
// - If `channel` is empty, standalone directory segments equal to `<channel>` are collapsed
//   (e.g. `release/<channel>/release_v<version>.json` -> `release/release_v<version>.json`), and
//   inline `<channel>` occurrences within a segment are replaced with `""`. A standalone `<channel>`
//   as the filename (last) segment is not dropped so validation rejects it as a directory path.
inline std::string resolve_channel_in_template(const std::string& raw_tmpl,
                                               const std::string& channel) {
    const std::string norm = normalize_template_slashes(raw_tmpl);
    if (norm.find("<channel>") == std::string::npos) return norm;

    std::vector<std::string> segs;
    size_t start = 0;
    while (start <= norm.size()) {
        const size_t slash = norm.find('/', start);
        if (slash == std::string::npos) {
            segs.push_back(norm.substr(start));
            break;
        }
        segs.push_back(norm.substr(start, slash - start));
        start = slash + 1;
    }

    std::string out;
    for (size_t i = 0; i < segs.size(); ++i) {
        const bool is_last = (i + 1 == segs.size());
        std::string seg = segs[i];
        if (channel.empty() && !is_last && seg == "<channel>") {
            continue;
        }
        size_t pos = 0;
        while ((pos = seg.find("<channel>", pos)) != std::string::npos) {
            seg.replace(pos, 9, channel);
            pos += channel.size();
        }
        if (!out.empty()) out.push_back('/');
        out += seg;
    }
    return out;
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

    if (t.text == "hash") {
        if (pos + 32 > path.size()) return false;
        for (size_t i = 0; i < 32; ++i) {
            const char c = path[pos + i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        const size_t saved = out.size();
        out.emplace_back(t.text, path.substr(pos, 32));
        if (match_tokens_from(tokens, tok_idx + 1, path, pos + 32, out)) return true;
        out.resize(saved);
        return false;
    }

    if (t.text == "channel") {
        // Non-empty valid channel name ([A-Za-z0-9._-], neither "." nor "..", never '/').
        size_t max_end = pos;
        while (max_end < path.size()) {
            const unsigned char c = static_cast<unsigned char>(path[max_end]);
            const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            if (!ok) break;
            ++max_end;
        }
        if (max_end == pos) return false;
        for (size_t end = max_end; end > pos; --end) {
            const std::string cand = path.substr(pos, end - pos);
            if (!is_valid_channel_name(cand)) continue;
            const size_t saved = out.size();
            out.emplace_back(t.text, cand);
            if (match_tokens_from(tokens, tok_idx + 1, path, end, out)) return true;
            out.resize(saved);
        }
        return false;
    }

    // Numeric placeholder: consumes one or more ASCII digits (never '/').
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

inline bool template_has_placeholder(const std::string& raw_tmpl, const char* name) {
    std::vector<PathToken> tokens;
    std::string ignored;
    if (!tokenize_path_template(raw_tmpl, tokens, ignored)) return false;
    for (const auto& t : tokens) {
        if (t.is_placeholder && t.text == name) return true;
    }
    return false;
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

inline std::string pack_rel_path(const PathLayout& layout, const PackHash16& hash) {
    return detail::render_path_template(layout.pack, {}, {{"hash", pack_hash_hex(hash)}});
}

inline std::string manifest_rel_path(const PathLayout& layout, const PackHash16& hash) {
    return detail::render_path_template(layout.manifest, {}, {{"hash", pack_hash_hex(hash)}});
}

inline std::string patch_rel_path(const PathLayout& layout, const PackHash16& hash) {
    return detail::render_path_template(layout.patch, {}, {{"hash", pack_hash_hex(hash)}});
}

inline std::string release_rel_path(const PathLayout& layout, uint32_t version) {
    return detail::render_path_template(detail::resolve_channel_in_template(layout.release, {}),
                                        {{"version", version}});
}

inline std::string build_record_rel_path(const PathLayout& layout, uint32_t version) {
    return detail::render_path_template(detail::resolve_channel_in_template(layout.build, {}),
                                        {{"version", version}});
}

inline std::string md5_sidecar_rel_path(const PathLayout& layout, uint32_t version) {
    return detail::render_path_template(detail::resolve_channel_in_template(layout.md5, {}),
                                        {{"version", version}});
}

inline bool validate_hash_path_template(const std::string& tmpl, const char* option_name,
                                        std::string& err) {
    if (!validate_path_template(tmpl, {"hash"}, {}, err)) {
        if (err.find("unknown placeholder") != std::string::npos) {
            err = std::string("invalid ") + option_name + ": " + option_name +
                  " may only use <hash> (" + err + ")";
        } else {
            err = std::string("invalid ") + option_name + ": " + err;
        }
        return false;
    }
    return true;
}

inline bool validate_pack_path_template(const std::string& tmpl, std::string& err) {
    return validate_hash_path_template(tmpl, "pack-path", err);
}

inline bool validate_version_path_template(const std::string& tmpl, const char* option_name,
                                           std::string& err) {
    if (!validate_path_template(tmpl, {"version"}, {"channel"}, err)) {
        err = std::string("invalid ") + option_name + ": " + err;
        return false;
    }
    if (detail::template_has_placeholder(tmpl, "channel")) {
        const std::string empty_resolved = detail::resolve_channel_in_template(tmpl, {});
        if (!validate_path_template(empty_resolved, {"version"}, {}, err)) {
            err = std::string("invalid ") + option_name + " (with empty channel): " + err;
            return false;
        }
        const std::string ch_resolved = detail::resolve_channel_in_template(tmpl, "ch");
        if (!validate_path_template(ch_resolved, {"version"}, {}, err)) {
            err = std::string("invalid ") + option_name + " (with channel): " + err;
            return false;
        }
    }
    return true;
}

// Resolves `<channel>` placeholders in versioned record templates (release, build, md5).
// Templates without `<channel>` are left untouched (channel is never forcibly inserted).
// Content-addressed object pools (pack, manifest, patch) are always shared globally across
// channels and never modified.
inline bool apply_channel_to_layout(PathLayout& layout,
                                    const std::string& channel,
                                    std::string& err) {
    if (!channel.empty() && !validate_channel_name(channel, err)) return false;
    layout.release = detail::resolve_channel_in_template(layout.release, channel);
    layout.build   = detail::resolve_channel_in_template(layout.build, channel);
    layout.md5     = detail::resolve_channel_in_template(layout.md5, channel);
    return true;
}

// Convenience overload returning a channel-resolved copy of `base`.
inline PathLayout apply_channel_to_layout(const PathLayout& base, const std::string& channel) {
    PathLayout out = base;
    std::string ignored;
    (void)apply_channel_to_layout(out, channel, ignored);
    return out;
}

inline bool validate_layout(const PathLayout& layout, std::string& err) {
    if (!validate_hash_path_template(layout.pack, "pack-path", err)) {
        return false;
    }
    if (!validate_hash_path_template(layout.manifest, "manifest-path", err)) {
        return false;
    }
    if (!validate_hash_path_template(layout.patch, "patch-path", err)) {
        return false;
    }
    if (!validate_version_path_template(layout.release, "release-path", err)) {
        return false;
    }
    if (!validate_version_path_template(layout.build, "build-path", err)) {
        return false;
    }
    if (!validate_version_path_template(layout.md5, "md5-path", err)) {
        return false;
    }

    // Catch accidental copy-paste collisions between distinct artifact types under both empty and
    // non-empty channel resolutions.
    const PackHash16 sample_hash{};
    for (const std::string& sample_ch : {std::string(), std::string("ch")}) {
        const PathLayout resolved = apply_channel_to_layout(layout, sample_ch);
        const std::vector<std::pair<const char*, std::string>> samples = {
            {"pack-path",     pack_rel_path(resolved, sample_hash)},
            {"manifest-path", manifest_rel_path(resolved, sample_hash)},
            {"patch-path",    patch_rel_path(resolved, sample_hash)},
            {"release-path",  release_rel_path(resolved, 100)},
            {"build-path",    build_record_rel_path(resolved, 100)},
            {"md5-path",      md5_sidecar_rel_path(resolved, 100)},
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
    }
    return true;
}

// Default-layout overloads.
inline std::string pack_rel_path(const PackHash16& hash) {
    static const PathLayout layout{};
    return pack_rel_path(layout, hash);
}
inline std::string manifest_rel_path(const PackHash16& hash) {
    static const PathLayout layout{};
    return manifest_rel_path(layout, hash);
}
inline std::string patch_rel_path(const PackHash16& hash) {
    static const PathLayout layout{};
    return patch_rel_path(layout, hash);
}
inline std::string release_rel_path(uint32_t version) {
    static const PathLayout layout{};
    return release_rel_path(layout, version);
}
inline std::string build_record_rel_path(uint32_t version) {
    static const PathLayout layout{};
    return build_record_rel_path(layout, version);
}
inline std::string md5_sidecar_rel_path(uint32_t version) {
    static const PathLayout layout{};
    return md5_sidecar_rel_path(layout, version);
}

// ---------------------------------------------------------------------------------------------
// Strict reverse parsing.
//
// When a placeholder appears more than once (e.g. "v<version>/release_v<version>.json"), every
// occurrence must parse to the same value, and re-rendering the template from the parsed values
// must reproduce the input path byte-for-byte.

namespace detail {

// GCC 15 emits a spurious -Wfree-nonheap-object here: `render_path_template(tmpl, {{"version", v}})`
// builds a temporary vector of pairs, and the optimiser's inlining decides its destructor frees a
// pointer with a nonzero offset. The allocation and the free are the same object; this is the
// compiler's bug, not a lifetime error, and the alternative - hoisting the temporary into a named
// vector - only moves the false positive to the caller's frame.
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 15
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wfree-nonheap-object"
#endif
inline bool parse_single_hash_template(const std::string& tmpl, const std::string& raw_path,
                                       PackHash16& out_hash) {
    const std::string path = normalize_template_slashes(raw_path);
    std::vector<std::pair<std::string, std::string>> fields;
    if (!match_path_template(tmpl, path, fields)) return false;

    PackHash16 hash{};
    bool have_hash = false;
    for (const auto& kv : fields) {
        if (kv.first != "hash") return false;
        PackHash16 parsed{};
        if (!parse_pack_hash_hex(kv.second, parsed)) return false;
        if (have_hash && parsed != hash) return false;
        hash = parsed;
        have_hash = true;
    }
    if (!have_hash) return false;
    if (render_path_template(tmpl, {}, {{"hash", pack_hash_hex(hash)}}) != path) return false;
    out_hash = hash;
    return true;
}

inline bool parse_single_version_template(const std::string& raw_tmpl, const std::string& raw_path,
                                          uint32_t& out_version) {
    const std::string tmpl = resolve_channel_in_template(raw_tmpl, {});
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

// Matches a versioned template that may contain `<channel>` against `raw_path`, extracting both
// `out_channel` (empty when matched via the empty-channel form) and `out_version`.
inline bool parse_version_and_channel_template(const std::string& raw_tmpl,
                                               const std::string& raw_path,
                                               std::string& out_channel,
                                               uint32_t& out_version) {
    const std::string path = normalize_template_slashes(raw_path);
    if (template_has_placeholder(raw_tmpl, "channel")) {
        std::vector<std::pair<std::string, std::string>> fields;
        if (match_path_template(raw_tmpl, path, fields)) {
            uint64_t version = 0;
            bool have_version = false;
            std::string channel;
            bool have_channel = false;
            bool ok = true;
            for (const auto& kv : fields) {
                if (kv.first == "version") {
                    uint64_t parsed = 0;
                    if (!read_digits(kv.second, 0, kv.second.size(), parsed)) { ok = false; break; }
                    if (have_version && parsed != version) { ok = false; break; }
                    version = parsed;
                    have_version = true;
                } else if (kv.first == "channel") {
                    if (!is_valid_channel_name(kv.second)) { ok = false; break; }
                    if (have_channel && kv.second != channel) { ok = false; break; }
                    channel = kv.second;
                    have_channel = true;
                } else {
                    ok = false;
                    break;
                }
            }
            if (ok && have_version && have_channel) {
                const auto v = static_cast<uint32_t>(version);
                const std::string resolved = resolve_channel_in_template(raw_tmpl, channel);
                if (render_path_template(resolved, {{"version", v}}) == path) {
                    out_channel = std::move(channel);
                    out_version = v;
                    return true;
                }
            }
        }
    }
    if (parse_single_version_template(raw_tmpl, path, out_version)) {
        out_channel.clear();
        return true;
    }
    return false;
}
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 15
#pragma GCC diagnostic pop
#endif

} // namespace detail

inline bool parse_pack_rel_path(const PathLayout& layout, const std::string& raw_path,
                                PackHash16& out_hash) {
    return detail::parse_single_hash_template(layout.pack, raw_path, out_hash);
}
inline bool parse_pack_rel_path(const std::string& path, PackHash16& out_hash) {
    static const PathLayout layout{};
    return parse_pack_rel_path(layout, path, out_hash);
}

inline bool parse_manifest_rel_path(const PathLayout& layout, const std::string& raw_path,
                                    PackHash16& out_hash) {
    return detail::parse_single_hash_template(layout.manifest, raw_path, out_hash);
}
inline bool parse_manifest_rel_path(const std::string& path, PackHash16& out_hash) {
    static const PathLayout layout{};
    return parse_manifest_rel_path(layout, path, out_hash);
}

inline bool parse_patch_rel_path(const PathLayout& layout, const std::string& raw_path,
                                 PackHash16& out_hash) {
    return detail::parse_single_hash_template(layout.patch, raw_path, out_hash);
}
inline bool parse_patch_rel_path(const std::string& path, PackHash16& out_hash) {
    static const PathLayout layout{};
    return parse_patch_rel_path(layout, path, out_hash);
}

inline bool parse_release_rel_path(const PathLayout& layout, const std::string& path,
                                   uint32_t& out_version) {
    return detail::parse_single_version_template(layout.release, path, out_version);
}
inline bool parse_release_rel_path(const std::string& path, uint32_t& out_version) {
    static const PathLayout layout{};
    return parse_release_rel_path(layout, path, out_version);
}

inline bool parse_build_record_rel_path(const PathLayout& layout, const std::string& path,
                                        uint32_t& out_version) {
    return detail::parse_single_version_template(layout.build, path, out_version);
}
inline bool parse_build_record_rel_path(const std::string& path, uint32_t& out_version) {
    static const PathLayout layout{};
    return parse_build_record_rel_path(layout, path, out_version);
}

inline bool parse_md5_sidecar_rel_path(const PathLayout& layout, const std::string& path,
                                       uint32_t& out_version) {
    return detail::parse_single_version_template(layout.md5, path, out_version);
}
inline bool parse_md5_sidecar_rel_path(const std::string& path, uint32_t& out_version) {
    static const PathLayout layout{};
    return parse_md5_sidecar_rel_path(layout, path, out_version);
}

// Compatibility aliases for default-layout callers and tests (single source of truth via PathLayout).
inline std::string pack_name_for(const PackHash16& hash) {
    return pack_rel_path(hash);
}
inline bool parse_pack_name(const std::string& name, PackHash16& out_hash) {
    return parse_pack_rel_path(name, out_hash);
}
inline std::string manifest_name_for(const PackHash16& hash) {
    return manifest_rel_path(hash);
}
inline bool parse_manifest_name(const std::string& name, PackHash16& out_hash) {
    return parse_manifest_rel_path(name, out_hash);
}
inline std::string patch_name_for(const PackHash16& hash) {
    return patch_rel_path(hash);
}
inline bool parse_patch_name(const std::string& name, PackHash16& out_hash) {
    return parse_patch_rel_path(name, out_hash);
}

} // namespace casvfs
