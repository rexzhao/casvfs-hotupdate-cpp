#pragma once
// Offline artifact path templates plus filesystem helpers (scanning, parent creation, root
// inference). Shared by src/ingest.cpp, src/patch_build.cpp, tools/casvfs_cli.cpp and tests.
//
// Pure template definitions live in include/casvfs/path_layout.hpp so public headers stay free of
// internal src/fs_utf8.hpp.

#include "casvfs/path_layout.hpp"
#include "fs_utf8.hpp"

#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace casvfs {

inline std::string join_layout_path(const std::string& root_dir, const std::string& rel_path) {
    if (root_dir.empty()) return rel_path;
    return fsutf8::utf8_from_path(
        fsutf8::path_from_utf8(root_dir) / fsutf8::path_from_utf8(rel_path));
}

inline bool ensure_parent_dir(const std::string& file_path, std::string& out_error) {
    const auto parent = fsutf8::path_from_utf8(file_path).parent_path();
    if (parent.empty()) return true;
    std::error_code ec;
    std::filesystem::create_directories(parent, ec);
    if (ec) {
        out_error = "Failed to create directory " + fsutf8::utf8_from_path(parent) + ": " +
                    ec.message();
        return false;
    }
    return true;
}

namespace detail {

inline std::vector<std::string> split_template_segments(const std::string& raw_tmpl) {
    const std::string norm = normalize_template_slashes(raw_tmpl);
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
    return segs;
}

inline bool scan_layout_dir_rec(const std::filesystem::path& cur_dir,
                                const std::string& rel_prefix,
                                const std::vector<std::string>& dir_segs,
                                size_t depth,
                                std::vector<std::pair<std::string, std::string>>& out,
                                std::string& out_error) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (depth == dir_segs.size()) {
        fs::directory_iterator it(cur_dir, ec), end;
        if (ec) {
            out_error = "Cannot scan " + fsutf8::utf8_from_path(cur_dir) + ": " + ec.message();
            return false;
        }
        for (; it != end; it.increment(ec)) {
            if (ec) {
                out_error = "Cannot scan " + fsutf8::utf8_from_path(cur_dir) + ": " + ec.message();
                return false;
            }
            std::error_code stat_ec;
            if (!it->is_regular_file(stat_ec) || stat_ec) continue;
            const std::string fname = fsutf8::utf8_from_path(it->path().filename());
            const std::string rel = rel_prefix.empty() ? fname : (rel_prefix + "/" + fname);
            out.emplace_back(rel, fsutf8::utf8_from_path(it->path()));
        }
        return true;
    }

    const std::string& seg = dir_segs[depth];
    if (seg.find('<') == std::string::npos) {
        // Static directory segment: jump straight to it without listing siblings.
        const fs::path next_dir = cur_dir / fsutf8::path_from_utf8(seg);
        if (!fs::is_directory(next_dir, ec) || ec) return true;
        const std::string next_prefix = rel_prefix.empty() ? seg : (rel_prefix + "/" + seg);
        return scan_layout_dir_rec(next_dir, next_prefix, dir_segs, depth + 1, out, out_error);
    }

    fs::directory_iterator it(cur_dir, ec), end;
    if (ec) {
        out_error = "Cannot scan " + fsutf8::utf8_from_path(cur_dir) + ": " + ec.message();
        return false;
    }
    std::vector<std::pair<std::string, std::string>> scratch_fields;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            out_error = "Cannot scan " + fsutf8::utf8_from_path(cur_dir) + ": " + ec.message();
            return false;
        }
        std::error_code stat_ec;
        if (!it->is_directory(stat_ec) || stat_ec) continue;
        const std::string dname = fsutf8::utf8_from_path(it->path().filename());
        if (!match_path_template(seg, dname, scratch_fields)) continue;
        const std::string next_prefix = rel_prefix.empty() ? dname : (rel_prefix + "/" + dname);
        if (!scan_layout_dir_rec(it->path(), next_prefix, dir_segs, depth + 1, out, out_error)) {
            return false;
        }
    }
    return true;
}

} // namespace detail

// Scans `root_dir` at the exact directory depth implied by `tmpl`, filtering static and
// placeholder directory segments along the way so unrelated subtrees are never walked.
// Each output entry is {normalized_rel_path, native_full_path}.
inline bool scan_layout_files(const std::string& root_dir, const std::string& tmpl,
                              std::vector<std::pair<std::string, std::string>>& out,
                              std::string& out_error) {
    namespace fs = std::filesystem;
    out.clear();
    if (root_dir.empty()) return true;
    const fs::path root = fsutf8::path_from_utf8(root_dir);
    std::error_code ec;
    if (!fs::is_directory(root, ec) || ec) return true;

    std::vector<std::string> segs = detail::split_template_segments(tmpl);
    if (segs.empty()) return true;
    segs.pop_back(); // filename segment; remaining entries are directory segments
    return detail::scan_layout_dir_rec(root, {}, segs, 0, out, out_error);
}

struct ChannelScannedFile {
    std::string channel; // empty for the default/root channel, otherwise the 1-level channel dir
    std::string rel;     // normalized '/'-separated relative path from root_dir
    std::string full;    // native full path
};

namespace detail {

inline bool scan_layout_dir_with_channels_rec(const std::filesystem::path& cur_dir,
                                              const std::string& rel_prefix,
                                              const std::vector<std::string>& dir_segs,
                                              size_t depth,
                                              std::vector<ChannelScannedFile>& out,
                                              std::string& out_error) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (depth == dir_segs.size()) {
        fs::directory_iterator it(cur_dir, ec), end;
        if (ec) {
            out_error = "Cannot scan " + fsutf8::utf8_from_path(cur_dir) + ": " + ec.message();
            return false;
        }
        for (; it != end; it.increment(ec)) {
            if (ec) {
                out_error = "Cannot scan " + fsutf8::utf8_from_path(cur_dir) + ": " + ec.message();
                return false;
            }
            std::error_code stat_ec;
            if (it->is_regular_file(stat_ec) && !stat_ec) {
                const std::string fname = fsutf8::utf8_from_path(it->path().filename());
                const std::string rel = rel_prefix.empty() ? fname : (rel_prefix + "/" + fname);
                out.push_back(ChannelScannedFile{{}, rel, fsutf8::utf8_from_path(it->path())});
                continue;
            }
            stat_ec.clear();
            if (it->is_directory(stat_ec) && !stat_ec) {
                const std::string ch = fsutf8::utf8_from_path(it->path().filename());
                if (!is_valid_channel_name(ch)) continue;
                const std::string ch_prefix = rel_prefix.empty() ? ch : (rel_prefix + "/" + ch);
                std::error_code sub_ec;
                fs::directory_iterator sub_it(it->path(), sub_ec), sub_end;
                if (sub_ec) {
                    out_error = "Cannot scan " + fsutf8::utf8_from_path(it->path()) + ": " +
                                sub_ec.message();
                    return false;
                }
                for (; sub_it != sub_end; sub_it.increment(sub_ec)) {
                    if (sub_ec) {
                        out_error = "Cannot scan " + fsutf8::utf8_from_path(it->path()) + ": " +
                                    sub_ec.message();
                        return false;
                    }
                    std::error_code f_ec;
                    if (!sub_it->is_regular_file(f_ec) || f_ec) continue;
                    const std::string fname = fsutf8::utf8_from_path(sub_it->path().filename());
                    out.push_back(ChannelScannedFile{
                        ch, ch_prefix + "/" + fname, fsutf8::utf8_from_path(sub_it->path())});
                }
            }
        }
        return true;
    }

    const std::string& seg = dir_segs[depth];
    if (seg.find('<') == std::string::npos) {
        const fs::path next_dir = cur_dir / fsutf8::path_from_utf8(seg);
        if (!fs::is_directory(next_dir, ec) || ec) return true;
        const std::string next_prefix = rel_prefix.empty() ? seg : (rel_prefix + "/" + seg);
        return scan_layout_dir_with_channels_rec(next_dir, next_prefix, dir_segs, depth + 1, out,
                                                 out_error);
    }

    fs::directory_iterator it(cur_dir, ec), end;
    if (ec) {
        out_error = "Cannot scan " + fsutf8::utf8_from_path(cur_dir) + ": " + ec.message();
        return false;
    }
    std::vector<std::pair<std::string, std::string>> scratch_fields;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            out_error = "Cannot scan " + fsutf8::utf8_from_path(cur_dir) + ": " + ec.message();
            return false;
        }
        std::error_code stat_ec;
        if (!it->is_directory(stat_ec) || stat_ec) continue;
        const std::string dname = fsutf8::utf8_from_path(it->path().filename());
        if (!match_path_template(seg, dname, scratch_fields)) continue;
        const std::string next_prefix = rel_prefix.empty() ? dname : (rel_prefix + "/" + dname);
        if (!scan_layout_dir_with_channels_rec(it->path(), next_prefix, dir_segs, depth + 1, out,
                                               out_error)) {
            return false;
        }
    }
    return true;
}

} // namespace detail

// Scans `root_dir` at the directory depth implied by `base_tmpl` (the root channel) PLUS one-level
// channel subdirectories directly beneath that directory (e.g. `release/` and `release/<ch>/`).
// Used by Multi-Root `retain` and cross-channel shared pool discovery.
inline bool scan_layout_files_with_channels(const std::string& root_dir,
                                            const std::string& base_tmpl,
                                            std::vector<ChannelScannedFile>& out,
                                            std::string& out_error) {
    namespace fs = std::filesystem;
    out.clear();
    if (root_dir.empty()) return true;
    const fs::path root = fsutf8::path_from_utf8(root_dir);
    std::error_code ec;
    if (!fs::is_directory(root, ec) || ec) return true;

    std::vector<std::string> segs = detail::split_template_segments(base_tmpl);
    if (segs.empty()) return true;
    segs.pop_back();
    return detail::scan_layout_dir_with_channels_rec(root, {}, segs, 0, out, out_error);
}

// Infers the CDN root directory from a manifest file path according to `layout.manifest`.
// For example, with layout.manifest = "v<version>/manifest.bin", "/cdn/v0100/manifest.bin"
// yields "/cdn". Falls back to manifest_path's parent directory if the path does not match the
// template (e.g. an ad-hoc manifest copied to /tmp).
inline std::string infer_root_from_manifest_path(const PathLayout& layout,
                                                 const std::string& manifest_path) {
    namespace fs = std::filesystem;
    const fs::path p = fsutf8::path_from_utf8(manifest_path).lexically_normal();
    const auto fallback = [&]() -> std::string {
        const std::string parent = fsutf8::utf8_from_path(p.parent_path());
        return parent.empty() ? std::string(".") : parent;
    };

    const std::vector<std::string> segs = detail::split_template_segments(layout.manifest);
    if (segs.size() <= 1) return fallback();

    const size_t need = segs.size();
    std::vector<std::string> tail;
    tail.reserve(need);
    fs::path cur = p;
    for (size_t i = 0; i < need; ++i) {
        const std::string fn = fsutf8::utf8_from_path(cur.filename());
        if (fn.empty() || fn == "." || fn == "..") return fallback();
        tail.push_back(fn);
        const fs::path next = cur.parent_path();
        if (next == cur) {
            // Reached filesystem root before consuming all template segments.
            if (i + 1 < need) return fallback();
            cur.clear();
            break;
        }
        cur = next;
    }

    std::string rel;
    for (size_t i = tail.size(); i > 0; --i) {
        if (!rel.empty()) rel += '/';
        rel += tail[i - 1];
    }
    PackHash16 hash{};
    if (!parse_manifest_rel_path(layout, rel, hash)) return fallback();

    const std::string root = fsutf8::utf8_from_path(cur);
    return root.empty() ? std::string(".") : root;
}

} // namespace casvfs
