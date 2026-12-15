#pragma once
// Input collection for the packer: which files a run packs, and in what order.
//
// Split out of ingest.cpp so the pack pipeline is about chunking and this is about the filesystem.
// The two have nothing to say to each other: everything here is "walk this tree (or this list),
// derive a virtual path, sort", and everything downstream deals with bytes.
//
// Internal to the library (src/, not include/): the order it produces is a contract with the pack
// pipeline, not with a caller.

#include "casvfs/ingest.hpp"
#include "fs_utf8.hpp"

#include <algorithm>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace casvfs {
namespace detail {

namespace fs = std::filesystem;

// Effective ordered input directories: `input_dirs` takes precedence when non-empty; otherwise
// falls back to single `input_dir` for backward compatibility.
inline std::vector<std::string> effective_input_dirs(const IngestOptions& opts) {
    if (!opts.input_dirs.empty()) return opts.input_dirs;
    if (!opts.input_dir.empty()) return {opts.input_dir};
    return {};
}

// UTF-8, '/'-separated, no leading separator - the only shape a virtual path takes.
//
// Not path::generic_string(): on Windows that returns the ANSI code page, so a file named with
// non-ASCII characters would get a virtual path no client, tag or whitelist entry could match.
inline std::string normalize_vpath(const fs::path& rel) {
    // fsutf8::utf8_from_path() goes through UTF-16, and the backslashes it leaves are folded here.
    std::string s = fsutf8::utf8_from_path(rel);
    for (char& c : s) {
        if (c == '\\') c = '/';
    }
    while (!s.empty() && s[0] == '/') s.erase(s.begin());
    return s;
}

// One file to pack: its virtual path and where it lives on disk.
struct InputFile {
    std::string vpath;
    fs::path    path;
    // Optional, only used to report progress; 0 when the caller did not supply sizes.
    uint64_t    bytes = 0;
};

// What one run packs, sorted by virtual path.
struct InputSet {
    std::vector<InputFile> files;
    // Sum of `bytes`, 0 when no sizes were supplied.
    uint64_t total_bytes = 0;
    // Number of distinct virtual paths overridden by a later input directory.
    uint64_t overridden_files = 0;
    // True when the caller supplied a size for every file, i.e. the byte total is meaningful.
    bool     have_sizes = false;
};

// Derives the file list from `opts.include_files` (a whitelist, validated as written) or, when it
// is empty, from a recursive walk of the ordered input directories (later directories override
// earlier ones on identical virtual paths). Both paths produce virtual paths relative to the input
// root; anything that would escape it is refused rather than normalized into something
// harmless-looking.
//
// The result is sorted by virtual path so two runs over the same tree publish identical bytes,
// and `opts.input_sizes` is carried along with its file through that sort.
inline bool collect_inputs(const IngestOptions& opts, InputSet& out, std::string& out_error) {
    out = InputSet{};
    const std::vector<std::string> dirs = effective_input_dirs(opts);
    if (dirs.empty()) {
        out_error = "No input directory specified";
        return false;
    }

    std::vector<InputFile> files;
    uint64_t overridden_files = 0;

    if (!opts.include_files.empty()) {
        std::set<std::string> seen;
        for (const auto& raw : opts.include_files) {
            if (raw.empty()) {
                out_error = "Whitelist entry is empty";
                return false;
            }
            // Validated as written, before normalize_vpath() strips a leading '/': doing it
            // afterwards would turn "/etc/passwd" into the harmless relative "etc/passwd" and pack
            // a file the release never meant to ship.
            const fs::path as_path = fsutf8::path_from_utf8(raw);
            // is_absolute() alone is not enough on Windows: "C:secret.txt" has a root name and
            // "/Windows/win.ini" a root directory, and either one makes the join below drop the
            // input directory - operator/ treats both as replacing the left-hand side.
            if (as_path.is_absolute() || as_path.has_root_name() ||
                as_path.has_root_directory()) {
                out_error = "Whitelist entry escapes the input directory: " + raw;
                return false;
            }
            // ".." is checked on the raw parts: normalizing first would turn "a/../b" into "b" and
            // let a path the whitelist policy rejects become acceptable.
            for (const auto& part : as_path) {
                if (part == "..") {
                    out_error = "Whitelist entry escapes the input directory: " + raw;
                    return false;
                }
            }
            const fs::path normalized_path = as_path.lexically_normal();
            const std::string vpath = normalize_vpath(normalized_path);
            if (vpath.empty()) {
                out_error = "Whitelist entry is empty: " + raw;
                return false;
            }
            // Two spellings of one file ("a/./b" and "a/b") must not slip past the duplicate check
            // only to produce a non-canonical virtual path.
            if (!seen.insert(vpath).second) {
                out_error = "Whitelist lists the same path twice: " + vpath;
                return false;
            }
            if (dirs.size() == 1) {
                // No stat here on purpose. The source is often a user-mode file system where every
                // stat is a round trip, and the chunk pass has to open the file anyway.
                files.push_back(InputFile{vpath, fsutf8::path_from_utf8(dirs[0]) / normalized_path, 0});
            } else {
                // Overlay order: later directories override earlier ones.
                fs::path chosen = fsutf8::path_from_utf8(dirs.back()) / normalized_path;
                size_t found_count = 0;
                for (size_t di = dirs.size(); di > 0; --di) {
                    const fs::path cand = fsutf8::path_from_utf8(dirs[di - 1]) / normalized_path;
                    std::error_code ex_ec;
                    if (fs::exists(cand, ex_ec) && !ex_ec) {
                        if (found_count == 0) chosen = cand;
                        ++found_count;
                    }
                }
                if (found_count > 1) ++overridden_files;
                files.push_back(InputFile{vpath, std::move(chosen), 0});
            }
        }
    } else if (dirs.size() == 1) {
        // Single-directory fast path: preserves exact scan ordering for opts.input_sizes.
        std::error_code ec;
        fs::path root = fsutf8::path_from_utf8(dirs[0]).lexically_normal();
        if (root.filename().empty()) root = root.parent_path();

        fs::recursive_directory_iterator it(fsutf8::path_from_utf8(dirs[0]), ec), end;
        if (ec) {
            out_error = "Cannot scan input directory " + dirs[0] + ": " + ec.message();
            return false;
        }
        for (; it != end; it.increment(ec)) {
            if (ec) {
                out_error = "Cannot scan input directory " + dirs[0] + ": " + ec.message();
                return false;
            }
            const auto& entry = *it;
            std::error_code stat_ec;
            if (!entry.is_regular_file(stat_ec)) {
                if (stat_ec) {
                    out_error = "Cannot stat " + fsutf8::utf8_from_path(entry.path()) + ": " +
                                stat_ec.message();
                    return false;
                }
                continue;
            }
            fs::path rel = entry.path().lexically_normal().lexically_relative(root);
            if (rel.empty() || *rel.begin() == "..") {
                out_error = "Cannot derive a virtual path for " +
                            fsutf8::utf8_from_path(entry.path()) + " under " +
                            fsutf8::utf8_from_path(root);
                return false;
            }
            files.push_back(InputFile{normalize_vpath(rel), entry.path(), 0});
        }
    } else {
        // Multi-directory overlay: scan in order; later directories override earlier ones on
        // identical virtual paths. Output is deterministically sorted by normalized virtual path.
        std::map<std::string, InputFile> by_vpath;
        std::unordered_set<std::string> overridden_vpaths;
        for (const std::string& dir : dirs) {
            std::error_code ec;
            fs::path root = fsutf8::path_from_utf8(dir).lexically_normal();
            if (root.filename().empty()) root = root.parent_path();

            fs::recursive_directory_iterator it(fsutf8::path_from_utf8(dir), ec), end;
            if (ec) {
                out_error = "Cannot scan input directory " + dir + ": " + ec.message();
                return false;
            }
            for (; it != end; it.increment(ec)) {
                if (ec) {
                    out_error = "Cannot scan input directory " + dir + ": " + ec.message();
                    return false;
                }
                const auto& entry = *it;
                std::error_code stat_ec;
                if (!entry.is_regular_file(stat_ec)) {
                    if (stat_ec) {
                        out_error = "Cannot stat " + fsutf8::utf8_from_path(entry.path()) + ": " +
                                    stat_ec.message();
                        return false;
                    }
                    continue;
                }
                fs::path rel = entry.path().lexically_normal().lexically_relative(root);
                if (rel.empty() || *rel.begin() == "..") {
                    out_error = "Cannot derive a virtual path for " +
                                fsutf8::utf8_from_path(entry.path()) + " under " +
                                fsutf8::utf8_from_path(root);
                    return false;
                }
                const std::string vpath = normalize_vpath(rel);
                auto existing = by_vpath.find(vpath);
                if (existing != by_vpath.end()) {
                    existing->second.path = entry.path();
                    overridden_vpaths.insert(vpath);
                } else {
                    by_vpath.emplace(vpath, InputFile{vpath, entry.path(), 0});
                }
            }
        }
        overridden_files = overridden_vpaths.size();
        files.reserve(by_vpath.size());
        for (auto& kv : by_vpath) {
            files.push_back(std::move(kv.second));
        }
    }

    // An empty candidate set almost always means the input path is wrong or the enumeration
    // silently failed; publishing a release with no files is worse than stopping.
    if (files.empty()) {
        std::string dir_desc = dirs[0];
        for (size_t i = 1; i < dirs.size(); ++i) dir_desc += ", " + dirs[i];
        out_error = "No files found under " + dir_desc +
                    " (check the path, the --file-list contents, and any filters)";
        return false;
    }

    // Optional sizes, validated before they are attached: a list whose length does not match the
    // file count belongs to some other run and is ignored entirely.
    if (opts.input_sizes.size() == files.size()) {
        for (size_t i = 0; i < files.size(); ++i) files[i].bytes = opts.input_sizes[i];
        out.have_sizes = true;
    }

    std::sort(files.begin(), files.end(),
              [](const InputFile& a, const InputFile& b) { return a.vpath < b.vpath; });

    out.total_bytes = 0;
    if (out.have_sizes) {
        for (const auto& f : files) out.total_bytes += f.bytes;
    }
    out.overridden_files = overridden_files;
    out.files = std::move(files);
    return true;
}

} // namespace detail
} // namespace casvfs