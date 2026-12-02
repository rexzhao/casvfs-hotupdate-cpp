#pragma once
// File-list support for the packagers: an explicit <virtual_path> [= tag,tag,...]
// whitelist that is read with its own parser.
//
// It deliberately does not go through cli_cfg::expand(): that format requires
// "key = value" on every line and strips inline comments, while this file is a list of
// asset paths, any of which may legally contain '=', '#' or ';'.
//
//   # deploy/files_v201.txt
//   ab/ui/login.ab
//   ab/cfg/main.json   = core
//   ab/ch3/hd_tex.ab   = chapter_3,hd
//
// A line without '=' uses the packager's default tag ("core"). Only a leading '#' is a
// comment: '#' inside a line is part of the path, because asset names may contain it.
//
// Splitting rule (needs to survive '=' inside a path):
//   * an '=' preceded by whitespace is the separator, taken at its last occurrence;
//   * otherwise an '=' is only a separator when what follows cannot be part of a path
//     (no '/' and no '.'), so "ab/x=y.ab" stays one path;
//   * anything else is a plain path line.
//
// Separators are normalized to '/' before the path is stored: the packager compares the
// whitelist against virtual paths built from fs::path::generic_string(), so a "\" left
// in the key would silently drop the file from the release.
//
// Header-only so both CLIs and the test suite share one parser.
#include <algorithm>
#include "../src/fs_utf8.hpp"
#include <cctype>
#include <fstream>
#include <set>
#include <string>
#include <vector>

namespace file_list {

struct Entry {
    std::string              path; // normalized virtual path, as written
    std::vector<std::string> tags; // empty => the packager applies its default tag
};

namespace detail {

inline std::string trim(const std::string& s) {
    size_t begin = 0, end = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}

inline std::vector<std::string> split_tags(const std::string& rhs) {
    std::vector<std::string> tags;
    std::string current;
    for (char c : rhs) {
        if (c == ',') {
            const std::string tag = trim(current);
            if (!tag.empty()) tags.push_back(tag);
            current.clear();
            continue;
        }
        current.push_back(c);
    }
    const std::string tag = trim(current);
    if (!tag.empty()) tags.push_back(tag);
    return tags;
}

// Position of the '=' that separates the path from its tag list, or npos.
inline size_t find_separator(const std::string& line) {
    const auto last = line.rfind('=');
    if (last == std::string::npos) return std::string::npos;
    if (last > 0 && std::isspace(static_cast<unsigned char>(line[last - 1]))) return last;

    const std::string rhs = trim(line.substr(last + 1));
    // A path continues after '=' only through '/' or '.'; a bare word is a tag list.
    if (rhs.find('/') == std::string::npos && rhs.find('.') == std::string::npos) return last;
    return std::string::npos;
}

// Virtual paths are compared against fs::path::generic_string(), so a Windows-style
// separator in the list would never match and the file would be silently left out.
inline std::string normalize_path(std::string path) {
    std::replace(path.begin(), path.end(), '\\', '/');
    while (path.rfind("./", 0) == 0) path.erase(0, 2);
    return path;
}

} // namespace detail

// Loads a file list. Fails with a "path:line: reason" message on an empty path, a
// duplicate path, an absolute path or one that escapes upwards: a whitelist that
// silently drops or duplicates an entry would publish an incomplete release.
inline bool load(const std::string& path, std::vector<Entry>& out, std::string& err) {
    out.clear();
    std::ifstream ifs(casvfs::fsutf8::path_from_utf8(path), std::ios::binary);
    if (!ifs) {
        err = "cannot read file list: " + path;
        return false;
    }

    std::set<std::string> seen;
    std::string raw;
    size_t line_no = 0;
    while (std::getline(ifs, raw)) {
        ++line_no;
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();
        const std::string line = detail::trim(raw);
        if (line.empty() || line[0] == '#') continue;

        const std::string where = path + ":" + std::to_string(line_no) + ": ";
        Entry entry;
        const size_t sep = detail::find_separator(line);
        if (sep == std::string::npos) {
            entry.path = line;
        } else {
            entry.path = detail::trim(line.substr(0, sep));
            entry.tags = detail::split_tags(line.substr(sep + 1));
        }

        if (entry.path.empty()) {
            err = where + "empty virtual path";
            return false;
        }
        entry.path = detail::normalize_path(std::move(entry.path));
        if (entry.path.empty()) {
            err = where + "empty virtual path";
            return false;
        }
        const bool absolute       = entry.path[0] == '/';
        // "C:/x" and "C:x" are not absolute on Windows (no root directory), but the packer
        // would still let them replace the input directory. Reject any drive or UNC prefix.
        const bool drive_prefixed =
            entry.path.size() >= 2 && std::isalpha(static_cast<unsigned char>(entry.path[0])) &&
            entry.path[1] == ':';
        const bool unc_prefixed = entry.path.rfind("//", 0) == 0;
        const bool trailing_parent =
            entry.path.size() >= 3 && entry.path.compare(entry.path.size() - 3, 3, "/..") == 0;
        const bool escapes = absolute || drive_prefixed || unc_prefixed || trailing_parent ||
                             entry.path == ".." ||
                             entry.path.rfind("../", 0) == 0 ||
                             entry.path.find("/../") != std::string::npos;
        if (escapes) {
            err = where + "path must stay inside --in (no absolute path, no \"..\"): " +
                  entry.path;
            return false;
        }
        if (!seen.insert(entry.path).second) {
            err = where + "duplicate virtual path: " + entry.path;
            return false;
        }
        out.push_back(std::move(entry));
    }
    if (out.empty()) {
        err = "file list is empty: " + path;
        return false;
    }
    return true;
}

// Tag selection for a pack run: which entries of a file list to keep. The three lists are
// comma separated on the command line (`--tags a,b`, `--tag-prefix ch --exclude-tags hd`)
// and are matched against the tags the list assigned to each file.
struct TagFilter {
    std::vector<std::string> tags;     // exact names; any match keeps the file
    std::vector<std::string> prefixes; // a tag starting with one of these keeps the file
    std::vector<std::string> excludes; // a tag matching one of these globs drops the file
    // Applied to entries the list left untagged, exactly like the packer will: otherwise
    // `--tags core` would silently skip every untagged file.
    std::string default_tag = "core";

    bool empty() const { return tags.empty() && prefixes.empty() && excludes.empty(); }
};

namespace detail {

// 'a, b ,c' -> {'a','b','c'}; empty entries are dropped.
inline std::vector<std::string> split_csv(const std::string& raw) {
    std::vector<std::string> out;
    size_t start = 0;
    while (true) {
        const size_t comma = raw.find(',', start);
        const std::string piece = trim(raw.substr(start, comma == std::string::npos
                                                            ? std::string::npos
                                                            : comma - start));
        if (!piece.empty()) out.push_back(piece);
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return out;
}

// Shell-style match with '*' and '?'. Tag names are short identifiers, so the bracket
// expressions fnmatch also supports are not worth carrying here.
inline bool glob_match(const char* pattern, const char* text) {
    const char* star = nullptr;
    const char* resume = nullptr;
    while (*text) {
        if (*pattern == '?' || *pattern == *text) {
            ++pattern;
            ++text;
        } else if (*pattern == '*') {
            star = pattern++;
            resume = text;
        } else if (star != nullptr) {
            pattern = star + 1;
            text = ++resume;
        } else {
            return false;
        }
    }
    while (*pattern == '*') ++pattern;
    return *pattern == '\0';
}

inline const std::vector<std::string>& effective_tags(const std::vector<std::string>& tags,
                                                      const std::string& default_tag) {
    static const std::vector<std::string> kNone{};
    if (!tags.empty()) return tags;
    // A one-element static is enough for the untagged case and avoids allocating per entry.
    static thread_local std::vector<std::string> fallback;
    fallback.assign(1, default_tag);
    return default_tag.empty() ? kNone : fallback;
}

} // namespace detail

// Keeps the entries the filter selects. `dropped` (optional) receives how many were
// removed, so a front-end can report it instead of quietly packing less than expected.
inline std::vector<Entry> apply_tag_filter(const std::vector<Entry>& entries,
                                           const TagFilter& filter,
                                           size_t* dropped = nullptr) {
    std::vector<Entry> kept;
    kept.reserve(entries.size());
    size_t removed = 0;
    for (const auto& entry : entries) {
        const auto& tags = detail::effective_tags(entry.tags, filter.default_tag);
        bool include = filter.tags.empty() && filter.prefixes.empty();
        for (const auto& tag : tags) {
            if (include) break;
            for (const auto& want : filter.tags) {
                if (tag == want) { include = true; break; }
            }
            if (include) break;
            for (const auto& prefix : filter.prefixes) {
                if (tag.rfind(prefix, 0) == 0) { include = true; break; }
            }
        }
        bool exclude = false;
        for (const auto& tag : tags) {
            for (const auto& pattern : filter.excludes) {
                if (detail::glob_match(pattern.c_str(), tag.c_str())) { exclude = true; break; }
            }
            if (exclude) break;
        }
        if (include && !exclude) {
            kept.push_back(entry);
        } else {
            ++removed;
        }
    }
    if (dropped != nullptr) *dropped = removed;
    return kept;
}

} // namespace file_list
