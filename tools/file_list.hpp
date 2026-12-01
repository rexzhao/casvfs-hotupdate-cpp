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
    std::ifstream ifs(path, std::ios::binary);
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
        const bool trailing_parent =
            entry.path.size() >= 3 && entry.path.compare(entry.path.size() - 3, 3, "/..") == 0;
        const bool escapes = absolute || trailing_parent || entry.path == ".." ||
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

} // namespace file_list
