#pragma once
// Validation of the relative, '/'-separated virtual paths the format stores.
//
// Two places take a path string off the wire and both have to agree on what one looks like:
// a manifest's FileEntry::virtual_path (which a host turns into a local file when it exports)
// and a patch's tombstone list (which is matched against those paths). A manifest reader used
// to skip the check entirely, which is the interesting case: a path like "../../boot.ini" or
// "\evil" cannot be produced by the packer, and a host that joins it onto its own directory
// writes outside it. An embedded NUL is the quieter one - it truncates at the C ABI boundary, so
// the lookup and the listing disagree about the same file.

#include "fs_utf8.hpp"

#include <filesystem>
#include <string>

namespace casvfs {

// Long enough for any path the packer emits, short enough to bound the allocation a hostile
// envelope can ask for by declaring many of them.
constexpr uint32_t kMaxVirtualPathBytes = 4096u;

namespace detail {
namespace fs = std::filesystem;
} // namespace detail

inline bool is_valid_virtual_path(const std::string& path) {
    using namespace detail;
    if (path.empty() || path.size() > kMaxVirtualPathBytes) return false;
    // A NUL cannot appear in a name from any filesystem, and it silently truncates wherever the
    // path crosses a `const char*` boundary, so it is rejected before it can become two paths.
    if (path.find('\0') != std::string::npos) return false;
    // Always a normalized, relative, '/'-separated path: that is what the packer writes, and it
    // is what every lookup compares against.
    if (path.front() == '/' || path.back() == '/') return false;
    if (path.find('\\') != std::string::npos) return false;
    if (path.find("//") != std::string::npos) return false;
    // ".." is rejected on the raw parts, not after normalization: "a/../b" must not become the
    // acceptable "b", because then two strings name the same file and every set/map keyed on the
    // path starts disagreeing.
    const fs::path as_path = fsutf8::path_from_utf8(path);
    if (as_path.is_absolute() || as_path.has_root_name() || as_path.has_root_directory()) {
        return false;
    }
    for (const auto& part : as_path) {
        if (part == "..") return false;
        if (part == ".") return false;
    }
    return true;
}

} // namespace casvfs
