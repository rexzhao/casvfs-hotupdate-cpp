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
//
// The check is byte-level and deliberately std::filesystem-free. Going through fs::path made the
// answer depend on the platform twice over: on Windows path_from_utf8() returns an empty path for
// input that is not valid UTF-8, so every component check passed trivially and "../../\xff/x" was
// accepted; on POSIX that same string is just bytes and "C:/x" has no root name, so a release
// could name a drive-qualified path on one platform and not the other. What a wire format calls a
// path cannot depend on where it is read.

#include <cstddef>
#include <cstdint>
#include <string>

namespace casvfs {

// Long enough for any path the packer emits, short enough to bound the allocation a hostile
// envelope can ask for by declaring many of them.
constexpr uint32_t kMaxVirtualPathBytes = 4096u;

namespace detail {

// Strict UTF-8: no overlong forms, no surrogate halves, nothing above U+10FFFF. The wire is UTF-8
// by contract, and a reader that accepted anything else would be validating a string no filesystem
// agrees with.
inline bool is_valid_utf8(const std::string& s) {
    size_t i = 0;
    const size_t n = s.size();
    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        size_t follow = 0;
        uint32_t cp = 0;
        if ((c & 0xE0) == 0xC0) {
            follow = 1;
            cp = c & 0x1Fu;
        } else if ((c & 0xF0) == 0xE0) {
            follow = 2;
            cp = c & 0x0Fu;
        } else if ((c & 0xF8) == 0xF0) {
            follow = 3;
            cp = c & 0x07u;
        } else {
            return false; // a continuation byte, or a 5/6-byte form
        }
        if (i + follow >= n) return false; // truncated sequence
        for (size_t k = 1; k <= follow; ++k) {
            const unsigned char cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        // Overlong encodings, UTF-16 surrogate halves and out-of-range code points are all valid
        // byte sequences that no string API round-trips.
        if ((follow == 1 && cp < 0x80) || (follow == 2 && cp < 0x800) ||
            (follow == 3 && cp < 0x10000)) {
            return false;
        }
        if (cp >= 0xD800 && cp <= 0xDFFF) return false;
        if (cp > 0x10FFFF) return false;
        i += follow + 1;
    }
    return true;
}

} // namespace detail

inline bool is_valid_virtual_path(const std::string& path) {
    if (path.empty() || path.size() > kMaxVirtualPathBytes) return false;
    // A NUL cannot appear in a name from any filesystem, and it silently truncates wherever the
    // path crosses a `const char*` boundary, so it is rejected before it can become two paths.
    if (path.find('\0') != std::string::npos) return false;
    // Control characters cannot come from a real file name, and they make log lines and shell
    // arguments lie about what was opened.
    for (const char ch : path) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7F) return false;
    }
    if (!detail::is_valid_utf8(path)) return false;
    // Always a normalized, relative, '/'-separated path: that is what the packer writes, and it
    // is what every lookup compares against.
    if (path.front() == '/' || path.back() == '/') return false;
    if (path.find('\\') != std::string::npos) return false;
    if (path.find("//") != std::string::npos) return false;
    // "C:/x" and "C:x" are drive-qualified on Windows and plain names elsewhere. A release that
    // named one of them would mean something different depending on who reads it, so neither is
    // accepted anywhere.
    if (path.size() >= 2 && path[1] == ':' &&
        ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'))) {
        return false;
    }
    // ".." is rejected on the raw components, not after normalization: "a/../b" must not become
    // the acceptable "b", because then two strings name the same file and every set/map keyed on
    // the path starts disagreeing.
    size_t start = 0;
    while (start <= path.size()) {
        const size_t slash = path.find('/', start);
        const size_t end = (slash == std::string::npos) ? path.size() : slash;
        const std::string part = path.substr(start, end - start);
        if (part == "." || part == "..") return false;
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    return true;
}

} // namespace casvfs