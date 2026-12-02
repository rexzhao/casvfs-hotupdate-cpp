#pragma once
// Command-line arguments as UTF-8.
//
// Windows hands a narrow main() the ANSI code page, not UTF-8, so `casvfs_cli pack --out
// D:\中文\cdn` arrives already mangled. The library parses every path it is given as UTF-8,
// so those bytes cannot be rescued later - the tool has to convert them at the boundary.
//
// After this call the whole program speaks UTF-8, which is also what makes
// fsutf8::path_from_utf8() correct for the tool's own file operations.
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace cli_utf8 {

#if defined(_WIN32)
// ANSI (the code page main() received) -> UTF-8. An argument that is not valid in the
// current code page is passed through unchanged rather than dropped.
inline std::string ansi_to_utf8(const std::string& in) {
    if (in.empty()) return in;
    const int wide_len = ::MultiByteToWideChar(CP_ACP, 0, in.data(),
                                               static_cast<int>(in.size()), nullptr, 0);
    if (wide_len <= 0) return in;
    std::wstring wide(static_cast<size_t>(wide_len), L'\0');
    if (::MultiByteToWideChar(CP_ACP, 0, in.data(), static_cast<int>(in.size()), wide.data(),
                              wide_len) != wide_len) {
        return in;
    }
    const int utf8_len = ::WideCharToMultiByte(CP_UTF8, 0, wide.data(),
                                               static_cast<int>(wide.size()), nullptr, 0,
                                               nullptr, nullptr);
    if (utf8_len <= 0) return in;
    std::string utf8(static_cast<size_t>(utf8_len), '\0');
    if (::WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                              utf8.data(), utf8_len, nullptr, nullptr) != utf8_len) {
        return in;
    }
    return utf8;
}
#endif

// Rewrites argv in place from `storage` and returns a pointer array the old code can keep
// using. `storage` must outlive the returned pointers, so the caller keeps it in main().
inline char** to_utf8(int argc, char** argv, std::vector<std::string>& storage) {
    storage.clear();
    storage.reserve(static_cast<size_t>(argc) + 1);
    for (int i = 0; i < argc; ++i) {
#if defined(_WIN32)
        storage.push_back(ansi_to_utf8(argv[i] == nullptr ? "" : argv[i]));
#else
        // POSIX arguments are bytes the caller chose; the library treats them as UTF-8 and
        // they already are.
        storage.push_back(argv[i] == nullptr ? std::string{} : std::string(argv[i]));
#endif
    }
    static thread_local std::vector<char*> pointers;
    pointers.clear();
    pointers.reserve(storage.size() + 1);
    for (auto& s : storage) pointers.push_back(s.data());
    pointers.push_back(nullptr);
    return pointers.data();
}

} // namespace cli_utf8
