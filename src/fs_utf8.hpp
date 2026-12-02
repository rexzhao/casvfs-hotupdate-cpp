#pragma once
// Path conversion for a library whose public surface speaks UTF-8.
//
// The problem this exists for: on Windows a narrow std::string handed to std::ifstream, to
// std::filesystem, or to the ...A Win32 calls is interpreted in the ANSI code page, not
// UTF-8. A user whose profile directory is C:\Users\张三 then gets silent failures - files
// that "do not exist", volumes that cannot be created - while everything works on a machine
// with an ASCII user name. Nothing in the code says UTF-8, so nothing converts it.
//
// std::filesystem::u8path() is deliberately not used: MinGW's libstdc++ converts through the
// current locale, which throws "Cannot convert character sequence" for a non-ASCII path
// unless the program has installed a UTF-8 locale. Converting with MultiByteToWideChar and
// building the path from std::wstring has no locale dependency at all.
//
// Rules for this file:
//   * path_from_utf8() is the only way a std::string becomes a path here.
//   * Win32 calls use the W variants with wide strings.
//   * Nothing changes on POSIX: a path is UTF-8 bytes already.
#include <filesystem>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace casvfs {
namespace fsutf8 {

#if defined(_WIN32)
// UTF-8 -> UTF-16 for the W APIs. An empty result means the input was not valid UTF-8,
// which callers treat as "cannot open", never as "empty path".
//
// MB_ERR_INVALID_CHARS is essential: without it MultiByteToWideChar silently substitutes
// U+FFFD for malformed bytes, so a corrupted path would be "converted" into a different,
// valid-looking path and the caller would open the wrong file instead of failing.
inline std::wstring wide_from_utf8(const std::string& utf8) {
    if (utf8.empty()) return std::wstring{};
    const int needed = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                             static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return std::wstring{};
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    const int written = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                              static_cast<int>(utf8.size()), wide.data(),
                                              needed);
    if (written != needed) return std::wstring{};
    return wide;
}

inline std::string utf8_from_wide(const std::wstring& wide) {
    if (wide.empty()) return std::string{};
    const int needed = ::WideCharToMultiByte(CP_UTF8, 0, wide.data(),
                                             static_cast<int>(wide.size()), nullptr, 0,
                                             nullptr, nullptr);
    if (needed <= 0) return std::string{};
    std::string utf8(static_cast<size_t>(needed), '\0');
    const int written = ::WideCharToMultiByte(CP_UTF8, 0, wide.data(),
                                              static_cast<int>(wide.size()), utf8.data(),
                                              needed, nullptr, nullptr);
    if (written != needed) return std::string{};
    return utf8;
}
#endif

// UTF-8 -> native path. An invalid sequence yields an empty path, which every caller then
// reports as "cannot open" instead of opening something unrelated.
inline std::filesystem::path path_from_utf8(const std::string& utf8) {
#if defined(_WIN32)
    const std::wstring wide = wide_from_utf8(utf8);
    if (wide.empty() && !utf8.empty()) return std::filesystem::path{};
    return std::filesystem::path(wide);
#else
    return std::filesystem::path(utf8);
#endif
}

inline std::filesystem::path path_from_utf8(const char* utf8) {
    return path_from_utf8(std::string(utf8 == nullptr ? "" : utf8));
}

// Already a path: the caller built it from one of the overloads above (or from a listing),
// so it must not be reinterpreted as ANSI. This overload exists so a call site does not have
// to know which case it is in.
inline const std::filesystem::path& path_from_utf8(const std::filesystem::path& p) {
    return p;
}

// Native path -> UTF-8, for anything that hands a path back to the API.
inline std::string utf8_from_path(const std::filesystem::path& p) {
#if defined(_WIN32)
    return utf8_from_wide(p.wstring());
#else
    return p.string();
#endif
}

} // namespace fsutf8
} // namespace casvfs
