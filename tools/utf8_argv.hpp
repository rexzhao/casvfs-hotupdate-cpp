#pragma once
// Command-line arguments as UTF-8.
//
// Windows hands a narrow main() the ANSI code page, not UTF-8, so `casvfs_cli pack --out
// D:\中文\cdn` arrives already mangled. The library parses every path it is given as UTF-8,
// so those bytes cannot be rescued later - the tool has to convert them at the boundary.
//
// Converting the ANSI bytes back is not enough: a character outside the system code page was
// already replaced by '?' before main() ran, and no conversion can recover it. The process
// command line is therefore read as UTF-16 (GetCommandLineW) and rebuilt, with the ANSI path
// kept only as a fallback.
//
// After this the whole program speaks UTF-8, which is also what makes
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
#include <shellapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "shell32.lib")
#endif
#endif

namespace cli_utf8 {

// Owns the storage behind a char** that the rest of main() can keep using.
struct Args {
    std::vector<std::string> storage;
    std::vector<char*>       pointers;

    int  argc() const { return static_cast<int>(pointers.empty() ? 0 : pointers.size() - 1); }
    char** argv() { return pointers.empty() ? nullptr : pointers.data(); }
};

// Shared by both platforms: storage -> the char** the caller keeps using.
inline void finish(Args& args) {
    args.pointers.clear();
    args.pointers.reserve(args.storage.size() + 1);
    for (auto& s : args.storage) args.pointers.push_back(s.data());
    args.pointers.push_back(nullptr);
}

#if defined(_WIN32)

// UTF-16 -> UTF-8. Returns false when the conversion cannot be done at all.
inline bool wide_to_utf8(const wchar_t* wide, std::string& out) {
    if (wide == nullptr) {
        out.clear();
        return true;
    }
    const int len = ::WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 0) return false;
    std::string buf(static_cast<size_t>(len), '\0');
    if (::WideCharToMultiByte(CP_UTF8, 0, wide, -1, buf.data(), len, nullptr, nullptr) != len) {
        return false;
    }
    if (!buf.empty() && buf.back() == '\0') buf.pop_back(); // WideCharToMultiByte counts it
    out = std::move(buf);
    return true;
}

// ANSI -> UTF-8, the fallback when the wide command line is unavailable. An argument that is
// not valid in the current code page is passed through unchanged rather than dropped.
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
    std::string utf8;
    if (!wide_to_utf8(wide.c_str(), utf8)) return in;
    return utf8;
}

inline Args from_process(int argc, char** argv) {
    Args args;
    int wide_argc = 0;
    LPWSTR* wide = ::CommandLineToArgvW(::GetCommandLineW(), &wide_argc);
    if (wide != nullptr && wide_argc > 0) {
        args.storage.reserve(static_cast<size_t>(wide_argc));
        bool ok = true;
        for (int i = 0; i < wide_argc; ++i) {
            std::string arg;
            if (!wide_to_utf8(wide[i], arg)) {
                ok = false;
                break;
            }
            args.storage.push_back(std::move(arg));
        }
        ::LocalFree(wide);
        if (ok) {
            finish(args);
            return args;
        }
        args.storage.clear();
    }
    for (int i = 0; i < argc; ++i) {
        args.storage.push_back(ansi_to_utf8(argv[i] == nullptr ? "" : argv[i]));
    }
    finish(args);
    return args;
}

#else

// POSIX arguments are bytes the caller chose; the library treats them as UTF-8 and they
// already are.
inline Args from_process(int argc, char** argv) {
    Args args;
    args.storage.reserve(static_cast<size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        args.storage.push_back(argv[i] == nullptr ? std::string{} : std::string(argv[i]));
    }
    finish(args);
    return args;
}

#endif

} // namespace cli_utf8
