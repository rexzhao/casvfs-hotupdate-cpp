#include "transform_plugin.hpp"

#include <cstring>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#include <unistd.h>
#endif

namespace casvfs_cli {

namespace {

const char* kEntrySymbol = "casvfs_transform_entry";

std::string last_load_error() {
#if defined(_WIN32)
    const DWORD code = GetLastError();
    if (code == 0) return "unknown error";
    char* text = nullptr;
    const DWORD n = FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), reinterpret_cast<char*>(&text), 0,
        nullptr);
    std::string out = (n != 0 && text != nullptr) ? std::string(text, n) : std::string();
    if (text != nullptr) LocalFree(text);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
    if (out.empty()) out = "error " + std::to_string(code);
    return out;
#else
    const char* e = dlerror();
    return e != nullptr ? std::string(e) : std::string("unknown error");
#endif
}

void* open_library(const std::string& path) {
#if defined(_WIN32)
    // Convert UTF-8 path (e.g. from executable_directory() or CLI argv) to UTF-16 so non-ASCII
    // directories work regardless of the Windows ANSI code page. Keep flags=0 so relative paths
    // stay valid and the plugin's co-located dependencies follow normal Windows search rules.
    if (path.empty()) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                      path.data(), static_cast<int>(path.size()), nullptr, 0);
    if (n <= 0) return nullptr;
    std::wstring wide(static_cast<size_t>(n), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                            path.data(), static_cast<int>(path.size()), wide.data(), n) <= 0) {
        return nullptr;
    }
    return reinterpret_cast<void*>(LoadLibraryExW(wide.c_str(), nullptr, 0));
#else
    return dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
#endif
}

void close_library(void* h) {
    if (h == nullptr) return;
#if defined(_WIN32)
    FreeLibrary(reinterpret_cast<HMODULE>(h));
#else
    dlclose(h);
#endif
}

void* find_symbol(void* h, const char* name) {
#if defined(_WIN32)
    return reinterpret_cast<void*>(
        GetProcAddress(reinterpret_cast<HMODULE>(h), name));
#else
    return dlsym(h, name);
#endif
}

}  // namespace

const char* transform_library_name() {
#if defined(_WIN32)
    return "casvfs_transform.dll";
#elif defined(__APPLE__)
    return "libcasvfs_transform.dylib";
#else
    return "libcasvfs_transform.so";
#endif
}

std::string executable_directory() {
#if defined(_WIN32)
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return std::string();
        if (n < buf.size()) {
            buf.resize(n);
            break;
        }
        buf.resize(buf.size() * 2);
    }
    const size_t slash = buf.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return std::string();
    buf.resize(slash);
    // Wide to UTF-8 by hand: the library's converter is an internal header the CLI does not
    // include, and duplicating six lines beats widening the CLI's include path for one caller.
    if (buf.empty()) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, buf.c_str(), static_cast<int>(buf.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, buf.c_str(), static_cast<int>(buf.size()), out.data(), n,
                        nullptr, nullptr);
    return out;
#else
    char buf[4096];
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return std::string();
    std::string s(buf, static_cast<size_t>(n));
    const size_t slash = s.find_last_of('/');
    return slash == std::string::npos ? std::string() : s.substr(0, slash);
#endif
}

std::unique_ptr<TransformPlugin> TransformPlugin::load(const std::string& path,
                                                       const std::string& options,
                                                       std::string& reason) {
    void* h = open_library(path);
    if (h == nullptr) {
        reason = "cannot load " + path + ": " + last_load_error();
        return nullptr;
    }

    auto fail = [&](const std::string& why) -> std::unique_ptr<TransformPlugin> {
        reason = path + ": " + why;
        close_library(h);
        return nullptr;
    };

    using entry_fn = const char* (*)(const char*, casvfs_transform_v1*);
    void* sym = find_symbol(h, kEntrySymbol);
    if (sym == nullptr) return fail("missing export " + std::string(kEntrySymbol));

    // The reinterpret_cast below is the one place the loader trusts a signature it cannot check.
    // The version string returned by the entry point is what makes it safe: a plugin built
    // against a different table layout returns a different string and is refused before any
    // function pointer is used.
    auto entry = reinterpret_cast<entry_fn>(sym);
    casvfs_transform_v1 table{};
    const char* abi = entry(CASVFS_TRANSFORM_ABI, &table);
    if (abi == nullptr) return fail("entry point returned no ABI string");
    if (std::strcmp(abi, CASVFS_TRANSFORM_ABI) != 0) {
        return fail("ABI mismatch: plugin speaks " + std::string(abi) + ", this host speaks " +
                    CASVFS_TRANSFORM_ABI);
    }
    if (table.open == nullptr || table.apply == nullptr || table.free_buffer == nullptr ||
        table.close == nullptr) {
        return fail("entry point left a null function pointer");
    }

    std::unique_ptr<TransformPlugin> p(new TransformPlugin());
    p->handle_ = h;
    p->table_  = table;
    p->path_   = path;

    // One path for both "options given" and "no options": the header promises the plugin that
    // `err` is writable and NUL-terminated, so handing it a null pointer in the no-options case
    // would crash any plugin that follows that contract. Only the options pointer itself varies.
    //
    // The failure branch deliberately does *not* clean up by hand. `p` owns handle_ and ctx_, and
    // returning nullptr destroys it exactly once - which is what closes the library and the
    // context. Doing either explicitly here as well double-frees both.
    std::vector<char> err(512, '\0');
    casvfs_transform_ctx* ctx = nullptr;
    if (table.open(options.empty() ? nullptr : options.c_str(), &ctx, err.data(), err.size()) != 0) {
        // The ABI promises `err` is NUL-terminated by the host on return; enforce it here so a
        // plugin that fills all errlen bytes cannot trigger an out-of-bounds read.
        err.back() = '\0';
        // A failed open may still have allocated; close() has to tolerate that, and the ABI says
        // so. Storing it on `p` is what lets the destructor release it.
        p->ctx_ = ctx;
        reason = path + ": " + (err[0] != '\0' ? err.data() : "open() failed");
        return nullptr;
    }
    p->ctx_ = ctx;
    return p;
}

TransformPlugin::~TransformPlugin() {
    if (table_.close != nullptr) table_.close(ctx_);
    ctx_ = nullptr;
    close_library(handle_);
    handle_ = nullptr;
}

bool TransformPlugin::apply(const std::string& vpath, std::vector<uint8_t>& data,
                            std::string& err) {
    uint8_t* out = nullptr;
    size_t outlen = 0;
    char buf[512] = {0};

    const int32_t rc = table_.apply(ctx_, vpath.c_str(), data.empty() ? nullptr : data.data(),
                                    data.size(), &out, &outlen, buf, sizeof(buf));
    buf[sizeof(buf) - 1] = '\0';
    switch (rc) {
        case CASVFS_TRANSFORM_CHANGED: {
            if (out == nullptr && outlen != 0) {
                err = "transform plugin returned CHANGED with a null buffer";
                return false;
            }
            data.assign(out, out + outlen);
            table_.free_buffer(out);
            stats_.changed.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        case CASVFS_TRANSFORM_UNCHANGED:
            // A plugin that allocates and then says "unchanged" is a plugin bug; release it so
            // the leak does not accumulate over a 200 000-file release.
            if (out != nullptr) table_.free_buffer(out);
            stats_.unchanged.fetch_add(1, std::memory_order_relaxed);
            return true;
        case CASVFS_TRANSFORM_REJECT:
            if (out != nullptr) table_.free_buffer(out);
            stats_.rejected.fetch_add(1, std::memory_order_relaxed);
            err = vpath + ": " + (buf[0] != '\0' ? buf : "the transform rejected this file");
            return false;
        default:
            if (out != nullptr) table_.free_buffer(out);
            err = vpath + ": transform failed (" + std::to_string(rc) + ")" +
                  (buf[0] != '\0' ? ": " + std::string(buf) : std::string());
            return false;
    }
}

}  // namespace casvfs_cli