// A deliberately trivial transform plugin, built only to exercise the loader.
//
// The loader is the part of the plugin arrangement that ships in this repository, so it is also
// the part that has to be covered by this repository's tests. Everything interesting about the
// ABI happens on the boundary - a mismatched version, a null function pointer, a plugin that
// fails to open, a plugin that allocates and then says "unchanged" - and none of that is reachable
// without a real shared library to load.
//
// The behaviour is selected through the options string rather than through several builds, so one
// .so covers every case:
//
//   ""            change nothing (UNCHANGED); open() succeeds
//   "upper"       uppercase ASCII, report CHANGED
//   "reject"      report TRANSFORM_REJECT with a message
//   "error"       return a negative code (plugin-internal failure)
//   "leak-then-unchanged"  allocate a buffer, claim UNCHANGED (the loader must free it)
//   "fail-open"   open() returns non-zero after writing to err
//   "fail-open-silent"  open() returns non-zero without writing to err
//
// Two additional exports exist purely to fool the loader: this file is compiled twice, once
// normally and once with DUMMY_MISSING_SYMBOL to omit casvfs_transform_entry, and once with
// DUMMY_NULL_POINTER / DUMMY_BAD_ABI in separate builds driven by the test's build rules.

#include "casvfs/casvfs_transform.h"

#include <cctype>
#include <cstring>
#include <new>
#include <string>

namespace {

struct Ctx {
    std::string mode;
};

// The ABI promises `err` is writable and at least one byte. This deliberately does NOT check for
// null: a plugin is entitled to trust that promise, and a host that passes null would crash it.
// Being strict here is the point - a defensive helper would hide the host's bug.
void PutErr(char* err, size_t errlen, const char* msg) {
    std::strncpy(err, msg, errlen - 1);
    err[errlen - 1] = '\0';
}

[[maybe_unused]] int32_t DoOpen(const char* options, casvfs_transform_ctx** out, char* err, size_t errlen) {
    if (out == nullptr) {
        PutErr(err, errlen, "null output");
        return 1;
    }
    const char* opt = options != nullptr ? options : "";

    // ALWAYS_FAIL_OPEN exists so the no-options path can be driven into open() failure. Without
    // it, every fixture fails only when given options, and "no options + failure" - the case where
    // a host that passed a null error buffer would crash a strict plugin - is unreachable.
#ifdef DUMMY_ALWAYS_FAIL_OPEN
    PutErr(err, errlen, "always fails, options or not");
    return 1;
#endif
    if (std::strcmp(opt, "fail-open") == 0) {
        PutErr(err, errlen, "asked to fail");
        return 1;
    }
    if (std::strcmp(opt, "fail-open-silent") == 0) {
        // No message: the loader has to supply a fallback rather than show an empty reason.
        return 1;
    }
    if (std::strcmp(opt, "fail-open-nonul") == 0) {
        // Deliberately fill the entire error buffer with non-NUL bytes to test host termination.
        std::memset(err, 'E', errlen);
        return 1;
    }

    Ctx* ctx = new (std::nothrow) Ctx();
    if (ctx == nullptr) {
        PutErr(err, errlen, "out of memory");
        return 1;
    }
    ctx->mode = opt;
    *out = reinterpret_cast<casvfs_transform_ctx*>(ctx);
    return 0;
}

[[maybe_unused]] void DoClose(casvfs_transform_ctx* raw) { delete reinterpret_cast<Ctx*>(raw); }

// All four are unused in the DUMMY_MISSING_SYMBOL build, which deliberately exports no entry
// point at all; [[maybe_unused]] keeps -Wextra quiet there without weakening it anywhere else.
[[maybe_unused]] void DoFree(uint8_t* p) { delete[] p; }

[[maybe_unused]] int32_t DoApply(casvfs_transform_ctx* raw, const char* vpath, const uint8_t* in, size_t inlen,
                uint8_t** out, size_t* outlen, char* err, size_t errlen) {
    if (out != nullptr) *out = nullptr;
    if (outlen != nullptr) *outlen = 0;
    if (raw == nullptr || out == nullptr || outlen == nullptr) return -1;

    const Ctx* ctx = reinterpret_cast<const Ctx*>(raw);
    const std::string& mode = ctx->mode;

    if (mode == "upper") {
        uint8_t* buf = new (std::nothrow) uint8_t[inlen == 0 ? 1 : inlen];
        if (buf == nullptr) return -2;
        for (size_t i = 0; i < inlen; ++i) {
            buf[i] = static_cast<uint8_t>(
                std::toupper(static_cast<unsigned char>(in[i])));
        }
        *out = buf;
        *outlen = inlen;
        return CASVFS_TRANSFORM_CHANGED;
    }
    if (mode == "reject") {
        PutErr(err, errlen, "refused on purpose");
        return CASVFS_TRANSFORM_REJECT;
    }
    if (mode == "reject-nonul") {
        std::memset(err, 'R', errlen);
        return CASVFS_TRANSFORM_REJECT;
    }
    if (mode == "error") {
        PutErr(err, errlen, "internal failure on purpose");
        return -42;
    }
    if (mode == "leak-then-unchanged") {
        // A plugin bug the loader has to survive: allocate, then claim nothing changed.
        uint8_t* junk = new (std::nothrow) uint8_t[16];
        *out = junk;
        *outlen = 16;
        return CASVFS_TRANSFORM_UNCHANGED;
    }

    (void)vpath;
    (void)in;
    (void)inlen;
    return CASVFS_TRANSFORM_UNCHANGED;
}

}  // namespace

extern "C" {
// A plugin that reports a version this host does not speak must be refused before any of its
// function pointers are called.
#ifdef DUMMY_BAD_ABI
#define DUMMY_ABI "casvfs-transform/999"
#else
#define DUMMY_ABI CASVFS_TRANSFORM_ABI
#endif

#ifndef DUMMY_MISSING_SYMBOL
CASVFS_TRANSFORM_API const char* casvfs_transform_entry(const char* host_abi,
                                                        casvfs_transform_v1* table) {
    if (table == nullptr) return nullptr;
    if (host_abi == nullptr || std::strcmp(host_abi, CASVFS_TRANSFORM_ABI) != 0) return nullptr;

#ifdef DUMMY_NULL_POINTER
    // Everything filled except free_buffer: the loader must reject the table rather than hand
    // back an object that would crash on the first transformed file.
    table->open        = &DoOpen;
    table->apply       = &DoApply;
    table->free_buffer = nullptr;
    table->close       = &DoClose;
#else
    table->open        = &DoOpen;
    table->apply       = &DoApply;
    table->free_buffer = &DoFree;
    table->close       = &DoClose;
#endif
    return DUMMY_ABI;
}
#endif  // DUMMY_MISSING_SYMBOL
}