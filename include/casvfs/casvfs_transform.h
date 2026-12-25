// Runtime-loadable content transform plugin.
//
// The packer reads source files and, before chunking them, offers each one to a plugin. The
// plugin decides what bytes get stored: it may rewrite them (decrypt a wrapped asset bundle,
// expand a compressed container, normalise a format) or leave them alone. Nothing about *what*
// the transform does lives in this repository - that belongs to whoever builds the plugin, and
// a project with no use for one simply ships without the DLL.
//
// Loading is opt-in: the CLI loads a plugin only when --transform-dll names its path. Without
// that flag every file is packed exactly as it sits on disk, even if a plugin file happens to sit
// next to the CLI. The path can have any name; the reference build produces:
//
//     casvfs_transform.dll      (Windows)
//     libcasvfs_transform.so    (Linux)
//     libcasvfs_transform.dylib (macOS)
//
// Once named, a plugin that fails to load is an error rather than a silent fallback to raw bytes.
//
// ABI rules, because the plugin is a separate binary from the CLI:
//
//   * Every function is `extern "C"` and uses only fixed-width integers, C strings and raw
//     pointers. No std::string, no std::vector, no bool (C++ bool's size is not ABI).
//   * Memory crossing the boundary is allocated by one side and freed by the same side. The
//     plugin allocates the transformed buffer and frees it through casvfs_transform_free; the
//     CLI never calls free() on plugin memory.
//   * Error text is written into a caller-provided buffer, never returned as a pointer.
//   * The version string must be exactly CASVFS_TRANSFORM_ABI. Anything else is refused rather
//     than probed: a mismatched vtable is a crash, not a fallback.
//
// The CLI calls casvfs_transform_apply from many threads at once. Implementations must either be
// internally synchronised or keep all state on the stack.

#ifndef CASVFS_TRANSFORM_H
#define CASVFS_TRANSFORM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Visibility of the one symbol a plugin exports. Both branches matter: a plugin built with
// -fvisibility=hidden (which is what this project's own build uses, and a reasonable default for
// any shared library) exports nothing without an explicit attribute, and the failure looks like
// "the DLL is fine but the entry point is missing".
#if defined(_WIN32)
#ifdef CASVFS_TRANSFORM_BUILD
#define CASVFS_TRANSFORM_API __declspec(dllexport)
#else
#define CASVFS_TRANSFORM_API
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define CASVFS_TRANSFORM_API __attribute__((visibility("default")))
#else
#define CASVFS_TRANSFORM_API
#endif

// Bumped whenever the signatures below change. The host refuses a mismatch.
#define CASVFS_TRANSFORM_ABI "casvfs-transform/1"

// What apply() decided about a file.
enum {
    // The plugin produced different bytes; *out/*outlen describe them.
    CASVFS_TRANSFORM_CHANGED   = 0,
    // The file was not the plugin's business, or was already in its output form. The caller
    // packs the original bytes and *out stays null.
    CASVFS_TRANSFORM_UNCHANGED = 1,
    // The file claimed to be transformable but is damaged. The packer refuses to ship it,
    // because a half-decrypted bundle only breaks later, on a player's device.
    CASVFS_TRANSFORM_REJECT    = 2
};

// Opaque per-run state. Created once, used from many threads, destroyed once.
struct casvfs_transform_ctx;

// Called once before any apply(). `options` is the raw value of --transform-options and may be
// null or empty. Return 0 on success, non-zero on failure; on failure write a message into
// `err` (which the caller sizes; it is always at least 1 byte and always NUL-terminated by the
// host on return, so writing up to errlen-1 bytes is safe).
typedef int32_t (*casvfs_transform_open_fn)(const char* options, struct casvfs_transform_ctx** out,
                                            char* err, size_t errlen);

// Called once after the last apply(). Must tolerate being called after a failed open with a
// null context.
typedef void (*casvfs_transform_close_fn)(struct casvfs_transform_ctx* ctx);

// The transform itself.
//
//   vpath  - forward-slash path inside the release, used for routing (a plugin can match on
//            a directory prefix or a file suffix). Never null.
//   in     - file bytes as read from disk. Never null when inlen > 0.
//   out    - receives the plugin-allocated result buffer. Only written for
//            CASVFS_TRANSFORM_CHANGED.
//   outlen - receives its length.
//
// Returns one of the CASVFS_TRANSFORM_* values, or a negative number on an internal error (in
// which case the host aborts the run rather than guess). `err` is written for REJECT and for
// negative returns.
//
// Must be a pure function of (ctx-built-once config, vpath, in): the packer reuses chunks from
// the previous release when a file's source digest is unchanged, so the same input has to
// produce the same output across runs.
typedef int32_t (*casvfs_transform_apply_fn)(struct casvfs_transform_ctx* ctx, const char* vpath,
                                             const uint8_t* in, size_t inlen, uint8_t** out,
                                             size_t* outlen, char* err, size_t errlen);

// Frees a buffer the plugin handed out through apply(). Passing null is a no-op.
typedef void (*casvfs_transform_free_fn)(uint8_t* p);

// The plugin's one required export. Fills the table with its function pointers, all of which
// must be non-null, and returns a pointer to CASVFS_TRANSFORM_ABI. Returning anything else -
// including null - makes the host refuse the plugin and report why.
//
// `host_abi` lets a plugin built for a newer host fail fast instead of being called with a
// shorter table than it expects.
typedef struct casvfs_transform_v1 {
    casvfs_transform_open_fn  open;
    casvfs_transform_apply_fn apply;
    casvfs_transform_free_fn  free_buffer;
    casvfs_transform_close_fn close;
} casvfs_transform_v1;

CASVFS_TRANSFORM_API const char* casvfs_transform_entry(const char* host_abi,
                                                        casvfs_transform_v1* table);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // CASVFS_TRANSFORM_H