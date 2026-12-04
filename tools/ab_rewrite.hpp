// In-memory UnityFS rewrite: decompress an LZ4/LZ4HC/LZMA asset bundle and hand back the same
// bundle with every storage block stored raw. No files, no temporary files, no second read of
// the input - the caller already has the bytes.
//
// Thread safety: every function here is reentrant. There is no static mutable state, no global
// lock, and the codecs (LZ4, LzmaDec) keep their state on the stack or in caller buffers, so
// N threads can rewrite N different bundles concurrently.
//
// Determinism: output depends only on (input bytes, options). No timestamps, no paths, no
// randomness, no allocation-address dependence. Two runs of the same input are byte-identical,
// which is what the incremental packer's dedup rests on.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

enum class AbRewriteResult {
    NotABundle,    // not UnityFS: caller packs it as-is, this is not an error
    AlreadyPlain,  // already uncompressed: caller packs it as-is (idempotent, bytes untouched)
    Rewritten,     // `out` holds an uncompressed UnityFS
    TooLarge,      // above the caller's limit, not processed
    Unsupported,   // UnityFS but a format we cannot handle (e.g. LZMA with no decoder linked)
    Corrupt,       // decompression or size validation failed
};

struct AbRewriteOptions {
    // true  = store directoryInfo raw (fully self-describing, matches `--blocksinfo raw`)
    // false = re-compress directoryInfo with LZ4HC, mirroring what Unity itself writes
    bool raw_blocks_info = true;
    // 0 = unlimited. Rewriting keeps the input and the output in memory at once, so a caller
    // packing many files in parallel uses this to bound its peak.
    uint64_t max_input_bytes = 0;
};

// Rewrites `in` into `out`.
//
//   * `in` is never modified.
//   * On NotABundle / AlreadyPlain / TooLarge / Unsupported / Corrupt, `out` is left untouched,
//     so a caller can always distinguish "nothing to do" from "here is the result".
//   * `err` is filled for Unsupported and Corrupt only; it is a diagnostic, not a contract.
AbRewriteResult ab_rewrite_memory(const uint8_t* in, size_t len, const AbRewriteOptions& opt,
                                  std::vector<uint8_t>& out, std::string& err);
