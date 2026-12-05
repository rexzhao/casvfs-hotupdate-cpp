#pragma once

#include "casvfs/types.hpp"
#include <cstddef>
#include <cstdint>
#include <vector>

namespace casvfs {

struct CompressResult {
    std::vector<uint8_t> payload;
    uint8_t              flags = 0; // bit0=1 compressed, 0=raw; bits 1..2 codec ID
};

// Smart compression with automatic fallback:
// If compressed_size >= raw_size, returns raw bytes with flags = 0.
CompressResult smart_compress(const uint8_t* raw, size_t raw_len, int level = 3);

// Decompresses payload according to flags into out_raw (expected raw_len).
//
// `max_raw_len` is the caller's own ceiling on the decompressed size, and it is required rather
// than defaulted because this decodes two very different things: one chunk, bounded by
// kMaxChunkRawBytes, and a whole envelope's file table, bounded by kMaxEnvelopePlainBytes (four
// times larger). A single constant here cannot serve both - applying the chunk bound to an
// envelope made every sufficiently large release unopenable, and failing to apply any bound makes
// a 16-byte chunk able to request 4 GiB.
bool smart_decompress(const uint8_t* payload, size_t payload_len,
                      uint8_t flags, size_t expected_raw_len,
                      std::vector<uint8_t>& out_raw, size_t max_raw_len);

// Returns active compression backend name ("zstd" or "builtin-lz77").
const char* active_codec_name() noexcept;

// Returns the name of the codec a payload with these flags needs but this build cannot decode,
// or nullptr when it can be decoded. Reported by name on purpose: a client without zstd used to
// surface only "a shard manifest is missing or does not match the root" for a zstd pack, which
// points at the network instead of at the build.
const char* missing_codec_name(uint8_t flags) noexcept;

} // namespace casvfs
