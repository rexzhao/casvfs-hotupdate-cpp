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

// Compression backend name. zstd is a hard dependency, so this is a constant rather than a build
// question; it stays a function because the CLI prints it in a header line.
const char* active_codec_name() noexcept;

// Returns the name of the codec a payload with these flags names but this implementation does not
// know, or nullptr when it can be decoded. Naming it beats the alternative, which was "the manifest
// is missing or does not match" pointing at the network instead of at the codec.
const char* missing_codec_name(uint8_t flags) noexcept;

} // namespace casvfs
