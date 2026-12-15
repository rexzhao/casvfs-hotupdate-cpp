// Compression: the encoder half of the codec.
//
// Split out of codec.cpp for the same reason as manifest_seal.cpp - casvfs_shared links the
// decompressor-only zstd amalgamation, so any translation unit that calls ZSTD_compress* would
// fail to link there. Keeping the encoder in its own file makes that failure immediate and
// legible instead of a mystery at runtime when a packer-only path gets pulled in.

#include "casvfs/codec.hpp"

#include <zstd.h>

#include <vector>

namespace casvfs {

CompressResult smart_compress(const uint8_t* raw, size_t raw_len, int level) {
    CompressResult res{};
    if (raw_len == 0) {
        res.flags = 0;
        return res;
    }

    const size_t bound = ZSTD_compressBound(raw_len);
    std::vector<uint8_t> comp(bound);
    const size_t csize = ZSTD_compress(comp.data(), comp.size(), raw, raw_len, level);
    // zstd legitimately returns >= raw_len on incompressible input; the raw form below is smaller,
    // so it wins. This is the only fallback: one encoder, one flag value.
    if (!ZSTD_isError(csize) && csize < raw_len) {
        comp.resize(csize);
        res.payload = std::move(comp);
        res.flags   = static_cast<uint8_t>(kChunkFlagCompressed | kChunkCodecZstd);
        return res;
    }
    res.payload.assign(raw, raw + raw_len);
    res.flags = 0;
    return res;
}

} // namespace casvfs
