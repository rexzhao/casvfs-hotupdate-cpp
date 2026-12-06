#include "casvfs/codec.hpp"

#include <zstd.h>

namespace casvfs {

namespace {

// Chunk flags carry one bit for "compressed" and two bits for which codec produced it, so the
// raw fallback needs no codec at all and zstd is the only compressed form. A chunk that zstd
// cannot shrink is stored as-is with flags = 0, which is why incompressible content costs a few
// bytes of framing and nothing more.

} // namespace

const char* active_codec_name() noexcept { return "zstd"; }

const char* missing_codec_name(uint8_t flags) noexcept {
    if ((flags & kChunkFlagCompressed) == 0) return nullptr;
    // zstd is a hard build dependency now, so a compressed chunk always names a codec this
    // binary has. The function stays because a pack written by another tool could carry a codec
    // id nobody implements, and naming it beats "the manifest does not match".
    const uint8_t codec = flags & kChunkFlagCodecMask;
    return codec == kChunkCodecZstd ? nullptr : "unknown";
}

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

bool smart_decompress(const uint8_t* payload, size_t payload_len,
                      uint8_t flags, size_t expected_raw_len,
                      std::vector<uint8_t>& out_raw, size_t max_raw_len) {
    // The decoder sizes its output buffer from `expected_raw_len` before inspecting a single byte
    // of the payload. That number comes from the wire, i.e. from something a mirror or a corrupted
    // disk can choose, so it is bounded rather than trusted - otherwise a 16-byte chunk claiming
    // 4 GiB is an OOM that needs no key at all, since key_id 0 is the public envelope key.
    //
    // The bound is the caller's because the two payloads differ by 4x: a chunk is capped at
    // kMaxChunkRawBytes, an envelope's file table at kMaxEnvelopePlainBytes.
    if (expected_raw_len == 0 || expected_raw_len > max_raw_len) return false;

    if ((flags & kChunkFlagCompressed) == 0) {
        if (payload_len != expected_raw_len) return false;
        out_raw.assign(payload, payload + payload_len);
        return true;
    }

    if ((flags & kChunkFlagCodecMask) != kChunkCodecZstd) {
        out_raw.clear();
        return false;
    }
    out_raw.resize(expected_raw_len);
    const size_t dsize = ZSTD_decompress(out_raw.data(), expected_raw_len, payload, payload_len);
    if (ZSTD_isError(dsize) || dsize != expected_raw_len) {
        out_raw.clear();
        return false;
    }
    return true;
}

} // namespace casvfs
