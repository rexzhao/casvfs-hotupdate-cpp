#include "casvfs/codec.hpp"
#include <algorithm>
#include <cstring>

// Two different questions, deliberately two names:
//   CASVFS_USE_ZSTD  - this build *writes* zstd (the default; -DCASVFS_USE_ZSTD=0 opts out)
//   CASVFS_ZSTD_AVAILABLE - this build *can decode* zstd, which only holds when it can write it,
//                           because libzstd is one library. The LZ77 decoder stays compiled in
//                           either way so packs from before the switch remain readable.
#if defined(CASVFS_USE_ZSTD)
#include <zstd.h>
#define CASVFS_ZSTD_AVAILABLE 1
#endif

namespace casvfs {

namespace {

// ============================================================================
// Built-in zero-dependency fast LZ77 block codec (LZ4-style token framing)
// Used automatically when libzstd is not linked; smart fallback guarantees
// compressed output is always strictly smaller than raw input.
// ============================================================================
constexpr size_t kHashLog    = 14;
constexpr size_t kHashSize   = 1u << kHashLog;
constexpr size_t kMinMatch   = 4;
constexpr size_t kMaxDist    = 65535;
constexpr size_t kMFLimit    = 12;

inline uint32_t read_u32(const uint8_t* p) noexcept {
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t hash4(uint32_t v) noexcept {
    return (v * 2654435761u) >> (32u - kHashLog);
}

// The built-in LZ77 encoder is the fallback for builds without zstd, so it is the *encoder*
// that goes away once zstd is available; its decoder is compiled unconditionally, because
// packs written before the codec switch still contain LZ77 chunks and a client that cannot
// read the previous release is not a client.
[[maybe_unused]] bool lz77_compress(const uint8_t* src, size_t src_len,
                                    std::vector<uint8_t>& out) {
    out.clear();
    if (src_len < kMFLimit + 4) return false;
    out.reserve(src_len);

    std::vector<uint32_t> table(kHashSize, 0);
    size_t anchor = 0;
    size_t ip = 0;
    const size_t limit = src_len - kMFLimit;
    const size_t match_limit = src_len - 5;

    auto emit_len = [&](size_t extra) {
        while (extra >= 255) {
            out.push_back(255);
            extra -= 255;
        }
        out.push_back(static_cast<uint8_t>(extra));
    };

    while (ip < limit) {
        const uint32_t h = hash4(read_u32(src + ip));
        const uint32_t ref_pos = table[h];
        table[h] = static_cast<uint32_t>(ip);

        if (ref_pos >= ip || (ip - ref_pos) > kMaxDist ||
            read_u32(src + ref_pos) != read_u32(src + ip)) {
            ++ip;
            continue;
        }

        // Extend match
        size_t match_len = kMinMatch;
        while (ip + match_len < match_limit &&
               src[ref_pos + match_len] == src[ip + match_len]) {
            ++match_len;
        }

        const size_t lit_len = ip - anchor;
        const size_t ml_code = match_len - kMinMatch;
        const uint8_t token = static_cast<uint8_t>(
            (std::min<size_t>(lit_len, 15) << 4) | std::min<size_t>(ml_code, 15));
        out.push_back(token);
        if (lit_len >= 15) emit_len(lit_len - 15);
        if (lit_len > 0) out.insert(out.end(), src + anchor, src + anchor + lit_len);

        const uint16_t dist = static_cast<uint16_t>(ip - ref_pos);
        out.push_back(static_cast<uint8_t>(dist & 0xFFu));
        out.push_back(static_cast<uint8_t>((dist >> 8) & 0xFFu));
        if (ml_code >= 15) emit_len(ml_code - 15);

        ip += match_len;
        anchor = ip;

        // Early abort if already >= raw size (smart fallback will pick raw anyway)
        if (out.size() >= src_len) return false;
    }

    // Trailing literals
    const size_t lit_len = src_len - anchor;
    const uint8_t token = static_cast<uint8_t>(std::min<size_t>(lit_len, 15) << 4);
    out.push_back(token);
    if (lit_len >= 15) emit_len(lit_len - 15);
    if (lit_len > 0) out.insert(out.end(), src + anchor, src + src_len);

    return out.size() < src_len;
}

[[maybe_unused]] bool lz77_decompress(const uint8_t* src, size_t src_len,
                     size_t expected_raw_len, std::vector<uint8_t>& out) {
    out.clear();
    out.reserve(expected_raw_len);
    size_t ip = 0;

    while (ip < src_len) {
        const uint8_t token = src[ip++];
        size_t lit_len = (token >> 4) & 0x0Fu;
        if (lit_len == 15) {
            while (true) {
                if (ip >= src_len) return false;
                uint8_t b = src[ip++];
                if (b > (expected_raw_len - out.size()) || lit_len > (expected_raw_len - out.size()) - b) {
                    return false;
                }
                lit_len += b;
                if (b != 255) break;
            }
        }
        if (lit_len > src_len - ip) return false;
        if (lit_len > expected_raw_len - out.size()) return false;
        out.insert(out.end(), src + ip, src + ip + lit_len);
        ip += lit_len;

        if (ip == src_len) break; // Final literal sequence ends the block

        if (2 > src_len - ip) return false;
        const uint16_t dist = static_cast<uint16_t>(src[ip]) |
                              (static_cast<uint16_t>(src[ip + 1]) << 8);
        ip += 2;
        if (dist == 0 || dist > out.size()) return false;

        size_t match_len = (token & 0x0Fu) + kMinMatch;
        if ((token & 0x0Fu) == 15) {
            while (true) {
                if (ip >= src_len) return false;
                uint8_t b = src[ip++];
                if (b > (expected_raw_len - out.size()) || match_len > (expected_raw_len - out.size()) - b) {
                    return false;
                }
                match_len += b;
                if (b != 255) break;
            }
        }
        if (match_len > expected_raw_len - out.size()) return false;
        const size_t copy_start = out.size() - dist;
        for (size_t i = 0; i < match_len; ++i) {
            out.push_back(out[copy_start + i]);
        }
    }
    return out.size() == expected_raw_len;
}

} // namespace

const char* active_codec_name() noexcept {
#if defined(CASVFS_USE_ZSTD)
    return "zstd";
#else
    return "builtin-lz77";
#endif
}

const char* missing_codec_name(uint8_t flags) noexcept {
    if ((flags & kChunkFlagCompressed) == 0) return nullptr;
    const uint8_t codec = flags & kChunkFlagCodecMask;
    if (codec == kChunkCodecLz77) return nullptr;
#if defined(CASVFS_ZSTD_AVAILABLE)
    (void)codec;
    return nullptr;
#else
    return codec == kChunkCodecZstd ? "zstd" : "unknown";
#endif
}

CompressResult smart_compress(const uint8_t* raw, size_t raw_len, int level) {
    CompressResult res{};
    if (raw_len == 0) {
        res.flags = 0;
        return res;
    }

    // Exactly one encoder per build, written as one either/or so an input can never produce
    // two different flags depending on build options. Decoding is a separate question (see
    // smart_decompress): the LZ77 decoder stays compiled in even here.
#if defined(CASVFS_ZSTD_AVAILABLE)
    {
        const size_t bound = ZSTD_compressBound(raw_len);
        std::vector<uint8_t> comp(bound);
        const size_t csize = ZSTD_compress(comp.data(), comp.size(), raw, raw_len, level);
        // zstd can legitimately return >= raw_len on incompressible data; the raw fallback
        // below is smaller, so it wins in that case.
        if (!ZSTD_isError(csize) && csize < raw_len) {
            comp.resize(csize);
            res.payload = std::move(comp);
            res.flags   = static_cast<uint8_t>(kChunkFlagCompressed | kChunkCodecZstd);
            return res;
        }
    }
#else
    (void)level;
    {
        std::vector<uint8_t> comp;
        if (lz77_compress(raw, raw_len, comp) && comp.size() < raw_len) {
            res.payload = std::move(comp);
            res.flags   = static_cast<uint8_t>(kChunkFlagCompressed | kChunkCodecLz77);
            return res;
        }
    }
#endif

    // Smart fallback: incompressible chunk stored raw (flags bit0 = 0)
    res.payload.assign(raw, raw + raw_len);
    res.flags = 0;
    return res;
}

bool smart_decompress(const uint8_t* payload, size_t payload_len,
                      uint8_t flags, size_t expected_raw_len,
                      std::vector<uint8_t>& out_raw, size_t max_raw_len) {
    // Every decompression path funnels through here, and both backends size their output buffer
    // from `expected_raw_len` before inspecting a single byte of the payload. That number comes
    // from the wire, i.e. from something a mirror or a corrupted disk can choose, so it is
    // bounded rather than trusted - otherwise a 16-byte chunk claiming 4 GiB is an OOM that needs
    // no key at all, since key_id 0 is the public envelope key.
    //
    // The bound is the caller's because the two payloads differ by 4x: a chunk is capped at
    // kMaxChunkRawBytes, an envelope's file table at kMaxEnvelopePlainBytes. This used to hardcode
    // the chunk cap here, which silently made any release whose envelope plaintext grew past it
    // unopenable - sealed fine by the packer, refused by every client.
    if (expected_raw_len == 0 || expected_raw_len > max_raw_len) return false;
    if ((flags & kChunkFlagCompressed) == 0) {
        if (payload_len != expected_raw_len) return false;
        out_raw.assign(payload, payload + payload_len);
        return true;
    }

    const uint8_t codec = flags & kChunkFlagCodecMask;
    if (codec == kChunkCodecLz77) {
        return lz77_decompress(payload, payload_len, expected_raw_len, out_raw);
    }
#if defined(CASVFS_ZSTD_AVAILABLE)
    if (codec == kChunkCodecZstd) {
        out_raw.resize(expected_raw_len);
        const size_t dsize = ZSTD_decompress(out_raw.data(), expected_raw_len, payload, payload_len);
        if (ZSTD_isError(dsize) || dsize != expected_raw_len) {
            out_raw.clear();
            return false;
        }
        return true;
    }
#endif
    out_raw.clear();
    return false;
}

} // namespace casvfs
