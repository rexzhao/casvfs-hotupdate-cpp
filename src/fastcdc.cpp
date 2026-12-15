#include "casvfs/fastcdc.hpp"
#include "casvfs/types.hpp"
#include "fs_utf8.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>

namespace casvfs {

namespace {

// Deterministic 256-entry 64-bit Gear hash table (SplitMix64 seeded with fixed constant)
const std::array<uint64_t, 256>& gear_table() noexcept {
    static const std::array<uint64_t, 256> kTable = []() {
        std::array<uint64_t, 256> t{};
        uint64_t x = 0x5A3C9F1B7E2D4081ULL;
        for (size_t i = 0; i < 256; ++i) {
            x += 0x9E3779B97F4A7C15ULL;
            uint64_t z = x;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            t[i] = z ^ (z >> 31);
        }
        return t;
    }();
    return kTable;
}

// Compute log2(avg_size) rounded down
uint32_t floor_log2(uint32_t v) noexcept {
    uint32_t bits = 0;
    while (v > 1u) {
        v >>= 1;
        ++bits;
    }
    return bits;
}

// Build a bitmask with `ones` high/distributed bits set (FastCDC mask layout)
uint64_t make_fastcdc_mask(uint32_t bits) noexcept {
    if (bits == 0) return 0;
    if (bits >= 64) return ~uint64_t(0);
    // Spread mask bits across the upper portion of the 64-bit Gear fingerprint
    // so (fp & mask) == 0 has probability 2^(-bits).
    uint64_t mask = 0;
    for (uint32_t i = 0; i < bits; ++i) {
        mask |= (uint64_t(1) << (63u - i));
    }
    return mask;
}

} // namespace

FastCdcChunker::FastCdcChunker(const FastCdcConfig& cfg) : cfg_(cfg) {
    // Every step is clamped in 64-bit: `min_size * 2` wraps to zero for a large enough
    // minimum, and a zero max_size makes next_cut() return 0 forever - chunk_buffer() would
    // loop without progress and chunk_file() would silently report an empty chunking run.
    // Capped at the client's own limit, not a generous round number. A chunk larger than
    // kMaxChunkRawBytes cannot be read back: the reader rejects the whole shard that carries it,
    // so a --max above this used to produce packs that pack fine and fail to open.
    constexpr uint32_t kCeil = kMaxChunkRawBytes;
    if (cfg_.min_size == 0) cfg_.min_size = 32u * 1024u;
    cfg_.min_size = std::min(cfg_.min_size, kCeil);
    if (cfg_.avg_size < cfg_.min_size) {
        cfg_.avg_size = static_cast<uint32_t>(std::min<uint64_t>(
            static_cast<uint64_t>(cfg_.min_size) * 2u, kCeil));
    }
    cfg_.avg_size = std::min(cfg_.avg_size, kCeil);
    if (cfg_.max_size < cfg_.avg_size) {
        cfg_.max_size = static_cast<uint32_t>(std::min<uint64_t>(
            static_cast<uint64_t>(cfg_.avg_size) * 2u, kCeil));
    }
    cfg_.max_size = std::min(cfg_.max_size, kCeil);

    const uint32_t avg_bits = floor_log2(cfg_.avg_size);
    // norm_level sits on top of avg_bits, so an oversized value would also wrap when the
    // two are added; make_fastcdc_mask() treats >= 64 as "always cut".
    const uint32_t nc = std::min(cfg_.norm_level, 32u);
    mask_s_ = make_fastcdc_mask(avg_bits + nc > 64u ? 64u : avg_bits + nc);
    mask_l_ = make_fastcdc_mask(avg_bits > nc ? (avg_bits - nc) : 1u);
}

size_t FastCdcChunker::next_cut(const uint8_t* data, size_t len) const noexcept {
    if (len <= cfg_.min_size) {
        return len;
    }
    const auto& gear = gear_table();
    size_t max_len = std::min<size_t>(len, cfg_.max_size);
    size_t normal_len = std::min<size_t>(max_len, cfg_.avg_size);

    uint64_t fp = 0;
    // Cut-point skipping: start hashing at min_size
    size_t i = cfg_.min_size;

    // Region 1: [min_size, avg_size) with stricter MaskS
    for (; i < normal_len; ++i) {
        fp = (fp << 1) + gear[data[i]];
        if ((fp & mask_s_) == 0) {
            return i + 1;
        }
    }

    // Region 2: [avg_size, max_size) with looser MaskL
    for (; i < max_len; ++i) {
        fp = (fp << 1) + gear[data[i]];
        if ((fp & mask_l_) == 0) {
            return i + 1;
        }
    }

    return max_len;
}

std::vector<ChunkSpan> FastCdcChunker::chunk_buffer(const uint8_t* data, size_t len) const {
    std::vector<ChunkSpan> spans;
    size_t pos = 0;
    while (pos < len) {
        size_t clen = next_cut(data + pos, len - pos);
        spans.push_back(ChunkSpan{static_cast<uint64_t>(pos), static_cast<uint32_t>(clen)});
        pos += clen;
    }
    return spans;
}

bool FastCdcChunker::chunk_file(
    const std::string& file_path,
    const std::function<bool(uint64_t, const uint8_t*, size_t)>& cb) const {
    std::ifstream ifs(fsutf8::path_from_utf8(file_path), std::ios::binary);
    if (!ifs) return false;

    const size_t window_cap = static_cast<size_t>(cfg_.max_size) * 2u;
    std::vector<uint8_t> buf(window_cap);
    size_t valid = 0;
    uint64_t file_offset = 0;
    bool eof = false;

    while (true) {
        if (!eof && valid < cfg_.max_size) {
            ifs.read(reinterpret_cast<char*>(buf.data() + valid),
                     static_cast<std::streamsize>(window_cap - valid));
            // bad() alone misses a read that failed without setting it: a short read that is not
            // at EOF sets failbit only. Treating that as EOF would hand the caller a silently
            // truncated file as its last chunk, so check for "failed and not at the end".
            if (ifs.bad() || (ifs.fail() && !ifs.eof())) {
                return false;
            }
            const std::streamsize got = ifs.gcount();
            if (got > 0) {
                valid += static_cast<size_t>(got);
            }
            if (ifs.eof() || got == 0) {
                eof = true;
            }
        }
        if (valid == 0) break;

        size_t clen = next_cut(buf.data(), valid);
        if (!cb(file_offset, buf.data(), clen)) {
            return false;
        }
        file_offset += clen;
        if (clen < valid) {
            std::memmove(buf.data(), buf.data() + clen, valid - clen);
        }
        valid -= clen;
    }
    return true;
}

} // namespace casvfs
