#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace casvfs {

struct FastCdcConfig {
    uint32_t min_size = 32u * 1024u;   // 32 KB
    uint32_t avg_size = 128u * 1024u;  // 128 KB
    uint32_t max_size = 512u * 1024u;  // 512 KB
    uint32_t norm_level = 2;           // Dual-mask normalization bits (MaskS / MaskL)
};

struct ChunkSpan {
    uint64_t offset = 0;
    uint32_t length = 0;
};

class FastCdcChunker {
public:
    explicit FastCdcChunker(const FastCdcConfig& cfg = FastCdcConfig{});

    // Returns the length of the next chunk in data[0..len)
    size_t next_cut(const uint8_t* data, size_t len) const noexcept;

    // Splits an in-memory buffer into ChunkSpans
    std::vector<ChunkSpan> chunk_buffer(const uint8_t* data, size_t len) const;

    // Streaming file chunker: reads from file path and invokes callback(offset, data, len)
    bool chunk_file(const std::string& file_path,
                    const std::function<bool(uint64_t, const uint8_t*, size_t)>& cb) const;

    const FastCdcConfig& config() const noexcept { return cfg_; }

private:
    FastCdcConfig cfg_;
    uint64_t mask_s_ = 0; // Stricter mask for [min_size, avg_size)
    uint64_t mask_l_ = 0; // Looser mask for [avg_size, max_size)
};

} // namespace casvfs
