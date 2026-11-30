#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace casvfs {

using Hash32 = std::array<uint8_t, 32>;
using Key32 = std::array<uint8_t, 32>;

struct Hash32Hash {
    size_t operator()(const Hash32& h) const noexcept {
        uint64_t v = 0;
        std::memcpy(&v, h.data(), sizeof(v));
        return static_cast<size_t>(v);
    }
};

// Chunk flags bit definitions
constexpr uint8_t kChunkFlagCompressed = 0x01; // bit0: 1=Compressed, 0=Raw
constexpr uint8_t kChunkFlagCodecMask  = 0x06; // bits 1..2: codec ID
constexpr uint8_t kChunkCodecZstd      = 0x00; // 00 = Zstd (when libzstd enabled)
constexpr uint8_t kChunkCodecLz77      = 0x02; // 01 = Built-in zero-dep LZ77 frame codec

// Volume container constants
constexpr uint32_t kVolumeMagic = 0x56534143u; // "CASV" little-endian
constexpr size_t   kVolumeFrameHeaderSize = 44; // Magic(4) + ChunkID(32) + CompLen(4) + CRC32(4)
constexpr uint64_t kDefaultMaxVolumeSize = 256ULL * 1024ULL * 1024ULL; // 256 MB

// Manifest download_plan entry (public / opaque)
struct DownloadPlanEntry {
    Hash32   chunk_id{};       // BLAKE3(ciphertext)
    uint32_t remote_pack_id = 0;
    uint64_t remote_offset  = 0;
    uint32_t comp_len       = 0;
};

// Encrypted envelope holding a group of FileEntries
struct ManifestEnvelope {
    uint32_t             key_id = 0; // 0 = public base key; others = pre-release/event key
    std::string          aad;        // e.g., "v201:key20101"
    std::vector<uint8_t> cipher_blob; // 12B nonce + AEAD(serialized FileEntries, aad) + 16B tag
};

// Single chunk reference inside a FileEntry
struct ChunkRef {
    Hash32   chunk_id{};    // BLAKE3(ciphertext)
    Key32    enc_key{};     // BLAKE3_Keyed(Salt, P)
    uint64_t raw_offset = 0;
    uint32_t raw_len    = 0;
    uint32_t comp_len   = 0;
    uint8_t  flags      = 0;
};

// Decrypted virtual file descriptor
struct FileEntry {
    std::string           virtual_path;
    uint64_t              raw_size = 0;
    Hash32                file_hash{}; // BLAKE3(original plaintext)
    std::vector<ChunkRef> chunks;
};

// Complete version manifest
struct Manifest {
    uint32_t                       version = 0;
    uint32_t                       salt_id = 0;
    std::vector<DownloadPlanEntry> download_plan;
    std::vector<ManifestEnvelope>  envelopes;
};

// Local index record: ChunkID -> (VolID, Offset, CompLen)
struct IndexRecord {
    uint32_t vol_id   = 0;
    uint64_t offset   = 0; // Byte offset of the 44B frame header in vol_XXXX.dat
    uint32_t comp_len = 0;
};

// Merged HTTP Range download request
struct MergedRangeRequest {
    uint32_t                       remote_pack_id = 0;
    uint64_t                       start_offset   = 0;
    uint64_t                       end_offset     = 0; // inclusive byte end (HTTP Range: bytes=start-end)
    std::vector<DownloadPlanEntry> chunks;
};

// GC execution statistics
struct GcStats {
    uint32_t volumes_scanned   = 0;
    uint32_t volumes_deleted   = 0; // DeadRatio == 100%
    uint32_t volumes_compacted = 0; // DeadRatio > threshold
    uint64_t bytes_reclaimed   = 0;
    uint64_t bytes_relocated   = 0;
};

std::string to_hex(const Hash32& h);
bool from_hex(const std::string& hex, Hash32& out);

} // namespace casvfs
