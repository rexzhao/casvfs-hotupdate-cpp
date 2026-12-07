#pragma once
// UnityFS (ArchiveStorageHeader) parsing and decoding over an in-memory buffer.
//
// Used through tools/ab_rewrite.cpp, so there is exactly one parser and one decode path in the
// tree. Nothing here touches the filesystem: the caller owns the bytes in both directions.
//
// Wire format reference: Unity 2019.4.25f1
//   Runtime/VirtualFileSystem/ArchiveFileSystem/ArchiveStorageHeader.{h,cpp}
//   Runtime/VirtualFileSystem/ArchiveFileSystem/ArchiveStorageCreator.cpp
//   Runtime/VirtualFileSystem/ArchiveFileSystem/ArchiveStorageReader.cpp
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace abx {

constexpr uint8_t kAlign = 16;
// Sanity caps. A UnityFS block is normally 128 KB (chunk-based) or one solid stream; these
// only exist so a corrupt u32 length field cannot turn into a 4 GB allocation.
constexpr uint32_t kMaxBlockPlain = 256u * 1024u * 1024u;
// The decompressed blocksInfo is a node array; a real one is a few MB at most. Bounding it keeps
// a four-byte header field from becoming a four-gigabyte allocation.
constexpr uint32_t kMaxBlocksInfoBytes = 64u * 1024u * 1024u;
// Each node costs 20 bytes on the wire, so the count is bounded by the bytes actually present.
constexpr size_t   kNodeWireBytes = 20;

enum CompressionType : uint32_t {
    kCompressNone = 0,
    kCompressLzma = 1,
    kCompressLz4 = 2,
    kCompressLz4HC = 3,
};

enum ArchiveFlags : uint32_t {
    kArchiveCompressionTypeMask = (1u << 6) - 1,
    kArchiveBlocksAndDirectoryInfoCombined = 1u << 6,
    kArchiveBlocksInfoAtTheEnd = 1u << 7,
    kArchiveOldWebPluginCompatibility = 1u << 8,
};

enum BlockFlags : uint16_t {
    kStorageBlockCompressionTypeMask = (1u << 6) - 1,
    kStorageBlockStreamed = 1u << 6,
};

enum NodeFlags : uint32_t {
    kNodeDirectory = 1u,
    kNodeDeleted = 2u,
    kNodeSerializedFile = 4u,
};

const char* CompressionName(uint32_t type);

struct Block {
    uint32_t uncompressedSize = 0;
    uint32_t compressedSize = 0;
    uint16_t flags = 0;
    uint32_t Compression() const { return flags & kStorageBlockCompressionTypeMask; }
};

struct Node {
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t flags = 0;
    std::string path;
};

struct Bundle {
    std::string signature;
    uint32_t version = 0;
    std::string webVersion;
    std::string minRevision;
    uint64_t size = 0;
    uint32_t compressedBlocksInfoSize = 0;
    uint32_t uncompressedBlocksInfoSize = 0;
    uint32_t flags = 0;

    uint64_t headerSize = 0;
    uint64_t blocksInfoOffset = 0;
    uint64_t dataOffset = 0;

    uint8_t uncompressedDataHash[16] = {};
    std::vector<Block> blocks;
    std::vector<Node> nodes;
    std::string infoTail;  // bytes after the block/node lists inside blocksInfo

    uint32_t BlocksInfoCompression() const { return flags & kArchiveCompressionTypeMask; }
    bool HasDirectory() const { return (flags & kArchiveBlocksAndDirectoryInfoCombined) != 0; }
    bool HasInfoAtEnd() const { return (flags & kArchiveBlocksInfoAtTheEnd) != 0; }

    bool AnyCompressedBlock() const {
        for (const auto& b : blocks) {
            if ((b.flags & kStorageBlockCompressionTypeMask) != kCompressNone) return true;
        }
        return false;
    }
    uint64_t PlainDataSize() const {
        uint64_t t = 0;
        for (const auto& b : blocks) t += b.uncompressedSize;
        return t;
    }
};

// True when the buffer starts with the UnityFS signature. Cheap enough to call before any
// allocation, which is what lets the rewrite API answer NotABundle without touching a 50 MB
// non-bundle file.
bool LooksLikeUnityFS(const uint8_t* in, size_t len);

// Header + blocksInfo only. Reads no data blocks, so it stays cheap for `probe`.
// `err` is human-readable and only meaningful when the call returns false.
bool Parse(const uint8_t* in, size_t len, Bundle& out, std::string& err,
           bool* unsupported = nullptr);

// Concatenated decoded payload of every storage block (the "data section" as Unity sees it).
// Solid LZMA archives are decoded as one stream, LZ4/LZ4HC/None per block.
bool DecodePayload(const uint8_t* in, size_t len, const Bundle& b, std::vector<uint8_t>& out,
                   std::string& err);

// Writes the same bundle with every storage block stored raw, laid out exactly as
// ArchiveStorageCreator does when compression is not beneficial. `rawBlocksInfo` maps to the
// CLI's `--blocksinfo raw|keep`; keep re-compresses directoryInfo with LZ4HC like Unity does.
//
// Deterministic: no timestamps, no randomness, no paths - the same input and options always
// produce byte-identical output.
bool SerializeUncompressed(const uint8_t* in, size_t len, const Bundle& b, bool rawBlocksInfo,
                           std::vector<uint8_t>& out, std::string& err);

}  // namespace abx
