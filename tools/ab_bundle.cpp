// UnityFS parsing / decoding / uncompressed re-serialisation over memory buffers.
//
// The layout decisions here are transcribed from Unity 2019.4.25f1, so that the output is the
// same byte layout the engine writes for BuildAssetBundleOptions.UncompressedAssetBundle:
//
//   header size            ArchiveStorageHeader::GetHeaderSize()      - 16-byte aligned iff v>=7
//   blocksInfo offset      ArchiveStorageHeader::GetBlocksInfoOffset()
//   data offset            ArchiveStorageHeader::GetDataOffset()
//   block table            ArchiveStorageCreator::StoreChunk()        - compressed == uncompressed
//   directoryInfo packing  ArchiveStorageCreator::CreateAndWriteHeader() - LZ4HC if it shrinks
#include "ab_bundle.hpp"

#include "LzmaDec.h"
#include "lz4.h"
#define LZ4_HC_STATIC_LINKING_ONLY
#include "lz4hc.h"

#include <cstdlib>
#include <cstring>

namespace abx {
namespace {

inline uint32_t RdBE32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t RdBE64(const uint8_t* p) {
    return (uint64_t(RdBE32(p)) << 32) | uint64_t(RdBE32(p + 4));
}
inline uint16_t RdBE16(const uint8_t* p) { return uint16_t((uint16_t(p[0]) << 8) | p[1]); }

inline void WrBE32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
inline void WrBE64(uint8_t* p, uint64_t v) { WrBE32(p, uint32_t(v >> 32)); WrBE32(p + 4, uint32_t(v)); }
inline void WrBE16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }

inline uint64_t Align16(uint64_t v) { return (v + kAlign - 1) & ~uint64_t(kAlign - 1); }

// --- LZMA -----------------------------------------------------------------------------------
// LzmaDec's one-call interface wants an ISzAlloc; malloc/free is what it would do anyway and
// keeps this translation unit free of globals.
void* SzAlloc(ISzAllocPtr, size_t size) { return malloc(size); }
void SzFree(ISzAllocPtr, void* address) { free(address); }
const ISzAlloc kLzmaAlloc = {SzAlloc, SzFree};

// Unity stores the 5-byte LZMA properties header in front of the stream.
bool LzmaDecode(const uint8_t* src, size_t srcLen, uint8_t* dst, size_t dstLen) {
    if (srcLen < LZMA_PROPS_SIZE + 13) return false;
    if (src[0] >= 9 * 5 * 5) return false;
    SizeT destLen = dstLen;
    SizeT srcSize = srcLen - LZMA_PROPS_SIZE;
    ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
    const SRes res = LzmaDecode(dst, &destLen, src + LZMA_PROPS_SIZE, &srcSize, src,
                                LZMA_PROPS_SIZE, LZMA_FINISH_END, &status, &kLzmaAlloc);
    return res == SZ_OK && size_t(destLen) == dstLen;
}

// --- blocksInfo packing ----------------------------------------------------------------------
// ArchiveStorageCreator::CreateAndWriteHeader() always tries LZ4HC on the directory info and
// keeps the raw bytes when compression does not make it smaller. Level 12 is /LZ4HC_CLEVEL_MAX/.
constexpr int kLz4HCLevelMax = 12;

struct PackedInfo {
    std::vector<uint8_t> bytes;
    uint32_t compression = kCompressNone;
};

PackedInfo PackBlocksInfo(const std::vector<uint8_t>& plain, bool tryCompress) {
    PackedInfo r;
    // blocksInfo is a few KB even for a thousand-block bundle, so copying it costs nothing and
    // keeps the caller's plain size available for the uncompressedBlocksInfoSize field.
    r.bytes = plain;
    r.compression = kCompressNone;
    if (!tryCompress || plain.size() < 64) return r;

    std::vector<uint8_t> comp(size_t(LZ4_compressBound(int(plain.size()))));
    const int n = LZ4_compress_HC(reinterpret_cast<const char*>(plain.data()),
                                 reinterpret_cast<char*>(comp.data()), int(plain.size()),
                                 int(comp.size()), kLz4HCLevelMax);
    if (n > 0 && size_t(n) < plain.size()) {
        comp.resize(size_t(n));
        r.bytes.swap(comp);
        r.compression = kCompressLz4HC;
    }
    return r;
}

std::vector<uint8_t> SerializeBlocksInfo(const Bundle& b, const std::vector<Block>& blocks) {
    std::vector<uint8_t> out;
    out.reserve(16 + 4 + blocks.size() * 10 + 4 + b.nodes.size() * 32 + b.infoTail.size());
    out.insert(out.end(), b.uncompressedDataHash, b.uncompressedDataHash + 16);
    uint8_t tmp[20];
    WrBE32(tmp, uint32_t(blocks.size()));
    out.insert(out.end(), tmp, tmp + 4);
    for (const auto& blk : blocks) {
        WrBE32(tmp, blk.uncompressedSize);
        WrBE32(tmp + 4, blk.compressedSize);
        WrBE16(tmp + 8, blk.flags);
        out.insert(out.end(), tmp, tmp + 10);
    }
    if (b.HasDirectory()) {
        WrBE32(tmp, uint32_t(b.nodes.size()));
        out.insert(out.end(), tmp, tmp + 4);
        for (const auto& n : b.nodes) {
            WrBE64(tmp, n.offset);
            WrBE64(tmp + 8, n.size);
            WrBE32(tmp + 16, n.flags);
            out.insert(out.end(), tmp, tmp + 20);
            out.insert(out.end(), n.path.begin(), n.path.end());
            out.push_back(0);
        }
    }
    out.insert(out.end(), b.infoTail.begin(), b.infoTail.end());
    return out;
}

// Decodes one block (or the whole solid stream) straight into `dst`. No intermediate buffer, so
// the peak stays at input + output instead of input + output + payload.
bool DecodeInto(const uint8_t* in, size_t len, const Bundle& b, uint8_t* dst, size_t dstLen,
                std::string& err) {
    if (b.dataOffset > len) {
        err = "data offset beyond end of buffer";
        return false;
    }
    // "Solid" means every block is LZMA in one stream. Looking at blocks[0] alone accepted a
    // bundle that starts with LZMA and then asks for some other codec, and handed the whole
    // payload to the LZMA decoder.
    bool solid = !b.blocks.empty();
    for (const auto& blk : b.blocks) {
        if (blk.Compression() != kCompressLzma) {
            solid = false;
            break;
        }
    }
    if (solid) {
        size_t totalComp = 0;
        for (const auto& blk : b.blocks) {
            // Subtraction, not addition: `totalComp + size` wraps for a crafted pair of sizes and
            // the check then passes while the sum is tiny.
            if (blk.compressedSize > len || totalComp > len - blk.compressedSize) {
                err = "truncated LZMA stream";
                return false;
            }
            totalComp += blk.compressedSize;
        }
        if (b.dataOffset > len || totalComp > len - size_t(b.dataOffset)) {
            err = "truncated LZMA stream";
            return false;
        }
        if (!LzmaDecode(in + b.dataOffset, totalComp, dst, dstLen)) {
            err = "LZMA decode failed";
            return false;
        }
        return true;
    }

    size_t src = size_t(b.dataOffset);
    size_t out = 0;
    for (size_t i = 0; i < b.blocks.size(); ++i) {
        const Block& blk = b.blocks[i];
        // All four bounds are written as subtractions on the remaining room. `src + size > len`
        // wraps when the size is near SIZE_MAX, and a wrapped comparison is how a crafted header
        // turns a "too big" into a "fits".
        if (src > len || blk.compressedSize > len - src) {
            err = "truncated block data at index " + std::to_string(i);
            return false;
        }
        if (out > dstLen || blk.uncompressedSize > dstLen - out) {
            err = "block " + std::to_string(i) + " overruns the payload";
            return false;
        }
        const uint32_t type = blk.Compression();
        if (type == kCompressNone) {
            // Stored blocks must be stored verbatim: compressedSize == uncompressedSize. The old
            // code also took this branch whenever the two sizes merely matched, which silently
            // skipped decompressing an LZ4 block whose output happened to be the same size - and
            // for kCompressNone with a larger compressedSize it memcpy'd past dst.
            if (blk.compressedSize != blk.uncompressedSize) {
                err = "stored block size mismatch at index " + std::to_string(i);
                return false;
            }
            memcpy(dst + out, in + src, blk.compressedSize);
        } else if (type == kCompressLz4 || type == kCompressLz4HC) {
            // LZ4_decompress_safe takes an int; a size above INT_MAX would wrap to a negative
            // length. LZ4_MAX_INPUT_SIZE is the library's own bound.
            if (blk.compressedSize > LZ4_MAX_INPUT_SIZE ||
                blk.uncompressedSize > LZ4_MAX_INPUT_SIZE) {
                err = "block " + std::to_string(i) + " is too large for LZ4";
                return false;
            }
            const int n = LZ4_decompress_safe(reinterpret_cast<const char*>(in + src),
                                              reinterpret_cast<char*>(dst + out),
                                              int(blk.compressedSize), int(blk.uncompressedSize));
            if (n < 0 || size_t(n) != blk.uncompressedSize) {
                err = "LZ4 decode failed at block " + std::to_string(i);
                return false;
            }
        } else {
            err = "unsupported block compression " + std::to_string(type);
            return false;
        }
        src += blk.compressedSize;
        out += blk.uncompressedSize;
    }
    if (out != dstLen) {
        err = "decoded size does not match the block table";
        return false;
    }
    return true;
}

}  // namespace

const char* CompressionName(uint32_t type) {
    switch (type) {
        case kCompressNone: return "None";
        case kCompressLzma: return "LZMA";
        case kCompressLz4: return "LZ4";
        case kCompressLz4HC: return "LZ4HC";
        default: return "Unknown";
    }
}

bool LooksLikeUnityFS(const uint8_t* in, size_t len) {
    static const char kSig[] = "UnityFS";
    return in != nullptr && len > sizeof(kSig) && memcmp(in, kSig, sizeof(kSig) - 1) == 0;
}

bool Parse(const uint8_t* in, size_t len, Bundle& b, std::string& err, bool* unsupported) {
    if (unsupported) *unsupported = false;
    // Parsing fills `b`; it does not merge into it. Without this, reusing one Bundle across two
    // calls (a caller with a loop, an error-recovery retry) accumulated both files' blocks and
    // produced a table that matched neither.
    b = Bundle{};
    if (!LooksLikeUnityFS(in, len)) {
        err = "not a UnityFS bundle";
        return false;
    }

    size_t p = 0;
    auto readCStr = [&](std::string& out) -> bool {
        const size_t start = p;
        while (p < len && in[p] != 0) ++p;
        if (p >= len) {
            err = "unterminated header string";
            return false;
        }
        out.assign(reinterpret_cast<const char*>(in + start), p - start);
        ++p;
        return true;
    };

    if (!readCStr(b.signature)) return false;  // "UnityFS", already verified by LooksLikeUnityFS
    if (p + 4 > len) {
        err = "truncated version";
        return false;
    }
    b.version = RdBE32(in + p);
    p += 4;
    if (!readCStr(b.webVersion)) return false;
    if (!readCStr(b.minRevision)) return false;
    // Written as a remaining-bytes check: p is already <= len here, so the subtraction cannot
    // wrap, while `p + 20` can.
    if (len - p < 8 + 4 + 4 + 4) {
        err = "truncated structured header";
        return false;
    }
    b.size = RdBE64(in + p);
    p += 8;
    b.compressedBlocksInfoSize = RdBE32(in + p);
    p += 4;
    b.uncompressedBlocksInfoSize = RdBE32(in + p);
    p += 4;
    b.flags = RdBE32(in + p);
    p += 4;

    uint64_t raw = 4 + 4 + (b.webVersion.size() + 1) + (b.minRevision.size() + 1) + 8 + 4 + 4 + 4 +
                   (b.signature.size() + 1);
    if (b.flags & kArchiveOldWebPluginCompatibility) raw += 10;
    b.headerSize = (b.version >= 7) ? Align16(raw) : raw;

    if (b.HasInfoAtEnd()) {
        if (b.size < b.compressedBlocksInfoSize) {
            err = "header size smaller than blocksInfo";
            return false;
        }
        b.blocksInfoOffset = b.size - b.compressedBlocksInfoSize;
        b.dataOffset = b.headerSize;
    } else {
        b.blocksInfoOffset = b.headerSize;
        b.dataOffset = b.headerSize + b.compressedBlocksInfoSize;
    }

    if (b.compressedBlocksInfoSize == 0 || b.uncompressedBlocksInfoSize == 0) {
        err = "empty blocksInfo";
        return false;
    }
    // A bound on the decompressed blocksInfo, which is a node array: without one, a 4-byte header
    // field is a request for up to 4 GiB, and `info.resize()` below obeys it.
    if (b.uncompressedBlocksInfoSize > kMaxBlocksInfoBytes) {
        err = "blocksInfo larger than any real bundle";
        return false;
    }
    if (b.blocksInfoOffset > len || b.compressedBlocksInfoSize > len - b.blocksInfoOffset) {
        err = "blocksInfo beyond end of buffer";
        return false;
    }

    std::vector<uint8_t> info;
    const uint8_t* rawInfo = in + b.blocksInfoOffset;
    uint32_t rawInfoSize = b.compressedBlocksInfoSize;
    switch (b.BlocksInfoCompression()) {
        case kCompressNone:
            break;
        case kCompressLz4:
        case kCompressLz4HC: {
            if (rawInfoSize > LZ4_MAX_INPUT_SIZE) {
                err = "blocksInfo too large for LZ4";
                return false;
            }
            info.resize(b.uncompressedBlocksInfoSize);
            const int n = LZ4_decompress_safe(reinterpret_cast<const char*>(rawInfo),
                                              reinterpret_cast<char*>(info.data()),
                                              int(rawInfoSize), int(info.size()));
            if (n < 0 || size_t(n) != info.size()) {
                err = "blocksInfo LZ4 decode failed";
                return false;
            }
            break;
        }
        case kCompressLzma: {
            info.resize(b.uncompressedBlocksInfoSize);
            if (!LzmaDecode(rawInfo, rawInfoSize, info.data(), info.size())) {
                err = "blocksInfo LZMA decode failed";
                return false;
            }
            break;
        }
        default:
            if (unsupported) *unsupported = true;
            err = "unsupported blocksInfo compression " + std::to_string(b.BlocksInfoCompression());
            return false;
    }
    const uint8_t* ip = info.empty() ? rawInfo : info.data();
    const size_t iLen = info.empty() ? size_t(rawInfoSize) : info.size();

    size_t q = 0;
    // Subtraction: `q + n` wraps for a crafted n and the check would then report "fits".
    auto need = [&](size_t n) { return q <= iLen && n <= iLen - q; };
    if (!need(16 + 4)) {
        err = "blocksInfo truncated (hash/count)";
        return false;
    }
    memcpy(b.uncompressedDataHash, ip, 16);
    q += 16;
    const uint32_t nblocks = RdBE32(ip + q);
    q += 4;
    // 10 bytes per entry. Written as a division so the multiply cannot overflow on a 32-bit
    // size_t before the comparison even happens.
    if (nblocks > (iLen - q) / 10) {
        err = "blocksInfo truncated (block table)";
        return false;
    }
    b.blocks.reserve(nblocks);
    for (uint32_t i = 0; i < nblocks; ++i) {
        Block blk;
        blk.uncompressedSize = RdBE32(ip + q);
        q += 4;
        blk.compressedSize = RdBE32(ip + q);
        q += 4;
        blk.flags = RdBE16(ip + q);
        q += 2;
        if (blk.uncompressedSize > kMaxBlockPlain) {
            err = "implausible block size at index " + std::to_string(i);
            return false;
        }
        b.blocks.push_back(blk);
    }
    if (b.HasDirectory()) {
        if (!need(4)) {
            err = "blocksInfo truncated (node count)";
            return false;
        }
        const uint32_t nnodes = RdBE32(ip + q);
        q += 4;
        // reserve() before the bytes are known is the allocation half of a bomb: a 4-byte count
        // can ask for 20 bytes per node that were never sent.
        //
        // Bounded by iLen, not info.size(): for an uncompressed blocksInfo `info` is empty and
        // the payload is rawInfo, so `info.size() - q` underflowed to ~2^64 and the check never
        // fired. Each node also needs its one-byte NUL terminator, hence the +1.
        if (q > iLen || nnodes > (iLen - q) / (kNodeWireBytes + 1)) {
            err = "node count exceeds the blocksInfo payload";
            return false;
        }
        b.nodes.reserve(nnodes);
        for (uint32_t i = 0; i < nnodes; ++i) {
            if (!need(20)) {
                err = "blocksInfo truncated (node)";
                return false;
            }
            Node n;
            n.offset = RdBE64(ip + q);
            q += 8;
            n.size = RdBE64(ip + q);
            q += 8;
            n.flags = RdBE32(ip + q);
            q += 4;
            const size_t start = q;
            while (q < iLen && ip[q] != 0) ++q;
            if (q >= iLen) {
                err = "node path unterminated";
                return false;
            }
            n.path.assign(reinterpret_cast<const char*>(ip + start), q - start);
            ++q;
            b.nodes.push_back(std::move(n));
        }
    }
    b.infoTail.assign(reinterpret_cast<const char*>(ip + q), iLen - q);
    return true;
}

bool DecodePayload(const uint8_t* in, size_t len, const Bundle& b, std::vector<uint8_t>& out,
                   std::string& err) {
    const uint64_t plain = b.PlainDataSize();
    if (plain > size_t(-1)) {
        err = "payload larger than addressable memory";
        return false;
    }
    out.resize(size_t(plain));
    if (plain == 0) return true;
    if (!DecodeInto(in, len, b, out.data(), out.size(), err)) {
        out.clear();
        return false;
    }
    return true;
}

bool SerializeUncompressed(const uint8_t* in, size_t len, const Bundle& b, bool rawBlocksInfo,
                           std::vector<uint8_t>& out, std::string& err) {
    std::vector<Block> plainBlocks;
    plainBlocks.reserve(b.blocks.size());
    for (const auto& blk : b.blocks) {
        Block n;
        n.uncompressedSize = blk.uncompressedSize;
        n.compressedSize = blk.uncompressedSize;  // StoreChunk(): compressed == uncompressed
        n.flags = 0;  // BeginBlock() clears every bit; SetStreamed(false) for a non-solid block
        plainBlocks.push_back(n);
    }

    std::vector<uint8_t> info = SerializeBlocksInfo(b, plainBlocks);
    const bool keepInfoCompressed =
        !rawBlocksInfo && (b.BlocksInfoCompression() == kCompressLz4 ||
                           b.BlocksInfoCompression() == kCompressLz4HC);
    PackedInfo packed = PackBlocksInfo(info, keepInfoCompressed);

    uint64_t dataBytes = 0;
    for (const auto& blk : plainBlocks) dataBytes += blk.compressedSize;
    const uint64_t total = b.headerSize + packed.bytes.size() + dataBytes;
    if (total > size_t(-1)) {
        err = "rewritten bundle larger than addressable memory";
        return false;
    }

    out.assign(size_t(total), 0);
    uint8_t* p = out.data();

    // header, byte for byte as GetHeaderSize()/GetDataOffset() insist
    size_t h = 0;
    memcpy(p + h, b.signature.data(), b.signature.size());
    h += b.signature.size();
    p[h++] = 0;
    WrBE32(p + h, b.version);
    h += 4;
    memcpy(p + h, b.webVersion.data(), b.webVersion.size());
    h += b.webVersion.size();
    p[h++] = 0;
    memcpy(p + h, b.minRevision.data(), b.minRevision.size());
    h += b.minRevision.size();
    p[h++] = 0;
    WrBE64(p + h, total);
    h += 8;
    WrBE32(p + h, uint32_t(packed.bytes.size()));
    h += 4;
    // The plain size, not the packed one: Unity's reader allocates by this and then checks that
    // LZ4 produced exactly that many bytes. Writing the compressed size here made a keep-mode
    // bundle unreadable (and the round-trip harness caught it).
    WrBE32(p + h, uint32_t(info.size()));
    h += 4;
    // Two flag fields have to be rewritten, not one. Clearing only the compression bits leaves
    // kArchiveBlocksInfoAtTheEnd set, which tells the reader the blocksInfo sits after the data -
    // but SerializeUncompressed writes it first. Unity then reads a block header out of payload
    // bytes: the bundle looks structurally fine and fails to load.
    const uint32_t rewritten_flags = (b.flags & ~(kArchiveCompressionTypeMask |
                                                  kArchiveBlocksInfoAtTheEnd)) |
                                     packed.compression;
    WrBE32(p + h, rewritten_flags);
    h += 4;
    if (h > b.headerSize) {
        err = "header does not fit in the aligned header size";
        out.clear();
        return false;
    }
    // header padding is already zero from out.assign()

    if (!packed.bytes.empty()) memcpy(p + b.headerSize, packed.bytes.data(), packed.bytes.size());

    // Decode straight into the output region: no second full-size buffer, so peak memory stays
    // at input + output.
    uint8_t* dataStart = p + b.headerSize + packed.bytes.size();
    if (!DecodeInto(in, len, b, dataStart, size_t(dataBytes), err)) {
        out.clear();
        return false;
    }
    return true;
}

}  // namespace abx
