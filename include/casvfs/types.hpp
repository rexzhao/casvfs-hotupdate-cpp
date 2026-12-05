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

// Chunk flags bit definitions. These bits are also written into ManifestEnvelope::plain_flags,
// so a reader that lacks a codec loses more than a chunk: it cannot decrypt a single envelope.
constexpr uint8_t kChunkFlagCompressed = 0x01; // bit0: 1=Compressed, 0=Raw
constexpr uint8_t kChunkFlagCodecMask  = 0x06; // bits 1..2: codec ID
constexpr uint8_t kChunkCodecZstd      = 0x00; // 00 = Zstd
constexpr uint8_t kChunkCodecLz77      = 0x02; // 01 = Built-in zero-dep LZ77 frame codec

// zstd is the default codec on both sides of the wire, so its *decoder* is mandatory; the
// built-in LZ77 encoder is compiled out when zstd is available and only its decoder remains,
// which is what keeps packs written before the switch readable.
constexpr bool kHasZstdCodec =
#if defined(CASVFS_USE_ZSTD)
    true;
#else
    false;
#endif

// Volume container constants
constexpr uint32_t kVolumeMagic = 0x56534143u; // "CASV" little-endian
constexpr size_t   kVolumeFrameHeaderSize = 44; // Magic(4) + ChunkID(32) + CompLen(4) + CRC32(4)
constexpr uint64_t kDefaultMaxVolumeSize = 256ULL * 1024ULL * 1024ULL; // 256 MB

// Per-chunk bit in the plaintext download_plan.
//
// The plan is public by contract (design doc §0.0): it decides transfer, verification and GC for
// a client that has no keys yet, so it can never be encrypted. This bit is the only thing about a
// chunk that a keyless client may learn, and it deliberately says nothing about which file the
// chunk belongs to - only "this one is allowed to arrive early".
constexpr uint8_t kPlanFlagPre = 0x01;

// Manifest download_plan entry (public / opaque for a keyless client)
struct DownloadPlanEntry {
    Hash32   chunk_id{};       // BLAKE3(ciphertext)
    uint32_t remote_pack_id = 0;
    uint64_t remote_offset  = 0;
    uint32_t comp_len       = 0;
    // fmt 6. Set when at least one file carrying the release's pre-tag references this chunk, so
    // a client can pre-download exactly the content the operator decided may arrive before its
    // key does - without being able to tell what it is.
    uint8_t  flags          = 0;
};

// Manifest wire format version. Only the current version is accepted: v1 was slimmed
// away in Step 1 and v2 gained the per-file tag table in Step 2, so an older manifest
// is reported as a version mismatch instead of being parsed.
// See docs/casvfs_tag_and_manifest_v2_design.md.
// 4: the envelope's plain_flags/plain_raw_len are covered by the AEAD AAD. A v3 manifest
// cannot be read any more (the format is bumped rather than kept compatible on purpose).
// 5: FileEntry no longer carries a whole-file BLAKE3 (chunk ids + Poly1305 already
//    authenticate the content, and a per-file hash cost a second pass over every byte).
// 6: the sharded layout is gone (one manifest describes the whole release), download_plan
//    entries carry a flags byte, and the manifest carries named tag-set download profiles.
//    A v5 tree cannot be read any more: the root/shard layer it depends on no longer exists.
constexpr uint32_t kManifestFmtVer = 6u;

// Tag given to a file that the packager did not classify. Clients subscribe to it by
// default, so "no tag" can never mean "never downloaded" (see kDefaultTag below).
inline constexpr const char* kDefaultTag = "core";

// The tag a client subscribes to when it wants content that may arrive before its key does.
//
// It is a subscription in its own right, not a per-file property a client could read: the files
// carrying it are inside envelopes the client may not be able to open, so the only thing it can
// act on is the plaintext kPlanFlagPre bit in the download plan. Default off - pre-downloading
// spends bandwidth, so a client opts in.
inline constexpr const char* kPreDownloadTag = "pre";

// Ser-invariant physical size of one ChunkRef on the wire: plan_index(4) +
// enc_key(32) + raw_len(4) + flags(1). chunk_id/comp_len/raw_offset are no longer
// stored: they are rehydrated from the manifest's download_plan and the
// within-file chunk order when the envelope is opened.
// plan_pos(4) + raw_len(4) + flags(1): fmt 5 dropped the per-chunk key, so the synthetic
// nonce rides at the front of the chunk blob instead of in the manifest.
constexpr size_t kChunkRefWireBytes = 4 + 4 + 1;

// Upper bound on one chunk's *plaintext* size. FastCDC's max chunk (512 KB by default) is what a
// packer produces, so this is 128x that: generous for any custom chunking, and small enough that
// a lie fails fast instead of succeeding slowly.
//
// It exists because both decompressors size their output buffer straight from the manifest:
// smart_decompress() reserves/resizes to `expected_raw_len` before looking at the payload, so a
// 16-byte chunk that declares raw_len = 0xFFFFFFFF makes a reader allocate 4 GiB. That needs no
// key at all - key_id 0 is the public envelope key - so it is a decompression bomb reachable by
// anyone who can serve a manifest, corrupt one on disk, or hold a mirror.
constexpr uint32_t kMaxChunkRawBytes = 64u * 1024u * 1024u;

// Encrypted envelope holding a group of FileEntries
struct ManifestEnvelope {
    uint32_t             key_id = 0; // 0 = public base key; others = pre-release/event key
    std::string          aad;        // e.g., "v201:key20101"
    // Compression of the serialized FileEntries performed before AEAD. Without the
    // codec bit set the payload is raw (this is also what an uncompressed /
    // hand-built envelope carries).
    uint8_t              plain_flags   = 0;
    uint32_t             plain_raw_len = 0; // decompressed plaintext size (bomb guard)
    std::vector<uint8_t> cipher_blob; // 12B nonce + AEAD(serialized FileEntries, aad) + 16B tag
};

// Single chunk reference inside a FileEntry (in-memory form). Only raw_len and flags are
// persisted; chunk_id, raw_offset and comp_len are restored from the owning manifest's
// download_plan when the envelope is opened, and the key needed to decrypt the chunk is
// derived from the envelope key that opened it (FileEntry::content_key).
struct ChunkRef {
    Hash32   chunk_id{};    // BLAKE3(ciphertext)
    uint64_t raw_offset = 0;
    uint32_t raw_len    = 0;
    uint32_t comp_len   = 0;
    uint8_t  flags      = 0;
};

// Decrypted virtual file descriptor
struct FileEntry {
    std::string           virtual_path;
    uint64_t              raw_size = 0;
    // Routing tags carried by the manifest's tag table (sorted, unique). A file with
    // no tags is treated as belonging to kDefaultTag, so an unclassified entry can
    // never be silently excluded from every subscription.
    std::vector<std::string> tags;
    // Runtime only, never serialized: derived from the envelope key that carried this entry,
    // so the manifest does not have to publish (or store) a key per chunk.
    Key32                 content_key{};
    std::vector<ChunkRef> chunks;
};

// A named tag set a client can subscribe to in one step ("standard", "full", ...).
//
// This replaces the shard-root profiles: a profile is now only a list of tags, because there are
// no shards left to place. It travels in the manifest so a client can offer the same selection
// the operator defined, without downloading anything else first.
struct DownloadProfile {
    std::string              name;
    // Sorted and unique, and always contains kDefaultTag: a profile that dropped it would leave
    // the install protecting nothing.
    std::vector<std::string> tags;
};

constexpr size_t kMaxDownloadProfiles    = 256;
// A profile is a tag *set*, and one tag costs ~20 bytes on the wire, so this bound is about
// keeping a hostile or lazy config from inflating the manifest, not about how many tags a tier
// may cover. It has to sit above what a real content line needs: with the shard groups gone there
// is no catch-all group any more, so a tier that means "everything except the downloadable and
// dynamic content" has to name each of those tags, which is ~710 on the current line.
constexpr size_t kMaxTagsPerProfile      = 4096;

// Complete version manifest
struct Manifest {
    uint32_t                       version = 0;
    uint32_t                       salt_id = 0;
    std::vector<DownloadProfile>   profiles;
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
    // Volumes whose file could not be unlinked: the bytes are still on disk, so they are
    // reported apart instead of being counted as reclaimed.
    uint32_t volumes_undeleted = 0;
};

std::string to_hex(const Hash32& h);
bool from_hex(const std::string& hex, Hash32& out);

} // namespace casvfs
