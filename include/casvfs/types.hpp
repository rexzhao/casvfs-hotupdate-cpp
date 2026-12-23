#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace casvfs {

using Hash32     = std::array<uint8_t, 32>;
using Key32      = std::array<uint8_t, 32>;
using PackHash16 = std::array<uint8_t, 16>; // BLAKE3(pack_bytes)[0..15]
using ShardKey16 = std::array<uint8_t, 16>; // BLAKE3(canonical shard identity)[0..15]

struct Hash32Hash {
    size_t operator()(const Hash32& h) const noexcept {
        uint64_t v = 0;
        std::memcpy(&v, h.data(), sizeof(v));
        return static_cast<size_t>(v);
    }
};

struct PackHash16Hash {
    size_t operator()(const PackHash16& h) const noexcept {
        uint64_t v = 0;
        std::memcpy(&v, h.data(), sizeof(v));
        return static_cast<size_t>(v);
    }
};

using ShardKey16Hash = PackHash16Hash;

// Chunk flags bit definitions. These bits are also written into ManifestEnvelope::plain_flags,
// so a reader that lacks a codec loses more than a chunk: it cannot decrypt a single envelope.
// Reserved shard identity. Its file table and chunks are readable without keys.
constexpr uint32_t kPlainKeyId = UINT32_MAX;
// Stored in the envelope flags, independently of compression of the file table.
// Distinguishes forced raw chunks from Zstd's per-chunk raw fallback for carry-over.
using FileId = uint32_t;
constexpr FileId kInvalidFileId = UINT32_MAX;
constexpr uint8_t kFileOrdinals = 0x40; // public shard count and ordered path digest
constexpr uint8_t kOmitPaths = 0x20;
constexpr uint8_t kNoChunkCompression = 0x80;

constexpr uint8_t kChunkFlagCompressed = 0x01; // bit0: 1=Compressed, 0=Raw
constexpr uint8_t kChunkFlagCodecMask  = 0x06; // bits 1..2: codec ID
constexpr uint8_t kChunkCodecZstd      = 0x00; // 00 = Zstd, the only compressed form

// Volume container constants
constexpr uint32_t kVolumeMagic = 0x56534143u; // "CASV" little-endian
constexpr size_t   kVolumeFrameHeaderSize = 44; // Magic(4) + ChunkID(32) + CompLen(4) + CRC32(4)
constexpr uint64_t kDefaultMaxVolumeSize = 256ULL * 1024ULL * 1024ULL; // 256 MB

// Pack volume flags (fmt 11). Only defined bits may be set; reserved bits must be 0.
constexpr uint8_t kPackFlagSealed = 0x01; // bit0: 1 = sealed full volume, 0 = unsealed tail volume

struct PackVolumeEntry {
    PackHash16 pack_hash{};   // file name: pack_<32-lowercase-hex>.bin
    uint64_t   byte_size = 0; // physical byte size (for stat-free dead-ratio calculation)
    uint8_t    flags     = 0; // only kPackFlagSealed defined; reserved bits must be 0
};

// Manifest download_plan entry (public / opaque for a keyless client)
//
// Nothing about which file a chunk belongs to is published here, and nothing selects a subset
// either: the plan names every chunk of the release, and a client that wants fewer of them passes
// a SyncFilter. That keeps the plan a pure location table.
struct DownloadPlanEntry {
    Hash32   chunk_id{};        // BLAKE3(stored bytes)
    uint64_t remote_offset   = 0;
    uint32_t remote_pack_idx = 0; // index into Manifest::pack_table
    uint32_t comp_len        = 0;

    // Keep the public initializer order while avoiding padding around remote_offset.
    DownloadPlanEntry() = default;
    DownloadPlanEntry(const Hash32& id, uint32_t pack = 0, uint64_t offset = 0, uint32_t len = 0)
        : chunk_id(id), remote_offset(offset), remote_pack_idx(pack), comp_len(len) {}
};

// Manifest wire format ("CMNF"). Only this version is read; anything else is reported as a
// version mismatch rather than parsed, so an old manifest cannot be half-understood.
//
// fmt 13: Sorted-CDC sharded envelopes. CDN manifest/<32hex>.bin and client current_manifest.bin
// share the exact same CMNF v13 wire format (100% byte-identical after keyless patch merge).
constexpr uint32_t kManifestMagic  = 0x464E4D43u; // "CMNF" little-endian
constexpr uint32_t kManifestFmtVer = 13u;

// Tag given to a file that the packager did not classify. A caller that filters by tag usually
// wants to include it, since "no tag" must not silently mean "never downloaded".
inline constexpr const char* kDefaultTag = "core";

// Ser-invariant physical size of one ChunkRef on the wire: plan_pos(4) + raw_len(4) + flags(1).
//
// chunk_id, comp_len and raw_offset are not stored. They are rehydrated when the envelope is
// opened - the first two from that envelope's own download_plan at plan_pos, the third from the
// within-file chunk order - so a manifest describes the same file in 9 bytes per chunk.
//
// The synthetic per-chunk nonce rides at the front of the chunk blob rather than in the manifest;
// it has since fmt 5, when the per-chunk content key was dropped.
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
constexpr uint32_t kMaxChunkRawBytes    = 64u * 1024u * 1024u;
// Upper bound on one chunk's ciphertext size: max raw payload + AEAD nonce(12) + tag(16) + margin.
constexpr uint32_t kMaxChunkCipherBytes = kMaxChunkRawBytes + 64u;

// Upper bounds for whole-file reads of serialized metadata (manifests, patches, local volume
// index). Generous for multi-hundred-thousand-file releases while preventing unbounded allocation
// on corrupt or hostile inputs before deserialization even begins.
constexpr uint64_t kMaxManifestFileBytes = 512ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMaxPatchFileBytes    = 512ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMaxIndexFileBytes    = 512ULL * 1024ULL * 1024ULL;

// Encrypted envelope shard holding a deterministic Sorted-CDC slice of FileEntries for one key_id,
// plus the download_plan rows for exactly their chunks (indexing Manifest::pack_table).
struct ManifestEnvelope {
    uint32_t             key_id        = 0; // 0 = public base key; others = pre-release/event key
    uint32_t             shard_version = 0; // release version where this shard last changed
    std::string          aad;               // canonical "shard:v<shard_version>:key<key_id>"
    // Locations for the chunks this shard's entries reference, in plan_pos order. Plaintext,
    // but authenticated: envelope_aad_with_meta() hashes (chunk_id, comp_len) of every entry, so
    // editing a row in place invalidates the seal. remote_pack_idx/remote_offset are deliberately
    // not covered - mirroring or compacting blobs to another pack must stay possible.
    std::vector<DownloadPlanEntry> download_plan;
    // Compression of the serialized FileEntries performed before AEAD. Without the
    // codec bit set the payload is raw (this is also what an uncompressed /
    // hand-built envelope carries).
    uint8_t              plain_flags   = 0;
    uint32_t             plain_raw_len = 0; // decompressed plaintext size (bomb guard)
    uint32_t file_count = 0;      // Includes locked files. No absolute ID on the wire.
    Hash32   path_hash{};         // BLAKE3 of length-prefixed paths in this shard
    FileId   first_file_id = kInvalidFileId; // derived only after target ordering
    bool stores_paths() const noexcept { return !(plain_flags & kOmitPaths); }
    std::vector<uint8_t> cipher_blob; // nonce + AEAD, or BLAKE3 checksum + public payload
};

using EnvelopeShard = ManifestEnvelope;

// Single chunk reference inside a FileEntry (in-memory form). Only raw_len and flags are
// persisted; chunk_id, raw_offset and comp_len are restored from the owning manifest's
// download_plan when the envelope is opened, and the key needed to decrypt the chunk is
// derived from the envelope key that opened it (FileEntry::content_key).
struct ChunkRef {
    Hash32   chunk_id{};    // BLAKE3(stored bytes)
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
    bool                  unencrypted = false; // runtime only, inherited from the shard
    FileId                file_id = kInvalidFileId;
    std::string           external_suffix{}; // only populated for entries without paths
};

// Complete release manifest ("CMNF" fmt 13) -- shared verbatim by CDN manifest/<32hex>.bin
// and client <store>/current_manifest.bin.
//
// pack_table is sorted strictly ascending by unique pack_hash(16B).
// shards is ordered with non-decreasing key_id; within each key_id, shards follow deterministic
// Sorted-CDC order by virtual_path. Locked shards stay intact as opaque AEAD cipher_blobs with
// plaintext download_plan readable for GC, locked pre-download, and keyless patch merging.
struct Manifest {
    uint32_t                     version = 0;
    uint32_t                     salt_id = 0;
    std::vector<PackVolumeEntry> pack_table;
    std::vector<EnvelopeShard>   shards;

    // Number of location rows across every shard.
    size_t total_plan_entries() const {
        size_t n = 0;
        for (const auto& sh : shards) n += sh.download_plan.size();
        return n;
    }

    // Every location row, shard by shard.
    template <typename Fn>
    void for_each_plan_entry(Fn&& fn) const {
        for (const auto& sh : shards) {
            for (const auto& dp : sh.download_plan) fn(dp);
        }
    }

    bool has_key_id(uint32_t key_id) const noexcept {
        for (const auto& sh : shards) {
            if (sh.key_id == key_id) return true;
        }
        return false;
    }
};

// Local index record: ChunkID -> (VolID, Offset, CompLen)
struct IndexRecord {
    uint32_t vol_id   = 0;
    uint64_t offset   = 0; // Byte offset of the 44B frame header in vol_XXXX.dat
    uint32_t comp_len = 0;
};

// Merged HTTP Range download request. A pack is identified by the hash of its own bytes; turning
// that into a URL is the host's business, because the layout is a project convention rather than
// something the wire carries.
struct MergedRangeRequest {
    PackHash16                     remote_pack_hash{};
    uint64_t                       start_offset     = 0;
    uint64_t                       end_offset       = 0; // inclusive byte end (HTTP Range: bytes=start-end)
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
    // Writable-layer chunks that the read-only seed already serves. They are treated as dead
    // regardless of the live set, because the seed makes them pure duplication.
    uint64_t chunks_in_seed = 0;
};

// Local volume scrub / corruption-repair execution statistics
struct ScrubStats {
    uint32_t volumes_scanned   = 0;
    uint32_t volumes_truncated = 0; // Only volumes with an unrecoverable corrupt/partial tail
    uint64_t chunks_checked    = 0; // Frames checked (both valid and corrupt)
    uint64_t chunks_valid      = 0; // Frames passing both CRC32 and BLAKE3 and retained in index
    uint64_t chunks_corrupt    = 0; // Corrupt frames/regions evicted from index
    uint64_t bytes_scanned     = 0;
    uint64_t bytes_corrupt     = 0; // Total bytes in corrupt frames/regions
    uint32_t ext_files_removed = 0; // Corrupt or unverifiable files removed under <storage_dir>/ext/
    bool ext_incomplete = false; // External I/O failed. Retry scrub when the files are accessible.
};

// Periodic progress snapshot reported during VolumeStore::scrub_volumes() / CasVfs::scrub_store()
struct ScrubProgress {
    uint32_t volumes_done   = 0;
    uint32_t volumes_total  = 0;
    uint64_t bytes_scanned  = 0;
    uint64_t bytes_total    = 0;
    uint64_t chunks_corrupt = 0;
};

std::string to_hex(const Hash32& h);
bool from_hex(const std::string& hex, Hash32& out);

} // namespace casvfs
