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
using PackHash16 = std::array<uint8_t, 16>; // BLAKE3(pack_bytes)[0..15]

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

// Chunk flags bit definitions. These bits are also written into ManifestEnvelope::plain_flags,
// so a reader that lacks a codec loses more than a chunk: it cannot decrypt a single envelope.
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
    Hash32   chunk_id{};        // BLAKE3(ciphertext)
    uint32_t remote_pack_idx = 0; // index into Manifest::pack_table
    uint64_t remote_offset   = 0;
    uint32_t comp_len        = 0;
};

// RootManifest wire format ("CMNF"). Only this version is read; anything else is reported as a
// version mismatch rather than parsed, so an old manifest cannot be half-understood.
//
// fmt 12: RootManifest is a thin version index referencing content-addressed per-key_id
// SubManifest objects ("CSUB" fmt 1). Clients persist their active state locally as a single
// atomic LocalBundle ("CLOC" fmt 1) embedding each SubManifest.
constexpr uint32_t kManifestMagic      = 0x464E4D43u; // "CMNF" little-endian
constexpr uint32_t kManifestFmtVer     = 12u;
constexpr uint32_t kSubManifestMagic   = 0x42555343u; // "CSUB" little-endian
constexpr uint32_t kSubManifestFmtVer  = 1u;
constexpr uint32_t kLocalBundleMagic   = 0x434F4C43u; // "CLOC" little-endian
constexpr uint32_t kLocalBundleFmtVer  = 1u;

// Per-SubManifest flags inside LocalBundle ("CLOC" v1). Reserved bits must be 0.
// bit0 = 1 indicates the SubManifest was locally merged/re-sealed from patches rather than
// copied verbatim from CDN (its bytes and BLAKE3 differ from CDN's submanifest/<hash>.bin).
constexpr uint8_t kLocalSubFlagMerged = 0x01u;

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
constexpr uint32_t kMaxChunkRawBytes = 64u * 1024u * 1024u;

// Upper bounds for whole-file reads of serialized metadata (manifests, patches, local volume
// index). Generous for multi-hundred-thousand-file releases while preventing unbounded allocation
// on corrupt or hostile inputs before deserialization even begins.
constexpr uint64_t kMaxManifestFileBytes = 512ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMaxPatchFileBytes    = 512ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMaxIndexFileBytes    = 512ULL * 1024ULL * 1024ULL;

// Encrypted envelope holding a group of FileEntries, and the location table for exactly their
// chunks.
//
// The plan lives here rather than on the Manifest because the two are one unit: FileEntry::plan_pos
// is an index into this vector, so an envelope opened against some other envelope's plan would
// resolve chunk ids that were never its own. Keeping them adjacent makes that unrepresentable,
// and lets a client that holds only some keys download the locked envelopes it names without
// pulling anything it did not ask for (see SyncFilter::locked_key_ids).
struct ManifestEnvelope {
    uint32_t             key_id = 0; // 0 = public base key; others = pre-release/event key
    std::string          aad;        // e.g., "v201:key20101"
    // Locations for the chunks this envelope's entries reference, in plan_pos order. Plaintext,
    // but authenticated: envelope_aad_with_meta() hashes (chunk_id, comp_len) of every entry, so
    // editing a row in place invalidates the seal. remote_pack_idx/remote_offset are deliberately
    // not covered - mirroring or compacting blobs to another pack must stay possible.
    std::vector<DownloadPlanEntry> download_plan;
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

// Self-contained per-key_id sub-manifest ("CSUB" fmt 1, CDN file submanifest/<32hex>.bin).
//
// Each key_id owns its own pack_table subset and download_plan. When a release leaves a key_id
// untouched (same files and physical chunk locations), its sub_version and serialized CSUB bytes
// stay byte-identical across releases: zero re-upload and zero client re-download.
struct SubManifest {
    uint32_t                     key_id      = 0;
    uint32_t                     sub_version = 0; // release version where this key_id last changed
    uint32_t                     salt_id     = 0;
    // LocalBundle ("CLOC") metadata only (never serialized into CSUB): bit0 = kLocalSubFlagMerged.
    uint8_t                      local_flags = 0;
    std::vector<PackVolumeEntry> pack_table;
    ManifestEnvelope             envelope;        // download_plan indexes into this pack_table
};

// Reference to one SubManifest inside a CDN RootManifest ("CMNF" fmt 12).
struct SubManifestRef {
    uint32_t key_id      = 0;
    uint32_t sub_version = 0;
    uint64_t sub_bytes   = 0;
    Hash32   sub_blake3{}; // first 16 bytes name submanifest/<32hex>.bin
};

// Thin CDN release index ("CMNF" fmt 12, CDN file manifest/<32hex>.bin).
struct RootManifest {
    uint32_t                    version = 0;
    uint32_t                    salt_id = 0;
    std::vector<SubManifestRef> submanifests; // strictly ascending unique key_id

    const SubManifestRef* find_submanifest(uint32_t key_id) const noexcept {
        for (const auto& ref : submanifests) {
            if (ref.key_id == key_id) return &ref;
        }
        return nullptr;
    }
};

// In-memory complete release view (and LocalBundle "CLOC" v1 container on client disk).
//
// Holds the release version, salt_id, and one self-contained SubManifest per key_id (sorted
// strictly ascending by key_id). Unopened/locked SubManifests remain intact as raw CSUB cipher
// blobs with their plaintext download_plan still readable for GC and locked pre-download.
struct Manifest {
    uint32_t                 version = 0;
    uint32_t                 salt_id = 0;
    std::vector<SubManifest> submanifests;

    // Number of location rows across every SubManifest.
    size_t total_plan_entries() const {
        size_t n = 0;
        for (const auto& sm : submanifests) n += sm.envelope.download_plan.size();
        return n;
    }

    // Every location row, SubManifest by SubManifest.
    template <typename Fn>
    void for_each_plan_entry(Fn&& fn) const {
        for (const auto& sm : submanifests) {
            for (const auto& dp : sm.envelope.download_plan) fn(dp);
        }
    }

    const SubManifest* find_submanifest(uint32_t key_id) const noexcept {
        for (const auto& sm : submanifests) {
            if (sm.key_id == key_id) return &sm;
        }
        return nullptr;
    }

    SubManifest* find_submanifest(uint32_t key_id) noexcept {
        for (auto& sm : submanifests) {
            if (sm.key_id == key_id) return &sm;
        }
        return nullptr;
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

std::string to_hex(const Hash32& h);
bool from_hex(const std::string& hex, Hash32& out);

} // namespace casvfs
