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
constexpr uint8_t kChunkCodecZstd      = 0x00; // 00 = Zstd, the only compressed form

// Volume container constants
constexpr uint32_t kVolumeMagic = 0x56534143u; // "CASV" little-endian
constexpr size_t   kVolumeFrameHeaderSize = 44; // Magic(4) + ChunkID(32) + CompLen(4) + CRC32(4)
constexpr uint64_t kDefaultMaxVolumeSize = 256ULL * 1024ULL * 1024ULL; // 256 MB

// Pack kind carried explicitly by DownloadPlanEntry and MergedRangeRequest (fmt 10).
// 0 = Delta (pack_delta_vNNNN_VVV.bin), 1 = Base (pack_base_vNNNN_VVV.bin).
constexpr uint8_t kPackKindDelta = 0;
constexpr uint8_t kPackKindBase  = 1;

// Manifest download_plan entry (public / opaque for a keyless client)
//
// Nothing about which file a chunk belongs to is published here, and nothing selects a subset
// either: the plan names every chunk of the release, and a client that wants fewer of them passes
// a SyncFilter. That keeps the plan a pure location table.
struct DownloadPlanEntry {
    Hash32   chunk_id{};       // BLAKE3(ciphertext)
    uint32_t remote_pack_id   = 0;
    uint16_t remote_vol_id    = 0;
    uint8_t  remote_pack_kind = kPackKindDelta; // 0 = Delta, 1 = Base
    uint64_t remote_offset    = 0;
    uint32_t comp_len         = 0;
};

// Manifest wire format version. Only the current version is accepted: v1 was slimmed
// away in Step 1 and v2 gained the per-file tag table in Step 2, so an older manifest
// is reported as a version mismatch instead of being parsed.
// See docs/casvfs_tag_and_manifest_v2_design.md.
// 4: the envelope's plain_flags/plain_raw_len are covered by the AEAD AAD. A v3 manifest
// cannot be read any more (the format is bumped rather than kept compatible on purpose).
// 5: FileEntry no longer carries a whole-file BLAKE3 (chunk ids + Poly1305 already
//    authenticate the content, and a per-file hash cost a second pass over every byte).
// 6: the sharded layout is gone (one manifest describes the whole release).
// 7: the download profile list is gone - a profile was a frozen tag snapshot, and a host passes
//    tags directly. A v6 image is refused at the version check rather than misread.
// 8: download_plan entries lost their flags byte (the pre-download marker is gone with it), so
//    an entry is 48 bytes: chunk_id(32) + remote_pack_id(4) + remote_offset(8) + comp_len(4).
// 9: download_plan moved into each ManifestEnvelope. Since fmt 5 derives a distinct content key
//    per key_id, chunk ids are already disjoint between key_ids, so a top-level plan was only a
//    concatenation of per-envelope plans - except that it forced an all-or-nothing download: a
//    keyless client could not ask for "this locked event" without also taking every public chunk.
//    FileEntry::plan_pos is now an index into *its own* envelope's plan, and each envelope's plan
//    is covered by the AEAD AAD, so the plaintext location table can no longer be spliced.
// 10: download_plan carries explicit multi-volume coordinates (remote_pack_kind: 1B, plus LEB128
//    varint-encoded remote_pack_id, remote_vol_id, remote_offset, comp_len) while keeping
//    remote_pack_id a plain version number with no bit-packing.
constexpr uint32_t kManifestFmtVer = 10u;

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
    // editing a row in place invalidates the seal. remote_pack_id/remote_offset are deliberately
    // not covered - mirroring the same blobs to another pack must stay possible.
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

// Complete version manifest
//
// There is no top-level download_plan: every location lives in the envelope that references it.
// Callers that need "all chunks of this release" - GC for a manifest whose keys are absent, a
// retention scan, a plan over an unfiltered client - walk the envelopes instead; for_each_plan_entry()
// exists so that walk is written once.
struct Manifest {
    uint32_t                      version = 0;
    uint32_t                      salt_id = 0;
    std::vector<ManifestEnvelope> envelopes;

    // Number of location rows across every envelope.
    size_t total_plan_entries() const {
        size_t n = 0;
        for (const auto& env : envelopes) n += env.download_plan.size();
        return n;
    }
    // Every location row, envelope by envelope. Used where the caller genuinely means the whole
    // release and cannot (or need not) know which key owns which chunk.
    template <typename Fn>
    void for_each_plan_entry(Fn&& fn) const {
        for (const auto& env : envelopes) {
            for (const auto& dp : env.download_plan) fn(dp);
        }
    }
};

// Local index record: ChunkID -> (VolID, Offset, CompLen)
struct IndexRecord {
    uint32_t vol_id   = 0;
    uint64_t offset   = 0; // Byte offset of the 44B frame header in vol_XXXX.dat
    uint32_t comp_len = 0;
};

// Merged HTTP Range download request
struct MergedRangeRequest {
    uint32_t                       remote_pack_id   = 0;
    uint16_t                       remote_vol_id    = 0;
    uint8_t                        remote_pack_kind = kPackKindDelta; // 0 = Delta, 1 = Base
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
};

std::string to_hex(const Hash32& h);
bool from_hex(const std::string& hex, Hash32& out);

} // namespace casvfs
