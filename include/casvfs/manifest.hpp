#pragma once

#include "casvfs/path_layout.hpp"
#include "casvfs/types.hpp"
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace casvfs {

// Client keyring mapping key_id -> 32-byte envelope key.
//
// Memory only. Holding keys on disk is the host's decision, not the VFS's: a host that wants them
// back after a restart writes them wherever it already stores secrets, and one that must not
// (an event key) simply keeps the engine alive.
class Keyring {
public:
    Keyring() = default;
    // Wipes every remaining key on the way out. An engine holds the release key for its whole
    // life, so destroying it is the last moment the caller has to have those bytes forgotten -
    // and a destructor that only frees the map leaves them in the freed node.
    ~Keyring();
    Keyring(const Keyring&)            = default;
    Keyring& operator=(const Keyring&) = default;

    // kPlainKeyId is always readable and has no registered secret.
    void set_key(uint32_t key_id, const Key32& key);
    bool has_key(uint32_t key_id) const;
    bool get_key(uint32_t key_id, Key32& out) const;
    void remove_key(uint32_t key_id);
    std::vector<uint32_t> list_key_ids() const;

private:
    std::unordered_map<uint32_t, Key32> keys_;
};

// Hard bounds on an envelope shard's decompressed plaintext (decompression-bomb guard).
// The lower bound is the tag count (u16) plus the file count (u32) of an empty envelope,
// which must stay representable so an empty shard stays parseable.
constexpr uint32_t kMaxEnvelopePlainBytes = 256u * 1024u * 1024u;
constexpr uint32_t kMinEnvelopePlainBytes = 6u;
constexpr uint32_t kMaxManifestShards     = 1000000u;
// Ceiling on the sum of plain_raw_len across every shard of one manifest.
//
// Per-shard, kMaxEnvelopePlainBytes already caps each decompression. That is not enough: a
// manifest is allowed a million shards, so a small file can ask a reader to inflate up to 256 TB
// in aggregate before anything notices. A real release is far below this - the current one is a
// few tens of megabytes - so the ceiling never touches legitimate input.
constexpr uint64_t kMaxManifestPlainTotalBytes = 1024ull * 1024ull * 1024ull;

// Whether a set of shards stays inside the aggregate plaintext budget.
//
// Shared by the CMNF reader, the CMNF writer, the CPAT reader and the activation path on purpose:
// the bound is a security boundary, and a boundary enforced in only one of the four places is a
// boundary an attacker chooses the other three to cross. Declared here rather than duplicated so
// the four cannot drift apart.
bool manifest_plain_total_within_budget(const std::vector<ManifestEnvelope>& shards);

// Sorted-CDC deterministic envelope sharding parameters (zero-config, fixed across builds).
// Within each key_id, FileEntries sorted strictly ascending by UTF-8 virtual_path are cut at
// index i when:
//   1. i + 1 == entries.size(), OR
//   2. cur.size() >= kShardMaxFiles, OR
//   3. cur.size() >= kShardMinFiles && (BLAKE3(entries[i].virtual_path)[0] & kShardAvgMask) == 0.
// Expected ~256 files/shard; small envelopes (<= 128 files) naturally stay as 1 shard.
constexpr uint32_t kShardMinFiles = 128u;
constexpr uint8_t  kShardAvgMask  = 0x7Fu;
constexpr uint32_t kShardMaxFiles = 512u;

// Serialize FileEntries against the manifest's download_plan. Only references whose
// chunk_id appears in `download_plan` can be serialized; the plan index replaces the
// 32-byte chunk_id, and raw_offset/comp_len are dropped (both are recoverable).
// The per-file tags are written as one shared, sorted tag table at the head of the
// payload and referenced by index, so a repeated tag costs 2 bytes, not its length.
// Returns false when a chunk_id is missing from the plan.
// Derive dense ordinals from the final shard order, before filtering by key or tag.
bool assign_file_ids(Manifest& manifest);
Hash32 file_mapping_hash(const Manifest& manifest);
// Ordered by FileId. Compare the recomputed digest with the mounted version before use.
bool decode_file_index(const uint8_t* data, size_t len, Hash32& digest,
                       std::vector<std::string>& paths);
Hash32 shard_path_hash(const std::vector<FileEntry>& entries);

bool serialize_file_entries(const std::vector<FileEntry>& entries,
                            const std::vector<DownloadPlanEntry>& download_plan,
                            std::vector<uint8_t>& out, bool store_paths = true);

// Rebuilds the in-memory FileEntries from a plaintext payload: chunk_id and
// comp_len come from download_plan[plan_index], raw_offset accumulates raw_len and
// must end at the file's raw_size, and tag indices are mapped back to their strings.
// Rejects an out-of-range plan_index or tag index, a chunk count that cannot fit the
// remaining bytes, and a raw_size mismatch.
bool deserialize_file_entries(const uint8_t* data, size_t len,
                              const std::vector<DownloadPlanEntry>& download_plan,
                              std::vector<FileEntry>& out, bool store_paths = true);

// Seal (encrypt) an envelope: serialize FileEntries against `download_plan`, compress inside the
// AEAD boundary and record the codec in plain_flags. The plan is copied into the returned envelope
// and its (chunk_id, comp_len) rows become part of the AAD, so from here on the location table is
// as tamper-evident as the entries. Local compression keeps the output deterministic.
ManifestEnvelope seal_envelope(uint32_t key_id,
                               const std::string& aad,
                               const Key32& key,
                               const std::vector<FileEntry>& entries,
                               const std::vector<DownloadPlanEntry>& download_plan,
                               int compression_level = 3, bool compress_chunks = true,
                         bool store_paths = true);

// Open an envelope: verify env.aad == expected_aad, prove the plan matches the AAD, bound
// plain_raw_len, decrypt, decompress and rehydrate against env.download_plan. Self-contained by
// design - passing a plan from elsewhere would let a caller resolve chunk ids the envelope never
// named. A locked, foreign, spliced or tampered envelope is reported as false, never as partial
// data.
bool open_envelope(const ManifestEnvelope& env,
                   const Key32& key,
                   const std::string& expected_aad,
                   std::vector<FileEntry>& out_entries);

// Canonical AAD for a CMNF fmt 13 EnvelopeShard: "shard:v<shard_version>:key<key_id>".
// Does not bind the shard's array index so shifting positions never invalidates ciphertext.
std::string shard_envelope_aad(uint32_t shard_version, uint32_t key_id);

// Deterministic Sorted-CDC partitioning of FileEntries for one key_id.
// Sorts `entries` strictly ascending by UTF-8 virtual_path and cuts strictly by virtual_path hash
// (never hashing file content, chunks, or tags).
std::vector<std::vector<FileEntry>> split_entries_sorted_cdc(std::vector<FileEntry> entries);

// Ordered BLAKE3 digest of a shard's download_plan (chunk_id || LE32(comp_len) per row).
// Shared by envelope_aad_with_meta() and ingest shard-reuse comparison.
Hash32 compute_plan_meta_hash(const std::vector<DownloadPlanEntry>& download_plan);

// Computes the 16-byte content identity of an EnvelopeShard independent of pack_table indices.
// Hashes domain prefix "casvfs:shard_key:v1", shard header, cipher_blob, and download_plan with
// resolved pack_hash(16B) + remote_offset + comp_len.
// Returns all-zero ShardKey16 only if any dp.remote_pack_idx is out of range for `pack_table`.
ShardKey16 compute_shard_key(const EnvelopeShard& shard,
                             const std::vector<PackVolumeEntry>& pack_table);

// Seal a CMNF fmt 13 EnvelopeShard using canonical shard_envelope_aad(shard_version, key_id).
EnvelopeShard seal_shard(uint32_t key_id,
                         uint32_t shard_version,
                         const Key32& key,
                         const std::vector<FileEntry>& entries,
                         const std::vector<DownloadPlanEntry>& download_plan,
                         int compression_level = 3, bool compress_chunks = true,
                         bool store_paths = true);

// Open a single CMNF fmt 13 EnvelopeShard using shard_envelope_aad(shard.shard_version, shard.key_id).
bool open_shard(const EnvelopeShard& shard,
                const Key32& key,
                std::vector<FileEntry>& out_entries);

// Open all shards belonging to `key_id` inside `manifest`, rejecting any duplicate virtual_path
// across shards (returns false on auth failure or cross-shard duplicate virtual_path).
bool open_key_shards(const Manifest& manifest,
                     uint32_t key_id,
                     const Key32& key,
                     std::vector<FileEntry>& out_entries);

// ---- Manifest ("CMNF" fmt 13) -- unified format for CDN manifest/<32hex>.bin and local current_manifest.bin ----
std::vector<uint8_t> serialize_manifest(const Manifest& manifest);
bool deserialize_manifest(const uint8_t* data, size_t len, Manifest& out);
// Reads just the format version out of a CMNF image.
bool peek_manifest_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);

bool save_manifest_file(const std::string& path, const Manifest& manifest);
bool load_manifest_file(const std::string& path, Manifest& out);
bool load_manifest_file(const std::string& path, const PathLayout& layout, Manifest& out,
                        const std::string& cdn_dir = {});

// ---------------------------------------------------------------------------------------------
// Canonical content hash
//
// A digest of *what a client can see*, not of how it arrived. The same final file set hashes
// identically whether it came from a fresh base pack, a complete delta manifest, or a base with a
// patch chain on top - as long as the client holds the same set of keys. That is what makes it
// useful for "is this install up to date?" without downloading anything.
//
// Everything transport-shaped is excluded on purpose: remote_pack_id, remote_vol_id,
// remote_pack_kind, remote_offset, plan_pos, Manifest::version, PatchManifest::patch_id and the
// AAD. A mirror move that renumbers packs must not change the answer, and neither must the
// decision to publish the same content as one pack or six.
//
// Included: virtual_path, raw_size, the normalised tag set and each chunk's identity and byte
// extents (chunk_id, raw_offset, raw_len, comp_len, flags). Two releases that spell the same tags
// in a different order, or that differ only in chunk layout, are therefore the same content only
// when they really are the same bytes delivered the same way.
// ---------------------------------------------------------------------------------------------

// Domain-separated so an envelope hash can never be mistaken for a view hash. The two inputs are
// already structurally distinct (path/size/tags/chunks versus key_id/digest pairs), so this is
// defence in depth rather than the only thing separating them - it exists so that a future change
// to either encoding cannot quietly let the two meet.
inline constexpr const char* kEnvelopeContentHashDomain = "casvfs:env_content:v1";
inline constexpr const char* kViewContentHashDomain     = "casvfs:view_content:v1";

// Digest of one envelope's files. `entries` is not reordered: the hash sorts a view of it.
// An empty list is a valid input and hashes to a well-defined value, so callers that skip empty
// envelopes must do so deliberately and identically on both sides.
Hash32 compute_envelope_content_hash(uint32_t key_id, const std::vector<const FileEntry*>& entries);

// Digest of every unlocked envelope, keyed by key_id. Order comes from the map, so the caller
// does not have to sort. An empty map still hashes (that is "nothing unlocked"), which is
// different from "no hash available" - see CasVfs::current_content_hash for that distinction.
Hash32 compute_view_content_hash(const std::map<uint32_t, Hash32>& envelope_hashes);

} // namespace casvfs
