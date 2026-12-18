#pragma once
// Internal wire-format helpers shared between src/manifest.cpp and src/patch.cpp.

#include "bin_io.hpp"
#include "casvfs/types.hpp"
#include "compact_file_table.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace casvfs {

struct PatchManifest;

namespace detail {

// Authenticates the envelope header fields and its download_plan alongside the AEAD payload.
std::string indexed_aad(const ManifestEnvelope& env);
std::string envelope_aad_with_meta(const std::string& aad, uint8_t plain_flags,
                                   uint32_t plain_raw_len,
                                   const std::vector<DownloadPlanEntry>& download_plan);

Hash32 public_payload_hash(const std::string& meta, const uint8_t* payload, size_t len);

void write_varint_u64(binio::BinWriter& w, uint64_t v);
size_t varint_size_u64(uint64_t v) noexcept;
bool read_varint_u64(binio::BinReader& r, uint64_t& out);
bool read_varint_u32(binio::BinReader& r, uint32_t& out);

// Exact serialized byte size helpers for pre-reserving BinWriter buffers.
size_t estimate_pack_table_bytes(const std::vector<PackVolumeEntry>& pack_table) noexcept;
size_t estimate_envelope_shard_bytes(const EnvelopeShard& shard) noexcept;
size_t estimate_manifest_bytes(const Manifest& m) noexcept;

// Internal CMNF v13 serializer that can optionally emit per-shard ShardKey16 values, skip
// redundant uniqueness hashing when the caller has already verified unique target_shard_keys,
// and reuse a caller-supplied scratch buffer to avoid repeated large-block OS allocations.
std::vector<uint8_t> serialize_manifest_internal(const Manifest& m,
                                                 std::vector<ShardKey16>* out_shard_keys,
                                                 bool verify_unique_keys,
                                                 std::vector<uint8_t>* scratch_buf = nullptr);

// Internal keyless merge step allowing a multi-step patch chain to reuse the verified hash,
// ShardKey16 vector, scratch serialization buffer, and (when `movable_base` is non-null) move
// reused shards directly out of a temporary intermediate Manifest instead of deep-copying them.
bool merge_patch_step(const Manifest& base,
                      Manifest* movable_base,
                      const Hash32* precomputed_base_hash,
                      const std::vector<ShardKey16>* precomputed_base_keys,
                      const PatchManifest& patch,
                      Manifest& out,
                      std::string* why,
                      std::vector<uint8_t>* out_bytes,
                      std::vector<uint8_t>* scratch_buf = nullptr);

// Validates pack_table (strictly ascending unique pack_hash, valid flags).
bool validate_pack_table(const std::vector<PackVolumeEntry>& pack_table);

// Validates download_plan bounds against pack_table.
bool validate_plan_against_pack_table(const std::vector<PackVolumeEntry>& pack_table,
                                      const std::vector<DownloadPlanEntry>& download_plan);

bool write_pack_table(binio::BinWriter& w, const std::vector<PackVolumeEntry>& pack_table);
bool read_pack_table(binio::BinReader& r, std::vector<PackVolumeEntry>& out_pack_table);

// Writes/reads one CMNF v13 / CPAT v4 EnvelopeShard:
//   key_id(4B) + shard_version(4B) + download_plan[] + plain_flags(1B) + plain_raw_len(4B) +
//   cipher_len(4B) + cipher_blob.
bool write_envelope_shard(binio::BinWriter& w,
                          const EnvelopeShard& shard,
                          const std::vector<PackVolumeEntry>& pack_table);

bool read_envelope_shard(binio::BinReader& r,
                         const std::vector<PackVolumeEntry>& pack_table,
                         EnvelopeShard& out_shard);

// Compresses and AEAD-seals an arbitrary plaintext buffer into `env` (updating plain_flags,
// plain_raw_len, cipher_blob). Caller populates env.key_id, env.aad, env.download_plan first.
bool seal_raw_envelope_payload(const std::vector<uint8_t>& plain,
                               const Key32& key,
                               int compression_level,
                               ManifestEnvelope& env);

// Verifies header bounds, decrypts and decompresses `env.cipher_blob` into `out_plain`.
bool decrypt_raw_envelope_payload(const ManifestEnvelope& env,
                                  const Key32& key,
                                  const std::string& expected_aad,
                                  uint32_t min_plain_bytes,
                                  std::vector<uint8_t>& out_plain);

// Compact file-entry decoder used by open_shard_compact.
bool deserialize_file_entries_compact(const uint8_t* data, size_t len,
                                      const std::vector<DownloadPlanEntry>& download_plan,
                                      CompactEnvelopeData& out, bool store_paths = true);

} // namespace detail
} // namespace casvfs
