#pragma once
// Internal wire-format helpers shared between src/manifest.cpp and src/patch.cpp.

#include "bin_io.hpp"
#include "casvfs/types.hpp"
#include "compact_file_table.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace casvfs::detail {

// Authenticates the envelope header fields and its download_plan alongside the AEAD payload.
std::string envelope_aad_with_meta(const std::string& aad, uint8_t plain_flags,
                                   uint32_t plain_raw_len,
                                   const std::vector<DownloadPlanEntry>& download_plan);

void write_varint_u64(binio::BinWriter& w, uint64_t v);
bool read_varint_u64(binio::BinReader& r, uint64_t& out);
bool read_varint_u32(binio::BinReader& r, uint32_t& out);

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
                                      CompactEnvelopeData& out);

} // namespace casvfs::detail
