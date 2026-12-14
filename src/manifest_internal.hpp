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

// Validates pack_table flags and download_plan bounds against pack_table.
bool validate_pack_table_and_plan(const std::vector<PackVolumeEntry>& pack_table,
                                  const std::vector<DownloadPlanEntry>& download_plan);

// Shared wire tail for CSUB v1 and CPAT v3:
//   pack_table + download_plan + plain_flags + plain_raw_len + cipher_len + cipher_blob.
bool write_pack_table_and_envelope(binio::BinWriter& w,
                                   const std::vector<PackVolumeEntry>& pack_table,
                                   const ManifestEnvelope& env,
                                   uint32_t min_plain_bytes);

bool read_pack_table_and_envelope(binio::BinReader& r,
                                  std::vector<PackVolumeEntry>& out_pack_table,
                                  ManifestEnvelope& out_env,
                                  uint32_t min_plain_bytes);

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

// Compact file-entry decoder used by both open_submanifest_compact and open_patch_envelope_compact.
bool deserialize_file_entries_compact(const uint8_t* data, size_t len,
                                      const std::vector<DownloadPlanEntry>& download_plan,
                                      CompactEnvelopeData& out);

} // namespace casvfs::detail
