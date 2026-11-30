#pragma once

#include "casvfs/fastcdc.hpp"
#include "casvfs/types.hpp"
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace casvfs {

struct EnvelopeRule {
    std::string path_prefix;     // e.g., "ab/event_201/" (empty = default catch-all)
    uint32_t    key_id = 0;      // Envelope key ID
    bool        use_domain_salt = false; // Optional high-security domain salt isolation
    Key32       domain_salt{};
};

struct IngestOptions {
    std::string input_dir;
    std::string output_dir;
    uint32_t    version    = 1;
    uint32_t    salt_id    = 1;
    uint32_t    pack_id    = 1;
    Key32       global_salt{};
    std::unordered_map<uint32_t, Key32> envelope_keys; // key_id -> 32B envelope key
    std::vector<EnvelopeRule> rules;
    FastCdcConfig cdc_config{};
    int         compression_level = 3;
    // Optional previous manifests for deduplication against historical CDN packs
    std::vector<Manifest> previous_manifests;
};

struct IngestReport {
    uint64_t total_files        = 0;
    uint64_t total_raw_bytes    = 0;
    uint64_t total_chunks       = 0;
    uint64_t reused_chunks      = 0;
    uint64_t new_unique_chunks  = 0;
    uint64_t new_pack_bytes     = 0;
    uint64_t raw_fallback_chunks = 0;
    std::string manifest_path;
    std::string cdn_pack_path;
};

// Offline Ingest Pipeline:
// Scans input_dir (sorted deterministically with ordinal order), applies FastCDC + smart compression
// + Salted MLE (or optional DomainSalt), deduplicates against previous_manifests, packs new unique
// chunks into cdn_pack_vXXXX.bin, and writes manifest_vXXXX.bin.
bool run_ingest(const IngestOptions& opts, IngestReport& out_report, std::string& out_error);

// Utility: measure FastCDC chunk reuse ratio between two uncompressed files/directories
struct DedupComparison {
    uint64_t old_chunks = 0;
    uint64_t new_chunks = 0;
    uint64_t shared_chunks = 0;
    uint64_t new_raw_bytes = 0;
    uint64_t reused_raw_bytes = 0;
    double   chunk_reuse_ratio = 0.0;
    double   byte_reuse_ratio  = 0.0;
};

bool compare_fastcdc_reuse(const std::string& old_path,
                           const std::string& new_path,
                           const FastCdcConfig& cfg,
                           DedupComparison& out);

} // namespace casvfs
