#pragma once

#include "casvfs/fastcdc.hpp"
#include "casvfs/types.hpp"
#include <functional>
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

// CDN output modes.
//
// Base and Delta are the two modes a release build picks from: Base publishes a
// self-contained pack (and records itself as the baseline), Delta publishes only the
// chunks that no previous version published.
//
// Full and Both are the older spellings kept for compatibility: Full is a self-contained
// pack named *.full.bin, and Both emits a delta and a self-contained pack at once into two
// directories. New build scripts should use Base/Delta with a single --out.
enum class PackMode {
    Delta = 0, // incremental pack; the manifest may reference historical packs
    Full  = 1, // legacy: self-contained artifacts named manifest_vNNNN.full.bin
    Both  = 2, // legacy: delta + self-contained pair in separate directories
    Base  = 3, // self-contained artifacts with plain names; becomes the baseline
};

// Incremental versions give the full pack its own id space so "same id, different
// bytes" can never exist across the CDN. Baseline versions (delta == full) keep
// sharing the id, so their manifests stay byte identical.
constexpr uint32_t kIncrementalFullPackIdBase = 1000000u;

// Progress snapshot handed to IngestOptions::on_progress. The library never prints
// anything itself: this only exists so a front-end can render a progress line for a pack
// that takes minutes.
struct IngestProgress {
    uint64_t files_done   = 0; // candidates handled, including ones the tag filter dropped
    uint64_t files_total  = 0;
    uint64_t bytes_done   = 0; // bytes of the files above, from the scan-time sizes
    uint64_t bytes_total  = 0;
    // Empty for the opening and sealing snapshots. Copied rather than pointed at: a
    // front-end commonly stores snapshots (to throttle or to log), and a pointer into the
    // loop's locals would dangle the moment the call returns.
    std::string current_file;
    // Set once chunking is over and the (single-threaded) sealing pass has begun.
    bool sealing = false;
};

struct IngestOptions {
    std::string input_dir;
    std::string output_dir;
    // Where the self-contained (Base) artifacts land. Empty => output_dir when the output
    // is a Base pack (they are the only artifacts), or "<output_dir>/full" for the legacy
    // Both mode, which needs two directories to keep its delta and full pairs apart.
    // Base mode ignores this field and refuses to run if it is set, because a single --out
    // is the whole point of that mode.
    std::string full_output_dir;
    uint32_t    version    = 1;
    uint32_t    salt_id    = 1;
    uint32_t    pack_id    = 1;
    // 0 => same as pack_id for baseline versions; incremental versions default to
    // kIncrementalFullPackIdBase + pack_id. Sharing an id always requires separate
    // directories (see full_output_dir).
    uint32_t    full_pack_id = 0;
    PackMode    pack_mode  = PackMode::Both;
    Key32       global_salt{};
    std::unordered_map<uint32_t, Key32> envelope_keys; // key_id -> 32B envelope key
    std::vector<EnvelopeRule> rules;
    FastCdcConfig cdc_config{};
    int         compression_level = 3;
    // Optional previous manifests for deduplication against historical CDN packs
    std::vector<Manifest> previous_manifests;
    // A previous manifest with a different salt_id can never share chunks, so the
    // pack would silently publish a full baseline. Require an explicit opt-in.
    bool        allow_salt_change = false;

    // File tags (manifest fmt_ver 3, see docs/casvfs_tag_and_manifest_v2_design.md
    // Step 2). Classification is decided at pack time and travels inside the encrypted
    // envelope, so clients can sync or uninstall a whole class without a second index.
    //
    // When non-empty, this is a strict whitelist: only these virtual paths are packed
    // and the input tree is not scanned. A missing, duplicated, absolute or ".."-
    // escaping entry fails the run instead of being skipped.
    std::vector<std::string> include_files;
    // Returns false to exclude the file, or fills out_tags (order does not matter: the
    // result is sorted and de-duplicated). An empty list means default_tag. Only called
    // for files that survived the whitelist.
    std::function<bool(const std::string& virtual_path,
                       std::vector<std::string>& out_tags)> tag_resolver;
    // Tag applied to files the resolver did not classify. Never empty: a file with no
    // tag would belong to no subscription and could be garbage collected while the
    // client still lists it.
    std::string default_tag = kDefaultTag;

    // Optional progress hook. Called once after the input scan, then once per file, then
    // once when sealing starts. When it is set, run_ingest() also pre-stats the inputs so
    // the totals are known; leaving it empty costs one branch per file and no extra I/O.
    std::function<void(const IngestProgress&)> on_progress;
};

struct IngestReport {
    uint64_t total_files        = 0;
    uint64_t total_raw_bytes    = 0;
    uint64_t total_chunks       = 0;
    uint64_t reused_chunks      = 0;
    uint64_t new_unique_chunks  = 0;
    uint64_t new_pack_bytes     = 0;
    uint64_t raw_fallback_chunks = 0;
    // Full (self-contained) pack statistics; zero when pack_mode is Delta.
    uint64_t full_plan_chunks   = 0;
    uint64_t full_pack_bytes    = 0;
    std::string manifest_path;       // delta manifest (legacy manifest_vNNNN.bin)
    std::string cdn_pack_path;       // delta pack
    std::string full_manifest_path;  // Base manifest, or the legacy Full side
    std::string full_pack_path;      // Base pack, or the legacy Full side
    std::string release_index_path;  // empty when no full/delta pair was published
    std::string base_index_path;     // base.json, written only by PackMode::Base
};

// Offline Ingest Pipeline:
// Scans input_dir (sorted deterministically with ordinal order), applies FastCDC + smart compression
// + Salted MLE (or optional DomainSalt), deduplicates against previous_manifests, packs new unique
// chunks into cdn_pack_vXXXX.bin, and writes manifest_vXXXX.bin.
// With PackMode::Both it additionally writes a self-contained full pack
// (cdn_pack_v1MMMMMM.bin), its manifest (manifest_vXXXX.full.bin), and the release
// index (release_vXXXX.json) that tells hosts which one to consume.
bool run_ingest(const IngestOptions& opts, IngestReport& out_report, std::string& out_error);

// Loads one manifest file, or every older manifest in a directory. Pass a release
// output directory to start from the earliest base version: the chain is closed
// transitively over each release index's base_versions, so the resulting delta pack
// can reference any historical pack that is still reachable.
// Results are sorted ascending by version, so when two historical manifests carry
// the same chunk the newest location wins (older packs become retireable sooner).
bool load_previous_manifest_chain(const std::string& path_or_dir,
                                  std::vector<Manifest>& out_chain,
                                  std::string& out_error);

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
