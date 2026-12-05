#pragma once

#include "casvfs/fastcdc.hpp"
#include "casvfs/patch.hpp"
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
enum class PackMode {
    Delta = 0, // incremental pack; the manifest may reference historical packs
    Base  = 1, // self-contained pack; becomes the baseline
};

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
    uint32_t    version    = 1;
    uint32_t    salt_id    = 1;
    uint32_t    pack_id    = 1;
    PackMode    pack_mode  = PackMode::Delta;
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
    // Optional transform applied to a file's bytes after they are read and before they are
    // chunked, hashed and encrypted: what gets packed is what this hands back.
    //
    // Runs inside the reader threads, so it must be thread-safe and a pure function of
    // (virtual path, bytes) - the packer's dedup and delta reuse assume the same input
    // always yields the same output, and a non-deterministic transform would silently
    // invalidate every later release's chunk reuse.
    //
    // Returning false aborts the run with `err`. Leaving `data` untouched is how a
    // transform says "nothing to do".
    //
    // Intended use: rewriting UnityFS asset bundles to their uncompressed form before
    // packaging, so a small edit inside a bundle stops reshuffling its compressed blocks
    // (and therefore stops invalidating chunks for the whole bundle).
    std::function<bool(const std::string& virtual_path, std::vector<uint8_t>& data,
                       std::string& err)> content_transform;
    // Concurrent file readers used by the chunk pass. 0 = pick from the machine (4-6).
    // Reads are independent, so overlapping them hides a user-mode file system's per-file
    // latency; chunking, hashing and emission stay on one thread and in file order, so the
    // published bytes do not depend on this value.
    uint32_t    read_threads = 0;
    // Optional per-file sizes used only to report progress ("17.0 / 42.2 GB"). Leaving
    // this empty is the fast path: the packer does not stat every input file, which on a
    // user-mode file system costs ~0.4 ms per file (over two minutes for 250k files).
    // When empty, progress falls back to counting files.
    std::vector<uint64_t> input_sizes;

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
    // Files carrying this tag get their chunks marked kPlanFlagPre in the (public) download
    // plan, which is what lets a keyless client pre-download exactly the content the operator
    // allowed to arrive early. Empty disables the flag entirely.
    //
    // This is orthogonal to encryption, and deliberately so: encrypted + pre means "sealed, but
    // the bytes may arrive before the key does"; encrypted without pre means "sealed, and the
    // chunks must not be fetched until the key arrives". A keyless client learns from the plan
    // only that a chunk may be pre-downloaded - never which file it belongs to.
    std::string pre_tag = "pre";
    // Named tag sets published inside the manifest, so a client can offer the same selection the
    // operator defined (and `plan/sync --mode <name>` can resolve it without a side file).
    std::vector<DownloadProfile> profiles;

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
    // What this run physically wrote into its own pack. A Base pack carries every chunk of
    // the version; a Delta pack carries only the ones no earlier version published.
    uint64_t new_unique_chunks  = 0;
    uint64_t new_pack_bytes     = 0;
    uint64_t raw_fallback_chunks = 0;
    std::string manifest_path;      // the manifest this run published
    std::string pack_path;          // the pack this run published
    std::string release_index_path;
    std::string base_index_path;     // base.json, written only by PackMode::Base
};

// The baseline record a Base release writes as <dir>/base.json. Tooling that needs to
// reason about retention or history reads it through this instead of re-parsing the file.
struct BaseRecord {
    uint32_t    base_version = 0;
    uint32_t    pack_id      = 0;
    std::string manifest;   // file name inside the directory
    std::string pack;       // file name inside the directory
};

// Returns false when <dir>/base.json is absent (the base model is not in use) or cannot
// be parsed, so a directory that predates it keeps its old behaviour.
bool read_base_record(const std::string& dir, BaseRecord& out);

// Offline Ingest Pipeline:
// Scans input_dir (sorted deterministically with ordinal order), applies FastCDC + smart compression
// + Salted MLE (or optional DomainSalt), deduplicates against previous_manifests, and writes one
// manifest and one pack into opts.output_dir plus the release index (release_vXXXX.json):
//
//   PackMode::Base   every chunk of this version goes into the pack (self-contained), and
//                    base.json records this version as the baseline
//   PackMode::Delta  only chunks no previous manifest published go into the pack; the
//                    manifest references the historical packs for everything else
bool run_ingest(const IngestOptions& opts, IngestReport& out_report, std::string& out_error);

// Packs a hotfix into a CPAT patch (docs/casvfs_patch_design.md §4).
//
// A patch is an ordinary pack of the changed files plus a tombstone list, sealed under its own
// AAD. `previous_manifests` is a pure size optimisation - reusing a chunk the release already
// published means the patch does not carry it - and deliberately not a collision check: the
// release script owns patch_id/pack_id allocation and the CDN directory. The one thing checked
// here is a caller contradicting itself, which costs nothing because the manifests are already
// in memory.
struct PatchIngestOptions {
    std::string input_dir;      // only the changed/new files, or paired with include_files
    std::string output_dir;
    uint32_t    base_version = 0; // the release this patch edits; must be > 0
    uint32_t    patch_id     = 0; // release-script assigned; unique within one base_version
    uint32_t    salt_id      = 1;
    uint32_t    pack_id      = 1;
    Key32       global_salt{};
    std::unordered_map<uint32_t, Key32> envelope_keys;
    std::vector<EnvelopeRule> rules;
    FastCdcConfig cdc_config{};
    int         compression_level = 3;
    std::vector<Manifest> previous_manifests; // reuse only; never required
    std::vector<std::string> include_files;
    std::vector<std::string> deleted_paths;
    std::function<bool(const std::string&, std::vector<uint8_t>&, std::string&)> content_transform;
    std::function<bool(const std::string&, std::vector<std::string>&)> tag_resolver;
    std::string default_tag = kDefaultTag;
    uint32_t    read_threads = 0;
};

struct PatchIngestReport {
    uint64_t total_files        = 0;
    uint64_t deleted_count      = 0;
    // Files that landed on default_tag because tag_resolver did not classify them. A hotfix
    // meant for a subset of players but shipped on the default tag reaches everyone, so the
    // number is reported rather than left to be discovered later.
    uint64_t default_tag_files  = 0;
    uint64_t total_raw_bytes    = 0;
    uint64_t total_chunks       = 0;
    uint64_t reused_chunks      = 0;
    uint64_t new_unique_chunks  = 0;
    uint64_t new_pack_bytes     = 0;
    std::string patch_path;   // patch_vNNNN_pMMMM.bin; always written
    std::string pack_path;    // cdn_pack_vXXXX.bin; empty when every chunk was reused
};

// Returns false on a malformed request (zero ids, an invalid tombstone, a caller whose
// previous_manifests already point at this pack_id) or on I/O failure.
bool run_patch_ingest(const PatchIngestOptions& opts, PatchIngestReport& out_report,
                      std::string& out_error);

// Loads one manifest file, or every manifest in a directory (ascending by version, so when two
// historical manifests carry the same chunk the newest location wins and older packs become
// retireable sooner). A directory that records a base starts after it: everything older lives
// inside the base pack, so reusing it could resurrect a chunk the base dropped.
bool load_previous_manifest_chain(const std::string& path_or_dir,
                                  std::vector<Manifest>& out_chain,
                                  std::string& out_error);

// Measured FastCDC chunk/byte reuse between two input trees, used to answer "would a delta
// release be small" before packing anything.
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
