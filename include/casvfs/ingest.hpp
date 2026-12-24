#pragma once

#include "casvfs/fastcdc.hpp"
#include "casvfs/patch.hpp"
#include "casvfs/path_layout.hpp"
#include "casvfs/types.hpp"
#include <functional>
#include <map>
#include <string>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef CASVFS_CDN_SEAL_VOLUME_BYTES
#define CASVFS_CDN_SEAL_VOLUME_BYTES (256ULL * 1024ULL * 1024ULL) // 256 MiB
#endif

namespace casvfs {

struct EnvelopeRule {
    std::string path_prefix;     // e.g., "ab/event_201/" (empty = default catch-all)
    uint32_t    key_id = 0;      // Envelope key ID
    bool        use_domain_salt = false; // Optional high-security domain salt isolation
    Key32       domain_salt{};
};

// Progress snapshot handed to PackOptions::on_progress. The library never prints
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

struct PackOptions {
    // Ordered input directories. Later directories override earlier ones at the same virtual path.
    std::vector<std::string> input_dirs;
    std::string output_dir;
    // Directory holding historical pack/<hash>.bin volumes for tail carry-over and local compact.
    // Empty defaults to output_dir.
    std::string prev_pack_dir;
    uint32_t    version    = 1;
    uint32_t    salt_id    = 1;
    // Maximum bytes per sealed CDN pack volume (default CASVFS_CDN_SEAL_VOLUME_BYTES = 256 MiB).
    // 0 disables splitting (all new chunks go into a single unsealed volume).
    uint64_t    max_pack_size = CASVFS_CDN_SEAL_VOLUME_BYTES;
    // By default reference the previous tail as an immutable volume. Opt in to
    // rewriting its live chunks together with new ones (requires local access).
    bool        append_to_tail = false;
    // Dead-byte ratio threshold [0..1] for local compaction of old sealed volumes; <= 0.0 disables.
    double      compact_dead_ratio = 0.0;
    // Max number of old sealed volumes to compact per release (0 = unlimited).
    uint32_t    max_compact_volumes = 1;
    // When true, compact all old sealed volumes from the last previous manifest (full repack).
    bool        force_compact_all = false;
    Key32       global_salt{};
    std::unordered_map<uint32_t, Key32> envelope_keys; // key_id -> 32B envelope key
    std::vector<EnvelopeRule> rules;
    FastCdcConfig cdc_config{};
    int         compression_level = 3;
    bool        enable_encryption = true;  // covers both chunks and file tables
    bool        enable_compression = true; // resource chunks only
    // Reuse in caller order. Last wins and supplies the incremental baseline.
    std::vector<Manifest> previous_manifests;
    // Optional read-only manifests from OTHER channels sharing the same CDN pack pool.
    // Strictly separated from `previous_manifests`: only used to index reusable
    // (chunk_id -> pack_hash, remote_offset, comp_len) for packs verified on disk under output_dir.
    // Never participates in base_version, patch chains, roll-ups, version checks, carry-over,
    // tail rolling, or compaction.
    std::vector<Manifest> shared_pool_manifests;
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

    // When non-empty, this is a strict whitelist: only these virtual paths are packed
    // and the input tree is not scanned. A missing, duplicated, absolute or ".."-
    // escaping entry fails the run instead of being skipped.
    std::vector<std::string> include_files;
    // Optional caller-provided digests by virtual path, compared as opaque values.
    // Matching nonempty digests allow reuse without opening the file when its key,
    // salt and transform still match. Missing values always require a fresh read.
    std::unordered_map<std::string, std::string> source_digests;
    std::unordered_map<std::string, std::string> previous_digests;
    // Whether content_transform may be assumed unchanged since the previous release, so a matching
    // source digest still licenses a carry-over.
    //
    // Off by default: the digest describes the file on disk, while the packer stores the
    // transform's output. Setting this when the transform changed publishes stale content.
    bool transform_unchanged_since_previous = false;
    // Returns false to exclude the file, or fills out_tags (order does not matter: the
    // result is sorted and de-duplicated). An empty list stays untagged unless
    // default_tag is set. Only called for files that survived the whitelist.
    std::function<bool(const std::string& virtual_path,
                       std::vector<std::string>& out_tags)> tag_resolver;
    // Empty leaves files untagged. Optional key ordering controls physical pack layout.
    std::string default_tag;
    std::function<uint64_t(uint32_t)> key_order;
    // Opt into carrying selected locked keys from the last baseline.
    std::function<bool(uint32_t)> carry_locked_key;
    bool allow_empty_input = true;

    // Optional progress hook. Called once after the input scan, then once per file, then
    // once when sealing starts. When it is set, build_pack() also pre-stats the inputs so
    // the totals are known; leaving it empty costs one branch per file and no extra I/O.
    std::function<void(const IngestProgress&)> on_progress;

    PathLayout  path_layout{};
    bool store_paths = true;
    std::string previous_file_index{};
    std::string export_file_index{}; // optional separate, version-bound path index
};

struct PackReport {
    uint64_t total_files        = 0;
    uint64_t total_raw_bytes    = 0;
    uint64_t total_chunks       = 0;
    uint64_t reused_chunks      = 0;
    uint64_t shared_pool_reused_chunks = 0;
    uint64_t overridden_files   = 0;
    // What this run physically wrote into its own pack. A Base pack carries every chunk of
    // the version; a Delta pack carries only the ones no earlier version published.
    uint64_t new_unique_chunks  = 0;
    uint64_t new_pack_bytes     = 0;
    uint64_t raw_fallback_chunks = 0;
    // Files whose digest matched the previous release and whose entries were carried over
    // instead of being read. These never reached the chunk pass, so they are not counted in
    // total_raw_bytes/total_chunks - the numbers describe the work this run actually did.
    uint64_t files_skipped      = 0;
    uint64_t bytes_skipped      = 0;
    std::string manifest_path;      // the manifest this run published
    std::string pack_path;          // first pack volume emitted by this run (if any)
    std::vector<std::string> pack_paths; // pack/<hash>.bin paths emitted by this run

    // Canonical content digests, computed from the same entry groups that get sealed. Written to
    // the release index so a client (or a build machine) can ask "is this what I already have?"
    // without downloading a manifest, and compare across base/delta/patch-chain deliveries of the
    // same content.
    //
    // envelope_content_hashes holds one entry per *non-empty* key_id, matching what the runtime
    // caches after publishing - an envelope with no files contributes nothing on either side, so a
    // patch that deletes an envelope's last file still agrees with a fresh release.
    casvfs::Hash32                     content_hash{};
    std::map<uint32_t, casvfs::Hash32> envelope_content_hashes;

    // Size and digest of the Manifest ("CMNF" fmt 13) this run published.
    uint64_t manifest_bytes = 0;
    casvfs::Hash32 manifest_hash{};

    // Relative names of the output objects.
    std::vector<std::string>       upload_files;

    // Aggregate bytes emitted by this run (newly written + carried tail + compacted volumes).
    uint64_t published_pack_bytes = 0;

    // Observable CDN volume lifecycle stats (fmt 11).
    uint64_t tail_carried_chunks = 0;
    uint64_t tail_carried_bytes  = 0;
    uint32_t compacted_volumes   = 0;
    uint64_t compacted_chunks    = 0;
    uint64_t compacted_bytes     = 0;
    uint32_t sealed_pack_count   = 0;
    bool     has_unsealed_tail   = false;
};

// Write packs, the manifest and an optional file index. No release metadata.
bool build_pack(const PackOptions& opts, PackReport& report, std::string& error);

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
