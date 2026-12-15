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

#ifndef CASVFS_PATCH_ROLLUP_MAX_STEPS
#define CASVFS_PATCH_ROLLUP_MAX_STEPS 8u
#endif

#ifndef CASVFS_PATCH_ROLLUP_SIZE_RATIO
#define CASVFS_PATCH_ROLLUP_SIZE_RATIO 0.25
#endif

namespace casvfs {

struct EnvelopeRule {
    std::string path_prefix;     // e.g., "ab/event_201/" (empty = default catch-all)
    uint32_t    key_id = 0;      // Envelope key ID
    bool        use_domain_salt = false; // Optional high-security domain salt isolation
    Key32       domain_salt{};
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
    // Optional ordered list of input directories to overlay into a single virtual tree.
    // When non-empty, `input_dirs` takes precedence over `input_dir`; if the same virtual path
    // exists in multiple directories, later directories override earlier ones.
    std::vector<std::string> input_dirs;
    std::string output_dir;
    // Directory for CI-side metadata (release_vNNNN.json, build_vNNNN.conf, manifest_vNNNN.bin.md5.zst).
    // Empty defaults to output_dir so co-located layouts keep working out of the box.
    std::string meta_dir;
    // Directory holding historical pack/<hash>.bin volumes for tail carry-over and local compact.
    // Empty defaults to output_dir.
    std::string prev_pack_dir;
    uint32_t    version    = 1;
    uint32_t    salt_id    = 1;
    // Maximum bytes per sealed CDN pack volume (default CASVFS_CDN_SEAL_VOLUME_BYTES = 256 MiB).
    // 0 disables splitting (all new chunks go into a single unsealed volume).
    uint64_t    max_pack_size = CASVFS_CDN_SEAL_VOLUME_BYTES;
    // Dead-byte ratio threshold [0..1] for local compaction of old sealed volumes; <= 0.0 disables.
    double      compact_dead_ratio = 0.40;
    // Max number of old sealed volumes to compact per release (0 = unlimited).
    uint32_t    max_compact_volumes = 1;
    // When true, compact all old sealed volumes from the newest previous manifest (full repack).
    bool        force_compact_all = false;
    Key32       global_salt{};
    std::unordered_map<uint32_t, Key32> envelope_keys; // key_id -> 32B envelope key
    std::vector<EnvelopeRule> rules;
    FastCdcConfig cdc_config{};
    int         compression_level = 3;
    // Optional previous manifests for deduplication against historical CDN packs of THIS channel.
    std::vector<Manifest> previous_manifests;
    // Optional read-only manifests from OTHER channels sharing the same CDN pack pool.
    // Strictly separated from `previous_manifests`: only used to index reusable
    // (chunk_id -> pack_hash, remote_offset, comp_len) for packs verified on disk under output_dir.
    // Never participates in base_version, patch chains, roll-ups, version checks, carry-over,
    // tail rolling, or compaction.
    std::vector<Manifest> shared_pool_manifests;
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
    // Content digest per whitelisted path, as the game's packer recorded it (hex MD5,
    // lowercase). Absent entries mean "no digest known" and are packed normally.
    //
    // This is a shortcut, not an authority. When the digest for a path matches the digest
    // recorded in the previous release AND that release's entry for the path is still
    // reusable, the file is not opened: its entries are carried over from the previous
    // manifest, so an unchanged file costs a stat instead of a read, a chunk pass, a
    // compression and an encryption. Anything else - no digest, a changed digest, a path
    // the previous release does not have, or a previous entry that cannot be reused - falls
    // back to reading and chunking the file, which is the only way to know what it is.
    //
    // A path listed on-demand (download lists publish only a size) has no digest and always
    // takes the full path. That is deliberate: their content is exactly what changes without
    // the packagelist saying so.
    std::unordered_map<std::string, std::string> expected_md5;
    // The digest each path had in the previous release, read from its "<manifest>.md5" sidecar.
    // A path present in both maps with the same digest is the trigger for the carry-over path;
    // everything else is packed normally. Filled by the caller (the CLI reads the sidecar next
    // to the newest --prev-manifest) because the library does not guess at file locations.
    std::unordered_map<std::string, std::string> previous_md5;
    // Whether content_transform may be assumed unchanged since the previous release, so a matching
    // source digest still licenses a carry-over.
    //
    // Off by default: the digest describes the file on disk, while the packer stores the
    // transform's output. Setting this when the transform changed publishes stale content.
    bool transform_unchanged_since_previous = false;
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

    // Emit a manifest patch from the newest previous manifest to this release, so a client that
    // already has that version can fetch a small diff instead of the whole manifest. Delta mode
    // only, and only when previous_manifests is non-empty: a Base release is by definition the
    // thing a patch would target, and it has no predecessor to diff against.
    //
    // On by default because forgetting it produces a release that silently costs every client a
    // full manifest download - a mistake that shows up as bandwidth, not as a failure.
    bool auto_patch = true;
    // Epoch roll-up patch settings (active only when auto_patch is true).
    // When spanning >= 2 versions from `patch_anchor`, also emits a cumulative anchor->version
    // patch and rolls the anchor forward on size ratio, step limit, or hard manifest-size cap.
    bool     patch_rollup            = true;
    uint32_t patch_rollup_max_steps  = CASVFS_PATCH_ROLLUP_MAX_STEPS; // 0 = unlimited
    double   patch_rollup_size_ratio = CASVFS_PATCH_ROLLUP_SIZE_RATIO; // (0.0, 1.0)
    // Allow an already-published manifest of the *same* version to act as a read-only checkpoint
    // while a version is being developed. A content-addressed pack is never overwritten by a
    // re-pack - the name is its bytes - so the previous attempt's sealed volumes are still valid
    // and its unsealed tail is still the tail to roll forward.
    //
    // Only the reuse sources see it: build_vNNNN.conf, auto_patch predecessor selection,
    // base_version and retained_versions keep excluding `version` itself, so a development repack
    // never claims to descend from itself.
    //
    // Off by default because the released meaning of "re-pack version N" is "as if the previous
    // attempt never existed"; a caller that wants checkpoint reuse asks for it.
    bool reuse_same_version = false;
    // Patch counter to use. 0 defaults to 1u: patches are content-addressed (<32hex>.bin), so
    // identical (from, to) content hashes to the exact same filename instead of bumping a counter.
    uint32_t patch_id = 0;
    // ISO 8601 UTC timestamp recorded as `published_at` in release_vNNNN.json. Empty means "use
    // the wall clock at publish time". A build system that needs byte-identical output from the
    // same inputs sets it explicitly, because a wall clock makes every re-run differ.
    std::string published_at;
    // Output path templates under output_dir (pack/manifest/patch) and meta_dir (release/build/md5).
    PathLayout  path_layout{};
};

struct IngestReport {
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
    std::string release_index_path;
    std::string build_config_path;   // build_vNNNN.conf: the settings this run used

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

    // The patch ("CPAT" fmt 4, covering all key_ids) written by this run, if any.
    std::string patch_path;
    uint64_t    patch_bytes = 0;
    casvfs::Hash32 patch_hash{};

    // One step of the client-facing patch chain, as published in release_vNNNN.json.
    struct ReleasePatchEntry {
        uint32_t       from     = 0;
        uint32_t       to       = 0;
        uint32_t       patch_id = 0;
        uint64_t       bytes    = 0;
        casvfs::Hash32 blake3{};
        bool           sealed   = false;
    };
    // The contiguous chain from base_version to this version, oldest step first. Always a valid
    // chain: every entry's `to` equals the next entry's `from`, and the last one ends at this
    // release. A gap in the middle truncates the chain rather than describing a broken one, so a
    // client can walk it blindly.
    std::vector<ReleasePatchEntry> release_patches;
    uint32_t                       base_version = 0;

    // Epoch roll-up patch state published in release_vNNNN.json.
    // `patch_anchor` is the active anchor version for the next release.
    // `rollup_patches` holds inherited sealed segments plus the active tail rollup (sorted by `from`).
    uint32_t                       patch_anchor = 0;
    std::vector<ReleasePatchEntry> rollup_patches;
    // The roll-up patch newly emitted by this run, if any (empty/0 when skipped or discarded).
    std::string                    rollup_patch_path;
    uint64_t                       rollup_patch_bytes = 0;
    casvfs::Hash32                 rollup_patch_hash{};

    // Relative paths (under output_dir) of every CDN object written by this run (new packs,
    // manifest, single-step patch, roll-up patch), recorded in release_vNNNN.json `upload_files`.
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

// Reads a digest sidecar ("<manifest>.md5.zst" zstd-compressed, or legacy plain "<manifest>.md5")
// into path -> lowercase hex md5. Returns the number of valid entries loaded, or -1 if the file
// cannot be opened or decompressed.
long read_digest_sidecar(const std::string& path,
                         std::unordered_map<std::string, std::string>& out);

// Offline Ingest Pipeline:
// Scans input_dir (sorted deterministically with ordinal order), applies FastCDC + smart compression
// + Salted MLE (or optional DomainSalt), deduplicates against previous_manifests, carries over any
// unsealed tail volume and compacts dead sealed volumes above compact_dead_ratio, and writes one
// manifest and content-addressed pack/<32-hex>.bin volumes into opts.output_dir plus release
// metadata into opts.meta_dir (defaulting to opts.output_dir).
bool run_ingest(const IngestOptions& opts, IngestReport& out_report, std::string& out_error);

// Loads one manifest file (plus the ancestors named in its release_vNNNN.json `retained_versions`),
// or starts from the newest manifest in a directory (ascending by version, so when two historical
// manifests carry the same chunk the newest location wins and older packs become retireable sooner).
//
// More than one manifest may share a version. A version is what a build *announces*, not a unique
// key: the same number can be packed twice against different content (a rebuilt CI job, two
// branches cut from one release train), and each holds chunks the other does not. Two manifests
// are therefore both kept when they come from different files, and only a re-load of the *same*
// file is folded away - which is what happens when a caller names a manifest and also the
// directory holding it. Deduplicating by version instead would silently drop one build's chunks,
// make the result depend on argument order, and quietly turn a delta into a partial re-pack.
//
// `seen_paths`, when given, is carried across calls so a chain accumulated from several
// --prev-manifest arguments does not load one file twice. It is keyed by resolved path, not by
// version, for the reason above.
//
// When `meta_dir` is non-empty, release_vNNNN.json is looked up there first before falling back to
// the manifest directory.
bool load_previous_manifest_chain(const std::string& path_or_dir,
                                  std::vector<Manifest>& out_chain,
                                  std::string& out_error,
                                  const std::string& meta_dir = {},
                                  std::set<std::string>* seen_paths = nullptr,
                                  const PathLayout& layout = PathLayout{});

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
