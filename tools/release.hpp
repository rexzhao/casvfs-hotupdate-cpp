#pragma once

#include "casvfs/ingest.hpp"

#ifndef CASVFS_PATCH_ROLLUP_MAX_STEPS
#define CASVFS_PATCH_ROLLUP_MAX_STEPS 8u
#endif

#ifndef CASVFS_PATCH_ROLLUP_SIZE_RATIO
#define CASVFS_PATCH_ROLLUP_SIZE_RATIO 0.25
#endif

namespace casvfs {

inline constexpr const char* kDefaultTag = "core";

// Publishing defaults used by the CLI.
struct IngestOptions : PackOptions {
    IngestOptions() {
        default_tag = kDefaultTag;
        append_to_tail = true;
        compact_dead_ratio = 0.40;
        allow_empty_input = false;
        key_order = [](uint32_t id) -> uint64_t { return id ? id : (1ULL << 32); };
        carry_locked_key = [](uint32_t) { return true; };
    }

    // Directory for CI-side metadata (release_vNNNN.json, md5/manifest_vNNNN.md5.zst).
    // Empty defaults to output_dir so co-located layouts keep working out of the box.
    std::string meta_dir;
    // A previous manifest with a different salt_id can never share chunks, so the
    // pack would silently publish a full baseline. Require an explicit opt-in.
    bool        allow_salt_change = false;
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
    // Only the reuse sources see it: auto_patch predecessor selection, base_version and
    // retained_versions keep excluding `version` itself, so a development repack never claims to
    // descend from itself.
    //
    // Off by default because the released meaning of "re-pack version N" is "as if the previous
    // attempt never existed"; a caller that wants checkpoint reuse asks for it.
    bool reuse_same_version = false;
    // Patch counter to use. 0 defaults to 1u: patches are content-addressed (<32hex>.bin), so
    // identical (from, to) content hashes to the exact same filename instead of bumping a counter.
    uint32_t patch_id = 0;
};

struct IngestReport : PackReport {
    std::string release_index_path;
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
};

// Reads a zstd-compressed digest sidecar
// into path -> lowercase hex md5. Returns the number of valid entries loaded, or -1 if the file
// cannot be opened or decompressed.
long read_digest_sidecar(const std::string& path,
                         std::unordered_map<std::string, std::string>& out);

// Offline Ingest Pipeline:
// Scans input_dirs (sorted deterministically with ordinal order), applies FastCDC + smart compression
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

} // namespace casvfs
