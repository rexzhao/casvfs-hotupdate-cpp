#pragma once

#include "casvfs/lru_cache.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/patch.hpp"
#include "casvfs/types.hpp"
#include "casvfs/volume_store.hpp"
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace casvfs {

struct VfsConfig {
    std::string storage_dir;
    uint64_t    max_volume_size = kDefaultMaxVolumeSize; // 256MB
    size_t      lru_cache_bytes = 32u * 1024u * 1024u;   // 32MB plaintext cache
    // Read-only lower layer shipped inside the installer, mounted underneath storage_dir. Last so
    // that existing brace-initialisation keeps its meaning.
    //
    // Two things it buys: a fresh install reads its starter content without copying anything, and
    // a store that was hot-updated to a version the installer now also ships is superseded by it
    // on the next start (see init()). Nothing here ever writes to this directory.
    //
    // Empty means "no seed", which is the behaviour every caller had before it existed.
    std::string seed_dir;
};

struct SyncPlanOptions {
    uint64_t max_gap_bytes   = 64ULL * 1024ULL;        // Merge adjacent ranges if hole <= 64KB
    uint64_t max_range_bytes = 4ULL * 1024ULL * 1024ULL; // Cap single HTTP Range request at 4MB
};

// Which files of a manifest a call is about. Tags and virtual_paths are a union (a file matching
// either is included); with no selector set (empty tags, virtual_paths, and locked_key_ids), the
// filter always matches everything.
//
// Stateless and passed per call: what an install owns is the host's business, not the VFS's. The
// same filter drives planning, activation readiness and GC, so the three cannot disagree about
// which files this operation is responsible for.
//
// Only files inside an envelope the keyring can open are addressable by tag or path: a locked
// envelope hides its file table, so its chunks are reachable only through the unfiltered form or
// through locked_key_ids - which is how content behind a not-yet-delivered key gets pre-downloaded.
struct SyncFilter {
    std::vector<std::string> tags;
    // Tags to leave out. Exclusion beats inclusion, so a file carrying both "main" and "starter"
    // is not selected by tags={"main"} + exclude_tags={"starter"}; naming its path still is.
    //
    // A filter with only exclusions is meaningful on its own: it means "everything I can read
    // except these", which is how a host downloads a release without a chapter it has not
    // unlocked yet. That is why it counts as a selector.
    std::vector<std::string> exclude_tags;
    std::vector<std::string> virtual_paths;
    // Envelopes to take wholesale without holding their key: "pre-download this event before it
    // goes live". A locked envelope has no readable file table, so tags/paths cannot address it -
    // this names it by key_id instead, and its own download_plan is what gets planned.
    //
    // It applies to locked envelopes only. Once the key is in the keyring the envelope is
    // readable, and tags/paths decide which of its files to take - otherwise a host that
    // pre-downloaded an event would keep pulling files it deliberately excluded (an hd_tex tag)
    // for as long as it kept passing the same argument.
    std::vector<uint32_t> locked_key_ids;

    // A filter that names something, regardless of which selector did.
    bool has_selector() const {
        return !tags.empty() || !exclude_tags.empty() || !virtual_paths.empty() ||
               !locked_key_ids.empty();
    }
};

// A release plus the patches that lead away from it, as one downloadable/publishable unit.
//
// A patch is a step: it edits one release into another. Two of them chain when the first's target
// equals the second's base, which is what makes "v100 -> v101 -> v102" expressible without
// shipping a v102 release. `patches` is stored in that order - the one touching `base` first - and
// every operation here assumes it: merging is sequential, and an out-of-order list would produce a
// file table no release ever had.
//
// Nothing is expanded here. Building a target is cheap, so a host can assemble one for a version
// it is not serving, plan what that version still needs, download it, and only then switch. The
// file table is materialised once, at activation.
struct ReleaseTarget {
    // version == 0 means "nothing": an unmounted store, or a handle that was never given a base.
    Manifest                  base;
    std::vector<PatchManifest> patches;

    uint32_t tip_version() const {
        return patches.empty() ? base.version : patches.back().target_version;
    }

    // True when each patch starts where the previous one ended, and the first starts at `base`.
    // Checked before merging or activating: a gap means the chain describes a release that was
    // never produced, and merging it would silently apply a step to the wrong content.
    bool is_contiguous() const {
        uint32_t expected = base.version;
        for (const auto& p : patches) {
            if (p.base_version != expected) return false;
            if (p.target_version == p.base_version) return false;
            expected = p.target_version;
        }
        return true;
    }
};

// Immutable file snapshot. Its chunks stay GC-live while any copy of entry exists.
// Handles may be destroyed after the VFS, but reads require a live originating VFS.
struct VirtualFileHandle {
    std::shared_ptr<const FileEntry> entry;
};

class CasVfs {
public:
    explicit CasVfs(const VfsConfig& cfg);
    ~CasVfs();

    CasVfs(const CasVfs&) = delete;
    CasVfs& operator=(const CasVfs&) = delete;

    // Initializes VolumeStore and loads current_manifest.bin if present. Returns false when the
    // on-disk state exists but cannot be read: starting empty would let GC reclaim everything the
    // file still references. Keys are not on disk and never were, so init() knows nothing about
    // them - the host calls add_key() before activating.
    bool init();

    // Keyring, memory only. There is no keyring file: a host that wants keys back after a restart
    // writes them where it already keeps secrets, and one that must not (an event key) simply
    // keeps the engine alive.
    // key_id 0 is the public base key; others are pre-release/event keys.
    void add_key(uint32_t key_id, const Key32& key);
    // Drops a key. Files locked by that envelope disappear from the file table immediately, as if
    // the key had never been added.
    void remove_key(uint32_t key_id);
    // Diagnostics: key ids currently held (ascending).
    std::vector<uint32_t> key_ids() const;

    // Mounts a manifest as the active version, recording it by atomically replacing
    // current_manifest.bin so the mount survives a restart. There is no "this process only" form:
    // a mount that memory remembers and the disk does not is a state divergence that a later GC
    // settles by deleting one side's chunks. A temporary overlay is apply_patch(), which is
    // already runtime-only and says so.
    //
    // Mounting is all-or-nothing: every envelope this keyring can open is authenticated and every
    // chunk of every file in them must already be here, or the switch is refused. There is no
    // filter parameter, because a partial mount is not something a reader could act on - "which
    // tags must be present first" is the host's policy, decided with compute_missing_chunks()
    // before it calls this.
    //
    // `why`, when given, says which check refused the mount: missing chunks (a download that has
    // not finished) or an envelope that would not authenticate (a damaged manifest).
    bool activate_manifest(const Manifest& manifest, std::string* why = nullptr);

    // ---- Manifest patch (docs/casvfs_patch_design.md) ----
    //
    // A patch is the file-table delta between two releases; the bytes it references are already
    // in the packs those releases describe. Applying one is therefore a manifest operation, not a
    // storage one: the merged file table lives in memory for this process, and nothing about the
    // patch is written to disk. A restart returns to the release current_root.bin names, and the
    // caller re-applies if it still wants the hotfix.
    //
    // That is the whole point of the model: no stack file, no per-layer GC rules, no ordering to
    // keep consistent between client and server. A client is either on a release or on
    // "that release plus the one patch it just applied".

    // Appends one step to the mounted chain: a convenience for activate_target() with the current
    // release plus this patch. `patch.base_version` must equal the chain's tip.
    //
    // On success the merged table is live for this process. `why`, when given, says which check
    // failed. A patch whose envelopes this keyring cannot open still applies - the entries it
    // hides are simply not visible yet, exactly as content behind a locked envelope behaves.
    bool apply_patch(const PatchManifest& patch, std::string* why = nullptr);

    // Drops every applied patch at once, returning the mounted release's own file table. Same as
    // activate_target() with the release and no patches.
    bool revert_patch();

    // Chunks a patch still needs, computed against this store. The patch's own plan names where
    // every chunk lives, so this is settled without touching the network.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const PatchManifest& patch) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks(const PatchManifest& patch,
                                                         const SyncFilter& filter) const;

    // Computes missing chunks and merges them into HTTP Range requests.
    //
    // The unfiltered overload syncs the whole download plan (including chunks behind
    // envelopes this client cannot open yet, which is what makes a silent pre-download
    // of a pre-release payload possible). The filtered overload resolves tags/paths
    // against the target manifest's openable envelopes.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const Manifest& target_manifest) const;
    std::vector<DownloadPlanEntry> compute_missing_chunks(const Manifest& target_manifest,
                                                          const SyncFilter& filter) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const Manifest& target_manifest,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const Manifest& target_manifest,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{}) const;

    // ---- Release target: a base plus the patches that lead away from it ----
    //
    // Planning and activating against a ReleaseTarget is what lets a host assemble "v100 plus the
    // two patches that make it v102", download only what v102 still needs, and switch once - all
    // while readers keep seeing v100. Nothing below touches the mounted state.

    // One file of the merged view, with the envelope it will be published under.
    struct TargetEntry {
        uint32_t  key_id = 0;
        FileEntry entry;
    };

    // Folds `target.base` and every patch in order into the file view `tip_version` describes.
    //
    // Sequentially and unconditionally: each patch first hides its tombstones, then overwrites
    // what it carries, so a file changed twice ends up as the last patch left it and a file added
    // then deleted is simply absent. That is why a chain costs no more than its last step - the
    // intermediate versions never exist as files.
    //
    // Only envelopes this keyring can open contribute. A locked one has no readable file table, so
    // its files are absent here and are planned wholesale instead (see compute_missing_chunks).
    // Returns false when a chain is not contiguous or an envelope that had a key fails to
    // authenticate; `why` says which. Takes state_mu_ itself, so it is safe to call from any
    // thread; internal callers that already hold the lock use merge_target_locked().
    bool merge_target(const ReleaseTarget& target, std::vector<TargetEntry>& out,
                      std::string* why = nullptr) const;

    // What `target` still needs from the network. Files the chain's later patches overwrite or
    // delete contribute nothing, which is the whole point of merging first.
    //
    // `why`, when given, receives a reason when the target cannot be planned at all: a chain that
    // is not contiguous, or an envelope whose key is held and which still will not authenticate.
    // The empty vector is then not "nothing is missing" - it is "this question has no answer", and
    // a caller that only looks at the size cannot tell the two apart. That is why the C ABI
    // checks it: planning a damaged release must not hand back a plan that downloads nothing.
    std::vector<DownloadPlanEntry> compute_missing_chunks(const ReleaseTarget& target,
                                                          const SyncFilter& filter,
                                                          std::string* why = nullptr) const;
    std::vector<MergedRangeRequest> build_range_sync_plan(
        const ReleaseTarget& target,
        const SyncFilter& filter,
        const SyncPlanOptions& opts = SyncPlanOptions{},
        std::string* why = nullptr) const;

    // Publishes a target: the base becomes the mounted release and the patches become its overlay.
    // Atomic from a reader's point of view - the table is built from the merged view and swapped
    // in once, so an open handle keeps the bytes it opened.
    //
    // Like activation, this does not audit the store: whether every chunk is present is the host's
    // decision, made with build_range_sync_plan first. It does authenticate: a chain that is not
    // contiguous, or an envelope that had a key and still would not open, is refused.
    bool activate_target(const ReleaseTarget& target, std::string* why = nullptr);

    // The mounted release plus its applied patches, as a target.
    ReleaseTarget current_target() const;

    // Readiness of one virtual file, answered from memory (no disk I/O).
    // Only files whose envelope is currently unlocked are visible: a locked file
    // reports "not found" by returning false / 0 / an empty tag list, exactly like
    // open() would.
    bool     is_file_ready(const std::string& virtual_path) const;
    uint64_t file_missing_bytes(const std::string& virtual_path) const;
    std::vector<std::string> file_tags(const std::string& virtual_path) const;
    std::vector<std::string> list_files_by_tag(const std::string& tag) const;

    // Writes verified ciphertext chunks: append to volume + fsync, then commit the index. One
    // thing only.
    //
    // Mounting is a separate decision with its own filter and its own refusals, so it is a
    // separate call (activate_manifest / activate_target). A commit that also mounted would have
    // to guess which files the caller wanted present, and a commit that failed to mount would have
    // to report two different things through one return value.
    //
    // The chunks land unreferenced, so a later GC would reclaim them unless the caller protects
    // them: pass the manifest to `run_gc`'s extra_live_manifests, or activate it.
    bool commit_downloaded_chunks(const std::vector<VolumeStore::PendingChunk>& chunks,
                                  bool verify_hash = true,
                                  VolumeStore::CommitError* out_error = nullptr);

    // Runtime VFS read API (thread-safe, suitable for Unity background loading threads)
    std::shared_ptr<VirtualFileHandle> open(const std::string& virtual_path) const;
    // Graceful EOF truncation: returns 0 at/past EOF, clamps to raw_size - pos, <0 on error
    int64_t read_at(const VirtualFileHandle& handle, uint64_t pos, void* dst, size_t len) const;
    bool file_exists(const std::string& virtual_path) const;
    // Size of a served file, without opening it. Returns false for a path this engine does not
    // serve - the same answer open() gives by returning null, but without the handle allocation.
    // Callers that poll for readiness do this thousands of times per frame; open() there would be
    // a make_shared per file for a value the table already holds.
    bool file_size(const std::string& virtual_path, uint64_t& out_size) const;
    std::vector<std::string> list_files() const;

    // Exception helper for VideoPlayer / SQLite native plugins requiring a physical file path
    bool extract_to_file(const std::string& virtual_path, const std::string& dest_path) const;

    // Mark-Sweep-Compact GC.
    //
    // What is always live: the mounted manifest's files the `keep_filter` selects, every plan
    // chunk no openable envelope accounts for (a locked envelope's content must survive until its
    // key arrives), and every entry still held by an open handle - a track that is playing keeps
    // its chunks even if its tag is no longer wanted.
    //
    // `extra_live_manifests` are marked wholesale. That is how a caller protects something the VFS
    // cannot see: a manifest it pre-downloaded but has not mounted, or a version it keeps for
    // rollback. The VFS stores no such list, so what survives a GC is exactly what the caller says
    // survives - which is the point of moving that state out of the store.
    GcStats run_gc(double compaction_threshold = 0.35,
                   uint32_t max_volumes = 3,
                   const SyncFilter& keep_filter = SyncFilter{},
                   const std::vector<Manifest>& extra_live_manifests = {});

    // Maintenance & diagnostics
    bool rebuild_index();
    size_t indexed_chunk_count() const;
    // Weak file snapshots retained for GC pinning (pruned on rebuild and GC).
    size_t tracked_snapshot_count() const;
    uint32_t current_version() const;
    // Low-level access: callers must externally serialize direct store mutations
    // with VFS updates/GC. Prefer the coordinated CasVfs methods below/above.
    VolumeStore& store() noexcept { return store_; }
    const ChunkLruCache& cache() const noexcept { return cache_; }

private:
    // Reads a persisted manifest back. A release is one file, so this is just a load.
    bool save_release_file(const std::string& path, const Manifest& manifest);
    void rebuild_file_table_locked();
    // One already-decrypted layer of a target. Produced by whoever authenticated it, consumed by
    // publish_layers_locked(), which does no crypto at all.
    struct OpenedLayer {
        // Grouped by key_id, because the canonical content hash is per envelope and the table
        // itself does not record which envelope a file came from. Keying here is cheaper than
        // widening FileEntry: the grouping is needed only when the table is published, and the
        // entry type is what 200k of them cost the client.
        std::map<uint32_t, std::vector<FileEntry>> by_key;
        // A patch's tombstones; null for the base release, which has none.
        const std::vector<std::string>*           tombstones = nullptr;
        // key_ids whose envelope had a key and still would not authenticate. GC keeps exactly
        // these envelopes' plans alive.
        std::unordered_set<uint32_t>              unreadable_keys;
    };
    // Publishes file_table_ from layers that are already authenticated: clears the previous table,
    // then applies base and each patch in order (a layer's tombstones before its own entries).
    //
    // Requires state_mu_, and takes entries by value so they can be moved into snapshots - a
    // 200k-file table copied once per switch is the largest allocation on this path.
    void publish_layers_locked(std::vector<OpenedLayer> layers);
    // merge_target's body. Requires state_mu_: it reads keyring_, which add_key/remove_key mutate
    // under the same lock.
    bool merge_target_locked(const ReleaseTarget& target, std::vector<TargetEntry>& out,
                             std::string* why) const;
    // `content_key` comes from the FileEntry: it is derived from the envelope key that
    // opened that entry, so the chunk itself carries no key.
    std::shared_ptr<const std::vector<uint8_t>> load_plaintext_chunk(const ChunkRef& ref,
                                                                     const Key32& content_key) const;

    // Digest of what the currently published table serves, valid only when has_current_release_.
    // Cached at publish time: computing it on demand would re-sort ~200k entries per call, and a
    // caller that asks "am I up to date?" asks after every release check.
    //
    // Per-envelope hashes cover only key_ids that still hold at least one file. A patch that
    // deleted an envelope's last file therefore removes that key_id entirely, which is what makes
    // the digest agree with a fresh release that never had those files.
    std::map<uint32_t, Hash32> current_envelope_content_hashes_;
    Hash32                     current_content_hash_{};
    bool                       has_current_content_hash_ = false;

    // Which envelope each published path came from, filled while publishing and consumed by
    // compute_publish_hashes_locked(). Released afterwards: it is a scratch index for one
    // computation, not state worth keeping for a 200k-file table.
    std::unordered_map<std::string, uint32_t> published_key_ids_;

    // Reads the cached digest under a shared lock.
    void compute_publish_hashes_locked();

public:
    // Canonical content digest of the currently mounted view. False when nothing is mounted, or
    // when no envelope is unlocked (there is nothing to describe).
    bool current_content_hash(Hash32& out) const;
    // Same, for one envelope. False when no *published file* belongs to that key_id, which covers
    // both "locked" and "every file it carried was deleted or covered by a later layer".
    bool current_envelope_content_hash(uint32_t key_id, Hash32& out) const;

private:
    // Sorted entries in, merged requests out. Shared by every plan flavour so a patch's ranges
    // are shaped exactly like a release's.
    static std::vector<MergedRangeRequest> merge_missing_into_ranges(
        std::vector<DownloadPlanEntry> missing, const SyncPlanOptions& opts);

    // A SyncFilter indexed once, so matching a file is a couple of hash lookups instead of a
    // scan. Every place that filters a manifest builds one before its loop: the expensive shape
    // was O(files x filter), which on a real line (200k files, 700 tags) is ~1.4e8 string
    // comparisons per activate or GC - and a GC holds the state lock the whole time.
    struct CompiledFilter {
        explicit CompiledFilter(const SyncFilter& filter);
        // True when the entry is selected. Untagged entries answer for kDefaultTag: a filter
        // asking for that tag means the unclassified content too.
        //
        // Order is fixed and matters: an explicit path wins outright, then any excluded tag
        // rejects, then inclusion decides. A path beating exclusion is deliberate - a caller that
        // named the file has said what it wants more precisely than a tag list can.
        bool matches(const FileEntry& entry) const;

        bool all = false;  // empty selectors: matches everything
        bool exclude_only = false;  // exclusions but no inclusions: everything else is in
        std::unordered_set<std::string> tags;
        std::unordered_set<std::string> exclude;
        std::unordered_set<std::string> paths;
    };

    VfsConfig cfg_;
    VolumeStore store_;
    mutable ChunkLruCache cache_;

    // Lock order: update_mu_ -> state_mu_ -> VolumeStore's mutex. update_mu_ spans all commit
    // phases and the complete GC mark/sweep transaction.
    mutable std::mutex update_mu_;
    // A manifest rename may succeed before its directory fsync fails. The disk state is then
    // unknown, so only a fresh init() re-reading it may clear this.
    bool manifest_persistence_uncertain_ = false; // guarded by update_mu_
    // init() could not load the on-disk manifest. The in-memory live set is then incomplete, so GC
    // must never run: it would reclaim chunks the disk still references. Callers are expected to
    // stop on a failed init(); this flag keeps a caller that ignores the return value from
    // destroying data anyway.
    bool init_failed_ = false; // guarded by update_mu_
    mutable std::shared_mutex state_mu_;
    Keyring keyring_;
    Manifest current_manifest_;
    bool has_current_release_ = false;
    std::unordered_map<std::string, std::shared_ptr<const FileEntry>> file_table_;
    // key_ids whose envelope had a key but still failed to authenticate: that envelope is
    // damaged or spliced, so file_table_ says nothing about which of its files matter and GC
    // keeps its whole plan.
    //
    // Per envelope, not one flag for the manifest: with a single flag one bad envelope forced
    // every other envelope to be protected too, so a corrupt event lock could pin the whole
    // releasable release. A merely locked envelope appears in neither set - its files are simply
    // absent from file_table_, and GC decides it by the ordinary per-envelope rule.
    std::unordered_set<uint32_t> current_unreadable_keys_;
    // The patches applied on top of current_manifest_, in chain order (the one touching the
    // release first). Guarded by state_mu_. Runtime only: the merged file table is rebuilt from
    // this plus the release, and nothing about it is persisted - a restart returns to the release
    // current_manifest.bin names.
    //
    // A stack rather than one patch because a target is a chain: v100 plus two steps is v102, and
    // the intermediate versions never have to exist as releases.
    std::vector<PatchManifest> applied_patches_;
    // Envelope key_ids of each applied patch whose envelope had a key and still would not
    // authenticate, one set per patch, parallel to applied_patches_. GC protects exactly those
    // envelopes' plans, and only that patch's - a damaged layer must not pin the others.
    std::vector<std::unordered_set<uint32_t>> applied_patch_unreadable_keys_;
    // Weak references do not prolong handle lifetimes or require callbacks into
    // a potentially destroyed VFS. GC prunes expired snapshots under state_mu_.
    std::vector<std::weak_ptr<const FileEntry>> file_snapshots_;
};

} // namespace casvfs
