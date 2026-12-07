#include "casvfs/vfs.hpp"
#include "fs_utf8.hpp"
#include "bin_io.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include <algorithm>
#include <iostream>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>

namespace fs = std::filesystem;

namespace casvfs {

namespace {

// The one file that records the mounted release. Everything else the store keeps is data
// (vol_XXXX.dat + local_index.bin); what to download, what to keep and which keys exist are the
// host's state, not the VFS's.
std::string current_manifest_path(const std::string& storage_dir) {
    return storage_dir + "/current_manifest.bin";
}

std::string expected_envelope_aad(uint32_t manifest_version, uint32_t key_id) {
    return "v" + std::to_string(manifest_version) + ":key" + std::to_string(key_id);
}


} // namespace

namespace {

// A manifest file that exists but cannot be parsed must not be treated like a
// missing one. GC marks what the loaded manifests reference, so continuing with an
// empty live set after a read error would reclaim every chunk the on-disk manifest
// still points at. "Present but unreadable" (sharing violation on Windows,
// permissions) and "present but corrupt" both land here.
enum class ManifestLoad { Missing, Loaded, Unreadable };

ManifestLoad read_manifest_file(const std::string& path, Manifest& out) {
    if (load_manifest_file(path, out)) return ManifestLoad::Loaded;
    std::error_code ec;
    if (!fs::exists(fsutf8::path_from_utf8(path), ec) && !ec) return ManifestLoad::Missing;
    // exists() failed (ec set) or the path is there and unreadable.
    return ManifestLoad::Unreadable;
}

} // namespace

CasVfs::CasVfs(const VfsConfig& cfg)
    : cfg_(cfg),
      store_(VolumeStoreConfig{cfg.storage_dir, cfg.max_volume_size}),
      cache_(cfg.lru_cache_bytes) {}

CasVfs::~CasVfs() = default;

bool CasVfs::init() {
    // VolumeStore::init() takes the store's own mutex, which run_gc() holds while it
    // waits for update_mu_. Acquiring it outside update_mu_ keeps init() out of that
    // cycle.
    bool store_ok = store_.init();

    // Take update_mu_ first, before state_mu_, so every path in the class uses the
    // documented update_mu_ -> state_mu_ order. Holding it for the whole load also
    // makes the failure latch consistent: no GC or activation can observe a
    // half-loaded state.
    std::lock_guard<std::mutex> update_lock(update_mu_);

    // Every failure below latches init_failed_. The in-memory live set is then not a
    // faithful picture of the disk, so GC must keep refusing to collect - even if the
    // caller ignores this function's return value.
    auto fail = [this]() {
        init_failed_ = true;
        return false;
    };
    if (!store_ok) return fail();

    // The only manifest the store keeps. A present but unreadable record fails init rather than
    // starting empty: an empty mount would let GC reclaim everything the file still references.
    Manifest next_release{};
    bool has_next_release = false;
    {
        const ManifestLoad st = read_manifest_file(current_manifest_path(cfg_.storage_dir),
                                                   next_release);
        if (st == ManifestLoad::Unreadable) return fail();
        has_next_release = st == ManifestLoad::Loaded;
    }

    // Publish in one step. Keys are memory-only and stay untouched: a reload of the store does not
    // forget what the host handed this engine.
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        current_manifest_    = std::move(next_release);
        has_current_release_ = has_next_release;
        applied_patches_.clear();
        applied_patch_unreadable_keys_.clear();
        rebuild_file_table_locked();
    }
    init_failed_ = false;
    manifest_persistence_uncertain_ = false;
    return true;
}

void CasVfs::add_key(uint32_t key_id, const Key32& key) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    keyring_.set_key(key_id, key);
    if (has_current_release_) {
        rebuild_file_table_locked();
    }
}

void CasVfs::remove_key(uint32_t key_id) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    keyring_.remove_key(key_id);
    if (has_current_release_) {
        // Files whose envelope can no longer be opened disappear from the table,
        // exactly as if the key had never been added. Chunks unrelated to them
        // (and any open snapshot) are unaffected.
        rebuild_file_table_locked();
    }
}

std::vector<uint32_t> CasVfs::key_ids() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    auto ids = keyring_.list_key_ids();
    std::sort(ids.begin(), ids.end());
    return ids;
}

void CasVfs::rebuild_file_table_locked() {
    // Records the key_ids whose envelope had a key but still would not open. A merely locked
    // envelope (key absent) is not recorded: its files are simply absent from file_table_, and
    // the per-envelope rule in run_gc() keeps its plan. A key that is present and still does not
    // authenticate means the manifest is damaged or spliced, so the table says nothing about
    // which of that envelope's files matter.
    current_unreadable_keys_.clear();
    if (!has_current_release_) {
        // The one path that publishes nothing still has to leave an empty table behind.
        apply_opened_entries_locked({});
        return;
    }

    std::vector<FileEntry> opened;
    for (const auto& env : current_manifest_.envelopes) {
        Key32 k{};
        // Locked, not unreadable: these chunks contribute nothing to file_table_, so run_gc()
        // protects them through the per-envelope rule instead.
        if (!keyring_.get_key(env.key_id, k)) continue;
        std::vector<FileEntry> entries;
        // open_envelope() verifies the version-bound AAD, so a spliced envelope is rejected
        // exactly where a wrong key is.
        if (!open_envelope(env, k,
                           expected_envelope_aad(current_manifest_.version, env.key_id),
                           entries)) {
            current_unreadable_keys_.insert(env.key_id);
            continue;
        }
        for (auto& fe : entries) opened.push_back(std::move(fe));
    }
    apply_opened_entries_locked(std::move(opened));
}

void CasVfs::apply_opened_entries_locked(std::vector<FileEntry> opened) {
    // This is the only place the table is published, so it is the only place it can be replaced.
    // Clearing here rather than in the callers: activate_manifest_locked() publishes the entries
    // its preflight already decrypted and never goes through rebuild_file_table_locked(), so a
    // clear that lived there let a version switch keep the previous version's files - deleted
    // ones included - in the table until the next restart.
    file_table_.clear();
    // Snapshots whose handle is gone go too; otherwise they accumulate until the next GC pass.
    auto expired = std::remove_if(file_snapshots_.begin(), file_snapshots_.end(),
        [](const std::weak_ptr<const FileEntry>& weak) { return weak.expired(); });
    file_snapshots_.erase(expired, file_snapshots_.end());

    for (auto& fe : opened) {
        std::string path = fe.virtual_path;
        // Moved, not copied: an activation publishes every entry of the release, and a 200k-file
        // table copied once per switch is the largest allocation in this path.
        auto snapshot = std::make_shared<const FileEntry>(std::move(fe));
        file_snapshots_.emplace_back(snapshot);
        file_table_[std::move(path)] = std::move(snapshot);
    }

    // The applied patches go on top, in chain order: each one's tombstones first, then its own
    // entries. Delete before add within a layer, so a patch that both hides a release file and
    // provides its replacement ends up providing it - the order a reader would assume.
    //
    // Every layer runs, not just the last: a chain is sequential by definition, and a file patch1
    // changed but patch2 did not touch has to come from patch1.
    if (applied_patches_.empty()) return;
    // A patch for another release must not be merged. apply_patch() refuses that, but a release
    // switch can happen afterwards; merging then would show files belonging to a version this
    // install no longer has.
    if (!has_current_release_ || applied_patches_.front().base_version != current_manifest_.version) {
        return;
    }
    applied_patch_unreadable_keys_.assign(applied_patches_.size(), {});

    for (size_t layer = 0; layer < applied_patches_.size(); ++layer) {
        const PatchManifest& patch = applied_patches_[layer];
        for (const auto& del : patch.deleted_paths) {
            file_table_.erase(del);
        }
        // Envelope by envelope, deliberately not through open_patch_entries_locked(): that one
        // stops at the first damaged envelope, and stopping here would drop the *readable* ones on
        // the floor. A patch may span several key_ids - the public one plus an event key - so one
        // event envelope failing to authenticate must not also unpublish the public entries, which
        // are the only ones most clients will ever read.
        auto& unreadable = applied_patch_unreadable_keys_[layer];
        for (const auto& env : patch.manifest.envelopes) {
            Key32 key{};
            if (!keyring_.get_key(env.key_id, key)) continue;
            std::vector<FileEntry> entries;
            if (!open_envelope(env, key,
                               patch_envelope_aad(patch.base_version, patch.target_version,
                                                  patch.patch_id, env.key_id),
                               entries)) {
                // Recorded per key_id, which is what keeps that envelope's plan alive in GC while
                // its neighbours are still collected by the filter.
                unreadable.insert(env.key_id);
                continue;
            }
            for (auto& fe : entries) {
                std::string path = fe.virtual_path;
                auto snapshot = std::make_shared<const FileEntry>(std::move(fe));
                file_snapshots_.emplace_back(snapshot);
                file_table_[std::move(path)] = std::move(snapshot);
            }
        }
    }
}

CasVfs::CompiledFilter::CompiledFilter(const SyncFilter& filter) {
    // No selector means "everything the caller did not exclude": the default filter
    // (include_all_when_empty = true) is what plan/sync/activate/gc use when the caller says
    // nothing, and it has to agree with missing_chunks_for(), where the same filter means the
    // whole plan. Reading it as "matches nothing" made an unfiltered GC collect every visible
    // file, which is the one outcome a mark pass must never produce.
    if (!filter.has_selector()) {
        all = filter.include_all_when_empty;
        return;
    }
    // A locked_key_ids-only filter selects *some* envelopes and no files by tag or path, so a
    // readable envelope contributes nothing: `all` must stay false or the public release would be
    // planned in full alongside the event the caller actually asked for. An empty tags/paths set
    // then simply matches no entry, which is exactly the intent.
    tags.insert(filter.tags.begin(), filter.tags.end());
    paths.insert(filter.virtual_paths.begin(), filter.virtual_paths.end());
}

bool CasVfs::CompiledFilter::matches(const FileEntry& entry) const {
    if (all) return true;
    if (paths.find(entry.virtual_path) != paths.end()) return true;
    // An untagged entry answers for the default tag: that is the tag the packer assigns to
    // unclassified files, so a caller asking for it means them too.
    if (entry.tags.empty()) return tags.find(kDefaultTag) != tags.end();
    for (const auto& tag : entry.tags) {
        if (tags.find(tag) != tags.end()) return true;
    }
    return false;
}

namespace {
// "0, 20101" - what a refusal message can point at without dumping the whole manifest.
std::string describe_key_ids(const Manifest& manifest) {
    std::string out;
    for (size_t i = 0; i < manifest.envelopes.size(); ++i) {
        if (i != 0) out += ", ";
        out += std::to_string(manifest.envelopes[i].key_id);
    }
    return out;
}
} // namespace

bool CasVfs::release_ready_locked(const Manifest& manifest, std::string* why,
                                  std::vector<FileEntry>& opened) const {
    auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    // One decryption pass, and its result is kept: the caller mounts with these entries instead of
    // opening the same envelopes again. On a real release (200k files) that halves the work done
    // while holding the state lock.
    opened.clear();
    bool saw_openable_envelope = false;
    for (const auto& env : manifest.envelopes) {
        Key32 key{};
        if (!keyring_.get_key(env.key_id, key)) continue;
        std::vector<FileEntry> entries;
        if (!open_envelope(env, key, expected_envelope_aad(manifest.version, env.key_id),
                           entries)) {
            // A locked envelope (no key) is skipped above; reaching here means the key IS held
            // and the envelope still would not authenticate. That is a damaged or spliced
            // manifest, not content waiting for a future key, and mounting it would publish a
            // file table the plan disagrees with. Refuse, and say which envelope.
            return fail("envelope for key " + std::to_string(env.key_id) +
                        " failed to authenticate (the manifest is damaged or does not match "
                        "this release)");
        }
        saw_openable_envelope = true;
        // Appended in envelope order, not keyed by key_id: a manifest may seal several envelopes
        // under one key, and a map would silently drop all but the first (and reorder them
        // relative to the table a restart rebuilds).
        for (auto& fe : entries) opened.push_back(std::move(fe));
    }
    // Three distinct situations, three different answers - decided before the empty-plan
    // shortcut, because "no chunks to fetch" says nothing about whether the manifest could be
    // read: a manifest whose envelopes are all locked has nothing to be short of either, and
    // mounting it publishes an empty file table that looks like a store which lost its data.
    //
    //  * some envelope opened - the normal case; every chunk must be present.
    //  * envelopes exist but none opened (no usable key at all) - refused, so a host that has not
    //    delivered any key yet is told that instead of debugging its own store.
    //  * no envelopes at all (a hand-built or chunk-only manifest) - nothing to authenticate.
    if (!manifest.envelopes.empty() && !saw_openable_envelope) {
        return fail("no usable envelope key: none of the manifest's key ids (" +
                    describe_key_ids(manifest) + ") is in the keyring");
    }
    // Nothing about the store is checked here on purpose. Whether the bytes for the mounted
    // release are all present is the host's policy: a client that downloaded one tag must be able
    // to mount and let is_file_ready()/file_missing_bytes() drive the rest, which is why those
    // queries exist at all. The library's job is the manifest and its envelopes - a mount that
    // publishes files whose chunks are absent reads back as truncation, so the *host* decides what
    // "ready to mount" means by asking the planner first.
    return true;
}

bool CasVfs::activate_manifest_locked(const Manifest& release, std::string* why) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    // Switching to a manifest whose chunks are not here would publish a version that reads back as
    // truncated: open() succeeds and read_at() returns -1, which is indistinguishable from a
    // corrupt store. That is exactly the state a failed or interrupted download leaves behind, so
    // refuse the switch and keep the current version. update_mu_ is already held, so no commit or
    // GC can add chunks underneath.
    std::vector<FileEntry> opened;
    if (!release_ready_locked(release, why, opened)) return false;
    // One file records the mount. A failed rename or directory fsync leaves the on-disk state
    // unknown, so GC must wait for the next init() to re-read it rather than guess.
    if (!save_release_file(current_manifest_path(cfg_.storage_dir), release)) {
        manifest_persistence_uncertain_ = true;
        if (why) *why = "current_manifest.bin could not be written";
        return false;
    }

    current_manifest_    = release;
    has_current_release_ = true;
    // Every applied patch was an edit to the release it named; that release is no longer the one
    // being served, so the whole chain ends here.
    applied_patches_.clear();
    applied_patch_unreadable_keys_.clear();
    current_unreadable_keys_.clear();

    // The table comes from the entries the preflight already decrypted. Rebuilding here would
    // open every envelope a second time for the same bytes.
    apply_opened_entries_locked(std::move(opened));
    return true;
}

bool CasVfs::activate_target(const ReleaseTarget& target, std::string* why) {
    std::lock_guard<std::mutex> update_lock(update_mu_);

    const auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    if (target.base.version == 0) return fail("the target has no base release");
    if (!target.is_contiguous()) {
        uint32_t expected = target.base.version;
        for (const auto& p : target.patches) {
            if (p.base_version != expected) {
                return fail("patch p" + std::to_string(p.patch_id) + " applies to v" +
                            std::to_string(p.base_version) + " but the chain is at v" +
                            std::to_string(expected));
            }
            expected = p.target_version;
        }
        return fail("the patch chain is not contiguous");
    }

    // Authenticate every envelope the keyring can open, for the base and each layer, before
    // touching anything. One decryption pass whose result becomes the table, rather than opening
    // the same envelopes again after the swap.
    //
    // The rule is the one mount uses: a locked envelope is skipped (its files are simply not
    // visible yet), but an envelope whose key IS held and which still will not authenticate means
    // the image is damaged or was sealed for another version - refuse rather than publish a table
    // the plan disagrees with.
    std::string auth_error;
    size_t      envelopes_seen = 0;
    size_t      envelopes_opened = 0;
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        for (const auto& env : target.base.envelopes) {
            ++envelopes_seen;
            Key32 key{};
            if (!keyring_.get_key(env.key_id, key)) continue;
            std::vector<FileEntry> ignored;
            if (!open_envelope(env, key, expected_envelope_aad(target.base.version, env.key_id),
                               ignored)) {
                auth_error = "the base release has an envelope for key " +
                             std::to_string(env.key_id) + " that failed to authenticate";
                break;
            }
            ++envelopes_opened;
        }
        if (auth_error.empty()) {
            for (const auto& p : target.patches) {
                for (const auto& env : p.manifest.envelopes) {
                    ++envelopes_seen;
                    Key32 key{};
                    if (!keyring_.get_key(env.key_id, key)) continue;
                    std::vector<FileEntry> ignored;
                    if (!open_envelope(env, key,
                                       patch_envelope_aad(p.base_version, p.target_version,
                                                          p.patch_id, env.key_id),
                                       ignored)) {
                        auth_error = "patch p" + std::to_string(p.patch_id) +
                                     " has an envelope for key " + std::to_string(env.key_id) +
                                     " that failed to authenticate";
                        break;
                    }
                    ++envelopes_opened;
                }
                if (!auth_error.empty()) break;
            }
        }
    }
    if (!auth_error.empty()) return fail(std::move(auth_error));
    // Envelopes exist but not one of them opened: no usable key was ever delivered. Mounting here
    // would publish an empty file table, which reads like a store that lost its data rather than a
    // host that has not sent any key yet.
    if (envelopes_seen > 0 && envelopes_opened == 0) {
        return fail("no usable envelope key: none of the target's key ids is in the keyring");
    }

    // The mount record follows the base only. A chain is runtime state, like a single patch was:
    // a restart returns to the release current_manifest.bin names, and the host re-assembles the
    // target if it still wants the hotfix. Writing it would create a second source of truth that
    // nothing else reads.
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        const bool same_base = has_current_release_ &&
                               current_manifest_.version == target.base.version;
        if (!same_base) {
            if (!save_release_file(current_manifest_path(cfg_.storage_dir), target.base)) {
                manifest_persistence_uncertain_ = true;
                return fail("current_manifest.bin could not be written");
            }
            current_manifest_    = target.base;
            has_current_release_ = true;
            current_unreadable_keys_.clear();
        }
        applied_patches_                  = target.patches;
        applied_patch_unreadable_keys_.clear();
        // Rebuild from scratch rather than layering on top: the target may share its base with
        // what is mounted but not its patches, and a table built by adding would keep entries the
        // new chain deleted. Readers keep their handles; only the lookup changes.
        rebuild_file_table_locked();
    }
    return true;
}

bool CasVfs::activate_manifest(const Manifest& manifest, std::string* why) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    return activate_manifest_locked(manifest, why);
}

bool CasVfs::save_release_file(const std::string& path, const Manifest& manifest) {
    const auto bytes = serialize_manifest(manifest);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

std::vector<DownloadPlanEntry> CasVfs::missing_chunks_for(const Manifest& target_manifest,
                                                           const SyncFilter& filter) const {
    std::vector<DownloadPlanEntry> missing;
    std::unordered_set<Hash32, Hash32Hash> seen;

    // Unfiltered: the whole release, including chunks only a locked envelope can explain. This is
    // the silent pre-download path, and it needs no key at all.
    if (!filter.has_selector()) {
        if (!filter.include_all_when_empty) return missing;
        target_manifest.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
            if (!seen.insert(dp.chunk_id).second) return;
            if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
        });
        return missing;
    }

    // Filtered, envelope by envelope. Since fmt 9 each envelope owns its plan, so every decision
    // here is local: a locked envelope contributes exactly the rows the caller named it by, and an
    // unlocked one exactly the rows its matching files reference.
    const CompiledFilter compiled(filter);
    std::unordered_set<uint32_t> locked_wanted(filter.locked_key_ids.begin(),
                                               filter.locked_key_ids.end());

    std::shared_lock<std::shared_mutex> lock(state_mu_);
    for (const auto& env : target_manifest.envelopes) {
        Key32 key{};
        const bool have_key = keyring_.get_key(env.key_id, key);

        if (!have_key) {
            // No key: tags and paths cannot address this envelope (its file table is unreadable),
            // so the only way to ask for it is by key_id - and then the answer is its whole plan.
            if (locked_wanted.find(env.key_id) == locked_wanted.end()) continue;
            for (const auto& dp : env.download_plan) {
                if (!seen.insert(dp.chunk_id).second) continue;
                if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
            }
            continue;
        }

        // Key held: the envelope is readable, so tags/paths decide and locked_key_ids is ignored.
        // Pulling a whole event after unlocking it would drag in the very files the caller
        // excluded by tag, and it would keep doing so for as long as the argument were passed.
        std::vector<FileEntry> entries;
        if (!open_envelope(env, key, expected_envelope_aad(target_manifest.version, env.key_id),
                           entries)) {
            continue;
        }
        // An index into this envelope's plan only. A chunk_id lookup across the whole release
        // would be ambiguous: the same plaintext under two key_ids yields two different chunk
        // ids, but nothing forbids an id appearing in two plans, and resolving it from the wrong
        // one yields a location holding somebody else's bytes.
        std::unordered_map<Hash32, const DownloadPlanEntry*, Hash32Hash> by_chunk;
        by_chunk.reserve(env.download_plan.size());
        for (const auto& dp : env.download_plan) by_chunk.emplace(dp.chunk_id, &dp);

        for (const auto& fe : entries) {
            if (!compiled.matches(fe)) continue;
            for (const auto& c : fe.chunks) {
                if (!seen.insert(c.chunk_id).second) continue;
                const auto it = by_chunk.find(c.chunk_id);
                // Every chunk of an entry came from this envelope's plan, so a miss means the
                // manifest is internally inconsistent; skipping would silently leave a file
                // incomplete after a "successful" sync.
                if (it == by_chunk.end()) continue;
                if (!store_.has_chunk(c.chunk_id)) missing.push_back(*it->second);
            }
        }
    }

    return missing;
}

// ============================================================================
// Manifest patch
// ============================================================================
//
// A patch is the file-table delta between two releases, so applying one is a manifest operation:
// merge the entries into the file table and remember the patch so a rebuild can do it again.
// Nothing is written to disk, which is what keeps the model free of the state a stack needs.

PatchManifest CasVfs::current_patch() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    // The tip: with a chain applied, the last layer is the one that describes what changed most
    // recently. Callers that need the whole chain use current_target().
    return applied_patches_.empty() ? PatchManifest{} : applied_patches_.back();
}

// ============================================================================
// Release target: base plus a chain of patches
// ============================================================================

bool CasVfs::merge_target(const ReleaseTarget& target, std::vector<TargetEntry>& out,
                          std::string* why) const {
    out.clear();
    const auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    if (target.base.version == 0) return fail("the target has no base release");
    // A gap in the chain means it describes a release that was never produced. Merging it anyway
    // would apply a step to content it was not built against, which is worse than refusing: the
    // result would look like a valid release.
    if (!target.is_contiguous()) {
        uint32_t expected = target.base.version;
        for (const auto& p : target.patches) {
            if (p.base_version != expected) {
                return fail("patch p" + std::to_string(p.patch_id) + " applies to v" +
                            std::to_string(p.base_version) + " but the chain is at v" +
                            std::to_string(expected));
            }
            expected = p.target_version;
        }
        return fail("the patch chain is not contiguous");
    }

    // Path -> entry, folded in place. Ordered so the result is deterministic regardless of the
    // order envelopes happen to be stored in.
    std::map<std::string, TargetEntry> merged;

    // One layer: an envelope set plus the tombstones that belong with it. A release has no
    // tombstones; a patch's apply before its own entries, so a patch that both deletes and
    // provides a path ends up providing it.
    const auto absorb = [&](const std::vector<ManifestEnvelope>& envelopes, uint32_t version,
                            const std::vector<std::string>* tombstones,
                            bool is_patch, uint32_t target_version, uint32_t patch_id) -> bool {
        if (tombstones != nullptr) {
            for (const auto& path : *tombstones) merged.erase(path);
        }
        for (const auto& env : envelopes) {
            Key32 key{};
            // A locked envelope contributes nothing: there is no readable file table, and its
            // bytes are planned wholesale instead of through tags/paths.
            if (!keyring_.get_key(env.key_id, key)) continue;
            const std::string aad =
                is_patch ? patch_envelope_aad(version, target_version, patch_id, env.key_id)
                         : expected_envelope_aad(version, env.key_id);
            std::vector<FileEntry> entries;
            if (!open_envelope(env, key, aad, entries)) {
                // The key is here and the envelope still would not open: damaged, or sealed for
                // another version. Both mean this layer cannot be trusted to describe its files.
                return false;
            }
            for (auto& fe : entries) {
                std::string path = fe.virtual_path;
                merged[std::move(path)] = TargetEntry{env.key_id, std::move(fe)};
            }
        }
        return true;
    };

    if (!absorb(target.base.envelopes, target.base.version, nullptr, false, 0, 0)) {
        return fail("the base release has an envelope that failed to authenticate");
    }
    for (const auto& p : target.patches) {
        if (!absorb(p.manifest.envelopes, p.base_version, &p.deleted_paths, true,
                    p.target_version, p.patch_id)) {
            return fail("patch p" + std::to_string(p.patch_id) +
                        " has an envelope that failed to authenticate");
        }
    }

    out.reserve(merged.size());
    for (auto& kv : merged) out.push_back(std::move(kv.second));
    return true;
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const ReleaseTarget& target,
                                                              const SyncFilter& filter) const {
    std::vector<DownloadPlanEntry> missing;
    std::unordered_set<Hash32, Hash32Hash> seen;

    // Where every chunk the merged view references lives. Each layer's own plan is consulted, so
    // a file the chain left untouched keeps pointing at the pack that originally held it.
    //
    // Later layers overwrite earlier ones on the same chunk id: a repack that moved a chunk updates
    // where it lives, and the newest layer is the one that knows. Assigning rather than emplace() is
    // what makes that true - emplace keeps the first entry it sees, which would pin the oldest pack.
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> locations;
    const auto index_layer = [&](const Manifest& m) {
        m.for_each_plan_entry(
            [&](const DownloadPlanEntry& dp) { locations[dp.chunk_id] = dp; });
    };
    index_layer(target.base);
    for (const auto& p : target.patches) index_layer(p.manifest);

    std::shared_lock<std::shared_mutex> lock(state_mu_);

    // Unfiltered: everything the tip actually references. Not "every chunk any layer mentions" -
    // in a chain that would re-download what a later patch overwrote or deleted, which is exactly
    // the waste merging exists to avoid. Locked envelopes are added below, since their content is
    // unknown rather than absent and the silent pre-download path needs no key for it either.
    //
    // When the merged view cannot be built at all (a damaged envelope with a key), fall back to
    // the whole set: downloading more than necessary is recoverable, downloading less is not.
    if (!filter.has_selector()) {
        if (!filter.include_all_when_empty) return missing;
        std::vector<TargetEntry> all;
        if (merge_target(target, all, nullptr)) {
            for (const auto& te : all) {
                for (const auto& c : te.entry.chunks) {
                    if (!seen.insert(c.chunk_id).second) continue;
                    const auto it = locations.find(c.chunk_id);
                    if (it == locations.end()) continue;
                    if (!store_.has_chunk(c.chunk_id)) missing.push_back(it->second);
                }
            }
        } else {
            for (const auto& kv : locations) {
                if (!seen.insert(kv.first).second) continue;
                if (!store_.has_chunk(kv.first)) missing.push_back(kv.second);
            }
        }
        // Locked envelopes contribute wholesale: their file table is unreadable, so the merged
        // view above has nothing to say about them.
        const auto add_locked_all = [&](const Manifest& m) {
            for (const auto& env : m.envelopes) {
                Key32 key{};
                if (keyring_.get_key(env.key_id, key)) continue;
                for (const auto& dp : env.download_plan) {
                    if (!seen.insert(dp.chunk_id).second) continue;
                    if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
                }
            }
        };
        add_locked_all(target.base);
        for (const auto& p : target.patches) add_locked_all(p.manifest);
        return missing;
    }

    // Filtered. The merged view answers "which files does the tip have" - a file patch2 deleted
    // is absent, so its chunks are never planned even though patch1 published them. That is the
    // saving a chain buys over downloading each step.
    const CompiledFilter compiled(filter);
    std::unordered_set<uint32_t> locked_wanted(filter.locked_key_ids.begin(),
                                               filter.locked_key_ids.end());

    std::vector<TargetEntry> view;
    if (merge_target(target, view, nullptr)) {
        for (const auto& te : view) {
            if (!compiled.matches(te.entry)) continue;
            for (const auto& c : te.entry.chunks) {
                if (!seen.insert(c.chunk_id).second) continue;
                const auto it = locations.find(c.chunk_id);
                // The merged view can only name chunks some layer's plan describes, so a miss
                // means an internally inconsistent target; skipping leaves a file incomplete
                // after a "successful" sync, which is the failure this path must not have.
                if (it == locations.end()) continue;
                if (!store_.has_chunk(c.chunk_id)) missing.push_back(it->second);
            }
        }
    }

    // Locked envelopes are planned wholesale, from every layer: a key_id named here means "take
    // this content", and with no readable table there is nothing finer to ask for.
    const auto add_locked = [&](const Manifest& m) {
        for (const auto& env : m.envelopes) {
            Key32 key{};
            if (keyring_.get_key(env.key_id, key)) continue; // readable: tags/paths decided above
            if (locked_wanted.find(env.key_id) == locked_wanted.end()) continue;
            for (const auto& dp : env.download_plan) {
                if (!seen.insert(dp.chunk_id).second) continue;
                if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
            }
        }
    };
    add_locked(target.base);
    for (const auto& p : target.patches) add_locked(p.manifest);

    return missing;
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(const ReleaseTarget& target,
                                                              const SyncFilter& filter,
                                                              const SyncPlanOptions& opts) const {
    return merge_missing_into_ranges(compute_missing_chunks(target, filter), opts);
}

ReleaseTarget CasVfs::current_target() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    ReleaseTarget t{};
    if (has_current_release_) t.base = current_manifest_;
    t.patches = applied_patches_;
    return t;
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const PatchManifest& patch) const {
    return compute_missing_chunks(patch, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const PatchManifest& patch,
                                                              const SyncFilter& filter) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return patch_missing_chunks_locked(patch, filter);
}

// Requires state_mu_. Facts only: the keyring is read under the caller's lock, which is what makes
// apply_patch's readiness check atomic with the swap that follows it.
std::vector<DownloadPlanEntry> CasVfs::patch_missing_chunks_locked(const PatchManifest& patch,
                                                                 const SyncFilter& filter) const {
    std::vector<DownloadPlanEntry> missing;
    // Deduplicated like the manifest path: a patch whose plan names one chunk twice would
    // otherwise report (and so download and price) it twice.
    std::unordered_set<Hash32, Hash32Hash> seen;
    if (!filter.has_selector()) {
        // Unfiltered: everything the patch describes, including chunks behind envelopes this
        // client cannot open. Same rule as a manifest - it is the pre-download path.
        if (!filter.include_all_when_empty) return missing;
        patch.manifest.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
            if (!seen.insert(dp.chunk_id).second) return;
            if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
        });
        return missing;
    }

    // Same per-envelope rule as the release path: a locked envelope is planned in full when it is
    // named by key_id, and an unlocked one by tags/paths. A patch carries the delta only, so each
    // envelope's plan stays small and needs no access to the release.
    const CompiledFilter compiled(filter);
    std::unordered_set<uint32_t> locked_wanted(filter.locked_key_ids.begin(),
                                               filter.locked_key_ids.end());
    for (const auto& env : patch.manifest.envelopes) {
        Key32 key{};
        const bool have_key = keyring_.get_key(env.key_id, key);

        if (!have_key) {
            if (locked_wanted.find(env.key_id) == locked_wanted.end()) continue;
            for (const auto& dp : env.download_plan) {
                if (!seen.insert(dp.chunk_id).second) continue;
                if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
            }
            continue;
        }

        std::vector<FileEntry> entries;
        if (!open_envelope(env, key,
                           patch_envelope_aad(patch.base_version, patch.target_version, patch.patch_id,
                                       env.key_id),
                           entries)) {
            continue;
        }
        std::unordered_map<Hash32, const DownloadPlanEntry*, Hash32Hash> by_chunk;
        by_chunk.reserve(env.download_plan.size());
        for (const auto& dp : env.download_plan) by_chunk.emplace(dp.chunk_id, &dp);

        for (const auto& fe : entries) {
            if (!compiled.matches(fe)) continue;
            for (const auto& c : fe.chunks) {
                if (!seen.insert(c.chunk_id).second) continue;
                const auto it = by_chunk.find(c.chunk_id);
                if (it == by_chunk.end()) continue;
                if (!store_.has_chunk(c.chunk_id)) missing.push_back(*it->second);
            }
        }
    }

    return missing;
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(const PatchManifest& patch,
                                                              const SyncPlanOptions& opts) const {
    return build_range_sync_plan(patch, SyncFilter{}, opts);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(const PatchManifest& patch,
                                                              const SyncFilter& filter,
                                                              const SyncPlanOptions& opts) const {
    return merge_missing_into_ranges(compute_missing_chunks(patch, filter), opts);
}

bool CasVfs::open_patch_entries_locked(const PatchManifest& patch, std::string* why,
                                       std::vector<FileEntry>& opened) const {
    opened.clear();
    for (const auto& env : patch.manifest.envelopes) {
        Key32 key{};
        if (!keyring_.get_key(env.key_id, key)) continue;
        std::vector<FileEntry> entries;
        // The AAD binds the envelope to (base_version, patch_id), so a patch sealed as one id
        // cannot be opened as another.
        if (!open_envelope(env, key,
                           patch_envelope_aad(patch.base_version, patch.target_version, patch.patch_id,
                                       env.key_id),
                           entries)) {
            if (why) {
                *why = "the patch has an envelope that failed to authenticate (damaged or built "
                       "for another release)";
            }
            return false;
        }
        for (auto& fe : entries) opened.push_back(std::move(fe));
    }
    return true;
}

bool CasVfs::apply_patch(const PatchManifest& patch, std::string* why) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    if (patch.base_version == 0 || patch.target_version == 0 || patch.patch_id == 0) {
        return fail("the patch has no identity (base_version, target_version or patch_id is 0)");
    }
    if (patch.target_version == patch.base_version) {
        return fail("the patch does not change the version (base and target are both v" +
                    std::to_string(patch.base_version) + ")");
    }
    if (patch.manifest.version != patch.base_version) {
        return fail("the patch's manifest version disagrees with its base_version");
    }

    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        if (!has_current_release_) return fail("no release is mounted to patch");
        if (patch.base_version != current_manifest_.version) {
            return fail("the patch applies to v" + std::to_string(patch.base_version) +
                        " but v" + std::to_string(current_manifest_.version) + " is mounted");
        }
        // Authenticate the patch's envelopes once, and keep the entries: the swap below builds the
        // table from them, so the same envelopes are not decrypted twice under this lock.
        //
        // A locked envelope contributes nothing (there is no file table to ask) and GC protects it
        // wholesale, so applying a patch whose sealed layer has not arrived yet is fine - those
        // entries appear once the key does.
        std::vector<FileEntry> opened;
        if (!open_patch_entries_locked(patch, why, opened)) return false;
        // A patch that carries envelopes this keyring cannot open at all would apply its
        // tombstones while every file it adds stays invisible. A pure-deletion patch has no
        // envelopes and is unaffected.
        if (!patch.manifest.envelopes.empty() && opened.empty()) {
            return fail("no usable envelope key: none of the patch's key ids is in the keyring");
        }
        // No has_chunk pass here, for the same reason activation has none: whether a patch's
        // bytes are all present is the host's policy (it decides with plan_patch_ranges), and a
        // client that fetched part of a patch may still want the files it did fetch. The library
        // guarantees the manifest and its envelopes, not the store's completeness.

        // Swap in the new state only after every check passed, so a refusal leaves the install
        // exactly as it was.
        // Appended to the chain: applying v101->v102 on top of v100->v101 is how a target is
        // assembled one step at a time. The contiguity check above is what keeps the order honest.
        applied_patches_.push_back(patch);
        rebuild_file_table_locked();
    }
    return true;
}

bool CasVfs::revert_patch() {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    if (applied_patches_.empty()) return true;
    applied_patches_.clear();
    applied_patch_unreadable_keys_.clear();
    rebuild_file_table_locked();
    return true;
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const Manifest& target_manifest) const {
    return compute_missing_chunks(target_manifest, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const Manifest& target_manifest,
                                                              const SyncFilter& filter) const {
    return missing_chunks_for(target_manifest, filter);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const Manifest& target_manifest,
    const SyncPlanOptions& opts) const {
    return build_range_sync_plan(target_manifest, SyncFilter{}, opts);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const Manifest& target_manifest,
    const SyncFilter& filter,
    const SyncPlanOptions& opts) const {
    auto missing = missing_chunks_for(target_manifest, filter);
    if (missing.empty()) return {};
    return merge_missing_into_ranges(missing, opts);
}

// Merging is a pure function of the sorted entry list, shared by every plan flavour. Keeping it
// in one place is what makes a patch stack's ranges identical in shape to a release's: the
// alternative (a second implementation) drifts the moment one of them learns a new guard.
std::vector<MergedRangeRequest> CasVfs::merge_missing_into_ranges(
    std::vector<DownloadPlanEntry> missing, const SyncPlanOptions& opts) {
    if (missing.empty()) return {};
    std::sort(missing.begin(), missing.end(),
              [](const DownloadPlanEntry& a, const DownloadPlanEntry& b) {
                  if (a.remote_pack_id != b.remote_pack_id) {
                      return a.remote_pack_id < b.remote_pack_id;
                  }
                  return a.remote_offset < b.remote_offset;
              });

    std::vector<MergedRangeRequest> ranges;
    for (const auto& c : missing) {
        // A zero-length chunk cannot be fetched; a corrupt plan can also carry offsets whose
        // end wraps around, which would make the merged range cover the whole file (or
        // nothing). Reject the pair instead of merging it into a bogus request.
        if (c.comp_len == 0) continue;
        if (c.remote_offset > std::numeric_limits<uint64_t>::max() - c.comp_len) return {};
        const uint64_t c_start = c.remote_offset;
        const uint64_t c_end   = c.remote_offset + c.comp_len - 1;

        if (!ranges.empty() && ranges.back().remote_pack_id == c.remote_pack_id) {
            auto& cur = ranges.back();
            // cur.end_offset + 1 would wrap when it is UINT64_MAX; such a range already
            // covers everything after the chunk, so treat the gap as zero.
            const uint64_t gap =
                (cur.end_offset == std::numeric_limits<uint64_t>::max() || c_start <= cur.end_offset + 1)
                    ? 0
                    : (c_start - (cur.end_offset + 1));
            const uint64_t merged_end = std::max(cur.end_offset, c_end);
            const uint64_t merged_len = merged_end - cur.start_offset + 1;
            if (gap <= opts.max_gap_bytes && merged_len <= opts.max_range_bytes) {
                cur.end_offset = merged_end;
                cur.chunks.push_back(c);
                continue;
            }
        }
        MergedRangeRequest req{};
        req.remote_pack_id = c.remote_pack_id;
        req.start_offset   = c_start;
        req.end_offset     = c_end;
        req.chunks.push_back(c);
        ranges.push_back(std::move(req));
    }
    return ranges;
}

bool CasVfs::commit_downloaded_chunks(const std::vector<VolumeStore::PendingChunk>& chunks,
                                      const Manifest* manifest_to_activate,
                                      bool verify_hash,
                                      VolumeStore::CommitError* out_error) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    // Phase 1 & 2: append chunks + fsync + persist index
    if (!store_.append_and_commit_chunks(chunks, verify_hash, out_error)) {
        return false;
    }
    // Phase 3: atomic rename of current_manifest.bin (when activating)
    if (manifest_to_activate != nullptr) {
        return activate_manifest_locked(*manifest_to_activate, nullptr);
    }
    return true;
}

std::shared_ptr<VirtualFileHandle> CasVfs::open(const std::string& virtual_path) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    auto it = file_table_.find(virtual_path);
    if (it == file_table_.end()) return nullptr;
    auto h = std::make_shared<VirtualFileHandle>();
    h->entry = it->second;
    return h;
}

bool CasVfs::file_exists(const std::string& virtual_path) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return file_table_.find(virtual_path) != file_table_.end();
}

std::vector<std::string> CasVfs::list_files() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<std::string> out;
    out.reserve(file_table_.size());
    for (const auto& kv : file_table_) out.push_back(kv.first);
    std::sort(out.begin(), out.end());
    return out;
}

bool CasVfs::is_file_ready(const std::string& virtual_path) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    const auto it = file_table_.find(virtual_path);
    if (it == file_table_.end()) return false;
    for (const auto& c : it->second->chunks) {
        if (!store_.has_chunk(c.chunk_id)) return false;
    }
    return true;
}

uint64_t CasVfs::file_missing_bytes(const std::string& virtual_path) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    const auto it = file_table_.find(virtual_path);
    if (it == file_table_.end()) return 0;
    // Count each distinct chunk once: a file may reference the same chunk twice, and the
    // download only pays for it once.
    uint64_t missing = 0;
    std::unordered_set<Hash32, Hash32Hash> seen;
    for (const auto& c : it->second->chunks) {
        if (!seen.insert(c.chunk_id).second) continue;
        if (!store_.has_chunk(c.chunk_id)) missing += c.comp_len;
    }
    return missing;
}

std::vector<std::string> CasVfs::file_tags(const std::string& virtual_path) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    const auto it = file_table_.find(virtual_path);
    if (it == file_table_.end()) return {};
    // Untagged entries are reported as the default tag rather than as an empty list:
    // that is how GC and the planner treat them, and a caller comparing against
    // subscribed_tags() must see the same answer.
    if (it->second->tags.empty()) return {kDefaultTag};
    return it->second->tags;
}

std::vector<std::string> CasVfs::list_files_by_tag(const std::string& tag) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<std::string> out;
    for (const auto& kv : file_table_) {
        const auto& tags = kv.second->tags;
        const bool hit = tags.empty() ? (tag == kDefaultTag)
                                      : std::find(tags.begin(), tags.end(), tag) != tags.end();
        if (hit) out.push_back(kv.first);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::shared_ptr<const std::vector<uint8_t>> CasVfs::load_plaintext_chunk(
    const ChunkRef& ref, const Key32& content_key) const {
    // Key on everything the decompressor needs, not just the ChunkID: the same
    // ciphertext is a compressed frame in one file and a Raw payload in another.
    const ChunkLruCache::Key cache_key{ref.chunk_id, ref.flags, ref.raw_len};
    if (auto cached = cache_.get(cache_key)) {
        return cached;
    }

    std::vector<uint8_t> cipher;
    if (!store_.read_chunk_ciphertext(ref.chunk_id, cipher) || cipher.size() != ref.comp_len) {
        return nullptr;
    }

    std::vector<uint8_t> payload;
    if (!mle_decrypt_chunk(content_key, cipher.data(), cipher.size(), payload)) {
        return nullptr;
    }

    auto raw = std::make_shared<std::vector<uint8_t>>();
    if (!smart_decompress(payload.data(), payload.size(), ref.flags, ref.raw_len, *raw,
                          kMaxChunkRawBytes)) {
        return nullptr;
    }

    cache_.put(cache_key, raw);
    return raw;
}

int64_t CasVfs::read_at(const VirtualFileHandle& handle, uint64_t pos, void* dst, size_t len) const {
    if (!handle.entry || (!dst && len > 0)) return -1;
    const FileEntry& fe = *handle.entry;

    // Unity 2019 requirement: graceful EOF truncation (never error on out-of-bounds read)
    if (pos >= fe.raw_size || len == 0) {
        return 0;
    }
    // Clamp to INT64_MAX as well: the return value is the byte count as int64_t, and a
    // caller passing SIZE_MAX would otherwise make it negative, which reads as an error.
    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(
        std::min<uint64_t>(len, fe.raw_size - pos),
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
    if (fe.chunks.empty()) return 0;

    // Binary search for the first chunk containing `pos`
    auto it = std::upper_bound(
        fe.chunks.begin(), fe.chunks.end(), pos,
        [](uint64_t target, const ChunkRef& c) { return target < c.raw_offset; });
    if (it != fe.chunks.begin()) {
        --it;
    }

    uint8_t* out_ptr = static_cast<uint8_t*>(dst);
    size_t remaining = to_read;
    uint64_t cur_pos = pos;

    while (remaining > 0 && it != fe.chunks.end()) {
        const ChunkRef& c = *it;
        if (cur_pos < c.raw_offset || cur_pos >= c.raw_offset + c.raw_len) {
            return -1;
        }
        auto plain = load_plaintext_chunk(c, fe.content_key);
        if (!plain || plain->size() != c.raw_len) {
            return -1;
        }
        const size_t in_chunk_off = static_cast<size_t>(cur_pos - c.raw_offset);
        const size_t copy_n = std::min<size_t>(remaining, c.raw_len - in_chunk_off);
        std::memcpy(out_ptr, plain->data() + in_chunk_off, copy_n);

        out_ptr   += copy_n;
        cur_pos   += copy_n;
        remaining -= copy_n;
        ++it;
    }

    return static_cast<int64_t>(to_read - remaining);
}

bool CasVfs::extract_to_file(const std::string& virtual_path, const std::string& dest_path) const {
    auto h = open(virtual_path);
    if (!h) return false;

    std::error_code ec;
    auto parent = fsutf8::path_from_utf8(dest_path).parent_path();
    if (!parent.empty()) {
        // Persist the new destination directory the same way the store does.
        // create_directories_durable() takes a UTF-8 path; path::string() would hand it the
        // local ANSI form on Windows and mangle a non-ASCII destination.
        if (!VolumeStore::create_directories_durable(fsutf8::utf8_from_path(parent))) {
            return false;
        }
    }

    // Per-writer staging name: concurrent exports to the same destination must
    // not interleave into one shared file.
    const std::string tmp_path = VolumeStore::staging_path_for(dest_path);
    {
        std::ofstream ofs(fsutf8::path_from_utf8(tmp_path), std::ios::binary | std::ios::trunc);
        if (!ofs) {
            fs::remove(fsutf8::path_from_utf8(tmp_path), ec);
            return false;
        }

        constexpr size_t kBufSize = 256 * 1024;
        std::vector<uint8_t> buf(kBufSize);
        uint64_t pos = 0;
        const uint64_t total = h->entry->raw_size;
        while (pos < total) {
            int64_t n = read_at(*h, pos, buf.data(), kBufSize);
            if (n < 0) {
                ofs.close();
                fs::remove(fsutf8::path_from_utf8(tmp_path), ec);
                return false;
            }
            if (n == 0) break;
            ofs.write(reinterpret_cast<const char*>(buf.data()), n);
            if (!ofs) {
                ofs.close();
                fs::remove(fsutf8::path_from_utf8(tmp_path), ec);
                return false;
            }
            pos += static_cast<uint64_t>(n);
        }
        ofs.flush();
        if (!ofs || pos != total) {
            ofs.close();
            fs::remove(fsutf8::path_from_utf8(tmp_path), ec);
            return false;
        }
    }

    // Content integrity is already established chunk by chunk: every chunk id is
    // BLAKE3(ciphertext) and every chunk is AEAD-authenticated on the way out, so a
    // whole-file digest would only re-hash bytes that have already been verified.

    // fsync the payload, then replace atomically with the store's transient-
    // contention retry, and finally persist the parent directory entry.
    return VolumeStore::atomic_replace_file(tmp_path, dest_path);
}

GcStats CasVfs::run_gc(double compaction_threshold, uint32_t max_volumes,
                       const SyncFilter& keep_filter,
                       const std::vector<Manifest>& extra_live_manifests) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    // An unreadable manifest during init leaves the live set incomplete; collecting then would
    // delete chunks the on-disk manifest still references. Same after a manifest write whose
    // directory fsync failed: the disk state is unknown until a fresh init() re-reads it.
    if (init_failed_) return {};
    if (manifest_persistence_uncertain_) return {};

    // Joint Mark phase. The mounted release is marked selectively, so a tag the caller no longer
    // wants can actually be reclaimed; everything the caller names in extra_live_manifests is
    // marked wholesale, because the VFS is not the one deciding it is still needed.
    // Compiled before taking the lock: the index is built from the caller's filter, not from any
    // state, so a GC holding the lock never pays for it.
    const CompiledFilter compiled(keep_filter);
    std::unordered_set<Hash32, Hash32Hash> live_set;
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);

        if (has_current_release_) {
            // file_table_ is exactly the set of files this store can currently read (one entry
            // per unlocked envelope), so no envelope is decrypted for this pass. Marking is by
            // the caller's keep filter alone: a file the filter excludes contributes nothing, and
            // its envelope's remaining chunks are decided below.
            std::unordered_set<const FileEntry*> current_entries;
            for (const auto& kv : file_table_) {
                const FileEntry& fe = *kv.second;
                current_entries.insert(&fe);
                if (!compiled.matches(fe)) continue;
                for (const auto& c : fe.chunks) live_set.insert(c.chunk_id);
            }
            // Envelopes the file table cannot explain are marked from their own plan.
            //
            // Before fmt 9 this was a complement over the top-level plan ("every plan entry not
            // visible"), which was release-wide: one damaged envelope forced the whole plan to be
            // protected. Since each envelope now owns its plan, the answer is local and needs no
            // decryption at all - the two facts that decide it were recorded when the table was
            // built (rebuild_file_table_locked) rather than being recomputed here.
            //
            // Two reasons mean "keep this envelope's whole plan":
            //   * no key - genuinely locked, the everyday pre-download case. The VFS cannot
            //     decrypt it and cannot know which tags the host would accept losing.
            //   * key present, authentication failed - damaged or spliced, recorded per key_id.
            //
            // Recomputing either here would mean opening every envelope again under the state
            // write lock: a second full decryption of a 200k-file table, for an answer the marking
            // pass above already has.
            for (const auto& env : current_manifest_.envelopes) {
                Key32 key{};
                const bool locked = !keyring_.get_key(env.key_id, key);
                if (!locked && current_unreadable_keys_.find(env.key_id) ==
                                   current_unreadable_keys_.end()) {
                    continue;
                }
                for (const auto& dp : env.download_plan) live_set.insert(dp.chunk_id);
            }

            // A patch is runtime only: a restart drops it and serves current_manifest.bin's own
            // file table again. So while one is applied, the release's wanted files have to be
            // marked from the release as well - the patch may delete a file whose chunks are also
            // referenced by an unwanted one, and marking only the merged view would then collect
            // bytes the next start needs. Skipped when no patch is applied, where the merged view
            // already is the release and the extra decrypt pass buys nothing.
            const bool chain_on_release =
                !applied_patches_.empty() &&
                applied_patches_.front().base_version == current_manifest_.version;
            if (chain_on_release) {
                for (const auto& env : current_manifest_.envelopes) {
                    Key32 key{};
                    if (!keyring_.get_key(env.key_id, key)) continue;
                    std::vector<FileEntry> entries;
                    if (!open_envelope(env, key,
                                       expected_envelope_aad(current_manifest_.version, env.key_id),
                                       entries)) {
                        continue;
                    }
                    for (const auto& fe : entries) {
                        if (!compiled.matches(fe)) continue;
                        for (const auto& c : fe.chunks) live_set.insert(c.chunk_id);
                    }
                }
            }

            // Each applied patch follows the same rule, layer by layer and from its own recorded
            // state: a sealed envelope keeps its whole plan, a readable one is decided above from
            // the merged table, and a damaged one pins only itself. Layers that a later patch
            // overwrote are still marked here - their unreadable envelopes are unknown content,
            // not garbage - while their readable files have already been collected by the filter.
            if (chain_on_release) {
                for (size_t layer = 0; layer < applied_patches_.size(); ++layer) {
                    for (const auto& env : applied_patches_[layer].manifest.envelopes) {
                        Key32 key{};
                        const bool locked = !keyring_.get_key(env.key_id, key);
                        if (!locked && applied_patch_unreadable_keys_[layer].find(env.key_id) ==
                                           applied_patch_unreadable_keys_[layer].end()) {
                            continue;
                        }
                        for (const auto& dp : env.download_plan) live_set.insert(dp.chunk_id);
                    }
                }
            }

            // Snapshots normally cover entries evicted from the table by a version switch, which
            // are not considered above. An entry still in the table has already been decided:
            // only an extra holder (an open handle) can still need an unwanted file's chunks,
            // e.g. a track that is playing while its tag stops being requested.
            auto expired = std::remove_if(file_snapshots_.begin(), file_snapshots_.end(),
                [&](const std::weak_ptr<const FileEntry>& weak) {
                    auto snapshot = weak.lock();
                    if (!snapshot) return true;
                    // lock() itself holds one reference, the table holds another.
                    const bool held_by_handle =
                        snapshot.use_count() > 2 ||
                        current_entries.find(snapshot.get()) == current_entries.end();
                    if (held_by_handle) {
                        for (const auto& chunk : snapshot->chunks) live_set.insert(chunk.chunk_id);
                    }
                    return false;
                });
            file_snapshots_.erase(expired, file_snapshots_.end());
        } else {
            auto expired = std::remove_if(file_snapshots_.begin(), file_snapshots_.end(),
                [&](const std::weak_ptr<const FileEntry>& weak) {
                    auto snapshot = weak.lock();
                    if (!snapshot) return true;
                    for (const auto& chunk : snapshot->chunks) live_set.insert(chunk.chunk_id);
                    return false;
                });
            file_snapshots_.erase(expired, file_snapshots_.end());
        }

        // Whatever the caller says it still needs: a pre-downloaded release it has not mounted, a
        // version it keeps for rollback. Marked wholesale on purpose - the VFS cannot tell which
        // chunks of a manifest the host would accept losing.
        for (const auto& m : extra_live_manifests) {
            m.for_each_plan_entry(
                [&](const DownloadPlanEntry& dp) { live_set.insert(dp.chunk_id); });
        }

        // Sweep while still holding the state lock. Releasing it here leaves a window where
        // open() can publish a handle for a file that was not marked (an unwanted tag is the
        // everyday case): the handle is legitimate, the sweep then deletes its chunks, and the
        // read fails mid-stream. GC is exclusive by definition, so readers wait for it instead of
        // racing it.
        return store_.run_gc(live_set, compaction_threshold, max_volumes);
    }
}

bool CasVfs::rebuild_index() {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    return store_.rebuild_index_from_volumes();
}

size_t CasVfs::indexed_chunk_count() const {
    return store_.chunk_count();
}

size_t CasVfs::tracked_snapshot_count() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return file_snapshots_.size();
}

uint32_t CasVfs::current_version() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return has_current_release_ ? current_manifest_.version : 0;
}

} // namespace casvfs
