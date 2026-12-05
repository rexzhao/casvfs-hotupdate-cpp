#include "casvfs/vfs.hpp"
#include "fs_utf8.hpp"
#include "bin_io.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>

namespace fs = std::filesystem;

namespace casvfs {

namespace {

std::string pending_manifest_dir(const std::string& storage_dir) {
    return storage_dir + "/pending_manifests";
}

std::string pending_manifest_path(const std::string& storage_dir, uint32_t version) {
    std::ostringstream oss;
    oss << pending_manifest_dir(storage_dir) << "/pending_v"
        << std::setw(4) << std::setfill('0') << version << ".bin";
    return oss.str();
}

// Where the mounted release is recorded: current_manifest.bin / rollback_manifest.bin. A v6
// release is one manifest, so this is the only state file the mount needs.
std::string release_state_path(const std::string& storage_dir, bool rollback) {
    return storage_dir + (rollback ? "/rollback_manifest.bin" : "/current_manifest.bin");
}

std::string expected_envelope_aad(uint32_t manifest_version, uint32_t key_id) {
    return "v" + std::to_string(manifest_version) + ":key" + std::to_string(key_id);
}


// Matches the names written by pending_manifest_path(): "pending_vNNNN.bin".
bool is_pending_manifest_filename(const std::string& name) {
    constexpr const char* kPrefix = "pending_v";
    constexpr const char* kExt    = ".bin";
    constexpr size_t kPrefixLen   = 9; // strlen("pending_v")
    constexpr size_t kExtLen      = 4; // strlen(".bin")
    if (name.size() <= kPrefixLen + kExtLen) return false;
    if (name.compare(0, kPrefixLen, kPrefix) != 0) return false;
    if (name.compare(name.size() - kExtLen, kExtLen, kExt) != 0) return false;
    for (size_t i = kPrefixLen; i < name.size() - kExtLen; ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

} // namespace

namespace {

// Persisted keyring = in-memory keyring minus session-scoped keys.
struct PersistedKeyring {
    std::vector<uint8_t> bytes; // empty when no persisted keys remain
    bool                 empty = true;
};

PersistedKeyring persisted_snapshot(const Keyring& keyring,
                                    const std::unordered_set<uint32_t>& session_keys) {
    PersistedKeyring out{};
    Keyring persisted;
    size_t kept = 0;
    for (uint32_t id : keyring.list_key_ids()) {
        if (session_keys.count(id) != 0) continue;
        Key32 key{};
        if (!keyring.get_key(id, key)) continue;
        persisted.set_key(id, key);
        ++kept;
    }
    if (kept > 0) {
        out.bytes = persisted.serialize();
        out.empty = false;
    }
    return out;
}

// The only place that turns a snapshot into keyring.bin. "No persisted keys" is
// represented by the absence of the file, so an empty snapshot removes it (and
// confirms the unlink with a directory fsync) instead of growing an empty file.
// Every publisher must go through here: the three keyring entry points used to
// carry their own copy of this logic and drifted apart, which is how a
// session-scoped key ended up on disk.
bool publish_keyring_file(const std::string& storage_dir, const PersistedKeyring& snapshot) {
    const std::string kr_path = storage_dir + "/keyring.bin";
    if (!snapshot.empty) {
        return VolumeStore::atomic_write_file(kr_path, snapshot.bytes.data(), snapshot.bytes.size());
    }
    std::error_code ec;
    if (!fs::remove(fsutf8::path_from_utf8(kr_path), ec) && ec) return false;
    return VolumeStore::fsync_directory(storage_dir);
}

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

    // The loaded state is accumulated here and only published once every file has
    // been read successfully. A failed init therefore never wrecks what the instance
    // was already serving, and a re-init that follows deleted files really does drop
    // the stale entries instead of merging the new (empty) disk into memory.
    Keyring next_keyring{};
    std::vector<Manifest> next_pending;
    SubscriptionState next_subscriptions{};
    next_subscriptions.tags.push_back(kDefaultTag);

    // Every failure below latches init_failed_. The in-memory live set is then not a
    // faithful picture of the disk, so GC must keep refusing to collect - even if the
    // caller ignores this function's return value.
    auto fail = [this]() {
        init_failed_ = true;
        return false;
    };
    if (!store_ok) return fail();

    // Load keyring if present. A keyring file that exists but cannot be parsed must
    // fail init: silently continuing degrades every envelope to "locked", so
    // list_files() returns nothing and callers cannot distinguish corruption from a
    // genuinely empty manifest.
    const std::string kr_path = cfg_.storage_dir + "/keyring.bin";
    {
        std::ifstream ifs(fsutf8::path_from_utf8(kr_path), std::ios::binary | std::ios::ate);
        std::error_code ec;
        if (ifs) {
            const std::streamoff sz = ifs.tellg();
            if (sz <= 0) return fail(); // serialize() always emits a magic header
            ifs.seekg(0, std::ios::beg);
            std::vector<uint8_t> buf(static_cast<size_t>(sz));
            if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return fail();
            if (!next_keyring.deserialize(buf.data(), buf.size())) return fail();
        } else if (fs::exists(fsutf8::path_from_utf8(kr_path), ec) || ec) {
            // Present but unreadable (permissions / locked). exists() sets ec and
            // returns false when the status cannot be determined at all, which is just
            // as bad: "maybe there is a keyring we cannot see" must not pass as
            // "there is none".
            return fail();
        }
    }

    // The mounted release is one manifest, so this is a plain load of one file. A present but
    // unreadable record fails init rather than starting empty: an empty mount would let GC
    // reclaim everything the file still references.
    Manifest next_release{};
    bool has_next_release = false;
    {
        const ManifestLoad st =
            read_manifest_file(release_state_path(cfg_.storage_dir, false), next_release);
        if (st == ManifestLoad::Unreadable) return fail();
        has_next_release = st == ManifestLoad::Loaded;
    }

    // Same for the rollback pair (GC joint mark protection).
    Manifest next_rollback_release{};
    bool has_next_rollback_release = false;
    {
        const ManifestLoad st =
            read_manifest_file(release_state_path(cfg_.storage_dir, true), next_rollback_release);
        if (st == ManifestLoad::Unreadable) return fail();
        has_next_rollback_release = st == ManifestLoad::Loaded;
    }

    // Load persisted pending manifests so GC protects pre-downloaded chunks across
    // restarts. Filter by the exact name clear_pending_manifests() maintains, so a
    // stray .bin a host dropped in here can neither fail init nor lock GC out.
    const std::string pdir = pending_manifest_dir(cfg_.storage_dir);
    std::error_code ec;
    if (fs::exists(fsutf8::path_from_utf8(pdir), ec)) {
        // Bind the iterator so an unreadable directory surfaces instead of ending
        // the walk like a completed scan (which would drop every pending chunk).
        for (fs::directory_iterator it(fsutf8::path_from_utf8(pdir), ec), end;
         !ec && it != end; it.increment(ec)) {
            const auto& entry = *it;
            std::error_code stat_ec;
            if (!entry.is_regular_file(stat_ec)) {
                if (stat_ec) return fail();
                continue;
            }
            if (!is_pending_manifest_filename(fsutf8::utf8_from_path(entry.path().filename()))) continue;
            Manifest pm{};
            // A record that is present but unreadable must fail init: the chunks it protects
            // would otherwise look unreferenced to the next GC.
            if (!load_release_file(fsutf8::utf8_from_path(entry.path()), pm)) return fail();
            next_pending.push_back(std::move(pm));
        }
        if (ec) return fail();
    } else if (ec) {
        return fail();
    }

    // A patch is not persisted, so there is nothing to restore here: a restart returns to the
    // release current_root.bin names. That is the whole reason this model has no state file to
    // corrupt, and no stale-stack case to reason about.

    // Subscriptions decide what activation, planning and GC treat as "wanted", so a
    // corrupted file must not degrade to the default: silently dropping to {core}
    // would let the next GC reclaim every optional package the player downloaded.
    const std::string subs_path = cfg_.storage_dir + "/subscriptions.bin";
    {
        std::ifstream ifs(fsutf8::path_from_utf8(subs_path), std::ios::binary | std::ios::ate);
        std::error_code subs_ec;
        if (ifs) {
            const std::streamoff sz = ifs.tellg();
            if (sz <= 0) return fail(); // serialize() always emits a header
            ifs.seekg(0, std::ios::beg);
            std::vector<uint8_t> buf(static_cast<size_t>(sz));
            if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return fail();
            if (!deserialize_subscriptions(buf.data(), buf.size(), next_subscriptions)) return fail();
        } else if (fs::exists(fsutf8::path_from_utf8(subs_path), subs_ec) || subs_ec) {
            return fail();
        }
    }

    // Everything loaded: publish it in one step. This is also the authority for
    // clearing the "memory may not match disk" pauses, because init() is the one
    // place that re-reads the manifests from disk.
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        keyring_                = std::move(next_keyring);
        current_manifest_       = std::move(next_release);
        has_current_release_    = has_next_release;
        rollback_manifest_      = std::move(next_rollback_release);
        has_rollback_release_   = has_next_rollback_release;
        pending_releases_.clear();
        pending_releases_ = std::move(next_pending);
        subscriptions_          = std::move(next_subscriptions);
        normalize_subscriptions(subscriptions_);
        // The keyring was just re-read, so no session-scoped marking can still apply.
        session_keys_.clear();
        rebuild_file_table_locked();
    }
    init_failed_ = false;
    manifest_persistence_uncertain_ = false;
    runtime_mount_diverged_ = false;
    return true;
}

void CasVfs::add_key(uint32_t key_id, const Key32& key) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    // Adding a key without the session qualifier makes it persistable, so drop
    // any earlier session marking for this id.
    session_keys_.erase(key_id);
    keyring_.set_key(key_id, key);
    if (has_current_release_) {
        rebuild_file_table_locked();
    }
}

void CasVfs::add_key_session(uint32_t key_id, const Key32& key) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    session_keys_.insert(key_id);
    keyring_.set_key(key_id, key);
    if (has_current_release_) {
        rebuild_file_table_locked();
    }
}

void CasVfs::remove_key(uint32_t key_id) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    keyring_.remove_key(key_id);
    session_keys_.erase(key_id);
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

bool CasVfs::remove_key_and_save(uint32_t key_id) {
    std::lock_guard<std::mutex> io_lock(keyring_io_mu_);

    // Publish the post-remove keyring first (same write-then-publish contract as
    // add_key_and_save): on failure memory still holds the key, so a retry is safe.
    PersistedKeyring snapshot;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        auto next = keyring_;
        next.remove_key(key_id);
        auto next_session = session_keys_;
        next_session.erase(key_id);
        snapshot = persisted_snapshot(next, next_session);
    }
    if (!publish_keyring_file(cfg_.storage_dir, snapshot)) {
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(state_mu_);
    keyring_.remove_key(key_id);
    session_keys_.erase(key_id);
    if (has_current_release_) {
        rebuild_file_table_locked();
    }
    return true;
}

bool CasVfs::save_keyring() const {
    // Serialize keyring publications against each other (not against GC or
    // manifest commits): otherwise two concurrent saves could both write
    // keyring.bin and a slower one could republish an older snapshot over a
    // newer one.
    std::lock_guard<std::mutex> io_lock(keyring_io_mu_);
    PersistedKeyring snapshot;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        snapshot = persisted_snapshot(keyring_, session_keys_);
    }
    // state_mu_ is released before the write so read-only callers (open/read_at/
    // list_files) are never blocked by the file fsync + rename below.
    return publish_keyring_file(cfg_.storage_dir, snapshot);
}

bool CasVfs::add_key_and_save(uint32_t key_id, const Key32& key) {
    std::lock_guard<std::mutex> io_lock(keyring_io_mu_);
    // Publish a copy of the post-add keyring first: the directory entry is
    // fsynced here, and only a durable file may be mirrored in memory. A failed
    // write therefore leaves both the disk and the memory keyring unchanged,
    // so a retry does not pile up unlocked state.
    PersistedKeyring snapshot;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        auto next = keyring_;
        next.set_key(key_id, key);
        // This call is an explicit request to persist key_id, so a stale
        // session marking must not filter it back out of the published file.
        auto next_session = session_keys_;
        next_session.erase(key_id);
        snapshot = persisted_snapshot(next, next_session);
    }
    if (!publish_keyring_file(cfg_.storage_dir, snapshot)) {
        return false;
    }
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    // Drop the session marking before the idempotent early return below:
    // otherwise a key that was first added as session-scoped keeps poisoning
    // later publications even though it is now on disk.
    session_keys_.erase(key_id);
    if (keyring_.has_key(key_id)) {
        Key32 existing{};
        if (keyring_.get_key(key_id, existing) && existing == key) {
            return true; // Same key already live (e.g. a concurrent add won)
        }
    }
    keyring_.set_key(key_id, key);
    if (has_current_release_) {
        rebuild_file_table_locked();
    }
    return true;
}

void CasVfs::rebuild_file_table_locked() {
    // Called on every unlock/version switch (caller holds state_mu_ exclusively),
    // so drop snapshots that no longer have a live handle here rather than
    // letting them accumulate until the next GC pass.
    auto expired = std::remove_if(file_snapshots_.begin(), file_snapshots_.end(),
        [](const std::weak_ptr<const FileEntry>& weak) { return weak.expired(); });
    file_snapshots_.erase(expired, file_snapshots_.end());

    file_table_.clear();
    // Set only when an envelope could not be opened *although its key was present*. A merely
    // locked envelope (key absent) needs no flag: its files are not in file_table_, so its chunks
    // are not in `visible`, and GC marks everything not visible. A key that is present and still
    // does not authenticate the envelope means the manifest is damaged or spliced, and then the
    // file table is not a faithful view of the plan - that is the case worth protecting whole.
    current_manifest_unreadable_ = false;
    if (!has_current_release_) return;
    for (const auto& env : current_manifest_.envelopes) {
        Key32 k{};
        if (!keyring_.get_key(env.key_id, k)) {
            // Locked, not unreadable: these chunks are unreachable through `visible` and will be
            // protected by GC's not-visible rule, exactly like a pre-sealed release file.
            continue;
        }
        std::vector<FileEntry> entries;
        // open_envelope() verifies the version-bound AAD, so a spliced envelope is rejected
        // exactly where a wrong key is.
        if (!open_envelope(env, k,
                           expected_envelope_aad(current_manifest_.version, env.key_id),
                           current_manifest_.download_plan, entries)) {
            current_manifest_unreadable_ = true;
            continue;
        }
        for (auto& fe : entries) {
            std::string path = fe.virtual_path;
            auto snapshot = std::make_shared<const FileEntry>(std::move(fe));
            file_snapshots_.emplace_back(snapshot);
            file_table_[std::move(path)] = std::move(snapshot);
        }
    }

    // The applied patch, if any, goes on top: tombstones first, then its entries. Delete before
    // add so a patch that both hides a release file and provides its replacement ends up
    // providing it - the order a reader would assume.
    applied_patch_unreadable_ = false;
    if (!has_applied_patch_) return;
    // A patch for another release must not be merged. apply_patch() refuses that, but a release
    // switch can happen afterwards; merging then would show files belonging to a version this
    // install no longer has.
    if (!has_current_release_ || applied_patch_.base_version != current_manifest_.version) {
        return;
    }
    for (const auto& del : applied_patch_.deleted_paths) {
        file_table_.erase(del);
    }
    for (const auto& env : applied_patch_.manifest.envelopes) {
        Key32 k{};
        if (!keyring_.get_key(env.key_id, k)) {
            // Same distinction as the release above: a locked envelope is not an unreadable one.
            // Its chunks are absent from `visible`, which is what GC protects.
            continue;
        }
        std::vector<FileEntry> entries;
        // The AAD binds the envelope to (base_version, patch_id), so a patch sealed as one id
        // cannot be opened as another.
        if (!open_envelope(env, k,
                           patch_envelope_aad(applied_patch_.base_version, applied_patch_.patch_id,
                                              env.key_id),
                           applied_patch_.manifest.download_plan, entries)) {
            applied_patch_unreadable_ = true;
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

bool CasVfs::activate_manifest(const Manifest& manifest, bool persist_atomic) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    return activate_manifest_locked(manifest, persist_atomic);
}

bool CasVfs::file_wanted_locked(const FileEntry& entry) const {
    if (subscription_has_pin(subscriptions_, entry.virtual_path)) return true;
    if (entry.tags.empty()) {
        // An untagged entry belongs to the default tag: excluding it would leave a file
        // that is visible but never protected.
        return subscription_has_tag(subscriptions_, kDefaultTag);
    }
    for (const auto& tag : entry.tags) {
        if (subscription_has_tag(subscriptions_, tag)) return true;
    }
    return false;
}

bool CasVfs::release_ready_locked(const Manifest& manifest) const {
    // A manifest with an empty download_plan carries no chunks this store can fetch; skip the
    // preflight rather than refusing to mount hand-built manifests.
    if (manifest.download_plan.empty()) return true;

    std::unordered_set<Hash32, Hash32Hash> required;
    bool saw_openable_envelope = false;
    for (const auto& env : manifest.envelopes) {
        Key32 key{};
        if (!keyring_.get_key(env.key_id, key)) continue;
        std::vector<FileEntry> entries;
        if (!open_envelope(env, key, expected_envelope_aad(manifest.version, env.key_id),
                           manifest.download_plan, entries)) {
            continue;
        }
        saw_openable_envelope = true;
        for (const auto& fe : entries) {
            // Unsubscribed optional tags are allowed to be absent: that is the whole point of a
            // per-tag sync, and sync + activate can land in either order.
            if (!file_wanted_locked(fe)) continue;
            for (const auto& c : fe.chunks) required.insert(c.chunk_id);
        }
    }
    // Nothing is readable yet (no key, or every envelope is locked). Publishing the version
    // hides no data that could read back as truncated, so let it through; the files appear once
    // the key arrives.
    if (!saw_openable_envelope) return true;

    for (const auto& id : required) {
        if (!store_.has_chunk(id)) return false;
    }
    return true;
}

bool CasVfs::activate_manifest_locked(const Manifest& release, bool persist_atomic) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    // Switching to a manifest whose wanted chunks are not here would publish a version that
    // reads back as truncated: open() succeeds and read_at() returns -1, which is
    // indistinguishable from a corrupt store. That is exactly the state a failed or interrupted
    // download leaves behind, so refuse the switch and keep the current version and the pending
    // manifest intact. update_mu_ is already held, so no commit or GC can add chunks underneath.
    if (!release_ready_locked(release)) {
        return false;
    }
    if (persist_atomic) {
        // One file describes the mounted release; the rollback pair follows the same rule. Both
        // are plain manifests now, so there is no stale "other form" to clean up.
        const std::string current_path  = release_state_path(cfg_.storage_dir, false);
        const std::string rollback_path = release_state_path(cfg_.storage_dir, true);
        std::vector<std::string> stale_paths;

        // Which release ends up as the on-disk rollback depends on why the write is needed:
        //
        //  * versions differ: the previous current becomes the rollback, as always.
        //  * same version but memory diverged: a runtime-only switch already moved the previous
        //    current into rollback_manifest_ without touching the disk, so *that* is what has to
        //    be persisted. Writing current_manifest_ here would store the version being
        //    activated and lose the real rollback target. With no rollback in memory at all
        //    (nothing was ever mounted), any rollback file on disk is stale and just has to go.
        if (has_current_release_ && current_manifest_.version != release.version) {
            // Serialization happens before anything touches the disk, so a refusal here leaves
            // the on-disk state untouched: it is a "this release cannot be persisted" answer,
            // not an uncertain one.
            if (!save_release_file(rollback_path, current_manifest_)) return false;
        } else if (runtime_mount_diverged_) {
            if (has_rollback_release_) {
                if (!save_release_file(rollback_path, rollback_manifest_)) return false;
            } else {
                stale_paths.push_back(rollback_path);
            }
        }
        if (!save_release_file(current_path, release)) {
            manifest_persistence_uncertain_ = true;
            return false;
        }
        // Switching to an official release ends any applied patch by definition: the patch was
        // an edit to the release it named, and that release is no longer what is served. Nothing
        // is on disk to clean up, which is the point of not persisting it.
        bool removed_any = false;
        for (const auto& stale_path : stale_paths) {
            std::error_code stale_ec;
            // Checked separately: fs::exists() reports false both for "not there" and for a
            // failed stat, and a permission or I/O error here must not read as "nothing to
            // clean up" - GC would then act on a release file we cannot account for.
            const bool stale_exists = fs::exists(fsutf8::path_from_utf8(stale_path), stale_ec);
            if (stale_ec) {
                manifest_persistence_uncertain_ = true;
                continue;
            }
            if (!stale_exists) continue;
            if (!fs::remove(fsutf8::path_from_utf8(stale_path), stale_ec) || stale_ec) {
                // Memory and disk disagree; GC must wait for the next init() to re-read them
                // rather than guess.
                manifest_persistence_uncertain_ = true;
                continue;
            }
            removed_any = true;
        }
        if (removed_any && !VolumeStore::fsync_directory(cfg_.storage_dir)) {
            manifest_persistence_uncertain_ = true;
        }
    }

    if (has_current_release_ && current_manifest_.version != release.version) {
        rollback_manifest_      = current_manifest_;
        has_rollback_release_   = true;
    }
    current_manifest_    = release;
    has_current_release_ = true;
    // The patch was an edit to the release it named; that release is no longer the one being
    // served, so it ends here.
    has_applied_patch_    = false;
    applied_patch_unreadable_ = false;
    applied_patch_        = PatchManifest{};

    // A switch that deliberately skipped the on-disk manifest leaves it pointing at a version
    // this process no longer tracks. GC marks from memory, so collecting now would reclaim
    // chunks the disk still references: the next start would open the old version and read -1.
    // Pause collection until memory and disk agree again. activate() does not fail: the caller
    // asked for a runtime-only mount and got it.
    if (!persist_atomic) {
        runtime_mount_diverged_ = true;
    } else if (manifest_persistence_uncertain_) {
        runtime_mount_diverged_ = true;
    } else {
        runtime_mount_diverged_ = false;
    }

    // Drop this version from the pending set. The on-disk record is checked as well, not only
    // the in-memory list: an earlier runtime-only activation already removed it from memory while
    // leaving pending_vNNNN.bin behind, so relying on the list would keep that file forever and it
    // would go on pinning the version's chunks across restarts.
    auto it = std::remove_if(pending_releases_.begin(), pending_releases_.end(),
                             [&](const Manifest& pm) { return pm.version == release.version; });
    const bool was_pending_in_memory = it != pending_releases_.end();
    pending_releases_.erase(it, pending_releases_.end());
    if (persist_atomic) {
        // An unpersisted unlink can resurrect the file after a crash and point it at chunks GC
        // has already reclaimed, so confirm the directory entry too.
        std::error_code ec;
        const std::string ppath = pending_manifest_path(cfg_.storage_dir, release.version);
        const bool exists = fs::exists(fsutf8::path_from_utf8(ppath), ec) && !ec;
        if (exists) {
            if (!fs::remove(fsutf8::path_from_utf8(ppath), ec) || ec) {
                manifest_persistence_uncertain_ = true;
            } else if (!VolumeStore::fsync_directory(pending_manifest_dir(cfg_.storage_dir))) {
                manifest_persistence_uncertain_ = true;
            }
        } else if (ec) {
            manifest_persistence_uncertain_ = true;
        }
    } else if (was_pending_in_memory) {
        // Runtime-only: the version is mounted but its pending record still describes it on
        // disk. That is harmless (the record is a protection list, not a mount request) and
        // removing it now would be an unpersisted unlink, so leave it and let the next persisted
        // activation clean it up.
    }

    rebuild_file_table_locked();
    return true;
}

// ---------------------------------------------------------------------------
// Sharded releases (Step 3)
// ---------------------------------------------------------------------------

namespace {

} // namespace

bool CasVfs::save_release_file(const std::string& path, const Manifest& manifest) {
    const auto bytes = serialize_manifest(manifest);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool CasVfs::load_release_file(const std::string& path, Manifest& out) const {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0) return false;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return false;
    // A v6 release is one manifest, so there is no container form to fall back to. A file that
    // does not parse is a v5 tree (or a damaged one) - both are refused, which is what the
    // format bump is for.
    return deserialize_manifest(buf.data(), buf.size(), out);
}

std::string CasVfs::pending_manifest_file(const std::string& storage_dir, uint32_t version) {
    return pending_manifest_path(storage_dir, version);
}

bool CasVfs::register_pending_manifest(const Manifest& manifest) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    return register_pending_release_locked(manifest);
}

bool CasVfs::register_pending_release_locked(const Manifest& release) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    if (!VolumeStore::create_directories_durable(pending_manifest_dir(cfg_.storage_dir))) {
        return false;
    }

    // The same writer a mounted release uses, so a pending sharded release is a root plus
    // its mounted shard ids rather than an unreadable blob.
    if (!save_release_file(pending_manifest_path(cfg_.storage_dir, release.version), release)) {
        manifest_persistence_uncertain_ = true;
        return false;
    }

    for (auto& pm : pending_releases_) {
        if (pm.version == release.version) {
            pm = release;
            return true;
        }
    }
    pending_releases_.push_back(release);
    return true;
}

void CasVfs::clear_pending_manifests() {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    {
        // Only the in-memory drop needs state_mu_; update_mu_ already excludes
        // GC, registration and activation. The directory walk, the unlinks and
        // the directory fsync below run without it so concurrent open() /
        // list_files() are never blocked by pending-file cleanup.
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        pending_releases_.clear();
    }

    const std::string pdir = pending_manifest_dir(cfg_.storage_dir);
    std::error_code ec;
    if (!fs::exists(fsutf8::path_from_utf8(pdir), ec)) {
        // A directory we cannot even stat cannot be confirmed empty either.
        if (ec) manifest_persistence_uncertain_ = true;
        return;
    }

    bool removed_any = false;
    bool remove_failed = false;
    // Bind the iterator explicitly so a failure to open the directory (EC in the
    // constructor) or to advance it surfaces here instead of silently ending
    // the loop like a completed walk.
    for (fs::directory_iterator it(fsutf8::path_from_utf8(pdir), ec), end;
         !ec && it != end; it.increment(ec)) {
        const auto& entry = *it;
        // Keep the walk's error_code clean: a per-entry stat failure is its own
        // unconfirmed state, not the end of the directory walk.
        std::error_code stat_ec;
        const bool is_file = entry.is_regular_file(stat_ec);
        if (stat_ec) {
            remove_failed = true;
            continue;
        }
        if (!is_file) continue;
        // Only our own manifest files: never delete unrelated data that happens
        // to live in the pending-manifest directory.
        if (!is_pending_manifest_filename(fsutf8::utf8_from_path(entry.path().filename()))) continue;
        std::error_code rm_ec;
        if (fs::remove(entry.path(), rm_ec) && !rm_ec) {
            removed_any = true;
        } else if (rm_ec) {
            remove_failed = true;
        }
    }

    // An incomplete walk leaves pending files that may not be unlinked at all,
    // which is just as unsafe as a failed unlink.
    if (ec) remove_failed = true;

    // A failed or unconfirmed unlink can resurrect a pending manifest after a
    // crash and point it at chunks GC has already reclaimed, so both outcomes
    // mark persistence uncertain (same policy as activate_manifest_locked).
    if (remove_failed) {
        manifest_persistence_uncertain_ = true;
    } else if (removed_any && !VolumeStore::fsync_directory(pdir)) {
        manifest_persistence_uncertain_ = true;
    }
}

std::vector<DownloadPlanEntry> CasVfs::missing_chunks_for(const Manifest& target_manifest,
                                                           const SyncFilter& filter,
                                                           bool pre_wanted) const {
    std::vector<DownloadPlanEntry> missing;
    std::unordered_set<Hash32, Hash32Hash> seen;

    const bool has_selector = !filter.tags.empty() || !filter.virtual_paths.empty();
    if (!has_selector) {
        // Unfiltered: the whole plan, including chunks only a locked envelope can explain. This
        // is the silent pre-download path, and it needs no key at all.
        if (!filter.include_all_when_empty) return missing;
        for (const auto& dp : target_manifest.download_plan) {
            if (!seen.insert(dp.chunk_id).second) continue;
            if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
        }
        return missing;
    }

    // Filtered: resolve tags/paths against the target manifest itself, because a changed file's
    // chunks exist only in the new plan. Envelopes this keyring cannot open contribute nothing
    // here (their file table is unreadable by construction).
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> by_chunk;
    by_chunk.reserve(target_manifest.download_plan.size());
    for (const auto& dp : target_manifest.download_plan) by_chunk.emplace(dp.chunk_id, dp);

    const std::set<std::string> tags(filter.tags.begin(), filter.tags.end());
    const std::set<std::string> paths(filter.virtual_paths.begin(), filter.virtual_paths.end());
    auto wanted = [&](const FileEntry& fe) {
        if (paths.count(fe.virtual_path) != 0) return true;
        if (fe.tags.empty()) return tags.count(kDefaultTag) != 0;
        for (const auto& tag : fe.tags) {
            if (tags.count(tag) != 0) return true;
        }
        return false;
    };

    std::shared_lock<std::shared_mutex> lock(state_mu_);
    for (const auto& env : target_manifest.envelopes) {
        Key32 key{};
        if (!keyring_.get_key(env.key_id, key)) continue;
        std::vector<FileEntry> entries;
        if (!open_envelope(env, key, expected_envelope_aad(target_manifest.version, env.key_id),
                           target_manifest.download_plan, entries)) {
            continue;
        }
        for (const auto& fe : entries) {
            if (!wanted(fe)) continue;
            for (const auto& c : fe.chunks) {
                if (!seen.insert(c.chunk_id).second) continue;
                const auto it = by_chunk.find(c.chunk_id);
                // Every chunk of a file entry came from this plan, so a miss means the manifest
                // is internally inconsistent; skipping would silently leave a file incomplete
                // after a "successful" sync.
                if (it == by_chunk.end()) continue;
                if (!store_.has_chunk(c.chunk_id)) missing.push_back(it->second);
            }
        }
    }

    // Pre-download: content the operator allowed to arrive before its key does. It is opt-in
    // through the subscription so a client that never asked pays nothing, and it selects by the
    // plaintext plan flag only - never by inspecting a locked envelope, which is unreadable by
    // design. A client therefore learns "these chunks may be fetched", not what they are.
    if (pre_wanted) {
        for (const auto& dp : target_manifest.download_plan) {
            if ((dp.flags & kPlanFlagPre) == 0) continue;
            if (!seen.insert(dp.chunk_id).second) continue;
            if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
        }
    }
    return missing;
}

// Reads the manifests the disk currently references, without touching the mounted
// state. Caller holds update_mu_. Returns false when the disk cannot be read, in
// which case the collection must be skipped rather than guessed at.
bool CasVfs::read_persisted_live_roots(std::vector<Manifest>& out) const {
    out.clear();
    // Every release on disk is one manifest now, so this is three loads and a directory walk.
    // A file that exists but does not parse returns false: the mark set would be incomplete, and
    // an incomplete mark set is what deletes live chunks.
    auto load_into = [&](const std::string& path, bool& present, bool& bad) {
        present = false;
        bad     = false;
        std::error_code exists_ec;
        const bool exists = fs::exists(fsutf8::path_from_utf8(path), exists_ec);
        if (exists_ec) {
            bad = true;
            return;
        }
        if (!exists) return; // absent is fine
        Manifest m{};
        if (!load_release_file(path, m)) {
            bad = true;
            return;
        }
        present = true;
        out.push_back(std::move(m));
    };

    bool present = false, bad = false;
    load_into(release_state_path(cfg_.storage_dir, false), present, bad);
    if (bad) return false;

    load_into(release_state_path(cfg_.storage_dir, true), present, bad);
    if (bad) return false;

    const std::string pdir = pending_manifest_dir(cfg_.storage_dir);
    std::error_code ec;
    if (!fs::exists(fsutf8::path_from_utf8(pdir), ec)) return !ec;
    for (fs::directory_iterator it(fsutf8::path_from_utf8(pdir), ec), end;
         !ec && it != end; it.increment(ec)) {
        const auto& entry = *it;
        std::error_code stat_ec;
        if (!entry.is_regular_file(stat_ec)) {
            if (stat_ec) return false;
            continue;
        }
        if (!is_pending_manifest_filename(fsutf8::utf8_from_path(entry.path().filename()))) {
            continue;
        }
        Manifest pm{};
        if (!load_release_file(fsutf8::utf8_from_path(entry.path()), pm)) return false;
        out.push_back(std::move(pm));
    }
    return !ec;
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
    return has_applied_patch_ ? applied_patch_ : PatchManifest{};
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const PatchManifest& patch) const {
    return compute_missing_chunks(patch, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const PatchManifest& patch,
                                                              const SyncFilter& filter) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return patch_missing_chunks_locked(patch, filter, pre_download_wanted_locked(filter));
}

// Requires state_mu_. Facts only: the keyring and the subscription are read under the caller's
// lock, which is what makes apply_patch's readiness check atomic with the swap that follows it.
bool CasVfs::pre_download_wanted_locked(const SyncFilter& filter) const {
    if (std::find(filter.tags.begin(), filter.tags.end(), kPreDownloadTag) != filter.tags.end()) {
        return true;
    }
    return subscription_has_tag(subscriptions_, kPreDownloadTag);
}

// Requires state_mu_. Pre-download is opt-in through exactly the same two doors as a release:
// naming the tag in this call's filter, or holding it in the subscription. A hotfix that adds pre
// content has to be able to pre-download it too - without that, a client subscribed to "pre"
// would keep the patch's early content waiting for a key that arrives later.
std::vector<DownloadPlanEntry> CasVfs::patch_missing_chunks_locked(const PatchManifest& patch,
                                                                 const SyncFilter& filter,
                                                                 bool pre_wanted) const {
    std::vector<DownloadPlanEntry> missing;
    const bool has_selector = !filter.tags.empty() || !filter.virtual_paths.empty();
    // Where every chunk lives, from the patch's own plan. A patch carries the delta only, so
    // this map is small and needs no access to the release.
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> by_chunk;
    by_chunk.reserve(patch.manifest.download_plan.size());
    for (const auto& dp : patch.manifest.download_plan) by_chunk.emplace(dp.chunk_id, dp);

    if (!has_selector) {
        // Unfiltered: everything the patch describes, including chunks behind envelopes this
        // client cannot open. Same rule as a manifest - it is the pre-download path.
        if (!filter.include_all_when_empty) return missing;
        for (const auto& dp : patch.manifest.download_plan) {
            if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
        }
        return missing;
    }

    const std::set<std::string> tags(filter.tags.begin(), filter.tags.end());
    const std::set<std::string> paths(filter.virtual_paths.begin(), filter.virtual_paths.end());
    auto wanted = [&](const FileEntry& fe) {
        if (paths.count(fe.virtual_path) != 0) return true;
        if (fe.tags.empty()) return tags.count(kDefaultTag) != 0;
        for (const auto& tag : fe.tags) {
            if (tags.count(tag) != 0) return true;
        }
        return false;
    };

    std::unordered_set<Hash32, Hash32Hash> seen;
    for (const auto& env : patch.manifest.envelopes) {
        Key32 key{};
        if (!keyring_.get_key(env.key_id, key)) continue;
        std::vector<FileEntry> entries;
        if (!open_envelope(env, key,
                           patch_envelope_aad(patch.base_version, patch.patch_id, env.key_id),
                           patch.manifest.download_plan, entries)) {
            continue;
        }
        for (const auto& fe : entries) {
            if (!wanted(fe)) continue;
            for (const auto& c : fe.chunks) {
                if (!seen.insert(c.chunk_id).second) continue;
                const auto it = by_chunk.find(c.chunk_id);
                if (it == by_chunk.end()) continue;
                if (!store_.has_chunk(c.chunk_id)) missing.push_back(it->second);
            }
        }
    }

    // Pre-download, selected by the plaintext plan flag alone: the envelopes that are still locked
    // contribute nothing above, and this is what lets their bytes arrive before their key does.
    if (pre_wanted) {
        for (const auto& dp : patch.manifest.download_plan) {
            if ((dp.flags & kPlanFlagPre) == 0) continue;
            if (!seen.insert(dp.chunk_id).second) continue;
            if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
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

bool CasVfs::apply_patch(const PatchManifest& patch, std::string* why) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    if (patch.base_version == 0 || patch.patch_id == 0) {
        return fail("the patch has no identity (base_version or patch_id is 0)");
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
        // Readiness, against the same subscription the reader would use. A layer we cannot open
        // contributes nothing here (there is no file table to ask), and GC protects it wholesale
        // instead - a half-downloaded *accessible* patch would publish files that read back as
        // truncation, which is the case this refuses.
        SyncFilter filter{};
        filter.tags          = subscriptions_.tags;
        filter.virtual_paths = subscriptions_.pinned_files;
        // Asked under the lock we already hold. This used to unlock, call the public
        // compute_missing_chunks(), and relock, because that function takes state_mu_ itself and
        // a shared lock is not re-entrant here. The window it opened was real: add_key() only
        // takes state_mu_, so between the unlock and the relock it could open an envelope of this
        // very patch, and the readiness answer computed without that key would then let the swap
        // below publish files whose chunks were never downloaded (every read_at() returning -1).
        const bool pre_wanted = pre_download_wanted_locked(filter);
        const auto missing   = patch_missing_chunks_locked(patch, filter, pre_wanted);
        if (!missing.empty()) {
            return fail("the patch is missing " + std::to_string(missing.size()) +
                        " chunk(s) for subscribed files; download it first");
        }

        // Swap in the new state only after every check passed, so a refusal leaves the install
        // exactly as it was.
        applied_patch_     = patch;
        has_applied_patch_ = true;
        rebuild_file_table_locked();
    }
    return true;
}

bool CasVfs::revert_patch() {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    if (!has_applied_patch_) return true;
    applied_patch_         = PatchManifest{};
    has_applied_patch_     = false;
    applied_patch_unreadable_  = false;
    rebuild_file_table_locked();
    return true;
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const Manifest& target_manifest) const {
    return compute_missing_chunks_for(target_manifest, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const Manifest& target_manifest,
                                                              const SyncFilter& filter) const {
    return compute_missing_chunks_for(target_manifest, filter);
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks_for(
    const Manifest& target_manifest, const SyncFilter& filter) const {
    // Pre-download is opt-in, and it can be asked for two ways: by naming the pre tag in this
    // call's filter (a one-off "fetch it early"), or by holding it in the subscription (a client
    // that always wants pre-content). Either is enough; neither happening means the client never
    // asked, so it pays nothing for a feature it did not enable.
    bool pre_wanted =
        std::find(filter.tags.begin(), filter.tags.end(), kPreDownloadTag) != filter.tags.end();
    if (!pre_wanted) {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        pre_wanted = subscription_has_tag(subscriptions_, kPreDownloadTag);
    }
    return missing_chunks_for(target_manifest, filter, pre_wanted);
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
    auto missing = compute_missing_chunks_for(target_manifest, filter);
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
        return activate_manifest_locked(*manifest_to_activate, true);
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

namespace {

// The subscription file is the only place this state may live, so a failed publish
// must leave memory untouched: callers compare the two after an I/O error.
constexpr const char* kSubscriptionFileName = "/subscriptions.bin";

} // namespace

bool CasVfs::mutate_subscriptions(const std::function<bool(SubscriptionState&)>& mutate) {
    // update_mu_ covers read-modify-write, not just the publish: two concurrent
    // subscribe_tag() calls used to snapshot the same state before either wrote, and the
    // later publish then dropped the earlier tag from disk and memory alike. It also
    // serializes the mutation against activation and GC, which read this set to decide
    // what may be collected.
    std::lock_guard<std::mutex> update_lock(update_mu_);

    SubscriptionState next;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        next = subscriptions_;
    }
    if (!mutate(next)) {
        return true; // no-op (already subscribed / not subscribed): not an error
    }
    normalize_subscriptions(next);

    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        if (next.tags == subscriptions_.tags &&
            next.pinned_files == subscriptions_.pinned_files) {
            return true; // the mutation cancelled out; do not rewrite the file
        }
    }

    const auto bytes = serialize_subscriptions(next);
    if (!VolumeStore::atomic_write_file(cfg_.storage_dir + kSubscriptionFileName,
                                        bytes.data(), bytes.size())) {
        return false;
    }
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    subscriptions_ = std::move(next);
    return true;
}

bool CasVfs::set_download_profile(const Manifest& manifest, const std::string& profile_name) {
    if (profile_name.empty()) return false;
    const auto it = std::find_if(
        manifest.profiles.begin(), manifest.profiles.end(),
        [&](const DownloadProfile& p) { return p.name == profile_name; });
    if (it == manifest.profiles.end()) return false;

    // The profile's tags are the subscription, verbatim. There is no shard to expand and no
    // key_id to skip: a profile names content classes, and a client that wants one of them
    // subscribes to it whether or not it can read it yet.
    std::vector<std::string> tags = it->tags;
    std::sort(tags.begin(), tags.end());
    tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
    if (std::find(tags.begin(), tags.end(), kDefaultTag) == tags.end()) {
        tags.insert(tags.begin(), kDefaultTag);
    }
    return mutate_subscriptions([&](SubscriptionState& state) {
        if (state.tags == tags) return false; // already on this profile
        state.tags = tags;
        return true;
    });
}

bool CasVfs::subscribe_tag(const std::string& tag) {
    if (tag.empty()) return false;
    return mutate_subscriptions([&](SubscriptionState& state) {
        return subscription_add(state.tags, tag);
    });
}

bool CasVfs::unsubscribe_tag(const std::string& tag) {
    // The default tag is the fallback subscription; dropping it would leave an install
    // protecting nothing.
    if (tag.empty() || tag == kDefaultTag) return false;
    return mutate_subscriptions([&](SubscriptionState& state) {
        return subscription_remove(state.tags, tag);
    });
}

bool CasVfs::pin_file(const std::string& virtual_path) {
    if (virtual_path.empty()) return false;
    return mutate_subscriptions([&](SubscriptionState& state) {
        return subscription_add(state.pinned_files, virtual_path);
    });
}

bool CasVfs::unpin_file(const std::string& virtual_path) {
    if (virtual_path.empty()) return false;
    return mutate_subscriptions([&](SubscriptionState& state) {
        return subscription_remove(state.pinned_files, virtual_path);
    });
}

std::vector<std::string> CasVfs::subscribed_tags() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return subscriptions_.tags;
}

std::vector<std::string> CasVfs::pinned_files() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return subscriptions_.pinned_files;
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

GcStats CasVfs::run_gc(double compaction_threshold, uint32_t max_volumes) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    // An unreadable manifest during init leaves the live set incomplete; collecting
    // then would delete chunks the on-disk manifests still reference.
    if (init_failed_) return {};
    if (manifest_persistence_uncertain_) return {};
    // A runtime-only mount moved memory ahead of the disk. Marking from memory alone would miss
    // what current_manifest.bin still references, so the disk's own manifests join the mark set.
    // An unreadable one means the set is incomplete, and an incomplete set is what deletes live
    // chunks - collect nothing this pass. This does not touch the mounted state: a runtime mount
    // stays visible until the process exits.
    std::vector<Manifest> disk_roots;
    if (runtime_mount_diverged_ && !read_persisted_live_roots(disk_roots)) return {};
    // Joint Mark phase. The mounted manifest is marked selectively so an unsubscribed
    // package can actually be reclaimed; every other root is marked wholesale, because
    // it is not what the client is currently playing from.
    std::unordered_set<Hash32, Hash32Hash> live_set;
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        auto mark_manifest = [&](const Manifest& m) {
            for (const auto& dp : m.download_plan) {
                live_set.insert(dp.chunk_id);
            }
        };
        auto mark_release = [&](const Manifest& m) { mark_manifest(m); };
        if (has_current_release_) {
            // file_table_ is exactly the set of files this install can currently read (one entry
            // per unlocked envelope), so no envelope has to be decrypted again here. Everything
            // it references is "visible".
            std::unordered_set<const FileEntry*> current_entries;
            std::unordered_set<Hash32, Hash32Hash> visible;
            for (const auto& kv : file_table_) {
                const FileEntry& fe = *kv.second;
                current_entries.insert(&fe);
                const bool wanted = file_wanted_locked(fe);
                for (const auto& c : fe.chunks) {
                    visible.insert(c.chunk_id);
                    if (wanted) live_set.insert(c.chunk_id);
                }
            }
            // Everything the file table cannot explain is kept. That covers a locked envelope's
            // chunks (unreadable by construction, hence absent from `visible`) and any plan entry
            // no file references, while a *visible but unwanted* file's chunks become collectable
            // again - which is the whole point of a selective GC.
            //
            // No chunk can be shared between those two groups: chunk_id is BLAKE3 of a blob sealed
            // with derive_content_key(envelope_key[key_id]), so the same plaintext under two
            // key_ids produces two different chunk ids. A locked envelope therefore cannot hide a
            // chunk that a visible file also references.
            //
            // The one case that is genuinely unknown - an envelope whose key is present but which
            // still fails to authenticate - is handled by protecting the whole plan.
            for (const auto& dp : current_manifest_.download_plan) {
                if (current_manifest_unreadable_ ||
                    visible.find(dp.chunk_id) == visible.end()) {
                    live_set.insert(dp.chunk_id);
                }
            }

            // The applied patch follows the same rule: what the merged table cannot explain is
            // kept, so a sealed patch envelope's chunks survive and a merely unwanted one's do
            // not.
            //
            // Only while it still belongs to the mounted release: a release switch clears the
            // patch, but the guard costs one comparison and keeps a mismatched state from pinning
            // chunks forever.
            if (has_applied_patch_ && applied_patch_.base_version == current_manifest_.version) {
                for (const auto& dp : applied_patch_.manifest.download_plan) {
                    if (applied_patch_unreadable_ ||
                        visible.find(dp.chunk_id) == visible.end()) {
                        live_set.insert(dp.chunk_id);
                    }
                }
            }

            // Snapshots normally cover entries evicted from the table by a version
            // switch, which are not considered above. An entry still in the table has
            // already been decided: only an extra holder (an open handle) can still
            // need an unsubscribed file's chunks, e.g. a track that is playing while
            // its tag is being removed.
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
        if (has_rollback_release_) mark_release(rollback_manifest_);
        for (const auto& pm : pending_releases_) {
            mark_release(pm);
        }
        // Roots the disk still references that memory no longer lists: present only
        // after a runtime-only mount moved the mounted state ahead of the disk.
        for (const auto& r : disk_roots) {
            mark_release(r);
        }

        // Sweep while still holding the state lock. Releasing it here leaves a window where
        // open() can publish a handle for a file that was not marked (an unsubscribed tag is
        // the everyday case): the handle is legitimate, the sweep then deletes its chunks,
        // and the read fails mid-stream. GC is exclusive by definition, so readers wait for
        // it instead of racing it.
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
