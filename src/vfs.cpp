#include "casvfs/vfs.hpp"
#include "fs_utf8.hpp"
#include "casvfs/root_manifest.hpp"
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

// Where the release-level state files live. Declared here and defined next to the shard
// code because init() needs them before that block.
// Patch stack locations. Defined here, next to the other state-file names, because init()
// reads them long before the patch API below is reachable.
std::string patches_state_path(const std::string& dir) { return dir + "/current_patches.bin"; }
std::string pending_patches_path(const std::string& dir) {
    return pending_manifest_dir(dir) + "/pending_patches.bin";
}

std::string root_state_path(const std::string& storage_dir, bool rollback);

std::string expected_envelope_aad(uint32_t manifest_version, uint32_t key_id) {
    return "v" + std::to_string(manifest_version) + ":key" + std::to_string(key_id);
}

// Envelope AAD of one shard. A monolithic manifest keeps the version form it was sealed
// with; a real shard binds its own id, so two shards of the same version can never be
// swapped for one another (the version alone would be identical).
std::string envelope_aad_for(const std::string& shard_id, uint32_t version, uint32_t key_id) {
    if (shard_id.empty()) return expected_envelope_aad(version, key_id);
    return "shard:" + shard_id + ":key" + std::to_string(key_id);
}

std::string shard_envelope_aad(const MountedShard& shard, uint32_t version, uint32_t key_id) {
    return envelope_aad_for(shard.shard_id, version, key_id);
}

// A plain Manifest as a one-shard release. Everything a caller can mount today goes
// through here, which is what keeps the pre-Step-3 behaviour byte-identical.
MountedRelease wrap_manifest(Manifest manifest) {
    MountedRelease release{};
    release.version = manifest.version;
    MountedShard shard{};
    shard.manifest = std::move(manifest);
    release.shards.push_back(std::move(shard));
    return release;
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
    // Pending records are releases, not bare manifests: a sharded one is a root plus the
    // shards it staged, so the container form has to be read here too (or a restart would
    // silently drop every pending shard and let GC collect it).
    std::vector<MountedRelease> next_pending;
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

    // The mounted release is described by exactly one file: current_root.bin for a sharded
    // release, current_manifest.bin for a monolithic one (activate removes the other, so
    // trying the root first cannot shadow a live manifest).
    std::error_code state_ec;
    const std::string cr_path = root_state_path(cfg_.storage_dir, false);
    MountedRelease next_release{};
    bool has_next_release = false;
    if (fs::exists(fsutf8::path_from_utf8(cr_path), state_ec) || state_ec) {
        if (!load_release_file(cr_path, next_release)) return fail();
        has_next_release = true;
    } else {
        Manifest monolithic{};
        const ManifestLoad current_state =
            read_manifest_file(cfg_.storage_dir + "/current_manifest.bin", monolithic);
        if (current_state == ManifestLoad::Unreadable) return fail();
        if (current_state == ManifestLoad::Loaded) {
            next_release     = wrap_manifest(std::move(monolithic));
            has_next_release = true;
        }
    }

    // Same for the rollback pair (GC joint mark protection).
    MountedRelease next_rollback_release{};
    bool has_next_rollback_release = false;
    const std::string rbr_path = root_state_path(cfg_.storage_dir, true);
    if (fs::exists(fsutf8::path_from_utf8(rbr_path), state_ec) || state_ec) {
        if (!load_release_file(rbr_path, next_rollback_release)) return fail();
        has_next_rollback_release = true;
    } else {
        Manifest monolithic{};
        const ManifestLoad rollback_state =
            read_manifest_file(cfg_.storage_dir + "/rollback_manifest.bin", monolithic);
        if (rollback_state == ManifestLoad::Unreadable) return fail();
        if (rollback_state == ManifestLoad::Loaded) {
            next_rollback_release     = wrap_manifest(std::move(monolithic));
            has_next_rollback_release = true;
        }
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
            MountedRelease pm{};
            // load_release_file() accepts both forms: the bare "CMNF" manifest and the
            // "CVLS" container a sharded release writes. Either way a record that is
            // present but unreadable must fail init, because the chunks it protects would
            // otherwise look unreferenced to the next GC.
            if (!load_release_file(fsutf8::utf8_from_path(entry.path()), pm)) return fail();
            next_pending.push_back(std::move(pm));
        }
        if (ec) return fail();
    } else if (ec) {
        return fail();
    }

    // The active patch stack. A file that exists but cannot be read fails init for the same
    // reason a broken manifest does: its chunks look unreferenced to the next GC, and reclaiming
    // a live hotfix is unrecoverable. A stack built for another release is different - it is the
    // residue of a release switch that crashed between the two writes, so it is ignored here and
    // removed by the next activation or clear_patches().
    std::vector<PatchManifest> next_patches;
    std::vector<PatchManifest> next_pending_patches;
    {
        const std::string patch_path = patches_state_path(cfg_.storage_dir);
        std::error_code patch_ec;
        if (fs::exists(fsutf8::path_from_utf8(patch_path), patch_ec) || patch_ec) {
            PatchStack loaded{};
            if (!load_patch_stack_file(patch_path, loaded)) return fail();
            if (has_next_release && loaded.base_version == next_release.version) {
                next_patches = std::move(loaded.patches);
            }
        }
        const std::string pending_patch_path = pending_patches_path(cfg_.storage_dir);
        if (fs::exists(fsutf8::path_from_utf8(pending_patch_path), patch_ec) || patch_ec) {
            PatchStack loaded{};
            if (!load_patch_stack_file(pending_patch_path, loaded)) return fail();
            // Pending is protected by GC even when it targets a release that is not mounted
            // yet: the whole point is to pre-download for a switch that has not happened.
            next_pending_patches = std::move(loaded.patches);
        }
    }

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
        current_release_        = std::move(next_release);
        has_current_release_    = has_next_release;
        rollback_release_       = std::move(next_rollback_release);
        has_rollback_release_   = has_next_rollback_release;
        pending_releases_.clear();
        pending_releases_ = std::move(next_pending);
        current_patches_       = std::move(next_patches);
        pending_patches_       = std::move(next_pending_patches);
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
    // Which shards still have an envelope this process cannot open - no key, or a key that
    // does not authenticate it. GC needs that per shard, and recomputing it there would mean
    // decrypting again; remembering it here costs one bool per shard.
    current_shard_locked_.assign(current_release_.shards.size(), false);
    if (!has_current_release_) return;
    for (size_t shard_index = 0; shard_index < current_release_.shards.size(); ++shard_index) {
      const auto& shard = current_release_.shards[shard_index];
      const Manifest& manifest = shard.manifest;
      for (const auto& env : manifest.envelopes) {
        Key32 k{};
        if (!keyring_.get_key(env.key_id, k)) {
            current_shard_locked_[shard_index] = true;
            continue; // Envelope locked until release key is added
        }
        // open_envelope() itself verifies the shard-bound AAD, so a spliced
        // envelope is rejected exactly where a wrong key is.
        std::vector<FileEntry> entries;
        if (!open_envelope(env, k,
                           shard_envelope_aad(shard, current_release_.version, env.key_id),
                           manifest.download_plan, entries)) {
            // A key that does not open its envelope leaves the files just as invisible as a
            // missing one, and their chunks just as unsafe to reclaim.
            current_shard_locked_[shard_index] = true;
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

    // Patches apply on top of the release, in coverage order. Each layer deletes first and then
    // adds, so one layer can both remove a file the release had and re-add one an earlier layer
    // removed - which is the only reason a later patch can resurrect a path.
    current_patch_locked_.assign(current_patches_.size(), false);
    if (current_patches_.empty()) return;
    // A stack built for another release must not be merged. init() already drops one it finds
    // on disk, but a runtime-only switch could leave the vectors disagreeing; merging then would
    // silently show hotfix files that belong to a version this install no longer has.
    if (!has_current_release_ || current_patches_.front().base_version != current_release_.version) {
        return;
    }
    for (size_t pi = 0; pi < current_patches_.size(); ++pi) {
        const PatchManifest& patch = current_patches_[pi];
        for (const auto& del : patch.deleted_paths) {
            file_table_.erase(del);
        }
        for (const auto& env : patch.manifest.envelopes) {
            Key32 k{};
            if (!keyring_.get_key(env.key_id, k)) {
                current_patch_locked_[pi] = true;
                continue;
            }
            std::vector<FileEntry> entries;
            // The AAD binds each envelope to (base_version, patch_id): a layer sealed for one
            // patch cannot be opened as another, which is what keeps layers from being swapped.
            if (!open_envelope(env, k, patch_envelope_aad(patch.base_version, patch.patch_id, env.key_id),
                               patch.manifest.download_plan, entries)) {
                current_patch_locked_[pi] = true;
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

bool CasVfs::release_ready_locked(const MountedRelease& release) const {
    std::unordered_set<Hash32, Hash32Hash> required;
    bool saw_openable_envelope = false;
    for (const auto& shard : release.shards) {
        const Manifest& manifest = shard.manifest;
        // A shard with an empty download_plan carries no chunks this store can fetch;
        // skip the preflight rather than refusing to mount hand-built manifests.
        if (manifest.download_plan.empty()) continue;
        for (const auto& env : manifest.envelopes) {
            Key32 key{};
            if (!keyring_.get_key(env.key_id, key)) continue;
            std::vector<FileEntry> entries;
            if (!open_envelope(env, key,
                               shard_envelope_aad(shard, release.version, env.key_id),
                               manifest.download_plan, entries)) {
                continue;
            }
            saw_openable_envelope = true;
            for (const auto& fe : entries) {
                // Unsubscribed optional tags are allowed to be absent: that is the whole
                // point of a per-tag sync, and sync + activate can land in either order.
                if (!file_wanted_locked(fe)) continue;
                for (const auto& c : fe.chunks) required.insert(c.chunk_id);
            }
        }
    }
    // Nothing is readable yet (no key, or every envelope is locked). Publishing the
    // version hides no data that could read back as truncated, so let it through; the
    // files appear once the key arrives.
    if (!saw_openable_envelope) return true;

    for (const auto& id : required) {
        if (!store_.has_chunk(id)) return false;
    }
    return true;
}

bool CasVfs::activate_manifest_locked(const Manifest& manifest, bool persist_atomic) {
    return activate_release_locked(wrap_manifest(manifest), persist_atomic);
}

bool CasVfs::activate_release_locked(const MountedRelease& release, bool persist_atomic) {
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    // Switching to a manifest whose wanted chunks are not here would publish a version
    // that reads back as truncated: open() succeeds and read_at() returns -1, which
    // is indistinguishable from a corrupt store. That is exactly the state a failed
    // or interrupted download leaves behind, so refuse the switch and keep both the
    // current version and the pending manifest intact. update_mu_ is already held,
    // so no commit or GC can add chunks underneath this check.
    if (!release_ready_locked(release)) {
        return false;
    }
    if (persist_atomic) {
        // One file describes the mounted release: current_root.bin for a sharded one,
        // current_manifest.bin for a monolithic one. The stale sibling is removed so a
        // later init() cannot pick the wrong form for this version. The rollback pair has
        // the same rule and the same problem: leaving a stale rollback_root.bin behind
        // would make init() read it while the newer rollback_manifest.bin sits unused.
        const std::string current_path =
            release.sharded() ? root_state_path(cfg_.storage_dir, false)
                              : cfg_.storage_dir + "/current_manifest.bin";
        std::vector<std::string> stale_paths;
        if (release.sharded()) {
            stale_paths.push_back(cfg_.storage_dir + "/current_manifest.bin");
        } else {
            stale_paths.push_back(root_state_path(cfg_.storage_dir, false));
        }
        // Which release ends up as the on-disk rollback depends on why the write is needed:
        //
        //  * versions differ: the previous current becomes the rollback, as always.
        //  * same version but memory diverged: a runtime-only switch already moved the
        //    previous current into rollback_release_ without touching the disk, so *that* is
        //    what has to be persisted. Writing current_release_ here would store the version
        //    being activated and lose the real rollback target. With no rollback in memory
        //    at all (nothing was ever mounted), any rollback file on disk is stale and just
        //    has to go.
        const auto rollback_path_for = [&](const MountedRelease& r) {
            return r.sharded() ? root_state_path(cfg_.storage_dir, true)
                               : cfg_.storage_dir + "/rollback_manifest.bin";
        };
        if (has_current_release_ && current_release_.version != release.version) {
            const std::string rollback_path = rollback_path_for(current_release_);
            // Serialization happens before anything touches the disk, so a refusal here
            // leaves the on-disk state untouched: it is a "this release cannot be persisted"
            // answer, not an uncertain one.
            if (!save_release_file(rollback_path, current_release_)) return false;
            stale_paths.push_back(current_release_.sharded()
                                      ? cfg_.storage_dir + "/rollback_manifest.bin"
                                      : root_state_path(cfg_.storage_dir, true));
        } else if (runtime_mount_diverged_) {
            if (has_rollback_release_) {
                const std::string rollback_path = rollback_path_for(rollback_release_);
                if (!save_release_file(rollback_path, rollback_release_)) return false;
                stale_paths.push_back(rollback_release_.sharded()
                                          ? cfg_.storage_dir + "/rollback_manifest.bin"
                                          : root_state_path(cfg_.storage_dir, true));
            } else {
                stale_paths.push_back(cfg_.storage_dir + "/rollback_manifest.bin");
                stale_paths.push_back(root_state_path(cfg_.storage_dir, true));
            }
        }
        if (!save_release_file(current_path, release)) {
            manifest_persistence_uncertain_ = true;
            return false;
        }
        // Switching to an official release ends every hotfix by definition: the stack was an
        // edit to the release it named, and that release is no longer what is mounted. This
        // happens even when the version number is unchanged (an explicit activate always means
        // "this is the release to serve").
        //
        // Only the file is unlinked here; the in-memory drop happens with the rest of the state
        // below so a failure above cannot leave memory and disk disagreeing about the stack.
        stale_paths.push_back(patches_state_path(cfg_.storage_dir));
        // A pending stack for a different release would be activated into a mismatch that
        // activate_patches() can only refuse; drop it now while we are already writing.
        if (!pending_patches_.empty() && pending_patches_.front().base_version != release.version) {
            const std::string stale_pending = pending_patches_path(cfg_.storage_dir);
            std::error_code pp_ec;
            if (fs::exists(fsutf8::path_from_utf8(stale_pending), pp_ec) && !pp_ec) {
                fs::remove(fsutf8::path_from_utf8(stale_pending), pp_ec);
                if (pp_ec || !VolumeStore::fsync_directory(pending_manifest_dir(cfg_.storage_dir))) {
                    manifest_persistence_uncertain_ = true;
                }
            }
        }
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
                // Memory and disk disagree about which form is current; GC must wait for
                // the next init() to re-read them rather than guess.
                manifest_persistence_uncertain_ = true;
                continue;
            }
            removed_any = true;
        }
        if (removed_any && !VolumeStore::fsync_directory(cfg_.storage_dir)) {
            manifest_persistence_uncertain_ = true;
        }
    }

    if (has_current_release_ && current_release_.version != release.version) {
        rollback_release_      = current_release_;
        has_rollback_release_  = true;
    }
    current_release_     = release;
    has_current_release_ = true;
    // The stack was an edit to the release it named; that release is no longer the one being
    // served, so it ends here. Cleared in memory at the same point on disk above, so a failure
    // part-way cannot leave the two disagreeing.
    current_patches_.clear();
    current_patch_locked_.clear();
    if (!pending_patches_.empty() && pending_patches_.front().base_version != release.version) {
        pending_patches_.clear();
    }

    // A switch that deliberately skipped the on-disk manifests leaves the pair
    // current_manifest.bin/rollback_manifest.bin pointing at versions this process
    // no longer tracks. GC marks from memory, so collecting now would reclaim
    // chunks the disk still references: the next start would open the old version
    // and read -1. Pause collection until memory and disk agree again. activate()
    // does not fail: the caller asked for a runtime-only mount and got it.
    if (!persist_atomic) {
        runtime_mount_diverged_ = true;
    } else if (manifest_persistence_uncertain_) {
        // The write above failed part-way, so disk and memory may still disagree; leave the
        // GC pause in place for the next init() to clear.
        runtime_mount_diverged_ = true;
    } else {
        runtime_mount_diverged_ = false;
    }

    // Drop this version from the pending set. The on-disk record is checked as well, not
    // only the in-memory list: an earlier runtime-only activation already removed it from
    // memory while leaving pending_vNNNN.bin behind, so relying on the list would keep that
    // file forever and it would go on pinning the version's chunks across restarts.
    auto it = std::remove_if(pending_releases_.begin(), pending_releases_.end(),
                             [&](const MountedRelease& pm) { return pm.version == release.version; });
    const bool was_pending_in_memory = it != pending_releases_.end();
    pending_releases_.erase(it, pending_releases_.end());
    if (persist_atomic) {
        // An unpersisted unlink can resurrect the file after a crash and point it at chunks
        // GC has already reclaimed, so confirm the directory entry too.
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
        // removing it now would be an unpersisted unlink, so leave it and let the next
        // persisted activation clean it up.
    }

    rebuild_file_table_locked();
    return true;
}

// ---------------------------------------------------------------------------
// Sharded releases (Step 3)
// ---------------------------------------------------------------------------

namespace {

// Container for current_root.bin: the root the client fetched plus the ids it actually
// mounted. The mounted subset matters because a client that subscribes to one tag never
// downloaded the others, and a restart must not pretend it has them.
constexpr uint32_t kRootStateMagic  = 0x534C5643u; // "CVLS"
constexpr uint32_t kRootStateFmtVer = 1;

} // namespace

bool CasVfs::shard_wanted_locked(const RootShard& shard) const {
    for (const auto& tag : shard.tags) {
        if (subscription_has_tag(subscriptions_, tag)) return true;
    }
    return false;
}

std::vector<RootShard> CasVfs::plan_shards(const RootManifest& root,
                                           const ShardPlanOptions& opts) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<RootShard> out;
    out.reserve(root.shards.size());
    for (const auto& shard : root.shards) {
        if (opts.include_all || shard_wanted_locked(shard)) out.push_back(shard);
    }
    return out;
}

bool CasVfs::load_mounted_shard(const RootShard& shard, MountedShard& out,
                                std::string* why) const {
    std::vector<uint8_t> stored;
    if (!store_.read_chunk_ciphertext(shard.shard_chunk_id, stored)) {
        if (why) *why = "its manifest payload is not in the store";
        return false;
    }
    // The payload is a chunk whose id is the hash of its own bytes, so a payload that
    // replaced another would be caught here even before the decompressor sees it.
    if (stored.size() != shard.comp_len) {
        if (why) *why = "its manifest payload has the wrong length";
        return false;
    }
    const auto digest = blake3_hash(stored.data(), stored.size());
    if (digest != shard.shard_chunk_id) {
        if (why) *why = "its manifest payload does not match the hash in the root";
        return false;
    }
    std::vector<uint8_t> plain;
    if (!smart_decompress(stored.data(), stored.size(), shard.flags, shard.raw_len, plain)) {
        if (why) {
            // Name the codec when this build simply does not have it: the payload passed its
            // hash check, so "cannot be decompressed" alone sends the reader looking for
            // corruption that is not there.
            const char* missing = missing_codec_name(shard.flags);
            *why = missing != nullptr
                       ? std::string("its manifest payload needs the ") + missing +
                             " codec, which this build does not have"
                       : std::string("its manifest payload cannot be decompressed");
        }
        return false;
    }
    Manifest sub{};
    if (!deserialize_manifest(plain.data(), plain.size(), sub)) {
        if (why) *why = "its manifest payload is not a valid manifest";
        return false;
    }
    // A sub-manifest carries no version of its own (the root owns it) and its envelopes
    // are bound to the shard id, which shard_envelope_aad() applies when opening them.
    out.shard_id       = shard.shard_id;
    out.shard_chunk_id = shard.shard_chunk_id;
    out.manifest       = std::move(sub);
    return true;
}

bool CasVfs::shard_is_prefetched_locked(const RootShard& shard) const {
    // Only a private shard: plan_prefetch_shards() makes the same decision when it builds
    // the download, and the list may name a public shard because the CLI accepts anything.
    if (shard.key_id == 0) return false;
    return std::find(subscriptions_.prefetch_shards.begin(), subscriptions_.prefetch_shards.end(),
                     shard.shard_id) != subscriptions_.prefetch_shards.end();
}

bool CasVfs::stage_shard_locked(const RootShard& shard, MountedRelease& out) const {
    MountedShard mounted{};
    std::string why;
    if (!load_mounted_shard(shard, mounted, &why)) return false;
    out.shards.push_back(std::move(mounted));
    return true;
}

bool CasVfs::activate_root(const RootManifest& root, bool persist_atomic) {
    std::lock_guard<std::mutex> update_lock(update_mu_);

    MountedRelease release{};
    release.version = root.version;
    release.root    = root;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        for (const auto& shard : root.shards) {
            const bool wanted = shard_wanted_locked(shard);
            const bool prefetched = shard_is_prefetched_locked(shard);
            if (!wanted && !prefetched) continue;
            if (stage_shard_locked(shard, release)) continue;
            // A prefetched shard that has not been downloaded yet is simply not staged: it
            // is best-effort until its release key arrives, and failing activation over it
            // would block the version the subscription does cover.
            if (!wanted) continue;
            // Half a release is worse than none: the missing shard's files would be
            // invisible while the version looks mounted, and the preflight could not tell
            // the difference.
            return false;
        }
    }
    if (release.shards.empty()) {
        // Nothing the subscription covers. Mounting would publish a version whose files are
        // all missing; the caller has to widen its subscription.
        return false;
    }
    return activate_release_locked(release, persist_atomic);
}

bool CasVfs::register_pending_root(const RootManifest& root,
                                   const std::vector<std::string>& shard_ids) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    MountedRelease release{};
    release.version = root.version;
    release.root    = root;
    std::set<std::string> seen_ids;
    for (const auto& shard_id : shard_ids) {
        const RootShard* shard = root.find_shard(shard_id);
        // An id that the root does not carry is a caller bug, not a best-effort case: the
        // pending record and the root would disagree from the start.
        if (shard == nullptr) return false;
        // Listing a shard twice would stage it twice; the record is a set of ids.
        if (!seen_ids.insert(shard_id).second) continue;
        // A shard whose payload never landed is not recorded: there is nothing to protect.
        stage_shard_locked(*shard, release);
    }
    if (release.shards.empty()) return false;
    // Already under update_mu_ (a non-recursive mutex): the locking public entry would
    // deadlock here, which is exactly what a first version of this function did.
    return register_pending_release_locked(release);
}

bool CasVfs::activate_pending_root(uint32_t version, bool persist_atomic) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    MountedRelease release{};
    if (!load_release_file(pending_manifest_path(cfg_.storage_dir, version), release)) {
        return false;
    }
    if (!release.sharded()) return false;
    // No subscription re-selection here: the record is the operator's list of shards.
    return activate_release_locked(release, persist_atomic);
}

bool CasVfs::pending_root(uint32_t version, RootManifest& out) const {
    MountedRelease release{};
    if (!load_release_file(pending_manifest_path(cfg_.storage_dir, version), release)) {
        return false;
    }
    // A monolithic pending manifest is the older form and is handled by activate --version
    // through load_manifest_or_explain(); only the sharded container is answered here.
    if (!release.sharded()) return false;
    out = std::move(release.root);
    return true;
}

bool CasVfs::load_shard_manifests(const std::vector<RootShard>& shards,
                                  std::vector<MountedShard>& out, std::string* why) const {
    out.clear();
    out.reserve(shards.size());
    for (const auto& shard : shards) {
        MountedShard mounted{};
        std::string failure;
        if (!load_mounted_shard(shard, mounted, why != nullptr ? &failure : nullptr)) {
            if (why != nullptr) *why = "shard " + shard.shard_id + ": " + failure;
            // All or nothing: a caller planning a download from a partial set would fetch
            // the wrong chunks and then fail activation anyway.
            out.clear();
            return false;
        }
        out.push_back(std::move(mounted));
    }
    return true;
}

bool CasVfs::current_root(RootManifest& out) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    if (!has_current_release_ || !current_release_.sharded()) return false;
    out = current_release_.root;
    return true;
}

namespace {

std::string root_state_path(const std::string& storage_dir, bool rollback) {
    return storage_dir + (rollback ? "/rollback_root.bin" : "/current_root.bin");
}

} // namespace

bool CasVfs::save_release_file(const std::string& path, const MountedRelease& release) {
    // A monolithic release keeps the exact bytes every existing tool and older store
    // expects, so this only takes the container form when there really are shards.
    if (!release.sharded()) {
        if (release.shards.size() != 1) return false;
        const auto bytes = serialize_manifest(release.shards.front().manifest);
        if (bytes.empty()) return false;
        return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
    }
    const auto root_bytes = serialize_root_manifest(release.root);
    if (root_bytes.empty()) return false;

    binio::BinWriter w;
    w.write_u32(kRootStateMagic);
    w.write_u32(kRootStateFmtVer);
    w.write_u32(static_cast<uint32_t>(root_bytes.size()));
    w.write_bytes(root_bytes.data(), root_bytes.size());
    w.write_u16(static_cast<uint16_t>(release.shards.size()));
    for (const auto& shard : release.shards) w.write_string(shard.shard_id);
    const auto bytes = w.take();
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool CasVfs::load_release_file(const std::string& path, MountedRelease& out) const {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0) return false;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return false;

    uint32_t magic = 0;
    binio::BinReader probe(buf.data(), buf.size());
    if (!probe.read_u32(magic)) return false;
    if (magic != kRootStateMagic) {
        // Not a container: the file is a bare manifest, which is what a monolithic
        // release has always written here.
        Manifest monolithic{};
        if (!deserialize_manifest(buf.data(), buf.size(), monolithic)) return false;
        out = wrap_manifest(std::move(monolithic));
        return true;
    }

    binio::BinReader r(buf.data(), buf.size());
    uint32_t fmt = 0, root_len = 0;
    if (!r.read_u32(magic) || magic != kRootStateMagic) return false;
    if (!r.read_u32(fmt) || fmt != kRootStateFmtVer) return false;
    if (!r.read_u32(root_len) || root_len == 0 || static_cast<size_t>(root_len) > r.remaining()) {
        return false;
    }
    std::vector<uint8_t> root_bytes(root_len);
    if (!r.read_bytes(root_bytes.data(), root_bytes.size())) return false;

    RootManifest root{};
    if (!deserialize_root_manifest(root_bytes.data(), root_bytes.size(), root)) return false;

    MountedRelease release{};
    release.version = root.version;
    release.root    = root;
    uint16_t mounted = 0;
    if (!r.read_u16(mounted)) return false;
    // A record that mounts nothing describes no version; mounting it would publish a version
    // whose file table is empty while the version looks current.
    if (mounted == 0) return false;
    std::set<std::string> seen_ids;
    for (uint16_t i = 0; i < mounted; ++i) {
        std::string shard_id;
        if (!r.read_string(shard_id)) return false;
        const RootShard* entry = root.find_shard(shard_id);
        if (entry == nullptr) return false; // the id list and the root disagree
        // Duplicates would load the same shard twice and hide a corrupted id list.
        if (!seen_ids.insert(shard_id).second) return false;
        MountedShard shard{};
        std::string why;
        if (!load_mounted_shard(*entry, shard, &why)) return false;
        release.shards.push_back(std::move(shard));
    }
    if (!r.at_end()) return false;
    out = std::move(release);
    return true;
}

std::string CasVfs::pending_manifest_file(const std::string& storage_dir, uint32_t version) {
    return pending_manifest_path(storage_dir, version);
}

// Reads the manifests the disk currently references, without touching the mounted
// state. Caller holds update_mu_. Returns false when the disk cannot be read, in
// which case the collection must be skipped rather than guessed at.
bool CasVfs::read_persisted_live_roots(std::vector<MountedRelease>& out) const {
    out.clear();
    // A release on disk is either a bare manifest or a root plus its mounted shards, so
    // every one of these files is read through load_release_file(). Expanding a root is
    // not optional here: the mark set is built from download plans, and a shard that is
    // skipped would let GC reclaim live data chunks.
    auto load_into = [&](const std::string& path, bool& present, bool& bad) {
        present = false;
        bad     = false;
        std::error_code exists_ec;
        if (!fs::exists(fsutf8::path_from_utf8(path), exists_ec) && !exists_ec) return; // absent is fine
        MountedRelease release{};
        if (!load_release_file(path, release)) {
            bad = true;
            return;
        }
        present = true;
        // Hand back the whole release, not just its data plans: for a sharded one the
        // shard images are CAS chunks of this store too, and GC has to keep those alive.
        out.push_back(std::move(release));
    };

    bool present = false, bad = false;
    load_into(root_state_path(cfg_.storage_dir, false), present, bad);
    if (bad) return false;
    if (!present) {
        Manifest current{};
        const ManifestLoad state =
            read_manifest_file(cfg_.storage_dir + "/current_manifest.bin", current);
        if (state == ManifestLoad::Unreadable) return false;
        if (state == ManifestLoad::Loaded) out.push_back(wrap_manifest(std::move(current)));
    }

    load_into(root_state_path(cfg_.storage_dir, true), present, bad);
    if (bad) return false;
    if (!present) {
        Manifest rollback{};
        const ManifestLoad state =
            read_manifest_file(cfg_.storage_dir + "/rollback_manifest.bin", rollback);
        if (state == ManifestLoad::Unreadable) return false;
        if (state == ManifestLoad::Loaded) out.push_back(wrap_manifest(std::move(rollback)));
    }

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
        if (!is_pending_manifest_filename(fsutf8::utf8_from_path(entry.path().filename()))) continue;
        MountedRelease pending{};
        // A manifest that is present but unreadable hides the chunks it protects, so the
        // caller's mark set would be incomplete. Report failure instead of silently
        // collecting those chunks as dead.
        if (!load_release_file(fsutf8::utf8_from_path(entry.path()), pending)) return false;
        out.push_back(std::move(pending));
    }
    return !ec;
}

// ============================================================================
// Patch hotfix stack
// ============================================================================

std::vector<PatchManifest> CasVfs::current_patches() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return current_patches_;
}

bool CasVfs::current_patches_unlocked() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    // current_patch_locked_[i] == true means layer i is SEALED. "Everything unlocked" is
    // therefore "no layer is locked", which is the opposite of what the loop used to say.
    for (bool locked : current_patch_locked_) {
        if (locked) return false;
    }
    return true;
}

bool CasVfs::activate_patches(const std::vector<PatchManifest>& patches, bool persist_atomic,
                              std::string* why) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    // Declaring an empty stack is how a caller rolls back; there is no separate "remove the
    // last layer" operation, because that would let the client's stack drift from the server's.
    if (patches.empty()) {
        // Already holding update_mu_: call the locked form, not the public one.
        if (!clear_patches_locked(persist_atomic)) {
            return fail("could not clear the patch stack");
        }
        return true;
    }

    PatchStack stack{};
    stack.base_version = patches.front().base_version;
    stack.patches      = patches;
    std::string stack_why;
    if (!patch_stack_is_valid(stack, &stack_why)) return fail(stack_why);

    // Readiness is checked against the same view a reader would get: every layer whose
    // envelopes this keyring can open must have its subscribed chunks present. A layer we
    // cannot open contributes nothing here (there is no file table to ask), and GC protects it
    // wholesale once mounted - a half-downloaded accessible layer, by contrast, would publish
    // files that read back as truncated.
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        if (!has_current_release_) return fail("no release is mounted to patch");
        if (stack.base_version != current_release_.version) {
            return fail("the patch stack targets base v" + std::to_string(stack.base_version) +
                        " but v" + std::to_string(current_release_.version) + " is mounted");
        }
        SyncFilter filter{};
        filter.tags          = subscriptions_.tags;
        filter.virtual_paths = subscriptions_.pinned_files;
        filter.include_all_when_empty = false;
        const std::vector<DownloadPlanEntry> missing = compute_missing_chunks_locked(patches, filter);
        if (!missing.empty()) {
            return fail("the patch stack is missing " + std::to_string(missing.size()) +
                        " chunk(s); download it before activating");
        }
    }

    // Persist before touching memory: a failed write must leave the install exactly as it was.
    if (persist_atomic) {
        const std::string path = patches_state_path(cfg_.storage_dir);
        if (!save_patch_stack_file(path, stack)) {
            manifest_persistence_uncertain_ = true;
            return fail("could not write " + path);
        }
        // The pending stack has now been consumed by the activation; leaving it behind would
        // keep its chunks alive for a purpose that no longer exists.
        const std::string pending_path = pending_patches_path(cfg_.storage_dir);
        std::error_code rm_ec;
        if (fs::exists(fsutf8::path_from_utf8(pending_path), rm_ec) && !rm_ec) {
            fs::remove(fsutf8::path_from_utf8(pending_path), rm_ec);
            if (rm_ec || !VolumeStore::fsync_directory(pending_manifest_dir(cfg_.storage_dir))) {
                manifest_persistence_uncertain_ = true;
            }
        }
    } else {
        // A runtime-only mount that does not match the disk. GC must then protect both views.
        runtime_mount_diverged_ = true;
    }

    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        current_patches_ = patches;
        pending_patches_.clear();
        rebuild_file_table_locked();
    }
    return true;
}

bool CasVfs::clear_patches(bool persist_atomic) {
    // The public entry point, so it has to take the lock that everything else mutating state
    // takes. activate_patches() runs under update_mu_ already and calls the _locked form; a
    // single function trying to serve both would either double-lock or not lock at all, and the
    // unguarded version races GC and activation over the state files.
    std::lock_guard<std::mutex> update_lock(update_mu_);
    return clear_patches_locked(persist_atomic);
}

bool CasVfs::clear_patches_locked(bool persist_atomic) {
    if (persist_atomic) {
        const std::string path = patches_state_path(cfg_.storage_dir);
        std::error_code ec;
        bool removed_any = false;
        if (fs::exists(fsutf8::path_from_utf8(path), ec) && !ec) {
            fs::remove(fsutf8::path_from_utf8(path), ec);
            if (ec) manifest_persistence_uncertain_ = true;
            else removed_any = true;
        }
        if (removed_any && !VolumeStore::fsync_directory(cfg_.storage_dir)) {
            manifest_persistence_uncertain_ = true;
        }
    } else {
        runtime_mount_diverged_ = true;
    }
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        current_patches_.clear();
        current_patch_locked_.clear();
        rebuild_file_table_locked();
    }
    return true;
}

bool CasVfs::register_pending_patches(const std::vector<PatchManifest>& patches, std::string* why) {
    auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    PatchStack stack{};
    stack.base_version = patches.empty() ? 0 : patches.front().base_version;
    stack.patches      = patches;
    std::string stack_why;
    if (!patch_stack_is_valid(stack, &stack_why)) return fail(stack_why);

    std::lock_guard<std::mutex> update_lock(update_mu_);
    // Deliberately does not look at the mounted release: a caller may pre-download a stack for
    // the release it is about to switch to. Only the stack's own consistency matters here.
    if (!VolumeStore::create_directories_durable(pending_manifest_dir(cfg_.storage_dir))) {
        return fail("could not create the pending manifest directory");
    }
    if (!save_patch_stack_file(pending_patches_path(cfg_.storage_dir), stack)) {
        manifest_persistence_uncertain_ = true;
        return fail("could not write the pending patch stack");
    }
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        pending_patches_ = patches;
    }
    return true;
}

bool CasVfs::register_pending_manifest(const Manifest& manifest) {
    std::lock_guard<std::mutex> update_lock(update_mu_);
    return register_pending_release_locked(wrap_manifest(manifest));
}

bool CasVfs::register_pending_release_locked(const MountedRelease& release) {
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

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const Manifest& target_manifest) const {
    return compute_missing_chunks(target_manifest, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(
    const Manifest& target_manifest, const SyncFilter& filter) const {
    return missing_chunks_for(target_manifest, target_manifest.version, std::string{}, filter);
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(const MountedShard& shard) const {
    return compute_missing_chunks(shard, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(
    const MountedShard& shard, const SyncFilter& filter) const {
    // The version is deliberately not shard.manifest.version: a sub-manifest carries 0 and
    // its envelopes are bound to the shard id instead.
    return missing_chunks_for(shard.manifest, 0, shard.shard_id, filter);
}

// Multi-layer missing-chunk computation (docs/casvfs_patch_design.md §3.5.1).
//
// The layers cannot be planned one call at a time and concatenated: a chunk may appear in more
// than one layer's plan, and range merging done per layer cannot be merged again afterwards.
// The algorithm therefore is - build one merged view of everything the stack needs, then filter
// once, then range-merge once.
std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(
    const std::vector<PatchManifest>& patches, const SyncFilter& filter) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return compute_missing_chunks_locked(patches, filter);
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks(
    const std::vector<PatchManifest>& patches) const {
    return compute_missing_chunks(patches, SyncFilter{});
}

std::vector<DownloadPlanEntry> CasVfs::compute_missing_chunks_locked(
    const std::vector<PatchManifest>& patches, const SyncFilter& filter) const {
    std::vector<DownloadPlanEntry> missing;
    if (patches.empty()) return missing;

    // Coverage order matters only for which plan entry wins; a shared chunk_id always describes
    // the same bytes (the id is BLAKE3 of the ciphertext), so the last writer is equivalent.
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> merged;
    for (const auto& patch : patches) {
        for (const auto& dp : patch.manifest.download_plan) merged[dp.chunk_id] = dp;
    }

    const bool has_selector = !filter.tags.empty() || !filter.virtual_paths.empty();
    if (!has_selector) {
        // Unfiltered: everything the whole stack references, including chunks behind envelopes
        // this client cannot open. That is the silent pre-download path, same as a manifest.
        if (!filter.include_all_when_empty) return missing;
        for (const auto& kv : merged) {
            if (!store_.has_chunk(kv.first)) missing.push_back(kv.second);
        }
    } else {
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
        for (const auto& patch : patches) {
            for (const auto& env : patch.manifest.envelopes) {
                Key32 key{};
                if (!keyring_.get_key(env.key_id, key)) continue;
                std::vector<FileEntry> entries;
                if (!open_envelope(env, key,
                                   patch_envelope_aad(patch.base_version, patch.patch_id,
                                                      env.key_id),
                                   patch.manifest.download_plan, entries)) {
                    continue;
                }
                for (const auto& fe : entries) {
                    if (!wanted(fe)) continue;
                    for (const auto& c : fe.chunks) {
                        if (!seen.insert(c.chunk_id).second) continue;
                        const auto it = merged.find(c.chunk_id);
                        if (it == merged.end()) continue;
                        if (!store_.has_chunk(c.chunk_id)) missing.push_back(it->second);
                    }
                }
            }
        }
    }

    // Not sorted here: merge_missing_into_ranges() sorts the whole stack at once, so an
    // unfiltered plan that never goes through it still returns a deterministic order from the
    // map walk above.
    return missing;
}

// Pre-download a stack: declared whole, like an activation, so "what is pending" is always a
// single well-defined answer rather than an accumulated set of half-applied steps.
std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const std::vector<PatchManifest>& patches, const SyncPlanOptions& opts) const {
    return build_range_sync_plan(patches, SyncFilter{},
                                 SyncPlanOptions{opts.max_gap_bytes, opts.max_range_bytes});
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const std::vector<PatchManifest>& patches, const SyncFilter& filter,
    const SyncPlanOptions& opts) const {
    // The filtered overload needs the layers' file tables, and this is the one place that has
    // the sync options alongside them; merging ranges is a pure function of the entry list.
    std::vector<DownloadPlanEntry> missing;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        missing = compute_missing_chunks_locked(patches, filter);
    }

    return merge_missing_into_ranges(std::move(missing), opts);
}

std::vector<DownloadPlanEntry> CasVfs::missing_chunks_for(
    const Manifest& target_manifest, uint32_t version, const std::string& shard_id,
    const SyncFilter& filter) const {
    std::vector<DownloadPlanEntry> missing;
    std::unordered_set<Hash32, Hash32Hash> seen;

    const bool has_selector = !filter.tags.empty() || !filter.virtual_paths.empty();
    if (!has_selector) {
        // Unfiltered: the whole plan, including chunks only a locked envelope can
        // explain. This is the silent pre-download path.
        if (!filter.include_all_when_empty) return missing;
        for (const auto& dp : target_manifest.download_plan) {
            if (!seen.insert(dp.chunk_id).second) continue;
            if (!store_.has_chunk(dp.chunk_id)) missing.push_back(dp);
        }
        return missing;
    }

    // Filtered: resolve tags/paths against the target manifest itself, because a
    // changed file's chunks exist only in the new plan. Envelopes this keyring cannot
    // open contribute nothing (their file table is unreadable by construction).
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
        if (!open_envelope(env, key, envelope_aad_for(shard_id, version, env.key_id),
                           target_manifest.download_plan, entries)) {
            continue;
        }
        for (const auto& fe : entries) {
            if (!wanted(fe)) continue;
            for (const auto& c : fe.chunks) {
                if (!seen.insert(c.chunk_id).second) continue;
                const auto it = by_chunk.find(c.chunk_id);
                // Every chunk of a file entry came from this plan, so a miss means the
                // manifest is internally inconsistent; skipping would silently leave a
                // file incomplete after a "successful" sync.
                if (it == by_chunk.end()) continue;
                if (!store_.has_chunk(c.chunk_id)) missing.push_back(it->second);
            }
        }
    }
    return missing;
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const Manifest& target_manifest,
    const SyncPlanOptions& opts) const {
    return build_range_sync_plan(target_manifest, SyncFilter{}, opts);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const MountedShard& shard,
    const SyncPlanOptions& opts) const {
    return build_range_sync_plan(shard, SyncFilter{}, opts);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const MountedShard& shard,
    const SyncFilter& filter,
    const SyncPlanOptions& opts) const {
    return build_range_sync_plan_for(shard.manifest, 0, shard.shard_id, filter, opts);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan(
    const Manifest& target_manifest,
    const SyncFilter& filter,
    const SyncPlanOptions& opts) const {
    return build_range_sync_plan_for(target_manifest, target_manifest.version, std::string{},
                                     filter, opts);
}

std::vector<MergedRangeRequest> CasVfs::build_range_sync_plan_for(
    const Manifest& target_manifest, uint32_t version, const std::string& shard_id,
    const SyncFilter& filter, const SyncPlanOptions& opts) const {
    auto missing = missing_chunks_for(target_manifest, version, shard_id, filter);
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
            next.pinned_files == subscriptions_.pinned_files &&
            next.prefetch_shards == subscriptions_.prefetch_shards) {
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

bool CasVfs::set_download_profile(const RootManifest& root, const std::string& profile_name) {
    if (profile_name.empty()) return false;
    const RootProfile* profile = root.find_profile(profile_name);
    if (profile == nullptr) return false;

    // Union of the routing tags of the profile's *public* shards. A shard that the root does
    // not carry is skipped rather than failing: the root is authoritative and its profile was
    // validated on the way in. A private shard is skipped on purpose - it is not part of what
    // a download profile subscribes to; it is pre-downloaded whole through the prefetch list,
    // and subscribing its tags would silently pull its content into every profile that names
    // it (see docs §3.1 and §3.3).
    std::vector<std::string> tags{kDefaultTag};
    for (const auto& shard_id : profile->shard_ids) {
        const RootShard* shard = root.find_shard(shard_id);
        if (shard == nullptr || shard->key_id != 0) continue;
        for (const auto& tag : shard->tags) {
            if (std::find(tags.begin(), tags.end(), tag) == tags.end()) tags.push_back(tag);
        }
    }
    std::sort(tags.begin(), tags.end());
    return mutate_subscriptions([&](SubscriptionState& state) {
        if (state.tags == tags) return false; // already on this profile
        state.tags = tags;
        return true;
    });
}

bool CasVfs::subscribe_prefetch_shard(const std::string& shard_id) {
    if (shard_id.empty()) return false;
    return mutate_subscriptions([&](SubscriptionState& state) {
        return subscription_add(state.prefetch_shards, shard_id);
    });
}

bool CasVfs::unsubscribe_prefetch_shard(const std::string& shard_id) {
    if (shard_id.empty()) return false;
    return mutate_subscriptions([&](SubscriptionState& state) {
        return subscription_remove(state.prefetch_shards, shard_id);
    });
}

std::vector<std::string> CasVfs::prefetch_shards() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return subscriptions_.prefetch_shards;
}

std::vector<RootShard> CasVfs::plan_prefetch_shards(const RootManifest& root) const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    std::vector<RootShard> out;
    for (const auto& shard_id : subscriptions_.prefetch_shards) {
        const RootShard* shard = root.find_shard(shard_id);
        if (shard == nullptr) continue;
        // A public shard is already covered by the subscription flow; listing it here would
        // promise a silent pre-download that activation does not need.
        if (shard->key_id == 0) continue;
        out.push_back(*shard);
    }
    return out;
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
    if (!smart_decompress(payload.data(), payload.size(), ref.flags, ref.raw_len, *raw)) {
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
    // A runtime-only mount moved memory ahead of the disk. Marking from memory alone
    // would miss what current_manifest.bin still references, so add the disk's own
    // roots to the mark set. This deliberately does not touch the mounted state: a
    // runtime mount stays visible until the process exits.
    std::vector<MountedRelease> disk_roots;
    // The same reasoning applies to the patch stack: a runtime-only activation wrote neither
    // current_patches.bin nor its removal, so the file may still name the stack that was mounted
    // before. Mark both views. An unreadable stack is treated like an unreadable manifest -
    // collect nothing this pass rather than guess what it referenced.
    std::vector<PatchManifest> disk_patches;
    if (runtime_mount_diverged_) {
        if (!read_persisted_live_roots(disk_roots)) return {};
        const std::string patch_path = patches_state_path(cfg_.storage_dir);
        std::error_code patch_ec;
        if (fs::exists(fsutf8::path_from_utf8(patch_path), patch_ec) && !patch_ec) {
            PatchStack on_disk{};
            if (!load_patch_stack_file(patch_path, on_disk)) return {};
            disk_patches = std::move(on_disk.patches);
        }
    }
    // The prefetched shards have to be read from the store, and a private shard's manifest
    // can be a few hundred KB. Reading it while holding a lock would stall every open() - and
    // even a shared lock blocks add_key(), which needs it exclusively. So the lock only
    // copies the shard descriptors; the store reads happen after it is released.
    struct PrefetchMark {
        Hash32 shard_chunk_id{};
        std::vector<Hash32> plan_chunks;
    };
    std::vector<RootShard> prefetch_to_read;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        if (has_current_release_) {
            for (const auto& shard_id : subscriptions_.prefetch_shards) {
                const RootShard* shard = current_release_.root.find_shard(shard_id);
                // A public shard in the prefetch list is not a prefetch: its content belongs
                // to the subscription, and protecting it here would quietly defeat an
                // unsubscribe. Same rule as shard_is_prefetched_locked()/plan_prefetch_shards.
                if (shard != nullptr && shard->key_id != 0) prefetch_to_read.push_back(*shard);
            }
        }
    }

    std::vector<PrefetchMark> prefetch_marks;
    prefetch_marks.reserve(prefetch_to_read.size());
    for (const auto& shard : prefetch_to_read) {
        PrefetchMark mark{};
        mark.shard_chunk_id = shard.shard_chunk_id;
        MountedShard prefetched{};
        if (load_mounted_shard(shard, prefetched, nullptr)) {
            mark.plan_chunks.reserve(prefetched.manifest.download_plan.size());
            for (const auto& dp : prefetched.manifest.download_plan) {
                mark.plan_chunks.push_back(dp.chunk_id);
            }
        }
        prefetch_marks.push_back(std::move(mark));
    }

    // Joint Mark phase. The mounted manifest is marked selectively so an unsubscribed
    // package can actually be reclaimed; every other root is marked wholesale, because
    // it is not what the client is currently playing from.
    std::unordered_set<Hash32, Hash32Hash> live_set;
    {
        std::unique_lock<std::shared_mutex> lock(state_mu_);
        // A pending patch stack is protected wholesale, and OUTSIDE the has_current_release_
        // branch below: a stack can be registered before any release is mounted (that is what
        // pre-downloading for a switch looks like), and skipping it there would let GC reclaim
        // bytes the download already paid for.
        for (const auto& patch : pending_patches_) {
            for (const auto& dp : patch.manifest.download_plan) live_set.insert(dp.chunk_id);
        }
        // The stack the disk still names, when memory and disk diverged. Inserting here (rather
        // than after the lock) keeps it in the same mark set the rest of the sweep reads.
        for (const auto& patch : disk_patches) {
            for (const auto& dp : patch.manifest.download_plan) live_set.insert(dp.chunk_id);
        }
        auto mark_manifest = [&](const Manifest& m) {
            for (const auto& dp : m.download_plan) {
                live_set.insert(dp.chunk_id);
            }
        };
        // Step 3: a shard image is a CAS chunk of this store. Every release the mark set
        // covers has to protect its own images, or a restart cannot rebuild its file
        // table from them. One helper so no marking path can be added without it.
        auto mark_shard_images = [&](const MountedRelease& r) {
            for (const auto& shard : r.shards) {
                if (!shard.shard_id.empty()) live_set.insert(shard.shard_chunk_id);
            }
        };
        auto mark_release = [&](const MountedRelease& r) {
            for (const auto& shard : r.shards) mark_manifest(shard.manifest);
            mark_shard_images(r);
        };
        if (has_current_release_) {
            // file_table_ is exactly the set of files this install can currently read
            // (one entry per unlocked envelope), so no envelope has to be decrypted
            // again here. Everything it references is "visible".
            // The mounted release keeps its own images alive exactly like the rollback
            // and pending releases below; its plan chunks are handled separately because
            // only visible files may pin them.
            mark_shard_images(current_release_);
            // Prefetched private shards are not mounted - their release key has not been
            // delivered yet - so nothing below accounts for them: their image is not in
            // shards, and their plan is not readable from any mounted envelope. A prefetch
            // that GC could collect before the key arrives would have been wasted.
            // Prefetched shards, already read outside the lock: image plus whole plan (an
            // unopened envelope exposes no per-file tags, so there is nothing to narrow by).
            for (const auto& mark : prefetch_marks) {
                live_set.insert(mark.shard_chunk_id);
                live_set.insert(mark.plan_chunks.begin(), mark.plan_chunks.end());
            }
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
            // Chunks of a still-locked envelope have to survive: its release key may arrive
            // later, and the download that paid for those bytes already happened.
            //
            // "Not visible" is not a sound test on its own. With CAS dedup a chunk can be
            // shared by a *visible but unwanted* file (its tag was unsubscribed) and a file
            // inside a locked envelope - same plaintext, same salt, same chunk id. The
            // visible file puts it in `visible` without putting it in `live_set`, and a
            // "not visible" filter would then skip it as already explained, deleting bytes
            // the locked envelope still needs. So: as soon as one envelope of a shard cannot
            // be opened, keep that shard's whole plan. Only a shard whose envelopes are all
            // openable can be trimmed to what the subscription actually wants.
            for (size_t shard_index = 0; shard_index < current_release_.shards.size();
                 ++shard_index) {
                const auto& shard = current_release_.shards[shard_index];
                // "Cannot open" covers both a missing key and a wrong one: rebuild_file_table
                // recorded which shards are still sealed, so this does not have to decide by
                // looking at the keyring alone (a key that is present but does not
                // authenticate the envelope leaves the files just as unreadable).
                const bool any_locked = shard_index < current_shard_locked_.size() &&
                                        current_shard_locked_[shard_index];
                for (const auto& dp : shard.manifest.download_plan) {
                    if (any_locked || visible.find(dp.chunk_id) == visible.end()) {
                        live_set.insert(dp.chunk_id);
                    }
                }
            }

            // Patch layers, treated exactly like a shard: what is visible and wanted may be
            // trimmed, but a layer with any sealed envelope keeps its whole plan (same CAS
            // dedup reasoning as above - a shared chunk visible through an unwanted file must
            // not be reclaimed while a locked layer still needs it).
            //
            // A layer is only merged when it belongs to the mounted release. init() drops a
            // stale stack, but a runtime-only switch can leave the vectors disagreeing, and
            // protecting a foreign layer's chunks forever is a leak rather than a safety win.
            if (has_current_release_ && !current_patches_.empty() &&
                current_patches_.front().base_version == current_release_.version) {
                // file_table_ already reflects the full stack, so "visible" is complete here;
                // each layer only needs its own plan walked to find what the table trimmed.
                for (size_t pi = 0; pi < current_patches_.size(); ++pi) {
                    const PatchManifest& patch = current_patches_[pi];
                    const bool any_locked = pi < current_patch_locked_.size() &&
                                            current_patch_locked_[pi];
                    for (const auto& dp : patch.manifest.download_plan) {
                        if (any_locked || visible.find(dp.chunk_id) == visible.end()) {
                            live_set.insert(dp.chunk_id);
                        }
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
        if (has_rollback_release_) mark_release(rollback_release_);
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
    return has_current_release_ ? current_release_.version : 0;
}

} // namespace casvfs
