// Linux-only syscall-order and I/O-failure tests. Linked with --wrap=fsync/rename.
#include "test_temp_dir.hpp"
#include "casvfs/crypto.hpp"
#include "../tools/release.hpp"
#include "casvfs/vfs.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace casvfs;

namespace {
struct Event {
    std::string operation;
    std::string path;
};
std::vector<Event> events;
std::string fail_after_rename;
bool fail_renamed_directory = false;
std::string delta_path;
int delta_error = 0;
int next_file_error = 0;
int next_directory_error = 0;

void check(bool ok, const char* message) {
    if (!ok) {
        std::cerr << "[FAIL] " << message << '\n';
        std::exit(1);
    }
}

std::string fd_path(int fd) {
    char path[4096];
    const std::string link = "/proc/self/fd/" + std::to_string(fd);
    const auto n = ::readlink(link.c_str(), path, sizeof(path));
    return n < 0 ? std::string{} : std::string(path, static_cast<size_t>(n));
}

size_t event_index(const std::string& operation, const fs::path& path, size_t begin = 0) {
    for (size_t i = begin; i < events.size(); ++i) {
        if (events[i].operation == operation && events[i].path == path.string()) return i;
    }
    check(false, "Required durability syscall was not issued");
    return 0;
}

size_t event_index_prefix(const std::string& operation, const std::string& prefix, size_t begin = 0) {
    for (size_t i = begin; i < events.size(); ++i) {
        if (events[i].operation == operation && events[i].path.rfind(prefix, 0) == 0) return i;
    }
    check(false, "Required durability syscall was not issued");
    return 0;
}

VolumeStore::PendingChunk chunk(size_t size, uint8_t byte) {
    VolumeStore::PendingChunk c{};
    c.ciphertext.assign(size, byte);
    c.chunk_id = blake3_hash(c.ciphertext.data(), c.ciphertext.size());
    return c;
}
} // namespace

extern "C" int __real_fsync(int fd);
extern "C" int __real_rename(const char* from, const char* to);

extern "C" int __wrap_fsync(int fd) {
    struct stat st{};
    if (::fstat(fd, &st) != 0) return -1;
    const bool directory = S_ISDIR(st.st_mode);
    events.push_back({directory ? "dir-sync" : "file-sync", fd_path(fd)});
    if (delta_error && !directory && events.back().path == delta_path) {
        errno = delta_error;
        delta_error = 0;
        return -1;
    }
    int& next_error = directory ? next_directory_error : next_file_error;
    if (directory && fail_renamed_directory) {
        fail_renamed_directory = false;
        errno = EIO;
        return -1;
    }
    if (next_error != 0) {
        const int error = next_error;
        next_error = 0;
        errno = error;
        return -1;
    }
    return __real_fsync(fd);
}

extern "C" int __wrap_rename(const char* from, const char* to) {
    const int rc = __real_rename(from, to);
    if (rc == 0) {
        events.push_back({"rename", to});
        if (fail_after_rename == to) fail_renamed_directory = true;
    }
    return rc;
}

int main() {
    const fs::path root = test_temp_root() /
        ("casvfs_durability_" + std::to_string(::getpid()));
    fs::create_directories(root);
    const auto target = root / "atomic.bin";
    const uint8_t data[] = {1, 2, 3};

    events.clear();
    check(VolumeStore::atomic_write_file(target.string(), data, sizeof(data)), "Atomic write failed");
    const std::string staging = VolumeStore::staging_path_for(target.string());
    check(staging.rfind(target.string() + ".tmp.", 0) == 0,
          "Staging path is not unique per writer");
    // The write must fsync its own unique staging file, not a shared "<dst>.tmp".
    const auto file_sync = event_index_prefix("file-sync", target.string() + ".tmp.");
    const auto rename = event_index("rename", target, file_sync + 1);
    event_index("dir-sync", root, rename + 1);

    // EINTR must retry both file and directory fsync, rather than fail the commit.
    next_file_error = EINTR;
    next_directory_error = EINTR;
    check(VolumeStore::atomic_write_file(target.string(), data, sizeof(data)), "fsync EINTR was not retried");
    fail_after_rename = target.string();
    check(!VolumeStore::atomic_write_file(target.string(), data, sizeof(data)),
          "Directory fsync failure was reported as a durable success");
    fail_after_rename.clear();

    // Existing app directories may be below execute-only OS/sandbox ancestors.
    // Initialization must not attempt to open/fsync those unrelated ancestors.
    const auto sandbox = root / "sandbox";
    const auto app_dir = sandbox / "app";
    fs::create_directories(app_dir);
    fs::permissions(sandbox, fs::perms::owner_exec);
    events.clear();
    VolumeStore sandbox_store({app_dir.string(), 4096, ""});
    const bool sandbox_ok = sandbox_store.init();
    fs::permissions(sandbox, fs::perms::owner_all);
    check(sandbox_ok, "Init required read access to an existing sandbox ancestor");
    for (const auto& event : events) {
        if (event.operation == "dir-sync") {
            check(event.path == app_dir.string(), "Init synced an unrelated existing ancestor");
        }
    }

    // A mkdir sync failure must not leave an unconfirmed directory that a retry
    // treats as durable merely because it already exists.
    const auto mkdir_parent = root / "failed_mkdir";
    VolumeStore mkdir_store({(mkdir_parent / "store").string(), 4096, ""});
    next_directory_error = EIO;
    check(!mkdir_store.init(), "Init ignored a new-directory sync failure");
    check(!fs::exists(mkdir_parent), "Failed mkdir left an unconfirmed directory");
    check(mkdir_store.init(), "Retry after mkdir sync failure failed");

    const auto store_dir = root / "new" / "store";
    VolumeStore store({store_dir.string(), 4096, ""});
    events.clear();
    check(store.init(), "Durable directory creation failed");
    event_index("dir-sync", store_dir);
    event_index("dir-sync", store_dir.parent_path());
    event_index("dir-sync", root);

    // Lexical normalization: a trailing separator must not make the same level
    // get created/synced twice ("store/" -> parent "store").
    {
        // Pre-create the parent so only "store/" is a new level: otherwise the
        // parent is created by the same call and legitimately synced twice (as
        // its own entry and as the new child's parent).
        const auto trail_root = root / "trailing";
        fs::create_directory(trail_root);
        events.clear();
        check(VolumeStore::create_directories_durable((trail_root / "store").string() + "/"),
              "Trailing-slash directory creation failed");
        check(fs::is_directory(trail_root / "store"), "Trailing-slash directory missing");
        size_t store_syncs = 0, root_syncs = 0;
        for (const auto& event : events) {
            if (event.operation != "dir-sync") continue;
            if (event.path == (trail_root / "store").string()) ++store_syncs;
            if (event.path == trail_root.string()) ++root_syncs;
        }
        check(store_syncs == 1, "Trailing slash synced the same new directory more than once");
        check(root_syncs == 1, "Trailing slash synced the parent directory more than once");
    }

    const auto alive = chunk(500, 1);
    const auto dead = chunk(3000, 2);
    events.clear();
    check(store.append_and_commit_chunks({alive, dead}), "Durable append failed");
    const auto volume_sync = event_index("file-sync", store.volume_path(1));
    const auto volume_entry_sync = event_index("dir-sync", store_dir, volume_sync + 1);
    const auto index_rename = event_index("rename", store.index_path(), volume_entry_sync + 1);
    event_index("dir-sync", store_dir, index_rename + 1);

    // Failed relocation before index publication must leave the writer on its original volume.
    {
        VolumeStore x({(root / "gc_rollback").string(), 4096, {}});
        check(x.init() && x.append_and_commit_chunks({alive, dead}), "GC rollback setup");
        next_file_error = EIO;
        check(!x.run_gc({alive.chunk_id}, 0.35, 1).volumes_compacted && !next_file_error &&
              !fs::exists(x.volume_path(2)), "GC rollback left a partial volume");
        const auto extra = chunk(128, 3);
        IndexRecord rec{};
        bool seed = false;
        check(x.append_and_commit_chunks({extra}) && x.lookup_any(extra.chunk_id, seed, rec) &&
              rec.vol_id == 1, "GC rollback lost original writer offset");
        ScrubStats stats{};
        check(x.scrub_volumes(stats) && stats.chunks_valid == 3, "GC rollback damaged frames");
    }

    // A successful rename followed by failed directory fsync is NOT a committed
    // index: GC must keep the old volume and roll back its in-memory relocation.
    fail_after_rename = store.index_path();
    const auto failed_gc = store.run_gc({alive.chunk_id}, 0.35, 3);
    fail_after_rename.clear();
    check(failed_gc.volumes_compacted == 0 && fs::exists(store.volume_path(1)),
          "GC deleted a volume before its replacement index was durable");
    std::vector<uint8_t> got;
    check(store.read_chunk_ciphertext(alive.chunk_id, got) && got == alive.ciphertext,
          "Directory sync failure lost live data");
    store.unload_index();
    check(store.is_index_loaded() && !store.append_and_commit_chunks({chunk(1, 3)}) &&
          store.run_gc({}, 0.35, 3).volumes_scanned == 0, "Unconfirmed GC allowed mutations");
    check(store.rebuild_index_from_volumes(), "Failed GC repair");
    store.run_gc({alive.chunk_id}, 0.35, 3);
    check(store.read_chunk_ciphertext(alive.chunk_id, got) && got == alive.ciphertext,
          "GC retry after sync failure lost live data");

    // Large snapshots switch to append-only index updates. Verify syscall
    // ordering and keep a failed delta isolated even if its bytes are visible.
    {
        const auto dir = root / "delta";
        VolumeStoreConfig cfg{dir.string(), 16384 * (kVolumeFrameHeaderSize + 4), {}};
        VolumeStore x(cfg);
        std::vector<VolumeStore::PendingChunk> base(16384);
        for (uint32_t i = 0; i < base.size(); ++i) {
            auto& item = base[i];
            item.ciphertext.resize(sizeof(i));
            std::memcpy(item.ciphertext.data(), &i, sizeof(i));
            item.chunk_id = blake3_hash(item.ciphertext.data(), item.ciphertext.size());
        }
        check(x.init() && x.append_and_commit_chunks(base), "Delta setup failed");
        delta_path = x.index_path();
        events.clear();
        delta_error = EINTR;
        check(x.append_and_commit_chunks({alive}), "Delta did not retry EINTR");
        const auto vol = event_index("file-sync", x.volume_path(2));
        const auto entry = event_index("dir-sync", dir, vol + 1);
        const auto first = event_index("file-sync", delta_path, entry + 1);
        event_index("file-sync", delta_path, first + 1);

        const auto epoch = x.commit_epoch();
        delta_error = EIO;
        VolumeStore::CommitError error{};
        check(!x.append_and_commit_chunks({dead}, true, &error) && !delta_error &&
              error.reason == VolumeStore::CommitFailure::IndexPersist, "Delta sync error ignored");
        x.unload_index();
        check(x.is_index_loaded() && x.commit_epoch() == epoch && !x.has_chunk(dead.chunk_id) &&
              !x.append_and_commit_chunks({dead}) && x.run_gc({}).volumes_scanned == 0,
              "Unconfirmed delta allowed mutations");
        check(x.rebuild_index_from_volumes() && x.append_and_commit_chunks({dead}) &&
              x.chunk_count() == base.size() + 2, "Delta repair/retry failed");

        // Losing the end of a delta must sync the recovered tail before the
        // checkpoint. The untouched first volume should never need a resync.
        const auto extra = chunk(10, 3);
        check(x.append_and_commit_chunks({extra}), "Tail setup failed");
        fs::resize_file(delta_path, fs::file_size(delta_path) - 1);
        events.clear();
        VolumeStore restarted(cfg);
        check(restarted.init() && restarted.read_chunk_ciphertext(extra.chunk_id, got) &&
              got == extra.ciphertext, "Torn delta recovery failed");
        const auto tail_sync = event_index("file-sync", x.volume_path(2));
        const auto dir_sync = event_index("dir-sync", dir, tail_sync + 1);
        event_index("rename", delta_path, dir_sync + 1);
        for (const auto& ev : events) {
            check(ev.path != x.volume_path(1), "Tail recovery revisited a committed volume");
        }
        delta_path.clear();
    }

    // After a repair has resized the active volume, neither a failed volume sync nor
    // a failed directory sync after the index rename may revive the old append offset.
    for (bool fail_volume_sync : {false, true}) {
        VolumeStore repair({(root / (fail_volume_sync ? "repair_file" : "repair_dir")).string(),
                            4096, ""});
        check(repair.init() && repair.append_and_commit_chunks({alive, dead}), "Repair setup failed");
        fs::resize_file(repair.volume_path(1), kVolumeFrameHeaderSize + alive.ciphertext.size() + 1);
        if (fail_volume_sync) next_file_error = EIO;
        else fail_after_rename = repair.index_path();
        ScrubStats stats{};
        check(!repair.scrub_volumes(stats), "Repair ignored failed sync");
        fail_after_rename.clear();
        check(!repair.append_and_commit_chunks({dead}), "Append allowed before recovery");
        events.clear();
        check(repair.scrub_volumes(stats), "Repair retry failed");
        if (fail_volume_sync) event_index("file-sync", repair.volume_path(1));
        check(repair.append_and_commit_chunks({dead}) &&
              repair.read_chunk_ciphertext(dead.chunk_id, got) && got == dead.ciphertext,
              "Repair retry left a stale offset");
    }

    // A failed new-volume directory sync must stop before the index is published.
    VolumeStore failed_append_store({(root / "failed_append").string(), 4096, ""});
    check(failed_append_store.init(), "Failed-append setup failed");
    events.clear();
    next_directory_error = EIO;
    check(!failed_append_store.append_and_commit_chunks({alive}), "Append ignored directory sync failure");
    check(!failed_append_store.has_chunk(alive.chunk_id), "Unsynced volume was published in index");
    for (const auto& event : events) check(event.operation != "rename", "Index renamed before volume entry sync");

    // A failed current_manifest.bin rename must not switch the version: the mount is recorded by
    // one atomic replace, and a half-done one is not a mount.
    const auto vfs_dir = root / "vfs";
    CasVfs vfs({vfs_dir.string(), 4096, 0, ""});
    check(vfs.init(), "Durability VFS init failed");
    Manifest first{};
    first.version = 1;
    Manifest second{};
    second.version = 2;
    // A real chunk, so the store has a volume to scan. Without it "GC did not run" and "GC found
    // nothing" are the same number, and the assertion below would pass for the wrong reason.
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(static_cast<bool>(session), "Durability VFS update session failed");
        check(vfs.commit_downloaded_chunks({alive}), "Durability VFS data commit failed");
    }
    check(vfs.activate_manifest(first), "Initial activation failed");
    fail_after_rename = (vfs_dir / "current_manifest.bin").string();
    check(!vfs.activate_manifest(second), "Activation ignored current-manifest durability failure");
    fail_after_rename.clear();
    Manifest persisted{};
    check(vfs.current_version() == 1,
          "a failed manifest rename must leave the previous version mounted");
    // The injected failure lands on the directory sync, i.e. after the rename itself: the new
    // manifest IS at its final name but not durably so. That is the definition of the ambiguous
    // state - memory says v1, the disk may already say v2 - which is why GC must not mark from
    // either one until a fresh init() re-reads the file.
    check(vfs.run_gc().volumes_scanned == 0,
          "GC ran while current_manifest.bin was in an unknown state");
    {
        CasVfs reopened({vfs_dir.string(), 4096, 0, ""});
        check(reopened.init(), "Reopen after an uncertain manifest write failed");
        check(reopened.run_gc().volumes_scanned != 0,
              "a fresh init() must clear the uncertain-manifest pause");
    }

    // Every mount is recorded, so memory and disk cannot diverge and GC never needs to pause
    // for that reason. What a superseded release is worth is the caller's call, expressed by
    // naming it in extra_live_manifests - which is what the first activate does here.
    {
        const auto dir = root / "mounted";
        CasVfs rt({dir.string(), 4096, 0, ""});
        check(rt.init(), "Mount setup failed");
        {
            CasVfs::UpdateSessionGuard session(rt);
            check(static_cast<bool>(session), "Mount update session failed");
            check(rt.commit_downloaded_chunks({alive}), "Mount data commit failed");
        }
        check(rt.activate_manifest(first), "v1 mount failed");
        Manifest persisted_rt{};
        check(load_manifest_file((dir / "current_manifest.bin").string(), persisted_rt) &&
                  persisted_rt.version == 1,
              "a mount must be recorded in current_manifest.bin");
        std::vector<Manifest> keep{second};
        check(rt.activate_manifest(second), "v2 mount failed");
        check(!fs::exists(dir / "rollback_manifest.bin"),
              "a mount must never write a rollback manifest");
        check(rt.run_gc(0.35, 3, SyncFilter{}, keep).volumes_scanned != 0,
              "GC must run after a mount");
        check(load_manifest_file((dir / "current_manifest.bin").string(), persisted_rt) &&
                  persisted_rt.version == 2,
              "the second mount did not reach current_manifest.bin");
    }

    // External materialization durability: promoting .part -> final must execute
    // file-sync(.part) -> rename(final) -> dir-sync(ext_dir), and a failed dir-sync must fail
    // loudly rather than silently returning success.
    {
        const auto ext_root = root / "ext_durability";
        const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("DurExtSalt"), 10);
        const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("DurExtKey0"), 10);
        fs::create_directories(ext_root / "src/movies");
        {
            std::ofstream ofs(ext_root / "src/movies/clip.mp4", std::ios::binary | std::ios::trunc);
            std::string payload(80 * 1024, 'V');
            ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
        }
        IngestOptions io{};
        io.input_dirs        = {(ext_root / "src").string()};
        io.output_dir       = (ext_root / "cdn").string();
        io.version          = 1;
        io.global_salt      = salt;
        io.salt_id          = 1;
        io.envelope_keys[0] = key0;
        IngestReport ir{};
        std::string err;
        check(run_ingest(io, ir, err), "External durability ingest failed");

        // The release rename can succeed even when the directory sync fails.
        // Neither the previous nor the staged cache is safe to use in that case.
        io.reuse_same_version = true;
        fail_after_rename = ir.release_index_path;
        check(!run_ingest(io, ir, err), "Repack ignored release directory sync failure");
        fail_after_rename.clear();
        check(!fs::exists(fs::path(io.output_dir) / md5_sidecar_rel_path(io.version)),
              "Uncertain release retained a version-scoped digest cache");
        check(run_ingest(io, ir, err), "Retry after failed release sync failed");

        Manifest m{};
        check(load_manifest_file(ir.manifest_path, m), "External durability load manifest failed");
        ReleaseTarget target{};
        target.base = m;
        ExternalRule rule{};
        rule.path_globs = {"**/*.mp4"};

        CasVfs ext_vfs({(ext_root / "store").string(), 1u << 20, 0, "", rule});
        check(ext_vfs.init(), "External durability VFS init failed");
        ext_vfs.add_key(0, key0);

        std::vector<VolumeStore::PendingChunk> batch;
        {
            CasVfs::UpdateSessionGuard guard(ext_vfs);
            check(static_cast<bool>(guard), "External durability session failed");
            const auto miss = ext_vfs.compute_missing_chunks_with_external_rule(target, SyncFilter{}, rule);
            for (const auto& dp : miss) {
                const auto ph = m.pack_table[dp.remote_pack_idx].pack_hash;
                static constexpr char kHex[] = "0123456789abcdef";
                std::string hex(32, '0');
                for (size_t i = 0; i < 16; ++i) {
                    hex[i * 2]     = kHex[(ph[i] >> 4) & 0x0Fu];
                    hex[i * 2 + 1] = kHex[ph[i] & 0x0Fu];
                }
                std::ifstream pfs(ext_root / "cdn/pack" / (hex + ".bin"), std::ios::binary);
                check(static_cast<bool>(pfs), "Open pack for external durability failed");
                VolumeStore::PendingChunk pc{};
                pc.chunk_id = dp.chunk_id;
                pc.ciphertext.resize(dp.comp_len);
                pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                pfs.read(reinterpret_cast<char*>(pc.ciphertext.data()),
                         static_cast<std::streamsize>(dp.comp_len));
                batch.push_back(std::move(pc));
            }
            events.clear();
            check(ext_vfs.commit_downloaded_chunks_for_target(target, batch, rule),
                  "External durability commit failed");
        }
        check(ext_vfs.activate_target(target), "External durability activate failed");
        std::string final_os_path;
        check(ext_vfs.get_external_path("movies/clip.mp4", final_os_path),
              "External durability path query failed");

        const auto part_sync = event_index("file-sync", final_os_path + ".part");
        const auto final_ren = event_index("rename", final_os_path, part_sync + 1);
        event_index("dir-sync", ext_root / "store/ext", final_ren + 1);

        // Fault injection 1: fsync(.part) failure must abort before rename and preserve .part.
        {
            const auto fail_part_store = ext_root / "store_fail_part";
            CasVfs vfs_fp({fail_part_store.string(), 1u << 20, 0, "", rule});
            check(vfs_fp.init(), "External durability fail_part init failed");
            vfs_fp.add_key(0, key0);
            CasVfs::UpdateSessionGuard guard(vfs_fp);
            events.clear();
            next_file_error = EIO;
            VolumeStore::CommitError cerr{};
            check(!vfs_fp.commit_downloaded_chunks_for_target(target, batch, rule, true, &cerr),
                  "External commit ignored .part fsync failure");
            check(cerr.reason == VolumeStore::CommitFailure::ExternalWrite,
                  "External commit failure reason must be ExternalWrite");
            for (const auto& ev : events) {
                check(ev.operation != "rename", "Must not rename .part after fsync failure");
            }
            check(fs::exists(fail_part_store / "ext" / (fs::path(final_os_path).filename().string() + ".part")),
                  "Failed .part fsync must preserve .part for retry");
        }

        // Fault injection 2: directory fsync failure after rename must fail loudly.
        {
            const auto fail_dir_store = ext_root / "store_fail_dir";
            CasVfs vfs_fd({fail_dir_store.string(), 1u << 20, 0, "", rule});
            check(vfs_fd.init(), "External durability fail_dir init failed");
            vfs_fd.add_key(0, key0);
            check(vfs_fd.activate_target(target), "Mount before external sync failure");
            CasVfs::UpdateSessionGuard guard(vfs_fd);
            events.clear();
            fail_after_rename =
                (fail_dir_store / "ext" / fs::path(final_os_path).filename()).string();
            VolumeStore::CommitError cerr{};
            check(!vfs_fd.commit_downloaded_chunks_for_target(target, batch, rule, true, &cerr),
                  "External commit ignored ext/ directory fsync failure after rename");
            fail_after_rename.clear();
            check(cerr.reason == VolumeStore::CommitFailure::ExternalWrite,
                  "Directory sync failure must report ExternalWrite");
            std::string visible;
            check(vfs_fd.get_external_path("movies/clip.mp4", visible) && fs::exists(visible),
                  "rename lost on directory sync failure");
        }
        {
            const auto dir = ext_root / "gc_barrier";
            CasVfs v({dir.string(), 1u << 20, 0, {}});
            v.add_key(0, key0);
            check(v.init() && v.activate_target(target) && v.begin_update_session() &&
                  v.commit_downloaded_chunks(batch) && v.end_update_session(), "GC barrier setup");
            std::string path;
            check(v.ensure_external("movies/clip.mp4", path), "GC barrier external setup");
            next_directory_error = EIO;
            v.run_gc();
            check(!next_directory_error && v.indexed_chunk_count() && fs::exists(path),
                  "GC released last volume before durable external rename");
            v.run_gc();
            check(!v.indexed_chunk_count() && fs::exists(path), "GC retry failed");
        }
    }

    fs::remove_all(root);
    std::cout << "[PASS] POSIX durability ordering, EINTR, directory-sync failures, manifest replace\n";
}
