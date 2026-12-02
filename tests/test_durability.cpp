// Linux-only syscall-order and I/O-failure tests. Linked with --wrap=fsync/rename.
#include "test_temp_dir.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/vfs.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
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
    VolumeStore sandbox_store({app_dir.string(), 4096});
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
    VolumeStore mkdir_store({(mkdir_parent / "store").string(), 4096});
    next_directory_error = EIO;
    check(!mkdir_store.init(), "Init ignored a new-directory sync failure");
    check(!fs::exists(mkdir_parent), "Failed mkdir left an unconfirmed directory");
    check(mkdir_store.init(), "Retry after mkdir sync failure failed");

    const auto store_dir = root / "new" / "store";
    VolumeStore store({store_dir.string(), 4096});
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
    store.run_gc({alive.chunk_id}, 0.35, 3);
    check(store.read_chunk_ciphertext(alive.chunk_id, got) && got == alive.ciphertext,
          "GC retry after sync failure lost live data");

    // A failed new-volume directory sync must stop before the index is published.
    VolumeStore failed_append_store({(root / "failed_append").string(), 4096});
    check(failed_append_store.init(), "Failed-append setup failed");
    events.clear();
    next_directory_error = EIO;
    check(!failed_append_store.append_and_commit_chunks({alive}), "Append ignored directory sync failure");
    check(!failed_append_store.has_chunk(alive.chunk_id), "Unsynced volume was published in index");
    for (const auto& event : events) check(event.operation != "rename", "Index renamed before volume entry sync");

    // Rollback-manifest errors must prevent the active version switch as well.
    const auto vfs_dir = root / "vfs";
    CasVfs vfs({vfs_dir.string(), 4096, 0});
    check(vfs.init(), "Durability VFS init failed");
    Manifest first{};
    first.version = 1;
    Manifest second{};
    second.version = 2;
    check(vfs.activate_manifest(first), "Initial activation failed");
    fail_after_rename = (vfs_dir / "rollback_manifest.bin").string();
    check(!vfs.activate_manifest(second), "Activation ignored rollback durability failure");
    fail_after_rename.clear();
    Manifest persisted{};
    check(vfs.current_version() == 1 && load_manifest_file((vfs_dir / "current_manifest.bin").string(), persisted) &&
          persisted.version == 1, "Failed rollback commit switched current version");

    events.clear();
    check(vfs.register_pending_manifest(second), "Durable pending registration failed");
    const auto pending_dir = vfs_dir / "pending_manifests";
    event_index("dir-sync", pending_dir);
    event_index("dir-sync", vfs_dir);
    const auto pending_rename = event_index("rename", pending_dir / "pending_v0002.bin");
    event_index("dir-sync", pending_dir, pending_rename + 1);

    // Activating the pending version must also persist the unlink of its file:
    // an unconfirmed unlink can resurrect a manifest whose chunks GC reclaimed.
    events.clear();
    check(vfs.activate_manifest(second), "Activation of pending version failed");
    event_index("rename", vfs_dir / "current_manifest.bin");
    event_index("dir-sync", pending_dir);

    // Explicit cleanup must sync the pending directory too.
    check(vfs.register_pending_manifest(second), "Re-register pending failed");
    events.clear();
    vfs.clear_pending_manifests();
    event_index("dir-sync", pending_dir);

    // An unwalkable pending directory means the unlinks were never confirmed,
    // so GC must pause exactly like it does for a failed unlink. chmod cannot
    // deny root, so skip the case there.
    if (::geteuid() != 0) {
        const auto enum_dir = root / "pending_enum";
        CasVfs enum_vfs({enum_dir.string(), 4096, 0});
        check(enum_vfs.init(), "Enumeration-failure VFS init failed");
        const auto pending_chunk = chunk(512, 9);
        check(enum_vfs.commit_downloaded_chunks({pending_chunk}), "Enumeration-failure download failed");
        Manifest enumerating{};
        enumerating.version = 4;
        enumerating.download_plan.push_back({pending_chunk.chunk_id, 2, 0,
                                             static_cast<uint32_t>(pending_chunk.ciphertext.size())});
        check(enum_vfs.register_pending_manifest(enumerating),
              "Enumeration-failure pending registration failed");
        check(enum_vfs.run_gc().volumes_scanned >= 1, "Enumeration-failure GC baseline failed");
        const auto enum_pdir = enum_dir / "pending_manifests";
        fs::permissions(enum_pdir, fs::perms::none);
        enum_vfs.clear_pending_manifests();
        fs::permissions(enum_pdir, fs::perms::owner_all);
        check(enum_vfs.run_gc().volumes_scanned == 0,
              "GC collected while a pending manifest may still be on disk");
    }

    // A failed current-manifest directory sync can leave the NEW version on
    // disk while the old one remains in memory. GC must not erase that new data.
    for (bool pending : {false, true}) {
        const auto dir = root / (pending ? "uncertain_pending" : "uncertain_current");
        {
            CasVfs uncertain({dir.string(), 4096, 0});
            check(uncertain.init() && uncertain.activate_manifest(first), "Uncertain-write setup failed");
            Manifest next = second;
            next.download_plan.push_back({alive.chunk_id, 2, 0, static_cast<uint32_t>(alive.ciphertext.size())});
            if (pending) {
                check(uncertain.commit_downloaded_chunks({alive}), "Pending test download failed");
                fail_after_rename = (dir / "pending_manifests/pending_v0002.bin").string();
                check(!uncertain.register_pending_manifest(next), "Pending sync failure not propagated");
            } else {
                fail_after_rename = (dir / "current_manifest.bin").string();
                check(!uncertain.commit_downloaded_chunks({alive}, &next), "Current sync failure not propagated");
            }
            fail_after_rename.clear();
            check(uncertain.run_gc().volumes_scanned == 0, "GC used uncertain manifest metadata");
            check(uncertain.store().has_chunk(alive.chunk_id), "GC erased ambiguously published data");
        }
        CasVfs reopened({dir.string(), 4096, 0});
        check(reopened.init(), "Reopen after uncertain manifest write failed");
        check(reopened.run_gc().volumes_scanned != 0, "Reopened engine did not resume GC");
        check(reopened.store().has_chunk(alive.chunk_id), "Reopened GC lost persisted manifest data");
    }

    fs::remove_all(root);
    std::cout << "[PASS] POSIX durability ordering, EINTR, directory-sync failures, rollback and pending persistence\n";
}
