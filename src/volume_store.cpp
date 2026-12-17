#include "casvfs/volume_store.hpp"
#include "compact_index.hpp"
#include "fs_utf8.hpp"
#include "casvfs/crypto.hpp"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <sstream>

#if defined(_WIN32)
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <windows.h>
#else
  #include <cerrno>
  #include <fcntl.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace casvfs {

namespace {

constexpr uint32_t kIndexMagic   = 0x58444943u; // "CIDX"
constexpr uint32_t kIndexVersion = 1u;

inline void put_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline uint32_t get_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void put_le64(uint8_t* p, uint64_t v) noexcept {
    put_le32(p, static_cast<uint32_t>(v & 0xFFFFFFFFull));
    put_le32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFull));
}

inline uint64_t get_le64(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(get_le32(p)) |
           (static_cast<uint64_t>(get_le32(p + 4)) << 32);
}

bool fsync_file_path(const std::string& path) {
#if defined(_WIN32)
    const std::wstring wide_path = fsutf8::wide_from_utf8(path);
    if (wide_path.empty()) return false;
    HANDLE h = CreateFileW(wide_path.c_str(), GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BOOL ok = FlushFileBuffers(h);
    CloseHandle(h);
    return ok != FALSE;
#else
    int fd = ::open(path.c_str(), O_RDWR);
    if (fd < 0) return false;
    int rc;
    do { rc = ::fsync(fd); } while (rc < 0 && errno == EINTR);
    ::close(fd);
    return rc == 0;
#endif
}

bool fsync_directory_path(const fs::path& path) {
#if defined(_WIN32)
    (void)path; // File replacements use MOVEFILE_WRITE_THROUGH on Windows.
    return true;
#else
    const fs::path dir = path.empty() ? fs::path(".") : path;
    int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
    if (fd < 0) return false;
    int rc;
    do { rc = ::fsync(fd); } while (rc < 0 && errno == EINTR);
    ::close(fd);
    return rc == 0;
#endif
}

bool atomic_rename_path(const std::string& tmp_path, const std::string& dst_path) {
#if defined(_WIN32)
    // Scanners and other readers may briefly deny delete sharing. Retry only
    // contention-like failures, with a bounded wait; never unlink the destination
    // as a fallback since that would break atomic replacement.
    const std::wstring wide_tmp = fsutf8::wide_from_utf8(tmp_path);
    const std::wstring wide_dst = fsutf8::wide_from_utf8(dst_path);
    if (wide_tmp.empty() || wide_dst.empty()) return false;
    constexpr unsigned kMaxAttempts = 10;
    for (unsigned attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (MoveFileExW(wide_tmp.c_str(), wide_dst.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
        const DWORD error = GetLastError();
        if ((error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION &&
             error != ERROR_LOCK_VIOLATION) || attempt + 1 == kMaxAttempts) {
            SetLastError(error);
            return false;
        }
        Sleep(10);
    }
    return false;
#else
    return ::rename(tmp_path.c_str(), dst_path.c_str()) == 0;
#endif
}

std::string make_staging_path(const std::string& dst_path) {
    // Process id + monotonic counter: unique across threads of this process and
    // across processes/servers sharing one storage directory.
    static std::atomic<uint64_t> sequence{0};
#if defined(_WIN32)
    const unsigned long process_id = static_cast<unsigned long>(::GetCurrentProcessId());
#else
    const unsigned long process_id = static_cast<unsigned long>(::getpid());
#endif
    std::ostringstream oss;
    oss << dst_path << ".tmp." << process_id << '-'
        << sequence.fetch_add(1, std::memory_order_relaxed);
    return oss.str();
}

bool parse_volume_filename(const std::string& name, uint32_t& out_id) {
    // Expected: vol_XXXX.dat (4+ digits)
    if (name.size() < 9) return false;
    if (name.compare(0, 4, "vol_") != 0) return false;
    if (name.compare(name.size() - 4, 4, ".dat") != 0) return false;
    std::string num = name.substr(4, name.size() - 8);
    if (num.empty()) return false;
    for (char c : num) {
        if (c < '0' || c > '9') return false;
    }
    // Parse by hand into uint64_t and range-check: std::stoul returns unsigned long, and on
    // LP64 that silently truncates a 10-digit name to a value that can collide with an
    // existing volume id.
    uint64_t parsed = 0;
    for (char c : num) {
        parsed = parsed * 10 + static_cast<uint64_t>(c - '0');
        if (parsed > std::numeric_limits<uint32_t>::max()) return false;
    }
    out_id = static_cast<uint32_t>(parsed);
    return true;
}

bool parse_index_file_raw(const std::string& path,
                          std::vector<CompactIndexEntry>& out,
                          Hash32* out_image_hash = nullptr) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const std::streamoff sz = ifs.tellg();
    if (sz < 16 || static_cast<uint64_t>(sz) > kMaxIndexFileBytes) return false;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz))) return false;

    const uint32_t magic = get_le32(buf.data());
    const uint32_t ver   = get_le32(buf.data() + 4);
    const uint32_t count = get_le32(buf.data() + 8);
    const uint32_t stored_crc = get_le32(buf.data() + buf.size() - 4);
    const uint32_t calc_crc   = crc32(buf.data(), buf.size() - 4);
    if (magic != kIndexMagic || ver != kIndexVersion || stored_crc != calc_crc) {
        return false;
    }
    // Each entry: 32B ChunkID + 4B VolID + 8B Offset + 4B CompLen = 48 bytes
    if (static_cast<size_t>(count) > (buf.size() - 16) / 48) return false;
    const size_t expected_size = 12 + static_cast<size_t>(count) * 48 + 4;
    if (buf.size() != expected_size) return false;

    if (out_image_hash != nullptr) *out_image_hash = blake3_hash(buf.data(), buf.size());

    out.clear();
    out.resize(count);
    size_t pos = 12;
    for (uint32_t i = 0; i < count; ++i) {
        auto& e = out[i];
        std::memcpy(e.chunk_id.data(), buf.data() + pos, 32);
        e.vol_id   = get_le32(buf.data() + pos + 32);
        e.offset   = get_le64(buf.data() + pos + 36);
        e.comp_len = get_le32(buf.data() + pos + 44);
        pos += 48;
    }
    return true;
}

bool parse_index_into_map(const std::string& path,
                          CompactChunkMap& out,
                          Hash32* out_image_hash = nullptr) {
    std::vector<CompactIndexEntry> raw;
    if (!parse_index_file_raw(path, raw, out_image_hash)) return false;
    out.clear();
    out.reserve(raw.size());
    for (const auto& e : raw) {
        out.insert_or_assign(e.chunk_id, e.to_record());
    }
    return true;
}

bool parse_index_into_seed(const std::string& path,
                           CompactSeedIndex& out,
                           Hash32* out_image_hash = nullptr) {
    std::vector<CompactIndexEntry> raw;
    if (!parse_index_file_raw(path, raw, out_image_hash)) return false;
    out.build(std::move(raw));
    return true;
}

enum class AtomicReplaceStatus { Ok, FailedBeforeRename, FailedAfterRename };

AtomicReplaceStatus atomic_replace_file_status(const std::string& staging_path,
                                               const std::string& dst_path) {
    std::error_code ec;
    if (!fsync_file_path(staging_path)) {
        fs::remove(fsutf8::path_from_utf8(staging_path), ec);
        return AtomicReplaceStatus::FailedBeforeRename;
    }
    if (!atomic_rename_path(staging_path, dst_path)) {
        fs::remove(fsutf8::path_from_utf8(staging_path), ec);
        return AtomicReplaceStatus::FailedBeforeRename;
    }
    // The file fsync above does not make the renamed directory entry durable.
    if (!fsync_directory_path(fsutf8::path_from_utf8(dst_path).parent_path())) {
        return AtomicReplaceStatus::FailedAfterRename;
    }
    return AtomicReplaceStatus::Ok;
}

AtomicReplaceStatus atomic_write_file_status(const std::string& path,
                                             const uint8_t* data, size_t len) {
    if (len > 0 && data == nullptr) {
        return AtomicReplaceStatus::FailedBeforeRename;
    }
    const std::string tmp = make_staging_path(path);
    std::error_code ec;
    // Write and fsync on a single open handle so the staging file is not closed and reopened
    // (which avoids extra open/close syscalls and duplicate AV scans on Windows).
    constexpr size_t kWriteChunkBytes = 16u * 1024u * 1024u;
#if defined(_WIN32)
    const std::wstring wide_tmp = fsutf8::wide_from_utf8(tmp);
    if (wide_tmp.empty()) {
        return AtomicReplaceStatus::FailedBeforeRename;
    }
    HANDLE h = CreateFileW(wide_tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return AtomicReplaceStatus::FailedBeforeRename;
    }
    bool write_ok = true;
    size_t offset = 0;
    while (offset < len) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - offset, kWriteChunkBytes));
        DWORD written = 0;
        if (!WriteFile(h, data + offset, chunk, &written, nullptr) || written == 0) {
            write_ok = false;
            break;
        }
        offset += static_cast<size_t>(written);
    }
    const bool flush_ok = write_ok && (FlushFileBuffers(h) != FALSE);
    const bool close_ok = (CloseHandle(h) != FALSE);
    if (!flush_ok || !close_ok) {
        fs::remove(fsutf8::path_from_utf8(tmp), ec);
        return AtomicReplaceStatus::FailedBeforeRename;
    }
#else
    // O_CLOEXEC: a host that forks/execs while a write is in flight must not inherit this staging
    // descriptor and keep the temp file alive past the rename.
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return AtomicReplaceStatus::FailedBeforeRename;
    }
    bool write_ok = true;
    size_t offset = 0;
    while (offset < len) {
        const size_t chunk = std::min<size_t>(len - offset, kWriteChunkBytes);
        ssize_t n;
        do {
            n = ::write(fd, data + offset, chunk);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            write_ok = false;
            break;
        }
        offset += static_cast<size_t>(n);
    }
    bool sync_ok = false;
    if (write_ok) {
        int rc;
        do { rc = ::fsync(fd); } while (rc < 0 && errno == EINTR);
        sync_ok = (rc == 0);
    }
    const int close_rc = ::close(fd);
    if (!sync_ok || close_rc != 0) {
        fs::remove(fsutf8::path_from_utf8(tmp), ec);
        return AtomicReplaceStatus::FailedBeforeRename;
    }
#endif
    if (!atomic_rename_path(tmp, path)) {
        fs::remove(fsutf8::path_from_utf8(tmp), ec);
        return AtomicReplaceStatus::FailedBeforeRename;
    }
    // The file fsync above does not make the renamed directory entry durable.
    if (!fsync_directory_path(fsutf8::path_from_utf8(path).parent_path())) {
        return AtomicReplaceStatus::FailedAfterRename;
    }
    return AtomicReplaceStatus::Ok;
}

} // namespace

// Closes whatever the handle owns. Runs when the last reader lets go, which may be long after
// the cache dropped it - see the comment on ReadHandle in the header.
VolumeStore::ReadHandle::~ReadHandle() {
#if defined(_WIN32)
    if (handle != nullptr) CloseHandle(static_cast<HANDLE>(handle));
#else
    if (fd >= 0) ::close(fd);
#endif
}

// Opens a volume for reading. FILE_SHARE_DELETE matters: GC may delete a volume while a reader is
// between chunks, and refusing the open would turn that into a read error.
std::shared_ptr<VolumeStore::ReadHandle> VolumeStore::open_read_handle(const std::string& path) {
    std::shared_ptr<ReadHandle> h(new ReadHandle());
#if defined(_WIN32)
    const std::wstring wide = fsutf8::wide_from_utf8(path);
    if (wide.empty()) return nullptr;
    HANDLE file = CreateFileW(wide.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return nullptr;
    h->handle = file;
#else
    h->fd = ::open(path.c_str(), O_RDONLY);
    if (h->fd < 0) return nullptr;
#endif
    return h;
}

bool VolumeStore::pread_volume(uint32_t vol_id, uint64_t offset, uint8_t* dst,
                               size_t len) const {
    if (len == 0) return true;
    const uint32_t generation = volume_generation_.load(std::memory_order_acquire);

    // Lookup (and open, if needed) under the lock; everything after it is lock-free. The
    // shared_ptr copy is what makes the release safe: invalidate_read_handles() may clear the
    // map the instant this block ends, but the descriptor stays open until `slot` goes away.
    std::shared_ptr<ReadHandle> slot;
    {
        std::lock_guard<std::mutex> guard(read_handles_mu_);
        auto it = read_handles_.find(vol_id);
        if (it != read_handles_.end() && it->second->generation == generation) {
            slot = it->second;
        } else {
            // A stale entry is replaced rather than closed here: another reader may still be
            // inside a pread that uses it, and closing under them would be a use-after-free of
            // the descriptor. Refcount decides when it actually closes.
            std::shared_ptr<ReadHandle> fresh = open_read_handle(volume_path(vol_id));
            if (!fresh) {
                read_handles_.erase(vol_id);
                return false;
            }
            fresh->generation = generation;
            read_handles_[vol_id] = fresh;
            slot                  = std::move(fresh);
        }
    }

    return pread_handle(*slot, offset, dst, len, vol_id);
}

void VolumeStore::invalidate_read_handles() const {
    // Bumping the generation is what makes every cached handle stale; clearing the map drops the
    // cache's references. Neither closes a descriptor that a reader still holds: ReadHandle's
    // destructor does that when the last reference goes, which is the whole point of caching
    // shared_ptrs. A handle that stayed open would leak for the store's lifetime, and on POSIX
    // the fd keeps the unlinked file's blocks, so bytes_reclaimed would be a lie.
    //
    // Windows needs one thing this does not give: the file cannot be deleted while a HANDLE is
    // still open, so the reader must let go promptly. Readers hold the handle only for the
    // duration of one pread, and GC excludes them with mu_ (readers take it shared, GC
    // exclusive), so no handle outlives the delete.
    volume_generation_.fetch_add(1, std::memory_order_release);
    // read_handles_mu_ is a leaf lock also taken from the shared read path, so taking it here
    // while mu_ is held exclusively cannot invert an order.
    std::lock_guard<std::mutex> guard(read_handles_mu_);
    read_handles_.clear();
}

void VolumeStore::close_read_handles() {
    std::lock_guard<std::mutex> guard(read_handles_mu_);
    read_handles_.clear();
}


VolumeStore::VolumeStore(const VolumeStoreConfig& cfg)
    : cfg_(cfg),
      seed_index_(std::make_unique<CompactSeedIndex>()),
      index_(std::make_unique<CompactChunkMap>()) {
    if (cfg_.max_volume_size < 4096) {
        cfg_.max_volume_size = kDefaultMaxVolumeSize;
    }
}

VolumeStore::~VolumeStore() {
    if (write_stream_.is_open()) write_stream_.close();
    close_read_handles();
}

std::string VolumeStore::volume_path_in(const std::string& dir, uint32_t vol_id) {
    std::ostringstream oss;
    oss << dir << "/vol_" << std::setw(4) << std::setfill('0') << vol_id << ".dat";
    return oss.str();
}

std::string VolumeStore::index_path_in(const std::string& dir) {
    return dir + "/local_index.bin";
}

std::string VolumeStore::volume_path(uint32_t vol_id) const {
    return volume_path_in(cfg_.root_dir, vol_id);
}

std::string VolumeStore::index_path() const {
    return index_path_in(cfg_.root_dir);
}

uint64_t VolumeStore::get_file_size_bytes(const std::string& path) const {
    std::error_code ec;
    auto sz = fs::file_size(fsutf8::path_from_utf8(path), ec);
    return ec ? 0ull : static_cast<uint64_t>(sz);
}

bool VolumeStore::create_directories_durable(const std::string& path) {
    std::error_code ec;
    // A trailing separator makes parent_path() round-trip to the same directory
    // ("store/" -> "store"), which would queue that level twice in `missing` and
    // fsync it twice. Normalize once so every level appears exactly once.
    fs::path normalized = fsutf8::path_from_utf8(path).lexically_normal();
    while (!normalized.empty() && normalized.filename().empty() &&
           normalized.has_parent_path() && normalized != normalized.parent_path()) {
        normalized = normalized.parent_path();
    }
    // path_from_utf8 returns an empty path for input that is not valid UTF-8, and
    // create_directories({}) reports neither success nor an error - so without this the
    // caller would be told a directory exists that was never created.
    if (normalized.empty()) return false;
#if defined(_WIN32)
    fs::create_directories(fsutf8::path_from_utf8(normalized), ec);
    return !ec;
#else
    fs::path dir = fs::absolute(normalized, ec);
    if (ec) return false;
    std::vector<fs::path> missing;
    for (;;) {
        const auto status = fs::status(dir, ec);
        if (ec && ec != std::errc::no_such_file_or_directory) return false;
        // `status` is a file_status, not a path: it is already the result of the lookup,
        // so it must not be run through the UTF-8 converter (which only accepts strings).
        if (fs::exists(status)) {
            if (!fs::is_directory(status)) return false;
            break;
        }
        missing.push_back(dir);
        const auto parent = dir.parent_path();
        if (parent.empty() || parent == dir) return false;
        dir = parent;
    }
    // Persist each new level before creating its children. Existing ancestors
    // belong to the caller/OS; syncing all the way to / would require read access
    // to execute-only sandbox ancestors (e.g. Android /data/user).
    for (auto it = missing.rbegin(); it != missing.rend(); ++it) {
        const bool created = fs::create_directory(fsutf8::path_from_utf8(*it), ec);
        if (ec) return false;
        if (!fsync_directory_path(*it) || !fsync_directory_path(it->parent_path())) {
            if (created) {
                // Still empty: remove our unconfirmed entry so a retry cannot
                // mistake it for a previously durable directory.
                std::error_code cleanup_ec;
                fs::remove(fsutf8::path_from_utf8(*it), cleanup_ec);
                fsync_directory_path(it->parent_path());
            }
            return false;
        }
    }
    return true;
#endif
}

bool VolumeStore::atomic_write_file(const std::string& path, const uint8_t* data, size_t len) {
    return atomic_write_file_status(path, data, len) == AtomicReplaceStatus::Ok;
}

std::string VolumeStore::staging_path_for(const std::string& dst_path) {
    return make_staging_path(dst_path);
}

bool VolumeStore::atomic_replace_file(const std::string& staging_path,
                                      const std::string& dst_path) {
    return atomic_replace_file_status(staging_path, dst_path) == AtomicReplaceStatus::Ok;
}

bool VolumeStore::fsync_directory(const std::string& dir_path) {
    return fsync_directory_path(fsutf8::path_from_utf8(dir_path));
}

std::vector<uint32_t> VolumeStore::list_volume_ids_locked() const {
    std::vector<uint32_t> ids;
    std::error_code ec;
    if (!fs::exists(fsutf8::path_from_utf8(cfg_.root_dir), ec)) return ids;
    for (const auto& entry : fs::directory_iterator(fsutf8::path_from_utf8(cfg_.root_dir), ec)) {
        if (!entry.is_regular_file(ec)) continue;
        uint32_t vid = 0;
        if (parse_volume_filename(fsutf8::utf8_from_path(entry.path().filename()), vid)) {
            ids.push_back(vid);
        }
    }
    std::sort(ids.begin(), ids.end());
    return ids;
}

bool VolumeStore::init() {
    // The seed layer is loaded and validated before anything touches root_dir: a broken seed
    // means the install is not usable, and creating a writable store first would leave the
    // caller half-initialised with no clean way to say so.
    {
        std::string seed_err;
        if (!load_seed_layer(seed_err)) {
            last_init_error_ = seed_err;
            return false;
        }
    }

    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!create_directories_durable(cfg_.root_dir)) return false;

    if (!load_index_file() || !index_matches_volumes_locked()) {
        // An intact old index can coexist with uncommitted/partial frames after
        // a crash. Recover those tails before allowing another append.
        lock.unlock();
        if (!rebuild_index_from_volumes()) return false;
        lock.lock();
    } else {
        index_loaded_ = true;
        if (seed_loaded_ && !seed_index_loaded_) {
            if (!parse_index_into_seed(index_path_in(cfg_.seed_dir), *seed_index_)) {
                return false;
            }
            seed_index_loaded_ = true;
        }
        update_cached_chunk_count_locked();
    }

    auto vols = list_volume_ids_locked();
    if (!vols.empty()) {
        active_vol_id_   = vols.back();
        active_vol_size_ = get_file_size_bytes(volume_path(active_vol_id_));
    } else {
        active_vol_id_   = 0;
        active_vol_size_ = 0;
    }
    return true;
}

bool VolumeStore::ensure_index_loaded_locked() const {
    bool ok = true;
    if (!index_loaded_) {
        if (parse_index_into_map(index_path(), *index_)) {
            index_loaded_ = true;
        } else {
            std::error_code ec;
            if (!fs::exists(fsutf8::path_from_utf8(index_path()), ec) && !ec) {
                index_->clear();
                index_loaded_ = true;
            } else {
                ok = false;
            }
        }
    }
    if (seed_loaded_ && !seed_index_loaded_) {
        if (parse_index_into_seed(index_path_in(cfg_.seed_dir), *seed_index_)) {
            seed_index_loaded_ = true;
        } else {
            ok = false;
        }
    }
    if (ok) update_cached_chunk_count_locked();
    return ok;
}

void VolumeStore::update_cached_chunk_count_locked() const {
    if (!seed_loaded_ || !seed_index_loaded_ || seed_index_->empty()) {
        cached_chunk_count_ = index_->size();
        return;
    }
    size_t unique = seed_index_->size();
    for (const auto& e : index_->entries()) {
        if (seed_index_->find(e.chunk_id) == nullptr) ++unique;
    }
    cached_chunk_count_ = unique;
}

void VolumeStore::unload_index() {
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (index_loaded_ && (!seed_loaded_ || seed_index_loaded_)) {
        update_cached_chunk_count_locked();
    }
    index_->release_memory();
    index_loaded_ = false;
    if (seed_loaded_) {
        seed_index_->release_memory();
        seed_index_loaded_ = false;
    }
}

bool VolumeStore::ensure_index_loaded() const {
    {
        std::shared_lock<std::shared_mutex> lock(mu_);
        if (index_loaded_ && (!seed_loaded_ || seed_index_loaded_)) return true;
    }
    std::unique_lock<std::shared_mutex> lock(mu_);
    return ensure_index_loaded_locked();
}

bool VolumeStore::is_index_loaded() const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    return index_loaded_ && (!seed_loaded_ || seed_index_loaded_);
}

bool VolumeStore::load_index_file() {
    if (!parse_index_into_map(index_path(), *index_)) return false;
    index_loaded_ = true;
    return true;
}

bool VolumeStore::index_matches_volumes_locked() const {
    // A cleanly committed append-only volume ends at an indexed frame boundary.
    // Checking lengths keeps the normal startup path free of full payload scans.
    std::unordered_map<uint32_t, uint64_t> indexed_ends;
    for (const auto& e : index_->entries()) {
        const uint64_t frame_bytes = kVolumeFrameHeaderSize + static_cast<uint64_t>(e.comp_len);
        if (e.offset > std::numeric_limits<uint64_t>::max() - frame_bytes) return false;
        auto& end = indexed_ends[e.vol_id];
        end = std::max(end, e.offset + frame_bytes);
    }
    for (uint32_t vid : list_volume_ids_locked()) {
        std::error_code ec;
        const auto size = fs::file_size(fsutf8::path_from_utf8(volume_path(vid)), ec);
        if (ec) return false;
        auto it = indexed_ends.find(vid);
        const uint64_t indexed_end = it == indexed_ends.end() ? 0 : it->second;
        if (size != indexed_end) return false;
        if (it != indexed_ends.end()) indexed_ends.erase(it);
    }
    return indexed_ends.empty(); // No index references to missing volumes.
}

VolumeStore::PersistResult VolumeStore::save_index_file_detailed_locked() {
    const auto& entries = index_->entries();
    const size_t total = 12 + entries.size() * 48 + 4;
    std::vector<uint8_t> buf(total);
    put_le32(buf.data() + 0, kIndexMagic);
    put_le32(buf.data() + 4, kIndexVersion);
    put_le32(buf.data() + 8, static_cast<uint32_t>(entries.size()));
    size_t pos = 12;
    for (const auto& e : entries) {
        std::memcpy(buf.data() + pos, e.chunk_id.data(), 32);
        put_le32(buf.data() + pos + 32, e.vol_id);
        put_le64(buf.data() + pos + 36, e.offset);
        put_le32(buf.data() + pos + 44, e.comp_len);
        pos += 48;
    }
    const uint32_t c = crc32(buf.data(), total - 4);
    put_le32(buf.data() + total - 4, c);
    switch (atomic_write_file_status(index_path(), buf.data(), buf.size())) {
        case AtomicReplaceStatus::Ok:                 return PersistResult::Ok;
        case AtomicReplaceStatus::FailedBeforeRename: return PersistResult::FailedBeforeRename;
        case AtomicReplaceStatus::FailedAfterRename:  return PersistResult::FailedAfterRename;
    }
    return PersistResult::FailedBeforeRename;
}

bool VolumeStore::save_index_file_locked() {
    return save_index_file_detailed_locked() == PersistResult::Ok;
}

bool VolumeStore::has_chunk(const Hash32& chunk_id) const {
    {
        std::shared_lock<std::shared_mutex> lock(mu_);
        if (index_loaded_ && (!seed_loaded_ || seed_index_loaded_)) {
            if (seed_loaded_ && seed_index_->find(chunk_id) != nullptr) return true;
            return index_->find(chunk_id) != nullptr;
        }
    }
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ensure_index_loaded_locked()) return false;
    if (seed_loaded_ && seed_index_->find(chunk_id) != nullptr) return true;
    return index_->find(chunk_id) != nullptr;
}

bool VolumeStore::lookup(const Hash32& chunk_id, IndexRecord& out) const {
    {
        std::shared_lock<std::shared_mutex> lock(mu_);
        if (index_loaded_) {
            const auto* e = index_->find(chunk_id);
            if (e == nullptr) return false;
            out = e->to_record();
            return true;
        }
    }
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ensure_index_loaded_locked()) return false;
    const auto* e = index_->find(chunk_id);
    if (e == nullptr) return false;
    out = e->to_record();
    return true;
}

bool VolumeStore::lookup_any(const Hash32& chunk_id, bool& out_is_seed, IndexRecord& out) const {
    auto do_lookup = [&]() -> bool {
        // Seed first: seed chunks are immutable, never relocated by GC, and read lock-free.
        if (seed_loaded_) {
            if (const auto* se = seed_index_->find(chunk_id)) {
                out_is_seed = true;
                out = se->to_record();
                return true;
            }
        }
        if (const auto* we = index_->find(chunk_id)) {
            out_is_seed = false;
            out = we->to_record();
            return true;
        }
        return false;
    };
    {
        std::shared_lock<std::shared_mutex> lock(mu_);
        if (index_loaded_ && (!seed_loaded_ || seed_index_loaded_)) {
            return do_lookup();
        }
    }
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ensure_index_loaded_locked()) return false;
    return do_lookup();
}

size_t VolumeStore::chunk_count() const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    return cached_chunk_count_;
}

bool VolumeStore::read_chunk_by_record(const IndexRecord& rec, std::vector<uint8_t>& out_cipher) const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    return read_chunk_by_record_locked(rec, out_cipher);
}

bool VolumeStore::read_chunk_by_loc(bool is_seed, uint32_t vol_id, uint64_t offset, uint32_t comp_len,
                                    std::vector<uint8_t>& out_cipher) const {
    IndexRecord rec{};
    rec.vol_id   = vol_id;
    rec.offset   = offset;
    rec.comp_len = comp_len;
    if (is_seed) {
        return read_seed_chunk(rec, out_cipher);
    }
    std::shared_lock<std::shared_mutex> lock(mu_);
    return read_chunk_by_record_locked(rec, out_cipher);
}

// The I/O half of a volume read, factored out so the seed layer can use it with no cache
// invalidation at all. `vol_id` is only used to drop a failing writable handle from the cache;
// pass UINT32_MAX for a read-only layer, where nothing ever needs dropping.
bool VolumeStore::pread_handle(const ReadHandle& handle, uint64_t offset, uint8_t* dst, size_t len,
                               uint32_t vol_id) const {
    if (len == 0) return true;
#if defined(_WIN32)
    HANDLE h = static_cast<HANDLE>(handle.handle);
    size_t done = 0;
    bool   failed = false;
    while (done < len) {
        OVERLAPPED ov{};
        const uint64_t cur = offset + done;
        ov.Offset     = static_cast<DWORD>(cur & 0xFFFFFFFFull);
        ov.OffsetHigh = static_cast<DWORD>((cur >> 32) & 0xFFFFFFFFull);
        DWORD to_read = static_cast<DWORD>(std::min<size_t>(len - done, 0x40000000u));
        DWORD got = 0;
        // A read with an explicit OVERLAPPED offset addresses that offset, so two readers never
        // resolve to the wrong position. This is a *synchronous* HANDLE (no
        // FILE_FLAG_OVERLAPPED), and the NT kernel serialises concurrent ReadFile calls on one
        // file object internally, so the requests are safe rather than parallel.
        //
        // Do not "fix" that by adding FILE_FLAG_OVERLAPPED: an asynchronous handle requires its
        // own hEvent per operation, and reusing one without it makes a reader wake for
        // somebody else's completion. The concurrency that matters is already here - different
        // volumes use different handles, and the lock covers only the lookup.
        if (!ReadFile(h, dst + done, to_read, &got, &ov) || got == 0) {
            failed = true;
            break;
        }
        done += got;
    }
    if (failed) {
        // Drop it from the cache so the next attempt reopens; this reader's reference keeps the
        // handle alive only until it returns, and a stale one would keep failing anyway.
        if (vol_id != std::numeric_limits<uint32_t>::max()) {
            std::lock_guard<std::mutex> guard(read_handles_mu_);
            auto it = read_handles_.find(vol_id);
            if (it != read_handles_.end() && it->second.get() == &handle) read_handles_.erase(it);
        }
        return false;
    }
    return true;
#else
    const int fd = handle.fd;
    size_t done = 0;
    bool   failed = false;
    while (done < len) {
        const uint64_t position = offset + done;
#if defined(__ANDROID__) || (defined(_FILE_OFFSET_BITS) && _FILE_OFFSET_BITS == 64)
        ssize_t n = ::pread64(fd, dst + done, len - done, static_cast<off64_t>(position));
#else
        ssize_t n = ::pread(fd, dst + done, len - done, static_cast<off_t>(position));
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            failed = true;
            break;
        }
        if (n == 0) {
            failed = true;
            break;
        }
        done += static_cast<size_t>(n);
    }
    if (failed) {
        if (vol_id != std::numeric_limits<uint32_t>::max()) {
            std::lock_guard<std::mutex> guard(read_handles_mu_);
            auto it = read_handles_.find(vol_id);
            if (it != read_handles_.end() && it->second.get() == &handle) read_handles_.erase(it);
        }
        return false;
    }
    return true;
#endif
}


// ---------------------------------------------------------------------------------------------
// Read-only seed layer

bool VolumeStore::load_seed_layer(std::string& err) {
    if (cfg_.seed_dir.empty()) return true;

    // Loaded at most once. The map is immutable afterwards, which is what lets the seven read
    // paths touch it without a lock; a second init() - which a host may call, and which
    // test_reinit_and_gc_do_not_deadlock does - must not write it under readers.
    //
    // A seed directory is a shipped artifact, not something that changes while the process runs:
    // if the installer replaced it, that is a new process.
    if (seed_loaded_) return true;

    std::error_code ec;
    if (!fs::is_directory(fsutf8::path_from_utf8(cfg_.seed_dir), ec)) {
        err = "seed_dir is not a directory: " + cfg_.seed_dir;
        return false;
    }

    const std::string idx = index_path_in(cfg_.seed_dir);
    CompactSeedIndex parsed;
    Hash32 fp{};
    if (!parse_index_into_seed(idx, parsed, &fp)) {
        err = "seed_dir has no readable local_index.bin: " + idx;
        return false;
    }

    // Every volume the index names has to be there and long enough. Checking now rather than on
    // first read is the whole point of a seed layer: a store that is going to fail should fail at
    // startup, while the host can still show "reinstall", not in the middle of a play session.
    std::unordered_map<uint32_t, uint64_t> needs;
    for (const auto& e : parsed.entries()) {
        const uint64_t frame_bytes = kVolumeFrameHeaderSize + static_cast<uint64_t>(e.comp_len);
        // A crafted index could name an offset whose frame end wraps; saturating would then pass
        // the truncation check below against a small file. Reject instead: this store is ours, and
        // an offset that cannot be added to is corrupt, not merely unusual.
        if (e.offset > std::numeric_limits<uint64_t>::max() - frame_bytes) {
            err = "seed_dir index has an out-of-range offset for a chunk in volume " +
                  std::to_string(e.vol_id);
            return false;
        }
        auto& want = needs[e.vol_id];
        want = std::max(want, e.offset + frame_bytes);
    }
    for (const auto& kv : needs) {
        const std::string path = volume_path_in(cfg_.seed_dir, kv.first);
        const uint64_t have = get_file_size_bytes(path);
        if (have == 0) {
            err = "seed_dir is missing " + path;
            return false;
        }
        if (have < kv.second) {
            err = "seed_dir volume is truncated: " + path;
            return false;
        }
    }
    {
        std::unique_lock<std::shared_mutex> lock(mu_);
        *seed_index_ = std::move(parsed);
        seed_fingerprint_ = fp;
        seed_loaded_ = true;
        seed_index_loaded_ = true;
    }
    return true;
}

bool VolumeStore::read_seed_chunk(const IndexRecord& rec, std::vector<uint8_t>& out_cipher) const {
    // No generation counter here: nothing ever deletes or compacts a seed volume, so a cached
    // handle stays valid for the life of the store. That is also why this cannot reuse
    // pread_volume(), which is built around invalidation.
    std::shared_ptr<ReadHandle> slot;
    {
        std::lock_guard<std::mutex> guard(seed_read_handles_mu_);
        auto it = seed_read_handles_.find(rec.vol_id);
        if (it != seed_read_handles_.end()) {
            slot = it->second;
        } else {
            std::shared_ptr<ReadHandle> fresh =
                open_read_handle(volume_path_in(cfg_.seed_dir, rec.vol_id));
            if (!fresh) return false;
            seed_read_handles_[rec.vol_id] = fresh;
            slot = std::move(fresh);
        }
    }

    out_cipher.resize(rec.comp_len);
    if (rec.comp_len == 0) return true;
    const uint64_t payload_offset = rec.offset + kVolumeFrameHeaderSize;
    return pread_handle(*slot, payload_offset, out_cipher.data(), rec.comp_len,
                        std::numeric_limits<uint32_t>::max());
}

bool VolumeStore::read_chunk_by_record_locked(const IndexRecord& rec, std::vector<uint8_t>& out_cipher) const {
    out_cipher.resize(rec.comp_len);
    const uint64_t payload_offset = rec.offset + kVolumeFrameHeaderSize;
    return pread_volume(rec.vol_id, payload_offset, out_cipher.data(), rec.comp_len);
}

bool VolumeStore::read_chunk_ciphertext(const Hash32& chunk_id, std::vector<uint8_t>& out_cipher) const {
    // Keep the volume protected from compaction/deletion until pread finishes,
    // not merely until the index record has been copied.
    bool seed_hit = false;
    IndexRecord seed_rec{};
    bool need_reload = false;
    {
        std::shared_lock<std::shared_mutex> lock(mu_);
        if (index_loaded_ && (!seed_loaded_ || seed_index_loaded_)) {
            if (const auto* we = index_->find(chunk_id)) {
                return read_chunk_by_record_locked(we->to_record(), out_cipher);
            }
            if (seed_loaded_) {
                if (const auto* se = seed_index_->find(chunk_id)) {
                    seed_hit = true;
                    seed_rec = se->to_record();
                }
            }
        } else {
            need_reload = true;
        }
    }
    if (need_reload) {
        std::unique_lock<std::shared_mutex> lock(mu_);
        if (!ensure_index_loaded_locked()) return false;
        if (const auto* we = index_->find(chunk_id)) {
            return read_chunk_by_record_locked(we->to_record(), out_cipher);
        }
        if (seed_loaded_) {
            if (const auto* se = seed_index_->find(chunk_id)) {
                seed_hit = true;
                seed_rec = se->to_record();
            }
        }
    }
    if (!seed_hit) return false;
    return read_seed_chunk(seed_rec, out_cipher);
}

bool VolumeStore::ensure_active_volume_locked(uint64_t incoming_frame_bytes) {
    if (active_vol_id_ == 0) {
        active_vol_id_   = 1;
        active_vol_size_ = get_file_size_bytes(volume_path(active_vol_id_));
    }
    if (active_vol_size_ > 0 && active_vol_size_ + incoming_frame_bytes > cfg_.max_volume_size) {
        // Rotate to a new volume file; never wrap around and reuse an existing ID.
        if (active_vol_id_ == std::numeric_limits<uint32_t>::max()) return false;
        // Close before fsync: fsync_volume_locked() opens its own write handle, which fails
        // on Windows while ours is still open (no FILE_SHARE_WRITE).
        close_write_stream_locked();
        if (!fsync_volume_locked(active_vol_id_)) return false;
        ++active_vol_id_;
        active_vol_size_ = 0;
    }
    return true;
}

bool VolumeStore::write_stream_locked(uint32_t vol_id, std::ofstream*& out) {
    if (write_stream_vol_ == vol_id && write_stream_.is_open()) {
        out = &write_stream_;
        return true;
    }
    close_write_stream_locked();
    write_stream_.open(fsutf8::path_from_utf8(volume_path(vol_id)),
                       std::ios::binary | std::ios::app);
    if (!write_stream_) {
        write_stream_vol_ = UINT32_MAX;
        return false;
    }
    write_stream_vol_ = vol_id;
    out = &write_stream_;
    return true;
}

void VolumeStore::close_write_stream_locked() {
    if (write_stream_.is_open()) write_stream_.close();
    write_stream_vol_ = UINT32_MAX;
}

bool VolumeStore::append_frame_locked(const Hash32& chunk_id, const uint8_t* cipher,
                                      uint32_t comp_len, IndexRecord& out_rec) {
    const uint64_t frame_bytes = kVolumeFrameHeaderSize + comp_len;
    if (!ensure_active_volume_locked(frame_bytes)) return false;

    uint8_t hdr[kVolumeFrameHeaderSize];
    put_le32(hdr + 0, kVolumeMagic);
    std::memcpy(hdr + 4, chunk_id.data(), 32);
    put_le32(hdr + 36, comp_len);
    const uint32_t payload_crc = crc32(cipher, comp_len);
    put_le32(hdr + 40, payload_crc);

    const std::string vpath = volume_path(active_vol_id_);
    const uint64_t offset = active_vol_size_;
    {
        std::ofstream* ofs = nullptr;
        if (!write_stream_locked(active_vol_id_, ofs)) return false;
        ofs->write(reinterpret_cast<const char*>(hdr), kVolumeFrameHeaderSize);
        if (comp_len > 0) {
            ofs->write(reinterpret_cast<const char*>(cipher),
                       static_cast<std::streamsize>(comp_len));
        }
        ofs->flush();
        if (!*ofs) {
            // Unusable from here on; close it before truncating, because Windows refuses to
            // resize a file that still has an open handle.
            close_write_stream_locked();
            std::error_code ec;
            fs::resize_file(fsutf8::path_from_utf8(vpath), offset, ec);
            return false;
        }
    }

    active_vol_size_ += frame_bytes;
    out_rec.vol_id   = active_vol_id_;
    out_rec.offset   = offset;
    out_rec.comp_len = comp_len;
    return true;
}

bool VolumeStore::fsync_volume_locked(uint32_t vol_id) {
    if (vol_id == 0) return true;
    const std::string vpath = volume_path(vol_id);
    std::error_code ec;
    const bool exists = fs::exists(fsutf8::path_from_utf8(vpath), ec);
    if (ec) return false;
    if (!exists) return true;
    // Persist a newly created volume's directory entry BEFORE publishing an
    // index that references it (also applies to rollover and GC destinations).
    return fsync_file_path(vpath) && fsync_directory_path(fsutf8::path_from_utf8(vpath).parent_path());
}

bool VolumeStore::append_and_commit_chunks(const std::vector<PendingChunk>& chunks,
                                           bool verify_hash, CommitError* out_error) {
    const auto fail = [out_error](CommitFailure reason, int sys_errno = 0) {
        if (out_error != nullptr) {
            out_error->reason    = reason;
            out_error->sys_errno = sys_errno;
        }
        return false;
    };
    if (out_error != nullptr) *out_error = CommitError{};
    if (chunks.empty()) return true;

    // Verify hashes outside the exclusive lock to keep runtime reads unblocked
    if (verify_hash) {
        for (const auto& c : chunks) {
            const Hash32 actual = blake3_hash(c.ciphertext.data(), c.ciphertext.size());
            if (actual != c.chunk_id) {
                return fail(CommitFailure::HashMismatch);
            }
        }
    }

    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ensure_index_loaded_locked()) return fail(CommitFailure::IndexPersist);
    std::unordered_set<uint32_t> touched_vols;
    std::unordered_set<Hash32, Hash32Hash> batch_seen;
    std::vector<std::pair<Hash32, IndexRecord>> new_entries;
    new_entries.reserve(chunks.size());
    // Where each volume stood before this batch. A batch can span several volumes (the active
    // one fills up mid-batch), so a failure on the third leaves frames in the first two that no
    // index entry points at - an unindexed tail the next start would either silently drop or
    // rebuild from. Rolled back below instead of left for the disk to fill up with.
    std::map<uint32_t, uint64_t> volume_start_size;
    const uint32_t prev_active_vol_id   = active_vol_id_;
    const uint64_t prev_active_vol_size = active_vol_size_;

    // Safe to call ONLY before local_index.bin has been renamed to reference these frames.
    auto roll_back_appends = [&]() {
        close_write_stream_locked();
        for (const auto& kv : volume_start_size) {
            std::error_code ec;
            if (kv.second == 0) {
                fs::remove(fsutf8::path_from_utf8(volume_path(kv.first)), ec);
            } else {
                fs::resize_file(fsutf8::path_from_utf8(volume_path(kv.first)), kv.second, ec);
            }
        }
        active_vol_id_   = prev_active_vol_id;
        active_vol_size_ = prev_active_vol_size;
    };

    // Phase 1: Append verified ciphertext chunks to active volume(s).
    //
    // One append handle is reused for the whole batch and closed before returning: reopening
    // the volume per frame costs a handle plus a path conversion each time, but keeping the
    // handle alive across calls would pin the file - and Windows then refuses to delete or
    // truncate it, which is exactly what GC and a host's own cleanup need to do.
    for (const auto& c : chunks) {
        // A chunk the seed already serves is never written again: copying it into root_dir would
        // spend the space twice and leave a duplicate that GC then has to reclaim.
        if (index_->find(c.chunk_id) != nullptr ||
            (seed_loaded_ && seed_index_->find(c.chunk_id) != nullptr) ||
            !batch_seen.insert(c.chunk_id).second) {
            continue;
        }
        IndexRecord rec{};
        // errno is only meaningful for the POSIX write path; on Windows the failing
        // operation is a buffered stream flush whose errno the C++ runtime does not
        // reliably set, so it stays 0 there rather than reporting a stale value.
        errno = 0;
        if (!append_frame_locked(c.chunk_id, c.ciphertext.data(),
                                 static_cast<uint32_t>(c.ciphertext.size()), rec)) {
            // Read errno before rollback: closing/truncating files can overwrite it.
            const int saved_errno = errno;
            roll_back_appends();
            return fail(CommitFailure::VolumeWrite, saved_errno);
        }
        touched_vols.insert(rec.vol_id);
        volume_start_size.emplace(rec.vol_id, rec.offset);
        new_entries.emplace_back(c.chunk_id, rec);
    }
    // fsync_volume_locked() opens its own write handle, which cannot succeed while ours is
    // still open, so the batch handle is closed first.
    close_write_stream_locked();

    for (uint32_t vid : touched_vols) {
        errno = 0;
        if (!fsync_volume_locked(vid)) {
            const int saved_errno = errno;
            roll_back_appends();
            return fail(CommitFailure::VolumeWrite, saved_errno);
        }
    }

    // Phase 2: Batch-update local index & persist atomically.
    //
    // The in-memory update is rolled back if the durable write fails: the caller is told the
    // commit failed, so has_chunk() must not start reporting the chunk as present - the next
    // index load would not have it, and a restart would look like data loss.
    std::vector<std::pair<Hash32, IndexRecord>> previous;
    previous.reserve(new_entries.size());
    for (const auto& kv : new_entries) {
        if (const auto* existing = index_->find(kv.first)) {
            previous.emplace_back(kv.first, existing->to_record());
        }
        index_->insert_or_assign(kv.first, kv.second);
    }
    // Same ordering as append_frame_locked() above: clear before, capture immediately after,
    // and only then do anything that touches files. Reporting errno *after* the rollback would
    // report 0 every time, because the `errno = 0` meant to clear a stale value would instead
    // wipe the one the failure just set.
    errno = 0;
    const PersistResult persist = save_index_file_detailed_locked();
    if (persist != PersistResult::Ok) {
        const int saved_errno = errno;
        for (const auto& kv : new_entries) index_->erase(kv.first);
        for (const auto& kv : previous) index_->insert_or_assign(kv.first, kv.second);
        // Only truncate volume tails if the index rename itself never happened. If the rename
        // already succeeded and only directory fsync failed, the on-disk local_index.bin already
        // references those frames - truncating them would corrupt the store.
        if (persist == PersistResult::FailedBeforeRename) {
            roll_back_appends();
        }
        return fail(CommitFailure::IndexPersist, saved_errno);
    }
    update_cached_chunk_count_locked();
    if (!new_entries.empty()) {
        commit_epoch_.fetch_add(1, std::memory_order_release);
    }
    return true;
}

bool VolumeStore::rebuild_index_from_volumes() {
    std::unique_lock<std::shared_mutex> lock(mu_);
    // This path truncates a partial tail, which needs the handles gone.
    invalidate_read_handles();
    close_write_stream_locked();
    // Build into a fresh map and swap at the end: clearing in place would leave the store
    // with a partial index if a volume fails to read halfway through, which reads back as
    // "everything on disk after this point was lost".
    CompactChunkMap rebuilt;
    const auto vols = list_volume_ids_locked();
    for (uint32_t vid : vols) {
        const std::string vpath = volume_path(vid);
        std::error_code size_ec;
        const uint64_t fsize = fs::file_size(fsutf8::path_from_utf8(vpath), size_ec);
        if (size_ec) return false;
        uint64_t offset = 0;
        {
            std::ifstream ifs(fsutf8::path_from_utf8(vpath), std::ios::binary);
            if (!ifs) return false;

            while (true) {
                uint8_t hdr[kVolumeFrameHeaderSize];
                ifs.read(reinterpret_cast<char*>(hdr), kVolumeFrameHeaderSize);
                if (ifs.bad()) return false; // I/O errors are not truncated tails.
                if (ifs.gcount() != static_cast<std::streamsize>(kVolumeFrameHeaderSize)) {
                    break; // Clean EOF or truncated tail frame after crash
                }
                const uint32_t magic = get_le32(hdr + 0);
                if (magic != kVolumeMagic) {
                    break;
                }
                Hash32 cid{};
                std::memcpy(cid.data(), hdr + 4, 32);
                const uint32_t comp_len   = get_le32(hdr + 36);
                const uint32_t stored_crc = get_le32(hdr + 40);

                if (comp_len > fsize - offset - kVolumeFrameHeaderSize) {
                    break; // Truncated payload
                }

                std::vector<uint8_t> payload(comp_len);
                if (comp_len > 0) {
                    ifs.read(reinterpret_cast<char*>(payload.data()), static_cast<std::streamsize>(comp_len));
                    if (ifs.bad()) return false;
                    if (ifs.gcount() != static_cast<std::streamsize>(comp_len)) {
                        break; // Truncated payload
                    }
                }
                if (crc32(payload.data(), payload.size()) != stored_crc) {
                    break; // Corrupt tail
                }
                // The CRC covers the payload, not the header that names it: a header whose
                // chunk_id was corrupted carries a valid CRC for bytes it does not own. Without
                // this check the index would be rebuilt pointing the wrong id at those bytes,
                // and the corruption would only surface as a failed read much later. A frame
                // that fails here is treated like a corrupt tail.
                if (blake3_hash(payload.data(), payload.size()) != cid) {
                    break;
                }
                IndexRecord rec{vid, offset, comp_len};
                rebuilt.insert_or_assign(cid, rec);
                offset += kVolumeFrameHeaderSize + comp_len;
            }
        }
        // Truncate corrupt/partial tail so subsequent appends remain scannable after future crashes
        if (offset < fsize) {
            std::error_code ec;
            fs::resize_file(fsutf8::path_from_utf8(vpath), offset, ec);
            // Do not report recovery success and append behind an unrepaired tail.
            if (ec || !fsync_file_path(vpath)) return false;
        }
    }
    // Only now is the scan known to be complete; publish it.
    *index_ = std::move(rebuilt);
    index_loaded_ = true;
    if (seed_loaded_ && !seed_index_loaded_) {
        if (!parse_index_into_seed(index_path_in(cfg_.seed_dir), *seed_index_)) {
            return false;
        }
        seed_index_loaded_ = true;
    }
    update_cached_chunk_count_locked();
    if (!vols.empty()) {
        active_vol_id_   = vols.back();
        active_vol_size_ = get_file_size_bytes(volume_path(active_vol_id_));
    } else {
        active_vol_id_   = 0;
        active_vol_size_ = 0;
    }
    if (!save_index_file_locked()) return false;
    commit_epoch_.fetch_add(1, std::memory_order_release);
    return true;
}

bool VolumeStore::scrub_volumes(ScrubStats& out_stats,
                                const std::function<bool(const ScrubProgress&)>& progress_cb,
                                bool* out_cancelled) {
    out_stats = ScrubStats{};
    if (out_cancelled != nullptr) *out_cancelled = false;

    std::unique_lock<std::shared_mutex> lock(mu_);

    const auto vols = list_volume_ids_locked();
    struct VolInfo {
        uint32_t    vid = 0;
        std::string path;
        uint64_t    fsize = 0;
    };
    std::vector<VolInfo> vol_infos;
    vol_infos.reserve(vols.size());
    uint64_t bytes_total = 0;
    for (uint32_t vid : vols) {
        const std::string vpath = volume_path(vid);
        std::error_code size_ec;
        const uint64_t fsize = fs::file_size(fsutf8::path_from_utf8(vpath), size_ec);
        if (size_ec) return false;
        vol_infos.push_back(VolInfo{vid, vpath, fsize});
        bytes_total += fsize;
    }

    constexpr uint64_t kProgressIntervalBytes = 4ULL * 1024ULL * 1024ULL;
    constexpr size_t   kResyncBufSize         = 64u * 1024u;
    constexpr uint8_t  kMagicB0 = static_cast<uint8_t>(kVolumeMagic & 0xFFu);
    constexpr uint8_t  kMagicB1 = static_cast<uint8_t>((kVolumeMagic >> 8) & 0xFFu);
    constexpr uint8_t  kMagicB2 = static_cast<uint8_t>((kVolumeMagic >> 16) & 0xFFu);
    constexpr uint8_t  kMagicB3 = static_cast<uint8_t>((kVolumeMagic >> 24) & 0xFFu);

    ScrubStats stats{};
    CompactChunkMap rebuilt;
    std::vector<std::pair<uint32_t, uint64_t>> pending_truncations;
    std::vector<uint8_t> payload_buf;
    std::vector<uint8_t> scan_buf(kResyncBufSize);

    uint64_t last_reported_bytes = 0;
    uint32_t volumes_done = 0;

    auto report_progress = [&](bool force) -> bool {
        if (!progress_cb) return true;
        if (!force && stats.bytes_scanned - last_reported_bytes < kProgressIntervalBytes) {
            return true;
        }
        last_reported_bytes = stats.bytes_scanned;
        ScrubProgress p{};
        p.volumes_done   = volumes_done;
        p.volumes_total  = static_cast<uint32_t>(vol_infos.size());
        p.bytes_scanned  = stats.bytes_scanned;
        p.bytes_total    = bytes_total;
        p.chunks_corrupt = stats.chunks_corrupt;
        if (!progress_cb(p)) {
            if (out_cancelled != nullptr) *out_cancelled = true;
            out_stats = stats;
            return false;
        }
        return true;
    };

    struct BufferedReader {
        const VolumeStore*   store   = nullptr;
        const ReadHandle*    rh      = nullptr;
        uint64_t             fsize   = 0;
        uint64_t             buf_off = 0;
        size_t               buf_len = 0;
        std::vector<uint8_t> buf;

        BufferedReader(const VolumeStore* s, const ReadHandle* h, uint64_t sz)
            : store(s), rh(h), fsize(sz), buf(kResyncBufSize) {}

        bool read_exact(uint64_t pos, uint8_t* dst, size_t len) {
            if (len == 0) return true;
            if (pos > fsize || len > fsize - pos) return false;
            if (buf_len > 0 && pos >= buf_off && (pos - buf_off) <= buf_len &&
                len <= buf_len - static_cast<size_t>(pos - buf_off)) {
                std::memcpy(dst, buf.data() + static_cast<size_t>(pos - buf_off), len);
                return true;
            }
            if (len >= buf.size()) {
                return store->pread_handle(*rh, pos, dst, len,
                                           std::numeric_limits<uint32_t>::max());
            }
            const size_t to_fill =
                static_cast<size_t>(std::min<uint64_t>(buf.size(), fsize - pos));
            if (!store->pread_handle(*rh, pos, buf.data(), to_fill,
                                     std::numeric_limits<uint32_t>::max())) {
                buf_len = 0;
                return false;
            }
            buf_off = pos;
            buf_len = to_fill;
            std::memcpy(dst, buf.data(), len);
            return true;
        }
    };

    for (const auto& vi : vol_infos) {
        const uint32_t vid   = vi.vid;
        const uint64_t fsize = vi.fsize;

        if (fsize > 0) {
            std::shared_ptr<ReadHandle> rh = open_read_handle(vi.path);
            if (!rh) return false;
            BufferedReader reader(this, rh.get(), fsize);

            uint64_t offset         = 0;
            uint64_t last_clean_end = 0;

            while (offset < fsize) {
                bool counted_checked = false;

                if (fsize - offset >= kVolumeFrameHeaderSize) {
                    uint8_t hdr[kVolumeFrameHeaderSize];
                    if (!reader.read_exact(offset, hdr, kVolumeFrameHeaderSize)) {
                        return false;
                    }
                    const uint32_t magic      = get_le32(hdr + 0);
                    const uint32_t comp_len   = get_le32(hdr + 36);
                    const uint32_t stored_crc = get_le32(hdr + 40);

                    const bool header_plausible =
                        (magic == kVolumeMagic) &&
                        (comp_len <= kMaxChunkCipherBytes) &&
                        (comp_len <= fsize - offset - kVolumeFrameHeaderSize);

                    if (header_plausible) {
                        Hash32 cid{};
                        std::memcpy(cid.data(), hdr + 4, 32);

                        payload_buf.resize(comp_len);
                        if (comp_len > 0) {
                            if (!reader.read_exact(offset + kVolumeFrameHeaderSize,
                                                   payload_buf.data(), comp_len)) {
                                return false;
                            }
                        }

                        ++stats.chunks_checked;
                        counted_checked = true;

                        const bool crc_ok = (crc32(payload_buf.data(), comp_len) == stored_crc);
                        const bool b3_ok  = crc_ok &&
                                            (blake3_hash(payload_buf.data(), comp_len) == cid);

                        const uint64_t frame_bytes =
                            kVolumeFrameHeaderSize + static_cast<uint64_t>(comp_len);

                        if (crc_ok && b3_ok) {
                            IndexRecord rec{vid, offset, comp_len};
                            rebuilt.insert_or_assign(cid, rec);
                            ++stats.chunks_valid;
                            offset += frame_bytes;
                            last_clean_end = offset;
                            stats.bytes_scanned += frame_bytes;
                            if (!report_progress(false)) return false;
                            continue;
                        }

                        // CRC32 or BLAKE3 failed: keep any earlier healthy copy of `cid` in
                        // `rebuilt`, do not insert this corrupt frame. Check if `next_off` lands
                        // cleanly on EOF or the next frame's magic.
                        const uint64_t next_off = offset + frame_bytes;
                        bool next_looks_aligned = (next_off == fsize);
                        if (!next_looks_aligned && (fsize - next_off >= 4)) {
                            uint8_t peek[4];
                            if (!reader.read_exact(next_off, peek, 4)) {
                                return false;
                            }
                            if (get_le32(peek) == kVolumeMagic) {
                                next_looks_aligned = true;
                            }
                        }

                        if (next_looks_aligned) {
                            ++stats.chunks_corrupt;
                            stats.bytes_corrupt += frame_bytes;
                            offset = next_off;
                            stats.bytes_scanned += frame_bytes;
                            if (!report_progress(false)) return false;
                            continue;
                        }
                        // Otherwise `comp_len` itself may be corrupted: fall through to resync.
                    }
                }

                // Corrupt header / partial tail resync branch: stream-scan with 64 KiB windows
                // for the next valid frame (kVolumeMagic + comp_len bounds + CRC32 + BLAKE3).
                if (!counted_checked) {
                    ++stats.chunks_checked;
                }
                const uint64_t corrupt_start   = offset;
                const uint64_t scan_base_bytes = stats.bytes_scanned;
                bool     resynced        = false;
                uint64_t resync_off      = 0;
                Hash32   resync_cid{};
                uint32_t resync_comp_len = 0;

                if (fsize >= kVolumeFrameHeaderSize &&
                    offset + 1 <= fsize - kVolumeFrameHeaderSize) {
                    const uint64_t max_cand = fsize - kVolumeFrameHeaderSize;
                    uint64_t win_pos = offset + 1;
                    while (win_pos <= max_cand) {
                        const size_t win_len = static_cast<size_t>(
                            std::min<uint64_t>(kResyncBufSize, fsize - win_pos));
                        if (!pread_handle(*rh, win_pos, scan_buf.data(), win_len,
                                          std::numeric_limits<uint32_t>::max())) {
                            return false;
                        }
                        const size_t max_j = static_cast<size_t>(
                            std::min<uint64_t>(win_len - 4, max_cand - win_pos));
                        for (size_t j = 0; j <= max_j; ++j) {
                            if (scan_buf[j] != kMagicB0 || scan_buf[j + 1] != kMagicB1 ||
                                scan_buf[j + 2] != kMagicB2 || scan_buf[j + 3] != kMagicB3) {
                                continue;
                            }
                            const uint64_t cand = win_pos + j;
                            uint8_t chdr[kVolumeFrameHeaderSize];
                            if (j + kVolumeFrameHeaderSize <= win_len) {
                                std::memcpy(chdr, scan_buf.data() + j, kVolumeFrameHeaderSize);
                            } else {
                                if (!reader.read_exact(cand, chdr, kVolumeFrameHeaderSize)) {
                                    return false;
                                }
                            }
                            const uint32_t c_comp_len   = get_le32(chdr + 36);
                            const uint32_t c_stored_crc = get_le32(chdr + 40);
                            if (c_comp_len > kMaxChunkCipherBytes ||
                                c_comp_len > fsize - cand - kVolumeFrameHeaderSize) {
                                continue;
                            }
                            Hash32 c_cid{};
                            std::memcpy(c_cid.data(), chdr + 4, 32);
                            payload_buf.resize(c_comp_len);
                            if (c_comp_len > 0) {
                                if (!reader.read_exact(cand + kVolumeFrameHeaderSize,
                                                       payload_buf.data(), c_comp_len)) {
                                    return false;
                                }
                            }
                            if (crc32(payload_buf.data(), c_comp_len) != c_stored_crc) continue;
                            if (blake3_hash(payload_buf.data(), c_comp_len) != c_cid) continue;

                            resynced        = true;
                            resync_off      = cand;
                            resync_cid      = c_cid;
                            resync_comp_len = c_comp_len;
                            break;
                        }
                        if (resynced) break;

                        const uint64_t checked_end = win_pos + max_j + 1;
                        stats.bytes_scanned = scan_base_bytes + (checked_end - corrupt_start);
                        if (!report_progress(false)) return false;

                        if (win_pos + max_j >= max_cand) break;
                        win_pos += (win_len - 3);
                    }
                }

                if (resynced) {
                    ++stats.chunks_corrupt;
                    stats.bytes_corrupt += (resync_off - corrupt_start);

                    IndexRecord rec{vid, resync_off, resync_comp_len};
                    rebuilt.insert_or_assign(resync_cid, rec);
                    ++stats.chunks_checked;
                    ++stats.chunks_valid;

                    const uint64_t frame_end =
                        resync_off + kVolumeFrameHeaderSize + static_cast<uint64_t>(resync_comp_len);
                    offset         = frame_end;
                    last_clean_end = frame_end;
                    stats.bytes_scanned = scan_base_bytes + (frame_end - corrupt_start);
                    if (!report_progress(false)) return false;
                } else {
                    // Genuine unrecoverable corrupt/partial tail through EOF.
                    ++stats.chunks_corrupt;
                    stats.bytes_corrupt += (fsize - corrupt_start);
                    stats.bytes_scanned = scan_base_bytes + (fsize - corrupt_start);
                    pending_truncations.emplace_back(vid, last_clean_end);
                    ++stats.volumes_truncated;
                    break;
                }
            }
        }

        ++stats.volumes_scanned;
        ++volumes_done;
        if (!report_progress(true)) return false;
    }

    if (vol_infos.empty()) {
        if (!report_progress(true)) return false;
    }

    // Ensure seed index is loaded before mutating state so cached_chunk_count_ stays exact.
    if (seed_loaded_ && !seed_index_loaded_) {
        if (!parse_index_into_seed(index_path_in(cfg_.seed_dir), *seed_index_)) {
            return false;
        }
        seed_index_loaded_ = true;
    }

    // Atomic commit phase: only truncate unrecoverable tails after the full scan succeeded
    // without cancellation, invalidating read handles only when truncation actually occurs.
    if (!pending_truncations.empty()) {
        close_write_stream_locked();
        invalidate_read_handles();
        for (const auto& tr : pending_truncations) {
            const std::string vpath = volume_path(tr.first);
            std::error_code ec;
            fs::resize_file(fsutf8::path_from_utf8(vpath), tr.second, ec);
            if (ec || !fsync_file_path(vpath)) return false;
        }
    }

    CompactChunkMap old_index = std::move(*index_);
    const bool old_loaded = index_loaded_;
    *index_ = std::move(rebuilt);
    index_loaded_ = true;
    if (!save_index_file_locked()) {
        *index_ = std::move(old_index);
        index_loaded_ = old_loaded;
        return false;
    }
    update_cached_chunk_count_locked();
    if (!vols.empty()) {
        active_vol_id_   = vols.back();
        active_vol_size_ = get_file_size_bytes(volume_path(active_vol_id_));
    } else {
        active_vol_id_   = 0;
        active_vol_size_ = 0;
    }
    commit_epoch_.fetch_add(1, std::memory_order_release);
    out_stats = stats;
    return true;
}

GcStats VolumeStore::run_gc(const std::unordered_set<Hash32, Hash32Hash>& live_set,
                            double compaction_dead_ratio_threshold,
                            uint32_t max_volumes_to_compact) {
    static const std::unordered_set<GcLocKey, GcLocKeyHash> empty_locs;
    return run_gc_with_locs(live_set, empty_locs, compaction_dead_ratio_threshold,
                            max_volumes_to_compact, nullptr, nullptr);
}

GcStats VolumeStore::run_gc_with_locs(
    const std::unordered_set<Hash32, Hash32Hash>& live_hashes,
    const std::unordered_set<GcLocKey, GcLocKeyHash>& live_locs,
    double compaction_dead_ratio_threshold,
    uint32_t max_volumes_to_compact,
    std::vector<GcRelocation>* out_relocations,
    std::unordered_set<GcLocKey, GcLocKeyHash>* out_deleted_locs) {
    GcStats stats{};
    std::unique_lock<std::shared_mutex> lock(mu_);
    if (!ensure_index_loaded_locked()) return stats;
    // Every cached read handle dies here: the volumes below are deleted, compacted and
    // truncated, and on Windows a handle to a deleted file still hands out its bytes.
    invalidate_read_handles();
    // Nothing below may run with the append handle open: a delete fails and a compaction
    // renames its candidate. Compaction appends (relocating live chunks), which reopens the
    // stream, so it is closed again on every exit path by this guard.
    close_write_stream_locked();
    struct WriteStreamGuard {
        VolumeStore* store;
        ~WriteStreamGuard() { store->close_write_stream_locked(); }
    } write_stream_guard{this};

    const auto vols = list_volume_ids_locked();
    stats.volumes_scanned = static_cast<uint32_t>(vols.size());

    // Group indexed chunks by volume
    struct VolChunk {
        Hash32      chunk_id;
        IndexRecord rec;
        bool        alive = false;
        bool        in_seed = false;
        IndexRecord seed_rec{};
    };
    // A chunk the seed already serves counts as dead here even when the caller says it is live:
    // the seed is read-only and mounted, so the writable copy is pure duplication. That is what
    // reclaims a store that was hot-updated to v200 and then had v200 installed underneath it -
    // the new lower layer makes the downloaded copies redundant with no extra bookkeeping.
    std::unordered_map<uint32_t, std::vector<VolChunk>> by_vol;
    stats.chunks_in_seed = 0;
    for (const auto& entry : index_->entries()) {
        const CompactIndexEntry* se = seed_loaded_ ? seed_index_->find(entry.chunk_id) : nullptr;
        const bool in_seed = se != nullptr;
        if (in_seed) ++stats.chunks_in_seed;
        const GcLocKey loc_key{entry.vol_id, entry.offset};
        const bool alive = !in_seed &&
            (live_hashes.find(entry.chunk_id) != live_hashes.end() ||
             live_locs.find(loc_key) != live_locs.end());
        VolChunk vc{};
        vc.chunk_id = entry.chunk_id;
        vc.rec      = entry.to_record();
        vc.alive    = alive;
        vc.in_seed  = in_seed;
        if (in_seed) vc.seed_rec = se->to_record();
        by_vol[entry.vol_id].push_back(vc);
    }

    struct DeadVol {
        uint32_t vid;
        uint64_t vol_file_size;
    };
    struct Candidate {
        uint32_t vid;
        double   dead_ratio;
        uint64_t vol_file_size;
    };
    std::vector<DeadVol> dead_vols;
    std::vector<Candidate> compact_candidates;

    for (uint32_t vid : vols) {
        const std::string vpath = volume_path(vid);
        const uint64_t fsize = get_file_size_bytes(vpath);
        const auto& entries = by_vol[vid];

        uint64_t live_bytes = 0;
        for (const auto& e : entries) {
            if (e.alive) {
                live_bytes += kVolumeFrameHeaderSize + e.rec.comp_len;
            }
        }

        const double dead_ratio = (fsize == 0)
            ? 1.0
            : (live_bytes >= fsize ? 0.0 : static_cast<double>(fsize - live_bytes) / static_cast<double>(fsize));

        // 1. Completely dead volume (DeadRatio == 100%)
        if (live_bytes == 0) {
            dead_vols.push_back(DeadVol{vid, fsize});
            continue;
        }

        // 2. High-fragmentation volume (DeadRatio > threshold): candidate for compaction
        if (dead_ratio > compaction_dead_ratio_threshold) {
            compact_candidates.push_back(Candidate{vid, dead_ratio, fsize});
        }
    }

    // Crash-safe deletion of 100% dead volumes: persist updated index BEFORE removing files
    if (!dead_vols.empty()) {
        std::vector<std::pair<Hash32, IndexRecord>> backup;
        for (const auto& dv : dead_vols) {
            for (const auto& e : by_vol[dv.vid]) {
                backup.emplace_back(e.chunk_id, e.rec);
                index_->erase(e.chunk_id);
            }
        }
        if (save_index_file_locked()) {
            for (const auto& dv : dead_vols) {
                for (const auto& e : by_vol[dv.vid]) {
                    if (e.in_seed) {
                        if (out_relocations != nullptr) {
                            out_relocations->push_back(GcRelocation{
                                e.rec.vol_id, e.rec.offset,
                                e.seed_rec.vol_id, e.seed_rec.offset, true});
                        }
                    } else if (out_deleted_locs != nullptr) {
                        out_deleted_locs->insert(GcLocKey{e.rec.vol_id, e.rec.offset});
                    }
                }
            }
            invalidate_read_handles();
            for (const auto& dv : dead_vols) {
                std::error_code ec;
                fs::remove(fsutf8::path_from_utf8(volume_path(dv.vid)), ec);
                if (!ec) {
                    if (dv.vid == active_vol_id_) {
                        active_vol_size_ = 0;
                    }
                    stats.volumes_deleted++;
                    stats.bytes_reclaimed += dv.vol_file_size;
                } else {
                    // The index no longer lists it, but the file is still there.
                    ++stats.volumes_undeleted;
                }
            }
            // The unlinks above only reach the directory entry, and an unconfirmed one can come
            // back after a crash: the next start would then find an unindexed volume file, rebuild
            // the index from it and resurrect chunks this pass had just reclaimed.
            if (stats.volumes_deleted > 0) {
                fsync_directory_path(fsutf8::path_from_utf8(cfg_.root_dir));
            }
        } else {
            for (const auto& kv : backup) {
                index_->insert_or_assign(kv.first, kv.second);
            }
        }
    }

    // Sort candidates by highest dead_ratio descending and cap to max_volumes_to_compact
    std::sort(compact_candidates.begin(), compact_candidates.end(),
              [](const Candidate& a, const Candidate& b) {
                  return a.dead_ratio > b.dead_ratio;
              });

    // Never relocate into a volume in the snapshot being swept. In particular,
    // the active volume can itself be a later candidate whose snapshot does not
    // contain chunks moved into it earlier in this pass.
    if (!compact_candidates.empty() && max_volumes_to_compact > 0) {
        if (active_vol_id_ == std::numeric_limits<uint32_t>::max()) return stats;
        ++active_vol_id_;
        active_vol_size_ = 0;
    }

    uint32_t compacted = 0;
    for (const auto& cand : compact_candidates) {
        if (compacted >= max_volumes_to_compact) break;

        const auto& entries = by_vol[cand.vid];
        struct RelocPair {
            Hash32      chunk_id;
            IndexRecord old_rec;
            IndexRecord new_rec;
        };
        std::vector<RelocPair> relocated;
        std::unordered_set<uint32_t> touched_vols;
        // Where each target volume stood before this relocation. A chunk that cannot be read or
        // written leaves every frame already appended to the new volumes unindexed - a dirty tail
        // that wastes the very space GC is trying to reclaim, and that the next start would either
        // silently drop or rescan. Rolled back below instead of left behind.
        std::map<uint32_t, uint64_t> volume_start_size;
        uint64_t cand_relocated_bytes = 0;
        bool ok = true;

        auto roll_back_appends = [&]() {
            close_write_stream_locked();
            for (const auto& kv : volume_start_size) {
                std::error_code ec;
                if (kv.second == 0) {
                    // This batch created the volume; an empty file left behind would be a volume
                    // the index never describes.
                    fs::remove(fsutf8::path_from_utf8(volume_path(kv.first)), ec);
                } else {
                    fs::resize_file(fsutf8::path_from_utf8(volume_path(kv.first)), kv.second, ec);
                }
                if (kv.first == active_vol_id_) active_vol_size_ = kv.second;
            }
        };

        for (const auto& e : entries) {
            if (!e.alive) continue;
            std::vector<uint8_t> cipher;
            if (!read_chunk_by_record_locked(e.rec, cipher)) {
                ok = false;
                break;
            }
            // Verify ciphertext integrity before relocating: recomputing a fresh CRC32 on
            // bit-rotted bytes would launder silent disk corruption into an apparently valid frame.
            if (blake3_hash(cipher.data(), cipher.size()) != e.chunk_id) {
                ok = false;
                break;
            }
            IndexRecord new_rec{};
            if (!append_frame_locked(e.chunk_id, cipher.data(),
                                     static_cast<uint32_t>(cipher.size()), new_rec)) {
                ok = false;
                break;
            }
            volume_start_size.emplace(new_rec.vol_id, new_rec.offset);
            touched_vols.insert(new_rec.vol_id);
            relocated.push_back(RelocPair{e.chunk_id, e.rec, new_rec});
            cand_relocated_bytes += kVolumeFrameHeaderSize + cipher.size();
        }
        if (!ok) {
            roll_back_appends();
            continue;
        }

        bool fsync_ok = true;
        // Same rule as the rotation path: our append handle is still open for the volume the
        // chunks were just written to, so close it before fsync opens its own.
        close_write_stream_locked();
        for (uint32_t tv : touched_vols) {
            if (!fsync_volume_locked(tv)) {
                fsync_ok = false;
                break;
            }
        }
        if (!fsync_ok) {
            std::map<uint32_t, uint64_t> restore = volume_start_size;
            volume_start_size = std::move(restore);
            roll_back_appends();
            continue;
        }

        // Atomically update index: remove dead entries from old volume, point live entries to new locations
        for (const auto& e : entries) {
            if (!e.alive) index_->erase(e.chunk_id);
        }
        for (const auto& r : relocated) {
            index_->insert_or_assign(r.chunk_id, r.new_rec);
        }
        const PersistResult persist = save_index_file_detailed_locked();
        if (persist != PersistResult::Ok) {
            // Roll back in-memory index and keep old volume intact.
            for (const auto& e : entries) {
                index_->insert_or_assign(e.chunk_id, e.rec);
            }
            // Only remove/truncate relocated frames when the index rename never took effect.
            // If rename succeeded and only dir-fsync failed, local_index.bin on disk already
            // points at the relocated frames.
            if (persist == PersistResult::FailedBeforeRename) {
                roll_back_appends();
            }
            continue;
        }
        if (out_relocations != nullptr) {
            for (const auto& r : relocated) {
                out_relocations->push_back(GcRelocation{
                    r.old_rec.vol_id, r.old_rec.offset,
                    r.new_rec.vol_id, r.new_rec.offset, false});
            }
        }
        for (const auto& e : entries) {
            if (e.alive) continue;
            if (e.in_seed) {
                if (out_relocations != nullptr) {
                    out_relocations->push_back(GcRelocation{
                        e.rec.vol_id, e.rec.offset,
                        e.seed_rec.vol_id, e.seed_rec.offset, true});
                }
            } else if (out_deleted_locs != nullptr) {
                out_deleted_locs->insert(GcLocKey{e.rec.vol_id, e.rec.offset});
            }
        }

        // Physically remove old volume only after index commit succeeded. Relocating its
        // live chunks just opened (or reused) a cached read handle for cand.vid, and the file
        // cannot go away while that is open.
        invalidate_read_handles();
        std::error_code ec;
        fs::remove(fsutf8::path_from_utf8(volume_path(cand.vid)), ec);
        stats.volumes_compacted++;
        stats.bytes_relocated += cand_relocated_bytes;
        // Reclaimed only if the file is really gone. A failed unlink leaves the bytes on
        // disk while the index already points at the copy, so counting them would report
        // space that a caller can watch sitting there.
        if (!ec) {
            stats.bytes_reclaimed += cand.vol_file_size;
            // Same reason as the dead-volume sweep: an unpersisted unlink can resurrect the old
            // volume, and the index no longer describes it.
            fsync_directory_path(fsutf8::path_from_utf8(cfg_.root_dir));
        } else {
            ++stats.volumes_undeleted;
        }
        ++compacted;
    }

    index_->shrink_to_fit();
    update_cached_chunk_count_locked();
    return stats;
}

} // namespace casvfs
