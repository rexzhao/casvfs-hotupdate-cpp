#pragma once

#include "casvfs/types.hpp"
#include "casvfs/vfs.hpp"
#include "compact_file_table.hpp"
#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace casvfs {
namespace extstore {

using FileFp16 = std::array<uint8_t, 16>;

// Directory path helpers: <base_dir>/ext and <base_dir>/ext/<name>.
std::string ext_dir_path(const std::string& base_dir);
std::string ext_file_path(const std::string& base_dir, const std::string& ext_name);
std::string ext_part_path(const std::string& storage_dir, const std::string& ext_name);
std::string ext_meta_path(const std::string& storage_dir, const std::string& ext_name);

// Content fingerprint:
//   BLAKE3("casvfs:ext-fp:v1" || raw_size_le64 || for each chunk: (chunk_id[32] || raw_len_le32 || flags[1]))
// Returns the first 16 bytes (32 lowercase hex chars).
FileFp16 compute_file_fp16(uint64_t raw_size, const ChunkRef* chunks, size_t chunk_count);
FileFp16 compute_file_fp16_compact(const CompactEnvelopeData& env,
                                   const CompactEnvelopeData::RawFile& rf);

// Extracts a safe, lowercase ASCII extension (including leading '.'), max 16 chars total,
// alphanumeric only after '.'. Returns "" if absent or unsafe.
std::string extract_safe_ext(std::string_view virtual_path);

// Canonical physical filename under ext/:
//   key_id == 0 -> "<32hex><safe_ext>"
//   key_id != 0 -> "k<key_id>_<32hex><safe_ext>"
std::string make_external_filename(uint32_t key_id,
                                   const FileFp16& fp16,
                                   std::string_view virtual_path);

// Parses the key_id encoded by make_external_filename(). Returns false if the filename does not
// follow the canonical naming convention.
bool parse_external_filename_key_id(std::string_view filename, uint32_t& out_key_id) noexcept;

// Precompiled per-envelope tag glob mask for fast matching across large manifests.
struct EnvelopeExternalMatcher {
    bool                 has_path_globs = false;
    bool                 has_tag_globs  = false;
    bool                 default_tag_matches = false;
    std::vector<uint8_t> tag_matches;

    static EnvelopeExternalMatcher compile(const ExternalRule& rule,
                                           const std::vector<std::string>& env_tag_names);

    bool matches(const ExternalRule& rule,
                 std::string_view virtual_path,
                 const CompactEnvelopeData& env,
                 const CompactEnvelopeData::RawFile& rf) const noexcept;
};

// Sidecar progress metadata for an in-progress .part file.
struct PartMeta {
    uint32_t             key_id      = 0;
    FileFp16             file_fp16{};
    uint64_t             raw_size    = 0;
    uint32_t             chunk_count = 0;
    std::vector<uint8_t> bitset; // bit i == 1 means chunk i has been durably written to .part
    std::vector<Hash32> tags; // keyed plaintext digests bound to the manifest chunk IDs

    void init(uint32_t kid, const FileFp16& fp, uint64_t rsize, uint32_t ccount);
    bool has_chunk(uint32_t idx) const noexcept;
    void set_chunk(uint32_t idx) noexcept;
    bool all_complete() const noexcept;
    uint32_t present_count() const noexcept;
};

Hash32 plaintext_tag(const Key32& key, const ChunkRef& chunk, const std::vector<uint8_t>& plain);
bool verify_external_chunks(const std::string& path, const Key32& key,
                            const std::vector<ChunkRef>& chunks, const PartMeta& meta,
                            bool* io_error = nullptr);
bool load_part_meta(const std::string& meta_path, PartMeta& out, bool* io_error = nullptr);
bool load_validated_part_meta(const std::string& storage_dir,
                              const std::string& ext_name,
                              uint32_t expected_key_id,
                              const FileFp16& expected_fp16,
                              uint64_t expected_raw_size,
                              uint32_t expected_chunk_count,
                              const ChunkRef* expected_chunks,
                              PartMeta& out);
bool load_validated_part_meta_compact(const std::string& storage_dir,
                                      const std::string& ext_name,
                                      const CompactEnvelopeData& env,
                                      const CompactEnvelopeData::RawFile& rf,
                                      const FileFp16& expected_fp16,
                                      PartMeta& out);
bool save_part_meta_atomic(const std::string& meta_path, const PartMeta& meta);

// Single-pass directory inventory of <storage_dir>/ext and <seed_dir>/ext.
struct ExtDirSnapshot {
    struct Entry {
        std::string os_path;
        uint64_t    file_size = 0;
        bool        is_seed   = false;
    };

    // Kept separate so a corrupt/truncated writable file never shadows a valid seed file.
    std::unordered_map<std::string, Entry> writable_ready;
    std::unordered_map<std::string, Entry> seed_ready;
    // Filenames (without ".part" / ".part.meta") that have a .part or .part.meta in storage_dir/ext.
    std::unordered_set<std::string> part_names;
    std::unordered_set<std::string> part_meta_names;
    // Any other unrecognized entries in storage_dir/ext (e.g. stale .tmp.* files).
    std::vector<std::string> stale_tmp_names;
    std::vector<std::string> auth_names;
    bool scan_failed = false;

    bool has_any_ready() const noexcept { return !writable_ready.empty() || !seed_ready.empty(); }
    bool has_any_parts() const noexcept { return !part_meta_names.empty() || !part_names.empty(); }

    // Finds a ready external file matching `ext_name` and exact `expected_size`:
    // checks writable layer first, falling back to read-only seed layer if writable is absent
    // or has a mismatched size.
    const Entry* find_ready(const std::string& ext_name, uint64_t expected_size) const noexcept;
};

ExtDirSnapshot scan_external_dirs(const std::string& storage_dir, const std::string& seed_dir,
                                  bool collect_auth = false);

// Cross-platform read-only file handle for stateless positioned reads (pread / ReadFile+OVERLAPPED).
struct ExtReadHandle {
#if defined(_WIN32)
    void* handle = nullptr;
#else
    int fd = -1;
#endif
    ~ExtReadHandle();
    ExtReadHandle() = default;
    ExtReadHandle(const ExtReadHandle&) = delete;
    ExtReadHandle& operator=(const ExtReadHandle&) = delete;
};

std::shared_ptr<ExtReadHandle> open_ext_read_handle(const std::string& os_path);
bool pread_ext_handle(const ExtReadHandle& h, uint64_t offset, uint8_t* dst, size_t len);
bool pread_ext_file(const std::string& os_path, uint64_t offset, uint8_t* dst, size_t len);

// Positioned writer for <storage_dir>/ext/<ext_name>.part.
class ExtPartWriter {
public:
    ExtPartWriter() = default;
    ~ExtPartWriter();
    ExtPartWriter(const ExtPartWriter&) = delete;
    ExtPartWriter& operator=(const ExtPartWriter&) = delete;

    bool open(const std::string& part_path, bool truncate = false, int* out_errno = nullptr);
    bool write_at(uint64_t offset, const uint8_t* data, size_t len, int* out_errno = nullptr);
    bool sync(int* out_errno = nullptr);
    void close();

private:
#if defined(_WIN32)
    void* handle_ = nullptr;
#else
    int fd_ = -1;
#endif
};

// Durably promotes a completed .part file to its final path without deleting .part on failure:
//   fsync(part) -> verify size == expected_raw_size -> atomic rename(part, final) ->
//   fsync_directory(ext_dir) -> remove(meta)
bool finalize_part_file(const std::string& part_path,
                        const std::string& final_path,
                        const std::string& meta_path,
                        uint64_t expected_raw_size,
                        int* out_errno = nullptr);

// Atomically creates a 0-byte finalized external file.
bool create_empty_external_file(const std::string& storage_dir,
                                const std::string& ext_name,
                                int* out_errno = nullptr);

// Checks if `os_path` exists as a regular file with exact size `expected_size`.
bool verify_external_file_size(const std::string& os_path, uint64_t expected_size);

// Attempts to remove a file under storage_dir/ext; tolerates EACCES/EBUSY/sharing violations.
// Returns true if removed (or already absent), false if busy/locked or other error.
// Sets *out_reclaimed_bytes to the freed file size when removed.
bool try_remove_ext_file(const std::string& os_path,
                         uint64_t* out_reclaimed_bytes = nullptr,
                         bool* out_busy_skipped = nullptr);

} // namespace extstore
} // namespace casvfs
