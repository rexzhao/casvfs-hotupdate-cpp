#include "external_store.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <windows.h>
#else
  #include <fcntl.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace casvfs {

// ============================================================================
// Public non-recursive O(N*M) Glob matching
// ============================================================================

bool glob_match_simple(std::string_view pattern, std::string_view text) noexcept {
    size_t pi = 0;
    size_t ti = 0;
    size_t star_p = std::string_view::npos;
    size_t star_t = 0;
    while (ti < text.size()) {
        if (pi < pattern.size() && (pattern[pi] == '?' || pattern[pi] == text[ti])) {
            ++pi;
            ++ti;
        } else if (pi < pattern.size() && pattern[pi] == '*') {
            star_p = pi++;
            star_t = ti;
        } else if (star_p != std::string_view::npos) {
            pi = star_p + 1;
            ti = ++star_t;
        } else {
            return false;
        }
    }
    while (pi < pattern.size() && pattern[pi] == '*') ++pi;
    return pi == pattern.size();
}

namespace {

// Zero-allocation segment iterator over '/' delimited strings.
// `pos == std::string_view::npos` is the end sentinel; an empty string yields one empty segment.
inline bool next_path_segment(std::string_view sv, size_t& pos, std::string_view& out) noexcept {
    if (pos == std::string_view::npos) return false;
    const size_t slash = sv.find('/', pos);
    if (slash == std::string_view::npos) {
        out = sv.substr(pos);
        pos = std::string_view::npos;
    } else {
        out = sv.substr(pos, slash - pos);
        pos = slash + 1;
    }
    return true;
}

} // namespace

bool glob_match_path(std::string_view pattern, std::string_view path) noexcept {
    // Fast path: no '/' in pattern.
    if (pattern.find('/') == std::string_view::npos) {
        if (pattern == "**") return true;
        if (path.find('/') != std::string_view::npos) return false;
        return glob_match_simple(pattern, path);
    }

    // Zero-allocation segment-level non-recursive greedy backtracking where "**" matches 0 or
    // more path segments and every other segment matches one path segment via glob_match_simple().
    size_t p_pos = 0;
    size_t t_pos = 0;
    size_t star_p_next = std::string_view::npos;
    size_t star_t_pos  = std::string_view::npos;
    bool   has_star    = false;

    while (t_pos != std::string_view::npos) {
        if (p_pos != std::string_view::npos) {
            size_t p_next = p_pos;
            std::string_view p_seg;
            next_path_segment(pattern, p_next, p_seg);
            if (p_seg == "**") {
                has_star    = true;
                star_p_next = p_next;
                star_t_pos  = t_pos;
                p_pos       = p_next;
                continue;
            }
            size_t t_next = t_pos;
            std::string_view t_seg;
            next_path_segment(path, t_next, t_seg);
            if (glob_match_simple(p_seg, t_seg)) {
                p_pos = p_next;
                t_pos = t_next;
                continue;
            }
        }
        if (has_star) {
            // Let "**" consume one more segment from `star_t_pos`.
            std::string_view skipped;
            next_path_segment(path, star_t_pos, skipped);
            p_pos = star_p_next;
            t_pos = star_t_pos;
        } else {
            return false;
        }
    }

    while (p_pos != std::string_view::npos) {
        std::string_view p_seg;
        next_path_segment(pattern, p_pos, p_seg);
        if (p_seg != "**") return false;
    }
    return true;
}

bool external_rule_matches(const ExternalRule& rule,
                           std::string_view virtual_path,
                           const std::vector<std::string>& tags) noexcept {
    if (rule.empty()) return false;
    for (const auto& pg : rule.path_globs) {
        if (glob_match_path(pg, virtual_path)) return true;
    }
    if (!rule.tag_globs.empty()) {
        if (tags.empty()) {
            const std::string_view def_tag(kDefaultTag);
            for (const auto& tg : rule.tag_globs) {
                if (glob_match_simple(tg, def_tag)) return true;
            }
        } else {
            for (const auto& t : tags) {
                for (const auto& tg : rule.tag_globs) {
                    if (glob_match_simple(tg, t)) return true;
                }
            }
        }
    }
    return false;
}

namespace extstore {

namespace {

constexpr uint32_t kPartMetaMagic   = 0x54584543u; // "CEXT" little-endian
constexpr uint32_t kPartMetaVersion = 2u; // adds one authentication tag per chunk
constexpr uint32_t kMaxPartChunks   = 16u * 1024u * 1024u;
constexpr size_t   kPartMetaHeader  = 4 + 4 + 4 + 16 + 8 + 4; // 40 bytes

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

std::string hex_16(const FileFp16& fp) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(32, '0');
    for (size_t i = 0; i < 16; ++i) {
        out[i * 2]     = kHex[(fp[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHex[fp[i] & 0x0Fu];
    }
    return out;
}

bool is_lower_hex_32(std::string_view sv) noexcept {
    if (sv.size() < 32) return false;
    for (size_t i = 0; i < 32; ++i) {
        const char c = sv[i];
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

bool ends_with(std::string_view sv, std::string_view suffix) noexcept {
    return sv.size() >= suffix.size() &&
           sv.compare(sv.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool fsync_path_no_remove(const std::string& path, int* out_errno) {
#if defined(_WIN32)
    const std::wstring wide = fsutf8::wide_from_utf8(path);
    if (wide.empty()) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }
    HANDLE h = CreateFileW(wide.c_str(), GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (out_errno) *out_errno = static_cast<int>(GetLastError());
        return false;
    }
    const BOOL ok = FlushFileBuffers(h);
    const DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (!ok && out_errno) *out_errno = static_cast<int>(err);
    return ok != FALSE;
#else
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        if (out_errno) *out_errno = errno;
        return false;
    }
    int rc = 0;
    do { rc = ::fsync(fd); } while (rc < 0 && errno == EINTR);
    const int saved = (rc < 0) ? errno : 0;
    ::close(fd);
    if (rc < 0 && out_errno) *out_errno = saved;
    return rc == 0;
#endif
}

bool atomic_rename_no_remove(const std::string& src, const std::string& dst, int* out_errno) {
#if defined(_WIN32)
    const std::wstring wsrc = fsutf8::wide_from_utf8(src);
    const std::wstring wdst = fsutf8::wide_from_utf8(dst);
    if (wsrc.empty() || wdst.empty()) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }
    constexpr unsigned kMaxAttempts = 10;
    for (unsigned attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (MoveFileExW(wsrc.c_str(), wdst.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return true;
        }
        const DWORD err = GetLastError();
        if ((err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION &&
             err != ERROR_LOCK_VIOLATION) || attempt + 1 == kMaxAttempts) {
            if (out_errno) *out_errno = static_cast<int>(err);
            return false;
        }
        Sleep(10);
    }
    return false;
#else
    if (::rename(src.c_str(), dst.c_str()) == 0) return true;
    if (out_errno) *out_errno = errno;
    return false;
#endif
}

} // namespace

std::string ext_dir_path(const std::string& base_dir) {
    return base_dir + "/ext";
}

std::string ext_file_path(const std::string& base_dir, const std::string& ext_name) {
    return base_dir + "/ext/" + ext_name;
}

std::string ext_part_path(const std::string& storage_dir, const std::string& ext_name) {
    return storage_dir + "/ext/" + ext_name + ".part";
}

std::string ext_meta_path(const std::string& storage_dir, const std::string& ext_name) {
    return storage_dir + "/ext/" + ext_name + ".part.meta";
}

FileFp16 compute_file_fp16(uint64_t raw_size, const ChunkRef* chunks, size_t chunk_count) {
    static constexpr const char kDomain[] = "casvfs:ext-fp:v1";
    Blake3Hasher h;
    h.update(reinterpret_cast<const uint8_t*>(kDomain), sizeof(kDomain) - 1);
    uint8_t le8[8];
    put_le64(le8, raw_size);
    h.update(le8, sizeof(le8));
    uint8_t cbuf[32 + 4 + 1];
    for (size_t i = 0; i < chunk_count; ++i) {
        const auto& c = chunks[i];
        std::memcpy(cbuf, c.chunk_id.data(), 32);
        put_le32(cbuf + 32, c.raw_len);
        cbuf[36] = c.flags;
        h.update(cbuf, sizeof(cbuf));
    }
    const Hash32 full = h.finalize();
    FileFp16 out{};
    std::memcpy(out.data(), full.data(), out.size());
    return out;
}

FileFp16 compute_file_fp16_compact(const CompactEnvelopeData& env,
                                   const CompactEnvelopeData::RawFile& rf) {
    static constexpr const char kDomain[] = "casvfs:ext-fp:v1";
    Blake3Hasher h;
    h.update(reinterpret_cast<const uint8_t*>(kDomain), sizeof(kDomain) - 1);
    uint8_t le8[8];
    put_le64(le8, rf.raw_size);
    h.update(le8, sizeof(le8));
    if (env.download_plan != nullptr) {
        const auto& plan = *env.download_plan;
        uint8_t cbuf[32 + 4 + 1];
        for (uint32_t j = 0; j < rf.chunk_count; ++j) {
            const auto& rc = env.chunks[rf.chunk_begin + j];
            const auto& dp = plan[rc.plan_pos];
            std::memcpy(cbuf, dp.chunk_id.data(), 32);
            put_le32(cbuf + 32, rc.raw_len);
            cbuf[36] = rc.flags;
            h.update(cbuf, sizeof(cbuf));
        }
    }
    const Hash32 full = h.finalize();
    FileFp16 out{};
    std::memcpy(out.data(), full.data(), out.size());
    return out;
}

std::string extract_safe_ext(std::string_view virtual_path) {
    const size_t slash = virtual_path.rfind('/');
    const std::string_view base =
        (slash == std::string_view::npos) ? virtual_path : virtual_path.substr(slash + 1);
    const size_t dot = base.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 >= base.size()) {
        return {};
    }
    const std::string_view ext = base.substr(dot);
    if (ext.size() > 16) return {};
    std::string out;
    out.reserve(ext.size());
    out.push_back('.');
    for (size_t i = 1; i < ext.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(ext[i]);
        if (c >= '0' && c <= '9') {
            out.push_back(static_cast<char>(c));
        } else if (c >= 'a' && c <= 'z') {
            out.push_back(static_cast<char>(c));
        } else if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            return {};
        }
    }
    // The directory scanner and GC reserve this suffix for incomplete downloads.
    if (out == ".part") return {};
    return out;
}

std::string make_external_filename(uint32_t key_id,
                                   const FileFp16& fp16,
                                   std::string_view virtual_path) {
    std::string name;
    if (key_id != 0) {
        name = "k" + std::to_string(key_id) + "_";
    }
    name += hex_16(fp16);
    name += extract_safe_ext(virtual_path);
    return name;
}

bool parse_external_filename_key_id(std::string_view filename, uint32_t& out_key_id) noexcept {
    if (filename.empty()) return false;
    if (filename[0] == 'k') {
        const size_t us = filename.find('_');
        if (us == std::string_view::npos || us <= 1) return false;
        uint64_t val = 0;
        for (size_t i = 1; i < us; ++i) {
            const char c = filename[i];
            if (c < '0' || c > '9') return false;
            val = val * 10 + static_cast<uint64_t>(c - '0');
            if (val > std::numeric_limits<uint32_t>::max()) return false;
        }
        if (val == 0) return false;
        const std::string_view rest = filename.substr(us + 1);
        if (!is_lower_hex_32(rest)) return false;
        out_key_id = static_cast<uint32_t>(val);
        return true;
    }
    if (is_lower_hex_32(filename)) {
        out_key_id = 0;
        return true;
    }
    return false;
}

EnvelopeExternalMatcher EnvelopeExternalMatcher::compile(
    const ExternalRule& rule, const std::vector<std::string>& env_tag_names) {
    EnvelopeExternalMatcher m{};
    m.has_path_globs = !rule.path_globs.empty();
    m.has_tag_globs  = !rule.tag_globs.empty();
    if (!m.has_tag_globs) return m;

    const std::string_view def_tag(kDefaultTag);
    for (const auto& tg : rule.tag_globs) {
        if (glob_match_simple(tg, def_tag)) {
            m.default_tag_matches = true;
            break;
        }
    }
    m.tag_matches.assign(env_tag_names.size(), 0u);
    for (size_t i = 0; i < env_tag_names.size(); ++i) {
        for (const auto& tg : rule.tag_globs) {
            if (glob_match_simple(tg, env_tag_names[i])) {
                m.tag_matches[i] = 1u;
                break;
            }
        }
    }
    return m;
}

bool EnvelopeExternalMatcher::matches(const ExternalRule& rule,
                                      std::string_view virtual_path,
                                      const CompactEnvelopeData& env,
                                      const CompactEnvelopeData::RawFile& rf) const noexcept {
    if (has_tag_globs) {
        if (rf.tag_count == 0) {
            if (default_tag_matches) return true;
        } else {
            for (uint16_t j = 0; j < rf.tag_count; ++j) {
                const uint16_t tid = env.tag_indices[rf.tag_begin + j];
                if (tid < tag_matches.size() && tag_matches[tid] != 0) return true;
            }
        }
    }
    if (env.stores_paths && has_path_globs) {
        for (const auto& pg : rule.path_globs) {
            if (glob_match_path(pg, virtual_path)) return true;
        }
    }
    return false;
}

void PartMeta::init(uint32_t kid, const FileFp16& fp, uint64_t rsize, uint32_t ccount) {
    key_id      = kid;
    file_fp16   = fp;
    raw_size    = rsize;
    chunk_count = ccount;
    bitset.assign((static_cast<size_t>(ccount) + 7u) / 8u, 0u);
    tags.assign(ccount, Hash32{});
}

bool PartMeta::has_chunk(uint32_t idx) const noexcept {
    if (idx >= chunk_count) return false;
    const size_t byte_i = idx >> 3;
    if (byte_i >= bitset.size()) return false;
    return ((bitset[byte_i] >> (idx & 7u)) & 1u) != 0;
}

void PartMeta::set_chunk(uint32_t idx) noexcept {
    if (idx >= chunk_count) return;
    const size_t byte_i = idx >> 3;
    if (byte_i >= bitset.size()) return;
    bitset[byte_i] |= static_cast<uint8_t>(1u << (idx & 7u));
}

bool PartMeta::all_complete() const noexcept {
    if (chunk_count == 0) return true;
    const size_t full_bytes = chunk_count / 8u;
    if (bitset.size() < (static_cast<size_t>(chunk_count) + 7u) / 8u) return false;
    for (size_t i = 0; i < full_bytes; ++i) {
        if (bitset[i] != 0xFFu) return false;
    }
    const uint32_t rem = chunk_count & 7u;
    if (rem > 0) {
        const uint8_t mask = static_cast<uint8_t>((1u << rem) - 1u);
        if ((bitset[full_bytes] & mask) != mask) return false;
    }
    return true;
}

uint32_t PartMeta::present_count() const noexcept {
    uint32_t n = 0;
    for (uint32_t i = 0; i < chunk_count; ++i) {
        if (has_chunk(i)) ++n;
    }
    return n;
}

Hash32 plaintext_tag(const Key32& key, const ChunkRef& chunk, const std::vector<uint8_t>& plain) {
    static constexpr char domain[] = "casvfs:ext-plaintext-v1";
    Blake3Hasher hash(key);
    hash.update(reinterpret_cast<const uint8_t*>(domain), sizeof(domain) - 1);
    hash.update(chunk.chunk_id.data(), chunk.chunk_id.size());
    hash.update(&chunk.flags, 1);
    hash.update(plain.data(), plain.size());
    return hash.finalize();
}

bool verify_external_chunks(const std::string& path, const Key32& key,
                            const std::vector<ChunkRef>& chunks, const PartMeta& meta,
                            bool* io_error) {
    if (io_error) *io_error = false;
    if (meta.tags.size() != chunks.size() || !meta.all_complete()) return false;
    auto file = open_ext_read_handle(path);
    if (!file) {
        if (io_error) *io_error = true;
        return false;
    }
    std::vector<uint8_t> plain;
    for (size_t j = 0; j < chunks.size(); ++j) {
        const auto& c = chunks[j];
        plain.resize(c.raw_len);
        if (!pread_ext_handle(*file, c.raw_offset, plain.data(), plain.size())) {
            if (io_error) *io_error = true;
            return false;
        }
        if (plaintext_tag(key, c, plain) != meta.tags[j]) return false;
    }
    return true;
}

bool load_part_meta(const std::string& meta_path, PartMeta& out, bool* io_error) {
    if (io_error) *io_error = false;
    out = PartMeta{};
    std::ifstream ifs(fsutf8::path_from_utf8(meta_path), std::ios::binary | std::ios::ate);
    if (!ifs) {
        std::error_code ec;
        if (io_error) *io_error = fs::exists(fsutf8::path_from_utf8(meta_path), ec) || ec;
        return false;
    }
    const std::streamoff sz = ifs.tellg();
    if (io_error && sz < 0) *io_error = true;
    if (sz < static_cast<std::streamoff>(kPartMetaHeader + 4) ||
        static_cast<uint64_t>(sz) > kMaxIndexFileBytes) {
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz))) {
        if (io_error) *io_error = true;
        return false;
    }
    const uint32_t magic   = get_le32(buf.data() + 0);
    const uint32_t version = get_le32(buf.data() + 4);
    if (magic != kPartMetaMagic || version != kPartMetaVersion) return false;

    const uint32_t stored_crc = get_le32(buf.data() + buf.size() - 4);
    const uint32_t calc_crc   = crc32(buf.data(), buf.size() - 4);
    if (stored_crc != calc_crc) return false;

    const uint32_t kid     = get_le32(buf.data() + 8);
    FileFp16 fp{};
    std::memcpy(fp.data(), buf.data() + 12, 16);
    const uint64_t rsize   = get_le64(buf.data() + 28);
    const uint32_t ccount  = get_le32(buf.data() + 36);
    if (ccount > kMaxPartChunks) return false;

    const size_t bitset_bytes = (static_cast<size_t>(ccount) + 7u) / 8u;
    const size_t tag_bytes = static_cast<size_t>(ccount) * sizeof(Hash32);
    if (buf.size() != kPartMetaHeader + bitset_bytes + tag_bytes + 4) return false;
    out.tags.resize(ccount);
    if (tag_bytes) std::memcpy(out.tags.data(), buf.data() + kPartMetaHeader + bitset_bytes, tag_bytes);

    out.key_id      = kid;
    out.file_fp16   = fp;
    out.raw_size    = rsize;
    out.chunk_count = ccount;
    out.bitset.assign(buf.begin() + kPartMetaHeader,
                      buf.begin() + kPartMetaHeader + static_cast<std::ptrdiff_t>(bitset_bytes));
    // Reject stray trailing bits beyond chunk_count.
    const uint32_t rem = ccount & 7u;
    if (rem > 0 && !out.bitset.empty()) {
        const uint8_t unused_mask = static_cast<uint8_t>(~((1u << rem) - 1u));
        if ((out.bitset.back() & unused_mask) != 0) return false;
    }
    return true;
}

namespace {

bool validate_part_file_bounds(const std::string& storage_dir,
                               const std::string& ext_name,
                               uint64_t expected_raw_size,
                               uint64_t required_min_size,
                               bool any_written) {
    if (!any_written) return true;
    std::error_code ec;
    const fs::path pp = fsutf8::path_from_utf8(ext_part_path(storage_dir, ext_name));
    if (!fs::is_regular_file(pp, ec) || ec) return false;
    const uint64_t psz = fs::file_size(pp, ec);
    if (ec || psz > expected_raw_size || psz < required_min_size) return false;
    return true;
}

} // namespace

bool load_validated_part_meta(const std::string& storage_dir,
                              const std::string& ext_name,
                              uint32_t expected_key_id,
                              const FileFp16& expected_fp16,
                              uint64_t expected_raw_size,
                              uint32_t expected_chunk_count,
                              const ChunkRef* expected_chunks,
                              PartMeta& out) {
    if (!load_part_meta(ext_meta_path(storage_dir, ext_name), out)) return false;
    if (out.key_id != expected_key_id || out.file_fp16 != expected_fp16 ||
        out.raw_size != expected_raw_size || out.chunk_count != expected_chunk_count) {
        return false;
    }
    uint64_t required_min_size = 0;
    bool any_written = false;
    for (uint32_t j = 0; j < expected_chunk_count; ++j) {
        if (!out.has_chunk(j)) continue;
        any_written = true;
        if (expected_chunks != nullptr) {
            const uint64_t end_off =
                expected_chunks[j].raw_offset + static_cast<uint64_t>(expected_chunks[j].raw_len);
            if (end_off > required_min_size) required_min_size = end_off;
        }
    }
    return validate_part_file_bounds(storage_dir, ext_name, expected_raw_size,
                                     required_min_size, any_written);
}

bool load_validated_part_meta_compact(const std::string& storage_dir,
                                      const std::string& ext_name,
                                      const CompactEnvelopeData& env,
                                      const CompactEnvelopeData::RawFile& rf,
                                      const FileFp16& expected_fp16,
                                      PartMeta& out) {
    if (!load_part_meta(ext_meta_path(storage_dir, ext_name), out)) return false;
    if (out.key_id != env.key_id || out.file_fp16 != expected_fp16 ||
        out.raw_size != rf.raw_size || out.chunk_count != rf.chunk_count) {
        return false;
    }
    uint64_t raw_off = 0;
    uint64_t required_min_size = 0;
    bool any_written = false;
    for (uint32_t j = 0; j < rf.chunk_count; ++j) {
        const uint32_t rlen = env.chunks[rf.chunk_begin + j].raw_len;
        if (out.has_chunk(j)) {
            any_written = true;
            const uint64_t end_off = raw_off + static_cast<uint64_t>(rlen);
            if (end_off > required_min_size) required_min_size = end_off;
        }
        raw_off += rlen;
    }
    return validate_part_file_bounds(storage_dir, ext_name, rf.raw_size,
                                     required_min_size, any_written);
}

bool save_part_meta_atomic(const std::string& meta_path, const PartMeta& meta) {
    const size_t bitset_bytes = (static_cast<size_t>(meta.chunk_count) + 7u) / 8u;
    if (meta.bitset.size() != bitset_bytes || meta.tags.size() != meta.chunk_count ||
        meta.chunk_count > kMaxPartChunks) return false;
    const size_t tag_bytes = meta.tags.size() * sizeof(Hash32);
    const size_t total = kPartMetaHeader + bitset_bytes + tag_bytes + 4;
    if (total > kMaxIndexFileBytes) return false;
    std::vector<uint8_t> buf(total, 0u);
    if (tag_bytes) std::memcpy(buf.data() + kPartMetaHeader + bitset_bytes, meta.tags.data(), tag_bytes);
    put_le32(buf.data() + 0, kPartMetaMagic);
    put_le32(buf.data() + 4, kPartMetaVersion);
    put_le32(buf.data() + 8, meta.key_id);
    std::memcpy(buf.data() + 12, meta.file_fp16.data(), 16);
    put_le64(buf.data() + 28, meta.raw_size);
    put_le32(buf.data() + 36, meta.chunk_count);
    if (bitset_bytes > 0) {
        std::memcpy(buf.data() + kPartMetaHeader, meta.bitset.data(), bitset_bytes);
    }
    const uint32_t c = crc32(buf.data(), buf.size() - 4);
    put_le32(buf.data() + buf.size() - 4, c);
    return VolumeStore::atomic_write_file(meta_path, buf.data(), buf.size());
}

const ExtDirSnapshot::Entry* ExtDirSnapshot::find_ready(
    const std::string& ext_name, uint64_t expected_size) const noexcept {
    const auto wit = writable_ready.find(ext_name);
    if (wit != writable_ready.end() && wit->second.file_size == expected_size) {
        return &wit->second;
    }
    const auto sit = seed_ready.find(ext_name);
    if (sit != seed_ready.end() && sit->second.file_size == expected_size) {
        return &sit->second;
    }
    return nullptr;
}

ExtDirSnapshot scan_external_dirs(const std::string& storage_dir, const std::string& seed_dir,
                                  bool collect_auth) {
    ExtDirSnapshot snap{};

    auto scan_one = [&](const std::string& base_dir, bool is_seed) {
        if (base_dir.empty()) return;
        const std::string dir_str = ext_dir_path(base_dir);
        const fs::path dir_p = fsutf8::path_from_utf8(dir_str);
        std::error_code ec;
        const auto status = fs::status(dir_p, ec);
        if (status.type() == fs::file_type::not_found) return;
        if (ec || !fs::is_directory(status)) {
            snap.scan_failed = true;
            return;
        }

        for (fs::directory_iterator it(dir_p, ec), end; !ec && it != end; it.increment(ec)) {
            const auto& entry = *it;
            std::error_code st_ec;
            if (!entry.is_regular_file(st_ec)) {
                if (st_ec) snap.scan_failed = true;
                continue;
            }
            const std::string fname = fsutf8::utf8_from_path(entry.path().filename());
            if (fname.empty()) continue;

            if (fname.find(".tmp.") != std::string::npos) {
                if (!is_seed) snap.stale_tmp_names.push_back(fname);
                continue;
            }
            if (ends_with(fname, ".auth.bin")) {
                if (!is_seed && collect_auth) snap.auth_names.push_back(fname.substr(0, fname.size() - 9));
                continue;
            }
            if (ends_with(fname, ".part.meta")) {
                if (!is_seed) {
                    snap.part_meta_names.insert(fname.substr(0, fname.size() - 10));
                }
                continue;
            }
            if (ends_with(fname, ".part")) {
                if (!is_seed) {
                    snap.part_names.insert(fname.substr(0, fname.size() - 5));
                }
                continue;
            }

            const uint64_t fsize = entry.file_size(st_ec);
            if (st_ec) { snap.scan_failed = true; continue; }
            const std::string full_path = dir_str + "/" + fname;

            if (is_seed) {
                snap.seed_ready.emplace(fname, ExtDirSnapshot::Entry{full_path, fsize, true});
            } else {
                snap.writable_ready.emplace(fname, ExtDirSnapshot::Entry{full_path, fsize, false});
            }
        }
        if (ec) snap.scan_failed = true;
    };

    scan_one(storage_dir, false);
    scan_one(seed_dir, true);
    return snap;
}

ExtReadHandle::~ExtReadHandle() {
#if defined(_WIN32)
    if (handle != nullptr) {
        CloseHandle(static_cast<HANDLE>(handle));
        handle = nullptr;
    }
#else
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
#endif
}

std::shared_ptr<ExtReadHandle> open_ext_read_handle(const std::string& os_path) {
#if defined(_WIN32)
    const std::wstring wide = fsutf8::wide_from_utf8(os_path);
    if (wide.empty()) return nullptr;
    HANDLE h = CreateFileW(wide.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return nullptr;
    auto rh = std::make_shared<ExtReadHandle>();
    rh->handle = h;
    return rh;
#else
    int fd = ::open(os_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return nullptr;
    auto rh = std::make_shared<ExtReadHandle>();
    rh->fd = fd;
    return rh;
#endif
}

bool pread_ext_handle(const ExtReadHandle& rh, uint64_t offset, uint8_t* dst, size_t len) {
    if (len == 0) return true;
    if (dst == nullptr) return false;
#if defined(_WIN32)
    HANDLE h = static_cast<HANDLE>(rh.handle);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return false;
    size_t done = 0;
    while (done < len) {
        OVERLAPPED ov{};
        const uint64_t cur = offset + done;
        ov.Offset     = static_cast<DWORD>(cur & 0xFFFFFFFFull);
        ov.OffsetHigh = static_cast<DWORD>((cur >> 32) & 0xFFFFFFFFull);
        const DWORD to_read = static_cast<DWORD>(std::min<size_t>(len - done, 0x40000000u));
        DWORD got = 0;
        if (!ReadFile(h, dst + done, to_read, &got, &ov) || got == 0) {
            return false;
        }
        done += got;
    }
    return true;
#else
    if (rh.fd < 0) return false;
    size_t done = 0;
    while (done < len) {
        const uint64_t pos = offset + done;
#if defined(__ANDROID__) || (defined(_FILE_OFFSET_BITS) && _FILE_OFFSET_BITS == 64)
        ssize_t n = ::pread64(rh.fd, dst + done, std::min<size_t>(len - done, 1u << 30), static_cast<off64_t>(pos));
#else
        ssize_t n = ::pread(rh.fd, dst + done, std::min<size_t>(len - done, 1u << 30), static_cast<off_t>(pos));
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
#endif
}

bool pread_ext_file(const std::string& os_path, uint64_t offset, uint8_t* dst, size_t len) {
    if (len == 0) return true;
    auto h = open_ext_read_handle(os_path);
    if (!h) return false;
    return pread_ext_handle(*h, offset, dst, len);
}

ExtPartWriter::~ExtPartWriter() {
    close();
}

bool ExtPartWriter::open(const std::string& part_path, bool truncate, int* out_errno) {
    close();
    const fs::path parent = fsutf8::path_from_utf8(part_path).parent_path();
    if (!parent.empty()) {
        if (!VolumeStore::create_directories_durable(fsutf8::utf8_from_path(parent))) {
            if (out_errno) *out_errno = EIO;
            return false;
        }
    }
#if defined(_WIN32)
    const std::wstring wide = fsutf8::wide_from_utf8(part_path);
    if (wide.empty()) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }
    const DWORD disp = truncate ? CREATE_ALWAYS : OPEN_ALWAYS;
    HANDLE h = CreateFileW(wide.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ,
                           nullptr, disp, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (out_errno) *out_errno = static_cast<int>(GetLastError());
        return false;
    }
    handle_ = h;
    return true;
#else
    int flags = O_RDWR | O_CREAT | O_CLOEXEC;
    if (truncate) flags |= O_TRUNC;
    int fd = ::open(part_path.c_str(), flags, 0644);
    if (fd < 0) {
        if (out_errno) *out_errno = errno;
        return false;
    }
    fd_ = fd;
    return true;
#endif
}

bool ExtPartWriter::write_at(uint64_t offset, const uint8_t* data, size_t len, int* out_errno) {
    if (len == 0) return true;
    if (data == nullptr) {
        if (out_errno) *out_errno = EINVAL;
        return false;
    }
#if defined(_WIN32)
    HANDLE h = static_cast<HANDLE>(handle_);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) {
        if (out_errno) *out_errno = EBADF;
        return false;
    }
    size_t done = 0;
    while (done < len) {
        OVERLAPPED ov{};
        const uint64_t cur = offset + done;
        ov.Offset     = static_cast<DWORD>(cur & 0xFFFFFFFFull);
        ov.OffsetHigh = static_cast<DWORD>((cur >> 32) & 0xFFFFFFFFull);
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 16u * 1024u * 1024u));
        DWORD written = 0;
        if (!WriteFile(h, data + done, chunk, &written, &ov) || written == 0) {
            if (out_errno) *out_errno = static_cast<int>(GetLastError());
            return false;
        }
        done += written;
    }
    return true;
#else
    if (fd_ < 0) {
        if (out_errno) *out_errno = EBADF;
        return false;
    }
    size_t done = 0;
    while (done < len) {
        const uint64_t pos = offset + done;
        const size_t chunk = std::min<size_t>(len - done, 16u * 1024u * 1024u);
#if defined(__ANDROID__) || (defined(_FILE_OFFSET_BITS) && _FILE_OFFSET_BITS == 64)
        ssize_t n = ::pwrite64(fd_, data + done, chunk, static_cast<off64_t>(pos));
#else
        ssize_t n = ::pwrite(fd_, data + done, chunk, static_cast<off_t>(pos));
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            if (out_errno) *out_errno = errno;
            return false;
        }
        if (n == 0) {
            if (out_errno) *out_errno = EIO;
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
#endif
}

bool ExtPartWriter::sync(int* out_errno) {
#if defined(_WIN32)
    HANDLE h = static_cast<HANDLE>(handle_);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return false;
    if (!FlushFileBuffers(h)) {
        if (out_errno) *out_errno = static_cast<int>(GetLastError());
        return false;
    }
    return true;
#else
    if (fd_ < 0) return false;
    int rc = 0;
    do { rc = ::fsync(fd_); } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        if (out_errno) *out_errno = errno;
        return false;
    }
    return true;
#endif
}

void ExtPartWriter::close() {
#if defined(_WIN32)
    if (handle_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = nullptr;
    }
#else
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
#endif
}

bool finalize_part_file(const std::string& part_path,
                        const std::string& final_path,
                        const std::string& meta_path,
                        uint64_t expected_raw_size,
                        int* out_errno) {
    if (!fsync_path_no_remove(part_path, out_errno)) return false;
    if (!verify_external_file_size(part_path, expected_raw_size)) {
        if (out_errno) *out_errno = EIO;
        return false;
    }
    if (!atomic_rename_no_remove(part_path, final_path, out_errno)) return false;
    const fs::path parent = fsutf8::path_from_utf8(final_path).parent_path();
    if (!parent.empty()) {
        if (!VolumeStore::fsync_directory(fsutf8::utf8_from_path(parent))) {
            if (out_errno) *out_errno = EIO;
            return false;
        }
    }
    std::error_code ec;
    fs::remove(fsutf8::path_from_utf8(meta_path), ec);
    if (!parent.empty()) {
        (void)VolumeStore::fsync_directory(fsutf8::utf8_from_path(parent));
    }
    return true;
}

bool create_empty_external_file(const std::string& storage_dir,
                                const std::string& ext_name,
                                int* out_errno) {
    const std::string dir = ext_dir_path(storage_dir);
    if (!VolumeStore::create_directories_durable(dir)) {
        if (out_errno) *out_errno = EIO;
        return false;
    }
    const std::string dst = ext_file_path(storage_dir, ext_name);
    if (!VolumeStore::atomic_write_file(dst, nullptr, 0)) {
        if (out_errno) *out_errno = EIO;
        return false;
    }
    std::error_code ec;
    fs::remove(fsutf8::path_from_utf8(ext_part_path(storage_dir, ext_name)), ec);
    ec.clear();
    fs::remove(fsutf8::path_from_utf8(ext_meta_path(storage_dir, ext_name)), ec);
    return true;
}

bool verify_external_file_size(const std::string& os_path, uint64_t expected_size) {
    std::error_code ec;
    const fs::path p = fsutf8::path_from_utf8(os_path);
    if (!fs::is_regular_file(p, ec) || ec) return false;
    const uint64_t sz = fs::file_size(p, ec);
    return !ec && sz == expected_size;
}

bool try_remove_ext_file(const std::string& os_path,
                         uint64_t* out_reclaimed_bytes,
                         bool* out_busy_skipped) {
    if (out_reclaimed_bytes) *out_reclaimed_bytes = 0;
    if (out_busy_skipped) *out_busy_skipped = false;

    const fs::path p = fsutf8::path_from_utf8(os_path);
    std::error_code sz_ec;
    uint64_t fsize = 0;
    if (fs::is_regular_file(p, sz_ec) && !sz_ec) {
        fsize = fs::file_size(p, sz_ec);
        if (sz_ec) fsize = 0;
    }

#if defined(_WIN32)
    const std::wstring wide = fsutf8::wide_from_utf8(os_path);
    if (wide.empty()) return false;
    if (DeleteFileW(wide.c_str()) != FALSE) {
        if (out_reclaimed_bytes) *out_reclaimed_bytes = fsize;
        return true;
    }
    const DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
        return true;
    }
    if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION ||
        err == ERROR_LOCK_VIOLATION) {
        if (out_busy_skipped) *out_busy_skipped = true;
    }
    return false;
#else
    if (::unlink(os_path.c_str()) == 0) {
        if (out_reclaimed_bytes) *out_reclaimed_bytes = fsize;
        return true;
    }
    if (errno == ENOENT) return true;
    if (errno == EACCES || errno == EBUSY || errno == EPERM) {
        if (out_busy_skipped) *out_busy_skipped = true;
    }
    return false;
#endif
}

} // namespace extstore
} // namespace casvfs
