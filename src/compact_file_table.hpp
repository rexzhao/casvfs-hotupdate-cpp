#pragma once

#include "casvfs/crypto.hpp"
#include "casvfs/types.hpp"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace casvfs {

// Compact intermediate representation of a decrypted envelope, avoiding per-file heap allocations
// (250k FileEntry/string/vector nodes) during mount and rebuild.
struct CompactEnvelopeData {
    FileId first_file_id = kInvalidFileId;
    bool stores_paths = true;
    Hash32 path_hash{};
    FileId id(uint32_t i) const noexcept {
        return first_file_id == kInvalidFileId ? kInvalidFileId : first_file_id + i;
    }
    struct RawChunkRef {
        uint32_t plan_pos = 0;
        uint32_t raw_len  = 0;
        uint8_t  flags    = 0;
    };
    struct RawFile {
        uint32_t path_off    = 0;
        uint32_t path_len    = 0;
        uint64_t raw_size    = 0;
        uint32_t tag_begin   = 0;
        uint16_t tag_count   = 0;
        uint32_t chunk_begin = 0;
        uint32_t chunk_count = 0;
    };

    uint32_t                   key_id = 0;
    Key32                      content_key{};
    std::vector<std::string>   tag_names;
    std::string                path_arena;
    std::vector<uint16_t>      tag_indices;
    std::vector<RawChunkRef>   chunks;
    std::vector<RawFile>       files;
    // Non-owning pointers into the owning Manifest (valid while the Manifest lives).
    const std::vector<DownloadPlanEntry>* download_plan = nullptr;
    const std::vector<PackVolumeEntry>*   pack_table    = nullptr;

    std::string_view file_path(const RawFile& f) const noexcept {
        return std::string_view(path_arena.data() + f.path_off, f.path_len);
    }
};

// Opens an envelope directly into CompactEnvelopeData with identical authentication and validation
// rules to open_envelope(). Implemented in src/manifest.cpp.
bool open_envelope_compact(const ManifestEnvelope& env,
                           const Key32& key,
                           const std::string& expected_aad,
                           CompactEnvelopeData& out);

// Opens a CMNF fmt 13 EnvelopeShard directly into CompactEnvelopeData, setting download_plan and
// pack_table pointers to point into `shard` / `pack_table`. Implemented in src/manifest.cpp.
bool open_shard_compact(const EnvelopeShard& shard,
                        const std::vector<PackVolumeEntry>& pack_table,
                        const Key32& key,
                        CompactEnvelopeData& out);

// Streams canonical envelope content hash directly from CompactEnvelopeData slices without
// materializing FileEntry vectors or a giant contiguous byte buffer. Implemented in src/manifest.cpp.
// Incremental form of the same canonical digest for already ordered shards.
struct CompactContentHasher {
    Blake3Hasher hash;
    std::vector<std::string_view> tags;
    CompactContentHasher(uint32_t key_id, uint64_t count);
    void append(const CompactEnvelopeData& env, uint32_t file_idx);
};

struct CompactFileRef {
    const CompactEnvelopeData* env = nullptr;
    uint32_t                   file_idx = 0;
};
Hash32 compute_compact_envelope_content_hash(uint32_t key_id,
                                             const std::vector<CompactFileRef>& entries);

// Front-coded sorted path store (P1): groups sorted paths into blocks of 16.
//
// Entry 0 of each block is stored verbatim (allowing binary search across block heads without
// decoding); entries 1..15 store varint(lcp) + varint(suffix_len) + suffix bytes.
// For 249,389 real game paths (10.81 MB raw), this shrinks paths + index to ~2.95 MB with zero
// hash table overhead and keeps list_files() natively sorted.
class FrontCodedPaths {
public:
    static constexpr uint32_t kBlockSize = 16u;
    static constexpr uint32_t kNotFound  = 0xFFFFFFFFu;

    uint32_t size() const noexcept { return count_; }
    bool empty() const noexcept { return count_ == 0; }

    void clear() {
        count_ = 0;
        std::vector<uint32_t>().swap(block_offsets_);
        std::vector<uint8_t>().swap(data_);
    }

    void build(const std::vector<std::string_view>& sorted_paths) {
        clear();
        count_ = static_cast<uint32_t>(sorted_paths.size());
        if (count_ == 0) return;

        const uint32_t num_blocks = (count_ + kBlockSize - 1u) / kBlockSize;
        block_offsets_.reserve(num_blocks);
        // Heuristic reserve: ~16 bytes/path for typical game paths.
        data_.reserve(sorted_paths.size() * 16u);

        std::string_view prev;
        for (uint32_t i = 0; i < count_; ++i) {
            const std::string_view cur = sorted_paths[i];
            if ((i & (kBlockSize - 1u)) == 0u) {
                block_offsets_.push_back(static_cast<uint32_t>(data_.size()));
                write_varint(data_, static_cast<uint32_t>(cur.size()));
                append_bytes(data_, cur.data(), cur.size());
            } else {
                const size_t min_len = std::min(prev.size(), cur.size());
                size_t lcp = 0;
                while (lcp < min_len && prev[lcp] == cur[lcp]) ++lcp;
                const size_t suffix_len = cur.size() - lcp;
                write_varint(data_, static_cast<uint32_t>(lcp));
                write_varint(data_, static_cast<uint32_t>(suffix_len));
                append_bytes(data_, cur.data() + lcp, suffix_len);
            }
            prev = cur;
        }
        block_offsets_.shrink_to_fit();
        data_.shrink_to_fit();
    }

    uint32_t find(std::string_view target) const noexcept {
        if (count_ == 0) return kNotFound;
        const uint32_t num_blocks = static_cast<uint32_t>(block_offsets_.size());

        // Find the last block whose first path <= target.
        uint32_t lo = 0;
        uint32_t hi = num_blocks;
        while (lo < hi) {
            const uint32_t mid = lo + ((hi - lo) >> 1);
            const std::string_view head = block_head_view(mid);
            const int cmp = compare_sv(head, target);
            if (cmp == 0) return mid * kBlockSize;
            if (cmp < 0) lo = mid + 1u;
            else hi = mid;
        }
        if (lo == 0) return kNotFound;
        const uint32_t block = lo - 1u;

        // Scan within the single block (at most 16 entries, ~200 B in L1 cache).
        size_t pos = block_offsets_[block];
        const uint32_t first_idx = block * kBlockSize;
        const uint32_t block_end = std::min<uint32_t>(count_, first_idx + kBlockSize);

        char stack_buf[512];
        std::string heap_buf;
        bool use_heap = false;
        size_t cur_len = 0;

        // Entry 0 of the block (we already know head < target).
        const uint32_t head_len = read_varint(pos);
        {
            cur_len = head_len;
            char* dst = stack_buf;
            if (head_len > sizeof(stack_buf)) {
                heap_buf.resize(head_len);
                use_heap = true;
                dst = &heap_buf[0];
            }
            if (head_len > 0) std::memcpy(dst, data_.data() + pos, head_len);
            pos += head_len;
        }
        for (uint32_t idx = first_idx + 1u; idx < block_end; ++idx) {
            const uint32_t lcp = read_varint(pos);
            const uint32_t suf = read_varint(pos);
            const size_t next_len = static_cast<size_t>(lcp) + static_cast<size_t>(suf);
            // If switching from stack_buf to heap_buf, preserve the LCP prefix.
            if (!use_heap && next_len > sizeof(stack_buf)) {
                heap_buf.assign(stack_buf, lcp);
                use_heap = true;
            }
            char* dst = nullptr;
            if (!use_heap) {
                dst = stack_buf;
            } else {
                heap_buf.resize(next_len);
                dst = next_len > 0 ? &heap_buf[0] : stack_buf;
            }
            cur_len = next_len;
            if (suf > 0) std::memcpy(dst + lcp, data_.data() + pos, suf);
            pos += suf;

            const int cmp = compare_sv(std::string_view(dst, cur_len), target);
            if (cmp == 0) return idx;
            if (cmp > 0) return kNotFound;
        }
        return kNotFound;
    }

    std::string get_path(uint32_t file_idx) const {
        if (file_idx >= count_) return {};
        const uint32_t block = file_idx / kBlockSize;
        const uint32_t offset_in_block = file_idx % kBlockSize;
        size_t pos = block_offsets_[block];

        const uint32_t head_len = read_varint(pos);
        std::string cur(reinterpret_cast<const char*>(data_.data() + pos), head_len);
        pos += head_len;
        for (uint32_t j = 1u; j <= offset_in_block; ++j) {
            const uint32_t lcp = read_varint(pos);
            const uint32_t suf = read_varint(pos);
            cur.resize(lcp);
            if (suf > 0) {
                cur.append(reinterpret_cast<const char*>(data_.data() + pos), suf);
                pos += suf;
            }
        }
        return cur;
    }

    // Invokes fn(uint32_t file_idx, std::string_view path) in strictly ascending path order.
    template <typename Fn>
    void for_each_path(Fn&& fn) const {
        const uint32_t num_blocks = static_cast<uint32_t>(block_offsets_.size());
        std::string cur;
        cur.reserve(256);
        for (uint32_t b = 0; b < num_blocks; ++b) {
            size_t pos = block_offsets_[b];
            const uint32_t first_idx = b * kBlockSize;
            const uint32_t block_end = std::min<uint32_t>(count_, first_idx + kBlockSize);

            const uint32_t head_len = read_varint(pos);
            cur.assign(reinterpret_cast<const char*>(data_.data() + pos), head_len);
            pos += head_len;
            fn(first_idx, std::string_view(cur));

            for (uint32_t idx = first_idx + 1u; idx < block_end; ++idx) {
                const uint32_t lcp = read_varint(pos);
                const uint32_t suf = read_varint(pos);
                cur.resize(lcp);
                if (suf > 0) {
                    cur.append(reinterpret_cast<const char*>(data_.data() + pos), suf);
                    pos += suf;
                }
                fn(idx, std::string_view(cur));
            }
        }
    }

private:
    static int compare_sv(std::string_view a, std::string_view b) noexcept {
        const size_t n = std::min(a.size(), b.size());
        if (n > 0) {
            const int r = std::memcmp(a.data(), b.data(), n);
            if (r != 0) return r;
        }
        if (a.size() < b.size()) return -1;
        if (a.size() > b.size()) return 1;
        return 0;
    }

    static void write_varint(std::vector<uint8_t>& out, uint32_t v) {
        while (v >= 0x80u) {
            out.push_back(static_cast<uint8_t>((v & 0x7Fu) | 0x80u));
            v >>= 7;
        }
        out.push_back(static_cast<uint8_t>(v));
    }

    static void append_bytes(std::vector<uint8_t>& out, const char* p, size_t n) {
        if (n == 0) return;
        const auto* b = reinterpret_cast<const uint8_t*>(p);
        out.insert(out.end(), b, b + n);
    }

    uint32_t read_varint(size_t& pos) const noexcept {
        uint32_t result = 0;
        unsigned shift = 0;
        for (;;) {
            const uint8_t b = data_[pos++];
            result |= static_cast<uint32_t>(b & 0x7Fu) << shift;
            if ((b & 0x80u) == 0u) return result;
            shift += 7;
        }
    }

    std::string_view block_head_view(uint32_t block) const noexcept {
        size_t pos = block_offsets_[block];
        const uint32_t len = read_varint(pos);
        return std::string_view(reinterpret_cast<const char*>(data_.data() + pos), len);
    }

    uint32_t              count_ = 0;
    std::vector<uint32_t> block_offsets_;
    std::vector<uint8_t>  data_;
};

// Interned multi-tag store: maps each unique tag string to a uint16_t tag_id, and each unique
// sorted combination of tag_ids to a tag_set_id. Each file stores only 2 bytes (uint16_t),
// regardless of whether it carries 1 tag or 10 tags.
class CompactTagStore {
public:
    static constexpr uint16_t kOverflowTagSet = 0xFFFFu;
    // Distinct tag names a single mounted manifest may carry. The full 16-bit range is reachable
    // (0 is a valid id), so the cap is 65536 and the check is on the count, not on the id.
    static constexpr size_t kMaxTagNames = 65536u;

    void clear() {
        std::vector<std::string>().swap(tag_names_);
        tag_name_to_id_.clear();
        std::vector<uint16_t>().swap(tag_set_pool_);
        std::vector<uint32_t>().swap(tag_set_offsets_);
        file_tag_set_overflow_.clear();
    }

    void shrink_to_fit() {
        tag_names_.shrink_to_fit();
        tag_set_pool_.shrink_to_fit();
        tag_set_offsets_.shrink_to_fit();
    }

    size_t tag_set_count() const noexcept {
        return tag_set_offsets_.empty() ? 0 : (tag_set_offsets_.size() - 1);
    }

    // Returns false when the table is full instead of wrapping to id 0.
    //
    // Tag ids are 16-bit on the wire and every shard's table is folded into this one when a
    // manifest is mounted, so a release with 65536 distinct tags used to hand the 65536th file the
    // id 0 - the same id as the first tag, with no error anywhere. The file's tags then silently
    // became some other file's tags.
    bool intern_tag(const std::string& tag, uint16_t& out_id) {
        auto it = tag_name_to_id_.find(tag);
        if (it != tag_name_to_id_.end()) {
            out_id = it->second;
            return true;
        }
        if (tag_names_.size() >= kMaxTagNames) return false;
        out_id = static_cast<uint16_t>(tag_names_.size());
        tag_names_.push_back(tag);
        tag_name_to_id_.emplace(tag, out_id);
        return true;
    }

    struct Builder {
        CompactTagStore& store;
        struct SetKeyHash {
            size_t operator()(const std::vector<uint16_t>& v) const noexcept {
                size_t h = v.size();
                for (uint16_t x : v) {
                    h ^= static_cast<size_t>(x) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
                }
                return h;
            }
        };
        std::unordered_map<std::vector<uint16_t>, uint32_t, SetKeyHash> set_dedup;

        explicit Builder(CompactTagStore& s) : store(s) {
            store.clear();
            store.tag_set_offsets_.push_back(0);
        }

        // Registers a file's tag set (empty is normalized to {kDefaultTag}) and returns the
        // 16-bit tag_set_id (recording into overflow map if >= 65535 distinct sets exist).
        // False when the tag table is full; see intern_tag().
        bool assign_file_tags(uint32_t file_idx, std::vector<uint16_t>& tag_ids,
                              uint16_t& out_set_id) {
            if (tag_ids.empty()) {
                uint16_t default_id = 0;
                if (!store.intern_tag(kDefaultTag, default_id)) return false;
                tag_ids.push_back(default_id);
            } else if (tag_ids.size() > 1) {
                std::sort(tag_ids.begin(), tag_ids.end());
                tag_ids.erase(std::unique(tag_ids.begin(), tag_ids.end()), tag_ids.end());
            }
            auto it = set_dedup.find(tag_ids);
            uint32_t set_id = 0;
            if (it != set_dedup.end()) {
                set_id = it->second;
            } else {
                set_id = static_cast<uint32_t>(store.tag_set_offsets_.size() - 1);
                store.tag_set_pool_.insert(store.tag_set_pool_.end(), tag_ids.begin(), tag_ids.end());
                store.tag_set_offsets_.push_back(static_cast<uint32_t>(store.tag_set_pool_.size()));
                set_dedup.emplace(tag_ids, set_id);
            }
            if (set_id < kOverflowTagSet) {
                out_set_id = static_cast<uint16_t>(set_id);
                return true;
            }
            store.file_tag_set_overflow_[file_idx] = set_id;
            out_set_id = kOverflowTagSet;
            return true;
        }
    };

    uint32_t resolve_set_id(uint32_t file_idx, uint16_t stored_id) const noexcept {
        if (stored_id != kOverflowTagSet) return stored_id;
        const auto it = file_tag_set_overflow_.find(file_idx);
        return it == file_tag_set_overflow_.end() ? 0u : it->second;
    }

    std::vector<std::string> get_tags(uint32_t file_idx, uint16_t stored_id) const {
        if (tag_set_offsets_.size() < 2) return {};
        const uint32_t sid = resolve_set_id(file_idx, stored_id);
        if (sid + 1 >= tag_set_offsets_.size()) return {};
        const uint32_t begin = tag_set_offsets_[sid];
        const uint32_t end   = tag_set_offsets_[sid + 1];
        std::vector<std::string> out;
        out.reserve(end - begin);
        for (uint32_t i = begin; i < end; ++i) {
            out.push_back(tag_names_[tag_set_pool_[i]]);
        }
        return out;
    }

    // Returns a lookup table indexed by tag_set_id: 1 if that set contains `tag`.
    std::vector<uint8_t> build_single_tag_mask(const std::string& tag) const {
        const size_t nsets = tag_set_count();
        std::vector<uint8_t> mask(nsets, 0u);
        const auto it = tag_name_to_id_.find(tag);
        if (it == tag_name_to_id_.end()) return mask;
        const uint16_t target_id = it->second;
        for (size_t s = 0; s < nsets; ++s) {
            const uint32_t begin = tag_set_offsets_[s];
            const uint32_t end   = tag_set_offsets_[s + 1];
            for (uint32_t i = begin; i < end; ++i) {
                if (tag_set_pool_[i] == target_id) {
                    mask[s] = 1u;
                    break;
                }
            }
        }
        return mask;
    }

    // Precomputes SyncFilter tag-matching per tag_set_id (excluding explicit virtual_paths, which
    // are checked separately).
    std::vector<uint8_t> build_filter_mask(const std::unordered_set<std::string>& include_tags,
                                           const std::unordered_set<std::string>& exclude_tags,
                                           bool all,
                                           bool exclude_only) const {
        const size_t nsets = tag_set_count();
        std::vector<uint8_t> mask(nsets, all ? 1u : 0u);
        if (all) return mask;

        std::vector<uint8_t> tag_inc(tag_names_.size(), 0u);
        std::vector<uint8_t> tag_exc(tag_names_.size(), 0u);
        for (const auto& t : include_tags) {
            const auto it = tag_name_to_id_.find(t);
            if (it != tag_name_to_id_.end()) tag_inc[it->second] = 1u;
        }
        for (const auto& t : exclude_tags) {
            const auto it = tag_name_to_id_.find(t);
            if (it != tag_name_to_id_.end()) tag_exc[it->second] = 1u;
        }

        for (size_t s = 0; s < nsets; ++s) {
            const uint32_t begin = tag_set_offsets_[s];
            const uint32_t end   = tag_set_offsets_[s + 1];
            bool excluded = false;
            bool included = false;
            for (uint32_t i = begin; i < end; ++i) {
                const uint16_t tid = tag_set_pool_[i];
                if (tag_exc[tid]) {
                    excluded = true;
                    break;
                }
                if (tag_inc[tid]) included = true;
            }
            if (excluded) {
                mask[s] = 0u;
            } else if (!include_tags.empty()) {
                mask[s] = included ? 1u : 0u;
            } else {
                mask[s] = exclude_only ? 1u : 0u;
            }
        }
        return mask;
    }

private:
    std::vector<std::string>                tag_names_;
    std::unordered_map<std::string, uint16_t> tag_name_to_id_;
    std::vector<uint16_t>                   tag_set_pool_;
    std::vector<uint32_t>                   tag_set_offsets_;
    std::unordered_map<uint32_t, uint32_t>  file_tag_set_overflow_;
};

// Offset within a 256 MiB segment (28), stored length (22), segment slot (12),
// seed and presence bits. Segment IDs are local to a snapshot, including after GC.
struct CompactChunkLoc {
    static constexpr uint64_t kPresentBit = uint64_t{1} << 63;
    static constexpr uint64_t kSeedBit = uint64_t{1} << 62;
    static constexpr uint32_t kOverflow = 4095;
    static constexpr uint32_t kOffsetMask = (1u << 28) - 1;
    static constexpr uint32_t kLengthMask = (1u << 22) - 1;
    uint64_t bits = 0;

    bool is_present() const noexcept { return (bits & kPresentBit) != 0; }
    bool is_seed() const noexcept { return (bits & kSeedBit) != 0; }
    uint32_t segment() const noexcept { return (bits >> 50) & kOverflow; }
    uint32_t length() const noexcept { return (bits >> 28) & kLengthMask; }
    void mark_missing() noexcept { bits &= ~kPresentBit; }
};
static_assert(sizeof(CompactChunkLoc) == 8, "CompactChunkLoc must be 8 bytes");

struct OverflowChunkLoc {
    uint64_t offset;
    uint32_t vol_id;
    uint32_t comp_len;
};

// 8-byte compact chunk reference for multi-chunk files (no Hash32, no raw_offset, no comp_len).
struct CompactChunkRef {
    static constexpr uint32_t kMissingBit     = 0x80000000u;
    static constexpr uint32_t kRawLenMask     = 0x07FFFFFFu; // 27 bits (128 MiB > kMaxChunkRawBytes 64 MiB)
    static constexpr uint32_t kFlagsShift     = 27u;

    uint32_t loc_or_missing    = 0;
    uint32_t raw_len_and_flags = 0;

    bool is_missing_ref() const noexcept { return (loc_or_missing & kMissingBit) != 0; }
    uint32_t index() const noexcept { return loc_or_missing & ~kMissingBit; }
    uint32_t raw_len() const noexcept { return raw_len_and_flags & kRawLenMask; }
    uint8_t flags() const noexcept { return static_cast<uint8_t>(raw_len_and_flags >> kFlagsShift); }

    static CompactChunkRef make(uint32_t loc_or_miss, uint32_t rlen, uint8_t flg) noexcept {
        CompactChunkRef r{};
        r.loc_or_missing    = loc_or_miss;
        r.raw_len_and_flags = (rlen & kRawLenMask) | (static_cast<uint32_t>(flg) << kFlagsShift);
        return r;
    }
};
static_assert(sizeof(CompactChunkRef) == 8, "CompactChunkRef must be 8 bytes");

// 12-byte compact file record. 83%+ of files are single-chunk and inline their chunk reference
// directly inside chunk_or_span + raw_size_lo + single_flags, avoiding multi_spans_/multi_chunks_.
struct CompactFileRecord {
    static constexpr uint32_t kEmptyChunks      = 0xFFFFFFFFu;
    static constexpr uint16_t kSingleChunkBit   = 1u << 15;
    static constexpr uint16_t kSingleFlagsShift = 12u;
    static constexpr uint16_t kSingleFlagsMask  = 0x07u;
    static constexpr uint16_t kKeySlotShift     = 8u;
    static constexpr uint16_t kKeySlotMask      = 0x0Fu; // 0..14 inline, 15 = overflow
    static constexpr uint16_t kRawSizeHiMask    = 0xFFu; // 0..254 inline (~1 TiB), 255 = overflow

    uint32_t chunk_or_span = kEmptyChunks;
    uint32_t raw_size_lo   = 0;
    uint16_t tag_set_id    = 0;
    uint16_t meta          = 0;

    bool is_single_chunk() const noexcept { return (meta & kSingleChunkBit) != 0; }
    bool is_empty_file() const noexcept { return !is_single_chunk() && chunk_or_span == kEmptyChunks; }
    uint8_t single_flags() const noexcept {
        return static_cast<uint8_t>((meta >> kSingleFlagsShift) & kSingleFlagsMask);
    }
    uint8_t key_slot_inline() const noexcept {
        return static_cast<uint8_t>((meta >> kKeySlotShift) & kKeySlotMask);
    }
    uint8_t raw_size_hi() const noexcept { return static_cast<uint8_t>(meta & kRawSizeHiMask); }
};
static_assert(sizeof(CompactFileRecord) == 12, "CompactFileRecord must be 12 bytes");

// Runtime immutable file table snapshot held by CasVfs.
struct FileTableSnapshot {
    Hash32 mapping_hash{};
    // The common all-unlocked, ordinal-ordered layout needs neither indirection.
    bool has_ids = false;
    std::vector<FileId> index_to_id;
    std::vector<uint32_t> id_to_index;

    uint32_t index_of(FileId id) const noexcept {
        if (!has_ids) return kInvalidFileId;
        if (!id_to_index.empty()) return id < id_to_index.size() ? id_to_index[id] : kInvalidFileId;
        return id < files.size() ? id : kInvalidFileId;
    }
    FileId file_id(uint32_t index) const noexcept {
        if (!has_ids || index >= files.size()) return kInvalidFileId;
        return index_to_id.empty() ? index : index_to_id[index];
    }
    FrontCodedPaths                    paths;
    std::vector<CompactFileRecord>     files;
    std::vector<uint32_t>              multi_spans;
    std::vector<CompactChunkRef>       multi_chunks;
    std::vector<CompactChunkLoc>       chunk_locs;
    std::vector<uint32_t>              missing_slots;
    std::vector<Key32>                 envelope_content_keys;
    std::vector<uint32_t>              envelope_key_ids;
    CompactTagStore                    tags;

    ~FileTableSnapshot() {
        for (auto& k : envelope_content_keys) {
            secure_zero(k.data(), k.size());
        }
    }

    // Empty for all normal datasets; used only for extreme edge cases (>1 TiB file, >15 keys, etc.).
    std::unordered_map<uint32_t, uint64_t>         raw_size_overflow;
    std::unordered_map<uint32_t, uint32_t>         key_slot_overflow;
    std::unordered_map<uint32_t, OverflowChunkLoc> loc_overflow;
    // A segment stores vol_id in its upper half and offset >> 28 in its lower half.
    std::vector<uint64_t> segments;
    std::unordered_map<uint64_t, uint32_t> segment_ids;

    // Sparse table of files backed by physical plaintext files under <storage_dir>/ext/ or
    // <seed_dir>/ext/. Empty (0 bytes) when no external files are present.
    struct ExternalFileMeta {
        std::string           ext_name;
        std::string           os_path;
        bool                  is_seed = false;
        std::vector<ChunkRef> chunks;
    };
    std::unordered_map<uint32_t, ExternalFileMeta> external_files;

    uint64_t table_generation   = 0;
    uint64_t bound_commit_epoch = 0;
    uint64_t bound_ext_epoch    = 0;
    bool     has_missing_chunks = false;

    // A missing slot starts as a byte length. On delivery the high bit marks a
    // location index, shared by all references and stable across GC and redownload.
    static_assert(kMaxChunkCipherBytes < CompactChunkRef::kMissingBit);
    // Returns true if mapped to `chunk_locs[out_loc_idx]` (caller still checks is_present());
    // returns false if still missing and writes its compressed byte length to `out_missing_comp_len`.
    bool resolve_chunk_slot(uint32_t loc_or_missing,
                            uint32_t& out_loc_idx,
                            uint32_t& out_missing_comp_len) const noexcept {
        if ((loc_or_missing & CompactChunkRef::kMissingBit) == 0) {
            out_loc_idx = loc_or_missing;
            return true;
        }
        const uint32_t midx = loc_or_missing & ~CompactChunkRef::kMissingBit;
        const auto value = missing_slots[midx];
        if (value & CompactChunkRef::kMissingBit) {
            out_loc_idx = value & ~CompactChunkRef::kMissingBit;
            return true;
        }
        out_missing_comp_len = value;
        return false;
    }

    uint64_t file_raw_size(uint32_t file_idx) const noexcept {
        const auto& rec = files[file_idx];
        const uint8_t hi = rec.raw_size_hi();
        if (hi != CompactFileRecord::kRawSizeHiMask) {
            return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(rec.raw_size_lo);
        }
        const auto it = raw_size_overflow.find(file_idx);
        return it == raw_size_overflow.end() ? 0ull : it->second;
    }

    uint32_t file_key_slot(uint32_t file_idx) const noexcept {
        const auto& rec = files[file_idx];
        uint32_t slot = rec.key_slot_inline();
        if (slot == CompactFileRecord::kKeySlotMask) {
            const auto it = key_slot_overflow.find(file_idx);
            slot = it == key_slot_overflow.end() ? 0u : it->second;
        }
        return slot;
    }

    const Key32& file_content_key(uint32_t file_idx) const noexcept {
        return envelope_content_keys[file_key_slot(file_idx)];
    }

    uint32_t file_key_id(uint32_t file_idx) const noexcept {
        return envelope_key_ids[file_key_slot(file_idx)];
    }

    void resolve_loc(uint32_t loc_idx, bool& present, bool& is_seed,
                     uint32_t& vol_id, uint64_t& offset, uint32_t& comp_len) const noexcept {
        const auto& cl = chunk_locs[loc_idx];
        present = cl.is_present();
        is_seed = cl.is_seed();
        if (cl.segment() == CompactChunkLoc::kOverflow) {
            const auto& loc = loc_overflow.at(loc_idx);
            vol_id = loc.vol_id;
            offset = loc.offset;
            comp_len = loc.comp_len;
        } else {
            const auto segment = segments[cl.segment()];
            vol_id = static_cast<uint32_t>(segment >> 32);
            offset = (uint64_t{static_cast<uint32_t>(segment)} << 28) |
                     (cl.bits & CompactChunkLoc::kOffsetMask);
            comp_len = cl.length();
        }
    }

    uint32_t stored_length(uint32_t idx) const {
        const auto& loc = chunk_locs[idx];
        return loc.segment() == CompactChunkLoc::kOverflow ? loc_overflow.at(idx).comp_len
                                                           : loc.length();
    }

    void set_loc(uint32_t loc_idx, bool present, bool is_seed,
                 uint32_t vol_id, uint64_t offset, uint32_t comp_len) {
        using Loc = CompactChunkLoc;
        auto& cl = chunk_locs[loc_idx];
        uint32_t slot = Loc::kOverflow;
        if (comp_len <= Loc::kLengthMask && (offset >> 28) <= UINT32_MAX) {
            const uint64_t segment = (uint64_t{vol_id} << 32) | (offset >> 28);
            const auto it = segment_ids.find(segment);
            if (it != segment_ids.end()) {
                slot = it->second;
            } else if (segments.size() < Loc::kOverflow) {
                slot = static_cast<uint32_t>(segments.size());
                segments.push_back(segment);
                segment_ids.emplace(segment, slot);
            }
        }
        if (slot == Loc::kOverflow) {
            loc_overflow[loc_idx] = {offset, vol_id, comp_len};
        } else if (cl.segment() == Loc::kOverflow) {
            loc_overflow.erase(loc_idx);
        }
        cl.bits = (present ? Loc::kPresentBit : 0) | (is_seed ? Loc::kSeedBit : 0) |
                  (uint64_t{slot} << 50) | (uint64_t{comp_len & Loc::kLengthMask} << 28) |
                  (offset & Loc::kOffsetMask);
    }

    void bind_download(uint32_t slot, bool seed, const IndexRecord& rec) {
        uint32_t loc = 0, len = 0;
        if (!resolve_chunk_slot(slot, loc, len)) {
            loc = static_cast<uint32_t>(chunk_locs.size());
            chunk_locs.emplace_back();
            set_loc(loc, true, seed, rec.vol_id, rec.offset, rec.comp_len);
            missing_slots[slot & ~CompactChunkRef::kMissingBit] = loc | CompactChunkRef::kMissingBit;
        } else if (loc < chunk_locs.size()) {
            set_loc(loc, true, seed, rec.vol_id, rec.offset, rec.comp_len);
        }
    }
};

// Heap box allocated ONLY for currently open VirtualFileHandles (0 bytes for unopened files).
// Exposed as std::shared_ptr<const FileEntry> via the aliasing constructor so copying or
// resetting VirtualFileHandle::entry controls this box's exact lifetime for GC pinning.
struct OpenEntryBox {
    struct ChunkState {
        bool     present    = false;
        bool     is_seed    = false;
        uint32_t vol_id     = 0;
        uint64_t offset     = 0;
        uint32_t comp_len   = 0;
        uint32_t raw_len    = 0;
        uint8_t  flags      = 0;
        uint64_t raw_offset = 0;
    };

    FileEntry               entry;
    std::vector<ChunkState> chunks;
    uint64_t                bound_commit_epoch = 0;
    uint64_t                view_epoch         = 0;
    uint32_t                key_id             = 0;
    uint64_t                    key_epoch          = 0;
    bool                        has_key_id         = false;
    bool                        is_external        = false;
    bool                        invalidated        = false;
    std::string                 ext_name;
    std::string                 ext_os_path;
    std::shared_ptr<const void> ext_read_handle;

    ~OpenEntryBox() {
        secure_zero(entry.content_key.data(), entry.content_key.size());
    }
};

struct TargetPlanCache;

// Keyless merged CMNF fmt 13 Manifest (and canonical serialized bytes) cached on casvfs_target_t
// so plan_build, casvfs_target_manifest (two-call idiom), and activate_target_persist reuse a
// single keyless patch-chain merge. Manifest and bytes are immutable once published.
struct ResolvedTargetCache {
    Hash32               base_digest{};
    uint32_t             base_version     = 0;
    uint32_t             tip_version      = 0;
    size_t               shard_count      = 0;
    size_t               patch_count      = 0;
    // C targets alias their owned base here. Stack-owned C++ targets and patch merges
    // have their own snapshot. Serializing a snapshot never changes its address.
    std::shared_ptr<const Manifest> merged_manifest;
    std::vector<uint8_t> merged_bytes;
    Hash32               merged_hash{};
    bool                 has_merged_bytes = false;

    // The plan pins this snapshot. The reverse link must not extend the lifetime of
    // decrypted data or form an ownership cycle.
    void remember_plan(const std::shared_ptr<const TargetPlanCache>& decoded) const {
        std::lock_guard<std::mutex> lock(plan_mu);
        plan = decoded;
    }
    std::shared_ptr<const TargetPlanCache> decoded_plan() const {
        std::lock_guard<std::mutex> lock(plan_mu);
        return plan.lock();
    }

private:
    mutable std::mutex plan_mu;
    mutable std::weak_ptr<const TargetPlanCache> plan;
};

// Reusable decoded file table cached on casvfs_target_t during an active update/streaming window.
// Built lazily on the first casvfs_plan_build() for a target, validated against the keyring digest
// on every reuse, and discarded on casvfs_target_add_patch / casvfs_target_release_cache / destroy.
struct TargetPlanCache {
    struct MergedEntry {
        uint32_t env_idx  = 0;
        uint32_t file_idx = 0;
    };

    uint32_t                                   base_version = 0;
    uint32_t                                   tip_version  = 0;
    size_t                                     shard_count  = 0;
    size_t                                     patch_count  = 0;
    Hash32                                     keyring_digest{};
    // Shared immutable keyless-merged CMNF fmt 13 Manifest so `envelopes[*].download_plan` and
    // `envelopes[*].pack_table` pointers remain valid for the lifetime of this cache without
    // duplicating `merged_manifest` across plan, manifest export, and activation.
    std::shared_ptr<const ResolvedTargetCache> resolved;
    // A single-shard query can serve nearby IDs but never a full activation.
    FileId                                    first_id = kInvalidFileId;
    uint32_t                                  id_count = 0;
    std::vector<CompactEnvelopeData>           envelopes;
    // All unlocked files in `resolved->merged_manifest`, sorted strictly ascending by virtual_path.
    std::vector<MergedEntry>                   sorted_files;

    const Manifest& merged_manifest() const noexcept { return *resolved->merged_manifest; }

    std::string_view entry_path(const MergedEntry& me) const noexcept {
        const auto& env = envelopes[me.env_idx];
        return env.file_path(env.files[me.file_idx]);
    }
};

} // namespace casvfs
