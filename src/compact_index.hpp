#pragma once

#include "casvfs/types.hpp"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace casvfs {

// 48-byte packed entry (zero alignment padding): Hash32(32) + offset(8) + vol_id(4) + comp_len(4).
struct CompactIndexEntry {
    Hash32   chunk_id{};
    uint64_t offset   = 0;
    uint32_t vol_id   = 0;
    uint32_t comp_len = 0;

    IndexRecord to_record() const noexcept {
        IndexRecord r{};
        r.vol_id   = vol_id;
        r.offset   = offset;
        r.comp_len = comp_len;
        return r;
    }
};
static_assert(sizeof(CompactIndexEntry) == 48, "CompactIndexEntry must stay packed at 48 bytes");

inline bool chunk_id_less(const CompactIndexEntry& a, const CompactIndexEntry& b) {
    return a.chunk_id < b.chunk_id;
}

// Compact open-addressing hash map for VolumeStore's writable chunk index.
//
// Entries live densely in `entries_` (48 B each, zero per-node heap overhead, swap-with-last on
// erase) while `slots_` holds 4-byte indices (~5.3 B/entry at 0.72 max load factor using Lemire's
// fast range reduction). Total ~53-55 B/chunk vs ~89 B/chunk for std::unordered_map.
class CompactChunkMap {
public:
    static constexpr uint32_t kEmpty     = 0xFFFFFFFFu;
    static constexpr uint32_t kTombstone = 0xFFFFFFFEu;

    size_t size() const noexcept { return entries_.size(); }
    bool empty() const noexcept { return entries_.empty(); }
    const std::vector<CompactIndexEntry>& entries() const noexcept { return entries_; }

    void clear() {
        entries_.clear();
        slots_.clear();
        tombstones_ = 0;
    }

    void release_memory() {
        std::vector<CompactIndexEntry>().swap(entries_);
        std::vector<uint32_t>().swap(slots_);
        tombstones_ = 0;
    }

    void reserve(size_t expected) {
        if (expected == 0) return;
        entries_.reserve(expected);
        const size_t want_slots = calc_slot_count(expected);
        if (want_slots > slots_.size()) {
            rehash(want_slots);
        }
    }

    const CompactIndexEntry* find(const Hash32& key) const noexcept {
        if (slots_.empty()) return nullptr;
        const size_t cap = slots_.size();
        size_t pos = slot_for(key, cap);
        for (;;) {
            const uint32_t idx = slots_[pos];
            if (idx == kEmpty) return nullptr;
            if (idx != kTombstone && entries_[idx].chunk_id == key) {
                return &entries_[idx];
            }
            if (++pos == cap) pos = 0;
        }
    }

    void insert_or_assign(const Hash32& key, const IndexRecord& rec) {
        // Keep load (live + tombstones) <= 72% so probe chains stay short (~1.3 probes avg).
        if (slots_.empty() || (entries_.size() + tombstones_ + 1) * 100 >= slots_.size() * 72) {
            const size_t target_live = entries_.size() + 1;
            const size_t want_slots = calc_slot_count(target_live);
            rehash(want_slots);
        }
        const size_t cap = slots_.size();
        size_t pos = slot_for(key, cap);
        size_t first_tomb = cap;
        for (;;) {
            const uint32_t idx = slots_[pos];
            if (idx == kEmpty) {
                const size_t dst = (first_tomb != cap) ? first_tomb : pos;
                if (first_tomb != cap) --tombstones_;
                const uint32_t new_idx = static_cast<uint32_t>(entries_.size());
                CompactIndexEntry e{};
                e.chunk_id = key;
                e.offset   = rec.offset;
                e.vol_id   = rec.vol_id;
                e.comp_len = rec.comp_len;
                entries_.push_back(e);
                slots_[dst] = new_idx;
                return;
            }
            if (idx == kTombstone) {
                if (first_tomb == cap) first_tomb = pos;
            } else if (entries_[idx].chunk_id == key) {
                entries_[idx].offset   = rec.offset;
                entries_[idx].vol_id   = rec.vol_id;
                entries_[idx].comp_len = rec.comp_len;
                return;
            }
            if (++pos == cap) pos = 0;
        }
    }

    bool erase(const Hash32& key) {
        if (slots_.empty()) return false;
        const size_t cap = slots_.size();
        size_t pos = slot_for(key, cap);
        for (;;) {
            const uint32_t idx = slots_[pos];
            if (idx == kEmpty) return false;
            if (idx != kTombstone && entries_[idx].chunk_id == key) {
                slots_[pos] = kTombstone;
                ++tombstones_;
                const uint32_t last_idx = static_cast<uint32_t>(entries_.size() - 1);
                if (idx != last_idx) {
                    entries_[idx] = entries_[last_idx];
                    // Repoint the moved entry's slot to `idx`.
                    size_t mpos = slot_for(entries_[idx].chunk_id, cap);
                    for (;;) {
                        if (slots_[mpos] == last_idx) {
                            slots_[mpos] = idx;
                            break;
                        }
                        if (++mpos == cap) mpos = 0;
                    }
                }
                entries_.pop_back();
                return true;
            }
            if (++pos == cap) pos = 0;
        }
    }

    void shrink_to_fit() {
        entries_.shrink_to_fit();
        if (entries_.empty()) {
            slots_.clear();
            slots_.shrink_to_fit();
            tombstones_ = 0;
            return;
        }
        const size_t want = calc_slot_count(entries_.size());
        if (slots_.size() > want + want / 4 || tombstones_ > 0) {
            rehash(want);
            slots_.shrink_to_fit();
        }
    }

private:
    static size_t calc_slot_count(size_t live) noexcept {
        // Target ~0.72 load factor (multiply by ~1.43), minimum 16 slots.
        const size_t min_slots = (live * 100 + 69) / 70 + 1;
        return min_slots < 16 ? 16 : min_slots;
    }

    static size_t slot_for(const Hash32& key, size_t cap) noexcept {
        uint32_t h32 = 0;
        std::memcpy(&h32, key.data(), sizeof(h32));
        return static_cast<size_t>((static_cast<uint64_t>(h32) * static_cast<uint64_t>(cap)) >> 32);
    }

    void rehash(size_t new_cap) {
        std::vector<uint32_t> next(new_cap, kEmpty);
        for (uint32_t i = 0; i < static_cast<uint32_t>(entries_.size()); ++i) {
            size_t pos = slot_for(entries_[i].chunk_id, new_cap);
            while (next[pos] != kEmpty) {
                if (++pos == new_cap) pos = 0;
            }
            next[pos] = i;
        }
        slots_.swap(next);
        tombstones_ = 0;
    }

    std::vector<CompactIndexEntry> entries_;
    std::vector<uint32_t>          slots_;
    size_t                         tombstones_ = 0;
};

// Immutable sorted chunk index with 16-bit prefix buckets for VolumeStore's read-only seed layer.
//
// 100% load factor (48 B/chunk + 256 KB prefix table) and ~3 binary-search steps per lookup.
class CompactSeedIndex {
public:
    size_t size() const noexcept { return entries_.size(); }
    bool empty() const noexcept { return entries_.empty(); }
    const std::vector<CompactIndexEntry>& entries() const noexcept { return entries_; }

    void release_memory() {
        std::vector<CompactIndexEntry>().swap(entries_);
        std::vector<uint32_t>().swap(prefix_);
    }

    // Builds from raw entries. If duplicate chunk_ids exist, the last occurrence wins (matching
    // unordered_map assignment semantics).
    void build(std::vector<CompactIndexEntry> raw) {
        if (raw.empty()) {
            release_memory();
            return;
        }
        // A prepared seed is already ordered. Preserve last-write-wins for unsorted
        // snapshots and stores with appended deltas.
        if (!std::is_sorted(raw.begin(), raw.end(), chunk_id_less))
            std::stable_sort(raw.begin(), raw.end(), chunk_id_less);
        // Keep the last entry of any duplicate run.
        size_t w = 0;
        for (size_t i = 0; i < raw.size(); ++i) {
            if (i + 1 < raw.size() && raw[i].chunk_id == raw[i + 1].chunk_id) continue;
            if (w != i) raw[w] = raw[i];
            ++w;
        }
        raw.resize(w);
        raw.shrink_to_fit();
        entries_ = std::move(raw);

        prefix_.assign(65537u, 0u);
        for (const auto& e : entries_) {
            const uint32_t b = prefix_bucket(e.chunk_id);
            ++prefix_[b + 1];
        }
        for (size_t i = 1; i <= 65536u; ++i) {
            prefix_[i] += prefix_[i - 1];
        }
    }

    const CompactIndexEntry* find(const Hash32& key) const noexcept {
        if (entries_.empty()) return nullptr;
        const uint32_t b = prefix_bucket(key);
        uint32_t lo = prefix_[b];
        uint32_t hi = prefix_[b + 1];
        while (lo < hi) {
            const uint32_t mid = lo + ((hi - lo) >> 1);
            const int cmp = std::memcmp(entries_[mid].chunk_id.data(), key.data(), 32);
            if (cmp == 0) return &entries_[mid];
            if (cmp < 0) lo = mid + 1;
            else hi = mid;
        }
        return nullptr;
    }

private:
    static uint32_t prefix_bucket(const Hash32& key) noexcept {
        return (static_cast<uint32_t>(key[0]) << 8) | static_cast<uint32_t>(key[1]);
    }

    std::vector<CompactIndexEntry> entries_;
    std::vector<uint32_t>          prefix_;
};

} // namespace casvfs
