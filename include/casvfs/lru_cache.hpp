#pragma once

#include "casvfs/types.hpp"
#include <list>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace casvfs {

// Thread-safe byte-budgeted LRU cache for decrypted/decompressed plaintext chunks.
//
// The key is not the ChunkID alone. A ChunkID identifies the ciphertext, while the
// cached buffer is the plaintext after decompression, and the same ciphertext can be
// a compressed frame for one file and a Raw payload for another (smart_compress
// falls back to Raw whenever compressing does not help). Keying on ChunkID only
// would serve the 16-byte plaintext of the compressed view to a reader that asked
// for the 10 raw bytes. flags and raw_len are what the decompressor needs, so they
// belong in the key.
class ChunkLruCache {
public:
    using BufferPtr = std::shared_ptr<const std::vector<uint8_t>>;

    struct Key {
        uint64_t offset  = 0;
        uint32_t vol_id  = 0;
        uint32_t raw_len = 0;
        uint8_t  is_seed = 0;
        uint8_t  flags   = 0;
        uint32_t comp_len = 0;
        uint32_t key_id   = 0;

        bool operator==(const Key& other) const noexcept {
            return offset == other.offset && vol_id == other.vol_id &&
                   raw_len == other.raw_len && is_seed == other.is_seed &&
                   flags == other.flags && comp_len == other.comp_len && key_id == other.key_id;
        }
    };

    struct KeyHash {
        size_t operator()(const Key& k) const noexcept {
            size_t h = static_cast<size_t>(k.offset);
            h ^= static_cast<size_t>(k.vol_id) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            h ^= static_cast<size_t>(k.raw_len) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            h ^= static_cast<size_t>((static_cast<uint32_t>(k.is_seed) << 8) | k.flags) +
                 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            h ^= static_cast<size_t>(k.comp_len) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            h ^= static_cast<size_t>(k.key_id) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            return h;
        }
    };

    explicit ChunkLruCache(size_t max_bytes = 32u * 1024u * 1024u)
        : max_bytes_(max_bytes) {}

    BufferPtr get(const Key& key) {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = map_.find(key);
        if (it == map_.end()) {
            ++misses_;
            return nullptr;
        }
        lru_.splice(lru_.begin(), lru_, it->second);
        ++hits_;
        return it->second->data;
    }

    void put(const Key& key, BufferPtr data) {
        if (!data) return;
        const size_t sz = data->size();
        std::lock_guard<std::mutex> lock(mu_);
        if (max_bytes_ == 0 || sz > max_bytes_) return;
        auto it = map_.find(key);
        if (it != map_.end()) {
            current_bytes_ -= it->second->data->size();
            it->second->data = std::move(data);
            current_bytes_ += sz;
            lru_.splice(lru_.begin(), lru_, it->second);
        } else {
            lru_.push_front(Node{key, std::move(data)});
            map_[key] = lru_.begin();
            current_bytes_ += sz;
        }
        evict_locked();
    }

    void set_capacity(size_t bytes) {
        std::lock_guard<std::mutex> lock(mu_);
        max_bytes_ = bytes;
        evict_locked();
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mu_);
        lru_.clear();
        decltype(map_){}.swap(map_);
        current_bytes_ = 0;
    }

    size_t current_bytes() const {
        std::lock_guard<std::mutex> lock(mu_);
        return current_bytes_;
    }

    uint64_t hits() const {
        std::lock_guard<std::mutex> lock(mu_);
        return hits_;
    }

    uint64_t misses() const {
        std::lock_guard<std::mutex> lock(mu_);
        return misses_;
    }

private:
    struct Node {
        Key       key;
        BufferPtr data;
    };

    void evict_locked() {
        while (current_bytes_ > max_bytes_ && !lru_.empty()) {
            auto& back = lru_.back();
            current_bytes_ -= back.data->size();
            map_.erase(back.key);
            lru_.pop_back();
        }
    }

    mutable std::mutex mu_;
    size_t max_bytes_     = 0;
    size_t current_bytes_ = 0;
    uint64_t hits_        = 0;
    uint64_t misses_      = 0;
    std::list<Node> lru_;
    std::unordered_map<Key, std::list<Node>::iterator, KeyHash> map_;
};

} // namespace casvfs
