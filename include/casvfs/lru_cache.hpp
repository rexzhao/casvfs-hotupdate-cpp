#pragma once

#include "casvfs/types.hpp"
#include <list>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace casvfs {

// Thread-safe byte-budgeted LRU cache for decrypted/decompressed plaintext chunks.
class ChunkLruCache {
public:
    using BufferPtr = std::shared_ptr<const std::vector<uint8_t>>;

    explicit ChunkLruCache(size_t max_bytes = 32u * 1024u * 1024u)
        : max_bytes_(max_bytes) {}

    BufferPtr get(const Hash32& chunk_id) {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = map_.find(chunk_id);
        if (it == map_.end()) {
            ++misses_;
            return nullptr;
        }
        lru_.splice(lru_.begin(), lru_, it->second);
        ++hits_;
        return it->second->data;
    }

    void put(const Hash32& chunk_id, BufferPtr data) {
        if (!data || max_bytes_ == 0) return;
        const size_t sz = data->size();
        if (sz > max_bytes_) return;

        std::lock_guard<std::mutex> lock(mu_);
        auto it = map_.find(chunk_id);
        if (it != map_.end()) {
            current_bytes_ -= it->second->data->size();
            it->second->data = std::move(data);
            current_bytes_ += sz;
            lru_.splice(lru_.begin(), lru_, it->second);
        } else {
            lru_.push_front(Node{chunk_id, std::move(data)});
            map_[chunk_id] = lru_.begin();
            current_bytes_ += sz;
        }
        evict_locked();
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mu_);
        lru_.clear();
        map_.clear();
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
        Hash32    key;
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
    std::unordered_map<Hash32, std::list<Node>::iterator, Hash32Hash> map_;
};

} // namespace casvfs
