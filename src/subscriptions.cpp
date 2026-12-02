#include "casvfs/subscriptions.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/types.hpp"
#include "bin_io.hpp"
#include <algorithm>
#include <cstring>

namespace casvfs {

namespace {

// The byte-order layer is shared with the manifest formats (src/bin_io.hpp): a second,
// hand-rolled copy of the same little-endian primitives is one more place for a length field
// to disagree with the reader that trusts it.
using binio::BinReader;
using binio::BinWriter;

constexpr uint32_t kSubscriptionMagic  = 0x42555343u; // "CSUB" little-endian
constexpr uint32_t kSubscriptionFmtVer = 1u;
constexpr size_t   kMaxListEntries     = 1u << 20;    // sanity bound while parsing
// Every list entry carries at least a 4-byte length prefix, so a count larger than a
// quarter of the remaining bytes cannot be honest. Checking that before resize() keeps a
// corrupt count from asking for gigabytes of vector up front.
constexpr size_t   kListEntryMinBytes  = 4u;

bool read_list(BinReader& r, std::vector<std::string>& out) {
    uint32_t count = 0;
    if (!r.read_u32(count)) return false;
    if (static_cast<size_t>(count) > kMaxListEntries) return false;
    if (static_cast<size_t>(count) > r.remaining() / kListEntryMinBytes) return false;
    out.resize(count);
    for (auto& item : out) {
        if (!r.read_string(item)) return false;
    }
    return true;
}

} // namespace

void normalize_subscriptions(SubscriptionState& state) {
    std::sort(state.tags.begin(), state.tags.end());
    state.tags.erase(std::unique(state.tags.begin(), state.tags.end()), state.tags.end());
    state.tags.erase(std::remove(state.tags.begin(), state.tags.end(), std::string{}),
                     state.tags.end());
    if (state.tags.empty()) state.tags.emplace_back(kDefaultTag);

    // Pins and prefetch shards are sorted for a stable file, not for lookup speed.
    std::sort(state.pinned_files.begin(), state.pinned_files.end());
    state.pinned_files.erase(std::unique(state.pinned_files.begin(), state.pinned_files.end()),
                             state.pinned_files.end());
    state.pinned_files.erase(
        std::remove(state.pinned_files.begin(), state.pinned_files.end(), std::string{}),
        state.pinned_files.end());

    std::sort(state.prefetch_shards.begin(), state.prefetch_shards.end());
    state.prefetch_shards.erase(
        std::unique(state.prefetch_shards.begin(), state.prefetch_shards.end()),
        state.prefetch_shards.end());
    state.prefetch_shards.erase(
        std::remove(state.prefetch_shards.begin(), state.prefetch_shards.end(), std::string{}),
        state.prefetch_shards.end());
}

namespace {

// Binary search keeps the sorted lists cheap to query on every is_file_ready() call.
bool contains_sorted(const std::vector<std::string>& list, const std::string& value) {
    return std::binary_search(list.begin(), list.end(), value);
}

} // namespace

bool subscription_has_tag(const SubscriptionState& state, const std::string& tag) {
    return contains_sorted(state.tags, tag);
}

bool subscription_has_pin(const SubscriptionState& state, const std::string& path) {
    return contains_sorted(state.pinned_files, path);
}

bool subscription_add(std::vector<std::string>& list, std::string value) {
    const auto it = std::lower_bound(list.begin(), list.end(), value);
    if (it != list.end() && *it == value) return false;
    list.insert(it, std::move(value));
    return true;
}

bool subscription_remove(std::vector<std::string>& list, const std::string& value) {
    const auto it = std::lower_bound(list.begin(), list.end(), value);
    if (it == list.end() || *it != value) return false;
    list.erase(it);
    return true;
}

namespace {

void write_list(BinWriter& w, const std::vector<std::string>& list) {
    w.write_u32(static_cast<uint32_t>(list.size()));
    for (const auto& item : list) w.write_string(item);
}

} // namespace

std::vector<uint8_t> serialize_subscriptions(const SubscriptionState& state) {
    BinWriter w;
    w.write_u32(kSubscriptionMagic);
    w.write_u32(kSubscriptionFmtVer);
    write_list(w, state.tags);
    write_list(w, state.pinned_files);
    write_list(w, state.prefetch_shards);
    const std::vector<uint8_t> body = w.take();
    // CRC over everything written so far, then the checksum itself.
    BinWriter full;
    full.write_bytes(body.data(), body.size());
    full.write_u32(crc32(body.data(), body.size()));
    return full.take();
}

bool deserialize_subscriptions(const uint8_t* data, size_t len, SubscriptionState& out) {
    // magic + fmt + three counts + CRC at minimum.
    constexpr size_t kMinBytes = 4 + 4 + 4 + 4 + 4 + 4;
    if (!data || len < kMinBytes) return false;

    const size_t body_len = len - 4;
    uint32_t stored_crc = 0;
    {
        BinReader r(data + body_len, 4);
        if (!r.read_u32(stored_crc)) return false;
    }
    if (crc32(data, body_len) != stored_crc) return false;

    BinReader r(data, body_len);
    uint32_t magic = 0, fmt = 0;
    if (!r.read_u32(magic) || magic != kSubscriptionMagic) return false;
    if (!r.read_u32(fmt) || fmt != kSubscriptionFmtVer) return false;

    SubscriptionState state{};
    if (!read_list(r, state.tags)) return false;
    if (!read_list(r, state.pinned_files)) return false;
    if (!read_list(r, state.prefetch_shards)) return false;
    // Trailing bytes mean the writer grew a field this reader does not understand.
    if (!r.at_end()) return false;

    normalize_subscriptions(state);
    out = std::move(state);
    return true;
}

} // namespace casvfs
