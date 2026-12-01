#include "casvfs/subscriptions.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/types.hpp"
#include <algorithm>
#include <cstring>

namespace casvfs {

namespace {

constexpr uint32_t kSubscriptionMagic  = 0x42555343u; // "CSUB" little-endian
constexpr uint32_t kSubscriptionFmtVer = 1u;
constexpr size_t   kMaxListEntries     = 1u << 20;    // sanity bound while parsing

void write_u32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFFu));
}

void write_string(std::vector<uint8_t>& out, const std::string& s) {
    write_u32(out, static_cast<uint32_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

void write_list(std::vector<uint8_t>& out, const std::vector<std::string>& list) {
    write_u32(out, static_cast<uint32_t>(list.size()));
    for (const auto& item : list) write_string(out, item);
}

bool read_u32(const uint8_t* p, size_t len, size_t& pos, uint32_t& v) {
    if (len - pos < 4) return false;
    v = static_cast<uint32_t>(p[pos]) | (static_cast<uint32_t>(p[pos + 1]) << 8) |
        (static_cast<uint32_t>(p[pos + 2]) << 16) | (static_cast<uint32_t>(p[pos + 3]) << 24);
    pos += 4;
    return true;
}

bool read_string(const uint8_t* p, size_t len, size_t& pos, std::string& s) {
    uint32_t size = 0;
    if (!read_u32(p, len, pos, size)) return false;
    if (static_cast<size_t>(size) > len - pos) return false;
    s.assign(reinterpret_cast<const char*>(p + pos), size);
    pos += size;
    return true;
}

bool read_list(const uint8_t* p, size_t len, size_t& pos, std::vector<std::string>& out) {
    uint32_t count = 0;
    if (!read_u32(p, len, pos, count)) return false;
    if (static_cast<size_t>(count) > kMaxListEntries) return false;
    out.resize(count);
    for (auto& item : out) {
        if (!read_string(p, len, pos, item)) return false;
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

std::vector<uint8_t> serialize_subscriptions(const SubscriptionState& state) {
    std::vector<uint8_t> out;
    out.reserve(64 + state.tags.size() * 12 + state.pinned_files.size() * 32 +
                state.prefetch_shards.size() * 16);
    write_u32(out, kSubscriptionMagic);
    write_u32(out, kSubscriptionFmtVer);
    write_list(out, state.tags);
    write_list(out, state.pinned_files);
    write_list(out, state.prefetch_shards);
    write_u32(out, crc32(out.data(), out.size()));
    return out;
}

bool deserialize_subscriptions(const uint8_t* data, size_t len, SubscriptionState& out) {
    // magic + fmt + three counts + CRC at minimum.
    constexpr size_t kMinBytes = 4 + 4 + 4 + 4 + 4 + 4;
    if (!data || len < kMinBytes) return false;

    const size_t body_len = len - 4;
    size_t pos = body_len;
    uint32_t stored_crc = 0;
    if (!read_u32(data, len, pos, stored_crc)) return false;
    if (crc32(data, body_len) != stored_crc) return false;

    pos = 0;
    uint32_t magic = 0, fmt = 0;
    if (!read_u32(data, len, pos, magic) || magic != kSubscriptionMagic) return false;
    if (!read_u32(data, len, pos, fmt) || fmt != kSubscriptionFmtVer) return false;

    SubscriptionState state{};
    if (!read_list(data, body_len, pos, state.tags)) return false;
    if (!read_list(data, body_len, pos, state.pinned_files)) return false;
    if (!read_list(data, body_len, pos, state.prefetch_shards)) return false;
    if (pos != body_len) return false;

    normalize_subscriptions(state);
    out = std::move(state);
    return true;
}

} // namespace casvfs
