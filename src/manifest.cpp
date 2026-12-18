#include "casvfs/manifest.hpp"
#include "compact_file_table.hpp"
#include "manifest_internal.hpp"
#include "pack_name.hpp"
#include "fs_utf8.hpp"
#include "bin_io.hpp"
#include "virtual_path.hpp"
#include "external_store.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/volume_store.hpp"
#include <algorithm>
#include <cstring>
#include <map>
#include <fstream>
#include <limits>
#include <numeric>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace casvfs {

namespace {

using binio::BinReader;
using binio::BinWriter;

// pack_table entry = pack_hash(16) + LEB128 byte_size(>=1) + flags(1).
constexpr size_t kMinPackVolumeEntryBytes   = 16 + 1 + 1;
// download_plan entry = chunk_id(32) + 3 LEB128 varints (remote_pack_idx, remote_offset, comp_len; >=1B each).
constexpr size_t kMinDownloadPlanEntryBytes = 32 + 3;
// Minimum serialized EnvelopeShard = key_id(4) + shard_version(4) + dp_count(4) + plain_flags(1) +
// plain_raw_len(4) + blob_len(4) + nonce(12) + tag(16).
constexpr size_t kMinEnvelopeShardBytes     = 4 + 4 + 4 + 1 + 4 + 4 + 12 + 16;
// Serialized FileEntry size with zero tags and zero chunks: path length(4) + raw_size(8)
// + file_tag_count(2) + chunk_count(4).
constexpr size_t kEmptyFileEntryBytes       = 4 + 8 + 2 + 4;
// Tags are addressed by a u16 index, so an envelope cannot carry more than this many.
constexpr size_t kMaxTagsPerEnvelope        = 0xFFFFu;

bool read_whole_manifest_file(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const std::streamoff sz = ifs.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > kMaxManifestFileBytes) return false;
    ifs.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(sz));
    return static_cast<bool>(
        ifs.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(sz)));
}

} // namespace

namespace detail {

std::string indexed_aad(const ManifestEnvelope& env) {
    if (!(env.plain_flags & kFileOrdinals)) return env.aad;
    return env.aad + ":files:" + std::to_string(env.file_count) + ":" + to_hex(env.path_hash);
}

std::string envelope_aad_with_meta(const std::string& aad, uint8_t plain_flags,
                                   uint32_t plain_raw_len,
                                   const std::vector<DownloadPlanEntry>& download_plan) {
    std::string with_meta = aad;
    with_meta += "|f";
    with_meta += std::to_string(plain_flags);
    with_meta += "|l";
    with_meta += std::to_string(plain_raw_len);

    with_meta += "|p";
    with_meta += std::to_string(download_plan.size());
    if (!download_plan.empty()) {
        const Hash32 sum = compute_plan_meta_hash(download_plan);
        static const char* kHex = "0123456789abcdef";
        for (uint8_t b : sum) {
            with_meta += kHex[b >> 4];
            with_meta += kHex[b & 0x0Fu];
        }
    }
    return with_meta;
}

// Bind the public file table to its plan and encoding. This detects damage,
// but authenticity still requires the host to trust the release digest.
Hash32 public_payload_hash(const std::string& meta, const uint8_t* payload, size_t len) {
    Blake3Hasher h;
    h.update(reinterpret_cast<const uint8_t*>(meta.data()), meta.size());
    h.update(payload, len);
    return h.finalize();
}

void write_varint_u64(BinWriter& w, uint64_t v) {
    while (v >= 0x80u) {
        w.write_u8(static_cast<uint8_t>((v & 0x7Fu) | 0x80u));
        v >>= 7;
    }
    w.write_u8(static_cast<uint8_t>(v));
}

size_t varint_size_u64(uint64_t v) noexcept {
    size_t n = 1;
    while (v >= 0x80u) {
        v >>= 7;
        ++n;
    }
    return n;
}

size_t estimate_pack_table_bytes(const std::vector<PackVolumeEntry>& pack_table) noexcept {
    size_t total = varint_size_u64(pack_table.size());
    for (const auto& pv : pack_table) {
        total += pv.pack_hash.size() + varint_size_u64(pv.byte_size) + 1u;
    }
    return total;
}

size_t estimate_envelope_shard_bytes(const EnvelopeShard& shard) noexcept {
    // key_id(4) + shard_version(4) + dp_count(4) + plain_flags(1) + plain_raw_len(4) + blob_len(4)
    size_t total = 21u + shard.cipher_blob.size() + ((shard.plain_flags & kFileOrdinals) ? 36u : 0u);
    for (const auto& dp : shard.download_plan) {
        total += 32u + varint_size_u64(dp.remote_pack_idx) +
                 varint_size_u64(dp.remote_offset) + varint_size_u64(dp.comp_len);
    }
    return total;
}

size_t estimate_manifest_bytes(const Manifest& m) noexcept {
    // magic(4) + fmt_ver(4) + version(4) + salt_id(4) + shard_count(4)
    size_t total = 20u + estimate_pack_table_bytes(m.pack_table);
    for (const auto& sh : m.shards) {
        total += estimate_envelope_shard_bytes(sh);
    }
    return total;
}

bool read_varint_u64(BinReader& r, uint64_t& out) {
    uint64_t result = 0;
    for (unsigned i = 0; i < 10; ++i) {
        uint8_t b = 0;
        if (!r.read_u8(b)) return false;
        if (i == 9 && b > 1u) return false;
        if (i > 0 && b == 0u) return false;
        result |= static_cast<uint64_t>(b & 0x7Fu) << (i * 7u);
        if ((b & 0x80u) == 0u) {
            out = result;
            return true;
        }
    }
    return false;
}

bool read_varint_u32(BinReader& r, uint32_t& out) {
    uint64_t v = 0;
    if (!read_varint_u64(r, v) || v > std::numeric_limits<uint32_t>::max()) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

bool validate_pack_table(const std::vector<PackVolumeEntry>& pack_table) {
    for (size_t i = 0; i < pack_table.size(); ++i) {
        if ((pack_table[i].flags & static_cast<uint8_t>(~kPackFlagSealed)) != 0) return false;
        if (i > 0 && !(pack_table[i - 1].pack_hash < pack_table[i].pack_hash)) return false;
    }
    return true;
}

bool validate_plan_against_pack_table(const std::vector<PackVolumeEntry>& pack_table,
                                      const std::vector<DownloadPlanEntry>& download_plan) {
    for (const auto& dp : download_plan) {
        if (dp.remote_pack_idx >= pack_table.size()) return false;
        const uint64_t vol_size = pack_table[dp.remote_pack_idx].byte_size;
        if (dp.comp_len > kMaxChunkCipherBytes || dp.comp_len > vol_size ||
            dp.remote_offset > vol_size - dp.comp_len) return false;
    }
    return true;
}

bool write_pack_table(BinWriter& w, const std::vector<PackVolumeEntry>& pack_table) {
    if (!validate_pack_table(pack_table)) return false;
    write_varint_u64(w, pack_table.size());
    for (const auto& pv : pack_table) {
        w.write_bytes(pv.pack_hash.data(), pv.pack_hash.size());
        write_varint_u64(w, pv.byte_size);
        w.write_u8(pv.flags);
    }
    return true;
}

bool read_pack_table(BinReader& r, std::vector<PackVolumeEntry>& out_pack_table) {
    uint64_t pack_count = 0;
    if (!read_varint_u64(r, pack_count)) return false;
    if (pack_count > r.remaining() / kMinPackVolumeEntryBytes) return false;
    out_pack_table.resize(static_cast<size_t>(pack_count));
    for (size_t i = 0; i < out_pack_table.size(); ++i) {
        auto& pv = out_pack_table[i];
        if (!r.read_bytes(pv.pack_hash.data(), pv.pack_hash.size()) ||
            !read_varint_u64(r, pv.byte_size) ||
            !r.read_u8(pv.flags)) {
            return false;
        }
        if ((pv.flags & static_cast<uint8_t>(~kPackFlagSealed)) != 0) return false;
        if (i > 0 && !(out_pack_table[i - 1].pack_hash < pv.pack_hash)) return false;
    }
    return true;
}

bool write_envelope_shard(BinWriter& w,
                          const EnvelopeShard& shard,
                          const std::vector<PackVolumeEntry>& pack_table) {
    const std::string expected_aad = shard_envelope_aad(shard.shard_version, shard.key_id);
    if (!shard.aad.empty() && shard.aad != expected_aad) return false;
    if (!validate_plan_against_pack_table(pack_table, shard.download_plan)) return false;
    if (shard.plain_raw_len < kMinEnvelopePlainBytes ||
        shard.plain_raw_len > kMaxEnvelopePlainBytes) {
        return false;
    }
    if (shard.cipher_blob.size() < kAeadNonceSize + kAeadTagSize) return false;

    w.write_u32(shard.key_id);
    w.write_u32(shard.shard_version);
    w.write_u32(static_cast<uint32_t>(shard.download_plan.size()));
    for (const auto& dp : shard.download_plan) {
        w.write_bytes(dp.chunk_id.data(), 32);
        write_varint_u64(w, dp.remote_pack_idx);
        write_varint_u64(w, dp.remote_offset);
        write_varint_u64(w, dp.comp_len);
    }
    w.write_u8(shard.plain_flags);
    if (shard.plain_flags & kFileOrdinals) {
        if (shard.file_count > shard.plain_raw_len / kEmptyFileEntryBytes) return false;
        w.write_u32(shard.file_count);
        w.write_bytes(shard.path_hash.data(), shard.path_hash.size());
    } else if (!shard.stores_paths()) return false;
    w.write_u32(shard.plain_raw_len);
    w.write_u32(static_cast<uint32_t>(shard.cipher_blob.size()));
    w.write_bytes(shard.cipher_blob.data(), shard.cipher_blob.size());
    return true;
}

bool read_envelope_shard(BinReader& r,
                         const std::vector<PackVolumeEntry>& pack_table,
                         EnvelopeShard& out_shard) {
    EnvelopeShard sh{};
    uint32_t dp_count = 0;
    if (!r.read_u32(sh.key_id) ||
        !r.read_u32(sh.shard_version) ||
        !r.read_u32(dp_count)) {
        return false;
    }
    if (static_cast<size_t>(dp_count) > r.remaining() / kMinDownloadPlanEntryBytes) return false;
    sh.download_plan.resize(dp_count);
    for (uint32_t j = 0; j < dp_count; ++j) {
        auto& dp = sh.download_plan[j];
        if (!r.read_bytes(dp.chunk_id.data(), 32) ||
            !read_varint_u32(r, dp.remote_pack_idx) ||
            !read_varint_u64(r, dp.remote_offset) ||
            !read_varint_u32(r, dp.comp_len)) {
            return false;
        }
        if (dp.remote_pack_idx >= pack_table.size()) return false;
        const uint64_t vol_size = pack_table[dp.remote_pack_idx].byte_size;
        if (dp.comp_len > kMaxChunkCipherBytes || dp.comp_len > vol_size ||
            dp.remote_offset > vol_size - dp.comp_len) return false;
    }

    uint32_t blob_len = 0;
    if (!r.read_u8(sh.plain_flags)) return false;
    if (sh.plain_flags & kFileOrdinals) {
        if (!r.read_u32(sh.file_count) || !r.read_bytes(sh.path_hash.data(), sh.path_hash.size())) return false;
    } else if (!sh.stores_paths()) return false;
    if (!r.read_u32(sh.plain_raw_len) ||
        sh.file_count > sh.plain_raw_len / kEmptyFileEntryBytes ||
        !r.read_u32(blob_len)) {
        return false;
    }
    if (sh.plain_raw_len < kMinEnvelopePlainBytes ||
        sh.plain_raw_len > kMaxEnvelopePlainBytes) {
        return false;
    }
    if (blob_len < kAeadNonceSize + kAeadTagSize) return false;
    if (static_cast<size_t>(blob_len) > r.remaining()) return false;
    sh.cipher_blob.resize(blob_len);
    if (!r.read_bytes(sh.cipher_blob.data(), blob_len)) return false;
    sh.aad = shard_envelope_aad(sh.shard_version, sh.key_id);
    out_shard = std::move(sh);
    return true;
}


bool decrypt_raw_envelope_payload(const ManifestEnvelope& env,
                                  const Key32& key,
                                  const std::string& expected_aad,
                                  uint32_t min_plain_bytes,
                                  std::vector<uint8_t>& out_plain) {
    if (env.aad != expected_aad) return false;
    if (env.cipher_blob.size() < kAeadNonceSize + kAeadTagSize) return false;
    if (env.plain_raw_len < min_plain_bytes || env.plain_raw_len > kMaxEnvelopePlainBytes) {
        return false;
    }

    const uint8_t* nonce  = env.cipher_blob.data();
    const uint8_t* ct     = env.cipher_blob.data() + kAeadNonceSize;
    const size_t   ct_len = env.cipher_blob.size() - kAeadNonceSize;

    const std::string meta_aad =
        envelope_aad_with_meta(indexed_aad(env), env.plain_flags, env.plain_raw_len,
                               env.download_plan);

    if (env.key_id == kPlainKeyId) {
        constexpr size_t digest_size = Hash32{}.size();
        if (env.cipher_blob.size() <= digest_size) return false;
        const uint8_t* data = env.cipher_blob.data() + digest_size;
        const size_t len = env.cipher_blob.size() - digest_size;
        const auto digest = public_payload_hash(meta_aad, data, len);
        if (std::memcmp(digest.data(), env.cipher_blob.data(), digest.size()) != 0) return false;
        return smart_decompress(data, len, env.plain_flags, env.plain_raw_len,
                                out_plain, kMaxEnvelopePlainBytes);
    }

    std::vector<uint8_t> payload;
    if (!chacha20_poly1305_decrypt(
            key, nonce,
            reinterpret_cast<const uint8_t*>(meta_aad.data()), meta_aad.size(),
            ct, ct_len, payload)) {
        return false;
    }

    std::vector<uint8_t> plain;
    if (!smart_decompress(payload.data(), payload.size(), env.plain_flags,
                          env.plain_raw_len, plain, kMaxEnvelopePlainBytes)) {
        return false;
    }
    if (plain.size() != env.plain_raw_len) return false;
    out_plain = std::move(plain);
    return true;
}

} // namespace detail


// ============================================================================
// Keyring
// ============================================================================
void Keyring::set_key(uint32_t key_id, const Key32& key) {
    if (key_id != kPlainKeyId) keys_[key_id] = key;
}

bool Keyring::has_key(uint32_t key_id) const {
    return key_id == kPlainKeyId || keys_.find(key_id) != keys_.end();
}

bool Keyring::get_key(uint32_t key_id, Key32& out) const {
    if (key_id == kPlainKeyId) {
        out = {};
        return true;
    }
    auto it = keys_.find(key_id);
    if (it == keys_.end()) return false;
    out = it->second;
    return true;
}

Keyring::~Keyring() {
    for (auto& kv : keys_) secure_zero(kv.second.data(), kv.second.size());
    keys_.clear();
}

void Keyring::remove_key(uint32_t key_id) {
    // Wiped before it is erased: erase() only drops the map node, and the 32 bytes stay in the
    // freed allocation until something else reuses it. That matters most for exactly the key a
    // caller is trying to forget - an event key removed after its window closed.
    auto it = keys_.find(key_id);
    if (it == keys_.end()) return;
    secure_zero(it->second.data(), it->second.size());
    keys_.erase(it);
}

std::vector<uint32_t> Keyring::list_key_ids() const {
    std::vector<uint32_t> ids;
    ids.reserve(keys_.size());
    for (const auto& kv : keys_) ids.push_back(kv.first);
    return ids;
}

// ============================================================================
// FileEntries & Envelopes
// ============================================================================
namespace {

// chunk_id -> download_plan index. Later duplicates deliberately overwrite so the
// lookup stays O(1); the plan keeps every location either way.
using PlanIndex = std::unordered_map<Hash32, uint32_t, Hash32Hash>;

PlanIndex build_plan_index(const std::vector<DownloadPlanEntry>& download_plan) {
    PlanIndex index;
    index.reserve(download_plan.size());
    for (uint32_t i = 0; i < download_plan.size(); ++i) {
        index[download_plan[i].chunk_id] = i;
    }
    return index;
}

// One sorted tag table per envelope. Every tag an entry uses is interned once here and
// referenced by index, so a chapter tag repeated across a thousand files costs 2 bytes
// per file instead of its full length.
struct TagTable {
    std::vector<std::string> tags;                       // sorted, unique
    std::unordered_map<std::string, uint16_t> index;     // tag -> position

    bool build(const std::vector<FileEntry>& entries) {
        std::set<std::string> unique;
        for (const auto& fe : entries) {
            for (const auto& t : fe.tags) unique.insert(t);
        }
        if (unique.size() > kMaxTagsPerEnvelope) return false;
        tags.assign(unique.begin(), unique.end());
        index.reserve(tags.size());
        for (size_t i = 0; i < tags.size(); ++i) {
            index.emplace(tags[i], static_cast<uint16_t>(i));
        }
        return true;
    }

    bool lookup(const std::string& tag, uint16_t& out) const {
        const auto it = index.find(tag);
        if (it == index.end()) return false;
        out = it->second;
        return true;
    }
};

} // namespace

bool serialize_file_entries(const std::vector<FileEntry>& entries,
                            const std::vector<DownloadPlanEntry>& download_plan,
                            std::vector<uint8_t>& out, bool store_paths) {
    const PlanIndex plan_index = build_plan_index(download_plan);
    TagTable tag_table;
    if (!tag_table.build(entries)) return false;
    // Both counts are u16 on the wire: truncating one would publish a manifest whose tags
    // belong to other files, which reads back perfectly and silently means something else.
    if (tag_table.tags.size() > 0xFFFFu) return false;
    // Every check the reader enforces, enforced here too: an image that cannot be parsed back is
    // worse than a pack that fails while the release script can still name the file.
    std::unordered_set<std::string> paths;
    paths.reserve(entries.size());
    // No tag-memory budget here on purpose.
    //
    // deserialize_file_entries() charges sizeof(std::string) per tag reference, but that is the
    // legacy decoder: a shard published by seal_shard() is read at runtime by
    // deserialize_file_entries_compact(), which keeps references as uint16_t indices (2 bytes,
    // the wire size) and therefore cannot amplify memory at all. Mirroring the legacy budget here
    // would reject manifests the runtime accepts perfectly well - a 400-file release with ten
    // long shared tags is about 2% over it, and packs successfully today.
    for (const auto& fe : entries) {
        if (fe.tags.size() > 0xFFFFu) return false;
        // The reader rejects a path that is not a normalized relative name, so writing one would
        // produce an image that cannot be read back. Fail at pack time, where the release script
        // can still see which file it was.
        if (!is_valid_virtual_path(fe.virtual_path)) return false;
        // The same path twice in one envelope: the reader refuses it, and the file table would
        // otherwise keep whichever copy came last.
        if (!paths.insert(fe.virtual_path).second) return false;
        for (size_t i = 0; i < fe.tags.size(); ++i) {
            if (fe.tags[i].empty()) return false;
            if (fe.tags[i].find('\n') != std::string::npos ||
                fe.tags[i].find('\r') != std::string::npos ||
                fe.tags[i].find('\0') != std::string::npos) {
                return false;
            }
            for (size_t j = i + 1; j < fe.tags.size(); ++j) {
                if (fe.tags[i] == fe.tags[j]) return false;
            }
        }
        uint64_t raw_total = 0;
        for (const auto& c : fe.chunks) {
            // Only the compressed bit and the codec field are defined; the reader rejects a
            // reserved bit, so writing one would publish an unreadable image.
            if ((c.flags & static_cast<uint8_t>(~static_cast<uint8_t>(kChunkFlagCompressed |
                                                                    kChunkFlagCodecMask))) != 0) {
                return false;
            }
            // The reader's own limits. raw_len drives the decompressor's output buffer, and a
            // chunk above kMaxChunkRawBytes makes the reader drop the entire shard that carries
            // it - so a packer that accepts one publishes a release nobody can open.
            if (c.raw_len == 0 || c.raw_len > kMaxChunkRawBytes) return false;
            raw_total += c.raw_len;
        }
        // The reader re-derives raw_offset by summing the chunk lengths and refuses a file whose
        // total does not equal raw_size. Checking it here names the file instead of the shard.
        if (raw_total != fe.raw_size) return false;
    }
    out.clear();

    BinWriter w;
    w.write_u16(static_cast<uint16_t>(tag_table.tags.size()));
    for (const auto& tag : tag_table.tags) w.write_string(tag);

    w.write_u32(static_cast<uint32_t>(entries.size()));
    for (const auto& fe : entries) {
        // Keep only the safe extension needed by external materialization.
        w.write_string(store_paths ? fe.virtual_path : extstore::extract_safe_ext(fe.virtual_path));
        w.write_u64(fe.raw_size);
        w.write_u16(static_cast<uint16_t>(fe.tags.size()));
        for (const auto& tag : fe.tags) {
            uint16_t idx = 0;
            // Every entry tag was folded into the table above, so this cannot miss
            // unless a caller mutated the entry after build(); fail loudly rather
            // than writing an index that maps to a different tag on read.
            if (!tag_table.lookup(tag, idx)) return false;
            w.write_u16(idx);
        }
        w.write_u32(static_cast<uint32_t>(fe.chunks.size()));
        for (const auto& c : fe.chunks) {
            const auto it = plan_index.find(c.chunk_id);
            // A chunk that is not in the plan cannot be described by its index, and
            // silently inventing one would make the reader rehydrate wrong data.
            if (it == plan_index.end()) return false;
            w.write_u32(it->second);
            w.write_u32(c.raw_len);
            w.write_u8(c.flags);
        }
    }
    out = w.take();
    return true;
}

bool deserialize_file_entries(const uint8_t* data, size_t len,
                              const std::vector<DownloadPlanEntry>& download_plan,
                              std::vector<FileEntry>& out, bool store_paths) {
    if (!data && len > 0) return false;
    BinReader r(data, len);

    uint16_t tag_count = 0;
    if (!r.read_u16(tag_count)) return false;
    // Each tag costs at least its 4-byte length prefix, which bounds a forged count
    // before any allocation happens.
    if (static_cast<size_t>(tag_count) > r.remaining() / 4) return false;
    std::vector<std::string> tags(tag_count);
    for (auto& tag : tags) {
        if (!r.read_string(tag)) return false;
        // An empty tag costs nothing in the budget below, so accepting one would let a tiny
        // ciphertext declare millions of tag references. A tag is a name the packer chose; an
        // empty one is never data.
        if (tag.empty()) return false;
        // A tag with a newline would split any list the host exchanges (tags_nl in the C ABI
        // is newline-separated), and a NUL would truncate at the same boundary as a path.
        if (tag.find('\n') != std::string::npos || tag.find('\0') != std::string::npos ||
            tag.find('\r') != std::string::npos) {
            return false;
        }
    }
    // A duplicate in the table is not fatal (nothing references it twice), but it makes two
    // images describe the same entries differently, so the writer never emits one.
    {
        std::vector<std::string_view> sorted_tags;
        sorted_tags.reserve(tags.size());
        for (const auto& t : tags) sorted_tags.emplace_back(t);
        std::sort(sorted_tags.begin(), sorted_tags.end());
        if (std::adjacent_find(sorted_tags.begin(), sorted_tags.end()) != sorted_tags.end()) {
            return false;
        }
    }

    uint32_t fcount = 0;
    if (!r.read_u32(fcount)) return false;
    if (static_cast<size_t>(fcount) > r.remaining() / kEmptyFileEntryBytes) return false;

    // Tag references are 2-byte indices into the table above, so their memory cost is not
    // bounded by their wire cost: one 10 MB tag referenced 65535 times per file, for 65535
    // files, expands a tiny input into terabytes of heap. Real entries carry a handful of
    // short tags, so a budget proportional to the payload keeps legitimate manifests while
    // making the amplification impossible. The AEAD on the wire already prevents an external
    // attacker, but this function is public API and also decodes key_id=0 envelopes.
    //
    // Charged as sizeof(std::string) + characters, not characters alone: an empty tag has no
    // characters but still costs a vector slot, and a budget that counted nothing for it let the
    // amplification through even with empty tags rejected above (a table of one-character tags
    // has the same shape).
    const uint64_t kPerTagOverhead = sizeof(std::string);
    const uint64_t tag_bytes_budget = static_cast<uint64_t>(len) * 4 + 65536;
    uint64_t tag_bytes_used = 0;
    for (const auto& tag : tags) tag_bytes_used += kPerTagOverhead + tag.size();

    std::vector<FileEntry> tmp;
    tmp.reserve(fcount);
    // Path uniqueness is checked with a set, not by scanning `tmp`: a linear scan is O(F^2) and
    // a real release has ~200k files, i.e. tens of billions of string comparisons per parse.
    std::unordered_set<std::string> seen_paths;
    seen_paths.reserve(fcount);
    // Marks which tag indices the entry currently being read has already used. Stamped with the
    // entry number + 1 so it never needs clearing (0 means "not used by this entry").
    std::vector<uint32_t> tag_epoch(tags.size(), 0);
    for (uint32_t i = 0; i < fcount; ++i) {
        FileEntry fe{};
        uint16_t tcount = 0;
        uint32_t ccount = 0;
        if (!r.read_string(fe.virtual_path) ||
            !r.read_u64(fe.raw_size) ||
            !r.read_u16(tcount)) {
            return false;
        }
        // A host may join this onto its own directory to export files, so the wire is not allowed
        // to name anything outside it - and an embedded NUL would truncate at the C ABI boundary,
        // leaving the lookup and the listing disagreeing about the same file.
        if (!store_paths) {
            if (fe.virtual_path != extstore::extract_safe_ext("_" + fe.virtual_path)) return false;
            fe.external_suffix.swap(fe.virtual_path);
        } else if (!is_valid_virtual_path(fe.virtual_path)) return false;
        if (static_cast<size_t>(tcount) > r.remaining() / 2) return false;
        fe.tags.reserve(tcount);
        for (uint16_t j = 0; j < tcount; ++j) {
            uint16_t idx = 0;
            if (!r.read_u16(idx)) return false;
            // An index outside the envelope's own table would otherwise read past the
            // vector, and a wrong table (spliced envelope) must not yield plausible tags.
            if (idx >= tags.size()) return false;
            // The same index twice in one entry would make tags() report a file twice for one
            // tag; the packer never emits it, and two equivalent entries must compare equal.
            // A per-entry epoch array keeps this O(1): a linear scan here is O(T^2) and a hostile
            // envelope can declare 65535 tag references per file.
            if (tag_epoch[idx] == static_cast<uint32_t>(i) + 1) return false;
            tag_epoch[idx] = static_cast<uint32_t>(i) + 1;
            tag_bytes_used += kPerTagOverhead + tags[idx].size();
            if (tag_bytes_used > tag_bytes_budget) return false;
            fe.tags.push_back(tags[idx]);
        }
        if (!r.read_u32(ccount)) return false;
        if (static_cast<size_t>(ccount) > r.remaining() / kChunkRefWireBytes) return false;

        uint64_t raw_offset = 0;
        fe.chunks.resize(ccount);
        for (uint32_t j = 0; j < ccount; ++j) {
            auto& c = fe.chunks[j];
            uint32_t plan_pos = 0;
            if (!r.read_u32(plan_pos) ||
                !r.read_u32(c.raw_len) ||
                !r.read_u8(c.flags)) {
                return false;
            }
            // The wire format is self-describing only through the plan, so an index
            // past the end (or one paired with the wrong manifest) is a hard error.
            if (static_cast<size_t>(plan_pos) >= download_plan.size()) return false;
            // A zero-length chunk would leave read_at() with nothing to serve while the file
            // still claims to cover that range - the read succeeds and returns -1 for the
            // whole file. No encoder emits one, so it can only be corruption.
            //
            // The upper bound is the decompression bomb: raw_len drives the decompressor's output
            // buffer size directly, and this envelope may be the public key_id 0 one, so an
            // absurd value here is a 4 GiB allocation for a 16-byte chunk.
            if (c.raw_len == 0 || c.raw_len > kMaxChunkRawBytes) return false;
            // Only the compressed bit and the codec field are defined. A set bit in the reserved
            // range means the byte came from a different encoder or was tampered with; accepting
            // it would let a reader and a writer disagree about what the byte means.
            if ((c.flags & static_cast<uint8_t>(~static_cast<uint8_t>(kChunkFlagCompressed |
                                                                     kChunkFlagCodecMask))) !=
                0) {
                return false;
            }
            const DownloadPlanEntry& dp = download_plan[plan_pos];
            c.chunk_id   = dp.chunk_id;
            c.comp_len   = dp.comp_len;
            c.raw_offset = raw_offset;
            raw_offset += c.raw_len;
        }
        // FileEntry::raw_offset is re-derived, so a tampered plan_index chain that
        // no longer lines up with raw_size must not produce a readable file.
        if (raw_offset != fe.raw_size) return false;
        // Two entries for one path inside the same envelope would make the last one silently win
        // when the table is built, so which copy a client sees would depend on envelope order.
        if (store_paths && !seen_paths.insert(fe.virtual_path).second) return false;
        tmp.push_back(std::move(fe));
    }
    if (!r.at_end()) return false;
    out = std::move(tmp);
    return true;
}


bool open_envelope(const ManifestEnvelope& env,
                   const Key32& key,
                   const std::string& expected_aad,
                   std::vector<FileEntry>& out_entries) {
    std::vector<uint8_t> plain;
    if (!detail::decrypt_raw_envelope_payload(env, key, expected_aad,
                                              kMinEnvelopePlainBytes, plain)) {
        return false;
    }
    if (!deserialize_file_entries(plain.data(), plain.size(), env.download_plan, out_entries, env.stores_paths())) {
        return false;
    }
    const Key32 content_key = env.key_id == kPlainKeyId ? Key32{} : derive_content_key(key);
    if ((env.plain_flags & kFileOrdinals) && env.file_count != out_entries.size()) return false;
    FileId next = env.first_file_id;
    for (auto& fe : out_entries) {
        if (next != kInvalidFileId) fe.file_id = next++;
        fe.content_key = content_key;
        fe.unencrypted = env.key_id == kPlainKeyId;
    }
    return true;
}

namespace detail {

bool deserialize_file_entries_compact(const uint8_t* data, size_t len,
                                      const std::vector<DownloadPlanEntry>& download_plan,
                                      CompactEnvelopeData& out, bool store_paths) {
    if (!data && len > 0) return false;
    BinReader r(data, len);

    uint16_t tag_count = 0;
    if (!r.read_u16(tag_count)) return false;
    if (static_cast<size_t>(tag_count) > r.remaining() / 4) return false;
    std::vector<std::string> tags(tag_count);
    for (auto& tag : tags) {
        if (!r.read_string(tag)) return false;
        if (tag.empty()) return false;
        if (tag.find('\n') != std::string::npos || tag.find('\0') != std::string::npos ||
            tag.find('\r') != std::string::npos) {
            return false;
        }
    }
    {
        std::vector<std::string_view> sorted_tags;
        sorted_tags.reserve(tags.size());
        for (const auto& t : tags) sorted_tags.emplace_back(t);
        std::sort(sorted_tags.begin(), sorted_tags.end());
        if (std::adjacent_find(sorted_tags.begin(), sorted_tags.end()) != sorted_tags.end()) {
            return false;
        }
    }

    uint32_t fcount = 0;
    if (!r.read_u32(fcount)) return false;
    if (static_cast<size_t>(fcount) > r.remaining() / kEmptyFileEntryBytes) return false;

    CompactEnvelopeData tmp{};
    tmp.tag_names = std::move(tags);
    tmp.files.reserve(fcount);
    tmp.path_arena.reserve(std::min<size_t>(len, static_cast<size_t>(fcount) * (store_paths ? 48u : 8u)));
    tmp.tag_indices.reserve(fcount);
    tmp.chunks.reserve(fcount * 2u);

    // Open-addressing set of file indices for O(1) duplicate-path rejection with zero string copies.
    const size_t seen_cap = std::max<size_t>(16u, (static_cast<size_t>(fcount) * 10u + 6u) / 7u);
    std::vector<uint32_t> seen_slots(seen_cap, 0xFFFFFFFFu);
    auto hash_sv = [](std::string_view sv) noexcept -> uint64_t {
        uint64_t h = 14695981039346656037ULL;
        for (unsigned char c : sv) {
            h ^= c;
            h *= 1099511628211ULL;
        }
        return h;
    };

    std::vector<uint32_t> tag_epoch(tmp.tag_names.size(), 0);
    std::string path_scratch;
    path_scratch.reserve(256);

    for (uint32_t i = 0; i < fcount; ++i) {
        CompactEnvelopeData::RawFile rf{};
        uint16_t tcount = 0;
        uint32_t ccount = 0;
        if (!r.read_string(path_scratch) ||
            !r.read_u64(rf.raw_size) ||
            !r.read_u16(tcount)) {
            return false;
        }
        if (!store_paths) {
            // An extension hint, never entered in the path table.
            path_scratch.insert(path_scratch.begin(), '_');
            if (path_scratch != "_" + extstore::extract_safe_ext(path_scratch)) return false;
        } else if (!is_valid_virtual_path(path_scratch)) return false;
        if (static_cast<size_t>(tcount) > r.remaining() / 2) return false;

        rf.path_off = static_cast<uint32_t>(tmp.path_arena.size());
        rf.path_len = static_cast<uint32_t>(path_scratch.size());
        tmp.path_arena.append(path_scratch);

        // Check path uniqueness against previously parsed entries in this envelope.
        if (store_paths) {
            const std::string_view cur_sv(tmp.path_arena.data() + rf.path_off, rf.path_len);
            size_t pos = static_cast<size_t>(hash_sv(cur_sv) % seen_cap);
            for (;;) {
                const uint32_t existing = seen_slots[pos];
                if (existing == 0xFFFFFFFFu) {
                    seen_slots[pos] = i;
                    break;
                }
                const auto& ef = tmp.files[existing];
                const std::string_view ex_sv(tmp.path_arena.data() + ef.path_off, ef.path_len);
                if (ex_sv == cur_sv) return false;
                if (++pos == seen_cap) pos = 0;
            }
        }

        // Tags stay as compact uint16_t indices (2 B/ref == wire size), so multi-tag entries
        // cannot amplify memory and never trip a string-expansion budget.
        rf.tag_begin = static_cast<uint32_t>(tmp.tag_indices.size());
        rf.tag_count = tcount;
        for (uint16_t j = 0; j < tcount; ++j) {
            uint16_t idx = 0;
            if (!r.read_u16(idx)) return false;
            if (idx >= tmp.tag_names.size()) return false;
            if (tag_epoch[idx] == i + 1u) return false;
            tag_epoch[idx] = i + 1u;
            tmp.tag_indices.push_back(idx);
        }

        if (!r.read_u32(ccount)) return false;
        if (static_cast<size_t>(ccount) > r.remaining() / kChunkRefWireBytes) return false;

        rf.chunk_begin = static_cast<uint32_t>(tmp.chunks.size());
        rf.chunk_count = ccount;
        uint64_t raw_offset = 0;
        for (uint32_t j = 0; j < ccount; ++j) {
            CompactEnvelopeData::RawChunkRef rc{};
            if (!r.read_u32(rc.plan_pos) ||
                !r.read_u32(rc.raw_len) ||
                !r.read_u8(rc.flags)) {
                return false;
            }
            if (static_cast<size_t>(rc.plan_pos) >= download_plan.size()) return false;
            if (rc.raw_len == 0 || rc.raw_len > kMaxChunkRawBytes) return false;
            if ((rc.flags & static_cast<uint8_t>(~static_cast<uint8_t>(kChunkFlagCompressed |
                                                                      kChunkFlagCodecMask))) != 0) {
                return false;
            }
            raw_offset += rc.raw_len;
            tmp.chunks.push_back(rc);
        }
        if (raw_offset != rf.raw_size) return false;
        tmp.files.push_back(rf);
    }
    if (!r.at_end()) return false;
    out = std::move(tmp);
    return true;
}

} // namespace detail

bool open_envelope_compact(const ManifestEnvelope& env,
                           const Key32& key,
                           const std::string& expected_aad,
                           CompactEnvelopeData& out) {
    std::vector<uint8_t> plain;
    if (!detail::decrypt_raw_envelope_payload(env, key, expected_aad,
                                              kMinEnvelopePlainBytes, plain)) {
        return false;
    }
    if (!detail::deserialize_file_entries_compact(plain.data(), plain.size(),
                                                  env.download_plan, out, env.stores_paths())) {
        return false;
    }
    if ((env.plain_flags & kFileOrdinals) && env.file_count != out.files.size()) return false;
    out.first_file_id = env.first_file_id;
    out.stores_paths = env.stores_paths();
    out.path_hash = env.path_hash;
    out.key_id        = env.key_id;
    out.content_key   = env.key_id == kPlainKeyId ? Key32{} : derive_content_key(key);
    out.download_plan = &env.download_plan;
    return true;
}

// ============================================================================
// Sorted-CDC Sharding & CMNF fmt 13 Manifest
// ============================================================================
std::string shard_envelope_aad(uint32_t shard_version, uint32_t key_id) {
    return "shard:v" + std::to_string(shard_version) + ":key" + std::to_string(key_id);
}

std::vector<std::vector<FileEntry>> split_entries_sorted_cdc(std::vector<FileEntry> entries) {
    std::vector<std::vector<FileEntry>> shards;
    if (entries.empty()) return shards;

    std::sort(entries.begin(), entries.end(), [](const FileEntry& a, const FileEntry& b) {
        return a.virtual_path < b.virtual_path;
    });

    std::vector<FileEntry> cur;
    cur.reserve(kShardMaxFiles);
    for (size_t i = 0; i < entries.size(); ++i) {
        const std::string& vp = entries[i].virtual_path;
        const Hash32 h = blake3_hash(reinterpret_cast<const uint8_t*>(vp.data()), vp.size());
        cur.push_back(std::move(entries[i]));
        const bool is_last = (i + 1u == entries.size());
        const bool hit_max = (cur.size() >= kShardMaxFiles);
        const bool hit_cdc = (cur.size() >= kShardMinFiles && (h[0] & kShardAvgMask) == 0u);
        if (is_last || hit_max || hit_cdc) {
            shards.push_back(std::move(cur));
            cur.clear();
            cur.reserve(kShardMaxFiles);
        }
    }
    return shards;
}

Hash32 compute_plan_meta_hash(const std::vector<DownloadPlanEntry>& download_plan) {
    Blake3Hasher h;
    constexpr size_t kEntryBytes   = 36u; // 32B chunk_id + 4B comp_len
    constexpr size_t kBatchEntries = 112u; // 4032 bytes on stack
    uint8_t buf[kBatchEntries * kEntryBytes];
    size_t pos = 0;
    for (const auto& dp : download_plan) {
        std::memcpy(buf + pos, dp.chunk_id.data(), 32u);
        buf[pos + 32u] = static_cast<uint8_t>(dp.comp_len & 0xFFu);
        buf[pos + 33u] = static_cast<uint8_t>((dp.comp_len >> 8) & 0xFFu);
        buf[pos + 34u] = static_cast<uint8_t>((dp.comp_len >> 16) & 0xFFu);
        buf[pos + 35u] = static_cast<uint8_t>((dp.comp_len >> 24) & 0xFFu);
        pos += kEntryBytes;
        if (pos == sizeof(buf)) {
            h.update(buf, pos);
            pos = 0;
        }
    }
    if (pos > 0) h.update(buf, pos);
    return h.finalize();
}

ShardKey16 compute_shard_key(const EnvelopeShard& shard,
                             const std::vector<PackVolumeEntry>& pack_table) {
    static constexpr char kDomain[] = "casvfs:shard_key:v1";
    auto put_le32 = [](uint8_t* dst, uint32_t v) noexcept {
        dst[0] = static_cast<uint8_t>(v & 0xFFu);
        dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    };
    auto put_le64 = [](uint8_t* dst, uint64_t v) noexcept {
        dst[0] = static_cast<uint8_t>(v & 0xFFu);
        dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        dst[4] = static_cast<uint8_t>((v >> 32) & 0xFFu);
        dst[5] = static_cast<uint8_t>((v >> 40) & 0xFFu);
        dst[6] = static_cast<uint8_t>((v >> 48) & 0xFFu);
        dst[7] = static_cast<uint8_t>((v >> 56) & 0xFFu);
    };

    Blake3Hasher h;
    constexpr size_t kDomainLen = sizeof(kDomain) - 1u;
    uint8_t hdr[kDomainLen + 17u];
    std::memcpy(hdr, kDomain, kDomainLen);
    put_le32(hdr + kDomainLen, shard.key_id);
    put_le32(hdr + kDomainLen + 4u, shard.shard_version);
    hdr[kDomainLen + 8u] = shard.plain_flags;
    put_le32(hdr + kDomainLen + 9u, shard.plain_raw_len);
    put_le32(hdr + kDomainLen + 13u, static_cast<uint32_t>(shard.cipher_blob.size()));
    h.update(hdr, sizeof(hdr));
    if (shard.plain_flags & kFileOrdinals) {
        uint8_t count[4];
        put_le32(count, shard.file_count);
        h.update(count, sizeof(count));
        h.update(shard.path_hash.data(), shard.path_hash.size());
    }

    if (!shard.cipher_blob.empty()) {
        h.update(shard.cipher_blob.data(), shard.cipher_blob.size());
    }

    uint8_t dp_count_le[4];
    put_le32(dp_count_le, static_cast<uint32_t>(shard.download_plan.size()));
    h.update(dp_count_le, sizeof(dp_count_le));

    constexpr size_t kDpBytes      = 60u; // 32B chunk_id + 16B pack_hash + 8B offset + 4B comp_len
    constexpr size_t kBatchEntries = 64u; // 3840 bytes on stack
    uint8_t buf[kBatchEntries * kDpBytes];
    size_t pos = 0;
    for (const auto& dp : shard.download_plan) {
        if (dp.remote_pack_idx >= pack_table.size()) return ShardKey16{};
        std::memcpy(buf + pos, dp.chunk_id.data(), 32u);
        const auto& ph = pack_table[dp.remote_pack_idx].pack_hash;
        std::memcpy(buf + pos + 32u, ph.data(), 16u);
        put_le64(buf + pos + 48u, dp.remote_offset);
        put_le32(buf + pos + 56u, dp.comp_len);
        pos += kDpBytes;
        if (pos == sizeof(buf)) {
            h.update(buf, pos);
            pos = 0;
        }
    }
    if (pos > 0) h.update(buf, pos);

    const Hash32 digest = h.finalize();
    ShardKey16 out{};
    std::memcpy(out.data(), digest.data(), out.size());
    return out;
}


bool open_shard(const EnvelopeShard& shard,
                const Key32& key,
                std::vector<FileEntry>& out_entries) {
    return open_envelope(shard, key, shard_envelope_aad(shard.shard_version, shard.key_id),
                         out_entries);
}

bool open_shard_compact(const EnvelopeShard& shard,
                        const std::vector<PackVolumeEntry>& pack_table,
                        const Key32& key,
                        CompactEnvelopeData& out) {
    if (!open_envelope_compact(shard, key, shard_envelope_aad(shard.shard_version, shard.key_id),
                               out)) {
        return false;
    }
    out.pack_table = &pack_table;
    return true;
}

bool open_key_shards(const Manifest& manifest,
                     uint32_t key_id,
                     const Key32& key,
                     std::vector<FileEntry>& out_entries) {
    out_entries.clear();
    std::unordered_set<std::string> seen_paths;
    std::vector<FileEntry> all;
    for (const auto& sh : manifest.shards) {
        if (sh.key_id != key_id) continue;
        std::vector<FileEntry> shard_entries;
        if (!open_shard(sh, key, shard_entries)) return false;
        for (auto& fe : shard_entries) {
            if (sh.stores_paths() && !seen_paths.insert(fe.virtual_path).second) {
                return false; // duplicate virtual_path across shards of the same key_id
            }
            all.push_back(std::move(fe));
        }
    }
    out_entries = std::move(all);
    return true;
}

namespace detail {

std::vector<uint8_t> serialize_manifest_internal(const Manifest& m,
                                                 std::vector<ShardKey16>* out_shard_keys,
                                                 bool verify_unique_keys,
                                                 std::vector<uint8_t>* scratch_buf) {
    if (out_shard_keys) out_shard_keys->clear();
    if (m.shards.size() > kMaxManifestShards) return {};
    if (!validate_pack_table(m.pack_table)) return {};
    // The writer enforces the reader's aggregate budget. Without this the packer could publish a
    // manifest that packs cleanly and is refused by every client - the failure surfaces after
    // release, on machines that had nothing to do with producing it.
    if (!manifest_plain_total_within_budget(m.shards)) return {};

    if (verify_unique_keys || out_shard_keys != nullptr) {
        std::unordered_set<ShardKey16, ShardKey16Hash> seen_keys;
        if (verify_unique_keys) seen_keys.reserve(m.shards.size());
        std::vector<ShardKey16> keys;
        if (out_shard_keys) keys.reserve(m.shards.size());
        for (size_t i = 0; i < m.shards.size(); ++i) {
            if (i > 0 && m.shards[i].key_id < m.shards[i - 1].key_id) return {};
            if (!validate_plan_against_pack_table(m.pack_table, m.shards[i].download_plan)) {
                return {};
            }
            const ShardKey16 sk = compute_shard_key(m.shards[i], m.pack_table);
            if (verify_unique_keys && !seen_keys.insert(sk).second) return {};
            if (out_shard_keys) keys.push_back(sk);
        }
        if (out_shard_keys) *out_shard_keys = std::move(keys);
    } else {
        for (size_t i = 1; i < m.shards.size(); ++i) {
            if (m.shards[i].key_id < m.shards[i - 1].key_id) return {};
        }
    }

    BinWriter w = scratch_buf ? BinWriter(std::move(*scratch_buf)) : BinWriter();
    w.reserve(estimate_manifest_bytes(m));
    w.write_u32(kManifestMagic);
    w.write_u32(kManifestFmtVer);
    w.write_u32(m.version);
    w.write_u32(m.salt_id);
    if (!write_pack_table(w, m.pack_table)) {
        if (out_shard_keys) out_shard_keys->clear();
        if (scratch_buf) *scratch_buf = w.take();
        return {};
    }
    w.write_u32(static_cast<uint32_t>(m.shards.size()));
    for (const auto& sh : m.shards) {
        if (!write_envelope_shard(w, sh, m.pack_table)) {
            if (out_shard_keys) out_shard_keys->clear();
            if (scratch_buf) *scratch_buf = w.take();
            return {};
        }
    }
    return w.take();
}

} // namespace detail

std::vector<uint8_t> serialize_manifest(const Manifest& m) {
    return detail::serialize_manifest_internal(m, nullptr, true);
}

bool manifest_plain_total_within_budget(const std::vector<ManifestEnvelope>& shards) {
    uint64_t total = 0;
    for (const auto& sh : shards) {
        total += sh.plain_raw_len;
        if (total > kMaxManifestPlainTotalBytes) return false;
    }
    return true;
}

bool deserialize_manifest(const uint8_t* data, size_t len, Manifest& out) {
    if (!data && len > 0) return false;
    BinReader r(data, len);
    uint32_t magic = 0, fmt = 0;
    if (!r.read_u32(magic) || magic != kManifestMagic ||
        !r.read_u32(fmt) || fmt != kManifestFmtVer) {
        return false;
    }

    Manifest m{};
    if (!r.read_u32(m.version) || !r.read_u32(m.salt_id)) return false;
    if (!detail::read_pack_table(r, m.pack_table)) return false;

    uint32_t shard_count = 0;
    if (!r.read_u32(shard_count)) return false;
    if (shard_count > kMaxManifestShards ||
        static_cast<size_t>(shard_count) > r.remaining() / kMinEnvelopeShardBytes) {
        return false;
    }

    m.shards.resize(shard_count);
    std::unordered_set<ShardKey16, ShardKey16Hash> seen_keys;
    seen_keys.reserve(shard_count);
    for (uint32_t i = 0; i < shard_count; ++i) {
        if (!detail::read_envelope_shard(r, m.pack_table, m.shards[i])) return false;
        if (i > 0 && m.shards[i].key_id < m.shards[i - 1].key_id) return false;
        const ShardKey16 sk = compute_shard_key(m.shards[i], m.pack_table);
        if (!seen_keys.insert(sk).second) return false;
    }
    // Aggregate plaintext, not just per-shard. Each shard is already capped at
    // kMaxEnvelopePlainBytes, but a manifest may declare a million of them, so the sum is what
    // bounds how much a reader can be asked to inflate overall.
    if (!manifest_plain_total_within_budget(m.shards)) return false;
    if (!r.at_end()) return false;
    if (!assign_file_ids(m)) return false;
    out = std::move(m);
    return true;
}

bool peek_manifest_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver) {
    if (!data || len < 8) return false;
    uint32_t magic = 0, fmt = 0;
    BinReader r(data, len);
    if (!r.read_u32(magic) || magic != kManifestMagic) return false;
    if (!r.read_u32(fmt)) return false;
    out_fmt_ver = fmt;
    return true;
}

bool save_manifest_file(const std::string& path, const Manifest& manifest) {
    const auto bytes = serialize_manifest(manifest);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool load_manifest_file(const std::string& path, const PathLayout&, Manifest& out,
                        const std::string&) {
    std::vector<uint8_t> buf;
    if (!read_whole_manifest_file(path, buf)) return false;
    return deserialize_manifest(buf.data(), buf.size(), out);
}

bool load_manifest_file(const std::string& path, Manifest& out) {
    std::vector<uint8_t> buf;
    if (!read_whole_manifest_file(path, buf)) return false;
    return deserialize_manifest(buf.data(), buf.size(), out);
}

// ---------------------------------------------------------------------------------------------
// Canonical content hash

namespace {

// Streaming little-endian writers into Blake3Hasher: zero intermediate buffer allocation even for
// a 250k-file envelope (previously built a ~40 MB contiguous std::vector<uint8_t>).
void HashU8(Blake3Hasher& h, uint8_t v) {
    h.update(&v, 1);
}

void HashU32(Blake3Hasher& h, uint32_t v) {
    const uint8_t b[4] = {
        static_cast<uint8_t>(v & 0xFFu),
        static_cast<uint8_t>((v >> 8) & 0xFFu),
        static_cast<uint8_t>((v >> 16) & 0xFFu),
        static_cast<uint8_t>((v >> 24) & 0xFFu),
    };
    h.update(b, sizeof(b));
}

void HashU64(Blake3Hasher& h, uint64_t v) {
    const uint8_t b[8] = {
        static_cast<uint8_t>(v & 0xFFu),
        static_cast<uint8_t>((v >> 8) & 0xFFu),
        static_cast<uint8_t>((v >> 16) & 0xFFu),
        static_cast<uint8_t>((v >> 24) & 0xFFu),
        static_cast<uint8_t>((v >> 32) & 0xFFu),
        static_cast<uint8_t>((v >> 40) & 0xFFu),
        static_cast<uint8_t>((v >> 48) & 0xFFu),
        static_cast<uint8_t>((v >> 56) & 0xFFu),
    };
    h.update(b, sizeof(b));
}

void HashBytes(Blake3Hasher& h, const void* p, size_t n) {
    if (n > 0) h.update(static_cast<const uint8_t*>(p), n);
}

void HashString(Blake3Hasher& h, std::string_view s) {
    HashU32(h, static_cast<uint32_t>(s.size()));
    HashBytes(h, s.data(), s.size());
}

void HashDomain(Blake3Hasher& h, const char* domain) {
    HashBytes(h, domain, std::strlen(domain) + 1);
}

} // namespace

bool assign_file_ids(Manifest& m) {
    // Offsets belong to the target, never to a reused shard from its base.
    uint64_t next = 0;
    for (auto& sh : m.shards) {
        if (sh.stores_paths() != m.shards.front().stores_paths()) return false;
        if (!(sh.plain_flags & kFileOrdinals)) {
            // Legacy images lack counts for locked shards. Do not expose partial IDs.
            for (auto& s : m.shards) {
                if (!s.stores_paths()) return false;
                s.first_file_id = kInvalidFileId;
            }
            return true;
        }
        sh.first_file_id = static_cast<FileId>(next);
        next += sh.file_count;
        if (next > kInvalidFileId) return false;
    }
    return true;
}

Hash32 shard_path_hash(const std::vector<FileEntry>& entries) {
    Blake3Hasher h;
    for (const auto& e : entries) HashString(h, e.virtual_path);
    return h.finalize();
}

Hash32 file_mapping_hash(const Manifest& m) {
    Blake3Hasher h;
    HashDomain(h, "casvfs.file-index.v1");
    HashU32(h, m.version);
    for (const auto& sh : m.shards) {
        if (!(sh.plain_flags & kFileOrdinals)) return {};
        HashU32(h, sh.key_id);
        HashU32(h, sh.file_count);
        HashBytes(h, sh.path_hash.data(), sh.path_hash.size());
    }
    return h.finalize();
}

bool decode_file_index(const uint8_t* data, size_t len, Hash32& digest,
                       std::vector<std::string>& paths) {
    if (!data || len > kMaxManifestFileBytes) return false;
    BinReader r(data, len);
    uint32_t magic, version, shards;
    if (!r.read_u32(magic) || magic != 0x31494643u || !r.read_u32(version) ||
        !r.read_u32(shards) || shards > kMaxManifestShards) return false;
    Blake3Hasher h;
    HashDomain(h, "casvfs.file-index.v1");
    HashU32(h, version);
    std::vector<std::string> names;
    for (uint32_t i = 0; i < shards; ++i) {
        uint32_t kid, count;
        if (!r.read_u32(kid) || !r.read_u32(count) || count > r.remaining() / 5) return false;
        HashU32(h, kid);
        HashU32(h, count);
        Blake3Hasher group;
        for (uint32_t j = 0; j < count; ++j) {
            std::string name;
            if (!r.read_string(name) || !is_valid_virtual_path(name)) return false;
            HashString(group, name);
            names.push_back(std::move(name));
        }
        const auto value = group.finalize();
        HashBytes(h, value.data(), value.size());
    }
    Hash32 stored{};
    if (!r.read_bytes(stored.data(), stored.size()) || !r.at_end() || stored != h.finalize()) return false;
    digest = stored;
    paths = std::move(names);
    return true;
}

Hash32 compute_envelope_content_hash(uint32_t key_id,
                                     const std::vector<const FileEntry*>& entries) {
    std::vector<const FileEntry*> sorted;
    sorted.reserve(entries.size());
    for (const FileEntry* e : entries) {
        if (e != nullptr) sorted.push_back(e);
    }
    std::sort(sorted.begin(), sorted.end(), [](const FileEntry* a, const FileEntry* b) {
        return a->virtual_path < b->virtual_path;
    });

    Blake3Hasher h;
    HashDomain(h, kEnvelopeContentHashDomain);
    HashU32(h, key_id);
    HashU64(h, static_cast<uint64_t>(sorted.size()));

    std::vector<std::string_view> tags;
    for (const FileEntry* e : sorted) {
        HashString(h, e->virtual_path);
        HashU64(h, e->raw_size);

        tags.clear();
        if (e->tags.empty()) {
            tags.emplace_back(kDefaultTag);
        } else {
            tags.reserve(e->tags.size());
            for (const auto& t : e->tags) tags.emplace_back(t);
            std::sort(tags.begin(), tags.end());
            tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
        }
        HashU32(h, static_cast<uint32_t>(tags.size()));
        for (const auto& t : tags) HashString(h, t);

        HashU32(h, static_cast<uint32_t>(e->chunks.size()));
        for (const auto& c : e->chunks) {
            HashBytes(h, c.chunk_id.data(), c.chunk_id.size());
            HashU64(h, c.raw_offset);
            HashU32(h, c.raw_len);
            HashU32(h, c.comp_len);
            HashU8(h, c.flags);
        }
    }

    return h.finalize();
}

Hash32 compute_compact_envelope_content_hash(uint32_t key_id,
                                             const std::vector<CompactFileRef>& entries) {
    std::vector<CompactFileRef> sorted = entries;
    std::sort(sorted.begin(), sorted.end(), [](const CompactFileRef& a, const CompactFileRef& b) {
        if (!a.env->stores_paths) return a.env->id(a.file_idx) < b.env->id(b.file_idx);
        return a.env->file_path(a.env->files[a.file_idx]) <
               b.env->file_path(b.env->files[b.file_idx]);
    });

    CompactContentHasher digest(key_id, sorted.size());
    for (const auto& ref : sorted) digest.append(*ref.env, ref.file_idx);
    return digest.hash.finalize();
}

CompactContentHasher::CompactContentHasher(uint32_t key_id, uint64_t count) {
    HashDomain(hash, kEnvelopeContentHashDomain);
    HashU32(hash, key_id);
    HashU64(hash, count);
}

void CompactContentHasher::append(const CompactEnvelopeData& env, uint32_t file_idx) {
    auto& h = hash;
    const auto& f = env.files[file_idx];
    if (!env.stores_paths && file_idx == 0) HashBytes(h, env.path_hash.data(), env.path_hash.size());
    HashString(h, env.file_path(f));
    HashU64(h, f.raw_size);

    tags.clear();
    if (f.tag_count == 0) {
        tags.emplace_back(kDefaultTag);
    } else {
        tags.reserve(f.tag_count);
        for (uint16_t j = 0; j < f.tag_count; ++j) {
            tags.emplace_back(env.tag_names[env.tag_indices[f.tag_begin + j]]);
        }
        std::sort(tags.begin(), tags.end());
        tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
    }
    HashU32(h, static_cast<uint32_t>(tags.size()));
    for (const auto& t : tags) HashString(h, t);

    HashU32(h, f.chunk_count);
    uint64_t raw_offset = 0;
    const auto& plan = *env.download_plan;
    for (uint32_t j = 0; j < f.chunk_count; ++j) {
        const auto& rc = env.chunks[f.chunk_begin + j];
        const auto& dp = plan[rc.plan_pos];
        HashBytes(h, dp.chunk_id.data(), dp.chunk_id.size());
        HashU64(h, raw_offset);
        HashU32(h, rc.raw_len);
        HashU32(h, dp.comp_len);
        HashU8(h, rc.flags);
        raw_offset += rc.raw_len;
    }
}

Hash32 compute_view_content_hash(const std::map<uint32_t, Hash32>& envelope_hashes) {
    Blake3Hasher h;
    HashDomain(h, kViewContentHashDomain);
    HashU32(h, static_cast<uint32_t>(envelope_hashes.size()));
    for (const auto& kv : envelope_hashes) {
        HashU32(h, kv.first);
        HashBytes(h, kv.second.data(), kv.second.size());
    }
    return h.finalize();
}

} // namespace casvfs
