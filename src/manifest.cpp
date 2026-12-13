#include "casvfs/manifest.hpp"
#include "compact_file_table.hpp"
#include "fs_utf8.hpp"
#include "bin_io.hpp"
#include "virtual_path.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/volume_store.hpp"
#include <algorithm>
#include <cstring>
#include <map>
#include <fstream>
#include <limits>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace casvfs {

namespace {

// The two wire formats share one byte-order implementation (src/bin_io.hpp).
using binio::BinReader;
using binio::BinWriter;

constexpr uint32_t kManifestMagic = 0x464E4D43u; // "CMNF"

// The AEAD covers the envelope's own header fields, not only the payload. Without this a
// manifest could be edited to claim plain_raw_len = 256 MB and the reader would allocate
// that much before authentication ever ran; with it, any change to flags or length makes the
// tag check fail. fmt_ver 4 is the version that introduced it.
// fmt 9: the envelope's own download_plan is plaintext, and it is what turns a plan_pos into a
// chunk_id, so it has to be authenticated alongside the ciphertext.
//
// What is covered: (chunk_id, comp_len) of every row, in order. chunk_id is the identity of the
// blob and comp_len is its stored length, so a swapped or edited row fails the tag instead of
// pointing a reader at somebody else's bytes. What is deliberately not covered:
// remote_pack_id and remote_offset - where a blob is served from is a mirroring decision that must
// stay free to change without re-sealing, and a lie about it only breaks the download, never
// redirects a verified chunk to wrong content.
std::string envelope_aad_with_meta(const std::string& aad, uint8_t plain_flags,
                                   uint32_t plain_raw_len,
                                   const std::vector<DownloadPlanEntry>& download_plan) {
    std::string with_meta = aad;
    with_meta += "|f";
    with_meta += std::to_string(plain_flags);
    with_meta += "|l";
    with_meta += std::to_string(plain_raw_len);

    // A fixed-size summary rather than the rows themselves: the AAD stays a short string whatever
    // the plan size, and BLAKE3 over the rows binds them in order (a swap changes the sum).
    with_meta += "|p";
    with_meta += std::to_string(download_plan.size());
    if (!download_plan.empty()) {
        Blake3Hasher h;
        for (const auto& dp : download_plan) {
            h.update(dp.chunk_id.data(), dp.chunk_id.size());
            const uint8_t le[4] = {
                static_cast<uint8_t>(dp.comp_len & 0xFFu),
                static_cast<uint8_t>((dp.comp_len >> 8) & 0xFFu),
                static_cast<uint8_t>((dp.comp_len >> 16) & 0xFFu),
                static_cast<uint8_t>((dp.comp_len >> 24) & 0xFFu),
            };
            h.update(le, sizeof(le));
        }
        const Hash32 sum = h.finalize();
        static const char* kHex = "0123456789abcdef";
        for (uint8_t b : sum) {
            with_meta += kHex[b >> 4];
            with_meta += kHex[b & 0x0Fu];
        }
    }
    return with_meta;
}
// fmt 11: pack_table entry = pack_hash(16) + LEB128 byte_size(>=1) + flags(1).
constexpr size_t kMinPackVolumeEntryBytes   = 16 + 1 + 1;
// fmt 11: chunk_id(32) + 3 LEB128 varints (remote_pack_idx, remote_offset, comp_len; >=1B each).
constexpr size_t kMinDownloadPlanEntryBytes = 32 + 3;
constexpr size_t kMinEnvelopeEntryBytes     = 4 + 4 + 1 + 4 + 4;
// Serialized FileEntry size with zero tags and zero chunks: path length(4) + raw_size(8)
// + file_tag_count(2) + chunk_count(4).
constexpr size_t kEmptyFileEntryBytes    = 4 + 8 + 2 + 4;
// Tags are addressed by a u16 index, so an envelope cannot carry more than this many.
constexpr size_t kMaxTagsPerEnvelope     = 0xFFFFu;

// Hand-written unsigned LEB128 varint (fmt 10 download_plan integer fields).
void write_varint_u64(BinWriter& w, uint64_t v) {
    while (v >= 0x80u) {
        w.write_u8(static_cast<uint8_t>((v & 0x7Fu) | 0x80u));
        v >>= 7;
    }
    w.write_u8(static_cast<uint8_t>(v));
}

// Strict canonical LEB128 decoder:
//  - at most 10 bytes, and byte 9 must be <= 1 (prevents shift overflow / >64-bit values)
//  - rejects truncated streams
//  - rejects non-canonical trailing 0x00 bytes (i > 0 && b == 0)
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

} // namespace


// ============================================================================
// Keyring
// ============================================================================
void Keyring::set_key(uint32_t key_id, const Key32& key) {
    keys_[key_id] = key;
}

bool Keyring::has_key(uint32_t key_id) const {
    return keys_.find(key_id) != keys_.end();
}

bool Keyring::get_key(uint32_t key_id, Key32& out) const {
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
                            std::vector<uint8_t>& out) {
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
        for (const auto& c : fe.chunks) {
            // Only the compressed bit and the codec field are defined; the reader rejects a
            // reserved bit, so writing one would publish an unreadable image.
            if ((c.flags & static_cast<uint8_t>(~static_cast<uint8_t>(kChunkFlagCompressed |
                                                                    kChunkFlagCodecMask))) != 0) {
                return false;
            }
        }
    }
    out.clear();

    BinWriter w;
    w.write_u16(static_cast<uint16_t>(tag_table.tags.size()));
    for (const auto& tag : tag_table.tags) w.write_string(tag);

    w.write_u32(static_cast<uint32_t>(entries.size()));
    for (const auto& fe : entries) {
        w.write_string(fe.virtual_path);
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
                              std::vector<FileEntry>& out) {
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
        if (!is_valid_virtual_path(fe.virtual_path)) return false;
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
        if (!seen_paths.insert(fe.virtual_path).second) return false;
        tmp.push_back(std::move(fe));
    }
    if (!r.at_end()) return false;
    out = std::move(tmp);
    return true;
}

ManifestEnvelope seal_envelope(uint32_t key_id,
                               const std::string& aad,
                               const Key32& key,
                               const std::vector<FileEntry>& entries,
                               const std::vector<DownloadPlanEntry>& download_plan,
                               int compression_level) {
    // The plan is copied into the envelope before sealing: from here on it is part of the same
    // authenticated document as the entries, so plan_pos resolves against exactly this vector.
    ManifestEnvelope env{};
    env.key_id        = key_id;
    env.aad           = aad;
    env.download_plan = download_plan;

    std::vector<uint8_t> plain;
    if (!serialize_file_entries(entries, env.download_plan, plain)) return env;
    if (plain.size() > kMaxEnvelopePlainBytes) return env;

    // Compress inside the AEAD boundary and record the codec next to the ciphertext
    // so open_envelope() can reproduce it; raw fallback is flags == 0.
    const CompressResult cr = smart_compress(plain.data(), plain.size(), compression_level);
    env.plain_flags   = cr.flags;
    env.plain_raw_len = static_cast<uint32_t>(plain.size());

    // The header fields and the plan are authenticated as part of the AAD (see
    // envelope_aad_with_meta).
    const std::string meta_aad =
        envelope_aad_with_meta(aad, env.plain_flags, env.plain_raw_len, env.download_plan);

    // Deterministic synthetic 12-byte nonce derived from (key, aad, stored payload) so
    // offline builds are 100% deterministic.
    Blake3Hasher nh(key);
    nh.update(reinterpret_cast<const uint8_t*>(meta_aad.data()), meta_aad.size());
    if (!cr.payload.empty()) nh.update(cr.payload.data(), cr.payload.size());
    const Hash32 nonce_hash = nh.finalize();
    uint8_t nonce[kAeadNonceSize];
    std::memcpy(nonce, nonce_hash.data(), kAeadNonceSize);

    std::vector<uint8_t> ct = chacha20_poly1305_encrypt(
        key, nonce,
        reinterpret_cast<const uint8_t*>(meta_aad.data()), meta_aad.size(),
        cr.payload.data(), cr.payload.size());

    env.cipher_blob.reserve(kAeadNonceSize + ct.size());
    env.cipher_blob.insert(env.cipher_blob.end(), nonce, nonce + kAeadNonceSize);
    env.cipher_blob.insert(env.cipher_blob.end(), ct.begin(), ct.end());
    return env;
}

bool open_envelope(const ManifestEnvelope& env,
                   const Key32& key,
                   const std::string& expected_aad,
                   std::vector<FileEntry>& out_entries) {
    // Version-bound (or shard-bound) AAD is checked before any crypto so a spliced
    // envelope is rejected as a mismatch rather than as a generic decrypt failure.
    if (env.aad != expected_aad) return false;
    if (env.cipher_blob.size() < kAeadNonceSize + kAeadTagSize) return false;
    if (env.plain_raw_len < kMinEnvelopePlainBytes ||
        env.plain_raw_len > kMaxEnvelopePlainBytes) {
        return false;
    }

    const uint8_t* nonce = env.cipher_blob.data();
    const uint8_t* ct    = env.cipher_blob.data() + kAeadNonceSize;
    const size_t   ct_len = env.cipher_blob.size() - kAeadNonceSize;

    // Rebuilding the meta AAD from the file's own fields is what makes tampering fail: a
    // changed plain_flags or plain_raw_len produces a different AAD, so the tag no longer
    // verifies and nothing is decompressed with an attacker-chosen bound.
    const std::string meta_aad =
        envelope_aad_with_meta(expected_aad, env.plain_flags, env.plain_raw_len,
                               env.download_plan);

    std::vector<uint8_t> payload;
    if (!chacha20_poly1305_decrypt(
            key, nonce,
            reinterpret_cast<const uint8_t*>(meta_aad.data()), meta_aad.size(),
            ct, ct_len, payload)) {
        return false;
    }

    std::vector<uint8_t> plain;
    // smart_decompress() enforces the recorded plain size, which is what makes the
    // declared bound above an actual bound and not just a header check. The ceiling is the
    // envelope's own kMaxEnvelopePlainBytes, not the per-chunk one: a file table is a different
    // order of magnitude from a chunk (the shipped line is already ~31 MB compressed).
    if (!smart_decompress(payload.data(), payload.size(), env.plain_flags,
                          env.plain_raw_len, plain, kMaxEnvelopePlainBytes)) {
        return false;
    }
    if (plain.size() != env.plain_raw_len) return false;
    if (!deserialize_file_entries(plain.data(), plain.size(), env.download_plan, out_entries)) {
        return false;
    }
    // The chunk key is not in the manifest: it is derived from the key that just opened this
    // envelope, which is exactly the authority a reader already holds.
    const Key32 content_key = derive_content_key(key);
    for (auto& fe : out_entries) fe.content_key = content_key;
    return true;
}

namespace {

bool deserialize_file_entries_compact(const uint8_t* data, size_t len,
                                      const std::vector<DownloadPlanEntry>& download_plan,
                                      CompactEnvelopeData& out) {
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
    tmp.path_arena.reserve(std::min<size_t>(len, static_cast<size_t>(fcount) * 48u));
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
        if (!is_valid_virtual_path(path_scratch)) return false;
        if (static_cast<size_t>(tcount) > r.remaining() / 2) return false;

        rf.path_off = static_cast<uint32_t>(tmp.path_arena.size());
        rf.path_len = static_cast<uint32_t>(path_scratch.size());
        tmp.path_arena.append(path_scratch);

        // Check path uniqueness against previously parsed entries in this envelope.
        {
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

} // namespace

bool open_envelope_compact(const ManifestEnvelope& env,
                           const Key32& key,
                           const std::string& expected_aad,
                           CompactEnvelopeData& out) {
    if (env.aad != expected_aad) return false;
    if (env.cipher_blob.size() < kAeadNonceSize + kAeadTagSize) return false;
    if (env.plain_raw_len < kMinEnvelopePlainBytes ||
        env.plain_raw_len > kMaxEnvelopePlainBytes) {
        return false;
    }

    const uint8_t* nonce  = env.cipher_blob.data();
    const uint8_t* ct     = env.cipher_blob.data() + kAeadNonceSize;
    const size_t   ct_len = env.cipher_blob.size() - kAeadNonceSize;

    const std::string meta_aad =
        envelope_aad_with_meta(expected_aad, env.plain_flags, env.plain_raw_len,
                               env.download_plan);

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
    // Release ciphertext buffer early to reduce peak memory during decode.
    std::vector<uint8_t>().swap(payload);

    if (!deserialize_file_entries_compact(plain.data(), plain.size(), env.download_plan, out)) {
        return false;
    }
    out.key_id        = env.key_id;
    out.content_key   = derive_content_key(key);
    out.download_plan = &env.download_plan;
    return true;
}

// ============================================================================
// Full Manifest Serialization
// ============================================================================
std::vector<uint8_t> serialize_manifest(const Manifest& m) {
    BinWriter w;
    w.write_u32(kManifestMagic);
    w.write_u32(kManifestFmtVer);
    w.write_u32(m.version);
    w.write_u32(m.salt_id);

    // fmt 11: top-level content-addressed pack_table.
    write_varint_u64(w, m.pack_table.size());
    for (const auto& pv : m.pack_table) {
        if ((pv.flags & static_cast<uint8_t>(~kPackFlagSealed)) != 0) {
            return {};
        }
        w.write_bytes(pv.pack_hash.data(), pv.pack_hash.size());
        write_varint_u64(w, pv.byte_size);
        w.write_u8(pv.flags);
    }

    w.write_u32(static_cast<uint32_t>(m.envelopes.size()));
    for (const auto& env : m.envelopes) {
        w.write_u32(env.key_id);
        w.write_string(env.aad);
        // fmt 11: the envelope's own location table, indexing into Manifest::pack_table.
        w.write_u32(static_cast<uint32_t>(env.download_plan.size()));
        for (const auto& dp : env.download_plan) {
            if (dp.remote_pack_idx >= m.pack_table.size()) {
                return {};
            }
            const uint64_t vol_size = m.pack_table[dp.remote_pack_idx].byte_size;
            if (dp.comp_len > vol_size || dp.remote_offset > vol_size - dp.comp_len) {
                return {};
            }
            w.write_bytes(dp.chunk_id.data(), 32);
            write_varint_u64(w, dp.remote_pack_idx);
            write_varint_u64(w, dp.remote_offset);
            write_varint_u64(w, dp.comp_len);
        }
        w.write_u8(env.plain_flags);
        w.write_u32(env.plain_raw_len);
        w.write_u32(static_cast<uint32_t>(env.cipher_blob.size()));
        w.write_bytes(env.cipher_blob.data(), env.cipher_blob.size());
    }
    return w.take();
}

bool deserialize_manifest(const uint8_t* data, size_t len, Manifest& out) {
    if (!data && len > 0) return false;
    BinReader r(data, len);
    uint32_t magic = 0, fmt = 0;
    // fmt_ver 1 is rejected on purpose: the v1 layout (81-byte ChunkRef, uncompressed
    // envelope) has no reader left, and reporting it as "corrupt" would hide upgrades
    // that ship an old manifest. Callers surface this as a version mismatch.
    if (!r.read_u32(magic) || magic != kManifestMagic ||
        !r.read_u32(fmt) || fmt != kManifestFmtVer) {
        return false;
    }

    Manifest m{};
    uint32_t env_count = 0;
    if (!r.read_u32(m.version) || !r.read_u32(m.salt_id)) {
        return false;
    }

    uint64_t pack_count = 0;
    if (!read_varint_u64(r, pack_count)) return false;
    if (pack_count > r.remaining() / kMinPackVolumeEntryBytes) return false;
    m.pack_table.resize(static_cast<size_t>(pack_count));
    for (size_t i = 0; i < m.pack_table.size(); ++i) {
        auto& pv = m.pack_table[i];
        if (!r.read_bytes(pv.pack_hash.data(), pv.pack_hash.size()) ||
            !read_varint_u64(r, pv.byte_size) ||
            !r.read_u8(pv.flags)) {
            return false;
        }
        if ((pv.flags & static_cast<uint8_t>(~kPackFlagSealed)) != 0) {
            return false;
        }
    }

    if (!r.read_u32(env_count)) return false;
    if (static_cast<size_t>(env_count) > r.remaining() / kMinEnvelopeEntryBytes) {
        return false;
    }
    m.envelopes.resize(env_count);
    // A repeated key_id is refused rather than merged: since fmt 9 each envelope owns the
    // location table for its own chunks, so two envelopes under one key would be two competing
    // plans for the same content key, and which one a reader trusts would depend on order.
    std::unordered_set<uint32_t> seen_key_ids;
    seen_key_ids.reserve(env_count);
    for (uint32_t i = 0; i < env_count; ++i) {
        auto& env = m.envelopes[i];
        uint32_t blob_len = 0, dp_count = 0;
        if (!r.read_u32(env.key_id) || !r.read_string(env.aad)) return false;
        if (!seen_key_ids.insert(env.key_id).second) return false;
        if (!r.read_u32(dp_count)) return false;
        if (static_cast<size_t>(dp_count) > r.remaining() / kMinDownloadPlanEntryBytes) {
            return false;
        }
        env.download_plan.resize(dp_count);
        for (uint32_t j = 0; j < dp_count; ++j) {
            auto& dp = env.download_plan[j];
            if (!r.read_bytes(dp.chunk_id.data(), 32) ||
                !read_varint_u32(r, dp.remote_pack_idx) ||
                !read_varint_u64(r, dp.remote_offset) ||
                !read_varint_u32(r, dp.comp_len)) {
                return false;
            }
            if (dp.remote_pack_idx >= m.pack_table.size()) return false;
            const uint64_t vol_size = m.pack_table[dp.remote_pack_idx].byte_size;
            if (dp.comp_len > vol_size || dp.remote_offset > vol_size - dp.comp_len) {
                return false;
            }
        }
        if (!r.read_u8(env.plain_flags) || !r.read_u32(env.plain_raw_len) ||
            !r.read_u32(blob_len)) {
            return false;
        }
        // Rejected here rather than at open time: a manifest carrying an impossible
        // plain size is malformed, not merely locked.
        if (env.plain_raw_len < kMinEnvelopePlainBytes ||
            env.plain_raw_len > kMaxEnvelopePlainBytes) {
            return false;
        }
        // Same reasoning for the ciphertext: a blob that cannot even hold a nonce and
        // a tag was never sealed or was truncated, so it must not pass as "locked".
        if (blob_len < kAeadNonceSize + kAeadTagSize) return false;
        if (static_cast<size_t>(blob_len) > r.remaining()) return false;
        env.cipher_blob.resize(blob_len);
        if (!r.read_bytes(env.cipher_blob.data(), blob_len)) return false;
    }

    if (!r.at_end()) return false;
    out = std::move(m);
    return true;
}

bool save_manifest_file(const std::string& path, const Manifest& manifest) {
    const auto bytes = serialize_manifest(manifest);
    // An empty result means serialization refused (counts a u16 cannot hold): writing it
    // would publish a 0-byte manifest instead of failing.
    if (bytes.empty()) return false;
    // Through the store's atomic write, like a patch image: a manifest is what a reader uses to
    // locate every chunk, so a truncated one (crash mid-write, full disk) is worse than none -
    // and a plain ofstream truncates the destination before it knows whether the write will fit.
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool peek_manifest_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver) {
    // magic (4) + fmt_ver (4) is the whole prefix this needs.
    if (!data || len < 8) return false;
    uint32_t magic = 0, fmt = 0;
    BinReader r(data, len);
    if (!r.read_u32(magic) || magic != kManifestMagic) return false;
    if (!r.read_u32(fmt)) return false;
    out_fmt_ver = fmt;
    return true;
}

bool load_manifest_file(const std::string& path, Manifest& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const std::streamoff sz = ifs.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > kMaxManifestFileBytes) return false;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz))) return false;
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
        return a.env->file_path(a.env->files[a.file_idx]) <
               b.env->file_path(b.env->files[b.file_idx]);
    });

    Blake3Hasher h;
    HashDomain(h, kEnvelopeContentHashDomain);
    HashU32(h, key_id);
    HashU64(h, static_cast<uint64_t>(sorted.size()));

    std::vector<std::string_view> tags;
    for (const auto& ref : sorted) {
        const auto& env = *ref.env;
        const auto& f   = env.files[ref.file_idx];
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

    return h.finalize();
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
