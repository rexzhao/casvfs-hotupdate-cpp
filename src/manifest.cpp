#include "casvfs/manifest.hpp"
#include "casvfs/crypto.hpp"
#include <cstring>
#include <fstream>

namespace casvfs {

namespace {

constexpr uint32_t kManifestMagic  = 0x464E4D43u; // "CMNF"
constexpr uint32_t kManifestFmtVer = 1u;
constexpr uint32_t kKeyringMagic   = 0x47524B43u; // "CKRG"

constexpr size_t kKeyringEntryBytes       = 4 + 32;
constexpr size_t kDownloadPlanEntryBytes  = 32 + 4 + 8 + 4;
constexpr size_t kMinEnvelopeEntryBytes   = 4 + 4 + 4;
constexpr size_t kMinFileEntryBytes       = 4 + 8 + 32 + 4;
constexpr size_t kChunkRefBytes           = 32 + 32 + 8 + 4 + 4 + 1;

class BinWriter {
public:
    void write_u8(uint8_t v) { buf_.push_back(v); }
    void write_u32(uint32_t v) {
        buf_.push_back(static_cast<uint8_t>(v & 0xFFu));
        buf_.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        buf_.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
        buf_.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    }
    void write_u64(uint64_t v) {
        write_u32(static_cast<uint32_t>(v & 0xFFFFFFFFull));
        write_u32(static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFull));
    }
    void write_bytes(const uint8_t* p, size_t n) {
        if (n > 0) buf_.insert(buf_.end(), p, p + n);
    }
    void write_string(const std::string& s) {
        write_u32(static_cast<uint32_t>(s.size()));
        write_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    }
    std::vector<uint8_t> take() { return std::move(buf_); }

private:
    std::vector<uint8_t> buf_;
};

class BinReader {
public:
    BinReader(const uint8_t* p, size_t n) : p_(p), n_(n) {}

    size_t remaining() const noexcept { return n_ - pos_; }

    bool read_u8(uint8_t& v) {
        if (1 > remaining()) return false;
        v = p_[pos_++];
        return true;
    }
    bool read_u32(uint32_t& v) {
        if (4 > remaining()) return false;
        v = static_cast<uint32_t>(p_[pos_]) |
            (static_cast<uint32_t>(p_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(p_[pos_ + 2]) << 16) |
            (static_cast<uint32_t>(p_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    bool read_u64(uint64_t& v) {
        uint32_t lo = 0, hi = 0;
        if (!read_u32(lo) || !read_u32(hi)) return false;
        v = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        return true;
    }
    bool read_bytes(uint8_t* dst, size_t n) {
        if (n > remaining()) return false;
        if (n > 0) std::memcpy(dst, p_ + pos_, n);
        pos_ += n;
        return true;
    }
    bool read_string(std::string& s) {
        uint32_t len = 0;
        if (!read_u32(len) || static_cast<size_t>(len) > remaining()) return false;
        s.assign(reinterpret_cast<const char*>(p_ + pos_), len);
        pos_ += len;
        return true;
    }
    bool at_end() const noexcept { return pos_ == n_; }

private:
    const uint8_t* p_;
    size_t n_;
    size_t pos_ = 0;
};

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

void Keyring::remove_key(uint32_t key_id) {
    keys_.erase(key_id);
}

std::vector<uint32_t> Keyring::list_key_ids() const {
    std::vector<uint32_t> ids;
    ids.reserve(keys_.size());
    for (const auto& kv : keys_) ids.push_back(kv.first);
    return ids;
}

std::vector<uint8_t> Keyring::serialize() const {
    BinWriter w;
    w.write_u32(kKeyringMagic);
    w.write_u32(static_cast<uint32_t>(keys_.size()));
    for (const auto& kv : keys_) {
        w.write_u32(kv.first);
        w.write_bytes(kv.second.data(), 32);
    }
    return w.take();
}

bool Keyring::deserialize(const uint8_t* data, size_t len) {
    if (!data && len > 0) return false;
    BinReader r(data, len);
    uint32_t magic = 0, count = 0;
    if (!r.read_u32(magic) || magic != kKeyringMagic || !r.read_u32(count)) return false;
    if (static_cast<size_t>(count) > r.remaining() / kKeyringEntryBytes) return false;

    std::unordered_map<uint32_t, Key32> tmp;
    tmp.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t kid = 0;
        Key32 k{};
        if (!r.read_u32(kid) || !r.read_bytes(k.data(), 32)) return false;
        tmp[kid] = k;
    }
    if (!r.at_end()) return false;
    keys_ = std::move(tmp);
    return true;
}

// ============================================================================
// FileEntries & Envelopes
// ============================================================================
std::vector<uint8_t> serialize_file_entries(const std::vector<FileEntry>& entries) {
    BinWriter w;
    w.write_u32(static_cast<uint32_t>(entries.size()));
    for (const auto& fe : entries) {
        w.write_string(fe.virtual_path);
        w.write_u64(fe.raw_size);
        w.write_bytes(fe.file_hash.data(), 32);
        w.write_u32(static_cast<uint32_t>(fe.chunks.size()));
        for (const auto& c : fe.chunks) {
            w.write_bytes(c.chunk_id.data(), 32);
            w.write_bytes(c.enc_key.data(), 32);
            w.write_u64(c.raw_offset);
            w.write_u32(c.raw_len);
            w.write_u32(c.comp_len);
            w.write_u8(c.flags);
        }
    }
    return w.take();
}

bool deserialize_file_entries(const uint8_t* data, size_t len, std::vector<FileEntry>& out) {
    if (!data && len > 0) return false;
    BinReader r(data, len);
    uint32_t fcount = 0;
    if (!r.read_u32(fcount)) return false;
    if (static_cast<size_t>(fcount) > r.remaining() / kMinFileEntryBytes) return false;

    std::vector<FileEntry> tmp;
    tmp.reserve(fcount);
    for (uint32_t i = 0; i < fcount; ++i) {
        FileEntry fe{};
        uint32_t ccount = 0;
        if (!r.read_string(fe.virtual_path) ||
            !r.read_u64(fe.raw_size) ||
            !r.read_bytes(fe.file_hash.data(), 32) ||
            !r.read_u32(ccount)) {
            return false;
        }
        if (static_cast<size_t>(ccount) > r.remaining() / kChunkRefBytes) return false;
        fe.chunks.resize(ccount);
        for (uint32_t j = 0; j < ccount; ++j) {
            auto& c = fe.chunks[j];
            if (!r.read_bytes(c.chunk_id.data(), 32) ||
                !r.read_bytes(c.enc_key.data(), 32) ||
                !r.read_u64(c.raw_offset) ||
                !r.read_u32(c.raw_len) ||
                !r.read_u32(c.comp_len) ||
                !r.read_u8(c.flags)) {
                return false;
            }
        }
        tmp.push_back(std::move(fe));
    }
    if (!r.at_end()) return false;
    out = std::move(tmp);
    return true;
}

ManifestEnvelope seal_envelope(uint32_t key_id,
                               const std::string& aad,
                               const Key32& key,
                               const std::vector<FileEntry>& entries) {
    const std::vector<uint8_t> plain = serialize_file_entries(entries);
    // Deterministic synthetic 12-byte nonce derived from (key, aad, plain) so offline builds are 100% deterministic
    Blake3Hasher nh(key);
    nh.update(reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
    if (!plain.empty()) nh.update(plain.data(), plain.size());
    const Hash32 nonce_hash = nh.finalize();
    uint8_t nonce[kAeadNonceSize];
    std::memcpy(nonce, nonce_hash.data(), kAeadNonceSize);

    std::vector<uint8_t> ct = chacha20_poly1305_encrypt(
        key, nonce,
        reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
        plain.data(), plain.size());

    ManifestEnvelope env{};
    env.key_id = key_id;
    env.aad    = aad;
    env.cipher_blob.reserve(kAeadNonceSize + ct.size());
    env.cipher_blob.insert(env.cipher_blob.end(), nonce, nonce + kAeadNonceSize);
    env.cipher_blob.insert(env.cipher_blob.end(), ct.begin(), ct.end());
    return env;
}

bool open_envelope(const ManifestEnvelope& env,
                   const Key32& key,
                   std::vector<FileEntry>& out_entries) {
    if (env.cipher_blob.size() < kAeadNonceSize + kAeadTagSize) return false;
    const uint8_t* nonce = env.cipher_blob.data();
    const uint8_t* ct    = env.cipher_blob.data() + kAeadNonceSize;
    const size_t   ct_len = env.cipher_blob.size() - kAeadNonceSize;

    std::vector<uint8_t> plain;
    if (!chacha20_poly1305_decrypt(
            key, nonce,
            reinterpret_cast<const uint8_t*>(env.aad.data()), env.aad.size(),
            ct, ct_len, plain)) {
        return false;
    }
    return deserialize_file_entries(plain.data(), plain.size(), out_entries);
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

    w.write_u32(static_cast<uint32_t>(m.download_plan.size()));
    for (const auto& dp : m.download_plan) {
        w.write_bytes(dp.chunk_id.data(), 32);
        w.write_u32(dp.remote_pack_id);
        w.write_u64(dp.remote_offset);
        w.write_u32(dp.comp_len);
    }

    w.write_u32(static_cast<uint32_t>(m.envelopes.size()));
    for (const auto& env : m.envelopes) {
        w.write_u32(env.key_id);
        w.write_string(env.aad);
        w.write_u32(static_cast<uint32_t>(env.cipher_blob.size()));
        w.write_bytes(env.cipher_blob.data(), env.cipher_blob.size());
    }
    return w.take();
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
    uint32_t dp_count = 0, env_count = 0;
    if (!r.read_u32(m.version) || !r.read_u32(m.salt_id) || !r.read_u32(dp_count)) {
        return false;
    }
    if (static_cast<size_t>(dp_count) > r.remaining() / kDownloadPlanEntryBytes) {
        return false;
    }
    m.download_plan.resize(dp_count);
    for (uint32_t i = 0; i < dp_count; ++i) {
        auto& dp = m.download_plan[i];
        if (!r.read_bytes(dp.chunk_id.data(), 32) ||
            !r.read_u32(dp.remote_pack_id) ||
            !r.read_u64(dp.remote_offset) ||
            !r.read_u32(dp.comp_len)) {
            return false;
        }
    }

    if (!r.read_u32(env_count)) return false;
    if (static_cast<size_t>(env_count) > r.remaining() / kMinEnvelopeEntryBytes) {
        return false;
    }
    m.envelopes.resize(env_count);
    for (uint32_t i = 0; i < env_count; ++i) {
        auto& env = m.envelopes[i];
        uint32_t blob_len = 0;
        if (!r.read_u32(env.key_id) || !r.read_string(env.aad) || !r.read_u32(blob_len)) {
            return false;
        }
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
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    ofs.flush();
    return static_cast<bool>(ofs);
}

bool load_manifest_file(const std::string& path, Manifest& out) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0) return false;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return false;
    return deserialize_manifest(buf.data(), buf.size(), out);
}

} // namespace casvfs
