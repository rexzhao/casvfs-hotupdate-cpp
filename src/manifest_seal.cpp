// Sealing: the compression/encryption half of a manifest envelope.
//
// Split out of manifest.cpp so the client runtime never links it. Sealing calls into zstd's
// encoder, and casvfs_shared is built against the decompressor-only amalgamation - so this file
// living in the offline source set is what makes "the shipped library contains no encoder"
// an enforced property rather than a promise. If a runtime path ever calls seal_envelope, the
// link fails.

#include "casvfs/manifest.hpp"
#include "manifest_internal.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"

#include <cstring>

namespace casvfs {

namespace detail {

bool seal_raw_envelope_payload(const std::vector<uint8_t>& plain,
                               const Key32& key,
                               int compression_level,
                               ManifestEnvelope& env) {
    if (plain.size() > kMaxEnvelopePlainBytes) return false;
    const CompressResult cr = smart_compress(plain.data(), plain.size(), compression_level);
    env.plain_flags   = cr.flags | (env.plain_flags & (kNoChunkCompression | kFileOrdinals | kOmitPaths));
    env.plain_raw_len = static_cast<uint32_t>(plain.size());

    const std::string meta_aad =
        envelope_aad_with_meta(indexed_aad(env), env.plain_flags, env.plain_raw_len, env.download_plan);

    if (env.key_id == kPlainKeyId) {
        const auto digest = public_payload_hash(meta_aad, cr.payload.data(), cr.payload.size());
        env.cipher_blob.reserve(digest.size() + cr.payload.size());
        env.cipher_blob.assign(digest.begin(), digest.end());
        env.cipher_blob.insert(env.cipher_blob.end(), cr.payload.begin(), cr.payload.end());
        return true;
    }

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

    env.cipher_blob.clear();
    env.cipher_blob.reserve(kAeadNonceSize + ct.size());
    env.cipher_blob.insert(env.cipher_blob.end(), nonce, nonce + kAeadNonceSize);
    env.cipher_blob.insert(env.cipher_blob.end(), ct.begin(), ct.end());
    return true;
}

} // namespace detail


ManifestEnvelope seal_envelope(uint32_t key_id,
                               const std::string& aad,
                               const Key32& key,
                               const std::vector<FileEntry>& entries,
                               const std::vector<DownloadPlanEntry>& download_plan,
                               int compression_level, bool compress_chunks, bool store_paths) {
    ManifestEnvelope env{};
    env.key_id        = key_id;
    if (!compress_chunks) env.plain_flags = kNoChunkCompression;
    env.plain_flags |= kFileOrdinals;
    if (!store_paths) env.plain_flags |= kOmitPaths;
    env.file_count = static_cast<uint32_t>(entries.size());
    env.path_hash = shard_path_hash(entries);
    env.aad           = aad;
    env.download_plan = download_plan;

    std::vector<uint8_t> plain;
    if (!serialize_file_entries(entries, env.download_plan, plain, store_paths)) return env;
    if (!detail::seal_raw_envelope_payload(plain, key, compression_level, env)) {
        env.cipher_blob.clear();
    }
    return env;
}

EnvelopeShard seal_shard(uint32_t key_id,
                         uint32_t shard_version,
                         const Key32& key,
                         const std::vector<FileEntry>& entries,
                         const std::vector<DownloadPlanEntry>& download_plan,
                         int compression_level, bool compress_chunks, bool store_paths) {
    EnvelopeShard sh = seal_envelope(key_id, shard_envelope_aad(shard_version, key_id),
                                     key, entries, download_plan, compression_level, compress_chunks, store_paths);
    sh.shard_version = shard_version;
    return sh;
}


} // namespace casvfs
