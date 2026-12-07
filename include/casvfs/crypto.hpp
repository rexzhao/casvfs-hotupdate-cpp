#pragma once

#include "casvfs/types.hpp"
#include <cstddef>
#include <cstdint>
#include <vector>

namespace casvfs {

// Standard IEEE 802.3 CRC32
uint32_t crc32(const uint8_t* data, size_t len, uint32_t init = 0) noexcept;

// BLAKE3 cryptographic hash (official spec: standard & keyed_hash modes)
class Blake3Hasher {
public:
    Blake3Hasher();
    explicit Blake3Hasher(const Key32& key);

    void update(const uint8_t* data, size_t len);
    Hash32 finalize() const;

private:
    struct ChunkState {
        uint32_t cv[8];
        uint64_t chunk_counter;
        uint8_t  buf[64];
        uint8_t  buf_len;
        uint8_t  blocks_compressed;
        uint8_t  flags;
    };

    ChunkState chunk_;
    uint32_t   key_words_[8];
    uint32_t   cv_stack_[54][8];
    uint8_t    cv_stack_len_;
    uint8_t    flags_;

    void init_with_key(const uint32_t key_words[8], uint8_t flags);
    void push_stack(const uint32_t cv[8]);
    void pop_stack(uint32_t out[8]);
    void add_chunk_cv(uint32_t new_cv[8], uint64_t total_chunks);
};

Hash32 blake3_hash(const uint8_t* data, size_t len);
Hash32 blake3_keyed_hash(const Key32& key, const uint8_t* data, size_t len);

// RFC 8439 ChaCha20-Poly1305 AEAD
constexpr size_t kAeadNonceSize = 12;
constexpr size_t kAeadTagSize   = 16;

// Encrypts plaintext -> ciphertext || 16-byte Poly1305 tag
std::vector<uint8_t> chacha20_poly1305_encrypt(
    const Key32& key,
    const uint8_t nonce[kAeadNonceSize],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t plaintext_len);

// Decrypts ciphertext || 16-byte tag -> plaintext; returns false on authentication failure
bool chacha20_poly1305_decrypt(
    const Key32& key,
    const uint8_t nonce[kAeadNonceSize],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext_with_tag, size_t total_len,
    std::vector<uint8_t>& out_plaintext);

// Salted MLE helpers. The chunk cipher is:
//
//   K        = derive_content_key(envelope_key) = BLAKE3_Keyed(envelope_key, "casvfs:chunk-key")
//   nonce    = BLAKE3_Keyed(nonce_salt, payload)[0..11]
//   C        = nonce || ChaCha20-Poly1305(K, nonce, aad = "", payload)
//   ChunkID  = BLAKE3(C)
//
// The salt feeds only the nonce, not the key: the key comes from the envelope, so a client that
// can open the envelope can derive it and one that cannot gets nothing from the manifest. The
// domain salt exists to keep nonces disjoint when two content lines share an envelope key.
//
// The nonce is synthetic and deterministic - derived from the plaintext, so offline builds are
// reproducible and identical content still converges to one chunk id - rather than a fixed zero:
// a constant nonce under one key would repeat the keystream and leak the XOR of two payloads.
// It travels with the chunk as the first 12 bytes of the blob, which is why the stored chunk is
// 12 bytes longer than plaintext + tag.
struct MleEncryptedChunk {
    Hash32 chunk_id{};
    // nonce(12) || ciphertext || tag: the synthetic nonce travels with the chunk instead of
    // being stored in the manifest, so a chunk reference costs no per-chunk key at all.
    std::vector<uint8_t> ciphertext;
};

// One content key per envelope key_id. Derived from the envelope key, so it never has to be
// published: a client that can open the envelope can derive it, and one that cannot gets
// nothing from the manifest.
Key32 derive_content_key(const Key32& envelope_key);

// Encrypts one chunk. `nonce_salt` (the global or domain salt) derives a synthetic nonce from
// the plaintext, which is what keeps convergent dedup: the same plaintext under the same
// key_id yields byte-identical output and therefore the same chunk id, while a different
// plaintext cannot reuse a (key, nonce) pair.
MleEncryptedChunk mle_encrypt_chunk(const Key32& content_key, const Key32& nonce_salt,
                                    const uint8_t* payload, size_t payload_len);
bool mle_decrypt_chunk(const Key32& content_key, const uint8_t* blob, size_t blob_len,
                       std::vector<uint8_t>& out_payload);

// Zeroes `len` bytes in a way the compiler may not elide.
//
// A plain memset before a buffer goes out of scope is dead-store-eliminated, so a key that was
// "cleared" is still in the memory image. Windows and glibc both provide a call the optimiser is
// not allowed to remove; everywhere else the volatile loop is the accepted fallback.
void secure_zero(void* p, size_t len) noexcept;

} // namespace casvfs
