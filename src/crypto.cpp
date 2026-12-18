#include "casvfs/crypto.hpp"
#include <algorithm>
#include <cstring>
#if defined(__aarch64__) && defined(__linux__)
#include <arm_acle.h>
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// windows.h defines min/max as macros, which turns every std::min/std::max below into a syntax
// error. NOMINMAX is the documented opt-out; the alternative is parenthesising each call.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__GLIBC__)
#include <strings.h> // explicit_bzero
#endif

namespace casvfs {

namespace {

inline uint32_t load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void store_le64(uint8_t* p, uint64_t v) noexcept {
    store_le32(p, static_cast<uint32_t>(v & 0xFFFFFFFFull));
    store_le32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFull));
}

inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline uint32_t rotl32(uint32_t x, uint32_t n) noexcept {
    return (x << n) | (x >> (32u - n));
}

// ============================================================================
// BLAKE3 (Official Specification: unkeyed & keyed_hash modes)
// ============================================================================
constexpr uint32_t kBlake3IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

constexpr uint8_t kBlake3MsgPerm[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

constexpr uint8_t kFlagChunkStart = 1u << 0;
constexpr uint8_t kFlagChunkEnd   = 1u << 1;
constexpr uint8_t kFlagParent     = 1u << 2;
constexpr uint8_t kFlagRoot       = 1u << 3;
constexpr uint8_t kFlagKeyedHash  = 1u << 4;

constexpr size_t kBlake3BlockLen = 64;
constexpr size_t kBlake3ChunkLen = 1024;

inline void blake3_g(uint32_t state[16], size_t a, size_t b, size_t c, size_t d,
                     uint32_t mx, uint32_t my) noexcept {
    state[a] = state[a] + state[b] + mx;
    state[d] = rotr32(state[d] ^ state[a], 16);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 12);
    state[a] = state[a] + state[b] + my;
    state[d] = rotr32(state[d] ^ state[a], 8);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 7);
}

inline void blake3_round(uint32_t state[16], const uint32_t m[16]) noexcept {
    // Columns
    blake3_g(state, 0, 4,  8, 12, m[0],  m[1]);
    blake3_g(state, 1, 5,  9, 13, m[2],  m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4],  m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6],  m[7]);
    // Diagonals
    blake3_g(state, 0, 5, 10, 15, m[8],  m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7,  8, 13, m[12], m[13]);
    blake3_g(state, 3, 4,  9, 14, m[14], m[15]);
}

void blake3_compress(const uint32_t cv[8], const uint8_t block[64],
                     uint8_t block_len, uint64_t counter, uint8_t flags,
                     uint32_t out[16]) noexcept {
    uint32_t m[16];
    for (size_t i = 0; i < 16; ++i) {
        m[i] = load_le32(block + i * 4);
    }

    uint32_t state[16] = {
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        kBlake3IV[0], kBlake3IV[1], kBlake3IV[2], kBlake3IV[3],
        static_cast<uint32_t>(counter & 0xFFFFFFFFull),
        static_cast<uint32_t>((counter >> 32) & 0xFFFFFFFFull),
        static_cast<uint32_t>(block_len),
        static_cast<uint32_t>(flags)
    };

    for (int r = 0; r < 7; ++r) {
        blake3_round(state, m);
        if (r < 6) {
            uint32_t perm[16];
            for (size_t i = 0; i < 16; ++i) {
                perm[i] = m[kBlake3MsgPerm[i]];
            }
            std::memcpy(m, perm, sizeof(m));
        }
    }

    for (size_t i = 0; i < 8; ++i) {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    std::memcpy(out, state, sizeof(state));
}

struct Blake3Output {
    uint32_t input_cv[8];
    uint8_t  block[64];
    uint8_t  block_len;
    uint64_t counter;
    uint8_t  flags;

    void chaining_value(uint32_t out[8]) const noexcept {
        uint32_t words[16];
        blake3_compress(input_cv, block, block_len, counter, flags, words);
        std::memcpy(out, words, 8 * sizeof(uint32_t));
    }

    Hash32 root_hash() const noexcept {
        uint32_t words[16];
        blake3_compress(input_cv, block, block_len, 0, static_cast<uint8_t>(flags | kFlagRoot), words);
        Hash32 out{};
        for (size_t i = 0; i < 8; ++i) {
            store_le32(out.data() + i * 4, words[i]);
        }
        return out;
    }
};

Blake3Output parent_output(const uint32_t left_cv[8], const uint32_t right_cv[8],
                           const uint32_t key_words[8], uint8_t flags) noexcept {
    Blake3Output o{};
    std::memcpy(o.input_cv, key_words, 8 * sizeof(uint32_t));
    for (size_t i = 0; i < 8; ++i) {
        store_le32(o.block + i * 4, left_cv[i]);
        store_le32(o.block + 32 + i * 4, right_cv[i]);
    }
    o.block_len = 64;
    o.counter   = 0;
    o.flags     = static_cast<uint8_t>(flags | kFlagParent);
    return o;
}

// ============================================================================
// RFC 8439 ChaCha20 + Poly1305 (portable 26-bit limb Poly1305)
// ============================================================================
inline void chacha_qr(uint32_t s[16], size_t a, size_t b, size_t c, size_t d) noexcept {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}

void chacha20_block(const uint32_t key[8], uint32_t counter,
                    const uint32_t nonce[3], uint8_t out[64]) noexcept {
    uint32_t init[16] = {
        0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u,
        key[0], key[1], key[2], key[3],
        key[4], key[5], key[6], key[7],
        counter, nonce[0], nonce[1], nonce[2]
    };
    uint32_t w[16];
    std::memcpy(w, init, sizeof(w));
    for (int i = 0; i < 10; ++i) {
        chacha_qr(w, 0, 4,  8, 12);
        chacha_qr(w, 1, 5,  9, 13);
        chacha_qr(w, 2, 6, 10, 14);
        chacha_qr(w, 3, 7, 11, 15);
        chacha_qr(w, 0, 5, 10, 15);
        chacha_qr(w, 1, 6, 11, 12);
        chacha_qr(w, 2, 7,  8, 13);
        chacha_qr(w, 3, 4,  9, 14);
    }
    for (size_t i = 0; i < 16; ++i) {
        store_le32(out + i * 4, w[i] + init[i]);
    }
}

void chacha20_xor(const Key32& key, uint32_t counter,
                  const uint8_t nonce[12],
                  const uint8_t* in, uint8_t* out, size_t len) noexcept {
    uint32_t kw[8];
    for (size_t i = 0; i < 8; ++i) kw[i] = load_le32(key.data() + i * 4);
    uint32_t nw[3] = {
        load_le32(nonce),
        load_le32(nonce + 4),
        load_le32(nonce + 8)
    };
    uint8_t stream[64];
    size_t pos = 0;
    while (pos < len) {
        chacha20_block(kw, counter++, nw, stream);
        const size_t n = std::min<size_t>(64, len - pos);
        for (size_t i = 0; i < n; ++i) {
            out[pos + i] = static_cast<uint8_t>(in[pos + i] ^ stream[i]);
        }
        pos += n;
    }
}

class Poly1305 {
public:
    explicit Poly1305(const uint8_t key32[32]) noexcept {
        // r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
        r_[0] = (load_le32(key32 +  0)      ) & 0x3ffffffu;
        r_[1] = (load_le32(key32 +  3) >>  2) & 0x3ffff03u;
        r_[2] = (load_le32(key32 +  6) >>  4) & 0x3ffc0ffu;
        r_[3] = (load_le32(key32 +  9) >>  6) & 0x3f03fffu;
        r_[4] = (load_le32(key32 + 12) >>  8) & 0x00fffffu;

        pad_[0] = load_le32(key32 + 16);
        pad_[1] = load_le32(key32 + 20);
        pad_[2] = load_le32(key32 + 24);
        pad_[3] = load_le32(key32 + 28);
    }

    void update(const uint8_t* m, size_t bytes) noexcept {
        if (leftover_ > 0) {
            size_t want = 16 - leftover_;
            if (want > bytes) want = bytes;
            std::memcpy(buf_ + leftover_, m, want);
            bytes -= want;
            m += want;
            leftover_ += want;
            if (leftover_ < 16) return;
            blocks(buf_, 16, false);
            leftover_ = 0;
        }
        if (bytes >= 16) {
            size_t want = bytes & ~size_t(15);
            blocks(m, want, false);
            m += want;
            bytes -= want;
        }
        if (bytes > 0) {
            std::memcpy(buf_, m, bytes);
            leftover_ = bytes;
        }
    }

    void update_zeros(size_t count) noexcept {
        static constexpr uint8_t kZeros[16] = {0};
        while (count > 0) {
            size_t n = std::min<size_t>(16, count);
            update(kZeros, n);
            count -= n;
        }
    }

    void finish(uint8_t mac[16]) noexcept {
        if (leftover_ > 0) {
            buf_[leftover_++] = 1;
            while (leftover_ < 16) buf_[leftover_++] = 0;
            blocks(buf_, 16, true);
        }

        uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];
        uint32_t c;
        c = h1 >> 26; h1 &= 0x3ffffffu;
        h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
        h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
        h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += c;

        // Compute h + -p
        uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
        uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
        uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
        uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
        uint32_t g4 = h4 + c - (1u << 26);

        // Select h if h < p, or h + -p if h >= p
        uint32_t mask = (g4 >> 31) - 1u;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        // h = h % (2^128)
        h0 = (h0      ) | (h1 << 26);
        h1 = (h1 >>  6) | (h2 << 20);
        h2 = (h2 >> 12) | (h3 << 14);
        h3 = (h3 >> 18) | (h4 <<  8);

        // mac = (h + pad) % (2^128)
        uint64_t f;
        f = static_cast<uint64_t>(h0) + pad_[0];                h0 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h1) + pad_[1] + (f >> 32);    h1 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h2) + pad_[2] + (f >> 32);    h2 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h3) + pad_[3] + (f >> 32);    h3 = static_cast<uint32_t>(f);

        store_le32(mac +  0, h0);
        store_le32(mac +  4, h1);
        store_le32(mac +  8, h2);
        store_le32(mac + 12, h3);
    }

private:
    void blocks(const uint8_t* m, size_t bytes, bool is_final) noexcept {
        const uint32_t hibit = is_final ? 0u : (1u << 24);
        const uint32_t r0 = r_[0], r1 = r_[1], r2 = r_[2], r3 = r_[3], r4 = r_[4];
        const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];

        while (bytes >= 16) {
            h0 += (load_le32(m +  0)      ) & 0x3ffffffu;
            h1 += (load_le32(m +  3) >>  2) & 0x3ffffffu;
            h2 += (load_le32(m +  6) >>  4) & 0x3ffffffu;
            h3 += (load_le32(m +  9) >>  6) & 0x3ffffffu;
            h4 += (load_le32(m + 12) >>  8) | hibit;

            uint64_t d0 = static_cast<uint64_t>(h0) * r0 + static_cast<uint64_t>(h1) * s4 +
                          static_cast<uint64_t>(h2) * s3 + static_cast<uint64_t>(h3) * s2 +
                          static_cast<uint64_t>(h4) * s1;
            uint64_t d1 = static_cast<uint64_t>(h0) * r1 + static_cast<uint64_t>(h1) * r0 +
                          static_cast<uint64_t>(h2) * s4 + static_cast<uint64_t>(h3) * s3 +
                          static_cast<uint64_t>(h4) * s2;
            uint64_t d2 = static_cast<uint64_t>(h0) * r2 + static_cast<uint64_t>(h1) * r1 +
                          static_cast<uint64_t>(h2) * r0 + static_cast<uint64_t>(h3) * s4 +
                          static_cast<uint64_t>(h4) * s3;
            uint64_t d3 = static_cast<uint64_t>(h0) * r3 + static_cast<uint64_t>(h1) * r2 +
                          static_cast<uint64_t>(h2) * r1 + static_cast<uint64_t>(h3) * r0 +
                          static_cast<uint64_t>(h4) * s4;
            uint64_t d4 = static_cast<uint64_t>(h0) * r4 + static_cast<uint64_t>(h1) * r3 +
                          static_cast<uint64_t>(h2) * r2 + static_cast<uint64_t>(h3) * r1 +
                          static_cast<uint64_t>(h4) * r0;

            uint32_t c;
            c = static_cast<uint32_t>(d0 >> 26); h0 = static_cast<uint32_t>(d0) & 0x3ffffffu;
            d1 += c; c = static_cast<uint32_t>(d1 >> 26); h1 = static_cast<uint32_t>(d1) & 0x3ffffffu;
            d2 += c; c = static_cast<uint32_t>(d2 >> 26); h2 = static_cast<uint32_t>(d2) & 0x3ffffffu;
            d3 += c; c = static_cast<uint32_t>(d3 >> 26); h3 = static_cast<uint32_t>(d3) & 0x3ffffffu;
            d4 += c; c = static_cast<uint32_t>(d4 >> 26); h4 = static_cast<uint32_t>(d4) & 0x3ffffffu;
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
            h1 += c;

            m += 16;
            bytes -= 16;
        }
        h_[0] = h0; h_[1] = h1; h_[2] = h2; h_[3] = h3; h_[4] = h4;
    }

    uint32_t r_[5]{};
    uint32_t h_[5]{};
    uint32_t pad_[4]{};
    uint8_t  buf_[16]{};
    size_t   leftover_ = 0;
};

void compute_aead_tag(const Key32& key,
                      const uint8_t nonce[kAeadNonceSize],
                      const uint8_t* aad, size_t aad_len,
                      const uint8_t* ct, size_t ct_len,
                      uint8_t out_tag[kAeadTagSize]) noexcept {
    uint32_t kw[8];
    for (size_t i = 0; i < 8; ++i) kw[i] = load_le32(key.data() + i * 4);
    uint32_t nw[3] = {
        load_le32(nonce),
        load_le32(nonce + 4),
        load_le32(nonce + 8)
    };
    uint8_t otk_block[64];
    chacha20_block(kw, 0, nw, otk_block);

    Poly1305 poly(otk_block);
    if (aad_len > 0) {
        poly.update(aad, aad_len);
        const size_t pad = (16 - (aad_len & 15)) & 15;
        if (pad) poly.update_zeros(pad);
    }
    if (ct_len > 0) {
        poly.update(ct, ct_len);
        const size_t pad = (16 - (ct_len & 15)) & 15;
        if (pad) poly.update_zeros(pad);
    }
    uint8_t lens[16];
    store_le64(lens, static_cast<uint64_t>(aad_len));
    store_le64(lens + 8, static_cast<uint64_t>(ct_len));
    poly.update(lens, 16);
    poly.finish(out_tag);
}

} // namespace

// ============================================================================
// Hex utilities
// ============================================================================
std::string to_hex(const Hash32& h) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (size_t i = 0; i < 32; ++i) {
        out[2 * i]     = kHex[(h[i] >> 4) & 0x0F];
        out[2 * i + 1] = kHex[h[i] & 0x0F];
    }
    return out;
}

bool from_hex(const std::string& hex, Hash32& out) {
    if (hex.size() != 64) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 32; ++i) {
        int hi = nibble(hex[2 * i]);
        int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// ============================================================================
// CRC32
// ============================================================================
#if defined(__aarch64__) && defined(__linux__)
#if defined(__clang__)
__attribute__((target("crc")))
#else
__attribute__((target("+crc")))
#endif
static uint32_t crc32_arm(const uint8_t* data, size_t len, uint32_t init) noexcept {
    uint32_t c = ~init;
    while (len >= 8) {
        uint64_t word;
        std::memcpy(&word, data, sizeof(word));
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        word = __builtin_bswap64(word);
#endif
        c = __crc32d(c, word);
        data += 8;
        len -= 8;
    }
    while (len--) c = __crc32b(c, *data++);
    return ~c;
}
#endif

uint32_t crc32(const uint8_t* data, size_t len, uint32_t init) noexcept {
#if defined(__aarch64__) && defined(__linux__)
    static const bool has_crc = (getauxval(AT_HWCAP) & HWCAP_CRC32) != 0;
    if (has_crc) return crc32_arm(data, len, init);
#endif
    static uint32_t table[256];
    static bool initialized = []() {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            table[i] = c;
        }
        return true;
    }();
    (void)initialized;

    uint32_t c = ~init;
    for (size_t i = 0; i < len; ++i) {
        c = table[(c ^ data[i]) & 0xFFu] ^ (c >> 8);
    }
    return ~c;
}

// ============================================================================
// Blake3Hasher
// ============================================================================
Blake3Hasher::Blake3Hasher() {
    init_with_key(kBlake3IV, 0);
}

Blake3Hasher::Blake3Hasher(const Key32& key) {
    uint32_t kw[8];
    for (size_t i = 0; i < 8; ++i) kw[i] = load_le32(key.data() + i * 4);
    init_with_key(kw, kFlagKeyedHash);
}

void Blake3Hasher::init_with_key(const uint32_t key_words[8], uint8_t flags) {
    std::memcpy(key_words_, key_words, 8 * sizeof(uint32_t));
    std::memcpy(chunk_.cv, key_words, 8 * sizeof(uint32_t));
    chunk_.chunk_counter     = 0;
    chunk_.buf_len           = 0;
    chunk_.blocks_compressed = 0;
    chunk_.flags             = flags;
    cv_stack_len_            = 0;
    flags_                   = flags;
}

void Blake3Hasher::push_stack(const uint32_t cv[8]) {
    std::memcpy(cv_stack_[cv_stack_len_++], cv, 8 * sizeof(uint32_t));
}

void Blake3Hasher::pop_stack(uint32_t out[8]) {
    std::memcpy(out, cv_stack_[--cv_stack_len_], 8 * sizeof(uint32_t));
}

void Blake3Hasher::add_chunk_cv(uint32_t new_cv[8], uint64_t total_chunks) {
    while ((total_chunks & 1ull) == 0ull) {
        uint32_t left_cv[8];
        pop_stack(left_cv);
        Blake3Output po = parent_output(left_cv, new_cv, key_words_, flags_);
        po.chaining_value(new_cv);
        total_chunks >>= 1;
    }
    push_stack(new_cv);
}

void Blake3Hasher::update(const uint8_t* data, size_t len) {
    while (len > 0) {
        const size_t chunk_len = static_cast<size_t>(chunk_.blocks_compressed) * kBlake3BlockLen + chunk_.buf_len;
        if (chunk_len == kBlake3ChunkLen) {
            uint8_t block[64]{};
            std::memcpy(block, chunk_.buf, chunk_.buf_len);
            uint8_t f = static_cast<uint8_t>(chunk_.flags | kFlagChunkEnd |
                                             (chunk_.blocks_compressed == 0 ? kFlagChunkStart : 0));
            uint32_t out_words[16];
            blake3_compress(chunk_.cv, block, chunk_.buf_len, chunk_.chunk_counter, f, out_words);
            uint32_t chunk_cv[8];
            std::memcpy(chunk_cv, out_words, 8 * sizeof(uint32_t));
            const uint64_t total_chunks = chunk_.chunk_counter + 1;
            add_chunk_cv(chunk_cv, total_chunks);

            std::memcpy(chunk_.cv, key_words_, 8 * sizeof(uint32_t));
            chunk_.chunk_counter     = total_chunks;
            chunk_.buf_len           = 0;
            chunk_.blocks_compressed = 0;
        }

        const size_t want = kBlake3ChunkLen - (static_cast<size_t>(chunk_.blocks_compressed) * kBlake3BlockLen + chunk_.buf_len);
        size_t take = std::min(want, len);
        while (take > 0) {
            if (chunk_.buf_len == kBlake3BlockLen) {
                uint8_t f = static_cast<uint8_t>(chunk_.flags |
                                                 (chunk_.blocks_compressed == 0 ? kFlagChunkStart : 0));
                uint32_t out_words[16];
                blake3_compress(chunk_.cv, chunk_.buf, kBlake3BlockLen, chunk_.chunk_counter, f, out_words);
                std::memcpy(chunk_.cv, out_words, 8 * sizeof(uint32_t));
                chunk_.blocks_compressed++;
                chunk_.buf_len = 0;
            }
            const size_t n = std::min<size_t>(kBlake3BlockLen - chunk_.buf_len, take);
            std::memcpy(chunk_.buf + chunk_.buf_len, data, n);
            chunk_.buf_len = static_cast<uint8_t>(chunk_.buf_len + n);
            data += n;
            take -= n;
            len -= n;
        }
    }
}

Hash32 Blake3Hasher::finalize() const {
    Blake3Output out{};
    std::memcpy(out.input_cv, chunk_.cv, 8 * sizeof(uint32_t));
    std::memset(out.block, 0, sizeof(out.block));
    std::memcpy(out.block, chunk_.buf, chunk_.buf_len);
    out.block_len = chunk_.buf_len;
    out.counter   = chunk_.chunk_counter;
    out.flags     = static_cast<uint8_t>(chunk_.flags | kFlagChunkEnd |
                                         (chunk_.blocks_compressed == 0 ? kFlagChunkStart : 0));

    size_t parent_nodes_remaining = cv_stack_len_;
    while (parent_nodes_remaining > 0) {
        --parent_nodes_remaining;
        uint32_t right_cv[8];
        out.chaining_value(right_cv);
        out = parent_output(cv_stack_[parent_nodes_remaining], right_cv, key_words_, flags_);
    }
    return out.root_hash();
}

Hash32 blake3_hash(const uint8_t* data, size_t len) {
    Blake3Hasher h;
    if (len > 0) h.update(data, len);
    return h.finalize();
}

Hash32 blake3_keyed_hash(const Key32& key, const uint8_t* data, size_t len) {
    Blake3Hasher h(key);
    if (len > 0) h.update(data, len);
    return h.finalize();
}

// ============================================================================
// ChaCha20-Poly1305 AEAD & Salted MLE
// ============================================================================
std::vector<uint8_t> chacha20_poly1305_encrypt(
    const Key32& key,
    const uint8_t nonce[kAeadNonceSize],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t plaintext_len) {
    std::vector<uint8_t> out(plaintext_len + kAeadTagSize);
    if (plaintext_len > 0) {
        chacha20_xor(key, 1, nonce, plaintext, out.data(), plaintext_len);
    }
    compute_aead_tag(key, nonce, aad, aad_len, out.data(), plaintext_len, out.data() + plaintext_len);
    return out;
}

bool chacha20_poly1305_decrypt(
    const Key32& key,
    const uint8_t nonce[kAeadNonceSize],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext_with_tag, size_t total_len,
    std::vector<uint8_t>& out_plaintext) {
    if (total_len < kAeadTagSize) return false;
    const size_t ct_len = total_len - kAeadTagSize;
    uint8_t expected_tag[kAeadTagSize];
    compute_aead_tag(key, nonce, aad, aad_len, ciphertext_with_tag, ct_len, expected_tag);

    // Constant-time tag comparison. `volatile` because the whole point is that the loop runs for
    // every byte: an optimiser that noticed only the final comparison matters could break out at
    // the first differing byte and turn this back into a timing oracle.
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < kAeadTagSize; ++i) {
        diff = static_cast<uint8_t>(diff |
                                    (expected_tag[i] ^ ciphertext_with_tag[ct_len + i]));
    }
    if (diff != 0) return false;

    out_plaintext.resize(ct_len);
    if (ct_len > 0) {
        chacha20_xor(key, 1, nonce, ciphertext_with_tag, out_plaintext.data(), ct_len);
    }
    return true;
}

Key32 derive_content_key(const Key32& envelope_key) {
    static const char kLabel[] = "casvfs:chunk-key";
    return blake3_keyed_hash(envelope_key, reinterpret_cast<const uint8_t*>(kLabel),
                             sizeof(kLabel) - 1);
}

MleEncryptedChunk mle_encrypt_chunk(const Key32& content_key, const Key32& nonce_salt,
                                    const uint8_t* payload, size_t payload_len) {
    MleEncryptedChunk res{};
    // Synthetic nonce from the plaintext: deterministic, so identical content converges to
    // one chunk id (dedup survives), and distinct content cannot reuse a (key, nonce) pair.
    const Hash32 nonce_hash = blake3_keyed_hash(nonce_salt, payload, payload_len);
    uint8_t nonce[kAeadNonceSize];
    std::memcpy(nonce, nonce_hash.data(), kAeadNonceSize);
    std::vector<uint8_t> ct = chacha20_poly1305_encrypt(content_key, nonce, nullptr, 0,
                                                       payload, payload_len);
    res.ciphertext.reserve(kAeadNonceSize + ct.size());
    res.ciphertext.insert(res.ciphertext.end(), nonce, nonce + kAeadNonceSize);
    res.ciphertext.insert(res.ciphertext.end(), ct.begin(), ct.end());
    res.chunk_id = blake3_hash(res.ciphertext.data(), res.ciphertext.size());
    return res;
}

bool mle_decrypt_chunk(const Key32& content_key, const uint8_t* blob, size_t blob_len,
                       std::vector<uint8_t>& out_payload) {
    if (blob == nullptr || blob_len <= kAeadNonceSize) return false;
    return chacha20_poly1305_decrypt(content_key, blob, nullptr, 0, blob + kAeadNonceSize,
                                     blob_len - kAeadNonceSize, out_payload);
}

void secure_zero(void* p, size_t len) noexcept {
    if (p == nullptr || len == 0) return;
#if defined(_WIN32)
    ::SecureZeroMemory(p, len);
#elif defined(__GLIBC__)
    ::explicit_bzero(p, len);
#else
    volatile uint8_t* q = static_cast<volatile uint8_t*>(p);
    while (len-- > 0) *q++ = 0;
#endif
}

} // namespace casvfs
