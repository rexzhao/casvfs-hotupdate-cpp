#pragma once
// Internal little-endian byte reader/writer shared by the manifest and root-manifest
// wire formats. Not installed: both formats are written and read only inside the
// library, and keeping one implementation means a length field can never differ
// between them.
//
// Every read is bounds-checked and returns false instead of throwing: a truncated or
// hostile file must be rejected, not crash the process.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace casvfs {
namespace binio {

class BinWriter {
public:
    BinWriter() = default;
    explicit BinWriter(std::vector<uint8_t>&& reuse) noexcept : buf_(std::move(reuse)) {
        buf_.clear();
    }
    void reserve(size_t n) { buf_.reserve(n); }
    void write_u8(uint8_t v) { buf_.push_back(v); }
    void write_u16(uint16_t v) {
        buf_.push_back(static_cast<uint8_t>(v & 0xFFu));
        buf_.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    }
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
    bool read_u16(uint16_t& v) {
        if (2 > remaining()) return false;
        v = static_cast<uint16_t>(static_cast<uint16_t>(p_[pos_]) |
                                  (static_cast<uint16_t>(p_[pos_ + 1]) << 8));
        pos_ += 2;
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
    bool skip(size_t n) {
        if (n > remaining()) return false;
        pos_ += n;
        return true;
    }
    bool at_end() const noexcept { return pos_ == n_; }

    // The unread tail. One format (CPAT) embeds a whole manifest image after its own header and
    // hands that range to another parser rather than copying it out, so a reader needs to expose
    // where it currently stands.
    const uint8_t* current() const noexcept { return p_ + pos_; }

private:
    const uint8_t* p_;
    size_t n_;
    size_t pos_ = 0;
};

} // namespace binio
} // namespace casvfs
