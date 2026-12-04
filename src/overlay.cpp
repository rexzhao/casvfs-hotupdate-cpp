#include "casvfs/overlay.hpp"

#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>

namespace casvfs {

namespace fs = std::filesystem;

namespace {

// Header: magic(4) + fmt(4) + base_version(4) + patch_seq(4) + deleted_count(4) = 20 bytes,
// then the tombstones, then a length-prefixed manifest. Rejecting an image smaller than the
// header (plus the manifest length) keeps every later subtraction from underflowing.
constexpr size_t kOverlayHeaderBytes = 4 + 4 + 4 + 4 + 4;

// A tombstone longer than this is not a virtual path, it is a mistake (or an attempt to make
// the reader allocate). The longest real paths in the shipped tree are around 200 bytes.
constexpr uint32_t kMaxDeletePathBytes = 4096u;

class Writer {
public:
    void u32(uint32_t v) {
        buf_.push_back(static_cast<uint8_t>(v));
        buf_.push_back(static_cast<uint8_t>(v >> 8));
        buf_.push_back(static_cast<uint8_t>(v >> 16));
        buf_.push_back(static_cast<uint8_t>(v >> 24));
    }
    void bytes(const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        buf_.insert(buf_.end(), b, b + n);
    }
    std::vector<uint8_t> take() { return std::move(buf_); }

private:
    std::vector<uint8_t> buf_;
};

class Reader {
public:
    Reader(const uint8_t* data, size_t len) : p_(data), len_(len) {}
    size_t remaining() const { return len_ - pos_; }
    size_t position() const { return pos_; }
    void seek(size_t pos) { pos_ = pos; }

    bool u32(uint32_t& out) {
        if (remaining() < 4) return false;
        out = static_cast<uint32_t>(p_[pos_]) | (static_cast<uint32_t>(p_[pos_ + 1]) << 8) |
              (static_cast<uint32_t>(p_[pos_ + 2]) << 16) |
              (static_cast<uint32_t>(p_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    bool bytes(void* out, size_t n) {
        if (remaining() < n) return false;
        std::memcpy(out, p_ + pos_, n);
        pos_ += n;
        return true;
    }
    const uint8_t* current() const { return p_ + pos_; }

private:
    const uint8_t* p_;
    size_t len_;
    size_t pos_ = 0;
};

} // namespace

std::string overlay_envelope_aad(uint32_t base_version, uint32_t patch_seq, uint32_t key_id) {
    // Mirrors "shard:<id>:key<n>" and "v<version>:key<n>" in shape, and is distinct from both:
    // nothing produced by a shard or a plain manifest can collide with this prefix.
    return "overlay:v" + std::to_string(base_version) + ":p" + std::to_string(patch_seq) +
           ":key" + std::to_string(key_id);
}

bool is_valid_overlay_delete_path(const std::string& path) {
    if (path.empty() || path.size() > kMaxDeletePathBytes) return false;
    // A tombstone is matched against FileEntry::virtual_path, which is always a normalized,
    // relative, '/'-separated path. Anything else can never match an entry, so accepting it
    // would at best be useless and at worst hide a caller's mistake ("/a/b" silently failing
    // to delete "a/b" is the kind of bug that surfaces as "the hotfix did not take effect").
    if (path.front() == '/' || path.back() == '/') return false;
    if (path.find('\\') != std::string::npos) return false;
    if (path.find("//") != std::string::npos) return false;
    // Same rule the packer applies to whitelisted inputs: ".." is rejected on the raw parts,
    // not after normalization, so "a/../b" cannot become the acceptable "b".
    const fs::path as_path = fsutf8::path_from_utf8(path);
    if (as_path.is_absolute() || as_path.has_root_name() || as_path.has_root_directory()) {
        return false;
    }
    for (const auto& part : as_path) {
        if (part == "..") return false;
        if (part == ".") return false;
    }
    return true;
}

std::vector<uint8_t> serialize_overlay(const OverlayManifest& overlay) {
    // Every precondition a reader would enforce, enforced here too: producing an image that
    // cannot be parsed is worse than failing at pack time with a message.
    if (overlay.base_version == 0 || overlay.patch_seq == 0) return {};
    if (overlay.manifest.version != overlay.base_version) return {};
    if (overlay.deleted_paths.size() > kMaxOverlayDeletes) return {};
    for (const auto& p : overlay.deleted_paths) {
        if (!is_valid_overlay_delete_path(p)) return {};
    }

    std::vector<std::string> deletes = overlay.deleted_paths;
    std::sort(deletes.begin(), deletes.end());
    if (std::adjacent_find(deletes.begin(), deletes.end()) != deletes.end()) return {};

    const std::vector<uint8_t> manifest_bytes = serialize_manifest(overlay.manifest);
    if (manifest_bytes.empty()) return {};

    Writer w;
    w.u32(kOverlayMagic);
    w.u32(kOverlayFmtVer);
    w.u32(overlay.base_version);
    w.u32(overlay.patch_seq);
    w.u32(static_cast<uint32_t>(deletes.size()));
    for (const auto& p : deletes) {
        w.u32(static_cast<uint32_t>(p.size()));
        w.bytes(p.data(), p.size());
    }
    w.u32(static_cast<uint32_t>(manifest_bytes.size()));
    w.bytes(manifest_bytes.data(), manifest_bytes.size());
    return w.take();
}

bool deserialize_overlay(const uint8_t* data, size_t len, OverlayManifest& out) {
    if (!data || len < kOverlayHeaderBytes) return false;
    Reader r(data, len);

    uint32_t magic = 0, fmt = 0, base_version = 0, patch_seq = 0, delete_count = 0;
    if (!r.u32(magic) || magic != kOverlayMagic) return false;
    if (!r.u32(fmt) || fmt != kOverlayFmtVer) return false;
    if (!r.u32(base_version) || !r.u32(patch_seq) || !r.u32(delete_count)) return false;
    if (base_version == 0 || patch_seq == 0) return false;
    if (delete_count > kMaxOverlayDeletes) return false;
    // Each tombstone costs at least 4 bytes (its length), so a count that cannot fit the
    // remaining bytes is rejected before any allocation.
    if (static_cast<size_t>(delete_count) > r.remaining() / 4) return false;

    OverlayManifest overlay{};
    overlay.base_version = base_version;
    overlay.patch_seq    = patch_seq;
    overlay.deleted_paths.reserve(delete_count);
    for (uint32_t i = 0; i < delete_count; ++i) {
        uint32_t plen = 0;
        if (!r.u32(plen)) return false;
        if (plen == 0 || plen > kMaxDeletePathBytes || r.remaining() < plen) return false;
        std::string p(plen, '\0');
        if (!r.bytes(&p[0], plen)) return false;
        if (!is_valid_overlay_delete_path(p)) return false;
        overlay.deleted_paths.push_back(std::move(p));
    }

    uint32_t manifest_len = 0;
    if (!r.u32(manifest_len)) return false;
    if (r.remaining() < manifest_len) return false;
    // A manifest must not be the only thing in the image: trailing bytes after it mean the
    // writer and reader disagree about the layout, which is exactly what a version bump is
    // supposed to prevent.
    if (r.remaining() != manifest_len) return false;

    Manifest manifest{};
    if (!deserialize_manifest(r.current(), manifest_len, manifest)) return false;
    // The whole identity of an overlay is "a patch on this one release". A manifest carrying
    // another version number can only have been built wrong, so treat it as corrupt.
    if (manifest.version != base_version) return false;
    overlay.manifest = std::move(manifest);

    // Sorted and unique is what serialize_overlay() writes; accepting an unsorted list would
    // let two byte-identical-in-effect overlays have different bytes, which breaks any dedup
    // or comparison done on the image itself.
    for (size_t i = 1; i < overlay.deleted_paths.size(); ++i) {
        if (overlay.deleted_paths[i - 1] >= overlay.deleted_paths[i]) return false;
    }

    out = std::move(overlay);
    return true;
}

bool peek_overlay_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver) {
    if (!data || len < 8) return false;
    uint32_t magic = 0, fmt = 0;
    Reader r(data, len);
    if (!r.u32(magic) || magic != kOverlayMagic) return false;
    if (!r.u32(fmt)) return false;
    out_fmt_ver = fmt;
    return true;
}

bool save_overlay_file(const std::string& path, const OverlayManifest& overlay) {
    const std::vector<uint8_t> bytes = serialize_overlay(overlay);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool load_overlay_file(const std::string& path, OverlayManifest& out) {
    std::ifstream in(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streamoff end = in.tellg();
    if (end < 0) return false;
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(end));
    if (end > 0 && !in.read(reinterpret_cast<char*>(bytes.data()), end)) return false;
    return deserialize_overlay(bytes.data(), bytes.size(), out);
}

} // namespace casvfs