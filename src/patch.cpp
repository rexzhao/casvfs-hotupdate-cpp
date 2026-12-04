#include "casvfs/patch.hpp"

#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <set>

namespace casvfs {

namespace fs = std::filesystem;

namespace {

// CPAT header: magic + fmt + base_version + patch_id + deleted_count = 20 bytes.
constexpr size_t kPatchHeaderBytes = 4 + 4 + 4 + 4 + 4;
// CPTS header: magic + fmt + base_version + patch_count = 16 bytes.
constexpr size_t kStackHeaderBytes = 4 + 4 + 4 + 4;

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
    const uint8_t* current() const { return p_ + pos_; }
    // Advances past `n` bytes the caller has already inspected. Used where a payload is handed
    // to another parser (the nested Manifest) instead of being copied out.
    bool skip(size_t n) {
        if (remaining() < n) return false;
        pos_ += n;
        return true;
    }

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

private:
    const uint8_t* p_;
    size_t len_;
    size_t pos_ = 0;
};

// Shared by both containers: the delete list has to be identical in a single patch and inside
// a stack, or a patch would change meaning depending on how it was transported.
bool read_deletes(Reader& r, uint32_t count, std::vector<std::string>& out) {
    if (count > kMaxPatchDeletes) return false;
    // Each tombstone costs at least its 4-byte length, so a count that cannot fit the remaining
    // bytes is rejected before any allocation.
    if (static_cast<size_t>(count) > r.remaining() / 4) return false;
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t plen = 0;
        if (!r.u32(plen)) return false;
        if (plen == 0 || plen > kMaxDeletePathBytes || r.remaining() < plen) return false;
        std::string p(plen, '\0');
        if (!r.bytes(&p[0], plen)) return false;
        if (!is_valid_patch_delete_path(p)) return false;
        out.push_back(std::move(p));
    }
    // Sorted and unique is what the writer emits. Accepting an unsorted list would let two
    // equivalent patches have different bytes, which breaks any comparison done on the image.
    for (size_t i = 1; i < out.size(); ++i) {
        if (out[i - 1] >= out[i]) return false;
    }
    return true;
}

std::vector<std::string> normalized_deletes(const std::vector<std::string>& deletes) {
    std::vector<std::string> v = deletes;
    std::sort(v.begin(), v.end());
    return v;
}

bool deletes_are_acceptable(const std::vector<std::string>& deletes) {
    if (deletes.size() > kMaxPatchDeletes) return false;
    for (const auto& p : deletes) {
        if (!is_valid_patch_delete_path(p)) return false;
    }
    return true;
}

} // namespace

std::string patch_envelope_aad(uint32_t base_version, uint32_t patch_id, uint32_t key_id) {
    // Same shape as "v<n>:key<id>" and "shard:<id>:key<id>", and distinct from both: nothing
    // produced by a shard or a plain manifest can collide with this prefix.
    return "patch:v" + std::to_string(base_version) + ":p" + std::to_string(patch_id) + ":key" +
           std::to_string(key_id);
}

bool is_valid_patch_delete_path(const std::string& path) {
    if (path.empty() || path.size() > kMaxDeletePathBytes) return false;
    // A tombstone is matched against FileEntry::virtual_path, which is always a normalized,
    // relative, '/'-separated path. Anything else can never match an entry, so accepting it
    // would at best be useless and at worst hide a caller's mistake ("/a/b" silently failing to
    // delete "a/b" is the bug that shows up as "the hotfix did not take effect").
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

// ============================================================================
// Single patch ("CPAT")
// ============================================================================

std::vector<uint8_t> serialize_patch_manifest(const PatchManifest& patch) {
    // Every precondition a reader would enforce, enforced here too: producing an image that
    // cannot be parsed back is worse than failing at pack time with a message.
    if (patch.base_version == 0 || patch.patch_id == 0) return {};
    if (patch.manifest.version != patch.base_version) return {};
    if (!deletes_are_acceptable(patch.deleted_paths)) return {};

    const std::vector<std::string> deletes = normalized_deletes(patch.deleted_paths);
    if (std::adjacent_find(deletes.begin(), deletes.end()) != deletes.end()) return {};

    const std::vector<uint8_t> manifest_bytes = serialize_manifest(patch.manifest);
    if (manifest_bytes.empty()) return {};

    Writer w;
    w.u32(kPatchMagic);
    w.u32(kPatchFmtVer);
    w.u32(patch.base_version);
    w.u32(patch.patch_id);
    w.u32(static_cast<uint32_t>(deletes.size()));
    for (const auto& p : deletes) {
        w.u32(static_cast<uint32_t>(p.size()));
        w.bytes(p.data(), p.size());
    }
    w.u32(static_cast<uint32_t>(manifest_bytes.size()));
    w.bytes(manifest_bytes.data(), manifest_bytes.size());
    return w.take();
}

bool deserialize_patch_manifest(const uint8_t* data, size_t len, PatchManifest& out) {
    if (!data || len < kPatchHeaderBytes) return false;
    Reader r(data, len);

    uint32_t magic = 0, fmt = 0, base_version = 0, patch_id = 0, delete_count = 0;
    if (!r.u32(magic) || magic != kPatchMagic) return false;
    if (!r.u32(fmt) || fmt != kPatchFmtVer) return false;
    if (!r.u32(base_version) || !r.u32(patch_id) || !r.u32(delete_count)) return false;
    if (base_version == 0 || patch_id == 0) return false;

    PatchManifest patch{};
    patch.base_version = base_version;
    patch.patch_id     = patch_id;
    if (!read_deletes(r, delete_count, patch.deleted_paths)) return false;

    uint32_t manifest_len = 0;
    if (!r.u32(manifest_len)) return false;
    if (r.remaining() < manifest_len) return false;
    // Trailing bytes mean the writer and reader disagree about the layout, which is what a
    // format-version bump exists to signal.
    if (r.remaining() != manifest_len) return false;

    Manifest manifest{};
    if (!deserialize_manifest(r.current(), manifest_len, manifest)) return false;
    // The whole identity of a patch is "an edit to this one release". A manifest carrying
    // another version number can only have been built wrong, so treat it as corrupt.
    if (manifest.version != base_version) return false;
    patch.manifest = std::move(manifest);

    out = std::move(patch);
    return true;
}

// ============================================================================
// Ordered stack ("CPTS")
// ============================================================================

bool patch_stack_is_valid(const PatchStack& stack, std::string* why) {
    auto fail = [&](std::string message) {
        if (why) *why = std::move(message);
        return false;
    };
    if (stack.patches.empty()) return fail("the patch stack is empty");
    if (stack.patches.size() > kMaxActivePatches) {
        return fail("the patch stack holds " + std::to_string(stack.patches.size()) +
                    " patches, more than the limit of " + std::to_string(kMaxActivePatches) +
                    "; ship a delta release instead of another layer");
    }
    if (stack.base_version == 0) return fail("the patch stack has base_version 0");
    std::set<uint32_t> ids;
    for (size_t i = 0; i < stack.patches.size(); ++i) {
        const PatchManifest& p = stack.patches[i];
        if (p.base_version != stack.base_version) {
            return fail("patch " + std::to_string(p.patch_id) + " is built for base v" +
                        std::to_string(p.base_version) + ", not v" +
                        std::to_string(stack.base_version));
        }
        if (p.patch_id == 0) return fail("patch at position " + std::to_string(i) + " has id 0");
        if (!ids.insert(p.patch_id).second) {
            // Uniqueness is a stack-local rule, not a CDN rule: several patch files may exist
            // for one base, but the same id twice in one stack is always a caller mistake.
            return fail("patch id " + std::to_string(p.patch_id) +
                        " appears twice in one stack");
        }
        if (p.manifest.version != p.base_version) {
            return fail("patch " + std::to_string(p.patch_id) +
                        " carries a manifest version that disagrees with its base_version");
        }
    }
    return true;
}

std::vector<uint8_t> serialize_patch_stack(const PatchStack& stack) {
    if (!patch_stack_is_valid(stack)) return {};

    std::vector<std::vector<uint8_t>> encoded;
    encoded.reserve(stack.patches.size());
    for (const auto& p : stack.patches) {
        encoded.push_back(serialize_patch_manifest(p));
        if (encoded.back().empty()) return {};
    }

    Writer w;
    w.u32(kPatchStackMagic);
    w.u32(kPatchStackFmtVer);
    w.u32(stack.base_version);
    w.u32(static_cast<uint32_t>(encoded.size()));
    for (const auto& bytes : encoded) {
        w.u32(static_cast<uint32_t>(bytes.size()));
        w.bytes(bytes.data(), bytes.size());
    }
    return w.take();
}

bool deserialize_patch_stack(const uint8_t* data, size_t len, PatchStack& out) {
    if (!data || len < kStackHeaderBytes) return false;
    Reader r(data, len);

    uint32_t magic = 0, fmt = 0, base_version = 0, count = 0;
    if (!r.u32(magic) || magic != kPatchStackMagic) return false;
    if (!r.u32(fmt) || fmt != kPatchStackFmtVer) return false;
    if (!r.u32(base_version) || !r.u32(count)) return false;
    // An empty stack has no wire form: clear_patches deletes the file. Accepting count == 0
    // would create a second way to express "no patches", and the two would drift apart.
    if (base_version == 0 || count == 0 || count > kMaxActivePatches) return false;
    if (static_cast<size_t>(count) > r.remaining() / 4) return false;

    PatchStack stack{};
    stack.base_version = base_version;
    stack.patches.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t patch_len = 0;
        if (!r.u32(patch_len)) return false;
        if (patch_len == 0 || r.remaining() < patch_len) return false;
        PatchManifest p{};
        if (!deserialize_patch_manifest(r.current(), patch_len, p)) return false;
        if (!r.skip(patch_len)) return false;
        stack.patches.push_back(std::move(p));
    }
    if (r.remaining() != 0) return false;
    if (!patch_stack_is_valid(stack)) return false;

    out = std::move(stack);
    return true;
}

// ============================================================================
// Files and probes
// ============================================================================

bool peek_patch_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver) {
    if (!data || len < 8) return false;
    Reader r(data, len);
    uint32_t magic = 0, fmt = 0;
    if (!r.u32(magic) || magic != kPatchMagic) return false;
    if (!r.u32(fmt)) return false;
    out_fmt_ver = fmt;
    return true;
}

bool peek_patch_stack_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver) {
    if (!data || len < 8) return false;
    Reader r(data, len);
    uint32_t magic = 0, fmt = 0;
    if (!r.u32(magic) || magic != kPatchStackMagic) return false;
    if (!r.u32(fmt)) return false;
    out_fmt_ver = fmt;
    return true;
}

namespace {

bool read_whole_file(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream in(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streamoff end = in.tellg();
    if (end < 0) return false;
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(end));
    if (end > 0 && !in.read(reinterpret_cast<char*>(out.data()), end)) return false;
    return true;
}

} // namespace

bool save_patch_manifest_file(const std::string& path, const PatchManifest& patch) {
    const std::vector<uint8_t> bytes = serialize_patch_manifest(patch);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool load_patch_manifest_file(const std::string& path, PatchManifest& out) {
    std::vector<uint8_t> bytes;
    if (!read_whole_file(path, bytes)) return false;
    return deserialize_patch_manifest(bytes.data(), bytes.size(), out);
}

bool save_patch_stack_file(const std::string& path, const PatchStack& stack) {
    const std::vector<uint8_t> bytes = serialize_patch_stack(stack);
    if (bytes.empty()) return false;
    return VolumeStore::atomic_write_file(path, bytes.data(), bytes.size());
}

bool load_patch_stack_file(const std::string& path, PatchStack& out) {
    std::vector<uint8_t> bytes;
    if (!read_whole_file(path, bytes)) return false;
    return deserialize_patch_stack(bytes.data(), bytes.size(), out);
}

} // namespace casvfs