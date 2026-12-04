#include "casvfs/patch.hpp"

#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/root_manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"

#include <algorithm>
#include <iomanip>
#include <map>
#include <sstream>
#include <unordered_map>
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

// Deriving a patch from two published releases
// ============================================================================

namespace {

std::string pack_file_for(const std::string& cdn_dir, uint32_t pack_id) {
    std::ostringstream oss;
    oss << cdn_dir << "/cdn_pack_v" << std::setw(4) << std::setfill('0') << pack_id << ".bin";
    return oss.str();
}

// Reads [offset, offset+len) out of one CDN pack. Used to pull a shard's sub-manifest image,
// which lives inside a pack and is not something a build machine has in a store.
bool read_pack_slice(const std::string& cdn_dir, uint32_t pack_id, uint64_t offset, uint32_t len,
                     std::vector<uint8_t>& out, std::string& err) {
    const std::string path = pack_file_for(cdn_dir, pack_id);
    std::ifstream in(fsutf8::path_from_utf8(path), std::ios::binary);
    if (!in) {
        err = "cannot open " + path;
        return false;
    }
    in.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    out.resize(len);
    if (len > 0 && !in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(len))) {
        err = "short read from " + path + " at " + std::to_string(offset);
        return false;
    }
    return true;
}

// Opens every openable envelope of one manifest and merges the entries into `files`.
// Unopenable is an error by design: see load_release_snapshot's comment.
bool absorb_manifest(const Manifest& manifest, const std::string& aad_kind, const std::string& aad_id,
                     uint32_t version, const std::unordered_map<uint32_t, Key32>& keys,
                     ReleaseSnapshot& out, std::string& err) {
    for (const auto& env : manifest.envelopes) {
        const auto kit = keys.find(env.key_id);
        if (kit == keys.end()) {
            err = aad_kind + " " + aad_id + " has an envelope for key_id=" +
                  std::to_string(env.key_id) + " but no --key provided for it";
            return false;
        }
        std::vector<FileEntry> entries;
        std::string aad;
        if (aad_kind == "shard") {
            aad = "shard:" + aad_id + ":key" + std::to_string(env.key_id);
        } else {
            aad = "v" + std::to_string(version) + ":key" + std::to_string(env.key_id);
        }
        if (!open_envelope(env, kit->second, aad, manifest.download_plan, entries)) {
            err = aad_kind + " " + aad_id + ": key_id=" + std::to_string(env.key_id) +
                  " does not open its envelope (wrong key, or the envelope was sealed for "
                  "another release)";
            return false;
        }
        for (auto& fe : entries) {
            ReleaseFile rf{};
            rf.key_id = env.key_id;
            const std::string path = fe.virtual_path;
            rf.entry = std::move(fe);
            out.files[path] = std::move(rf);
        }
    }
    return true;
}

} // namespace

bool load_release_snapshot(const std::string& manifest_path, const std::string& cdn_dir,
                           const std::unordered_map<uint32_t, Key32>& keys, ReleaseSnapshot& out,
                           std::string& err) {
    out = ReleaseSnapshot{};

    // A root and a manifest are told apart by magic, so the caller passes whichever it has.
    bool is_root = false;
    {
        std::ifstream probe(fsutf8::path_from_utf8(manifest_path), std::ios::binary);
        if (!probe) {
            err = "cannot open " + manifest_path;
            return false;
        }
        uint8_t head[8] = {0};
        if (probe.read(reinterpret_cast<char*>(head), sizeof(head))) {
            uint32_t fmt = 0;
            is_root = peek_root_manifest_fmt_ver(head, sizeof(head), fmt);
        }
    }

    if (!is_root) {
        Manifest m{};
        if (!load_manifest_file(manifest_path, m)) {
            err = "cannot read manifest " + manifest_path;
            return false;
        }
        out.version = m.version;
        out.salt_id = m.salt_id;
        return absorb_manifest(m, "manifest", manifest_path, m.version, keys, out, err);
    }

    RootManifest root{};
    if (!load_root_manifest_file(manifest_path, root)) {
        err = "cannot read root manifest " + manifest_path;
        return false;
    }
    out.version = root.version;
    out.salt_id = root.salt_id;
    if (cdn_dir.empty()) {
        err = "a sharded release needs --cdn so its sub-manifest images can be read out of the "
              "packs";
        return false;
    }
    for (const auto& shard : root.shards) {
        // The image is a chunk in a pack; its id is the hash of the compressed bytes, so a
        // wrong offset or a foreign pack is caught here rather than after parsing garbage.
        std::vector<uint8_t> stored;
        if (!read_pack_slice(cdn_dir, shard.remote_pack_id, shard.remote_offset, shard.comp_len,
                             stored, err)) {
            err = "shard '" + shard.shard_id + "': " + err;
            return false;
        }
        const Hash32 digest = blake3_hash(stored.data(), stored.size());
        if (digest != shard.shard_chunk_id) {
            err = "shard '" + shard.shard_id + "' payload does not match the hash in the root";
            return false;
        }
        std::vector<uint8_t> plain;
        if (!smart_decompress(stored.data(), stored.size(), shard.flags, shard.raw_len, plain)) {
            const char* missing = missing_codec_name(shard.flags);
            err = missing != nullptr
                      ? "shard '" + shard.shard_id + "' needs the " + std::string(missing) +
                            " codec, which this build does not have"
                      : "shard '" + shard.shard_id + "' payload does not decompress";
            return false;
        }
        Manifest sub{};
        if (!deserialize_manifest(plain.data(), plain.size(), sub)) {
            err = "shard '" + shard.shard_id + "' payload is not a valid manifest";
            return false;
        }
        if (!absorb_manifest(sub, "shard", shard.shard_id, root.version, keys, out, err)) {
            return false;
        }
    }
    return true;
}

namespace {

// Two entries are the same file when a client would read the same bytes: same size, same tags,
// and the same chunk sequence. Comparing chunk ids (not offsets) is what makes this independent
// of where the blocks happen to live - a delta repack that moved a chunk keeps it unchanged.
bool same_file(const FileEntry& a, const FileEntry& b) {
    if (a.raw_size != b.raw_size) return false;
    if (a.tags != b.tags) return false;
    if (a.chunks.size() != b.chunks.size()) return false;
    for (size_t i = 0; i < a.chunks.size(); ++i) {
        if (a.chunks[i].chunk_id != b.chunks[i].chunk_id) return false;
        if (a.chunks[i].raw_offset != b.chunks[i].raw_offset) return false;
        if (a.chunks[i].raw_len != b.chunks[i].raw_len) return false;
        if (a.chunks[i].flags != b.chunks[i].flags) return false;
    }
    return true;
}

std::string patch_file_path_for(const std::string& out_dir, uint32_t base, uint32_t id) {
    std::ostringstream oss;
    oss << out_dir << "/patch_v" << std::setw(4) << std::setfill('0') << base << "_p"
        << std::setw(4) << std::setfill('0') << id << ".bin";
    return oss.str();
}

} // namespace

namespace {

// The chunk -> location map of one release, merged over all of its shards. open_envelope() only
// rehydrates ids, so the patch needs the plan itself to know where a chunk lives; this is that
// plan, read the same way load_release_snapshot() reads the file table.
bool collect_release_plan(const std::string& manifest_path, const std::string& cdn_dir,
                          std::vector<DownloadPlanEntry>& out, std::string& err) {
    out.clear();
    bool is_root = false;
    {
        std::ifstream probe(fsutf8::path_from_utf8(manifest_path), std::ios::binary);
        if (!probe) {
            err = "cannot open " + manifest_path;
            return false;
        }
        uint8_t head[8] = {0};
        if (probe.read(reinterpret_cast<char*>(head), sizeof(head))) {
            uint32_t fmt = 0;
            is_root = peek_root_manifest_fmt_ver(head, sizeof(head), fmt);
        }
    }
    if (!is_root) {
        Manifest m{};
        if (!load_manifest_file(manifest_path, m)) {
            err = "cannot read manifest " + manifest_path;
            return false;
        }
        out = std::move(m.download_plan);
        return true;
    }

    RootManifest root{};
    if (!load_root_manifest_file(manifest_path, root)) {
        err = "cannot read root manifest " + manifest_path;
        return false;
    }
    for (const auto& shard : root.shards) {
        std::vector<uint8_t> stored;
        if (!read_pack_slice(cdn_dir, shard.remote_pack_id, shard.remote_offset, shard.comp_len,
                             stored, err)) {
            err = "shard '" + shard.shard_id + "': " + err;
            return false;
        }
        const Hash32 digest = blake3_hash(stored.data(), stored.size());
        if (digest != shard.shard_chunk_id) {
            err = "shard '" + shard.shard_id + "' payload does not match the hash in the root";
            return false;
        }
        std::vector<uint8_t> plain;
        if (!smart_decompress(stored.data(), stored.size(), shard.flags, shard.raw_len, plain)) {
            err = "shard '" + shard.shard_id + "' payload does not decompress";
            return false;
        }
        Manifest sub{};
        if (!deserialize_manifest(plain.data(), plain.size(), sub)) {
            err = "shard '" + shard.shard_id + "' payload is not a valid manifest";
            return false;
        }
        out.insert(out.end(), sub.download_plan.begin(), sub.download_plan.end());
    }
    return true;
}

} // namespace

bool build_patch_between(const PatchBuildOptions& opts, PatchBuildReport& out, std::string& err) {
    out = PatchBuildReport{};

    ReleaseSnapshot from{};
    ReleaseSnapshot to{};
    if (!load_release_snapshot(opts.from_manifest, opts.cdn_dir, opts.keys, from, err)) {
        err = "from release: " + err;
        return false;
    }
    if (!load_release_snapshot(opts.to_manifest, opts.cdn_dir, opts.keys, to, err)) {
        err = "to release: " + err;
        return false;
    }
    out.version_from = from.version;
    out.version_to   = to.version;
    if (from.version == to.version && from.files.size() == to.files.size()) {
        // Same version twice would produce a patch whose base_version equals the release it
        // targets, which no client can apply meaningfully.
        err = "the two releases are the same version (v" + std::to_string(from.version) + ")";
        return false;
    }

    const uint32_t patch_id = opts.patch_id != 0 ? opts.patch_id : to.version;

    // The diff. "changed" means "a client holding the from-release needs this entry from the
    // patch"; everything else is already on its disk.
    std::vector<ReleaseFile> changed;
    std::vector<std::string> deleted;
    for (const auto& kv : to.files) {
        const auto it = from.files.find(kv.first);
        if (it == from.files.end()) {
            ++out.files_added;
            changed.push_back(kv.second);
        } else if (!same_file(it->second.entry, kv.second.entry)) {
            ++out.files_changed;
            changed.push_back(kv.second);
        } else {
            ++out.files_unchanged;
        }
    }
    for (const auto& kv : from.files) {
        if (to.files.find(kv.first) == to.files.end()) {
            ++out.files_deleted;
            deleted.push_back(kv.first);
        }
    }
    std::sort(deleted.begin(), deleted.end());

    if (changed.empty() && deleted.empty()) {
        out.skipped_reason = "the two releases have identical file tables";
        return true;
    }
    if (opts.max_files > 0 && changed.size() + deleted.size() > opts.max_files) {
        out.skipped_reason = std::to_string(changed.size() + deleted.size()) +
                             " file(s) differ, over the --max-files limit of " +
                             std::to_string(opts.max_files) +
                             "; this is a release, not a hotfix";
        return true;
    }

    // The plan. Every chunk the changed entries reference is located where the TO release says
    // it lives - in this release's own pack or in a historical one - so the patch adds no bytes
    // and no new pack.
    PatchManifest patch{};
    patch.base_version     = from.version;
    patch.patch_id         = patch_id;
    patch.deleted_paths    = deleted;
    patch.manifest.version = from.version;
    patch.manifest.salt_id = to.salt_id;

    // The target release's own plan is the authority for where a chunk lives: read before
    // anything is sealed, so a chunk with no known location fails the build rather than being
    // silently dropped from the patch.
    std::vector<DownloadPlanEntry> to_plan;
    if (!collect_release_plan(opts.to_manifest, opts.cdn_dir, to_plan, err)) return false;
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> to_locations;
    to_locations.reserve(to_plan.size());
    for (const auto& dp : to_plan) to_locations[dp.chunk_id] = dp;

    std::unordered_map<Hash32, size_t, Hash32Hash> plan_index;
    auto locate = [&](const Hash32& id) -> bool {
        if (plan_index.find(id) != plan_index.end()) return true;
        const auto it = to_locations.find(id);
        if (it == to_locations.end()) return false;
        plan_index[id] = patch.manifest.download_plan.size();
        patch.manifest.download_plan.push_back(it->second);
        out.new_bytes += it->second.comp_len;
        return true;
    };

    std::map<uint32_t, std::vector<FileEntry>> by_key;
    for (auto& rf : changed) {
        for (const auto& c : rf.entry.chunks) {
            if (!locate(c.chunk_id)) {
                err = "chunk " + std::string("of ") + rf.entry.virtual_path +
                      " is not described by the target release's plan";
                return false;
            }
        }
        by_key[rf.key_id].push_back(std::move(rf.entry));
    }
    out.chunk_count = patch.manifest.download_plan.size();

    // Seal one envelope per key_id, under the patch AAD so it cannot be moved into a manifest.
    for (auto& kv : by_key) {
        const auto kit = opts.keys.find(kv.first);
        if (kit == opts.keys.end()) {
            err = "no --key for key_id=" + std::to_string(kv.first);
            return false;
        }
        ManifestEnvelope env = seal_envelope(
            kv.first, patch_envelope_aad(from.version, patch_id, kv.first), kit->second, kv.second,
            patch.manifest.download_plan, opts.compression_level);
        if (env.cipher_blob.empty()) {
            err = "failed to seal the patch envelope for key_id=" + std::to_string(kv.first);
            return false;
        }
        patch.manifest.envelopes.push_back(std::move(env));
    }

    const std::string out_dir = opts.output_dir.empty() ? opts.cdn_dir : opts.output_dir;
    std::error_code dir_ec;
    fs::create_directories(fsutf8::path_from_utf8(out_dir), dir_ec);
    if (dir_ec) {
        err = "cannot create " + out_dir + ": " + dir_ec.message();
        return false;
    }
    const std::string path = patch_file_path_for(out_dir, from.version, patch_id);
    if (!save_patch_manifest_file(path, patch)) {
        err = "cannot write " + path;
        return false;
    }
    out.patch_path = path;
    return true;
}

} // namespace casvfs