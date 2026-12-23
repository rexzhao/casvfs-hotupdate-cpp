#include "casvfs/ingest.hpp"
#include "fs_utf8.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "ingest_inputs.hpp"
#include "manifest_internal.hpp"
#include "ingest_json.hpp"
#include "pack_name.hpp"
#include <algorithm>
#include <cctype>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <zstd.h>

namespace fs = std::filesystem;

namespace casvfs {

namespace {

// One file's encrypted descriptor plus the envelope it belongs to. Collected in the chunk pass
// and sealed afterwards, so the plan is complete by the time an envelope describes it.
struct PendingFile {
    uint32_t  key_id = 0;
    FileEntry entry;
};


const EnvelopeRule* match_rule(const std::string& vpath, const std::vector<EnvelopeRule>& rules) {
    const EnvelopeRule* best = nullptr;
    for (const auto& r : rules) {
        if (vpath.compare(0, r.path_prefix.size(), r.path_prefix) == 0) {
            if (!best || r.path_prefix.size() > best->path_prefix.size()) {
                best = &r;
            }
        }
    }
    return best;
}

// An artifact that only appears under its final name once it is complete.
//
// The pack streams out while the release is still being validated - a missing envelope key for a
// file that names one, for instance - so writing straight to cdn_pack_v<id>.bin leaves
// a truncated file behind on every one of those failures, overwriting whatever that name held
// before. The write goes to "<final>.tmp" instead and is renamed into place at the very end.
struct StagedArtifact {
    std::string final_path;
    std::string stage_path;
    bool        committed = false;

    StagedArtifact() = default;
    StagedArtifact(const StagedArtifact&)            = delete;
    StagedArtifact& operator=(const StagedArtifact&) = delete;

    ~StagedArtifact() {
        if (committed || stage_path.empty()) return;
        std::error_code ec;
        fs::remove(fsutf8::path_from_utf8(stage_path), ec);
    }
};

bool commit_artifact(StagedArtifact& artifact, std::string& out_error) {
    if (artifact.stage_path.empty()) return true;
    if (!ensure_parent_dir(artifact.final_path, out_error)) return false;
    // Publish through the store's own durable-replace helper: it fsyncs the staging file,
    // then renames (POSIX) or uses MOVEFILE_REPLACE_EXISTING (Windows), so the target is
    // never missing in between - a "remove, then rename" pair leaves a window where the
    // previous release's pack does not exist at all.
    if (!VolumeStore::atomic_replace_file(artifact.stage_path, artifact.final_path)) {
        out_error = "Failed to publish " + artifact.final_path;
        return false;
    }
    artifact.committed = true;
    return true;
}

// Content-addressed multi-volume staged CDN pack writer (fmt 11).
//
// Each volume streams into a temporary staging file while feeding a streaming BLAKE3 hasher
// (zero second disk read). On finalize(), the first 16 bytes of the digest become the volume's
// PackHash16 and determine its final path (`pack_<32-lowercase-hex>.bin` under the configured
// PathLayout). commit_all() idempotently reuses an existing file with matching size or atomically
// renames the staging file into place. On any failure path, closing cur_ofs_ first (declared
// after volumes_ and closed in ~ContentPackWriter) guarantees every staging file is unlocked and
// removed cleanly, including on Windows.
class ContentPackWriter {
public:
    struct Volume {
        std::unique_ptr<StagedArtifact> staged;
        std::string                     rel_path;
        PackHash16                      pack_hash{};
        uint64_t                        byte_size = 0;
        uint8_t                         flags     = 0;
    };

    ContentPackWriter(std::string output_dir, PathLayout layout, uint64_t max_pack_size)
        : output_dir_(std::move(output_dir)),
          layout_(std::move(layout)),
          max_pack_size_(max_pack_size) {}

    ~ContentPackWriter() {
        if (cur_ofs_.is_open()) cur_ofs_.close();
    }

    ContentPackWriter(const ContentPackWriter&)            = delete;
    ContentPackWriter& operator=(const ContentPackWriter&) = delete;

    bool write_chunk(const uint8_t* data, uint32_t comp_len,
                     size_t& out_vol_idx, uint64_t& out_offset,
                     std::string& out_error) {
        if (!open_) {
            if (!open_next_volume(out_error)) return false;
        } else if (cur_offset_ > 0 && max_pack_size_ > 0 &&
                   (comp_len > max_pack_size_ || cur_offset_ > max_pack_size_ - comp_len)) {
            if (!finalize_current_volume(kPackFlagSealed, out_error)) return false;
            if (!open_next_volume(out_error)) return false;
        }

        out_vol_idx = volumes_.size() - 1;
        out_offset  = cur_offset_;
        if (comp_len > 0) {
            cur_ofs_.write(reinterpret_cast<const char*>(data),
                           static_cast<std::streamsize>(comp_len));
            if (!cur_ofs_) {
                out_error = "Failed to write CDN pack volume: " + volumes_.back().staged->stage_path;
                return false;
            }
            cur_hasher_.update(data, comp_len);
        }
        cur_offset_ += comp_len;
        volumes_.back().byte_size = cur_offset_;

        // If an empty volume accepted a single oversized chunk (>= max_pack_size) or reached the
        // exact threshold, seal it immediately so subsequent chunks start a fresh volume.
        if (max_pack_size_ > 0 && cur_offset_ >= max_pack_size_) {
            if (!finalize_current_volume(kPackFlagSealed, out_error)) return false;
        }
        return true;
    }

    bool finish(std::string& out_error) {
        if (!open_) return true;
        const uint8_t flags =
            (max_pack_size_ > 0 && cur_offset_ >= max_pack_size_) ? kPackFlagSealed : 0u;
        return finalize_current_volume(flags, out_error);
    }

    bool verify_volumes(uint64_t expected_total_bytes, std::string& out_error) const {
        uint64_t sum = 0;
        std::error_code ec;
        for (const auto& v : volumes_) {
            const uint64_t actual =
                static_cast<uint64_t>(fs::file_size(fsutf8::path_from_utf8(v.staged->stage_path), ec));
            if (ec || actual != v.byte_size) {
                out_error = "Pack volume self-check failed for " + v.staged->final_path +
                            ": expected " + std::to_string(v.byte_size) + " bytes, on disk " +
                            (ec ? std::string("unreadable") : std::to_string(actual));
                return false;
            }
            sum += v.byte_size;
        }
        if (sum != expected_total_bytes) {
            out_error = "Pack volume self-check failed: volumes total " + std::to_string(sum) +
                        " bytes but report expects " + std::to_string(expected_total_bytes);
            return false;
        }
        return true;
    }

    bool commit_all(std::string& out_error) {
        if (open_) {
            if (!finish(out_error)) return false;
        }
        for (auto& v : volumes_) {
            // Always replace rather than skipping when a same-sized file is already there. The
            // name is a hash, so an existing file *should* hold identical bytes - but "should" is
            // not a check, and a file that rotted in place keeps its size. Replacing costs one
            // write of a volume that was just produced anyway, and turns that case into a repair
            // instead of a silent survival of the damaged copy. The zero-change release path
            // never gets here (its tail is not re-emitted), so this is not a hot path.
            if (!commit_artifact(*v.staged, out_error)) return false;
        }
        return true;
    }

    const std::vector<Volume>& volumes() const { return volumes_; }

    void populate_report(IngestReport& report) const {
        report.pack_paths.clear();
        report.pack_paths.reserve(volumes_.size());
        report.published_pack_bytes = 0;
        for (const auto& v : volumes_) {
            report.pack_paths.push_back(v.staged->final_path);
            report.published_pack_bytes += v.byte_size;
        }
        report.pack_path = report.pack_paths.empty() ? std::string{} : report.pack_paths.front();
    }

private:
    bool open_next_volume(std::string& out_error) {
        auto staged = std::make_unique<StagedArtifact>();
        const std::string seed_path =
            join_layout_path(output_dir_, "pack_stage_" + std::to_string(volumes_.size()) + ".bin");
        if (!ensure_parent_dir(seed_path, out_error)) return false;
        staged->stage_path = VolumeStore::staging_path_for(seed_path);

        cur_ofs_.open(fsutf8::path_from_utf8(staged->stage_path),
                      std::ios::binary | std::ios::trunc);
        if (!cur_ofs_) {
            out_error = "Failed to open staged CDN pack volume for writing: " + staged->stage_path;
            return false;
        }
        Volume v{};
        v.staged    = std::move(staged);
        v.byte_size = 0;
        v.flags     = 0;
        volumes_.push_back(std::move(v));
        cur_hasher_ = Blake3Hasher{};
        cur_offset_ = 0;
        open_       = true;
        return true;
    }

    bool finalize_current_volume(uint8_t flags, std::string& out_error) {
        if (!open_) return true;
        cur_ofs_.flush();
        if (!cur_ofs_) {
            out_error = "Failed to flush CDN pack volume: " + volumes_.back().staged->stage_path;
            cur_ofs_.close();
            open_ = false;
            return false;
        }
        cur_ofs_.close();
        open_ = false;

        const Hash32 full_digest = cur_hasher_.finalize();
        auto& v = volumes_.back();
        std::memcpy(v.pack_hash.data(), full_digest.data(), v.pack_hash.size());
        v.byte_size          = cur_offset_;
        v.flags              = flags;
        v.rel_path           = pack_rel_path(layout_, v.pack_hash);
        v.staged->final_path = join_layout_path(output_dir_, v.rel_path);
        return true;
    }

    std::string         output_dir_;
    PathLayout          layout_;
    uint64_t            max_pack_size_ = 0;
    std::vector<Volume> volumes_;
    // Declared after volumes_ so cur_ofs_ is destroyed first, releasing Windows file locks before
    // ~StagedArtifact unlinks any uncommitted staging files.
    std::ofstream       cur_ofs_;
    Blake3Hasher        cur_hasher_{};
    uint64_t            cur_offset_ = 0;
    bool                open_       = false;
};

std::string release_index_path(const std::string& output_dir, const PathLayout& layout,
                               uint32_t version) {
    return join_layout_path(output_dir, release_rel_path(layout, version));
}

// Reads the next inputs on a few threads while the main thread chunks, hashes and writes
// the current one.
//
// The source tree is frequently a user-mode file system (WinFsp and friends), where every
// open and read is a round trip to another process: 250k files at ~1 ms each is most of a
// release's wall time, and done serially the CPU sits idle waiting for those round trips.
// The reads are independent, so overlapping them costs almost nothing - the chunking stays
// on the main thread and in file order, which is what keeps the published bytes
// deterministic.
class FilePrefetcher {
public:
    // A single file larger than this is read by the caller instead: prefetching it would
    // pin that much memory per worker for no benefit (large files hide their own latency).
    static constexpr uint64_t kMaxPrefetchBytes = 64ull << 20;

    using Transform = std::function<bool(const std::string&, std::vector<uint8_t>&,
                                        std::string&)>;

    FilePrefetcher(const std::vector<detail::InputFile>& files, size_t readers,
                   const Transform* transform = nullptr)
        : files_(files), transform_(transform) {
        if (files_.size() < 2) return; // nothing to overlap
        readers_ = std::max<size_t>(1, std::min<size_t>(readers, files_.size()));
        slots_.resize(readers_);
        try {
            threads_.reserve(readers_);
            for (size_t i = 0; i < readers_; ++i) threads_.emplace_back([this] { run(); });
        } catch (...) {
            // Fewer threads than asked for is fine (they are joined below); none at all is
            // fine too - take() then reads inline.
            stop();
        }
    }

    ~FilePrefetcher() { stop(); }

    FilePrefetcher(const FilePrefetcher&)            = delete;
    FilePrefetcher& operator=(const FilePrefetcher&) = delete;

    // Returns the bytes of files[index]. On failure `err` says why.
    bool take(size_t index, std::vector<uint8_t>& out, std::string& err) {
        if (readers_ == 0) return read_inline(index, out, err);

        Slot* slot = nullptr;
        {
            std::unique_lock<std::mutex> lock(mu_);
            cv_take_.wait(lock, [&] {
                const Slot& s = slots_[index % readers_];
                return stop_ || (s.index == index && s.ready);
            });
            if (stop_) return read_inline(index, out, err);
            slot = &slots_[index % readers_];
            if (slot->failed) {
                err = slot->error;
                return false;
            }
            if (!slot->too_large) {
                out = std::move(slot->data);
                slot->data.clear();
                slot->index = static_cast<size_t>(-1);
                slot->ready = false;
                ++taken_;
                cv_work_.notify_all();
                return true;
            }
            // Too large to hold: fall through and read it here.
            slot->index = static_cast<size_t>(-1);
            slot->ready = false;
            ++taken_;
            cv_work_.notify_all();
        }
        return read_inline(index, out, err);
    }

private:
    struct Slot {
        size_t               index  = static_cast<size_t>(-1);
        bool                 ready  = false;
        bool                 failed = false;
        bool                 too_large = false;
        std::string          error;
        std::vector<uint8_t> data;
    };

    // Reads one file, then applies the caller's transform - in the worker, so a decompressing
    // transform (an asset bundle, say) overlaps the main thread's chunking instead of
    // serialising in front of it.
    bool read_file(size_t index, std::vector<uint8_t>& data, bool& too_large, std::string& err) {
        const fs::path& path = files_[index].path;
        bool ok = read_raw(path, data, too_large, err);
        // An empty std::function is not a null pointer: calling one throws bad_function_call,
        // which is exactly what a run without a transform hit.
        if (!ok || too_large) return ok;
        return apply_transform(index, data, err);
    }

    // Reads one file. Shared by the workers and by the inline path so both report the same
    // errors; `data` is left empty when the file is too large to prefetch.
    static bool read_raw(const fs::path& path, std::vector<uint8_t>& data, bool& too_large,
                         std::string& err) {
        too_large = false;
        std::ifstream in(path, std::ios::binary | std::ios::ate);
        if (!in) {
            err = "cannot open";
            return false;
        }
        const std::streamoff end = in.tellg();
        if (end < 0) {
            err = "cannot determine its size";
            return false;
        }
        if (static_cast<uint64_t>(end) > kMaxPrefetchBytes) {
            too_large = true;
            return true;
        }
        in.seekg(0, std::ios::beg);
        data.resize(static_cast<size_t>(end));
        if (end > 0) {
            in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(end));
            if (in.gcount() != static_cast<std::streamsize>(end)) {
                err = "short read";
                data.clear();
                return false;
            }
        }
        return true;
    }

    bool read_inline(size_t index, std::vector<uint8_t>& out, std::string& err) {
        std::vector<uint8_t> data;
        // The prefetch cap is a memory bound for the worker queue, not a decision about the
        // file: a large file is read here instead, on the main thread, and must still be
        // transformed. Returning it raw would make content_transform silently depend on file
        // size - a bundle over the cap would ship compressed while pretending to be rewritten.
        if (!read_file_uncapped(index, data, err)) return false;
        out = std::move(data);
        return true;
    }

    // Applies the transform to a buffer that was read outside read_file(), so both paths share
    // one place that decides what "transformed" means.
    bool apply_transform(size_t index, std::vector<uint8_t>& data, std::string& err) {
        if (transform_ == nullptr || !*transform_) return true;
        std::string transform_error;
        if (!(*transform_)(files_[index].vpath, data, transform_error)) {
            err = transform_error.empty() ? "content transform failed" : transform_error;
            data.clear();
            return false;
        }
        return true;
    }

    // Reads a file without the prefetch cap, then transforms it. Used by the inline path for
    // files the workers refused as too large.
    bool read_file_uncapped(size_t index, std::vector<uint8_t>& data, std::string& err) {
        std::ifstream in(files_[index].path, std::ios::binary | std::ios::ate);
        if (!in) {
            err = "cannot open";
            return false;
        }
        const std::streamoff end = in.tellg();
        if (end < 0) {
            err = "cannot determine its size";
            return false;
        }
        in.seekg(0, std::ios::beg);
        data.resize(static_cast<size_t>(end));
        if (end > 0) {
            in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(end));
            if (in.gcount() != static_cast<std::streamsize>(end)) {
                err = "short read";
                data.clear();
                return false;
            }
        }
        return apply_transform(index, data, err);
    }

    void run() {
        for (;;) {
            size_t index = 0;
            {
                std::unique_lock<std::mutex> lock(mu_);
                cv_work_.wait(lock, [&] {
                    return stop_ || (assigned_ < files_.size() && assigned_ < taken_ + readers_);
                });
                if (stop_) return;
                index = assigned_++;
                Slot& slot = slots_[index % readers_];
                slot.index  = index;
                slot.ready  = false;
                slot.failed = false;
                slot.too_large = false;
                slot.error.clear();
                slot.data.clear();
            }

            Slot& slot = slots_[index % readers_];
            const bool ok = read_file(index, slot.data, slot.too_large, slot.error);

            {
                std::lock_guard<std::mutex> lock(mu_);
                if (stop_) return;
                slot.failed = !ok;
                slot.ready  = true;
            }
            cv_take_.notify_all();
        }
    }

    void stop() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            stop_ = true;
        }
        cv_work_.notify_all();
        cv_take_.notify_all();
        for (auto& t : threads_) {
            if (t.joinable()) t.join();
        }
        threads_.clear();
        readers_ = 0;
    }

    const std::vector<detail::InputFile>& files_;
    const Transform*             transform_ = nullptr;
    size_t                       readers_ = 0;
    std::vector<Slot>            slots_;
    std::vector<std::thread>     threads_;
    std::mutex                   mu_;
    std::condition_variable      cv_work_;
    std::condition_variable      cv_take_;
    size_t                       assigned_ = 0;
    size_t                       taken_    = 0;
    bool                         stop_     = false;
};

// Every worker and the inline path need <thread>/<condition_variable>; kept here so the
// public header stays free of them.
} // namespace

// Streams a file through BLAKE3. Releases and patches can be hundreds of megabytes, so the
// integrity checks below cannot read one into a single vector just to hash it.
bool blake3_of_file(const std::string& path, Hash32& out, std::string& out_error) {
    std::ifstream in(fsutf8::path_from_utf8(path), std::ios::binary);
    if (!in) {
        out_error = "Cannot open for hashing: " + path;
        return false;
    }
    Blake3Hasher hasher;
    std::vector<char> buf(1u << 20);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) hasher.update(reinterpret_cast<const uint8_t*>(buf.data()),
                                   static_cast<size_t>(got));
    }
    if (in.bad()) {
        out_error = "Read error while hashing: " + path;
        return false;
    }
    out = hasher.finalize();
    return true;
}

// Names a chunk in an error message. The first 8 bytes are enough to find it in a pack, and a
// full 64-character dump would dominate the line.
std::string chunk_hex(const Hash32& h) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (size_t i = 0; i < 8; ++i) {
        out[2 * i]     = kHex[h[i] >> 4];
        out[2 * i + 1] = kHex[h[i] & 0x0Fu];
    }
    return out;
}

// Sorts, de-duplicates and validates one file's tag list.
//
// Both the normal read path and the carry-over path have to produce the same tag list for the same
// input, or two runs over identical sources emit different manifests - and the carry-over path
// used to skip this entirely, so a reused entry kept whatever order the previous manifest had
// while a re-read entry was sorted.
bool normalize_tags(std::vector<std::string>& tags, const std::string& vpath,
                    std::string& out_error) {
    for (const auto& tag : tags) {
        if (tag.empty()) {
            out_error = "Empty tag for " + vpath + " (tags must be non-empty strings)";
            return false;
        }
        if (tag.find('\n') != std::string::npos || tag.find('\r') != std::string::npos ||
            tag.find('\0') != std::string::npos) {
            out_error = "Tag for " + vpath + " contains a newline or NUL";
            return false;
        }
    }
    std::sort(tags.begin(), tags.end());
    tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
    if (tags.size() > 0xFFFFu) {
        out_error = "Too many tags for " + vpath;
        return false;
    }
    return true;
}

namespace {

// Reads a whole file into memory; empty on failure (a manifest and a patch are both small).
std::vector<uint8_t> slurp(const std::string& path) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return {};
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0) return {};
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return {};
    return buf;
}

// Builds the verified single-step patch chain for `opts.version` directly from `prev_idx.patches`
// plus this run's newly emitted single-step patch. Never scans the patch/ directory: release json
// is the sole authority for which patches belong to the chain, so stray or abandoned patch files
// on disk cannot leak into a release index.
//
// Each inherited step is checked on disk (existence, exact size, exact blake3). An unreadable or
// corrupted step clears everything before and including it so the surviving tail stays contiguous.
void build_chain_from_release(const std::string& output_dir,
                              const PathLayout& layout,
                              uint32_t expected_prev_to,
                              const std::vector<IngestReport::ReleasePatchEntry>& prev_chain,
                              const IngestReport::ReleasePatchEntry* new_step,
                              std::vector<IngestReport::ReleasePatchEntry>& out) {
    out.clear();
    if (new_step == nullptr) return;

    // Validate inherited chain from prev_tip's release json.
    std::vector<IngestReport::ReleasePatchEntry> verified;
    verified.reserve(prev_chain.size() + 1);
    if (!prev_chain.empty() && prev_chain.back().to == expected_prev_to) {
        for (const auto& step : prev_chain) {
            if (step.from == 0 || step.from >= step.to || step.bytes == 0) {
                verified.clear();
                continue;
            }
            if (!verified.empty() && verified.back().to != step.from) {
                verified.clear();
            }
            const std::string p = join_layout_path(
                output_dir, patch_rel_path(layout, hash32_to_pack_hash16(step.blake3)));
            const std::vector<uint8_t> bytes = slurp(p);
            if (bytes.empty() || bytes.size() != step.bytes ||
                blake3_hash(bytes.data(), bytes.size()) != step.blake3) {
                std::fprintf(stderr,
                             "warning: cannot read or verify %s; the patch chain will stop there\n",
                             p.c_str());
                verified.clear();
                continue;
            }
            verified.push_back(step);
        }
        // Only keep the inherited tail if it actually connects to expected_prev_to.
        if (!verified.empty() && verified.back().to != expected_prev_to) {
            verified.clear();
        }
    }

    verified.push_back(*new_step);
    out = std::move(verified);
}

} // namespace

bool run_ingest(const IngestOptions& opts, IngestReport& out_report, std::string& out_error) {
    out_report = IngestReport{};
    if (opts.envelope_keys.count(kPlainKeyId)) {
        out_error = "key_id UINT32_MAX is reserved for unencrypted shards";
        return false;
    }
    if (!opts.enable_encryption && !opts.rules.empty()) {
        out_error = "Encryption rules cannot be used with --encryption none";
        return false;
    }
    const uint32_t default_key_id = opts.enable_encryption ? 0u : kPlainKeyId;
    const Key32 no_key{};
    if (!validate_layout(opts.path_layout, out_error)) return false;
    if (opts.version == 0) {
        out_error = "IngestOptions::version must be >= 1 (version 0 is reserved for unmounted state)";
        return false;
    }
    std::error_code ec;
    // A file without a tag belongs to no subscription, so it could be collected while a
    // client still lists it. An empty default would make that happen silently.
    if (opts.default_tag.empty()) {
        out_error = "IngestOptions::default_tag must not be empty";
        return false;
    }
    const auto& input_dirs = opts.input_dirs;
    if (input_dirs.empty()) {
        out_error = "Input directory does not exist: (empty)";
        return false;
    }
    for (const std::string& in_dir : input_dirs) {
        if (!fs::exists(fsutf8::path_from_utf8(in_dir), ec) ||
            !fs::is_directory(fsutf8::path_from_utf8(in_dir), ec)) {
            out_error = "Input directory does not exist: " + in_dir;
            return false;
        }
    }
    fs::create_directories(fsutf8::path_from_utf8(opts.output_dir), ec);
    if (ec) {
        out_error = "Failed to create output directory: " + opts.output_dir;
        return false;
    }
    const std::string meta_dir = opts.meta_dir.empty() ? opts.output_dir : opts.meta_dir;
    if (meta_dir != opts.output_dir) {
        fs::create_directories(fsutf8::path_from_utf8(meta_dir), ec);
        if (ec) {
            out_error = "Failed to create meta directory: " + meta_dir;
            return false;
        }
    }
    // Reusable entries from the newest previous manifest, keyed by virtual path. Used only to
    // carry an unchanged file over without reading it.
    //
    // The envelope a file came from travels with it. A chunk's id is BLAKE3 of a blob sealed with
    // derive_content_key(envelope_key[key_id]), so the same bytes under two key_ids are two
    // unrelated chunk ids: an entry moved to a different envelope would name chunks sealed with a
    // key the new envelope's readers do not hold, and every AEAD open would fail. Carrying over is
    // therefore only legal while the file stays in the envelope it was packed under.
    struct PrevFile {
        uint32_t  key_id = 0;
        FileEntry entry;
    };
    //
    // Requires two things the caller has to supply, and when either is missing the shortcut is
    // simply inactive rather than wrong:
    //   * the previous release's digests (its compressed MD5 sidecar), because the manifest deliberately
    //     stores no whole-file hash - fmt 5 dropped it since chunks are authenticated individually;
    //   * a key for every envelope, so the entries can actually be read.
    std::unordered_map<std::string, PrevFile> prev_files;
    // path -> digest for the manifest this run publishes, stored in the compressed MD5 sidecar.
    // The manifest itself deliberately stores no whole-file hash (fmt 5 dropped it: chunks are
    // authenticated individually), so this sidecar is where the next run finds the digests it
    // needs to skip unchanged files. It is an accelerator: deleting it costs a full re-pack and
    // nothing else.
    std::map<std::string, std::string> publish_md5;

    // Historical chunk lookup from previous manifests (newest manifest wins).
    struct KnownChunkLoc {
        PackHash16 pack_hash{};
        uint64_t   remote_offset = 0;
        uint32_t   comp_len      = 0;
    };
    std::unordered_map<Hash32, KnownChunkLoc, Hash32Hash> known_chunks;
    std::unordered_map<PackHash16, PackVolumeEntry, PackHash16Hash> hist_pack_info;

    // No ancestor in previous_manifests may be newer than opts.version (client upgrades require
    // target_version > base_version).
    for (const auto& pm : opts.previous_manifests) {
        if (pm.version > opts.version) {
            out_error = "cannot pack v" + std::to_string(opts.version) +
                        ": v" + std::to_string(pm.version) +
                        " already exists and is newer. Re-packing an older version would "
                        "invalidate the patches and the retention chain that descend from it - "
                        "pack the newest version, or move forward to a new one.";
            return false;
        }
    }
    // DAG leaf gate over this channel's release indexes on disk (meta_dir first, then output_dir):
    // allow packing parallel branches, hotfix insertions, and leaf repacks, but refuse to overwrite
    // any version that a downstream release still references in its patch chain, roll-ups, active
    // patch_anchor, or retained_versions (or when any sibling release index is corrupt/unreadable).
    {
        std::map<uint32_t, std::string> on_disk_releases;
        std::string scan_err;
        if (!detail::scan_channel_release_indexes(meta_dir, opts.output_dir, opts.path_layout,
                                                  on_disk_releases, scan_err)) {
            out_error = "cannot verify DAG dependencies for v" + std::to_string(opts.version) +
                        ": " + scan_err;
            return false;
        }
        std::vector<uint32_t> dependents;
        std::string dep_err;
        if (!detail::find_downstream_dependents(on_disk_releases, opts.version, dependents,
                                                dep_err)) {
            out_error = dep_err;
            return false;
        }
        if (!dependents.empty()) {
            out_error = "cannot pack v" + std::to_string(opts.version) +
                        ": downstream release(s) " +
                        detail::format_dependent_versions(dependents) +
                        " depend on it. Re-packing a referenced version would invalidate the "
                        "patches and retention chains that descend from it.";
            return false;
        }
    }

    // Sort previous manifests ascending by version so newest always overwrites older locations.
    std::vector<const Manifest*> prev_ordered;
    prev_ordered.reserve(opts.previous_manifests.size());
    for (const auto& pm : opts.previous_manifests) {
        // A re-pack normally discards its own previous attempt. `reuse_same_version` keeps it as a
        // checkpoint instead: the packs are content-addressed, so the earlier attempt's sealed
        // volumes are still on disk and its tail is still the tail to roll forward.
        if (!opts.reuse_same_version && pm.version == opts.version) continue;
        if (pm.salt_id != 0 && pm.salt_id != opts.salt_id && !opts.allow_salt_change) {
            out_error = "salt_id mismatch: previous manifest v" + std::to_string(pm.version) +
                        " uses salt_id=" + std::to_string(pm.salt_id) + " but this pack uses salt_id=" +
                        std::to_string(opts.salt_id) +
                        "; chunk reuse would be zero (pass allow_salt_change to override)";
            return false;
        }
        prev_ordered.push_back(&pm);
    }
    std::stable_sort(prev_ordered.begin(), prev_ordered.end(),
                     [](const Manifest* a, const Manifest* b) { return a->version < b->version; });
    const Manifest* newest_prev = prev_ordered.empty() ? nullptr : prev_ordered.back();

    for (const Manifest* pm : prev_ordered) {
        const bool is_newest = (pm == newest_prev);
        for (const auto& pv : pm->pack_table) {
            hist_pack_info[pv.pack_hash] = pv;
        }
        for (const auto& sh : pm->shards) {
            for (const auto& dp : sh.download_plan) {
                if (dp.remote_pack_idx >= pm->pack_table.size()) continue;
                const auto& pv = pm->pack_table[dp.remote_pack_idx];
                if (!is_newest && (pv.flags & kPackFlagSealed) == 0) continue;
                known_chunks[dp.chunk_id] = KnownChunkLoc{pv.pack_hash, dp.remote_offset, dp.comp_len};
            }
        }
    }

    // Read-only cross-channel CAS dedup pool from opts.shared_pool_manifests.
    // Strictly isolated from previous_manifests: only provides zero-copy chunk locations in packs
    // verified on disk under output_dir. Never participates in base_version, patches, roll-ups,
    // version checks, carry-over, tail rolling, or compaction.
    std::unordered_map<Hash32, KnownChunkLoc, Hash32Hash> shared_pool_chunks;
    std::unordered_map<PackHash16, PackVolumeEntry, PackHash16Hash> shared_pack_info;
    if (!opts.shared_pool_manifests.empty()) {
        struct PackDiskCheck {
            bool     ok        = false;
            uint64_t file_size = 0;
        };
        std::unordered_map<PackHash16, PackDiskCheck, PackHash16Hash> disk_cache;
        auto check_pack_on_disk = [&](const PackVolumeEntry& pv) -> const PackDiskCheck& {
            auto it = disk_cache.find(pv.pack_hash);
            if (it != disk_cache.end()) return it->second;
            PackDiskCheck res{};
            const std::string p =
                join_layout_path(opts.output_dir, pack_rel_path(opts.path_layout, pv.pack_hash));
            std::error_code sec;
            if (fs::is_regular_file(fsutf8::path_from_utf8(p), sec) && !sec) {
                const uint64_t fsz =
                    static_cast<uint64_t>(fs::file_size(fsutf8::path_from_utf8(p), sec));
                if (!sec && (pv.byte_size == 0 || fsz == pv.byte_size)) {
                    res.ok        = true;
                    res.file_size = fsz;
                }
            }
            return disk_cache.emplace(pv.pack_hash, res).first->second;
        };

        for (const auto& sm : opts.shared_pool_manifests) {
            if (sm.salt_id != 0 && sm.salt_id != opts.salt_id) continue;
            for (const auto& sh : sm.shards) {
                for (const auto& dp : sh.download_plan) {
                    if (dp.remote_pack_idx >= sm.pack_table.size()) continue;
                    if (known_chunks.find(dp.chunk_id) != known_chunks.end()) continue;
                    if (shared_pool_chunks.find(dp.chunk_id) != shared_pool_chunks.end()) continue;
                    const auto& pv = sm.pack_table[dp.remote_pack_idx];
                    const auto& chk = check_pack_on_disk(pv);
                    if (!chk.ok) continue;
                    if (dp.comp_len > chk.file_size ||
                        dp.remote_offset > chk.file_size - dp.comp_len) {
                        continue;
                    }
                    if (pv.byte_size > 0 &&
                        (dp.comp_len > pv.byte_size ||
                         dp.remote_offset > pv.byte_size - dp.comp_len)) {
                        continue;
                    }
                    shared_pool_chunks.emplace(
                        dp.chunk_id, KnownChunkLoc{pv.pack_hash, dp.remote_offset, dp.comp_len});
                    if (shared_pack_info.find(pv.pack_hash) == shared_pack_info.end()) {
                        PackVolumeEntry borrowed = pv;
                        if (borrowed.byte_size == 0) borrowed.byte_size = chk.file_size;
                        // Mark borrowed packs as sealed in this channel's pack_table so this
                        // channel never confuses another channel's tail volume with its own
                        // mutable tail on subsequent builds.
                        borrowed.flags |= kPackFlagSealed;
                        shared_pack_info.emplace(pv.pack_hash, borrowed);
                    }
                }
            }
        }
    }

    // Previous-release shard reuse cache: (BLAKE3(plaintext_bytes), plaintext_size, plan_meta_hash)
    // -> pointer into newest_prev->shards. When a newly partitioned Sorted-CDC shard matches an
    // existing shard of the same key_id and salt_id, we reuse shard_version + cipher_blob verbatim
    // (zero re-encryption, stable nonce, identical ShardKey16 when pack locations are unchanged).
    struct PrevShardReuseKey {
        Hash32   path_hash{};
        Hash32   plain_hash{};
        uint64_t plain_size = 0;
        Hash32   plan_meta_hash{};

        bool operator<(const PrevShardReuseKey& o) const {
            if (path_hash != o.path_hash) return path_hash < o.path_hash;
            if (plain_hash != o.plain_hash) return plain_hash < o.plain_hash;
            if (plain_size != o.plain_size) return plain_size < o.plain_size;
            return plan_meta_hash < o.plan_meta_hash;
        }
    };
    std::unordered_map<uint32_t, std::map<PrevShardReuseKey, const EnvelopeShard*>> prev_shard_cache;
    std::vector<std::string> previous_names;
    if (!opts.previous_file_index.empty()) {
        auto bytes = slurp(opts.previous_file_index);
        Hash32 mapping{};
        if (!newest_prev || !decode_file_index(bytes.data(), bytes.size(), mapping, previous_names) ||
            mapping != file_mapping_hash(*newest_prev)) {
            out_error = "Previous file index does not match the previous manifest";
            return false;
        }
        size_t next = 0;
        for (const auto& sh : newest_prev->shards) {
            if (sh.first_file_id != next || sh.file_count > previous_names.size() - next) {
                out_error = "Invalid FileId range in previous manifest";
                return false;
            }
            next += sh.file_count;
        }
        if (next != previous_names.size()) {
            out_error = "Previous file index has incorrect file count";
            return false;
        }
    }
    if (newest_prev != nullptr) {
        const bool can_reuse_shards = (newest_prev->salt_id == opts.salt_id);
        const bool can_carry_files = !opts.expected_md5.empty() && !opts.previous_md5.empty() &&
                                     (newest_prev->salt_id == 0 || can_reuse_shards) &&
                                     (!opts.content_transform || opts.transform_unchanged_since_previous);
        for (const auto& sh : newest_prev->shards) {
            if (!can_reuse_shards && !can_carry_files) break;
            // Equal source MD5 does not imply equal stored bytes across policy changes.
            const bool encrypted = sh.key_id != kPlainKeyId;
            const bool compress_chunks = (sh.plain_flags & kNoChunkCompression) == 0;
            if (encrypted != opts.enable_encryption || compress_chunks != opts.enable_compression) continue;
            const auto kit = opts.envelope_keys.find(sh.key_id);
            if (encrypted && kit == opts.envelope_keys.end()) continue;
            const bool reuse = can_reuse_shards && sh.stores_paths() == opts.store_paths;
            const bool carry = can_carry_files && (sh.stores_paths() || !previous_names.empty());
            if (!reuse && !carry) continue;
            CompactEnvelopeData decoded;
            std::vector<uint8_t> plain;
            if (!detail::decode_envelope(sh, encrypted ? kit->second : no_key,
                                         shard_envelope_aad(sh.shard_version, sh.key_id),
                                         decoded, plain)) continue;
            if (reuse) {
                PrevShardReuseKey rkey{};
                rkey.path_hash      = sh.path_hash;
                rkey.plain_hash     = blake3_hash(plain.data(), plain.size());
                rkey.plain_size     = plain.size();
                rkey.plan_meta_hash = compute_plan_meta_hash(sh.download_plan);
                prev_shard_cache[sh.key_id].emplace(rkey, &sh);
            }
            if (carry) {
                std::vector<FileEntry> entries;
                if (!detail::expand_file_entries(decoded, plain.size(), entries)) continue;
                for (auto& fe : entries) {
                    if (!sh.stores_paths()) {
                        if (fe.file_id < sh.first_file_id || fe.file_id - sh.first_file_id >= sh.file_count) {
                            out_error = "Invalid FileId in previous shard";
                            return false;
                        }
                        fe.virtual_path = previous_names[fe.file_id];
                    }
                    const std::string path = fe.virtual_path;
                    prev_files.emplace(path, PrevFile{sh.key_id, std::move(fe)});
                }
            }
        }
    }

    detail::InputSet input{};
    if (!detail::collect_inputs(opts, input, out_error)) return false;
    out_report.overridden_files = input.overridden_files;
    const std::vector<detail::InputFile>& files = input.files;
    const uint64_t bytes_total = input.total_bytes;

    uint64_t files_done = 0;
    uint64_t bytes_done = 0;
    auto publish_progress = [&](const std::string& current) {
        if (!opts.on_progress) return;
        IngestProgress p{};
        p.files_done   = files_done;
        p.files_total  = files.size();
        p.bytes_done   = bytes_done;
        p.bytes_total  = bytes_total;
        p.current_file = current;
        opts.on_progress(p);
    };
    publish_progress(std::string());

    // The manifest that names this release; kept staged until every pack volume is published.
    StagedArtifact entry_artifact{};
    StagedArtifact index_artifact{};
    binio::BinWriter index_body;
    const bool exporting = !opts.export_file_index.empty();

    FastCdcChunker chunker(opts.cdc_config);
    Manifest manifest{};
    manifest.version = opts.version;
    manifest.salt_id = opts.salt_id;

    // Group FileEntries by envelope key_id (ordered map for deterministic key_id ordering).
    std::map<uint32_t, std::vector<FileEntry>> env_groups;
    // Complete set of live chunks referenced by this release (carried-over + scanned + locked carry-over).
    std::unordered_set<Hash32, Hash32Hash> live_chunks;

    // Stage 1 temporary staging stream for brand-new chunks not present in known_chunks.
    struct StagedNewChunk {
        Hash32   chunk_id{};
        uint64_t tmp_offset = 0;
        uint32_t comp_len   = 0;
    };
    StagedArtifact new_chunks_stage{};
    std::vector<StagedNewChunk> new_chunks;
    std::unordered_set<Hash32, Hash32Hash> staged_new_ids;
    uint64_t new_chunks_offset = 0;

    std::vector<PendingFile> pending_files;

    size_t reader_count = std::max(4u, std::min(6u, std::thread::hardware_concurrency()));
    if (opts.read_threads != 0) {
        reader_count = std::max(1u, std::min(64u, opts.read_threads));
    }

    // Classify BEFORE the prefetcher starts.
    std::vector<detail::InputFile> reads;
    std::vector<std::vector<std::string>> read_tags;
    reads.reserve(files.size());
    read_tags.reserve(files.size());
    for (size_t fi = 0; fi < files.size(); ++fi) {
        std::vector<std::string> tags;
        if (opts.tag_resolver && !opts.tag_resolver(files[fi].vpath, tags)) {
            ++files_done;
            bytes_done += files[fi].bytes;
            publish_progress(files[fi].vpath);
            continue;
        }
        if (tags.empty()) tags.push_back(opts.default_tag);
        reads.push_back(files[fi]);
        read_tags.push_back(std::move(tags));
    }

    // Pack non-zero key_id files (e.g. locked event shards) BEFORE key_id=0 so they seal
    // into frozen volumes first rather than sharing the mutable unsealed tail with frequent
    // key_id=0 hotfixes. Within each key_id, virtual_path order stays strictly ascending.
    if (!opts.rules.empty() && reads.size() > 1) {
        std::vector<size_t> order(reads.size());
        std::vector<uint32_t> kids(reads.size(), 0u);
        for (size_t i = 0; i < reads.size(); ++i) {
            order[i] = i;
            const EnvelopeRule* r = match_rule(reads[i].vpath, opts.rules);
            kids[i] = r ? r->key_id : 0u;
        }
        std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            const bool a_pub = (kids[a] == 0u);
            const bool b_pub = (kids[b] == 0u);
            if (a_pub != b_pub) return !a_pub; // non-zero key_id first, key_id=0 last
            if (kids[a] != kids[b]) return kids[a] < kids[b];
            return reads[a].vpath < reads[b].vpath;
        });
        std::vector<detail::InputFile> sorted_reads;
        std::vector<std::vector<std::string>> sorted_tags;
        sorted_reads.reserve(reads.size());
        sorted_tags.reserve(read_tags.size());
        for (size_t idx : order) {
            sorted_reads.push_back(std::move(reads[idx]));
            sorted_tags.push_back(std::move(read_tags[idx]));
        }
        reads     = std::move(sorted_reads);
        read_tags = std::move(sorted_tags);
    }

    // Carry-over pass, before any read starts: unchanged files with matching digest are copied
    // straight from the newest previous manifest without opening the source file.
    if (!prev_files.empty()) {
        std::vector<detail::InputFile> remaining;
        std::vector<std::vector<std::string>> remaining_tags;
        remaining.reserve(reads.size());
        remaining_tags.reserve(reads.size());
        for (size_t i = 0; i < reads.size(); ++i) {
            const std::string& vpath = reads[i].vpath;
            const auto want = opts.expected_md5.find(vpath);
            const auto was  = opts.previous_md5.find(vpath);
            const auto have = prev_files.find(vpath);
            const bool enrich = want != opts.expected_md5.end();

            const EnvelopeRule* carried_rule = match_rule(vpath, opts.rules);
            const uint32_t carried_key_id = carried_rule ? carried_rule->key_id : default_key_id;

            const bool same_digest = enrich && was != opts.previous_md5.end() &&
                                     !want->second.empty() && want->second == was->second;
            const bool reusable = same_digest && have != prev_files.end() &&
                                  have->second.key_id == carried_key_id;
            if (!reusable) {
                remaining.push_back(std::move(reads[i]));
                remaining_tags.push_back(std::move(read_tags[i]));
                continue;
            }
            FileEntry carried = have->second.entry;
            carried.tags      = std::move(read_tags[i]);
            if (!normalize_tags(carried.tags, vpath, out_error)) return false;
            const uint64_t bytes = carried.raw_size;

            bool plan_ok = true;
            for (const auto& c : carried.chunks) {
                if (known_chunks.find(c.chunk_id) == known_chunks.end()) {
                    plan_ok = false;
                    break;
                }
            }
            if (!plan_ok) {
                remaining.push_back(std::move(reads[i]));
                remaining_tags.push_back(std::move(read_tags[i]));
                continue;
            }

            publish_md5[vpath] = want->second;
            for (const auto& c : carried.chunks) {
                live_chunks.insert(c.chunk_id);
            }
            out_report.files_skipped++;
            out_report.bytes_skipped += bytes;
            out_report.total_files++;
            files_done++;
            bytes_done += reads[i].bytes;
            publish_progress(vpath);
            pending_files.push_back(PendingFile{carried_key_id, std::move(carried)});
        }
        reads     = std::move(remaining);
        read_tags = std::move(remaining_tags);
    }

    // ---------------------------------------------------------------------------------------
    // Stage 1: Scan, chunk, collect live set, and stage brand-new chunks to a temporary file.
    // ---------------------------------------------------------------------------------------
    {
        std::ofstream new_chunks_ofs;
        FilePrefetcher prefetcher(reads, reader_count, &opts.content_transform);

        for (size_t fi = 0; fi < reads.size(); ++fi) {
            const std::string& vpath = reads[fi].vpath;
            const fs::path& full_path = reads[fi].path;
            std::vector<std::string> tags = std::move(read_tags[fi]);
            if (!normalize_tags(tags, vpath, out_error)) return false;

            const EnvelopeRule* rule = match_rule(vpath, opts.rules);
            const uint32_t key_id = rule ? rule->key_id : default_key_id;
            const Key32& chunk_salt = (rule && rule->use_domain_salt) ? rule->domain_salt : opts.global_salt;

            if (opts.enable_encryption && opts.envelope_keys.find(key_id) == opts.envelope_keys.end()) {
                out_error = "Missing envelope key for key_id=" + std::to_string(key_id);
                return false;
            }
            const Key32 content_key = opts.enable_encryption
                ? derive_content_key(opts.envelope_keys.at(key_id)) : no_key;

            FileEntry fe{};
            fe.virtual_path = vpath;
            fe.tags = std::move(tags);

            std::string write_err;
            auto emit_chunk = [&](uint64_t raw_off, const uint8_t* data, size_t len) -> bool {
                fe.raw_size += len;
                out_report.total_raw_bytes += len;
                out_report.total_chunks++;

                CompressResult cr{};
                if (opts.enable_compression) {
                    cr = smart_compress(data, len, opts.compression_level);
                    data = cr.payload.data();
                    if (!(cr.flags & kChunkFlagCompressed)) ++out_report.raw_fallback_chunks;
                }
                // Raw, public input goes straight from the chunker to the staging file.
                size_t stored_len = opts.enable_compression ? cr.payload.size() : len;
                MleEncryptedChunk encrypted{};
                Hash32 id{};
                if (opts.enable_encryption) {
                    encrypted = mle_encrypt_chunk(content_key, chunk_salt, data, stored_len);
                    data = encrypted.ciphertext.data();
                    stored_len = encrypted.ciphertext.size();
                    id = encrypted.chunk_id;
                } else {
                    id = blake3_hash(data, stored_len);
                }
                const auto comp_len = static_cast<uint32_t>(stored_len);

                ChunkRef cref{};
                cref.chunk_id   = id;
                cref.raw_offset = raw_off;
                cref.raw_len    = static_cast<uint32_t>(len);
                cref.comp_len   = comp_len;
                cref.flags      = cr.flags;
                fe.chunks.push_back(cref);

                live_chunks.insert(id);

                if (known_chunks.find(id) != known_chunks.end() ||
                    staged_new_ids.find(id) != staged_new_ids.end()) {
                    out_report.reused_chunks++;
                    return true;
                }
                if (shared_pool_chunks.find(id) != shared_pool_chunks.end()) {
                    out_report.reused_chunks++;
                    out_report.shared_pool_reused_chunks++;
                    return true;
                }

                // Brand-new chunk: append stored bytes to Stage 1 staging file.
                if (!new_chunks_ofs.is_open()) {
                    new_chunks_stage.stage_path =
                        VolumeStore::staging_path_for(join_layout_path(opts.output_dir, "new_chunks.stage"));
                    new_chunks_ofs.open(fsutf8::path_from_utf8(new_chunks_stage.stage_path),
                                        std::ios::binary | std::ios::trunc);
                    if (!new_chunks_ofs) {
                        write_err = "Failed to open new-chunks staging file: " + new_chunks_stage.stage_path;
                        return false;
                    }
                }
                if (comp_len > 0) {
                    new_chunks_ofs.write(reinterpret_cast<const char*>(data),
                                         static_cast<std::streamsize>(comp_len));
                    if (!new_chunks_ofs) {
                        write_err = "Failed to write new-chunks staging file: " + new_chunks_stage.stage_path;
                        return false;
                    }
                }
                new_chunks.push_back(StagedNewChunk{id, new_chunks_offset, comp_len});
                new_chunks_offset += comp_len;
                staged_new_ids.insert(id);
                out_report.new_unique_chunks++;
                out_report.new_pack_bytes += comp_len;
                return true;
            };

            std::vector<uint8_t> content;
            std::string read_error;
            if (!prefetcher.take(fi, content, read_error)) {
                std::error_code stat_ec;
                if (!fs::exists(fsutf8::path_from_utf8(full_path), stat_ec)) {
                    out_error = "Whitelisted file does not exist: " + vpath;
                } else {
                    out_error = "Failed to read " + vpath + ": " + read_error;
                }
                return false;
            }

            bool chunk_ok = true;
            for (const auto& span : chunker.chunk_buffer(content.data(), content.size())) {
                const size_t offset = static_cast<size_t>(span.offset);
                if (!emit_chunk(span.offset, content.data() + offset, span.length)) {
                    chunk_ok = false;
                    break;
                }
            }
            if (!chunk_ok) {
                out_error = write_err.empty()
                                ? ("Failed to chunk file: " + fsutf8::utf8_from_path(full_path))
                                : write_err;
                return false;
            }
            {
                const auto declared = opts.expected_md5.find(vpath);
                if (declared != opts.expected_md5.end() && !declared->second.empty()) {
                    publish_md5[vpath] = declared->second;
                }
            }
            pending_files.push_back(PendingFile{key_id, std::move(fe)});
            out_report.total_files++;
            ++files_done;
            bytes_done += reads[fi].bytes;
            publish_progress(vpath);
        }

        if (new_chunks_ofs.is_open()) {
            new_chunks_ofs.flush();
            if (!new_chunks_ofs) {
                out_error = "Failed to flush new-chunks staging file: " + new_chunks_stage.stage_path;
                return false;
            }
            new_chunks_ofs.close();
        }
    }

    // Group Stage 1 files by key_id, and detect any locked historical key_id (present in
    // newest_prev but absent from opts.envelope_keys and having no matched input files) so its
    // shards are carried over verbatim and its chunks stay live through Stage 2 pack rewriting.
    for (auto& pf : pending_files) {
        env_groups[pf.key_id].push_back(std::move(pf.entry));
    }
    pending_files.clear();

    std::map<uint32_t, std::vector<const EnvelopeShard*>> carried_locked_shards;
    if (newest_prev != nullptr) {
        for (const auto& sh : newest_prev->shards) {
            // A change of encryption mode replaces the previous file namespace.
            if (!opts.enable_encryption || sh.key_id == kPlainKeyId) continue;
            if (opts.envelope_keys.find(sh.key_id) != opts.envelope_keys.end()) continue;
            if (env_groups.find(sh.key_id) != env_groups.end()) continue;
            if (sh.stores_paths() != opts.store_paths) {
                out_error = "Changing path storage requires the keys of all carried shards";
                return false;
            }
            if (exporting && previous_names.empty()) {
                out_error = "Exporting locked shards requires --prev-file-index";
                return false;
            }
            carried_locked_shards[sh.key_id].push_back(&sh);
            for (const auto& dp : sh.download_plan) {
                live_chunks.insert(dp.chunk_id);
            }
        }
    }

    // The mapping digest covers each shard separately. A rerouted input can still
    // duplicate a path in an opaque shard, making the exported index unusable.
    if (!previous_names.empty() && !carried_locked_shards.empty()) {
        std::unordered_set<std::string_view> names;
        for (const auto& group : env_groups)
            for (const auto& entry : group.second) names.insert(entry.virtual_path);
        for (const auto& group : carried_locked_shards) {
            for (const auto* sh : group.second) {
                for (uint32_t i = 0; i < sh->file_count; ++i) {
                    const auto& path = previous_names[sh->first_file_id + i];
                    if (!names.insert(path).second) {
                        out_error = "Duplicate path in carried key " + std::to_string(group.first) + ": " + path;
                        return false;
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Stage 2: Identify rewrite volumes (unsealed tails + dead sealed volumes), copy live
    // ciphertext sequentially, append staged new chunks, and seal with streaming BLAKE3.
    // ---------------------------------------------------------------------------------------
    const std::string prev_pack_dir =
        opts.prev_pack_dir.empty() ? opts.output_dir : opts.prev_pack_dir;

    std::vector<PackVolumeEntry> rewrite_vols;
    std::unordered_set<PackHash16, PackHash16Hash> rewrite_set;

    if (newest_prev != nullptr) {
        // Deduplicated set of all PackVolumeEntrys referenced by newest_prev.
        std::map<PackHash16, PackVolumeEntry> newest_prev_packs;
        for (const auto& pv : newest_prev->pack_table) {
            newest_prev_packs[pv.pack_hash] = pv;
        }

        // 1. Unsealed tail volumes from newest previous manifest.
        for (const auto& kv : newest_prev_packs) {
            const auto& pv = kv.second;
            if ((pv.flags & kPackFlagSealed) == 0) {
                if (rewrite_set.insert(pv.pack_hash).second) {
                    rewrite_vols.push_back(pv);
                }
            }
        }

        // Live bytes per pack, over the live set gathered in stage 1.
        std::unordered_map<PackHash16, uint64_t, PackHash16Hash> live_bytes_by_pack;
        for (const Hash32& cid : live_chunks) {
            const auto kit = known_chunks.find(cid);
            if (kit == known_chunks.end()) continue;
            live_bytes_by_pack[kit->second.pack_hash] += kit->second.comp_len;
        }

        // 2. Old sealed volumes eligible for local compact.
        if (opts.compact_dead_ratio > 0.0 || opts.force_compact_all) {
            struct CompactCandidate {
                PackVolumeEntry pv;
                double          dead_ratio = 0.0;
            };
            std::vector<CompactCandidate> candidates;
            for (const auto& kv : newest_prev_packs) {
                const auto& pv = kv.second;
                if ((pv.flags & kPackFlagSealed) == 0) continue;
                const auto lit = live_bytes_by_pack.find(pv.pack_hash);
                const uint64_t live_b = (lit == live_bytes_by_pack.end())
                                            ? 0ull
                                            : std::min(lit->second, pv.byte_size);
                if (live_b == 0) continue;
                const double dead_ratio =
                    (pv.byte_size == 0)
                        ? 1.0
                        : (1.0 - static_cast<double>(live_b) / static_cast<double>(pv.byte_size));
                if (opts.force_compact_all || dead_ratio >= opts.compact_dead_ratio) {
                    candidates.push_back(CompactCandidate{pv, dead_ratio});
                }
            }

            std::sort(candidates.begin(), candidates.end(),
                      [](const CompactCandidate& a, const CompactCandidate& b) {
                          if (a.dead_ratio != b.dead_ratio) return a.dead_ratio > b.dead_ratio;
                          return a.pv.pack_hash < b.pv.pack_hash;
                      });

            const size_t limit =
                (opts.force_compact_all || opts.max_compact_volumes == 0)
                    ? candidates.size()
                    : std::min<size_t>(candidates.size(), opts.max_compact_volumes);
            for (size_t i = 0; i < limit; ++i) {
                if (rewrite_set.insert(candidates[i].pv.pack_hash).second) {
                    rewrite_vols.push_back(candidates[i].pv);
                }
            }
        }

        // A release that changes nothing must not rewrite its tail. The tail is re-emitted so its
        // bytes can shrink when chunks die and grow when new ones appear; when neither happened
        // and it is still under the threshold, the existing volume is exactly what the new
        // manifest needs - same hash, same name, byte-identical. Re-emitting it would read and
        // write the whole pack to arrive back at the same file, and would report it in pack_paths
        // as if this run had produced it, which is how a CI upload step ends up re-uploading a
        // release nobody changed.
        if (new_chunks.empty() && rewrite_vols.size() == 1 &&
            (rewrite_vols[0].flags & kPackFlagSealed) == 0 &&
            (opts.max_pack_size == 0 || rewrite_vols[0].byte_size < opts.max_pack_size)) {
            const auto lit = live_bytes_by_pack.find(rewrite_vols[0].pack_hash);
            const uint64_t live_b = (lit == live_bytes_by_pack.end()) ? 0ull : lit->second;
            if (live_b == rewrite_vols[0].byte_size) {
                rewrite_set.erase(rewrite_vols[0].pack_hash);
                rewrite_vols.clear();
            }
        }
    }

    // Group live chunks belonging to rewrite_vols by pack_hash so each old volume is read once
    // sequentially.
    struct RewriteChunkItem {
        Hash32   chunk_id{};
        uint64_t remote_offset = 0;
        uint32_t comp_len      = 0;
    };
    std::unordered_map<PackHash16, std::vector<RewriteChunkItem>, PackHash16Hash> rewrite_items;
    std::unordered_map<Hash32, KnownChunkLoc, Hash32Hash> final_chunk_loc;
    final_chunk_loc.reserve(live_chunks.size());

    for (const Hash32& cid : live_chunks) {
        const auto kit = known_chunks.find(cid);
        if (kit != known_chunks.end()) {
            if (rewrite_set.find(kit->second.pack_hash) != rewrite_set.end()) {
                rewrite_items[kit->second.pack_hash].push_back(
                    RewriteChunkItem{cid, kit->second.remote_offset, kit->second.comp_len});
            } else {
                final_chunk_loc[cid] = kit->second;
            }
            continue;
        }
        const auto sit = shared_pool_chunks.find(cid);
        if (sit != shared_pool_chunks.end()) {
            final_chunk_loc[cid] = sit->second;
        }
    }

    ContentPackWriter pack_writer(opts.output_dir, opts.path_layout, opts.max_pack_size);
    struct EmittedChunkRef {
        Hash32   chunk_id{};
        size_t   vol_idx    = 0;
        uint64_t new_offset = 0;
        uint32_t comp_len   = 0;
    };
    std::vector<EmittedChunkRef> emitted_refs;
    uint64_t total_written_bytes = 0;
    std::vector<uint8_t> copy_buf;

    // 2a. Sequentially copy live ciphertext chunks from each rewrite volume (no decompress/decrypt).
    for (const auto& pv : rewrite_vols) {
        auto it = rewrite_items.find(pv.pack_hash);
        if (it == rewrite_items.end() || it->second.empty()) continue;
        auto& items = it->second;
        std::sort(items.begin(), items.end(),
                  [](const RewriteChunkItem& a, const RewriteChunkItem& b) {
                      if (a.remote_offset != b.remote_offset) return a.remote_offset < b.remote_offset;
                      return a.chunk_id < b.chunk_id;
                  });

        const std::string src_path =
            join_layout_path(prev_pack_dir, pack_rel_path(opts.path_layout, pv.pack_hash));
        std::error_code stat_ec;
        if (!fs::exists(fsutf8::path_from_utf8(src_path), stat_ec) || stat_ec) {
            out_error = "Missing previous CDN pack volume required for carry-over/compact: " + src_path;
            return false;
        }
        const uint64_t file_size =
            static_cast<uint64_t>(fs::file_size(fsutf8::path_from_utf8(src_path), stat_ec));
        if (stat_ec) {
            out_error = "Cannot stat previous CDN pack volume: " + src_path;
            return false;
        }
        if (file_size < pv.byte_size) {
            out_error = "Truncated previous CDN pack volume " + src_path + ": expected at least " +
                        std::to_string(pv.byte_size) + " bytes, found " + std::to_string(file_size);
            return false;
        }
        for (const auto& item : items) {
            if (item.comp_len > file_size || item.remote_offset > file_size - item.comp_len) {
                out_error = "Previous CDN pack volume " + src_path +
                            " is truncated: chunk at " + std::to_string(item.remote_offset) + "+" +
                            std::to_string(item.comp_len) + " exceeds file size " +
                            std::to_string(file_size);
                return false;
            }
        }

        std::ifstream in(fsutf8::path_from_utf8(src_path), std::ios::binary);
        if (!in) {
            out_error = "Failed to open previous CDN pack volume: " + src_path;
            return false;
        }

        uint64_t cur_pos = 0;
        uint64_t copied_vol_bytes = 0;
        for (const auto& item : items) {
            if (item.remote_offset != cur_pos) {
                in.seekg(static_cast<std::streamoff>(item.remote_offset), std::ios::beg);
                if (!in) {
                    out_error = "Failed to seek in previous CDN pack volume: " + src_path;
                    return false;
                }
                cur_pos = item.remote_offset;
            }
            copy_buf.resize(item.comp_len);
            if (item.comp_len > 0) {
                in.read(reinterpret_cast<char*>(copy_buf.data()),
                        static_cast<std::streamsize>(item.comp_len));
                if (in.gcount() != static_cast<std::streamsize>(item.comp_len)) {
                    out_error = "Short read from previous CDN pack volume: " + src_path;
                    return false;
                }
                cur_pos += item.comp_len;
            }
            // The chunk id is BLAKE3 of the ciphertext, so it is also the integrity check on the
            // bytes just read. Without it a flipped bit in an old pack volume is copied forward
            // verbatim into a brand-new release, and every client that downloads it fails the
            // AEAD check on a shard that the packer itself just blessed.
            if (blake3_hash(copy_buf.data(), item.comp_len) != item.chunk_id) {
                out_error = "Chunk " + chunk_hex(item.chunk_id) + " at offset " +
                            std::to_string(item.remote_offset) + " of " + src_path +
                            " does not match its BLAKE3: the previous pack volume is corrupt";
                return false;
            }
            size_t vol_idx = 0;
            uint64_t new_off = 0;
            if (!pack_writer.write_chunk(copy_buf.data(), item.comp_len, vol_idx, new_off, out_error)) {
                return false;
            }
            emitted_refs.push_back(EmittedChunkRef{item.chunk_id, vol_idx, new_off, item.comp_len});
            copied_vol_bytes += item.comp_len;
            total_written_bytes += item.comp_len;
        }

        if ((pv.flags & kPackFlagSealed) == 0) {
            out_report.tail_carried_chunks += items.size();
            out_report.tail_carried_bytes  += copied_vol_bytes;
        } else {
            out_report.compacted_volumes += 1;
            out_report.compacted_chunks  += items.size();
            out_report.compacted_bytes   += copied_vol_bytes;
        }
    }

    // 2b. Append brand-new chunks staged in Stage 1, then remove the staging file.
    if (!new_chunks.empty()) {
        {
            std::ifstream in(fsutf8::path_from_utf8(new_chunks_stage.stage_path), std::ios::binary);
            if (!in) {
                out_error = "Failed to reopen new-chunks staging file: " + new_chunks_stage.stage_path;
                return false;
            }
            for (const auto& sc : new_chunks) {
                copy_buf.resize(sc.comp_len);
                if (sc.comp_len > 0) {
                    in.read(reinterpret_cast<char*>(copy_buf.data()),
                            static_cast<std::streamsize>(sc.comp_len));
                    if (in.gcount() != static_cast<std::streamsize>(sc.comp_len)) {
                        out_error = "Short read from new-chunks staging file: " +
                                    new_chunks_stage.stage_path;
                        return false;
                    }
                }
                // Same check on the staging round-trip: these bytes went through a temporary
                // file, and a short write or a torn flush would otherwise enter the pack with an
                // id that no longer describes them.
                if (blake3_hash(copy_buf.data(), sc.comp_len) != sc.chunk_id) {
                    out_error = "Staged chunk " + chunk_hex(sc.chunk_id) +
                                " does not match its BLAKE3 after being read back from " +
                                new_chunks_stage.stage_path;
                    return false;
                }
                size_t vol_idx = 0;
                uint64_t new_off = 0;
                if (!pack_writer.write_chunk(copy_buf.data(), sc.comp_len, vol_idx, new_off,
                                             out_error)) {
                    return false;
                }
                emitted_refs.push_back(EmittedChunkRef{sc.chunk_id, vol_idx, new_off, sc.comp_len});
                total_written_bytes += sc.comp_len;
            }
        }
        std::error_code rm_ec;
        fs::remove(fsutf8::path_from_utf8(new_chunks_stage.stage_path), rm_ec);
        new_chunks_stage.stage_path.clear();
    }

    if (!pack_writer.finish(out_error)) return false;
    if (!pack_writer.verify_volumes(total_written_bytes, out_error)) return false;

    // Resolve finalized pack_hash for every emitted chunk and register emitted volumes.
    std::unordered_map<PackHash16, PackVolumeEntry, PackHash16Hash> emitted_pack_info;
    for (const auto& v : pack_writer.volumes()) {
        emitted_pack_info[v.pack_hash] = PackVolumeEntry{v.pack_hash, v.byte_size, v.flags};
    }
    for (const auto& er : emitted_refs) {
        const auto& v = pack_writer.volumes()[er.vol_idx];
        final_chunk_loc[er.chunk_id] = KnownChunkLoc{v.pack_hash, er.new_offset, er.comp_len};
    }

    // Build unified canonical Manifest::pack_table (strictly ascending by pack_hash) over all
    // live chunks referenced by this release (including any carried-over locked shards).
    std::map<PackHash16, PackVolumeEntry> live_pack_map;
    for (const Hash32& cid : live_chunks) {
        const auto fit = final_chunk_loc.find(cid);
        if (fit == final_chunk_loc.end()) {
            out_error = "Internal error: live chunk missing final pack location";
            return false;
        }
        const PackHash16& ph = fit->second.pack_hash;
        if (live_pack_map.find(ph) == live_pack_map.end()) {
            auto eit = emitted_pack_info.find(ph);
            if (eit != emitted_pack_info.end()) {
                live_pack_map[ph] = eit->second;
            } else if (auto hit = hist_pack_info.find(ph); hit != hist_pack_info.end()) {
                live_pack_map[ph] = hit->second;
            } else if (auto sit = shared_pack_info.find(ph); sit != shared_pack_info.end()) {
                live_pack_map[ph] = sit->second;
            } else {
                out_error = "Internal error: referenced historical pack missing metadata";
                return false;
            }
        }
    }
    manifest.pack_table.reserve(live_pack_map.size());
    std::unordered_map<PackHash16, uint32_t, PackHash16Hash> pack_idx_by_hash;
    pack_idx_by_hash.reserve(live_pack_map.size());
    for (const auto& kv : live_pack_map) {
        pack_idx_by_hash[kv.first] = static_cast<uint32_t>(manifest.pack_table.size());
        manifest.pack_table.push_back(kv.second);
        if ((kv.second.flags & kPackFlagSealed) != 0) {
            out_report.sealed_pack_count++;
        } else {
            out_report.has_unsealed_tail = true;
        }
    }

    // Seal Sorted-CDC shards (CMNF fmt 13), reusing unchanged shards' cipher_blob & shard_version
    // verbatim from newest_prev so keyless CPAT fmt 4 patches stay minimal.
    {
        if (opts.on_progress) {
            files_done  = files.size();
            bytes_done  = bytes_total;
            IngestProgress sealing{};
            sealing.files_done  = files_done;
            sealing.files_total = files.size();
            sealing.bytes_done  = bytes_done;
            sealing.bytes_total = bytes_total;
            sealing.sealing     = true;
            opts.on_progress(sealing);
        }

        for (const auto& kv : env_groups) {
            if (kv.second.empty()) continue;
            std::vector<const casvfs::FileEntry*> ptrs;
            ptrs.reserve(kv.second.size());
            for (const auto& fe : kv.second) ptrs.push_back(&fe);
            out_report.envelope_content_hashes[kv.first] = compute_envelope_content_hash(kv.first, ptrs);
        }
        out_report.content_hash = compute_view_content_hash(out_report.envelope_content_hashes);

        // Emit shards in strictly non-decreasing key_id order across unlocked & carried-locked keys.
        std::set<uint32_t> all_key_ids;
        for (const auto& kv : env_groups) all_key_ids.insert(kv.first);
        for (const auto& kv : carried_locked_shards) all_key_ids.insert(kv.first);

        for (uint32_t kid : all_key_ids) {
            auto lit = carried_locked_shards.find(kid);
            if (lit != carried_locked_shards.end()) {
                for (const EnvelopeShard* prev_sh : lit->second) {
                    EnvelopeShard sh = *prev_sh;
                    if (exporting) {
                        index_body.write_u32(kid);
                        index_body.write_u32(sh.file_count);
                        for (uint32_t i = 0; i < sh.file_count; ++i)
                            index_body.write_string(previous_names.at(sh.first_file_id + i));
                    }
                    for (auto& dp : sh.download_plan) {
                        const auto fit = final_chunk_loc.find(dp.chunk_id);
                        if (fit == final_chunk_loc.end()) {
                            out_error = "Internal error: carried locked shard chunk missing location";
                            return false;
                        }
                        dp.remote_pack_idx = pack_idx_by_hash.at(fit->second.pack_hash);
                        dp.remote_offset   = fit->second.remote_offset;
                    }
                    manifest.shards.push_back(std::move(sh));
                }
                continue;
            }

            auto git = env_groups.find(kid);
            if (git == env_groups.end() || git->second.empty()) continue;

            const auto prev_cache_it = prev_shard_cache.find(kid);
            const Key32& env_key = opts.enable_encryption ? opts.envelope_keys.at(kid) : no_key;

            std::vector<std::vector<FileEntry>> shard_groups =
                split_entries_sorted_cdc(std::move(git->second));
            for (const auto& shard_entries : shard_groups) {
                if (exporting) {
                    index_body.write_u32(kid);
                    index_body.write_u32(static_cast<uint32_t>(shard_entries.size()));
                    for (const auto& e : shard_entries) index_body.write_string(e.virtual_path);
                }
                std::vector<DownloadPlanEntry> shard_plan;
                std::unordered_set<Hash32, Hash32Hash> shard_chunk_seen;
                for (const auto& fe : shard_entries) {
                    for (const auto& c : fe.chunks) {
                        if (!shard_chunk_seen.insert(c.chunk_id).second) continue;
                        const auto& loc = final_chunk_loc.at(c.chunk_id);
                        DownloadPlanEntry dp{};
                        dp.chunk_id        = c.chunk_id;
                        dp.remote_pack_idx = pack_idx_by_hash.at(loc.pack_hash);
                        dp.remote_offset   = loc.remote_offset;
                        dp.comp_len        = loc.comp_len;
                        shard_plan.push_back(dp);
                    }
                }

                // Compare (plaintext_bytes, plan_meta_hash) against newest_prev's shards of the
                // same key_id. When identical, keep shard_version + cipher_blob verbatim (same
                // nonce & ciphertext) and attach the new download_plan coordinates.
                bool reused = false;
                EnvelopeShard sh{};
                if (prev_cache_it != prev_shard_cache.end() && !prev_cache_it->second.empty()) {
                    std::vector<uint8_t> plain_bytes;
                    if (serialize_file_entries(shard_entries, shard_plan, plain_bytes, opts.store_paths)) {
                        PrevShardReuseKey rkey{};
                        rkey.path_hash = shard_path_hash(shard_entries);
                        rkey.plain_hash     = blake3_hash(plain_bytes.data(), plain_bytes.size());
                        rkey.plain_size     = plain_bytes.size();
                        rkey.plan_meta_hash = compute_plan_meta_hash(shard_plan);
                        const auto hit = prev_cache_it->second.find(rkey);
                        if (hit != prev_cache_it->second.end()) {
                            const EnvelopeShard* prev_sh = hit->second;
                            sh.key_id        = prev_sh->key_id;
                            sh.shard_version = prev_sh->shard_version;
                            sh.aad           = shard_envelope_aad(sh.shard_version, sh.key_id);
                            sh.file_count    = prev_sh->file_count;
                            sh.path_hash     = prev_sh->path_hash;
                            sh.plain_flags   = prev_sh->plain_flags;
                            sh.plain_raw_len = prev_sh->plain_raw_len;
                            sh.download_plan = std::move(shard_plan);
                            sh.cipher_blob   = prev_sh->cipher_blob;
                            reused           = true;
                        }
                    }
                }

                if (!reused) {
                    sh = seal_shard(kid, opts.version, env_key, shard_entries, shard_plan,
                                    opts.compression_level, opts.enable_compression, opts.store_paths);
                    if (sh.cipher_blob.empty()) {
                        out_error = "EnvelopeShard cannot describe files of key_id=" +
                                    std::to_string(kid) +
                                    " (chunk missing from shard plan or payload too large)";
                        return false;
                    }
                }
                manifest.shards.push_back(std::move(sh));
            }
        }

        if (!assign_file_ids(manifest)) {
            out_error = "Inconsistent file ID layout";
            return false;
        }
        if (!opts.store_paths) {
            // The public content hash must be reproducible without the private path index.
            std::map<uint32_t, std::vector<CompactEnvelopeData>> groups;
            for (const auto& sh : manifest.shards) {
                if (carried_locked_shards.count(sh.key_id)) continue;
                const Key32& k = opts.enable_encryption ? opts.envelope_keys.at(sh.key_id) : no_key;
                auto& data = groups[sh.key_id].emplace_back();
                if (!open_shard_compact(sh, manifest.pack_table, k, data)) {
                    out_error = "Cannot verify pathless shard";
                    return false;
                }
            }
            for (const auto& kv : groups) {
                std::vector<CompactFileRef> refs;
                for (const auto& env : kv.second)
                    for (uint32_t i = 0; i < env.files.size(); ++i) refs.push_back({&env, i});
                out_report.envelope_content_hashes[kv.first] = compute_compact_envelope_content_hash(kv.first, refs);
            }
            out_report.content_hash = compute_view_content_hash(out_report.envelope_content_hashes);
        }
        if (exporting) {
            binio::BinWriter index;
            index.write_u32(0x31494643u); // CFI1
            index.write_u32(manifest.version);
            index.write_u32(static_cast<uint32_t>(manifest.shards.size()));
            const auto body = index_body.take();
            if (!body.empty()) index.write_bytes(body.data(), body.size());
            const auto digest = file_mapping_hash(manifest);
            index.write_bytes(digest.data(), digest.size());
            auto bytes = index.take();
            index_artifact.final_path = opts.export_file_index;
            index_artifact.stage_path = VolumeStore::staging_path_for(opts.export_file_index);
            if (bytes.size() > kMaxManifestFileBytes || !ensure_parent_dir(opts.export_file_index, out_error) ||
                !VolumeStore::atomic_write_file(index_artifact.stage_path, bytes.data(), bytes.size())) {
                out_error = "Cannot stage file index: " + opts.export_file_index;
                return false;
            }
        }
        const std::vector<uint8_t> man_bytes = serialize_manifest(manifest);
        if (man_bytes.empty()) {
            out_error = "Failed to serialize Manifest (CMNF fmt 13) for v" +
                        std::to_string(opts.version);
            return false;
        }
        const Hash32 man_hash = blake3_hash(man_bytes.data(), man_bytes.size());
        const PackHash16 man_hash16 = hash32_to_pack_hash16(man_hash);
        const std::string man_rel = manifest_rel_path(opts.path_layout, man_hash16);
        const std::string man_path = join_layout_path(opts.output_dir, man_rel);
        if (!ensure_parent_dir(man_path, out_error)) return false;
        entry_artifact.final_path = man_path;
        entry_artifact.stage_path = casvfs::VolumeStore::staging_path_for(man_path);
        if (!VolumeStore::atomic_write_file(entry_artifact.stage_path, man_bytes.data(),
                                            man_bytes.size())) {
            out_error = "Failed to write Manifest: " + man_path;
            return false;
        }
        out_report.manifest_path  = man_path;
        out_report.manifest_bytes = man_bytes.size();
        out_report.manifest_hash  = man_hash;
        pack_writer.populate_report(out_report);
    }

    // Publish in dependency order: pack volumes first, then the manifest container that points
    // into them. Pure append-only: pack NEVER deletes any published object.
    if (!pack_writer.commit_all(out_error)) return false;
    if (!commit_artifact(entry_artifact, out_error)) return false;

    // Read-back verification of the manifest just published.
    {
        const std::vector<uint8_t> published = slurp(out_report.manifest_path);
        if (published.empty()) {
            out_error = "cannot read back the manifest just published: " + out_report.manifest_path;
            return false;
        }
        if (published.size() != out_report.manifest_bytes ||
            blake3_hash(published.data(), published.size()) != out_report.manifest_hash) {
            out_error = "read-back verification failed for published manifest: " +
                        out_report.manifest_path;
            return false;
        }
    }

    // Track relative paths (under output_dir) of every CDN object written by this run for
    // release_vNNNN.json `upload_files`.
    auto record_upload_file = [&](const std::string& rel) {
        if (rel.empty()) return;
        if (std::find(out_report.upload_files.begin(), out_report.upload_files.end(), rel) ==
            out_report.upload_files.end()) {
            out_report.upload_files.push_back(rel);
        }
    };
    for (const auto& v : pack_writer.volumes()) {
        record_upload_file(v.rel_path);
    }
    record_upload_file(
        manifest_rel_path(opts.path_layout, hash32_to_pack_hash16(out_report.manifest_hash)));

    // ---------------------------------------------------------------------------------------
    // Manifest patch from the newest previous release, then the chain the client will walk.
    // ---------------------------------------------------------------------------------------
    const Manifest* prev_tip = nullptr;
    for (const auto& pm : opts.previous_manifests) {
        if (pm.version >= opts.version) continue;
        if (prev_tip == nullptr || pm.version > prev_tip->version) prev_tip = &pm;
    }

    detail::ReleaseIndexData prev_tip_idx{};
    std::string prev_tip_manifest_path;
    bool have_prev_tip_release = false;
    if (prev_tip != nullptr) {
        std::string resolve_err;
        if (detail::resolve_manifest_path_for_version(opts.output_dir, meta_dir, opts.path_layout,
                                                      prev_tip->version, prev_tip_manifest_path,
                                                      resolve_err, &prev_tip_idx)) {
            have_prev_tip_release = true;
        }
    }

    // Reference size for epoch roll-up thresholds: full CMNF fmt 13 manifest bytes.
    const uint64_t rollup_ref_bytes = out_report.manifest_bytes;

    bool single_step_identical = false;
    bool has_single_step_patch = false;
    IngestReport::ReleasePatchEntry single_step_entry{};

    // Auto-patch & epoch roll-up cover ALL key_ids via keyless CPAT fmt 4 shard deltas.
    if (opts.auto_patch && prev_tip != nullptr) {
        if (!have_prev_tip_release) {
            std::fprintf(stderr,
                         "warning: no manifest patch produced (cannot resolve release index for v%u)\n",
                         prev_tip->version);
        } else {
            const uint32_t pid = (opts.patch_id != 0) ? opts.patch_id : 1u;

            PatchBuildOptions po{};
            po.from_manifest = prev_tip_manifest_path;
            po.to_manifest   = out_report.manifest_path;
            po.output_dir    = opts.output_dir;
            po.patch_id      = pid;
            po.path_layout   = opts.path_layout;
            PatchBuildReport prep{};
            std::string patch_err;
            const bool built = build_patch_between(po, prep, patch_err);
            if (built && !prep.patch_path.empty()) {
                out_report.patch_path  = prep.patch_path;
                out_report.patch_bytes = prep.patch_bytes;
                out_report.patch_hash  = prep.patch_hash;

                single_step_entry.from     = prep.base_version;
                single_step_entry.to       = prep.target_version;
                single_step_entry.patch_id = pid;
                single_step_entry.bytes    = prep.patch_bytes;
                single_step_entry.blake3   = prep.patch_hash;
                has_single_step_patch      = true;

                record_upload_file(
                    patch_rel_path(opts.path_layout, hash32_to_pack_hash16(prep.patch_hash)));
            } else if (built) {
                single_step_identical = prep.identical;
            } else {
                out_error.clear();
                std::fprintf(stderr, "warning: no manifest patch produced (%s)\n",
                             patch_err.c_str());
            }
        }
    }

    {
        uint32_t base_version = 0;
        for (const auto& pm : opts.previous_manifests) {
            if (pm.version == opts.version) continue;
            if (base_version == 0 || pm.version < base_version) base_version = pm.version;
        }
        if (base_version == 0) {
            base_version = opts.version;
        }
        if (base_version > opts.version) base_version = opts.version;
        out_report.base_version = base_version;

        if (prev_tip != nullptr && has_single_step_patch) {
            build_chain_from_release(opts.output_dir, opts.path_layout, single_step_entry.from,
                                     prev_tip_idx.patches, &single_step_entry,
                                     out_report.release_patches);
        }
    }

    // Epoch roll-up patch (dual-trigger anchor rolling: size ratio, step limit, or hard manifest
    // size cap). Strictly pure append-only and keyless.
    if (prev_tip == nullptr || !opts.auto_patch) {
        out_report.patch_anchor = opts.version;
    } else {
        // The anchor the next run continues from. It survives versions that emit no roll-up at all,
        // so it is not derivable from rollup_patches - see ReleaseIndexData.
        uint32_t anchor = have_prev_tip_release ? prev_tip_idx.patch_anchor : 0u;
        if (anchor == 0 || anchor > prev_tip->version) {
            anchor = prev_tip->version;
        }

        const std::vector<IngestReport::ReleasePatchEntry>& prev_rollups =
            prev_tip_idx.rollup_patches;

        bool has_new_rollup = false;
        IngestReport::ReleasePatchEntry new_rollup{};
        const uint32_t step_from =
            has_single_step_patch ? single_step_entry.from : prev_tip->version;

        if (single_step_identical) {
            out_report.patch_anchor = anchor;
        } else if (step_from == anchor) {
            // Step 1 away from anchor: the single-step patch IS anchor -> opts.version.
            if (!opts.patch_rollup || out_report.patch_path.empty()) {
                out_report.patch_anchor = opts.version;
            } else {
                const bool hit_hard = (out_report.patch_bytes >= rollup_ref_bytes);
                const bool hit_ratio =
                    (opts.patch_rollup_size_ratio > 0.0 &&
                     out_report.patch_bytes >=
                         static_cast<uint64_t>(static_cast<double>(rollup_ref_bytes) *
                                               opts.patch_rollup_size_ratio));
                const bool hit_steps = (opts.patch_rollup_max_steps == 1u);
                out_report.patch_anchor =
                    (hit_hard || hit_ratio || hit_steps) ? opts.version : anchor;
            }
        } else if (!opts.patch_rollup) {
            out_report.patch_anchor = opts.version;
        } else {
            // Spanning >= 2 versions from anchor: count steps along the verified single-step chain.
            uint32_t steps_since_anchor = 0;
            for (size_t i = 0; i < out_report.release_patches.size(); ++i) {
                if (out_report.release_patches[i].from == anchor) {
                    steps_since_anchor =
                        static_cast<uint32_t>(out_report.release_patches.size() - i);
                    break;
                }
            }

            std::string anchor_manifest;
            std::string anchor_err;
            std::error_code am_ec;
            const bool anchor_manifest_exists =
                detail::resolve_manifest_path_for_version(opts.output_dir, meta_dir,
                                                          opts.path_layout, anchor,
                                                          anchor_manifest, anchor_err) &&
                fs::is_regular_file(fsutf8::path_from_utf8(anchor_manifest), am_ec) && !am_ec;

            if (steps_since_anchor < 2 || !anchor_manifest_exists) {
                out_report.patch_anchor = step_from;
            } else {
                const uint32_t rollup_pid = 1u;

                PatchBuildOptions rpo{};
                rpo.from_manifest   = anchor_manifest;
                rpo.to_manifest     = out_report.manifest_path;
                rpo.output_dir      = opts.output_dir;
                rpo.patch_id        = rollup_pid;
                rpo.max_patch_bytes = rollup_ref_bytes;
                rpo.path_layout     = opts.path_layout;
                PatchBuildReport rprep{};
                std::string rerr;
                const bool built = build_patch_between(rpo, rprep, rerr);
                if (!built) {
                    std::fprintf(stderr, "warning: no roll-up patch produced (%s)\n", rerr.c_str());
                    out_report.patch_anchor = anchor;
                } else if (rprep.patch_path.empty()) {
                    if (rprep.exceeded_max_bytes || rprep.patch_bytes >= rollup_ref_bytes) {
                        out_report.patch_anchor = opts.version;
                    } else {
                        out_report.patch_anchor = anchor;
                    }
                } else {
                    const uint64_t rollup_bytes = rprep.patch_bytes;
                    const bool hit_ratio =
                        (opts.patch_rollup_size_ratio > 0.0 &&
                         rollup_bytes >= static_cast<uint64_t>(
                                             static_cast<double>(rollup_ref_bytes) *
                                             opts.patch_rollup_size_ratio));
                    const bool hit_steps =
                        (opts.patch_rollup_max_steps > 0 &&
                         steps_since_anchor >= opts.patch_rollup_max_steps);
                    const bool sealed = (hit_ratio || hit_steps);

                    out_report.rollup_patch_path  = rprep.patch_path;
                    out_report.rollup_patch_bytes = rollup_bytes;
                    out_report.rollup_patch_hash  = rprep.patch_hash;
                    new_rollup.from               = rprep.base_version;
                    new_rollup.to                 = rprep.target_version;
                    new_rollup.patch_id           = rollup_pid;
                    new_rollup.bytes              = rollup_bytes;
                    new_rollup.blake3             = rprep.patch_hash;
                    new_rollup.sealed             = sealed;
                    has_new_rollup                = true;
                    out_report.patch_anchor       = sealed ? opts.version : anchor;

                    record_upload_file(
                        patch_rel_path(opts.path_layout, hash32_to_pack_hash16(rprep.patch_hash)));
                }
            }
        }

        if (opts.patch_rollup) {
            std::map<uint32_t, uint64_t> cost_to_tip;
            cost_to_tip[opts.version] = 0;
            if (single_step_identical) {
                cost_to_tip[step_from] = 0;
            }
            auto relax_cost = [&](uint32_t ver, uint64_t cost) {
                auto it = cost_to_tip.find(ver);
                if (it == cost_to_tip.end() || cost < it->second) {
                    cost_to_tip[ver] = cost;
                }
            };
            if (has_new_rollup) {
                relax_cost(new_rollup.from, new_rollup.bytes);
            }
            {
                uint64_t suffix_bytes = 0;
                for (size_t i = out_report.release_patches.size(); i > 0; --i) {
                    const auto& step = out_report.release_patches[i - 1];
                    if (suffix_bytes > std::numeric_limits<uint64_t>::max() - step.bytes) {
                        suffix_bytes = std::numeric_limits<uint64_t>::max();
                    } else {
                        suffix_bytes += step.bytes;
                    }
                    relax_cost(step.from, suffix_bytes);
                }
            }

            std::map<std::pair<uint32_t, uint32_t>, IngestReport::ReleasePatchEntry> sealed_map;
            for (const auto& r : prev_rollups) {
                if (!r.sealed || r.from >= r.to || r.to > opts.version) continue;
                const std::string p = join_layout_path(
                    opts.output_dir,
                    patch_rel_path(opts.path_layout, hash32_to_pack_hash16(r.blake3)));
                std::error_code sz_ec;
                if (!fs::is_regular_file(fsutf8::path_from_utf8(p), sz_ec) || sz_ec) continue;
                const uint64_t disk_sz =
                    static_cast<uint64_t>(fs::file_size(fsutf8::path_from_utf8(p), sz_ec));
                if (sz_ec || disk_sz == 0 || disk_sz != r.bytes) continue;
                // The size agrees; the content still has to. A rollup patch is named by its
                // BLAKE3, and inheriting one that was replaced by different bytes of the same
                // length would publish a chain whose every digest points at file contents that no
                // longer exist.
                {
                    Hash32 on_disk{};
                    std::string hash_err;
                    if (!blake3_of_file(p, on_disk, hash_err)) continue;
                    if (on_disk != r.blake3) continue;
                }
                auto key = std::make_pair(r.from, r.to);
                auto existing = sealed_map.find(key);
                if (existing == sealed_map.end() || r.patch_id > existing->second.patch_id) {
                    sealed_map[key] = r;
                }
            }

            std::vector<IngestReport::ReleasePatchEntry> sealed_list;
            sealed_list.reserve(sealed_map.size());
            for (const auto& kv : sealed_map) sealed_list.push_back(kv.second);
            std::sort(sealed_list.begin(), sealed_list.end(),
                      [](const IngestReport::ReleasePatchEntry& a,
                         const IngestReport::ReleasePatchEntry& b) {
                          if (a.from != b.from) return a.from < b.from;
                          return a.to < b.to;
                      });

            std::vector<IngestReport::ReleasePatchEntry> kept_rollups;
            for (size_t i = sealed_list.size(); i > 0; --i) {
                const auto& seg = sealed_list[i - 1];
                const auto it = cost_to_tip.find(seg.to);
                if (it == cost_to_tip.end()) continue;
                if (seg.bytes >= rollup_ref_bytes) continue;
                if (it->second >= rollup_ref_bytes - seg.bytes) continue;
                const uint64_t total_cost = seg.bytes + it->second;
                kept_rollups.push_back(seg);
                relax_cost(seg.from, total_cost);
            }
            if (has_new_rollup) {
                kept_rollups.push_back(new_rollup);
            }
            std::sort(kept_rollups.begin(), kept_rollups.end(),
                      [](const IngestReport::ReleasePatchEntry& a,
                         const IngestReport::ReleasePatchEntry& b) {
                          if (a.from != b.from) return a.from < b.from;
                          return a.to < b.to;
                      });
            out_report.rollup_patches = std::move(kept_rollups);
        }
    }

    // Stage the version-scoped digest cache before changing the published release.
    StagedArtifact sidecar;
    sidecar.final_path = join_layout_path(meta_dir, md5_sidecar_rel_path(opts.path_layout, opts.version));
    if (!ensure_parent_dir(sidecar.final_path, out_error)) return false;
    {
        std::string body;
        body.reserve(publish_md5.size() * 72);
        for (const auto& kv : publish_md5) {
            body += kv.second;
            body += '\t';
            body += kv.first;
            body += '\n';
        }
        const size_t bound = ZSTD_compressBound(body.size());
        std::vector<uint8_t> comp(bound);
        const void* src_ptr = body.empty() ? static_cast<const void*>("") : body.data();
        const size_t csize =
            ZSTD_compress(comp.data(), comp.size(), src_ptr, body.size(), opts.compression_level);
        if (ZSTD_isError(csize)) {
            out_error = "Failed to compress digest sidecar: " + std::string(ZSTD_getErrorName(csize));
            return false;
        }
        sidecar.stage_path = VolumeStore::staging_path_for(sidecar.final_path);
        if (!VolumeStore::atomic_write_file(sidecar.stage_path, comp.data(), csize)) {
            out_error = "Failed to write the digest sidecar: " + sidecar.final_path;
            return false;
        }
    }

    const std::string idx_path = release_index_path(meta_dir, opts.path_layout, opts.version);
    if (!ensure_parent_dir(idx_path, out_error)) return false;
    const std::string idx_body = detail::build_release_index(opts, out_report);

    // A repack reuses the same cache name. Invalidate the old cache durably so
    // interruption on either side of the release rename only costs a full reread.
    const auto old_sidecar = fsutf8::path_from_utf8(sidecar.final_path);
    if (fs::exists(old_sidecar, ec)) {
        if (!fs::is_regular_file(old_sidecar, ec) || !fs::remove(old_sidecar, ec) ||
            !VolumeStore::fsync_directory(fsutf8::utf8_from_path(old_sidecar.parent_path()))) {
            out_error = "Failed to invalidate the digest sidecar: " + sidecar.final_path;
            return false;
        }
    } else if (ec) {
        out_error = "Cannot check the digest sidecar: " + sidecar.final_path;
        return false;
    }
    if (exporting && !commit_artifact(index_artifact, out_error)) return false;
    if (!VolumeStore::atomic_write_file(idx_path,
                                        reinterpret_cast<const uint8_t*>(idx_body.data()),
                                        idx_body.size())) {
        out_error = "Failed to write release index: " + idx_path;
        return false;
    }
    out_report.release_index_path = idx_path;
    // The release is committed. A missing cache only disables carry-over on the next run.
    std::string cache_error;
    if (!commit_artifact(sidecar, cache_error)) {
        std::fprintf(stderr, "warning: %s\n", cache_error.c_str());
    }
    return true;
}

namespace {

bool decompress_zstd_sidecar(const std::vector<uint8_t>& comp, std::string& out) {
    constexpr size_t kMaxSidecarBytes = 512ull << 20;
    const unsigned long long fsize = ZSTD_getFrameContentSize(comp.data(), comp.size());
    if (fsize == ZSTD_CONTENTSIZE_ERROR) return false;
    if (fsize != ZSTD_CONTENTSIZE_UNKNOWN) {
        if (fsize > kMaxSidecarBytes) return false;
        out.resize(static_cast<size_t>(fsize));
        if (fsize == 0) return true;
        const size_t dsize = ZSTD_decompress(&out[0], out.size(), comp.data(), comp.size());
        if (ZSTD_isError(dsize) || dsize != out.size()) {
            out.clear();
            return false;
        }
        return true;
    }
    // Streaming fallback for externally compressed frames without a header content size.
    ZSTD_DStream* dstream = ZSTD_createDStream();
    if (!dstream) return false;
    struct DStreamGuard {
        ZSTD_DStream* s;
        ~DStreamGuard() { ZSTD_freeDStream(s); }
    } guard{dstream};
    if (ZSTD_isError(ZSTD_initDStream(dstream))) return false;
    ZSTD_inBuffer input{comp.data(), comp.size(), 0};
    std::vector<char> chunk(ZSTD_DStreamOutSize());
    out.clear();
    while (input.pos < input.size) {
        ZSTD_outBuffer output{chunk.data(), chunk.size(), 0};
        const size_t ret = ZSTD_decompressStream(dstream, &output, &input);
        if (ZSTD_isError(ret)) {
            out.clear();
            return false;
        }
        if (out.size() + output.pos > kMaxSidecarBytes) {
            out.clear();
            return false;
        }
        out.append(chunk.data(), output.pos);
    }
    return true;
}

} // namespace

long read_digest_sidecar(const std::string& path,
                         std::unordered_map<std::string, std::string>& out) {
    out.clear();
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return -1;
    const std::streamoff sz = ifs.tellg();
    if (sz < 0) return -1;
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    if (sz > 0) {
        ifs.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(sz));
        if (ifs.gcount() != static_cast<std::streamsize>(sz)) return -1;
    }

    std::string text;
    if (raw.empty() || !decompress_zstd_sidecar(raw, text)) return -1;

    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        // "md5<TAB>path": the digest is fixed-width, so a tab in a path cannot be mistaken for
        // the separator (the path is everything after the first tab).
        const size_t tab = line.find('\t');
        if (tab == std::string::npos || tab != 32) continue;
        std::string digest = line.substr(0, tab);
        bool hex_ok = true;
        for (char c : digest) {
            if (!std::isxdigit(static_cast<unsigned char>(c))) { hex_ok = false; break; }
        }
        if (!hex_ok) continue;
        for (char& c : digest) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const std::string vpath = line.substr(tab + 1);
        if (!vpath.empty()) out[vpath] = digest;
    }
    return static_cast<long>(out.size());
}

namespace {
// Ascending by version. Deliberately *not* deduplicated: two manifests can share a version and
// still hold different chunks, so folding them away would drop one build's reuse source and make
// a delta re-pack chunks the CDN already has. Duplicates from naming the same file twice are
// prevented at the load site by `seen_paths`, which keys on the file rather than the version.
void normalize_chain(std::vector<Manifest>& chain) {
    std::stable_sort(chain.begin(), chain.end(),
                     [](const Manifest& a, const Manifest& b) { return a.version < b.version; });
}
} // namespace

bool load_previous_manifest_chain(const std::string& path_or_dir,
                                  std::vector<Manifest>& out_chain,
                                  std::string& out_error,
                                  const std::string& meta_dir,
                                  std::set<std::string>* seen_paths,
                                  const PathLayout& layout) {
    // Appended, not replaced: the caller passes one --prev-manifest per call, and a function that
    // cleared its output made every argument but the last disappear (while each call still spent
    // the I/O to load it).
    //
    // A file that has already been loaded is skipped through `seen_paths`, keyed on the path. That
    // is what makes "a manifest and the directory holding it" collapse to one entry without also
    // collapsing two different builds that happen to announce the same version.
    std::error_code ec;

    auto already_loaded = [&](const std::string& path) {
        if (seen_paths == nullptr) return false;
        return !seen_paths->insert(path).second;
    };

    // A single file is the common case (--prev-manifest 261128, or a path to one). It still has to
    // bring its ancestors: the release index beside it (or in meta_dir) names them through
    // retained_versions, and a caller passing one file means "reuse everything this release can
    // see", not "reuse only this file".
    if (!fs::is_directory(fsutf8::path_from_utf8(path_or_dir), ec)) {
        if (already_loaded(path_or_dir)) return true;
        Manifest self{};
        if (!load_manifest_file(path_or_dir, self)) {
            out_error = "Cannot read manifest " + path_or_dir;
            return false;
        }
        const std::string dir = infer_root_from_manifest_path(layout, path_or_dir);

        const uint32_t self_version = self.version;

        std::vector<uint32_t> pending;
        std::vector<uint32_t> visited{self_version};
        {
            detail::ReleaseIndexData self_idx{};
            std::string ignored_err;
            if (detail::load_release_index_for_version(dir, meta_dir, layout, self_version,
                                                       self_idx, ignored_err)) {
                // The release index names this manifest by BLAKE3. If the file on disk is not
                // those bytes, every patch built against it describes a chain that does not
                // exist - and nothing downstream would notice, because the manifest still
                // parses. This is cheap (one pass over the file) and runs only for the tip.
                Hash32 on_disk{};
                std::string hash_err;
                if (!blake3_of_file(path_or_dir, on_disk, hash_err)) {
                    out_error = hash_err;
                    return false;
                }
                if (on_disk != self_idx.manifest_blake3) {
                    out_error = "Manifest " + path_or_dir +
                                " does not match the BLAKE3 recorded in release_v" +
                                std::to_string(self_version) +
                                ".json; the file was replaced, or the index belongs to a "
                                "different build";
                    return false;
                }
                for (uint32_t v : self_idx.retained_versions) pending.push_back(v);
            }
        }

        out_chain.push_back(std::move(self));
        while (!pending.empty()) {
            const uint32_t version = pending.back();
            pending.pop_back();
            if (std::find(visited.begin(), visited.end(), version) != visited.end()) continue;
            visited.push_back(version);

            std::string ancestor_path;
            std::string ignored_err;
            detail::ReleaseIndexData anc_idx{};
            if (!detail::resolve_manifest_path_for_version(dir, meta_dir, layout, version,
                                                           ancestor_path, ignored_err, &anc_idx)) {
                continue;
            }
            Manifest ancestor{};
            if (!load_manifest_file(ancestor_path, ancestor)) continue;
            for (uint32_t v : anc_idx.retained_versions) pending.push_back(v);
            if (seen_paths != nullptr && !seen_paths->insert(ancestor_path).second) continue;
            out_chain.push_back(std::move(ancestor));
        }

        // Ascending order: the reuse lookup walks it backwards so the newest location wins.
        normalize_chain(out_chain);
        return true;
    }
    if (ec) {
        out_error = "Cannot inspect " + path_or_dir;
        return false;
    }

    // Directory form: discover the newest release via release/release_v<version>.json (in meta_dir
    // first if provided, then in path_or_dir), resolve its content-addressed manifest path under
    // path_or_dir, and delegate to the single-file path so the chain follows retained_versions.
    std::map<uint32_t, std::string> releases;
    for (const std::string& rdir : {meta_dir, path_or_dir}) {
        if (rdir.empty()) continue;
        std::vector<std::pair<std::string, std::string>> entries;
        std::string scan_err;
        if (!scan_layout_files(rdir, layout.release, entries, scan_err)) {
            out_error = "Cannot scan release directory: " + rdir;
            return false;
        }
        for (const auto& kv : entries) {
            uint32_t version = 0;
            if (!parse_release_rel_path(layout, kv.first, version)) continue;
            releases.emplace(version, kv.second);
        }
        if (!releases.empty()) break;
    }
    if (releases.empty()) {
        out_error = "No release index matching '" + layout.release + "' found in " +
                    (meta_dir.empty() ? path_or_dir : (meta_dir + " or " + path_or_dir));
        return false;
    }

    const auto newest_it = releases.rbegin();
    detail::ReleaseIndexData newest_idx{};
    std::string idx_err;
    if (!detail::read_release_index(newest_it->second, newest_idx, &idx_err)) {
        out_error = "Cannot read release index " + newest_it->second + ": " + idx_err;
        return false;
    }
    const std::string newest_manifest = join_layout_path(
        path_or_dir, manifest_rel_path(layout, hash32_to_pack_hash16(newest_idx.manifest_blake3)));
    return load_previous_manifest_chain(newest_manifest, out_chain, out_error, meta_dir,
                                        seen_paths, layout);
}

bool compare_fastcdc_reuse(const std::string& old_path,
                           const std::string& new_path,
                           const FastCdcConfig& cfg,
                           DedupComparison& out) {
    out = DedupComparison{};
    FastCdcChunker chunker(cfg);
    std::unordered_set<Hash32, Hash32Hash> old_set;

    auto scan_path = [&](const std::string& p, bool is_old) -> bool {
        std::error_code ec;
        std::vector<fs::path> list;
        if (fs::is_regular_file(fsutf8::path_from_utf8(p), ec)) {
            list.push_back(fsutf8::path_from_utf8(p));
        } else if (fs::is_directory(fsutf8::path_from_utf8(p), ec)) {
            fs::recursive_directory_iterator rit(fsutf8::path_from_utf8(p), ec), rend;
            if (ec) return false;
            for (; rit != rend; rit.increment(ec)) {
                if (ec) return false;
                if (rit->is_regular_file(ec)) list.push_back(rit->path());
            }
            std::sort(list.begin(), list.end());
        } else {
            return false;
        }
        for (const auto& f : list) {
            bool ok = chunker.chunk_file(fsutf8::utf8_from_path(f),
                                         [&](uint64_t, const uint8_t* data, size_t len) {
                Hash32 h = blake3_hash(data, len);
                if (is_old) {
                    old_set.insert(h);
                    out.old_chunks++;
                } else {
                    out.new_chunks++;
                    out.new_raw_bytes += len;
                    if (old_set.find(h) != old_set.end()) {
                        out.shared_chunks++;
                        out.reused_raw_bytes += len;
                    }
                }
                return true;
            });
            if (!ok) return false;
        }
        return true;
    };

    if (!scan_path(old_path, true) || !scan_path(new_path, false)) {
        return false;
    }
    if (out.new_chunks > 0) {
        out.chunk_reuse_ratio = static_cast<double>(out.shared_chunks) / static_cast<double>(out.new_chunks);
    }
    if (out.new_raw_bytes > 0) {
        out.byte_reuse_ratio = static_cast<double>(out.reused_raw_bytes) / static_cast<double>(out.new_raw_bytes);
    }
    return true;
}

} // namespace casvfs
