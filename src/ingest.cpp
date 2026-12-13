#include "casvfs/ingest.hpp"
#include "fs_utf8.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "ingest_inputs.hpp"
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

std::string manifest_file_path(const std::string& output_dir, const PathLayout& layout,
                               uint32_t version) {
    return join_layout_path(output_dir, manifest_rel_path(layout, version));
}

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

// One candidate patch found in the output directory, keyed by the pair it bridges.
struct PatchOnDisk {
    uint32_t from     = 0;
    uint32_t to       = 0;
    uint32_t patch_id = 0;
    std::string path;
};

// Every parseable patch in `dir`, keeping only the highest patch_id per (from, to). A re-pack that
// reused an id leaves several files behind; the newest id is the one the release should name.
std::map<std::pair<uint32_t, uint32_t>, PatchOnDisk> scan_patches(const std::string& dir,
                                                                  const PathLayout& layout) {
    std::map<std::pair<uint32_t, uint32_t>, PatchOnDisk> out;
    std::vector<std::pair<std::string, std::string>> files;
    std::string ignored_err;
    if (!scan_layout_files(dir, layout.patch, files, ignored_err)) return out;
    for (const auto& kv : files) {
        uint32_t f = 0, t = 0, pid = 0;
        if (!parse_patch_rel_path(layout, kv.first, f, t, pid)) continue;
        auto key = std::make_pair(f, t);
        auto existing = out.find(key);
        if (existing == out.end() || pid > existing->second.patch_id) {
            out[key] = PatchOnDisk{f, t, pid, kv.second};
        }
    }
    return out;
}

// Builds the chain that ends at `version`, walking backwards through `available` and stopping at
// the first gap. Ascending order out.
//
// Two choices, both load-bearing:
//
//   * The predecessor picked at each step is the *nearest* one - the largest `from` below the
//     cursor. A directory may hold both 100->101, 101->102 and a shortcut 100->102; taking the
//     shortcut would skip v101, so a client on v101 could no longer move at all, and 101->102
//     would look unreachable to retention. Nearest-first keeps every intermediate version on the
//     path.
//   * Truncating rather than erroring is deliberate: a release whose predecessor skipped its patch
//     is still shippable, and the honest answer is a shorter chain. A chain with a hole would have
//     the client applying a patch to a version it does not have.
std::vector<PatchOnDisk> collect_chain(const std::map<std::pair<uint32_t, uint32_t>, PatchOnDisk>& available,
                                       uint32_t base_version, uint32_t version) {
    std::vector<PatchOnDisk> reversed;
    uint32_t cursor = version;
    while (cursor > base_version) {
        const PatchOnDisk* step = nullptr;
        for (const auto& kv : available) {
            if (kv.second.to != cursor || kv.second.from >= kv.second.to) continue;
            // Ascending iteration, so the last match is the nearest predecessor.
            if (step == nullptr || kv.second.from > step->from) step = &kv.second;
        }
        if (step == nullptr) break;
        reversed.push_back(*step);
        cursor = step->from;
    }
    std::reverse(reversed.begin(), reversed.end());
    return reversed;
}

} // namespace

bool run_ingest(const IngestOptions& opts, IngestReport& out_report, std::string& out_error) {
    out_report = IngestReport{};
    if (!validate_layout(opts.path_layout, out_error)) return false;
    std::error_code ec;
    // A file without a tag belongs to no subscription, so it could be collected while a
    // client still lists it. An empty default would make that happen silently.
    if (opts.default_tag.empty()) {
        out_error = "IngestOptions::default_tag must not be empty";
        return false;
    }
    if (!fs::exists(fsutf8::path_from_utf8(opts.input_dir), ec) || !fs::is_directory(fsutf8::path_from_utf8(opts.input_dir), ec)) {
        out_error = "Input directory does not exist: " + opts.input_dir;
        return false;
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
    //   * the previous release's digests (its ".md5" sidecar), because the manifest deliberately
    //     stores no whole-file hash - fmt 5 dropped it since chunks are authenticated individually;
    //   * a key for every envelope, so the entries can actually be read.
    std::unordered_map<std::string, PrevFile> prev_files;
    // The previous release's salt. Chunk ids are derived from it, so a new salt makes every
    // carried chunk id meaningless even when the content key is the same.
    uint32_t prev_salt_id = 0;
    bool     prev_salt_known = false;
    // path -> digest for the manifest this run publishes, written next to it as "<manifest>.md5".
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

    // A version may only be packed while it is the newest one. Rewriting an older version would
    // invalidate everything that descends from it: the patch published as v100 -> v101 was
    // computed against v100 as it was, and the retention chain says v101 keeps v100's bytes alive.
    // Replacing v100's manifest afterwards leaves holders of that patch assembling a client out of
    // two different v100 releases - silently, because every individual file still passes its own
    // digest. The version is also what a client compares against, so an older one can never be
    // delivered again anyway.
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

    // Re-packing a version overwrites its manifest, so every volume only that manifest named is
    // an orphan the moment this run commits - nothing written from here on can refer to it.
    // Developing a version means packing it repeatedly, and without this each attempt leaves a
    // full set of dead volumes behind.
    //
    // A release for a *new* version must not do this: its predecessor's manifest stays on disk
    // and still points into those volumes, and they are exactly what the next release copies its
    // unchanged chunks out of. Packing an older version is refused above, so a re-pack can never
    // have a successor that still depends on it.
    Manifest overwritten_manifest{};
    bool overwriting_own_manifest = false;
    {
        const std::string self_path =
            manifest_file_path(opts.output_dir, opts.path_layout, opts.version);
        std::error_code self_ec;
        if (fs::is_regular_file(casvfs::fsutf8::path_from_utf8(self_path), self_ec) && !self_ec) {
            if (load_manifest_file(self_path, overwritten_manifest) &&
                overwritten_manifest.version == opts.version) {
                overwriting_own_manifest = true;
            }
        }
    }

    for (const Manifest* pm : prev_ordered) {
        const bool is_newest = (pm == newest_prev);
        for (const auto& pv : pm->pack_table) {
            hist_pack_info[pv.pack_hash] = pv;
        }
        pm->for_each_plan_entry([&](const DownloadPlanEntry& dp) {
            if (dp.remote_pack_idx >= pm->pack_table.size()) return;
            const auto& pv = pm->pack_table[dp.remote_pack_idx];
            // An unsealed tail belonging to an *older* release is not a reuse source. Its bytes are
            // rewritten by whichever release followed it, so pointing a new manifest at it would
            // resurrect a retired tail - and, because only the newest tail is re-emitted, leave the
            // manifest holding two unsealed volumes. A chunk that only an old tail ever published
            // is genuinely new content again and has to be written fresh.
            if (!is_newest && (pv.flags & kPackFlagSealed) == 0) return;
            known_chunks[dp.chunk_id] = KnownChunkLoc{pv.pack_hash, dp.remote_offset, dp.comp_len};
        });
    }

    // Entries of the newest previous manifest, so an unchanged file can be carried over
    // instead of re-read.
    if (!opts.expected_md5.empty() && newest_prev != nullptr) {
        prev_salt_id    = newest_prev->salt_id;
        prev_salt_known = true;
        for (const auto& env : newest_prev->envelopes) {
            const auto kit = opts.envelope_keys.find(env.key_id);
            if (kit == opts.envelope_keys.end()) continue; // no key: entries unreadable
            std::vector<FileEntry> entries;
            if (!open_envelope(env, kit->second,
                               "v" + std::to_string(newest_prev->version) + ":key" +
                                   std::to_string(env.key_id),
                               entries)) {
                continue; // a damaged envelope just means fewer candidates
            }
            for (auto& fe : entries) {
                const std::string path = fe.virtual_path;
                prev_files.emplace(path, PrevFile{env.key_id, std::move(fe)});
            }
        }
    }

    detail::InputSet input{};
    if (!detail::collect_inputs(opts, input, out_error)) return false;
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

    FastCdcChunker chunker(opts.cdc_config);
    Manifest manifest{};
    manifest.version = opts.version;
    manifest.salt_id = opts.salt_id;

    // Group FileEntries by envelope key_id (ordered map for deterministic envelope ordering).
    std::map<uint32_t, std::vector<FileEntry>> env_groups;
    // Per-envelope deduplicated chunk order, used to build download_plan in Stage 2.
    std::map<uint32_t, std::vector<Hash32>> env_chunk_order;
    std::unordered_map<uint32_t, std::unordered_set<Hash32, Hash32Hash>> env_chunk_seen;
    // Complete set of live chunks referenced by this release (carried-over + scanned).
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

    // Carry-over pass, before any read starts: unchanged files with matching digest are copied
    // straight from the newest previous manifest without opening the source file.
    if (!prev_files.empty() && !opts.previous_md5.empty()) {
        const bool salt_matches = !prev_salt_known || prev_salt_id == 0 ||
                                  prev_salt_id == opts.salt_id;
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
            const uint32_t carried_key_id = carried_rule ? carried_rule->key_id : 0u;

            const bool same_digest = enrich && was != opts.previous_md5.end() &&
                                     !want->second.empty() && want->second == was->second;
            const bool transform_ok = opts.content_transform == nullptr ||
                                       opts.transform_unchanged_since_previous;
            const bool reusable = same_digest && have != prev_files.end() && transform_ok &&
                                  have->second.key_id == carried_key_id && salt_matches;
            if (!reusable) {
                remaining.push_back(std::move(reads[i]));
                remaining_tags.push_back(std::move(read_tags[i]));
                continue;
            }
            FileEntry carried = have->second.entry;
            carried.tags      = std::move(read_tags[i]);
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
            auto& order = env_chunk_order[carried_key_id];
            auto& seen  = env_chunk_seen[carried_key_id];
            for (const auto& c : carried.chunks) {
                live_chunks.insert(c.chunk_id);
                if (seen.insert(c.chunk_id).second) order.push_back(c.chunk_id);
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
            for (const auto& tag : tags) {
                if (tag.empty()) {
                    out_error = "Empty tag for " + vpath + " (tags must be non-empty strings)";
                    return false;
                }
            }
            std::sort(tags.begin(), tags.end());
            tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
            if (tags.size() > 0xFFFFu) {
                out_error = "Too many tags for " + vpath;
                return false;
            }

            const EnvelopeRule* rule = match_rule(vpath, opts.rules);
            const uint32_t key_id = rule ? rule->key_id : 0u;
            const Key32& chunk_salt = (rule && rule->use_domain_salt) ? rule->domain_salt : opts.global_salt;

            if (opts.envelope_keys.find(key_id) == opts.envelope_keys.end()) {
                out_error = "Missing envelope key for key_id=" + std::to_string(key_id);
                return false;
            }
            const Key32 content_key = derive_content_key(opts.envelope_keys.at(key_id));

            FileEntry fe{};
            fe.virtual_path = vpath;
            fe.tags = std::move(tags);

            std::string write_err;
            auto emit_chunk = [&](uint64_t raw_off, const uint8_t* data, size_t len) -> bool {
                fe.raw_size += len;
                out_report.total_raw_bytes += len;
                out_report.total_chunks++;

                CompressResult cr = smart_compress(data, len, opts.compression_level);
                if ((cr.flags & kChunkFlagCompressed) == 0) {
                    out_report.raw_fallback_chunks++;
                }

                MleEncryptedChunk mle = mle_encrypt_chunk(content_key, chunk_salt,
                                                          cr.payload.data(), cr.payload.size());
                const auto comp_len = static_cast<uint32_t>(mle.ciphertext.size());

                ChunkRef cref{};
                cref.chunk_id   = mle.chunk_id;
                cref.raw_offset = raw_off;
                cref.raw_len    = static_cast<uint32_t>(len);
                cref.comp_len   = comp_len;
                cref.flags      = cr.flags;
                fe.chunks.push_back(cref);

                live_chunks.insert(mle.chunk_id);
                if (env_chunk_seen[key_id].insert(mle.chunk_id).second) {
                    env_chunk_order[key_id].push_back(mle.chunk_id);
                }

                if (known_chunks.find(mle.chunk_id) != known_chunks.end() ||
                    staged_new_ids.find(mle.chunk_id) != staged_new_ids.end()) {
                    out_report.reused_chunks++;
                    return true;
                }

                // Brand-new chunk: append ciphertext to Stage 1 staging file.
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
                    new_chunks_ofs.write(reinterpret_cast<const char*>(mle.ciphertext.data()),
                                         static_cast<std::streamsize>(comp_len));
                    if (!new_chunks_ofs) {
                        write_err = "Failed to write new-chunks staging file: " + new_chunks_stage.stage_path;
                        return false;
                    }
                }
                new_chunks.push_back(StagedNewChunk{mle.chunk_id, new_chunks_offset, comp_len});
                new_chunks_offset += comp_len;
                staged_new_ids.insert(mle.chunk_id);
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

    // ---------------------------------------------------------------------------------------
    // Stage 2: Identify rewrite volumes (unsealed tails + dead sealed volumes), copy live
    // ciphertext sequentially, append staged new chunks, and seal with streaming BLAKE3.
    // ---------------------------------------------------------------------------------------
    const std::string prev_pack_dir =
        opts.prev_pack_dir.empty() ? opts.output_dir : opts.prev_pack_dir;

    std::vector<PackVolumeEntry> rewrite_vols;
    std::unordered_set<PackHash16, PackHash16Hash> rewrite_set;

    if (newest_prev != nullptr) {
        // 1. Unsealed tail volumes from newest previous manifest.
        // When max_pack_size == 0 (splitting disabled), all chunks live in a single unsealed
        // volume; rewriting it on every release keeps everything in one pack instead of
        // accumulating a new pack per version.
        for (const auto& pv : newest_prev->pack_table) {
            if ((pv.flags & kPackFlagSealed) == 0) {
                if (rewrite_set.insert(pv.pack_hash).second) {
                    rewrite_vols.push_back(pv);
                }
            }
        }

        // Live bytes per pack, over the live set gathered in stage 1. Computed unconditionally
        // because both the compaction choice and the "nothing changed, do not rewrite the tail"
        // shortcut need it.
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
            for (const auto& pv : newest_prev->pack_table) {
                if ((pv.flags & kPackFlagSealed) == 0) continue;
                const auto lit = live_bytes_by_pack.find(pv.pack_hash);
                const uint64_t live_b = (lit == live_bytes_by_pack.end())
                                            ? 0ull
                                            : std::min(lit->second, pv.byte_size);                // 0 live bytes means nothing references this volume anymore; retain will reclaim it
                // without copying anything or consuming a max_compact_volumes slot.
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
        if (kit == known_chunks.end()) continue;
        if (rewrite_set.find(kit->second.pack_hash) != rewrite_set.end()) {
            rewrite_items[kit->second.pack_hash].push_back(
                RewriteChunkItem{cid, kit->second.remote_offset, kit->second.comp_len});
        } else {
            final_chunk_loc[cid] = kit->second;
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

    // Build Manifest::pack_table: only volumes actually referenced by this release, deduplicated
    // and sorted deterministically by pack_hash.
    std::map<PackHash16, PackVolumeEntry> live_pack_map;
    // Kept past the manifest's scope: deleting the volumes this run orphaned happens after the
    // commit, and this is the only place the surviving set is known.
    std::unordered_set<PackHash16, PackHash16Hash> published_packs;
    published_packs.reserve(64);
    for (const auto& kv : env_chunk_order) {
        for (const Hash32& cid : kv.second) {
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
                } else {
                    auto hit = hist_pack_info.find(ph);
                    if (hit == hist_pack_info.end()) {
                        out_error = "Internal error: referenced historical pack missing metadata";
                        return false;
                    }
                    live_pack_map[ph] = hit->second;
                }
            }
        }
    }

    manifest.pack_table.reserve(live_pack_map.size());
    std::unordered_map<PackHash16, uint32_t, PackHash16Hash> pack_hash_to_idx;
    pack_hash_to_idx.reserve(live_pack_map.size());
    for (const auto& kv : live_pack_map) {
        const uint32_t idx = static_cast<uint32_t>(manifest.pack_table.size());
        manifest.pack_table.push_back(kv.second);
        published_packs.insert(kv.first);
        pack_hash_to_idx[kv.first] = idx;
        if ((kv.second.flags & kPackFlagSealed) != 0) {
            out_report.sealed_pack_count++;
        } else {
            out_report.has_unsealed_tail = true;
        }
    }

    // Build per-envelope download_plan using resolved remote_pack_idx.
    std::map<uint32_t, std::vector<DownloadPlanEntry>> env_plans;
    for (const auto& kv : env_chunk_order) {
        auto& plan = env_plans[kv.first];
        plan.reserve(kv.second.size());
        for (const Hash32& cid : kv.second) {
            const auto& loc = final_chunk_loc.at(cid);
            DownloadPlanEntry dp{};
            dp.chunk_id        = cid;
            dp.remote_pack_idx = pack_hash_to_idx.at(loc.pack_hash);
            dp.remote_offset   = loc.remote_offset;
            dp.comp_len        = loc.comp_len;
            plan.push_back(dp);
        }
    }

    {
        for (auto& pf : pending_files) {
            env_groups[pf.key_id].push_back(std::move(pf.entry));
        }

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

        for (const auto& kv : env_groups) {
            const uint32_t kid = kv.first;
            const std::string aad = "v" + std::to_string(opts.version) + ":key" + std::to_string(kid);
            const Key32& env_key = opts.envelope_keys.at(kid);

            ManifestEnvelope sealed = seal_envelope(kid, aad, env_key, kv.second,
                                                    env_plans[kid], opts.compression_level);
            if (sealed.cipher_blob.empty()) {
                out_error = "Manifest cannot describe the files of key_id=" +
                            std::to_string(kid) +
                            " (chunk missing from its download plan or payload too large)";
                return false;
            }
            manifest.envelopes.push_back(std::move(sealed));
        }

        const std::string man_path = manifest_file_path(opts.output_dir, opts.path_layout, opts.version);
        if (!ensure_parent_dir(man_path, out_error)) return false;
        entry_artifact.final_path = man_path;
        entry_artifact.stage_path = casvfs::VolumeStore::staging_path_for(man_path);
        if (!save_manifest_file(entry_artifact.stage_path, manifest)) {
            out_error = "Failed to write manifest: " + man_path;
            return false;
        }
        out_report.manifest_path = man_path;
        pack_writer.populate_report(out_report);
    }

    // Publish in dependency order: all pack volumes first, then the manifest that points into them.
    if (!pack_writer.commit_all(out_error)) return false;
    if (!commit_artifact(entry_artifact, out_error)) return false;

    // Delete what this re-pack orphaned. Only volumes exclusive to the overwritten manifest may be
    // removed: any volume still referenced by the newly published manifest, by another version's
    // manifest (passed in previous_manifests or present in output_dir), or by a patch targeting an
    // earlier version must stay intact. If scanning or reading an older manifest/patch fails, skip
    // the sweep rather than risk deleting a live historical volume.
    if (overwriting_own_manifest) {
        std::vector<PackHash16> candidates;
        for (const auto& pv : overwritten_manifest.pack_table) {
            if (published_packs.find(pv.pack_hash) == published_packs.end()) {
                candidates.push_back(pv.pack_hash);
            }
        }
        if (!candidates.empty()) {
            std::unordered_set<PackHash16, PackHash16Hash> protected_packs = published_packs;
            for (const auto& pm : opts.previous_manifests) {
                if (pm.version == opts.version) continue;
                for (const auto& pv : pm.pack_table) protected_packs.insert(pv.pack_hash);
            }

            bool scan_ok = true;
            std::vector<std::pair<std::string, std::string>> manifest_files;
            std::string scan_err;
            if (!scan_layout_files(opts.output_dir, opts.path_layout.manifest, manifest_files,
                                   scan_err)) {
                scan_ok = false;
            } else {
                for (const auto& kv : manifest_files) {
                    uint32_t ver = 0;
                    if (!parse_manifest_rel_path(opts.path_layout, kv.first, ver)) continue;
                    if (ver == opts.version) continue;
                    Manifest other{};
                    if (!load_manifest_file(kv.second, other)) {
                        scan_ok = false;
                        break;
                    }
                    for (const auto& pv : other.pack_table) protected_packs.insert(pv.pack_hash);
                }
            }

            if (scan_ok) {
                std::vector<std::pair<std::string, std::string>> patch_files;
                if (!scan_layout_files(opts.output_dir, opts.path_layout.patch, patch_files,
                                       scan_err)) {
                    scan_ok = false;
                } else {
                    for (const auto& kv : patch_files) {
                        uint32_t from = 0, to = 0, pid = 0;
                        if (!parse_patch_rel_path(opts.path_layout, kv.first, from, to, pid)) continue;
                        if (to == opts.version) continue;
                        PatchManifest pm{};
                        if (!load_patch_manifest_file(kv.second, pm)) {
                            scan_ok = false;
                            break;
                        }
                        for (const auto& pv : pm.manifest.pack_table) {
                            protected_packs.insert(pv.pack_hash);
                        }
                    }
                }
            }

            if (!scan_ok) {
                std::fprintf(stderr,
                             "warning: skipping re-pack orphan pack cleanup (could not read all "
                             "historical manifests/patches in %s)\n",
                             opts.output_dir.c_str());
            } else {
                for (const auto& ph : candidates) {
                    if (protected_packs.find(ph) != protected_packs.end()) continue;
                    const std::string stale = join_layout_path(
                        opts.output_dir, pack_rel_path(opts.path_layout, ph));
                    std::error_code rm_ec;
                    fs::remove(casvfs::fsutf8::path_from_utf8(stale), rm_ec);
                }
            }
        }
    }

    // Remove any pre-existing patches targeting this version (single-step or roll-up) from a prior
    // attempt. Once manifest_v<version>.bin has been replaced, every older *->version patch was
    // computed against the overwritten build and is stale: leaving it behind would accumulate dead
    // patch files (bumping patch_id to p0002, ...) and risk collect_chain() publishing an old
    // attempt's patch when this re-pack skips patch generation (--no-patch, identical content, etc.).
    {
        std::vector<std::pair<std::string, std::string>> patch_files;
        std::string scan_err;
        if (scan_layout_files(opts.output_dir, opts.path_layout.patch, patch_files, scan_err)) {
            for (const auto& kv : patch_files) {
                uint32_t from = 0, to = 0, pid = 0;
                if (!parse_patch_rel_path(opts.path_layout, kv.first, from, to, pid)) continue;
                if (to != opts.version) continue;
                std::error_code rm_ec;
                fs::remove(casvfs::fsutf8::path_from_utf8(kv.second), rm_ec);
            }
        }
    }

    // Size and digest of what was just published, read back from disk. Both are published in the
    // release index so a client can decide whether the manifest is worth its bytes before asking
    // for it - which matters most for the releases where it is not.
    {
        const std::vector<uint8_t> published = slurp(out_report.manifest_path);
        if (published.empty()) {
            out_error = "cannot read back the manifest just published: " + out_report.manifest_path;
            return false;
        }
        out_report.manifest_bytes = published.size();
        out_report.manifest_hash  = blake3_hash(published.data(), published.size());
    }

    // The settings this release was built with, side-loaded next to it.
    //
    // A release definition (build.conf) is an input to one pack run, and nothing guarantees it
    // outlives the release - a build directory gets pruned, a branch gets deleted. Recording what
    // actually took effect makes the CDN self-describing: which mode produced this version, which
    // versions it was built on, and the FastCDC parameters its chunk boundaries came from. The
    // last one matters because a changed parameter silently invalidates every chunk id, turning a
    // delta into a full pack with nothing to show for it in the logs.
    //
    // Secrets are deliberately absent. The CDN is not a place for key material, and everything
    // here is either public or derivable from the manifest.
    {
        std::ostringstream sc;
        sc << "# Written by the packer for v" << opts.version
           << ": the settings this release was built with.\n"
           << "# Inputs live in a build tree that may not exist any more; this does.\n"
           << "version   = " << opts.version << "\n"
           << "salt-id   = " << opts.salt_id << "\n"
           << "min = " << opts.cdc_config.min_size << "\n"
           << "avg = " << opts.cdc_config.avg_size << "\n"
           << "max = " << opts.cdc_config.max_size << "\n";
        for (const auto& pm : opts.previous_manifests) {
            if (pm.version == opts.version) continue;
            sc << "prev-manifest = " << pm.version << "\n";
        }
        const std::string snapshot_path =
            join_layout_path(meta_dir, build_record_rel_path(opts.path_layout, opts.version));
        if (!ensure_parent_dir(snapshot_path, out_error)) return false;
        const std::string body = sc.str();
        if (!VolumeStore::atomic_write_file(snapshot_path,
                                            reinterpret_cast<const uint8_t*>(body.data()),
                                            body.size())) {
            out_error = "Failed to write the build record: " + snapshot_path;
            return false;
        }
        out_report.build_config_path = snapshot_path;
    }

    // ---------------------------------------------------------------------------------------
    // Manifest patch from the newest previous release, then the chain the client will walk.
    // ---------------------------------------------------------------------------------------
    //
    // The patch is built from the manifest that was just published, so it describes exactly what
    // is on the CDN now rather than what this run intended to write.
    //
    // Built in Base mode too. Packing a release as a base describes how the *server* stores it; a
    // client sitting on the previous version still wants the short path from where it is, and
    // that path exists regardless of which side published it as what.
    const Manifest* prev_tip = nullptr;
    for (const auto& pm : opts.previous_manifests) {
        if (pm.version >= opts.version) continue;
        if (prev_tip == nullptr || pm.version > prev_tip->version) prev_tip = &pm;
    }
    bool single_step_identical = false;

    if (opts.auto_patch && prev_tip != nullptr) {
        const std::string prev_path =
            manifest_file_path(opts.output_dir, opts.path_layout, prev_tip->version);
        const std::string cur_path = out_report.manifest_path;

        uint32_t pid = opts.patch_id;
        if (pid == 0) {
            const auto existing = scan_patches(opts.output_dir, opts.path_layout);
            const auto it = existing.find({prev_tip->version, opts.version});
            pid = it == existing.end() ? 1u : it->second.patch_id + 1;
        }

        PatchBuildOptions po{};
        po.from_manifest     = prev_path;
        po.to_manifest       = cur_path;
        po.output_dir        = opts.output_dir;
        po.patch_id          = pid;
        po.keys              = opts.envelope_keys;
        po.compression_level = opts.compression_level;
        po.path_layout       = opts.path_layout;
        PatchBuildReport prep{};
        std::string patch_err;
        const bool built = build_patch_between(po, prep, patch_err);
        if (built && !prep.patch_path.empty()) {
            const std::vector<uint8_t> pb = slurp(prep.patch_path);
            if (!pb.empty()) {
                out_report.patch_path  = prep.patch_path;
                out_report.patch_bytes = pb.size();
                out_report.patch_hash  = blake3_hash(pb.data(), pb.size());
            }
        } else if (built) {
            // An unchanged file table needs no patch (po.max_files is 0 here): mark it so the
            // roll-up logic preserves the anchor and keeps sealed segments connected.
            single_step_identical =
                (prep.files_added == 0 && prep.files_changed == 0 && prep.files_deleted == 0);
        } else {
            // Not fatal: a release without a patch is a release whose clients fetch the
            // full manifest. Failing the pack over it would trade a bandwidth problem for
            // an availability one.
            out_error.clear();
            std::fprintf(stderr, "warning: no manifest patch produced (%s)\n",
                         patch_err.c_str());
        }
    }

    // Which version a client should be able to start from. A base *is* the baseline, so it names
    // itself; a delta inherits the oldest release its own chain still reaches, which is the
    // baseline by construction - a base references no history, so the walk stops there.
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

        // The chain the release index publishes is not bounded by this release's base_version.
        //
        // A client walks it from wherever it happens to be, so a chain that starts at the base
        // leaves every client older than the base with nowhere to go - which is exactly the
        // population a hot-update system exists for. Walking back as far as the patches on disk
        // allow costs nothing here (the steps are already published) and lets a client start
        // anywhere its own version appears as a `from`.
        {
            const auto available = scan_patches(opts.output_dir, opts.path_layout);
            const auto chain = collect_chain(available, 0, opts.version);
            // The chain arrives oldest-first. An unreadable step therefore invalidates everything
            // collected so far, not just itself: those earlier steps no longer connect to this
            // release through anything. Dropping only the bad step would leave a spliced array
            // whose head points at a version no client can reach.
            //
            // Clearing and continuing is what leaves a valid answer: the steps after the gap keep
            // accumulating and form the contiguous tail that does end at this release.
            for (const auto& step : chain) {
                IngestReport::ReleasePatchEntry e{};
                e.from     = step.from;
                e.to       = step.to;
                e.patch_id = step.patch_id;
                const std::vector<uint8_t> bytes = slurp(step.path);
                if (bytes.empty()) {
                    std::fprintf(stderr,
                                 "warning: cannot read %s; the patch chain will stop there\n",
                                 step.path.c_str());
                    out_report.release_patches.clear();
                    continue;
                }
                e.bytes  = bytes.size();
                e.blake3 = blake3_hash(bytes.data(), bytes.size());
                out_report.release_patches.push_back(e);
            }
        }
    }

    // Epoch roll-up patch (dual-trigger anchor rolling: size ratio, step limit, or hard manifest
    // size cap). Only runs alongside auto_patch; PatchManifest wire format and CasVfs runtime are
    // untouched.
    if (prev_tip == nullptr || !opts.auto_patch) {
        out_report.patch_anchor = opts.version;
    } else {
        auto read_prev_index_anchor = [&](uint32_t ver, uint32_t& out_anchor) -> bool {
            const std::string p_meta = release_index_path(meta_dir, opts.path_layout, ver);
            if (detail::read_patch_anchor(p_meta, out_anchor)) return true;
            if (meta_dir != opts.output_dir) {
                const std::string p_out = release_index_path(opts.output_dir, opts.path_layout, ver);
                if (detail::read_patch_anchor(p_out, out_anchor)) return true;
            }
            return false;
        };
        auto read_prev_index_rollups =
            [&](uint32_t ver, std::vector<IngestReport::ReleasePatchEntry>& out_vec) {
                const std::string p_meta = release_index_path(meta_dir, opts.path_layout, ver);
                if (detail::read_rollup_patches(p_meta, out_vec)) return;
                if (meta_dir != opts.output_dir) {
                    const std::string p_out =
                        release_index_path(opts.output_dir, opts.path_layout, ver);
                    detail::read_rollup_patches(p_out, out_vec);
                }
            };

        uint32_t anchor = 0;
        if (!read_prev_index_anchor(prev_tip->version, anchor) || anchor == 0 ||
            anchor > prev_tip->version) {
            anchor = prev_tip->version;
        }

        std::vector<IngestReport::ReleasePatchEntry> prev_rollups;
        read_prev_index_rollups(prev_tip->version, prev_rollups);

        bool has_new_rollup = false;
        IngestReport::ReleasePatchEntry new_rollup{};

        if (single_step_identical) {
            out_report.patch_anchor = anchor;
        } else if (prev_tip->version == anchor) {
            // Step 1 away from anchor: the single-step patch IS anchor -> opts.version.
            // Never emit a duplicate second file; only decide whether anchor rolls forward.
            if (!opts.patch_rollup || out_report.patch_path.empty()) {
                out_report.patch_anchor = opts.version;
            } else {
                const bool hit_hard = (out_report.patch_bytes >= out_report.manifest_bytes);
                const bool hit_ratio =
                    (opts.patch_rollup_size_ratio > 0.0 &&
                     out_report.patch_bytes >=
                         static_cast<uint64_t>(static_cast<double>(out_report.manifest_bytes) *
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

            const std::string anchor_manifest =
                manifest_file_path(opts.output_dir, opts.path_layout, anchor);
            std::error_code am_ec;
            const bool anchor_manifest_exists =
                fs::is_regular_file(fsutf8::path_from_utf8(anchor_manifest), am_ec) && !am_ec;

            if (steps_since_anchor < 2 || !anchor_manifest_exists) {
                out_report.patch_anchor = prev_tip->version;
            } else {
                const auto existing = scan_patches(opts.output_dir, opts.path_layout);
                const auto it = existing.find({anchor, opts.version});
                const uint32_t rollup_pid = (it == existing.end()) ? 1u : (it->second.patch_id + 1u);

                PatchBuildOptions rpo{};
                rpo.from_manifest     = anchor_manifest;
                rpo.to_manifest       = out_report.manifest_path;
                rpo.output_dir        = opts.output_dir;
                rpo.patch_id          = rollup_pid;
                rpo.keys              = opts.envelope_keys;
                rpo.compression_level = opts.compression_level;
                rpo.path_layout       = opts.path_layout;
                PatchBuildReport rprep{};
                std::string rerr;
                const bool built = build_patch_between(rpo, rprep, rerr);
                if (!built) {
                    std::fprintf(stderr, "warning: no roll-up patch produced (%s)\n", rerr.c_str());
                    out_report.patch_anchor = anchor;
                } else if (rprep.patch_path.empty()) {
                    // File table reverted to match anchor; nothing to publish.
                    out_report.patch_anchor = anchor;
                } else {
                    const std::vector<uint8_t> rb = slurp(rprep.patch_path);
                    const uint64_t rollup_bytes = rb.size();
                    if (rollup_bytes == 0 || rollup_bytes >= out_report.manifest_bytes) {
                        std::error_code rm_ec;
                        fs::remove(fsutf8::path_from_utf8(rprep.patch_path), rm_ec);
                        out_report.patch_anchor = opts.version;
                    } else {
                        const bool hit_ratio =
                            (opts.patch_rollup_size_ratio > 0.0 &&
                             rollup_bytes >= static_cast<uint64_t>(
                                                 static_cast<double>(out_report.manifest_bytes) *
                                                 opts.patch_rollup_size_ratio));
                        const bool hit_steps =
                            (opts.patch_rollup_max_steps > 0 &&
                             steps_since_anchor >= opts.patch_rollup_max_steps);
                        const bool sealed = (hit_ratio || hit_steps);

                        out_report.rollup_patch_path  = rprep.patch_path;
                        out_report.rollup_patch_bytes = rollup_bytes;
                        new_rollup.from               = anchor;
                        new_rollup.to                 = opts.version;
                        new_rollup.patch_id           = rollup_pid;
                        new_rollup.bytes              = rollup_bytes;
                        new_rollup.blake3             = blake3_hash(rb.data(), rb.size());
                        new_rollup.sealed             = sealed;
                        has_new_rollup                = true;
                        out_report.patch_anchor       = sealed ? opts.version : anchor;
                    }
                }
            }
        }

        // Assemble rollup_patches:
        //   - Inherit sealed segments from prev_tip's release json that still exist on disk and
        //     whose total path cost to opts.version (through subsequent sealed segments + active
        //     tail rollup or single-step tail) is strictly < manifest_bytes.
        //   - Never inherit unsealed (sealed == false) tail rollups from prev_tip.
        //   - Append this release's newly emitted rollup patch (sealed or unsealed), sorted by from.
        if (opts.patch_rollup) {
            std::map<uint32_t, uint64_t> cost_to_tip;
            cost_to_tip[opts.version] = 0;
            if (single_step_identical) {
                cost_to_tip[prev_tip->version] = 0;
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
                    opts.output_dir, patch_rel_path(opts.path_layout, r.from, r.to, r.patch_id));
                std::error_code sz_ec;
                if (!fs::is_regular_file(fsutf8::path_from_utf8(p), sz_ec) || sz_ec) continue;
                const uint64_t disk_sz =
                    static_cast<uint64_t>(fs::file_size(fsutf8::path_from_utf8(p), sz_ec));
                if (sz_ec || disk_sz == 0) continue;
                auto entry = r;
                entry.bytes = disk_sz;
                auto key = std::make_pair(entry.from, entry.to);
                auto existing = sealed_map.find(key);
                if (existing == sealed_map.end() || entry.patch_id > existing->second.patch_id) {
                    sealed_map[key] = entry;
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
                if (seg.bytes >= out_report.manifest_bytes) continue;
                if (it->second >= out_report.manifest_bytes - seg.bytes) continue;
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

            // The tail roll-up this release just wrote replaces the one before it: only a single
            // unsealed roll-up is ever live, and the moment this pack succeeds nothing will name
            // the previous one again - release_v<this>.json lists the new tail only. Delete it
            // here instead of leaving it for an operator, or the patch directory grows by one dead
            // cumulative patch per release.
            //
            // Only same-anchor tails are removed. After a seal the anchor has moved, and a tail
            // hanging off the old anchor is still the only path for a client sitting there; that
            // one is retention's call, not this pack's.
            if (has_new_rollup) {
                for (const auto& r : prev_rollups) {
                    if (r.sealed) continue;
                    if (r.from != new_rollup.from) continue;
                    if (r.to == new_rollup.to) continue;  // the file just rewritten, not a dead one
                    const std::string stale = join_layout_path(
                        opts.output_dir,
                        patch_rel_path(opts.path_layout, r.from, r.to, r.patch_id));
                    std::error_code rm_ec;
                    fs::remove(fsutf8::path_from_utf8(stale), rm_ec);
                }
            }
        }
    }

    // The release index stays in meta_dir and records the relative directory of the CDN artifacts.
    const std::string idx_path = release_index_path(meta_dir, opts.path_layout, opts.version);
    if (!ensure_parent_dir(idx_path, out_error)) return false;
    const std::string idx_body = detail::build_release_index(opts, out_report);
    if (!VolumeStore::atomic_write_file(idx_path,
                                        reinterpret_cast<const uint8_t*>(idx_body.data()),
                                        idx_body.size())) {
        out_error = "Failed to write release index: " + idx_path;
        return false;
    }
    out_report.release_index_path = idx_path;

    // Zstd-compressed digest sidecar in meta_dir ("<manifest_rel_path>.md5.zst"). Written after
    // the manifest so a reader that finds it can always find the manifest it describes.
    //
    // Plaintext format is one "md5<TAB>path" per line, compressed with zstd so large 200k-file
    // release tables shrink dramatically while remaining readable by standard zstd tools.
    {
        const std::string md5_path =
            join_layout_path(meta_dir, md5_sidecar_rel_path(opts.path_layout, opts.version));
        if (!ensure_parent_dir(md5_path, out_error)) return false;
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
        if (!VolumeStore::atomic_write_file(md5_path, comp.data(), csize)) {
            out_error = "Failed to write the digest sidecar: " + md5_path;
            return false;
        }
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

    const bool has_zst_ext =
        path.size() >= 4 && path.compare(path.size() - 4, 4, ".zst") == 0;
    const bool has_zstd_magic =
        raw.size() >= 4 && raw[0] == 0x28u && raw[1] == 0xB5u && raw[2] == 0x2Fu && raw[3] == 0xFDu;

    std::string text;
    if (has_zst_ext || has_zstd_magic) {
        if (raw.empty() || !decompress_zstd_sidecar(raw, text)) return -1;
    } else {
        text.assign(reinterpret_cast<const char*>(raw.data()), raw.size());
    }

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
        out_chain.push_back(std::move(self));

        auto read_bases_for = [&](uint32_t version, std::vector<uint32_t>& out_bases) -> bool {
            const std::string rel = release_rel_path(layout, version);
            if (!meta_dir.empty() &&
                detail::read_index_base_versions(join_layout_path(meta_dir, rel), out_bases)) {
                return true;
            }
            return detail::read_index_base_versions(join_layout_path(dir, rel), out_bases);
        };
        auto manifest_of = [&](uint32_t version) {
            return join_layout_path(dir, manifest_rel_path(layout, version));
        };

        std::vector<uint32_t> pending;
        std::vector<uint32_t> visited{self_version};
        {
            std::vector<uint32_t> bases;
            if (read_bases_for(self_version, bases)) {
                for (uint32_t v : bases) pending.push_back(v);
            }
        }
        while (!pending.empty()) {
            const uint32_t version = pending.back();
            pending.pop_back();
            if (std::find(visited.begin(), visited.end(), version) != visited.end()) continue;
            visited.push_back(version);

            Manifest ancestor{};
            // A missing ancestor is skipped rather than fatal: the index records what a release
            // was built on, and a directory that has since been pruned of an old pack is still
            // a usable reuse source for everything else. The pack lookup would catch a genuine
            // dangling reference later.
            const std::string ancestor_path = manifest_of(version);
            if (!load_manifest_file(ancestor_path, ancestor)) continue;
            std::vector<uint32_t> ancestor_bases;
            if (read_bases_for(version, ancestor_bases)) {
                for (uint32_t v : ancestor_bases) pending.push_back(v);
            }
            // Marked after the successful load: an ancestor already in the chain from an earlier
            // --prev-manifest argument must not be added twice, but `visited` above is per-call
            // and cannot see across calls.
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

    // Version -> path. Both manifest forms share a directory, so a duplicate version is
    // resolved by preferring the delta one: its chunk locations are the newest, and a reuse
    // decision made from an older full manifest would miss where a chunk actually lives.
    std::map<uint32_t, std::string> manifests;
    std::vector<std::pair<std::string, std::string>> entries;
    std::string scan_err;
    if (!scan_layout_files(path_or_dir, layout.manifest, entries, scan_err)) {
        out_error = "Cannot scan manifest directory: " + path_or_dir;
        return false;
    }
    for (const auto& kv : entries) {
        uint32_t version = 0;
        if (!parse_manifest_rel_path(layout, kv.first, version)) continue;
        // A directory should hold one manifest per version; if it holds more, the first wins and
        // a re-pack is expected to have replaced it rather than added to it.
        manifests.emplace(version, kv.second);
    }
    if (manifests.empty()) {
        out_error = "No manifest matching '" + layout.manifest + "' found in " + path_or_dir;
        return false;
    }

    // The newest manifest in the directory, handed to the single-file path so the chain comes from
    // each release index's retained_versions rather than from whatever files happen to be lying
    // around.
    //
    // The recursion registers the path in `seen_paths` itself; marking it here as well would make
    // the check inside the recursive call see it as already loaded and skip it entirely.
    return load_previous_manifest_chain(manifests.rbegin()->second, out_chain, out_error, meta_dir,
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
