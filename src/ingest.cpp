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

std::string pack_file_path(const std::string& output_dir, uint8_t pack_kind,
                           uint32_t version, uint16_t vol_id) {
    return output_dir + "/" + pack_name_for(pack_kind, version, vol_id);
}

// Multi-volume staged CDN pack writer.
//
// Each volume is written to its own per-writer staging file and atomically renamed into place
// only after every volume passes its size and plan-bounds self-checks. On any failure path,
// closing cur_ofs_ first (declared after volumes_ and closed in ~PackWriter) guarantees every
// staging file is unlocked and removed cleanly, including on Windows.
class PackWriter {
public:
    struct Volume {
        std::unique_ptr<StagedArtifact> staged;
        uint16_t                        vol_id = 0;
        uint64_t                        size   = 0;
    };

    PackWriter(std::string output_dir, uint8_t pack_kind, uint32_t version, uint64_t max_pack_size)
        : output_dir_(std::move(output_dir)),
          pack_kind_(pack_kind),
          version_(version),
          max_pack_size_(max_pack_size) {}

    ~PackWriter() {
        if (cur_ofs_.is_open()) cur_ofs_.close();
    }

    PackWriter(const PackWriter&)            = delete;
    PackWriter& operator=(const PackWriter&) = delete;

    bool write_chunk(const uint8_t* data, uint32_t comp_len,
                     uint16_t& out_vol_id, uint64_t& out_offset,
                     std::string& out_error) {
        // Roll to the next volume before writing if appending this chunk would exceed
        // max_pack_size. An empty volume (cur_offset_ == 0) always accepts a single oversized
        // chunk so a chunk larger than max_pack_size occupies its own volume instead of looping.
        if (!open_) {
            if (!open_next_volume(out_error)) return false;
        } else if (cur_offset_ > 0 && max_pack_size_ > 0 &&
                   (comp_len > max_pack_size_ || cur_offset_ > max_pack_size_ - comp_len)) {
            if (!open_next_volume(out_error)) return false;
        }

        out_vol_id = volumes_.back().vol_id;
        out_offset = cur_offset_;
        if (comp_len > 0) {
            cur_ofs_.write(reinterpret_cast<const char*>(data),
                           static_cast<std::streamsize>(comp_len));
            if (!cur_ofs_) {
                out_error = "Failed to write CDN pack volume: " + volumes_.back().staged->final_path;
                return false;
            }
        }
        cur_offset_ += comp_len;
        volumes_.back().size = cur_offset_;
        return true;
    }

    // Flushes and closes the active stream without creating a dummy volume when empty.
    bool close_stream(std::string& out_error) {
        if (!open_) return true;
        cur_ofs_.flush();
        if (!cur_ofs_) {
            out_error = "Failed to flush CDN pack volume: " + volumes_.back().staged->final_path;
            cur_ofs_.close();
            open_ = false;
            return false;
        }
        cur_ofs_.close();
        open_ = false;
        return true;
    }

    // Closes the active stream and ensures volume 0 exists even when zero bytes were written.
    bool finish(std::string& out_error) {
        if (volumes_.empty()) {
            if (!open_next_volume(out_error)) return false;
        }
        return close_stream(out_error);
    }

    // Appends the bytes of a single-volume tail staging file onto this writer's active last volume.
    bool append_file_to_current_volume(const std::string& src_stage_path,
                                       uint64_t expected_bytes,
                                       std::string& out_error) {
        if (!open_ || volumes_.empty()) {
            out_error = "PackWriter has no open volume to append tail bytes into";
            return false;
        }
        std::ifstream in(fsutf8::path_from_utf8(src_stage_path), std::ios::binary);
        if (!in) {
            out_error = "Failed to reopen tail staging volume: " + src_stage_path;
            return false;
        }
        std::vector<char> buf(1u << 20);
        uint64_t copied = 0;
        while (true) {
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const std::streamsize got = in.gcount();
            if (got <= 0) break;
            cur_ofs_.write(buf.data(), got);
            if (!cur_ofs_) {
                out_error = "Failed to append tail bytes to " + volumes_.back().staged->final_path;
                return false;
            }
            copied += static_cast<uint64_t>(got);
        }
        if (in.bad() || copied != expected_bytes) {
            out_error = "Failed to read complete tail staging volume: " + src_stage_path;
            return false;
        }
        cur_offset_ += copied;
        volumes_.back().size = cur_offset_;
        return true;
    }

    // Zero-copy adoption: takes ownership of every staged volume from `tail` and assigns them
    // consecutive volume IDs starting at `out_vol_offset = volumes_.size()`.
    bool adopt_volumes_zero_copy(PackWriter& tail, uint16_t& out_vol_offset,
                                 std::string& out_error) {
        if (!close_stream(out_error)) return false;
        if (!tail.close_stream(out_error)) return false;
        const size_t base_idx = volumes_.size();
        const size_t total    = base_idx + tail.volumes_.size();
        if (total > static_cast<size_t>(std::numeric_limits<uint16_t>::max()) + 1u) {
            out_error = "Total pack volume count exceeds 65536 (uint16_t vol_id limit)";
            return false;
        }
        out_vol_offset = static_cast<uint16_t>(base_idx);
        for (size_t j = 0; j < tail.volumes_.size(); ++j) {
            Volume v = std::move(tail.volumes_[j]);
            const uint16_t new_vid = static_cast<uint16_t>(base_idx + j);
            v.vol_id = new_vid;
            // Deliberate decoupling: v.staged->stage_path keeps the temporary path created under
            // tail's original 0-based volume id so zero bytes are copied or renamed twice.
            // commit_all() performs the renumbering in one atomic_replace_file(stage_path,
            // final_path), and ~StagedArtifact() always cleans up via stage_path directly — never
            // infer stage_path from final_path.
            v.staged->final_path = pack_file_path(output_dir_, pack_kind_, version_, new_vid);
            volumes_.push_back(std::move(v));
        }
        tail.volumes_.clear();
        return true;
    }

    // Removes all staged volumes owned by this writer (e.g. after a tail volume was appended).
    void discard_all() {
        if (cur_ofs_.is_open()) cur_ofs_.close();
        open_ = false;
        volumes_.clear();
    }

    bool verify_volumes(uint64_t expected_total_bytes, std::string& out_error) const {
        uint64_t sum = 0;
        std::error_code ec;
        for (const auto& v : volumes_) {
            const uint64_t actual =
                static_cast<uint64_t>(fs::file_size(fsutf8::path_from_utf8(v.staged->stage_path), ec));
            if (ec || actual != v.size) {
                out_error = "Pack volume self-check failed for " + v.staged->final_path +
                            ": expected " + std::to_string(v.size) + " bytes, on disk " +
                            (ec ? std::string("unreadable") : std::to_string(actual));
                return false;
            }
            sum += v.size;
        }
        if (sum != expected_total_bytes) {
            out_error = "Pack volume self-check failed: volumes total " + std::to_string(sum) +
                        " bytes but report expects " + std::to_string(expected_total_bytes);
            return false;
        }
        return true;
    }

    bool check_plan_bounds(const std::map<uint32_t, std::vector<DownloadPlanEntry>>& plan,
                           bool must_be_self_contained,
                           std::string& out_error) const {
        for (const auto& kv : plan) {
            for (const auto& dp : kv.second) {
                const bool is_ours = (dp.remote_pack_kind == pack_kind_ &&
                                      dp.remote_pack_id == version_);
                if (!is_ours) {
                    if (must_be_self_contained) {
                        out_error = "Base manifest references a foreign pack";
                        return false;
                    }
                    continue;
                }
                if (dp.remote_vol_id >= volumes_.size()) {
                    out_error = "Manifest references out-of-range volume " +
                                std::to_string(dp.remote_vol_id) + " (only " +
                                std::to_string(volumes_.size()) + " volume(s) written)";
                    return false;
                }
                const uint64_t vol_sz = volumes_[dp.remote_vol_id].size;
                if (dp.comp_len > vol_sz || dp.remote_offset > vol_sz - dp.comp_len) {
                    out_error = "Manifest references bytes outside pack volume " +
                                std::to_string(dp.remote_vol_id) + ": chunk at " +
                                std::to_string(dp.remote_offset) + "+" +
                                std::to_string(dp.comp_len) + " but volume holds " +
                                std::to_string(vol_sz) + " bytes";
                    return false;
                }
            }
        }
        return true;
    }

    bool commit_all(std::string& out_error) {
        if (!close_stream(out_error)) return false;
        for (auto& v : volumes_) {
            if (!commit_artifact(*v.staged, out_error)) return false;
        }
        return true;
    }

    // Removes leftover volumes from a larger previous attempt of the same version so re-packing
    // leaves the output directory as if the earlier attempt had never existed. Call only after
    // the new manifest is committed so a failure mid-run still leaves the previous release intact.
    void prune_stale_volumes() const {
        std::error_code ec;
        fs::directory_iterator it(fsutf8::path_from_utf8(output_dir_), ec), end;
        if (ec) return;
        for (; it != end; it.increment(ec)) {
            if (ec) break;
            if (!it->is_regular_file(ec)) continue;
            uint8_t kind = 0;
            uint32_t ver = 0;
            uint16_t vid = 0;
            const std::string name = fsutf8::utf8_from_path(it->path().filename());
            if (!parse_pack_name(name, kind, ver, vid)) continue;
            if (kind == pack_kind_ && ver == version_ && vid >= volumes_.size()) {
                fs::remove(it->path(), ec);
            }
        }
    }

    size_t volume_count() const { return volumes_.size(); }
    uint64_t last_volume_size() const { return volumes_.empty() ? 0 : volumes_.back().size; }
    uint64_t volume_size(size_t idx) const { return volumes_[idx].size; }
    const std::string& stage_path(size_t idx) const { return volumes_[idx].staged->stage_path; }

    void populate_report(IngestReport& report) const {
        report.pack_paths.clear();
        report.pack_vols.clear();
        report.pack_paths.reserve(volumes_.size());
        report.pack_vols.reserve(volumes_.size());
        report.published_volumes.clear();
        report.published_volumes.reserve(volumes_.size());
        report.published_pack_bytes = 0;
        for (const auto& v : volumes_) {
            report.pack_paths.push_back(v.staged->final_path);
            report.pack_vols.push_back(v.vol_id);
            std::string name = v.staged->final_path;
            const size_t sep = name.find_last_of("/\\");
            if (sep != std::string::npos) name.erase(0, sep + 1u);
            report.published_volumes.push_back(
                IngestReport::PublishedVolume{v.vol_id, std::move(name), v.size});
            report.published_pack_bytes += v.size;
        }
        report.pack_path = report.pack_paths.empty() ? std::string{} : report.pack_paths.front();
    }

private:
    bool open_next_volume(std::string& out_error) {
        if (!close_stream(out_error)) return false;
        const size_t next_idx = volumes_.size();
        if (next_idx > static_cast<size_t>(std::numeric_limits<uint16_t>::max())) {
            out_error = "Pack volume count exceeds 65536 (uint16_t vol_id limit)";
            return false;
        }
        const uint16_t vid = static_cast<uint16_t>(next_idx);
        auto staged = std::make_unique<StagedArtifact>();
        staged->final_path = pack_file_path(output_dir_, pack_kind_, version_, vid);
        staged->stage_path = VolumeStore::staging_path_for(staged->final_path);

        cur_ofs_.open(fsutf8::path_from_utf8(staged->stage_path),
                      std::ios::binary | std::ios::trunc);
        if (!cur_ofs_) {
            out_error = "Failed to open CDN pack volume for writing: " + staged->final_path;
            return false;
        }
        Volume v{};
        v.staged = std::move(staged);
        v.vol_id = vid;
        v.size   = 0;
        volumes_.push_back(std::move(v));
        cur_offset_ = 0;
        open_       = true;
        return true;
    }

    std::string         output_dir_;
    uint8_t             pack_kind_ = kPackKindDelta;
    uint32_t            version_   = 0;
    uint64_t            max_pack_size_ = 0;
    std::vector<Volume> volumes_;
    // Declared after volumes_ so cur_ofs_ is destroyed first, releasing Windows file locks before
    // ~StagedArtifact unlinks any uncommitted staging files.
    std::ofstream       cur_ofs_;
    uint64_t            cur_offset_ = 0;
    bool                open_       = false;
};

std::string manifest_file_path(const std::string& output_dir, uint32_t version) {
    std::ostringstream oss;
    oss << output_dir << "/manifest_v" << std::setw(4) << std::setfill('0') << version << ".bin";
    return oss.str();
}

std::string release_index_path(const std::string& output_dir, uint32_t version) {
    std::ostringstream oss;
    oss << output_dir << "/release_v" << std::setw(4) << std::setfill('0') << version << ".json";
    return oss.str();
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
std::map<std::pair<uint32_t, uint32_t>, PatchOnDisk> scan_patches(const std::string& dir) {
    std::map<std::pair<uint32_t, uint32_t>, PatchOnDisk> out;
    std::error_code ec;
    const auto root = fsutf8::path_from_utf8(dir);
    if (!fs::is_directory(root, ec)) return out;
    for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const std::string name = fsutf8::utf8_from_path(it->path().filename());
        uint32_t f = 0, t = 0, pid = 0;
        if (!parse_patch_name(name, f, t, pid)) continue;
        auto key = std::make_pair(f, t);
        auto existing = out.find(key);
        if (existing == out.end() || pid > existing->second.patch_id) {
            out[key] = PatchOnDisk{f, t, pid, fsutf8::utf8_from_path(it->path())};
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
    // Build historical chunk lookup from previous manifests
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> known_chunks;
    const uint8_t target_pack_kind =
        opts.pack_mode == PackMode::Base ? kPackKindBase : kPackKindDelta;
    for (const auto& pm : opts.previous_manifests) {
        // Re-packing the same version acts as if its previous attempt did not exist: this run
        // overwrites pack_v<version> and manifest_v<version>, so nothing from that earlier build
        // may be reused or treated as a predecessor.
        if (pm.version == opts.version) continue;
        // salt_id 0 means "unspecified" (manifests built by hand or by tooling).
        // A real mismatch means no chunk_id can ever match: the delta pack would
        // silently become a full baseline, so require an explicit opt-in.
        if (pm.salt_id != 0 && pm.salt_id != opts.salt_id && !opts.allow_salt_change) {
            out_error = "salt_id mismatch: previous manifest v" + std::to_string(pm.version) +
                        " uses salt_id=" + std::to_string(pm.salt_id) + " but this pack uses salt_id=" +
                        std::to_string(opts.salt_id) +
                        "; chunk reuse would be zero (pass allow_salt_change to override)";
            return false;
        }
        bool collides = false;
        pm.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
            if (dp.remote_pack_kind == target_pack_kind && dp.remote_pack_id == opts.version) {
                collides = true;
            }
            known_chunks[dp.chunk_id] = dp;
        });
        if (collides) {
            out_error = "Previous manifest v" + std::to_string(pm.version) +
                        " locates chunks in " +
                        std::string(target_pack_kind == kPackKindBase ? "base" : "delta") +
                        " pack for version " + std::to_string(opts.version) +
                        ", which this run overwrites; use a new version instead";
            return false;
        }
    }

    // Entries of the newest previous manifest, so an unchanged file can be carried over
    // instead of re-read. Best-effort by design: a missing key, a missing sidecar or a file
    // the previous release does not have all just mean "not reusable", and the file takes the
    // normal path. Nothing here can make the run produce a wrong manifest - the entries that
    // are reused come from a release that was already published and are copied verbatim,
    // chunk ids included.
    if (!opts.expected_md5.empty() && !opts.previous_manifests.empty()) {
        // Newest predecessor wins (never this version itself, whose previous attempt is being
        // replaced): a path present in several manifests resolves to the most recent, which is
        // the one its digest was recorded against.
        const Manifest* newest = nullptr;
        for (const auto& pm : opts.previous_manifests) {
            if (pm.version == opts.version) continue;
            if (newest == nullptr || pm.version > newest->version) newest = &pm;
        }
        if (newest != nullptr) {
            prev_salt_id    = newest->salt_id;
            prev_salt_known = true;
            for (const auto& env : newest->envelopes) {
                const auto kit = opts.envelope_keys.find(env.key_id);
                if (kit == opts.envelope_keys.end()) continue; // no key: entries unreadable
                std::vector<FileEntry> entries;
                if (!open_envelope(env, kit->second,
                                   "v" + std::to_string(newest->version) + ":key" +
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

    // One release publishes exactly one manifest and one or more pack volumes into --out.
    // Base packs every chunk of the version (self-contained, becomes the baseline); Delta packs
    // only the chunks no earlier version published.
    const bool base_mode  = opts.pack_mode == PackMode::Base;
    const bool want_base  = base_mode;
    const bool want_delta = !base_mode;

    // The manifest that names this release; kept staged until every pack volume is published.
    StagedArtifact entry_artifact{};
    // Tail clustering for the full pack (layout only).
    //
    // A rebased full pack is self-contained, so a new install reads it front to back. An
    // online client coming from the previous release only misses the chunks that appeared
    // since then; laying those out contiguously at the end turns its update into a couple
    // of ranges instead of many scattered ones. The cluster is derived from --prev-manifest,
    // so there is no new option, no client change and no runtime dependency on old packs.
    //
    // Only the *newest* previous manifest is used, not the whole known_chunks map: a chunk
    // that existed long ago, was dropped and then came back is absent from the previous
    // version, hence absent from its clients, so it belongs in the tail as well.
    std::unordered_set<Hash32, Hash32Hash> prev_tip_chunks;
    if (want_base && !opts.previous_manifests.empty()) {
        // Several manifests may name the same tip version (a re-packed one, or a caller that
        // passed more than one). Taking only the first would cluster just that file's chunks and
        // scatter the rest into the tail, so collect every manifest of the tip version.
        uint32_t tip_version = 0;
        bool have_tip = false;
        for (const auto& pm : opts.previous_manifests) {
            // Skip this version itself: re-packing treats the previous attempt as absent, so
            // tail clustering stays aligned with the real predecessor clients upgrade from.
            if (pm.version == opts.version) continue;
            if (!have_tip || pm.version > tip_version) {
                tip_version = pm.version;
                have_tip    = true;
            }
        }
        if (have_tip) {
            for (const auto& pm : opts.previous_manifests) {
                if (pm.version != tip_version) continue;
                pm.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
                    prev_tip_chunks.insert(dp.chunk_id);
                });
            }
        }
    }
    const bool tail_clustering = want_base && !prev_tip_chunks.empty();

    PackWriter delta_writer(opts.output_dir, kPackKindDelta, opts.version, opts.max_pack_size);
    PackWriter full_writer(opts.output_dir, kPackKindBase, opts.version, opts.max_pack_size);
    PackWriter full_tail_writer(opts.output_dir, kPackKindBase, opts.version, opts.max_pack_size);

    FastCdcChunker chunker(opts.cdc_config);
    Manifest delta_manifest{};
    Manifest full_manifest{};
    delta_manifest.version = opts.version;
    delta_manifest.salt_id = opts.salt_id;
    full_manifest.version  = opts.version;
    full_manifest.salt_id  = opts.salt_id;

    // Group FileEntries by envelope key_id (ordered map for deterministic envelope ordering)
    std::map<uint32_t, std::vector<FileEntry>> env_groups;
    // Chunks emitted by this run, so a chunk shared by several files is written once.
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> emitted;
    // Tail entries are collected with volume IDs and offsets relative to full_tail_writer, then
    // either appended into full_writer's last volume or adopted zero-copy as volumes k, k+1, ...
    std::map<uint32_t, std::vector<DownloadPlanEntry>> full_tail_plan;

    // Plan tables under construction, split the same way. A chunk is routed to the bucket of the
    // key_id whose envelope will carry it, which is the same key_id that derived its content key.
    std::map<uint32_t, std::vector<DownloadPlanEntry>> delta_plan;
    std::map<uint32_t, std::vector<DownloadPlanEntry>> full_plan;

    // Every file is chunked first; envelopes are sealed afterwards because the v2
    // envelope stores a download_plan index per chunk, so the plans must be complete.
    std::vector<PendingFile> pending_files;

    // 4-6 concurrent reads by default: enough to hide a user-mode file system's per-file
    // round trips (measured on 20k small files: 1 reader 15.6 s, 2 -> 9.8, 3 -> 8.9, 4 ->
    // 8.7, 6 -> 8.5, 8 -> 9.2, so the curve flattens at 4-6 and more only adds contention).
    size_t reader_count = std::max(4u, std::min(6u, std::thread::hardware_concurrency()));
    if (opts.read_threads != 0) {
        reader_count = std::max(1u, std::min(64u, opts.read_threads));
    }

    // Classify BEFORE the prefetcher starts.
    //
    // The resolver reads only the virtual path, so its answer does not depend on file content -
    // which means the excluded files never have to be read at all. Doing it up front is also the
    // only correct option: the reader's backpressure is "at most readers_ files ahead of what
    // take() consumed", and a file the caller never takes leaves that count behind. One skipped
    // file made the window shrink; `readers` of them parked every worker - and a "skip()" that
    // just released the slot raced the worker still writing into it.
    std::vector<detail::InputFile> reads;
    std::vector<std::vector<std::string>> read_tags;
    reads.reserve(files.size());
    read_tags.reserve(files.size());
    for (size_t fi = 0; fi < files.size(); ++fi) {
        std::vector<std::string> tags;
        if (opts.tag_resolver && !opts.tag_resolver(files[fi].vpath, tags)) {
            // Excluded by the packager. Count it as handled so the ratio stays honest.
            ++files_done;
            bytes_done += files[fi].bytes;
            publish_progress(files[fi].vpath);
            continue;
        }
        if (tags.empty()) tags.push_back(opts.default_tag);
        reads.push_back(files[fi]);
        read_tags.push_back(std::move(tags));
    }

    // Carry-over pass, before any read starts: a file whose digest matches the previous release
    // and whose previous entries are still reusable is copied straight into this run instead of
    // being opened. This has to happen before FilePrefetcher is constructed, because the
    // prefetcher starts pulling bytes for the whole list as soon as it exists - deciding late
    // would still pay for the read it was meant to avoid.
    //
    // Rejection is silent and falls through to the normal path: the digest is a hint, and
    // anything unusual simply means "pack it properly". Five conditions have to hold, and every
    // one of them protects against publishing an entry a client cannot use:
    //
    //   * the caller declared a digest and the previous release recorded the same one;
    //   * a previous entry for the path exists at all;
    //   * it came from the SAME key_id - chunk ids are sealed per envelope key, so a file that
    //     moved between envelopes has unrelated chunk ids in the new one;
    //   * the salt is unchanged - chunk ids are derived from it too;
    //   * the run is Delta. A Base pack is self-contained by contract (retain deletes every
    //     earlier pack as soon as it lands), so nothing in it may reference an older pack id;
    //   * the transform, if any, is asserted unchanged by the caller.
    if (!prev_files.empty() && !opts.previous_md5.empty() && !want_base) {
        const bool salt_matches = !prev_salt_known || prev_salt_id == 0 ||
                                  prev_salt_id == opts.salt_id;
        // Rows already added to a plan by this pass. The normal chunk loop below tracks its own
        // set (`emitted`), which cannot see these, so a changed file sharing a chunk with a
        // carried one would otherwise append a second row for the same chunk_id - and plan_pos
        // would make the two files disagree about which row is theirs.
        std::unordered_map<uint32_t, std::unordered_set<Hash32, Hash32Hash>> delta_plan_seen;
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

            // All of these have to line up; see the note above for why each one matters.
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
            // The entry is copied verbatim - same chunk ids, same raw offsets - so the new
            // manifest points at the bytes the old pack already holds. Its tags are replaced
            // by this run's, because the tag table is this release's decision.
            FileEntry carried = have->second.entry;
            carried.tags      = std::move(read_tags[i]);
            const uint64_t bytes = carried.raw_size;

            // Every chunk has to resolve before anything is recorded. Checking first and writing
            // second is what makes the failure path a no-op: an earlier version inserted rows as
            // it went and tried to undo them, which could erase a chunk a *previous* carried file
            // also depended on (their shared row was already in `seen`), corrupting a file that
            // had nothing to do with this one.
            bool plan_ok = true;
            for (const auto& c : carried.chunks) {
                if (known_chunks.find(c.chunk_id) == known_chunks.end()) {
                    // Should not happen: the entry came from the release those locations came
                    // from. Falling back to a real pack is the safe answer if it ever does.
                    plan_ok = false;
                    break;
                }
            }
            if (!plan_ok) {
                remaining.push_back(std::move(reads[i]));
                remaining_tags.push_back(std::move(read_tags[i]));
                continue;
            }

            // Commit: the entries name their chunks by plan_pos, so this run's plan has to
            // contain them even though nothing was written.
            publish_md5[vpath] = want->second;
            auto& plan = delta_plan[carried_key_id];
            auto& seen = delta_plan_seen[carried_key_id];
            for (const auto& c : carried.chunks) {
                if (seen.insert(c.chunk_id).second) plan.push_back(known_chunks.at(c.chunk_id));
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
        // Hand the rows this pass added to the normal loop, so a changed file sharing a chunk
        // with a carried one reuses the existing row instead of appending a duplicate.
        for (auto& kv : delta_plan_seen) {
            for (const Hash32& id : kv.second) emitted.emplace(id, DownloadPlanEntry{});
        }
    }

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
        // Sorted and de-duplicated here rather than trusting the caller: the tag table
        // and the file's index list must not depend on the order the resolver used.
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
        // Derived once per file from the envelope key it will be sealed under; a reader
        // recomputes the same value from the envelope, so it is never published.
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

                // One content key per envelope key_id, derived from that envelope key: the
                // client can rebuild it after opening the envelope, so the manifest never
                // stores a per-chunk key.
                MleEncryptedChunk mle = mle_encrypt_chunk(content_key, chunk_salt,
                                                         cr.payload.data(), cr.payload.size());

                ChunkRef cref{};
                cref.chunk_id   = mle.chunk_id;
                cref.raw_offset = raw_off;
                cref.raw_len    = static_cast<uint32_t>(len);
                cref.comp_len   = static_cast<uint32_t>(mle.ciphertext.size());
                cref.flags      = cr.flags;
                fe.chunks.push_back(cref);

                // Deduplicate within this run, then route to the delta and/or full pack.
                if (emitted.find(mle.chunk_id) != emitted.end()) {
                    out_report.reused_chunks++;
                    return true;
                }
                const auto comp_len = static_cast<uint32_t>(mle.ciphertext.size());
                DownloadPlanEntry full_dp{};
                if (want_base) {
                    // Every chunk of this version goes into the self-contained pack,
                    // regardless of whether an older version already published it. What
                    // changes with a previous manifest is only *where*: the previous
                    // version's chunks stay in front, everything new lands in the tail.
                    const bool in_prev_tip = prev_tip_chunks.find(mle.chunk_id) !=
                                             prev_tip_chunks.end();
                    full_dp.chunk_id         = mle.chunk_id;
                    full_dp.remote_pack_id   = opts.version;
                    full_dp.remote_pack_kind = kPackKindBase;
                    full_dp.comp_len         = comp_len;

                    if (!tail_clustering || in_prev_tip) {
                        if (!full_writer.write_chunk(mle.ciphertext.data(), comp_len,
                                                     full_dp.remote_vol_id, full_dp.remote_offset,
                                                     write_err)) {
                            return false;
                        }
                        full_plan[key_id].push_back(full_dp);
                    } else {
                        if (!full_tail_writer.write_chunk(mle.ciphertext.data(), comp_len,
                                                          full_dp.remote_vol_id,
                                                          full_dp.remote_offset, write_err)) {
                            return false;
                        }
                        full_tail_plan[key_id].push_back(full_dp);
                    }
                    out_report.new_pack_bytes += comp_len;
                    out_report.new_unique_chunks++;
                }
                if (want_delta) {
                    auto hist_it = known_chunks.find(mle.chunk_id);
                    if (hist_it != known_chunks.end()) {
                        out_report.reused_chunks++;
                        delta_plan[key_id].push_back(hist_it->second);
                    } else {
                        DownloadPlanEntry dp{};
                        dp.chunk_id         = mle.chunk_id;
                        dp.remote_pack_id   = opts.version;
                        dp.remote_pack_kind = kPackKindDelta;
                        dp.comp_len         = comp_len;

                        if (!delta_writer.write_chunk(mle.ciphertext.data(), comp_len,
                                                      dp.remote_vol_id, dp.remote_offset,
                                                      write_err)) {
                            return false;
                        }

                        out_report.new_unique_chunks++;
                        out_report.new_pack_bytes += comp_len;
                        known_chunks[mle.chunk_id] = dp;
                        delta_plan[key_id].push_back(dp);
                    }
                }
                emitted.emplace(mle.chunk_id, full_dp);
                return true;
        };

        // The bytes arrive pre-read (see FilePrefetcher); chunking and emission stay on this
        // thread and in file order, so two runs over the same input still produce identical
        // pack bytes and identical manifests.
        std::vector<uint8_t> content;
        std::string read_error;
        if (!prefetcher.take(fi, content, read_error)) {
            // A whitelisted path that cannot be opened is nearly always a typo or a missing
            // sync, so label it as such instead of a generic read failure.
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
            // A file that was read can only carry a digest forward if the caller declared one;
            // computing an MD5 here would be a second pass over every byte, to feed a hint the
            // next run may not even be able to use.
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
    if (want_delta) {
        if (!delta_writer.finish(out_error)) return false;
        if (!delta_writer.verify_volumes(out_report.new_pack_bytes, out_error)) return false;
        if (!delta_writer.check_plan_bounds(delta_plan, false, out_error)) return false;
    }
    if (want_base) {
        // Join front and tail sections when tail_clustering is active:
        // - If the tail fits inside front's last volume (single tail volume and combined size <=
        //   max_pack_size, or max_pack_size == 0), append its bytes and rebase offsets.
        // - Otherwise adopt the tail's staged volumes zero-copy as volumes k, k+1, ... and shift
        //   remote_vol_id in full_tail_plan by k.
        if (tail_clustering) {
            if (!full_tail_writer.close_stream(out_error)) return false;
            if (full_tail_writer.volume_count() > 0) {
                const size_t front_vols = full_writer.volume_count();
                const uint64_t front_last = front_vols > 0 ? full_writer.last_volume_size() : 0;
                const uint64_t tail_v0_size = full_tail_writer.volume_size(0);
                const bool fits_in_front_last =
                    front_vols > 0 && full_tail_writer.volume_count() == 1 &&
                    (opts.max_pack_size == 0 ||
                     (front_last <= opts.max_pack_size &&
                      tail_v0_size <= opts.max_pack_size - front_last));
                if (fits_in_front_last) {
                    if (!full_writer.append_file_to_current_volume(full_tail_writer.stage_path(0),
                                                                   tail_v0_size, out_error)) {
                        return false;
                    }
                    const uint16_t target_vol = static_cast<uint16_t>(front_vols - 1);
                    for (auto& kvtail : full_tail_plan) {
                        for (auto& dp : kvtail.second) {
                            dp.remote_vol_id  = target_vol;
                            dp.remote_offset += front_last;
                            full_plan[kvtail.first].push_back(dp);
                        }
                    }
                    full_tail_writer.discard_all();
                } else {
                    uint16_t vol_offset = 0;
                    if (!full_writer.adopt_volumes_zero_copy(full_tail_writer, vol_offset,
                                                             out_error)) {
                        return false;
                    }
                    for (auto& kvtail : full_tail_plan) {
                        for (auto& dp : kvtail.second) {
                            dp.remote_vol_id = static_cast<uint16_t>(dp.remote_vol_id + vol_offset);
                            full_plan[kvtail.first].push_back(dp);
                        }
                    }
                }
            }
        }
        if (!full_writer.finish(out_error)) return false;
        if (!full_writer.verify_volumes(out_report.new_pack_bytes, out_error)) return false;
        if (!full_writer.check_plan_bounds(full_plan, true, out_error)) return false;
    }

    // Both plans are complete now, so the pre bit is applied in one linear sweep each. Doing it
    // any earlier would have to re-scan a growing plan per chunk.

    {
        // Group the chunked files by envelope key_id (ordered map keeps envelope order
        // deterministic). The v2 envelope addresses chunks by their download_plan index,
        // so a chunk can only be sealed into a plan that actually contains it.
        for (auto& pf : pending_files) {
            env_groups[pf.key_id].push_back(std::move(pf.entry));
        }

        // Compressing and sealing every envelope is the last long phase; tell the front-end
        // the ratio is about to stop moving so it can say what is happening.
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

        // Seal each tiered envelope with version-bound AAD ("v<ver>:key<id>").
        //
        // The v2 envelope addresses every chunk by its download_plan index, so which plan
        // to seal against matters: a delta plan may locate a chunk in a historical pack,
        // while a full plan is self-contained. Neither output can borrow the other's
        // envelope any more, so each manifest is sealed against its own plan.
        // Canonical digests come from the same groups that are about to be sealed, so the released
        // number describes exactly what this manifest will serve. Empty groups are skipped: an
        // envelope with no files has nothing to describe, and the runtime reaches the same
        // conclusion by dropping key_ids whose published file count reaches zero.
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

            if (want_delta) {
                ManifestEnvelope sealed = seal_envelope(kid, aad, env_key, kv.second,
                                                        delta_plan[kid], opts.compression_level);
                if (sealed.cipher_blob.empty()) {
                    out_error = "Delta manifest cannot describe the files of key_id=" +
                                std::to_string(kid) +
                                " (chunk missing from its download plan or payload too large)";
                    return false;
                }
                delta_manifest.envelopes.push_back(std::move(sealed));
            }
            if (want_base) {
                ManifestEnvelope sealed = seal_envelope(kid, aad, env_key, kv.second,
                                                        full_plan[kid], opts.compression_level);
                if (sealed.cipher_blob.empty()) {
                    out_error = "Full manifest cannot describe the files of key_id=" +
                                std::to_string(kid) +
                                " (chunk missing from its download plan or payload too large)";
                    return false;
                }
                full_manifest.envelopes.push_back(std::move(sealed));
            }
        }

        // Exactly one manifest is published per run, under the same plain name in both modes:
        // Base describes the whole version, Delta describes the new chunks plus the historical
        // packs it still references.
        const std::string man_path = manifest_file_path(opts.output_dir, opts.version);
        entry_artifact.final_path = man_path;
        // The store's own staging-name helper, not "<final>.tmp": that fixed name collides when two
        // packers run against one output directory, and on Windows a leftover ".tmp" from a crash
        // makes the next run write into a file something else may still hold open.
        entry_artifact.stage_path = casvfs::VolumeStore::staging_path_for(man_path);
        if (!save_manifest_file(entry_artifact.stage_path,
                                want_delta ? delta_manifest : full_manifest)) {
            out_error = "Failed to write manifest: " + man_path;
            return false;
        }
        out_report.manifest_path = man_path;
        if (want_base) full_writer.populate_report(out_report);
        else           delta_writer.populate_report(out_report);
        out_report.pack_kind = want_base ? "base" : "delta";
    }

    // Publish in dependency order: all pack volumes first, then the manifest that points into them.
    // Until these renames happen nothing above is visible, so every failure path so far leaves the
    // previous release exactly as it was instead of truncated volumes in its place.
    if (want_delta && !delta_writer.commit_all(out_error)) return false;
    if (want_base && !full_writer.commit_all(out_error)) return false;
    if (!commit_artifact(entry_artifact, out_error)) return false;
    if (want_delta) delta_writer.prune_stale_volumes();
    if (want_base)  full_writer.prune_stale_volumes();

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

    // A base release records itself as the baseline in meta_dir so later "delta only" builds and
    // retention tooling have one place to read it from without uploading metadata to the CDN.
    if (base_mode) {
        std::ostringstream bj;
        bj << "{\n"
           << "  \"base_version\": " << opts.version << ",\n"
           << "  \"salt_id\": " << opts.salt_id << ",\n"
           << "  \"chunking\": {\"min\": " << opts.cdc_config.min_size
           << ", \"avg\": " << opts.cdc_config.avg_size
           << ", \"max\": " << opts.cdc_config.max_size << "},\n"
           << "  \"manifest\": \"" << detail::json_escape(detail::file_name_of(out_report.manifest_path)) << "\",\n"
           << "  \"pack_kind\": \"base\",\n"
           << "  \"pack\": \"" << detail::json_escape(detail::file_name_of(out_report.pack_path)) << "\",\n"
           << "  \"packs\": [";
        for (size_t i = 0; i < out_report.pack_paths.size(); ++i) {
            if (i > 0) bj << ", ";
            bj << "\"" << detail::json_escape(detail::file_name_of(out_report.pack_paths[i])) << "\"";
        }
        bj << "],\n"
           << "  \"pack_bytes\": " << out_report.new_pack_bytes << ",\n"
           << "  \"chunks\": " << out_report.new_unique_chunks << ",\n"
           << "  \"content_hash\": \"" << to_hex(out_report.content_hash) << "\",\n"
           << "  \"envelope_content_hashes\": {";
        {
            bool first_hash = true;
            for (const auto& hk : out_report.envelope_content_hashes) {
                if (!first_hash) bj << ", ";
                first_hash = false;
                bj << "\"" << hk.first << "\": \"" << to_hex(hk.second) << "\"";
            }
        }
        bj << "}\n}\n";
        const std::string base_path = meta_dir + "/base.json";
        const std::string body = bj.str();
        if (!VolumeStore::atomic_write_file(base_path,
                                            reinterpret_cast<const uint8_t*>(body.data()),
                                            body.size())) {
            out_error = "Failed to write the base index: " + base_path;
            return false;
        }
        out_report.base_index_path = base_path;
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
    if (opts.auto_patch && !opts.previous_manifests.empty()) {
        // The predecessor is the *newest* previous version below this one. Anything newer is a
        // re-pack of a later release and diffing against it would produce a patch no client can
        // apply in sequence.
        const Manifest* prev_tip = nullptr;
        for (const auto& pm : opts.previous_manifests) {
            if (pm.version >= opts.version) continue;
            if (prev_tip == nullptr || pm.version > prev_tip->version) prev_tip = &pm;
        }

        if (prev_tip != nullptr) {
            const std::string prev_path =
                manifest_file_path(opts.output_dir, prev_tip->version);
            const std::string cur_path = out_report.manifest_path;

            // An unchanged file table needs no patch: build_patch_between would happily emit one
            // with zero files, and a client would download it to discover there is nothing to do.
            // Skipping keeps the chain honest - the step simply does not exist, and the chain
            // collector treats that gap the way it treats any other.
            const std::vector<uint8_t> prev_bytes = slurp(prev_path);
            const std::vector<uint8_t> cur_bytes  = slurp(cur_path);
            const bool identical = !prev_bytes.empty() && prev_bytes == cur_bytes;

            if (!identical) {
                uint32_t pid = opts.patch_id;
                if (pid == 0) {
                    const auto existing = scan_patches(opts.output_dir);
                    const auto it = existing.find({prev_tip->version, opts.version});
                    pid = it == existing.end() ? 1u : it->second.patch_id + 1;
                }

                PatchBuildOptions po{};
                po.from_manifest  = prev_path;
                po.to_manifest    = cur_path;
                po.output_dir     = opts.output_dir;
                po.patch_id       = pid;
                po.keys           = opts.envelope_keys;
                po.compression_level = opts.compression_level;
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
                } else if (!built) {
                    // Not fatal: a release without a patch is a release whose clients fetch the
                    // full manifest. Failing the pack over it would trade a bandwidth problem for
                    // an availability one.
                    out_error.clear();
                    std::fprintf(stderr, "warning: no manifest patch produced (%s)\n",
                                 patch_err.c_str());
                }
                // built but no path means build_patch_between decided there was nothing to do;
                // its skipped_reason already says why and the chain simply has no step here.
            }
        }
    }

    // Which version a client should be able to start from. A base *is* the baseline, so it names
    // itself; a delta inherits whichever baseline is current.
    {
        uint32_t base_version = base_mode ? opts.version : 0;
        if (!base_mode && !detail::read_base_json_version(meta_dir + "/base.json", base_version)) {
            base_version = 0;
        }
        if (!base_mode && base_version == opts.version) {
            // A delta never starts from itself: a base.json naming this version is its own earlier
            // attempt, which this run replaces.
            base_version = 0;
        }
        if (base_version == 0 && !opts.previous_manifests.empty()) {
            for (const auto& pm : opts.previous_manifests) {
                if (pm.version == opts.version) continue;
                if (base_version == 0 || pm.version < base_version) base_version = pm.version;
            }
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
            const auto available = scan_patches(opts.output_dir);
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

    // The release index stays in meta_dir and records the relative directory of the CDN artifacts.
    const std::string idx_path = release_index_path(meta_dir, opts.version);
    const std::string idx_body = detail::build_release_index(opts, out_report);
    if (!VolumeStore::atomic_write_file(idx_path,
                                        reinterpret_cast<const uint8_t*>(idx_body.data()),
                                        idx_body.size())) {
        out_error = "Failed to write release index: " + idx_path;
        return false;
    }
    out_report.release_index_path = idx_path;

    // Zstd-compressed digest sidecar in meta_dir ("manifest_vNNNN.bin.md5.zst"). Written after
    // the manifest so a reader that finds it can always find the manifest it describes.
    //
    // Plaintext format is one "md5<TAB>path" per line, compressed with zstd so large 200k-file
    // release tables shrink dramatically while remaining readable by standard zstd tools.
    {
        const std::string md5_path =
            meta_dir + "/" + detail::file_name_of(out_report.manifest_path) + ".md5.zst";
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

// Extracts a numeric field from the small JSON object a Base release writes. The file is
// produced by this library with a fixed shape, so a scanner is enough; there is no
// general JSON parser in the codebase to reach for.
bool json_number_field(const std::string& text, const char* key, uint32_t& out) {
    const std::string quoted = std::string("\"") + key + "\"";
    const auto key_pos = text.find(quoted);
    if (key_pos == std::string::npos) return false;
    const auto colon = text.find(':', key_pos + quoted.size());
    if (colon == std::string::npos) return false;
    size_t i = colon + 1;
    while (i < text.size() && !std::isdigit(static_cast<unsigned char>(text[i]))) {
        if (text[i] == ',' || text[i] == '}') return false;
        ++i;
    }
    if (i >= text.size()) return false;
    uint64_t parsed = 0;
    while (i < text.size() && std::isdigit(static_cast<unsigned char>(text[i]))) {
        parsed = parsed * 10 + static_cast<uint64_t>(text[i] - '0');
        if (parsed > std::numeric_limits<uint32_t>::max()) return false;
        ++i;
    }
    out = static_cast<uint32_t>(parsed);
    return true;
}

// Same, for a string field; the value is returned verbatim (no escape handling, because
// the only strings written there are file names).
bool json_string_field(const std::string& text, const char* key, std::string& out) {
    const std::string quoted = std::string("\"") + key + "\"";
    const auto key_pos = text.find(quoted);
    if (key_pos == std::string::npos) return false;
    const auto colon = text.find(':', key_pos + quoted.size());
    if (colon == std::string::npos) return false;
    const auto open_quote = text.find('"', colon + 1);
    if (open_quote == std::string::npos) return false;
    const auto close_quote = text.find('"', open_quote + 1);
    if (close_quote == std::string::npos) return false;
    out = text.substr(open_quote + 1, close_quote - open_quote - 1);
    return true;
}

bool json_string_array_field(const std::string& text, const char* key,
                             std::vector<std::string>& out) {
    out.clear();
    const std::string quoted = std::string("\"") + key + "\"";
    const auto key_pos = text.find(quoted);
    if (key_pos == std::string::npos) return false;
    const auto colon = text.find(':', key_pos + quoted.size());
    if (colon == std::string::npos) return false;
    const auto open_br = text.find('[', colon + 1);
    if (open_br == std::string::npos) return false;
    const auto close_br = text.find(']', open_br + 1);
    if (close_br == std::string::npos) return false;
    size_t i = open_br + 1;
    while (i < close_br) {
        const auto q1 = text.find('"', i);
        if (q1 == std::string::npos || q1 >= close_br) break;
        const auto q2 = text.find('"', q1 + 1);
        if (q2 == std::string::npos || q2 >= close_br) return false;
        out.push_back(text.substr(q1 + 1, q2 - q1 - 1));
        i = q2 + 1;
    }
    return true;
}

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

bool read_base_record(const std::string& dir, BaseRecord& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(dir + "/base.json"), std::ios::binary);
    if (!ifs) return false;
    const std::string text((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    BaseRecord record{};
    if (!json_number_field(text, "base_version", record.base_version)) return false;
    // `manifest` names the only file that describes the baseline now, so a record without it
    // cannot anchor retention.
    if (!json_string_field(text, "manifest", record.manifest) || record.manifest.empty()) {
        return false;
    }
    if (!json_string_field(text, "pack", record.pack)) return false;
    if (!json_string_field(text, "pack_kind", record.pack_kind) || record.pack_kind.empty()) {
        record.pack_kind = "base";
    }
    if (!json_string_array_field(text, "packs", record.packs) || record.packs.empty()) {
        if (!record.pack.empty()) record.packs.push_back(record.pack);
    }
    out = std::move(record);
    return true;
}

namespace {

// The chain only needs the version; it shares the record reader so both stay in step.
//
// "no base.json" and "base.json is corrupt" must not look the same. The first means the
// directory predates the base model and its whole history is a valid reuse source; the second
// means the baseline is unknown, so reusing anything older than it would publish a manifest
// pointing at a retired pack. `out_present` tells the caller which case it is.
bool read_base_version(const std::string& dir, uint32_t& out_version, bool* out_present) {
    std::error_code ec;
    const bool exists = fs::exists(fsutf8::path_from_utf8(dir + "/base.json"), ec);
    // A failed stat is not "there is no base.json": it means we cannot tell, which must be
    // reported as present-but-unreadable so the caller refuses to guess a baseline.
    if (out_present != nullptr) *out_present = exists || ec;
    BaseRecord record{};
    if (!read_base_record(dir, record)) return false;
    out_version = record.base_version;
    return true;
}

} // namespace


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
                                  uint32_t target_version) {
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

    auto resolve_base_version = [&](const std::string& fallback_dir,
                                    uint32_t& out_ver,
                                    bool& out_present,
                                    std::string& out_checked_dir) -> bool {
        if (!meta_dir.empty()) {
            bool meta_present = false;
            if (read_base_version(meta_dir, out_ver, &meta_present)) {
                out_present = true;
                out_checked_dir = meta_dir;
                return true;
            }
            if (meta_present) {
                out_present = true;
                out_checked_dir = meta_dir;
                return false;
            }
        }
        out_checked_dir = fallback_dir;
        return read_base_version(fallback_dir, out_ver, &out_present);
    };

    // A single file is the common case (--prev-manifest manifest_v0100.bin). It still has to
    // bring its ancestors: the release index next to it (or in meta_dir) names them through
    // base_versions, and a caller passing one file means "reuse everything this release can see",
    // not "reuse only this file".
    if (!fs::is_directory(fsutf8::path_from_utf8(path_or_dir), ec)) {
        if (already_loaded(path_or_dir)) return true;
        Manifest self{};
        if (!load_manifest_file(path_or_dir, self)) {
            out_error = "Cannot read manifest " + path_or_dir;
            return false;
        }
        // A bare file name ("manifest_v0100.bin", no "./") has an empty parent, and every path
        // below is built by concatenation: "" + "/base.json" would read the root directory.
        const std::string parent =
            fsutf8::utf8_from_path(fsutf8::path_from_utf8(path_or_dir).parent_path());
        const std::string dir = parent.empty() ? std::string(".") : parent;

        const uint32_t self_version = self.version;
        out_chain.push_back(std::move(self));

        // An ancestor older than the base is already folded into the base pack, so it is not a
        // valid reuse source. When base.json records `target_version` itself, that file is this
        // build's own previous attempt and must not block re-packing with the same build.conf.
        uint32_t base_version = 0;
        bool base_present = false;
        std::string base_dir;
        bool base_bounded = resolve_base_version(dir, base_version, base_present, base_dir);
        if (!base_bounded && base_present) {
            out_error = "base.json in " + base_dir +
                        " is unreadable; refusing to pick a reuse source without knowing the "
                        "baseline (repair or remove it)";
            return false;
        }
        if (base_bounded && target_version != 0 && base_version == target_version) {
            base_bounded = false;
        }
        if (base_bounded && self_version < base_version) {
            out_error = "Manifest v" + std::to_string(self_version) + " in " + path_or_dir +
                        " is older than the base v" + std::to_string(base_version) +
                        " recorded next to it; pass the base manifest or a descendant";
            return false;
        }

        auto read_bases_for = [&](uint32_t version, std::vector<uint32_t>& out_bases) -> bool {
            auto idx_path = [](const std::string& d, uint32_t v) {
                std::ostringstream oss;
                oss << d << "/release_v" << std::setw(4) << std::setfill('0') << v << ".json";
                return oss.str();
            };
            if (!meta_dir.empty() && detail::read_index_base_versions(idx_path(meta_dir, version), out_bases)) {
                return true;
            }
            return detail::read_index_base_versions(idx_path(dir, version), out_bases);
        };
        auto manifest_of = [&](uint32_t version) {
            std::ostringstream oss;
            oss << dir << "/manifest_v" << std::setw(4) << std::setfill('0') << version << ".bin";
            return oss.str();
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
            if (base_bounded && version < base_version) continue;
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
    // Stepped by hand: the range-for form hides the error state, so a directory that failed to
    // open would look like an empty one, and a failure mid-enumeration would throw out of a
    // function that reports errors by return value.
    fs::directory_iterator dir_it(fsutf8::path_from_utf8(path_or_dir), ec), dir_end;
    if (ec) {
        out_error = "Cannot scan manifest directory: " + path_or_dir;
        return false;
    }
    for (; dir_it != dir_end; dir_it.increment(ec)) {
        if (ec) {
            out_error = "Cannot scan manifest directory: " + path_or_dir;
            return false;
        }
        const auto& entry = *dir_it;
        if (!entry.is_regular_file(ec)) continue;
        const std::string name = fsutf8::utf8_from_path(entry.path().filename());
        uint32_t version = 0;
        if (!detail::parse_manifest_filename(name, version)) continue;
        // A directory should hold one manifest per version; if it holds more, the first wins and
        // a re-pack is expected to have replaced it rather than added to it.
        manifests.emplace(version, fsutf8::utf8_from_path(entry.path()));
    }
    if (manifests.empty()) {
        out_error = "No manifest_v*.bin found in " + path_or_dir;
        return false;
    }

    // A base release resets history: everything older than it lives inside the base pack, so
    // reusing an older manifest would let a chunk the base dropped come back through a retired
    // pack. When the directory records a base, nothing before it is a valid reuse source.
    uint32_t base_version = 0;
    bool base_present = false;
    std::string base_dir;
    bool base_bounded = resolve_base_version(path_or_dir, base_version, base_present, base_dir);
    if (!base_bounded && base_present) {
        // base.json exists but does not parse: the baseline is unknown, so any manifest older
        // than it could be reused and would publish a reference to a released pack.
        out_error = "base.json in " + base_dir +
                    " is unreadable; refusing to pick a reuse source without knowing the "
                    "baseline (repair or remove it)";
        return false;
    }
    if (base_bounded && target_version != 0 && base_version == target_version) {
        // Re-packing the base version itself: treat its previous base.json as absent so
        // predecessors stay visible for tail clustering and manifest patch generation.
        base_bounded = false;
    }
    if (base_bounded) {
        for (auto it = manifests.begin(); it != manifests.end();) {
            if (it->first < base_version) it = manifests.erase(it);
            else ++it;
        }
        if (manifests.empty()) {
            out_error = "No manifest at or after base v" + std::to_string(base_version) +
                        " found in " + path_or_dir;
            return false;
        }
    }

    // Every manifest in the directory is a valid reuse base, including the newest one.
    // Filtering by the release indexes' base_versions would drop the current tip (it is
    // nobody's base yet), which silently turns the next delta into a full re-pack.
    for (const auto& kv : manifests) {
        if (seen_paths != nullptr && !seen_paths->insert(kv.second).second) continue;
        Manifest m{};
        if (!load_manifest_file(kv.second, m)) {
            out_error = "Cannot read " + kv.second;
            return false;
        }
        out_chain.push_back(std::move(m));
    }
    normalize_chain(out_chain);
    return true;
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
