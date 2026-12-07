#include "casvfs/ingest.hpp"
#include "fs_utf8.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include "ingest_inputs.hpp"
#include "ingest_json.hpp"
#include <algorithm>
#include <condition_variable>
#include <thread>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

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

std::string pack_file_path(const std::string& output_dir, uint32_t pack_id) {
    std::ostringstream oss;
    oss << output_dir << "/cdn_pack_v" << std::setw(4) << std::setfill('0') << pack_id << ".bin";
    return oss.str();
}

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
    for (const auto& pm : opts.previous_manifests) {
        // Re-packing a version must not reuse from the artifact it is about to
        // overwrite: those entries point into the pack file this run truncates,
        // which would publish a manifest referencing bytes that no longer exist.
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
        // A previous manifest that locates chunks in the pack this run is about to write is
        // not a reuse candidate, it is a collision: the run truncates cdn_pack_v<pack_id>.bin,
        // which would destroy the older release and (worse) let the length self-check pass
        // while the published offsets point at bytes that now belong to another version.
        // Re-using a pack id across versions is never correct: old manifests keep pointing at
        // that file, so they must be given a distinct one.
        bool collides = false;
        pm.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
            if (dp.remote_pack_id == opts.pack_id) collides = true;
            known_chunks[dp.chunk_id] = dp;
        });
        if (collides) {
            out_error = "Previous manifest v" + std::to_string(pm.version) +
                        " locates chunks in pack " + std::to_string(opts.pack_id) +
                        ", which this run overwrites; pick a different pack id for this "
                        "version (or re-pack that version instead of a new one)";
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
        // Newest version wins: a path present in several manifests resolves to the most
        // recent, which is the one its digest was recorded against.
        const Manifest* newest = nullptr;
        for (const auto& pm : opts.previous_manifests) {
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

    // One release publishes exactly one manifest and one pack into --out. Base packs every
    // chunk of the version (self-contained, becomes the baseline); Delta packs only the
    // chunks no earlier version published.
    const bool base_mode  = opts.pack_mode == PackMode::Base;
    const bool want_base  = base_mode;
    const bool want_delta = !base_mode;

    const std::string delta_pack_path = want_delta ? pack_file_path(opts.output_dir, opts.pack_id)
                                                   : std::string{};
    const std::string full_pack_path  = want_base ? pack_file_path(opts.output_dir, opts.pack_id)
                                                  : std::string{};
    // Staged under a per-writer name and renamed at the end; see StagedArtifact. The name comes
    // from the store's helper rather than "<final>.tmp" so two packers targeting one output
    // directory cannot write into each other's file.
    StagedArtifact delta_pack;
    StagedArtifact full_pack;
    if (want_delta) {
        delta_pack.final_path = delta_pack_path;
        delta_pack.stage_path = casvfs::VolumeStore::staging_path_for(delta_pack_path);
    }
    if (want_base) {
        full_pack.final_path = full_pack_path;
        full_pack.stage_path = casvfs::VolumeStore::staging_path_for(full_pack_path);
    }
    // The manifest or root that names this release; kept staged until the pack is published.
    StagedArtifact entry_artifact{};
    const std::string delta_stage = delta_pack.stage_path;
    const std::string full_stage  = full_pack.stage_path;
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
            // Re-packing a version cannot use itself as its own predecessor.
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
    // Staged through the same helper as every other artifact: a fixed suffix collides the moment
    // two runs share an output directory.
    const std::string full_tail_path =
        tail_clustering ? casvfs::VolumeStore::staging_path_for(full_pack_path) : std::string{};

    // Removes the staging file on every exit path, including the early returns below.
    struct TailFileGuard {
        std::string path;
        bool        active = false;
        ~TailFileGuard() {
            if (!active || path.empty()) return;
            std::error_code ec;
            fs::remove(fsutf8::path_from_utf8(path), ec);
        }
    } tail_guard{full_tail_path, tail_clustering};

    std::ofstream delta_ofs;
    std::ofstream full_ofs;
    std::ofstream full_tail_ofs;
    if (want_delta) {
        delta_ofs.open(fsutf8::path_from_utf8(delta_stage),
                       std::ios::binary | std::ios::trunc);
        if (!delta_ofs) {
            out_error = "Failed to open CDN pack for writing: " + delta_pack_path;
            return false;
        }
    }
    if (want_base) {
        full_ofs.open(fsutf8::path_from_utf8(full_stage),
                      std::ios::binary | std::ios::trunc);
        if (!full_ofs) {
            out_error = "Failed to open full CDN pack for writing: " + full_pack_path;
            return false;
        }
        if (tail_clustering) {
            full_tail_ofs.open(fsutf8::path_from_utf8(full_tail_path),
                               std::ios::binary | std::ios::trunc);
            if (!full_tail_ofs) {
                out_error = "Failed to open the full pack staging file: " + full_tail_path;
                return false;
            }
        }
    }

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
    // Chunk ids referenced by at least one pre-tagged file. Collected during the pass and
    uint64_t delta_cursor = 0;
    // full_cursor tracks the front (previous-version) section; the clustered tail is
    // written to its own file and appended once everything has been chunked.
    uint64_t full_cursor      = 0;
    uint64_t full_tail_cursor = 0;
    // Tail entries are collected with offsets relative to the tail file and rebased by
    // full_cursor when the two sections are joined. Per key_id, because fmt 9 makes the plan an
    // envelope-local table: a chunk may only be indexed from the envelope that owns it.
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
            publish_md5[vpath] = want->second;

            // The entries name their chunks by plan_pos, so this run's plan has to contain them
            // even though nothing was written. Their locations come from the previous release -
            // a look-up, not a re-pack.
            bool plan_ok = true;
            auto& plan = delta_plan[carried_key_id];
            auto& seen = delta_plan_seen[carried_key_id];
            for (const auto& c : carried.chunks) {
                const auto loc = known_chunks.find(c.chunk_id);
                if (loc == known_chunks.end()) {
                    // Should not happen: the entry came from the release those locations came
                    // from. Falling back to a real pack is the safe answer if it ever does.
                    plan_ok = false;
                    break;
                }
                if (seen.insert(c.chunk_id).second) plan.push_back(loc->second);
            }
            if (!plan_ok) {
                // Undo: the rows added above belong to a file that is about to be re-packed the
                // normal way, which will add its own.
                for (const auto& c : carried.chunks) {
                    if (!seen.erase(c.chunk_id)) continue;
                    for (size_t j = 0; j < plan.size(); ++j) {
                        if (plan[j].chunk_id == c.chunk_id) {
                            plan.erase(plan.begin() + static_cast<std::ptrdiff_t>(j));
                            break;
                        }
                    }
                }
                remaining.push_back(std::move(reads[i]));
                remaining_tags.push_back(std::move(read_tags[i]));
                continue;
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
                    full_dp.chunk_id       = mle.chunk_id;
                    full_dp.remote_pack_id = opts.pack_id;
                    full_dp.comp_len       = comp_len;

                    if (!tail_clustering || in_prev_tip) {
                        full_dp.remote_offset = full_cursor;
                        full_ofs.write(reinterpret_cast<const char*>(mle.ciphertext.data()),
                                       static_cast<std::streamsize>(comp_len));
                        if (!full_ofs) return false;
                        full_cursor += comp_len;
                        full_plan[key_id].push_back(full_dp);
                    } else {
                        full_dp.remote_offset = full_tail_cursor;
                        full_tail_ofs.write(reinterpret_cast<const char*>(mle.ciphertext.data()),
                                            static_cast<std::streamsize>(comp_len));
                        if (!full_tail_ofs) return false;
                        full_tail_cursor += comp_len;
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
                        dp.chunk_id       = mle.chunk_id;
                        dp.remote_pack_id = opts.pack_id;
                        dp.remote_offset  = delta_cursor;
                        dp.comp_len       = comp_len;

                        delta_ofs.write(reinterpret_cast<const char*>(mle.ciphertext.data()),
                                        static_cast<std::streamsize>(comp_len));
                        if (!delta_ofs) return false;
                        delta_cursor += comp_len;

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
            out_error = "Failed to chunk file: " + fsutf8::utf8_from_path(full_path);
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
        delta_ofs.flush();
        if (!delta_ofs) {
            out_error = "Failed to flush CDN pack: " + delta_pack_path;
            return false;
        }
        delta_ofs.close();
    }
    if (want_base) {
        // Join the two sections: flush and close the staging stream, append it to the
        // front section with a fixed buffer (the pack may be tens of GB, so neither side
        // is ever held in memory), then rebase the tail plan onto the front cursor.
        if (tail_clustering) {
            full_tail_ofs.flush();
            if (!full_tail_ofs) {
                out_error = "Failed to flush the full pack staging file: " + full_tail_path;
                return false;
            }
            full_tail_ofs.close();

            if (full_tail_cursor > 0) {
                std::ifstream tail_in(fsutf8::path_from_utf8(full_tail_path), std::ios::binary);
                if (!tail_in) {
                    out_error = "Failed to reopen the full pack staging file: " + full_tail_path;
                    return false;
                }
                std::vector<char> copy_buf(1u << 20);
                while (true) {
                    tail_in.read(copy_buf.data(), static_cast<std::streamsize>(copy_buf.size()));
                    const std::streamsize got = tail_in.gcount();
                    if (got <= 0) break;
                    full_ofs.write(copy_buf.data(), got);
                    if (!full_ofs) {
                        out_error = "Failed to append the clustered tail to " + full_pack_path;
                        return false;
                    }
                }
                if (tail_in.bad()) {
                    out_error = "Failed to read the full pack staging file: " + full_tail_path;
                    return false;
                }
                for (auto& kvtail : full_tail_plan) {
                    for (auto& dp : kvtail.second) {
                        dp.remote_offset += full_cursor;
                        full_plan[kvtail.first].push_back(dp);
                    }
                }
                full_cursor += full_tail_cursor;
            }

            std::error_code rm_ec;
            fs::remove(fsutf8::path_from_utf8(full_tail_path), rm_ec);
            if (rm_ec) {
                out_error = "Failed to remove the full pack staging file: " + full_tail_path;
                return false;
            }
            tail_guard.active = false;
        }

        full_ofs.flush();
        if (!full_ofs) {
            out_error = "Failed to flush full CDN pack: " + full_pack_path;
            return false;
        }
        full_ofs.close();
    }

    if (want_base) {
        // The full manifest must cover the full pack exactly; a mismatch means the
        // published pair is unusable by a fresh install and cannot be recovered by
        // falling back to delta.
        if (full_cursor != out_report.new_pack_bytes ||
            static_cast<uint64_t>(fs::file_size(fsutf8::path_from_utf8(full_stage), ec)) != out_report.new_pack_bytes) {
            out_error = "Full pack self-check failed: plan covers " + std::to_string(full_cursor) +
                        " bytes but the pack holds " +
                        std::to_string(fs::file_size(fsutf8::path_from_utf8(full_stage), ec));
            return false;
        }
    }

    if (want_delta) {
        // Every entry that claims to live in this run's delta pack must fit inside
        // it. A stale or self-referential previous manifest (e.g. re-packing the
        // same version) would otherwise publish offsets into a pack that was just
        // truncated.
        for (const auto& kvplan : delta_plan) {
          for (const auto& dp : kvplan.second) {
            if (dp.remote_pack_id != opts.pack_id) continue;
            // Phrased so a near-UINT64_MAX offset cannot wrap the check into a pass.
            if (dp.comp_len > delta_cursor || dp.remote_offset > delta_cursor - dp.comp_len) {
                out_error = "Delta manifest references bytes outside its own pack: chunk at " +
                            std::to_string(dp.remote_offset) + "+" +
                            std::to_string(dp.comp_len) + " but the pack holds " +
                            std::to_string(delta_cursor) + " bytes";
                return false;
            }
          }
        }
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
        out_report.pack_path     = want_base ? full_pack_path : delta_pack_path;
    }

    // Publish in dependency order: the pack first, then the file that points into it. Until
    // these renames happen nothing above is visible, so every failure path so far leaves the
    // previous release exactly as it was instead of a truncated pack in its place.
    if (want_delta && !commit_artifact(delta_pack, out_error)) return false;
    if (want_base && !commit_artifact(full_pack, out_error)) return false;
    if (!commit_artifact(entry_artifact, out_error)) return false;


    // A base release records itself as the baseline so later "delta only" builds and the
    // retention tooling have one place to read it from.
    if (base_mode) {
        std::ostringstream bj;
        bj << "{\n"
           << "  \"base_version\": " << opts.version << ",\n"
           << "  \"salt_id\": " << opts.salt_id << ",\n"
           << "  \"chunking\": {\"min\": " << opts.cdc_config.min_size
           << ", \"avg\": " << opts.cdc_config.avg_size
           << ", \"max\": " << opts.cdc_config.max_size << "},\n"
           << "  \"manifest\": \"" << detail::json_escape(detail::file_name_of(out_report.manifest_path)) << "\",\n"
           << "  \"pack_id\": " << opts.pack_id << ",\n"
           << "  \"pack\": \"" << detail::json_escape(detail::file_name_of(out_report.pack_path)) << "\",\n"
           << "  \"pack_bytes\": " << out_report.new_pack_bytes << ",\n";
        bj << "  \"chunks\": " << out_report.new_unique_chunks << "\n"
           << "}\n";
        const std::string base_path = opts.output_dir + "/base.json";
        const std::string body = bj.str();
        if (!VolumeStore::atomic_write_file(base_path,
                                            reinterpret_cast<const uint8_t*>(body.data()),
                                            body.size())) {
            out_error = "Failed to write the base index: " + base_path;
            return false;
        }
        out_report.base_index_path = base_path;
    }

    // The release index stays in --out (the release root) and records the relative
    // directory of each side, so hosts can resolve full artifacts from elsewhere.
    const std::string idx_path = release_index_path(opts.output_dir, opts.version);
    const std::string idx_body = detail::build_release_index(opts, out_report, opts.output_dir);
    if (!VolumeStore::atomic_write_file(idx_path,
                                        reinterpret_cast<const uint8_t*>(idx_body.data()),
                                        idx_body.size())) {
        out_error = "Failed to write release index: " + idx_path;
        return false;
    }
    out_report.release_index_path = idx_path;

    // Digest sidecar. Written after the manifest so a reader that finds it can always find the
    // manifest it describes; an interrupted run leaves the old pair alone rather than a sidecar
    // pointing at a manifest that was never published.
    //
    // Format is one "md5<TAB>path" per line: line-oriented so a partial file is detectable, and
    // digests first so a reader can stop at the first malformed line instead of misparsing a
    // path that contains a tab.
    {
        const std::string md5_path = out_report.manifest_path + ".md5";
        std::string body;
        body.reserve(publish_md5.size() * 72);
        for (const auto& kv : publish_md5) {
            body += kv.second;
            body += '\t';
            body += kv.first;
            body += '\n';
        }
        if (!VolumeStore::atomic_write_file(md5_path,
                                            reinterpret_cast<const uint8_t*>(body.data()),
                                            body.size())) {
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

} // namespace

bool read_base_record(const std::string& dir, BaseRecord& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(dir + "/base.json"), std::ios::binary);
    if (!ifs) return false;
    const std::string text((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    BaseRecord record{};
    if (!json_number_field(text, "base_version", record.base_version)) return false;
    // pack_id and the file names are what retention needs; a record without them is
    // unusable, so treat the whole file as unreadable rather than guessing.
    if (!json_number_field(text, "pack_id", record.pack_id)) return false;
    // `manifest` names the only file that describes the baseline now, so a record without it
    // cannot anchor retention.
    if (!json_string_field(text, "manifest", record.manifest) || record.manifest.empty()) {
        return false;
    }
    if (!json_string_field(text, "pack", record.pack)) return false;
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
// Ascending by version, deduplicated. Shared by both branches of load_previous_manifest_chain so
// a caller that names the same release twice (its manifest and the directory holding it) ends up
// with one entry, and the newest location still wins when the reuse lookup walks it backwards.
void normalize_chain(std::vector<Manifest>& chain) {
    std::stable_sort(chain.begin(), chain.end(),
                     [](const Manifest& a, const Manifest& b) { return a.version < b.version; });
    chain.erase(std::unique(chain.begin(), chain.end(),
                            [](const Manifest& a, const Manifest& b) {
                                return a.version == b.version;
                            }),
                chain.end());
}
} // namespace

bool load_previous_manifest_chain(const std::string& path_or_dir,
                                  std::vector<Manifest>& out_chain,
                                  std::string& out_error) {
    // Appended, not replaced: the caller passes one --prev-manifest per call, and a function that
    // cleared its output made every argument but the last disappear (while each call still spent
    // the I/O to load it). Versions already in the chain are skipped so a directory and a file
    // that names the same release do not produce it twice.
    std::error_code ec;

    // A single file is the common case (--prev-manifest manifest_v0100.bin). It still has to
    // bring its ancestors: the release index next to it names them through base_versions, and a
    // caller passing one file means "reuse everything this release can see", not "reuse only
    // this file".
    if (!fs::is_directory(fsutf8::path_from_utf8(path_or_dir), ec)) {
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
        // valid reuse source.
        uint32_t base_version = 0;
        bool base_present = false;
        const bool base_bounded = read_base_version(dir, base_version, &base_present);
        if (!base_bounded && base_present) {
            out_error = "base.json in " + dir +
                        " is unreadable; refusing to pick a reuse source without knowing the "
                        "baseline (repair or remove it)";
            return false;
        }
        if (base_bounded && self_version < base_version) {
            out_error = "Manifest v" + std::to_string(self_version) + " in " + path_or_dir +
                        " is older than the base v" + std::to_string(base_version) +
                        " recorded next to it; pass the base manifest or a descendant";
            return false;
        }

        auto index_of = [&](uint32_t version) {
            std::ostringstream oss;
            oss << dir << "/release_v" << std::setw(4) << std::setfill('0') << version << ".json";
            return oss.str();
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
            if (detail::read_index_base_versions(index_of(self_version), bases)) {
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
            if (!load_manifest_file(manifest_of(version), ancestor)) continue;
            std::vector<uint32_t> ancestor_bases;
            if (detail::read_index_base_versions(index_of(version), ancestor_bases)) {
                for (uint32_t v : ancestor_bases) pending.push_back(v);
            }
            out_chain.push_back(std::move(ancestor));
        }

        // Ascending order: the reuse lookup walks it backwards so the newest location wins.
        normalize_chain(out_chain);
        std::sort(out_chain.begin(), out_chain.end(),
                  [](const Manifest& a, const Manifest& b) { return a.version < b.version; });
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
    std::map<uint32_t, bool> manifest_is_full;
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
        bool full = false;
        if (!detail::parse_manifest_filename(name, version, full)) continue;
        auto it = manifests.find(version);
        if (it == manifests.end() || (manifest_is_full[version] && !full)) {
            manifests[version] = fsutf8::utf8_from_path(entry.path());
            manifest_is_full[version] = full;
        }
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
    if (read_base_version(path_or_dir, base_version, &base_present)) {
        for (auto it = manifests.begin(); it != manifests.end();) {
            if (it->first < base_version) it = manifests.erase(it);
            else ++it;
        }
        if (manifests.empty()) {
            out_error = "No manifest at or after base v" + std::to_string(base_version) +
                        " found in " + path_or_dir;
            return false;
        }
    } else if (base_present) {
        // base.json exists but does not parse: the baseline is unknown, so any manifest older
        // than it could be reused and would publish a reference to a released pack.
        out_error = "base.json in " + path_or_dir +
                    " is unreadable; refusing to pick a reuse source without knowing the "
                    "baseline (repair or remove it)";
        return false;
    }

    // Every manifest in the directory is a valid reuse base, including the newest one.
    // Filtering by the release indexes' base_versions would drop the current tip (it is
    // nobody's base yet), which silently turns the next delta into a full re-pack.
    for (const auto& kv : manifests) {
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
