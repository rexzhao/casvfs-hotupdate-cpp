#include "casvfs/ingest.hpp"
#include "fs_utf8.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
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


std::string normalize_vpath(const fs::path& rel) {
    // UTF-8, not path::generic_string(): on Windows that returns the ANSI code page, so a
    // file named with non-ASCII characters would get a virtual path that no client, tag or
    // whitelist entry can ever match. fsutf8::utf8_from_path() goes through UTF-16, and the
    // backslashes it leaves are folded to '/' below.
    std::string s = fsutf8::utf8_from_path(rel);
    for (char& c : s) {
        if (c == '\\') c = '/';
    }
    while (!s.empty() && s[0] == '/') s.erase(s.begin());
    return s;
}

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
// The pack streams out while the release is still being validated - a missing envelope key,
// a shard spanning two keys, an empty root - so writing straight to cdn_pack_v<id>.bin leaves
// a truncated file behind on every one of those failures, overwriting whatever that name held
// before. The write goes to "<final>.tmp" instead and is renamed into place at the very end.
struct StagedArtifact {
    std::string final_path;
    std::string stage_path;
    bool        committed = false;

    StagedArtifact() = default;
    StagedArtifact(std::string final_name, std::string stage_name)
        : final_path(std::move(final_name)), stage_path(std::move(stage_name)) {}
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

// Flags every plan entry whose chunk a pre-tagged file references.
//
// `pre_chunks` is collected during the chunk pass and applied once at the end: looking a chunk
// up in the plan for every pre chunk would be O(chunks * plan), which on a release with half a
// million chunks and tens of thousands of pre chunks is billions of comparisons. One set build
// and one scan is linear.
//
// A chunk a pre file shares with a non-pre file ends up flagged, which is the intended reading:
// "at least one pre-tagged file references this chunk". The bit never changes where a chunk
// lives, so a keyless client cannot infer file structure from it.
void apply_pre_flags(Manifest& manifest,
                     const std::unordered_set<Hash32, Hash32Hash>& pre_chunks) {
    if (pre_chunks.empty()) return;
    for (auto& dp : manifest.download_plan) {
        if (pre_chunks.find(dp.chunk_id) != pre_chunks.end()) dp.flags |= kPlanFlagPre;
    }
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

// Directory of `artifact` relative to the directory holding the release index, so a
// host can resolve an artifact that lives on another CDN path or bucket. Generic
// separators, "." when both live in the same directory.
std::string index_relative_dir(const std::string& index_dir, const std::string& artifact) {
    std::error_code ec;
    auto rel = fs::relative(fsutf8::path_from_utf8(artifact).parent_path(), fsutf8::path_from_utf8(index_dir), ec);
    if (ec) return fsutf8::utf8_from_path(fsutf8::path_from_utf8(artifact).parent_path());
    std::string text = fsutf8::utf8_from_path(rel);
    return text.empty() ? "." : text;
}

std::string file_name_of(const std::string& path) {
    return fsutf8::utf8_from_path(fsutf8::path_from_utf8(path).filename());
}

std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out += c; break;
        }
    }
    return out;
}

// Release index: the authoritative "go live" switch that tells a host which manifest and
// pack to consume. A release publishes exactly one pair, so the index describes it directly
// instead of a full/delta split.
std::string build_release_index(const IngestOptions& opts,
                                const IngestReport& report,
                                const std::string& index_dir) {
    const bool base = opts.pack_mode == PackMode::Base;
    std::ostringstream js;
    js << "{\n"
       << "  \"version\": " << opts.version << ",\n"
       << "  \"mode\": \"" << (base ? "base" : "delta") << "\",\n"
       << "  \"salt_id\": " << opts.salt_id << ",\n"
       << "  \"chunking\": {\"min\": " << opts.cdc_config.min_size
       << ", \"avg\": " << opts.cdc_config.avg_size
       << ", \"max\": " << opts.cdc_config.max_size << "},\n"
       << "  \"dir\": \"" << json_escape(index_relative_dir(index_dir, report.manifest_path))
       << "\",\n"
       << "  \"manifest\": \"" << json_escape(file_name_of(report.manifest_path)) << "\",\n"
       << "  \"pack_id\": " << opts.pack_id << ",\n"
       << "  \"pack\": \"" << json_escape(file_name_of(report.pack_path)) << "\",\n"
       << "  \"pack_bytes\": " << report.new_pack_bytes << ",\n"
       << "  \"chunks\": " << report.new_unique_chunks;
    if (!base) {
        // Which historical packs this manifest still references: the retention contract,
        // and the answer to "can a client that skipped these versions still update".
        js << ",\n  \"base_versions\": [";
        bool first_base = true;
        // The list is de-duplicated: a caller that passed the same manifest twice would
        // otherwise publish a version twice, which tells a reader nothing.
        std::set<uint32_t> emitted_versions;
        for (const auto& pm : opts.previous_manifests) {
            // Re-packing a version must not list itself as its own base.
            if (pm.version == opts.version) continue;
            if (!emitted_versions.insert(pm.version).second) continue;
            if (!first_base) js << ", ";
            first_base = false;
            js << pm.version;
        }
        js << "]";
    }
    js << "\n}\n";
    return js.str();
}

bool parse_manifest_filename(const std::string& name, uint32_t& version, bool& full) {
    static const std::string kPrefix = "manifest_v";
    if (name.rfind(kPrefix, 0) != 0) return false;
    size_t i = kPrefix.size();
    if (i >= name.size() || !std::isdigit(static_cast<unsigned char>(name[i]))) return false;
    uint64_t parsed = 0;
    while (i < name.size() && std::isdigit(static_cast<unsigned char>(name[i]))) {
        parsed = parsed * 10 + static_cast<uint64_t>(name[i] - '0');
        if (parsed > std::numeric_limits<uint32_t>::max()) return false;
        ++i;
    }
    version = static_cast<uint32_t>(parsed);
    const std::string rest = name.substr(i);
    if (rest == ".bin") { full = false; return true; }
    if (rest == ".full.bin") { full = true; return true; }
    return false;
}

// Minimal reader for the base_versions array of a release index we wrote ourselves.
bool read_index_base_versions(const std::string& index_path, std::vector<uint32_t>& out) {
    std::ifstream ifs(fsutf8::path_from_utf8(index_path), std::ios::binary);
    if (!ifs) return false;
    const std::string text((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    const auto key_pos = text.find("\"base_versions\"");
    if (key_pos == std::string::npos) return true; // no delta section
    const auto open_pos = text.find('[', key_pos);
    const auto close_pos = open_pos == std::string::npos ? std::string::npos : text.find(']', open_pos);
    if (close_pos == std::string::npos) return false;
    size_t i = open_pos + 1;
    while (i < close_pos) {
        if (!std::isdigit(static_cast<unsigned char>(text[i]))) { ++i; continue; }
        uint64_t parsed = 0;
        while (i < close_pos && std::isdigit(static_cast<unsigned char>(text[i]))) {
            parsed = parsed * 10 + static_cast<uint64_t>(text[i] - '0');
            if (parsed > std::numeric_limits<uint32_t>::max()) return false;
            ++i;
        }
        out.push_back(static_cast<uint32_t>(parsed));
    }
    return true;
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

    FilePrefetcher(const std::vector<std::pair<std::string, fs::path>>& files, size_t readers,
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
        const fs::path& path = files_[index].second;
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
        if (!(*transform_)(files_[index].first, data, transform_error)) {
            err = transform_error.empty() ? "content transform failed" : transform_error;
            data.clear();
            return false;
        }
        return true;
    }

    // Reads a file without the prefetch cap, then transforms it. Used by the inline path for
    // files the workers refused as too large.
    bool read_file_uncapped(size_t index, std::vector<uint8_t>& data, std::string& err) {
        std::ifstream in(files_[index].second, std::ios::binary | std::ios::ate);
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

    const std::vector<std::pair<std::string, fs::path>>& files_;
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
        for (const auto& dp : pm.download_plan) {
            if (dp.remote_pack_id != opts.pack_id) continue;
            out_error = "Previous manifest v" + std::to_string(pm.version) +
                        " locates chunks in pack " + std::to_string(opts.pack_id) +
                        ", which this run overwrites; pick a different pack id for this "
                        "version (or re-pack that version instead of a new one)";
            return false;
        }
        for (const auto& dp : pm.download_plan) {
            known_chunks[dp.chunk_id] = dp;
        }
    }

    // The same collision check for a previous release's shard images. A delta shard whose
    // files all reuse old chunks writes no data at all - only its sub-manifest image, which
    // lives in the delta pack. Checking download_plan alone would miss that case and let the

    // Collect the input files. A whitelist replaces the recursive scan: it is the only
    // way to pack a subset of a tree that also holds build junk, and "strictly these
    // files" is easier to audit than any include/exclude pattern.
    std::vector<std::pair<std::string, fs::path>> files;
    if (!opts.include_files.empty()) {
        std::set<std::string> seen;
        for (const auto& raw : opts.include_files) {
            if (raw.empty()) {
                out_error = "Whitelist entry is empty";
                return false;
            }
            // Validate the path as written, before normalize_vpath() strips a leading
            // '/': doing it afterwards would turn "/etc/passwd" into the harmless
            // relative "etc/passwd" and pack a file the release never meant to ship.
            const fs::path as_path = fsutf8::path_from_utf8(raw);
            // is_absolute() alone is not enough on Windows: "C:secret.txt" has a root name
            // and "/Windows/win.ini" a root directory, and either one makes the join below
            // drop the input directory. std::filesystem::operator/ treats both as replacing
            // the left-hand side, so the file outside --in would be packed as if inside it.
            if (as_path.is_absolute() || as_path.has_root_name() ||
                as_path.has_root_directory()) {
                out_error = "Whitelist entry escapes the input directory: " + raw;
                return false;
            }
            // Two spellings of one file ("a/./b" and "a/b") must not slip past the
            // duplicate check only to produce a non-canonical virtual path, so the entry is
            // normalized below. The ".." check still runs on the raw parts: normalizing
            // first would turn "a/../b" into "b" and let a path the whitelist policy
            // rejects become acceptable.
            for (const auto& part : as_path) {
                if (part == "..") {
                    out_error = "Whitelist entry escapes the input directory: " + raw;
                    return false;
                }
            }
            const fs::path normalized_path = as_path.lexically_normal();
            const std::string vpath = normalize_vpath(normalized_path);
            if (vpath.empty()) {
                out_error = "Whitelist entry is empty: " + raw;
                return false;
            }
            if (!seen.insert(vpath).second) {
                out_error = "Whitelist lists the same path twice: " + vpath;
                return false;
            }
            // No stat here on purpose. The source is often a user-mode file system where
            // every stat is a round trip, and the chunk pass has to open the file anyway -
            // checking existence twice per file costs more than reporting the failure when
            // it actually happens (see the open error below).
            const fs::path full = fsutf8::path_from_utf8(opts.input_dir) / normalized_path;
            files.emplace_back(vpath, full);
        }
    } else {
        // The input root, normalized lexically (no filesystem access). fs::relative()
        // resolves volume information, which fails on a WinFsp/FUSE-style mount with
        // ERROR_UNRECOGNIZED_VOLUME and made every scanned file drop out; the virtual
        // path only needs component arithmetic.
        fs::path root = fsutf8::path_from_utf8(opts.input_dir).lexically_normal();
        if (root.filename().empty()) root = root.parent_path();

        // Bind the iterator and check every step. A virtual or network filesystem can fail
        // mid-enumeration, and the range-for form would either throw or, when the error is
        // ignored, quietly produce zero files: the pack then succeeds with an empty release
        // that only shows up as "Files: 0" in the summary. Each step gets its own
        // error_code so one failure cannot be mistaken for a successful stat.
        fs::recursive_directory_iterator it(fsutf8::path_from_utf8(opts.input_dir), ec), end;
        if (ec) {
            out_error = "Cannot scan input directory " + opts.input_dir + ": " + ec.message();
            return false;
        }
        for (; it != end; it.increment(ec)) {
            if (ec) {
                out_error = "Cannot scan input directory " + opts.input_dir + ": " +
                            ec.message();
                return false;
            }
            const auto& entry = *it;
            std::error_code stat_ec;
            if (!entry.is_regular_file(stat_ec)) {
                if (stat_ec) {
                    out_error = "Cannot stat " + fsutf8::utf8_from_path(entry.path()) + ": " + stat_ec.message();
                    return false;
                }
                continue;
            }
            fs::path rel = entry.path().lexically_normal().lexically_relative(root);
            if (rel.empty() || *rel.begin() == "..") {
                out_error = "Cannot derive a virtual path for " + fsutf8::utf8_from_path(entry.path()) +
                            " under " + fsutf8::utf8_from_path(root);
                return false;
            }
            files.emplace_back(normalize_vpath(rel), entry.path());
        }
    }

    // An empty candidate set almost always means the input path is wrong or the
    // enumeration silently failed; publishing a release with no files is worse than
    // stopping.
    if (files.empty()) {
        out_error = "No files found under " + opts.input_dir +
                    " (check the path, the --file-list contents, and any filters)";
        return false;
    }
    std::sort(files.begin(), files.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });

    // No per-file stat for the progress total either. On a user-mode file system that is
    // one round trip per file (0.4 ms x 250k = over two minutes per release) to feed a
    // number that only decorates a percentage, so the byte total is now optional: the
    // caller may pass sizes it already knows, and the front-end falls back to counting
    // files when it does not have them.
    std::vector<uint64_t> file_bytes = opts.input_sizes;
    uint64_t bytes_total = 0;
    for (uint64_t sz : file_bytes) bytes_total += sz;
    if (file_bytes.size() != files.size()) file_bytes.clear();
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
    // Written under ".tmp" and renamed at the end; see StagedArtifact.
    StagedArtifact delta_pack{delta_pack_path, want_delta ? delta_pack_path + ".tmp" : std::string{}};
    StagedArtifact full_pack{full_pack_path, want_base ? full_pack_path + ".tmp" : std::string{}};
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
        // A sharded previous release arrives as one Manifest per shard, all carrying the
        // same version. Taking "the first manifest with the highest version" would cluster
        // only that shard's chunks and scatter everything else into the tail, so collect
        // every manifest of the tip version.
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
                for (const auto& dp : pm.download_plan) prev_tip_chunks.insert(dp.chunk_id);
            }
        }
    }
    const bool tail_clustering = want_base && !prev_tip_chunks.empty();
    const std::string full_tail_path = tail_clustering ? full_pack_path + ".tail.tmp"
                                                      : std::string{};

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

    // Profiles are validated once, here, and then published identically in both manifests: a
    // profile is metadata about how to subscribe, so it must not depend on which pack form a
    // client happens to fetch.
    {
        std::set<std::string> names;
        for (const auto& profile : opts.profiles) {
            if (profile.name.empty()) {
                out_error = "A download profile has an empty name";
                return false;
            }
            if (!names.insert(profile.name).second) {
                out_error = "Duplicate download profile name: " + profile.name;
                return false;
            }
            if (profile.tags.size() > kMaxTagsPerProfile) {
                out_error = "Download profile '" + profile.name + "' has more than " +
                            std::to_string(kMaxTagsPerProfile) + " tags";
                return false;
            }
            // Sorted, unique, and never without the default tag: a profile missing it would
            // leave a client that selected the profile protecting nothing.
            auto sorted = profile.tags;
            std::sort(sorted.begin(), sorted.end());
            sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
            if (sorted != profile.tags) {
                out_error = "Download profile '" + profile.name +
                            "' must list its tags sorted and de-duplicated";
                return false;
            }
            if (std::find(sorted.begin(), sorted.end(), kDefaultTag) == sorted.end()) {
                out_error = "Download profile '" + profile.name + "' must include the default tag '" +
                            std::string(kDefaultTag) + "'";
                return false;
            }
        }
        if (opts.profiles.size() > kMaxDownloadProfiles) {
            out_error = "Too many download profiles (limit " +
                        std::to_string(kMaxDownloadProfiles) + ")";
            return false;
        }
        delta_manifest.profiles = opts.profiles;
        full_manifest.profiles  = opts.profiles;
    }

    // Group FileEntries by envelope key_id (ordered map for deterministic envelope ordering)
    std::map<uint32_t, std::vector<FileEntry>> env_groups;
    // Chunks emitted by this run, so a chunk shared by several files is written once.
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> emitted;
    // Chunk ids referenced by at least one pre-tagged file. Collected during the pass and
    // applied to the finished plans in one sweep - see apply_pre_flags().
    std::unordered_set<Hash32, Hash32Hash> pre_chunks;
    uint64_t delta_cursor = 0;
    // full_cursor tracks the front (previous-version) section; the clustered tail is
    // written to its own file and appended once everything has been chunked.
    uint64_t full_cursor      = 0;
    uint64_t full_tail_cursor = 0;
    // Tail entries are collected with offsets relative to the tail file and rebased by
    // full_cursor when the two sections are joined.
    std::vector<DownloadPlanEntry> full_tail_plan;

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
    FilePrefetcher prefetcher(files, reader_count, &opts.content_transform);

    for (size_t fi = 0; fi < files.size(); ++fi) {
        const std::string& vpath = files[fi].first;
        const fs::path& full_path = files[fi].second;

        // Classify before chunking: a resolver that excludes the file should not cost a
        // full FastCDC + encryption pass, and the tag decides nothing about content.
        std::vector<std::string> tags;
        if (opts.tag_resolver && !opts.tag_resolver(vpath, tags)) {
            // Excluded by the packager. Count it as handled so the ratio stays honest.
            ++files_done;
            if (!file_bytes.empty()) bytes_done += file_bytes[fi];
            publish_progress(vpath);
            continue;
        }
        if (tags.empty()) tags.push_back(opts.default_tag);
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
        // Decided before the tags are moved into the entry.
        const bool pre_flag_for_file =
            !opts.pre_tag.empty() &&
            std::find(tags.begin(), tags.end(), opts.pre_tag) != tags.end();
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
                        full_manifest.download_plan.push_back(full_dp);
                    } else {
                        full_dp.remote_offset = full_tail_cursor;
                        full_tail_ofs.write(reinterpret_cast<const char*>(mle.ciphertext.data()),
                                            static_cast<std::streamsize>(comp_len));
                        if (!full_tail_ofs) return false;
                        full_tail_cursor += comp_len;
                        full_tail_plan.push_back(full_dp);
                    }
                    out_report.new_pack_bytes += comp_len;
                    out_report.new_unique_chunks++;
                }
                if (want_delta) {
                    auto hist_it = known_chunks.find(mle.chunk_id);
                    if (hist_it != known_chunks.end()) {
                        out_report.reused_chunks++;
                        delta_manifest.download_plan.push_back(hist_it->second);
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
                        delta_manifest.download_plan.push_back(dp);
                    }
                }
                // Recorded here, applied once after the chunk pass (see apply_pre_flags): the
                // flag never adds or removes a chunk, so a keyless client learns nothing about
                // which file this is - only that it is allowed to arrive early.
                if (pre_flag_for_file) pre_chunks.insert(mle.chunk_id);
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
        pending_files.push_back(PendingFile{key_id, std::move(fe)});
        out_report.total_files++;
        ++files_done;
        if (!file_bytes.empty()) bytes_done += file_bytes[fi];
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
                for (auto& dp : full_tail_plan) {
                    dp.remote_offset += full_cursor;
                    full_manifest.download_plan.push_back(dp);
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
        for (const auto& dp : delta_manifest.download_plan) {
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

    // Both plans are complete now, so the pre bit is applied in one linear sweep each. Doing it
    // any earlier would have to re-scan a growing plan per chunk.
    apply_pre_flags(delta_manifest, pre_chunks);
    apply_pre_flags(full_manifest, pre_chunks);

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
                                                        delta_manifest.download_plan,
                                                        opts.compression_level);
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
                                                        full_manifest.download_plan,
                                                        opts.compression_level);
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
        entry_artifact.stage_path = man_path + ".tmp";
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
           << "  \"manifest\": \"" << json_escape(file_name_of(out_report.manifest_path)) << "\",\n"
           << "  \"pack_id\": " << opts.pack_id << ",\n"
           << "  \"pack\": \"" << json_escape(file_name_of(out_report.pack_path)) << "\",\n"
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
    const std::string idx_body = build_release_index(opts, out_report, opts.output_dir);
    if (!VolumeStore::atomic_write_file(idx_path,
                                        reinterpret_cast<const uint8_t*>(idx_body.data()),
                                        idx_body.size())) {
        out_error = "Failed to write release index: " + idx_path;
        return false;
    }
    out_report.release_index_path = idx_path;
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


bool load_previous_manifest_chain(const std::string& path_or_dir,
                                  std::vector<Manifest>& out_chain,
                                  std::string& out_error) {
    out_chain.clear();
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
            if (read_index_base_versions(index_of(self_version), bases)) {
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
            if (read_index_base_versions(index_of(version), ancestor_bases)) {
                for (uint32_t v : ancestor_bases) pending.push_back(v);
            }
            out_chain.push_back(std::move(ancestor));
        }

        // Ascending order: the reuse lookup walks it backwards so the newest location wins.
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
        if (!parse_manifest_filename(name, version, full)) continue;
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

// ============================================================================
// Patch packing (docs/casvfs_patch_design.md §4)
// ============================================================================
namespace {

std::string patch_file_name(uint32_t base_version, uint32_t patch_id) {
    std::ostringstream oss;
    oss << "patch_v" << std::setw(4) << std::setfill('0') << base_version << "_p"
        << std::setw(4) << std::setfill('0') << patch_id << ".bin";
    return oss.str();
}

// Walks `input_dir` honouring include_files exactly like run_ingest: a whitelist replaces the
// scan, ".." is rejected on the raw parts, and the virtual path is normalized. Matching the rules
// matters more than sharing the code - a patch that packed a different set of paths than a
// release would be impossible to reason about.
bool collect_patch_inputs(const PatchIngestOptions& opts,
                          std::vector<std::pair<std::string, fs::path>>& files,
                          std::string& out_error) {
    const fs::path root = fsutf8::path_from_utf8(opts.input_dir);
    std::error_code ec;
    if (!fs::is_directory(root, ec) || ec) {
        out_error = "Input directory does not exist: " + opts.input_dir;
        return false;
    }

    if (!opts.include_files.empty()) {
        std::set<std::string> seen;
        for (const auto& raw_path : opts.include_files) {
            if (raw_path.empty()) {
                out_error = "Whitelist entry is empty";
                return false;
            }
            const fs::path as_path = fsutf8::path_from_utf8(raw_path);
            if (as_path.is_absolute() || as_path.has_root_name() ||
                as_path.has_root_directory()) {
                out_error = "Whitelist entry escapes the input directory: " + raw_path;
                return false;
            }
            for (const auto& part : as_path) {
                if (part == "..") {
                    out_error = "Whitelist entry escapes the input directory: " + raw_path;
                    return false;
                }
            }
            const fs::path normalized_path = as_path.lexically_normal();
            const std::string vpath = normalize_vpath(normalized_path);
            if (vpath.empty()) {
                out_error = "Whitelist entry is empty: " + raw_path;
                return false;
            }
            if (!seen.insert(vpath).second) {
                out_error = "Whitelist entry listed twice: " + raw_path;
                return false;
            }
            const fs::path full = root / normalized_path;
            if (!fs::is_regular_file(full, ec) || ec) {
                out_error = "Whitelisted file does not exist: " + raw_path;
                return false;
            }
            files.emplace_back(vpath, full);
        }
    } else {
        for (fs::recursive_directory_iterator it(root,
                                                 fs::directory_options::skip_permission_denied,
                                                 ec),
             end;
             !ec && it != end; it.increment(ec)) {
            std::error_code stat_ec;
            if (!it->is_regular_file(stat_ec)) {
                if (stat_ec) {
                    out_error = "Cannot stat " + casvfs::fsutf8::utf8_from_path(it->path());
                    return false;
                }
                continue;
            }
            const fs::path rel = fs::relative(it->path(), root, stat_ec);
            if (stat_ec) {
                out_error = "Cannot relativize " + casvfs::fsutf8::utf8_from_path(it->path());
                return false;
            }
            files.emplace_back(normalize_vpath(rel), it->path());
        }
        if (ec) {
            out_error = "Cannot scan " + opts.input_dir;
            return false;
        }
    }
    // Deterministic order: the same input tree must produce the same patch bytes.
    std::sort(files.begin(), files.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    return true;
}

} // namespace

bool run_patch_ingest(const PatchIngestOptions& opts, PatchIngestReport& out_report,
                      std::string& out_error) {
    out_report = PatchIngestReport{};

    // Validate before touching the disk: a rejected run must not leave a half-written patch that
    // looks publishable.
    if (opts.base_version == 0) {
        out_error = "base_version must be > 0";
        return false;
    }
    if (opts.patch_id == 0) {
        out_error = "patch_id must be > 0";
        return false;
    }
    if (opts.envelope_keys.empty()) {
        out_error = "at least one envelope key is required";
        return false;
    }
    // Tombstones share the parser's rules, so a patch this run produces can always be read back,
    // and a tombstone that could never match a FileEntry is refused at the source.
    std::set<std::string> deleted;
    for (const auto& path : opts.deleted_paths) {
        if (!is_valid_patch_delete_path(path)) {
            out_error = "Invalid delete path (must be a normalized relative virtual path): " + path;
            return false;
        }
        if (!deleted.insert(path).second) {
            out_error = "Delete path listed twice: " + path;
            return false;
        }
    }

    // The one contradiction a caller can hand us for free: previous manifests that already place
    // chunks in the pack this run is about to write. Pure memory check, no directory scan - CDN
    // naming belongs to the release script (design §4.1.1).
    for (const auto& pm : opts.previous_manifests) {
        for (const auto& dp : pm.download_plan) {
            if (dp.remote_pack_id != opts.pack_id) continue;
            out_error = "Previous manifest v" + std::to_string(pm.version) +
                        " locates chunks in pack " + std::to_string(opts.pack_id) +
                        ", which this patch would overwrite; pick a different pack id";
            return false;
        }
    }

    std::vector<std::pair<std::string, fs::path>> files;
    if (!collect_patch_inputs(opts, files, out_error)) return false;

    // Everything previously published, by chunk id, so an unchanged chunk is not carried again.
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> known_chunks;
    for (const auto& pm : opts.previous_manifests) {
        if (pm.salt_id != opts.salt_id) {
            out_error = "Previous manifest v" + std::to_string(pm.version) +
                        " uses salt_id=" + std::to_string(pm.salt_id) +
                        ", this patch uses salt_id=" + std::to_string(opts.salt_id) +
                        "; chunk reuse would be zero";
            return false;
        }
        for (const auto& dp : pm.download_plan) known_chunks[dp.chunk_id] = dp;
    }

    const uint32_t key_id = opts.envelope_keys.begin()->first;
    const Key32&   key    = opts.envelope_keys.begin()->second;
    const Key32    content_key = derive_content_key(key);

    PatchManifest patch{};
    patch.base_version     = opts.base_version;
    patch.patch_id         = opts.patch_id;
    patch.deleted_paths    = std::vector<std::string>(deleted.begin(), deleted.end());
    patch.manifest.version = opts.base_version;
    patch.manifest.salt_id = opts.salt_id;

    // Only chunks no previous release published land in this pack, at fresh offsets. Reused
    // chunks keep the location they were published at, which is what makes a warm hotfix cheap.
    const FastCdcChunker chunker(opts.cdc_config);
    std::ostringstream pack_body;
    uint64_t pack_cursor = 0;
    std::unordered_set<Hash32, Hash32Hash> emitted;
    std::vector<FileEntry> entries;

    for (const auto& entry : files) {
        const std::string& vpath = entry.first;
        // A path cannot be both hidden and supplied by the same layer; which one won would
        // depend on the order inside the layer, so refuse rather than pick.
        if (deleted.count(vpath) != 0) {
            out_error = "File '" + vpath +
                        "' is both provided and deleted by this patch; drop one of them";
            return false;
        }

        std::vector<uint8_t> data;
        {
            std::ifstream in(entry.second, std::ios::binary | std::ios::ate);
            if (!in) {
                out_error = "Cannot open " + casvfs::fsutf8::utf8_from_path(entry.second);
                return false;
            }
            const std::streamoff end = in.tellg();
            if (end < 0) {
                out_error = "Cannot size " + casvfs::fsutf8::utf8_from_path(entry.second);
                return false;
            }
            in.seekg(0, std::ios::beg);
            data.resize(static_cast<size_t>(end));
            if (end > 0 && !in.read(reinterpret_cast<char*>(data.data()), end)) {
                out_error = "Short read from " + casvfs::fsutf8::utf8_from_path(entry.second);
                return false;
            }
        }
        if (opts.content_transform && !opts.content_transform(vpath, data, out_error)) {
            if (out_error.empty()) out_error = "Content transform failed for " + vpath;
            return false;
        }

        std::vector<std::string> tags;
        if (opts.tag_resolver && !opts.tag_resolver(vpath, tags)) {
            out_error = "Tag resolver rejected " + vpath;
            return false;
        }
        std::sort(tags.begin(), tags.end());
        tags.erase(std::unique(tags.begin(), tags.end()), tags.end());
        if (tags.empty()) {
            // Reported, not just applied: a hotfix meant for a subset of players but shipped on
            // the default tag reaches everyone.
            tags.push_back(opts.default_tag.empty() ? std::string(kDefaultTag) : opts.default_tag);
            out_report.default_tag_files++;
        }

        FileEntry fe{};
        fe.virtual_path = vpath;
        fe.tags         = tags;
        fe.content_key  = content_key;

        // Same chunker and config as a release, so a patch edits exactly the chunks a new release
        // would - which is what lets the release reuse them afterwards.
        //
        // An empty file yields no spans, and that is the correct result: a chunk with raw_len 0
        // is rejected by deserialize_file_entries(), so inventing one here would produce a patch
        // the client cannot open. An empty FileEntry (raw_size 0, no chunks) is what run_ingest
        // writes for the same input.
        std::vector<ChunkSpan> spans = chunker.chunk_buffer(data.data(), data.size());

        for (const auto& span : spans) {
            const uint8_t* p = data.data() + span.offset;
            const size_t len = span.length;
            fe.raw_size += len;
            out_report.total_raw_bytes += len;
            out_report.total_chunks++;

            const CompressResult cr = smart_compress(p, len, opts.compression_level);
            const MleEncryptedChunk mle =
                mle_encrypt_chunk(content_key, opts.global_salt, cr.payload.data(),
                                  cr.payload.size());

            ChunkRef ref{};
            ref.chunk_id   = mle.chunk_id;
            ref.raw_offset = span.offset;
            ref.raw_len    = static_cast<uint32_t>(len);
            ref.comp_len   = static_cast<uint32_t>(mle.ciphertext.size());
            ref.flags      = cr.flags;
            fe.chunks.push_back(ref);

            DownloadPlanEntry dp{};
            dp.chunk_id = mle.chunk_id;
            dp.comp_len = static_cast<uint32_t>(mle.ciphertext.size());
            const auto known = known_chunks.find(mle.chunk_id);
            if (known != known_chunks.end()) {
                // Already on the CDN: point at where it already lives.
                dp.remote_pack_id = known->second.remote_pack_id;
                dp.remote_offset  = known->second.remote_offset;
                out_report.reused_chunks++;
            } else if (!emitted.insert(mle.chunk_id).second) {
                // Repeated inside this patch; the first occurrence already assigned a location.
                const auto it = std::find_if(patch.manifest.download_plan.begin(),
                                             patch.manifest.download_plan.end(),
                                             [&](const DownloadPlanEntry& e) {
                                                 return e.chunk_id == mle.chunk_id;
                                             });
                dp.remote_pack_id = it->remote_pack_id;
                dp.remote_offset  = it->remote_offset;
                out_report.reused_chunks++;
            } else {
                dp.remote_pack_id = opts.pack_id;
                dp.remote_offset  = pack_cursor;
                pack_body.write(reinterpret_cast<const char*>(mle.ciphertext.data()),
                                static_cast<std::streamsize>(mle.ciphertext.size()));
                pack_cursor += mle.ciphertext.size();
                out_report.new_unique_chunks++;
            }
            patch.manifest.download_plan.push_back(dp);
        }
        entries.push_back(std::move(fe));
        out_report.total_files++;
    }

    // Sealed once, over the complete entry list, under the AAD that binds it to this patch.
    patch.manifest.envelopes.push_back(
        seal_envelope(key_id, patch_envelope_aad(opts.base_version, opts.patch_id, key_id), key,
                      entries, patch.manifest.download_plan, opts.compression_level));
    if (patch.manifest.envelopes.front().cipher_blob.empty()) {
        out_error = "Failed to seal the patch envelope";
        return false;
    }

    // Publish. The stack file is written last so a reader never sees a patch whose pack is
    // missing; both go through the same staged-write path a release uses.
    const fs::path out_dir = fsutf8::path_from_utf8(opts.output_dir);
    std::error_code dir_ec;
    fs::create_directories(out_dir, dir_ec);
    if (dir_ec) {
        out_error = "Cannot create " + opts.output_dir + ": " + dir_ec.message();
        return false;
    }

    if (pack_cursor > 0) {
        const std::string pack_path = pack_file_path(opts.output_dir, opts.pack_id);
        // A distinct staging name: writing straight to the final path and then renaming it
        // onto itself would make the staged-write guard remove the real pack on any failure.
        StagedArtifact staged(pack_path, pack_path + ".tmp");
        const std::string body = pack_body.str();
        std::ofstream ofs(fsutf8::path_from_utf8(staged.stage_path), std::ios::binary);
        if (!ofs) {
            out_error = "Cannot create " + staged.stage_path;
            return false;
        }
        ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
        ofs.flush();
        if (!ofs) {
            out_error = "Cannot write " + staged.stage_path;
            return false;
        }
        ofs.close();
        if (!commit_artifact(staged, out_error)) return false;
        out_report.pack_path = pack_path;
        out_report.new_pack_bytes = pack_cursor;
    }

    // utf8_from_path, not .string(): on Windows the latter is ANSI, and the file API this feeds
    // decodes strictly as UTF-8, so a non-ASCII --out would fail at publish time.
    const std::string patch_path =
        fsutf8::utf8_from_path(out_dir / patch_file_name(opts.base_version, opts.patch_id));
    if (!save_patch_manifest_file(patch_path, patch)) {
        out_error = "Cannot write " + patch_path;
        return false;
    }
    out_report.patch_path = patch_path;
    out_report.deleted_count = patch.deleted_paths.size();
    return true;
}

} // namespace casvfs
