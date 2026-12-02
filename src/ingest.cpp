#include "casvfs/ingest.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/volume_store.hpp"
#include <algorithm>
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

std::string normalize_vpath(const fs::path& rel) {
    std::string s = rel.generic_string();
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

std::string pack_file_path(const std::string& output_dir, uint32_t pack_id) {
    std::ostringstream oss;
    oss << output_dir << "/cdn_pack_v" << std::setw(4) << std::setfill('0') << pack_id << ".bin";
    return oss.str();
}

std::string manifest_file_path(const std::string& output_dir, uint32_t version, bool full) {
    std::ostringstream oss;
    oss << output_dir << "/manifest_v" << std::setw(4) << std::setfill('0') << version
        << (full ? ".full" : "") << ".bin";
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
    auto rel = fs::relative(fs::path(artifact).parent_path(), fs::path(index_dir), ec);
    if (ec) return fs::path(artifact).parent_path().generic_string();
    std::string text = rel.generic_string();
    return text.empty() ? "." : text;
}

std::string file_name_of(const std::string& path) {
    return fs::path(path).filename().generic_string();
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

// Release index: the authoritative "go live" switch that tells a host which
// manifest to consume. New installs take `full`, updates take `delta`. Each side
// also records its directory relative to the index, so full and delta artifacts
// may live in different output directories / CDN paths.
std::string build_release_index(const IngestOptions& opts,
                                const IngestReport& report,
                                const std::string& index_dir,
                                uint32_t full_pack_id,
                                bool want_full,
                                bool want_delta) {
    std::ostringstream js;
    js << "{\n"
       << "  \"version\": " << opts.version << ",\n";

    // Base and Delta publish exactly one manifest and one pack, so the index describes that
    // single pair instead of a full/delta split. Full and Both keep the older nested shape
    // for the hosts that already read it.
    const bool single_artifact = opts.pack_mode == PackMode::Base ||
                                 opts.pack_mode == PackMode::Delta;
    if (single_artifact) {
        const bool base = opts.pack_mode == PackMode::Base;
        js << "  \"mode\": \"" << (base ? "base" : "delta") << "\",\n"
           << "  \"salt_id\": " << opts.salt_id << ",\n"
           << "  \"chunking\": {\"min\": " << opts.cdc_config.min_size
           << ", \"avg\": " << opts.cdc_config.avg_size
           << ", \"max\": " << opts.cdc_config.max_size << "},\n"
           << "  \"dir\": \"" << (base ? json_escape(index_relative_dir(index_dir, report.full_manifest_path))
                                         : json_escape(index_relative_dir(index_dir, report.manifest_path))) << "\",\n"
           << "  \"manifest\": \"" << (base ? json_escape(file_name_of(report.full_manifest_path))
                                             : json_escape(file_name_of(report.manifest_path))) << "\",\n"
           << "  \"pack_id\": " << (base ? full_pack_id : opts.pack_id) << ",\n"
           << "  \"pack\": \"" << (base ? json_escape(file_name_of(report.full_pack_path))
                                         : json_escape(file_name_of(report.cdn_pack_path))) << "\",\n"
           << "  \"pack_bytes\": " << (base ? report.full_pack_bytes : report.new_pack_bytes) << ",\n"
           << "  \"chunks\": " << (base ? report.full_plan_chunks : report.new_unique_chunks);
        if (!base) {
            js << ",\n  \"base_versions\": [";
            bool first_base = true;
            for (const auto& pm : opts.previous_manifests) {
                if (pm.version == opts.version) continue;
                if (!first_base) js << ", ";
                first_base = false;
                js << pm.version;
            }
            js << "]";
        }
        js << "\n}\n";
        return js.str();
    }

    js << "  \"salt_id\": " << opts.salt_id << ",\n"
       << "  \"chunking\": {\"min\": " << opts.cdc_config.min_size
       << ", \"avg\": " << opts.cdc_config.avg_size
       << ", \"max\": " << opts.cdc_config.max_size << "},\n";
    if (want_full) {
        js << "  \"full\": {\n"
           << "    \"dir\": \"" << json_escape(index_relative_dir(index_dir, report.full_manifest_path)) << "\",\n"
           << "    \"manifest\": \"" << json_escape(file_name_of(report.full_manifest_path)) << "\",\n"
           << "    \"pack_id\": " << full_pack_id << ",\n"
           << "    \"pack\": \"" << json_escape(file_name_of(report.full_pack_path)) << "\",\n"
           << "    \"pack_bytes\": " << report.full_pack_bytes << ",\n"
           << "    \"chunks\": " << report.full_plan_chunks << "\n"
           << "  }";
        if (want_delta) js << ",";
        js << "\n";
    }
    if (want_delta) {
        js << "  \"delta\": {\n"
           << "    \"dir\": \"" << json_escape(index_relative_dir(index_dir, report.manifest_path)) << "\",\n"
           << "    \"manifest\": \"" << json_escape(file_name_of(report.manifest_path)) << "\",\n"
           << "    \"pack_id\": " << opts.pack_id << ",\n"
           << "    \"pack\": \"" << json_escape(file_name_of(report.cdn_pack_path)) << "\",\n"
           << "    \"pack_bytes\": " << report.new_pack_bytes << ",\n"
           << "    \"base_versions\": [";
        // A re-pack of the same version is skipped when building the reuse table
        // (see the pm.version == opts.version guard above), so it must not appear
        // here either: listing yourself as your own base publishes an index that
        // points a client at the artifact it is about to replace.
        bool first_base = true;
        for (const auto& pm : opts.previous_manifests) {
            if (pm.version == opts.version) continue;
            if (!first_base) js << ", ";
            first_base = false;
            js << pm.version;
        }
        js << "]\n  }\n";
    }
    js << "}\n";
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
    std::ifstream ifs(index_path, std::ios::binary);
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
    if (!fs::exists(opts.input_dir, ec) || !fs::is_directory(opts.input_dir, ec)) {
        out_error = "Input directory does not exist: " + opts.input_dir;
        return false;
    }
    fs::create_directories(opts.output_dir, ec);
    if (ec) {
        out_error = "Failed to create output directory: " + opts.output_dir;
        return false;
    }
    // Full artifacts may target a different CDN path/bucket than the delta set.
    // When both are produced and no directory was given, they go into a "full"
    // subdirectory: both kits share one pack_id (so the manifests stay byte
    // identical for identical content), therefore they must not share a directory.
    const std::string full_output_dir =
        !opts.full_output_dir.empty() ? opts.full_output_dir
        : (opts.pack_mode == PackMode::Both ? opts.output_dir + "/full" : opts.output_dir);
    if (full_output_dir != opts.output_dir &&
        !VolumeStore::create_directories_durable(full_output_dir)) {
        out_error = "Failed to create full output directory: " + full_output_dir;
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
        for (const auto& dp : pm.download_plan) {
            known_chunks[dp.chunk_id] = dp;
        }
    }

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
            const fs::path as_path(raw);
            if (as_path.is_absolute()) {
                out_error = "Whitelist entry escapes the input directory: " + raw;
                return false;
            }
            for (const auto& part : as_path) {
                // Catches "..", "a/../b" and a trailing "a/.." alike.
                if (part == "..") {
                    out_error = "Whitelist entry escapes the input directory: " + raw;
                    return false;
                }
            }
            const std::string vpath = normalize_vpath(as_path);
            if (vpath.empty()) {
                out_error = "Whitelist entry is empty: " + raw;
                return false;
            }
            if (!seen.insert(vpath).second) {
                out_error = "Whitelist lists the same path twice: " + vpath;
                return false;
            }
            const fs::path full = fs::path(opts.input_dir) / as_path;
            if (!fs::is_regular_file(full, ec)) {
                out_error = "Whitelisted file does not exist: " + vpath;
                return false;
            }
            files.emplace_back(vpath, full);
        }
    } else {
        // The input root, normalized lexically (no filesystem access). fs::relative()
        // resolves volume information, which fails on a WinFsp/FUSE-style mount with
        // ERROR_UNRECOGNIZED_VOLUME and made every scanned file drop out; the virtual
        // path only needs component arithmetic.
        fs::path root = fs::path(opts.input_dir).lexically_normal();
        if (root.filename().empty()) root = root.parent_path();

        // Bind the iterator and check every step. A virtual or network filesystem can fail
        // mid-enumeration, and the range-for form would either throw or, when the error is
        // ignored, quietly produce zero files: the pack then succeeds with an empty release
        // that only shows up as "Files: 0" in the summary. Each step gets its own
        // error_code so one failure cannot be mistaken for a successful stat.
        fs::recursive_directory_iterator it(opts.input_dir, ec), end;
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
                    out_error = "Cannot stat " + entry.path().string() + ": " + stat_ec.message();
                    return false;
                }
                continue;
            }
            fs::path rel = entry.path().lexically_normal().lexically_relative(root);
            if (rel.empty() || *rel.begin() == "..") {
                out_error = "Cannot derive a virtual path for " + entry.path().string() +
                            " under " + root.string();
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

    // Progress is opt-in so the common case pays nothing: the totals below need an extra
    // stat per input, which is only worth doing when a front-end is going to show them.
    std::vector<uint64_t> file_bytes;
    uint64_t bytes_total = 0;
    if (opts.on_progress) {
        file_bytes.reserve(files.size());
        for (const auto& fp : files) {
            std::error_code size_ec;
            const uint64_t sz = static_cast<uint64_t>(fs::file_size(fp.second, size_ec));
            const uint64_t size = size_ec ? 0u : sz;
            file_bytes.push_back(size);
            bytes_total += size;
        }
    }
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

    // CDN outputs. Base publishes a self-contained pack; Delta publishes only what no
    // previous version published. Both are written into the single --out directory, so a
    // release build describes exactly one manifest and one pack.
    const bool base_mode  = opts.pack_mode == PackMode::Base;
    const bool want_delta = opts.pack_mode == PackMode::Delta || opts.pack_mode == PackMode::Both;
    const bool want_full  = opts.pack_mode != PackMode::Delta;
    if (base_mode && !opts.full_output_dir.empty()) {
        out_error = "--pack-mode base writes everything to --out; drop --full-out";
        return false;
    }

    // Full and delta share one pack_id by default: the only thing that ever
    // distinguished them was the file name, and identical content should hash
    // identically. Two pack files with the same id may therefore only coexist in
    // different directories, and only while they carry the same bytes -- i.e. when
    // the delta plan references nothing from history. A version with a previous
    // manifest still has reusable chunks (since the tip is now excluded from
    // reuse), so its delta pack is a strict subset of the full pack and the ids
    // must differ.
    uint32_t full_pack_id = opts.full_pack_id == 0 ? opts.pack_id : opts.full_pack_id;
    if (base_mode) {
        // A base pack is the only pack this version publishes, so it owns the version's id
        // and never needs the incremental offset used to keep a parallel full/delta pair
        // from colliding.
        full_pack_id = opts.pack_id;
    } else if (want_full && want_delta && full_pack_id == opts.pack_id && !known_chunks.empty()) {
        if (opts.full_pack_id == 0) {
            full_pack_id = kIncrementalFullPackIdBase + opts.pack_id;
        } else {
            out_error = "incremental versions need distinct full/delta pack ids "
                        "(drop --full-pack-id, or pass a different value)";
            return false;
        }
    }
    if (want_full && want_delta && full_pack_id == opts.pack_id) {
        std::error_code dir_ec;
        auto normalized = [&](const std::string& dir) {
            auto abs = fs::weakly_canonical(fs::absolute(dir, dir_ec), dir_ec);
            return dir_ec ? fs::path(dir).lexically_normal() : abs;
        };
        if (normalized(full_output_dir) == normalized(opts.output_dir)) {
            out_error = "full and delta packs would share " +
                        pack_file_path(full_output_dir, full_pack_id) +
                        "; pass --full-out <dir> or --full-pack-id <other id>";
            return false;
        }
    }

    const std::string delta_pack_path = want_delta ? pack_file_path(opts.output_dir, opts.pack_id)
                                                   : std::string{};
    const std::string full_pack_path  = want_full  ? pack_file_path(full_output_dir, full_pack_id)
                                                   : std::string{};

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
    if (want_full && !opts.previous_manifests.empty()) {
        const Manifest* tip = nullptr;
        for (const auto& pm : opts.previous_manifests) {
            // Re-packing a version cannot use itself as its own predecessor.
            if (pm.version == opts.version) continue;
            if (tip == nullptr || pm.version > tip->version) tip = &pm;
        }
        if (tip != nullptr) {
            for (const auto& dp : tip->download_plan) prev_tip_chunks.insert(dp.chunk_id);
        }
    }
    const bool tail_clustering = want_full && !prev_tip_chunks.empty();
    const std::string full_tail_path = tail_clustering ? full_pack_path + ".tail.tmp"
                                                      : std::string{};

    // Removes the staging file on every exit path, including the early returns below.
    struct TailFileGuard {
        std::string path;
        bool        active = false;
        ~TailFileGuard() {
            if (!active || path.empty()) return;
            std::error_code ec;
            fs::remove(path, ec);
        }
    } tail_guard{full_tail_path, tail_clustering};

    std::ofstream delta_ofs;
    std::ofstream full_ofs;
    std::ofstream full_tail_ofs;
    if (want_delta) {
        delta_ofs.open(delta_pack_path, std::ios::binary | std::ios::trunc);
        if (!delta_ofs) {
            out_error = "Failed to open CDN pack for writing: " + delta_pack_path;
            return false;
        }
    }
    if (want_full) {
        full_ofs.open(full_pack_path, std::ios::binary | std::ios::trunc);
        if (!full_ofs) {
            out_error = "Failed to open full CDN pack for writing: " + full_pack_path;
            return false;
        }
        if (tail_clustering) {
            full_tail_ofs.open(full_tail_path, std::ios::binary | std::ios::trunc);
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
    struct PendingFile {
        uint32_t  key_id = 0;
        FileEntry entry;
    };
    std::vector<PendingFile> pending_files;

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

        FileEntry fe{};
        fe.virtual_path = vpath;
        fe.tags = std::move(tags);
        Blake3Hasher file_hasher;

        bool chunk_ok = chunker.chunk_file(full_path.string(),
            [&](uint64_t raw_off, const uint8_t* data, size_t len) -> bool {
                file_hasher.update(data, len);
                fe.raw_size += len;
                out_report.total_raw_bytes += len;
                out_report.total_chunks++;

                CompressResult cr = smart_compress(data, len, opts.compression_level);
                if ((cr.flags & kChunkFlagCompressed) == 0) {
                    out_report.raw_fallback_chunks++;
                }

                MleEncryptedChunk mle = mle_encrypt_chunk(chunk_salt, cr.payload.data(), cr.payload.size());

                ChunkRef cref{};
                cref.chunk_id   = mle.chunk_id;
                cref.enc_key    = mle.enc_key;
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
                if (want_full) {
                    // Every chunk of this version goes into the self-contained pack,
                    // regardless of whether an older version already published it. What
                    // changes with a previous manifest is only *where*: the previous
                    // version's chunks stay in front, everything new lands in the tail.
                    const bool in_prev_tip = prev_tip_chunks.find(mle.chunk_id) !=
                                             prev_tip_chunks.end();
                    full_dp.chunk_id       = mle.chunk_id;
                    full_dp.remote_pack_id = full_pack_id;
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
                    out_report.full_pack_bytes += comp_len;
                    out_report.full_plan_chunks++;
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
                emitted.emplace(mle.chunk_id, full_dp);
                return true;
            });

        if (!chunk_ok) {
            out_error = "Failed to chunk file: " + full_path.string();
            return false;
        }
        fe.file_hash = file_hasher.finalize();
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
    if (want_full) {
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
                std::ifstream tail_in(full_tail_path, std::ios::binary);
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
            fs::remove(full_tail_path, rm_ec);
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
        if (want_full) {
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

    if (want_full) {
        // The full manifest must cover the full pack exactly; a mismatch means the
        // published pair is unusable by a fresh install and cannot be recovered by
        // falling back to delta.
        if (full_cursor != out_report.full_pack_bytes ||
            static_cast<uint64_t>(fs::file_size(full_pack_path, ec)) != out_report.full_pack_bytes) {
            out_error = "Full pack self-check failed: plan covers " + std::to_string(full_cursor) +
                        " bytes but the pack holds " +
                        std::to_string(fs::file_size(full_pack_path, ec));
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
            if (static_cast<uint64_t>(dp.remote_offset) + dp.comp_len > delta_cursor) {
                out_error = "Delta manifest references bytes outside its own pack: chunk at " +
                            std::to_string(dp.remote_offset) + "+" +
                            std::to_string(dp.comp_len) + " but the pack holds " +
                            std::to_string(delta_cursor) + " bytes";
                return false;
            }
        }
    }

    if (want_delta) {
        const std::string man_path = manifest_file_path(opts.output_dir, opts.version, false);
        if (!save_manifest_file(man_path, delta_manifest)) {
            out_error = "Failed to write manifest: " + man_path;
            return false;
        }
        out_report.manifest_path  = man_path;
        out_report.cdn_pack_path  = delta_pack_path;
    }
    if (want_full) {
        // Base publishes plain names (manifest_vNNNN.bin) because it is the version's only
        // manifest; the legacy Full mode keeps the .full suffix so a Both build can keep
        // its delta and full files side by side.
        const std::string full_man_path = manifest_file_path(full_output_dir, opts.version, !base_mode);
        if (!save_manifest_file(full_man_path, full_manifest)) {
            out_error = "Failed to write full manifest: " + full_man_path;
            return false;
        }
        out_report.full_manifest_path = full_man_path;
        out_report.full_pack_path     = full_pack_path;
    }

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
           << "  \"manifest\": \"" << json_escape(file_name_of(out_report.full_manifest_path)) << "\",\n"
           << "  \"pack_id\": " << full_pack_id << ",\n"
           << "  \"pack\": \"" << json_escape(file_name_of(out_report.full_pack_path)) << "\",\n"
           << "  \"pack_bytes\": " << out_report.full_pack_bytes << ",\n"
           << "  \"chunks\": " << out_report.full_plan_chunks << "\n"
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
    const std::string idx_body = build_release_index(opts, out_report, opts.output_dir,
                                                     full_pack_id, want_full, want_delta);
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

void push_unique_manifest(std::vector<Manifest>& chain, Manifest manifest) {
    for (const auto& existing : chain) {
        if (existing.version == manifest.version) return;
    }
    chain.push_back(std::move(manifest));
}

} // namespace

bool load_previous_manifest_chain(const std::string& path_or_dir,
                                  std::vector<Manifest>& out_chain,
                                  std::string& out_error) {
    std::error_code ec;
    std::map<uint32_t, std::string> manifests; // version -> manifest path
    std::map<uint32_t, bool> manifest_is_full;

    if (fs::is_directory(path_or_dir, ec)) {
        for (const auto& entry : fs::directory_iterator(path_or_dir, ec)) {
            if (ec) { out_error = "Cannot scan manifest directory: " + path_or_dir; return false; }
            if (!entry.is_regular_file(ec)) continue;
            const std::string name = entry.path().filename().string();
            uint32_t version = 0;
            bool full = false;
            if (parse_manifest_filename(name, version, full)) {
                // Both manifests describe the same version; load only one to avoid
                // duplicating every chunk lookup. Prefer the delta (its locations
                // are the newest), but fall back to the full manifest so a
                // directory holding only full artifacts is still a valid base.
                auto it = manifests.find(version);
                if (it == manifests.end() || (manifest_is_full[version] && !full)) {
                    manifests[version] = entry.path().string();
                    manifest_is_full[version] = full;
                }
            }
        }
        if (manifests.empty()) {
            out_error = "No manifest_v*.bin found in " + path_or_dir;
            return false;
        }
        // Every manifest in the directory is a valid reuse base, including the
        // newest one. Filtering by the release indexes' base_versions would drop
        // the current tip (it is nobody's base yet), which silently turns the next
        // delta into a full re-pack.
        for (const auto& kv : manifests) {
            Manifest m{};
            if (!load_manifest_file(kv.second, m)) {
                out_error = "Failed to load previous manifest: " + kv.second;
                return false;
            }
            push_unique_manifest(out_chain, std::move(m));
        }
    } else {
        Manifest m{};
        if (!load_manifest_file(path_or_dir, m)) {
            out_error = "Failed to load previous manifest: " + path_or_dir;
            return false;
        }
        // Follow this manifest's own release index back through base_versions so a
        // single file argument still brings the whole ancestor chain.
        const std::string dir = fs::path(path_or_dir).parent_path().string();
        std::vector<uint32_t> pending;
        std::vector<uint32_t> visited{m.version};
        push_unique_manifest(out_chain, std::move(m));

        std::vector<uint32_t> bases;
        std::ostringstream idx_name;
        idx_name << dir << "/release_v" << std::setw(4) << std::setfill('0') << visited.front()
                 << ".json";
        if (read_index_base_versions(idx_name.str(), bases)) {
            for (uint32_t v : bases) pending.push_back(v);
        }
        while (!pending.empty()) {
            const uint32_t version = pending.back();
            pending.pop_back();
            if (std::find(visited.begin(), visited.end(), version) != visited.end()) continue;
            visited.push_back(version);
            std::ostringstream man_name;
            man_name << dir << "/manifest_v" << std::setw(4) << std::setfill('0') << version
                     << ".bin";
            Manifest ancestor{};
            // Match the directory scan: a version published only as a full kit is
            // still a valid reuse base, so fall back to its full manifest instead
            // of dropping the ancestor and shrinking the reuse window.
            if (!load_manifest_file(man_name.str(), ancestor)) {
                std::ostringstream full_name;
                full_name << dir << "/manifest_v" << std::setw(4) << std::setfill('0') << version
                          << ".full.bin";
                if (!load_manifest_file(full_name.str(), ancestor)) continue;
            }
            std::ostringstream anc_idx;
            anc_idx << dir << "/release_v" << std::setw(4) << std::setfill('0') << version
                    << ".json";
            std::vector<uint32_t> ancestor_bases;
            if (read_index_base_versions(anc_idx.str(), ancestor_bases)) {
                for (uint32_t v : ancestor_bases) pending.push_back(v);
            }
            push_unique_manifest(out_chain, std::move(ancestor));
        }
    }

    std::sort(out_chain.begin(), out_chain.end(),
              [](const Manifest& a, const Manifest& b) { return a.version < b.version; });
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
        if (fs::is_regular_file(p, ec)) {
            list.push_back(p);
        } else if (fs::is_directory(p, ec)) {
            for (const auto& e : fs::recursive_directory_iterator(p, ec)) {
                if (e.is_regular_file(ec)) list.push_back(e.path());
            }
            std::sort(list.begin(), list.end());
        } else {
            return false;
        }
        for (const auto& f : list) {
            bool ok = chunker.chunk_file(f.string(), [&](uint64_t, const uint8_t* data, size_t len) {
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
