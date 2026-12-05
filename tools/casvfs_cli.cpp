#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/ingest.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/vfs.hpp"
#include "cli_config.hpp"
#include "file_list.hpp"
#include "ab_rewrite.hpp"
#include "progress.hpp"
#include "utf8_argv.hpp"
#include "../src/fs_utf8.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;

namespace {

// Loads a manifest and, when that fails, says why. A file that is present, carries the
// CMNF magic and only differs in fmt_ver is an upgrade mismatch, not corruption: the
// plain bool from load_manifest_file() cannot tell those apart, and reporting
// "failed to load" for an old manifest sends an operator looking at the disk instead of
// at the format.
bool load_manifest_or_explain(const std::string& path, casvfs::Manifest& out) {
    if (casvfs::load_manifest_file(path, out)) return true;

    std::ifstream ifs(casvfs::fsutf8::path_from_utf8(path), std::ios::binary);
    if (!ifs) {
        std::cerr << "Failed to load manifest: " << path << " (cannot open)\n";
        return false;
    }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)),
                             std::istreambuf_iterator<char>());
    uint32_t fmt = 0;
    if (!casvfs::peek_manifest_fmt_ver(buf.data(), buf.size(), fmt)) {
        std::cerr << "Failed to load manifest: " << path
                  << " (not a CMNF manifest, or truncated)\n";
        return false;
    }
    if (fmt != casvfs::kManifestFmtVer) {
        std::cerr << "Incompatible manifest format v" << fmt << " in " << path
                  << " (this build requires fmt_ver=" << casvfs::kManifestFmtVer
                  << "). Rebuild the release with the current tools; an old manifest\n"
                     "  cannot be read or converted in place.\n";
        return false;
    }
    std::cerr << "Failed to load manifest: " << path
              << " (fmt_ver=" << fmt << " but the body is corrupt or truncated)\n";
    return false;
}

bool parse_u32(const std::string& s, uint32_t& out) {
    if (s.empty() || s[0] == '-') return false;
    try {
        size_t idx = 0;
        unsigned long v = std::stoul(s, &idx, 10);
        if (idx != s.size() || v > std::numeric_limits<uint32_t>::max()) return false;
        out = static_cast<uint32_t>(v);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_u64(const std::string& s, uint64_t& out) {
    if (s.empty() || s[0] == '-') return false;
    try {
        size_t idx = 0;
        unsigned long long v = std::stoull(s, &idx, 10);
        if (idx != s.size()) return false;
        out = static_cast<uint64_t>(v);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_int(const std::string& s, int& out) {
    if (s.empty()) return false;
    try {
        size_t idx = 0;
        int v = std::stoi(s, &idx, 10);
        if (idx != s.size()) return false;
        out = v;
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_double(const std::string& s, double& out) {
    if (s.empty()) return false;
    try {
        size_t idx = 0;
        double v = std::stod(s, &idx);
        if (idx != s.size()) return false;
        out = v;
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_key_arg(const std::string& arg, uint32_t& out_id, casvfs::Key32& out_key) {
    auto sep = arg.find(':');
    if (sep == std::string::npos) return false;
    if (!parse_u32(arg.substr(0, sep), out_id)) return false;
    return casvfs::from_hex(arg.substr(sep + 1), out_key);
}

bool parse_pack_mode(const std::string& s, casvfs::PackMode& out) {
    if (s == "delta") { out = casvfs::PackMode::Delta; return true; }
    if (s == "base")  { out = casvfs::PackMode::Base;  return true; }
    return false;
}

const char* pack_mode_name(casvfs::PackMode m) {
    return m == casvfs::PackMode::Base ? "base" : "delta";
}

std::string cdn_pack_path(const std::string& cdn_dir, uint32_t pack_id) {
    std::ostringstream oss;
    oss << cdn_dir << "/cdn_pack_v" << std::setw(4) << std::setfill('0') << pack_id << ".bin";
    return oss.str();
}

void print_usage(const char* prog) {
    std::cout
        << "casvfs_cli - FastCDC + CAS Game Hot-Update End-to-End Test & Ops CLI\n"
        << "Active codec: " << casvfs::active_codec_name() << "\n\n"
        << "Commands:\n"
        << "  pack          Package an input directory into CDN pack + version manifest\n"
        << "  make-patch    Derive a hotfix layer from two published releases\n"
        << "  plan          Compare local CAS store against a manifest and print download plan\n"
        << "  sync          Download missing chunks from local CDN pack files (simulated HTTP Range) & commit\n"
        << "  dump          Extract/dump a virtual file from local CAS store (with BLAKE3 verification)\n"
        << "  ls            List unlocked virtual files in the local CAS store\n"
        << "  add-key       Add an envelope key (id:64hex) to local store keyring\n"
        << "  remove-key    Drop an envelope key (by key id) from the local keyring\n"
        << "  activate      Activate a manifest on the local CAS store\n"
        << "  gc            Run Mark-Sweep-Compact volume garbage collection\n"
        << "  subscribe     Subscribe to a tag (persisted in subscriptions.bin)\n"
        << "  subscript     Set or show the whole subscription from a root profile\n"
        << "  unsubscribe   Drop a tag subscription (refused for the default tag)\n"
        << "  pin           Protect one file from GC regardless of its tag\n"
        << "  unpin         Stop protecting a pinned file\n"
        << "  rebuild-index Rebuild local_index.bin by scanning vol_XXXX.dat 44B frame headers\n"
        << "  inspect       Inspect a manifest file and decrypt accessible envelopes\n"
        << "  diff-dedup    Measure FastCDC chunk & byte reuse ratio between two builds\n"
        << "  genkey        Derive a deterministic 32-byte hex key via BLAKE3\n\n"
        << "Global options (any command):\n"
        << "  --config <file>  Load options from a config file (repeatable; 'include = x' nests)\n"
        << "                   Line format: 'key = value', sections '[pack]' '[sync]' ...,\n"
        << "                   '#' comments. 'salt'/'key' accept file:<path> or env:<NAME>.\n"
        << "                   Command line overrides the file. --dump-config shows the result.\n\n"
        << "Examples:\n"
        << "  " << prog << " pack --in ./assets_v1 --out ./cdn --version 261119 --salt <64hex> --key 0:<64hex> \\\n"
        << "            --pack-mode base     # self-contained base release\n"
        << "  " << prog << " pack --in ./assets_v2 --out ./cdn --version 261204 --salt <64hex> --key 0:<64hex> \\\n"
        << "            --pack-mode delta --prev-manifest ./cdn   # incremental on top of history\n"
        << "       (base and delta both write one manifest + one pack into --out;\n"
        << "        release_vNNNN.json describes that single pair, base.json records the baseline.)\n"
        << "  " << prog << " plan --store ./client_store --manifest ./cdn/manifest_v0100.bin [--verbose]\n"
        << "  " << prog << " sync --store ./client_store --cdn ./cdn --manifest ./cdn/manifest_v0100.bin --key 0:<64hex>\n"
        << "  " << prog << " ls   --store ./client_store\n"
        << "  " << prog << " dump --store ./client_store --file ab/scene_01.ab --out ./dumped_scene.ab\n"
        << "  " << prog << " gc   --store ./client_store --threshold 0.35 --max-volumes 3\n"
        << "  " << prog << " verify  --manifest ./cdn/manifest_v0100.bin [--cdn ./cdn]\n"
        << "  " << prog << " pack ... --profile standard:core,main,package\n"
        << "  " << prog << " make-patch --from ./cdn/m100.bin --to ./cdn/m101.bin --key 0:<hex>\n"
        << "  " << prog << " sync --store ./s --cdn ./cdn --patch ./cdn/patch_v0100_p0001.bin\n"
        << "  " << prog << " profile --manifest ./cdn/m100.bin --list\n"
        << "  " << prog << " profile --store ./s --manifest ./cdn/m100.bin --name standard\n"
        << "  " << prog << " retain  --cdn ./cdn [--verbose]\n"
        << "  " << prog << " pack --config ./deploy/v201.conf   # same as the flags above\n";
}

// Declared here rather than defined: the pack summary and the release-reference walk sit
// above the retention tooling these were written for, and moving the definitions up would
// only churn the diff.
std::string pack_name_for(uint32_t pack_id);
bool pack_id_from_name(const std::string& name, uint32_t& out_id);
bool manifest_version_from_name(const std::string& name, uint32_t& out_version,
                                bool* out_is_root = nullptr);
std::string human_size(uint64_t bytes);

// One pack a release still needs, and what it claims from it.
struct PackNeed {
    uint64_t chunks    = 0;   // data chunks referenced
    uint64_t first     = std::numeric_limits<uint64_t>::max();
    uint64_t end       = 0;   // exclusive
};

struct ReleaseRefs {
    uint32_t    version = 0;
    std::map<uint32_t, PackNeed> packs;
};

// Defined further down, next to the retention tooling it was written for; the pack
// summary needs it to print which packs a release still references.
bool collect_release_refs(const std::string& manifest_path, const std::string& cdn_dir,
                          bool check_hash, ReleaseRefs& out, std::string& err);

// Reads one sub-manifest image out of a pack: the stored bytes and, when decompression
// succeeds, the plain manifest image.

// "It failed" is not actionable: a hash mismatch means re-download, a volume write means
// free up space or fix permissions, and an index write means the data landed but the
// snapshot did not. Each of those sends the operator somewhere different - being told
// "hash mismatch or I/O error" once cost a full debugging round when the disk was full.
static void explain_commit_failure(const casvfs::VolumeStore::CommitError& why,
                                   const char* what) {
    std::cerr << "Failed to commit " << what << ": ";
    switch (why.reason) {
        case casvfs::VolumeStore::CommitFailure::HashMismatch:
            std::cerr << "a chunk's bytes do not match its id (corrupt transfer)" << '\n';
            break;
        case casvfs::VolumeStore::CommitFailure::VolumeWrite:
            std::cerr << "cannot write the store's volume files";
            if (why.sys_errno == ENOSPC) {
                std::cerr << " (no space left on the store's volume)";
            } else if (why.sys_errno != 0) {
                std::cerr << " (errno " << why.sys_errno << ')';
            }
            std::cerr << '\n';
            break;
        case casvfs::VolumeStore::CommitFailure::IndexPersist:
            std::cerr << "chunks were written but local_index.bin could not be saved" << '\n';
            break;
        case casvfs::VolumeStore::CommitFailure::None:
            std::cerr << "unknown error" << '\n';
            break;
    }
}

// Commits downloaded chunks in bounded batches instead of holding the whole download in
// memory. A first install is 12-43 GB: buffering it all meant peak RSS equal to the release
// size, so a large sync failed with bad_alloc long before it was ever a disk problem. The
// bytes are durable per batch and the pending manifest registered before the loop protects
// them, so an interrupted run resumes instead of restarting.
class ChunkBatchCommitter {
public:
    ChunkBatchCommitter(casvfs::CasVfs& vfs, const char* what, size_t threshold_bytes)
        : vfs_(vfs), what_(what), threshold_(threshold_bytes ? threshold_bytes : (64u << 20)) {}

    // Returns false only after reporting the reason; the caller should stop.
    bool add(casvfs::VolumeStore::PendingChunk chunk) {
        pending_bytes_ += chunk.ciphertext.size();
        pending_.push_back(std::move(chunk));
        if (pending_bytes_ < threshold_) return true;
        return flush();
    }

    bool flush() {
        if (pending_.empty()) return true;
        casvfs::VolumeStore::CommitError why{};
        if (!vfs_.commit_downloaded_chunks(pending_, nullptr, true, &why)) {
            explain_commit_failure(why, what_);
            return false;
        }
        committed_chunks_ += pending_.size();
        committed_bytes_ += pending_bytes_;
        pending_.clear();
        pending_bytes_ = 0;
        return true;
    }

    uint64_t committed_chunks() const { return committed_chunks_ + pending_.size(); }
    uint64_t committed_bytes() const { return committed_bytes_ + pending_bytes_; }

private:
    casvfs::CasVfs&                                      vfs_;
    const char*                                          what_;
    size_t                                               threshold_;
    std::vector<casvfs::VolumeStore::PendingChunk>        pending_;
    uint64_t                                             pending_bytes_ = 0;
    uint64_t                                             committed_chunks_ = 0;
    uint64_t                                             committed_bytes_ = 0;
};

int cmd_pack(int argc, char** argv) {
    // --ab-rewrite: decompress UnityFS bundles in memory before packing, so a small edit no
    // longer reshuffles their compressed blocks (which is what makes a delta large today).
    bool ab_rewrite = false;
    // The transform below runs on the prefetcher's worker threads (IngestOptions requires it
    // to be thread-safe), so every counter is atomic: a plain uint64_t incremented from several
    // threads is a data race, which is UB and loses counts.
    struct AbStats {
        std::atomic<uint64_t> rewritten{0};
        std::atomic<uint64_t> already_plain{0};
        std::atomic<uint64_t> not_bundle{0};
        std::atomic<uint64_t> too_large{0};
        std::atomic<uint64_t> failed{0};
    } ab_stats;
    casvfs::IngestOptions opts{};
    bool has_salt = false;
    bool has_pack_id = false;
    std::string file_list_path;
    // Tag selection applied to the file list: only the entries whose tags match are packed.
    file_list::TagFilter tag_filter{};
    std::vector<std::string> prev_manifest_paths;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto need_val = [&]() -> const char* {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << a << "\n";
                return nullptr;
            }
            return argv[++i];
        };
        if (a == "--in") {
            const char* v = need_val(); if (!v) return 1;
            opts.input_dir = v;
        } else if (a == "--out" || a == "--delta-out") {
            // --out is the single output directory for base and delta builds. --delta-out is
            // the older spelling and still names the same directory.
            const char* v = need_val(); if (!v) return 1;
            opts.output_dir = v;
        } else if (a == "--version") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.version)) { std::cerr << "Invalid --version: " << v << "\n"; return 1; }
        } else if (a == "--salt-id") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.salt_id)) { std::cerr << "Invalid --salt-id: " << v << "\n"; return 1; }
        } else if (a == "--pack-id") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.pack_id)) { std::cerr << "Invalid --pack-id: " << v << "\n"; return 1; }
            has_pack_id = true;
        } else if (a == "--salt") {
            const char* v = need_val(); if (!v) return 1;
            if (!casvfs::from_hex(v, opts.global_salt)) { std::cerr << "Invalid --salt (expected 64 hex)\n"; return 1; }
            has_salt = true;
        } else if (a == "--key") {
            const char* v = need_val(); if (!v) return 1;
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(v, kid, k)) { std::cerr << "Invalid --key (expected id:64hex)\n"; return 1; }
            opts.envelope_keys[kid] = k;
        } else if (a == "--rule") {
            const char* v = need_val(); if (!v) return 1;
            std::string s = v;
            auto sep = s.rfind(':');
            if (sep == std::string::npos) { std::cerr << "Invalid --rule (expected prefix:key_id)\n"; return 1; }
            casvfs::EnvelopeRule r{};
            r.path_prefix = s.substr(0, sep);
            if (!parse_u32(s.substr(sep + 1), r.key_id)) { std::cerr << "Invalid key_id in --rule\n"; return 1; }
            opts.rules.push_back(std::move(r));
        } else if (a == "--domain-rule") {
            const char* v = need_val(); if (!v) return 1;
            std::string s = v;
            auto p2 = s.rfind(':');
            auto p1 = (p2 != std::string::npos && p2 > 0) ? s.rfind(':', p2 - 1) : std::string::npos;
            if (p1 == std::string::npos || p2 == std::string::npos) {
                std::cerr << "Invalid --domain-rule (expected prefix:key_id:64hex_salt)\n";
                return 1;
            }
            casvfs::EnvelopeRule r{};
            r.path_prefix = s.substr(0, p1);
            if (!parse_u32(s.substr(p1 + 1, p2 - p1 - 1), r.key_id)) { std::cerr << "Invalid key_id in --domain-rule\n"; return 1; }
            r.use_domain_salt = true;
            if (!casvfs::from_hex(s.substr(p2 + 1), r.domain_salt)) { std::cerr << "Invalid domain salt hex\n"; return 1; }
            opts.rules.push_back(std::move(r));
        } else if (a == "--pack-mode") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_pack_mode(v, opts.pack_mode)) {
                std::cerr << "Invalid --pack-mode (expected base|delta)\n";
                return 1;
            }
        } else if (a == "--allow-salt-change") {
            opts.allow_salt_change = true;
        } else if (a == "--ab-rewrite") {
            ab_rewrite = true;
        } else if (a == "--read-threads") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.read_threads)) {
                std::cerr << "Invalid --read-threads" << char(10);
                return 1;
            }
        } else if (a == "--prev-manifest") {
            const char* v = need_val(); if (!v) return 1;
            prev_manifest_paths.emplace_back(v);
        } else if (a == "--min") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.min_size)) { std::cerr << "Invalid --min\n"; return 1; }
        } else if (a == "--avg") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.avg_size)) { std::cerr << "Invalid --avg\n"; return 1; }
        } else if (a == "--max") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.max_size)) { std::cerr << "Invalid --max\n"; return 1; }
        } else if (a == "--level") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_int(v, opts.compression_level)) { std::cerr << "Invalid --level\n"; return 1; }
        } else if (a == "--file-list") {
            const char* v = need_val(); if (!v) return 1;
            file_list_path = v;
        } else if (a == "--tags") {
            const char* v = need_val(); if (!v) return 1;
            tag_filter.tags = file_list::detail::split_csv(v);
        } else if (a == "--tag-prefix") {
            const char* v = need_val(); if (!v) return 1;
            for (auto& p : file_list::detail::split_csv(v)) tag_filter.prefixes.push_back(p);
        } else if (a == "--exclude-tags") {
            const char* v = need_val(); if (!v) return 1;
            for (auto& p : file_list::detail::split_csv(v)) tag_filter.excludes.push_back(p);
        } else if (a == "--profile") {
            // "name:tag1,tag2" - a profile is now just a named tag set. It is validated at
            // pack time (sorted, unique, must contain the default tag), so a typo fails here
            // rather than shipping a profile a client cannot use.
            const char* v = need_val(); if (!v) return 1;
            const std::string spec = v;
            const size_t colon = spec.find(':');
            if (colon == std::string::npos || colon == 0 || colon + 1 >= spec.size()) {
                std::cerr << "Invalid --profile '" << spec
                          << "' (expected <name>:<tag1,tag2,...>)\n";
                return 1;
            }
            casvfs::DownloadProfile profile{};
            profile.name = spec.substr(0, colon);
            for (auto& tag : file_list::detail::split_csv(spec.substr(colon + 1))) {
                if (!tag.empty()) profile.tags.push_back(tag);
            }
            std::sort(profile.tags.begin(), profile.tags.end());
            profile.tags.erase(std::unique(profile.tags.begin(), profile.tags.end()),
                               profile.tags.end());
            opts.profiles.push_back(std::move(profile));
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    if (opts.input_dir.empty() || opts.output_dir.empty() || !has_salt || opts.envelope_keys.empty()) {
        std::cerr << "Missing required arguments (--in, --out, --salt, --key)\n";
        return 1;
    }
    if (!has_pack_id) opts.pack_id = opts.version;

    std::string err;

    // --file-list turns the run into a strict whitelist: --in becomes only the root
    // that resolves the listed paths, and everything else in the tree is ignored.
    if (!file_list_path.empty()) {
        std::vector<file_list::Entry> listed;
        if (!file_list::load(file_list_path, listed, err)) {
            std::cerr << err << "\n";
            return 1;
        }
        const size_t before_filter = listed.size();
        if (!tag_filter.empty()) {
            tag_filter.default_tag = opts.default_tag;
            listed = file_list::apply_tag_filter(listed, tag_filter);
            if (listed.empty()) {
                std::cerr << "No entry in " << file_list_path
                          << " matches the tag filter (kept 0 of " << before_filter << ")\n";
                return 1;
            }
            std::cout << "Tag filter kept " << listed.size() << " of " << before_filter
                      << " listed file(s)\n";
        }
        auto tags_by_path = std::make_shared<std::map<std::string, std::vector<std::string>>>();
        for (const auto& entry : listed) {
            opts.include_files.push_back(entry.path);
            (*tags_by_path)[entry.path] = entry.tags;
        }
        opts.tag_resolver = [tags_by_path](const std::string& virtual_path,
                                           std::vector<std::string>& out_tags) {
            const auto it = tags_by_path->find(virtual_path);
            if (it == tags_by_path->end()) return false; // not whitelisted
            out_tags = it->second;
            return true;
        };
    } else if (!tag_filter.empty()) {
        // Without a file list every file gets default_tag, so there is nothing to select
        // on; refusing beats packing the whole tree under a filter that did nothing.
        std::cerr << "--tags / --tag-prefix / --exclude-tags need --file-list: tags come\n"
                     "  from the '<path> = tag,tag' entries, and without it every file is\n"
                     "  packed under the default tag.\n";
        return 1;
    }

    // Resolve the version chain starting from the earliest base version: a
    // manifest file or the pack output directory both work, and the chain is
    // closed over each release index so the delta pack can reference history.
    for (const auto& p : prev_manifest_paths) {
        if (!casvfs::load_previous_manifest_chain(p, opts.previous_manifests, err)) {
            std::cerr << err << "\n";
            return 1;
        }
    }

    if (ab_rewrite) {
        // Bounded by the prefetcher: a file above the prefetch cap is read inline by the main
        // thread and would be rewritten there anyway, so the same limit applies to both.
        AbRewriteOptions ab_opts{};
        ab_opts.raw_blocks_info = true;   // fixed on purpose: switching between raw/keep
                                          // between releases would change every bundle's
                                          // bytes and throw away all chunk reuse
        // 64 MiB: the packer's own prefetch cap. Anything larger is read by the main thread,
        // so bounding the rewrite the same way keeps the two paths identical.
        ab_opts.max_input_bytes = size_t(64) << 20;
        opts.content_transform = [ab_opts, &ab_stats](const std::string& vpath,
                                                      std::vector<uint8_t>& data,
                                                      std::string& err) {
            std::vector<uint8_t> out;
            std::string why;
            switch (ab_rewrite_memory(data.data(), data.size(), ab_opts, out, why)) {
                case AbRewriteResult::Rewritten:
                    data = std::move(out);
                    ab_stats.rewritten.fetch_add(1, std::memory_order_relaxed);
                    return true;
                case AbRewriteResult::AlreadyPlain:
                    ab_stats.already_plain.fetch_add(1, std::memory_order_relaxed);
                    return true;
                case AbRewriteResult::NotABundle:
                    ab_stats.not_bundle.fetch_add(1, std::memory_order_relaxed);
                    return true;
                case AbRewriteResult::TooLarge:
                    // Pass through and say so: one oversized bundle must not stop a release.
                    ab_stats.too_large.fetch_add(1, std::memory_order_relaxed);
                    return true;
                case AbRewriteResult::Unsupported:
                    ab_stats.failed.fetch_add(1, std::memory_order_relaxed);
                    err = "unsupported asset bundle " + vpath + (why.empty() ? "" : ": " + why);
                    return false;
                case AbRewriteResult::Corrupt:
                    // Never pass a truncated bundle through: it would ship a package that only
                    // breaks when a player opens that screen.
                    ab_stats.failed.fetch_add(1, std::memory_order_relaxed);
                    err = "corrupt asset bundle " + vpath + (why.empty() ? "" : ": " + why);
                    return false;
            }
            return false;
        };
    }

    casvfs::IngestReport rep{};
    cli_progress::PackReporter reporter;
    opts.on_progress = std::ref(reporter);
    const bool ingested = casvfs::run_ingest(opts, rep, err);
    reporter.finish(); // close the in-place line before the summary
    if (!ingested) {
        std::cerr << "Pack failed: " << err << "\n";
        return 1;
    }

    std::cout << "Pack succeeded (codec=" << casvfs::active_codec_name()
              << ", mode=" << pack_mode_name(opts.pack_mode) << ")\n"
              << "  Release Index:   " << rep.release_index_path << "\n";
    if (opts.pack_mode == casvfs::PackMode::Base) {
        std::cout << "  Base Index:      " << rep.base_index_path << "\n";
    }
    std::cout << "  Manifest:        " << rep.manifest_path << "\n"
              << "  Pack:            " << rep.pack_path << "\n"
              << "  Files:           " << rep.total_files << "\n"
              << "  Raw Bytes:       " << rep.total_raw_bytes << "\n"
              << "  Total Chunks:    " << rep.total_chunks << "\n"
              << "  Raw Fallbacks:   " << rep.raw_fallback_chunks << "\n"
              << "  Pack Chunks:     " << rep.new_unique_chunks << "\n"
              << "  Pack Bytes:      " << rep.new_pack_bytes << "\n"
              << "  Reused Chunks:   " << rep.reused_chunks << "\n";

    // Operational aid: a release is only usable while the packs its manifest still references
    // are on the CDN, so print that set. In Base mode it is just this pack.
    const std::string refs_source = rep.manifest_path;
    if (!refs_source.empty()) {
        ReleaseRefs refs{};
        std::string refs_err;
        if (collect_release_refs(refs_source, casvfs::fsutf8::utf8_from_path(casvfs::fsutf8::path_from_utf8(refs_source).parent_path()),
                                 false, refs, refs_err)) {
            std::vector<uint32_t> packs;
            for (const auto& kv : refs.packs) packs.push_back(kv.first);
            std::sort(packs.begin(), packs.end());
            if (ab_rewrite) {
                // .load() so the line reads a value: operator<< has no atomic
                // overload, and reading it through the implicit conversion would
                // only compile by accident of the value type.
                const auto rel = std::memory_order_relaxed;
                std::cout << "  AB Rewrite:      "
                          << ab_stats.rewritten.load(rel) << " rewritten, "
                          << ab_stats.already_plain.load(rel) << " already plain, "
                          << ab_stats.not_bundle.load(rel) << " not a bundle, "
                          << ab_stats.too_large.load(rel) << " too large" << "\n";
            }
            std::cout << "  Pack Refs:       ";
            const size_t listed = std::min<size_t>(packs.size(), 8);
            for (size_t i = 0; i < listed; ++i) std::cout << "v" << packs[i] << ' ';
            if (packs.size() > listed) std::cout << "... (" << packs.size() << " total)";
            std::cout << "\n";
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// make-patch: derive a hotfix layer from two published releases
// ---------------------------------------------------------------------------
//
// This is the one patch command that does not pack anything: a patch is the file-table delta
// between two releases, and the bytes it references are already on the CDN. It reads two
// manifests (either form), diffs their file tables and seals the difference.
int cmd_make_patch(int argc, char** argv) {
    casvfs::PatchBuildOptions opts{};
    casvfs::Keyring kr;
    bool have_keys = false;
    std::vector<std::pair<uint32_t, casvfs::Key32>> key_list;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        auto need = [&](const char* name) -> const char* {
            if (i + 1 >= argc) {
                std::cerr << name << " requires a value\n";
                return nullptr;
            }
            return argv[++i];
        };
        if (a == "--from") {
            const char* v = need("--from");
            if (!v) return 1;
            opts.from_manifest = v;
        } else if (a == "--to") {
            const char* v = need("--to");
            if (!v) return 1;
            opts.to_manifest = v;
        } else if (a == "--out") {
            const char* v = need("--out");
            if (!v) return 1;
            opts.output_dir = v;
        } else if (a == "--patch") {
            const char* v = need("--patch");
            if (!v || !parse_u32(v, opts.patch_id)) {
                std::cerr << "Invalid --patch\n";
                return 1;
            }
        } else if (a == "--max-files") {
            const char* v = need("--max-files");
            uint32_t n = 0;
            if (!v || !parse_u32(v, n)) {
                std::cerr << "Invalid --max-files\n";
                return 1;
            }
            opts.max_files = n;
        } else if (a == "--level") {
            const char* v = need("--level");
            if (!v || !parse_int(v, opts.compression_level)) {
                std::cerr << "Invalid --level\n";
                return 1;
            }
        } else if (a == "--key") {
            const char* v = need("--key");
            if (!v) return 1;
            uint32_t kid = 0;
            casvfs::Key32 k{};
            if (!parse_key_arg(v, kid, k)) {
                std::cerr << "Invalid --key (expect id:64hex)\n";
                return 1;
            }
            key_list.emplace_back(kid, k);
            have_keys = true;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    if (opts.from_manifest.empty() || opts.to_manifest.empty()) {
        std::cerr
            << "Usage: casvfs_cli make-patch --from <manifest|root> --to <manifest|root> "
               "[--out <dir>] [--patch <id>] "
               "--key id:64hex... [--max-files <n>] [--level <n>]\n"
               "  Diffs the two releases' file tables and writes patch_v<from>_p<id>.bin into\n"
               "  --out (default: the directory holding --to).\n"
               "  No pack is written: every chunk the patch references already lives in the\n"
               "  packs the two manifests describe.\n";
        return 2;
    }
    if (!have_keys) {
        std::cerr << "make-patch needs at least one --key: both releases' envelopes must be\n"
                     "  opened to diff their file tables\n";
        return 1;
    }
    for (const auto& kv : key_list) opts.keys[kv.first] = kv.second;

    casvfs::PatchBuildReport rep{};
    std::string err;
    if (!casvfs::build_patch_between(opts, rep, err)) {
        std::cerr << "make-patch failed: " << err << "\n";
        return 1;
    }

    std::cout << "Patch v" << rep.version_from << " -> v" << rep.version_to << "\n"
              << "  added:           " << rep.files_added << "\n"
              << "  changed:         " << rep.files_changed << "\n"
              << "  deleted:         " << rep.files_deleted << "\n"
              << "  unchanged:       " << rep.files_unchanged << "\n";
    if (!rep.skipped_reason.empty()) {
        std::cout << "  skipped:         " << rep.skipped_reason << "\n";
        return 0;
    }
    std::cout << "  chunks:          " << rep.chunk_count << "\n"
              << "  data to fetch:   " << rep.new_bytes << " B\n"
              << "  Patch:           " << rep.patch_path << "\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Release targets
// ---------------------------------------------------------------------------
//
// A release on disk is described by one file: manifest_vNNNN.bin (monolithic) or
// A release on disk is one file: manifest_vNNNN.bin. Every command that takes --manifest goes
// through here, so a v5 tree (root plus shards) is refused in one place.

struct ReleaseTarget {
    casvfs::Manifest manifest{};
    std::string      path;

    uint32_t version() const { return manifest.version; }
};

bool load_release_target(const std::string& path, ReleaseTarget& out) {
    out = ReleaseTarget{};
    out.path = path;
    return load_manifest_or_explain(path, out.manifest);
}

// Fetches one (pack, offset, len) slice from the local CDN directory, the way a range GET
// would. Shared by the monolithic and sharded paths so both see identical bytes.
bool read_cdn_slice(const std::string& cdn_dir, uint32_t pack_id, uint64_t offset,
                    uint32_t len, std::vector<uint8_t>& out) {
    const std::string pack =
        casvfs::fsutf8::utf8_from_path(casvfs::fsutf8::path_from_utf8(cdn_dir) / pack_name_for(pack_id));
    std::ifstream ifs(casvfs::fsutf8::path_from_utf8(pack), std::ios::binary);
    if (!ifs) {
        std::cerr << "Failed to open local CDN pack: " << pack << "\n";
        return false;
    }
    ifs.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    out.resize(len);
    ifs.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(len));
    if (ifs.gcount() != static_cast<std::streamsize>(len)) {
        std::cerr << "Short read from " << pack << " at " << offset << " (" << len << " bytes)\n";
        return false;
    }
    return true;
}

// --mode <name> narrows a plan or a sync to one of the manifest's own download profiles.
//
// This used to pick a shard profile. When the shard layer went away the call site was deleted and
// the flag was not, so `plan --mode minimal` parsed fine, read nothing, and priced the whole
// release: a caller asking for less data silently got all of it. A profile is a tag set in fmt 6,
// which is exactly what SyncFilter wants, so the fix is a tag assignment - but it has to happen in
// each branch that does the pricing, because a patch is priced from its own embedded manifest.
bool apply_profile_mode(const std::vector<casvfs::DownloadProfile>& profiles,
                        const std::string& name, casvfs::SyncFilter& filter) {
    if (name.empty()) return true;
    const casvfs::DownloadProfile* found = nullptr;
    for (const auto& p : profiles) {
        if (p.name == name) { found = &p; break; }
    }
    if (found == nullptr) {
        std::cerr << "No download profile named '" << name << "'";
        if (profiles.empty()) {
            std::cerr << " (this manifest declares none)\n";
        } else {
            std::cerr << "; available:";
            for (const auto& p : profiles) std::cerr << ' ' << p.name;
            std::cerr << '\n';
        }
        return false;
    }
    // A profile already fixes a tag set, and --tag/--file are a union with it, so accepting both
    // would quietly widen the run past what either of them asked for.
    if (!filter.tags.empty() || !filter.virtual_paths.empty()) {
        std::cerr << "--mode " << name
                  << " cannot be combined with --tag/--file: a profile already fixes the tag set\n";
        return false;
    }
    filter.tags = found->tags;
    return true;
}

// A run with no explicit selector follows the store's subscription: "sync me" means "the files I
// subscribed to", which is what a host that configured a profile expects. --tag/--file/--mode
// still win, and a run that names one of them is never widened or narrowed here.
//
// A store whose subscription holds only the default tag counts as unconfigured: init() seeds it
// with `core`, and `core` is the fallback tag for files that carry none, so reading that as a real
// selection would make a bare first `sync` install nothing at all. The cost of the other reading
// is bounded - a store that genuinely wants "untagged files only" gets the whole plan instead, and
// the Filter line below says so before anything is downloaded.
//
// Returns the description to report, empty when the subscription did not decide. This is the one
// default that changes what a sync costs by a factor of two, and "In Scope: see Missing Chunks"
// does not say which rule chose it.
std::string apply_default_selector(casvfs::CasVfs& vfs, casvfs::SyncFilter& filter) {
    if (!filter.tags.empty() || !filter.virtual_paths.empty()) return {};
    auto subs = vfs.subscribed_tags();
    if (subs.empty() || (subs.size() == 1 && subs.front() == casvfs::kDefaultTag)) return {};
    const size_t n = subs.size();
    filter.tags = std::move(subs);
    return std::to_string(n) + " tag(s) from the store's subscription";
}

int cmd_plan(int argc, char** argv) {
    std::string store_dir;
    std::string manifest_path;
    // --mode <profile> answers "what would a <name> client pull" using the manifest's own
    // profile list instead of the local subscription.
    std::string mode;
    std::string cdn_dir;
    casvfs::SyncPlanOptions opts{};
    casvfs::SyncFilter filter{};
    bool verbose = false;
    bool json_out = false;
    // Hotfix layers, priced like any other download: what a stack still needs on top of the
    // release that is already mounted.
    std::vector<std::string> patch_paths;
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto need_val = [&]() -> const char* {
            if (i + 1 >= argc) { std::cerr << "Missing value for " << a << "\n"; return nullptr; }
            return argv[++i];
        };
        if (a == "--patch") {
            const char* v = need_val(); if (!v) return 1;
            patch_paths.emplace_back(v);
        } else if (a == "--store") {
            const char* v = need_val(); if (!v) return 1;
            store_dir = v;
        } else if (a == "--manifest") {
            const char* v = need_val(); if (!v) return 1;
            manifest_path = v;
        } else if (a == "--mode") {
            const char* v = need_val(); if (!v) return 1;
            mode = v;
        } else if (a == "--cdn") {
            const char* v = need_val(); if (!v) return 1;
            cdn_dir = v;
        } else if (a == "--tag") {
            const char* v = need_val(); if (!v) return 1;
            filter.tags.emplace_back(v);
        } else if (a == "--file") {
            const char* v = need_val(); if (!v) return 1;
            filter.virtual_paths.emplace_back(v);
        } else if (a == "--key") {
            // Needed for --tag/--file: a locked envelope has no readable file table, so
            // its files cannot be matched by tag or path.
            const char* v = need_val(); if (!v) return 1;
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(v, kid, k)) { std::cerr << "Invalid --key (expected id:64hex)\n"; return 1; }
            keys.emplace_back(kid, k);
        } else if (a == "--max-gap") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u64(v, opts.max_gap_bytes)) { std::cerr << "Invalid --max-gap\n"; return 1; }
        } else if (a == "--max-range") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u64(v, opts.max_range_bytes)) { std::cerr << "Invalid --max-range\n"; return 1; }
        } else if (a == "--verbose" || a == "-v") {
            verbose = true;
        } else if (a == "--json") {
            json_out = true;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    // A pure hotfix plan needs no --manifest: it is priced against the mounted release.
    if (store_dir.empty() || (manifest_path.empty() && patch_paths.empty())) {
        std::cerr << "Usage: casvfs_cli plan --store <dir> [--manifest <path>] [--patch <path>]... "
                     "[--mode NAME] [--tag T...] [--file P...]\n"
                     "        [--key id:64hex...] [--max-gap N] [--max-range N] [--verbose] [--json]\n"
                     "  --mode prices what a client on the named download profile would pull; it\n"
                     "  cannot be mixed with --tag/--file, which would widen the run past it.\n"
                     "  --tag/--file need --key (or a populated keyring): a locked envelope has no\n"
                     "  readable file table, so its files cannot be matched by tag or path.\n";
        return 1;
    }

    // Only load a release when one was named: a pure hotfix plan is priced against what the
    // store already has mounted, and an empty --manifest is not an error there.
    ReleaseTarget release{};
    if (!manifest_path.empty() && !load_release_target(manifest_path, release)) return 1;

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);

    // Decided once, before either branch prices anything: a patch and a release are both narrowed
    // by the same rule, and --mode names its own tag set so it must not be pre-filled here.
    std::string default_filter;
    if (mode.empty()) default_filter = apply_default_selector(vfs, filter);

    // A patch is priced on its own: its plan names where every chunk it needs lives, so this
    // needs no release details beyond the store's own contents.
    if (!patch_paths.empty()) {
        if (patch_paths.size() > 1) {
            std::cerr << "--patch takes one patch: a patch already carries everything since its "
                         "base release, so asking for two is ambiguous\n";
            return 1;
        }
        if (manifest_path.empty() && vfs.current_version() == 0) {
            std::cerr << "plan --patch needs either --manifest naming the base release, or a store "
                         "with a mounted version\n";
            return 1;
        }
        casvfs::PatchManifest patch{};
        if (!casvfs::load_patch_manifest_file(patch_paths.front(), patch)) {
            std::cerr << "Cannot read patch " << patch_paths.front() << "\n";
            return 1;
        }
        // A patch's embedded manifest is a fragment - it names only the files that changed - so it
        // carries no download profiles. Resolving --mode against the release is also what the
        // caller means: "what would a client on this profile still have to fetch".
        if (!mode.empty()) {
            if (release.manifest.profiles.empty()) {
                std::cerr << "--mode needs the release, not the patch: a patch carries no download "
                             "profiles. Pass --manifest <base release> as well.\n";
                return 1;
            }
            if (!apply_profile_mode(release.manifest.profiles, mode, filter)) return 1;
        }
        const auto patch_missing = vfs.compute_missing_chunks(patch, filter);
        const auto patch_ranges  = vfs.build_range_sync_plan(patch, filter, opts);

        uint64_t payload = 0;
        for (const auto& c : patch_missing) payload += c.comp_len;
        uint64_t read_bytes = 0;
        for (const auto& r : patch_ranges) read_bytes += (r.end_offset - r.start_offset + 1);

        std::cout << "Patch p" << patch.patch_id << " on base v" << patch.base_version << "\n";
        if (!default_filter.empty()) {
            std::cout << "  Filter:          " << default_filter << "\n";
        }
        std::cout << "  deleted paths:   ";
        for (const auto& d : patch.deleted_paths) std::cout << d << ' ';
        std::cout << "\n"
                  << "  missing chunks:  " << patch_missing.size() << "\n"
                  << "  data payload:    " << human_size(payload) << "\n"
                  << "  CDN read:        " << human_size(read_bytes) << "  in "
                  << patch_ranges.size() << " range(s)\n";
        return 0;
    }


    casvfs::Manifest target = release.manifest;
    if (!apply_profile_mode(target.profiles, mode, filter)) return 1;
    const auto missing = vfs.compute_missing_chunks(target, filter);
    const auto ranges  = vfs.build_range_sync_plan(target, filter, opts);

    uint64_t missing_bytes = 0;
    for (const auto& c : missing) missing_bytes += c.comp_len;
    uint64_t range_bytes = 0;
    for (const auto& r : ranges) range_bytes += (r.end_offset - r.start_offset + 1);
    const bool filtered = !filter.tags.empty() || !filter.virtual_paths.empty();

    // A filtered plan can legitimately be empty, but the common cause is a filter that
    // matched nothing because the target's envelopes are not openable here. Checking
    // the target (not the local mounted version) matters: on a first install nothing is
    // activated yet, and a new version may use a key_id this store does not hold.
    if (filtered && missing.empty()) {
        const auto key_ids = vfs.key_ids();
        bool target_openable = false;
        for (const auto& env : target.envelopes) {
            if (std::find(key_ids.begin(), key_ids.end(), env.key_id) != key_ids.end()) {
                target_openable = true;
                break;
            }
        }
        if (!target_openable) {
            std::cerr << "warning: --tag/--file can only match files of unlocked envelopes, and no\n"
                         "  envelope of this manifest is openable here. Pass --key <id>:<hex> (or run\n"
                         "  add-key first); the unfiltered plan works without keys because it only\n"
                         "  reads download_plan.\n";
        }
    }

    if (json_out) {
        std::cout << "{\n"
                  << "  \"target_version\": " << target.version << ",\n"
                  << "  \"local_version\": " << vfs.current_version() << ",\n"
                  << "  \"filtered\": " << (filtered ? "true" : "false") << ",\n"
                  << "  \"local_indexed_chunks\": " << vfs.indexed_chunk_count() << ",\n"
                  << "  \"total_manifest_chunks\": " << target.download_plan.size() << ",\n"
                  << "  \"missing_chunks\": " << missing.size() << ",\n"
                  << "  \"missing_bytes\": " << missing_bytes << ",\n"
                  << "  \"merged_ranges\": " << ranges.size() << ",\n"
                  << "  \"range_transfer_bytes\": " << range_bytes << ",\n"
                  << "  \"ranges\": [\n";
        for (size_t i = 0; i < ranges.size(); ++i) {
            const auto& r = ranges[i];
            std::cout << "    {\"pack_id\": " << r.remote_pack_id
                      << ", \"start_offset\": " << r.start_offset
                      << ", \"end_offset\": " << r.end_offset
                      << ", \"length\": " << (r.end_offset - r.start_offset + 1)
                      << ", \"chunk_count\": " << r.chunks.size() << "}"
                      << (i + 1 < ranges.size() ? "," : "") << "\n";
        }
        std::cout << "  ]\n}\n";
        return 0;
    }

    std::cout << "Download Plan (target v" << target.version
              << ", local v" << vfs.current_version() << ")\n"
              << "  Local Store:          " << store_dir << " (" << vfs.indexed_chunk_count() << " chunks indexed)\n";
    if (filtered) {
        std::cout << "  Filter:               ";
        // A profile carries hundreds of tags; listing them all buried the numbers this command
        // exists to print, so long lists are summarised and --verbose still shows the rest.
        const size_t shown = verbose ? filter.tags.size() : std::min<size_t>(filter.tags.size(), 8);
        for (size_t i = 0; i < shown; ++i) {
            std::cout << (i == 0 ? "tag=" : ", tag=") << filter.tags[i];
        }
        if (shown < filter.tags.size()) {
            std::cout << " ... (" << filter.tags.size() << " tags total)";
        }
        if (!filter.virtual_paths.empty()) {
            const size_t fshown =
                verbose ? filter.virtual_paths.size()
                        : std::min<size_t>(filter.virtual_paths.size(), 8);
            for (size_t i = 0; i < fshown; ++i) {
                std::cout << (shown == 0 && i == 0 ? "file=" : ", file=")
                          << filter.virtual_paths[i];
            }
            if (fshown < filter.virtual_paths.size()) {
                std::cout << " ... (" << filter.virtual_paths.size() << " files total)";
            }
        }
        std::cout << "\n";
    }
    if (!default_filter.empty()) {
        std::cout << "  Filter Source:        " << default_filter
                  << " (none given, so the subscription decided)\n";
    }
    std::cout << "  Manifest Chunks:      " << target.download_plan.size() << "\n"
              << "  In Scope:             " << (filtered
                        ? "see Missing Chunks (tags/paths only)"
                        : std::to_string(target.download_plan.size()))
              << "\n"
              << "  Missing Chunks:       " << missing.size() << " (" << missing_bytes << " B)\n"
              << "  Merged HTTP Ranges:   " << ranges.size() << " (total " << range_bytes << " B including gaps)\n";

    for (size_t i = 0; i < ranges.size(); ++i) {
        const auto& r = ranges[i];
        std::cout << "  [" << i << "] cdn_pack_v" << std::setw(4) << std::setfill('0') << r.remote_pack_id
                  << ".bin  bytes=" << r.start_offset << "-" << r.end_offset
                  << " (" << (r.end_offset - r.start_offset + 1) << " B, "
                  << r.chunks.size() << " chunks)\n";
        if (verbose) {
            for (const auto& c : r.chunks) {
                std::cout << "        chunk=" << casvfs::to_hex(c.chunk_id)
                          << " off=" << c.remote_offset << " len=" << c.comp_len << "\n";
            }
        }
    }
    return 0;
}

// Downloads and applies one patch on top of what `vfs` currently serves.
//
// Shared by the pure-hotfix path and the main sync path so the two cannot drift: a patch is a
// manifest operation, so "sync a patch" is exactly "fetch the chunks it names, then apply it".
// Returns 0 on success, a command exit code otherwise.
int sync_one_patch(casvfs::CasVfs& vfs, const std::string& cdn_dir, const std::string& path,
                   const std::string& filter_desc, const casvfs::SyncFilter& filter,
                   const casvfs::SyncPlanOptions& plan_opts, bool activate_now) {
    casvfs::PatchManifest patch{};
    if (!casvfs::load_patch_manifest_file(path, patch)) {
        std::cerr << "Cannot read patch " << path << char(10);
        return 1;
    }
    if (vfs.current_version() == 0) {
        std::cerr << "A patch needs a mounted release: pass --manifest to install one, or "
                     "activate your current version first" << char(10);
        return 1;
    }

    const auto ranges = vfs.build_range_sync_plan(patch, filter, plan_opts);
    std::vector<casvfs::VolumeStore::PendingChunk> chunks;
    uint64_t fetched = 0;
    for (const auto& r : ranges) {
        for (const auto& dp : r.chunks) {
            if (vfs.store().has_chunk(dp.chunk_id)) continue;
            std::vector<uint8_t> bytes;
            if (!read_cdn_slice(cdn_dir, dp.remote_pack_id, dp.remote_offset, dp.comp_len, bytes)) {
                return 1;
            }
            fetched += bytes.size();
            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(bytes);
            chunks.push_back(std::move(pc));
        }
    }
    if (!chunks.empty() && !vfs.commit_downloaded_chunks(chunks, nullptr, true)) {
        std::cerr << "Failed to commit the patch chunks" << char(10);
        return 1;
    }
    // Nothing was recorded before the download: a patch is not persisted, so there is no state
    // to protect between "chunks committed" and "applied". A crash in that window costs the
    // caller one re-apply, not a corrupt store.
    std::string why;
    if (activate_now) {
        if (!vfs.apply_patch(patch, &why)) {
            std::cerr << "Cannot apply the patch: " << why << char(10);
            return 1;
        }
        if (!filter_desc.empty()) {
            std::cout << "Filter: " << filter_desc << char(10);
        }
        std::cout << "Patch p" << patch.patch_id << " applied on base v" << patch.base_version
                  << " (" << fetched << " B fetched)" << char(10);
    } else {
        std::cout << "Patch p" << patch.patch_id << " chunks fetched (" << fetched
                  << " B); run with --activate to apply it" << char(10);
    }
    return 0;
}

int cmd_sync(int argc, char** argv) {
    std::string store_dir;
    std::string cdn_dir;
    // Same selection knob as plan: pull exactly what the named profile covers.
    std::string profile_mode;
    std::string manifest_path;
    casvfs::SyncPlanOptions plan_opts{};
    uint64_t max_volume_size = casvfs::kDefaultMaxVolumeSize;
    // Downloading and switching are separate steps by default: sync only lands
    // chunks (registered as a pending manifest so GC protects them), and the host
    // calls `activate` when it is ready. --activate restores the one-shot form.
    bool activate_now = false;
    // Set by an explicit --activate, so the summary can tell a switch the operator
    // asked for from one this run added on its own for a first install.
    bool explicit_activate = false;
    // Set by the historical --pending spelling to suppress the first-install
    // activation below.
    bool force_pending = false;
    // Artificial per-Range latency, so slow-link and crash/resume behaviour can be
    // exercised against a local pack file.
    uint32_t delay_ms = 0;
    // A file fetched by path is only protected while its pending manifest exists, so
    // pin it once the chunks are durable. --no-pin keeps the old behaviour for callers
    // that manage pins themselves.
    bool auto_pin = true;
    casvfs::SyncFilter filter{};
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    // Hotfix layers, in coverage order. Kept separate from --manifest on purpose: --manifest
    // names the official release, --patch names edits to it, and one run may do both.
    std::vector<std::string> patch_paths;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto need_val = [&]() -> const char* {
            if (i + 1 >= argc) { std::cerr << "Missing value for " << a << "\n"; return nullptr; }
            return argv[++i];
        };
        if (a == "--patch") {
            const char* v = need_val(); if (!v) return 1;
            patch_paths.emplace_back(v);
        } else if (a == "--store") {
            const char* v = need_val(); if (!v) return 1;
            store_dir = v;
        } else if (a == "--cdn") {
            const char* v = need_val(); if (!v) return 1;
            cdn_dir = v;
        } else if (a == "--manifest") {
            const char* v = need_val(); if (!v) return 1;
            manifest_path = v;
        } else if (a == "--mode") {
            const char* v = need_val(); if (!v) return 1;
            profile_mode = v;
        } else if (a == "--tag") {
            const char* v = need_val(); if (!v) return 1;
            filter.tags.emplace_back(v);
        } else if (a == "--file") {
            const char* v = need_val(); if (!v) return 1;
            filter.virtual_paths.emplace_back(v);
        } else if (a == "--no-pin") {
            auto_pin = false;
        } else if (a == "--key") {
            const char* v = need_val(); if (!v) return 1;
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(v, kid, k)) { std::cerr << "Invalid --key (expected id:64hex)\n"; return 1; }
            keys.emplace_back(kid, k);
        } else if (a == "--activate") {
            activate_now = true;
            explicit_activate = true;
        } else if (a == "--pending") {
            // Historical spelling: pending is the default now, but an explicit
            // --pending still means "do not switch even on a first install".
            force_pending = true;
        } else if (a == "--max-gap") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u64(v, plan_opts.max_gap_bytes)) { std::cerr << "Invalid --max-gap\n"; return 1; }
        } else if (a == "--max-range") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u64(v, plan_opts.max_range_bytes)) { std::cerr << "Invalid --max-range\n"; return 1; }
        } else if (a == "--max-vol") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u64(v, max_volume_size)) { std::cerr << "Invalid --max-vol\n"; return 1; }
        } else if (a == "--delay") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, delay_ms) || delay_ms > 600000u) {
                std::cerr << "Invalid --delay (milliseconds per Range, 0..600000)\n";
                return 1;
            }
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    // Opposite outcomes: --activate switches now, --pending explicitly asks not to
    // (it suppresses the first-install activation). Silently preferring one would
    // make a typo'd CI line look like it did what the author meant.
    if (activate_now && force_pending) {
        std::cerr << "--activate and --pending ask for opposite outcomes; pass only one\n";
        return 1;
    }

    // --manifest is optional when --patch is given: "download this hotfix onto what I have" is a
    // complete request on its own. Everything else still needs a release to sync.
    const bool patch_only = !patch_paths.empty() && manifest_path.empty();
    if (store_dir.empty() || cdn_dir.empty() ||
        (manifest_path.empty() && !patch_only)) {
        std::cerr << "Usage: casvfs_cli sync --store <dir> --cdn <dir> [--manifest <path>] "
                     "[--patch <path>]... "
                     "[--key id:64hex...] [--activate] [--pending] "
                     "[--mode NAME] [--tag T...] [--file PATH...] "
                     "[--max-vol N] [--max-gap N] [--max-range N] [--delay ms]\n"
                     "  --mode narrows the run to the named download profile's tags.\n"
                     "  --tag/--file narrow the download to matching files (union); without them\n"
                     "  the whole download plan is synced. --file pins each path after the chunks\n"
                     "  are durable so a later gc cannot reclaim it; --no-pin opts out.\n"
                     "  Without --activate the chunks land under a pending manifest and the\n"
                     "  active version is left alone; a first install (no active version yet)\n"
                     "  does switch, since there is nothing to protect.\n";
        return 1;
    }

    // Pure hotfix: no release to sync, just the patch on top of what is already mounted. Kept as
    // its own short path because everything below assumes a release was loaded.
    if (patch_only) {
        if (patch_paths.size() > 1) {
            std::cerr << "--patch takes one patch: a patch already carries everything since its "
                         "base release\n";
            return 1;
        }
        casvfs::VfsConfig cfg{};
        cfg.storage_dir     = store_dir;
        cfg.max_volume_size = max_volume_size;
        casvfs::CasVfs vfs(cfg);
        if (!vfs.init()) {
            std::cerr << "Failed to initialize local store: " << store_dir << "\n";
            return 1;
        }
        for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);
        if (!keys.empty() && !vfs.save_keyring()) {
            std::cerr << "Failed to save keyring\n";
            return 1;
        }
        // A pure hotfix has no release to read a profile list from, and a patch's embedded
        // manifest is a fragment that declares none.
        if (!profile_mode.empty()) {
            std::cerr << "--mode needs the release, not the patch: a patch carries no download "
                         "profiles. Pass --manifest <base release> as well.\n";
            return 1;
        }
        const std::string default_filter = apply_default_selector(vfs, filter);
        return sync_one_patch(vfs, cdn_dir, patch_paths.front(), default_filter, filter, plan_opts,
                              activate_now);
    }

    ReleaseTarget release{};
    if (!load_release_target(manifest_path, release)) return 1;
    casvfs::Manifest target = release.manifest;
    if (!apply_profile_mode(target.profiles, profile_mode, filter)) return 1;

    casvfs::VfsConfig cfg{};
    cfg.storage_dir     = store_dir;
    cfg.max_volume_size = max_volume_size;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    // After --mode had its chance: a profile names its own tag set, and the subscription must not
    // pre-fill the filter it would then conflict with.
    const std::string default_filter =
        profile_mode.empty() ? apply_default_selector(vfs, filter) : std::string{};

    for (const auto& kv : keys) {
        vfs.add_key(kv.first, kv.second);
    }
    if (!keys.empty() && !vfs.save_keyring()) {
        std::cerr << "Failed to save keyring\n";
        return 1;
    }

    // The pending record is what keeps this run's chunks alive: a sync that is interrupted
    // (disk full, OOM, signal, crash) leaves real data in the store, and without a pending
    // entry GC may treat it as dead and reclaim it. It goes first, before any byte is written,
    // so there is no window where downloaded chunks look unreferenced.
    if (!vfs.register_pending_manifest(target)) {
        std::cerr << "Failed to register pending manifest" << char(10);
        return 1;
    }
    const bool pending_registered = true;

    // Chunks land in bounded batches: a first install is 12-43 GB, and buffering the whole
    // download before committing meant peak RSS equal to the release size.
    ChunkBatchCommitter batcher(vfs, "the downloaded chunks", size_t(64) << 20);

    // A store with no active version has nothing to protect, so a first install activates by
    // default: leaving it on v0 would download every chunk and then serve an empty file table,
    // which looks exactly like a broken install.
    const bool first_install = vfs.current_version() == 0;
    if (first_install && !force_pending) {
        activate_now = true;
    }
    const std::vector<casvfs::MergedRangeRequest> ranges =
        vfs.build_range_sync_plan(target, filter, plan_opts);
    uint64_t bytes_fetched_from_cdn = 0;
    uint64_t chunk_payload_bytes = 0;
    uint64_t data_chunks = 0;

    // Simulate HTTP Range GET by reading exact [start_offset, end_offset] slices from local cdn_pack_vXXXX.bin
    const auto sync_started = std::chrono::steady_clock::now();
    for (const auto& r : ranges) {
        // Artificial request latency: it widens the interrupt window for
        // crash/resume testing and makes per-Range cost visible.
        if (delay_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        }
        const std::string ppath = cdn_pack_path(cdn_dir, r.remote_pack_id);
        std::ifstream pfs(casvfs::fsutf8::path_from_utf8(ppath), std::ios::binary);
        if (!pfs) {
            std::cerr << "Failed to open local CDN pack: " << ppath << "\n";
            return 1;
        }
        const uint64_t span_len = r.end_offset - r.start_offset + 1;
        std::vector<uint8_t> range_buf(static_cast<size_t>(span_len));
        pfs.seekg(static_cast<std::streamoff>(r.start_offset), std::ios::beg);
        pfs.read(reinterpret_cast<char*>(range_buf.data()), static_cast<std::streamsize>(span_len));
        if (pfs.gcount() != static_cast<std::streamsize>(span_len)) {
            std::cerr << "Short read from CDN pack " << ppath
                      << " at range " << r.start_offset << "-" << r.end_offset << "\n";
            return 1;
        }
        bytes_fetched_from_cdn += span_len;

        for (const auto& c : r.chunks) {
            const uint64_t rel_off = c.remote_offset - r.start_offset;
            if (rel_off + c.comp_len > range_buf.size()) {
                std::cerr << "Chunk slice out of range buffer bounds\n";
                return 1;
            }
            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id = c.chunk_id;
            pc.ciphertext.assign(range_buf.begin() + static_cast<std::ptrdiff_t>(rel_off),
                                 range_buf.begin() + static_cast<std::ptrdiff_t>(rel_off + c.comp_len));
            chunk_payload_bytes += pc.ciphertext.size();
            ++data_chunks;
            if (!batcher.add(std::move(pc))) return 1;
        }
    }

    // Step 1: land whatever is still buffered. Only a real commit failure is reported as
    // such; refusing to activate afterwards is a different, explainable outcome.
    if (!batcher.flush()) return 1;

    // Step 2: protect files that were fetched by path. Until the pending manifest is
    // consumed they are safe, but activate() drops it and an unsubscribed, unpinned
    // file would then be reclaimed by the next gc even though the caller asked for it.
    // Pinning happens after a successful commit so a failed download cannot leave a
    // stale pin behind that later makes activation demand chunks nobody has.
    std::vector<std::string> pinned;
    if (auto_pin && !filter.virtual_paths.empty()) {
        for (const auto& path : filter.virtual_paths) {
            if (vfs.pin_file(path)) {
                pinned.push_back(path);
            } else {
                // pin_file() reports false only on a failed publish, so the file would
                // stay unprotected and collectable.
                std::cerr << "Warning: could not persist a pin for " << path
                          << "; a later gc may reclaim it\n";
            }
        }
    }

    // Step 3: switch, when this run was supposed to.
    bool activated = false;
    if (activate_now) {
        const bool switched = vfs.activate_manifest(target, true);
        if (switched) {
            activated = true;
        } else if (explicit_activate) {
            std::cerr << "Chunks are committed, but v" << release.version()
                      << " cannot be activated yet: subscribed tag(s)";
            // Print every subscribed tag, including the default one: it is often the
            // tag whose chunks are actually missing, and hiding it left the message
            // naming no tag at all.
            for (const auto& t : vfs.subscribed_tags()) std::cerr << ' ' << t;
            std::cerr << " still have missing chunks.\n";
            // Only promise a kept root when this run really registered one.
            if (pending_registered) {
                std::cerr << "  The pending manifest is kept, so finish the download and"
                             " activate again.\n";
            } else {
                std::cerr << "  Sync the remaining chunks of this manifest, then activate again.\n";
            }
            return 1;
        }
        // An implicit first-install activation that the readiness check refuses is not
        // an error: the chunks are on disk under the pending manifest and the next sync
        // completes the picture. Report it as pending instead of failing the run.
    }

    // Step 4: the patch, on top of the release that just landed (or the one already mounted when
    // no --manifest was given). It edits a release, so one has to be there. --mode was resolved
    // against the release above, so `filter` already carries the profile's tags down here.
    if (!patch_paths.empty()) {
        if (patch_paths.size() > 1) {
            std::cerr << "--patch takes one patch: a patch already carries everything since its "
                         "base release\n";
            return 1;
        }
        return sync_one_patch(vfs, cdn_dir, patch_paths.front(), default_filter, filter, plan_opts,
                              activate_now);
    }

    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - sync_started).count();

    std::string mode;
    if (activated) {
        mode = (first_install && !explicit_activate) ? "activated (first install)" : "activated";
    } else if (activate_now) {
        mode = "pending (subscribed tag(s) still missing chunks; sync them, then activate)";
    } else {
        mode = "pending (pre-download; run activate to switch)";
    }

    std::cout << "Sync succeeded (manifest v"
              << release.version() << ")\n"
              << (default_filter.empty()
                      ? std::string{}
                      : "  Filter Source:         " + default_filter +
                            " (none given, so the subscription decided)\n")
              << "  Ranges Fetched:        " << ranges.size() << " (" << bytes_fetched_from_cdn << " B read from local CDN)\n"
              << "  Chunks Committed:      " << batcher.committed_chunks() << " ("
              << batcher.committed_bytes() << " B ciphertext)\n"
              << "  Data Chunks:           " << data_chunks << " (" << chunk_payload_bytes
              << " B ciphertext)\n"
              << "  Total Indexed Chunks:  " << vfs.indexed_chunk_count() << "\n"
              << "  Mode:                  " << mode << "\n"
              << "  Active Version:        v" << vfs.current_version() << "\n"
              << "  Unlocked Files:        " << vfs.list_files().size() << "\n";
    if (!pinned.empty()) {
        std::cout << "  Pinned:                " << pinned.size()
                  << " file(s) (protected from gc until unpinned)\n";
    }
    // A tag the caller asked for but never subscribed is downloaded and then dropped by the next
    // gc, which looks like the sync itself did nothing. Summarised rather than repeated per tag:
    // a download profile carries hundreds of tags, and one line each buried the rest of the report.
    {
        const auto subs = vfs.subscribed_tags();
        std::vector<std::string> unsubscribed;
        for (const auto& tag : filter.tags) {
            if (std::find(subs.begin(), subs.end(), tag) == subs.end()) {
                unsubscribed.push_back(tag);
            }
        }
        if (!unsubscribed.empty()) {
            std::cout << "  Note:                  " << unsubscribed.size() << " tag(s) from this "
                      << "run are not subscribed; the next gc will reclaim their chunks. "
                      << "Subscribe first, e.g.";
            for (size_t i = 0; i < unsubscribed.size() && i < 3; ++i) {
                std::cout << " casvfs_cli subscribe --store " << store_dir << " --tag "
                          << unsubscribed[i] << ";";
            }
            if (unsubscribed.size() > 3) {
                std::cout << " ... (" << (unsubscribed.size() - 3) << " more)";
            }
            std::cout << char(10);
        }
    }
    if (delay_ms > 0) {
        std::cout << "  Simulated Latency:     " << delay_ms << " ms/range x " << ranges.size()
                  << " (transfer took " << elapsed_ms << " ms)\n";
    }
    return 0;
}

int cmd_dump(int argc, char** argv) {
    std::string store_dir;
    std::string vpath;
    std::string out_path;
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto need_val = [&]() -> const char* {
            if (i + 1 >= argc) { std::cerr << "Missing value for " << a << "\n"; return nullptr; }
            return argv[++i];
        };
        if (a == "--store") {
            const char* v = need_val(); if (!v) return 1;
            store_dir = v;
        } else if (a == "--file") {
            const char* v = need_val(); if (!v) return 1;
            vpath = v;
        } else if (a == "--out") {
            const char* v = need_val(); if (!v) return 1;
            out_path = v;
        } else if (a == "--key") {
            const char* v = need_val(); if (!v) return 1;
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(v, kid, k)) { std::cerr << "Invalid --key\n"; return 1; }
            keys.emplace_back(kid, k);
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    if (store_dir.empty() || vpath.empty() || out_path.empty()) {
        std::cerr << "Usage: casvfs_cli dump --store <dir> --file <virtual_path> --out <dest_path|-> [--key id:64hex...]\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& kv : keys) {
        vfs.add_key(kv.first, kv.second);
    }

    auto h = vfs.open(vpath);
    if (!h) {
        std::cerr << "Virtual file not found (or envelope locked): " << vpath << "\n";
        return 1;
    }

    if (out_path == "-") {
#if defined(_WIN32)
        // stdout is a text stream by default, which rewrites every 0x0A as 0x0D 0x0A and
        // silently corrupts the asset being piped out.
        _setmode(_fileno(stdout), _O_BINARY);
#endif
        constexpr size_t kBuf = 128 * 1024;
        std::vector<uint8_t> buf(kBuf);
        casvfs::Blake3Hasher hasher;
        uint64_t pos = 0;
        const uint64_t total = h->entry->raw_size;
        while (pos < total) {
            int64_t n = vfs.read_at(*h, pos, buf.data(), kBuf);
            if (n < 0) {
                std::cerr << "Read error at offset " << pos << "\n";
                return 1;
            }
            if (n == 0) break;
            hasher.update(buf.data(), static_cast<size_t>(n));
            std::cout.write(reinterpret_cast<const char*>(buf.data()), n);
            pos += static_cast<uint64_t>(n);
        }
        // The per-file digest is gone (fmt 5): integrity is established chunk by chunk on
        // every AEAD open, so only the byte count is left to confirm here.
        if (pos != total) {
            std::cerr << "Integrity check failed for " << vpath << " (short read)" << '\n';
            return 1;
        }
        return 0;
    }

    if (!vfs.extract_to_file(vpath, out_path)) {
        std::cerr << "Failed to dump file (read/decrypt/integrity/IO error): " << vpath << "\n";
        return 1;
    }

    std::cout << "Dumped \"" << vpath << "\" -> " << out_path
              << " (" << h->entry->raw_size << " B, " << h->entry->chunks.size()
              << " chunks)" << '\n';
    return 0;
}

int cmd_ls(int argc, char** argv) {
    std::string store_dir;
    std::string tag_filter;
    bool has_tag = false;
    bool show_status = false;
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--tag" && i + 1 < argc) { tag_filter = argv[++i]; has_tag = true; }
        else if (a == "--status") show_status = true;
        else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(argv[++i], kid, k)) { std::cerr << "Invalid --key\n"; return 1; }
            keys.emplace_back(kid, k);
        }
    }
    if (store_dir.empty()) {
        std::cerr << "Usage: casvfs_cli ls --store <dir> [--key id:64hex...] "
                     "[--tag <tag>] [--status]\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);

    const auto files = has_tag ? vfs.list_files_by_tag(tag_filter) : vfs.list_files();
    const auto subscribed = vfs.subscribed_tags();
    std::cout << "Store: " << store_dir << " (active v" << vfs.current_version()
              << ", indexed chunks=" << vfs.indexed_chunk_count()
              << ", " << (has_tag ? "listed" : "unlocked") << " files=" << files.size()
              << ")\n"
              << "  Subscribed:       ";
    for (size_t i = 0; i < subscribed.size(); ++i) std::cout << (i ? ", " : "") << subscribed[i];
    if (subscribed.empty()) std::cout << "(none)";
    std::cout << "\n";
    if (has_tag) std::cout << "  Tag filter:       " << tag_filter << "\n";

    for (const auto& f : files) {
        auto h = vfs.open(f);
        if (!h) continue; // lost a race with a key removal
        // No per-file digest to show any more (fmt 5): the chunk count is the useful
        // per-file figure, and the flags below say whether it is readable.
        std::cout << "  " << f << "  (" << h->entry->raw_size << " B, "
                  << h->entry->chunks.size() << " chunks";
        if (show_status) {
            // Availability is per file, not per tag: a subscribed file can still be
            // incomplete after an interrupted sync.
            const uint64_t missing = vfs.file_missing_bytes(f);
            if (missing == 0) std::cout << ", [READY]";
            else std::cout << ", [MISSING " << missing << " B]";
        }
        std::cout << ")\n";
    }
    return 0;
}

// Applies a named download profile from a root manifest to the local subscription.
//
// A profile is the operator's way of saying "this install owns these content classes"; the
// per-tag subscription stays the single source of truth afterwards, so the result is exactly
// what subscribe --tag would have produced for the same set.
int cmd_profile(int argc, char** argv) {
    std::string store_dir;
    std::string manifest_path;
    std::string name;
    bool list = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--manifest" && i + 1 < argc) manifest_path = argv[++i];
        else if ((a == "--name" || a == "--profile") && i + 1 < argc) name = argv[++i];
        else if (a == "--list") list = true;
        else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }
    if (manifest_path.empty() || (!list && (store_dir.empty() || name.empty()))) {
        std::cerr << "Usage: casvfs_cli profile --manifest <manifest.bin> --list\n"
                     "       casvfs_cli profile --store <dir> --manifest <manifest.bin> --name <p>\n"
                     "  --list prints the profiles the manifest defines; --name applies one to the\n"
                     "  store's subscription (pinned files are kept).\n";
        return 1;
    }

    casvfs::Manifest manifest{};
    if (!casvfs::load_manifest_file(manifest_path, manifest)) {
        std::cerr << "Cannot read manifest: " << manifest_path << "\n";
        return 1;
    }

    if (list) {
        if (manifest.profiles.empty()) {
            std::cout << "Manifest v" << manifest.version << " defines no profiles\n";
            return 0;
        }
        for (const auto& p : manifest.profiles) {
            std::cout << p.name << ':';
            for (const auto& t : p.tags) std::cout << ' ' << t;
            std::cout << "\n";
        }
        return 0;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    if (!vfs.set_download_profile(manifest, name)) {
        std::cerr << "Profile '" << name << "' is not defined by " << manifest_path << "\n";
        return 1;
    }
    const auto now = vfs.subscribed_tags();
    std::cout << "Profile '" << name << "' applied; subscription is now:";
    for (const auto& t : now) std::cout << ' ' << t;
    std::cout << "\n";
    const auto pinned = vfs.pinned_files();
    if (!pinned.empty()) {
        std::cout << "Kept " << pinned.size() << " pinned file(s)\n";
    }
    return 0;
}

// `subscript`: the one command that decides what this client subscribes to.
//
// plan and sync both read subscriptions.bin, so setting it here is what makes "run plan, then
// run sync" apply to exactly the same shard set - no per-command flags to keep in step.
//
//   subscript --store <dir> [--list]
//   subscript --store <dir> --manifest <root.bin> --profile <name>
int cmd_subscript(int argc, char** argv) {
    std::string store_dir;
    std::string manifest_path;
    std::string profile_name;
    bool list = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--manifest" && i + 1 < argc) manifest_path = argv[++i];
        else if ((a == "--profile" || a == "--name") && i + 1 < argc) profile_name = argv[++i];
        else if (a == "--list") list = true;
        else {
            std::cerr << "Unknown option for subscript: " << a << "\n";
            return 1;
        }
    }
    if (store_dir.empty()) {
        std::cerr << "Usage: casvfs_cli subscript --store <dir> [--list]\n"
                     "       casvfs_cli subscript --store <dir> --manifest <root.bin>"
                     " --profile <name>\n"
                     "  --list prints what this store subscribes to; --profile writes the\n"
                     "  profile's tag union into subscriptions.bin, which plan and sync then\n"
                     "  follow as usual.\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }

    if (profile_name.empty()) {
        const auto tags = vfs.subscribed_tags();
        std::cout << "Subscribed:";
        for (const auto& t : tags) std::cout << ' ' << t;
        std::cout << "\n";
        const auto pinned = vfs.pinned_files();
        if (!pinned.empty()) std::cout << "Pinned: " << pinned.size() << " file(s)\n";
        if (!list) {
            std::cerr << "Nothing to change: pass --profile <name> with --manifest\n";
            return 1;
        }
        return 0;
    }

    if (manifest_path.empty()) {
        std::cerr << "--profile needs --manifest to expand the name\n";
        return 1;
    }
    casvfs::Manifest manifest{};
    if (!casvfs::load_manifest_file(manifest_path, manifest)) {
        std::cerr << "Cannot read manifest: " << manifest_path << "\n";
        return 1;
    }
    if (!vfs.set_download_profile(manifest, profile_name)) {
        std::cerr << "Profile '" << profile_name << "' is not defined by " << manifest_path << "\n";
        return 1;
    }
    const auto now = vfs.subscribed_tags();
    std::cout << "Profile '" << profile_name << "' applied; subscription is now:";
    for (const auto& t : now) std::cout << ' ' << t;
    std::cout << "\n";
    const auto pinned = vfs.pinned_files();
    if (!pinned.empty()) std::cout << "Kept " << pinned.size() << " pinned file(s)\n";
    return 0;
}

int cmd_subscribe(int argc, char** argv) {
    std::string store_dir;
    std::vector<std::string> tags;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--tag" && i + 1 < argc) tags.emplace_back(argv[++i]);
    }
    if (store_dir.empty() || tags.empty()) {
        std::cerr << "Usage: casvfs_cli subscribe --store <dir> --tag <tag> [--tag ...]\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& t : tags) {
        if (!vfs.subscribe_tag(t)) {
            std::cerr << "Failed to persist subscription for tag: " << t << "\n";
            return 1;
        }
    }
    const auto now = vfs.subscribed_tags();
    std::cout << "Subscribed to " << tags.size() << " tag(s); now:";
    for (const auto& t : now) std::cout << ' ' << t;
    std::cout << "\n";
    return 0;
}

int cmd_unsubscribe(int argc, char** argv) {
    std::string store_dir;
    std::vector<std::string> tags;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--tag" && i + 1 < argc) tags.emplace_back(argv[++i]);
    }
    if (store_dir.empty() || tags.empty()) {
        std::cerr << "Usage: casvfs_cli unsubscribe --store <dir> --tag <tag> [--tag ...]\n"
                     "  The default tag (\"" << casvfs::kDefaultTag
                  << "\") cannot be dropped: an install that protects nothing would let GC\n"
                     "  reclaim content that is still listed. Run gc to reclaim the space.\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& t : tags) {
        if (!vfs.unsubscribe_tag(t)) {
            std::cerr << "Cannot unsubscribe tag: " << t
                      << (t == casvfs::kDefaultTag ? " (it is the default tag)" :
                                                     " (failed to persist subscriptions.bin)")
                      << "\n";
            return 1;
        }
    }
    const auto now = vfs.subscribed_tags();
    std::cout << "Unsubscribed " << tags.size() << " tag(s); now:";
    for (const auto& t : now) std::cout << ' ' << t;
    std::cout << "\n  Run `gc` to reclaim space that only those tags used.\n";
    return 0;
}

int cmd_pin(int argc, char** argv) {
    std::string store_dir;
    std::vector<std::string> files;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--file" && i + 1 < argc) files.emplace_back(argv[++i]);
    }
    if (store_dir.empty() || files.empty()) {
        std::cerr << "Usage: casvfs_cli pin --store <dir> --file <virtual_path> [--file ...]\n";
        return 1;
    }
    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& f : files) {
        if (!vfs.pin_file(f)) {
            std::cerr << "Failed to persist pin for: " << f << "\n";
            return 1;
        }
    }
    std::cout << "Pinned " << files.size() << " file(s) (protected from GC regardless of tag)\n";
    return 0;
}

int cmd_unpin(int argc, char** argv) {
    std::string store_dir;
    std::vector<std::string> files;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--file" && i + 1 < argc) files.emplace_back(argv[++i]);
    }
    if (store_dir.empty() || files.empty()) {
        std::cerr << "Usage: casvfs_cli unpin --store <dir> --file <virtual_path> [--file ...]\n";
        return 1;
    }
    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& f : files) {
        if (!vfs.unpin_file(f)) {
            std::cerr << "Failed to persist unpin for: " << f << "\n";
            return 1;
        }
    }
    std::cout << "Unpinned " << files.size() << " file(s)\n";
    return 0;
}

int cmd_add_key(int argc, char** argv) {
    std::string store_dir;
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(argv[++i], kid, k)) { std::cerr << "Invalid --key\n"; return 1; }
            keys.emplace_back(kid, k);
        }
    }
    if (store_dir.empty() || keys.empty()) {
        std::cerr << "Usage: casvfs_cli add-key --store <dir> --key <id:64hex> [--key ...]\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);
    if (!vfs.save_keyring()) {
        std::cerr << "Failed to persist keyring.bin\n";
        return 1;
    }
    std::cout << "Added " << keys.size() << " key(s) to " << store_dir
              << " (unlocked files now: " << vfs.list_files().size() << ")\n";
    return 0;
}

int cmd_remove_key(int argc, char** argv) {
    std::string store_dir;
    std::vector<uint32_t> key_ids;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--key-id" && i + 1 < argc) {
            uint32_t kid = 0;
            if (!parse_u32(argv[++i], kid)) { std::cerr << "Invalid --key-id\n"; return 1; }
            key_ids.push_back(kid);
        } else if (a == "--key" && i + 1 < argc) {
            // Convenience: accept id:hex so operators can paste the same argument
            // they used for add-key. The hex part is ignored (and never printed).
            const std::string v = argv[++i];
            uint32_t kid = 0;
            casvfs::Key32 ignored{};
            if (!parse_key_arg(v, kid, ignored)) { std::cerr << "Invalid --key (expected id:64hex)\n"; return 1; }
            key_ids.push_back(kid);
        }
    }
    if (store_dir.empty() || key_ids.empty()) {
        std::cerr << "Usage: casvfs_cli remove-key --store <dir> --key-id <u32> [--key-id ...]\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (uint32_t kid : key_ids) {
        if (!vfs.remove_key_and_save(kid)) {
            std::cerr << "Failed to persist keyring.bin after removing key_id=" << kid << "\n";
            return 1;
        }
    }

    const auto remaining = vfs.key_ids();
    std::cout << "Removed " << key_ids.size() << " key(s) from " << store_dir
              << " (unlocked files now: " << vfs.list_files().size() << ")\n"
              << "  Remaining keys:";
    if (remaining.empty()) {
        std::cout << " none (keyring.bin deleted)";
    } else {
        for (uint32_t id : remaining) std::cout << ' ' << id;
    }
    std::cout << "\n";
    return 0;
}

int cmd_activate(int argc, char** argv) {
    std::string store_dir;
    std::string manifest_path;
    uint32_t from_version = 0;
    bool has_version = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--manifest" && i + 1 < argc) manifest_path = argv[++i];
        else if (a == "--version" && i + 1 < argc) {
            if (!parse_u32(argv[++i], from_version)) {
                std::cerr << "Invalid --version\n";
                return 1;
            }
            has_version = true;
        }
    }
    if (store_dir.empty() || (manifest_path.empty() == !has_version)) {
        std::cerr << "Usage: casvfs_cli activate --store <dir> "
                     "(--version <manifest_version> | --manifest <path>)\n"
                     "  --version reads the manifest sync registered under "
                     "<store>/pending_manifests/.\n";
        return 1;
    }
    // --version is the two-phase flow: sync pre-downloaded and registered a pending
    // manifest, so the host does not need to keep the file path around.
    if (!manifest_path.empty() && has_version) {
        std::cerr << "Pass either --version or --manifest, not both\n";
        return 1;
    }
    if (has_version) {
        manifest_path = casvfs::CasVfs::pending_manifest_file(store_dir, from_version);
        std::error_code ec;
        if (!fs::exists(casvfs::fsutf8::path_from_utf8(manifest_path), ec)) {
            // Activation consumes the pending file, so --version can only move to a
            // pre-downloaded version. Going back to an older one needs its path.
            std::cerr << "No pending manifest for v" << from_version << " (expected "
                      << manifest_path << "); run sync first.\n"
                      << "  --version only reaches a pre-downloaded version. To switch to an\n"
                      << "  older one, including a rollback, pass its file with --manifest.\n";
            return 1;
        }
    }

    // One store for the whole command: a second CasVfs just to peek would open every file
    // twice, and could disagree with the first if the store changed in between.
    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }

    ReleaseTarget release{};
    if (!load_release_target(manifest_path, release)) return 1;
    casvfs::Manifest m = release.manifest;
    if (has_version && release.version() != from_version) {
        std::cerr << "Pending manifest holds v" << release.version() << ", not v"
                  << from_version << "\n";
        return 1;
    }
    // The preflight inside activate_manifest() already decides by subscription, so a
    // per-tag install can activate a release whose other optional chunks are not local.
    // Checking the whole plan up front refused exactly that case; when the switch is still
    // refused, report what is missing instead.
    if (!vfs.activate_manifest(m, true)) {
        const auto missing = vfs.compute_missing_chunks(m);
        std::cerr << "Cannot activate v" << m.version;
        if (!missing.empty()) {
            std::cerr << ": " << missing.size() << " chunk(s) of its download plan are missing.";
        } else {
            std::cerr << ": the subscribed files still have missing chunks.";
        }
        std::cerr << "\n"
                  << "  The current version and the pending manifest were left untouched;\n"
                  << "  re-run sync for this manifest to finish the download.\n";
        return 1;
    }
    std::cout << "Activated manifest v" << m.version
              << " (unlocked files: " << vfs.list_files().size() << ")\n";
    return 0;
}

int cmd_gc(int argc, char** argv) {
    std::string store_dir;
    double threshold = 0.35;
    uint32_t max_vols = 3;
    bool clear_pending = false;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--threshold" && i + 1 < argc) {
            if (!parse_double(argv[++i], threshold)) { std::cerr << "Invalid --threshold\n"; return 1; }
        } else if (a == "--max-volumes" && i + 1 < argc) {
            if (!parse_u32(argv[++i], max_vols)) { std::cerr << "Invalid --max-volumes\n"; return 1; }
        } else if (a == "--clear-pending") {
            clear_pending = true;
        }
    }
    if (store_dir.empty()) {
        std::cerr << "Usage: casvfs_cli gc --store <dir> [--threshold 0.35] [--max-volumes 3] [--clear-pending]\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    if (clear_pending) vfs.clear_pending_manifests();

    const auto s = vfs.run_gc(threshold, max_vols);
    std::cout << "GC completed:\n"
              << "  Volumes Scanned:   " << s.volumes_scanned << "\n"
              << "  Volumes Deleted:   " << s.volumes_deleted << "\n"
              << "  Volumes Compacted: " << s.volumes_compacted << "\n"
              << "  Bytes Relocated:   " << s.bytes_relocated << "\n"
              << "  Bytes Reclaimed:   " << s.bytes_reclaimed << "\n"
              << "  Indexed Chunks:    " << vfs.indexed_chunk_count() << "\n";
    return 0;
}

int cmd_rebuild_index(int argc, char** argv) {
    std::string store_dir;
    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--store" && i + 1 < argc) store_dir = argv[++i];
    }
    if (store_dir.empty()) {
        std::cerr << "Usage: casvfs_cli rebuild-index --store <dir>\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init() || !vfs.rebuild_index()) {
        std::cerr << "Failed to rebuild index in: " << store_dir << "\n";
        return 1;
    }
    std::cout << "Rebuilt local_index.bin (" << vfs.indexed_chunk_count() << " chunks recovered)\n";
    return 0;
}

int cmd_inspect(int argc, char** argv) {
    std::string mpath;
    casvfs::Keyring kr;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--manifest" && i + 1 < argc) mpath = argv[++i];
        else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(argv[++i], kid, k)) { std::cerr << "Invalid --key\n"; return 1; }
            kr.set_key(kid, k);
        }
    }
    if (mpath.empty()) {
        std::cerr << "Usage: casvfs_cli inspect --manifest <path> [--key id:64hex]...\n";
        return 1;
    }
    // A patch is a separate container, so it is recognised by its own magic before anything
    // else looks at the file. `inspect` stays a single --manifest entry point for all three
    // formats (CMNF / CRMN / CPAT) - one command, one file argument.
    {
        std::ifstream peeks(casvfs::fsutf8::path_from_utf8(mpath), std::ios::binary);
        uint8_t head[8] = {0};
        if (peeks.read(reinterpret_cast<char*>(head), sizeof(head))) {
            uint32_t fmt = 0;
            if (casvfs::peek_patch_fmt_ver(head, sizeof(head), fmt)) {
                casvfs::PatchManifest pm{};
                if (!casvfs::load_patch_manifest_file(mpath, pm)) {
                    std::cerr << "Failed to load patch: " << mpath << "\n";
                    return 1;
                }
                std::cout << "Patch v" << pm.base_version << " p" << pm.patch_id
                          << " (fmt_ver=" << fmt << ")\n"
                          << "  deleted_paths:    " << pm.deleted_paths.size() << "\n"
                          << "  download_plan:    " << pm.manifest.download_plan.size() << "\n"
                          << "  envelopes:        " << pm.manifest.envelopes.size() << "\n";
                for (const auto& del : pm.deleted_paths) {
                    std::cout << "    - " << del << "\n";
                }
                for (const auto& env : pm.manifest.envelopes) {
                    casvfs::Key32 k{};
                    const bool have = kr.get_key(env.key_id, k);
                    std::cout << "  Envelope key_id=" << env.key_id
                              << " aad=\"" << env.aad << "\" ";
                    if (!have) {
                        std::cout << "[LOCKED: no key for id " << env.key_id << "]\n";
                        continue;
                    }
                    // The AAD the runtime will compute, not the one the file claims: otherwise a
                    // spliced envelope would print as readable here and be refused later.
                    std::vector<casvfs::FileEntry> entries;
                    const std::string expected =
                        casvfs::patch_envelope_aad(pm.base_version, pm.patch_id, env.key_id);
                    if (casvfs::open_envelope(env, k, expected, pm.manifest.download_plan,
                                              entries)) {
                        std::cout << "[UNLOCKED] " << entries.size() << " file(s)\n";
                        for (const auto& fe : entries) {
                            std::cout << "    " << fe.virtual_path << " (" << fe.raw_size
                                      << " B, " << fe.chunks.size() << " chunks)\n";
                        }
                    } else {
                        std::cout << "[LOCKED: key present but the envelope does not open]\n";
                    }
                }
                return 0;
            }
        }
    }
    casvfs::Manifest m{};
    if (!load_manifest_or_explain(mpath, m)) {
        return 1;
    }
    std::cout << "Manifest v" << m.version << " (salt_id=" << m.salt_id
              << ", fmt_ver=" << casvfs::kManifestFmtVer << ")\n"
              << "  download_plan entries: " << m.download_plan.size() << "\n"
              << "  envelopes:             " << m.envelopes.size() << "\n";
    for (const auto& env : m.envelopes) {
        // Derive the expectation the runtime will use instead of trusting the AAD
        // carried in the file: otherwise an old-version envelope spliced into this
        // manifest would print [UNLOCKED] here while CasVfs refuses it at activation.
        const std::string expected_aad =
            "v" + std::to_string(m.version) + ":key" + std::to_string(env.key_id);
        std::cout << "  Envelope key_id=" << env.key_id
                  << " aad=\"" << env.aad << "\""
                  << " plain_bytes=" << env.plain_raw_len
                  << " cipher_bytes=" << env.cipher_blob.size();
        if (env.aad != expected_aad) {
            std::cout << " [AAD MISMATCH: expected \"" << expected_aad
                      << "\", the runtime will reject this envelope]\n";
            continue;
        }
        casvfs::Key32 k{};
        if (kr.get_key(env.key_id, k)) {
            std::vector<casvfs::FileEntry> entries;
            if (casvfs::open_envelope(env, k, expected_aad, m.download_plan, entries)) {
                std::cout << " [UNLOCKED: " << entries.size() << " files]\n";
                for (const auto& fe : entries) {
                    std::cout << "    - " << fe.virtual_path
                              << " (" << fe.raw_size << " B, "
                              << fe.chunks.size() << " chunks)\n";
                }
            } else {
                std::cout << " [DECRYPT FAILED]\n";
            }
        } else {
            std::cout << " [LOCKED]\n";
        }
    }
    return 0;
}

int cmd_diff_dedup(int argc, char** argv) {
    std::string old_p, new_p;
    casvfs::FastCdcConfig cfg{};
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--old" && i + 1 < argc) old_p = argv[++i];
        else if (a == "--new" && i + 1 < argc) new_p = argv[++i];
        else if (a == "--min" && i + 1 < argc) {
            if (!parse_u32(argv[++i], cfg.min_size)) { std::cerr << "Invalid --min\n"; return 1; }
        } else if (a == "--avg" && i + 1 < argc) {
            if (!parse_u32(argv[++i], cfg.avg_size)) { std::cerr << "Invalid --avg\n"; return 1; }
        } else if (a == "--max" && i + 1 < argc) {
            if (!parse_u32(argv[++i], cfg.max_size)) { std::cerr << "Invalid --max\n"; return 1; }
        }
    }
    casvfs::DedupComparison cmp{};
    if (old_p.empty() || new_p.empty() || !casvfs::compare_fastcdc_reuse(old_p, new_p, cfg, cmp)) {
        std::cerr << "Failed to compare paths\n";
        return 1;
    }
    std::cout << "FastCDC Reuse Analysis:\n"
              << "  Old Chunks:       " << cmp.old_chunks << "\n"
              << "  New Chunks:       " << cmp.new_chunks << "\n"
              << "  Shared Chunks:    " << cmp.shared_chunks << "\n"
              << "  Chunk Reuse Rate: " << (cmp.chunk_reuse_ratio * 100.0) << "%\n"
              << "  Byte Reuse Rate:  " << (cmp.byte_reuse_ratio * 100.0) << "%\n";
    return 0;
}

// ---------------------------------------------------------------------------
// retain / verify - read-only release maintenance
// ---------------------------------------------------------------------------

// "<dir>/cdn_pack_vNNNN.bin", matching how run_ingest names packs.
std::string pack_name_for(uint32_t pack_id) {
    std::ostringstream oss;
    oss << "cdn_pack_v" << std::setw(4) << std::setfill('0') << pack_id << ".bin";
    return oss.str();
}

// "manifest_vNNNN.bin" -> version. Returns false for anything else (base.json, packs,
// release indexes, stray files).
// "cdn_pack_vNNNN.bin" -> pack id. Strict about the digits: a stray
// "cdn_pack_v200.bak.bin" must not be mistaken for pack 200 and then printed back as
// "cdn_pack_v0200.bin", which would send the operator looking for a file that never
// existed.
bool pack_id_from_name(const std::string& name, uint32_t& out_id) {
    constexpr const char* kPrefix = "cdn_pack_v";
    constexpr const char* kExt    = ".bin";
    const size_t prefix_len = std::strlen(kPrefix);
    const size_t ext_len    = std::strlen(kExt);
    if (name.size() <= prefix_len + ext_len) return false;
    if (name.compare(0, prefix_len, kPrefix) != 0) return false;
    if (name.compare(name.size() - ext_len, ext_len, kExt) != 0) return false;
    uint64_t parsed = 0;
    for (size_t i = prefix_len; i < name.size() - ext_len; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(name[i]))) return false;
        parsed = parsed * 10 + static_cast<uint64_t>(name[i] - '0');
        if (parsed > std::numeric_limits<uint32_t>::max()) return false;
    }
    out_id = static_cast<uint32_t>(parsed);
    return true;
}

bool manifest_version_from_name(const std::string& name, uint32_t& out_version,
                               bool* out_is_root) {
    constexpr const char* kPrefix = "manifest_v";
    constexpr const char* kExt    = ".bin";
    constexpr const char* kRoot   = ".root";
    const size_t prefix_len = std::strlen(kPrefix);
    const size_t ext_len    = std::strlen(kExt);
    if (name.size() <= prefix_len + ext_len) return false;
    if (name.compare(0, prefix_len, kPrefix) != 0) return false;
    if (name.compare(name.size() - ext_len, ext_len, kExt) != 0) return false;
    // "manifest_vNNNN.root.bin" is the Step 3 form. It has to be recognised here or the
    // directory scan below would skip it while the packs it references still looked
    // unreferenced.
    bool is_root = false;
    size_t digits_end = name.size() - ext_len;
    const size_t root_len = std::strlen(kRoot);
    if (digits_end >= prefix_len + root_len &&
        name.compare(digits_end - root_len, root_len, kRoot) == 0) {
        is_root = true;
        digits_end -= root_len;
    }
    uint64_t parsed = 0;
    for (size_t i = prefix_len; i < digits_end; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(name[i]))) return false;
        parsed = parsed * 10 + static_cast<uint64_t>(name[i] - '0');
        if (parsed > std::numeric_limits<uint32_t>::max()) return false;
    }
    if (digits_end <= prefix_len) return false;
    out_version = static_cast<uint32_t>(parsed);
    if (out_is_root != nullptr) *out_is_root = is_root;
    return true;
}

std::string human_size(uint64_t bytes) {
    static const char* kUnits[] = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    size_t unit = 0;
    while (value >= 1024.0 && unit + 1 < sizeof(kUnits) / sizeof(kUnits[0])) {
        value /= 1024.0;
        ++unit;
    }
    char buf[64];
    if (unit == 0) {
        std::snprintf(buf, sizeof(buf), "%llu %s", static_cast<unsigned long long>(bytes),
                      kUnits[unit]);
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f %s", value, kUnits[unit]);
    }
    return std::string(buf);
}

bool collect_release_refs(const std::string& manifest_path, const std::string& cdn_dir,
                          bool check_hash, ReleaseRefs& out, std::string& err) {
    // A v6 release is one manifest, so this reads one file and lists the packs its plan names.
    // `cdn_dir` and `check_hash` stay in the signature because the retention tool wants to be
    // told when a referenced pack is missing, not because resolving a release needs them.
    (void)check_hash;
    (void)cdn_dir;
    casvfs::Manifest manifest{};
    if (!load_manifest_or_explain(manifest_path, manifest)) {
        err = "cannot load " + manifest_path + " as a manifest";
        return false;
    }
    out.version = manifest.version;
    for (const auto& dp : manifest.download_plan) {
        auto& need = out.packs[dp.remote_pack_id];
        ++need.chunks;
        need.first = std::min<uint64_t>(need.first, dp.remote_offset);
        need.end   = std::max<uint64_t>(need.end, dp.remote_offset + dp.comp_len);
    }
    // The caller checks whether those packs exist: `verify` reports each one by name and
    // `retain` treats a missing pack as its own failure, and doing it here as well would turn
    // "which pack is missing" into one opaque error.
    return true;
}

int cmd_retain(int argc, char** argv) {
    std::string cdn_dir;
    bool verbose = false;
    // Explicit baseline, for a directory that serves more than one content line or when the
    // operator wants to clean one line at a time. base.json remains the fallback.
    uint32_t explicit_base = 0;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "--cdn" || a == "--out") && i + 1 < argc) cdn_dir = argv[++i];
        else if (a == "--base-version" && i + 1 < argc) {
            if (!parse_u32(argv[++i], explicit_base)) {
                std::cerr << "Invalid --base-version\n";
                return 1;
            }
        }
        else if (a == "--verbose") verbose = true;
        else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }
    if (cdn_dir.empty()) {
        std::cerr << "Usage: casvfs_cli retain --cdn <dir> [--base-version <n>] [--verbose]\n"
                     "  Lists which cdn_pack_v*.bin files the manifests in <dir> still\n"
                     "  reference and which ones nothing uses any more. Read-only.\n";
        return 1;
    }

    std::error_code ec;
    if (!fs::is_directory(casvfs::fsutf8::path_from_utf8(cdn_dir), ec)) {
        std::cerr << "Not a directory: " << cdn_dir << "\n";
        return 1;
    }

    casvfs::BaseRecord base{};
    const bool has_base = casvfs::read_base_record(cdn_dir, base);

    // Manifests are the only source of pack references. A base release resets history, so
    // anything older than base.json is already folded into the base pack and must not be
    // counted as still needed.
    std::vector<std::pair<uint32_t, std::string>> manifests; // version, path
    for (fs::directory_iterator it(casvfs::fsutf8::path_from_utf8(cdn_dir), ec), end;
         !ec && it != end; it.increment(ec)) {
        const auto& entry = *it;
        std::error_code stat_ec;
        if (!entry.is_regular_file(stat_ec)) continue;
        uint32_t version = 0;
        // Both the monolithic manifest and the sharded root are entry points: a release
        // is described by exactly one of them, and the packs behind a root are reached
        // through it.
        if (!manifest_version_from_name(casvfs::fsutf8::utf8_from_path(entry.path().filename()), version)) continue;
        manifests.emplace_back(version, casvfs::fsutf8::utf8_from_path(entry.path()));
    }
    if (ec) {
        std::cerr << "Cannot scan " << cdn_dir << ": " << ec.message() << "\n";
        return 1;
    }
    if (manifests.empty()) {
        std::cerr << "No manifest_v*.bin found in " << cdn_dir << "\n";
        return 1;
    }
    std::sort(manifests.begin(), manifests.end());

    const uint32_t oldest = manifests.front().first;
    const uint32_t floor_version =
        explicit_base != 0 ? explicit_base : (has_base ? base.base_version : oldest);

    std::set<std::string> keep;
    std::unordered_map<std::string, std::vector<uint32_t>> keep_reason; // pack -> versions
    std::string base_anchor_name; // file the baseline was read from, whichever form it has

    // The baseline is the anchor everything else is measured against, so it has to be here
    // and readable. Comparing version numbers is not enough: when base.json names v200 but
    // manifest_v0200.bin is gone, the filter below would skip every manifest in the
    // directory and report all packs except the base one as deletable.
    if (has_base) {
        const std::string anchor_name = base.manifest;
        const fs::path base_manifest = casvfs::fsutf8::path_from_utf8(cdn_dir) / anchor_name;
        if (anchor_name.empty() || !fs::exists(base_manifest, ec) || ec) {
            std::cerr << "base.json records v" << base.base_version << " (" << anchor_name
                      << "), but that file is not in " << cdn_dir
                      << "; refusing to classify anything as deletable\n";
            return 1;
        }
        ReleaseRefs refs{};
        std::string refs_err;
        if (!collect_release_refs(casvfs::fsutf8::utf8_from_path(base_manifest), cdn_dir, false, refs,
                                  refs_err)) {
            // Same policy as an unreadable manifest: without its references the mark set
            // is incomplete, and an incomplete mark set is what deletes a live pack.
            std::cerr << "Cannot read the base release " << casvfs::fsutf8::utf8_from_path(base_manifest)
                      << ": "
                      << refs_err << "; refusing to classify anything as deletable\n";
            return 1;
        }
        // Taken from base.json rather than from the directory scan, so a renamed base
        // manifest still contributes its references.
        for (const auto& kv : refs.packs) {
            const std::string name = pack_name_for(kv.first);
            keep.insert(name);
            keep_reason[name].push_back(base.base_version);
        }
        if (!base.pack.empty()) {
            keep.insert(base.pack);
            keep_reason[base.pack].push_back(base.base_version);
        }
        base_anchor_name = anchor_name;
    }

    for (const auto& m : manifests) {
        if (m.first < floor_version) continue;
        if (has_base && casvfs::fsutf8::utf8_from_path(casvfs::fsutf8::path_from_utf8(m.second).filename()) == base_anchor_name) {
            continue; // already counted above
        }
        ReleaseRefs refs{};
        std::string refs_err;
        if (!collect_release_refs(m.second, cdn_dir, false, refs, refs_err)) {
            std::cerr << "Failed to read " << m.second << ": " << refs_err
                      << "; refusing to classify anything as deletable\n";
            return 1;
        }
        for (const auto& kv : refs.packs) {
            const std::string name = pack_name_for(kv.first);
            keep.insert(name);
            keep_reason[name].push_back(m.first);
        }
    }

    // Hotfix patches. They are always kept, regardless of the version filter: a patch is a
    // runtime dependency of a live release, not a historical artifact, and this tool cannot tell
    // which patches are still being served. Keeping one costs disk; deleting one breaks a hotfix
    // the moment a player opens the affected screen.
    //
    // A patch that references a pack older than the baseline gets a warning instead of a
    // deletion: it means the patch was built against a stale --prev-manifest, which pins a
    // reclaimable pack on the CDN forever. Several patches for one baseline are normal.
    {
        std::vector<fs::path> patch_files;
        for (fs::directory_iterator it(casvfs::fsutf8::path_from_utf8(cdn_dir), ec), end;
             !ec && it != end; it.increment(ec)) {
            const auto& entry = *it;
            std::error_code stat_ec;
            if (!entry.is_regular_file(stat_ec)) continue;
            const std::string name = casvfs::fsutf8::utf8_from_path(entry.path().filename());
            if (name.rfind("patch_v", 0) == 0 && entry.path().extension() == ".bin") {
                patch_files.push_back(entry.path());
            }
        }
        if (ec) {
            std::cerr << "Cannot scan " << cdn_dir << ": " << ec.message()
                      << "; refusing to classify anything as deletable\n";
            return 1;
        }
        std::sort(patch_files.begin(), patch_files.end());

        for (const auto& path : patch_files) {
            casvfs::PatchManifest pm{};
            if (!casvfs::load_patch_manifest_file(casvfs::fsutf8::utf8_from_path(path), pm)) {
                // Same policy as an unreadable manifest: without its references the mark set is
                // incomplete, and an incomplete mark set is what deletes a live pack.
                std::cerr << "Cannot read " << casvfs::fsutf8::utf8_from_path(path)
                          << "; refusing to classify anything as deletable\n";
                return 1;
            }
            const std::string label = casvfs::fsutf8::utf8_from_path(path.filename()) +
                                      " (base v" + std::to_string(pm.base_version) + ", p" +
                                      std::to_string(pm.patch_id) + ")";
            std::set<uint32_t> referenced;
            for (const auto& dp : pm.manifest.download_plan) {
                const std::string name = pack_name_for(dp.remote_pack_id);
                keep.insert(name);
                keep_reason[name].push_back(pm.base_version);
                referenced.insert(dp.remote_pack_id);
            }
            for (uint32_t id : referenced) {
                if (id == 0 || id >= floor_version) continue;
                std::cerr << "warning: " << label << " references pack v" << id
                          << ", which is older than the baseline v" << floor_version << ".\n"
                          << "         Those chunks are already folded into the baseline, so this\n"
                          << "         patch keeps an otherwise reclaimable pack alive. It was\n"
                          << "         probably built against a stale --prev-manifest.\n";
            }
            if (verbose) {
                std::cout << "  patch " << label << " keeps " << referenced.size()
                          << " historical pack(s)\n";
            }
        }
    }

    // Classify what is actually on disk. The id comes from a strict name check and drives
    // the ordering: file-name order puts v10000 before v9999, which would break the range
    // compression below the moment version numbers change width.
    struct PackFile {
        std::string name;
        uint32_t    id = 0;
        uint64_t    bytes = 0;
    };
    std::vector<PackFile> kept, droppable;
    uint64_t keep_bytes = 0, drop_bytes = 0;
    for (fs::directory_iterator it(casvfs::fsutf8::path_from_utf8(cdn_dir), ec), end;
         !ec && it != end; it.increment(ec)) {
        const auto& entry = *it;
        std::error_code stat_ec;
        if (!entry.is_regular_file(stat_ec)) continue;
        PackFile file{};
        file.name = casvfs::fsutf8::utf8_from_path(entry.path().filename());
        if (!pack_id_from_name(file.name, file.id)) {
            // A name that starts like a pack and ends in .bin but is not
            // cdn_pack_vNNNN.bin is ignored rather than misreported, but this tool decides
            // what may be deleted, so say that it was skipped instead of dropping it
            // silently.
            if (file.name.rfind("cdn_pack_v", 0) == 0 && entry.path().extension() == ".bin") {
                std::cout.flush();
                std::cerr << "note: ignoring " << file.name
                          << " (not a cdn_pack_vNNNN.bin file name)\n";
            }
            continue;
        }
        file.bytes = static_cast<uint64_t>(entry.file_size(stat_ec));
        if (stat_ec) file.bytes = 0;
        if (keep.count(file.name) != 0) {
            kept.push_back(file);
            keep_bytes += file.bytes;
        } else {
            droppable.push_back(file);
            drop_bytes += file.bytes;
        }
    }
    if (ec) {
        std::cerr << "Cannot scan " << cdn_dir << ": " << ec.message() << "\n";
        return 1;
    }
    auto by_id = [](const PackFile& a, const PackFile& b) { return a.id < b.id; };
    std::sort(kept.begin(), kept.end(), by_id);
    std::sort(droppable.begin(), droppable.end(), by_id);

    if (has_base) {
        std::cout << "Base: v" << base.base_version << "  (" << base_anchor_name << " -> "
                  << base.pack << ")\n";
    } else {
        std::cout << "Base: none (no base.json); using the oldest manifest, v" << oldest << "\n";
    }
    std::cout << "\n";

    // A pack the manifests reference but that is not on disk is the failure this command
    // exists to prevent, so report it as an error rather than as "must keep" noise.
    std::vector<std::string> missing;
    for (const auto& name : keep) {
        if (!fs::exists(casvfs::fsutf8::path_from_utf8(cdn_dir) / name, ec)) missing.push_back(name);
    }
    if (!missing.empty()) {
        std::cout.flush(); // keep stdout/stderr in order when both are redirected
        std::cerr << "MISSING: " << missing.size()
                  << " pack(s) are still referenced but not in " << cdn_dir << ":\n";
        for (const auto& name : missing) std::cerr << "  " << name << "\n";
    }

    std::cout << "Must keep (" << kept.size() << ", " << human_size(keep_bytes) << "):\n";
    for (const auto& file : kept) {
        std::cout << "  " << file.name;
        if (has_base && file.name == base.pack) std::cout << "   (base pack)";
        if (verbose) {
            std::cout << "   used by";
            auto& users = keep_reason[file.name];
            std::sort(users.begin(), users.end());
            users.erase(std::unique(users.begin(), users.end()), users.end());
            for (uint32_t v : users) std::cout << " v" << v;
        }
        std::cout << "  " << human_size(file.bytes) << "\n";
    }

    std::cout << "\nDeletable, nothing references them (" << droppable.size() << ", "
              << human_size(drop_bytes) << "):\n";
    if (droppable.empty()) {
        std::cout << "  (none)\n";
    } else if (verbose) {
        for (const auto& file : droppable) std::cout << "  " << file.name << "  " << human_size(file.bytes) << "\n";
    } else {
        // Compress consecutive ids into ranges so a long history stays readable. droppable
        // is already in numeric order, so adjacency here is real adjacency.
        size_t i = 0;
        while (i < droppable.size()) {
            size_t j = i;
            while (j + 1 < droppable.size() && droppable[j + 1].id == droppable[j].id + 1) ++j;
            std::cout << "  " << pack_name_for(droppable[i].id);
            if (j > i) std::cout << " .. " << pack_name_for(droppable[j].id);
            std::cout << "\n";
            i = j + 1;
        }
    }

    return missing.empty() ? 0 : 1;
}

// Confirms that every pack a manifest references exists and covers the byte ranges it
// claims. This is the release gate: the same problem discovered by a client shows up here
// as "Failed to open ... pack" instead.
int cmd_verify(int argc, char** argv) {
    std::string manifest_path;
    std::string cdn_dir;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "--manifest") && i + 1 < argc) manifest_path = argv[++i];
        else if ((a == "--cdn" || a == "--out") && i + 1 < argc) cdn_dir = argv[++i];
        else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }
    if (manifest_path.empty()) {
        std::cerr << "Usage: casvfs_cli verify --manifest <path> [--cdn <dir>]\n"
                     "  Checks that every pack the manifest references exists and holds the\n"
                     "  byte ranges the plan points at. Defaults to the manifest's own\n"
                     "  directory. Read-only; exits 1 on any problem.\n";
        return 1;
    }
    if (cdn_dir.empty()) cdn_dir = casvfs::fsutf8::utf8_from_path(casvfs::fsutf8::path_from_utf8(manifest_path).parent_path());
    if (cdn_dir.empty()) cdn_dir = ".";

    // A root is followed one layer down: every sub-manifest image is read out of its pack
    // and hashed, and the packs its plan references join the same set. Checking only the
    // first layer would call a historical pack deletable while a delta shard still points
    // into it.
    ReleaseRefs refs{};
    std::string refs_err;
    if (!collect_release_refs(manifest_path, cdn_dir, true, refs, refs_err)) {
        std::cerr << "verify FAILED: " << refs_err << "\n";
        return 1;
    }
    const auto& uses = refs.packs;

    std::cout << "Manifest v" << refs.version << ": " << uses.size() << " pack(s) in "
              << cdn_dir << "\n";

    size_t problems = 0;
    for (const auto& kv : uses) {
        // Kept as an fs::path: converting to UTF-8 here and back would be a round trip through
        // two encodings for no reason, and passing the std::string to fs::exists() directly
        // would decode it as ANSI on Windows.
        const fs::path path = casvfs::fsutf8::path_from_utf8(cdn_dir) / pack_name_for(kv.first);
        std::error_code ec;
        const bool exists = fs::exists(path, ec) && !ec;
        std::cout.flush();
        if (!exists) {
            std::cerr << "  MISSING  " << pack_name_for(kv.first) << "  (" << kv.second.chunks
                      << " chunks, needs " << human_size(kv.second.end) << ")\n";
            ++problems;
            continue;
        }
        const uint64_t size = static_cast<uint64_t>(fs::file_size(path, ec));
        if (ec) {
            std::cerr << "  UNREADABLE  " << pack_name_for(kv.first) << ": " << ec.message() << "\n";
            ++problems;
            continue;
        }
        if (size < kv.second.end) {
            std::cerr << "  TRUNCATED  " << pack_name_for(kv.first) << ": holds " << size
                      << " B but the plan points at " << kv.second.end << " B\n";
            ++problems;
            continue;
        }
        std::cout << "  ok       " << pack_name_for(kv.first) << "  (" << kv.second.chunks
                  << " chunks, " << human_size(size) << ")\n";
    }

    if (problems != 0) {
        std::cerr << "verify FAILED: " << problems << " pack(s) unusable\n";
        return 1;
    }
    std::cout << "verify OK\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    // Every path in this program is UTF-8 from here on: on Windows main() receives the ANSI
    // code page, which the library cannot decode back into the path the user typed.
    cli_utf8::Args args = cli_utf8::from_process(argc, argv);
    argc = args.argc();
    argv = args.argv();
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    // --config <file> is expanded into the equivalent options before dispatch so
    // every command (and its existing parser) supports it without changes. The
    // command line always comes last, so an explicit flag overrides the file.
    std::vector<std::string> expanded_storage;
    std::vector<std::string> trace;
    std::string config_err;
    bool dump_config = false;
    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--dump-config") dump_config = true;
    }
    if (!cli_cfg::expand(argc, argv, expanded_storage, trace, config_err)) {
        std::cerr << "Config error: " << config_err << "\n";
        return 1;
    }
    if (dump_config) {
        std::cout << "Effective configuration for '" << argv[1] << "' (lowest -> highest precedence):\n"
                  << "  built-in defaults < config entries < command line\n";
        if (trace.empty()) {
            std::cout << "  (no config entries applied)\n";
        }
        for (const auto& line : trace) std::cout << "  " << line << "\n";
        return 0;
    }

    std::vector<char*> expanded_argv;
    expanded_argv.reserve(expanded_storage.size() + 1);
    for (auto& s : expanded_storage) expanded_argv.push_back(const_cast<char*>(s.c_str()));
    expanded_argv.push_back(nullptr);
    argc = static_cast<int>(expanded_storage.size());
    argv = expanded_argv.data();

    std::string cmd = argv[1];
    if (cmd == "pack")          return cmd_pack(argc, argv);
    if (cmd == "make-patch")    return cmd_make_patch(argc, argv);
    if (cmd == "plan")          return cmd_plan(argc, argv);
    if (cmd == "sync")          return cmd_sync(argc, argv);
    if (cmd == "dump")          return cmd_dump(argc, argv);
    if (cmd == "ls")            return cmd_ls(argc, argv);
    if (cmd == "add-key")       return cmd_add_key(argc, argv);
    if (cmd == "remove-key")    return cmd_remove_key(argc, argv);
    if (cmd == "activate")      return cmd_activate(argc, argv);
    if (cmd == "gc")            return cmd_gc(argc, argv);
    if (cmd == "subscribe")     return cmd_subscribe(argc, argv);
    if (cmd == "profile")       return cmd_profile(argc, argv);
    if (cmd == "subscript")     return cmd_subscript(argc, argv);
    if (cmd == "unsubscribe")   return cmd_unsubscribe(argc, argv);
    if (cmd == "pin")           return cmd_pin(argc, argv);
    if (cmd == "unpin")         return cmd_unpin(argc, argv);
    if (cmd == "rebuild-index") return cmd_rebuild_index(argc, argv);
    if (cmd == "inspect")       return cmd_inspect(argc, argv);
    if (cmd == "retain")        return cmd_retain(argc, argv);
    if (cmd == "verify")        return cmd_verify(argc, argv);
    if (cmd == "diff-dedup")    return cmd_diff_dedup(argc, argv);
    if (cmd == "genkey" && argc >= 3) {
        const auto h = casvfs::blake3_hash(
            reinterpret_cast<const uint8_t*>(argv[2]), std::strlen(argv[2]));
        std::cout << casvfs::to_hex(h) << "\n";
        return 0;
    }
    print_usage(argv[0]);
    return 1;
}
