#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/ingest.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/vfs.hpp"
#include "cli_config.hpp"
#include "file_list.hpp"
#include "progress.hpp"
#include "transform_plugin.hpp"
#include "utf8_argv.hpp"
#include "../src/fs_utf8.hpp"
#include "../src/ingest_json.hpp"
#include "../src/pack_name.hpp"
#include "../src/virtual_path.hpp"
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
    uint8_t hdr[8]{};
    ifs.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
    const size_t got = static_cast<size_t>(ifs.gcount());
    uint32_t fmt = 0;
    if (!casvfs::peek_manifest_fmt_ver(hdr, got, fmt)) {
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
        // std::stod accepts "nan" and "inf", and both compare false against every bound, so a
        // caller that range-checks afterwards would let them through. Reject them here, where
        // every fractional option passes.
        //
        // Written as `v - v == 0` rather than std::isfinite: on MSVC the latter expands to a
        // fpclassify macro that is ambiguous for a plain double and does not compile. This is
        // exact for every input - NaN stays NaN, inf - inf is NaN, a finite number is 0.
        if (!(v - v == 0.0)) return false;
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

using casvfs::pack_rel_path;
using casvfs::parse_pack_rel_path;

enum class ArgOutcome {
    consumed,  // one of the shared options, handled
    not_mine,  // the caller's own option
    bad_value, // shared, but unusable - the reason has already been printed
};

ArgOutcome consume_layout_option(int argc, char** argv, int& i, casvfs::PathLayout& layout) {
    const std::string a = argv[i];
    std::string* dst = nullptr;
    if (a == "--pack-path")          dst = &layout.pack;
    else if (a == "--manifest-path") dst = &layout.manifest;
    else if (a == "--release-path")  dst = &layout.release;
    else if (a == "--build-path")    dst = &layout.build;
    else if (a == "--patch-path")    dst = &layout.patch;
    else return ArgOutcome::not_mine;

    if (i + 1 >= argc) {
        std::cerr << "Missing value for " << a << "\n";
        return ArgOutcome::bad_value;
    }
    *dst = argv[++i];
    return ArgOutcome::consumed;
}

std::string cdn_pack_path(const std::string& cdn_dir, const casvfs::PathLayout& layout,
                          const casvfs::PackHash16& pack_hash) {
    return casvfs::join_layout_path(cdn_dir, pack_rel_path(layout, pack_hash));
}

// Resolves a --manifest value that may be a bare version number instead of a path.
//
// The manifest lives at a layout-dependent place ("manifest_v0100.bin" by default,
// "v100/manifest.bin" under a versioned layout), and a caller who already knows the version should
// not have to reproduce the template to name the file. A number is looked up through the same
// templates every other command uses; anything else is passed through untouched, so a typo gets
// the loader's message naming the path that was actually typed.
std::string resolve_manifest_arg(const std::string& arg,
                                 const std::string& cdn_dir,
                                 const std::string& meta_dir,
                                 const casvfs::PathLayout& layout,
                                 std::string& err) {
    err.clear();
    if (arg.empty()) return arg;

    uint32_t version = 0;
    if (!parse_u32(arg, version)) return arg;  // not a number: a path, as before

    const std::string rel = manifest_rel_path(layout, version);
    std::vector<std::string> tried;
    for (const std::string& dir : {cdn_dir, meta_dir}) {
        if (dir.empty()) continue;
        const std::string cand = casvfs::join_layout_path(dir, rel);
        if (std::find(tried.begin(), tried.end(), cand) != tried.end()) continue;
        tried.push_back(cand);
        std::error_code ec;
        if (fs::is_regular_file(casvfs::fsutf8::path_from_utf8(cand), ec)) return cand;
    }

    err = "No manifest for version " + std::to_string(version) + ": looked for " + rel;
    if (tried.empty()) {
        err += " (neither --cdn nor --meta-dir is set)";
    } else {
        err += " under " + tried.front();
        for (size_t i = 1; i < tried.size(); ++i) err += ", " + tried[i];
    }
    return {};
}

void print_usage(const char* prog) {
    std::cout
        << "casvfs_cli - FastCDC + CAS Game Hot-Update End-to-End Test & Ops CLI\n"
        << "Active codec: " << casvfs::active_codec_name() << "\n\n"
        << "Commands:\n"
        << "  pack          Package an input directory into CDN pack + version manifest\n"
        << "  make-patch    Derive a hotfix layer from two published releases\n"
        << "  plan          Compare local CAS store against a manifest and print download plan\n"
        << "  sync          Download missing chunks from local CDN pack files (simulated HTTP Range)\n"
        << "  dump          Extract/dump a virtual file from the local CAS store\n"
        << "  ls            List unlocked virtual files in the local CAS store\n"
        << "  activate      Activate a manifest on the local CAS store\n"
        << "  gc            Run Mark-Sweep-Compact volume garbage collection\n"
        << "  rebuild-index Rebuild local_index.bin by scanning vol_XXXX.dat 44B frame headers\n"
        << "  inspect       Inspect a manifest file and decrypt accessible envelopes\n"
        << "  diff-dedup    Measure FastCDC chunk & byte reuse ratio between two builds\n"
        << "  genkey        Derive a deterministic 32-byte hex key via BLAKE3\n\n"
        << "Global options (any command):\n"
        << "  --config <file>  Load options from a config file (repeatable; 'include = x' nests)\n"
        << "                   Line format: 'key = value', sections '[pack]' '[sync]' ...,\n"
        << "                   '#' comments. 'salt'/'key' accept file:<path> or env:<NAME>.\n"
        << "                   Command line overrides the file. --dump-config shows the result.\n"
        << "                   Prefer --config with env:/file: in production so secrets do not appear\n"
        << "                   in shell history or the process list.\n"
        << "                   The path templates (pack-path, manifest-path, ...) live in the same\n"
        << "                   file: pass it to plan/sync/verify/retain/make-patch too, or they will\n"
        << "                   look for packs under the default layout and not find them.\n\n"
        << "Examples:\n"
        << "  " << prog << " pack --in ./assets_v1 --out ./cdn --version 261119 --salt <64hex> --key 0:<64hex>\n"
        << "  " << prog << " pack --in ./assets_v2 --out ./cdn --version 261204 --salt <64hex> --key 0:<64hex> \\\n"
        << "            --prev-manifest ./cdn   # incremental with tail carry-over & local compact\n"
        << "            --prev-manifest 261028 --prev-manifest 261114\n"
        << "                                                  # a bare number means that version's manifest,\n"
        << "                                                  # looked up in --out then --meta-dir\n"
        << "            --reuse-same-version                  # development repack of the same version:\n"
        << "                                                  # reuse the previous attempt as a\n"
        << "                                                  # checkpoint (carry-over + tail roll)\n"
        << "            [--no-patch-rollup] [--patch-rollup-max-steps N] [--patch-rollup-size-ratio R]\n"
        << "                                                  # epoch roll-up patch controls\n"
        << "       (every release writes content-addressed pack/<32hex>.bin volumes + manifest/manifest_vNNNN.bin)\n"
        << "  " << prog << " plan --store ./client_store --manifest ./cdn/manifest/manifest_v0100.bin [--verbose]\n"
        << "  " << prog << " sync --store ./client_store --cdn ./cdn --manifest ./cdn/manifest/manifest_v0100.bin --key 0:<64hex>\n"
        << "  " << prog << " ls   --store ./client_store\n"
        << "  " << prog << " dump --store ./client_store --file ab/scene_01.ab --out ./dumped_scene.ab\n"
        << "  " << prog << " gc   --store ./client_store --threshold 0.35 --max-volumes 3\n"
        << "  " << prog << " verify  --manifest ./cdn/manifest/manifest_v0100.bin [--cdn ./cdn]\n"
        << "  " << prog << " pack ... --in ./tree --delta-out ./cdn --version 261110 --key 0:<hex>\n"
        << "  " << prog << " make-patch --from ./cdn/manifest/manifest_v0100.bin --to ./cdn/manifest/manifest_v0101.bin --key 0:<hex>\n"
        << "  " << prog << " sync --store ./s --cdn ./cdn --patch ./cdn/patch/manifest_patch_v0100_to_v0101_p0001.bin\n"
        << "  " << prog << " activate --store ./s --manifest ./cdn/manifest/manifest_v0100.bin --key 0:<hex>\n"
        << "  " << prog << " retain  --cdn ./cdn [--meta-dir ./meta] [--verbose]\n"
        << "  " << prog << " pack --config ./deploy/v201.conf   # same as the flags above\n";
}

// One pack volume a release still needs, and what it claims from it.
struct PackNeed {
    uint64_t chunks    = 0;   // data chunks referenced
    uint64_t first     = std::numeric_limits<uint64_t>::max();
    uint64_t end       = 0;   // exclusive
};

struct ReleaseRefs {
    uint32_t    version = 0;
    std::map<casvfs::PackHash16, PackNeed> packs;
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
        case casvfs::VolumeStore::CommitFailure::SessionInactive:
            std::cerr << "no update session is active" << '\n';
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
        if (!vfs_.commit_downloaded_chunks(pending_, true, &why)) {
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
    // "The transform is the same one the previous release used" - the assertion that makes the
    // digest skip usable together with a transform plugin. Only meaningful for a run whose
    // plugin is unchanged; asserting it wrongly publishes previous bytes for a changed file, so
    // it is an explicit flag rather than an inference.
    bool assume_transform_unchanged = false;
    // Explicit override for the plugin's location. Empty means "look next to the executable",
    // which is the normal case and needs no flag at all.
    std::string transform_path_override;
    // Passed verbatim to the plugin's open(). The CLI does not parse it: the option's meaning
    // belongs to whoever wrote the plugin.
    std::string transform_options;
    // Set by --no-transform, for the case where an operator wants a byte-for-byte release with
    // the plugin still sitting next to the CLI.
    bool no_transform = false;
    casvfs::IngestOptions opts{};
    bool has_salt = false;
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
        } else if (a == "--meta-dir") {
            const char* v = need_val(); if (!v) return 1;
            opts.meta_dir = v;
        } else if (a == "--max-pack-size") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u64(v, opts.max_pack_size)) {
                std::cerr << "Invalid --max-pack-size: " << v << "\n";
                return 1;
            }
        } else if (a == "--version") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.version)) { std::cerr << "Invalid --version: " << v << "\n"; return 1; }
        } else if (a == "--salt-id") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.salt_id)) { std::cerr << "Invalid --salt-id: " << v << "\n"; return 1; }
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
        } else if (a == "--prev-pack-dir") {
            const char* v = need_val(); if (!v) return 1;
            opts.prev_pack_dir = v;
        } else if (a == "--compact-dead-ratio") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_double(v, opts.compact_dead_ratio)) {
                std::cerr << "Invalid --compact-dead-ratio: " << v << "\n";
                return 1;
            }
        } else if (a == "--max-compact-volumes") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.max_compact_volumes)) {
                std::cerr << "Invalid --max-compact-volumes: " << v << "\n";
                return 1;
            }
        } else if (a == "--force-compact-all") {
            opts.force_compact_all = true;
        } else if (a == "--allow-salt-change") {
            opts.allow_salt_change = true;
        } else if (a == "--assume-transform-unchanged") {
            assume_transform_unchanged = true;
        } else if (a == "--transform-options") {
            const char* v = need_val(); if (!v) return 1;
            transform_options = v;
        } else if (a == "--transform-dll") {
            const char* v = need_val(); if (!v) return 1;
            transform_path_override = v;
        } else if (a == "--no-transform") {
            no_transform = true;
        } else if (a == "--no-patch") {
            opts.auto_patch = false;
        } else if (a == "--no-patch-rollup") {
            opts.patch_rollup = false;
        } else if (a == "--patch-rollup-max-steps") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.patch_rollup_max_steps)) {
                std::cerr << "Invalid --patch-rollup-max-steps: " << v << "\n";
                return 1;
            }
        } else if (a == "--patch-rollup-size-ratio") {
            const char* v = need_val(); if (!v) return 1;
            double r = 0.0;
            // Tested as "is it inside" rather than "is it outside", because a NaN fails both
            // halves of an exclusion test and would be accepted.
            if (!parse_double(v, r) || !(r >= 0.0 && r < 1.0)) {
                std::cerr << "Invalid --patch-rollup-size-ratio (must be in [0, 1)): " << v << "\n";
                return 1;
            }
            opts.patch_rollup_size_ratio = r;
        } else if (a == "--reuse-same-version") {
            opts.reuse_same_version = true;
        } else if (a == "--patch-id") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.patch_id)) {
                std::cerr << "Invalid --patch-id (expected a number)\n";
                return 1;
            }
        } else if (a == "--published-at") {
            // Recorded verbatim in release_vNNNN.json. A reproducible build passes the same value
            // every run; without it the field is the wall clock and no two runs agree.
            const char* v = need_val(); if (!v) return 1;
            opts.published_at = v;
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
            // Appended, like --tag-prefix and --exclude-tags beside it: a repeatable option that
            // replaced its earlier values silently packed fewer files than the command line said.
            const char* v = need_val(); if (!v) return 1;
            for (auto& tag : file_list::detail::split_csv(v)) tag_filter.tags.push_back(tag);
        } else if (a == "--tag-prefix") {
            const char* v = need_val(); if (!v) return 1;
            for (auto& p : file_list::detail::split_csv(v)) tag_filter.prefixes.push_back(p);
        } else if (a == "--exclude-tags") {
            const char* v = need_val(); if (!v) return 1;
            for (auto& p : file_list::detail::split_csv(v)) tag_filter.excludes.push_back(p);
        } else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, opts.path_layout);
                   lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    if (opts.input_dir.empty() || opts.output_dir.empty() || !has_salt || opts.envelope_keys.empty()) {
        std::cerr << "Missing required arguments (--in, --out, --salt, --key)\n";
        return 1;
    }

    std::string err;
    if (!casvfs::validate_layout(opts.path_layout, err)) {
        std::cerr << "Invalid path layout: " << err << "\n";
        return 1;
    }

    // A bare number is a version, not a path: `--prev-manifest 705` means the v705 manifest this
    // run is about to write beside. Operators spell it that way because the version is the thing
    // they know, and building "manifest_v" + zero padding + ".bin" by hand invites a 6-digit
    // version padded to 4 and a file that does not exist.
    //
    // Resolution happens here rather than in the argument loop because --out may appear after
    // --prev-manifest, and because an existing path always wins: a directory literally named
    // "705" stays usable.
    auto resolve_prev_manifest_arg = [&](const std::string& arg, std::string& out) -> bool {
        out.clear();
        std::error_code ec;
        // An existing file or directory is what it looks like. This runs first so a directory
        // literally named "705" keeps working.
        if (fs::exists(casvfs::fsutf8::path_from_utf8(arg), ec)) {
            out = arg;
            return true;
        }
        uint32_t version = 0;
        if (!parse_u32(arg, version)) {
            // Not a number either. Hand it to the loader unchanged so its error names the path
            // the caller actually typed.
            out = arg;
            return true;
        }

        const std::string rel = casvfs::manifest_rel_path(opts.path_layout, version);
        std::vector<std::string> tried;
        for (const std::string& dir : {opts.meta_dir, opts.output_dir}) {
            if (dir.empty()) continue;
            const std::string cand = casvfs::join_layout_path(dir, rel);
            if (std::find(tried.begin(), tried.end(), cand) != tried.end()) continue;
            tried.push_back(cand);
            if (fs::is_regular_file(casvfs::fsutf8::path_from_utf8(cand), ec)) {
                out = cand;
                return true;
            }
        }
        err = "No manifest for version " + std::to_string(version) + ": looked for " + rel;
        if (tried.empty()) {
            err += " (neither --out nor --meta-dir is set)";
        } else {
            err += " in " + tried.front();
            for (size_t i = 1; i < tried.size(); ++i) err += ", " + tried[i];
        }
        return false;
    };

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
        size_t with_md5 = 0;
        for (const auto& entry : listed) {
            opts.include_files.push_back(entry.path);
            (*tags_by_path)[entry.path] = entry.tags;
            if (!entry.md5.empty()) {
                opts.expected_md5[entry.path] = entry.md5;
                ++with_md5;
            }
        }
        if (with_md5 > 0) {
            std::cout << "Digests in " << file_list_path << ": " << with_md5 << " of "
                      << listed.size() << " file(s)\n";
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
    // manifest file, a bare version number, or the pack output directory all work, and the chain
    // is closed over each release index so the delta pack can reference history.
    //
    // `seen` makes a manifest named twice (directly and through its directory) load once. It keys
    // on the path rather than the version, because two builds may legitimately announce the same
    // version while holding different chunks; folding those together would make reuse depend on
    // argument order and leave the second build's chunks to be re-packed.
    std::vector<std::string> resolved_prev_paths;
    {
        std::set<std::string> seen;
        for (const auto& p : prev_manifest_paths) {
            std::string resolved;
            if (!resolve_prev_manifest_arg(p, resolved)) {
                std::cerr << err << "\n";
                return 1;
            }
            if (!casvfs::load_previous_manifest_chain(resolved, opts.previous_manifests, err,
                                                      opts.meta_dir, &seen, opts.path_layout)) {
                std::cerr << err << "\n";
                return 1;
            }
            resolved_prev_paths.push_back(std::move(resolved));
        }
    }

    // `--reuse-same-version`: the previous attempt at *this* version is itself the best reuse
    // source, and the chain above never yields it - a release index only names ancestors, and an
    // ancestor cannot be a later version. Load it straight from the output directory when it is
    // there. Nothing is loaded for a first pack, which is exactly the first one of a version.
    if (opts.reuse_same_version) {
        const bool have_same = std::any_of(
            opts.previous_manifests.begin(), opts.previous_manifests.end(),
            [&](const casvfs::Manifest& m) { return m.version == opts.version; });
        if (!have_same) {
            const std::string rel =
                casvfs::manifest_rel_path(opts.path_layout, opts.version);
            const std::string cand = casvfs::join_layout_path(opts.output_dir, rel);
            std::error_code ec;
            if (fs::is_regular_file(casvfs::fsutf8::path_from_utf8(cand), ec)) {
                casvfs::Manifest self{};
                if (!casvfs::load_manifest_file(cand, self)) {
                    std::cerr << "Cannot read the previous attempt at v" << opts.version
                              << ": " << cand << "\n";
                    return 1;
                }
                if (self.version == opts.version) {
                    opts.previous_manifests.push_back(std::move(self));
                }
            }
        }
    }

    // `--prev-manifest` says where reuse may come from, not what has already been published.
    // Asking to pack v100 with `--prev-manifest 99` while v101 sits in --out would otherwise slip
    // past the library's newest-version gate, so look at what the output directory actually holds.
    {
        std::vector<std::pair<std::string, std::string>> on_disk;
        std::string scan_err;
        if (casvfs::scan_layout_files(opts.output_dir, opts.path_layout.manifest, on_disk, scan_err)) {
            uint32_t newest = 0;
            for (const auto& kv : on_disk) {
                uint32_t v = 0;
                if (!casvfs::parse_manifest_rel_path(opts.path_layout, kv.first, v)) continue;
                if (v > newest) newest = v;
            }
            if (newest > opts.version) {
                std::cerr << "Cannot pack v" << opts.version << ": v" << newest
                          << " already exists in " << opts.output_dir << " and is newer.\n"
                          << "Re-packing an older version would invalidate the patches and the\n"
                          << "retention chain that descend from it - pack the newest version, or\n"
                          << "move forward to a new one.\n";
                return 1;
            }
        }
    }

    // Digests of the newest previous release, so an unchanged file can be carried over instead
    // of re-read. Missing or malformed is not an error: the sidecar only accelerates, and a
    // release packed before it existed simply takes the full path.
    if (!opts.expected_md5.empty() && !opts.previous_manifests.empty()) {
        uint32_t newest_version = 0;
        for (const auto& pm : opts.previous_manifests) {
            // Skip this version itself unless it is being reused as a checkpoint: without that
            // flag a re-pack treats its previous attempt as absent, so digests come from the real
            // predecessor instead of the overwritten build.
            if (!opts.reuse_same_version && pm.version == opts.version) continue;
            newest_version = std::max(newest_version, pm.version);
        }
        if (newest_version != 0) {
            // Look for <manifest_rel>.md5.zst (preferred) or legacy .md5 in --meta-dir first,
            // then in --out and in every resolved root the caller named via --prev-manifest.
            std::vector<std::string> search_dirs;
            if (!opts.meta_dir.empty()) search_dirs.push_back(opts.meta_dir);
            if (!opts.output_dir.empty()) search_dirs.push_back(opts.output_dir);
            for (const auto& p : resolved_prev_paths) {
                std::error_code sec;
                const fs::path given = casvfs::fsutf8::path_from_utf8(p);
                const bool is_dir = fs::is_directory(given, sec);
                search_dirs.push_back(
                    is_dir ? p : casvfs::infer_root_from_manifest_path(opts.path_layout, p));
            }
            const std::string zst_rel = casvfs::md5_sidecar_rel_path(opts.path_layout, newest_version);
            const std::string raw_rel = casvfs::legacy_md5_sidecar_rel_path(opts.path_layout, newest_version);
            std::string side;
            for (const auto& dir : search_dirs) {
                std::error_code sec;
                const std::string zst_cand = casvfs::join_layout_path(dir, zst_rel);
                if (fs::is_regular_file(casvfs::fsutf8::path_from_utf8(zst_cand), sec)) {
                    side = zst_cand;
                    break;
                }
                const std::string raw_cand = casvfs::join_layout_path(dir, raw_rel);
                if (fs::is_regular_file(casvfs::fsutf8::path_from_utf8(raw_cand), sec)) {
                    side = raw_cand;
                    break;
                }
            }
            if (!side.empty()) {
                const long loaded = casvfs::read_digest_sidecar(side, opts.previous_md5);
                if (loaded < 0) {
                    std::cerr << "warning: digest sidecar is unreadable: " << side
                              << " (packing every file in full)\n";
                    opts.previous_md5.clear();
                } else if (loaded > 0) {
                    std::cout << "Previous digests: " << loaded << " from " << side << "\n";
                }
            }
        }
    }

    // The content transform is an optional plugin that sits next to this executable. Its absence
    // is the normal case - a project with nothing to decrypt ships no DLL and packs source bytes
    // verbatim. Its *presence* and failure is an error: silently packing untransformed assets
    // would publish a release that looks fine here and breaks on a device.
    std::unique_ptr<casvfs_cli::TransformPlugin> transform;
    std::string transform_searched;
    if (!no_transform) {
        std::string candidate = transform_path_override;
        if (candidate.empty()) {
            const std::string dir = casvfs_cli::executable_directory();
            if (!dir.empty()) {
                candidate = dir + "/" + casvfs_cli::transform_library_name();
            }
        }
        transform_searched = candidate;
        if (!candidate.empty()) {
            // path_from_utf8 yields an empty path for an invalid sequence, so a non-empty result
            // is the "the name is representable" check; the stat then answers the real question.
            const std::filesystem::path probe = casvfs::fsutf8::path_from_utf8(candidate);
            std::error_code probe_ec;
            const bool present =
                !probe.empty() && std::filesystem::is_regular_file(probe, probe_ec);
            if (present) {
                std::string why;
                transform = casvfs_cli::TransformPlugin::load(candidate, transform_options, why);
                if (!transform) {
                    std::cerr << "Transform plugin failed to load: " << why << "\n";
                    return 1;
                }
                opts.transform_unchanged_since_previous = assume_transform_unchanged;
                casvfs_cli::TransformPlugin* plugin = transform.get();
                opts.content_transform = [plugin](const std::string& vpath,
                                                   std::vector<uint8_t>& data,
                                                   std::string& err) {
                    return plugin->apply(vpath, data, err);
                };
            } else if (!transform_path_override.empty()) {
                // An explicit path that does not exist is a typo, not an absent plugin.
                std::cerr << "Transform plugin not found: " << transform_path_override << "\n";
                return 1;
            }
        }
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

    std::cout << "Pack succeeded (codec=" << casvfs::active_codec_name() << ")\n"
              << "  Release Index:   " << rep.release_index_path << "\n"
              << "  Build Record:    " << rep.build_config_path << "\n";
    std::cout << "  Manifest:        " << rep.manifest_path << "\n"
              << "  Pack Volumes:    " << rep.pack_paths.size()
              << " (sealed=" << rep.sealed_pack_count
              << ", tail=" << (rep.has_unsealed_tail ? "yes" : "no") << ")\n";
    for (size_t vi = 0; vi < rep.pack_paths.size(); ++vi) {
        std::cout << "    [" << vi << "] " << rep.pack_paths[vi] << "\n";
    }
    std::cout << "  Files:           " << rep.total_files << "\n"
              << "  Raw Bytes:       " << rep.total_raw_bytes << "\n"
              << "  Total Chunks:    " << rep.total_chunks << "\n"
              << "  Raw Fallbacks:   " << rep.raw_fallback_chunks << "\n"
              << "  Pack Chunks:     " << rep.new_unique_chunks << "\n"
              << "  Pack Bytes:      " << rep.new_pack_bytes << "\n"
              << "  Reused Chunks:   " << rep.reused_chunks << "\n"
              << "  Tail Carried:    " << rep.tail_carried_chunks << " chunks ("
              << rep.tail_carried_bytes << " B)\n"
              << "  Compacted:       " << rep.compacted_volumes << " vol(s), "
              << rep.compacted_chunks << " chunks (" << rep.compacted_bytes << " B)\n"
              << "  Content Hash:    " << casvfs::to_hex(rep.content_hash) << "\n"
              << "  Manifest:        " << rep.manifest_bytes << " bytes, blake3 "
              << casvfs::to_hex(rep.manifest_hash) << "\n";
    if (!rep.patch_path.empty()) {
        std::cout << "  Patch:           " << rep.patch_path << " (" << rep.patch_bytes
                  << " bytes)\n";
    } else if (!opts.previous_manifests.empty()) {
        std::cout << "  Patch:           none\n";
    }
    if (!rep.rollup_patch_path.empty()) {
        std::cout << "  Roll-up Patch:   " << rep.rollup_patch_path << " ("
                  << rep.rollup_patch_bytes << " bytes, anchor=v" << rep.patch_anchor << ")\n";
    }
    if (!rep.release_patches.empty()) {
        // The chain's own first step, not base_version: the chain deliberately reaches back past
        // the baseline so older clients can use it.
        std::cout << "  Patch Chain:     " << rep.release_patches.size() << " step(s) from v"
                  << rep.release_patches.front().from << " to v"
                  << rep.release_patches.back().to << "\n";
    }

    // Operational aid: a release is only usable while the pack volumes its manifest still
    // references are on the CDN, so print that set.
    const std::string refs_source = rep.manifest_path;
    if (!refs_source.empty()) {
        ReleaseRefs refs{};
        std::string refs_err;
        if (collect_release_refs(refs_source, opts.output_dir, false, refs, refs_err)) {
            std::vector<casvfs::PackHash16> packs;
            for (const auto& kv : refs.packs) packs.push_back(kv.first);
            std::sort(packs.begin(), packs.end());
            if (transform) {
                const auto rel = std::memory_order_relaxed;
                const auto& ts = transform->stats();
                std::cout << "  Transform:       " << ts.changed.load(rel) << " changed, "
                          << ts.unchanged.load(rel) << " passed through, "
                          << ts.rejected.load(rel) << " rejected" << "\n";
            } else if (!transform_searched.empty()) {
                std::cout << "  Transform:       unused (no "
                          << casvfs_cli::transform_library_name() << " next to the CLI)\n";
            }
            std::cout << "  Pack Refs:       ";
            const size_t listed = std::min<size_t>(packs.size(), 8);
            for (size_t i = 0; i < listed; ++i) {
                std::cout << pack_rel_path(opts.path_layout, packs[i]) << ' ';
            }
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
        } else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, opts.path_layout);
                   lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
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
               "  Diffs the two releases' file tables and writes\n"
               "  manifest_patch_v<from>_to_v<to>_p<id>.bin into --out (default: the root\n"
               "  holding --to).\n"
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
    if (!casvfs::validate_layout(opts.path_layout, err)) {
        std::cerr << "Invalid path layout: " << err << "\n";
        return 1;
    }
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
// A release on disk is one file: manifest_vNNNN.bin. Every command that takes --manifest loads it
// through here, so a file that is not a valid manifest is refused in one place.

// Fetches one (pack_hash, offset, len) slice from the local CDN directory.
bool read_cdn_slice(const std::string& cdn_dir, const casvfs::PathLayout& layout,
                    const casvfs::PackHash16& pack_hash,
                    uint64_t offset, uint32_t len, std::vector<uint8_t>& out) {
    const std::string pack = cdn_pack_path(cdn_dir, layout, pack_hash);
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

// The options `plan` and `sync` share: what to plan against, how to narrow it, and where the keys
// come from. Each command used to have its own copy of this loop, so every new selector - the
// --locked-key-id addition is the most recent - had to be written twice and kept in step by hand.
struct TargetArgs {
    std::string seed_dir;
    // sync only: mount the release once its chunks are on disk. Off by default because mounting is
    // a decision - a client that downloads a tag at a time is not finished when the first one
    // lands, and switching then would serve a half-present release.
    bool activate_after = false;
    // sync only: draw the download in progress. A first install is tens of gigabytes, which is a
    // long time to spend looking at nothing.
    bool show_progress = false;
    std::string                                     store_dir;
    std::string                                     cdn_dir;
    std::string                                     manifest_path;
    std::vector<std::string>                        patch_paths;
    casvfs::SyncFilter                              filter{};
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    casvfs::SyncPlanOptions                         plan_opts{};
    casvfs::PathLayout                              path_layout{};
};

// --tag and --exclude-tag, shared by every command that takes them (plan, sync, activate, gc).
//
// Two separate options rather than one with a '-' prefix: a tag name is data, and a scheme where
// the first character changes the meaning of the option makes a tag that legitimately starts with
// '-' unexpressible. One option per value also removes the comma-splitting, so a comma inside a
// name stays possible.
//
// Both spellings are accepted - "--tag main" and "--tag=main" - because the shell leaves the two
// forms equivalent in practice and rejecting one is a trap.
ArgOutcome consume_tag_option(int argc, char** argv, int& i, casvfs::SyncFilter& filter) {
    std::string name = argv[i];
    std::string value;
    bool inline_form = false;

    const size_t eq = name.find('=');
    if (eq != std::string::npos && name.compare(0, 2, "--") == 0) {
        value.assign(name, eq + 1, std::string::npos);
        name.resize(eq);
        inline_form = true;
    }

    const bool include = name == "--tag";
    const bool exclude = name == "--exclude-tag";
    if (!include && !exclude) return ArgOutcome::not_mine;

    if (!inline_form) {
        if (i + 1 >= argc) {
            std::cerr << "Missing value for " << name << "\n";
            return ArgOutcome::bad_value;
        }
        value = argv[++i];
    }
    if (value.empty()) {
        std::cerr << "Invalid " << name << ": an empty tag name is not a tag\n";
        return ArgOutcome::bad_value;
    }

    if (include) filter.tags.push_back(std::move(value));
    else         filter.exclude_tags.push_back(std::move(value));
    return ArgOutcome::consumed;
}

// Consumes argv[i] when it is one of the shared options, advancing `i` past its value.
ArgOutcome parse_target_option(int argc, char** argv, int& i, TargetArgs& out) {
    const std::string a = argv[i];

    // --tag / --exclude-tag first: they have their own names and accept both spellings, so they
    // do not fit the plain `a == "--x"` chain below.
    {
        const ArgOutcome tag = consume_tag_option(argc, argv, i, out.filter);
        if (tag != ArgOutcome::not_mine) return tag;
    }
    {
        const ArgOutcome lo = consume_layout_option(argc, argv, i, out.path_layout);
        if (lo != ArgOutcome::not_mine) return lo;
    }

    auto value = [&]() -> const char* {
        if (i + 1 >= argc) {
            std::cerr << "Missing value for " << a << "\n";
            return nullptr;
        }
        return argv[++i];
    };
    if (a == "--store") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.store_dir = v;
    } else if (a == "--cdn") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.cdn_dir = v;
    } else if (a == "--seed") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.seed_dir = v;
    } else if (a == "--activate") {
        out.activate_after = true;
    } else if (a == "--progress") {
        out.show_progress = true;
    } else if (a == "--manifest") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.manifest_path = v;
    } else if (a == "--patch") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.patch_paths.emplace_back(v);
    } else if (a == "--locked-key-id") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.filter.locked_key_ids.push_back(
            static_cast<uint32_t>(std::strtoul(v, nullptr, 10)));
    } else if (a == "--file") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.filter.virtual_paths.emplace_back(v);
    } else if (a == "--key") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        uint32_t kid = 0;
        casvfs::Key32 k{};
        if (!parse_key_arg(v, kid, k)) {
            std::cerr << "Invalid --key (expected id:64hex)\n";
            return ArgOutcome::bad_value;
        }
        out.keys.emplace_back(kid, k);
    } else if (a == "--max-gap") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        if (!parse_u64(v, out.plan_opts.max_gap_bytes)) {
            std::cerr << "Invalid --max-gap\n";
            return ArgOutcome::bad_value;
        }
    } else if (a == "--max-range") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        if (!parse_u64(v, out.plan_opts.max_range_bytes)) {
            std::cerr << "Invalid --max-range\n";
            return ArgOutcome::bad_value;
        }
    } else {
        return ArgOutcome::not_mine;
    }
    return ArgOutcome::consumed;
}

int cmd_plan(int argc, char** argv) {
    TargetArgs targs{};
    bool verbose = false;
    bool json_out = false;

    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        const ArgOutcome outcome = parse_target_option(argc, argv, i, targs);
        if (outcome == ArgOutcome::bad_value) return 1;
        if (outcome == ArgOutcome::consumed) continue;
        if (a == "--verbose" || a == "-v") {
            verbose = true;
        } else if (a == "--json") {
            json_out = true;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }
    const std::string& store_dir     = targs.store_dir;
    const std::string& manifest_path = targs.manifest_path;
    const auto&        patch_paths   = targs.patch_paths;
    const auto&        filter        = targs.filter;
    const auto&        keys          = targs.keys;
    const auto&        opts          = targs.plan_opts;
    // --cdn is not read for pack access during a plan, but a bare --manifest version is resolved
    // against it, so the flag is not decorative any more.

    // A pure hotfix plan needs no --manifest: it is priced against the mounted release.
    if (store_dir.empty() || (manifest_path.empty() && patch_paths.empty())) {
        std::cerr << "Usage: casvfs_cli plan --store <dir> [--manifest <path>] [--patch <path>]... "
                     "[--tag T...] [--exclude-tag T...] [--file P...] [--locked-key-id N...] [--key id:64hex...]\n"
                     "        [--key id:64hex...] [--max-gap N] [--max-range N] [--verbose] [--json]\n"
                     "  --tag/--file need --key (or a populated keyring): a locked envelope has no\n"
                     "  readable file table, so its files cannot be matched by tag or path.\n";
        return 1;
    }
    {
        std::string layout_err;
        if (!casvfs::validate_layout(targs.path_layout, layout_err)) {
            std::cerr << "Invalid path layout: " << layout_err << "\n";
            return 1;
        }
    }

    // Only load a release when one was named: a pure hotfix plan is priced against what the
    // store already has mounted, and an empty --manifest is not an error there. A bare version
    // number is resolved through the layout, so the caller does not have to know where the
    // manifest lives.
    std::string manifest_resolve_err;
    const std::string resolved_manifest =
        resolve_manifest_arg(manifest_path, targs.cdn_dir, {}, targs.path_layout,
                             manifest_resolve_err);
    if (!manifest_resolve_err.empty()) {
        std::cerr << manifest_resolve_err << "\n";
        return 1;
    }
    casvfs::Manifest release{};
    if (!resolved_manifest.empty() && !load_manifest_or_explain(resolved_manifest, release)) {
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir        = store_dir;
    cfg.seed_dir           = targs.seed_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir
                  << (targs.seed_dir.empty() ? "" : " (seed " + targs.seed_dir + ")") << "\n";
        return 1;
    }
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);

    casvfs::CasVfs::UpdateSessionGuard update_session(vfs);
    if (!update_session) {
        std::cerr << "Failed to load local store index for planning\n";
        return 1;
    }

    // Every run is narrowed by what the command line says and nothing else: the store keeps no
    // notion of what it "owns", so there is nothing to fall back to.
    const std::string default_filter;

    // Patches are priced as a chain on top of the mounted release. Several --patch arguments are
    // one target, in order: v100 plus p100_101 plus p101_102 is v102, and the plan asks only for
    // what v102 needs - a file a later patch overwrote or deleted contributes nothing from the
    // earlier step. Pricing each patch separately would over-count exactly that.
    if (!patch_paths.empty()) {
        // Saying both is not "price both": this branch prices the patches and returns, so a
        // --manifest passed alongside would be dropped without a word.
        if (!manifest_path.empty()) {
            std::cerr << "plan takes --manifest or --patch, not both: patches are priced against "
                         "what the store already has mounted\n";
            return 1;
        }
        if (vfs.current_version() == 0) {
            std::cerr << "plan --patch needs a store with a mounted version\n";
            return 1;
        }

        casvfs::ReleaseTarget target = vfs.current_target();
        for (const auto& path : patch_paths) {
            casvfs::PatchManifest patch{};
            if (!casvfs::load_patch_manifest_file(path, patch)) {
                std::cerr << "Cannot read patch " << path << "\n";
                return 1;
            }
            if (patch.base_version != target.tip_version()) {
                std::cerr << "Broken chain: " << path << " applies to v" << patch.base_version
                          << " but the chain is at v" << target.tip_version() << "\n";
                return 1;
            }
            target.patches.push_back(std::move(patch));
        }

        const auto patch_missing = vfs.compute_missing_chunks(target, filter);
        const auto patch_ranges  = vfs.build_range_sync_plan(target, filter, opts);

        uint64_t payload = 0;
        for (const auto& c : patch_missing) payload += c.comp_len;
        uint64_t read_bytes = 0;
        for (const auto& r : patch_ranges) read_bytes += (r.end_offset - r.start_offset + 1);

        std::cout << "Patch chain v" << target.base.version << " -> v" << target.tip_version()
                  << " (" << target.patches.size() << " patch(es))\n";
        for (const auto& p : target.patches) {
            std::cout << "  p" << p.patch_id << ": v" << p.base_version << " -> v"
                      << p.target_version << ", " << p.deleted_paths.size() << " deleted path(s)\n";
        }
        std::cout << "  missing chunks:  " << patch_missing.size() << "\n"
                  << "  data payload:    " << cli_progress::human_bytes(payload) << "\n"
                  << "  CDN read:        " << cli_progress::human_bytes(read_bytes) << "  in "
                  << patch_ranges.size() << " range(s)\n";
        return 0;
    }

    casvfs::Manifest target = release;
    const auto missing = vfs.compute_missing_chunks(target, filter);
    const auto ranges  = vfs.build_range_sync_plan(target, filter, opts);

    uint64_t missing_bytes = 0;
    for (const auto& c : missing) missing_bytes += c.comp_len;
    uint64_t range_bytes = 0;
    for (const auto& r : ranges) range_bytes += (r.end_offset - r.start_offset + 1);
    const bool filtered = !filter.tags.empty() || !filter.virtual_paths.empty();

    // A filtered plan can legitimately be empty, but the common cause is a filter that matched
    // nothing because the target's envelopes are not openable here.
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
                         "  envelope of this manifest is openable here. Pass --key <id>:<hex>;\n"
                         "  the unfiltered plan works without keys because it only reads the plan.\n";
        }
    }

    if (json_out) {
        std::cout << "{\n"
                  << "  \"target_version\": " << target.version << ",\n"
                  << "  \"local_version\": " << vfs.current_version() << ",\n"
                  << "  \"filtered\": " << (filtered ? "true" : "false") << ",\n"
                  << "  \"local_indexed_chunks\": " << vfs.indexed_chunk_count() << ",\n"
                  << "  \"total_manifest_chunks\": " << target.total_plan_entries() << ",\n"
                  << "  \"missing_chunks\": " << missing.size() << ",\n"
                  << "  \"missing_bytes\": " << missing_bytes << ",\n"
                  << "  \"merged_ranges\": " << ranges.size() << ",\n"
                  << "  \"range_transfer_bytes\": " << range_bytes << ",\n"
                  << "  \"ranges\": [\n";
        for (size_t i = 0; i < ranges.size(); ++i) {
            const auto& r = ranges[i];
            std::cout << "    {\"pack_name\": \""
                      << pack_rel_path(targs.path_layout, r.remote_pack_hash) << "\""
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
              << "  Local Store:          " << store_dir << " (" << vfs.indexed_chunk_count()
              << " chunks indexed)\n";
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
        std::cout << "\n";
    }
    std::cout << "  Manifest Chunks:      " << target.total_plan_entries() << "\n"
              << "  In Scope:             " << (filtered
                        ? "see Missing Chunks (tags/paths only)"
                        : std::to_string(target.total_plan_entries()))
              << "\n"
              << "  Missing Chunks:       " << missing.size() << " (" << missing_bytes << " B)\n"
              << "  Merged HTTP Ranges:   " << ranges.size() << " (total " << range_bytes << " B including gaps)\n";

    for (size_t i = 0; i < ranges.size(); ++i) {
        const auto& r = ranges[i];
        std::cout << "  [" << i << "] "
                  << pack_rel_path(targs.path_layout, r.remote_pack_hash)
                  << "  bytes=" << r.start_offset << "-" << r.end_offset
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
int sync_patch_chain(casvfs::CasVfs& vfs, const std::string& cdn_dir,
                     const casvfs::PathLayout& layout,
                     const std::vector<std::string>& patch_paths,
                     const casvfs::SyncFilter& filter,
                     const casvfs::SyncPlanOptions& plan_opts) {
    if (vfs.current_version() == 0) {
        std::cerr << "A patch needs a mounted release: pass --manifest to install one, or "
                     "activate your current version first" << char(10);
        return 1;
    }

    // Patches form one chain on top of what is mounted, in the order given. Pricing them together
    // is what makes a chain cheap: a file a later patch overwrote contributes nothing from the
    // earlier step, so the download is what the tip needs rather than the sum of the steps.
    casvfs::ReleaseTarget target = vfs.current_target();
    for (const auto& path : patch_paths) {
        casvfs::PatchManifest patch{};
        if (!casvfs::load_patch_manifest_file(path, patch)) {
            std::cerr << "Cannot read patch " << path << char(10);
            return 1;
        }
        if (patch.base_version != target.tip_version()) {
            std::cerr << "Broken chain: " << path << " applies to v" << patch.base_version
                      << " but the chain is at v" << target.tip_version() << char(10);
            return 1;
        }
        target.patches.push_back(std::move(patch));
    }

    casvfs::CasVfs::UpdateSessionGuard update_session(vfs);
    if (!update_session) {
        std::cerr << "Failed to load local store index for patch sync\n";
        return 1;
    }

    const auto ranges = vfs.build_range_sync_plan(target, filter, plan_opts);
    std::vector<casvfs::VolumeStore::PendingChunk> chunks;
    uint64_t fetched = 0;
    for (const auto& r : ranges) {
        for (const auto& dp : r.chunks) {
            if (vfs.store().has_chunk(dp.chunk_id)) continue;
            std::vector<uint8_t> bytes;
            if (!read_cdn_slice(cdn_dir, layout, r.remote_pack_hash,
                                dp.remote_offset, dp.comp_len, bytes)) {
                return 1;
            }
            fetched += bytes.size();
            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(bytes);
            chunks.push_back(std::move(pc));
        }
    }
    if (!chunks.empty() && !vfs.commit_downloaded_chunks(chunks, true)) {
        std::cerr << "Failed to commit the patch chunks" << char(10);
        return 1;
    }
    // Nothing was recorded before the download: a chain is not persisted, so there is no state to
    // protect between "chunks committed" and "activated". A crash in that window costs the caller
    // one re-apply, not a corrupt store.
    //
    // Switching is part of syncing a patch chain, not a separate activation: the base is already
    // mounted and `activate --manifest` has nothing new to switch to.
    std::string why;
    if (!vfs.activate_target(target, &why)) {
        std::cerr << "Cannot apply the patch chain: " << why << char(10);
        return 1;
    }
    std::cout << "Patch chain v" << target.base.version << " -> v" << target.tip_version()
              << " (" << target.patches.size() << " patch(es), " << fetched << " B fetched)"
              << char(10);
    return 0;
}

int cmd_sync(int argc, char** argv) {
    TargetArgs targs{};
    uint64_t max_volume_size = casvfs::kDefaultMaxVolumeSize;
    // Artificial per-Range latency, so slow-link and crash/resume behaviour can be exercised
    // against a local pack file.
    uint32_t delay_ms = 0;

    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        const ArgOutcome outcome = parse_target_option(argc, argv, i, targs);
        if (outcome == ArgOutcome::bad_value) return 1;
        if (outcome == ArgOutcome::consumed) continue;
        if (a == "--max-vol") {
            if (i + 1 >= argc) { std::cerr << "Missing value for --max-vol\n"; return 1; }
            if (!parse_u64(argv[++i], max_volume_size)) {
                std::cerr << "Invalid --max-vol\n";
                return 1;
            }
        } else if (a == "--delay") {
            if (i + 1 >= argc) { std::cerr << "Missing value for --delay\n"; return 1; }
            if (!parse_u32(argv[++i], delay_ms) || delay_ms > 600000u) {
                std::cerr << "Invalid --delay (milliseconds per Range, 0..600000)\n";
                return 1;
            }
        } else {
            std::cerr << "Unknown option for sync: " << a << "\n";
            return 1;
        }
    }
    const std::string& store_dir     = targs.store_dir;
    const std::string& cdn_dir       = targs.cdn_dir;
    const std::string& manifest_path = targs.manifest_path;
    const auto&        patch_paths   = targs.patch_paths;
    const auto&        filter        = targs.filter;
    const auto&        keys          = targs.keys;
    const auto&        plan_opts     = targs.plan_opts;
    const bool         patch_only    = !patch_paths.empty() && manifest_path.empty();

    if (store_dir.empty() || cdn_dir.empty() || (manifest_path.empty() && !patch_only)) {
        std::cerr << "Usage: casvfs_cli sync --store <dir> --cdn <dir> [--manifest <path>] "
                     "[--patch <path>...] [--tag T...] [--exclude-tag T...] [--file P...] [--locked-key-id N...] "
                     "[--key id:64hex...] [--max-vol N] [--max-gap N] [--max-range N] "
                     "[--delay ms] [--seed <dir>] [--activate] [--progress]\n"
                     "  --activate mounts the release when the download finishes. Without it sync\n"
                     "  only writes bytes; the mounted version stays what it was.\n"
                     "  --progress draws bytes and ranges as they land.\n";
        return 1;
    }
    {
        std::string layout_err;
        if (!casvfs::validate_layout(targs.path_layout, layout_err)) {
            std::cerr << "Invalid path layout: " << layout_err << "\n";
            return 1;
        }
    }

    // Pure hotfix: no release to sync, just the patch on top of what is already mounted. Kept as
    // its own short path because everything below assumes a release was loaded.
    if (patch_only) {
        casvfs::VfsConfig cfg{};
        cfg.storage_dir     = store_dir;
        cfg.max_volume_size = max_volume_size;
        cfg.seed_dir        = targs.seed_dir;
        casvfs::CasVfs vfs(cfg);
        if (!vfs.init()) {
            std::cerr << "Failed to initialize local store: " << store_dir << "\n";
            return 1;
        }
        for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);
        // --activate is meaningless here: a patch is an overlay that applies to the mounted release
        // immediately, so there is nothing left to switch to.
        if (targs.activate_after) {
            std::cout << "note: --activate has no effect with --patch; the patch is already applied\n";
        }
        return sync_patch_chain(vfs, cdn_dir, targs.path_layout, patch_paths, filter, plan_opts);
    }

    casvfs::Manifest release{};
    // A bare version number is resolved through the layout templates against --cdn, so the caller
    // names a release instead of reproducing where this particular project files its manifests.
    {
        std::string resolve_err;
        const std::string resolved =
            resolve_manifest_arg(manifest_path, cdn_dir, {}, targs.path_layout, resolve_err);
        if (!resolve_err.empty()) {
            std::cerr << resolve_err << "\n";
            return 1;
        }
        if (!load_manifest_or_explain(resolved, release)) return 1;
    }
    casvfs::Manifest target = release;

    casvfs::VfsConfig cfg{};
    cfg.storage_dir        = store_dir;
    cfg.max_volume_size    = max_volume_size;
    cfg.seed_dir           = targs.seed_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& kv : keys) {
        vfs.add_key(kv.first, kv.second);
    }

    casvfs::CasVfs::UpdateSessionGuard update_session(vfs);
    if (!update_session) {
        std::cerr << "Failed to load local store index for sync\n";
        return 1;
    }

    // Chunks land in bounded batches: a first install is 12-43 GB, and buffering the whole
    // download before committing meant peak RSS equal to the release size.
    ChunkBatchCommitter batcher(vfs, "the downloaded chunks", size_t(64) << 20);

    // sync downloads; it does not mount. Mounting is all-or-nothing in the library, so an implicit
    // switch here could only ever succeed for a client that fetched the whole release - and for
    // anyone downloading a tag at a time it would look like a failure of the download. `--activate`
    // asks for it explicitly, and even then a refusal is reported as "not ready yet", not as an
    // error, because the bytes really are on disk.
    const bool first_install = vfs.current_version() == 0;
    const std::vector<casvfs::MergedRangeRequest> ranges =
        vfs.build_range_sync_plan(target, filter, plan_opts);
    uint64_t bytes_fetched_from_cdn = 0;
    uint64_t chunk_payload_bytes = 0;
    uint64_t data_chunks = 0;

    // Simulate HTTP Range GET by reading exact [start_offset, end_offset] slices from local pack volumes
    const auto sync_started = std::chrono::steady_clock::now();

    // The denominator is the sum of the planned spans, computed once: a range's cost is its whole
    // span, not just the chunks inside it, so that is what the bar has to count.
    std::unique_ptr<cli_progress::SyncReporter> progress;
    if (targs.show_progress) {
        uint64_t planned = 0;
        for (const auto& r : ranges) planned += r.end_offset - r.start_offset + 1;
        progress = std::make_unique<cli_progress::SyncReporter>(ranges.size(), planned);
        progress->update(0, 0);
    }
    size_t ranges_done = 0;

    for (const auto& r : ranges) {
        // Artificial request latency: it widens the interrupt window for
        // crash/resume testing and makes per-Range cost visible.
        if (delay_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        }
        const std::string ppath = cdn_pack_path(cdn_dir, targs.path_layout, r.remote_pack_hash);
        std::ifstream pfs(casvfs::fsutf8::path_from_utf8(ppath), std::ios::binary);
        if (!pfs) {
            std::cerr << "Failed to open local CDN pack: " << ppath << "\n";
            return 1;
        }
        // A merged range is built with end >= start, but this is also the only place that acts
        // on its two offsets: a wrapped subtraction (end < start) would ask for a size of ~2^64
        // and throw before any read.
        if (r.end_offset < r.start_offset) {
            std::cerr << "Malformed range in the sync plan (end before start)\n";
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
        ++ranges_done;
        if (progress) progress->update(ranges_done, bytes_fetched_from_cdn);

        for (const auto& c : r.chunks) {
            // Subtraction, not addition: `rel_off + comp_len` wraps for a crafted pair and the
            // check then reports "in bounds" for a slice that is far outside the buffer.
            if (c.remote_offset < r.start_offset) {
                std::cerr << "Chunk offset precedes its range\n";
                return 1;
            }
            const uint64_t rel_off = c.remote_offset - r.start_offset;
            if (rel_off > range_buf.size() || c.comp_len > range_buf.size() - rel_off) {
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

    // Step 1: land whatever is still buffered. Only a real commit failure is reported as such.
    if (!batcher.flush()) {
        if (progress) progress->finish();
        return 1;
    }
    if (progress) progress->finish();

    // Step 2: mount, when asked. Before the patch step, because a patch chains onto whatever is
    // mounted - applying it to the previous version and then switching would leave the chain
    // describing a release that is no longer active.
    //
    // A refusal is reported as "not ready", not as a failure of the download: the bytes really did
    // land, and the usual cause is a filter that fetched only part of the release.
    bool activated = false;
    if (targs.activate_after) {
        std::string why;
        if (vfs.activate_manifest(target, &why)) {
            activated = true;
        } else {
            std::cerr << "Downloaded, but not mounted: " << why << "\n"
                      << "  The chunks are on disk; run activate once the rest is in.\n";
        }
    }

    // Step 3: the patch, on top of the release this run's chunks belong to. A patch is an overlay
    // on whatever is already mounted, not a version of its own, so it is applied here; mounting the
    // release itself is `activate`'s job unless --activate asked for it above.
    if (!patch_paths.empty()) {
        return sync_patch_chain(vfs, cdn_dir, targs.path_layout, patch_paths, filter, plan_opts);
    }

    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - sync_started).count();

    // Said explicitly, because "Sync succeeded" alone suggests the new version is being served.
    const std::string mode =
        activated     ? "downloaded and activated"
        : first_install ? "downloaded (nothing is mounted yet; run activate to switch)"
                        : "downloaded (the mounted version is unchanged until you activate)";

    std::cout << "Sync succeeded (manifest v"
              << release.version << ")\n"
              << "  Ranges Fetched:        " << ranges.size() << " (" << bytes_fetched_from_cdn << " B read from local CDN)\n"
              << "  Chunks Committed:      " << batcher.committed_chunks() << " ("
              << batcher.committed_bytes() << " B ciphertext)\n"
              << "  Data Chunks:           " << data_chunks << " (" << chunk_payload_bytes
              << " B ciphertext)\n"
              << "  Total Indexed Chunks:  " << vfs.indexed_chunk_count() << "\n"
              << "  Mode:                  " << mode << "\n"
              << "  Active Version:        v" << vfs.current_version() << "\n"
              << "  Unlocked Files:        " << vfs.list_files().size() << "\n";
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
        uint64_t pos = 0;
        const uint64_t total = h->entry->raw_size;
        while (pos < total) {
            int64_t n = vfs.read_at(*h, pos, buf.data(), kBuf);
            if (n < 0) {
                std::cerr << "Read error at offset " << pos << "\n";
                return 1;
            }
            if (n == 0) break;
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
    std::string seed_dir;
    std::string tag_filter;
    bool has_tag = false;
    bool show_status = false;
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--seed" && i + 1 < argc) seed_dir = argv[++i];
        else if (a == "--tag" && i + 1 < argc) { tag_filter = argv[++i]; has_tag = true; }
        else if (a == "--status") show_status = true;
        else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(argv[++i], kid, k)) { std::cerr << "Invalid --key\n"; return 1; }
            keys.emplace_back(kid, k);
        } else {
            std::cerr << "Unknown option for ls: " << a << "\n";
            return 1;
        }
    }
    if (store_dir.empty()) {
        std::cerr << "Usage: casvfs_cli ls --store <dir> [--seed <dir>] [--key id:64hex...] "
                     "[--tag <tag>] [--status]\n";
        return 1;
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    cfg.seed_dir    = seed_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);

    const auto files = has_tag ? vfs.list_files_by_tag(tag_filter) : vfs.list_files();
    std::cout << "Store: " << store_dir << " (active v" << vfs.current_version()
              << ", indexed chunks=" << vfs.indexed_chunk_count()
              << ", " << (has_tag ? "listed" : "unlocked") << " files=" << files.size()
              << ")\n";
    if (has_tag) std::cout << "  Tag filter:       " << tag_filter << "\n";

    for (const auto& f : files) {
        auto h = vfs.open(f);
        if (!h) continue; // lost a race with a key removal
        // No per-file digest to show any more (fmt 5): the chunk count is the useful
        // per-file figure, and the flags below say whether it is readable.
        std::cout << "  " << f << "  (" << h->entry->raw_size << " B, "
                  << h->entry->chunks.size() << " chunks";
        if (show_status) {
            // Availability is per file, not per tag: a file the caller cares about can still
            // be incomplete after an interrupted sync.
            const uint64_t missing = vfs.file_missing_bytes(f);
            if (missing == 0) std::cout << ", [READY]";
            else std::cout << ", [MISSING " << missing << " B]";
        }
        std::cout << ")\n";
    }
    return 0;
}

int cmd_activate(int argc, char** argv) {
    std::string store_dir;
    std::string seed_dir;
    std::string manifest_path;
    std::string cdn_dir;
    casvfs::PathLayout layout{};
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    casvfs::SyncFilter filter{};
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--manifest" && i + 1 < argc) manifest_path = argv[++i];
        else if ((a == "--cdn" || a == "--out") && i + 1 < argc) cdn_dir = argv[++i];
        else if (a == "--seed" && i + 1 < argc) seed_dir = argv[++i];
        else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0;
            casvfs::Key32 k{};
            if (!parse_key_arg(argv[++i], kid, k)) {
                std::cerr << "Invalid --key (expected id:64hex)\n";
                return 1;
            }
            keys.emplace_back(kid, k);
        } else if (const ArgOutcome tag = consume_tag_option(argc, argv, i, filter);
                   tag != ArgOutcome::not_mine) {
            if (tag == ArgOutcome::bad_value) return 1;
        } else if (a == "--file" && i + 1 < argc) {
            filter.virtual_paths.emplace_back(argv[++i]);
        } else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, layout);
                   lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
        } else {
            std::cerr << "Unknown option for activate: " << a << "\n";
            return 1;
        }
    }
    if (store_dir.empty() || manifest_path.empty()) {
        std::cerr << "Usage: casvfs_cli activate --store <dir> --manifest <path> [--seed <dir>] "
                     "[--tag T...] [--exclude-tag T...] [--file P...] [--key id:64hex...]\n"
                     "  --tag/--file say which files must already be present; without them every\n"
                     "  visible file counts. --key supplies an envelope key for this run: keys\n"
                     "  are memory-only, so a locked envelope needs one every time.\n";
        return 1;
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
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);

    casvfs::Manifest release{};
    {
        std::string resolve_err;
        const std::string resolved =
            resolve_manifest_arg(manifest_path, cdn_dir, {}, layout, resolve_err);
        if (!resolve_err.empty()) {
            std::cerr << resolve_err << "\n";
            return 1;
        }
        if (!load_manifest_or_explain(resolved, release)) return 1;
    }
    casvfs::Manifest m = release;
    // Readiness is this command's policy, not the library's: activate_manifest authenticates the
    // manifest and mounts it, and deliberately says nothing about which chunks are on disk (a
    // client that downloaded one tag must be able to mount and fetch the rest on demand).
    //
    // With --tag/--file the caller has said what this install needs now, so only those files are
    // checked - that is the per-tag first install. Without them the whole release is checked, which
    // is the guard an operator wants when the intent is "switch to the complete version".
    {
        // Always checked. An earlier version skipped this when the store already had a version
        // mounted and no selector was given - which is exactly the upgrade case, the one where an
        // operator most needs to be told the download is incomplete.
        casvfs::CasVfs::UpdateSessionGuard update_session(vfs);
        if (!update_session) {
            std::cerr << "Cannot activate v" << m.version
                      << ": failed to load local store index.\n";
            return 1;
        }
        const auto missing = vfs.compute_missing_chunks(m, filter);
        if (!missing.empty()) {
            std::cerr << "Cannot activate v" << m.version << ": " << missing.size()
                      << " chunk(s) of "
                      << (filter.tags.empty() && filter.virtual_paths.empty()
                              ? std::string("the release")
                              : std::string("the files this filter wants"))
                      << " are missing.\n"
                      << "  Nothing was changed; re-run sync for this manifest to finish the"
                         " download.\n";
            return 1;
        }
    }
    std::string why;
    if (!vfs.activate_manifest(m, &why)) {
        std::cerr << "Cannot activate v" << m.version << ": " << why << "\n"
                  << "  Nothing was changed.\n";
        return 1;
    }
    std::cout << "Activated manifest v" << m.version
              << " (unlocked files: " << vfs.list_files().size() << ")\n";
    return 0;
}

int cmd_gc(int argc, char** argv) {
    std::string store_dir;
    std::string seed_dir;
    double threshold = 0.35;
    uint32_t max_vols = 3;
    casvfs::SyncFilter keep_filter{};
    std::vector<std::string> keep_manifest_paths;
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (a == "--seed" && i + 1 < argc) seed_dir = argv[++i];
        else if (a == "--threshold" && i + 1 < argc) {
            if (!parse_double(argv[++i], threshold)) { std::cerr << "Invalid --threshold\n"; return 1; }
        } else if (a == "--max-volumes" && i + 1 < argc) {
            if (!parse_u32(argv[++i], max_vols)) { std::cerr << "Invalid --max-volumes\n"; return 1; }
        } else if (const ArgOutcome tag = consume_tag_option(argc, argv, i, keep_filter);
                   tag != ArgOutcome::not_mine) {
            if (tag == ArgOutcome::bad_value) return 1;
        } else if (a == "--file" && i + 1 < argc) {
            keep_filter.virtual_paths.emplace_back(argv[++i]);
        } else if (a == "--keep-manifest" && i + 1 < argc) {
            keep_manifest_paths.emplace_back(argv[++i]);
        } else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0;
            casvfs::Key32 k{};
            if (!parse_key_arg(argv[++i], kid, k)) {
                std::cerr << "Invalid --key (expected id:64hex)\n";
                return 1;
            }
            keys.emplace_back(kid, k);
        } else {
            std::cerr << "Unknown option for gc: " << a << "\n";
            return 1;
        }
    }
    if (store_dir.empty()) {
        std::cerr << "Usage: casvfs_cli gc --store <dir> [--seed <dir>] "
                     "[--threshold 0.35] [--max-volumes 3]\n"
                     "                    [--tag T...] [--exclude-tag T...] [--file P...] [--keep-manifest <path>...]\n"
                     "                    [--key id:64hex...]\n"
                     "  --tag/--file say which of the mounted release's files to keep; without\n"
                     "  them every visible file is kept. Chunks of a locked envelope are always\n"
                     "  kept.\n"
                     "  --key is required for --tag/--file to mean anything: keys live in this\n"
                     "  process only, so without it every envelope is locked, no file is\n"
                     "  visible, and a selective pass degenerates to keeping everything.\n"
                     "  --keep-manifest protects a manifest the store does not have mounted, such\n"
                     "  as a release pre-downloaded ahead of time or one kept for rollback.\n";
        return 1;
    }

    // Every protected manifest is loaded before anything is collected: a path that does not
    // parse means this pass has no complete live set, and collecting on an incomplete one is
    // what deletes data still in use.
    std::vector<casvfs::Manifest> extra;
    extra.reserve(keep_manifest_paths.size());
    for (const auto& path : keep_manifest_paths) {
        casvfs::Manifest m{};
        if (!casvfs::load_manifest_file(path, m)) {
            std::cerr << "Cannot read protected manifest " << path << "\n";
            return 1;
        }
        extra.push_back(std::move(m));
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_dir;
    cfg.seed_dir    = seed_dir;
    casvfs::CasVfs vfs(cfg);
    if (!vfs.init()) {
        std::cerr << "Failed to initialize local store: " << store_dir << "\n";
        return 1;
    }
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);

    // Say it out loud rather than quietly keeping everything: a selective GC whose key is missing
    // looks like it worked (nothing is reclaimed, which is "safe") while actually reclaiming
    // nothing at all.
    if (keys.empty() && (!keep_filter.tags.empty() || !keep_filter.virtual_paths.empty())) {
        std::cerr << "warning: --tag/--file without --key keeps every visible file, because no\n"
                     "  envelope can be opened. Pass --key (or --keep-manifest instead).\n";
    }

    const auto s = vfs.run_gc(threshold, max_vols, keep_filter, extra);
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
        const std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else {
            // A mistyped flag is an error, not a silent fallback to "no --store given": the
            // rebuild would then run against whatever the empty path resolved to.
            std::cerr << "Unknown option for rebuild-index: " << a << "\n";
            return 1;
        }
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
        } else {
            std::cerr << "Unknown option for inspect: " << a << "\n";
            return 1;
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
                          << "  download_plan:    " << pm.manifest.total_plan_entries() << "\n"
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
                        casvfs::patch_envelope_aad(pm.base_version, pm.target_version, pm.patch_id,
                                                    env.key_id);
                    if (casvfs::open_envelope(env, k, expected, entries)) {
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
              << "  download_plan entries: " << m.total_plan_entries() << "\n"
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
            if (casvfs::open_envelope(env, k, expected_aad, entries)) {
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
        } else {
            std::cerr << "Unknown option for diff-dedup: " << a << "\n";
            return 1;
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
// Path layout templates live in include/casvfs/path_layout.hpp and are shared with
// src/ingest.cpp via src/pack_name.hpp so packer, retain and verify can never drift apart.

bool collect_release_refs(const std::string& manifest_path, const std::string& cdn_dir,
                          bool check_hash, ReleaseRefs& out, std::string& err) {
    // A release is one manifest, so this reads one file and lists the pack volumes its plan names.
    (void)check_hash;
    (void)cdn_dir;
    casvfs::Manifest manifest{};
    if (!load_manifest_or_explain(manifest_path, manifest)) {
        err = "cannot load " + manifest_path + " as a manifest";
        return false;
    }
    out.version = manifest.version;
    manifest.for_each_plan_entry([&](const casvfs::DownloadPlanEntry& dp) {
        if (dp.remote_pack_idx >= manifest.pack_table.size()) return;
        const casvfs::PackHash16& key = manifest.pack_table[dp.remote_pack_idx].pack_hash;
        auto& need = out.packs[key];
        ++need.chunks;
        need.first = std::min<uint64_t>(need.first, dp.remote_offset);
        const uint64_t end = (dp.remote_offset > std::numeric_limits<uint64_t>::max() - dp.comp_len)
                                 ? std::numeric_limits<uint64_t>::max()
                                 : dp.remote_offset + dp.comp_len;
        need.end   = std::max<uint64_t>(need.end, end);
    });
    return true;
}

int cmd_retain(int argc, char** argv) {
    std::string cdn_dir;
    std::string meta_dir;
    bool verbose = false;
    uint32_t explicit_base = 0;
    casvfs::PathLayout layout{};
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "--cdn" || a == "--out") && i + 1 < argc) cdn_dir = argv[++i];
        else if (a == "--meta-dir" && i + 1 < argc) meta_dir = argv[++i];
        else if (a == "--base-version" && i + 1 < argc) {
            if (!parse_u32(argv[++i], explicit_base)) {
                std::cerr << "Invalid --base-version\n";
                return 1;
            }
        }
        else if (a == "--verbose") verbose = true;
        else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, layout);
                 lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
        }
        else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }
    if (cdn_dir.empty()) {
        std::cerr << "Usage: casvfs_cli retain --cdn <dir> [--meta-dir <dir>] [--base-version <n>] [--verbose]\n"
                     "  Lists which pack volumes the manifests in <dir> still reference and which\n"
                     "  ones nothing uses any more. Read-only.\n";
        return 1;
    }
    {
        std::string layout_err;
        if (!casvfs::validate_layout(layout, layout_err)) {
            std::cerr << "Invalid path layout: " << layout_err << "\n";
            return 1;
        }
    }

    std::error_code ec;
    if (!fs::is_directory(casvfs::fsutf8::path_from_utf8(cdn_dir), ec)) {
        std::cerr << "Not a directory: " << cdn_dir << "\n";
        return 1;
    }

    struct ManifestOnDisk {
        uint32_t    version = 0;
        std::string rel;
        std::string full;
    };
    std::vector<ManifestOnDisk> manifests;
    {
        std::vector<std::pair<std::string, std::string>> entries;
        std::string scan_err;
        if (!casvfs::scan_layout_files(cdn_dir, layout.manifest, entries, scan_err)) {
            std::cerr << scan_err << "\n";
            return 1;
        }
        for (const auto& kv : entries) {
            uint32_t version = 0;
            if (!casvfs::parse_manifest_rel_path(layout, kv.first, version)) continue;
            manifests.push_back(ManifestOnDisk{version, kv.first, kv.second});
        }
    }
    if (manifests.empty()) {
        std::cerr << "No manifest matching '" << layout.manifest << "' found in " << cdn_dir << "\n";
        return 1;
    }
    std::sort(manifests.begin(), manifests.end(),
              [](const ManifestOnDisk& a, const ManifestOnDisk& b) {
                  if (a.version != b.version) return a.version < b.version;
                  return a.rel < b.rel;
              });

    const uint32_t oldest = manifests.front().version;
    const uint32_t floor_version = explicit_base != 0 ? explicit_base : oldest;

    std::set<std::string> keep;
    std::unordered_map<std::string, std::vector<uint32_t>> keep_reason; // pack volume rel -> versions

    for (const auto& m : manifests) {
        if (m.version < floor_version) continue;
        casvfs::Manifest loaded{};
        if (!load_manifest_or_explain(m.full, loaded)) {
            std::cerr << "Failed to read " << m.full
                      << "; refusing to classify anything as deletable\n";
            return 1;
        }
        for (const auto& pv : loaded.pack_table) {
            const std::string name = pack_rel_path(layout, pv.pack_hash);
            keep.insert(name);
            keep_reason[name].push_back(m.version);
        }
    }

    struct DroppablePatch {
        std::string rel;
        uint64_t    bytes = 0;
    };
    std::vector<DroppablePatch> droppable_patches;
    uint64_t drop_patch_bytes = 0;

    // Hotfix patches.
    //
    // Patches are kept because of where they lead, not where they start. A client can be arbitrarily
    // far behind - one still on v100 when v200 became the baseline needs v100->v101 before anything
    // else can happen - so a patch is only dead once nothing reaches the newest release through it.
    //
    // The rule applied here is reachability from the newest manifest: walk the patch graph backwards
    // from the highest version on disk, and keep every (from, to) edge that lies on some path into
    // it. Edges that lead only into versions nobody can get to any more are reported and dropped.
    // Scanning the directory rather than trusting one chain is what makes this independent of the
    // order releases happened to be built in.
    {
        struct PatchFile {
            uint32_t    from = 0;
            uint32_t    to   = 0;
            uint32_t    patch_id = 0;
            std::string rel;
            fs::path    path;
            casvfs::PatchManifest manifest{};
        };
        std::vector<PatchFile> patches;
        {
            std::vector<std::pair<std::string, std::string>> entries;
            std::string scan_err;
            if (!casvfs::scan_layout_files(cdn_dir, layout.patch, entries, scan_err)) {
                std::cerr << scan_err << "; refusing to classify anything as deletable\n";
                return 1;
            }
            for (const auto& kv : entries) {
                uint32_t from = 0, to = 0, pid = 0;
                // Strict parser: a name this writer would not have produced is not a patch of ours,
                // so it is left alone rather than skipped silently.
                if (!casvfs::parse_patch_rel_path(layout, kv.first, from, to, pid)) continue;
                PatchFile pf{};
                pf.from     = from;
                pf.to       = to;
                pf.patch_id = pid;
                pf.rel      = kv.first;
                pf.path     = casvfs::fsutf8::path_from_utf8(kv.second);
                if (!casvfs::load_patch_manifest_file(kv.second, pf.manifest)) {
                    std::cerr << "Cannot read " << kv.second
                              << "; refusing to classify anything as deletable\n";
                    return 1;
                }
                patches.push_back(std::move(pf));
            }
        }

        // Newest manifest on disk - the version a patch chain has to reach to be worth anything.
        const uint32_t newest = manifests.back().version;

        // (from, to) -> the patch to keep for it. A repack that reused a pair leaves several; the
        // highest patch_id is the one the release index would have named.
        std::map<std::pair<uint32_t, uint32_t>, size_t> edges;
        for (size_t i = 0; i < patches.size(); ++i) {
            const auto key = std::make_pair(patches[i].from, patches[i].to);
            auto it_edge = edges.find(key);
            if (it_edge == edges.end() || patches[i].patch_id > patches[it_edge->second].patch_id) {
                edges[key] = i;
            }
        }

        // Which patches are worth keeping, walking backwards from the newest release.
        //
        // Two stopping conditions, both of which describe "a client would be better off fetching the
        // whole manifest":
        //
        //   * the chain breaks - some version has no patch leading onwards, so nothing below it
        //     can reach the newest release;
        //   * the patches accumulated so far already cost more than the manifest they would save.
        //     A three-step chain that adds up to 90% of the manifest is a slower download, not a
        //     smaller one.
        //
        // Walking rather than testing each patch in isolation is what makes this correct regardless
        // of which side of the baseline a patch sits on: a client can be arbitrarily far behind,
        // and a patch that predates the baseline is exactly what such a client needs first.
        std::set<size_t> live;
        // Why the walk stopped, so the per-patch report below can say something true. An empty
        // string means "no stop" - the chain reached as far back as patches exist.
        std::string stop_reason;
        uint32_t    stop_at = 0;
        {
            std::error_code size_ec;
            const uint64_t manifest_bytes =
                static_cast<uint64_t>(fs::file_size(
                    casvfs::fsutf8::path_from_utf8(manifests.back().full), size_ec));
            // A stat failure leaves the budget at zero, which stops the walk immediately: keeping
            // nothing is the safe answer when the comparison cannot be made.
            const uint64_t budget = size_ec ? 0 : manifest_bytes;
            uint64_t accumulated = 0;
            uint32_t cursor = newest;
            bool growing = true;
            while (growing) {
                growing = false;

                // Nearest predecessor wins: with both 100->101, 101->102 and a shortcut 100->102 on
                // disk, taking the shortcut would strand a client on v101 and make 101->102 look
                // unreachable. Ascending iteration means the last match is the nearest one.
                size_t   step      = 0;
                bool     have_step = false;
                uint32_t step_from = 0;
                for (const auto& kv : edges) {
                    if (kv.first.second != cursor || kv.first.first >= kv.first.second) continue;
                    if (have_step && kv.first.first <= step_from) continue;
                    step      = kv.second;
                    step_from = kv.first.first;
                    have_step = true;
                }
                if (!have_step) break;

                std::error_code psz_ec;
                const uint64_t sz =
                    static_cast<uint64_t>(fs::file_size(patches[step].path, psz_ec));
                if (psz_ec) break;  // cannot size it, so cannot justify it

                if (accumulated + sz > budget) {
                    stop_reason = "budget";
                    stop_at     = cursor;
                    std::cerr << "note: stopping the patch chain at v" << cursor
                              << ": adding " << patches[step].rel
                              << " (" << sz << " bytes) would exceed the " << budget
                              << "-byte manifest it replaces, so clients should fetch that\n";
                    break;
                }

                live.insert(step);
                accumulated += sz;
                cursor   = patches[step].from;
                growing  = true;
            }

            // Epoch roll-up patches declared in the newest release index: keep every sealed
            // segment and the active tail rollup whose total path cost to `newest` is strictly
            // below `budget` (manifest_bytes). Superseded unsealed rollups absent from
            // `rollup_patches` (and not on the single-step chain) are left out of `live` and
            // classified as deletable.
            if (budget > 0) {
                std::vector<casvfs::IngestReport::ReleasePatchEntry> rollups;
                bool loaded_rollups = false;
                if (!meta_dir.empty()) {
                    const std::string p_meta =
                        casvfs::join_layout_path(meta_dir, casvfs::release_rel_path(layout, newest));
                    loaded_rollups = casvfs::detail::read_rollup_patches(p_meta, rollups);
                }
                if (!loaded_rollups) {
                    const std::string p_cdn =
                        casvfs::join_layout_path(cdn_dir, casvfs::release_rel_path(layout, newest));
                    casvfs::detail::read_rollup_patches(p_cdn, rollups);
                }

                if (!rollups.empty()) {
                    std::map<uint32_t, uint64_t> cost_to_newest;
                    cost_to_newest[newest] = 0;
                    auto relax_cost = [&](uint32_t v, uint64_t c) {
                        auto it = cost_to_newest.find(v);
                        if (it == cost_to_newest.end() || c < it->second) {
                            cost_to_newest[v] = c;
                        }
                    };
                    // Seed single-step suffix costs along the live single-step chain.
                    {
                        uint32_t cur_v = newest;
                        uint64_t acc = 0;
                        while (true) {
                            size_t best_idx = 0;
                            bool found = false;
                            uint32_t best_from = 0;
                            for (size_t idx : live) {
                                if (patches[idx].to != cur_v || patches[idx].from >= cur_v) continue;
                                if (!found || patches[idx].from > best_from) {
                                    best_idx = idx;
                                    best_from = patches[idx].from;
                                    found = true;
                                }
                            }
                            if (!found) break;
                            std::error_code sec;
                            const uint64_t ssz =
                                static_cast<uint64_t>(fs::file_size(patches[best_idx].path, sec));
                            if (sec) break;
                            acc += ssz;
                            relax_cost(best_from, acc);
                            cur_v = best_from;
                        }
                    }

                    // Sort declared rollups by from ascending, then walk backwards from highest
                    // `from` down so chained sealed segments accumulate their exact suffix cost.
                    std::sort(rollups.begin(), rollups.end(),
                              [](const casvfs::IngestReport::ReleasePatchEntry& a,
                                 const casvfs::IngestReport::ReleasePatchEntry& b) {
                                  if (a.from != b.from) return a.from < b.from;
                                  return a.to < b.to;
                              });
                    for (size_t ri = rollups.size(); ri > 0; --ri) {
                        const auto& r = rollups[ri - 1];
                        if (r.from >= r.to || r.to > newest) continue;
                        const auto eit = edges.find({r.from, r.to});
                        if (eit == edges.end()) continue;
                        const size_t pidx = eit->second;
                        if (patches[pidx].patch_id != r.patch_id) continue;
                        std::error_code sec;
                        const uint64_t rsz =
                            static_cast<uint64_t>(fs::file_size(patches[pidx].path, sec));
                        if (sec || rsz == 0) continue;
                        const auto cit = cost_to_newest.find(r.to);
                        if (cit == cost_to_newest.end()) continue;
                        if (rsz >= budget || cit->second >= budget - rsz) continue;
                        live.insert(pidx);
                        relax_cost(r.from, rsz + cit->second);
                    }
                }
            }
        }

        for (size_t i = 0; i < patches.size(); ++i) {
            const auto& pf = patches[i];
            const auto key = std::make_pair(pf.from, pf.to);
            const bool is_best = edges.at(key) == i;
            if (!is_best || live.count(i) == 0) continue;

            const std::string label = pf.rel +
                                      " (base v" + std::to_string(pf.manifest.base_version) +
                                      ", p" + std::to_string(pf.patch_id) + ")";
            std::set<casvfs::PackHash16> referenced;
            for (const auto& pv : pf.manifest.manifest.pack_table) {
                const std::string name = pack_rel_path(layout, pv.pack_hash);
                keep.insert(name);
                keep_reason[name].push_back(pf.manifest.base_version);
                referenced.insert(pv.pack_hash);
            }
            if (verbose) {
                std::cout << "  patch " << label << " keeps " << referenced.size()
                          << " historical pack volume(s)\n";
            }
        }

        // Name the patches that lead nowhere: an operator who expected a chain to work should see
        // which edge broke it, and which files are now merely occupying the directory.
        for (size_t i = 0; i < patches.size(); ++i) {
            const auto& pf = patches[i];
            const auto key = std::make_pair(pf.from, pf.to);
            if (edges.at(key) != i) {
                std::error_code dsec;
                const uint64_t dsz = static_cast<uint64_t>(fs::file_size(pf.path, dsec));
                droppable_patches.push_back(DroppablePatch{pf.rel, dsec ? 0 : dsz});
                drop_patch_bytes += dsec ? 0 : dsz;
                std::cerr << "note: " << pf.rel
                          << " is superseded by a newer patch_id for v" << pf.from << "->v" << pf.to
                          << "; its packs are not counted\n";
                continue;
            }
            if (live.count(i) != 0) continue;
            {
                std::error_code dsec;
                const uint64_t dsz = static_cast<uint64_t>(fs::file_size(pf.path, dsec));
                droppable_patches.push_back(DroppablePatch{pf.rel, dsec ? 0 : dsz});
                drop_patch_bytes += dsec ? 0 : dsz;
            }
            // Two different reasons, two different messages: a chain that got too expensive is a
            // decision, one that has a hole is a problem. Saying "no patch onwards" for a budget
            // cut would send an operator looking for a missing file that is right there.
            // Three reasons, told apart because each sends an operator somewhere different.
            bool superseded_by_nearer = false;
            for (const auto& kv : edges) {
                if (kv.first.second != pf.to || kv.first.first <= pf.from) continue;
                if (kv.first.first < pf.to && live.count(kv.second) != 0) {
                    superseded_by_nearer = true;
                    break;
                }
            }

            // Order matters: a shortcut past a version that has its own patch is not "dead", and
            // saying so would send an operator looking for a file that is right there.
            if (superseded_by_nearer) {
                std::cerr << "note: " << pf.rel
                          << " shortcuts past v" << pf.to
                          << ", which has its own patch onwards; the nearer steps are used\n";
            } else if (stop_reason == "budget" && pf.to <= stop_at) {
                std::cerr << "note: " << pf.rel
                          << " is not counted: the chain was cut at v" << stop_at
                          << " because it already reached the manifest's size\n";
            } else {
                std::cerr << "warning: " << pf.rel
                          << " does not lead to v" << newest << " (its target v" << pf.to
                          << " has no patch onwards); nothing keeps it\n";
            }
        }
    }

    // Classify every pack volume on disk using strict bidirectional path template parsing.
    struct PackFile {
        std::string        name;
        casvfs::PackHash16 hash{};
        uint64_t           bytes = 0;
    };
    std::vector<PackFile> kept, droppable;
    uint64_t keep_bytes = 0, drop_bytes = 0;
    {
        std::vector<std::pair<std::string, std::string>> entries;
        std::string scan_err;
        if (!casvfs::scan_layout_files(cdn_dir, layout.pack, entries, scan_err)) {
            std::cerr << scan_err << "\n";
            return 1;
        }
        for (const auto& kv : entries) {
            PackFile file{};
            file.name = kv.first;
            if (!parse_pack_rel_path(layout, file.name, file.hash)) {
                const fs::path full_p = casvfs::fsutf8::path_from_utf8(kv.second);
                const std::string fname = casvfs::fsutf8::utf8_from_path(full_p.filename());
                const bool looks_like_stray_pack =
                    full_p.extension() == ".bin" &&
                    fname.rfind("manifest", 0) != 0 &&
                    (fname.rfind("pack_", 0) == 0 || file.name.find('/') != std::string::npos);
                if (looks_like_stray_pack) {
                    std::cout.flush();
                    std::cerr << "note: ignoring " << file.name
                              << " (does not match pack-path '" << layout.pack << "')\n";
                }
                continue;
            }
            std::error_code stat_ec;
            file.bytes = static_cast<uint64_t>(
                fs::file_size(casvfs::fsutf8::path_from_utf8(kv.second), stat_ec));
            if (stat_ec) file.bytes = 0;
            if (keep.count(file.name) != 0) {
                kept.push_back(file);
                keep_bytes += file.bytes;
            } else {
                droppable.push_back(file);
                drop_bytes += file.bytes;
            }
        }
    }
    auto by_name = [](const PackFile& a, const PackFile& b) { return a.name < b.name; };
    std::sort(kept.begin(), kept.end(), by_name);
    std::sort(droppable.begin(), droppable.end(), by_name);

    std::cout << "Retention floor: v" << floor_version << "\n\n";

    std::vector<std::string> missing;
    for (const auto& name : keep) {
        const fs::path full =
            casvfs::fsutf8::path_from_utf8(casvfs::join_layout_path(cdn_dir, name));
        if (!fs::exists(full, ec)) missing.push_back(name);
    }
    if (!missing.empty()) {
        std::cout.flush();
        std::cerr << "MISSING: " << missing.size()
                  << " pack volume(s) are still referenced but not in " << cdn_dir << ":\n";
        for (const auto& name : missing) std::cerr << "  " << name << "\n";
    }

    std::cout << "Must keep (" << kept.size() << ", " << cli_progress::human_bytes(keep_bytes) << "):\n";
    for (const auto& file : kept) {
        std::cout << "  " << file.name;
        if (verbose) {
            std::cout << "   used by";
            auto& users = keep_reason[file.name];
            std::sort(users.begin(), users.end());
            users.erase(std::unique(users.begin(), users.end()), users.end());
            for (uint32_t v : users) std::cout << " v" << v;
        }
        std::cout << "  " << cli_progress::human_bytes(file.bytes) << "\n";
    }

    std::cout << "\nDeletable, nothing references them (" << droppable.size() << ", "
              << cli_progress::human_bytes(drop_bytes) << "):\n";
    if (droppable.empty()) {
        std::cout << "  (none)\n";
    } else {
        for (const auto& file : droppable) {
            std::cout << "  " << file.name;
            if (verbose) std::cout << "  " << cli_progress::human_bytes(file.bytes);
            std::cout << "\n";
        }
    }

    if (!droppable_patches.empty()) {
        std::sort(droppable_patches.begin(), droppable_patches.end(),
                  [](const DroppablePatch& a, const DroppablePatch& b) { return a.rel < b.rel; });
        std::cout << "\nDeletable patches (" << droppable_patches.size() << ", "
                  << cli_progress::human_bytes(drop_patch_bytes) << "):\n";
        for (const auto& dp : droppable_patches) {
            std::cout << "  " << dp.rel;
            if (verbose) std::cout << "  " << cli_progress::human_bytes(dp.bytes);
            std::cout << "\n";
        }
    }

    return missing.empty() ? 0 : 1;
}

// Confirms that every pack volume a manifest references exists and covers the byte ranges it
// claims. This is the release gate: the same problem discovered by a client shows up here
// as "Failed to open ... pack" instead.
int cmd_verify(int argc, char** argv) {
    std::string manifest_path;
    std::string cdn_dir;
    casvfs::PathLayout layout{};
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "--manifest") && i + 1 < argc) manifest_path = argv[++i];
        else if ((a == "--cdn" || a == "--out") && i + 1 < argc) cdn_dir = argv[++i];
        else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, layout);
                 lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
        }
        else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }
    if (manifest_path.empty()) {
        std::cerr << "Usage: casvfs_cli verify --manifest <path> [--cdn <dir>]\n"
                     "  Checks that every pack volume the manifest references exists and holds the\n"
                     "  byte ranges the plan points at. Defaults to the CDN root inferred from the\n"
                     "  manifest path. Read-only; exits 1 on any problem.\n";
        return 1;
    }
    {
        std::string layout_err;
        if (!casvfs::validate_layout(layout, layout_err)) {
            std::cerr << "Invalid path layout: " << layout_err << "\n";
            return 1;
        }
    }
    if (cdn_dir.empty()) cdn_dir = casvfs::infer_root_from_manifest_path(layout, manifest_path);
    {
        std::string resolve_err;
        const std::string resolved =
            resolve_manifest_arg(manifest_path, cdn_dir, {}, layout, resolve_err);
        if (!resolve_err.empty()) {
            std::cerr << resolve_err << "\n";
            return 1;
        }
        manifest_path = resolved;
    }

    ReleaseRefs refs{};
    std::string refs_err;
    if (!collect_release_refs(manifest_path, cdn_dir, true, refs, refs_err)) {
        std::cerr << "verify FAILED: " << refs_err << "\n";
        return 1;
    }
    const auto& uses = refs.packs;

    std::cout << "Manifest v" << refs.version << ": " << uses.size() << " pack volume(s) in "
              << cdn_dir << "\n";

    size_t problems = 0;
    for (const auto& kv : uses) {
        const std::string pname = pack_rel_path(layout, kv.first);
        const fs::path path =
            casvfs::fsutf8::path_from_utf8(casvfs::join_layout_path(cdn_dir, pname));
        std::error_code ec;
        const bool exists = fs::exists(path, ec) && !ec;
        std::cout.flush();
        if (!exists) {
            std::cerr << "  MISSING  " << pname << "  (" << kv.second.chunks
                      << " chunks, needs " << cli_progress::human_bytes(kv.second.end) << ")\n";
            ++problems;
            continue;
        }
        const uint64_t size = static_cast<uint64_t>(fs::file_size(path, ec));
        if (ec) {
            std::cerr << "  UNREADABLE  " << pname << ": " << ec.message() << "\n";
            ++problems;
            continue;
        }
        if (size < kv.second.end) {
            std::cerr << "  TRUNCATED  " << pname << ": holds " << size
                      << " B but the plan points at " << kv.second.end << " B\n";
            ++problems;
            continue;
        }
        std::cout << "  ok       " << pname << "  (" << kv.second.chunks
                  << " chunks, " << cli_progress::human_bytes(size) << ")\n";
    }

    if (problems != 0) {
        std::cerr << "verify FAILED: " << problems << " pack volume(s) unusable\n";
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
    if (cmd == "activate")      return cmd_activate(argc, argv);
    if (cmd == "gc")            return cmd_gc(argc, argv);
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
