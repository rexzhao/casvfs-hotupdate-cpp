#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "release.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/vfs.hpp"
#include "cli_config.hpp"
#include "file_list.hpp"
#include "progress.hpp"
#include "transform_plugin.hpp"
#include "utf8_argv.hpp"
#include "../src/fs_utf8.hpp"
#include "ingest_json.hpp"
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
    if (casvfs::peek_manifest_fmt_ver(hdr, got, fmt)) {
        if (fmt != casvfs::kManifestFmtVer) {
            std::cerr << "Incompatible manifest format v" << fmt << " in " << path
                      << " (this build requires fmt_ver=" << casvfs::kManifestFmtVer
                      << "). Rebuild the release with the current tools; an old manifest\n"
                         "  cannot be read or converted in place.\n";
            return false;
        }
        std::cerr << "Failed to load manifest: " << path
                  << " (fmt_ver=" << fmt << " CMNF manifest is corrupt or truncated)\n";
        return false;
    }
    std::cerr << "Failed to load manifest: " << path
              << " (not a CMNF manifest, or truncated)\n";
    return false;
}

bool parse_u32(const std::string& s, uint32_t& out) {
    if (s.empty()) return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
    }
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

bool parse_file_id(const char* text, uint32_t& id) {
    if (text && parse_u32(text, id) && id != casvfs::kInvalidFileId) return true;
    std::cerr << "Invalid --file-id (expected 0..4294967294)\n";
    return false;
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

bool parse_key_arg(const std::string& arg, uint32_t& out_id, casvfs::Key32& out_key,
                   std::string* out_err = nullptr) {
    auto sep = arg.find(':');
    if (sep == std::string::npos) return false;
    if (!parse_u32(arg.substr(0, sep), out_id)) return false;
    std::string hex;
    std::string sec_err;
    if (!cli_cfg::resolve_secret(arg.substr(sep + 1), hex, sec_err)) {
        if (out_err) *out_err = sec_err;
        return false;
    }
    return casvfs::from_hex(hex, out_key);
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
    else if (a == "--patch-path")    dst = &layout.patch;
    else if (a == "--md5-path")      dst = &layout.md5;
    else return ArgOutcome::not_mine;

    if (i + 1 >= argc) {
        std::cerr << "Missing value for " << a << "\n";
        return ArgOutcome::bad_value;
    }
    *dst = argv[++i];
    return ArgOutcome::consumed;
}

ArgOutcome consume_channel_option(int argc, char** argv, int& i, std::string& channel) {
    const std::string a = argv[i];
    std::string val;
    if (a == "--channel") {
        if (i + 1 >= argc) {
            std::cerr << "Missing value for --channel\n";
            return ArgOutcome::bad_value;
        }
        val = argv[++i];
    } else if (a.rfind("--channel=", 0) == 0) {
        val = a.substr(10);
    } else {
        return ArgOutcome::not_mine;
    }

    std::string ch_err;
    if (!casvfs::validate_channel_name(val, ch_err)) {
        std::cerr << "Invalid --channel: " << ch_err << "\n";
        return ArgOutcome::bad_value;
    }
    channel = std::move(val);
    return ArgOutcome::consumed;
}

std::string cdn_pack_path(const std::string& cdn_dir, const casvfs::PathLayout& layout,
                          const casvfs::PackHash16& pack_hash) {
    return casvfs::join_layout_path(cdn_dir, pack_rel_path(layout, pack_hash));
}

// Resolves a --manifest value that may be a bare version number instead of a path.
//
// Manifests are content-addressed (manifest/<32hex>.bin), so a bare version number is resolved
// through release/release_v<version>.json (in --meta-dir then --cdn) -> manifest.blake3[0..15] ->
// manifest/<hash>.bin under --cdn. Anything that is not all digits is passed through untouched.
bool load_manifest_arg(const std::string& arg, const std::string& cdn_dir,
                       const std::string& meta_dir, const casvfs::PathLayout& layout,
                       casvfs::Manifest& out) {
    uint32_t version = 0;
    if (!parse_u32(arg, version)) return load_manifest_or_explain(arg, out);

    casvfs::detail::ReleaseIndexData idx{};
    std::string path, err;
    if (!casvfs::detail::resolve_manifest_path_for_version(cdn_dir, meta_dir, layout, version,
                                                          path, err, &idx)) {
        std::cerr << err << "\n";
        return false;
    }
    // Authenticate and parse the very same bytes, even if the CDN path changes concurrently.
    std::ifstream in(casvfs::fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!in || idx.manifest_bytes > casvfs::kMaxManifestFileBytes ||
        in.tellg() != static_cast<std::streamoff>(idx.manifest_bytes)) {
        std::cerr << "Missing manifest or size mismatch for v" << version << ": " << path << "\n";
        return false;
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(idx.manifest_bytes));
    in.seekg(0);
    if (!in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())) ||
        casvfs::blake3_hash(bytes.data(), bytes.size()) != idx.manifest_blake3 ||
        !casvfs::deserialize_manifest(bytes.data(), bytes.size(), out) || out.version != version) {
        std::cerr << "Manifest integrity or version mismatch for v" << version << ": " << path << "\n";
        return false;
    }
    return true;
}

void print_opt(std::ostream& os, const char* spec, const char* desc, size_t col_width = 32) {
    os << "  " << spec;
    const size_t len = std::strlen(spec);
    if (len + 2 <= col_width) {
        os << std::string(col_width - len, ' ');
    } else {
        os << "  ";
    }
    os << desc << "\n";
}

void print_global_options(std::ostream& os, bool include_layout_flags) {
    os << "Global Options:\n";
    print_opt(os, "-h, --help", "Show this help message and exit");
    print_opt(os, "@<file>", "Expand arguments from response file [repeatable, nestable; supports [cmd]/[global] sections and '#' comments]");
    print_opt(os, "env:<NAME> | file:<path>", "Secret indirection for --salt, --key, and --domain-rule (avoids plaintext secrets in shell history)");
    if (include_layout_flags) {
        os << "\nPath Layout Options:\n";
        print_opt(os, "--pack-path <tmpl>", "Pack volume path template [default: pack/<hash>.bin]");
        print_opt(os, "--manifest-path <tmpl>", "Manifest path template [default: manifest/<hash>.bin]");
        print_opt(os, "--patch-path <tmpl>", "Patch path template [default: patch/<hash>.bin]");
        print_opt(os, "--release-path <tmpl>", "Release index template [default: release/<channel>/release_v<version>.json]");
        print_opt(os, "--md5-path <tmpl>", "Digest sidecar template [default: md5/<channel>/manifest_v<version>.md5.zst]");
    }
}

void print_top_help(std::ostream& os, const char* prog) {
    os << "casvfs_cli - FastCDC + CAS Game Hot-Update End-to-End Test & Ops CLI\n"
       << "Active codec: " << casvfs::active_codec_name() << "\n\n"
       << "Usage: " << prog << " <command> [options]\n\n"
       << "Commands:\n"
       << "  pack            Package an input directory into CDN packs and version manifest\n"
       << "  make-patch      Derive a keyless shard-delta patch from two published manifests\n"
       << "  plan            Compare local CAS store against a manifest/patch and print download plan\n"
       << "  sync            Download missing chunks from local CDN packs (simulated HTTP Range)\n"
       << "  dump            Extract a virtual file from the local CAS store\n"
       << "  ls              List unlocked virtual files in the local CAS store\n"
       << "  activate        Activate a manifest on the local CAS store\n"
       << "  gc              Reclaim dead chunks inside a local CAS store (--store)\n"
       << "  retain          Mark-Verify-Sweep CDN cleanup rooted at release/*.json (--cdn)\n"
       << "  verify          Verify every pack volume referenced by a manifest\n"
       << "  rebuild-index   Rebuild local_index.bin by scanning vol_XXXX.dat frame headers\n"
       << "  scrub           Scan writable volumes, evict corrupt chunks from index, and preserve healthy data\n"
       << "  inspect         Inspect a CMNF manifest or CPAT patch and decrypt accessible shards\n"
       << "  diff-dedup      Measure FastCDC chunk & byte reuse ratio between two builds\n"
       << "  genkey          Derive a deterministic 32-byte hex key via BLAKE3\n\n"
       << "Run '" << prog << " <command> --help' for command-specific options.\n\n";
    print_global_options(os, false);
}

void print_pack_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog
       << " pack --in <dir> --out <dir> --version <N> [options]\n"
       << "Package input directories into content-addressed CDN packs, manifest, patch, and release index.\n\n"
       << "Options:\n";
    print_opt(os, "--in <dir>", "Input asset directory; later dirs overlay earlier ones [required, repeatable]");
    print_opt(os, "--out <dir>", "Output CDN directory for packs, manifests, and patches [required]");
    print_opt(os, "--version <N>", "Release version integer (>= 1) [required]");
    print_opt(os, "--salt <secret>", "Global 32-byte salt (64hex | env:NAME | file:PATH) [required for encryption]");
    print_opt(os, "--key <id>:<secret>", "Envelope key (id:64hex | id:env:NAME | id:file:PATH) [required for new encrypted files, repeatable]");
    print_opt(os, "--meta-dir <dir>", "Directory for release_*.json and md5 sidecars [default: --out]");
    print_opt(os, "--channel <name>", "Channel name for release/md5 path isolation");
    print_opt(os, "--pack-only", "Write packs, manifest and optional file index without publishing a release");
    print_opt(os, "--reuse-manifest <path>", "Ordered reuse source for --pack-only; last is the baseline [repeatable]");
    print_opt(os, "--pool-manifest <path>", "Additional read-only dedup pool for --pack-only [repeatable]");
    print_opt(os, "--source-digests <path>", "Source digests for --pack-only (digest<TAB>virtual_path)");
    print_opt(os, "--previous-digests <path>", "Baseline digests for --pack-only (same format)");
    print_opt(os, "--default-tag <tag>", "Fallback tag [default: core; --pack-only: untagged]");
    print_opt(os, "--no-default-tag", "Keep untagged files untagged");
    print_opt(os, "--key-order <order>", "Physical order: legacy (0 last), input, numeric or comma-separated key IDs");
    print_opt(os, "--carry-locked <keys>", "Carry locked keys without opening them: all, none or comma-separated IDs [pack-only: none]");
    print_opt(os, "--append-to-tail <true|false>", "Rewrite the previous tail [default: true; --pack-only: false]");
    print_opt(os, "--allow-empty", "Allow an empty input directory [automatic with --pack-only]");
    print_opt(os, "--prev-version <N>", "Explicit same-channel parent version (< --version) for branching/hotfix/reparenting");
    print_opt(os, "--prev-pack-dir <dir>", "Directory holding historical packs for carry-over/compaction [default: --out]");
    print_opt(os, "--reuse-same-version", "Reuse existing same-version release as a dev repack checkpoint");
    print_opt(os, "--salt-id <N>", "Salt identifier recorded in manifest [default: 1]");
    print_opt(os, "--allow-salt-change", "Allow salt_id change relative to previous manifest");
    print_opt(os, "--rule <prefix>:<key_id>", "Route virtual path prefix to envelope key_id [repeatable]");
    print_opt(os, "--domain-rule <pfx>:<id>:<sec>", "Route path prefix with domain-isolated salt [repeatable]");
    print_opt(os, "--max-pack-size <bytes>", "Max bytes per sealed CDN pack volume; 0 disables split [default: 268435456]");
    print_opt(os, "--compact-dead-ratio <R>", "Dead-byte ratio [0..1] triggering old pack compaction; <=0 disables [default: 0.40]");
    print_opt(os, "--max-compact-volumes <N>", "Max old sealed volumes compacted per release; 0 = unlimited [default: 1]");
    print_opt(os, "--force-compact-all", "Compact all old sealed volumes from previous release");
    print_opt(os, "--no-patch", "Disable automatic single-step patch generation");
    print_opt(os, "--patch-id <N>", "Override patch counter ID; 0 defaults to 1 [default: 0]");
    print_opt(os, "--no-patch-rollup", "Disable epoch roll-up patch generation");
    print_opt(os, "--patch-rollup-max-steps <N>", "Max versions per roll-up epoch; 0 = unlimited [default: 8]");
    print_opt(os, "--patch-rollup-size-ratio <R>", "Roll-up patch size ratio threshold in [0, 1) [default: 0.25]");
    print_opt(os, "--file-list <path>", "Strict whitelist file list (with optional tags and MD5 digests)");
    print_opt(os, "--tags <csv>", "Pack only whitelisted files matching tags (requires --file-list) [repeatable]");
    print_opt(os, "--tag-prefix <csv>", "Pack only whitelisted files matching tag prefixes (requires --file-list) [repeatable]");
    print_opt(os, "--exclude-tags <csv>", "Exclude whitelisted files matching tags (requires --file-list) [repeatable]");
    print_opt(os, "--transform-dll <path>", "Override path to content transform plugin shared library");
    print_opt(os, "--transform-options <str>", "Opaque option string passed to transform plugin open()");
    print_opt(os, "--no-transform", "Disable content transform plugin even if present next to CLI");
    print_opt(os, "--assume-transform-unchanged", "Allow MD5 carry-over skip while transform plugin is active");
    print_opt(os, "--read-threads <N>", "Concurrent file reader threads; 0 = auto [default: 0]");
    print_opt(os, "--min <bytes>", "FastCDC minimum chunk size [default: 32768]");
    print_opt(os, "--avg <bytes>", "FastCDC average chunk size [default: 131072]");
    print_opt(os, "--max <bytes>", "FastCDC maximum chunk size [default: 524288]");
    print_opt(os, "--encryption <mode>", "chacha20-poly1305 (default) or none (public files and metadata)");
    print_opt(os, "--store-paths <true|false>", "Store virtual paths in the manifest (default true)");
    print_opt(os, "--export-file-index <file>", "Write a separate version-bound path to FileId index");
    print_opt(os, "--prev-file-index <file>", "Previous version's exported index for pathless carry-over");
    print_opt(os, "--compression <mode>", "Resource chunks: zstd (default) or none (skip compression)");
    print_opt(os, "--level <N>", "Zstd compression level [default: 3]");
    os << "\n";
    print_global_options(os, true);
}

void print_make_patch_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " make-patch --from <manifest> --to <manifest> [options]\n"
       << "Derive a keyless CPAT shard-delta patch from two published CMNF manifests.\n\n"
       << "Options:\n";
    print_opt(os, "--from <manifest>", "Base CMNF manifest file path [required]");
    print_opt(os, "--to <manifest>", "Target CMNF manifest file path [required]");
    print_opt(os, "--out <dir>", "Output CDN root directory for patch/<hash>.bin [default: root of --to]");
    print_opt(os, "--patch <id>", "Patch ID counter recorded in patch header [default: 1]");
    print_opt(os, "--max-shards <N>", "Skip patch if changed shards exceed N; 0 disables [default: 0]");
    os << "\n";
    print_global_options(os, true);
}

void print_seed_help(std::ostream& os) {
    print_opt(os, "--seed-policy <policy>", "auto: adopt newer/replaced seed (default); writable: fallback only; chunks: no fallback");
}

void print_target_help(std::ostream& os) {
    print_seed_help(os);
    print_opt(os, "--from-seed", "Use the seed manifest explicitly in place of --manifest");
}

void print_preview_help(std::ostream& os) {
    print_target_help(os);
    print_opt(os, "--manifest <path|ver>", "Preview a manifest without installing it");
    print_opt(os, "--patch <path>", "Preview a patch on the selected or mounted base [repeatable]");
    print_opt(os, "--cdn <dir>", "CDN root for version lookup; accepts --meta-dir and --channel");
}

void print_storage_help(std::ostream& os) {
    print_target_help(os);
    print_opt(os, "--select-none", "Clear all selectors; add new selectors after this flag");
    print_opt(os, "--storage <mode>", "auto (default), volume (ignore ext/), both (keep chunks and matched files)");
    print_opt(os, "--external-path-glob <glob>", "Materialize matching paths as plaintext under ext/ [repeatable]");
    print_opt(os, "--external-tag-glob <glob>", "Materialize matching tags as plaintext under ext/ [repeatable]");
}

void print_activation_help(std::ostream& os) {
    print_opt(os, "--mount-only", "Mount temporarily for this invocation; leave startup unchanged");
    print_opt(os, "--persist-only", "Install the merged tip for next startup without switching readers");
    print_opt(os, "--activate-persist", "Install and mount the merged tip including all patches");
    print_opt(os, "--allow-locked", "Allow activation when no shard can be unlocked; supplied keys are checked");
}

void print_plan_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog
       << " plan --store <dir> [--manifest <path|ver> | --from-seed] [--patch <path>...] [options]\n"
       << "Compare a local CAS store against a manifest or patch chain and print the download plan.\n\n"
       << "Options:\n";
    print_opt(os, "--store <dir>", "Local CAS store directory [required]");
    print_opt(os, "--manifest <path|ver>", "Target manifest path or bare version");
    print_opt(os, "--patch <path>", "Patch file chained onto selected or mounted release [repeatable]");
    print_opt(os, "--cdn <dir>", "CDN root directory (used to resolve bare version in --manifest)");
    print_opt(os, "--meta-dir <dir>", "Metadata directory for release_*.json (used to resolve bare version)");
    print_opt(os, "--channel <name>", "Channel name (used to resolve bare version in --manifest)");
    print_opt(os, "--seed <dir>", "Read-only seed store directory mounted underneath --store");
    print_storage_help(os);
    print_opt(os, "--tag <tag>", "Include files carrying this tag (encrypted shards require --key) [repeatable]");
    print_opt(os, "--exclude-tag <tag>", "Exclude files carrying this tag (encrypted shards require --key) [repeatable]");
    print_opt(os, "--file-id <id>", "Zero-based FileId in this target version");
    print_opt(os, "--file <vpath>", "Include specific virtual file path (encrypted shards require --key) [repeatable]");
    print_opt(os, "--locked-key-id <id>", "Plan locked envelope wholesale without its key [repeatable]");
    print_opt(os, "--key <id>:<secret>", "Envelope key to unlock file tables for --tag/--file [repeatable]");
    print_opt(os, "--max-gap <bytes>", "Max gap bytes to coalesce adjacent HTTP ranges [default: 65536]");
    print_opt(os, "--max-range <bytes>", "Max bytes per merged HTTP range request [default: 4194304]");
    print_opt(os, "-v, --verbose", "Print per-chunk offsets and full tag filter list");
    print_opt(os, "--json", "Output download plan as JSON");
    os << "\n";
    print_global_options(os, true);
}

void print_sync_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog
       << " sync --store <dir> --cdn <dir> [--manifest <path|ver> | --from-seed] [--patch <path>...] [options]\n"
       << "Download missing chunks from local CDN pack files (simulated HTTP Range) into a local CAS store.\n\n"
       << "Options:\n";
    print_opt(os, "--store <dir>", "Local CAS store directory [required]");
    print_opt(os, "--cdn <dir>", "Local CDN root directory containing pack files [required]");
    print_opt(os, "--manifest <path|ver>", "Target manifest path or bare version");
    print_opt(os, "--patch <path>", "Patch file chained onto mounted/target release [repeatable]");
    print_opt(os, "--meta-dir <dir>", "Metadata directory for release_*.json (used to resolve bare version)");
    print_opt(os, "--channel <name>", "Channel name (used to resolve bare version in --manifest)");
    print_opt(os, "--seed <dir>", "Read-only seed store directory mounted underneath --store");
    print_storage_help(os);
    print_opt(os, "--tag <tag>", "Download only files carrying this tag (encrypted shards require --key) [repeatable]");
    print_opt(os, "--exclude-tag <tag>", "Exclude files carrying this tag (encrypted shards require --key) [repeatable]");
    print_opt(os, "--file-id <id>", "Zero-based FileId in this target version");
    print_opt(os, "--file <vpath>", "Download specific virtual file path (encrypted shards require --key) [repeatable]");
    print_opt(os, "--locked-key-id <id>", "Pre-download locked envelope wholesale without its key [repeatable]");
    print_opt(os, "--key <id>:<secret>", "Envelope key to unlock file tables [repeatable]");
    print_opt(os, "--max-vol <bytes>", "Maximum local store volume file size [default: 268435456]");
    print_opt(os, "--max-gap <bytes>", "Max gap bytes to coalesce adjacent HTTP ranges [default: 65536]");
    print_opt(os, "--max-range <bytes>", "Max bytes per merged HTTP range request [default: 4194304]");
    print_opt(os, "--delay <ms>", "Simulated per-range latency in ms (0..600000) [default: 0]");
    print_opt(os, "--activate", "Install the base and mount patches as a temporary overlay");
    print_activation_help(os);
    print_opt(os, "--flush-bytes <N>", "Commit verified chunks in batches of at least N bytes [default: 67108864]");
    print_opt(os, "--prepare-seed", "Prepare --store as a standalone seed (sorted index + manifest; excludes --seed and --patch)");
    print_opt(os, "--progress", "Display live download progress bar");
    os << "\n";
    print_global_options(os, true);
}

void print_dump_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " dump --store <dir> (--file <vpath> | --file-id <id>) --out <path|-> [options]\n"
       << "Extract a virtual file from the local CAS store to disk or stdout.\n\n"
       << "Options:\n";
    print_opt(os, "--store <dir>", "Local CAS store directory [required]");
    print_opt(os, "--file-id <id>", "Zero-based FileId in this target version");
    print_opt(os, "--seed <dir>", "Read-only seed store directory");
    print_preview_help(os);
    print_opt(os, "--file <vpath>", "Virtual file path to extract (or use --file-id)");
    print_opt(os, "--out <path|->", "Destination file path, or '-' to write raw bytes to stdout [required]");
    print_opt(os, "--key <id>:<secret>", "Envelope key to unlock the file's envelope [repeatable]");
    os << "\n";
    print_global_options(os, false);
}

void print_ls_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " ls [--store <dir>] [--manifest <path|ver>] [options]\n"
       << "List unlocked virtual files in the local CAS store.\n\n"
       << "Options:\n";
    print_opt(os, "--store <dir>", "Local store (optional for offline --manifest enumeration)");
    print_opt(os, "--seed <dir>", "Read-only seed store directory");
    print_preview_help(os);
    print_opt(os, "--details", "List FileId, key ID, byte size, tags and optional path");
    print_opt(os, "--seed-status", "Report seed version and binding change before automatic adoption");
    print_opt(os, "--key <id>:<secret>", "Envelope key to unlock virtual files [repeatable]");
    print_opt(os, "--tag <tag>", "List only files carrying this tag");
    print_opt(os, "--status", "Show per-file availability ([READY] or [MISSING N B])");
    os << "\n";
    print_global_options(os, false);
}

void print_activate_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " activate --store <dir> [--manifest <path|ver> | --from-seed] [--patch <path>...] [options]\n"
       << "Verify chunk readiness and activate a manifest on the local CAS store.\n\n"
       << "Options:\n";
    print_opt(os, "--store <dir>", "Local CAS store directory [required]");
    print_opt(os, "--manifest <path|ver>", "Target path or version; defaults to mounted base with --patch");
    print_opt(os, "--patch <path>", "Apply one patch step [repeatable; temporary unless persisted]");
    print_target_help(os);
    print_activation_help(os);
    print_opt(os, "--select-none", "Start with an empty readiness check; add selectors after this flag");
    print_opt(os, "--locked-key-id <id>", "Include this locked key in readiness checks [repeatable]");
    print_opt(os, "--cdn, --out <dir>", "CDN root directory (used to resolve bare version in --manifest)");
    print_opt(os, "--meta-dir <dir>", "Metadata directory for release_*.json (used to resolve bare version)");
    print_opt(os, "--channel <name>", "Channel name (used to resolve bare version in --manifest)");
    print_opt(os, "--seed <dir>", "Read-only seed store directory");
    print_opt(os, "--tag <tag>", "Require files with this tag to be ready before activating [repeatable]");
    print_opt(os, "--exclude-tag <tag>", "Exclude files with this tag from readiness check [repeatable]");
    print_opt(os, "--file-id <id>", "Zero-based FileId in this target version");
    print_opt(os, "--file <vpath>", "Require specific virtual file path to be ready [repeatable]");
    print_opt(os, "--key <id>:<secret>", "Envelope key for unlocking and authenticating envelopes [repeatable]");
    os << "\n";
    print_global_options(os, true);
}

void print_gc_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " gc --store <dir> [options]\n"
       << "Reclaim dead chunks and compact sparse volumes inside a local CAS store.\n\n"
       << "Options:\n";
    print_opt(os, "--store <dir>", "Local CAS store directory [required]");
    print_opt(os, "--seed <dir>", "Read-only seed store directory mounted underneath --store");
    print_seed_help(os);
    print_opt(os, "--no-files", "Keep no readable files except protected references");
    print_opt(os, "--locked-key-id <id>", "Keep only these locked keys [repeatable; default: all]");
    print_opt(os, "--no-locked-keys", "Keep no locked keys; independent of readable file selectors");
    print_opt(os, "--keep-seed-copies", "Retain live writable copies of seed chunks and external files");
    print_opt(os, "--keep-volume-copies", "Retain volume chunks for live external files");
    print_opt(os, "--threshold <ratio>", "Dead-byte ratio threshold to compact a volume [default: 0.35]");
    print_opt(os, "--max-volumes <N>", "Max volumes to compact in a single pass [default: 3]");
    print_opt(os, "--tag <tag>", "Keep only files carrying this tag (encrypted shards require --key) [repeatable]");
    print_opt(os, "--exclude-tag <tag>", "Do not keep files carrying this tag (encrypted shards require --key) [repeatable]");
    print_opt(os, "--file-id <id>", "Zero-based FileId in this target version");
    print_opt(os, "--file <vpath>", "Keep specific virtual file path (encrypted shards require --key) [repeatable]");
    print_opt(os, "--keep-manifest <path>", "Protect all chunks referenced by an unmounted manifest [repeatable]");
    print_opt(os, "--key <id>:<secret>", "Envelope key to unlock file tables for selective GC [repeatable]");
    os << "\n";
    print_global_options(os, true);
}

void print_retain_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " retain --cdn <dir> [options]\n"
       << "Deterministic Mark-Verify-Sweep CDN cleanup rooted at release/*.json across all channels.\n\n"
       << "Options:\n";
    print_opt(os, "--cdn, --out <dir>", "CDN root directory containing pack/, manifest/, and patch/ [required]");
    print_opt(os, "--meta-dir <dir>", "Metadata directory holding release/ and md5/ [default: --cdn]");
    print_opt(os, "--verify-hash", "Stream-verify BLAKE3 hashes of all live objects (not just file size)");
    print_opt(os, "--apply", "Delete unreferenced objects (dry-run by default)");
    print_opt(os, "--json", "Emit structured JSON report");
    print_opt(os, "--verbose", "List live objects and per-file deletion reasons");
    os << "\n";
    print_global_options(os, true);
}

void print_verify_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " verify --manifest <path|ver> [options]\n"
       << "Read-only check that every pack volume referenced by a manifest exists and covers its byte ranges.\n\n"
       << "Options:\n";
    print_opt(os, "--manifest <path|ver>", "Manifest path or bare version number to verify [required]");
    print_opt(os, "--cdn, --out <dir>", "CDN root directory [default: inferred from --manifest]");
    print_opt(os, "--meta-dir <dir>", "Metadata directory for release_*.json (used to resolve bare version)");
    print_opt(os, "--channel <name>", "Channel name (used to resolve bare version in --manifest)");
    os << "\n";
    print_global_options(os, true);
}

void print_rebuild_index_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " rebuild-index --store <dir>\n"
       << "Rebuild local_index.bin by scanning vol_XXXX.dat 44-byte frame headers.\n\n"
       << "Options:\n";
    print_opt(os, "--store <dir>", "Local CAS store directory containing vol_*.dat [required]");
    os << "\n";
    print_global_options(os, false);
}

void print_scrub_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " scrub --store <dir> [options]\n"
       << "Scan writable vol_XXXX.dat volumes, evict corrupt chunks from local_index.bin, and preserve healthy data.\n"
       << "Unlocked ext/ files with damaged data or missing .auth.bin metadata may need re-download.\n\n"
       << "Options:\n";
    print_opt(os, "--store <dir>", "Local CAS store directory [required]");
    print_seed_help(os);
    print_opt(os, "--seed-dir <dir>", "Read-only seed store directory mounted underneath --store");
    print_opt(os, "--key <id>:<secret>", "Envelope key to unlock mounted files for ext/ verification [repeatable]");
    print_opt(os, "--json", "Emit structured JSON report");
    os << "\n";
    print_global_options(os, false);
}

void print_inspect_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " inspect --manifest <path> [options]\n"
       << "Inspect a CMNF manifest or CPAT patch file and decrypt accessible envelope shards.\n\n"
       << "Options:\n";
    print_opt(os, "--manifest <path>", "Path to a CMNF manifest or CPAT patch file [required]");
    print_opt(os, "--key <id>:<secret>", "Envelope key to decrypt and list files in matching shards [repeatable]");
    os << "\n";
    print_global_options(os, true);
}

void print_diff_dedup_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " diff-dedup --old <path> --new <path> [options]\n"
       << "Measure FastCDC chunk and byte reuse ratio between two build files or directories.\n\n"
       << "Options:\n";
    print_opt(os, "--old <path>", "Baseline (old) file or directory path [required]");
    print_opt(os, "--new <path>", "Target (new) file or directory path [required]");
    print_opt(os, "--min <bytes>", "FastCDC minimum chunk size [default: 32768]");
    print_opt(os, "--avg <bytes>", "FastCDC average chunk size [default: 131072]");
    print_opt(os, "--max <bytes>", "FastCDC maximum chunk size [default: 524288]");
    os << "\n";
    print_global_options(os, false);
}

void print_genkey_help(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " genkey <seed>\n"
       << "Derive a deterministic 32-byte hex key via BLAKE3 from the given seed string.\n\n"
       << "Arguments:\n";
    print_opt(os, "<seed>", "Input seed string hashed with BLAKE3 [required]");
    os << "\n";
    print_global_options(os, false);
}

bool print_command_help(const std::string& cmd, std::ostream& os, const char* prog) {
    if (cmd == "pack")               { print_pack_help(os, prog); return true; }
    if (cmd == "make-patch")         { print_make_patch_help(os, prog); return true; }
    if (cmd == "plan")               { print_plan_help(os, prog); return true; }
    if (cmd == "sync")               { print_sync_help(os, prog); return true; }
    if (cmd == "dump")               { print_dump_help(os, prog); return true; }
    if (cmd == "ls")                 { print_ls_help(os, prog); return true; }
    if (cmd == "activate")           { print_activate_help(os, prog); return true; }
    if (cmd == "gc")                 { print_gc_help(os, prog); return true; }
    if (cmd == "retain")             { print_retain_help(os, prog); return true; }
    if (cmd == "verify")             { print_verify_help(os, prog); return true; }
    if (cmd == "rebuild-index")      { print_rebuild_index_help(os, prog); return true; }
    if (cmd == "scrub")              { print_scrub_help(os, prog); return true; }
    if (cmd == "inspect")            { print_inspect_help(os, prog); return true; }
    if (cmd == "diff-dedup")         { print_diff_dedup_help(os, prog); return true; }
    if (cmd == "genkey")             { print_genkey_help(os, prog); return true; }
    return false;
}

bool has_help_flag(int argc, char** argv) {
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            return true;
        }
    }
    return false;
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
void collect_release_refs(const casvfs::Manifest& manifest, ReleaseRefs& out);
bool stream_blake3_file(const std::string& path, casvfs::Hash32& out_hash, uint64_t& out_size,
                        std::string& err);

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
        case casvfs::VolumeStore::CommitFailure::InvalidTarget:
            std::cerr << "the target manifest or patch chain could not be resolved" << '\n';
            break;
        case casvfs::VolumeStore::CommitFailure::CryptoOrCodec:
            std::cerr << "a chunk could not be decrypted or decompressed for external output" << '\n';
            break;
        case casvfs::VolumeStore::CommitFailure::ExternalWrite:
            std::cerr << "cannot write external materialized file";
            if (why.sys_errno != 0) {
                std::cerr << " (errno " << why.sys_errno << ')';
            }
            std::cerr << '\n';
            break;
        case casvfs::VolumeStore::CommitFailure::None:
            std::cerr << "unknown error" << '\n';
            break;
    }
}

// Each completed batch is durable. On retry the plan skips chunks already committed.
class ChunkBatchCommitter {
public:
    ChunkBatchCommitter(casvfs::CasVfs& vfs, const casvfs::ReleaseTarget& target,
                        const casvfs::ExternalRule& rule, size_t threshold)
        : vfs_(vfs), target_(target), rule_(rule), threshold_(threshold) {}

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
        const bool ok = rule_.empty() ? vfs_.commit_downloaded_chunks(pending_, true, &why)
            : vfs_.commit_downloaded_chunks_for_target(target_, pending_, rule_, true, &why);
        if (!ok) {
            explain_commit_failure(why, "the downloaded chunks");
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
    const casvfs::ReleaseTarget&                         target_;
    const casvfs::ExternalRule&                          rule_;
    size_t                                               threshold_;
    std::vector<casvfs::VolumeStore::PendingChunk>        pending_;
    uint64_t                                             pending_bytes_ = 0;
    uint64_t                                             committed_chunks_ = 0;
    uint64_t                                             committed_bytes_ = 0;
};

bool read_pack_digests(const std::string& path, std::unordered_map<std::string, std::string>& out) {
    std::ifstream in(casvfs::fsutf8::path_from_utf8(path), std::ios::binary);
    std::string line;
    size_t number = 0;
    while (std::getline(in, line)) {
        ++number;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const auto tab = line.find('\t');
        if (tab == std::string::npos || tab == 0 || tab + 1 == line.size() ||
            !out.emplace(line.substr(tab + 1), line.substr(0, tab)).second) {
            std::cerr << "Invalid or duplicate digest at " << path << ":" << number << "\n";
            return false;
        }
    }
    if (in.eof() && !in.bad()) return true;
    std::cerr << "Cannot read digests: " << path << "\n";
    return false;
}

bool parse_key_list(const std::string& text, std::map<uint32_t, uint32_t>& ranks) {
    size_t start = 0;
    for (;;) {
        const auto end = text.find(',', start);
        uint32_t id;
        if (!parse_u32(text.substr(start, end - start), id) || id == casvfs::kPlainKeyId ||
            !ranks.emplace(id, static_cast<uint32_t>(ranks.size())).second) {
            std::cerr << "Expected a list of distinct key IDs: " << text << "\n";
            return false;
        }
        if (end == std::string::npos) return true;
        start = end + 1;
    }
}

int cmd_pack(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_pack_help(std::cout, argv[0]);
        return 0;
    }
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
    std::string channel;
    bool has_version = false;
    bool pack_only = false;
    bool custom_tag = false, custom_tail = false, custom_compact = false;
    std::string key_order, carry_locked, source_digests, previous_digests;
    bool release_flags = false;
    uint32_t prev_version = 0;
    bool has_salt = false;
    std::string file_list_path;
    // Tag selection applied to the file list: only the entries whose tags match are packed.
    file_list::TagFilter tag_filter{};

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto need_val = [&]() -> const char* {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << a << "\n";
                return nullptr;
            }
            return argv[++i];
        };
        if (a == "--no-patch" || a.rfind("--patch", 0) == 0 || a == "--no-patch-rollup" ||
            a == "--allow-salt-change" || a == "--reuse-same-version") release_flags = true;
        if (a == "--pack-only") {
            pack_only = true;
        } else if (a == "--reuse-manifest" || a == "--pool-manifest") {
            const char* v = need_val(); if (!v) return 1;
            auto& sources = a == "--reuse-manifest" ? opts.previous_manifests : opts.shared_pool_manifests;
            if (!load_manifest_or_explain(v, sources.emplace_back())) return 1;
        } else if (a == "--source-digests" || a == "--previous-digests") {
            const char* v = need_val(); if (!v || !*v) return 1;
            (a == "--source-digests" ? source_digests : previous_digests) = v;
        } else if (a == "--default-tag" || a == "--no-default-tag") {
            const char* v = a == "--default-tag" ? need_val() : "";
            if (!v) return 1;
            opts.default_tag = v;
            custom_tag = true;
        } else if (a == "--key-order" || a == "--carry-locked") {
            const char* v = need_val(); if (!v || !*v) return 1;
            (a == "--key-order" ? key_order : carry_locked) = v;
        } else if (a == "--append-to-tail") {
            const char* v = need_val(); if (!v) return 1;
            if (std::string(v) != "true" && std::string(v) != "false") {
                std::cerr << "--append-to-tail expects true or false\n";
                return 1;
            }
            custom_tail = true;
            opts.append_to_tail = std::string(v) == "true";
        } else if (a == "--allow-empty") {
            opts.allow_empty_input = true;
        } else if (a == "--in") {
            const char* v = need_val(); if (!v) return 1;
            opts.input_dirs.emplace_back(v);
        } else if (a == "--out") {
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
            if (!parse_u32(v, opts.version) || opts.version == 0) {
                std::cerr << "Invalid --version (expected an integer >= 1): " << v << "\n";
                return 1;
            }
            has_version = true;
        } else if (a == "--prev-version" || a.rfind("--prev-version=", 0) == 0) {
            std::string val;
            if (a == "--prev-version") {
                const char* v = need_val(); if (!v) return 1;
                val = v;
            } else {
                val = a.substr(15);
            }
            if (!parse_u32(val, prev_version) || prev_version == 0) {
                std::cerr << "Invalid --prev-version (expected an integer >= 1): " << val << "\n";
                return 1;
            }
            release_flags = true;
        } else if (a == "--salt-id") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.salt_id)) { std::cerr << "Invalid --salt-id: " << v << "\n"; return 1; }
        } else if (a == "--salt") {
            const char* v = need_val(); if (!v) return 1;
            std::string salt_hex, sec_err;
            if (!cli_cfg::resolve_secret(v, salt_hex, sec_err)) {
                std::cerr << "Invalid --salt: " << sec_err << "\n";
                return 1;
            }
            if (!casvfs::from_hex(salt_hex, opts.global_salt)) {
                std::cerr << "Invalid --salt (expected 64 hex, env:NAME, or file:PATH)\n";
                return 1;
            }
            has_salt = true;
        } else if (a == "--key") {
            const char* v = need_val(); if (!v) return 1;
            uint32_t kid = 0; casvfs::Key32 k{};
            std::string sec_err;
            if (!parse_key_arg(v, kid, k, &sec_err)) {
                std::cerr << "Invalid --key ("
                          << (sec_err.empty() ? "expected id:64hex|env:NAME|file:PATH" : sec_err)
                          << ")\n";
                return 1;
            }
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
            auto p1 = s.find(':');
            auto p2 = (p1 != std::string::npos) ? s.find(':', p1 + 1) : std::string::npos;
            if (p1 == std::string::npos || p2 == std::string::npos) {
                std::cerr << "Invalid --domain-rule (expected prefix:key_id:64hex_salt|env:NAME|file:PATH)\n";
                return 1;
            }
            casvfs::EnvelopeRule r{};
            r.path_prefix = s.substr(0, p1);
            if (!parse_u32(s.substr(p1 + 1, p2 - p1 - 1), r.key_id)) { std::cerr << "Invalid key_id in --domain-rule\n"; return 1; }
            r.use_domain_salt = true;
            std::string salt_hex, sec_err;
            if (!cli_cfg::resolve_secret(s.substr(p2 + 1), salt_hex, sec_err)) {
                std::cerr << "Invalid --domain-rule salt: " << sec_err << "\n";
                return 1;
            }
            if (!casvfs::from_hex(salt_hex, r.domain_salt)) { std::cerr << "Invalid domain salt hex\n"; return 1; }
            opts.rules.push_back(std::move(r));
        } else if (a == "--prev-pack-dir") {
            const char* v = need_val(); if (!v) return 1;
            opts.prev_pack_dir = v;
        } else if (a == "--compact-dead-ratio") {
            custom_compact = true;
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
        } else if (a == "--read-threads") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.read_threads)) {
                std::cerr << "Invalid --read-threads" << char(10);
                return 1;
            }
        } else if (a == "--min") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.min_size)) { std::cerr << "Invalid --min\n"; return 1; }
        } else if (a == "--avg") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.avg_size)) { std::cerr << "Invalid --avg\n"; return 1; }
        } else if (a == "--max") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.max_size)) { std::cerr << "Invalid --max\n"; return 1; }
        } else if (a == "--encryption") {
            const char* v = need_val(); if (!v) return 1;
            if (std::string(v) == "none") opts.enable_encryption = false;
            else if (std::string(v) == "chacha20-poly1305") opts.enable_encryption = true;
            else { std::cerr << "Invalid --encryption (expected chacha20-poly1305 or none)\n"; return 1; }
        } else if (a == "--store-paths") {
            const char* v = need_val(); if (!v) return 1;
            if (std::string(v) == "false") opts.store_paths = false;
            else if (std::string(v) == "true") opts.store_paths = true;
            else { std::cerr << "Invalid --store-paths (expected true or false)\n"; return 1; }
        } else if (a == "--export-file-index" || a == "--prev-file-index") {
            const char* v = need_val();
            if (!v || !*v) {
                std::cerr << a << " requires a nonempty path\n";
                return 1;
            }
            (a == "--export-file-index" ? opts.export_file_index : opts.previous_file_index) = v;
        } else if (a == "--compression") {
            const char* v = need_val(); if (!v) return 1;
            if (std::string(v) == "none") opts.enable_compression = false;
            else if (std::string(v) == "zstd") opts.enable_compression = true;
            else { std::cerr << "Invalid --compression (expected zstd or none)\n"; return 1; }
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
        } else if (const ArgOutcome co = consume_channel_option(argc, argv, i, channel);
                   co != ArgOutcome::not_mine) {
            if (co == ArgOutcome::bad_value) return 1;
        } else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, opts.path_layout);
                   lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    // A standalone pack can carry locked shards without any keys. build_pack
    // checks the key for each newly supplied file.
    if (opts.input_dirs.empty() || opts.output_dir.empty() || !has_version ||
        (opts.enable_encryption && (!has_salt || (!pack_only && opts.envelope_keys.empty())))) {
        std::cerr << "Missing required arguments (--in, --out, --version, and for encryption --salt and keys for new files)\n\n";
        print_pack_help(std::cerr, argv[0]);
        return 1;
    }

    std::string err;
    const casvfs::PathLayout base_layout = opts.path_layout;
    if (pack_only) {
        if (release_flags || !channel.empty() || !opts.meta_dir.empty()) {
            std::cerr << "--pack-only cannot use release options; use --reuse-manifest for history\n";
            return 1;
        }
        if ((!source_digests.empty() || !previous_digests.empty()) &&
            (opts.previous_manifests.empty() || previous_digests.empty() ||
             (source_digests.empty() && file_list_path.empty()))) {
            std::cerr << "Digest reuse requires --reuse-manifest, --previous-digests and "
                         "--source-digests or --file-list\n";
            return 1;
        }
        if (!custom_tag) opts.default_tag.clear();
        if (!custom_tail) opts.append_to_tail = false;
        if (!custom_compact) opts.compact_dead_ratio = 0;
        opts.allow_empty_input = true;
        if (key_order.empty()) key_order = "input";
        if (carry_locked.empty()) carry_locked = "none";
    } else {
        if (!opts.previous_manifests.empty() || !opts.shared_pool_manifests.empty() ||
            !source_digests.empty() || !previous_digests.empty()) {
            std::cerr << "Explicit manifest sources and digest files require --pack-only\n";
            return 1;
        }
        if (!casvfs::validate_layout(base_layout, err) ||
            !casvfs::apply_channel_to_layout(opts.path_layout, channel, err) ||
            !casvfs::validate_layout(opts.path_layout, err)) {
            std::cerr << "Invalid path layout or channel: " << err << "\n";
            return 1;
        }
    }
    if (key_order == "input") opts.key_order = {};
    else if (key_order == "numeric") opts.key_order = [](uint32_t id) { return id; };
    else if (!key_order.empty() && key_order != "legacy") {
        std::map<uint32_t, uint32_t> ranks;
        if (!parse_key_list(key_order, ranks)) return 1;
        opts.key_order = [ranks](uint32_t id) -> uint64_t {
            const auto it = ranks.find(id);
            return it == ranks.end() ? ranks.size() : it->second;
        };
    }
    if (carry_locked == "none") opts.carry_locked_key = {};
    else if (!carry_locked.empty() && carry_locked != "all") {
        std::map<uint32_t, uint32_t> allowed;
        if (!parse_key_list(carry_locked, allowed)) return 1;
        opts.carry_locked_key = [allowed](uint32_t id) { return allowed.count(id) != 0; };
    }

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
                opts.source_digests[entry.path] = entry.md5;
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

    if (!pack_only) {
        const bool has_prev_version = prev_version != 0;
        // Auto-discover THIS channel's existing releases (meta_dir first, then output_dir), enforce
        // the DAG leaf gate, and load the predecessor chain into opts.previous_manifests:
        //   - With --prev-version <P>: P must be > 0, < opts.version, and exist in this channel;
        //     loads P + its retained_versions ancestors (never mixing old opts.version into the chain).
        //   - Without --prev-version: defaults to max_ver (linear mode: rejects opts.version < max_ver).
        //   - In both modes: any downstream release depending on opts.version (or any corrupt release
        //     index in this channel) rejects the pack; overwriting an existing leaf still requires
        //     explicit --reuse-same-version.
        const std::string eff_meta = opts.meta_dir.empty() ? opts.output_dir : opts.meta_dir;
        const std::string ch_desc =
            channel.empty() ? std::string() : (" in channel '" + channel + "'");
        std::map<uint32_t, std::string> channel_releases;
        {
            std::string scan_err;
            if (!casvfs::detail::scan_channel_release_indexes(opts.meta_dir, opts.output_dir,
                                                              opts.path_layout, channel_releases,
                                                              scan_err)) {
                std::cerr << scan_err << "\n";
                return 1;
            }

            if (has_prev_version) {
                if (prev_version >= opts.version) {
                    std::cerr << "Invalid --prev-version " << prev_version << ch_desc
                              << ": must be strictly less than --version " << opts.version << "\n";
                    return 1;
                }
                if (channel_releases.find(prev_version) == channel_releases.end()) {
                    std::cerr << "Cannot pack v" << opts.version << ch_desc
                              << ": --prev-version v" << prev_version << " ("
                              << casvfs::release_rel_path(opts.path_layout, prev_version)
                              << ") does not exist in " << eff_meta << "\n";
                    return 1;
                }
            }

            {
                std::vector<uint32_t> dependents;
                std::string dep_err;
                if (!casvfs::detail::find_downstream_dependents(channel_releases, opts.version,
                                                                dependents, dep_err)) {
                    std::cerr << dep_err << "\n";
                    return 1;
                }
                if (!dependents.empty()) {
                    std::cerr << "Cannot pack v" << opts.version << ch_desc
                              << ": downstream release(s) "
                              << casvfs::detail::format_dependent_versions(dependents)
                              << " depend on it in " << eff_meta << ".\n"
                              << "Re-packing a referenced version would invalidate the patches and\n"
                              << "retention chains that descend from it.\n";
                    return 1;
                }
            }

            if (channel_releases.find(opts.version) != channel_releases.end() &&
                !opts.reuse_same_version) {
                std::cerr << "Cannot pack v" << opts.version << ch_desc << ": v" << opts.version
                          << " already exists in " << eff_meta << ".\n"
                          << "Pass --reuse-same-version to repack v" << opts.version
                          << " as a development checkpoint, or bump --version.\n";
                return 1;
            }

            if (has_prev_version) {
                const std::string& prev_rel_path = channel_releases.at(prev_version);
                casvfs::detail::ReleaseIndexData prev_idx{};
                std::string idx_err;
                if (!casvfs::detail::read_release_index(prev_rel_path, prev_idx, &idx_err)) {
                    std::cerr << "Cannot read previous release index " << prev_rel_path << ": "
                              << idx_err << "\n";
                    return 1;
                }
                if (prev_idx.version != prev_version) {
                    std::cerr << "Release index " << prev_rel_path << " declares version "
                              << prev_idx.version << ", expected " << prev_version << "\n";
                    return 1;
                }
                const std::string prev_manifest = casvfs::join_layout_path(
                    opts.output_dir,
                    casvfs::manifest_rel_path(opts.path_layout,
                                              casvfs::hash32_to_pack_hash16(prev_idx.manifest_blake3)));
                std::set<std::string> seen;
                if (!casvfs::load_previous_manifest_chain(prev_manifest, opts.previous_manifests, err,
                                                          opts.meta_dir, &seen, opts.path_layout)) {
                    std::cerr << err << "\n";
                    return 1;
                }
            } else if (!channel_releases.empty()) {
                const uint32_t max_ver = channel_releases.rbegin()->first;
                const std::string& max_rel_path = channel_releases.rbegin()->second;

                if (opts.version < max_ver) {
                    std::cerr << "Cannot pack v" << opts.version << ch_desc << ": v" << max_ver
                              << " already exists in " << eff_meta << " and is newer.\n"
                              << "Pass --prev-version <P> (with P < " << opts.version
                              << ") to pack a parallel branch or hotfix, or bump --version past v"
                              << max_ver << ".\n";
                    return 1;
                }

                casvfs::detail::ReleaseIndexData max_idx{};
                std::string idx_err;
                if (!casvfs::detail::read_release_index(max_rel_path, max_idx, &idx_err)) {
                    std::cerr << "Cannot read latest release index " << max_rel_path << ": "
                              << idx_err << "\n";
                    return 1;
                }
                if (max_idx.version != max_ver) {
                    std::cerr << "Release index " << max_rel_path << " declares version "
                              << max_idx.version << ", expected " << max_ver << "\n";
                    return 1;
                }
                const std::string max_manifest = casvfs::join_layout_path(
                    opts.output_dir,
                    casvfs::manifest_rel_path(opts.path_layout,
                                              casvfs::hash32_to_pack_hash16(max_idx.manifest_blake3)));
                std::set<std::string> seen;
                if (!casvfs::load_previous_manifest_chain(max_manifest, opts.previous_manifests, err,
                                                          opts.meta_dir, &seen, opts.path_layout)) {
                    std::cerr << err << "\n";
                    return 1;
                }
            }
        }

        // Populate the read-only CAS dedup pool (`opts.shared_pool_manifests`) with:
        //   1. THIS channel's existing releases NOT in `opts.previous_manifests` (prior same-version
        //      manifest when reparenting/repacking with explicit --prev-version, plus sibling branches);
        //   2. OTHER channels' latest releases (when `base_layout.release` contains `<channel>`).
        // Strictly read-only: never pollutes patch chains, base_version, or retained_versions.
        {
            std::set<casvfs::Hash32> loaded_pool_hashes;
            auto try_load_pool_manifest = [&](const std::string& rel_full, uint32_t expected_ver,
                                              const casvfs::PathLayout& man_layout,
                                              const char* kind_label) {
                casvfs::detail::ReleaseIndexData idx{};
                std::string idx_err;
                if (!casvfs::detail::read_release_index(rel_full, idx, &idx_err) ||
                    idx.version != expected_ver) {
                    std::cerr << "warning: skipping unreadable " << kind_label << " release "
                              << rel_full << " for shared CAS pool"
                              << (idx_err.empty() ? "" : (": " + idx_err)) << "\n";
                    return;
                }
                if (!loaded_pool_hashes.insert(idx.manifest_blake3).second) return;

                const std::string man_rel = casvfs::manifest_rel_path(
                    man_layout, casvfs::hash32_to_pack_hash16(idx.manifest_blake3));
                const std::string man_full = casvfs::join_layout_path(opts.output_dir, man_rel);
                std::error_code man_ec;
                if (!fs::is_regular_file(casvfs::fsutf8::path_from_utf8(man_full), man_ec) || man_ec) {
                    std::cerr << "warning: " << kind_label
                              << " manifest missing on disk, skipping for shared pool: " << man_full
                              << "\n";
                    return;
                }
                casvfs::Hash32 got_hash{};
                uint64_t got_size = 0;
                std::string hash_err;
                if (!stream_blake3_file(man_full, got_hash, got_size, hash_err) ||
                    got_size != idx.manifest_bytes || got_hash != idx.manifest_blake3) {
                    std::cerr << "warning: " << kind_label
                              << " manifest BLAKE3 mismatch, skipping for shared pool: " << man_full
                              << "\n";
                    return;
                }
                casvfs::Manifest sm{};
                if (!casvfs::load_manifest_file(man_full, sm)) {
                    std::cerr << "warning: cannot deserialize " << kind_label
                              << " manifest, skipping for shared pool: " << man_full << "\n";
                    return;
                }
                opts.shared_pool_manifests.push_back(std::move(sm));
            };

            // 1. Same-channel releases outside opts.previous_manifests (old opts.version first, then
            //    sibling branches newest-first).
            if (!channel_releases.empty()) {
                std::set<uint32_t> prev_versions;
                for (const auto& pm : opts.previous_manifests) {
                    prev_versions.insert(pm.version);
                }
                const auto self_it = channel_releases.find(opts.version);
                if (self_it != channel_releases.end() && prev_versions.count(opts.version) == 0) {
                    try_load_pool_manifest(self_it->second, self_it->first, opts.path_layout,
                                           "previous same-version");
                }
                for (auto it = channel_releases.rbegin(); it != channel_releases.rend(); ++it) {
                    if (it->first == opts.version) continue;
                    if (prev_versions.count(it->first) != 0) continue;
                    try_load_pool_manifest(it->second, it->first, opts.path_layout, "sibling-branch");
                }
            }

            // 2. Other channels' latest active releases.
            if (casvfs::detail::template_has_placeholder(base_layout.release, "channel")) {
                std::map<std::string, std::map<uint32_t, std::string>> other_releases;
                std::vector<std::string> scan_dirs;
                if (!opts.meta_dir.empty()) scan_dirs.push_back(opts.meta_dir);
                if (opts.output_dir != opts.meta_dir) scan_dirs.push_back(opts.output_dir);

                for (const std::string& rdir : scan_dirs) {
                    std::vector<casvfs::ChannelScannedFile> found;
                    std::string scan_err;
                    if (!casvfs::scan_layout_files_with_channels(rdir, base_layout.release, found,
                                                                 scan_err)) {
                        std::cerr << "warning: failed scanning sibling channels in " << rdir << ": "
                                  << scan_err << "\n";
                        continue;
                    }
                    for (const auto& entry : found) {
                        if (entry.channel == channel) continue;
                        const casvfs::PathLayout ch_layout =
                            casvfs::apply_channel_to_layout(base_layout, entry.channel);
                        uint32_t v = 0;
                        if (!casvfs::parse_release_rel_path(ch_layout, entry.rel, v)) continue;
                        other_releases[entry.channel].emplace(v, entry.full);
                    }
                }

                for (const auto& ch_kv : other_releases) {
                    if (ch_kv.second.empty()) continue;
                    const uint32_t latest_ver = ch_kv.second.rbegin()->first;
                    const std::string& rel_full = ch_kv.second.rbegin()->second;
                    try_load_pool_manifest(rel_full, latest_ver, base_layout, "sibling");
                }
            }
        }

        // Digests of the newest previous release of THIS channel, so an unchanged file can be carried
        // over instead of re-read. Missing or malformed is not an error: the sidecar only accelerates.
        if (!opts.source_digests.empty() && !opts.previous_manifests.empty()) {
            uint32_t newest_version = 0;
            for (const auto& pm : opts.previous_manifests) {
                if (!opts.reuse_same_version && pm.version == opts.version) continue;
                newest_version = std::max(newest_version, pm.version);
            }
            const auto release = channel_releases.find(newest_version);
            if (release != channel_releases.end()) {
                // A missing cache after an interrupted repack must not fall back to
                // another metadata root's digests for the same version number.
                const auto rel = casvfs::release_rel_path(opts.path_layout, newest_version);
                const std::string zst_rel = casvfs::md5_sidecar_rel_path(opts.path_layout, newest_version);
                std::string side;
                for (const auto& dir : {eff_meta, opts.output_dir}) {
                    if (casvfs::fsutf8::path_from_utf8(casvfs::join_layout_path(dir, rel)) !=
                        casvfs::fsutf8::path_from_utf8(release->second)) continue;
                    std::error_code sec;
                    const std::string zst_cand = casvfs::join_layout_path(dir, zst_rel);
                    if (fs::is_regular_file(casvfs::fsutf8::path_from_utf8(zst_cand), sec)) {
                        side = zst_cand;
                    }
                    break;
                }
                if (!side.empty()) {
                    const long loaded = casvfs::read_digest_sidecar(side, opts.previous_digests);
                    if (loaded < 0) {
                        std::cerr << "warning: digest sidecar is unreadable: " << side
                                  << " (packing every file in full)\n";
                        opts.previous_digests.clear();
                    } else if (loaded > 0) {
                        std::cout << "Previous digests: " << loaded << " from " << side << "\n";
                    }
                }
            }
        }
    } else if (!previous_digests.empty()) {
        if (!read_pack_digests(previous_digests, opts.previous_digests) ||
            (!source_digests.empty() && !read_pack_digests(source_digests, opts.source_digests))) return 1;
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
    const bool ingested = pack_only ? casvfs::build_pack(opts, rep, err)
                                    : casvfs::run_ingest(opts, rep, err);
    reporter.finish(); // close the in-place line before the summary
    if (!ingested) {
        std::cerr << "Pack failed: " << err << "\n";
        return 1;
    }

    std::cout << "Pack succeeded (codec=" << casvfs::active_codec_name() << ")\n";
    if (!channel.empty()) {
        std::cout << "  Channel:         " << channel << "\n";
    }
    if (!pack_only) std::cout << "  Release Index:   " << rep.release_index_path << "\n";
    std::cout << "  Manifest:        " << rep.manifest_path << "\n"
              << "  Pack Volumes:    " << rep.pack_paths.size()
              << " (sealed=" << rep.sealed_pack_count
              << ", tail=" << (rep.has_unsealed_tail ? "yes" : "no") << ")\n";
    for (size_t vi = 0; vi < rep.pack_paths.size(); ++vi) {
        std::cout << "    [" << vi << "] " << rep.pack_paths[vi] << "\n";
    }
    std::cout << "  Files:           " << rep.total_files << "\n";
    if (rep.overridden_files > 0) {
        std::cout << "  Overridden Files:" << rep.overridden_files << "\n";
    }
    std::cout << "  Raw Bytes:       " << rep.total_raw_bytes << "\n"
              << "  Total Chunks:    " << rep.total_chunks << "\n"
              << "  Raw Fallbacks:   " << rep.raw_fallback_chunks << "\n"
              << "  Pack Chunks:     " << rep.new_unique_chunks << "\n"
              << "  Pack Bytes:      " << rep.new_pack_bytes << "\n"
              << "  Reused Chunks:   " << rep.reused_chunks << "\n";
    if (rep.shared_pool_reused_chunks > 0) {
        std::cout << "  Shared Pool:     " << rep.shared_pool_reused_chunks
                  << " chunk(s) reused from shared CAS pool\n";
    }
    std::cout << "  Tail Carried:    " << rep.tail_carried_chunks << " chunks ("
              << rep.tail_carried_bytes << " B)\n"
              << "  Compacted:       " << rep.compacted_volumes << " vol(s), "
              << rep.compacted_chunks << " chunks (" << rep.compacted_bytes << " B)\n"
              << "  Content Hash:    " << casvfs::to_hex(rep.content_hash) << "\n"
              << "  Manifest:        " << rep.manifest_bytes << " bytes, blake3 "
              << casvfs::to_hex(rep.manifest_hash) << "\n";
    if (pack_only && rep.files_skipped) std::cout << "  Files Reused:    " << rep.files_skipped << "\n";
    if (!rep.patch_path.empty()) {
        std::cout << "  Patch:           " << rep.patch_path << " (" << rep.patch_bytes
                  << " bytes)\n";
    } else if (!pack_only && !opts.previous_manifests.empty()) {
        std::cout << "  Patch:           none\n";
    }
    if (!rep.rollup_patch_path.empty()) {
        std::cout << "  Roll-up Patch:   " << rep.rollup_patch_path << " ("
                  << rep.rollup_patch_bytes << " bytes, anchor=v" << rep.patch_anchor << ")\n";
    }
    if (!rep.release_patches.empty()) {
        std::cout << "  Patch Chain:     " << rep.release_patches.size() << " step(s) from v"
                  << rep.release_patches.front().from << " to v"
                  << rep.release_patches.back().to << "\n";
    }
    std::cout << "  Upload Files:    " << rep.upload_files.size() << "\n";
    for (const auto& uf : rep.upload_files) {
        std::cout << "    " << uf << "\n";
    }

    // Operational aid: a release is only usable while the pack volumes its manifest still
    // references are on the CDN, so print that set.
    const std::string refs_source = rep.manifest_path;
    if (!refs_source.empty()) {
        ReleaseRefs refs{};
        casvfs::Manifest published{};
        if (load_manifest_or_explain(refs_source, published)) {
            collect_release_refs(published, refs);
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
// make-patch: derive a keyless Sorted-CDC shard delta (CPAT fmt 4) from two CMNF fmt 13 releases
// ---------------------------------------------------------------------------
int cmd_make_patch(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_make_patch_help(std::cout, argv[0]);
        return 0;
    }
    casvfs::PatchBuildOptions opts{};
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
        } else if (a == "--max-shards") {
            const char* v = need("--max-shards");
            uint32_t n = 0;
            if (!v || !parse_u32(v, n)) {
                std::cerr << "Invalid --max-shards\n";
                return 1;
            }
            opts.max_shards = n;
        } else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, opts.path_layout);
                   lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    if (opts.from_manifest.empty() || opts.to_manifest.empty()) {
        std::cerr << "Missing required arguments (--from, --to)\n\n";
        print_make_patch_help(std::cerr, argv[0]);
        return 1;
    }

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

    std::cout << "Patch v" << rep.base_version << " -> v" << rep.target_version
              << " (p" << rep.patch_id << ", keyless CPAT fmt 4)\n"
              << "  shards total:    " << rep.shards_total << "\n"
              << "  shards reused:   " << rep.shards_reused << "\n"
              << "  shards changed:  " << rep.shards_changed << "\n";
    if (!rep.skipped_reason.empty()) {
        std::cout << "  skipped:         " << rep.skipped_reason << "\n";
        return 0;
    }
    std::cout << "  patch bytes:     " << rep.patch_bytes << " B\n"
              << "  Patch:           " << rep.patch_path << "\n";
    return 0;
}

// ---------------------------------------------------------------------------
// Release targets
// ---------------------------------------------------------------------------
//
// Seed choice belongs to the CLI. Preview operations never replace the startup manifest.

enum class SeedPolicy { Auto, Writable, Chunks };
enum class SeedAdoption { Skip, Preview, Install };
enum class Action { None, Activate, Mount, Persist, ActivatePersist };

struct SeedOptions {
    std::string seed_dir;
    SeedPolicy policy = SeedPolicy::Auto;

    ArgOutcome consume(int argc, char** argv, int& i) {
        const std::string a = argv[i];
        if (a != "--seed" && a != "--seed-dir" && a != "--seed-policy") return ArgOutcome::not_mine;
        if (i + 1 == argc || !*argv[i + 1]) {
            std::cerr << "Missing value for " << a << "\n";
            return ArgOutcome::bad_value;
        }
        const std::string v = argv[++i];
        if (a != "--seed-policy") seed_dir = v;
        else if (v == "auto") policy = SeedPolicy::Auto;
        else if (v == "writable") policy = SeedPolicy::Writable;
        else if (v == "chunks") policy = SeedPolicy::Chunks;
        else {
            std::cerr << "--seed-policy expects auto, writable or chunks\n";
            return ArgOutcome::bad_value;
        }
        return ArgOutcome::consumed;
    }

    casvfs::VfsConfig config(const std::string& store) const {
        casvfs::VfsConfig cfg{};
        cfg.storage_dir = store;
        cfg.seed_dir = seed_dir;
        cfg.seed_chunks_only = policy == SeedPolicy::Chunks;
        return cfg;
    }

    bool start(casvfs::CasVfs& vfs, SeedAdoption adoption) const {
        std::string why;
        if (!vfs.init(&why)) {
            std::cerr << "Failed to initialize local store: " << why << "\n";
            return false;
        }
        if (adoption == SeedAdoption::Skip || seed_dir.empty() || policy != SeedPolicy::Auto) return true;
        // Mirror the original storefront policy. A fresh store already falls back to
        // the seed. Only replace an existing writable manifest on a takeover.
        std::error_code ec;
        const auto store = casvfs::fsutf8::path_from_utf8(vfs.store().root_dir());
        if (!fs::exists(store / "current_manifest.bin", ec) && !ec) return true;
        const auto name = casvfs::fsutf8::path_from_utf8(seed_dir) / "current_manifest.bin";
        if (!fs::exists(name, ec) && !ec) return true;
        const auto seed = vfs.seed_target();
        if (!seed.base.version) {
            std::cerr << "Cannot load seed manifest in " << seed_dir << "\n";
            return false;
        }
        if (seed.base.version <= vfs.current_version() && !vfs.seed_binding_changed()) return true;
        const bool ok = adoption == SeedAdoption::Install ? vfs.activate_target_persist(seed, &why)
                                                          : vfs.mount_target(seed, &why);
        if (ok) return true;
        std::cerr << "Cannot select seed: " << why << "\n";
        return false;
    }
};

struct TargetArgs : SeedOptions {
    Action action = Action::None;
    bool allow_locked = false;
    bool from_seed = false;
    casvfs::ExternalRule external{};
    // sync only: draw the download in progress. A first install is tens of gigabytes, which is a
    // long time to spend looking at nothing.
    bool show_progress = false;
    std::string                                     store_dir;
    std::string                                     cdn_dir;
    std::string                                     meta_dir;
    std::string                                     channel;
    std::string                                     manifest_path;
    std::vector<std::string>                        patch_paths;
    casvfs::SyncFilter                              filter{};
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    casvfs::SyncPlanOptions                         plan_opts{};
    casvfs::PathLayout                              path_layout{};

    bool has_target() const { return from_seed || !manifest_path.empty() || !patch_paths.empty(); }

    bool validate() {
        if (from_seed && (seed_dir.empty() || !manifest_path.empty())) {
            std::cerr << "--from-seed requires --seed and excludes --manifest\n";
            return false;
        }
        if (external.storage == casvfs::ExternalStorage::Both && external.empty()) {
            std::cerr << "--storage both needs --external-path-glob or --external-tag-glob\n";
            return false;
        }
        std::string err;
        if (!casvfs::validate_layout(path_layout, err) ||
            !casvfs::apply_channel_to_layout(path_layout, channel, err) ||
            !casvfs::validate_layout(path_layout, err)) {
            std::cerr << "Invalid path layout or channel: " << err << "\n";
            return false;
        }
        return true;
    }

    bool open(casvfs::CasVfs& vfs, SeedAdoption adoption = SeedAdoption::Preview) const {
        // A patch without an explicit base still needs the same view as plan.
        // Neither one-sided mode should install a seed as a side effect.
        if (action == Action::Mount || action == Action::Persist) adoption = SeedAdoption::Preview;
        if (from_seed || (adoption == SeedAdoption::Preview && !manifest_path.empty()))
            adoption = SeedAdoption::Skip;
        if (!store_dir.empty() && !start(vfs, adoption)) return false;
        for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);
        return true;
    }

    bool load_target(const casvfs::CasVfs& vfs, casvfs::ReleaseTarget& target) const {
        if (from_seed) target = vfs.seed_target();
        else if (manifest_path.empty()) target = vfs.current_target();
        else if (!load_manifest_arg(manifest_path, cdn_dir, meta_dir, path_layout, target.base)) return false;
        if (!target.base.version) {
            std::cerr << (from_seed ? "No readable seed manifest\n" : "No mounted release\n");
            return false;
        }
        for (const auto& path : patch_paths) {
            casvfs::PatchManifest patch{};
            if (!casvfs::load_patch_manifest_file(path, patch)) {
                std::cerr << "Cannot read patch " << path << "\n";
                return false;
            }
            if (patch.base_version != target.tip_version()) {
                std::cerr << "Broken chain: " << path << " applies to v" << patch.base_version
                          << " but the chain is at v" << target.tip_version() << "\n";
                return false;
            }
            target.patches.push_back(std::move(patch));
        }
        return true;
    }

    bool apply(casvfs::CasVfs& vfs, const casvfs::ReleaseTarget& target, std::string& why) const {
        if (!allow_locked) {
            const auto ids = vfs.key_ids();
            casvfs::Manifest tip;
            if (!target.patches.empty() && !target.resolve_merged(tip, &why)) return false;
            const auto& shards = target.patches.empty() ? target.base.shards : tip.shards;
            if (!shards.empty() && std::none_of(shards.begin(), shards.end(), [&](const auto& sh) {
                    return sh.key_id == casvfs::kPlainKeyId || std::binary_search(ids.begin(), ids.end(), sh.key_id);
                })) {
                why = "no usable envelope key; pass --key or --allow-locked";
                return false;
            }
        }
        switch (action) {
            case Action::Mount: return vfs.mount_target(target, &why);
            case Action::Persist: return vfs.persist_target(target, &why);
            case Action::ActivatePersist: return vfs.activate_target_persist(target, &why);
            case Action::Activate: return vfs.activate_target(target, &why);
            case Action::None: return true;
        }
        return false;
    }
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

    const std::string cmd = argv[1];
    const bool sync = cmd == "sync";
    const bool download = sync || cmd == "plan";
    const bool activate = cmd == "activate";
    const auto seed = out.consume(argc, argv, i);
    if (seed != ArgOutcome::not_mine) return seed;

    // --tag / --exclude-tag first: they have their own names and accept both spellings, so they
    // do not fit the plain `a == "--x"` chain below.
    {
        const ArgOutcome tag = download || activate ? consume_tag_option(argc, argv, i, out.filter)
                                                    : ArgOutcome::not_mine;
        if (tag != ArgOutcome::not_mine) return tag;
    }
    {
        const ArgOutcome co = consume_channel_option(argc, argv, i, out.channel);
        if (co != ArgOutcome::not_mine) return co;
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
    } else if (a == "--cdn" || (activate && a == "--out")) {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.cdn_dir = v;
    } else if (a == "--meta-dir") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.meta_dir = v;
    } else if (a == "--from-seed") {
        out.from_seed = true;
    } else if ((sync || activate) && a == "--allow-locked") {
        out.allow_locked = true;
    } else if ((sync && a == "--activate") || ((sync || activate) &&
               (a == "--mount-only" || a == "--persist-only" || a == "--activate-persist"))) {
        const auto action = a == "--mount-only" ? Action::Mount :
                            a == "--persist-only" ? Action::Persist :
                            a == "--activate-persist" ? Action::ActivatePersist : Action::Activate;
        if (out.action != Action::None && out.action != action) {
            std::cerr << "Conflicting activation modes\n";
            return ArgOutcome::bad_value;
        }
        out.action = action;
    } else if (sync && a == "--progress") {
        out.show_progress = true;
    } else if ((download || activate) && a == "--select-none") {
        out.filter = {};
        out.filter.explicit_selection = true;
    } else if (download && a == "--storage") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        const std::string mode = v;
        if (mode == "auto") out.external.storage = casvfs::ExternalStorage::Auto;
        else if (mode == "volume") out.external.storage = casvfs::ExternalStorage::VolumeOnly;
        else if (mode == "both") out.external.storage = casvfs::ExternalStorage::Both;
        else {
            std::cerr << "--storage expects auto, volume or both\n";
            return ArgOutcome::bad_value;
        }
    } else if (download && (a == "--external-path-glob" || a == "--external-tag-glob")) {
        const char* v = value(); if (!v || !*v) return ArgOutcome::bad_value;
        (a == "--external-path-glob" ? out.external.path_globs : out.external.tag_globs).emplace_back(v);
    } else if (a == "--manifest") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.manifest_path = v;
    } else if (a == "--patch") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.patch_paths.emplace_back(v);
    } else if ((download || activate) && a == "--locked-key-id") {
        const char* v = value();
        uint32_t id;
        if (!v || !parse_u32(v, id) || id == casvfs::kPlainKeyId) {
            std::cerr << "Invalid --locked-key-id\n";
            return ArgOutcome::bad_value;
        }
        out.filter.locked_key_ids.push_back(id);
    } else if ((download || activate) && a == "--file-id") {
        const char* v = value();
        uint32_t id;
        if (!parse_file_id(v, id)) return ArgOutcome::bad_value;
        out.filter.file_ids.push_back(id);
    } else if ((download || activate) && a == "--file") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        out.filter.virtual_paths.emplace_back(v);
    } else if (a == "--key") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        uint32_t kid = 0;
        casvfs::Key32 k{};
        std::string sec_err;
        if (!parse_key_arg(v, kid, k, &sec_err)) {
            std::cerr << "Invalid --key ("
                      << (sec_err.empty() ? "expected id:64hex|env:NAME|file:PATH" : sec_err)
                      << ")\n";
            return ArgOutcome::bad_value;
        }
        out.keys.emplace_back(kid, k);
    } else if (download && a == "--max-gap") {
        const char* v = value(); if (!v) return ArgOutcome::bad_value;
        if (!parse_u64(v, out.plan_opts.max_gap_bytes)) {
            std::cerr << "Invalid --max-gap\n";
            return ArgOutcome::bad_value;
        }
    } else if (download && a == "--max-range") {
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
    if (has_help_flag(argc, argv)) {
        print_plan_help(std::cout, argv[0]);
        return 0;
    }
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
    if (targs.store_dir.empty() || !targs.has_target()) {
        std::cerr << "Missing required arguments (--store and a target)\n\n";
        print_plan_help(std::cerr, argv[0]);
        return 1;
    }
    if (!targs.validate()) return 1;
    const auto& store_dir = targs.store_dir;
    const auto& filter = targs.filter;
    casvfs::CasVfs vfs(targs.config(store_dir));
    casvfs::ReleaseTarget chain;
    if (!targs.open(vfs) || !targs.load_target(vfs, chain)) return 1;

    casvfs::CasVfs::UpdateSessionGuard update_session(vfs);
    if (!update_session) {
        std::cerr << "Failed to load local store index for planning\n";
        return 1;
    }
    std::string why;
    const auto missing = vfs.compute_missing_chunks_with_external_rule(chain, filter, targs.external, &why);
    if (!why.empty()) { std::cerr << "Cannot plan: " << why << "\n"; return 1; }
    const auto ranges = vfs.build_range_sync_plan_with_external_rule(
        chain, filter, targs.external, targs.plan_opts, &why);
    if (!why.empty()) { std::cerr << "Cannot plan: " << why << "\n"; return 1; }
    casvfs::Manifest tip;
    if (!chain.patches.empty() && !chain.resolve_merged(tip, &why)) {
        std::cerr << "Cannot resolve patches: " << why << "\n";
        return 1;
    }
    const auto& target = chain.patches.empty() ? chain.base : tip;

    uint64_t missing_bytes = 0;
    for (const auto& c : missing) missing_bytes += c.comp_len;
    uint64_t range_bytes = 0;
    for (const auto& r : ranges) range_bytes += (r.end_offset - r.start_offset + 1);
    const bool filtered = filter.has_selector();

    // A filtered plan can legitimately be empty, but the common cause is a filter that matched
    // nothing because the target's envelopes are not openable here.
    if (filtered && !filter.explicit_selection && filter.locked_key_ids.empty() && missing.empty()) {
        const auto key_ids = vfs.key_ids();
        bool target_openable = false;
        for (const auto& sh : target.shards) {
            if (sh.key_id == casvfs::kPlainKeyId || std::find(key_ids.begin(), key_ids.end(), sh.key_id) != key_ids.end()) {
                target_openable = true;
                break;
            }
        }
        if (!target_openable) {
            std::cerr << "warning: file and tag selectors can only match files of unlocked envelopes, and no\n"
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

    if (!chain.patches.empty()) {
        std::cout << "Patch chain v" << chain.base.version << " -> v" << chain.tip_version()
                  << " (" << chain.patches.size() << " patch(es))\n";
        for (const auto& p : chain.patches) {
            std::cout << "  p" << p.patch_id << ": v" << p.base_version << " -> v" << p.target_version
                      << ", " << p.new_shards.size() << "/" << p.target_shard_keys.size()
                      << " changed shard(s)\n";
        }
        std::cout << "  missing chunks:  " << missing.size() << "\n"
                  << "  data payload:    " << cli_progress::human_bytes(missing_bytes) << "\n"
                  << "  CDN read:        " << cli_progress::human_bytes(range_bytes) << "  in "
                  << ranges.size() << " range(s)\n";
        return 0;
    }
    std::cout << "Download Plan (target v" << target.version
              << ", local v" << vfs.current_version() << ")\n"
              << "  Local Store:          " << store_dir << " (" << vfs.indexed_chunk_count()
              << " chunks indexed)\n";
    if (!filter.tags.empty()) {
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
                        ? "see Missing Chunks for the selection"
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

struct DownloadStats {
    uint64_t ranges = 0;
    uint64_t fetched = 0;
    uint64_t chunks = 0;
    uint64_t payload = 0;
};

int download_target(casvfs::CasVfs& vfs, const TargetArgs& targs, const casvfs::ReleaseTarget& target,
                    uint32_t delay_ms, size_t flush_bytes, DownloadStats& stats) {
    ChunkBatchCommitter batcher(vfs, target, targs.external, flush_bytes);

    std::string plan_error;
    const auto ranges = vfs.build_range_sync_plan_with_external_rule(
        target, targs.filter, targs.external, targs.plan_opts, &plan_error);
    if (!plan_error.empty()) {
        std::cerr << "Cannot plan sync: " << plan_error << "\n";
        return 1;
    }
    uint64_t bytes_fetched_from_cdn = 0;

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
        const std::string ppath = cdn_pack_path(targs.cdn_dir, targs.path_layout, r.remote_pack_hash);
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
            if (!batcher.add(std::move(pc))) return 1;
        }
    }

    if (!batcher.flush()) {
        if (progress) progress->finish();
        return 1;
    }
    if (progress) progress->finish();

    // A matching file may already be in local volumes, or have no chunks at all.
    if (!targs.external.empty()) {
        casvfs::VolumeStore::CommitError error{};
        if (!vfs.materialize_external_files(target, targs.filter, targs.external, &error)) {
            explain_commit_failure(error, "local external files");
            return 1;
        }
    }
    stats.ranges += ranges.size();
    stats.fetched += bytes_fetched_from_cdn;
    stats.chunks += batcher.committed_chunks();
    stats.payload += batcher.committed_bytes();
    return 0;
}

int cmd_sync(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_sync_help(std::cout, argv[0]);
        return 0;
    }
    TargetArgs targs{};
    uint64_t max_volume_size = casvfs::kDefaultMaxVolumeSize;
    // Artificial per-Range latency, so slow-link and crash/resume behaviour can be exercised
    // against a local pack file.
    uint32_t delay_ms = 0;
    bool prepare_seed = false;
    size_t flush_bytes = 64u << 20;

    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        const ArgOutcome outcome = parse_target_option(argc, argv, i, targs);
        if (outcome == ArgOutcome::bad_value) return 1;
        if (outcome == ArgOutcome::consumed) continue;
        if (a == "--prepare-seed") {
            prepare_seed = true;
        } else if (a == "--flush-bytes") {
            uint64_t bytes;
            if (i + 1 == argc || !parse_u64(argv[++i], bytes) ||
                bytes == 0 || bytes > std::numeric_limits<size_t>::max()) {
                std::cerr << "Invalid --flush-bytes\n";
                return 1;
            }
            flush_bytes = static_cast<size_t>(bytes);
        } else if (a == "--max-vol") {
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
    const auto& store_dir = targs.store_dir;
    const auto& cdn_dir = targs.cdn_dir;
    if (store_dir.empty() || cdn_dir.empty() || !targs.has_target()) {
        std::cerr << "Missing required arguments (--store, --cdn and a target)\n\n";
        print_sync_help(std::cerr, argv[0]);
        return 1;
    }
    if (!targs.validate()) return 1;
    if (prepare_seed) {
        if (!targs.seed_dir.empty() || !targs.patch_paths.empty() ||
            (targs.action != Action::None && targs.action != Action::Activate)) {
            std::cerr << "--prepare-seed needs a standalone --manifest without --seed or --patch\n";
            return 1;
        }
        targs.action = Action::Activate;
    }
    if (targs.allow_locked && targs.action == Action::None && targs.patch_paths.empty()) {
        std::cerr << "--allow-locked requires an activation mode\n";
        return 1;
    }
    auto cfg = targs.config(store_dir);
    cfg.max_volume_size = max_volume_size;
    casvfs::CasVfs vfs(cfg);
    casvfs::ReleaseTarget target;
    if (!targs.open(vfs, SeedAdoption::Install) || !targs.load_target(vfs, target)) return 1;
    if (!target.patches.empty() && targs.action == Action::None) targs.action = Action::Mount;
    casvfs::CasVfs::UpdateSessionGuard update_session(vfs);
    if (!update_session) {
        std::cerr << "Failed to load local store index for sync\n";
        return 1;
    }

    const bool first_install = vfs.current_version() == 0;
    const auto sync_started = std::chrono::steady_clock::now();
    DownloadStats stats;
    // Legacy --activate persists the explicit base and overlays patches only in this process.
    // Fetch the base first so that, after restart, even files replaced by the patch still read.
    if (targs.action == Action::Activate && !targs.manifest_path.empty() && !target.patches.empty()) {
        auto patches = std::move(target.patches);
        target.patches.clear();
        if (download_target(vfs, targs, target, delay_ms, flush_bytes, stats)) return 1;
        target.patches = std::move(patches);
    }
    if (download_target(vfs, targs, target, delay_ms, flush_bytes, stats)) return 1;
    if (prepare_seed && !vfs.store().prepare_seed_index()) {
        std::cerr << "Failed to persist sorted seed index in " << store_dir << "\n";
        return 1;
    }
    std::string why;
    bool applied = false;
    if (targs.action != Action::None) {
        applied = targs.apply(vfs, target, why);
        if (!applied) {
            std::cerr << "Downloaded, but not mounted: " << why << "\n";
            if (prepare_seed || !target.patches.empty() || targs.action != Action::Activate) return 1;
        } else if (prepare_seed) {
            std::cout << "Seed prepared in " << store_dir << "\n";
        }
    }
    if (!target.patches.empty()) {
        std::cout << "Patch chain v" << target.base.version << " -> v" << target.tip_version()
                  << " (" << target.patches.size() << " patch(es), " << stats.fetched
                  << " B fetched)\n";
    }

    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - sync_started).count();

    // Said explicitly, because "Sync succeeded" alone suggests the new version is being served.
    const std::string mode =
        applied && targs.action == Action::Persist ? "downloaded and persisted for next startup"
        : applied && targs.action == Action::Mount ? "downloaded and mounted for this process only"
        : applied ? "downloaded and activated"
        : first_install ? "downloaded (nothing is mounted yet; run activate to switch)"
                        : "downloaded (the mounted version is unchanged until you activate)";

    std::cout << "Sync succeeded (manifest v"
              << target.tip_version() << ")\n"
              << "  Ranges Fetched:        " << stats.ranges << " (" << stats.fetched << " B read from local CDN)\n"
              << "  Chunks Committed:      " << stats.chunks << " ("
              << stats.payload << " B stored)\n"
              << "  Data Chunks:           " << stats.chunks << " (" << stats.payload
              << " B stored)\n"
              << "  Total Indexed Chunks:  " << vfs.indexed_chunk_count() << "\n"
              << "  Mode:                  " << mode << "\n"
              << "  Active Version:        v" << vfs.current_version() << "\n"
              << "  Unlocked Files:        " << vfs.unlocked_file_count() << "\n";
    if (delay_ms > 0) {
        std::cout << "  Simulated Latency:     " << delay_ms << " ms/range x " << stats.ranges
                  << " (transfer took " << elapsed_ms << " ms)\n";
    }
    return 0;
}

int cmd_dump(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_dump_help(std::cout, argv[0]);
        return 0;
    }
    TargetArgs args{};
    std::string vpath;
    uint32_t id = casvfs::kInvalidFileId;
    std::string out_path;
    for (int i = 2; i < argc; ++i) {
        const auto outcome = parse_target_option(argc, argv, i, args);
        if (outcome == ArgOutcome::bad_value) return 1;
        if (outcome == ArgOutcome::consumed) continue;
        std::string a = argv[i];
        auto need_val = [&]() -> const char* {
            if (i + 1 >= argc) { std::cerr << "Missing value for " << a << "\n"; return nullptr; }
            return argv[++i];
        };
        if (a == "--file") {
            const char* v = need_val(); if (!v) return 1;
            vpath = v;
        } else if (a == "--file-id") {
            const char* v = need_val();
            if (!parse_file_id(v, id)) return 1;
        } else if (a == "--out") {
            const char* v = need_val(); if (!v) return 1;
            out_path = v;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            return 1;
        }
    }

    if (args.store_dir.empty() || (vpath.empty() == (id == casvfs::kInvalidFileId)) || out_path.empty()) {
        std::cerr << "Expected --store, exactly one of --file / --file-id, and --out\n\n";
        print_dump_help(std::cerr, argv[0]);
        return 1;
    }

    if (!args.validate()) return 1;
    casvfs::CasVfs vfs(args.config(args.store_dir));
    if (!args.open(vfs)) return 1;
    if (args.has_target()) {
        casvfs::ReleaseTarget target;
        if (!args.load_target(vfs, target)) return 1;
        std::string why;
        if (!vfs.mount_target(target, &why)) {
            std::cerr << "Cannot mount for extraction: " << why << "\n";
            return 1;
        }
    }

    const casvfs::FileRef file = vpath.empty() ? casvfs::FileRef(id) : casvfs::FileRef(vpath);
    if (vpath.empty()) vpath = "FileId " + std::to_string(id);
    auto h = vfs.open(file);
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

    if (!vfs.extract_to_file(file, out_path)) {
        std::cerr << "Failed to dump file (read/decrypt/integrity/IO error): " << vpath << "\n";
        return 1;
    }

    std::cout << "Dumped \"" << vpath << "\" -> " << out_path
              << " (" << h->entry->raw_size << " B, " << h->entry->chunks.size()
              << " chunks)" << '\n';
    return 0;
}

int cmd_ls(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_ls_help(std::cout, argv[0]);
        return 0;
    }
    TargetArgs args{};
    std::string tag_filter;
    bool has_tag = false, show_status = false, seed_status = false, details = false;
    for (int i = 2; i < argc; ++i) {
        const auto outcome = parse_target_option(argc, argv, i, args);
        if (outcome == ArgOutcome::bad_value) return 1;
        if (outcome == ArgOutcome::consumed) continue;
        const std::string a = argv[i];
        if (a == "--tag" && i + 1 < argc) { tag_filter = argv[++i]; has_tag = true; }
        else if (a == "--status") show_status = true;
        else if (a == "--seed-status") seed_status = true;
        else if (a == "--details") details = true;
        else {
            std::cerr << "Unknown option for ls: " << a << "\n";
            return 1;
        }
    }
    if (has_tag && tag_filter.empty()) {
        std::cerr << "--tag cannot be empty\n";
        return 1;
    }
    const auto& store_dir = args.store_dir;
    if (store_dir.empty() && (args.manifest_path.empty() || show_status || !args.seed_dir.empty())) {
        std::cerr << "Missing --store (optional only for offline --manifest listings)\n";
        print_ls_help(std::cerr, argv[0]);
        return 1;
    }
    if (seed_status && args.seed_dir.empty()) {
        std::cerr << "--seed-status requires --seed\n";
        return 1;
    }
    if (!args.validate()) return 1;
    casvfs::CasVfs vfs(args.config(store_dir));
    if (!args.open(vfs, seed_status ? SeedAdoption::Skip : SeedAdoption::Preview)) return 1;
    if (seed_status) {
        std::cout << "Seed version: v" << vfs.seed_target().base.version
                  << "\nSeed binding changed: " << (vfs.seed_binding_changed() ? "yes" : "no") << "\n";
    }
    if (args.has_target() || (details && vfs.current_version())) {
        casvfs::ReleaseTarget target;
        if (!args.load_target(vfs, target)) return 1;
        std::string why;
        if (show_status && args.has_target() && !vfs.mount_target(target, &why)) {
            std::cerr << "Cannot mount for status: " << why << "\n";
            return 1;
        }
        std::vector<casvfs::CasVfs::TargetEntry> files;
        if (!vfs.merge_target(target, files, &why)) {
            std::cerr << "Cannot enumerate target: " << why << "\n";
            return 1;
        }
        std::cout << "Target v" << target.tip_version() << "\n";
        for (const auto& f : files) {
            const auto& e = f.entry;
            if (has_tag && std::find(e.tags.begin(), e.tags.end(), tag_filter) == e.tags.end()) continue;
            std::cout << "  #" << e.file_id << " key=" << f.key_id << " bytes=" << e.raw_size
                      << " tags=[";
            for (size_t i = 0; i < e.tags.size(); ++i)
                std::cout << (i ? "," : "") << std::quoted(e.tags[i]);
            std::cout << "]";
            if (!e.virtual_path.empty()) std::cout << " " << e.virtual_path;
            if (show_status) {
                const auto missing = vfs.file_missing_bytes(e.file_id);
                if (missing) std::cout << " [MISSING " << missing << " B]";
                else std::cout << " [READY]";
            }
            std::cout << "\n";
        }
        return 0;
    }
    const auto files = has_tag ? vfs.list_files_by_tag(tag_filter) : vfs.list_files();
    const auto ids = files.empty() ? vfs.list_file_ids(has_tag ? tag_filter : "") : std::vector<uint32_t>{};
    std::cout << "Store: " << store_dir << " (active v" << vfs.current_version()
              << ", indexed chunks=" << vfs.indexed_chunk_count()
              << ", " << (has_tag ? "listed" : "unlocked") << " files=" << (files.size() + ids.size())
              << ")\n";
    if (has_tag) std::cout << "  Tag filter:       " << tag_filter << "\n";

    for (size_t i = 0; i < files.size() + ids.size(); ++i) {
        const auto f = ids.empty() ? casvfs::FileRef(files[i]) : casvfs::FileRef(ids[i]);
        auto h = vfs.open(f);
        if (!h) continue; // lost a race with a key removal
        // No per-file digest to show any more (fmt 5): the chunk count is the useful
        // per-file figure, and the flags below say whether it is readable.
        std::cout << "  " << (ids.empty() ? files[i] : "#" + std::to_string(ids[i])) << "  (" << h->entry->raw_size << " B, "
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
    if (has_help_flag(argc, argv)) {
        print_activate_help(std::cout, argv[0]);
        return 0;
    }
    TargetArgs args{};
    for (int i = 2; i < argc; ++i) {
        const auto outcome = parse_target_option(argc, argv, i, args);
        if (outcome == ArgOutcome::bad_value) return 1;
        if (outcome == ArgOutcome::not_mine) {
            std::cerr << "Unknown option for activate: " << argv[i] << "\n";
            return 1;
        }
    }
    if (args.store_dir.empty() || !args.has_target()) {
        std::cerr << "Missing required arguments (--store and a target)\n\n";
        print_activate_help(std::cerr, argv[0]);
        return 1;
    }
    if (!args.validate()) return 1;
    if (args.action == Action::None) args.action = Action::Activate;
    casvfs::CasVfs vfs(args.config(args.store_dir));
    casvfs::ReleaseTarget target;
    if (!args.open(vfs) || !args.load_target(vfs, target)) return 1;
    const auto version = target.tip_version();
    std::string why;
    // The CLI checks readiness unless the caller explicitly selects no files.
    {
        casvfs::CasVfs::UpdateSessionGuard update_session(vfs);
        if (!update_session) {
            std::cerr << "Cannot activate v" << version << ": failed to load local store index.\n";
            return 1;
        }
        const auto missing = vfs.compute_missing_chunks(target, args.filter, &why);
        if (!why.empty()) {
            std::cerr << "Cannot activate v" << version << ": " << why << "\n";
            return 1;
        }
        if (!missing.empty()) {
            std::cerr << "Cannot activate v" << version << ": " << missing.size()
                      << " chunk(s) of " << (args.filter.has_selector()
                              ? "the files this filter wants" : "the release")
                      << " are missing.\n  Nothing was changed; re-run sync for this manifest to finish the download.\n";
            return 1;
        }
    }
    if (!args.apply(vfs, target, why)) {
        std::cerr << "Cannot activate v" << version << ": " << why << "\n";
        return 1;
    }
    if (args.action == Action::Persist) {
        std::cout << "Persisted manifest v" << version << " (current view v" << vfs.current_version() << ")\n";
    } else {
        std::cout << (args.action == Action::Mount ? "Temporarily mounted manifest v" : "Activated manifest v")
                  << version << " (unlocked files: " << vfs.unlocked_file_count() << ")\n";
    }
    return 0;
}

int cmd_gc(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_gc_help(std::cout, argv[0]);
        return 0;
    }
    std::string store_dir;
    SeedOptions seed;
    casvfs::GcOptions options{};
    double threshold = 0.35;
    uint32_t max_vols = 3;
    casvfs::SyncFilter keep_filter{};
    std::vector<std::string> keep_manifest_paths;
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    casvfs::PathLayout layout{};

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) store_dir = argv[++i];
        else if (const auto result = seed.consume(argc, argv, i); result != ArgOutcome::not_mine) {
            if (result == ArgOutcome::bad_value) return 1;
        } else if (a == "--keep-seed-copies") options.keep_seed_copies = true;
        else if (a == "--keep-volume-copies") options.keep_volume_copies = true;
        else if (a == "--no-files") keep_filter.explicit_selection = true;
        else if (a == "--no-locked-keys") options.select_locked_keys = true;
        else if (a == "--locked-key-id") {
            uint32_t id;
            if (i + 1 == argc || !parse_u32(argv[++i], id) || id == casvfs::kPlainKeyId) {
                std::cerr << "Invalid --locked-key-id\n";
                return 1;
            }
            keep_filter.locked_key_ids.push_back(id);
        } else if (a == "--threshold" && i + 1 < argc) {
            if (!parse_double(argv[++i], threshold)) { std::cerr << "Invalid --threshold\n"; return 1; }
        } else if (a == "--max-volumes" && i + 1 < argc) {
            if (!parse_u32(argv[++i], max_vols)) { std::cerr << "Invalid --max-volumes\n"; return 1; }
        } else if (const ArgOutcome tag = consume_tag_option(argc, argv, i, keep_filter);
                   tag != ArgOutcome::not_mine) {
            if (tag == ArgOutcome::bad_value) return 1;
        } else if (a == "--file" && i + 1 < argc) {
            keep_filter.virtual_paths.emplace_back(argv[++i]);
        } else if (a == "--file-id" && i + 1 < argc) {
            uint32_t id;
            if (!parse_file_id(argv[++i], id)) return 1;
            keep_filter.file_ids.push_back(id);
        } else if (a == "--keep-manifest" && i + 1 < argc) {
            keep_manifest_paths.emplace_back(argv[++i]);
        } else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0;
            casvfs::Key32 k{};
            std::string sec_err;
            if (!parse_key_arg(argv[++i], kid, k, &sec_err)) {
                std::cerr << "Invalid --key ("
                          << (sec_err.empty() ? "expected id:64hex|env:NAME|file:PATH" : sec_err)
                          << ")\n";
                return 1;
            }
            keys.emplace_back(kid, k);
        } else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, layout);
                   lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
        } else {
            std::cerr << "Unknown option for gc: " << a << "\n";
            return 1;
        }
    }
    if (store_dir.empty()) {
        std::cerr << "Missing required argument (--store)\n\n";
        print_gc_help(std::cerr, argv[0]);
        return 1;
    }

    const bool file_selectors = !keep_filter.tags.empty() || !keep_filter.exclude_tags.empty() ||
        !keep_filter.virtual_paths.empty() || !keep_filter.file_ids.empty();
    if ((options.select_locked_keys && !keep_filter.locked_key_ids.empty()) ||
        (keep_filter.explicit_selection && file_selectors)) {
        std::cerr << "Conflicting GC selectors for files or locked keys\n";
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

    casvfs::CasVfs vfs(seed.config(store_dir));
    if (!seed.start(vfs, SeedAdoption::Install)) return 1;
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);
    if (file_selectors && keys.empty() && vfs.unlocked_file_count() == 0) {
        std::cerr << "warning: file selectors only match readable files; pass --key to unlock files\n";
    }

    const auto s = vfs.run_gc(threshold, max_vols, keep_filter, extra, nullptr, options);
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
    if (has_help_flag(argc, argv)) {
        print_rebuild_index_help(std::cout, argv[0]);
        return 0;
    }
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
        std::cerr << "Missing required argument (--store)\n\n";
        print_rebuild_index_help(std::cerr, argv[0]);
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

int cmd_scrub(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_scrub_help(std::cout, argv[0]);
        return 0;
    }
    std::string store_dir;
    SeedOptions seed;
    std::vector<std::pair<uint32_t, casvfs::Key32>> keys;
    bool json_out = false;

    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--store" && i + 1 < argc) {
            store_dir = argv[++i];
        } else if (const auto result = seed.consume(argc, argv, i); result != ArgOutcome::not_mine) {
            if (result == ArgOutcome::bad_value) return 1;
        } else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0;
            casvfs::Key32 k{};
            std::string sec_err;
            if (!parse_key_arg(argv[++i], kid, k, &sec_err)) {
                std::cerr << "Invalid --key ("
                          << (sec_err.empty() ? "expected id:64hex|env:NAME|file:PATH" : sec_err)
                          << ")\n";
                return 1;
            }
            keys.emplace_back(kid, k);
        } else if (a == "--json") {
            json_out = true;
        } else {
            std::cerr << "Unknown option for scrub: " << a << "\n";
            return 1;
        }
    }
    if (store_dir.empty()) {
        std::cerr << "Missing required argument (--store)\n\n";
        print_scrub_help(std::cerr, argv[0]);
        return 1;
    }

    casvfs::CasVfs vfs(seed.config(store_dir));
    if (!seed.start(vfs, SeedAdoption::Install)) return 1;
    for (const auto& kv : keys) vfs.add_key(kv.first, kv.second);

    casvfs::ScrubStats stats{};
    if (!vfs.scrub_store(stats)) {
        std::cerr << "Failed to scrub local store: " << store_dir << "\n";
        return 1;
    }

    if (json_out) {
        std::cout << "{\n"
                  << "  \"volumes_scanned\": " << stats.volumes_scanned << ",\n"
                  << "  \"volumes_truncated\": " << stats.volumes_truncated << ",\n"
                  << "  \"chunks_checked\": " << stats.chunks_checked << ",\n"
                  << "  \"chunks_valid\": " << stats.chunks_valid << ",\n"
                  << "  \"chunks_corrupt\": " << stats.chunks_corrupt << ",\n"
                  << "  \"bytes_scanned\": " << stats.bytes_scanned << ",\n"
                  << "  \"bytes_corrupt\": " << stats.bytes_corrupt << ",\n"
                  << "  \"ext_files_removed\": " << stats.ext_files_removed << ",\n"
                  << "  \"indexed_chunks\": " << vfs.indexed_chunk_count() << "\n"
                  << "}\n";
    } else {
        std::cout << "Scrub completed:\n"
                  << "  Volumes Scanned:   " << stats.volumes_scanned << "\n"
                  << "  Volumes Truncated: " << stats.volumes_truncated << "\n"
                  << "  Chunks Checked:    " << stats.chunks_checked << "\n"
                  << "  Chunks Valid:      " << stats.chunks_valid << "\n"
                  << "  Chunks Corrupt:    " << stats.chunks_corrupt << "\n"
                  << "  Bytes Scanned:     " << stats.bytes_scanned << "\n"
                  << "  Bytes Corrupt:     " << stats.bytes_corrupt << "\n"
                  << "  Ext Files Removed: " << stats.ext_files_removed << "\n"
                  << "  Indexed Chunks:    " << vfs.indexed_chunk_count() << "\n";
    }
    return 0;
}

int cmd_inspect(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_inspect_help(std::cout, argv[0]);
        return 0;
    }
    std::string mpath;
    casvfs::Keyring kr;
    casvfs::PathLayout layout{};
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--manifest" && i + 1 < argc) mpath = argv[++i];
        else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0; casvfs::Key32 k{};
            std::string sec_err;
            if (!parse_key_arg(argv[++i], kid, k, &sec_err)) {
                std::cerr << "Invalid --key ("
                          << (sec_err.empty() ? "expected id:64hex|env:NAME|file:PATH" : sec_err)
                          << ")\n";
                return 1;
            }
            kr.set_key(kid, k);
        } else if (const ArgOutcome lo = consume_layout_option(argc, argv, i, layout);
                   lo != ArgOutcome::not_mine) {
            if (lo == ArgOutcome::bad_value) return 1;
        } else {
            std::cerr << "Unknown option for inspect: " << a << "\n";
            return 1;
        }
    }
    if (mpath.empty()) {
        std::cerr << "Missing required argument (--manifest)\n\n";
        print_inspect_help(std::cerr, argv[0]);
        return 1;
    }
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
                std::cout << "Patch v" << pm.base_version << " -> v" << pm.target_version
                          << " p" << pm.patch_id
                          << " (fmt_ver=" << fmt << ", salt_id=" << pm.salt_id << ")\n"
                          << "  base_manifest_blake3:   " << casvfs::to_hex(pm.base_manifest_blake3) << "\n"
                          << "  target_manifest_blake3: " << casvfs::to_hex(pm.target_manifest_blake3) << "\n"
                          << "  target_pack_table:      " << pm.target_pack_table.size() << "\n"
                          << "  target_shard_keys:      " << pm.target_shard_keys.size() << "\n"
                          << "  new_shards:             " << pm.new_shards.size() << "\n";
                for (size_t si = 0; si < pm.new_shards.size(); ++si) {
                    const auto& sh = pm.new_shards[si];
                    std::cout << "  NewShard[" << si << "] key_id=" << sh.key_id
                              << " shard_version=" << sh.shard_version
                              << " chunks=" << sh.download_plan.size()
                              << " plain_bytes=" << sh.plain_raw_len
                              << " cipher_bytes=" << sh.cipher_blob.size();
                    casvfs::Key32 k{};
                    if (!kr.get_key(sh.key_id, k)) {
                        std::cout << " [LOCKED]\n";
                    } else {
                        std::vector<casvfs::FileEntry> entries;
                        if (casvfs::open_shard(sh, k, entries)) {
                            std::cout << " [UNLOCKED: " << entries.size() << " files]\n";
                            for (const auto& fe : entries) {
                                std::cout << "    - " << (fe.virtual_path.empty() ? "#" + std::to_string(fe.file_id) : fe.virtual_path) << " (" << fe.raw_size
                                          << " B, " << fe.chunks.size() << " chunks)\n";
                            }
                        } else {
                            std::cout << " [DECRYPT FAILED]\n";
                        }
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
              << "  pack_table:            " << m.pack_table.size() << "\n"
              << "  shards:                " << m.shards.size() << "\n"
              << "  download_plan entries: " << m.total_plan_entries() << "\n";
    for (size_t si = 0; si < m.shards.size(); ++si) {
        const auto& sh = m.shards[si];
        std::cout << "  Shard[" << si << "] key_id=" << sh.key_id
                  << " shard_version=" << sh.shard_version
                  << " chunks=" << sh.download_plan.size()
                  << " plain_bytes=" << sh.plain_raw_len
                  << " cipher_bytes=" << sh.cipher_blob.size();
        casvfs::Key32 k{};
        if (kr.get_key(sh.key_id, k)) {
            std::vector<casvfs::FileEntry> entries;
            if (casvfs::open_shard(sh, k, entries)) {
                std::cout << " [UNLOCKED: " << entries.size() << " files]\n";
                for (const auto& fe : entries) {
                    std::cout << "    - " << (fe.virtual_path.empty() ? "#" + std::to_string(fe.file_id) : fe.virtual_path)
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
    if (has_help_flag(argc, argv)) {
        print_diff_dedup_help(std::cout, argv[0]);
        return 0;
    }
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
    if (old_p.empty() || new_p.empty()) {
        std::cerr << "Missing required arguments (--old, --new)\n\n";
        print_diff_dedup_help(std::cerr, argv[0]);
        return 1;
    }
    casvfs::DedupComparison cmp{};
    if (!casvfs::compare_fastcdc_reuse(old_p, new_p, cfg, cmp)) {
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

void collect_release_refs(const casvfs::Manifest& manifest, ReleaseRefs& out) {
    out.version = manifest.version;
    for (const auto& sh : manifest.shards) {
        for (const auto& dp : sh.download_plan) {
            if (dp.remote_pack_idx >= manifest.pack_table.size()) continue;
            const casvfs::PackHash16& key = manifest.pack_table[dp.remote_pack_idx].pack_hash;
            auto& need = out.packs[key];
            ++need.chunks;
            need.first = std::min<uint64_t>(need.first, dp.remote_offset);
            const uint64_t end =
                (dp.remote_offset > std::numeric_limits<uint64_t>::max() - dp.comp_len)
                    ? std::numeric_limits<uint64_t>::max()
                    : dp.remote_offset + dp.comp_len;
            need.end = std::max<uint64_t>(need.end, end);
        }
    }
}

bool stream_blake3_file(const std::string& path, casvfs::Hash32& out_hash, uint64_t& out_size,
                        std::string& err) {
    std::ifstream ifs(casvfs::fsutf8::path_from_utf8(path), std::ios::binary);
    if (!ifs) {
        err = "cannot open " + path;
        return false;
    }
    casvfs::Blake3Hasher hasher;
    std::vector<uint8_t> buf(256u * 1024u);
    uint64_t total = 0;
    while (ifs) {
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = ifs.gcount();
        if (got > 0) {
            hasher.update(buf.data(), static_cast<size_t>(got));
            total += static_cast<uint64_t>(got);
        }
    }
    if (ifs.bad()) {
        err = "I/O error while reading " + path;
        return false;
    }
    out_hash = hasher.finalize();
    out_size = total;
    return true;
}

using ChannelVersion = std::pair<std::string, uint32_t>;

std::string format_channel_version(const ChannelVersion& cv) {
    if (cv.first.empty()) return "v" + std::to_string(cv.second);
    return cv.first + "/v" + std::to_string(cv.second);
}

std::string format_channel_version_set(const std::set<ChannelVersion>& vers) {
    std::string out;
    for (const auto& cv : vers) {
        if (!out.empty()) out += ", ";
        out += format_channel_version(cv);
    }
    return out;
}

std::string format_version_set(const std::set<uint32_t>& vers) {
    std::string out;
    for (uint32_t v : vers) {
        if (!out.empty()) out += ", ";
        out += "v" + std::to_string(v);
    }
    return out;
}

// Deterministic Multi-Root Mark -> Verify -> Sweep CDN garbage collection rooted strictly at
// release/release_v*.json and release/<channel>/release_v*.json across ALL channels.
// Never uses mtime or wall-clock time. Any unreadable/corrupt release json or missing/truncated/
// hash-mismatched live object aborts immediately with non-zero status and deletes nothing.
int cmd_retain(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_retain_help(std::cout, argv[0]);
        return 0;
    }
    std::string cdn_dir;
    std::string meta_dir;
    bool verbose = false;
    bool apply = false;
    bool json_out = false;
    bool verify_hash = false;
    casvfs::PathLayout layout{};
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if ((a == "--cdn" || a == "--out") && i + 1 < argc) cdn_dir = argv[++i];
        else if (a == "--meta-dir" && i + 1 < argc) meta_dir = argv[++i];
        else if (a == "--verbose") verbose = true;
        else if (a == "--apply") apply = true;
        else if (a == "--json") json_out = true;
        else if (a == "--verify-hash") verify_hash = true;
        else if (a == "--channel" || a.rfind("--channel=", 0) == 0) {
            if (a == "--channel" && i + 1 < argc) ++i;
            std::cerr << "ERROR: retain does not accept --channel: pack/, manifest/, and patch/ "
                         "are shared across all channels, so retain must always scan all channels "
                         "globally to avoid deleting objects still referenced by another channel.\n";
            return 1;
        }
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
        std::cerr << "Missing required argument (--cdn)\n\n";
        print_retain_help(std::cerr, argv[0]);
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
    if (!fs::is_directory(casvfs::fsutf8::path_from_utf8(cdn_dir), ec) || ec) {
        std::cerr << "Not a directory: " << cdn_dir << "\n";
        return 1;
    }
    const std::string effective_meta_dir = meta_dir.empty() ? cdn_dir : meta_dir;
    if (!fs::is_directory(casvfs::fsutf8::path_from_utf8(effective_meta_dir), ec) || ec) {
        std::cerr << "Not a directory: " << effective_meta_dir << "\n";
        return 1;
    }

    // -------------------------------------------------------------------------
    // Phase 1: MARK - scan release/ root + all 1-level channel subdirs as joint GC roots.
    // -------------------------------------------------------------------------
    struct ReleaseFileOnDisk {
        std::string channel;
        uint32_t    version = 0;
        std::string rel;
        std::string full;
    };
    std::vector<ReleaseFileOnDisk> release_files;
    std::set<std::string> known_channels;
    {
        std::vector<casvfs::ChannelScannedFile> entries;
        std::string scan_err;
        if (!casvfs::scan_layout_files_with_channels(effective_meta_dir, layout.release, entries,
                                                     scan_err)) {
            std::cerr << scan_err << "; refusing to delete anything\n";
            return 1;
        }
        for (const auto& entry : entries) {
            const casvfs::PathLayout ch_layout =
                casvfs::apply_channel_to_layout(layout, entry.channel);
            uint32_t ver = 0;
            if (!casvfs::parse_release_rel_path(ch_layout, entry.rel, ver)) continue;
            known_channels.insert(entry.channel);
            release_files.push_back(ReleaseFileOnDisk{entry.channel, ver, entry.rel, entry.full});
        }
    }
    if (release_files.empty()) {
        std::cerr << "No release index matching '" << layout.release
                  << "' (or channel subdirectories) found in " << effective_meta_dir
                  << "; refusing to classify anything as deletable\n";
        return 1;
    }
    std::sort(release_files.begin(), release_files.end(),
              [](const ReleaseFileOnDisk& a, const ReleaseFileOnDisk& b) {
                  if (a.channel != b.channel) return a.channel < b.channel;
                  if (a.version != b.version) return a.version < b.version;
                  return a.rel < b.rel;
              });

    struct MarkedObject {
        uint64_t                 expected_bytes = 0;
        bool                     has_hash32     = false;
        casvfs::Hash32           expected_hash32{};
        std::set<ChannelVersion> versions;
    };

    std::set<ChannelVersion> live_channel_versions;
    std::set<uint32_t> live_versions;
    std::map<casvfs::PackHash16, MarkedObject> marked_manifests;
    std::map<casvfs::PackHash16, MarkedObject> marked_patches;
    std::map<casvfs::PackHash16, MarkedObject> marked_packs;

    auto mark_with_hash32 = [](std::map<casvfs::PackHash16, MarkedObject>& table,
                               const char* kind,
                               const ChannelVersion& cv,
                               uint64_t bytes,
                               const casvfs::Hash32& hash32,
                               std::string& err) -> bool {
        const casvfs::PackHash16 h16 = casvfs::hash32_to_pack_hash16(hash32);
        auto it = table.find(h16);
        if (it == table.end()) {
            MarkedObject obj{};
            obj.expected_bytes  = bytes;
            obj.has_hash32      = true;
            obj.expected_hash32 = hash32;
            obj.versions.insert(cv);
            table.emplace(h16, std::move(obj));
            return true;
        }
        if (it->second.expected_bytes != bytes || it->second.expected_hash32 != hash32) {
            err = std::string("conflicting metadata for ") + kind + " " +
                  casvfs::pack_hash_hex(h16) + " referenced by " + format_channel_version(cv);
            return false;
        }
        it->second.versions.insert(cv);
        return true;
    };

    auto mark_pack = [&](const casvfs::PackVolumeEntry& pv,
                         const std::set<ChannelVersion>& versions,
                         std::string& err) -> bool {
        auto it = marked_packs.find(pv.pack_hash);
        if (it == marked_packs.end()) {
            MarkedObject obj{};
            obj.expected_bytes = pv.byte_size;
            obj.has_hash32     = false;
            obj.versions       = versions;
            marked_packs.emplace(pv.pack_hash, std::move(obj));
            return true;
        }
        if (it->second.expected_bytes != pv.byte_size) {
            err = "conflicting byte_size for pack " + casvfs::pack_hash_hex(pv.pack_hash) +
                  " (" + std::to_string(it->second.expected_bytes) + " vs " +
                  std::to_string(pv.byte_size) + ")";
            return false;
        }
        it->second.versions.insert(versions.begin(), versions.end());
        return true;
    };

    for (const auto& rf : release_files) {
        const ChannelVersion cv{rf.channel, rf.version};
        const std::string tag = format_channel_version(cv);
        casvfs::detail::ReleaseIndexData idx{};
        std::string parse_err;
        if (!casvfs::detail::read_release_index(rf.full, idx, &parse_err)) {
            std::cerr << "ERROR [" << tag << "] corrupt release index " << rf.full
                      << ": " << parse_err << "\n"
                      << "retain ABORTED: refusing to delete any files\n";
            return 1;
        }
        if (idx.version != rf.version) {
            std::cerr << "ERROR [" << tag << "] release index " << rf.full
                      << " declares version " << idx.version << "\n"
                      << "retain ABORTED: refusing to delete any files\n";
            return 1;
        }
        live_channel_versions.insert(cv);
        live_versions.insert(rf.version);

        std::string mark_err;
        if (!mark_with_hash32(marked_manifests, "manifest", cv,
                              idx.manifest_bytes, idx.manifest_blake3, mark_err)) {
            std::cerr << "ERROR [" << tag << "] " << mark_err << "\n"
                      << "retain ABORTED: refusing to delete any files\n";
            return 1;
        }
        for (const auto& p : idx.patches) {
            if (!mark_with_hash32(marked_patches, "patch", cv,
                                  p.bytes, p.blake3, mark_err)) {
                std::cerr << "ERROR [" << tag << "] " << mark_err << "\n"
                          << "retain ABORTED: refusing to delete any files\n";
                return 1;
            }
        }
        for (const auto& r : idx.rollup_patches) {
            if (!mark_with_hash32(marked_patches, "rollup patch", cv,
                                  r.bytes, r.blake3, mark_err)) {
                std::cerr << "ERROR [" << tag << "] " << mark_err << "\n"
                          << "retain ABORTED: refusing to delete any files\n";
                return 1;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase 2: VERIFY (and expand manifest/patch -> pack references).
    // -------------------------------------------------------------------------
    std::vector<std::string> verify_errors;
    auto verify_object_file = [&](const char* kind,
                                  const std::string& full_path,
                                  const casvfs::PackHash16& expected_h16,
                                  const MarkedObject& obj) -> bool {
        std::error_code sec;
        if (!fs::is_regular_file(casvfs::fsutf8::path_from_utf8(full_path), sec) || sec) {
            verify_errors.push_back("MISSING " + std::string(kind) + " [" +
                                    format_channel_version_set(obj.versions) + "]: " + full_path);
            return false;
        }
        const uint64_t disk_size =
            static_cast<uint64_t>(fs::file_size(casvfs::fsutf8::path_from_utf8(full_path), sec));
        if (sec) {
            verify_errors.push_back("UNREADABLE " + std::string(kind) + " [" +
                                    format_channel_version_set(obj.versions) + "]: " + full_path +
                                    " (" + sec.message() + ")");
            return false;
        }
        if (disk_size != obj.expected_bytes) {
            verify_errors.push_back("SIZE MISMATCH " + std::string(kind) + " [" +
                                    format_channel_version_set(obj.versions) + "]: " + full_path +
                                    " (expected " + std::to_string(obj.expected_bytes) +
                                    " B, on disk " + std::to_string(disk_size) + " B)");
            return false;
        }
        if (verify_hash) {
            casvfs::Hash32 got_hash{};
            uint64_t hashed_size = 0;
            std::string hash_err;
            if (!stream_blake3_file(full_path, got_hash, hashed_size, hash_err)) {
                verify_errors.push_back("READ ERROR " + std::string(kind) + " [" +
                                        format_channel_version_set(obj.versions) + "]: " +
                                        hash_err);
                return false;
            }
            if (hashed_size != obj.expected_bytes) {
                verify_errors.push_back("SIZE MISMATCH " + std::string(kind) + " [" +
                                        format_channel_version_set(obj.versions) + "]: " +
                                        full_path);
                return false;
            }
            if (casvfs::hash32_to_pack_hash16(got_hash) != expected_h16) {
                verify_errors.push_back(
                    "HASH MISMATCH " + std::string(kind) + " [" +
                    format_channel_version_set(obj.versions) + "]: " + full_path +
                    " (filename hash " + casvfs::pack_hash_hex(expected_h16) + " != content " +
                    casvfs::pack_hash_hex(casvfs::hash32_to_pack_hash16(got_hash)) + ")");
                return false;
            }
            if (obj.has_hash32 && got_hash != obj.expected_hash32) {
                verify_errors.push_back("BLAKE3 MISMATCH " + std::string(kind) + " [" +
                                        format_channel_version_set(obj.versions) + "]: " +
                                        full_path + " (expected " +
                                        casvfs::to_hex(obj.expected_hash32) + ", got " +
                                        casvfs::to_hex(got_hash) + ")");
                return false;
            }
        }
        return true;
    };

    // 2a. Verify Manifests ("CMNF" fmt 13) and expand Manifest -> Pack references.
    for (const auto& kv : marked_manifests) {
        const std::string rel = casvfs::manifest_rel_path(layout, kv.first);
        const std::string full = casvfs::join_layout_path(cdn_dir, rel);
        if (!verify_object_file("manifest", full, kv.first, kv.second)) continue;

        casvfs::Manifest m{};
        if (!casvfs::load_manifest_file(full, m)) {
            verify_errors.push_back("CORRUPT manifest [" +
                                    format_channel_version_set(kv.second.versions) + "]: " + full);
            continue;
        }
        for (const auto& pv : m.pack_table) {
            std::string pack_err;
            if (!mark_pack(pv, kv.second.versions, pack_err)) {
                verify_errors.push_back("ERROR [" +
                                        format_channel_version_set(kv.second.versions) + "]: " +
                                        pack_err);
            }
        }
    }

    // 2b. Verify Patches ("CPAT" fmt 4) and expand Patch -> Pack references.
    for (const auto& kv : marked_patches) {
        const std::string rel = casvfs::patch_rel_path(layout, kv.first);
        const std::string full = casvfs::join_layout_path(cdn_dir, rel);
        if (!verify_object_file("patch", full, kv.first, kv.second)) continue;
        casvfs::PatchManifest pm{};
        if (!casvfs::load_patch_manifest_file(full, pm)) {
            verify_errors.push_back("CORRUPT patch [" +
                                    format_channel_version_set(kv.second.versions) + "]: " + full);
            continue;
        }
        for (const auto& pv : pm.target_pack_table) {
            std::string pack_err;
            if (!mark_pack(pv, kv.second.versions, pack_err)) {
                verify_errors.push_back("ERROR [" +
                                        format_channel_version_set(kv.second.versions) + "]: " +
                                        pack_err);
            }
        }
    }

    // 2c. Verify Pack volumes.
    for (const auto& kv : marked_packs) {
        const std::string rel = casvfs::pack_rel_path(layout, kv.first);
        const std::string full = casvfs::join_layout_path(cdn_dir, rel);
        verify_object_file("pack", full, kv.first, kv.second);
    }

    if (!verify_errors.empty()) {
        for (const auto& e : verify_errors) {
            std::cerr << "  " << e << "\n";
        }
        std::cerr << "retain ABORTED: " << verify_errors.size()
                  << " integrity error(s) found; no files were deleted\n";
        return 1;
    }

    const size_t verified_objects =
        marked_manifests.size() + marked_patches.size() + marked_packs.size();

    // -------------------------------------------------------------------------
    // Phase 3: SWEEP - classify strictly matching files not in the live set.
    // -------------------------------------------------------------------------
    struct SweepEntry {
        std::string rel;
        std::string full;
        uint64_t    bytes = 0;
        std::string reason;
        // Which root this file lives under. --meta-dir can point somewhere other than --cdn, and
        // only the cdn ones belong in an object-storage delete batch; without this a CI script
        // reading --json would send build records and md5 sidecars to the bucket as well.
        const char* scope = "cdn";
    };
    std::vector<SweepEntry> deletable;
    std::set<std::string> seen_deletable_full;
    std::set<std::string> ignored_strays;

    auto is_any_known_layout_rel = [&](const std::string& rel) -> bool {
        casvfs::PackHash16 h{};
        uint32_t v = 0;
        if (casvfs::parse_pack_rel_path(layout, rel, h) ||
            casvfs::parse_manifest_rel_path(layout, rel, h) ||
            casvfs::parse_patch_rel_path(layout, rel, h) ||
            casvfs::parse_release_rel_path(layout, rel, v) ||
            casvfs::parse_md5_sidecar_rel_path(layout, rel, v)) {
            return true;
        }
        for (const std::string& ch : known_channels) {
            if (ch.empty()) continue;
            const casvfs::PathLayout ch_layout = casvfs::apply_channel_to_layout(layout, ch);
            if (casvfs::parse_release_rel_path(ch_layout, rel, v) ||
                casvfs::parse_md5_sidecar_rel_path(ch_layout, rel, v)) {
                return true;
            }
        }
        return false;
    };

    std::map<casvfs::PackHash16, std::set<uint32_t>> orphan_pack_versions;

    auto stat_bytes = [](const std::string& full_path) -> uint64_t {
        std::error_code sec;
        const uint64_t sz =
            static_cast<uint64_t>(fs::file_size(casvfs::fsutf8::path_from_utf8(full_path), sec));
        return sec ? 0ull : sz;
    };

    // 3a. Orphaned Manifests under cdn_dir.
    {
        std::vector<std::pair<std::string, std::string>> entries;
        std::string scan_err;
        if (!casvfs::scan_layout_files(cdn_dir, layout.manifest, entries, scan_err)) {
            std::cerr << scan_err << "; refusing to delete anything\n";
            return 1;
        }
        for (const auto& kv : entries) {
            casvfs::PackHash16 h{};
            if (!casvfs::parse_manifest_rel_path(layout, kv.first, h)) {
                if (!is_any_known_layout_rel(kv.first)) ignored_strays.insert(kv.first);
                continue;
            }
            if (marked_manifests.find(h) != marked_manifests.end()) continue;
            if (!seen_deletable_full.insert(kv.second).second) continue;
            std::string reason = "unreferenced manifest";
            if (verbose) {
                casvfs::Manifest om{};
                if (casvfs::load_manifest_file(kv.second, om)) {
                    for (const auto& pv : om.pack_table) {
                        orphan_pack_versions[pv.pack_hash].insert(om.version);
                    }
                    if (live_versions.count(om.version) == 0) {
                        reason = casvfs::release_rel_path(layout, om.version) +
                                 " absent (v" + std::to_string(om.version) + " manifest)";
                    } else {
                        reason = "superseded v" + std::to_string(om.version) + " manifest";
                    }
                }
            }
            deletable.push_back(SweepEntry{kv.first, kv.second, stat_bytes(kv.second),
                                           std::move(reason)});
        }
    }

    // 3b. Orphaned patches under cdn_dir.
    {
        std::vector<std::pair<std::string, std::string>> entries;
        std::string scan_err;
        if (!casvfs::scan_layout_files(cdn_dir, layout.patch, entries, scan_err)) {
            std::cerr << scan_err << "; refusing to delete anything\n";
            return 1;
        }
        for (const auto& kv : entries) {
            casvfs::PackHash16 h{};
            if (!casvfs::parse_patch_rel_path(layout, kv.first, h)) {
                if (!is_any_known_layout_rel(kv.first)) ignored_strays.insert(kv.first);
                continue;
            }
            if (marked_patches.find(h) != marked_patches.end()) continue;
            if (!seen_deletable_full.insert(kv.second).second) continue;
            std::string reason = "unreferenced patch";
            if (verbose) {
                casvfs::PatchManifest op{};
                if (casvfs::load_patch_manifest_file(kv.second, op)) {
                    if (live_versions.count(op.target_version) == 0) {
                        reason = casvfs::release_rel_path(layout, op.target_version) +
                                 " absent (patch v" + std::to_string(op.base_version) + "->v" +
                                 std::to_string(op.target_version) + ")";
                    } else {
                        reason = "superseded patch v" + std::to_string(op.base_version) + "->v" +
                                 std::to_string(op.target_version);
                    }
                }
            }
            deletable.push_back(SweepEntry{kv.first, kv.second, stat_bytes(kv.second),
                                           std::move(reason)});
        }
    }

    // 3c. Orphaned packs under cdn_dir.
    {
        std::vector<std::pair<std::string, std::string>> entries;
        std::string scan_err;
        if (!casvfs::scan_layout_files(cdn_dir, layout.pack, entries, scan_err)) {
            std::cerr << scan_err << "; refusing to delete anything\n";
            return 1;
        }
        for (const auto& kv : entries) {
            casvfs::PackHash16 h{};
            if (!casvfs::parse_pack_rel_path(layout, kv.first, h)) {
                if (!is_any_known_layout_rel(kv.first)) ignored_strays.insert(kv.first);
                continue;
            }
            if (marked_packs.find(h) != marked_packs.end()) continue;
            if (!seen_deletable_full.insert(kv.second).second) continue;
            std::string reason = "unreferenced pack";
            if (verbose) {
                const auto oit = orphan_pack_versions.find(h);
                if (oit != orphan_pack_versions.end() && !oit->second.empty()) {
                    bool all_pruned = true;
                    for (uint32_t v : oit->second) {
                        if (live_versions.count(v) != 0) all_pruned = false;
                    }
                    if (all_pruned) {
                        const uint32_t first_v = *oit->second.begin();
                        reason = casvfs::release_rel_path(layout, first_v) +
                                 " absent (referenced only by orphaned " +
                                 format_version_set(oit->second) + " manifest)";
                    } else {
                        reason = "referenced only by superseded " +
                                 format_version_set(oit->second) + " manifest";
                    }
                }
            }
            deletable.push_back(SweepEntry{kv.first, kv.second, stat_bytes(kv.second),
                                           std::move(reason)});
        }
    }

    // 3d. Orphaned md5 sidecars under effective_meta_dir (root + all channel subdirs).
    {
        std::vector<casvfs::ChannelScannedFile> entries;
        std::string scan_err;
        if (!casvfs::scan_layout_files_with_channels(effective_meta_dir, layout.md5, entries,
                                                     scan_err)) {
            std::cerr << scan_err << "; refusing to delete anything\n";
            return 1;
        }
        for (const auto& entry : entries) {
            const casvfs::PathLayout ch_layout =
                casvfs::apply_channel_to_layout(layout, entry.channel);
            uint32_t ver = 0;
            if (!casvfs::parse_md5_sidecar_rel_path(ch_layout, entry.rel, ver)) continue;
            if (live_channel_versions.count(ChannelVersion{entry.channel, ver}) != 0) continue;
            if (!seen_deletable_full.insert(entry.full).second) continue;
            const std::string reason = casvfs::release_rel_path(ch_layout, ver) + " absent";
            deletable.push_back(
                SweepEntry{entry.rel, entry.full, stat_bytes(entry.full), reason, "meta"});
        }
    }

    std::sort(deletable.begin(), deletable.end(),
              [](const SweepEntry& a, const SweepEntry& b) {
                  if (a.rel != b.rel) return a.rel < b.rel;
                  return a.full < b.full;
              });

    uint64_t deletable_bytes = 0;
    for (const auto& d : deletable) deletable_bytes += d.bytes;

    uint64_t reclaimed_bytes = 0;
    bool had_unlink_error = false;
    if (apply) {
        for (const auto& d : deletable) {
            std::error_code rm_ec;
            if (fs::remove(casvfs::fsutf8::path_from_utf8(d.full), rm_ec) && !rm_ec) {
                reclaimed_bytes += d.bytes;
            } else {
                std::cerr << "ERROR deleting " << d.full << ": "
                          << (rm_ec ? rm_ec.message() : "remove returned false") << "\n";
                had_unlink_error = true;
            }
        }
    }

    if (json_out) {
        std::cout << "{\n"
                  << "  \"applied\": " << (apply ? "true" : "false") << ",\n"
                  << "  \"verify_hash\": " << (verify_hash ? "true" : "false") << ",\n"
                  << "  \"checked_releases\": " << release_files.size() << ",\n"
                  << "  \"verified_objects\": " << verified_objects << ",\n"
                  << "  \"deletable_files\": [";
        for (size_t i = 0; i < deletable.size(); ++i) {
            std::cout << (i == 0 ? "\n" : ",\n")
                      << "    { \"path\": \""
                      << casvfs::detail::json_escape(deletable[i].rel)
                      << "\", \"bytes\": " << deletable[i].bytes
                      << ", \"scope\": \"" << deletable[i].scope << "\" }";
        }
        std::cout << (deletable.empty() ? "]" : "\n  ]") << ",\n"
                  << "  \"deletable_bytes\": " << deletable_bytes << ",\n"
                  << "  \"reclaimed_bytes\": " << reclaimed_bytes << "\n"
                  << "}\n";
        return had_unlink_error ? 1 : 0;
    }

    std::cout << "Checked releases: " << release_files.size()
              << "  (" << format_channel_version_set(live_channel_versions) << ")\n"
              << "Verified objects: " << verified_objects
              << "  (manifests=" << marked_manifests.size()
              << ", patches=" << marked_patches.size()
              << ", packs=" << marked_packs.size()
              << (verify_hash ? ", blake3=OK" : "") << ")\n\n";

    if (verbose) {
        std::cout << "Live objects:\n";
        for (const auto& kv : marked_manifests) {
            std::cout << "  " << casvfs::manifest_rel_path(layout, kv.first)
                      << "   used by " << format_channel_version_set(kv.second.versions)
                      << "  " << cli_progress::human_bytes(kv.second.expected_bytes) << "\n";
        }
        for (const auto& kv : marked_patches) {
            std::cout << "  " << casvfs::patch_rel_path(layout, kv.first)
                      << "   used by " << format_channel_version_set(kv.second.versions)
                      << "  " << cli_progress::human_bytes(kv.second.expected_bytes) << "\n";
        }
        for (const auto& kv : marked_packs) {
            std::cout << "  " << casvfs::pack_rel_path(layout, kv.first)
                      << "   used by " << format_channel_version_set(kv.second.versions)
                      << "  " << cli_progress::human_bytes(kv.second.expected_bytes) << "\n";
        }
        std::cout << "\n";
    }

    std::cout << (apply ? "Deleted" : "Deletable") << " unreferenced files ("
              << deletable.size() << ", " << cli_progress::human_bytes(deletable_bytes) << "):\n";
    if (deletable.empty()) {
        std::cout << "  (none)\n";
    } else {
        for (const auto& d : deletable) {
            std::cout << "  " << d.rel;
            if (verbose) {
                std::cout << "  " << cli_progress::human_bytes(d.bytes)
                          << "  [" << d.reason << "]";
            }
            std::cout << "\n";
        }
    }
    if (!ignored_strays.empty()) {
        std::cout << "\nIgnored non-matching files (" << ignored_strays.size()
                  << ", left untouched):\n";
        for (const auto& s : ignored_strays) {
            std::cout << "  " << s << "\n";
        }
    }
    if (apply) {
        std::cout << "\nReclaimed: " << cli_progress::human_bytes(reclaimed_bytes) << "\n";
    }
    return had_unlink_error ? 1 : 0;
}

// Confirms that every pack volume a manifest references exists and covers the byte ranges it
// claims. This is the release gate: the same problem discovered by a client shows up here
// as "Failed to open ... pack" instead.
int cmd_verify(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_verify_help(std::cout, argv[0]);
        return 0;
    }
    std::string manifest_path;
    std::string cdn_dir;
    std::string meta_dir;
    std::string channel;
    casvfs::PathLayout layout{};
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "--manifest") && i + 1 < argc) manifest_path = argv[++i];
        else if ((a == "--cdn" || a == "--out") && i + 1 < argc) cdn_dir = argv[++i];
        else if (a == "--meta-dir" && i + 1 < argc) meta_dir = argv[++i];
        else if (const ArgOutcome co = consume_channel_option(argc, argv, i, channel);
                 co != ArgOutcome::not_mine) {
            if (co == ArgOutcome::bad_value) return 1;
        }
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
        std::cerr << "Missing required argument (--manifest)\n\n";
        print_verify_help(std::cerr, argv[0]);
        return 1;
    }
    {
        std::string layout_err;
        if (!casvfs::validate_layout(layout, layout_err)) {
            std::cerr << "Invalid path layout: " << layout_err << "\n";
            return 1;
        }
        if (!casvfs::apply_channel_to_layout(layout, channel, layout_err)) {
            std::cerr << "Invalid channel: " << layout_err << "\n";
            return 1;
        }
        if (!casvfs::validate_layout(layout, layout_err)) {
            std::cerr << "Invalid path layout: " << layout_err << "\n";
            return 1;
        }
    }
    uint32_t bare_ver = 0;
    if (cdn_dir.empty() && !parse_u32(manifest_path, bare_ver)) {
        cdn_dir = casvfs::infer_root_from_manifest_path(layout, manifest_path);
    }
    casvfs::Manifest manifest{};
    if (!load_manifest_arg(manifest_path, cdn_dir, meta_dir, layout, manifest)) return 1;
    if (cdn_dir.empty()) cdn_dir = meta_dir;
    ReleaseRefs refs{};
    collect_release_refs(manifest, refs);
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

int cmd_genkey(int argc, char** argv) {
    if (has_help_flag(argc, argv)) {
        print_genkey_help(std::cout, argv[0]);
        return 0;
    }
    if (argc < 3) {
        std::cerr << "Missing required argument (<seed>)\n\n";
        print_genkey_help(std::cerr, argv[0]);
        return 1;
    }
    const auto h = casvfs::blake3_hash(
        reinterpret_cast<const uint8_t*>(argv[2]), std::strlen(argv[2]));
    std::cout << casvfs::to_hex(h) << "\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    // Every path in this program is UTF-8 from here on: on Windows main() receives the ANSI
    // code page, which the library cannot decode back into the path the user typed.
    cli_utf8::Args args = cli_utf8::from_process(argc, argv);
    argc = args.argc();
    argv = args.argv();
    auto flush_all = []() {
        std::cout.flush();
        std::cerr.flush();
        std::fflush(stdout);
        std::fflush(stderr);
    };

    // Expand any `@file` response-file arguments in-place before command dispatch so every command
    // sees plain CLI flags with zero config-specific code.
    std::vector<std::string> expanded_storage;
    std::string expand_err;
    if (!cli_cfg::expand(argc, argv, expanded_storage, expand_err)) {
        std::cerr << "Args file error: " << expand_err << "\n";
        flush_all();
        return 1;
    }

    std::vector<char*> expanded_argv;
    expanded_argv.reserve(expanded_storage.size() + 1);
    for (auto& s : expanded_storage) expanded_argv.push_back(const_cast<char*>(s.c_str()));
    expanded_argv.push_back(nullptr);
    argc = static_cast<int>(expanded_storage.size());
    argv = expanded_argv.data();

    if (argc < 2) {
        print_top_help(std::cerr, argv[0]);
        flush_all();
        return 1;
    }

    // Every branch below records into `rc` instead of returning, so the streams can be flushed
    // once on the way out.
    //
    // That flush is not decoration. The C and C++ runtimes flush their streams at exit, but a host
    // reading this process's redirected output can observe the child gone and the file still short
    // - which is what a lost capture looked like: an exit status of 0 paired with an empty or
    // truncated file. Flushing here, before main returns, closes the window from this side.
    std::string cmd = argv[1];
    int rc = 0;
    if (cmd == "--help" || cmd == "-h") {
        print_top_help(std::cout, argv[0]);
        rc = 0;
    } else if (cmd == "help") {
        if (argc < 3 || std::strcmp(argv[2], "--help") == 0 || std::strcmp(argv[2], "-h") == 0) {
            print_top_help(std::cout, argv[0]);
            rc = 0;
        } else if (print_command_help(argv[2], std::cout, argv[0])) {
            rc = 0;
        } else {
            std::cerr << "Unknown command: " << argv[2] << "\n\n";
            print_top_help(std::cerr, argv[0]);
            rc = 1;
        }
    }
    else if (cmd == "pack")          rc = cmd_pack(argc, argv);
    else if (cmd == "make-patch")    rc = cmd_make_patch(argc, argv);
    else if (cmd == "plan")          rc = cmd_plan(argc, argv);
    else if (cmd == "sync")          rc = cmd_sync(argc, argv);
    else if (cmd == "dump")          rc = cmd_dump(argc, argv);
    else if (cmd == "ls")            rc = cmd_ls(argc, argv);
    else if (cmd == "activate")      rc = cmd_activate(argc, argv);
    // Two different collectors, two different roots. `gc` reclaims dead chunks inside a client
    // store (vol_*.dat under --store); `retain` reclaims unreferenced CDN objects (pack/, manifest/,
    // patch/) rooted at release/*.json. They are not aliases: dispatching between them by sniffing
    // for --cdn would send `gc --apply` to the wrong tool and say nothing about it.
    else if (cmd == "gc")              rc = cmd_gc(argc, argv);
    else if (cmd == "rebuild-index") rc = cmd_rebuild_index(argc, argv);
    else if (cmd == "scrub")         rc = cmd_scrub(argc, argv);
    else if (cmd == "inspect")       rc = cmd_inspect(argc, argv);
    else if (cmd == "retain")        rc = cmd_retain(argc, argv);
    else if (cmd == "verify")        rc = cmd_verify(argc, argv);
    else if (cmd == "diff-dedup")    rc = cmd_diff_dedup(argc, argv);
    else if (cmd == "genkey")        rc = cmd_genkey(argc, argv);
    else {
        std::cerr << "Unknown command: " << cmd << "\n\n";
        print_top_help(std::cerr, argv[0]);
        rc = 1;
    }

    std::cout.flush();
    std::cerr.flush();
    std::fflush(stdout);
    std::fflush(stderr);
    return rc;
}
