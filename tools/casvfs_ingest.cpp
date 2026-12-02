#include "casvfs/codec.hpp"
#include "../src/fs_utf8.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/ingest.hpp"
#include "casvfs/manifest.hpp"
#include "file_list.hpp"
#include "progress.hpp"
#include "root_manifest_util.hpp"
#include "shard_spec.hpp"
#include "utf8_argv.hpp"
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

// Same contract as the casvfs_cli helper: distinguish "old format version" from
// "corrupt or missing" so an upgrade mismatch is not reported as a broken file.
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
                  << ")\n";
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

void print_usage(const char* prog) {
    std::cout
        << "casvfs_ingest - FastCDC + CAS Game Hot-Update Offline Packager & Diagnostics\n"
        << "Active codec: " << casvfs::active_codec_name() << "\n\n"
        << "Usage:\n"
        << "  " << prog << " pack --in <dir> --out <dir> --version <u32> --salt <64hex> --key <id:64hex> [options]\n"
        << "    Options:\n"
        << "      --salt-id <u32>          Salt generation ID (default: 1)\n"
        << "      --pack-id <u32>          CDN pack ID (default: same as --version)\n"
        << "      --key <id:64hex>         Envelope key (repeatable; id=0 is public base key)\n"
        << "      --rule <prefix:key_id>   Assign virtual path prefix to envelope key_id (repeatable)\n"
        << "      --domain-rule <prefix:key_id:64hex_salt>\n"
        << "                               High-security domain salt rule (repeatable)\n"
        << "      --prev-manifest <path>   Previous manifest file or pack output directory (repeatable)\n"
        << "      --file-list <path>       Strict whitelist: <virtual_path> [= tag,tag,...] per line\n"
        << "      --tags <a,b>             Pack only entries whose tags match (needs --file-list)\n"
        << "      --tag-prefix <p[,p...]>  Pack only entries with a tag starting with one of these\n"
        << "      --exclude-tags <g[,g...]>  Drop entries whose tags match these globs\n"
        << "      --shard <group>:<tag,tag|*>:<buckets>  Publish one shard per bucket (repeatable)"
        << "      --profile <name>:<group|shard,...>     Named subscription set (repeatable)"
        << "      --pack-mode <mode>       base|delta (default: delta)\n"
        << "      --allow-salt-change      Permit --prev-manifest with a different salt_id\n"
        << "      --min <bytes>            FastCDC MinSize (default: 32768)\n"
        << "      --avg <bytes>            FastCDC AvgSize (default: 131072)\n"
        << "      --max <bytes>            FastCDC MaxSize (default: 524288)\n"
        << "      --level <int>            Compression level (default: 3)\n\n"
        << "  " << prog << " inspect --manifest <path> [--key <id:64hex>...]\n"
        << "    Inspect manifest metadata, download_plan stats, and decrypt accessible envelopes.\n\n"
        << "  " << prog << " diff-dedup --old <path> --new <path> [--min N --avg N --max N]\n"
        << "    Measure FastCDC chunk & byte reuse ratio between two builds/AssetBundles.\n\n"
        << "  " << prog << " genkey <seed_string>\n"
        << "    Derive a deterministic 32-byte hex key via BLAKE3 for testing/CI.\n";
}

bool parse_key_arg(const std::string& arg, uint32_t& out_id, casvfs::Key32& out_key) {
    auto sep = arg.find(':');
    if (sep == std::string::npos) return false;
    if (!parse_u32(arg.substr(0, sep), out_id)) return false;
    return casvfs::from_hex(arg.substr(sep + 1), out_key);
}

int cmd_pack(int argc, char** argv) {
    casvfs::IngestOptions opts{};
    bool has_salt = false;
    bool has_pack_id = false;
    std::string file_list_path;
    // Tag selection applied to the file list: only matching entries are packed.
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
        } else if (a == "--out") {
            const char* v = need_val(); if (!v) return 1;
            opts.output_dir = v;
        } else if (a == "--version") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.version)) {
                std::cerr << "Invalid --version: " << v << "\n";
                return 1;
            }
        } else if (a == "--salt-id") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.salt_id)) {
                std::cerr << "Invalid --salt-id: " << v << "\n";
                return 1;
            }
        } else if (a == "--pack-id") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.pack_id)) {
                std::cerr << "Invalid --pack-id: " << v << "\n";
                return 1;
            }
            has_pack_id = true;
        } else if (a == "--salt") {
            const char* v = need_val(); if (!v) return 1;
            if (!casvfs::from_hex(v, opts.global_salt)) {
                std::cerr << "Invalid --salt (expected 64 hex chars)\n";
                return 1;
            }
            has_salt = true;
        } else if (a == "--key") {
            const char* v = need_val(); if (!v) return 1;
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(v, kid, k)) {
                std::cerr << "Invalid --key format (expected id:64hex)\n";
                return 1;
            }
            opts.envelope_keys[kid] = k;
        } else if (a == "--rule") {
            const char* v = need_val(); if (!v) return 1;
            std::string s = v;
            auto sep = s.rfind(':');
            if (sep == std::string::npos) {
                std::cerr << "Invalid --rule format (expected prefix:key_id)\n";
                return 1;
            }
            casvfs::EnvelopeRule r{};
            r.path_prefix = s.substr(0, sep);
            if (!parse_u32(s.substr(sep + 1), r.key_id)) {
                std::cerr << "Invalid key_id in --rule: " << v << "\n";
                return 1;
            }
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
            if (!parse_u32(s.substr(p1 + 1, p2 - p1 - 1), r.key_id)) {
                std::cerr << "Invalid key_id in --domain-rule: " << v << "\n";
                return 1;
            }
            r.use_domain_salt = true;
            if (!casvfs::from_hex(s.substr(p2 + 1), r.domain_salt)) {
                std::cerr << "Invalid domain salt hex\n";
                return 1;
            }
            opts.rules.push_back(std::move(r));
        } else if (a == "--prev-manifest") {
            const char* v = need_val(); if (!v) return 1;
            prev_manifest_paths.emplace_back(v);
        } else if (a == "--pack-mode") {
            const char* v = need_val(); if (!v) return 1;
            const std::string s = v;
            if (s == "delta") opts.pack_mode = casvfs::PackMode::Delta;
            else if (s == "base") opts.pack_mode = casvfs::PackMode::Base;
            else {
                std::cerr << "Invalid --pack-mode (expected base|delta): " << v << "\n";
                return 1;
            }
        } else if (a == "--allow-salt-change") {
            opts.allow_salt_change = true;
        } else if (a == "--min") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.min_size)) {
                std::cerr << "Invalid --min: " << v << "\n";
                return 1;
            }
        } else if (a == "--avg") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.avg_size)) {
                std::cerr << "Invalid --avg: " << v << "\n";
                return 1;
            }
        } else if (a == "--max") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_u32(v, opts.cdc_config.max_size)) {
                std::cerr << "Invalid --max: " << v << "\n";
                return 1;
            }
        } else if (a == "--level") {
            const char* v = need_val(); if (!v) return 1;
            if (!parse_int(v, opts.compression_level)) {
                std::cerr << "Invalid --level: " << v << "\n";
                return 1;
            }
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
        } else if (a == "--shard") {
            const char* v = need_val(); if (!v) return 1;
            casvfs::ShardGroup g{};
            std::string spec_err;
            if (!shard_spec::parse_group(v, g, spec_err)) {
                std::cerr << spec_err << "\n";
                return 1;
            }
            opts.shard_groups.push_back(std::move(g));
        } else if (a == "--profile") {
            const char* v = need_val(); if (!v) return 1;
            casvfs::ShardProfile pr{};
            std::string spec_err;
            if (!shard_spec::parse_profile(v, pr, spec_err)) {
                std::cerr << spec_err << "\n";
                return 1;
            }
            opts.shard_profiles.push_back(std::move(pr));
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

    // --file-list turns the run into a strict whitelist: --in becomes only the root that
    // resolves the listed paths, and everything else in the tree is ignored.
    if (!file_list_path.empty()) {
        std::vector<file_list::Entry> listed;
        std::string list_err;
        if (!file_list::load(file_list_path, listed, list_err)) {
            std::cerr << list_err << "\n";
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
            if (it == tags_by_path->end()) return false;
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

    for (const auto& p : prev_manifest_paths) {
        std::string chain_err;
        if (!casvfs::load_previous_manifest_chain(p, opts.previous_manifests, chain_err,
                                                   &opts.previous_roots)) {
            std::cerr << chain_err << "\n";
            return 1;
        }
    }

    casvfs::IngestReport rep{};
    std::string err;
    cli_progress::PackReporter reporter;
    opts.on_progress = std::ref(reporter);
    const bool ingested = casvfs::run_ingest(opts, rep, err);
    reporter.finish(); // close the in-place line before the summary
    if (!ingested) {
        std::cerr << "Ingest failed: " << err << "\n";
        return 1;
    }

    std::cout << "Ingest succeeded (codec=" << casvfs::active_codec_name()
              << ", mode=" << (opts.pack_mode == casvfs::PackMode::Base ? "base" : "delta") << ")\n"
              << "  Release Index:   " << rep.release_index_path << "\n";
    if (opts.pack_mode == casvfs::PackMode::Base) {
        std::cout << "  Base Index:      " << rep.base_index_path << "\n";
    }
    // A sharded release publishes no whole-version manifest, and the pack holds the shard
    // images too, so both lines have to say what actually happened instead of printing an
    // empty path and a size that ignores the images.
    std::cout << "  Manifest:        "
              << (rep.root_path.empty() ? rep.manifest_path
                                        : std::string("(sharded: see Root)"))
              << "\n";
    if (!rep.root_path.empty()) {
        std::cout << "  Root:            " << rep.root_path << "\n"
                  << "  Shards:          " << rep.shard_count << "\n";
    }
    std::cout << "  Pack:            " << rep.pack_path << "\n"
              << "  Files:           " << rep.total_files << "\n"
              << "  Raw Bytes:       " << rep.total_raw_bytes << "\n"
              << "  Total Chunks:    " << rep.total_chunks << "\n"
              << "  Raw Fallbacks:   " << rep.raw_fallback_chunks << "\n"
              << "  Pack Chunks:     " << rep.new_unique_chunks << "\n"
              << "  Pack Bytes:      " << (rep.new_pack_bytes + rep.shard_image_bytes) << "\n";
    if (rep.shard_image_bytes > 0) {
        std::cout << "  Shard Bytes:     " << rep.shard_image_bytes << "\n";
    }
    std::cout << "  Reused Chunks:   " << rep.reused_chunks << "\n";
    return 0;
}

int cmd_inspect(int argc, char** argv) {
    std::string mpath;
    casvfs::Keyring kr;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--manifest" && i + 1 < argc) {
            mpath = argv[++i];
        } else if (a == "--key" && i + 1 < argc) {
            uint32_t kid = 0; casvfs::Key32 k{};
            if (!parse_key_arg(argv[++i], kid, k)) {
                std::cerr << "Invalid --key\n";
                return 1;
            }
            kr.set_key(kid, k);
        }
    }
    casvfs::Manifest m{};
    if (mpath.empty()) {
        std::cerr << "Usage: casvfs_ingest inspect --manifest <path> [--key id:64hex]...\n";
        return 1;
    }
    if (root_manifest_util::looks_like_root(mpath)) {
        casvfs::RootManifest root{};
        if (!casvfs::load_root_manifest_file(mpath, root)) {
            std::cerr << "Failed to load root manifest: " << mpath << "\n";
            return 1;
        }
        root_manifest_util::print(std::cout, root);
        return 0;
    }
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
    std::string cmd = argv[1];
    if (cmd == "pack")       return cmd_pack(argc, argv);
    if (cmd == "inspect")    return cmd_inspect(argc, argv);
    if (cmd == "diff-dedup") return cmd_diff_dedup(argc, argv);
    if (cmd == "genkey" && argc >= 3) {
        const auto h = casvfs::blake3_hash(
            reinterpret_cast<const uint8_t*>(argv[2]), std::strlen(argv[2]));
        std::cout << casvfs::to_hex(h) << "\n";
        return 0;
    }
    print_usage(argv[0]);
    return 1;
}
