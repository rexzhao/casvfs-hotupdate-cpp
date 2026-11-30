#include "casvfs/ingest.hpp"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>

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

} // namespace

bool run_ingest(const IngestOptions& opts, IngestReport& out_report, std::string& out_error) {
    out_report = IngestReport{};
    std::error_code ec;
    if (!fs::exists(opts.input_dir, ec) || !fs::is_directory(opts.input_dir, ec)) {
        out_error = "Input directory does not exist: " + opts.input_dir;
        return false;
    }
    fs::create_directories(opts.output_dir, ec);
    if (ec) {
        out_error = "Failed to create output directory: " + opts.output_dir;
        return false;
    }

    // Build historical chunk lookup from previous manifests
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> known_chunks;
    for (const auto& pm : opts.previous_manifests) {
        for (const auto& dp : pm.download_plan) {
            known_chunks[dp.chunk_id] = dp;
        }
    }

    // Collect all input files and sort deterministically (StringComparer.Ordinal equivalent)
    std::vector<std::pair<std::string, fs::path>> files;
    for (const auto& entry : fs::recursive_directory_iterator(opts.input_dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        fs::path rel = fs::relative(entry.path(), opts.input_dir, ec);
        if (ec) continue;
        files.emplace_back(normalize_vpath(rel), entry.path());
    }
    std::sort(files.begin(), files.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });

    // Prepare CDN merged pack file
    std::ostringstream pack_name;
    pack_name << opts.output_dir << "/cdn_pack_v" << std::setw(4) << std::setfill('0')
              << opts.pack_id << ".bin";
    const std::string pack_path = pack_name.str();
    std::ofstream pack_ofs(pack_path, std::ios::binary | std::ios::trunc);
    if (!pack_ofs) {
        out_error = "Failed to open CDN pack for writing: " + pack_path;
        return false;
    }

    FastCdcChunker chunker(opts.cdc_config);
    Manifest manifest{};
    manifest.version = opts.version;
    manifest.salt_id = opts.salt_id;

    // Group FileEntries by envelope key_id (ordered map for deterministic envelope ordering)
    std::map<uint32_t, std::vector<FileEntry>> env_groups;
    std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> emitted_in_plan;
    uint64_t pack_cursor = 0;

    for (const auto& fp : files) {
        const std::string& vpath = fp.first;
        const fs::path& full_path = fp.second;

        const EnvelopeRule* rule = match_rule(vpath, opts.rules);
        const uint32_t key_id = rule ? rule->key_id : 0u;
        const Key32& chunk_salt = (rule && rule->use_domain_salt) ? rule->domain_salt : opts.global_salt;

        if (opts.envelope_keys.find(key_id) == opts.envelope_keys.end()) {
            out_error = "Missing envelope key for key_id=" + std::to_string(key_id);
            return false;
        }

        FileEntry fe{};
        fe.virtual_path = vpath;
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

                // Deduplicate against historical manifests and current build
                if (emitted_in_plan.find(mle.chunk_id) == emitted_in_plan.end()) {
                    auto hist_it = known_chunks.find(mle.chunk_id);
                    if (hist_it != known_chunks.end()) {
                        out_report.reused_chunks++;
                        emitted_in_plan[mle.chunk_id] = hist_it->second;
                        manifest.download_plan.push_back(hist_it->second);
                    } else {
                        DownloadPlanEntry dp{};
                        dp.chunk_id       = mle.chunk_id;
                        dp.remote_pack_id = opts.pack_id;
                        dp.remote_offset  = pack_cursor;
                        dp.comp_len       = static_cast<uint32_t>(mle.ciphertext.size());

                        pack_ofs.write(reinterpret_cast<const char*>(mle.ciphertext.data()),
                                       static_cast<std::streamsize>(mle.ciphertext.size()));
                        if (!pack_ofs) return false;
                        pack_cursor += mle.ciphertext.size();

                        out_report.new_unique_chunks++;
                        out_report.new_pack_bytes += mle.ciphertext.size();
                        emitted_in_plan[mle.chunk_id] = dp;
                        known_chunks[mle.chunk_id]    = dp;
                        manifest.download_plan.push_back(dp);
                    }
                } else {
                    out_report.reused_chunks++;
                }
                return true;
            });

        if (!chunk_ok) {
            out_error = "Failed to chunk file: " + full_path.string();
            return false;
        }
        fe.file_hash = file_hasher.finalize();
        env_groups[key_id].push_back(std::move(fe));
        out_report.total_files++;
    }
    pack_ofs.flush();
    if (!pack_ofs) {
        out_error = "Failed to flush CDN pack: " + pack_path;
        return false;
    }
    pack_ofs.close();

    // Seal each tiered envelope with version-bound AAD ("v<ver>:key<id>")
    for (const auto& kv : env_groups) {
        const uint32_t kid = kv.first;
        const std::string aad = "v" + std::to_string(opts.version) + ":key" + std::to_string(kid);
        const Key32& env_key = opts.envelope_keys.at(kid);
        manifest.envelopes.push_back(seal_envelope(kid, aad, env_key, kv.second));
    }

    std::ostringstream man_name;
    man_name << opts.output_dir << "/manifest_v" << std::setw(4) << std::setfill('0')
             << opts.version << ".bin";
    const std::string man_path = man_name.str();
    if (!save_manifest_file(man_path, manifest)) {
        out_error = "Failed to write manifest: " + man_path;
        return false;
    }

    out_report.manifest_path = man_path;
    out_report.cdn_pack_path = pack_path;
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
