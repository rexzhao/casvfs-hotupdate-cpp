#include "release.hpp"
#include "../src/ingest_internal.hpp"
#include "ingest_json.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include <algorithm>
#include <cstdio>
#include <zstd.h>

namespace fs = std::filesystem;
namespace casvfs {

using detail::StagedArtifact;
using detail::commit_artifact;
using detail::slurp;

std::string release_index_path(const std::string& output_dir, const PathLayout& layout,
                               uint32_t version) {
    return join_layout_path(output_dir, release_rel_path(layout, version));
}

// Streams a file through BLAKE3. Releases and patches can be hundreds of megabytes, so the
// integrity checks below cannot read one into a single vector just to hash it.
bool blake3_of_file(const std::string& path, Hash32& out, std::string& out_error) {
    std::ifstream in(fsutf8::path_from_utf8(path), std::ios::binary);
    if (!in) {
        out_error = "Cannot open for hashing: " + path;
        return false;
    }
    Blake3Hasher hasher;
    std::vector<char> buf(1u << 20);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) hasher.update(reinterpret_cast<const uint8_t*>(buf.data()),
                                   static_cast<size_t>(got));
    }
    if (in.bad()) {
        out_error = "Read error while hashing: " + path;
        return false;
    }
    out = hasher.finalize();
    return true;
}

namespace {

// Builds the verified single-step patch chain for `opts.version` directly from `prev_idx.patches`
// plus this run's newly emitted single-step patch. Never scans the patch/ directory: release json
// is the sole authority for which patches belong to the chain, so stray or abandoned patch files
// on disk cannot leak into a release index.
//
// Each inherited step is checked on disk (existence, exact size, exact blake3). An unreadable or
// corrupted step clears everything before and including it so the surviving tail stays contiguous.
void build_chain_from_release(const std::string& output_dir,
                              const PathLayout& layout,
                              uint32_t expected_prev_to,
                              const std::vector<IngestReport::ReleasePatchEntry>& prev_chain,
                              const IngestReport::ReleasePatchEntry* new_step,
                              std::vector<IngestReport::ReleasePatchEntry>& out) {
    out.clear();
    if (new_step == nullptr) return;

    // Validate inherited chain from prev_tip's release json.
    std::vector<IngestReport::ReleasePatchEntry> verified;
    verified.reserve(prev_chain.size() + 1);
    if (!prev_chain.empty() && prev_chain.back().to == expected_prev_to) {
        for (const auto& step : prev_chain) {
            if (step.from == 0 || step.from >= step.to || step.bytes == 0) {
                verified.clear();
                continue;
            }
            if (!verified.empty() && verified.back().to != step.from) {
                verified.clear();
            }
            const std::string p = join_layout_path(
                output_dir, patch_rel_path(layout, hash32_to_pack_hash16(step.blake3)));
            const std::vector<uint8_t> bytes = slurp(p);
            if (bytes.empty() || bytes.size() != step.bytes ||
                blake3_hash(bytes.data(), bytes.size()) != step.blake3) {
                std::fprintf(stderr,
                             "warning: cannot read or verify %s; the patch chain will stop there\n",
                             p.c_str());
                verified.clear();
                continue;
            }
            verified.push_back(step);
        }
        // Only keep the inherited tail if it actually connects to expected_prev_to.
        if (!verified.empty() && verified.back().to != expected_prev_to) {
            verified.clear();
        }
    }

    verified.push_back(*new_step);
    out = std::move(verified);
}

} // namespace

bool run_ingest(const IngestOptions& opts, IngestReport& out_report, std::string& out_error) {
    out_report = IngestReport{};
    if (!validate_layout(opts.path_layout, out_error)) return false;
    std::error_code ec;
    const std::string meta_dir = opts.meta_dir.empty() ? opts.output_dir : opts.meta_dir;
    for (const auto& dir : {opts.output_dir, meta_dir}) {
        fs::create_directories(fsutf8::path_from_utf8(dir), ec);
        if (ec) {
            out_error = "Failed to create output directory: " + dir;
            return false;
        }
    }
    // No ancestor in previous_manifests may be newer than opts.version (client upgrades require
    // target_version > base_version).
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
    // DAG leaf gate over this channel's release indexes on disk (meta_dir first, then output_dir):
    // allow packing parallel branches, hotfix insertions, and leaf repacks, but refuse to overwrite
    // any version that a downstream release still references in its patch chain, roll-ups, active
    // patch_anchor, or retained_versions (or when any sibling release index is corrupt/unreadable).
    {
        std::map<uint32_t, std::string> on_disk_releases;
        std::string scan_err;
        if (!detail::scan_channel_release_indexes(meta_dir, opts.output_dir, opts.path_layout,
                                                  on_disk_releases, scan_err)) {
            out_error = "cannot verify DAG dependencies for v" + std::to_string(opts.version) +
                        ": " + scan_err;
            return false;
        }
        std::vector<uint32_t> dependents;
        std::string dep_err;
        if (!detail::find_downstream_dependents(on_disk_releases, opts.version, dependents,
                                                dep_err)) {
            out_error = dep_err;
            return false;
        }
        if (!dependents.empty()) {
            out_error = "cannot pack v" + std::to_string(opts.version) +
                        ": downstream release(s) " +
                        detail::format_dependent_versions(dependents) +
                        " depend on it. Re-packing a referenced version would invalidate the "
                        "patches and retention chains that descend from it.";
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
    StagedArtifact index_artifact;
    std::map<std::string, std::string> publish_md5;
    if (!detail::build_pack_staged(opts, prev_ordered, out_report, index_artifact,
                                   &publish_md5, out_error)) return false;

    auto record_upload_file = [&](const std::string& rel) {
        auto& files = out_report.upload_files;
        if (std::find(files.begin(), files.end(), rel) == files.end()) files.push_back(rel);
    };

    // ---------------------------------------------------------------------------------------
    // Manifest patch from the newest previous release, then the chain the client will walk.
    // ---------------------------------------------------------------------------------------
    const Manifest* prev_tip = nullptr;
    for (const auto& pm : opts.previous_manifests) {
        if (pm.version >= opts.version) continue;
        if (prev_tip == nullptr || pm.version > prev_tip->version) prev_tip = &pm;
    }

    detail::ReleaseIndexData prev_tip_idx{};
    std::string prev_tip_manifest_path;
    bool have_prev_tip_release = false;
    if (prev_tip != nullptr) {
        std::string resolve_err;
        if (detail::resolve_manifest_path_for_version(opts.output_dir, meta_dir, opts.path_layout,
                                                      prev_tip->version, prev_tip_manifest_path,
                                                      resolve_err, &prev_tip_idx)) {
            have_prev_tip_release = true;
        }
    }

    // Reference size for epoch roll-up thresholds: full CMNF fmt 13 manifest bytes.
    const uint64_t rollup_ref_bytes = out_report.manifest_bytes;

    bool single_step_identical = false;
    bool has_single_step_patch = false;
    IngestReport::ReleasePatchEntry single_step_entry{};

    // Auto-patch & epoch roll-up cover ALL key_ids via keyless CPAT fmt 4 shard deltas.
    if (opts.auto_patch && prev_tip != nullptr) {
        if (!have_prev_tip_release) {
            std::fprintf(stderr,
                         "warning: no manifest patch produced (cannot resolve release index for v%u)\n",
                         prev_tip->version);
        } else {
            const uint32_t pid = (opts.patch_id != 0) ? opts.patch_id : 1u;

            PatchBuildOptions po{};
            po.from_manifest = prev_tip_manifest_path;
            po.to_manifest   = out_report.manifest_path;
            po.output_dir    = opts.output_dir;
            po.patch_id      = pid;
            po.path_layout   = opts.path_layout;
            PatchBuildReport prep{};
            std::string patch_err;
            const bool built = build_patch_between(po, prep, patch_err);
            if (built && !prep.patch_path.empty()) {
                out_report.patch_path  = prep.patch_path;
                out_report.patch_bytes = prep.patch_bytes;
                out_report.patch_hash  = prep.patch_hash;

                single_step_entry.from     = prep.base_version;
                single_step_entry.to       = prep.target_version;
                single_step_entry.patch_id = pid;
                single_step_entry.bytes    = prep.patch_bytes;
                single_step_entry.blake3   = prep.patch_hash;
                has_single_step_patch      = true;

                record_upload_file(
                    patch_rel_path(opts.path_layout, hash32_to_pack_hash16(prep.patch_hash)));
            } else if (built) {
                single_step_identical = prep.identical;
            } else {
                out_error.clear();
                std::fprintf(stderr, "warning: no manifest patch produced (%s)\n",
                             patch_err.c_str());
            }
        }
    }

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

        if (prev_tip != nullptr && has_single_step_patch) {
            build_chain_from_release(opts.output_dir, opts.path_layout, single_step_entry.from,
                                     prev_tip_idx.patches, &single_step_entry,
                                     out_report.release_patches);
        }
    }

    // Epoch roll-up patch (dual-trigger anchor rolling: size ratio, step limit, or hard manifest
    // size cap). Strictly pure append-only and keyless.
    if (prev_tip == nullptr || !opts.auto_patch) {
        out_report.patch_anchor = opts.version;
    } else {
        // The anchor the next run continues from. It survives versions that emit no roll-up at all,
        // so it is not derivable from rollup_patches - see ReleaseIndexData.
        uint32_t anchor = have_prev_tip_release ? prev_tip_idx.patch_anchor : 0u;
        if (anchor == 0 || anchor > prev_tip->version) {
            anchor = prev_tip->version;
        }

        const std::vector<IngestReport::ReleasePatchEntry>& prev_rollups =
            prev_tip_idx.rollup_patches;

        bool has_new_rollup = false;
        IngestReport::ReleasePatchEntry new_rollup{};
        const uint32_t step_from =
            has_single_step_patch ? single_step_entry.from : prev_tip->version;

        if (single_step_identical) {
            out_report.patch_anchor = anchor;
        } else if (step_from == anchor) {
            // Step 1 away from anchor: the single-step patch IS anchor -> opts.version.
            if (!opts.patch_rollup || out_report.patch_path.empty()) {
                out_report.patch_anchor = opts.version;
            } else {
                const bool hit_hard = (out_report.patch_bytes >= rollup_ref_bytes);
                const bool hit_ratio =
                    (opts.patch_rollup_size_ratio > 0.0 &&
                     out_report.patch_bytes >=
                         static_cast<uint64_t>(static_cast<double>(rollup_ref_bytes) *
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

            std::string anchor_manifest;
            std::string anchor_err;
            std::error_code am_ec;
            const bool anchor_manifest_exists =
                detail::resolve_manifest_path_for_version(opts.output_dir, meta_dir,
                                                          opts.path_layout, anchor,
                                                          anchor_manifest, anchor_err) &&
                fs::is_regular_file(fsutf8::path_from_utf8(anchor_manifest), am_ec) && !am_ec;

            if (steps_since_anchor < 2 || !anchor_manifest_exists) {
                out_report.patch_anchor = step_from;
            } else {
                const uint32_t rollup_pid = 1u;

                PatchBuildOptions rpo{};
                rpo.from_manifest   = anchor_manifest;
                rpo.to_manifest     = out_report.manifest_path;
                rpo.output_dir      = opts.output_dir;
                rpo.patch_id        = rollup_pid;
                rpo.max_patch_bytes = rollup_ref_bytes;
                rpo.path_layout     = opts.path_layout;
                PatchBuildReport rprep{};
                std::string rerr;
                const bool built = build_patch_between(rpo, rprep, rerr);
                if (!built) {
                    std::fprintf(stderr, "warning: no roll-up patch produced (%s)\n", rerr.c_str());
                    out_report.patch_anchor = anchor;
                } else if (rprep.patch_path.empty()) {
                    if (rprep.exceeded_max_bytes || rprep.patch_bytes >= rollup_ref_bytes) {
                        out_report.patch_anchor = opts.version;
                    } else {
                        out_report.patch_anchor = anchor;
                    }
                } else {
                    const uint64_t rollup_bytes = rprep.patch_bytes;
                    const bool hit_ratio =
                        (opts.patch_rollup_size_ratio > 0.0 &&
                         rollup_bytes >= static_cast<uint64_t>(
                                             static_cast<double>(rollup_ref_bytes) *
                                             opts.patch_rollup_size_ratio));
                    const bool hit_steps =
                        (opts.patch_rollup_max_steps > 0 &&
                         steps_since_anchor >= opts.patch_rollup_max_steps);
                    const bool sealed = (hit_ratio || hit_steps);

                    out_report.rollup_patch_path  = rprep.patch_path;
                    out_report.rollup_patch_bytes = rollup_bytes;
                    out_report.rollup_patch_hash  = rprep.patch_hash;
                    new_rollup.from               = rprep.base_version;
                    new_rollup.to                 = rprep.target_version;
                    new_rollup.patch_id           = rollup_pid;
                    new_rollup.bytes              = rollup_bytes;
                    new_rollup.blake3             = rprep.patch_hash;
                    new_rollup.sealed             = sealed;
                    has_new_rollup                = true;
                    out_report.patch_anchor       = sealed ? opts.version : anchor;

                    record_upload_file(
                        patch_rel_path(opts.path_layout, hash32_to_pack_hash16(rprep.patch_hash)));
                }
            }
        }

        if (opts.patch_rollup) {
            std::map<uint32_t, uint64_t> cost_to_tip;
            cost_to_tip[opts.version] = 0;
            if (single_step_identical) {
                cost_to_tip[step_from] = 0;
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
                    opts.output_dir,
                    patch_rel_path(opts.path_layout, hash32_to_pack_hash16(r.blake3)));
                std::error_code sz_ec;
                if (!fs::is_regular_file(fsutf8::path_from_utf8(p), sz_ec) || sz_ec) continue;
                const uint64_t disk_sz =
                    static_cast<uint64_t>(fs::file_size(fsutf8::path_from_utf8(p), sz_ec));
                if (sz_ec || disk_sz == 0 || disk_sz != r.bytes) continue;
                // The size agrees; the content still has to. A rollup patch is named by its
                // BLAKE3, and inheriting one that was replaced by different bytes of the same
                // length would publish a chain whose every digest points at file contents that no
                // longer exist.
                {
                    Hash32 on_disk{};
                    std::string hash_err;
                    if (!blake3_of_file(p, on_disk, hash_err)) continue;
                    if (on_disk != r.blake3) continue;
                }
                auto key = std::make_pair(r.from, r.to);
                auto existing = sealed_map.find(key);
                if (existing == sealed_map.end() || r.patch_id > existing->second.patch_id) {
                    sealed_map[key] = r;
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
                if (seg.bytes >= rollup_ref_bytes) continue;
                if (it->second >= rollup_ref_bytes - seg.bytes) continue;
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
        }
    }

    // Stage the version-scoped digest cache before changing the published release.
    StagedArtifact sidecar;
    sidecar.final_path = join_layout_path(meta_dir, md5_sidecar_rel_path(opts.path_layout, opts.version));
    if (!ensure_parent_dir(sidecar.final_path, out_error)) return false;
    {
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
        sidecar.stage_path = VolumeStore::staging_path_for(sidecar.final_path);
        if (!VolumeStore::atomic_write_file(sidecar.stage_path, comp.data(), csize)) {
            out_error = "Failed to write the digest sidecar: " + sidecar.final_path;
            return false;
        }
    }

    const std::string idx_path = release_index_path(meta_dir, opts.path_layout, opts.version);
    if (!ensure_parent_dir(idx_path, out_error)) return false;
    const std::string idx_body = detail::build_release_index(opts, out_report);

    // A repack reuses the same cache name. Invalidate the old cache durably so
    // interruption on either side of the release rename only costs a full reread.
    const auto old_sidecar = fsutf8::path_from_utf8(sidecar.final_path);
    if (fs::exists(old_sidecar, ec)) {
        if (!fs::is_regular_file(old_sidecar, ec) || !fs::remove(old_sidecar, ec) ||
            !VolumeStore::fsync_directory(fsutf8::utf8_from_path(old_sidecar.parent_path()))) {
            out_error = "Failed to invalidate the digest sidecar: " + sidecar.final_path;
            return false;
        }
    } else if (ec) {
        out_error = "Cannot check the digest sidecar: " + sidecar.final_path;
        return false;
    }
    if (!commit_artifact(index_artifact, out_error)) return false;
    if (!VolumeStore::atomic_write_file(idx_path,
                                        reinterpret_cast<const uint8_t*>(idx_body.data()),
                                        idx_body.size())) {
        out_error = "Failed to write release index: " + idx_path;
        return false;
    }
    out_report.release_index_path = idx_path;
    // The release is committed. A missing cache only disables carry-over on the next run.
    std::string cache_error;
    if (!commit_artifact(sidecar, cache_error)) {
        std::fprintf(stderr, "warning: %s\n", cache_error.c_str());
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

    std::string text;
    if (raw.empty() || !decompress_zstd_sidecar(raw, text)) return -1;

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

        std::vector<uint32_t> pending;
        std::vector<uint32_t> visited{self_version};
        {
            detail::ReleaseIndexData self_idx{};
            std::string ignored_err;
            if (detail::load_release_index_for_version(dir, meta_dir, layout, self_version,
                                                       self_idx, ignored_err)) {
                // The release index names this manifest by BLAKE3. If the file on disk is not
                // those bytes, every patch built against it describes a chain that does not
                // exist - and nothing downstream would notice, because the manifest still
                // parses. This is cheap (one pass over the file) and runs only for the tip.
                Hash32 on_disk{};
                std::string hash_err;
                if (!blake3_of_file(path_or_dir, on_disk, hash_err)) {
                    out_error = hash_err;
                    return false;
                }
                if (on_disk != self_idx.manifest_blake3) {
                    out_error = "Manifest " + path_or_dir +
                                " does not match the BLAKE3 recorded in release_v" +
                                std::to_string(self_version) +
                                ".json; the file was replaced, or the index belongs to a "
                                "different build";
                    return false;
                }
                for (uint32_t v : self_idx.retained_versions) pending.push_back(v);
            }
        }

        out_chain.push_back(std::move(self));
        while (!pending.empty()) {
            const uint32_t version = pending.back();
            pending.pop_back();
            if (std::find(visited.begin(), visited.end(), version) != visited.end()) continue;
            visited.push_back(version);

            std::string ancestor_path;
            std::string ignored_err;
            detail::ReleaseIndexData anc_idx{};
            if (!detail::resolve_manifest_path_for_version(dir, meta_dir, layout, version,
                                                           ancestor_path, ignored_err, &anc_idx)) {
                continue;
            }
            Manifest ancestor{};
            if (!load_manifest_file(ancestor_path, ancestor)) continue;
            for (uint32_t v : anc_idx.retained_versions) pending.push_back(v);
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

    // Directory form: discover the newest release via release/release_v<version>.json (in meta_dir
    // first if provided, then in path_or_dir), resolve its content-addressed manifest path under
    // path_or_dir, and delegate to the single-file path so the chain follows retained_versions.
    std::map<uint32_t, std::string> releases;
    for (const std::string& rdir : {meta_dir, path_or_dir}) {
        if (rdir.empty()) continue;
        std::vector<std::pair<std::string, std::string>> entries;
        std::string scan_err;
        if (!scan_layout_files(rdir, layout.release, entries, scan_err)) {
            out_error = "Cannot scan release directory: " + rdir;
            return false;
        }
        for (const auto& kv : entries) {
            uint32_t version = 0;
            if (!parse_release_rel_path(layout, kv.first, version)) continue;
            releases.emplace(version, kv.second);
        }
        if (!releases.empty()) break;
    }
    if (releases.empty()) {
        out_error = "No release index matching '" + layout.release + "' found in " +
                    (meta_dir.empty() ? path_or_dir : (meta_dir + " or " + path_or_dir));
        return false;
    }

    const auto newest_it = releases.rbegin();
    detail::ReleaseIndexData newest_idx{};
    std::string idx_err;
    if (!detail::read_release_index(newest_it->second, newest_idx, &idx_err)) {
        out_error = "Cannot read release index " + newest_it->second + ": " + idx_err;
        return false;
    }
    const std::string newest_manifest = join_layout_path(
        path_or_dir, manifest_rel_path(layout, hash32_to_pack_hash16(newest_idx.manifest_blake3)));
    return load_previous_manifest_chain(newest_manifest, out_chain, out_error, meta_dir,
                                        seen_paths, layout);
}

} // namespace casvfs
