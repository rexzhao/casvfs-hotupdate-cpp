#include "casvfs/casvfs_c.h"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/vfs.hpp"
#include <algorithm>
#include <cstring>
#include <sstream>
#include <memory>

struct casvfs_engine {
    std::unique_ptr<casvfs::CasVfs> impl;
};

struct casvfs_file {
    std::shared_ptr<casvfs::VirtualFileHandle> handle;
};

namespace {

// '\n'-separated UTF-8 list -> vector. Empty entries are dropped, so a trailing
// newline (the natural output of a shell variable) does not become an empty tag.

// Renders a list as '\n'-separated text. The buffer contract is shared by every list
// accessor here: *out_len always receives the required size (without the NUL), and a
// short buffer is rejected without a partial write, so the caller can size it first.
int32_t write_list(const std::vector<std::string>& items, char* buf, size_t cap, size_t* out_len) {
    if (!out_len) return CASVFS_ERR_INVALID_ARG;
    std::string joined;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) joined.push_back('\n');
        joined += items[i];
    }
    *out_len = joined.size();
    if (!buf) return CASVFS_OK; // sizing call
    if (cap < joined.size() + 1) return CASVFS_ERR_INVALID_ARG;
    if (!joined.empty()) std::memcpy(buf, joined.data(), joined.size());
    buf[joined.size()] = '\0';
    return CASVFS_OK;
}

// Copy a plan into the C structs and
// always report the true totals, so a host can size both arrays in one sizing pass.
int32_t fill_range_plan(const std::vector<casvfs::MergedRangeRequest>& plan,
                        casvfs_range_request_t* out, size_t max_requests,
                        size_t* out_total_requests, size_t* out_total_chunks) {
    if (!out_total_requests) return CASVFS_ERR_INVALID_ARG;
    size_t total_chunks = 0;
    for (const auto& r : plan) total_chunks += r.chunks.size();
    *out_total_requests = plan.size();
    if (out_total_chunks) *out_total_chunks = total_chunks;
    if (!out || max_requests == 0) return CASVFS_OK;

    const size_t n = std::min(max_requests, plan.size());
    for (size_t i = 0; i < n; ++i) {
        out[i].remote_pack_id = plan[i].remote_pack_id;
        out[i].start_offset   = plan[i].start_offset;
        out[i].end_offset     = plan[i].end_offset;
        out[i].chunk_count    = static_cast<uint32_t>(plan[i].chunks.size());
        if (out[i].chunks == nullptr) continue;
        const size_t fit = std::min(static_cast<size_t>(out[i].chunks_capacity),
                                    plan[i].chunks.size());
        for (size_t c = 0; c < fit; ++c) {
            const auto& src = plan[i].chunks[c];
            casvfs_range_chunk_t& dst = out[i].chunks[c];
            std::memcpy(dst.chunk_id, src.chunk_id.data(), src.chunk_id.size());
            dst.remote_pack_id = src.remote_pack_id;
            dst.remote_offset  = src.remote_offset;
            dst.comp_len       = src.comp_len;
        }
    }
    return CASVFS_OK;
}

// "--max-gap 0" has to mean "do not merge across a hole": the option value is applied
// literally, and UINT64_MAX is how a caller asks for no limit at all.
void apply_range_options(uint64_t max_gap_bytes, uint64_t max_range_bytes,
                         casvfs::SyncPlanOptions& opts) {
    opts.max_gap_bytes   = max_gap_bytes;
    opts.max_range_bytes = max_range_bytes;
}

casvfs::SyncFilter make_filter(const char* tags_nl, const char* files_nl,
                               const uint32_t* locked_key_ids, size_t locked_key_id_count,
                               int32_t include_all_when_empty) {
    // A caller that builds the list with a Windows newline leaves a '\r' on every entry but the
    // last. getline() splits on '\n' only, so "core\r" would be appended verbatim and then match
    // no tag at all - the filter looks applied and quietly selects nothing.
    auto split = [](const char* list, std::vector<std::string>& out) {
        if (list == nullptr || list[0] == '\0') return;
        std::stringstream ss(list);
        std::string line;
        while (std::getline(ss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) out.push_back(line);
        }
    };
    casvfs::SyncFilter filter{};
    split(tags_nl, filter.tags);
    split(files_nl, filter.virtual_paths);
    if (locked_key_ids != nullptr) {
        filter.locked_key_ids.assign(locked_key_ids, locked_key_ids + locked_key_id_count);
    }
    filter.include_all_when_empty = include_all_when_empty != 0;
    return filter;
}

} // namespace

extern "C" {

CASVFS_API const char* CASVFS_CALL casvfs_version(void) {
    return "1.0.0";
}

CASVFS_API const char* CASVFS_CALL casvfs_codec_name(void) {
    return casvfs::active_codec_name();
}

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create(
    const char* storage_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes) {
    if (!storage_dir || storage_dir[0] == '\0') return nullptr;
    try {
        casvfs::VfsConfig cfg{};
        cfg.storage_dir     = storage_dir;
        cfg.max_volume_size = max_volume_size_bytes > 0
            ? max_volume_size_bytes : casvfs::kDefaultMaxVolumeSize;
        cfg.lru_cache_bytes = lru_cache_bytes > 0
            ? lru_cache_bytes : (32u * 1024u * 1024u);

        auto engine = std::make_unique<casvfs_engine>();
        engine->impl = std::make_unique<casvfs::CasVfs>(cfg);
        if (!engine->impl->init()) {
            return nullptr;
        }
        return engine.release();
    } catch (...) {
        return nullptr;
    }
}

CASVFS_API void CASVFS_CALL casvfs_destroy(casvfs_engine_t* engine) {
    delete engine;
}

CASVFS_API int32_t CASVFS_CALL casvfs_add_key(
    casvfs_engine_t* engine,
    uint32_t key_id,
    const uint8_t key32[32]) {
    if (!engine || !engine->impl || !key32) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::Key32 k{};
        std::memcpy(k.data(), key32, 32);
        engine->impl->add_key(key_id, k);
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_remove_key(
    casvfs_engine_t* engine,
    uint32_t key_id) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        // Removing an unknown key is a no-op, which keeps cleanup code idempotent.
        engine->impl->remove_key(key_id);
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_manifest(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len) {
    if (!engine || !engine->impl || !manifest_bytes || manifest_len == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::Manifest m{};
        if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, m)) {
            return CASVFS_ERR_CORRUPT;
        }
        return engine->impl->activate_manifest(m) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_ranges(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    const char* tags_nl,
    const char* files_nl,
    const uint32_t* locked_key_ids,
    size_t locked_key_id_count,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests,
    size_t max_requests,
    size_t* out_total_requests,
    size_t* out_total_chunks) {
    if (!engine || !engine->impl || !manifest_bytes || manifest_len == 0 || !out_total_requests) {
        return CASVFS_ERR_INVALID_ARG;
    }
    // A count without a pointer is a caller bug, not an empty list: silently planning the whole
    // release would download gigabytes it asked to narrow.
    if (locked_key_ids == nullptr && locked_key_id_count != 0) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::Manifest m{};
        // Bytes that arrived but do not parse are a corrupt argument, not an I/O failure; hosts
        // switch on that distinction.
        if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, m)) {
            return CASVFS_ERR_CORRUPT;
        }
        const casvfs::SyncFilter filter = make_filter(tags_nl, files_nl, locked_key_ids,
                                                      locked_key_id_count, include_all_when_empty);
        casvfs::SyncPlanOptions opts{};
        apply_range_options(max_gap_bytes, max_range_bytes, opts);
        const auto plan = engine->impl->build_range_sync_plan(m, filter, opts);
        return fill_range_plan(plan, out_requests, max_requests, out_total_requests,
                               out_total_chunks);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_commit_chunks(
    casvfs_engine_t* engine,
    const casvfs_chunk_input_t* chunks,
    size_t chunk_count) {
    if (!engine || !engine->impl || (!chunks && chunk_count > 0)) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        std::vector<casvfs::VolumeStore::PendingChunk> batch;
        batch.reserve(chunk_count);
        for (size_t i = 0; i < chunk_count; ++i) {
            if (!chunks[i].ciphertext && chunks[i].comp_len > 0) {
                return CASVFS_ERR_INVALID_ARG;
            }
            casvfs::VolumeStore::PendingChunk pc{};
            std::memcpy(pc.chunk_id.data(), chunks[i].chunk_id, 32);
            pc.ciphertext.assign(chunks[i].ciphertext, chunks[i].ciphertext + chunks[i].comp_len);
            // Verify BLAKE3(C) == ChunkID up front so crypto errors are distinguished from I/O errors
            if (casvfs::blake3_hash(pc.ciphertext.data(), pc.ciphertext.size()) != pc.chunk_id) {
                return CASVFS_ERR_CRYPTO;
            }
            batch.push_back(std::move(pc));
        }

        // The hashes were already checked above, chunk by chunk and before anything is
        // written, so a bad payload has returned CASVFS_ERR_CRYPTO by now and the store is
        // only ever handed verified bytes. That is why commit is called with
        // verify_hash = false, and why HashMismatch cannot come back here (it would be dead
        // code to map it). What is left is the store side: writing the volumes or the index
        // failed.
        casvfs::VolumeStore::CommitError why{};
        if (engine->impl->commit_downloaded_chunks(batch, nullptr, false, &why)) return CASVFS_OK;
        switch (why.reason) {
            case casvfs::VolumeStore::CommitFailure::VolumeWrite:
            case casvfs::VolumeStore::CommitFailure::IndexPersist:
                return CASVFS_ERR_IO;
            case casvfs::VolumeStore::CommitFailure::HashMismatch: // unreachable: see above
            case casvfs::VolumeStore::CommitFailure::None:
                break;
        }
        return CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API casvfs_file_t* CASVFS_CALL casvfs_open(
    casvfs_engine_t* engine,
    const char* virtual_path) {
    if (!engine || !engine->impl || !virtual_path) return nullptr;
    try {
        auto h = engine->impl->open(virtual_path);
        if (!h) return nullptr;
        auto f = std::make_unique<casvfs_file>();
        f->handle = std::move(h);
        return f.release();
    } catch (...) {
        return nullptr;
    }
}

CASVFS_API uint64_t CASVFS_CALL casvfs_file_size(const casvfs_file_t* file) {
    if (!file || !file->handle || !file->handle->entry) return 0;
    return file->handle->entry->raw_size;
}

CASVFS_API int64_t CASVFS_CALL casvfs_read_at(
    casvfs_engine_t* engine,
    const casvfs_file_t* file,
    uint64_t pos,
    void* dst,
    size_t len) {
    // A null destination with a non-zero length is a caller bug, not a zero-byte read: the
    // copy inside read_at would fault the host process instead of returning an error code.
    if (!engine || !engine->impl || !file || !file->handle || (!dst && len > 0)) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        int64_t n = engine->impl->read_at(*file->handle, pos, dst, len);
        return n >= 0 ? n : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API void CASVFS_CALL casvfs_close(casvfs_file_t* file) {
    delete file;
}

CASVFS_API int32_t CASVFS_CALL casvfs_extract_to_file(
    casvfs_engine_t* engine,
    const char* virtual_path,
    const char* dest_path) {
    if (!engine || !engine->impl || !virtual_path || !dest_path) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->extract_to_file(virtual_path, dest_path)
            ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

// ---- Manifest patch ----
//
// A patch is the file-table delta between two releases, so these are manifest operations: plan
// what it still needs, apply it, drop it. There is no stack and nothing is persisted - a restart
// returns to the release current_manifest.bin names.

namespace {

// Parses one patch image. An argument mistake and bytes that arrived but failed to parse are
// different answers: a host reacts to them differently (fix the call vs. re-download the patch).
int32_t load_one_patch(const uint8_t* buf, size_t len, casvfs::PatchManifest& out) {
    if (!buf || len == 0) return CASVFS_ERR_INVALID_ARG;
    if (!casvfs::deserialize_patch_manifest(buf, len, out)) return CASVFS_ERR_CORRUPT;
    return CASVFS_OK;
}

} // namespace

CASVFS_API int32_t CASVFS_CALL casvfs_plan_patch_ranges_bytes(
    casvfs_engine_t* engine, const uint8_t* patch_bytes, size_t patch_len, const char* tags_nl,
    const char* files_nl, const uint32_t* locked_key_ids, size_t locked_key_id_count,
    int32_t include_all_when_empty, uint64_t max_gap_bytes, uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests, size_t max_requests, size_t* out_total_requests,
    size_t* out_total_chunks) {
    if (!engine || !engine->impl || !out_total_requests) return CASVFS_ERR_INVALID_ARG;
    if (locked_key_ids == nullptr && locked_key_id_count != 0) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::PatchManifest patch{};
        const int32_t loaded = load_one_patch(patch_bytes, patch_len, patch);
        if (loaded != CASVFS_OK) return loaded;

        const casvfs::SyncFilter filter = make_filter(tags_nl, files_nl, locked_key_ids,
                                                      locked_key_id_count, include_all_when_empty);
        casvfs::SyncPlanOptions opts{};
        apply_range_options(max_gap_bytes, max_range_bytes, opts);
        const auto plan = engine->impl->build_range_sync_plan(patch, filter, opts);
        return fill_range_plan(plan, out_requests, max_requests, out_total_requests,
                               out_total_chunks);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_apply_patch_bytes(casvfs_engine_t* engine,
                                                        const uint8_t* patch_bytes,
                                                        size_t patch_len) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::PatchManifest patch{};
        const int32_t loaded = load_one_patch(patch_bytes, patch_len, patch);
        if (loaded != CASVFS_OK) return loaded;

        std::string why;
        if (!engine->impl->apply_patch(patch, &why)) {
            // A patch for another release, or one whose wanted chunks are absent, is a
            // caller-side state problem and retrying the same call cannot fix it.
            return CASVFS_ERR_INVALID_ARG;
        }
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_revert_patch(casvfs_engine_t* engine) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->revert_patch() ? CASVFS_OK : CASVFS_ERR_INTERNAL;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_current_patch_info(casvfs_engine_t* engine,
                                                         uint32_t* out_base_version,
                                                         uint32_t* out_patch_id) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        const auto patch = engine->impl->current_patch();
        // No patch is reported as 0/0 rather than as an error: "there is none" is a normal
        // answer a host asks for on every start.
        if (out_base_version) *out_base_version = patch.base_version;
        if (out_patch_id) *out_patch_id = patch.patch_id;
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_run_gc(
    casvfs_engine_t* engine,
    double compaction_threshold,
    uint32_t max_volumes,
    const char* tags_nl,
    const char* files_nl,
    const uint32_t* locked_key_ids,
    size_t locked_key_id_count,
    int32_t include_all_when_empty,
    const uint8_t* const* extra_manifests,
    const size_t* extra_manifest_lens,
    size_t extra_manifest_count,
    casvfs_gc_stats_t* out_stats) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    if (locked_key_ids == nullptr && locked_key_id_count != 0) return CASVFS_ERR_INVALID_ARG;
    if (extra_manifest_count > 0 && (!extra_manifests || !extra_manifest_lens)) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        double thr = (compaction_threshold > 0.0 && compaction_threshold <= 1.0)
            ? compaction_threshold : 0.35;

        const casvfs::SyncFilter filter = make_filter(tags_nl, files_nl, locked_key_ids,
                                                      locked_key_id_count, include_all_when_empty);
        // A host-protected manifest that does not parse is an argument error, not "no list":
        // dropping it would let this pass reclaim every chunk it still references.
        std::vector<casvfs::Manifest> extra;
        extra.reserve(extra_manifest_count);
        for (size_t i = 0; i < extra_manifest_count; ++i) {
            if (!extra_manifests[i] || extra_manifest_lens[i] == 0) {
                return CASVFS_ERR_INVALID_ARG;
            }
            casvfs::Manifest m{};
            if (!casvfs::deserialize_manifest(extra_manifests[i], extra_manifest_lens[i], m)) {
                return CASVFS_ERR_CORRUPT;
            }
            extra.push_back(std::move(m));
        }
        // max_volumes is taken literally: 0 means "delete 100% dead volumes but do not
        // compact anything", which a host that wants the cheapest possible pass cannot
        // express otherwise. It used to be replaced with 3.
        auto s = engine->impl->run_gc(thr, max_volumes, filter, extra);
        if (out_stats) {
            out_stats->volumes_scanned   = s.volumes_scanned;
            out_stats->volumes_deleted   = s.volumes_deleted;
            out_stats->volumes_compacted = s.volumes_compacted;
            out_stats->bytes_reclaimed   = s.bytes_reclaimed;
            out_stats->bytes_relocated   = s.bytes_relocated;
        }
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_is_file_ready(
    casvfs_engine_t* engine,
    const char* virtual_path) {
    if (!engine || !engine->impl || !virtual_path) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->is_file_ready(virtual_path) ? 1 : 0;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_missing_bytes(
    casvfs_engine_t* engine,
    const char* virtual_path,
    uint64_t* out_bytes) {
    if (!engine || !engine->impl || !virtual_path || !out_bytes) return CASVFS_ERR_INVALID_ARG;
    try {
        *out_bytes = engine->impl->file_missing_bytes(virtual_path);
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_tags(
    casvfs_engine_t* engine,
    const char* virtual_path,
    char* buf,
    size_t cap,
    size_t* out_len) {
    if (!engine || !engine->impl || !virtual_path) return CASVFS_ERR_INVALID_ARG;
    try {
        const auto tags = engine->impl->file_tags(virtual_path);
        return write_list(tags, buf, cap, out_len);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_list_files_by_tag(
    casvfs_engine_t* engine, const char* tag, char* buf, size_t cap, size_t* out_len) {
    if (!engine || !engine->impl || !tag) return CASVFS_ERR_INVALID_ARG;
    try {
        return write_list(engine->impl->list_files_by_tag(tag), buf, cap, out_len);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_rebuild_index(casvfs_engine_t* engine) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->rebuild_index() ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

} // extern "C"
