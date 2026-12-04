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

// Root manifests cross the C boundary as raw bytes, so this is the single place that turns
// them into a RootManifest. A payload that does not parse is a corrupt argument, not an I/O
// failure, and that distinction is what hosts switch on.
bool load_root_from_bytes(const uint8_t* bytes, size_t len, casvfs::RootManifest& out) {
    if (!bytes || len == 0) return false;
    return casvfs::deserialize_root_manifest(bytes, len, out);
}

// Shared by the monolithic and sharded range planners: copy a plan into the C structs and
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
                               int32_t include_all_when_empty) {
    casvfs::SyncFilter filter{};
    if (tags_nl != nullptr && tags_nl[0] != '\0') {
        std::stringstream ss(tags_nl);
        std::string line;
        while (std::getline(ss, line)) {
            if (!line.empty()) filter.tags.push_back(line);
        }
    }
    if (files_nl != nullptr && files_nl[0] != '\0') {
        std::stringstream ss(files_nl);
        std::string line;
        while (std::getline(ss, line)) {
            if (!line.empty()) filter.virtual_paths.push_back(line);
        }
    }
    filter.include_all_when_empty = include_all_when_empty != 0;
    return filter;
}

// One shard line, in the format the header documents.
std::string shard_plan_line(const casvfs::RootShard& shard) {
    static const char* kHex = "0123456789abcdef";
    std::string hex;
    hex.reserve(shard.shard_chunk_id.size() * 2);
    for (uint8_t b : shard.shard_chunk_id) {
        hex.push_back(kHex[b >> 4]);
        hex.push_back(kHex[b & 0x0Fu]);
    }
    return shard.shard_id + "\t" + std::to_string(shard.key_id) + "\t" +
           std::to_string(shard.remote_pack_id) + "\t" + std::to_string(shard.remote_offset) +
           "\t" + std::to_string(shard.comp_len) + "\t" + hex;
}

int32_t write_shard_plan(const std::vector<casvfs::RootShard>& shards, char* buf, size_t cap,
                         size_t* out_len) {
    std::vector<std::string> lines;
    lines.reserve(shards.size());
    for (const auto& shard : shards) lines.push_back(shard_plan_line(shard));
    return write_list(lines, buf, cap, out_len);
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
        // Write-then-publish: on CASVFS_ERR_IO the key is live neither in
        // keyring.bin nor in memory, so callers can retry without diverging.
        return engine->impl->add_key_and_save(key_id, k) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_add_key_ex(
    casvfs_engine_t* engine,
    uint32_t key_id,
    const uint8_t key32[32],
    int32_t persist_keyring) {
    if (!engine || !engine->impl || !key32) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::Key32 k{};
        std::memcpy(k.data(), key32, 32);
        if (persist_keyring == 0) {
            // Session-scoped key: nothing is written (not even by a later
            // save/persist call), so the key dies with the engine.
            engine->impl->add_key_session(key_id, k);
            return CASVFS_OK;
        }
        return engine->impl->add_key_and_save(key_id, k) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_remove_key(
    casvfs_engine_t* engine,
    uint32_t key_id) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        // Same write-then-publish contract: on CASVFS_ERR_IO the key is still live
        // in memory and on disk, so callers can retry. Removing an unknown key is
        // a no-op, which keeps cleanup code idempotent.
        return engine->impl->remove_key_and_save(key_id) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_manifest_bytes(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    int32_t persist_atomic) {
    if (!engine || !engine->impl || !manifest_bytes || manifest_len == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::Manifest m{};
        if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, m)) {
            return CASVFS_ERR_CORRUPT;
        }
        return engine->impl->activate_manifest(m, persist_atomic != 0)
            ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_manifest_file(
    casvfs_engine_t* engine,
    const char* manifest_path,
    int32_t persist_atomic) {
    if (!engine || !engine->impl || !manifest_path) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::Manifest m{};
        if (!casvfs::load_manifest_file(manifest_path, m)) {
            return CASVFS_ERR_IO;
        }
        return engine->impl->activate_manifest(m, persist_atomic != 0)
            ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_register_pending_manifest_bytes(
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
        return engine->impl->register_pending_manifest(m) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API void CASVFS_CALL casvfs_clear_pending_manifests(casvfs_engine_t* engine) {
    // A void entry point has no error code to report, but it still walks a directory and
    // unlinks files, so it can throw. Letting that cross the C boundary terminates the host
    // process; the in-memory list is already cleared by then, which is the part callers rely
    // on before re-registering.
    try {
        if (engine && engine->impl) {
            engine->impl->clear_pending_manifests();
        }
    } catch (...) {
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_ranges(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests,
    size_t max_requests,
    size_t* out_total_requests,
    size_t* out_total_chunks) {
    if (!engine || !engine->impl || !manifest_bytes || manifest_len == 0 ||
        !out_total_requests) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::Manifest m{};
        if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, m)) {
            return CASVFS_ERR_CORRUPT;
        }
        casvfs::SyncPlanOptions opts{};
        apply_range_options(max_gap_bytes, max_range_bytes, opts);
        const auto plan = engine->impl->build_range_sync_plan(m, opts);
        return fill_range_plan(plan, out_requests, max_requests, out_total_requests,
                               out_total_chunks);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_ranges_filtered(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    const char* tags_nl,
    const char* files_nl,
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
    try {
        casvfs::Manifest m{};
        if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, m)) {
            return CASVFS_ERR_CORRUPT;
        }
        const casvfs::SyncFilter filter =
            make_filter(tags_nl, files_nl, include_all_when_empty);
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
    size_t chunk_count,
    const uint8_t* optional_manifest_bytes,
    size_t optional_manifest_len) {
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

        casvfs::Manifest m{};
        const casvfs::Manifest* m_ptr = nullptr;
        if (optional_manifest_bytes && optional_manifest_len > 0) {
            if (!casvfs::deserialize_manifest(optional_manifest_bytes, optional_manifest_len, m)) {
                return CASVFS_ERR_CORRUPT;
            }
            m_ptr = &m;
        }

        // The hashes were already checked above, chunk by chunk and before anything is
        // written, so a bad payload has returned CASVFS_ERR_CRYPTO by now and the store is
        // only ever handed verified bytes. That is why commit is called with
        // verify_hash = false, and why HashMismatch cannot come back here (it would be dead
        // code to map it). What is left is the store side: writing the volumes or the index
        // failed, or the update was refused after the chunks landed.
        casvfs::VolumeStore::CommitError why{};
        if (engine->impl->commit_downloaded_chunks(batch, m_ptr, false, &why)) return CASVFS_OK;
        switch (why.reason) {
            case casvfs::VolumeStore::CommitFailure::VolumeWrite:
            case casvfs::VolumeStore::CommitFailure::IndexPersist:
                return CASVFS_ERR_IO;
            case casvfs::VolumeStore::CommitFailure::HashMismatch: // unreachable: see above
            case casvfs::VolumeStore::CommitFailure::None:
                break;
        }
        return CASVFS_ERR_IO; // activation was refused after a successful commit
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

// ---- Patch hotfix stack ----

namespace {

// Parses the caller's patch array into manifests. Returns a C ABI status: an argument mistake
// and bytes that arrived but failed to parse are different answers, and a host reacts to them
// differently (fix the call vs. re-download the patch).
int32_t load_patches(const uint8_t* const* bufs, const size_t* lens, size_t count,
                     std::vector<casvfs::PatchManifest>& out) {
    if (count > 0 && (!bufs || !lens)) return CASVFS_ERR_INVALID_ARG;
    if (count > casvfs::kMaxActivePatches) return CASVFS_ERR_INVALID_ARG;
    out.clear();
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        if (!bufs[i] || lens[i] == 0) return CASVFS_ERR_INVALID_ARG;
        casvfs::PatchManifest pm{};
        if (!casvfs::deserialize_patch_manifest(bufs[i], lens[i], pm)) return CASVFS_ERR_CORRUPT;
        out.push_back(std::move(pm));
    }
    return CASVFS_OK;
}

} // namespace

CASVFS_API int32_t CASVFS_CALL casvfs_plan_patches_ranges_bytes(
    casvfs_engine_t* engine, const uint8_t* const* patch_bufs, const size_t* patch_lens,
    size_t patch_count, const char* tags_nl, const char* files_nl, int32_t include_all_when_empty,
    uint64_t max_gap_bytes, uint64_t max_range_bytes, casvfs_range_request_t* out_requests,
    size_t max_requests, size_t* out_total_requests, size_t* out_total_chunks) {
    if (!engine || !engine->impl || !out_total_requests || patch_count == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        std::vector<casvfs::PatchManifest> patches;
        const int32_t loaded = load_patches(patch_bufs, patch_lens, patch_count, patches);
        if (loaded != CASVFS_OK) return loaded;

        const casvfs::SyncFilter filter =
            make_filter(tags_nl, files_nl, include_all_when_empty);
        casvfs::SyncPlanOptions opts{};
        apply_range_options(max_gap_bytes, max_range_bytes, opts);
        // The array overload merges every layer's plan before filtering, so a chunk shared by
        // two layers is one entry and the ranges merge across layers.
        const auto plan = engine->impl->build_range_sync_plan(patches, filter, opts);
        return fill_range_plan(plan, out_requests, max_requests, out_total_requests,
                               out_total_chunks);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_register_pending_patches_bytes(
    casvfs_engine_t* engine, const uint8_t* const* patch_bufs, const size_t* patch_lens,
    size_t patch_count) {
    if (!engine || !engine->impl || patch_count == 0) return CASVFS_ERR_INVALID_ARG;
    try {
        std::vector<casvfs::PatchManifest> patches;
        const int32_t loaded = load_patches(patch_bufs, patch_lens, patch_count, patches);
        if (loaded != CASVFS_OK) return loaded;
        std::string why;
        if (!engine->impl->register_pending_patches(patches, &why)) {
            // An inconsistent stack is the caller's data being wrong, not an I/O failure; the
            // distinction matters because only one of them is worth retrying.
            return why.find("could not write") != std::string::npos ? CASVFS_ERR_IO
                                                                    : CASVFS_ERR_INVALID_ARG;
        }
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_patches_bytes(
    casvfs_engine_t* engine, const uint8_t* const* patch_bufs, const size_t* patch_lens,
    size_t patch_count, int32_t persist_atomic) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        // count == 0 is the declared-empty stack, which means "no hotfix": the same thing
        // clear_patches() does, reached through the usual entry point.
        if (patch_count == 0) {
            return engine->impl->clear_patches(persist_atomic != 0) ? CASVFS_OK : CASVFS_ERR_IO;
        }
        std::vector<casvfs::PatchManifest> patches;
        const int32_t loaded = load_patches(patch_bufs, patch_lens, patch_count, patches);
        if (loaded != CASVFS_OK) return loaded;

        std::string why;
        if (!engine->impl->activate_patches(patches, persist_atomic != 0, &why)) {
            return why.find("could not write") != std::string::npos ? CASVFS_ERR_IO
                                                                    : CASVFS_ERR_INVALID_ARG;
        }
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_clear_patches(casvfs_engine_t* engine,
                                                    int32_t persist_atomic) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->clear_patches(persist_atomic != 0) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_current_patches_info(casvfs_engine_t* engine,
                                                           uint32_t* out_base_version,
                                                           uint32_t* out_patch_ids, size_t cap,
                                                           size_t* out_count) {
    if (!engine || !engine->impl || !out_count) return CASVFS_ERR_INVALID_ARG;
    try {
        const auto patches = engine->impl->current_patches();
        *out_count = patches.size();
        if (out_base_version) {
            *out_base_version = patches.empty() ? 0 : patches.front().base_version;
        }
        // cap == 0 with a non-null buffer means "size only", which lets a host avoid a
        // two-call dance when it already knows the bound.
        if (out_patch_ids && cap > 0) {
            const size_t n = std::min(cap, patches.size());
            for (size_t i = 0; i < n; ++i) out_patch_ids[i] = patches[i].patch_id;
        }
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_run_gc(
    casvfs_engine_t* engine,
    double compaction_threshold,
    uint32_t max_volumes,
    casvfs_gc_stats_t* out_stats) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        double thr = (compaction_threshold > 0.0 && compaction_threshold <= 1.0)
            ? compaction_threshold : 0.35;
        // max_volumes is taken literally: 0 means "delete 100% dead volumes but do not
        // compact anything", which a host that wants the cheapest possible pass cannot
        // express otherwise. It used to be replaced with 3.
        auto s = engine->impl->run_gc(thr, max_volumes);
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


CASVFS_API int32_t CASVFS_CALL casvfs_plan_shards_bytes(
    casvfs_engine_t* engine, const uint8_t* root_bytes, size_t root_len, int32_t include_all,
    char* buf, size_t cap, size_t* out_len) {
    // A null buffer or a zero length is an argument mistake; only bytes that arrived and
    // failed validation are CORRUPT. Reporting the first case as "corrupt" sends the host
    // looking for a network problem that does not exist.
    if (!engine || !engine->impl || (!root_bytes && root_len > 0) || root_len == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::RootManifest root{};
        if (!load_root_from_bytes(root_bytes, root_len, root)) return CASVFS_ERR_CORRUPT;
        casvfs::ShardPlanOptions opts{};
        opts.include_all = include_all != 0;
        return write_shard_plan(engine->impl->plan_shards(root, opts), buf, cap, out_len);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_prefetch_shards_bytes(
    casvfs_engine_t* engine, const uint8_t* root_bytes, size_t root_len, char* buf, size_t cap,
    size_t* out_len) {
    // A null buffer or a zero length is an argument mistake; only bytes that arrived and
    // failed validation are CORRUPT. Reporting the first case as "corrupt" sends the host
    // looking for a network problem that does not exist.
    if (!engine || !engine->impl || (!root_bytes && root_len > 0) || root_len == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::RootManifest root{};
        if (!load_root_from_bytes(root_bytes, root_len, root)) return CASVFS_ERR_CORRUPT;
        return write_shard_plan(engine->impl->plan_prefetch_shards(root), buf, cap, out_len);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_shard_ranges_bytes(
    casvfs_engine_t* engine, const uint8_t* root_bytes, size_t root_len, const char* shard_id,
    const char* tags_nl, const char* files_nl, int32_t include_all_when_empty,
    uint64_t max_gap_bytes, uint64_t max_range_bytes, casvfs_range_request_t* out_requests,
    size_t max_requests, size_t* out_total_requests, size_t* out_total_chunks) {
    if (!engine || !engine->impl || !shard_id || shard_id[0] == '\0' || !out_total_requests ||
        (!root_bytes && root_len > 0) || root_len == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::RootManifest root{};
        if (!load_root_from_bytes(root_bytes, root_len, root)) return CASVFS_ERR_CORRUPT;
        const casvfs::RootShard* entry = root.find_shard(shard_id);
        if (entry == nullptr) return CASVFS_ERR_NOT_FOUND;

        // The sub-manifest has to be local already: it is a chunk, fetched and verified like
        // data, and planning against the root alone cannot see a shard's files.
        std::vector<casvfs::MountedShard> shards;
        if (!engine->impl->load_shard_manifests({*entry}, shards)) return CASVFS_ERR_NOT_FOUND;

        const casvfs::SyncFilter filter =
            make_filter(tags_nl, files_nl, include_all_when_empty);
        casvfs::SyncPlanOptions opts{};
        apply_range_options(max_gap_bytes, max_range_bytes, opts);
        // MountedShard overload: the envelope AAD is bound to the shard id, so planning with
        // the bare manifest would read every envelope as locked and report nothing missing.
        const auto plan = engine->impl->build_range_sync_plan(shards.front(), filter, opts);
        return fill_range_plan(plan, out_requests, max_requests, out_total_requests,
                               out_total_chunks);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_register_pending_root_bytes(
    casvfs_engine_t* engine, const uint8_t* root_bytes, size_t root_len,
    const char* shard_ids_nl) {
    // A null buffer or a zero length is an argument mistake; only bytes that arrived and
    // failed validation are CORRUPT. Reporting the first case as "corrupt" sends the host
    // looking for a network problem that does not exist.
    if (!engine || !engine->impl || (!root_bytes && root_len > 0) || root_len == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::RootManifest root{};
        if (!load_root_from_bytes(root_bytes, root_len, root)) return CASVFS_ERR_CORRUPT;
        std::vector<std::string> ids;
        if (shard_ids_nl != nullptr && shard_ids_nl[0] != '\0') {
            std::stringstream ss(shard_ids_nl);
            std::string line;
            while (std::getline(ss, line)) {
                if (!line.empty()) ids.push_back(line);
            }
        }
        return engine->impl->register_pending_root(root, ids) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_current_root_bytes(
    casvfs_engine_t* engine, uint8_t* buf, size_t cap, size_t* out_len) {
    if (!engine || !engine->impl || !out_len) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::RootManifest root{};
        if (!engine->impl->current_root(root)) {
            // Monolithic release: an empty answer, not an error.
            *out_len = 0;
            if (buf && cap > 0) buf[0] = 0;
            return CASVFS_OK;
        }
        const auto bytes = casvfs::serialize_root_manifest(root);
        *out_len = bytes.size();
        if (!buf) return CASVFS_OK; // sizing call
        if (cap < bytes.size()) return CASVFS_ERR_INVALID_ARG;
        std::memcpy(buf, bytes.data(), bytes.size());
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_root_bytes(
    casvfs_engine_t* engine, const uint8_t* root_bytes, size_t root_len,
    int32_t persist_atomic) {
    // A null buffer or a zero length is an argument mistake; only bytes that arrived and
    // failed validation are CORRUPT. Reporting the first case as "corrupt" sends the host
    // looking for a network problem that does not exist.
    if (!engine || !engine->impl || (!root_bytes && root_len > 0) || root_len == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::RootManifest root{};
        if (!load_root_from_bytes(root_bytes, root_len, root)) return CASVFS_ERR_CORRUPT;
        // A refused mount says nothing about I/O: a shard payload or its data is missing,
        // which the host fixes by finishing the download.
        return engine->impl->activate_root(root, persist_atomic != 0) ? CASVFS_OK
                                                                      : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_root_file(
    casvfs_engine_t* engine, const char* root_path, int32_t persist_atomic) {
    if (!engine || !engine->impl || !root_path || root_path[0] == '\0') {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::RootManifest root{};
        // The path itself was checked above; from here on a failure means the file could
        // not be read or does not hold a valid root, which is not an argument problem.
        if (!casvfs::load_root_manifest_file(root_path, root)) return CASVFS_ERR_IO;
        return engine->impl->activate_root(root, persist_atomic != 0) ? CASVFS_OK
                                                                      : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_set_download_profile(
    casvfs_engine_t* engine, const uint8_t* root_bytes, size_t root_len,
    const char* profile_name) {
    if (!engine || !engine->impl || !profile_name || profile_name[0] == '\0' ||
        (!root_bytes && root_len > 0) || root_len == 0) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::RootManifest root{};
        if (!load_root_from_bytes(root_bytes, root_len, root)) return CASVFS_ERR_CORRUPT;
        // Unknown profile and failed publish are different answers: the first is a bad
        // argument, the second means the subscription did not change.
        if (root.find_profile(profile_name) == nullptr) return CASVFS_ERR_INVALID_ARG;
        return engine->impl->set_download_profile(root, profile_name) ? CASVFS_OK
                                                                     : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_subscribe_prefetch_shard(
    casvfs_engine_t* engine, const char* shard_id) {
    if (!engine || !engine->impl || !shard_id || shard_id[0] == '\0') {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        return engine->impl->subscribe_prefetch_shard(shard_id) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_unsubscribe_prefetch_shard(
    casvfs_engine_t* engine, const char* shard_id) {
    if (!engine || !engine->impl || !shard_id || shard_id[0] == '\0') {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        return engine->impl->unsubscribe_prefetch_shard(shard_id) ? CASVFS_OK
                                                                  : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_prefetch_shards(
    casvfs_engine_t* engine, char* buf, size_t cap, size_t* out_len) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return write_list(engine->impl->prefetch_shards(), buf, cap, out_len);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_subscribe_tag(casvfs_engine_t* engine, const char* tag) {
    if (!engine || !engine->impl || !tag || tag[0] == '\0') return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->subscribe_tag(tag) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_unsubscribe_tag(casvfs_engine_t* engine, const char* tag) {
    if (!engine || !engine->impl || !tag || tag[0] == '\0') return CASVFS_ERR_INVALID_ARG;
    // The default tag is the fallback subscription, so dropping it is an invalid
    // request rather than a failure to persist. Check it here: unsubscribe_tag() also
    // returns false when subscriptions.bin could not be written, and reporting that as
    // "invalid argument" would send the caller looking for a bug in its own arguments.
    if (std::strcmp(tag, casvfs::kDefaultTag) == 0) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->unsubscribe_tag(tag) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_pin_file(casvfs_engine_t* engine, const char* virtual_path) {
    if (!engine || !engine->impl || !virtual_path || virtual_path[0] == '\0') {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        return engine->impl->pin_file(virtual_path) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_unpin_file(casvfs_engine_t* engine, const char* virtual_path) {
    if (!engine || !engine->impl || !virtual_path || virtual_path[0] == '\0') {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        return engine->impl->unpin_file(virtual_path) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_subscribed_tags(
    casvfs_engine_t* engine, char* buf, size_t cap, size_t* out_len) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return write_list(engine->impl->subscribed_tags(), buf, cap, out_len);
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_pinned_files(
    casvfs_engine_t* engine, char* buf, size_t cap, size_t* out_len) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return write_list(engine->impl->pinned_files(), buf, cap, out_len);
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
