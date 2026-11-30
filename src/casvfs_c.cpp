#include "casvfs/casvfs_c.h"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/vfs.hpp"
#include <algorithm>
#include <cstring>
#include <memory>

struct casvfs_engine {
    std::unique_ptr<casvfs::CasVfs> impl;
};

struct casvfs_file {
    std::shared_ptr<casvfs::VirtualFileHandle> handle;
};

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
    if (engine && engine->impl) {
        engine->impl->clear_pending_manifests();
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
    size_t* out_total_requests) {
    if (!engine || !engine->impl || !manifest_bytes || manifest_len == 0 || !out_total_requests) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        casvfs::Manifest m{};
        if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, m)) {
            return CASVFS_ERR_CORRUPT;
        }
        casvfs::SyncPlanOptions opts{};
        if (max_gap_bytes > 0) opts.max_gap_bytes = max_gap_bytes;
        if (max_range_bytes > 0) opts.max_range_bytes = max_range_bytes;

        auto plan = engine->impl->build_range_sync_plan(m, opts);
        *out_total_requests = plan.size();
        if (out_requests && max_requests > 0) {
            const size_t n = std::min(max_requests, plan.size());
            for (size_t i = 0; i < n; ++i) {
                out_requests[i].remote_pack_id = plan[i].remote_pack_id;
                out_requests[i].start_offset   = plan[i].start_offset;
                out_requests[i].end_offset     = plan[i].end_offset;
                out_requests[i].chunk_count    = static_cast<uint32_t>(plan[i].chunks.size());
            }
        }
        return CASVFS_OK;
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

        return engine->impl->commit_downloaded_chunks(batch, m_ptr, false)
            ? CASVFS_OK : CASVFS_ERR_IO;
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
    if (!engine || !engine->impl || !file || !file->handle) return CASVFS_ERR_INVALID_ARG;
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

CASVFS_API int32_t CASVFS_CALL casvfs_run_gc(
    casvfs_engine_t* engine,
    double compaction_threshold,
    uint32_t max_volumes,
    casvfs_gc_stats_t* out_stats) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        double thr = (compaction_threshold > 0.0 && compaction_threshold <= 1.0)
            ? compaction_threshold : 0.35;
        uint32_t mv = max_volumes > 0 ? max_volumes : 3u;
        auto s = engine->impl->run_gc(thr, mv);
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

CASVFS_API int32_t CASVFS_CALL casvfs_rebuild_index(casvfs_engine_t* engine) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->rebuild_index() ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

} // extern "C"
