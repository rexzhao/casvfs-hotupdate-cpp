#include "casvfs/casvfs_c.h"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/vfs.hpp"
#include <algorithm>
#include <cstring>
#include <sstream>
#include <memory>
#include <mutex>

struct casvfs_engine {
    std::unique_ptr<casvfs::CasVfs> impl;
};

struct casvfs_file {
    std::shared_ptr<casvfs::VirtualFileHandle> handle;
};

// A built download plan. Immutable after construction: get_range is pure reads, which is what
// lets a host query it from several download threads.
//
// The ranges already carry each chunk's location inside the range, so commit_range needs nothing
// beyond the byte buffer the host fetched.
struct casvfs_plan {
    std::vector<casvfs::MergedRangeRequest> ranges;
    // The engine that built it. A plan's chunk ids were resolved against that engine's keyring and
    // store; committing into a different one would write bytes it cannot describe.
    casvfs_engine_t* engine = nullptr;

    // Verified chunks waiting to be written. See CASVFS_PLAN_FLUSH_BYTES for why they wait at all.
    // Guarded by commit_mu_: hosts download ranges in parallel and commit them as they finish.
    std::mutex commit_mu;
    std::vector<casvfs::VolumeStore::PendingChunk> pending;
    size_t pending_bytes = 0;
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

namespace {

// Parses one patch image. An argument mistake and bytes that arrived but failed to parse are
// different answers: a host reacts to them differently (fix the call vs. re-download the patch).
int32_t load_one_patch(const uint8_t* buf, size_t len, casvfs::PatchManifest& out) {
    if (!buf || len == 0) return CASVFS_ERR_INVALID_ARG;
    if (!casvfs::deserialize_patch_manifest(buf, len, out)) return CASVFS_ERR_CORRUPT;
    return CASVFS_OK;
}

} // namespace

namespace {

// Builds the handle from a ready range list. Shared by the release and patch entry points so the
// two cannot drift in how they report an empty plan.
casvfs_plan_t* make_plan(casvfs_engine_t* engine,
                         std::vector<casvfs::MergedRangeRequest> ranges) {
    auto* plan = new (std::nothrow) casvfs_plan();
    if (plan == nullptr) return nullptr;
    plan->ranges = std::move(ranges);
    plan->engine = engine;
    return plan;
}

// Everything both entry points do before building: validate, make the filter, size the ranges.
// Returns CASVFS_OK and leaves `filter`/`opts` ready, or an error code the caller returns as-is.
int32_t plan_arguments(const uint32_t* locked_key_ids, size_t locked_key_id_count,
                       const char* tags_nl, const char* files_nl, int32_t include_all_when_empty,
                       uint64_t max_gap_bytes, uint64_t max_range_bytes,
                       casvfs::SyncFilter& filter, casvfs::SyncPlanOptions& opts) {
    // A count without a pointer is a caller bug, not an empty list: silently planning the whole
    // release would download gigabytes it asked to narrow.
    if (locked_key_ids == nullptr && locked_key_id_count != 0) return CASVFS_ERR_INVALID_ARG;
    filter = make_filter(tags_nl, files_nl, locked_key_ids, locked_key_id_count,
                         include_all_when_empty);
    apply_range_options(max_gap_bytes, max_range_bytes, opts);
    return CASVFS_OK;
}

} // namespace

CASVFS_API casvfs_plan_t* CASVFS_CALL casvfs_plan_create(
    casvfs_engine_t* engine,
    const uint8_t* manifest_bytes,
    size_t manifest_len,
    const char* tags_nl,
    const char* files_nl,
    const uint32_t* locked_key_ids,
    size_t locked_key_id_count,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes) {
    if (!engine || !engine->impl || !manifest_bytes || manifest_len == 0) return nullptr;
    try {
        casvfs::Manifest m{};
        // Bytes that arrived but do not parse are a corrupt argument, not an I/O failure. The
        // handle constructor has no error channel, so a NULL return is the whole report; a host
        // that needs to tell "corrupt" from "out of memory" validates the manifest itself first.
        if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, m)) return nullptr;
        casvfs::SyncFilter filter{};
        casvfs::SyncPlanOptions opts{};
        if (plan_arguments(locked_key_ids, locked_key_id_count, tags_nl, files_nl,
                           include_all_when_empty, max_gap_bytes, max_range_bytes, filter,
                           opts) != CASVFS_OK) {
            return nullptr;
        }
        return make_plan(engine, engine->impl->build_range_sync_plan(m, filter, opts));
    } catch (...) {
        return nullptr;
    }
}

CASVFS_API casvfs_plan_t* CASVFS_CALL casvfs_plan_create_patch(
    casvfs_engine_t* engine,
    const uint8_t* patch_bytes,
    size_t patch_len,
    const char* tags_nl,
    const char* files_nl,
    const uint32_t* locked_key_ids,
    size_t locked_key_id_count,
    int32_t include_all_when_empty,
    uint64_t max_gap_bytes,
    uint64_t max_range_bytes) {
    if (!engine || !engine->impl) return nullptr;
    try {
        casvfs::PatchManifest patch{};
        if (load_one_patch(patch_bytes, patch_len, patch) != CASVFS_OK) return nullptr;
        casvfs::SyncFilter filter{};
        casvfs::SyncPlanOptions opts{};
        if (plan_arguments(locked_key_ids, locked_key_id_count, tags_nl, files_nl,
                           include_all_when_empty, max_gap_bytes, max_range_bytes, filter,
                           opts) != CASVFS_OK) {
            return nullptr;
        }
        return make_plan(engine, engine->impl->build_range_sync_plan(patch, filter, opts));
    } catch (...) {
        return nullptr;
    }
}

CASVFS_API size_t CASVFS_CALL casvfs_plan_range_count(const casvfs_plan_t* plan) {
    return plan == nullptr ? 0 : plan->ranges.size();
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_get_range(const casvfs_plan_t* plan,
                                                     size_t range_index,
                                                     uint32_t* out_pack_id,
                                                     uint64_t* out_start_offset,
                                                     uint64_t* out_end_offset) {
    if (plan == nullptr || range_index >= plan->ranges.size()) return CASVFS_ERR_INVALID_ARG;
    const auto& r = plan->ranges[range_index];
    if (out_pack_id != nullptr) *out_pack_id = r.remote_pack_id;
    if (out_start_offset != nullptr) *out_start_offset = r.start_offset;
    if (out_end_offset != nullptr) *out_end_offset = r.end_offset;
    return CASVFS_OK;
}

namespace {

// Writes the buffer out. Requires plan.commit_mu. Hashes were verified when the chunks were
// accepted, so the store is told not to repeat that pass.
//
// A failure leaves the buffer intact rather than discarding it: the caller is told the commit
// failed, and dropping the bytes would push the blame onto a later range that has nothing to do
// with it. Retrying or destroying both keep the data accounted for.
bool flush_pending(casvfs_engine_t* engine, casvfs_plan& plan) {
    if (plan.pending.empty()) return true;
    if (!engine->impl->commit_downloaded_chunks(plan.pending, nullptr, false)) return false;
    plan.pending.clear();
    plan.pending_bytes = 0;
    return true;
}

} // namespace

CASVFS_API int32_t CASVFS_CALL casvfs_plan_commit_range(casvfs_engine_t* engine,
                                                        casvfs_plan_t* plan,
                                                        size_t range_index,
                                                        const uint8_t* range_bytes,
                                                        size_t range_len) {
    if (!engine || !engine->impl || plan == nullptr) return CASVFS_ERR_INVALID_ARG;
    // A plan's chunk ids were resolved against the engine that built it. Writing them into another
    // store would land bytes that engine cannot describe, and the caller would never see an error.
    if (plan->engine != engine) return CASVFS_ERR_INVALID_ARG;
    if (range_index >= plan->ranges.size()) return CASVFS_ERR_INVALID_ARG;
    const auto& r = plan->ranges[range_index];
    if (!range_bytes && range_len > 0) return CASVFS_ERR_INVALID_ARG;

    // The buffer must hold exactly this range. Anything else is a truncated or over-read HTTP
    // response, and slicing it would produce chunks that fail verification with a misleading
    // cause - so it is refused here, before any byte is interpreted.
    const uint64_t want = r.end_offset - r.start_offset + 1;
    if (static_cast<uint64_t>(range_len) != want) return CASVFS_ERR_INVALID_ARG;

    try {
        std::vector<casvfs::VolumeStore::PendingChunk> batch;
        batch.reserve(r.chunks.size());
        size_t batch_bytes = 0;
        for (const auto& c : r.chunks) {
            // The chunk's own location within the range: gap bytes are downloaded but ignored.
            if (c.remote_offset < r.start_offset) return CASVFS_ERR_CORRUPT;
            const uint64_t rel = c.remote_offset - r.start_offset;
            // Subtracting rather than adding: rel + comp_len can wrap for a corrupt plan, and a
            // wrapped sum passes a ">" test it should fail.
            if (rel > want || c.comp_len > want - rel) return CASVFS_ERR_CORRUPT;

            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = c.chunk_id;
            pc.ciphertext.assign(range_bytes + rel, range_bytes + rel + c.comp_len);
            // Verified here so a corrupt transfer is reported as crypto, not as a write failure.
            // This is the only verification: flush_pending() hand the batch to the store with
            // verify_hash = false, because redoing it there would hash every byte twice.
            if (casvfs::blake3_hash(pc.ciphertext.data(), pc.ciphertext.size()) != pc.chunk_id) {
                return CASVFS_ERR_CRYPTO;
            }
            batch_bytes += pc.ciphertext.size();
            batch.push_back(std::move(pc));
        }

        // Append to the buffer and write only when it is worth a batch. Nothing about this is
        // visible to the caller: the same function either buffers or writes, and every committed
        // range is durable before the plan is destroyed.
        std::lock_guard<std::mutex> guard(plan->commit_mu);
        plan->pending_bytes += batch_bytes;
        for (auto& c : batch) plan->pending.push_back(std::move(c));
        if (plan->pending_bytes < CASVFS_PLAN_FLUSH_BYTES &&
            plan->pending.size() < CASVFS_PLAN_FLUSH_CHUNKS) {
            return CASVFS_OK;
        }
        return flush_pending(engine, *plan) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_flush(casvfs_engine_t* engine, casvfs_plan_t* plan) {
    if (!engine || !engine->impl || plan == nullptr) return CASVFS_ERR_INVALID_ARG;
    if (plan->engine != engine) return CASVFS_ERR_INVALID_ARG;
    try {
        std::lock_guard<std::mutex> guard(plan->commit_mu);
        // A failed write leaves the buffer intact, so the caller can retry or free the handle.
        return flush_pending(engine, *plan) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API void CASVFS_CALL casvfs_plan_destroy(casvfs_plan_t* plan) {
    if (plan == nullptr) return;
    // Anything still buffered is written before the handle goes away, so a host that never called
    // casvfs_plan_flush does not lose the tail. The result cannot be reported here - that is what
    // the explicit flush is for - so this is a best-effort backstop, not the error path.
    //
    // Every step is wrapped: an exception reaching C would terminate the process, and a destructor
    // is the last place it should be able to happen.
    try {
        if (plan->engine != nullptr && plan->engine->impl) {
            std::lock_guard<std::mutex> guard(plan->commit_mu);
            flush_pending(plan->engine, *plan);
        }
    } catch (...) {
        // Deliberately swallowed: there is no way to report it and the handle is going away
        // regardless. A caller that needs to know must call casvfs_plan_flush.
    }
    delete plan;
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
    int32_t include_all_when_empty,
    const uint8_t* const* extra_manifests,
    const size_t* extra_manifest_lens,
    size_t extra_manifest_count,
    casvfs_gc_stats_t* out_stats) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    if (extra_manifest_count > 0 && (!extra_manifests || !extra_manifest_lens)) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        double thr = (compaction_threshold > 0.0 && compaction_threshold <= 1.0)
            ? compaction_threshold : 0.35;

        const casvfs::SyncFilter filter = make_filter(tags_nl, files_nl, nullptr, 0,
                                                      include_all_when_empty);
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
