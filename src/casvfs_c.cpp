#include "casvfs/casvfs_c.h"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/vfs.hpp"
#include "compact_file_table.hpp"
#include <algorithm>
#include <cstring>
#include <sstream>
#include <memory>
#include <mutex>

struct casvfs_engine {
    std::shared_ptr<casvfs::CasVfs> impl;
};

struct casvfs_file {
    std::shared_ptr<casvfs::VirtualFileHandle> handle;
    // Identity of the originating engine: both pointer identity and a non-owning weak_ptr to its
    // CasVfs impl so a newly created engine allocated at the same address cannot adopt a stale
    // handle from a destroyed engine.
    const casvfs_engine_t*          owner = nullptr;
    std::weak_ptr<casvfs::CasVfs>   impl_weak;
};

// A built download plan. Immutable after construction: get_range is pure reads, which is what
// lets a host query it from several download threads.
//
// The ranges already carry each chunk's location inside the range, so commit_range needs nothing
// beyond the byte buffer the host fetched.
// A base release plus the patches that lead away from it, owned by the caller.
//
// A plain value: building one costs a few copies of already-parsed manifests, and the alternative -
// a handle into the engine's state - would make "assemble the target for a version I am not
// serving" impossible, which is the whole reason the type exists.
struct TargetPlanCacheBox {
    std::mutex                                mu;
    std::shared_ptr<casvfs::TargetPlanCache>  cache;
};

struct casvfs_target {
    // Shared with any casvfs_plan created from this target (copy-on-write in add_patch), so
    // creating small streaming plans never deep-copies a 35 MB base Manifest.
    std::shared_ptr<casvfs::ReleaseTarget> value = std::make_shared<casvfs::ReleaseTarget>();
    // Lazily populated decoded file table reused across repeated casvfs_plan_build() calls on the
    // same target. Cleared on add_patch, release_cache, and target destruction.
    std::shared_ptr<TargetPlanCacheBox>    cache_box = std::make_shared<TargetPlanCacheBox>();
};

struct casvfs_plan {
    std::vector<casvfs::MergedRangeRequest> ranges;
    // Lowercase hex of each range's pack hash, parallel to `ranges`. Materialised once at build
    // time because the ABI hands out `const char*`: the string has to outlive the call and belong
    // to the plan, which is what makes it valid until casvfs_plan_destroy().
    std::vector<std::string>               pack_hex;
    // The engine that built it (checked by pointer identity) plus a non-owning weak_ptr to its
    // CasVfs impl so destroying the plan after casvfs_destroy(engine) cannot use-after-free.
    casvfs_engine_t*                engine = nullptr;
    std::weak_ptr<casvfs::CasVfs>   impl_weak;

    // Configuration, accumulated until build() freezes it. `built` is what makes the two phases
    // distinguishable: after it, every setter refuses and the range list is read-only.
    bool                   built = false;
    casvfs::SyncFilter     filter{};
    casvfs::SyncPlanOptions opts{};
    // Shared immutable reference to the target and its plan cache until build() finishes.
    std::shared_ptr<const casvfs::ReleaseTarget> target;
    std::shared_ptr<TargetPlanCacheBox>          target_cache;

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


casvfs::SyncFilter make_filter(const char* tags_nl, const char* files_nl,
                               const uint32_t* locked_key_ids, size_t locked_key_id_count) {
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
    // A leading '-' marks an exclusion, so one list can carry both. The signature stays the same:
    // there is exactly one tag list, and a host that wants a denylist writes "-starter".
    split(tags_nl, filter.tags);
    {
        std::vector<std::string> included;
        for (auto& tag : filter.tags) {
            if (tag.size() > 1 && tag.front() == '-') {
                filter.exclude_tags.push_back(tag.substr(1));
            } else {
                included.push_back(std::move(tag));
            }
        }
        filter.tags = std::move(included);
    }
    split(files_nl, filter.virtual_paths);
    if (locked_key_ids != nullptr) {
        filter.locked_key_ids.assign(locked_key_ids, locked_key_ids + locked_key_id_count);
    }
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

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_seed(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes) {
    if (!storage_dir || storage_dir[0] == '\0') return nullptr;
    try {
        casvfs::VfsConfig cfg{};
        cfg.storage_dir     = storage_dir;
        if (seed_dir != nullptr && seed_dir[0] != '\0') cfg.seed_dir = seed_dir;
        cfg.max_volume_size = max_volume_size_bytes > 0
            ? max_volume_size_bytes : casvfs::kDefaultMaxVolumeSize;
        cfg.lru_cache_bytes = lru_cache_bytes > 0
            ? lru_cache_bytes : (32u * 1024u * 1024u);

        auto engine = std::make_unique<casvfs_engine>();
        engine->impl = std::make_shared<casvfs::CasVfs>(cfg);
        if (!engine->impl->init()) {
            return nullptr;
        }
        return engine.release();
    } catch (...) {
        return nullptr;
    }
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
        engine->impl = std::make_shared<casvfs::CasVfs>(cfg);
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

namespace {

void detach_target_for_mutation(casvfs_target* target) {
    if (target->value.use_count() > 1) {
        target->value     = std::make_shared<casvfs::ReleaseTarget>(*target->value);
        target->cache_box = std::make_shared<TargetPlanCacheBox>();
    } else if (target->cache_box) {
        std::lock_guard<std::mutex> cg(target->cache_box->mu);
        target->cache_box->cache.reset();
    }
}

} // namespace

CASVFS_API casvfs_target_t* CASVFS_CALL casvfs_target_create(const uint8_t* manifest_bytes,
                                                             size_t manifest_len) {
    if (!manifest_bytes || manifest_len == 0) return nullptr;
    try {
        auto* t = new (std::nothrow) casvfs_target();
        if (t == nullptr) return nullptr;
        uint32_t fmt = 0;
        if (casvfs::peek_local_bundle_fmt_ver(manifest_bytes, manifest_len, fmt)) {
            if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, t->value->base)) {
                delete t;
                return nullptr;
            }
            return t;
        }
        if (casvfs::peek_manifest_fmt_ver(manifest_bytes, manifest_len, fmt)) {
            casvfs::RootManifest root{};
            if (!casvfs::deserialize_root_manifest(manifest_bytes, manifest_len, root)) {
                delete t;
                return nullptr;
            }
            t->value->base.version    = root.version;
            t->value->base.salt_id    = root.salt_id;
            t->value->target_root     = std::move(root);
            t->value->has_target_root = true;
            return t;
        }
        delete t;
        return nullptr;
    } catch (...) {
        return nullptr;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_target_set_root(casvfs_target_t* target,
                                                      const uint8_t* root_bytes,
                                                      size_t root_len) {
    if (target == nullptr || !root_bytes || root_len == 0) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::RootManifest root{};
        if (!casvfs::deserialize_root_manifest(root_bytes, root_len, root)) {
            return CASVFS_ERR_CORRUPT;
        }
        detach_target_for_mutation(target);
        // Drop any SubManifest and patches whose key_id is no longer present in the new root.
        auto& subs = target->value->base.submanifests;
        subs.erase(std::remove_if(subs.begin(), subs.end(),
                                  [&](const casvfs::SubManifest& sm) {
                                      return root.find_submanifest(sm.key_id) == nullptr;
                                  }),
                   subs.end());
        auto& patches = target->value->patches;
        patches.erase(std::remove_if(patches.begin(), patches.end(),
                                     [&](const casvfs::PatchManifest& p) {
                                         return root.find_submanifest(p.key_id) == nullptr;
                                     }),
                      patches.end());
        if (target->value->base.version == 0) {
            target->value->base.version = root.version;
            target->value->base.salt_id = root.salt_id;
        }
        target->value->target_root     = std::move(root);
        target->value->has_target_root = true;
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_target_add_submanifest(casvfs_target_t* target,
                                                             const uint8_t* sub_bytes,
                                                             size_t sub_len) {
    if (target == nullptr || !sub_bytes || sub_len == 0) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::SubManifest sub{};
        if (!casvfs::deserialize_submanifest(sub_bytes, sub_len, sub)) {
            return CASVFS_ERR_CORRUPT;
        }
        if (target->value->has_target_root) {
            const casvfs::SubManifestRef* ref =
                target->value->target_root.find_submanifest(sub.key_id);
            if (ref == nullptr || sub.sub_version != ref->sub_version ||
                sub_len != ref->sub_bytes) {
                return CASVFS_ERR_INVALID_ARG;
            }
            if (casvfs::blake3_hash(sub_bytes, sub_len) != ref->sub_blake3) {
                return CASVFS_ERR_CRYPTO;
            }
        }
        detach_target_for_mutation(target);
        const uint32_t sub_kid  = sub.key_id;
        const uint32_t sub_ver  = sub.sub_version;
        const uint32_t sub_salt = sub.salt_id;
        sub.local_flags = 0;
        auto& subs = target->value->base.submanifests;
        auto it = std::find_if(subs.begin(), subs.end(),
                               [&](const casvfs::SubManifest& sm) {
                                   return sm.key_id == sub_kid;
                               });
        if (it != subs.end()) {
            *it = std::move(sub);
        } else {
            subs.push_back(std::move(sub));
            std::sort(subs.begin(), subs.end(),
                      [](const casvfs::SubManifest& a, const casvfs::SubManifest& b) {
                          return a.key_id < b.key_id;
                      });
        }
        // Replacing a key_id's SubManifest supersedes any patches previously queued for that key_id.
        auto& patches = target->value->patches;
        patches.erase(std::remove_if(patches.begin(), patches.end(),
                                     [&](const casvfs::PatchManifest& p) {
                                         return p.key_id == sub_kid;
                                     }),
                      patches.end());
        if (target->value->base.version == 0) {
            target->value->base.version = sub_ver;
            target->value->base.salt_id = sub_salt;
        }
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API casvfs_target_t* CASVFS_CALL casvfs_target_from_mounted(casvfs_engine_t* engine) {
    if (!engine || !engine->impl) return nullptr;
    try {
        casvfs::ReleaseTarget mounted = engine->impl->current_target();
        // Nothing mounted is not an error, but it is not a target either: a caller that gets NULL
        // knows to start from a manifest instead of planning against a version that does not exist.
        if (mounted.base.version == 0) return nullptr;
        auto* t = new (std::nothrow) casvfs_target();
        if (t == nullptr) return nullptr;
        *t->value = std::move(mounted);
        return t;
    } catch (...) {
        return nullptr;
    }
}

CASVFS_API uint32_t CASVFS_CALL casvfs_mounted_version(casvfs_engine_t* engine) {
    if (!engine || !engine->impl) return 0;
    try {
        return engine->impl->current_version();
    } catch (...) {
        return 0;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_target_add_patch(casvfs_target_t* target,
                                                       const uint8_t* patch_bytes,
                                                       size_t patch_len) {
    if (target == nullptr) return CASVFS_ERR_INVALID_ARG;
    // Distinguishing "you handed me the wrong step" from "these bytes are not a patch" is the
    // difference between a caller bug and a broken download, so the parse error is reported as
    // CORRUPT and the chain mismatch as INVALID_ARG.
    if (!patch_bytes || patch_len == 0) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::PatchManifest patch{};
        if (!casvfs::deserialize_patch_manifest(patch_bytes, patch_len, patch)) {
            return CASVFS_ERR_CORRUPT;
        }
        const uint32_t expected_sub = target->value->tip_sub_version(patch.key_id);
        if (expected_sub == 0 || patch.base_version != expected_sub) {
            return CASVFS_ERR_INVALID_ARG;
        }
        if (patch.target_version == patch.base_version) return CASVFS_ERR_INVALID_ARG;
        detach_target_for_mutation(target);
        target->value->patches.push_back(std::move(patch));
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API uint32_t CASVFS_CALL casvfs_target_base_version(const casvfs_target_t* target) {
    return target == nullptr ? 0 : target->value->base.version;
}

CASVFS_API uint32_t CASVFS_CALL casvfs_target_tip_version(const casvfs_target_t* target) {
    return target == nullptr ? 0 : target->value->tip_version();
}

CASVFS_API size_t CASVFS_CALL casvfs_target_patch_count(const casvfs_target_t* target) {
    return target == nullptr ? 0 : target->value->patches.size();
}

CASVFS_API void CASVFS_CALL casvfs_target_release_cache(casvfs_target_t* target) {
    if (target == nullptr || !target->cache_box) return;
    try {
        std::lock_guard<std::mutex> cg(target->cache_box->mu);
        target->cache_box->cache.reset();
    } catch (...) {
    }
}

CASVFS_API void CASVFS_CALL casvfs_target_destroy(casvfs_target_t* target) { delete target; }

CASVFS_API int32_t CASVFS_CALL casvfs_begin_update_session(casvfs_engine_t* engine) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->begin_update_session() ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_end_update_session(casvfs_engine_t* engine) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->end_update_session(true) ? CASVFS_OK : CASVFS_ERR_INVALID_ARG;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_target(casvfs_engine_t* engine,
                                                      const casvfs_target_t* target) {
    if (!engine || !engine->impl || target == nullptr) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->activate_target(*target->value) ? CASVFS_OK : CASVFS_ERR_INVALID_ARG;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_target_persist(casvfs_engine_t* engine,
                                                              const casvfs_target_t* target) {
    if (!engine || !engine->impl || target == nullptr) return CASVFS_ERR_INVALID_ARG;
    try {
        int32_t err_code = CASVFS_ERR_INTERNAL;
        if (engine->impl->activate_target_persist(*target->value, nullptr, &err_code)) {
            return CASVFS_OK;
        }
        return err_code != CASVFS_OK ? err_code : CASVFS_ERR_INVALID_ARG;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_target_manifest(casvfs_engine_t* engine,
                                                      const casvfs_target_t* target,
                                                      uint8_t* out_buf,
                                                      size_t cap,
                                                      size_t* out_len) {
    if (!engine || !engine->impl || target == nullptr || !out_len) return CASVFS_ERR_INVALID_ARG;
    if (!out_buf && cap > 0) return CASVFS_ERR_INVALID_ARG;
    try {
        std::vector<uint8_t> bytes;
        int32_t err_code = CASVFS_ERR_INTERNAL;
        if (!engine->impl->serialize_target_manifest(*target->value, bytes, nullptr, &err_code)) {
            return err_code != CASVFS_OK ? err_code : CASVFS_ERR_INVALID_ARG;
        }
        *out_len = bytes.size();
        if (!out_buf) return CASVFS_OK; // sizing call (cap == 0)
        if (cap < bytes.size()) return CASVFS_ERR_INVALID_ARG;
        if (!bytes.empty()) std::memcpy(out_buf, bytes.data(), bytes.size());
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API casvfs_plan_t* CASVFS_CALL casvfs_plan_create(casvfs_engine_t* engine,
                                                         const casvfs_target_t* target) {
    if (!engine || !engine->impl || target == nullptr) return nullptr;
    if (!engine->impl->in_update_session()) return nullptr;
    try {
        std::unique_ptr<casvfs_plan_t> plan(new (std::nothrow) casvfs_plan());
        if (!plan) return nullptr;
        plan->engine       = engine;
        plan->impl_weak    = engine->impl;
        // Shared via shared_ptr (copy-on-write in add_patch): destroying the target immediately
        // stays safe without copying 35 MB of parsed download_plan per small streaming plan.
        plan->target       = target->value;
        plan->target_cache = target->cache_box;
        plan->filter       = casvfs::SyncFilter{};
        plan->opts         = casvfs::SyncPlanOptions{};
        return plan.release();
    } catch (...) {
        return nullptr;
    }
}

namespace {

// Every setter shares the same two preconditions. Returning INVALID_ARG rather than silently
// ignoring the call is what makes "configure, then build" a contract instead of a convention: a
// host that configures after building is told, rather than getting a plan that disagrees with its
// settings.
bool configure_allowed(const casvfs_plan_t* plan) { return plan != nullptr && !plan->built; }

} // namespace

CASVFS_API int32_t CASVFS_CALL casvfs_plan_exclude_tag(casvfs_plan_t* plan, const char* tag) {
    if (!configure_allowed(plan) || tag == nullptr || tag[0] == '\0') {
        return CASVFS_ERR_INVALID_ARG;
    }
    // The builder takes the bare name: the '-' is the CLI's shorthand for "the other list", and
    // accepting it here too would give two spellings for one thing.
    try {
        plan->filter.exclude_tags.emplace_back(tag);
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_tag(casvfs_plan_t* plan, const char* tag) {
    if (!configure_allowed(plan) || tag == nullptr || tag[0] == '\0') {
        return CASVFS_ERR_INVALID_ARG;
    }
    // These allocate, so they are wrapped like every other entry point: std::bad_alloc crossing
    // the C boundary terminates the process, and "the tag list grew too large" is a reportable
    // condition, not a crash.
    try {
        plan->filter.tags.emplace_back(tag);
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_file(casvfs_plan_t* plan,
                                                    const char* virtual_path) {
    if (!configure_allowed(plan) || virtual_path == nullptr || virtual_path[0] == '\0') {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        plan->filter.virtual_paths.emplace_back(virtual_path);
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_locked_key_id(casvfs_plan_t* plan,
                                                             uint32_t key_id) {
    if (!configure_allowed(plan)) return CASVFS_ERR_INVALID_ARG;
    try {
        plan->filter.locked_key_ids.push_back(key_id);
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_set_range_limits(casvfs_plan_t* plan,
                                                            uint64_t max_gap_bytes,
                                                            uint64_t max_range_bytes) {
    if (!configure_allowed(plan)) return CASVFS_ERR_INVALID_ARG;
    plan->opts.max_gap_bytes   = max_gap_bytes;
    plan->opts.max_range_bytes = max_range_bytes;
    return CASVFS_OK;
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_build(casvfs_plan_t* plan,
                                                 size_t* out_range_count,
                                                 uint64_t* out_total_bytes) {
    if (plan == nullptr || plan->built) return CASVFS_ERR_INVALID_ARG;
    auto impl = plan->impl_weak.lock();
    if (!impl || !impl->in_update_session()) return CASVFS_ERR_INVALID_ARG;
    try {
        // The merge happens here, once, against the whole chain, and this is where a chain that
        // cannot be planned is reported. Silently returning an empty range list for a target
        // whose envelope is damaged reads as "already up to date" - a host would mount a version
        // it never downloaded anything for.
        if (!plan->target) return CASVFS_ERR_INVALID_ARG;
        std::string why;
        std::vector<casvfs::MergedRangeRequest> ranges;
        if (plan->target_cache) {
            ranges = impl->build_range_sync_plan_cached(
                *plan->target, plan->target_cache->cache, plan->target_cache->mu,
                plan->filter, plan->opts, &why);
        } else {
            ranges = impl->build_range_sync_plan(*plan->target, plan->filter,
                                                 plan->opts, &why);
        }
        if (!why.empty()) {
            // A chain that does not join (or inactive session) is INVALID_ARG; an envelope that
            // will not authenticate is a damaged image (CORRUPT).
            if (!impl->in_update_session()) return CASVFS_ERR_INVALID_ARG;
            return plan->target->is_contiguous() ? CASVFS_ERR_CORRUPT : CASVFS_ERR_INVALID_ARG;
        }
        plan->ranges = std::move(ranges);
        plan->pack_hex.clear();
        plan->pack_hex.reserve(plan->ranges.size());
        for (const auto& r : plan->ranges) {
            plan->pack_hex.push_back(casvfs::pack_hash_hex(r.remote_pack_hash));
        }
        plan->built  = true;
        // Release the shared references immediately after planning.
        plan->target.reset();
        plan->target_cache.reset();
        if (out_range_count != nullptr) *out_range_count = plan->ranges.size();
        if (out_total_bytes != nullptr) {
            uint64_t total = 0;
            for (const auto& r : plan->ranges) total += r.end_offset - r.start_offset + 1;
            *out_total_bytes = total;
        }
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API size_t CASVFS_CALL casvfs_plan_range_count(const casvfs_plan_t* plan) {
    // Empty before build is the honest answer: the list does not exist yet, and a host that reads
    // this first gets zero rather than a number that changes under it.
    return plan == nullptr ? 0 : plan->ranges.size();
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_get_range(const casvfs_plan_t* plan,
                                                     size_t range_index,
                                                     const char** out_pack_hash_hex,
                                                     uint64_t* out_start_offset,
                                                     uint64_t* out_end_offset) {
    if (plan == nullptr || !plan->built || range_index >= plan->ranges.size()) {
        return CASVFS_ERR_INVALID_ARG;
    }
    const auto& r = plan->ranges[range_index];
    if (out_pack_hash_hex != nullptr) {
        // Filled in at build time, so this cannot fail after the bounds check above.
        *out_pack_hash_hex = plan->pack_hex[range_index].c_str();
    }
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
bool flush_pending(casvfs::CasVfs& impl, casvfs_plan& plan) {
    if (plan.pending.empty()) return true;
    if (!impl.commit_downloaded_chunks(plan.pending, false)) return false;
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
    auto impl = plan->impl_weak.lock();
    if (plan->engine != engine || !impl || impl.get() != engine->impl.get() ||
        !impl->in_update_session()) {
        return CASVFS_ERR_INVALID_ARG;
    }
    if (!plan->built || range_index >= plan->ranges.size()) return CASVFS_ERR_INVALID_ARG;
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
        return flush_pending(*impl, *plan) ? CASVFS_OK : CASVFS_ERR_IO;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_flush(casvfs_engine_t* engine, casvfs_plan_t* plan) {
    if (!engine || !engine->impl || plan == nullptr) return CASVFS_ERR_INVALID_ARG;
    auto impl = plan->impl_weak.lock();
    if (plan->engine != engine || !impl || impl.get() != engine->impl.get() ||
        !impl->in_update_session()) {
        return CASVFS_ERR_INVALID_ARG;
    }
    try {
        std::lock_guard<std::mutex> guard(plan->commit_mu);
        // A failed write leaves the buffer intact, so the caller can retry or free the handle.
        if (!flush_pending(*impl, *plan)) return CASVFS_ERR_IO;
        impl->sync_runtime_bindings(false);
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API void CASVFS_CALL casvfs_plan_destroy(casvfs_plan_t* plan) {
    if (plan == nullptr) return;
    // Anything still buffered is written before the handle goes away if the engine is still alive
    // and inside an active update session. Session lifetime belongs to the caller.
    try {
        if (auto impl = plan->impl_weak.lock()) {
            if (impl->in_update_session()) {
                std::lock_guard<std::mutex> guard(plan->commit_mu);
                flush_pending(*impl, *plan);
            }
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
        f->handle    = std::move(h);
        f->owner     = engine;
        f->impl_weak = engine->impl;
        return f.release();
    } catch (...) {
        return nullptr;
    }
}

CASVFS_API uint64_t CASVFS_CALL casvfs_file_size(const casvfs_file_t* file) {
    if (!file || !file->handle || !file->handle->entry) return 0;
    return file->handle->entry->raw_size;
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_size_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    uint64_t* out_size) {
    if (!engine || !engine->impl || !virtual_path || !out_size) return CASVFS_ERR_INVALID_ARG;
    try {
        uint64_t size = 0;
        if (!engine->impl->file_size(virtual_path, size)) return CASVFS_ERR_NOT_FOUND;
        *out_size = size;
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int64_t CASVFS_CALL casvfs_read_at(
    casvfs_engine_t* engine,
    const casvfs_file_t* file,
    uint64_t pos,
    void* dst,
    size_t len) {
    // A null destination with a non-zero length is a caller bug, not a zero-byte read: the
    // copy inside read_at would fault the host process instead of returning an error code.
    if (!engine || !engine->impl || !file || !file->handle || file->owner != engine ||
        (!dst && len > 0)) {
        return CASVFS_ERR_INVALID_ARG;
    }
    auto owner_impl = file->impl_weak.lock();
    if (!owner_impl || owner_impl.get() != engine->impl.get()) {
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
// A patch is the file-table delta between two releases, so applying one is a manifest operation:
// assemble a chain, plan what its tip still needs, switch to it. Nothing is persisted - a restart
// returns to the release current_manifest.bin names.

CASVFS_API int32_t CASVFS_CALL casvfs_revert_patch(casvfs_engine_t* engine) {
    if (!engine || !engine->impl) return CASVFS_ERR_INVALID_ARG;
    try {
        return engine->impl->revert_patch() ? CASVFS_OK : CASVFS_ERR_INTERNAL;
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

        const casvfs::SyncFilter filter = make_filter(tags_nl, files_nl, nullptr, 0);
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
                casvfs::SubManifest sub{};
                if (!casvfs::deserialize_submanifest(extra_manifests[i], extra_manifest_lens[i],
                                                     sub)) {
                    return CASVFS_ERR_CORRUPT;
                }
                m.version = sub.sub_version;
                m.salt_id = sub.salt_id;
                m.submanifests.push_back(std::move(sub));
            }
            extra.push_back(std::move(m));
        }
        // max_volumes is taken literally: 0 means "delete dead volumes, compact nothing", the
        // cheapest pass a host can ask for. Substituting a default here would remove that.
        bool rejected_busy = false;
        auto s = engine->impl->run_gc(thr, max_volumes, filter, extra, &rejected_busy);
        if (rejected_busy) {
            if (out_stats) {
                *out_stats = casvfs_gc_stats_t{};
            }
            return CASVFS_ERR_BUSY;
        }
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

CASVFS_API int32_t CASVFS_CALL casvfs_blake3(const uint8_t* data, size_t len,
                                            uint8_t out_hash32[32]) {
    if (!out_hash32) return CASVFS_ERR_INVALID_ARG;
    if (!data && len > 0) return CASVFS_ERR_INVALID_ARG;
    try {
        const casvfs::Hash32 h = casvfs::blake3_hash(data, len);
        std::memcpy(out_hash32, h.data(), h.size());
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_current_content_hash(casvfs_engine_t* engine,
                                                          uint8_t out_hash32[32]) {
    if (!engine || !engine->impl || !out_hash32) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::Hash32 h{};
        // "Nothing mounted" and "mounted but nothing unlocked" both answer NOT_FOUND: in either
        // case there is no view to describe, and a caller must not treat the zero hash as one.
        if (!engine->impl->current_content_hash(h)) return CASVFS_ERR_NOT_FOUND;
        std::memcpy(out_hash32, h.data(), h.size());
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_current_envelope_content_hash(casvfs_engine_t* engine,
                                                                   uint32_t key_id,
                                                                   uint8_t out_hash32[32]) {
    if (!engine || !engine->impl || !out_hash32) return CASVFS_ERR_INVALID_ARG;
    try {
        casvfs::Hash32 h{};
        if (!engine->impl->current_envelope_content_hash(key_id, h)) return CASVFS_ERR_NOT_FOUND;
        std::memcpy(out_hash32, h.data(), h.size());
        return CASVFS_OK;
    } catch (...) {
        return CASVFS_ERR_INTERNAL;
    }
}

} // extern "C"
