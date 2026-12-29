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
#include <unordered_set>
#if defined(__ANDROID__)
#include <android/asset_manager_jni.h>
#endif

struct casvfs_plan; // defined below; the engine only holds pointers

struct casvfs_engine {
    std::shared_ptr<casvfs::CasVfs> impl;

    // Plans created on this engine, so casvfs_end_update_session() can refuse while one of them
    // still holds verified chunks that have not reached the store. Without this a host that ends
    // the session before destroying its plans loses up to CASVFS_PLAN_FLUSH_BYTES of downloads it
    // was told had been committed.
    std::mutex                              plans_mu;
    std::unordered_set<casvfs_plan*>        plans;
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
    std::mutex                                        mu;
    std::shared_ptr<casvfs::TargetPlanCache>          cache;
    std::shared_ptr<const casvfs::ResolvedTargetCache> resolved;

    // Seed only immutable, digest-bearing bases owned by the C handle. The alias pins
    // the base even if a plan outlives its target.
    void share_base(const std::shared_ptr<const casvfs::ReleaseTarget>& target) {
        if (!target->patches.empty() || target->base_digest == casvfs::Hash32{}) return;
        std::lock_guard<std::mutex> guard(mu);
        if (resolved) return;
        auto r = std::make_shared<casvfs::ResolvedTargetCache>();
        r->base_digest     = target->base_digest;
        r->base_version    = target->base.version;
        r->tip_version     = target->base.version;
        r->shard_count     = target->base.shards.size();
        r->merged_manifest = std::shared_ptr<const casvfs::Manifest>(target, &target->base);
        resolved = std::move(r);
    }
};

struct casvfs_target {
    // Shared with any casvfs_plan created from this target (copy-on-write in add_patch), so
    // creating small streaming plans never deep-copies a 35 MB base Manifest.
    std::shared_ptr<casvfs::ReleaseTarget> value = std::make_shared<casvfs::ReleaseTarget>();
    // Lazily populated decoded file table reused across repeated casvfs_plan_build() calls on the
    // same target. May be evicted on persist, add_patch or release_cache.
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
    casvfs::ExternalRule   external_rule{};
    bool                   use_external_commit = false;
    // Shared immutable reference to the target and its plan cache. Released right after build()
    // when no external materialization rule is active, or retained until destroy() when active.
    std::shared_ptr<const casvfs::ReleaseTarget> target;
    std::shared_ptr<TargetPlanCacheBox>          target_cache;

    // Verified chunks waiting to be written. See CASVFS_PLAN_FLUSH_BYTES for why they wait at all.
    // Guarded by commit_mu_: hosts download ranges in parallel and commit them as they finish.
    std::mutex commit_mu;
    std::vector<casvfs::VolumeStore::PendingChunk> pending;
    size_t pending_bytes = 0;
};

namespace {

// Per-thread failure detail. The library already produces precise reasons internally ("why" out
// parameters on the C++ side); this is where they become visible to a C caller, because a bare
// CASVFS_ERR_CORRUPT cannot distinguish a truncated volume from a broken patch chain.
thread_local std::string tl_last_error;

// Records `why` and returns `code`. Every failure path funnels through here, so a host that logs
// casvfs_last_error() right after a non-zero return always gets something specific.
int32_t fail(int32_t code, std::string why) {
    tl_last_error = std::move(why);
    return code;
}

// Literal diagnostics, including catch handlers, must work without allocating.
int32_t fail(int32_t code, const char* why) noexcept {
    try { tl_last_error = why; } catch (...) { tl_last_error.clear(); }
    return code;
}

// Clears the slot at entry to each entry point, so the answer always describes the call just made
// rather than one that failed earlier on the same thread.
struct ErrorScope {
    ErrorScope() { tl_last_error.clear(); }
};

// For the entry points that return a handle instead of a code: they signal failure with NULL, and
// the reason still has to reach the host.
void note_failure(const char* why) noexcept { fail(CASVFS_ERR_INTERNAL, why); }
void note_failure(std::string why) { tl_last_error = std::move(why); }

// Every entry point needs the same three catches, and the three messages differ on purpose: "out of
// memory" is the one failure a host may want to retry, and it must not arrive disguised as an
// unknown exception.
//
// A macro rather than a template: wrapping these bodies in inlined lambdas pushed GCC past a
// gigabyte of memory for this single translation unit and made it fail outright.
#define CASVFS_GUARD_BEGIN try {
#define CASVFS_GUARD_END                                                                     \
    }                                                                                        \
    catch (const std::bad_alloc&) {                                                          \
        return fail(CASVFS_ERR_INTERNAL, "out of memory");                                    \
    }                                                                                        \
    catch (const std::exception& ex) {                                                       \
        return fail(CASVFS_ERR_INTERNAL, ex.what());                                          \
    }                                                                                        \
    catch (...) {                                                                            \
        return fail(CASVFS_ERR_INTERNAL, "unexpected exception");                             \
    }

} // namespace

CASVFS_API const char* CASVFS_CALL casvfs_last_error(void) {
    // Deliberately no ErrorScope: reading the reason must not be the thing that erases it.
    return tl_last_error.c_str();
}

namespace {

// '\n'-separated UTF-8 list -> vector. Empty entries are dropped, so a trailing
// newline (the natural output of a shell variable) does not become an empty tag.

// Renders a list as '\n'-separated text. The buffer contract is shared by every list
// accessor here: *out_len always receives the required size (without the NUL), and a
// short buffer is rejected without a partial write, so the caller can size it first.
int32_t write_list(const std::vector<std::string>& items, char* buf, size_t cap, size_t* out_len) {
    if (!out_len) return fail(CASVFS_ERR_INVALID_ARG, "out_len is NULL");
    if (!buf && cap) return fail(CASVFS_ERR_INVALID_ARG, "buf is NULL but cap is not zero");
    std::string joined;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) joined.push_back('\n');
        joined += items[i];
    }
    *out_len = joined.size();
    if (!buf) return CASVFS_OK; // sizing call
    if (cap < joined.size() + 1)
        return fail(CASVFS_ERR_INVALID_ARG, "buffer too small for the joined tag list");
    if (!joined.empty()) std::memcpy(buf, joined.data(), joined.size());
    buf[joined.size()] = '\0';
    return CASVFS_OK;
}


int32_t write_string(const std::string& text, char* buf, size_t cap, size_t* out_len) {
    if (!out_len) return fail(CASVFS_ERR_INVALID_ARG, "out_len is NULL");
    *out_len = text.size();
    if (!buf) return CASVFS_OK;
    if (cap < text.size() + 1)
        return fail(CASVFS_ERR_INVALID_ARG, "buffer too small for the returned path");
    if (!text.empty()) std::memcpy(buf, text.data(), text.size());
    buf[text.size()] = '\0';
    return CASVFS_OK;
}

void split_lines(const char* list, std::vector<std::string>& out) {
    if (list == nullptr || list[0] == '\0') return;
    std::stringstream ss(list);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) out.push_back(line);
    }
}

} // namespace

#if defined(__ANDROID__)
extern "C" JNIEXPORT jlong JNICALL
Java_com_casvfs_unity_CasVfsBridge_getJavaVM(JNIEnv* env, jclass) {
    JavaVM* vm = nullptr;
    if (env->GetJavaVM(&vm) != JNI_OK) return 0;
    return static_cast<jlong>(reinterpret_cast<intptr_t>(vm));
}

static std::shared_ptr<AAssetManager> retain_android_assets(const casvfs_read_options_t& opts) {
    auto* vm = static_cast<JavaVM*>(opts.android_java_vm);
    JNIEnv* env = nullptr;
    if (!vm || !opts.android_asset_manager ||
        vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) return {};
    jobject ref = env->NewGlobalRef(static_cast<jobject>(opts.android_asset_manager));
    if (!ref) return {};
    // File handles may keep the VFS alive beyond engine destruction, even on another thread.
    return std::shared_ptr<AAssetManager>(AAssetManager_fromJava(env, ref), [vm, ref](AAssetManager*) {
        JNIEnv* current = nullptr;
        const int rc = vm->GetEnv(reinterpret_cast<void**>(&current), JNI_VERSION_1_6);
        if (rc == JNI_EDETACHED && vm->AttachCurrentThread(&current, nullptr) != JNI_OK) return;
        if (current) current->DeleteGlobalRef(ref);
        if (rc == JNI_EDETACHED) vm->DetachCurrentThread();
    });
}
#endif

extern "C" {

CASVFS_API const char* CASVFS_CALL casvfs_version(void) {
    ErrorScope scope;
    return "2.0.0";
}

CASVFS_API const char* CASVFS_CALL casvfs_codec_name(void) {
    ErrorScope scope;
    return casvfs::active_codec_name();
}

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_seed(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes) {
    return casvfs_create_with_keys(storage_dir, seed_dir, max_volume_size_bytes,
                                   lru_cache_bytes, nullptr, 0);
}

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create(
    const char* storage_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes) {
    return casvfs_create_with_seed(storage_dir, nullptr, max_volume_size_bytes, lru_cache_bytes);
}

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_keys(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes,
    const casvfs_key_t* keys,
    size_t key_count) {
    return casvfs_create_with_options(storage_dir, seed_dir, max_volume_size_bytes,
                                      lru_cache_bytes, keys, key_count, nullptr);
}

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_options(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes,
    const casvfs_key_t* keys,
    size_t key_count,
    const casvfs_read_options_t* options) {
    return casvfs_create_with_mount_mode(storage_dir, seed_dir, max_volume_size_bytes,
                                         lru_cache_bytes, keys, key_count, options,
                                         CASVFS_MOUNT_BALANCED);
}

CASVFS_API casvfs_engine_t* CASVFS_CALL casvfs_create_with_mount_mode(
    const char* storage_dir,
    const char* seed_dir,
    uint64_t max_volume_size_bytes,
    size_t lru_cache_bytes,
    const casvfs_key_t* keys,
    size_t key_count,
    const casvfs_read_options_t* options,
    int mount_mode) {
    ErrorScope scope;
    if (!storage_dir || storage_dir[0] == '\0') {
        note_failure("storage_dir is NULL or empty");
        return nullptr;
    }
    if (key_count && !keys) {
        note_failure("keys is NULL with a nonzero key_count");
        return nullptr;
    }
    try {
        casvfs::VfsConfig cfg{};
        if (mount_mode < CASVFS_MOUNT_BALANCED || mount_mode > CASVFS_MOUNT_SERIAL) {
            note_failure("invalid mount mode");
            return nullptr;
        }
        cfg.mount_mode = static_cast<casvfs::MountMode>(mount_mode);
        if (options) {
            if (options->backend < CASVFS_READ_AUTO || options->backend > CASVFS_READ_MMAP) {
                note_failure("invalid read backend");
                return nullptr;
            }
            cfg.seed_chunks_only = options->seed_chunks_only != 0;
            cfg.reads.backend = static_cast<casvfs::ReadBackend>(options->backend);
            if (options->mmap_window_bytes) cfg.reads.mmap_window_bytes = options->mmap_window_bytes;
            if (options->mmap_cache_bytes) cfg.reads.mmap_cache_bytes = options->mmap_cache_bytes;
            if (options->android_java_vm || options->android_asset_manager) {
#if defined(__ANDROID__)
                cfg.reads.android_assets = retain_android_assets(*options);
                if (!cfg.reads.android_assets) {
                    note_failure("expected JavaVM and AssetManager on a JNI-attached thread");
                    return nullptr;
                }
#else
                note_failure("packaged Android assets require Android");
                return nullptr;
#endif
            }
        }
        cfg.storage_dir     = storage_dir;
        if (seed_dir != nullptr && seed_dir[0] != '\0') cfg.seed_dir = seed_dir;
        cfg.max_volume_size = max_volume_size_bytes > 0
            ? max_volume_size_bytes : casvfs::kDefaultMaxVolumeSize;
        cfg.lru_cache_bytes = lru_cache_bytes > 0
            ? lru_cache_bytes : (32u * 1024u * 1024u);

        auto engine = std::make_unique<casvfs_engine>();
        engine->impl = std::make_shared<casvfs::CasVfs>(cfg);
        for (size_t i = 0; i < key_count; ++i) {
            casvfs::Key32 key{};
            std::memcpy(key.data(), keys[i].key32, key.size());
            engine->impl->add_key(keys[i].key_id, key);
            casvfs::secure_zero(key.data(), key.size());
        }
        std::string why;
        if (!engine->impl->init(&why)) {
            // A host that gets a null engine with no reason has nothing to log, and an
            // unwritable storage directory is exactly when the reason matters most.
            note_failure(why.empty() ? "the engine could not be initialised" : why);
            return nullptr;
        }
        return engine.release();
    } catch (const std::bad_alloc&) {
        note_failure("out of memory while creating the engine");
        return nullptr;
    } catch (const std::exception& e) {
        note_failure(e.what());
        return nullptr;
    } catch (...) {
        note_failure("creating the engine failed for an unknown reason");
        return nullptr;
    }
}

CASVFS_API int32_t CASVFS_CALL casvfs_set_cache_capacity(casvfs_engine_t* engine, size_t bytes) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL");
    CASVFS_GUARD_BEGIN
        engine->impl->set_cache_capacity(bytes);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_clear_read_cache(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL");
    CASVFS_GUARD_BEGIN
        engine->impl->clear_read_cache();
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_trim_memory(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL");
    CASVFS_GUARD_BEGIN
        engine->impl->trim_memory();
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API void CASVFS_CALL casvfs_destroy(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (engine == nullptr) return;
    // Plans may outlive the engine - the header documents destroying the engine first as
    // acceptable - so their back-pointer has to be cleared before the engine goes away.
    // casvfs_plan_destroy() and casvfs_end_update_session() both read it, and a plan that kept
    // pointing at the freed engine would write into it.
    {
        std::lock_guard<std::mutex> guard(engine->plans_mu);
        for (casvfs_plan* plan : engine->plans) plan->engine = nullptr;
        engine->plans.clear();
    }
    delete engine;
}

CASVFS_API int32_t CASVFS_CALL casvfs_set_default_external_rule(
    casvfs_engine_t* engine,
    const char* path_globs_nl,
    const char* tag_globs_nl) {
    ErrorScope scope;
    if (!engine || !engine->impl)
        return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL or already destroyed");
    CASVFS_GUARD_BEGIN
        casvfs::ExternalRule rule{};
        split_lines(path_globs_nl, rule.path_globs);
        split_lines(tag_globs_nl, rule.tag_globs);
        engine->impl->set_default_external_rule(rule);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_add_key(
    casvfs_engine_t* engine,
    uint32_t key_id,
    const uint8_t key32[32]) {
    ErrorScope scope;
    if (!engine || !engine->impl || !key32)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or key is NULL");
    CASVFS_GUARD_BEGIN
        casvfs::Key32 k{};
        std::memcpy(k.data(), key32, 32);
        engine->impl->add_key(key_id, k);
        casvfs::secure_zero(k.data(), k.size());
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_remove_key(
    casvfs_engine_t* engine,
    uint32_t key_id) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL or already destroyed");
    CASVFS_GUARD_BEGIN
        // Removing an unknown key is a no-op, which keeps cleanup code idempotent.
        engine->impl->remove_key(key_id);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

namespace {

void detach_target_for_mutation(casvfs_target* target) {
    // Only live plans share the box. The resolved base itself also holds a reference
    // to value, so value.use_count() would copy the whole base even after plan_destroy.
    if (target->cache_box.use_count() > 1) {
        auto box = std::make_shared<TargetPlanCacheBox>();
        target->value = std::make_shared<casvfs::ReleaseTarget>(*target->value);
        target->cache_box = std::move(box);
    } else {
        std::lock_guard<std::mutex> cg(target->cache_box->mu);
        target->cache_box->cache.reset();
        target->cache_box->resolved.reset();
    }
}

} // namespace

CASVFS_API casvfs_target_t* CASVFS_CALL casvfs_target_create(const uint8_t* manifest_bytes,
                                                             size_t manifest_len) {
    ErrorScope scope;
    if (!manifest_bytes || manifest_len == 0) {
        note_failure("manifest bytes are NULL or empty");
        return nullptr;
    }
    try {
        auto* t = new (std::nothrow) casvfs_target();
        if (t == nullptr) {
            note_failure("out of memory");
            return nullptr;
        }
        if (!casvfs::deserialize_manifest(manifest_bytes, manifest_len, t->value->base)) {
            delete t;
            note_failure("the bytes are not a canonical CMNF fmt " +
                         std::to_string(casvfs::kManifestFmtVer) +
                         " manifest: wrong magic, wrong format version, truncated, or corrupt");
            return nullptr;
        }
        // The bytes are right here, so record what they hash to: the cached merge compares this to
        // tell a re-pack of the same version from the release it replaced.
        t->value->base_digest = casvfs::blake3_hash(manifest_bytes, manifest_len);
        return t;
    } catch (const std::bad_alloc&) {
        note_failure("out of memory while parsing the manifest");
        return nullptr;
    } catch (const std::exception& e) {
        note_failure(e.what());
        return nullptr;
    } catch (...) {
        note_failure("parsing the manifest failed for an unknown reason");
        return nullptr;
    }
}

CASVFS_API casvfs_target_t* CASVFS_CALL casvfs_target_from_mounted(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (!engine || !engine->impl) {
        note_failure("engine is NULL or already destroyed");
        return nullptr;
    }
    try {
        casvfs::ReleaseTarget mounted = engine->impl->current_target();
        // Nothing mounted is not an error, but it is not a target either: a caller that gets NULL
        // knows to start from a manifest instead of planning against a version that does not exist.
        if (mounted.base.version == 0) {
            note_failure("nothing is mounted; start from a manifest with casvfs_target_create");
            return nullptr;
        }
        auto* t = new (std::nothrow) casvfs_target();
        if (t == nullptr) {
            note_failure("out of memory");
            return nullptr;
        }
        *t->value = std::move(mounted);
        return t;
    } catch (const std::bad_alloc&) {
        note_failure("out of memory while adopting the mounted release");
        return nullptr;
    } catch (const std::exception& e) {
        note_failure(e.what());
        return nullptr;
    } catch (...) {
        note_failure("reading the mounted release failed for an unknown reason");
        return nullptr;
    }
}

CASVFS_API uint32_t CASVFS_CALL casvfs_mounted_version(casvfs_engine_t* engine) {
    ErrorScope scope;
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
    ErrorScope scope;
    if (target == nullptr) return fail(CASVFS_ERR_INVALID_ARG, "target is NULL");
    // Distinguishing "you handed me the wrong step" from "these bytes are not a patch" is the
    // difference between a caller bug and a broken download, so the parse error is reported as
    // CORRUPT and the chain mismatch as INVALID_ARG.
    if (!patch_bytes || patch_len == 0)
        return fail(CASVFS_ERR_INVALID_ARG, "patch bytes are NULL or empty");
    CASVFS_GUARD_BEGIN
        casvfs::PatchManifest patch{};
        if (!casvfs::deserialize_patch_manifest(patch_bytes, patch_len, patch)) {
            return fail(CASVFS_ERR_CORRUPT, "stored chunk frame is inconsistent");
        }
        const uint32_t expected_base = target->value->tip_version();
        if (expected_base == 0 || patch.base_version != expected_base) {
            return fail(CASVFS_ERR_INVALID_ARG,
                        "patch applies to v" + std::to_string(patch.base_version) +
                            " but the chain is at v" + std::to_string(expected_base));
        }
        if (patch.target_version == patch.base_version)
            return fail(CASVFS_ERR_INVALID_ARG,
                        "the patch has the same base and target version");
        detach_target_for_mutation(target);
        target->value->patches.push_back(std::move(patch));
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API uint32_t CASVFS_CALL casvfs_target_base_version(const casvfs_target_t* target) {
    ErrorScope scope;
    return target == nullptr ? 0 : target->value->base.version;
}

CASVFS_API uint32_t CASVFS_CALL casvfs_target_tip_version(const casvfs_target_t* target) {
    ErrorScope scope;
    return target == nullptr ? 0 : target->value->tip_version();
}

CASVFS_API size_t CASVFS_CALL casvfs_target_patch_count(const casvfs_target_t* target) {
    ErrorScope scope;
    return target == nullptr ? 0 : target->value->patches.size();
}

CASVFS_API void CASVFS_CALL casvfs_target_release_cache(casvfs_target_t* target) {
    ErrorScope scope;
    if (target == nullptr || !target->cache_box) return;
    try {
        std::lock_guard<std::mutex> cg(target->cache_box->mu);
        target->cache_box->cache.reset();
        target->cache_box->resolved.reset();
    } catch (...) {
    }
}

CASVFS_API void CASVFS_CALL casvfs_target_destroy(casvfs_target_t* target) { delete target; }

CASVFS_API int32_t CASVFS_CALL casvfs_begin_update_session(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL or already destroyed");
    CASVFS_GUARD_BEGIN
        if (engine->impl->begin_update_session()) return CASVFS_OK;
        return fail(CASVFS_ERR_IO,
                    "the update session could not be opened; the store could not be prepared for "
                    "writing (see the earlier init() result)");
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_end_update_session(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL or already destroyed");

    // Refuse while a plan still holds verified chunks that have not reached the store, and keep
    // holding the locks until the session is actually gone.
    //
    // Checking and then unlocking before ending the session leaves a gap: commit_range() validates
    // the session before it takes commit_mu, so a concurrent commit could append to a plan after
    // the check and after the session ended - bytes nobody can write, which is the exact failure
    // this guard exists to prevent. Holding plans_mu (no plan can be created or destroyed) and
    // every plan's commit_mu (no commit can be in flight) across both the check and the teardown
    // closes it. commit_range() re-checks the session under commit_mu, so it either lands before
    // this point or is refused.
    CASVFS_GUARD_BEGIN
        std::lock_guard<std::mutex> registry(engine->plans_mu);
        std::vector<std::unique_lock<std::mutex>> commits;
        commits.reserve(engine->plans.size());
        for (casvfs_plan* plan : engine->plans) commits.emplace_back(plan->commit_mu);
        for (casvfs_plan* plan : engine->plans) {
            if (plan->pending_bytes == 0) continue;
            return fail(CASVFS_ERR_BUSY,
                        "a plan still holds " + std::to_string(plan->pending_bytes) +
                            " verified byte(s) that have not been written to the store; call "
                            "casvfs_plan_flush() or discard the plan before ending the session");
        }

        if (engine->impl->end_update_session(true)) return CASVFS_OK;
        return fail(CASVFS_ERR_INVALID_ARG, "no update session is active on this engine");
    CASVFS_GUARD_END
}

CASVFS_API casvfs_target_t* CASVFS_CALL casvfs_target_from_seed(casvfs_engine_t* engine) {
    ErrorScope scope;
    try {
        if (engine && engine->impl) {
            auto t = std::make_unique<casvfs_target>();
            *t->value = engine->impl->seed_target();
            if (t->value->base.version) return t.release();
        }
        note_failure("no readable seed manifest");
    } catch (...) {
        note_failure("cannot load seed target");
    }
    return nullptr;
}

CASVFS_API int32_t CASVFS_CALL casvfs_seed_binding_changed(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL");
    CASVFS_GUARD_BEGIN
        return engine->impl->seed_binding_changed() ? 1 : 0;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_target_visit_files(
    casvfs_engine_t* engine, const casvfs_target_t* target,
    casvfs_target_file_cb visit, void* context) {
    ErrorScope scope;
    if (!engine || !engine->impl || !target || !visit)
        return fail(CASVFS_ERR_INVALID_ARG, "NULL argument");
    CASVFS_GUARD_BEGIN
        std::vector<casvfs::CasVfs::TargetEntry> files;
        std::string why;
        if (!engine->impl->merge_target(*target->value, files, &why))
            return fail(CASVFS_ERR_CORRUPT, why);
        std::vector<const char*> tags;
        for (const auto& f : files) {
            const auto& e = f.entry;
            tags.clear();
            for (const auto& tag : e.tags) tags.push_back(tag.c_str());
            if (!visit(context, e.file_id, f.key_id,
                       e.virtual_path.empty() ? nullptr : e.virtual_path.c_str(),
                       e.raw_size, tags.data(), tags.size()))
                return fail(CASVFS_ERR_CANCELLED, "file enumeration stopped");
        }
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_mount_target(casvfs_engine_t* engine,
                                                  const casvfs_target_t* target) {
    ErrorScope scope;
    if (!engine || !engine->impl || !target) return fail(CASVFS_ERR_INVALID_ARG, "NULL argument");
    CASVFS_GUARD_BEGIN
        std::string why;
        if (!engine->impl->mount_target(*target->value, &why)) return fail(CASVFS_ERR_CORRUPT, why);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_persist_target(casvfs_engine_t* engine,
                                                    const casvfs_target_t* target) {
    ErrorScope scope;
    if (!engine || !engine->impl || !target) return fail(CASVFS_ERR_INVALID_ARG, "NULL argument");
    CASVFS_GUARD_BEGIN
        std::string why;
        int32_t code = CASVFS_ERR_INTERNAL;
        if (!engine->impl->persist_target(*target->value, &why, &code)) return fail(code, why);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_target(casvfs_engine_t* engine,
                                                      const casvfs_target_t* target) {
    ErrorScope scope;
    if (!engine || !engine->impl || target == nullptr)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or target is NULL");
    CASVFS_GUARD_BEGIN
        std::string why;
        if (target->cache_box) target->cache_box->share_base(target->value);
        const bool ok = target->cache_box
            ? engine->impl->activate_target_cached(
                  *target->value, target->cache_box->resolved, target->cache_box->mu, &why)
            : engine->impl->activate_target(*target->value, &why);
        if (ok) return CASVFS_OK;
        return fail(CASVFS_ERR_INVALID_ARG,
                    why.empty() ? "the target could not be activated" : why);
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_activate_target_persist(casvfs_engine_t* engine,
                                                              const casvfs_target_t* target) {
    ErrorScope scope;
    if (!engine || !engine->impl || target == nullptr)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or target is NULL");
    CASVFS_GUARD_BEGIN
        int32_t err_code = CASVFS_ERR_INTERNAL;
        std::string why;
        // Keep the decoded plan alive for this mount only. Patched targets continue
        // to cache the merged chain for subsequent planning and export.
        std::shared_ptr<casvfs::TargetPlanCache> mounting;
        if (target->cache_box && target->value->patches.empty()) {
            auto& box = *target->cache_box;
            box.share_base(target->value);
            std::lock_guard<std::mutex> guard(box.mu);
            mounting = std::move(box.cache);
        }
        const bool ok = target->cache_box
            ? engine->impl->activate_target_persist_cached(
                  *target->value, target->cache_box->resolved, target->cache_box->mu, &why,
                  &err_code)
            : engine->impl->activate_target_persist(*target->value, &why, &err_code);
        if (ok) {
            return CASVFS_OK;
        }
        return fail(err_code != CASVFS_OK ? err_code : CASVFS_ERR_INVALID_ARG,
                    why.empty() ? "the target could not be activated and persisted" : why);
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_target_manifest(const casvfs_target_t* target,
                                                      uint8_t* out_buf,
                                                      size_t cap,
                                                      size_t* out_len) {
    ErrorScope scope;
    if (target == nullptr || !out_len)
        return fail(CASVFS_ERR_INVALID_ARG, "target or out_len is NULL");
    if (!out_buf && cap > 0)
        return fail(CASVFS_ERR_INVALID_ARG, "out_buf is NULL but cap is not zero");
    CASVFS_GUARD_BEGIN
        if (target->cache_box) {
            target->cache_box->share_base(target->value);
            std::shared_ptr<const casvfs::ResolvedTargetCache> resolved;
            int32_t err_code = CASVFS_ERR_INTERNAL;
            if (!casvfs::resolve_target_cached(*target->value, true, target->cache_box->resolved,
                                               target->cache_box->mu, resolved, nullptr,
                                               &err_code)) {
                return fail(err_code != CASVFS_OK ? err_code : CASVFS_ERR_INVALID_ARG,
                            "the target's patch chain could not be resolved into one manifest; a "
                            "step is missing, does not authenticate, or does not join the one "
                            "before it");
            }
            const auto& bytes = resolved->merged_bytes;
            *out_len = bytes.size();
            if (!out_buf) return CASVFS_OK; // sizing call (cap == 0)
            if (cap < bytes.size())
            return fail(CASVFS_ERR_INVALID_ARG, "buffer too small for the merged manifest");
            if (!bytes.empty()) std::memcpy(out_buf, bytes.data(), bytes.size());
            return CASVFS_OK;
        }
        std::vector<uint8_t> bytes;
        int32_t err_code = CASVFS_ERR_INTERNAL;
        if (!casvfs::serialize_release_target_manifest(*target->value, bytes, nullptr, &err_code)) {
            return fail(err_code != CASVFS_OK ? err_code : CASVFS_ERR_INVALID_ARG,
                        "the target's patch chain could not be merged into one manifest; a step is "
                        "missing, does not authenticate, or does not join the one before it");
        }
        *out_len = bytes.size();
        if (!out_buf) return CASVFS_OK; // sizing call (cap == 0)
        if (cap < bytes.size())
            return fail(CASVFS_ERR_INVALID_ARG, "buffer too small for the merged manifest");
        if (!bytes.empty()) std::memcpy(out_buf, bytes.data(), bytes.size());
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API casvfs_plan_t* CASVFS_CALL casvfs_plan_create(casvfs_engine_t* engine,
                                                         const casvfs_target_t* target) {
    ErrorScope scope;
    if (!engine || !engine->impl || target == nullptr) {
        note_failure("engine or target is NULL");
        return nullptr;
    }
    try {
        std::unique_ptr<casvfs_plan_t> plan(new (std::nothrow) casvfs_plan());
        if (!plan) {
            note_failure("out of memory");
            return nullptr;
        }
        plan->engine       = engine;
        plan->impl_weak    = engine->impl;
        // Shared via shared_ptr (copy-on-write in add_patch): destroying the target immediately
        // stays safe without copying 35 MB of parsed download_plan per small streaming plan.
        plan->target       = target->value;
        plan->target_cache = target->cache_box;
        plan->filter       = casvfs::SyncFilter{};
        plan->opts         = casvfs::SyncPlanOptions{};
        {
            // The session check and the registration have to be one step. Checking before the lock
            // and inserting after it lets a concurrent end_update_session() see no plans, end the
            // session, and leave this call returning a plan that was created outside a session.
            std::lock_guard<std::mutex> guard(engine->plans_mu);
            if (!engine->impl->in_update_session()) {
                note_failure("no update session is active; call casvfs_begin_update_session first");
                return nullptr;
            }
            engine->plans.insert(plan.get());
        }
        return plan.release();
    } catch (const std::bad_alloc&) {
        note_failure("out of memory while creating the plan");
        return nullptr;
    } catch (const std::exception& e) {
        note_failure(e.what());
        return nullptr;
    } catch (...) {
        note_failure("creating the plan failed for an unknown reason");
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
    ErrorScope scope;
    if (!configure_allowed(plan) || tag == nullptr || tag[0] == '\0') {
        return fail(CASVFS_ERR_INVALID_ARG,
                    !configure_allowed(plan) ? "the plan is already built; filters cannot change"
                                             : "tag is NULL or empty");
    }
    // The builder takes the bare name: the '-' is the CLI's shorthand for "the other list", and
    // accepting it here too would give two spellings for one thing.
    CASVFS_GUARD_BEGIN
        plan->filter.exclude_tags.emplace_back(tag);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_tag(casvfs_plan_t* plan, const char* tag) {
    ErrorScope scope;
    if (!configure_allowed(plan) || tag == nullptr || tag[0] == '\0') {
        return fail(CASVFS_ERR_INVALID_ARG,
                    !configure_allowed(plan) ? "the plan is already built; filters cannot change"
                                             : "tag is NULL or empty");
    }
    // These allocate, so they are wrapped like every other entry point: std::bad_alloc crossing
    // the C boundary terminates the process, and "the tag list grew too large" is a reportable
    // condition, not a crash.
    CASVFS_GUARD_BEGIN
        plan->filter.tags.emplace_back(tag);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_file_by_path(
    casvfs_plan_t* plan, const char* virtual_path) {
    ErrorScope scope;
    if (!configure_allowed(plan) || virtual_path == nullptr || virtual_path[0] == '\0') {
        return fail(CASVFS_ERR_INVALID_ARG,
                    !configure_allowed(plan) ? "the plan is already built; filters cannot change"
                                             : "virtual_path is NULL or empty");
    }
    CASVFS_GUARD_BEGIN
        plan->filter.virtual_paths.emplace_back(virtual_path);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_locked_key_id(casvfs_plan_t* plan,
                                                             uint32_t key_id) {
    ErrorScope scope;
    if (!configure_allowed(plan))
        return fail(CASVFS_ERR_INVALID_ARG, "the plan is already built; filters cannot change");
    CASVFS_GUARD_BEGIN
        plan->filter.locked_key_ids.push_back(key_id);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_external_path_glob(casvfs_plan_t* plan,
                                                                  const char* path_glob) {
    ErrorScope scope;
    if (!configure_allowed(plan) || path_glob == nullptr || path_glob[0] == '\0') {
        return fail(CASVFS_ERR_INVALID_ARG,
                    !configure_allowed(plan) ? "the plan is already built; filters cannot change"
                                             : "path_glob is NULL or empty");
    }
    CASVFS_GUARD_BEGIN
        plan->external_rule.path_globs.emplace_back(path_glob);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_external_tag_glob(casvfs_plan_t* plan,
                                                                 const char* tag_glob) {
    ErrorScope scope;
    if (!configure_allowed(plan) || tag_glob == nullptr || tag_glob[0] == '\0') {
        return fail(CASVFS_ERR_INVALID_ARG,
                    !configure_allowed(plan) ? "the plan is already built; filters cannot change"
                                             : "tag_glob is NULL or empty");
    }
    CASVFS_GUARD_BEGIN
        plan->external_rule.tag_globs.emplace_back(tag_glob);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_select_none(casvfs_plan_t* plan) {
    ErrorScope scope;
    if (!configure_allowed(plan)) return fail(CASVFS_ERR_INVALID_ARG, "invalid or built plan");
    plan->filter = {};
    plan->filter.explicit_selection = true;
    return CASVFS_OK;
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_set_storage(casvfs_plan_t* plan, int storage) {
    ErrorScope scope;
    if (!configure_allowed(plan) || storage < CASVFS_STORAGE_AUTO || storage > CASVFS_STORAGE_BOTH)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid plan or storage mode");
    plan->external_rule.storage = static_cast<casvfs::ExternalStorage>(storage);
    return CASVFS_OK;
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_set_range_limits(casvfs_plan_t* plan,
                                                            uint64_t max_gap_bytes,
                                                            uint64_t max_range_bytes) {
    ErrorScope scope;
    if (!configure_allowed(plan))
        return fail(CASVFS_ERR_INVALID_ARG, "the plan is already built; filters cannot change");
    plan->opts.max_gap_bytes   = max_gap_bytes;
    plan->opts.max_range_bytes = max_range_bytes;
    return CASVFS_OK;
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_build(casvfs_plan_t* plan,
                                                 size_t* out_range_count,
                                                 uint64_t* out_total_bytes) {
    ErrorScope scope;
    if (plan == nullptr || plan->built)
        return fail(CASVFS_ERR_INVALID_ARG, plan == nullptr ? "plan is NULL"
                                                                  : "the plan is already built");
    auto impl = plan->impl_weak.lock();
    if (!impl || !impl->in_update_session())
        return fail(CASVFS_ERR_INVALID_ARG,
                    "no update session is active; call casvfs_begin_update_session first");
    CASVFS_GUARD_BEGIN
        // The merge happens here, once, against the whole chain, and this is where a chain that
        // cannot be planned is reported. Silently returning an empty range list for a target
        // whose envelope is damaged reads as "already up to date" - a host would mount a version
        // it never downloaded anything for.
        if (!plan->target) return fail(CASVFS_ERR_INVALID_ARG, "the plan has no target");
        // Freeze the effective external rule at build time so commit/flush match planning.
        casvfs::ExternalRule eff_rule =
            plan->external_rule.empty() ? impl->default_external_rule() : plan->external_rule;
        if (plan->external_rule.storage != casvfs::ExternalStorage::Auto)
            eff_rule.storage = plan->external_rule.storage;

        std::string why;
        std::vector<casvfs::MergedRangeRequest> ranges;
        if (plan->target_cache) {
            plan->target_cache->share_base(plan->target);
            ranges = impl->build_range_sync_plan_cached_with_external_rule(
                *plan->target, plan->target_cache->cache, plan->target_cache->resolved,
                plan->target_cache->mu, plan->filter, eff_rule, plan->opts, &why);
        } else {
            ranges = impl->build_range_sync_plan_with_external_rule(
                *plan->target, plan->filter, eff_rule, plan->opts, &why);
        }
        if (!why.empty()) {
            // A chain that does not join (or inactive session) is INVALID_ARG; an envelope that
            // will not authenticate is a damaged image (CORRUPT).
            if (!impl->in_update_session())
                return fail(CASVFS_ERR_INVALID_ARG,
                            "the update session ended while the plan was in use");
            // `why` says which shard or pack did not join the chain; dropping it here left callers
            // with a bare code and no way to tell a damaged image from a bad argument.
            return fail(plan->target->is_contiguous() ? CASVFS_ERR_CORRUPT
                                                      : CASVFS_ERR_INVALID_ARG,
                        why);
        }
        plan->ranges = std::move(ranges);
        plan->pack_hex.clear();
        plan->pack_hex.reserve(plan->ranges.size());
        for (const auto& r : plan->ranges) {
            plan->pack_hex.push_back(casvfs::pack_hash_hex(r.remote_pack_hash));
        }
        plan->external_rule = std::move(eff_rule);
        plan->use_external_commit = !plan->external_rule.empty();
        plan->built  = true;
        // Release the shared references immediately when no external materialization is needed;
        // otherwise keep them alive so commit_range / flush reuse the cached decoded target.
        if (!plan->use_external_commit) {
            plan->target.reset();
            plan->target_cache.reset();
        }
        if (out_range_count != nullptr) *out_range_count = plan->ranges.size();
        if (out_total_bytes != nullptr) {
            uint64_t total = 0;
            for (const auto& r : plan->ranges) total += r.end_offset - r.start_offset + 1;
            *out_total_bytes = total;
        }
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API size_t CASVFS_CALL casvfs_plan_range_count(const casvfs_plan_t* plan) {
    ErrorScope scope;
    // Empty before build is the honest answer: the list does not exist yet, and a host that reads
    // this first gets zero rather than a number that changes under it.
    return plan == nullptr ? 0 : plan->ranges.size();
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_get_range(const casvfs_plan_t* plan,
                                                     size_t range_index,
                                                     const char** out_pack_hash_hex,
                                                     uint64_t* out_start_offset,
                                                     uint64_t* out_end_offset) {
    ErrorScope scope;
    if (plan == nullptr || !plan->built || range_index >= plan->ranges.size()) {
        return fail(CASVFS_ERR_INVALID_ARG,
                    plan == nullptr ? "plan is NULL"
                                    : (!plan->built
                                           ? "the plan has not been built"
                                           : "range_index is past the end of the plan"));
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
bool flush_pending(casvfs::CasVfs& impl, casvfs_plan& plan, bool finalize_local = false) {
    // The host can release the target cache between planning and external writes.
    if (plan.use_external_commit && plan.target && plan.target_cache) {
        plan.target_cache->share_base(plan.target);
    }
    if (!plan.pending.empty()) {
        bool ok = false;
        if (plan.use_external_commit && plan.target) {
            if (plan.target_cache) {
                ok = impl.commit_downloaded_chunks_for_target_cached(
                    *plan.target, plan.target_cache->cache, plan.target_cache->resolved,
                    plan.target_cache->mu, plan.pending, plan.external_rule, false);
            } else {
                ok = impl.commit_downloaded_chunks_for_target(
                    *plan.target, plan.pending, plan.external_rule, false);
            }
        } else {
            ok = impl.commit_downloaded_chunks(plan.pending, false);
        }
        if (!ok) return false;
        plan.pending.clear();
        plan.pending_bytes = 0;
    }
    if (finalize_local && plan.use_external_commit && plan.target) {
        if (plan.target_cache) {
            if (!impl.materialize_external_files_cached(
                    *plan.target, plan.target_cache->cache, plan.target_cache->resolved,
                    plan.target_cache->mu, plan.filter, plan.external_rule)) {
                return false;
            }
        } else {
            if (!impl.materialize_external_files(*plan.target, plan.filter, plan.external_rule)) {
                return false;
            }
        }
    }
    return true;
}

} // namespace

CASVFS_API int32_t CASVFS_CALL casvfs_plan_commit_range(casvfs_engine_t* engine,
                                                        casvfs_plan_t* plan,
                                                        size_t range_index,
                                                        const uint8_t* range_bytes,
                                                        size_t range_len) {
    ErrorScope scope;
    if (!engine || !engine->impl || plan == nullptr)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or plan is NULL");
    CASVFS_GUARD_BEGIN
        // A plan's chunk ids were resolved against the engine that built it. Writing them into another
        // store would land bytes that engine cannot describe, and the caller would never see an error.
        auto impl = plan->impl_weak.lock();
        if (plan->engine != engine || !impl || impl.get() != engine->impl.get() ||
            !impl->in_update_session()) {
            return fail(CASVFS_ERR_INVALID_ARG,
                        !impl ? "the engine behind this plan is gone"
                              : "the plan belongs to another engine or its session has ended");
        }
        if (!plan->built || range_index >= plan->ranges.size())
            return fail(CASVFS_ERR_INVALID_ARG,
                        plan->built ? "range_index is past the end of the plan"
                                    : "the plan has not been built");
        const auto& r = plan->ranges[range_index];
        if (!range_bytes && range_len > 0)
            return fail(CASVFS_ERR_INVALID_ARG, "range_bytes is NULL but range_len is not zero");

        // The buffer must hold exactly this range. Anything else is a truncated or over-read HTTP
        // response, and slicing it would produce chunks that fail verification with a misleading
        // cause - so it is refused here, before any byte is interpreted.
        const uint64_t want = r.end_offset - r.start_offset + 1;
        if (static_cast<uint64_t>(range_len) != want)
            return fail(CASVFS_ERR_INVALID_ARG,
                        "range_len is " + std::to_string(range_len) + " but this range is " +
                            std::to_string(want) + " bytes; a truncated response must be re-fetched");

        std::vector<casvfs::VolumeStore::PendingChunk> batch;
        batch.reserve(r.chunks.size());
        size_t batch_bytes = 0;
        for (const auto& c : r.chunks) {
            // The chunk's own location within the range: gap bytes are downloaded but ignored.
            if (c.remote_offset < r.start_offset)
                return fail(CASVFS_ERR_CORRUPT, "a chunk starts before the range that carries it");
            const uint64_t rel = c.remote_offset - r.start_offset;
            // Subtracting rather than adding: rel + comp_len can wrap for a corrupt plan, and a
            // wrapped sum passes a ">" test it should fail.
            if (rel > want || c.comp_len > want - rel)
                return fail(CASVFS_ERR_CORRUPT,
                            "a chunk runs past the end of the range that carries it");

            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = c.chunk_id;
            pc.ciphertext.assign(range_bytes + rel, range_bytes + rel + c.comp_len);
            // Verified here so a corrupt transfer is reported as crypto, not as a write failure.
            // This is the only verification: flush_pending() hand the batch to the store with
            // verify_hash = false, because redoing it there would hash every byte twice.
            if (casvfs::blake3_hash(pc.ciphertext.data(), pc.ciphertext.size()) != pc.chunk_id) {
                return fail(CASVFS_ERR_CRYPTO,
                            "the bytes handed back for this range do not hash to the chunk id they "
                            "were planned for; re-fetch the range");
            }
            batch_bytes += pc.ciphertext.size();
            batch.push_back(std::move(pc));
        }

        // Append to the buffer and write only when it is worth a batch. Nothing about this is
        // visible to the caller: the same function either buffers or writes, and every committed
        // range is durable before the plan is destroyed.
        std::lock_guard<std::mutex> guard(plan->commit_mu);
        // Re-checked here, not only above: the earlier check ran before this lock, and another
        // thread may have ended the session in between. Buffering after that point would leave
        // verified bytes that commit_downloaded_chunks() can never write.
        if (!impl->in_update_session()) {
            return fail(CASVFS_ERR_INVALID_ARG,
                        "the update session ended while this range was being committed; its "
                        "bytes were not stored and the range has to be planned again");
        }
        plan->pending_bytes += batch_bytes;
        for (auto& c : batch) plan->pending.push_back(std::move(c));
        if (plan->pending_bytes < CASVFS_PLAN_FLUSH_BYTES &&
            plan->pending.size() < CASVFS_PLAN_FLUSH_CHUNKS) {
            return CASVFS_OK;
        }
        if (flush_pending(*impl, *plan)) return CASVFS_OK;
        return fail(CASVFS_ERR_IO,
                    "the buffered chunks could not be written to the store; the range was verified "
                    "but is not durable, and retrying the same range will re-verify it");
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_flush(casvfs_engine_t* engine, casvfs_plan_t* plan) {
    ErrorScope scope;
    if (!engine || !engine->impl || plan == nullptr)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or plan is NULL");
    auto impl = plan->impl_weak.lock();
    if (plan->engine != engine || !impl || impl.get() != engine->impl.get() ||
        !impl->in_update_session()) {
        return fail(CASVFS_ERR_INVALID_ARG,
                    !impl ? "the engine behind this plan is gone"
                          : "the plan belongs to another engine or its session has ended");
    }
    CASVFS_GUARD_BEGIN
        std::lock_guard<std::mutex> guard(plan->commit_mu);
        // A failed write leaves the buffer intact, so the caller can retry or free the handle.
        if (!flush_pending(*impl, *plan, true))
            return fail(CASVFS_ERR_IO, "writing the buffered chunks failed; see the store error");
        impl->sync_runtime_bindings(false);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API void CASVFS_CALL casvfs_plan_destroy(casvfs_plan_t* plan) {
    ErrorScope scope;
    if (plan == nullptr) return;
    casvfs_engine_t* engine = plan->engine;
    if (engine != nullptr) {
        std::lock_guard<std::mutex> registry(engine->plans_mu);
        engine->plans.erase(plan);
    }
    delete plan;
}

CASVFS_API int32_t CASVFS_CALL casvfs_plan_add_file_by_id(casvfs_plan_t* plan, uint32_t id) {
    ErrorScope scope;
    if (!configure_allowed(plan) || id == casvfs::kInvalidFileId)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid plan or FileId");
    CASVFS_GUARD_BEGIN
        plan->filter.file_ids.push_back(id);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_load_file_index(casvfs_engine_t* engine, const uint8_t* data, size_t len) {
    ErrorScope scope;
    if (!engine || !engine->impl || !data || !len)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid load_file_index argument");
    CASVFS_GUARD_BEGIN
        if (!engine->impl->load_file_index(data, len))
            return fail(CASVFS_ERR_CORRUPT, "invalid file index or mapping mismatch");
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_target_file_mapping_hash(const casvfs_target_t* target, uint8_t* out_hash32) {
    ErrorScope scope;
    if (!target || !out_hash32)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid target_file_mapping_hash argument");
    CASVFS_GUARD_BEGIN
        target->cache_box->share_base(target->value);
        std::shared_ptr<const casvfs::ResolvedTargetCache> resolved;
        int32_t code = CASVFS_ERR_INTERNAL;
        if (!casvfs::resolve_target_cached(*target->value, false, target->cache_box->resolved,
                                           target->cache_box->mu, resolved, nullptr, &code))
            return fail(code, "cannot resolve target file mapping");
        const auto hash = casvfs::file_mapping_hash(*resolved->merged_manifest);
        if (hash == casvfs::Hash32{}) return fail(CASVFS_ERR_NOT_FOUND, "target lacks FileIds");
        std::memcpy(out_hash32, hash.data(), hash.size());
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_current_file_mapping_hash(casvfs_engine_t* engine, uint8_t* out_hash32) {
    ErrorScope scope;
    if (!engine || !engine->impl || !out_hash32)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid current_file_mapping_hash argument");
    CASVFS_GUARD_BEGIN
        const auto hash = engine->impl->current_file_mapping_hash();
        if (hash == casvfs::Hash32{}) return fail(CASVFS_ERR_NOT_FOUND, "no indexed release mounted");
        std::memcpy(out_hash32, hash.data(), hash.size());
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_resolve_file_id(casvfs_engine_t* engine, const char* path, uint32_t* out_id) {
    ErrorScope scope;
    if (!engine || !engine->impl || !path || !out_id)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid resolve_file_id argument");
    CASVFS_GUARD_BEGIN
        *out_id = engine->impl->resolve_file_id(path);
        if (*out_id == casvfs::kInvalidFileId) return fail(CASVFS_ERR_NOT_FOUND, "file or path index unavailable");
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API casvfs_file_t* CASVFS_CALL casvfs_open_by_id_checked(
    casvfs_engine_t* engine, uint32_t id, const uint8_t* expected_hash32) {
    ErrorScope scope;
    if (!engine || !engine->impl || id == casvfs::kInvalidFileId) {
        note_failure("invalid engine or FileId");
        return nullptr;
    }
    try {
        casvfs::Hash32 hash{};
        if (expected_hash32) std::memcpy(hash.data(), expected_hash32, hash.size());
        auto h = engine->impl->open(casvfs::FileRef(id, expected_hash32 ? &hash : nullptr));
        if (!h) {
            note_failure("unknown or locked FileId, or mapping mismatch");
            return nullptr;
        }
        auto f = std::make_unique<casvfs_file>();
        f->handle = std::move(h);
        f->owner = engine;
        f->impl_weak = engine->impl;
        return f.release();
    } catch (...) {
        note_failure("failed to open FileId");
        return nullptr;
    }
}

CASVFS_API casvfs_file_t* CASVFS_CALL casvfs_open_by_id(casvfs_engine_t* engine, uint32_t id) {
    ErrorScope scope;
    return casvfs_open_by_id_checked(engine, id, nullptr);
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_size_by_id(casvfs_engine_t* engine, uint32_t id, uint64_t* out_size) {
    ErrorScope scope;
    if (!engine || !engine->impl || id == casvfs::kInvalidFileId || !out_size)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid file_size_by_id argument");
    CASVFS_GUARD_BEGIN
        if (!engine->impl->file_size(id, *out_size)) return fail(CASVFS_ERR_NOT_FOUND, "unknown FileId");
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_exists_by_path(
    casvfs_engine_t* engine, const char* virtual_path) {
    ErrorScope scope;
    if (!engine || !engine->impl || !virtual_path)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or virtual_path is NULL");
    CASVFS_GUARD_BEGIN
        return engine->impl->file_exists(virtual_path) ? 1 : 0;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_exists_by_id(casvfs_engine_t* engine, uint32_t id) {
    ErrorScope scope;
    if (!engine || !engine->impl || id == casvfs::kInvalidFileId)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid file_exists_by_id argument");
    CASVFS_GUARD_BEGIN
        return engine->impl->file_exists(id) ? 1 : 0;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_is_file_ready_by_id(casvfs_engine_t* engine, uint32_t id) {
    ErrorScope scope;
    if (!engine || !engine->impl || id == casvfs::kInvalidFileId)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid is_file_ready_by_id argument");
    CASVFS_GUARD_BEGIN
        return engine->impl->is_file_ready(id) ? 1 : 0;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_missing_bytes_by_id(casvfs_engine_t* engine, uint32_t id, uint64_t* out_bytes) {
    ErrorScope scope;
    if (!engine || !engine->impl || id == casvfs::kInvalidFileId || !out_bytes)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid file_missing_bytes_by_id argument");
    CASVFS_GUARD_BEGIN
        *out_bytes = engine->impl->file_missing_bytes(id);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_extract_to_file_by_id(casvfs_engine_t* engine, uint32_t id, const char* dest_path) {
    ErrorScope scope;
    if (!engine || !engine->impl || id == casvfs::kInvalidFileId || !dest_path)
        return fail(CASVFS_ERR_INVALID_ARG, "invalid extract_to_file_by_id argument");
    CASVFS_GUARD_BEGIN
        if (!engine->impl->extract_to_file(id, dest_path)) return fail(CASVFS_ERR_IO, "FileId extraction failed");
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_get_external_path_by_id(casvfs_engine_t* engine, uint32_t id, char* buf, size_t cap, size_t* out_len) {
    ErrorScope scope;
    if (!engine || !engine->impl || id == casvfs::kInvalidFileId || !out_len || (!buf && cap))
        return fail(CASVFS_ERR_INVALID_ARG, "invalid get_external_path_by_id argument");
    CASVFS_GUARD_BEGIN
        std::string path;
        if (!engine->impl->get_external_path(id, path)) {
            *out_len = 0;
            return fail(CASVFS_ERR_NOT_FOUND, "FileId not materialized");
        }
        return write_string(path, buf, cap, out_len);
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_tags_by_id(casvfs_engine_t* engine, uint32_t id, char* buf, size_t cap, size_t* out_len) {
    ErrorScope scope;
    if (!engine || !engine->impl || id == casvfs::kInvalidFileId || !out_len || (!buf && cap))
        return fail(CASVFS_ERR_INVALID_ARG, "invalid file_tags_by_id argument");
    CASVFS_GUARD_BEGIN
        return write_list(engine->impl->file_tags(id), buf, cap, out_len);
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_list_file_ids(casvfs_engine_t* engine, const char* tag, uint32_t* buf, size_t cap, size_t* count) {
    ErrorScope scope;
    if (!engine || !engine->impl || !count || (!buf && cap))
        return fail(CASVFS_ERR_INVALID_ARG, "invalid list_file_ids argument");
    CASVFS_GUARD_BEGIN
        const auto ids = engine->impl->list_file_ids(tag ? tag : "");
        *count = ids.size();
        if (!buf) return CASVFS_OK;
        if (cap < ids.size()) return fail(CASVFS_ERR_INVALID_ARG, "FileId buffer too small");
        if (!ids.empty()) std::memcpy(buf, ids.data(), ids.size() * sizeof(uint32_t));
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API casvfs_file_t* CASVFS_CALL casvfs_open_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path) {
    ErrorScope scope;
    if (!engine || !engine->impl || !virtual_path) {
        note_failure("engine or virtual_path is NULL");
        return nullptr;
    }
    try {
        auto h = engine->impl->open(virtual_path);
        if (!h) {
            note_failure(std::string("no readable file at path: ") + virtual_path +
                         " (missing, or its envelope is locked)");
            return nullptr;
        }
        auto f = std::make_unique<casvfs_file>();
        f->handle    = std::move(h);
        f->owner     = engine;
        f->impl_weak = engine->impl;
        return f.release();
    } catch (const std::bad_alloc&) {
        note_failure("out of memory while opening file");
        return nullptr;
    } catch (const std::exception& e) {
        note_failure(e.what());
        return nullptr;
    } catch (...) {
        note_failure("unexpected exception opening file");
        return nullptr;
    }
}

CASVFS_API uint64_t CASVFS_CALL casvfs_file_size(const casvfs_file_t* file) {
    ErrorScope scope;
    if (!file || !file->handle || !file->handle->entry) return 0;
    return file->handle->entry->raw_size;
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_size_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    uint64_t* out_size) {
    ErrorScope scope;
    if (!engine || !engine->impl || !virtual_path || !out_size)
        return fail(CASVFS_ERR_INVALID_ARG, "engine, virtual_path or out_size is NULL");
    CASVFS_GUARD_BEGIN
        uint64_t size = 0;
        if (!engine->impl->file_size(virtual_path, size))
            return fail(CASVFS_ERR_NOT_FOUND,
                        std::string("no readable file at path: ") + virtual_path);
        *out_size = size;
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int64_t CASVFS_CALL casvfs_read_at(
    casvfs_engine_t* engine,
    const casvfs_file_t* file,
    uint64_t pos,
    void* dst,
    size_t len) {
    ErrorScope scope;
    // A null destination with a non-zero length is a caller bug, not a zero-byte read: the
    // copy inside read_at would fault the host process instead of returning an error code.
    if (!engine || !engine->impl || !file || !file->handle || file->owner != engine ||
        (!dst && len > 0)) {
        return fail(CASVFS_ERR_INVALID_ARG,
                    (!dst && len > 0) ? "dst is NULL but len is not zero"
                                      : "engine or file handle is NULL, or the handle was opened by "
                                        "another engine");
    }
    auto owner_impl = file->impl_weak.lock();
    if (!owner_impl || owner_impl.get() != engine->impl.get()) {
        return fail(CASVFS_ERR_INVALID_ARG,
                    "the engine that opened this handle has been destroyed");
    }
    CASVFS_GUARD_BEGIN
        const int64_t n = engine->impl->read_at(*file->handle, pos, dst, len);
        // No downcast: the entry point is int64_t, and narrowing a >2 GiB read to int32_t would
        // turn a success into a negative number that every caller reads as an error code.
        if (n >= 0) return n;
        return fail(CASVFS_ERR_IO,
                    "read failed at offset " + std::to_string(pos) + " for " +
                        std::to_string(len) +
                        " byte(s): the chunks behind this range are missing from the store or "
                        "could not be decrypted with the keys currently added");
    CASVFS_GUARD_END
}

CASVFS_API void CASVFS_CALL casvfs_close(casvfs_file_t* file) {
    ErrorScope scope;
    delete file;
}

CASVFS_API int32_t CASVFS_CALL casvfs_extract_to_file_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    const char* dest_path) {
    ErrorScope scope;
    if (!engine || !engine->impl || !virtual_path || !dest_path)
        return fail(CASVFS_ERR_INVALID_ARG, "engine, virtual_path or dest_path is NULL");
    CASVFS_GUARD_BEGIN
        if (engine->impl->extract_to_file(virtual_path, dest_path)) return CASVFS_OK;
        return fail(CASVFS_ERR_IO,
                    "extracting '" + std::string(virtual_path) + "' to '" + dest_path +
                        "' failed; the file is missing, its chunks are not in the store, or the "
                        "destination could not be written");
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_get_external_path_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    char* buf,
    size_t cap,
    size_t* out_len) {
    ErrorScope scope;
    if (!engine || !engine->impl || !virtual_path || !out_len)
        return fail(CASVFS_ERR_INVALID_ARG, "engine, virtual_path or out_len is NULL");
    if (!buf && cap > 0)
        return fail(CASVFS_ERR_INVALID_ARG, "buf is NULL but cap is not zero");
    CASVFS_GUARD_BEGIN
        std::string os_path;
        if (!engine->impl->get_external_path(virtual_path, os_path)) {
            *out_len = 0;
            return fail(CASVFS_ERR_NOT_FOUND,
                        "'" + std::string(virtual_path) +
                            "' is not materialized as an external file");
        }
        return write_string(os_path, buf, cap, out_len);
    CASVFS_GUARD_END
}

static int32_t ensure_external_impl(casvfs_engine_t* engine, casvfs::FileRef file,
                                    char* buf, size_t cap, size_t* out_len) {
    ErrorScope scope;
    if (!engine || !engine->impl || !out_len)
        return fail(CASVFS_ERR_INVALID_ARG, "engine, virtual_path or out_len is NULL");
    if (!buf && cap > 0)
        return fail(CASVFS_ERR_INVALID_ARG, "buf is NULL but cap is not zero");
    CASVFS_GUARD_BEGIN
        std::string os_path;
        casvfs::VolumeStore::CommitError cerr{};
        std::string why;
        if (!engine->impl->ensure_external(file, os_path, &cerr, &why)) {
            *out_len = 0;
            int32_t rc = CASVFS_ERR_NOT_FOUND;
            switch (cerr.reason) {
                case casvfs::VolumeStore::CommitFailure::ExternalWrite:
                case casvfs::VolumeStore::CommitFailure::VolumeWrite:
                case casvfs::VolumeStore::CommitFailure::IndexPersist:
                    rc = CASVFS_ERR_IO;
                    break;
                case casvfs::VolumeStore::CommitFailure::CryptoOrCodec:
                case casvfs::VolumeStore::CommitFailure::HashMismatch:
                    rc = CASVFS_ERR_CRYPTO;
                    break;
                case casvfs::VolumeStore::CommitFailure::InvalidTarget:
                    rc = CASVFS_ERR_CORRUPT;
                    break;
                case casvfs::VolumeStore::CommitFailure::SessionInactive:
                    rc = CASVFS_ERR_INVALID_ARG;
                    break;
                case casvfs::VolumeStore::CommitFailure::None:
                    rc = CASVFS_ERR_NOT_FOUND;
                    break;
            }
            if (!why.empty()) return fail(rc, std::move(why));
            const auto name = file.id == casvfs::kInvalidFileId ? "'" + std::string(file.path) + "'"
                                                                : "FileId " + std::to_string(file.id);
            return fail(rc, name + " could not be materialized as an external file");
        }
        return write_string(os_path, buf, cap, out_len);
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_ensure_external_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    char* buf,
    size_t cap,
    size_t* out_len) {
    if (!virtual_path) return fail(CASVFS_ERR_INVALID_ARG, "virtual_path is NULL");
    return ensure_external_impl(engine, virtual_path, buf, cap, out_len);
}

CASVFS_API int32_t CASVFS_CALL casvfs_ensure_external_by_id(casvfs_engine_t* engine, uint32_t id,
    char* buf, size_t cap, size_t* out_len) {
    ErrorScope scope;
    if (id == casvfs::kInvalidFileId) return fail(CASVFS_ERR_INVALID_ARG, "invalid FileId");
    return ensure_external_impl(engine, id, buf, cap, out_len);
}

// ---- Manifest patch ----
//
// A patch is the file-table delta between two releases, so applying one is a manifest operation:
// assemble a chain, plan what its tip still needs, switch to it. Nothing is persisted - a restart
// returns to the release current_manifest.bin names.

CASVFS_API int32_t CASVFS_CALL casvfs_revert_patch(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL or already destroyed");
    CASVFS_GUARD_BEGIN
        if (engine->impl->revert_patch()) return CASVFS_OK;
        return fail(CASVFS_ERR_INTERNAL,
                    "there is no applied patch to revert, or the base release could not be "
                    "restored");
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_run_gc(
    casvfs_engine_t* engine,
    double compaction_threshold,
    uint32_t max_volumes,
    const casvfs_gc_options_t* options,
    const uint8_t* const* extra_manifests,
    const size_t* extra_manifest_lens,
    size_t extra_manifest_count,
    casvfs_gc_stats_t* out_stats) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL or already destroyed");
    if (extra_manifest_count > 0 && (!extra_manifests || !extra_manifest_lens)) {
        return fail(CASVFS_ERR_INVALID_ARG,
                    "extra_manifest_count is non-zero but the array or length pointer is NULL");
    }
    CASVFS_GUARD_BEGIN
        double thr = (compaction_threshold > 0.0 && compaction_threshold <= 1.0)
            ? compaction_threshold : 0.35;

        casvfs::SyncFilter filter{};
        casvfs::GcOptions gc{};
        if (options) {
            const auto& o = *options;
            auto strings = [](const char* const* p, size_t n, std::vector<std::string>& out) {
                if (n && !p) return false;
                for (size_t i = 0; i < n; ++i) {
                    if (!p[i] || !*p[i]) return false;
                    out.emplace_back(p[i]);
                }
                return true;
            };
            if (!strings(o.tags, o.tag_count, filter.tags) ||
                !strings(o.exclude_tags, o.exclude_tag_count, filter.exclude_tags) ||
                !strings(o.files, o.file_count, filter.virtual_paths) ||
                (o.file_id_count && !o.file_ids) || (o.locked_key_count && !o.locked_key_ids))
                return fail(CASVFS_ERR_INVALID_ARG, "invalid GC selection");
            if (o.file_id_count) filter.file_ids.assign(o.file_ids, o.file_ids + o.file_id_count);
            if (o.locked_key_count)
                filter.locked_key_ids.assign(o.locked_key_ids, o.locked_key_ids + o.locked_key_count);
            filter.explicit_selection = o.select_files != 0;
            gc.select_locked_keys = o.select_locked_keys != 0;
            gc.keep_seed_copies = o.keep_seed_copies != 0;
            gc.keep_volume_copies = o.keep_volume_copies != 0;
        }
        // A host-protected manifest that does not parse is an argument error, not "no list":
        // dropping it would let this pass reclaim every chunk it still references.
        std::vector<casvfs::Manifest> extra;
        extra.reserve(extra_manifest_count);
        for (size_t i = 0; i < extra_manifest_count; ++i) {
            if (!extra_manifests[i] || extra_manifest_lens[i] == 0) {
                return fail(CASVFS_ERR_INVALID_ARG,
                            "extra manifest " + std::to_string(i) + " is NULL or empty");
            }
            casvfs::Manifest m{};
            if (!casvfs::deserialize_manifest(extra_manifests[i], extra_manifest_lens[i], m)) {
                casvfs::PatchManifest pm{};
                if (!casvfs::deserialize_patch_manifest(extra_manifests[i], extra_manifest_lens[i],
                                                        pm)) {
                    return fail(CASVFS_ERR_CORRUPT, "stored chunk frame is inconsistent");
                }
                m.version    = pm.target_version;
                m.salt_id    = pm.salt_id;
                m.pack_table = std::move(pm.target_pack_table);
                m.shards     = std::move(pm.new_shards);
            }
            extra.push_back(std::move(m));
        }
        // max_volumes is taken literally: 0 means "delete dead volumes, compact nothing", the
        // cheapest pass a host can ask for. Substituting a default here would remove that.
        bool rejected_busy = false;
        auto s = engine->impl->run_gc(thr, max_volumes, filter, extra, &rejected_busy, gc);
        if (rejected_busy) {
            if (out_stats) {
                *out_stats = casvfs_gc_stats_t{};
            }
            return fail(CASVFS_ERR_BUSY,
                        "an update session is active; end it before running gc, so chunks still "
                        "being downloaded are not swept");
        }
        if (out_stats) {
            out_stats->volumes_scanned   = s.volumes_scanned;
            out_stats->volumes_deleted   = s.volumes_deleted;
            out_stats->volumes_compacted = s.volumes_compacted;
            out_stats->bytes_reclaimed   = s.bytes_reclaimed;
            out_stats->bytes_relocated   = s.bytes_relocated;
        }
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_is_file_ready_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path) {
    ErrorScope scope;
    if (!engine || !engine->impl || !virtual_path)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or virtual_path is NULL");
    CASVFS_GUARD_BEGIN
        return engine->impl->is_file_ready(virtual_path) ? 1 : 0;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_missing_bytes_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    uint64_t* out_bytes) {
    ErrorScope scope;
    if (!engine || !engine->impl || !virtual_path || !out_bytes)
        return fail(CASVFS_ERR_INVALID_ARG, "engine, virtual_path or out_bytes is NULL");
    CASVFS_GUARD_BEGIN
        *out_bytes = engine->impl->file_missing_bytes(virtual_path);
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_file_tags_by_path(
    casvfs_engine_t* engine,
    const char* virtual_path,
    char* buf,
    size_t cap,
    size_t* out_len) {
    ErrorScope scope;
    if (!engine || !engine->impl || !virtual_path)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or virtual_path is NULL");
    CASVFS_GUARD_BEGIN
        const auto tags = engine->impl->file_tags(virtual_path);
        return write_list(tags, buf, cap, out_len);
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_list_file_paths(
    casvfs_engine_t* engine, const char* tag, char* buf, size_t cap, size_t* out_len) {
    ErrorScope scope;
    if (!engine || !engine->impl || !out_len || (!buf && cap))
        return fail(CASVFS_ERR_INVALID_ARG, "invalid list_file_paths argument");
    CASVFS_GUARD_BEGIN
        const auto paths = tag && *tag ? engine->impl->list_files_by_tag(tag)
                                       : engine->impl->list_files();
        return write_list(paths, buf, cap, out_len);
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_rebuild_index(casvfs_engine_t* engine) {
    ErrorScope scope;
    if (!engine || !engine->impl) return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL or already destroyed");
    CASVFS_GUARD_BEGIN
        if (engine->impl->rebuild_index()) return CASVFS_OK;
        return fail(CASVFS_ERR_IO,
                    "the chunk index could not be rebuilt; the store is unreadable, or an update "
                    "session is still active");
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_scrub_store(
    casvfs_engine_t* engine,
    casvfs_scrub_progress_cb progress_cb,
    void* user_data,
    casvfs_scrub_stats_t* out_stats) {
    ErrorScope scope;
    if (!engine || !engine->impl)
        return fail(CASVFS_ERR_INVALID_ARG, "engine is NULL or already destroyed");
    CASVFS_GUARD_BEGIN
        std::function<bool(const casvfs::ScrubProgress&)> cb;
        if (progress_cb != nullptr) {
            cb = [progress_cb, user_data](const casvfs::ScrubProgress& p) -> bool {
                casvfs_scrub_progress_t cp{};
                cp.volumes_done   = p.volumes_done;
                cp.volumes_total  = p.volumes_total;
                cp.bytes_scanned  = p.bytes_scanned;
                cp.bytes_total    = p.bytes_total;
                cp.chunks_corrupt = p.chunks_corrupt;
                return progress_cb(&cp, user_data) != 0;
            };
        }

        casvfs::ScrubStats stats{};
        bool rejected_busy = false;
        bool cancelled     = false;
        const bool ok = engine->impl->scrub_store(stats, cb, &rejected_busy, &cancelled);

        if (out_stats != nullptr) {
            out_stats->volumes_scanned   = stats.volumes_scanned;
            out_stats->volumes_truncated = stats.volumes_truncated;
            out_stats->chunks_checked    = stats.chunks_checked;
            out_stats->chunks_valid      = stats.chunks_valid;
            out_stats->chunks_corrupt    = stats.chunks_corrupt;
            out_stats->bytes_scanned     = stats.bytes_scanned;
            out_stats->bytes_corrupt     = stats.bytes_corrupt;
            out_stats->ext_files_removed = stats.ext_files_removed;
        }

        if (rejected_busy) {
            return fail(CASVFS_ERR_BUSY,
                        "an update session is active; end it before running scrub");
        }
        if (cancelled) {
            return fail(CASVFS_ERR_CANCELLED,
                        "scrub cancelled by progress callback; store was not modified");
        }
        if (!ok) {
            return fail(CASVFS_ERR_IO,
                        "scrub failed during storage repair or manifest refresh, or a concurrent write invalidated the scan");
        }
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_blake3(const uint8_t* data, size_t len,
                                            uint8_t out_hash32[32]) {
    ErrorScope scope;
    if (!out_hash32) return fail(CASVFS_ERR_INVALID_ARG, "out_hash32 is NULL");
    if (!data && len > 0) return fail(CASVFS_ERR_INVALID_ARG, "data is NULL but len is not zero");
    CASVFS_GUARD_BEGIN
        const casvfs::Hash32 h = casvfs::blake3_hash(data, len);
        std::memcpy(out_hash32, h.data(), h.size());
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_current_content_hash(casvfs_engine_t* engine,
                                                          uint8_t out_hash32[32]) {
    ErrorScope scope;
    if (!engine || !engine->impl || !out_hash32)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or out_hash32 is NULL");
    CASVFS_GUARD_BEGIN
        casvfs::Hash32 h{};
        // "Nothing mounted" and "mounted but nothing unlocked" both answer NOT_FOUND: in either
        // case there is no view to describe, and a caller must not treat the zero hash as one.
        if (!engine->impl->current_content_hash(h))
            return fail(CASVFS_ERR_NOT_FOUND, "nothing is mounted");
        std::memcpy(out_hash32, h.data(), h.size());
        return CASVFS_OK;
    CASVFS_GUARD_END
}

CASVFS_API int32_t CASVFS_CALL casvfs_current_envelope_content_hash(casvfs_engine_t* engine,
                                                                   uint32_t key_id,
                                                                   uint8_t out_hash32[32]) {
    ErrorScope scope;
    if (!engine || !engine->impl || !out_hash32)
        return fail(CASVFS_ERR_INVALID_ARG, "engine or out_hash32 is NULL");
    CASVFS_GUARD_BEGIN
        casvfs::Hash32 h{};
        if (!engine->impl->current_envelope_content_hash(key_id, h))
            return fail(CASVFS_ERR_NOT_FOUND,
                        "nothing is mounted, or no unlocked envelope has key_id " +
                            std::to_string(key_id));
        std::memcpy(out_hash32, h.data(), h.size());
        return CASVFS_OK;
    CASVFS_GUARD_END
}

} // extern "C"
