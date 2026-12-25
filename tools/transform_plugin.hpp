// Loader for the optional content transform plugin. See include/casvfs/casvfs_transform.h for
// the ABI. The CLI passes the path given by --transform-dll; nothing is auto-discovered.
//
// This lives in the CLI, not the library: the library takes a std::function and knows nothing
// about shared libraries, paths or ABI versions. A host that embeds casvfs into an engine can
// supply its own transform without going through any of this.

#ifndef CASVFS_TOOLS_TRANSFORM_PLUGIN_HPP
#define CASVFS_TOOLS_TRANSFORM_PLUGIN_HPP

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "casvfs/casvfs_transform.h"

namespace casvfs_cli {

// Counters, all relaxed: they are reported once at the end and never gate a decision.
struct TransformStats {
    std::atomic<uint64_t> changed{0};
    std::atomic<uint64_t> unchanged{0};
    std::atomic<uint64_t> rejected{0};
};

class TransformPlugin {
public:
    // Loads the plugin at `path` and opens a context with `options`.
    //
    // Returns null and fills `reason` on failure. Callers only call this for an explicitly
    // requested plugin, so any failure - missing file, bad export, ABI mismatch - is reported to
    // the operator rather than treated as "no plugin".
    static std::unique_ptr<TransformPlugin> load(const std::string& path,
                                                 const std::string& options,
                                                 std::string& reason);

    ~TransformPlugin();
    TransformPlugin(const TransformPlugin&) = delete;
    TransformPlugin& operator=(const TransformPlugin&) = delete;

    // Runs the transform. On CASVFS_TRANSFORM_CHANGED, `data` is replaced. On UNCHANGED it is
    // left alone. On REJECT or an internal error, returns false and fills `err`.
    bool apply(const std::string& vpath, std::vector<uint8_t>& data, std::string& err);

    const TransformStats& stats() const { return stats_; }
    const std::string& path() const { return path_; }

private:
    TransformPlugin() = default;

    void* handle_ = nullptr;
    casvfs_transform_v1 table_{};
    casvfs_transform_ctx* ctx_ = nullptr;
    std::string path_;
    TransformStats stats_;
};

}  // namespace casvfs_cli

#endif  // CASVFS_TOOLS_TRANSFORM_PLUGIN_HPP