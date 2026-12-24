#pragma once

#include "casvfs/ingest.hpp"
#include "casvfs/volume_store.hpp"
#include "pack_name.hpp"
#include <fstream>

namespace casvfs::detail {

// An artifact that only appears under its final name once it is complete.
//
// The pack streams out while the release is still being validated - a missing envelope key for a
// file that names one, for instance - so writing straight to cdn_pack_v<id>.bin leaves
// a truncated file behind on every one of those failures, overwriting whatever that name held
// before. The write goes to "<final>.tmp" instead and is renamed into place at the very end.
struct StagedArtifact {
    std::string final_path;
    std::string stage_path;
    bool        committed = false;

    StagedArtifact() = default;
    StagedArtifact(const StagedArtifact&)            = delete;
    StagedArtifact& operator=(const StagedArtifact&) = delete;

    ~StagedArtifact() {
        if (committed || stage_path.empty()) return;
        std::error_code ec;
        std::filesystem::remove(fsutf8::path_from_utf8(stage_path), ec);
    }
};

inline bool commit_artifact(StagedArtifact& artifact, std::string& out_error) {
    if (artifact.stage_path.empty()) return true;
    if (!ensure_parent_dir(artifact.final_path, out_error)) return false;
    // Publish through the store's own durable-replace helper: it fsyncs the staging file,
    // then renames (POSIX) or uses MOVEFILE_REPLACE_EXISTING (Windows), so the target is
    // never missing in between - a "remove, then rename" pair leaves a window where the
    // previous release's pack does not exist at all.
    if (!VolumeStore::atomic_replace_file(artifact.stage_path, artifact.final_path)) {
        out_error = "Failed to publish " + artifact.final_path;
        return false;
    }
    artifact.committed = true;
    return true;
}

// Reads a whole file into memory; empty on failure (a manifest and a patch are both small).
inline std::vector<uint8_t> slurp(const std::string& path) {
    std::ifstream ifs(fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) return {};
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0) return {};
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return {};
    return buf;
}

// Keep the optional index staged until the publisher can commit its metadata.
bool build_pack_staged(const PackOptions& opts, const std::vector<const Manifest*>& sources,
                       PackReport& report, StagedArtifact& index,
                       std::map<std::string, std::string>* digests, std::string& error);

} // namespace casvfs::detail
