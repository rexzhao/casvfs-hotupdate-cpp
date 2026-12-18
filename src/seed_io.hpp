#pragma once

#include "casvfs/volume_store.hpp"
#include "fs_utf8.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#if defined(__ANDROID__)
#include <android/asset_manager.h>
#endif

namespace casvfs {

enum class ImageLoad { Missing, Loaded, Unreadable };

#if defined(__ANDROID__)
using AssetPtr = std::unique_ptr<AAsset, decltype(&AAsset_close)>;

inline bool read_asset(AAsset* asset, uint8_t* dst, size_t len) {
    while (len) {
        const int n = AAsset_read(asset, dst, std::min<size_t>(len, 1u << 30));
        if (n <= 0) return false;
        dst += n;
        len -= n;
    }
    return true;
}
#endif

// Only pass seed options for packaged metadata. Writable images always use the filesystem.
inline ImageLoad read_image(const std::string& path, uint64_t limit, std::vector<uint8_t>& buf,
                            const ReadOptions* seed = nullptr) {
#if defined(__ANDROID__)
    if (seed && seed->android_assets) {
        AssetPtr asset(AAssetManager_open(seed->android_assets.get(), path.c_str(),
                                          AASSET_MODE_STREAMING), AAsset_close);
        if (!asset) return ImageLoad::Missing;
        const auto size = AAsset_getLength64(asset.get());
        if (size <= 0 || static_cast<uint64_t>(size) > limit) return ImageLoad::Unreadable;
        buf.resize(static_cast<size_t>(size));
        return read_asset(asset.get(), buf.data(), buf.size()) ? ImageLoad::Loaded : ImageLoad::Unreadable;
    }
#else
    (void)seed;
#endif
    const auto p = fsutf8::path_from_utf8(path);
    std::ifstream file(p, std::ios::binary | std::ios::ate);
    if (!file) {
        std::error_code ec;
        return !std::filesystem::exists(p, ec) && !ec ? ImageLoad::Missing : ImageLoad::Unreadable;
    }
    const std::streamoff size = file.tellg();
    if (size <= 0 || static_cast<uint64_t>(size) > limit) return ImageLoad::Unreadable;
    file.seekg(0);
    buf.resize(static_cast<size_t>(size));
    return file.read(reinterpret_cast<char*>(buf.data()), size) ? ImageLoad::Loaded : ImageLoad::Unreadable;
}

} // namespace casvfs
