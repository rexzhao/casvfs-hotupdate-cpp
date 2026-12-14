// Measures what mounting a release costs in memory: the chunk index and the file table, separated,
// so a regression in either shows up as its own number rather than as one lump.
//
//   make measure
//   ./build/make/casvfs_measure_memory <store-dir> <manifest> <key-id:64hex>
//
// The store may be empty or a seed; the index only counts the chunks actually present. The manifest
// is loaded by this program as well, which is why the "after manifest" line is reported separately:
// that copy is the measurer's, not the library's, and the resident cost of a mount is
// "after mounting" minus "after manifest".
//
// Not part of the test suite: it prints numbers for a human to compare, and a pass/fail assertion
// on RSS would fail on whichever allocator the host happens to use.

#include "casvfs/manifest.hpp"
#include "casvfs/vfs.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#else
#include <unistd.h>
#endif

namespace {

uint64_t rss_bytes() {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS pmc{};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) return 0;
    return static_cast<uint64_t>(pmc.WorkingSetSize);
#else
    FILE* f = std::fopen("/proc/self/status", "r");
    if (f == nullptr) return 0;
    char line[256];
    uint64_t kb = 0;
    while (std::fgets(line, sizeof(line), f) != nullptr) {
        if (std::sscanf(line, "VmRSS: %llu kB", reinterpret_cast<unsigned long long*>(&kb)) == 1) {
            break;
        }
    }
    std::fclose(f);
    return kb * 1024ull;
#endif
}

const char* human(uint64_t bytes, char* buf, size_t n) {
    static const char* units[] = {"B", "KB", "MB", "GB"};
    double v = static_cast<double>(bytes);
    size_t u = 0;
    while (v >= 1024.0 && u + 1 < 4) {
        v /= 1024.0;
        ++u;
    }
    std::snprintf(buf, n, "%.1f %s", v, units[u]);
    return buf;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr, "usage: %s <store-dir> <manifest> <key-id:64hex>\n", argv[0]);
        return 2;
    }

    uint32_t key_id = 0;
    casvfs::Key32 key{};
    {
        const char* colon = std::strchr(argv[3], ':');
        if (colon == nullptr) {
            std::fprintf(stderr, "key must be id:64hex\n");
            return 2;
        }
        key_id = static_cast<uint32_t>(std::strtoul(std::string(argv[3], static_cast<size_t>(colon - argv[3])).c_str(), nullptr, 10));
        if (!casvfs::from_hex(colon + 1, key)) {
            std::fprintf(stderr, "key is not 64 hex characters\n");
            return 2;
        }
    }

    std::printf("== static sizes ==\n");
    std::printf("  sizeof(FileEntry)        %3zu B  (the struct only;\n"
                "                                    path/tags/chunks point elsewhere)\n",
                sizeof(casvfs::FileEntry));
    std::printf("  sizeof(ChunkRef)         %3zu B\n", sizeof(casvfs::ChunkRef));
    std::printf("  sizeof(DownloadPlanEntry) %2zu B  (one per release chunk, resident for the\n"
                "                                    life of the mount)\n",
                sizeof(casvfs::DownloadPlanEntry));

    const uint64_t rss_before_manifest = rss_bytes();
    casvfs::Manifest manifest{};
    if (!casvfs::load_manifest_file(argv[2], manifest)) {
        std::fprintf(stderr, "cannot read %s as a manifest\n", argv[2]);
        return 1;
    }
    const uint64_t rss_manifest = rss_bytes();

    size_t plan_entries = 0;
    size_t cipher_bytes = 0;
    for (const auto& shard : manifest.shards) {
        plan_entries += shard.download_plan.size();
        cipher_bytes += shard.cipher_blob.size();
    }

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = argv[1];
    // The plaintext chunk cache would be counted as table memory if it were enabled and warm;
    // nothing below reads file content, so it stays cold either way. Left at its default so this
    // measures what a client actually runs with.
    auto vfs = std::make_unique<casvfs::CasVfs>(cfg);

    // The manifest is loaded above and held here for the whole run, so the numbers below are not
    // inflated by it - init() reads its own copy of current_manifest.bin, which is a one-off
    // transient and not part of what a client keeps resident.
    const uint64_t rss_base = rss_bytes();
    if (!vfs->init()) {
        std::fprintf(stderr, "store failed to initialise: %s\n", argv[1]);
        return 1;
    }
    const uint64_t rss_index = rss_bytes();

    // Keys decide how much of the release is readable, and an unreadable envelope contributes no
    // files - so the table is only complete once the key is in.
    vfs->add_key(key_id, key);
    const uint64_t rss_table = rss_bytes();

    const size_t files = vfs->list_files().size();
    const size_t indexed = vfs->indexed_chunk_count();

    char b1[32], b2[32], b3[32], b4[32];
    std::printf("\n== measured ==\n");
    std::printf("  plan entries             %zu  (cipher_blob %s)\n", plan_entries,
                human(cipher_bytes, b1, sizeof(b1)));
    std::printf("  chunks indexed           %zu\n", indexed);
    std::printf("  files in the table       %zu\n", files);
    std::printf("  RSS before manifest      %s\n", human(rss_before_manifest, b1, sizeof(b1)));
    std::printf("  RSS after manifest       %s   (+%s, envelopes + download_plan +\n"
                "                                    cipher_blob)\n",
                human(rss_manifest, b2, sizeof(b2)),
                human(rss_manifest - rss_before_manifest, b3, sizeof(b3)));
    std::printf("  RSS after store init     %s   (+%s: chunk index plus the transient\n"
                "                                    manifest read inside init)\n",
                human(rss_index, b2, sizeof(b2)), human(rss_index - rss_base, b3, sizeof(b3)));
    std::printf("  RSS after mounting       %s   (+%s, file table)\n", human(rss_table, b4, sizeof(b4)),
                human(rss_table - rss_index, b3, sizeof(b3)));

    if (indexed > 0) {
        std::printf("  per chunk                %.1f B\n",
                    static_cast<double>(rss_index - rss_base) / static_cast<double>(indexed));
    }
    if (files > 0) {
        std::printf("  per file                 %.1f B\n",
                    static_cast<double>(rss_table - rss_index) / static_cast<double>(files));
    }
    std::printf("\n  total for a mounted release: %s\n",
                human(rss_table - rss_before_manifest, b1, sizeof(b1)));
    if (plan_entries > 0) {
        std::printf("  per plan entry           %.1f B\n",
                    static_cast<double>(rss_manifest - rss_before_manifest) /
                        static_cast<double>(plan_entries));
    }
    return 0;
}