#pragma once
// Scratch directory for the test suites.
//
// Why this exists: GetTempPathW falls back to the Windows directory when TMP, TEMP and
// USERPROFILE are all unset in the process environment. A test then tries to create
// C:\Windows\casvfs_test_e2e, and the failure surfaces as
//   "cannot create directories: Permission denied [C:\Windows\casvfs_test_e2e]"
// which points at the test instead of at the real cause (a shell that started make without
// a usable TEMP). This resolves a directory once, proves it is writable, and says what to
// fix when nothing is.
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

inline const fs::path& test_temp_root() {
    static const fs::path root = [] {
        std::error_code ec;
        std::vector<std::pair<std::string, fs::path>> candidates;
        candidates.emplace_back("std::filesystem::temp_directory_path()",
                                fs::temp_directory_path(ec));
        candidates.emplace_back("the working directory", fs::current_path(ec));

        for (const auto& candidate : candidates) {
            if (candidate.second.empty()) continue;
            const fs::path probe = candidate.second / "casvfs_write_probe";
            std::error_code probe_ec;
            fs::remove_all(probe, probe_ec);
            fs::create_directories(probe, probe_ec);
            if (probe_ec) continue;
            { std::ofstream ofs(probe / "probe", std::ios::binary | std::ios::trunc); }
            const bool wrote = fs::exists(probe / "probe", probe_ec);
            fs::remove_all(probe, probe_ec);
            if (wrote) return candidate.second;
        }

        std::cerr << "\nNo writable scratch directory could be found.\n"
                     "  temp_directory_path() returned \""
                  << candidates.front().second.string()
                  << "\", which is not writable, and neither is the working directory.\n"
                     "  Set TEMP and TMP to a writable Windows path, e.g.\n"
                     "    export TEMP='C:\\Users\\<you>\\AppData\\Local\\Temp'\n"
                     "  A POSIX value such as /tmp never reaches a native binary.\n\n";
        std::exit(1);
    }();
    return root;
}
