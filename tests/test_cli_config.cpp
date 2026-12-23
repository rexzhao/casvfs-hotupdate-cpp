// Tests for @file response-file argv expansion, env:/file: secret resolution, and file_list
// tag filtering (tools/cli_config.hpp + tools/file_list.hpp).
#include "../tools/cli_config.hpp"
#include "test_temp_dir.hpp"
#include "../tools/file_list.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <direct.h>
#define CASVFS_SETENV(name, value) _putenv_s(name, value)
#else
#define CASVFS_SETENV(name, value) setenv(name, value, 1)
#endif

namespace fs = std::filesystem;

namespace {

void check(bool ok, const char* message) {
    if (!ok) {
        std::cerr << "[FAIL] " << message << '\n';
        std::exit(1);
    }
}

std::string find_token_value(const std::vector<std::string>& args, const std::string& flag) {
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == flag) return args[i + 1];
    }
    return {};
}

std::string last_token_value(const std::vector<std::string>& args, const std::string& flag) {
    std::string value;
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == flag) value = args[i + 1];
    }
    return value;
}

size_t count_token(const std::vector<std::string>& args, const std::string& flag) {
    size_t n = 0;
    for (const auto& a : args) {
        if (a == flag) ++n;
    }
    return n;
}

bool has_token(const std::vector<std::string>& args, const std::string& flag) {
    for (const auto& a : args) {
        if (a == flag) return true;
    }
    return false;
}

bool expand_args(const std::vector<std::string>& argv_in, std::vector<std::string>& out,
                 std::string& err) {
    std::vector<std::string> copy = argv_in;
    std::vector<char*> argv;
    argv.reserve(copy.size() + 1);
    for (auto& s : copy) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);
    return cli_cfg::expand(static_cast<int>(copy.size()), argv.data(), out, err);
}

std::string hex64(char c) { return std::string(64, c); }

void write_file(const fs::path& p, const std::string& text) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << text;
}

} // namespace

int main() {
    const fs::path root = test_temp_root() /
        ("casvfs_cli_config_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code rm_ec;
    fs::remove_all(root, rm_ec);
    fs::create_directories(root);
    CASVFS_SETENV("CASVFS_SALT", hex64('a').c_str());
    CASVFS_SETENV("CASVFS_KEY_PUB", hex64('b').c_str());

    // 1. Shipped response-file fixtures expand nested @common.conf with [section] filtering.
    {
        const fs::path conf = fs::path("tests/cli_fixtures/v0201.conf");
        check(fs::exists(conf), "fixture tests/cli_fixtures/v0201.conf is missing");
        std::vector<std::string> out;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "@" + conf.string()}, out, err),
              (std::string("fixture expansion failed: ") + err).c_str());
        check(out[0] == "casvfs_cli" && out[1] == "pack", "argv[0]/command must be preserved");
        check(find_token_value(out, "--salt") == "env:CASVFS_SALT",
              "nested @common.conf [pack] --salt flag was lost");
        check(find_token_value(out, "--salt-id") == "2",
              "nested @common.conf [pack] --salt-id flag was lost");
        check(find_token_value(out, "--version") == "201", "--version was lost");
        check(find_token_value(out, "--out") == "../../cdn",
              "values in @file stay verbatim (no path rebasing)");
        check(find_token_value(out, "--rule") == "event/:20101", "--rule was lost");
        check(count_token(out, "--key") == 2, "both --key flags should be present for pack");
        check(!has_token(out, "--store") && !has_token(out, "--cdn") && !has_token(out, "--manifest"),
              "[sync] flags must not leak into pack");

        // The exact same @v0201.conf drives `sync`: gets [pack, sync] + [sync], skips [pack].
        std::vector<std::string> sout;
        check(expand_args({"casvfs_cli", "sync", "@" + conf.string()}, sout, err),
              (std::string("sync fixture expansion failed: ") + err).c_str());
        check(find_token_value(sout, "--store") == "../../client_store", "[sync] --store was lost");
        check(find_token_value(sout, "--cdn") == "../../cdn", "[sync] --cdn was lost");
        check(count_token(sout, "--key") == 1 && find_token_value(sout, "--key") == "0:env:CASVFS_KEY_PUB",
              "[pack, sync] --key must reach sync without [pack]'s event key");
        check(!has_token(sout, "--salt") && !has_token(sout, "--version"),
              "[pack] flags must not leak into sync");
    }

    // 1b. Section rules: top-of-file / [global] / [*] apply to every command; comma lists match any.
    {
        const fs::path f = root / "sections.args";
        write_file(f,
                   "--release-path release/<channel>/release_v<version>.json\n"
                   "[pack] # inline comment on section header\n"
                   "--version 10\n"
                   "[plan, sync, dump]\n"
                   "--key 0:abc\n"
                   "[global]\n"
                   "--meta-dir ./meta\n");
        std::vector<std::string> out;
        std::string err;
        check(expand_args({"casvfs_cli", "sync", "@" + f.string()}, out, err),
              (std::string("section expansion failed: ") + err).c_str());
        check(find_token_value(out, "--release-path") == "release/<channel>/release_v<version>.json",
              "top-of-file global flag must apply to sync");
        check(find_token_value(out, "--key") == "0:abc",
              "comma-separated [plan, sync, dump] must apply to sync");
        check(find_token_value(out, "--meta-dir") == "./meta",
              "[global] must re-enable global scope");
        check(!has_token(out, "--version"), "[pack] must not apply to sync");
    }

    // 2. Command line placed after @file wins (in-place expansion preserves exact argv order).
    {
        const fs::path f = root / "override.args";
        write_file(f, "--version 5\n--rule a/:1\n");
        std::vector<std::string> out;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "@" + f.string(),
                           "--version", "9", "--rule", "b/:2"}, out, err),
              (std::string("override expansion failed: ") + err).c_str());
        check(last_token_value(out, "--version") == "9", "later CLI flag must override @file");
        check(count_token(out, "--rule") == 2, "repeatable flags must both be preserved");
    }

    // 3. Quoting, comments, BOM, Windows backslashes, empty quoted tokens, and bare "@".
    {
        const fs::path f = root / "quoting.args";
        const std::string bom("\xEF\xBB\xBF", 3);
        write_file(f,
                   bom +
                   "# full-line comment\n"
                   "--in \"D:\\assets\\my dir\"   # trailing comment\n"
                   "--out 'path with # hash' --version 4#notacomment\n"
                   "--transform-options \"a\\\"b\\\\c\" --channel \"\"\n");
        std::vector<std::string> out;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "@" + f.string(), "@"}, out, err),
              (std::string("quoting expansion failed: ") + err).c_str());
        check(find_token_value(out, "--in") == "D:\\assets\\my dir",
              ("Windows path inside double quotes mangled: " + find_token_value(out, "--in")).c_str());
        check(find_token_value(out, "--out") == "path with # hash",
              "single-quoted spaces and '#' must be preserved");
        check(find_token_value(out, "--version") == "4#notacomment",
              "'#' mid-token must stay part of the token");
        check(find_token_value(out, "--transform-options") == "a\"b\\c",
              "escaped quote and backslash inside double quotes must unescape");
        check(find_token_value(out, "--channel").empty() && has_token(out, "--channel"),
              "empty quoted token must be preserved");
        check(out.back() == "@", "bare '@' argument must pass through literally");
    }

    // 4. Non-ASCII directory with nested @file.
    {
        const fs::path dir = root / fs::u8path("配置目录");
        std::error_code mk_ec;
        fs::create_directories(dir, mk_ec);
        if (mk_ec) {
            std::cout << "[SKIP] non-ASCII args directory (filesystem refused the name)\n";
        } else {
            write_file(dir / "common.args", "--salt " + hex64('f') + "\n");
            const fs::path main_args = dir / "v.args";
            write_file(main_args, "@common.args\n--version 42\n");
            const std::string main_u8 = casvfs::fsutf8::utf8_from_path(main_args);
            std::vector<std::string> out;
            std::string err;
            check(expand_args({"casvfs_cli", "pack", "@" + main_u8}, out, err),
                  (std::string("non-ASCII @file expansion failed: ") + err).c_str());
            check(find_token_value(out, "--salt") == hex64('f'),
                  "nested @file in non-ASCII directory was not loaded");
            check(find_token_value(out, "--version") == "42",
                  "flag in non-ASCII @file was lost");
        }
    }

    // 5. Error handling: missing file, unterminated quote, cycle, depth exceeded.
    {
        std::vector<std::string> out;
        std::string err;
        check(!expand_args({"casvfs_cli", "pack", "@" + (root / "missing.args").string()}, out, err),
              "missing @file must fail");
        check(err.find("cannot read args file") != std::string::npos,
              ("unexpected missing-file error: " + err).c_str());

        const fs::path bad_q = root / "bad_quote.args";
        write_file(bad_q, "--in \"unterminated\n");
        check(!expand_args({"casvfs_cli", "pack", "@" + bad_q.string()}, out, err),
              "unterminated quote must fail");
        check(err.find("unterminated quote") != std::string::npos,
              ("unexpected quote error: " + err).c_str());

        const fs::path bad_sec = root / "bad_sec.args";
        for (const char* bad : {"[pack\n--version 1\n", "[]\n--version 1\n",
                                "[pack, ]\n--version 1\n", "[pack] garbage\n--version 1\n"}) {
            write_file(bad_sec, bad);
            check(!expand_args({"casvfs_cli", "pack", "@" + bad_sec.string()}, out, err),
                  (std::string("malformed section header accepted: ") + bad).c_str());
            check(err.find("section header") != std::string::npos,
                  ("unexpected section error: " + err).c_str());
        }

        const fs::path cyc_a = root / "cyc_a.args";
        const fs::path cyc_b = root / "cyc_b.args";
        write_file(cyc_a, "@cyc_b.args\n");
        write_file(cyc_b, "@cyc_a.args\n");
        check(!expand_args({"casvfs_cli", "pack", "@" + cyc_a.string()}, out, err),
              "cyclic @file must fail");
        check(err.find("cyclic") != std::string::npos,
              ("unexpected cycle error: " + err).c_str());
        for (int i = 0; i <= cli_cfg::detail::kMaxIncludeDepth; ++i) {
            write_file(root / (std::to_string(i) + ".args"), "@" + std::to_string(i + 1) + ".args");
        }
        check(!expand_args({"casvfs_cli", "pack", "@" + (root / "0.args").string()}, out, err) &&
              err.find("depth") != std::string::npos, "excessive @file nesting accepted");
    }

    // 6. Secret indirection helper (env: / file: / plain).
    {
        std::string val, err;
        check(cli_cfg::resolve_secret("env:CASVFS_SALT", val, err) && val == hex64('a'),
              ("env: secret resolution failed: " + err).c_str());
        check(!cli_cfg::resolve_secret("env:CASVFS_DEFINITELY_UNSET_X", val, err),
              "unset env: must fail");

        const fs::path sf = root / "secret.key";
        write_file(sf, "\xEF\xBB\xBF  " + hex64('e') + " \r\n");
        check(cli_cfg::resolve_secret("file:" + casvfs::fsutf8::utf8_from_path(sf), val, err) &&
                  val == hex64('e'),
              ("file: secret resolution failed: " + err).c_str());
        check(!cli_cfg::resolve_secret("file:" + (root / "no_such_secret.key").string(), val, err),
              "missing file: secret must fail");

        check(cli_cfg::resolve_secret(hex64('c'), val, err) && val == hex64('c'),
              "plain hex secret must pass through verbatim");
    }

    // 7. Pass-through when no @file is present.
    {
        std::vector<std::string> out;
        std::string err;
        check(expand_args({"casvfs_cli", "gc", "--store", "s", "--threshold", "0.1"}, out, err),
              "pass-through failed");
        check(out.size() == 6 && out[2] == "--store" && out[5] == "0.1",
              "pass-through must not rewrite arguments");
    }

    // 8. Pack tag filter (tools/file_list.hpp).
    {
        auto entry = [](const char* path, std::vector<std::string> tags) {
            file_list::Entry e;
            e.path = path;
            e.tags = std::move(tags);
            return e;
        };
        const std::vector<file_list::Entry> entries = {
            entry("core/a.bin", {}),
            entry("hd/b.bin", {"hd"}),
            entry("ch3/c.bin", {"chapter_3", "hd"}),
            entry("dyn/d.bin", {"dynamic"}),
        };
        auto kept_paths = [&](const file_list::TagFilter& f) {
            std::vector<std::string> paths;
            for (const auto& e : file_list::apply_tag_filter(entries, f)) paths.push_back(e.path);
            return paths;
        };
        auto filter = [](std::vector<std::string> tags, std::vector<std::string> prefixes,
                         std::vector<std::string> excludes) {
            file_list::TagFilter f;
            f.tags = std::move(tags);
            f.prefixes = std::move(prefixes);
            f.excludes = std::move(excludes);
            return f;
        };

        check(file_list::apply_tag_filter(entries, file_list::TagFilter{}).size() == 4,
              "an empty filter must keep everything");
        const auto core = kept_paths(filter({"core"}, {}, {}));
        check(core.size() == 1 && core[0] == "core/a.bin",
              "--tags core should match the untagged entry");
        check(kept_paths(filter({"hd"}, {}, {})).size() == 2,
              "--tags hd should match both files tagged hd");
        const auto prefix = kept_paths(filter({}, {"chapter"}, {}));
        check(prefix.size() == 1 && prefix[0] == "ch3/c.bin",
              "--tag-prefix should match by prefix");
        check(kept_paths(filter({"core"}, {"chapter"}, {})).size() == 2,
              "tags and prefixes should combine with or");
        check(kept_paths(filter({}, {}, {"hd"})).size() == 2,
              "--exclude-tags hd should drop both hd files");
        check(kept_paths(filter({}, {}, {"dyn*"})).size() == 3,
              "exclusion globs should match by pattern");
        const auto both = kept_paths(filter({"hd"}, {}, {"chapter*"}));
        check(both.size() == 1 && both[0] == "hd/b.bin",
              "an excluded tag must drop a file that would otherwise be kept");
        const auto csv = file_list::detail::split_csv(" core , hd ,,chapter_3 ");
        check(csv.size() == 3 && csv[0] == "core" && csv[2] == "chapter_3",
              "comma-separated list should trim and skip empty entries");
    }

    fs::remove_all(root, rm_ec);
    std::cout << "[PASS] cli @file expansion, env:/file: secrets, and file_list tag filters\n";
    return 0;
}
