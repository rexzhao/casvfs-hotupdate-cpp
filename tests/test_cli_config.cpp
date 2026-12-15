// Tests for tests/cli_fixtures/*.conf parsing and precedence.
//
// The CLI itself is an executable, so the option-table logic is exercised here
// through the same header the CLI uses (tools/cli_config.hpp). Only the libc++
// std::filesystem behaviour of this platform is involved, which keeps the suite
// portable across the Windows and Linux CI jobs.
#include "../tools/cli_config.hpp"
#include "test_temp_dir.hpp"
#include "../tools/file_list.hpp"

#include <cstdio>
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
#include <cstdlib>
#define CASVFS_SETENV(name, value) setenv(name, value, 1)
#endif

namespace fs = std::filesystem;

namespace {

using cli_cfg::expand;

// Config-file paths are resolved against the config file, so expectations are written the
// same way: the .conf that declares them is `rel`'s base.
std::string under(const fs::path& conf, const std::string& rel) {
    // The expander resolves against the config file's absolute path (entry.source), so the
    // expectation has to start from the same place.
    std::error_code ec;
    const fs::path base = fs::absolute(conf, ec);
    return ((ec ? conf : base).parent_path() / rel).lexically_normal().string();
}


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

// The command parsers take the last occurrence of a scalar option, so this is the
// value that actually wins.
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

// Runs expand() over a given argument list (argv[0] is ignored).
bool expand_args(const std::vector<std::string>& argv_in, std::vector<std::string>& out,
                 std::vector<std::string>& trace, std::string& err) {
    std::vector<std::string> copy = argv_in;
    std::vector<char*> argv;
    argv.reserve(copy.size() + 1);
    for (auto& s : copy) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);
    return expand(static_cast<int>(copy.size()), argv.data(), out, trace, err);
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
        ("casvfs_cli_config_" + std::to_string(std::rand()));
    fs::create_directories(root);
    CASVFS_SETENV("CASVFS_SALT", hex64('a').c_str());
    CASVFS_SETENV("CASVFS_KEY_PUB", hex64('b').c_str());
    CASVFS_SETENV("CASVFS_KEY_EVENT", hex64('c').c_str());

    // 1. The shipped fixtures expand into a complete pack invocation, and the
    //    env:/file: indirection is resolved before the parser sees it.
    {
        const fs::path conf = fs::path("tests/cli_fixtures/v0201.conf");
        check(fs::exists(conf), "fixture tests/cli_fixtures/v0201.conf is missing");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("fixture expansion failed: ") + err).c_str());
        check(out[0] == "casvfs_cli" && out[1] == "pack", "argv[0]/command must be preserved");
        check(find_token_value(out, "--salt") == hex64('a'), "salt was not resolved from env:");
        check(find_token_value(out, "--salt-id") == "2", "salt-id from include was lost");
        check(find_token_value(out, "--version") == "201", "version from [pack] was lost");
        check(find_token_value(out, "--delta-out") == under(conf, "../../cdn"),
              "a relative delta-out must resolve against the config file");
        check(!has_token(out, "--out"), "pack must not emit the legacy --out token");
        check(find_token_value(out, "--rule") == "event/:20101", "rule was lost");
        check(count_token(out, "--key") == 2, "both envelope keys should be present");
        // The [sync] section must not leak into `pack`.
        check(!has_token(out, "--store") && !has_token(out, "--cdn"),
              "pack received options from the [sync] section");
    }

    // 1a. --reuse-same-version is a pack option: written bare in the config it expands to the
    // flag, and the other commands must not inherit it.
    {
        const fs::path dir = root / "reuse";
        fs::create_directories(dir);
        const fs::path conf = dir / "reuse.conf";
        write_file(conf,
                   "[pack]\n"
                   "in = ../assets\n"
                   "version = 100\n"
                   "reuse-same-version = 1\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("reuse-same-version expansion failed: ") + err).c_str());
        check(has_token(out, "--reuse-same-version"),
              "reuse-same-version must expand to a bare pack flag");

        std::vector<std::string> plan_out, plan_trace;
        check(expand_args({"casvfs_cli", "plan", "--config", conf.string()}, plan_out, plan_trace,
                          err),
              (std::string("plan expansion failed: ") + err).c_str());
        check(!has_token(plan_out, "--reuse-same-version"),
              "reuse-same-version belongs to pack and must not reach plan");
    }

    // 1b. A relative file: secret is resolved next to the .conf that declared it,
    //     the same way include = is, so the tool can be started from any cwd.
    {
        const fs::path dir = root / "deploy";
        const fs::path key_file = dir / "secrets" / "salt.key";
        write_file(key_file, hex64('e'));
        const fs::path conf = dir / "v9.conf";
        write_file(conf, "salt = file:./secrets/salt.key\n[pack]\nversion = 9\n");
        std::vector<std::string> out, trace;
        std::string err;
        // The test's own cwd stays at the source root, which is not dir.
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("relative file: secret failed: ") + err).c_str());
        check(last_token_value(out, "--salt") == hex64('e'),
              "file: secret should resolve relative to the config file, not the cwd");
        check(trace.size() == 2 && trace[0].find(hex64('e')) == std::string::npos,
              "a file: secret must stay redacted in the trace");
    }

    // 1c. A config file reached through a non-ASCII directory, including its own `include`.
    //     The path arrives as UTF-8, and every path taken from the file has to be turned into
    //     a native path the same way; constructing fs::path from the raw string would decode
    //     it as the ANSI code page on Windows and fail to find a file that is right there.
    {
        const fs::path dir = root / fs::u8path("配置目录");
        std::error_code mk_ec;
        fs::create_directories(dir, mk_ec);
        if (mk_ec) {
            std::cout << "[SKIP] non-ASCII config directory (filesystem refused the name)" << '\n';
        } else {
            write_file(dir / "common.conf", "salt = " + hex64('f') + "\n");
            const fs::path conf = dir / "v.conf";
            write_file(conf, "include = common.conf\n[pack]\nout = ../" +
                             std::string("输出") + "/cdn\n");
            const std::string conf_u8 = casvfs::fsutf8::utf8_from_path(conf);
            std::vector<std::string> out, trace;
            std::string err;
            check(expand_args({"casvfs_cli", "pack", "--config", conf_u8}, out, trace, err),
                  (std::string("non-ASCII config expansion failed: ") + err).c_str());
            check(last_token_value(out, "--salt") == hex64('f'),
                  "an include in a non-ASCII directory was not loaded");
            const std::string expected = casvfs::fsutf8::utf8_from_path(
                (fs::absolute(dir) / fs::u8path("../" + std::string("输出") + "/cdn"))
                    .lexically_normal());
            check(last_token_value(out, "--out") == expected,
                  ("a relative out in a non-ASCII config resolved wrongly: got '" +
                   last_token_value(out, "--out") + "' want '" + expected + "'").c_str());
        }
    }

    // 2. Command line wins over the file; list options merge instead of replacing.
    {
        const fs::path conf = root / "override.conf";
        write_file(conf, "[pack]\nversion = 5\nkey = 0:" + hex64('1') + "\nrule = a/:1\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string(),
                           "--version", "9", "--rule", "b/:2"}, out, trace, err),
              (std::string("override expansion failed: ") + err).c_str());
        check(last_token_value(out, "--version") == "9", "command line must override the config");
        check(count_token(out, "--rule") == 2, "list options must merge");
        // Config values must come before the user's own arguments.
        size_t config_version = 0, cli_version = 0, seen_version = 0;
        for (size_t i = 0; i + 1 < out.size(); ++i) {
            if (out[i] != "--version") continue;
            if (seen_version++ == 0) config_version = i; else cli_version = i;
        }
        check(seen_version == 2, "both the config and the command line value should be kept");
        check(config_version < cli_version, "config-derived options must precede command line ones");
    }

    // 3. The same file can drive a different command; sections filter it.
    {
        const fs::path conf = root / "sections.conf";
        write_file(conf, "store = ./client_store\n[sync]\nmanifest = m.bin\ncdn = cdn\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "ls", "--config", conf.string()}, out, trace, err),
              (std::string("ls expansion failed: ") + err).c_str());
        check(find_token_value(out, "--store") == under(conf, "./client_store"),
              "global section was not applied");
        check(!has_token(out, "--manifest"), "[sync] section leaked into ls");
    }

    // 4. Malformed input fails loudly with the file and line.
    {
        struct Case { const char* body; const char* expect; };
        const Case cases[] = {
            {"[pack\nversion = 1\n",                        "malformed section header"},
            {"version\n",                                   "expected 'key = value'"},
            {"bogus-option = 1\n",                          "unknown option"},
            {"[pack]\nversion =\n",                         "needs a value"},
            {"[plan]\nverbose = maybe\n",                   "takes no value"},
            {"[pack]\nkey = 0:env:CASVFS_DEFINITELY_UNSET_X\n", "environment variable"},
            {"[pack]\nsalt = file:./does-not-exist\n",      "cannot read secret file"},
        };
        for (const auto& c : cases) {
            const fs::path conf = root / "bad.conf";
            write_file(conf, c.body);
            std::vector<std::string> out, trace;
            std::string err;
            // A command whose parser accepts the tested option keeps the error
            // path identical for every case.
            const char* cmd = std::strstr(c.body, "[plan]") != nullptr ? "plan" : "pack";
            check(!expand_args({"casvfs_cli", cmd, "--config", conf.string()}, out, trace, err),
                  "malformed config was accepted");
            check(err.find(conf.string()) != std::string::npos,
                  "config errors must name the offending file");
            check(err.find(c.expect) != std::string::npos,
                  (std::string("unexpected error for case: ") + c.expect + " -> " + err).c_str());
        }
    }

    // 4c. Every filesystem path in a config file is relative to that file, not to the
    //     working directory, and virtual asset paths are left alone.
    {
        const fs::path dir = root / "deploy";
        const fs::path conf = dir / "v9.conf";
        write_file(conf,
                   "[pack]\n"
                   "in = ../assets\n"
                   "in = ../assets_overlay\n"
                   "out = ./cdn\n"
                   "delta-out = /absolute/cdn\n"
                   "file-list = ../files.txt\n"
                   "channel = android\n"
                   "\n"
                   "[sync]\n"
                   "store = ../client\n"
                   "manifest = ./m.bin\n"
                   "file = ab/scene.ab\n"
                   "\n"
                   "[dump]\n"
                   "store = ../client\n"
                   "file = ab/scene.ab\n"
                   "out = ../dumped.ab\n");

        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("path rebasing failed: ") + err).c_str());
        std::vector<std::string> ins;
        for (size_t i = 0; i + 1 < out.size(); ++i) {
            if (out[i] == "--in") ins.push_back(out[i + 1]);
        }
        check(ins.size() == 2, "every repeatable 'in' entry should expand");
        check(ins[0] == under(conf, "../assets"),
              "first in should resolve against the config file");
        check(ins[1] == under(conf, "../assets_overlay"),
              "second in should resolve against the config file");
        check(find_token_value(out, "--out") == under(conf, "./cdn"),
              "out should resolve against the config file");
        // An absolute value is passed through untouched.
        check(find_token_value(out, "--delta-out") == "/absolute/cdn",
              "an absolute path must not be rebased");
        check(find_token_value(out, "--file-list") == under(conf, "../files.txt"),
              "file-list should resolve against the config file");
        check(find_token_value(out, "--channel") == "android",
              "channel is an identifier and must not be rebased against the config file");

        // A virtual asset path is not a filesystem path.
        std::vector<std::string> sync_out, dump_out, sync_trace, dump_trace;
        check(expand_args({"casvfs_cli", "sync", "--config", conf.string()},
                          sync_out, sync_trace, err),
              (std::string("sync path rebasing failed: ") + err).c_str());
        check(find_token_value(sync_out, "--store") == under(conf, "../client"),
              "store should resolve against the config file");
        check(find_token_value(sync_out, "--manifest") == under(conf, "./m.bin"),
              "manifest should resolve against the config file");
        check(find_token_value(sync_out, "--file") == "ab/scene.ab",
              "sync --file is a virtual path and must not be rebased");

        check(expand_args({"casvfs_cli", "dump", "--config", conf.string()},
                          dump_out, dump_trace, err),
              (std::string("dump path rebasing failed: ") + err).c_str());
        check(find_token_value(dump_out, "--out") == under(conf, "../dumped.ab"),
              "dump --out is a destination path and should be rebased");
        check(find_token_value(dump_out, "--file") == "ab/scene.ab",
              "dump --file is a virtual path and must not be rebased");
    }

    // 4b. Trailing comments are stripped, but '#' inside a value is preserved.
    {
        const fs::path conf = root / "comments.conf";
        write_file(conf, "[pack]\ndelta-out = ./cdn   # trailing note\nin = ./assets ; another style\nversion = 4#notacomment\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("comment stripping failed: ") + err).c_str());
        check(find_token_value(out, "--delta-out") == under(conf, "./cdn"),
              ("inline '#' comment was not stripped: " + find_token_value(out, "--delta-out")).c_str());
        check(find_token_value(out, "--in") == under(conf, "./assets"),
              "inline ';' comment was not stripped");
        check(find_token_value(out, "--version") == "4#notacomment",
              "'#' without leading whitespace must stay part of the value");
    }

    // 5. Secrets are redacted in the trace so --dump-config output is safe to paste.
    {
        const fs::path conf = root / "trace.conf";
        write_file(conf, "[pack]\nsalt = env:CASVFS_SALT\nkey = 0:env:CASVFS_KEY_PUB\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              "trace expansion failed");
        check(trace.size() == 2, "trace should describe both entries");
        for (const auto& line : trace) {
            check(line.find(hex64('a')) == std::string::npos &&
                  line.find(hex64('b')) == std::string::npos,
                  ("trace leaked key material: " + line).c_str());
            check(line.find("aaaa") == std::string::npos &&
                  line.find("bbbb") == std::string::npos,
                  ("trace leaked partial key material: " + line).c_str());
            check(line.find("****") != std::string::npos,
                  ("trace should show a redacted value: " + line).c_str());
            check(line.find("trace.conf:2") != std::string::npos ||
                  line.find("trace.conf:3") != std::string::npos,
                  ("trace should carry file:line provenance: " + line).c_str());
        }
    }

    // 5c. A literal secret written straight into the config is redacted on both
    //     sides of the trace, and domain-rule takes the same env:/file: indirection
    //     as key (its third field is a domain salt, not a plain path prefix).
    {
        const std::string literal = hex64('d');
        const fs::path conf = root / "literal.conf";
        write_file(conf, "[pack]\nsalt = " + literal + "\nkey = 0:" + literal +
                             "\ndomain-rule = event/:7:" + literal + "\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("literal-secret expansion failed: ") + err).c_str());
        check(trace.size() == 3, "trace should describe all three entries");
        for (const auto& line : trace) {
            check(line.find(literal) == std::string::npos,
                  ("trace leaked a literal secret: " + line).c_str());
        }
        // Redaction is display-only: the parsers still see the real hex.
        check(last_token_value(out, "--salt") == literal,
              "the resolved salt must still reach the pack parser");
        check(last_token_value(out, "--domain-rule") == "event/:7:" + literal,
              "domain-rule salt should resolve to the literal hex");

        // The same field resolves env: indirection without ever printing the value.
        const fs::path env_conf = root / "domain-env.conf";
        write_file(env_conf, "[pack]\ndomain-rule = boss/:3:env:CASVFS_KEY_EVENT\n");
        std::vector<std::string> env_out, env_trace;
        std::string env_err;
        check(expand_args({"casvfs_cli", "pack", "--config", env_conf.string()},
                          env_out, env_trace, env_err),
              (std::string("domain-rule env: expansion failed: ") + env_err).c_str());
        check(last_token_value(env_out, "--domain-rule") == "boss/:3:" + hex64('c'),
              "domain-rule should resolve env: to hex");
        check(!env_trace.empty() && env_trace[0].find(hex64('c')) == std::string::npos,
              "domain-rule trace must not print the resolved salt");
    }

    // 5d. A secret is redacted even when the entry is skipped for this command and
    //     never validated. A malformed "key = <64 hex>" (no id: prefix) must not
    //     print the secret on the skipped line either.
    {
        const std::string literal = hex64('f');
        const fs::path conf = root / "skipped-secret.conf";
        write_file(conf, "key = " + literal + "\nkey = 5:" + literal + "\n");
        std::vector<std::string> out, trace;
        std::string err;
        // `verify` takes no --key, so both entries are skipped for it. (gc used to serve this
        // purpose, but it takes --key now, which is the point of that change.)
        check(expand_args({"casvfs_cli", "verify", "--manifest", "m.bin",
                           "--config", conf.string()},
                          out, trace, err),
              (std::string("skipped-secret expansion failed: ") + err).c_str());
        check(trace.size() == 2, "trace should describe both skipped keys");
        for (const auto& line : trace) {
            check(line.find("skipped") != std::string::npos,
                  ("key is not a verify option and should be skipped: " + line).c_str());
            check(line.find(literal) == std::string::npos,
                  ("skipped entry leaked a secret: " + line).c_str());
        }
    }

    // 5b. 'out' is the canonical pack output key again, and still merges with the older
    //     'delta-out' spelling: the command parser takes the last occurrence of a scalar.
    {
        const fs::path conf = root / "pack-out.conf";
        write_file(conf, "[pack]\nout = ./cdn\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("pack out expansion failed: ") + err).c_str());
        check(last_token_value(out, "--out") == under(conf, "./cdn"), "pack should accept 'out'");

        // Both spellings in one file: each expands, and the parser sees two scalars.
        const fs::path both = root / "pack-out-both.conf";
        write_file(both, "[pack]\nout = ./legacy\ndelta-out = ./cdn\n");
        std::vector<std::string> out2, trace2;
        check(expand_args({"casvfs_cli", "pack", "--config", both.string()}, out2, trace2, err),
              (std::string("pack out/delta-out expansion failed: ") + err).c_str());
        check(last_token_value(out2, "--out") == under(both, "./legacy"), "the 'out' entry must expand");
        check(last_token_value(out2, "--delta-out") == under(both, "./cdn"), "the 'delta-out' entry must expand");
        for (const auto& line : trace2) {
            check(line.find("skipped") == std::string::npos,
                  ("pack accepts both keys, nothing should be skipped: " + line).c_str());
        }
    }

    // 5d. The pack tag filter selects entries of a file list by their tags, and each option
    //     reaches the parser from a config file as well.
    {
        auto entry = [](const char* path, std::vector<std::string> tags) {
            file_list::Entry e;
            e.path = path;
            e.tags = std::move(tags);
            return e;
        };
        const std::vector<file_list::Entry> entries = {
            entry("core/a.bin", {}),                              // untagged -> core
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

        // An untagged line belongs to the default tag, so --tags core has to catch it.
        const auto core = kept_paths(filter({"core"}, {}, {}));
        check(core.size() == 1 && core[0] == "core/a.bin",
              "--tags core should match the untagged entry");

        // "any tag matches" for include, and prefixes and names combine with or.
        const auto hd = kept_paths(filter({"hd"}, {}, {}));
        check(hd.size() == 2, "--tags hd should match both files tagged hd");
        const auto prefix = kept_paths(filter({}, {"chapter"}, {}));
        check(prefix.size() == 1 && prefix[0] == "ch3/c.bin",
              "--tag-prefix should match by prefix");
        const auto either = kept_paths(filter({"core"}, {"chapter"}, {}));
        check(either.size() == 2, "tags and prefixes should combine with or");

        // Exclusion is a glob, and it wins over inclusion.
        const auto no_hd = kept_paths(filter({}, {}, {"hd"}));
        check(no_hd.size() == 2, "--exclude-tags hd should drop both hd files");
        const auto no_glob = kept_paths(filter({}, {}, {"dyn*"}));
        check(no_glob.size() == 3, "exclusion globs should match by pattern");
        const auto both = kept_paths(filter({"hd"}, {}, {"chapter*"}));
        check(both.size() == 1 && both[0] == "hd/b.bin",
              "an excluded tag must drop a file that would otherwise be kept");

        // The comma form is what the command line and the config file both carry.
        const auto csv = file_list::detail::split_csv(" core , hd ,,chapter_3 ");
        check(csv.size() == 3 && csv[0] == "core" && csv[2] == "chapter_3",
              "a comma separated list should be trimmed and skip empty entries");

        // And they survive the config parser as ordinary values.
        const fs::path conf = root / "tag-filter.conf";
        write_file(conf, "[pack]\nfile-list = ./tag.txt\ntags = core,hd\n"
                         "tag-prefix = chapter\nexclude-tags = dynamic,anniv*\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("tag filter expansion failed: ") + err).c_str());
        check(last_token_value(out, "--tags") == "core,hd", "tags should reach the parser");
        check(last_token_value(out, "--tag-prefix") == "chapter",
              "tag-prefix should reach the parser");
        check(last_token_value(out, "--exclude-tags") == "dynamic,anniv*",
              "exclude-tags should reach the parser");
    }

    // 6. No --config on the command line is a pure pass-through.
    {
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "gc", "--store", "s", "--threshold", "0.1"},
                          out, trace, err),
              "pass-through failed");
        check(out.size() == 6 && trace.empty(), "pass-through must not rewrite arguments");
    }

    // 7. file-list is resolved relative to the .conf that names it, and only for pack.
    {
        const fs::path conf = root / "deploy/files.conf";
        write_file(conf, "[pack]\nfile-list = ./files_v201.txt\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("file-list expansion failed: ") + err).c_str());
        const std::string expected =
            (root / "deploy" / "files_v201.txt").lexically_normal().string();
        check(last_token_value(out, "--file-list") == expected,
              ("file-list should resolve against the conf directory, got: " +
               last_token_value(out, "--file-list")).c_str());

        // A command line value keeps its cwd-relative meaning.
        check(expand_args({"casvfs_cli", "pack", "--file-list", "./local.txt"}, out, trace, err),
              "file-list pass-through failed");
        check(last_token_value(out, "--file-list") == "./local.txt",
              "command-line file-list must not be rewritten");

        // sync does not accept it, so a shared conf can carry it without leaking through.
        check(expand_args({"casvfs_cli", "sync", "--config", conf.string()}, out, trace, err),
              "sync should skip the pack-only file-list");
        check(!has_token(out, "--file-list"), "file-list must not reach the sync parser");
    }

    // 8. max-pack-size and meta-dir expand cleanly, and meta-dir rebases against the .conf dir.
    {
        const fs::path conf = root / "deploy/meta.conf";
        write_file(conf, "[pack]\nmax-pack-size = 65536\nmeta-dir = ../meta\n[retain]\ncdn = ../cdn\nmeta-dir = ../meta\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("pack meta-dir expansion failed: ") + err).c_str());
        check(last_token_value(out, "--max-pack-size") == "65536",
              "max-pack-size must reach pack");
        check(last_token_value(out, "--meta-dir") == under(conf, "../meta"),
              "meta-dir must rebase against the conf directory for pack");

        std::vector<std::string> rout, rtrace;
        check(expand_args({"casvfs_cli", "retain", "--config", conf.string()}, rout, rtrace, err),
              (std::string("retain meta-dir expansion failed: ") + err).c_str());
        check(last_token_value(rout, "--meta-dir") == under(conf, "../meta"),
              "meta-dir must rebase against the conf directory for retain");
    }

    // 9. Path layout templates live in common.conf (global section), are never rebased against
    //    the config file's directory, reach every layout-aware command, and can be overridden on
    //    the command line.
    {
        const fs::path dir = root / "deploy_layout";
        write_file(dir / "common.conf",
                   "pack-path     = packs/p_<hash>.bin\n"
                   "manifest-path = manifests/m_<hash>.bin\n"
                   "patch-path    = patches/pt_<hash>.bin\n"
                   "release-path  = v<version:0>/release.json\n"
                   "build-path    = v<version:0>/build.conf\n"
                   "md5-path      = digests/v<version:0>.md5.zst\n");
        const fs::path conf = dir / "v100.conf";
        write_file(conf, "include = common.conf\n[pack]\nout = ../cdn\nversion = 100\n");

        for (const char* cmd : {"pack", "make-patch", "retain", "verify", "sync", "plan", "activate"}) {
            std::vector<std::string> out, trace;
            std::string err;
            check(expand_args({"casvfs_cli", cmd, "--config", conf.string()}, out, trace, err),
                  (std::string("layout expansion failed for ") + cmd + ": " + err).c_str());
            check(last_token_value(out, "--pack-path") == "packs/p_<hash>.bin",
                  "pack-path must not be rebased against the config file");
            check(last_token_value(out, "--manifest-path") == "manifests/m_<hash>.bin",
                  "manifest-path must not be rebased against the config file");
            check(last_token_value(out, "--patch-path") == "patches/pt_<hash>.bin",
                  "patch-path must not be rebased against the config file");
            check(last_token_value(out, "--release-path") == "v<version:0>/release.json",
                  "release-path must not be rebased against the config file");
            check(last_token_value(out, "--build-path") == "v<version:0>/build.conf",
                  "build-path must not be rebased against the config file");
            check(last_token_value(out, "--md5-path") == "digests/v<version:0>.md5.zst",
                  "md5-path must not be rebased against the config file");
        }

        // make-patch accepts --max-shards from config (keyless CPAT v4); pack skips it cleanly.
        {
            const fs::path mp_conf = dir / "mp.conf";
            write_file(mp_conf, "[make-patch]\nmax-shards = 16\n");
            std::vector<std::string> out, trace;
            std::string err;
            check(expand_args({"casvfs_cli", "make-patch", "--config", mp_conf.string()},
                              out, trace, err),
                  "make-patch max-shards expansion failed");
            check(last_token_value(out, "--max-shards") == "16",
                  "make-patch must accept max-shards");
        }

        // Unrelated commands (ls, client gc --store) skip the layout entries cleanly.
        {
            std::vector<std::string> out, trace;
            std::string err;
            check(expand_args({"casvfs_cli", "ls", "--config", conf.string()}, out, trace, err),
                  "ls should skip layout options");
            check(!has_token(out, "--pack-path") && !has_token(out, "--manifest-path") &&
                      !has_token(out, "--md5-path"),
                  "layout options must not leak into ls");
        }

        // Command-line override wins over common.conf.
        {
            std::vector<std::string> out, trace;
            std::string err;
            check(expand_args({"casvfs_cli", "pack", "--config", conf.string(),
                               "--pack-path", "alt/<hash>.pak",
                               "--md5-path", "alt_md5/v<version>.zst"}, out, trace, err),
                  "CLI layout override expansion failed");
            check(last_token_value(out, "--pack-path") == "alt/<hash>.pak",
                  "command-line --pack-path must override common.conf");
            check(last_token_value(out, "--md5-path") == "alt_md5/v<version>.zst",
                  "command-line --md5-path must override common.conf");
        }
    }

    // 9b. Retain Mark-Verify-Sweep options (apply, json, verify-hash) expand for retain, and
    //     must NOT leak into pack or the client-side `gc --store`.
    {
        const fs::path conf = root / "deploy/retain_opts.conf";
        write_file(conf,
                   "[retain]\n"
                   "cdn = ../cdn\n"
                   "meta-dir = ../meta\n"
                   "apply = true\n"
                   "json = true\n"
                   "verify-hash = true\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "retain", "--config", conf.string()}, out, trace, err),
              (std::string("retain option expansion failed: ") + err).c_str());
        check(has_token(out, "--apply"), "retain must accept apply");
        check(has_token(out, "--json"), "retain must accept json");
        check(has_token(out, "--verify-hash"), "retain must accept verify-hash");
        check(last_token_value(out, "--cdn") == under(conf, "../cdn"), "retain cdn should rebase");
        check(last_token_value(out, "--meta-dir") == under(conf, "../meta"), "retain meta-dir should rebase");

        // `gc` is the client-side collector and must not inherit any of the CDN-side flags.
        std::vector<std::string> gc_out, gc_trace;
        check(expand_args({"casvfs_cli", "gc", "--store", "./store", "--config", conf.string()},
                          gc_out, gc_trace, err),
              (std::string("gc expansion failed: ") + err).c_str());
        check(!has_token(gc_out, "--apply") && !has_token(gc_out, "--verify-hash") &&
                  !has_token(gc_out, "--json"),
              "client gc must not inherit retain-only options");

        // `pack` must not receive retain-only flags even if placed in global section.
        const fs::path global_conf = root / "deploy/retain_global.conf";
        write_file(global_conf, "apply = true\njson = true\nverify-hash = true\n");
        std::vector<std::string> pack_out, pack_trace;
        check(expand_args({"casvfs_cli", "pack", "--config", global_conf.string()},
                          pack_out, pack_trace, err),
              (std::string("pack skipping retain flags failed: ") + err).c_str());
        check(!has_token(pack_out, "--apply") && !has_token(pack_out, "--json") &&
                  !has_token(pack_out, "--verify-hash"),
              "retain-only flags must not leak into pack");

        // Client `gc --store` must not receive retain-only flags either.
        std::vector<std::string> gc_store_out, gc_store_trace;
        check(expand_args({"casvfs_cli", "gc", "--store", "./s", "--config", global_conf.string()},
                          gc_store_out, gc_store_trace, err),
              (std::string("gc --store skipping retain flags failed: ") + err).c_str());
        check(!has_token(gc_store_out, "--apply") && !has_token(gc_store_out, "--verify-hash"),
              "retain-only flags must not leak into client gc --store");
    }

    // 10. Epoch roll-up patch options expand for pack, do not leak to other commands, and CLI wins.
    {
        const fs::path conf = root / "deploy/rollup.conf";
        write_file(conf,
                   "[pack]\n"
                   "no-patch-rollup = true\n"
                   "patch-rollup-max-steps = 5\n"
                   "patch-rollup-size-ratio = 0.30\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string()}, out, trace, err),
              (std::string("pack rollup option expansion failed: ") + err).c_str());
        check(has_token(out, "--no-patch-rollup"), "no-patch-rollup must reach pack");
        check(last_token_value(out, "--patch-rollup-max-steps") == "5",
              "patch-rollup-max-steps must reach pack");
        check(last_token_value(out, "--patch-rollup-size-ratio") == "0.30",
              "patch-rollup-size-ratio must reach pack");

        // CLI override wins over config.
        std::vector<std::string> ov_out, ov_trace;
        check(expand_args({"casvfs_cli", "pack", "--config", conf.string(),
                           "--patch-rollup-max-steps", "12",
                           "--patch-rollup-size-ratio", "0.40"},
                          ov_out, ov_trace, err),
              "CLI override of rollup options failed");
        check(last_token_value(ov_out, "--patch-rollup-max-steps") == "12",
              "CLI --patch-rollup-max-steps must override config");
        check(last_token_value(ov_out, "--patch-rollup-size-ratio") == "0.40",
              "CLI --patch-rollup-size-ratio must override config");

        // Non-pack commands skip pack-only rollup options cleanly.
        std::vector<std::string> ls_out, ls_trace;
        check(expand_args({"casvfs_cli", "ls", "--config", conf.string()}, ls_out, ls_trace, err),
              "ls should skip pack-only rollup options");
        check(!has_token(ls_out, "--no-patch-rollup") &&
                  !has_token(ls_out, "--patch-rollup-max-steps") &&
                  !has_token(ls_out, "--patch-rollup-size-ratio"),
              "rollup options must not leak into ls");
    }

    // 11. Bare numeric `manifest = <version>` is NOT rebased against the config directory, while
    //     a relative path value still is.
    {
        const fs::path conf = root / "deploy/manifest_ver.conf";
        write_file(conf,
                   "[verify]\n"
                   "cdn = ../cdn\n"
                   "manifest = 201\n"
                   "[plan]\n"
                   "cdn = ../cdn\n"
                   "manifest = ../cdn/manifest/manifest_v0201.bin\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(expand_args({"casvfs_cli", "verify", "--config", conf.string()}, out, trace, err),
              (std::string("verify bare manifest version expansion failed: ") + err).c_str());
        check(last_token_value(out, "--manifest") == "201",
              ("bare numeric manifest must not be rebased, got: " +
               last_token_value(out, "--manifest")).c_str());

        std::vector<std::string> pout, ptrace;
        check(expand_args({"casvfs_cli", "plan", "--config", conf.string()}, pout, ptrace, err),
              (std::string("plan path manifest expansion failed: ") + err).c_str());
        check(last_token_value(pout, "--manifest") ==
                  under(conf, "../cdn/manifest/manifest_v0201.bin"),
              "relative path manifest must still rebase against the conf directory");
    }

    // 12. `prev-manifest` has been removed from CLI config; `channel` reaches version-resolving
    //     commands without rebasing and is skipped for global `retain` / `ls`.
    {
        const fs::path removed = root / "deploy/removed_prev.conf";
        write_file(removed, "[pack]\nprev-manifest = 100\n");
        std::vector<std::string> out, trace;
        std::string err;
        check(!expand_args({"casvfs_cli", "pack", "--config", removed.string()}, out, trace, err),
              "removed option 'prev-manifest' must be rejected");
        check(err.find("unknown option") != std::string::npos,
              ("expected unknown option error for prev-manifest, got: " + err).c_str());

        const fs::path ch_conf = root / "deploy/channel.conf";
        write_file(ch_conf, "channel = android\n");
        for (const char* cmd : {"pack", "verify", "plan", "sync", "activate"}) {
            out.clear(); trace.clear(); err.clear();
            check(expand_args({"casvfs_cli", cmd, "--config", ch_conf.string()}, out, trace, err),
                  (std::string("channel expansion failed for ") + cmd + ": " + err).c_str());
            check(last_token_value(out, "--channel") == "android",
                  (std::string("channel must reach ") + cmd + " verbatim").c_str());
        }
        for (const char* cmd : {"retain", "ls"}) {
            out.clear(); trace.clear(); err.clear();
            check(expand_args({"casvfs_cli", cmd, "--config", ch_conf.string()}, out, trace, err),
                  (std::string("shared channel.conf should skip channel cleanly for ") + cmd).c_str());
            check(!has_token(out, "--channel"),
                  (std::string("channel from shared config must not leak into ") + cmd).c_str());
        }
    }

    fs::remove_all(root);
    std::cout << "[PASS] cli config expansion (env:/file:, include, sections, precedence, errors)\n";
    return 0;
}