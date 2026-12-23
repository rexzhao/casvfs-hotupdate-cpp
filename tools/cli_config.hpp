#pragma once
// Response-file (`@file`) argv expansion and `env:` / `file:` secret resolution for casvfs_cli.
//
// Any CLI argument starting with `@` (other than a bare `"@"`) is replaced in-place by the
// whitespace-separated flag tokens read from that file — the same model as gcc/clang/curl `@file`.
// There is no separate config schema and no duplicated option table: every token inside an `@file`
// flows straight into the normal CLI flag parsers.
//
// File syntax:
//   - Plain CLI flags and values separated by spaces, tabs, or newlines (UTF-8; optional BOM).
//   - Optional `[section]` headers scope subsequent flags to specific command(s):
//       - Top of file / `[global]` / `[*]`: applies to every command.
//       - `[pack]`: applies only when the command (argv[1]) is `pack`.
//       - `[plan, sync, dump]`: comma-separated list applies to any listed command.
//     This lets an entire project keep all commands' flags in one shared file without maintaining
//     a duplicated option table.
//   - `#` starts a comment to end-of-line (at line start or preceded by whitespace outside quotes).
//   - Single (`'...'`) and double (`"..."`) quotes preserve spaces and `#`. Inside `"..."`, `\"`
//     and `\\` unescape to `"` and `\`; other backslashes stay literal so Windows paths work as-is.
//   - Nested `@other.args` tokens are supported (relative paths resolve next to the referencing file)
//     with cycle and depth guards. Each nested file starts in global scope.
//
// `file:PATH` secrets (`--key 0:file:key.hex`) are resolved later, by each subcommand's own flag
// parser, so PATH is relative to the process working directory - NOT to the `@file` that mentions
// it. Expand-time rewriting cannot fix this without coupling secret resolution to response-file
// expansion, so it is documented instead: put next to your args file and pass `@deploy/prod.args`
// with `--key 0:file:deploy/key.hex`, or use an absolute path.
//
// Header-only so the CLI and its unit test share one implementation.
#include "../src/fs_utf8.hpp"

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace cli_cfg {

namespace detail {

constexpr size_t kMaxArgsFileBytes = 16u * 1024u * 1024u;
constexpr int    kMaxIncludeDepth  = 8;

inline std::string trim(const std::string& s) {
    size_t begin = 0, end = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}

inline std::string read_whole_file(const std::string& path, bool& ok) {
    std::ifstream ifs(casvfs::fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) {
        ok = false;
        return {};
    }
    const std::streamoff sz = ifs.tellg();
    if (sz < 0 || static_cast<uint64_t>(sz) > kMaxArgsFileBytes) {
        ok = false;
        return {};
    }
    ifs.seekg(0, std::ios::beg);
    std::string out(static_cast<size_t>(sz), '\0');
    if (sz > 0 && !ifs.read(&out[0], static_cast<std::streamsize>(sz))) {
        ok = false;
        return {};
    }
    ok = true;
    return out;
}

inline bool parse_section_header(const std::string& trimmed, const std::string& source,
                                 size_t line_no, const std::string& command, bool& out_active,
                                 std::string& err) {
    const size_t close = trimmed.find(']');
    if (close == std::string::npos) {
        err = source + ":" + std::to_string(line_no) + ": malformed section header";
        return false;
    }
    // Allow optional whitespace + `# comment` after `]`.
    const std::string trailing = trim(trimmed.substr(close + 1));
    if (!trailing.empty() && trailing[0] != '#') {
        err = source + ":" + std::to_string(line_no) + ": malformed section header";
        return false;
    }
    const std::string inner = trim(trimmed.substr(1, close - 1));
    if (inner.empty()) {
        err = source + ":" + std::to_string(line_no) + ": empty section header";
        return false;
    }

    bool matched = false;
    size_t start = 0;
    while (start <= inner.size()) {
        const size_t comma = inner.find(',', start);
        const std::string name = trim(comma == std::string::npos
                                          ? inner.substr(start)
                                          : inner.substr(start, comma - start));
        if (name.empty()) {
            err = source + ":" + std::to_string(line_no) + ": empty command in section header";
            return false;
        }
        if (name == "global" || name == "*" || (!command.empty() && name == command)) {
            matched = true;
        }
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    out_active = matched;
    return true;
}

inline bool tokenize_args_text(const std::string& text, const std::string& source,
                               const std::string& command, std::vector<std::string>& out,
                               std::string& err) {
    std::istringstream stream(text);
    std::string raw;
    size_t line_no = 0;
    bool section_active = true;
    while (std::getline(stream, raw)) {
        ++line_no;
        if (line_no == 1 && raw.size() >= 3 &&
            static_cast<unsigned char>(raw[0]) == 0xEFu &&
            static_cast<unsigned char>(raw[1]) == 0xBBu &&
            static_cast<unsigned char>(raw[2]) == 0xBFu) {
            raw.erase(0, 3);
        }
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();

        const std::string trimmed = trim(raw);
        if (trimmed.empty() || trimmed[0] == '#') continue;
        if (trimmed[0] == '[') {
            if (!parse_section_header(trimmed, source, line_no, command, section_active, err)) {
                return false;
            }
            continue;
        }
        if (!section_active) continue;

        size_t i = 0;
        const size_t n = raw.size();
        while (i < n) {
            while (i < n && std::isspace(static_cast<unsigned char>(raw[i]))) ++i;
            if (i >= n) break;
            if (raw[i] == '#') break; // comment to end of line

            std::string tok;
            bool in_single = false;
            bool in_double = false;
            while (i < n) {
                const char c = raw[i];
                if (in_single) {
                    if (c == '\'') {
                        in_single = false;
                        ++i;
                        continue;
                    }
                    tok.push_back(c);
                    ++i;
                    continue;
                }
                if (in_double) {
                    if (c == '"') {
                        in_double = false;
                        ++i;
                        continue;
                    }
                    if (c == '\\' && i + 1 < n && (raw[i + 1] == '"' || raw[i + 1] == '\\')) {
                        tok.push_back(raw[i + 1]);
                        i += 2;
                        continue;
                    }
                    tok.push_back(c);
                    ++i;
                    continue;
                }
                if (std::isspace(static_cast<unsigned char>(c))) break;
                if (c == '\'') {
                    in_single = true;
                    ++i;
                    continue;
                }
                if (c == '"') {
                    in_double = true;
                    ++i;
                    continue;
                }
                tok.push_back(c);
                ++i;
            }
            if (in_single || in_double) {
                err = source + ":" + std::to_string(line_no) + ": unterminated quote";
                return false;
            }
            out.push_back(std::move(tok));
        }
    }
    return true;
}

inline bool expand_file(const std::string& path, const std::string& command,
                        std::vector<std::string>& out, std::set<std::string>& active, int depth,
                        std::string& err) {
    if (depth > kMaxIncludeDepth) {
        err = "response file nesting depth exceeded at " + path;
        return false;
    }
    std::error_code ec;
    const std::filesystem::path native = casvfs::fsutf8::path_from_utf8(path);
    const std::filesystem::path abs_path = std::filesystem::absolute(native, ec).lexically_normal();
    const std::string absolute = ec ? path : casvfs::fsutf8::utf8_from_path(abs_path);

    if (!active.insert(absolute).second) {
        err = "cyclic response file reference: " + path;
        return false;
    }

    bool ok = false;
    const std::string text = read_whole_file(absolute, ok);
    if (!ok) {
        active.erase(absolute);
        err = "cannot read args file: " + path;
        return false;
    }

    std::vector<std::string> tokens;
    if (!tokenize_args_text(text, absolute, command, tokens, err)) {
        active.erase(absolute);
        return false;
    }

    const std::string base_dir =
        casvfs::fsutf8::utf8_from_path(casvfs::fsutf8::path_from_utf8(absolute).parent_path());
    for (auto& tok : tokens) {
        if (tok.size() > 1 && tok[0] == '@') {
            std::string nested = tok.substr(1);
            if (!casvfs::fsutf8::path_from_utf8(nested).is_absolute() && !base_dir.empty()) {
                nested = casvfs::fsutf8::utf8_from_path(
                    (casvfs::fsutf8::path_from_utf8(base_dir) /
                     casvfs::fsutf8::path_from_utf8(nested))
                        .lexically_normal());
            }
            if (!expand_file(nested, command, out, active, depth + 1, err)) {
                active.erase(absolute);
                return false;
            }
            continue;
        }
        out.push_back(std::move(tok));
    }
    active.erase(absolute);
    return true;
}

} // namespace detail

// Resolves `env:NAME` or `file:PATH` secret indirection; plain values pass through verbatim.
// `raw` and `out` may alias.
inline bool resolve_secret(const std::string& raw, std::string& out, std::string& err) {
    if (raw.rfind("env:", 0) == 0) {
        const std::string name = raw.substr(4);
        if (name.empty()) {
            err = "environment variable name is empty";
            return false;
        }
        const char* value = std::getenv(name.c_str());
        if (value == nullptr || *value == '\0') {
            err = "environment variable is empty or unset: " + name;
            return false;
        }
        out = detail::trim(value);
        if (out.empty()) {
            err = "environment variable is empty or unset: " + name;
            return false;
        }
        return true;
    }
    if (raw.rfind("file:", 0) == 0) {
        const std::string path = raw.substr(5);
        if (path.empty()) {
            err = "secret file path is empty";
            return false;
        }
        bool ok = false;
        auto contents = detail::read_whole_file(path, ok);
        if (contents.compare(0, 3, "\xEF\xBB\xBF") == 0) contents.erase(0, 3);
        contents = detail::trim(contents);
        if (!ok) {
            err = "cannot read secret file: " + path;
            return false;
        }
        if (contents.empty()) {
            err = "secret file is empty: " + path;
            return false;
        }
        out = contents;
        return true;
    }
    out = raw;
    return true;
}

// Expands every `@file` argument in `argv` in-place (preserving `argv[0]`).
inline bool expand(int argc, char** argv, std::vector<std::string>& out, std::string& err) {
    out.clear();
    err.clear();
    if (argc <= 0) return true;
    out.emplace_back(argv[0]);

    const std::string command =
        (argc >= 2 && !(argv[1][0] == '@' && argv[1][1] != '\0')) ? std::string(argv[1]) : std::string();

    std::set<std::string> active;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg.size() > 1 && arg[0] == '@') {
            if (!detail::expand_file(arg.substr(1), command, out, active, 0, err)) return false;
            continue;
        }
        out.push_back(arg);
    }
    return true;
}

} // namespace cli_cfg
