#pragma once
// Configuration-file support for the casvfs CLI.
//
// The config file is a build/deploy input, not an asset: it lives next to the
// tooling (one file per release), never inside the resource directory that is
// being packed. It is purely a way to spell out command-line options, so the
// command line always wins and every entry is validated against the option table
// below before it is turned into a token.
//
//   # comment
//   store = ./client_store        # global section: every command
//   [pack]
//   version = 201
//   salt    = file:./secrets/salt_v2.key
//   key     = 0:env:CASVFS_KEY_PUB
//   rule    = event/:20101
//
// Header-only so the CLI tools and the test suite share one parser.
#include <algorithm>
#include "../src/fs_utf8.hpp"
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace cli_cfg {

struct OptionSpec {
    const char* name;      // without the leading "--"
    bool        takes_value;
};

inline const std::vector<OptionSpec>& all_options() {
    static const std::vector<OptionSpec> options = {
        {"in", true},              {"delta-out", true},
        {"out", true},
        {"store", true},
        {"cdn", true},             {"manifest", true},        {"file", true},
        {"old", true},             {"new", true},             {"version", true},
        {"salt", true},            {"salt-id", true},
        {"max-pack-size", true},   {"meta-dir", true},
        {"prev-pack-dir", true},   {"compact-dead-ratio", true},
        {"max-compact-volumes", true}, {"force-compact-all", false},
        {"pack-path", true},       {"manifest-path", true},   {"release-path", true},
        {"build-path", true},      {"patch-path", true},      {"md5-path", true},
        {"key", true},
        {"rule", true},            {"domain-rule", true},     {"prev-manifest", true},
        {"file-list", true},       {"tag", true},             {"tags", true},
        {"tag-prefix", true},      {"exclude-tags", true},    {"status", false},
        {"min", true},             {"avg", true},             {"max", true},
        {"level", true},           {"max-gap", true},         {"max-range", true},
        {"max-vol", true},         {"threshold", true},       {"max-volumes", true},
        {"allow-salt-change", false},   {"activate", false},
        {"progress", false},
        {"read-threads", true},
        {"assume-transform-unchanged", false},
        {"no-patch", false},       {"patch-id", true},        {"reuse-same-version", false},
        {"no-patch-rollup", false}, {"patch-rollup-max-steps", true},
        {"patch-rollup-size-ratio", true},
        {"transform-options", true}, {"transform-dll", true}, {"no-transform", false},
        // make-patch reads two releases and writes the delta; these three name them and
        // bound the result.
        {"patch", true},           {"from", true},
        {"to", true},              {"max-files", true},
        {"delay", true},
        {"keep-manifest", true},   {"locked-key-id", true},
        {"verbose", false},        {"json", false},
        {"apply", false},          {"verify-hash", false},
    };
    return options;
}

// Options each command's parser actually accepts. Must stay in sync with the
// hand-written parsers in casvfs_cli.cpp; an unknown command means "no filter".
inline const std::vector<std::string>* flags_for(const std::string& command) {
    static const std::vector<std::string> pack = {
        "in", "out", "delta-out", "meta-dir", "prev-pack-dir", "version", "salt", "salt-id",
        "max-pack-size", "compact-dead-ratio", "max-compact-volumes", "force-compact-all",
        "allow-salt-change", "key", "rule", "domain-rule",
        "prev-manifest", "file-list", "tags", "tag-prefix", "exclude-tags",
        "min", "avg", "max", "level", "read-threads",
        "assume-transform-unchanged", "no-patch", "patch-id", "reuse-same-version",
        "no-patch-rollup", "patch-rollup-max-steps", "patch-rollup-size-ratio",
        "transform-options", "transform-dll", "no-transform",
        "pack-path", "manifest-path", "release-path", "build-path", "patch-path", "md5-path",
    };
    // make-patch reads two published releases and writes the delta. It packs nothing, so none
    // of pack's input options apply - only the three paths, the identity and the keys.
    // No --cdn: a patch is derived from two manifest files, and every chunk it names already
    // lives in the packs those manifests describe.
    static const std::vector<std::string> make_patch = {
        "from", "to", "out", "patch", "max-files", "level", "key",
        "pack-path", "manifest-path", "release-path", "build-path", "patch-path", "md5-path",
    };
    static const std::vector<std::string> plan = {
        "store", "manifest", "max-gap", "max-range", "verbose", "json", "tag", "exclude-tag",
        "file", "key", "locked-key-id", "seed",
        // --cdn / --meta-dir resolve bare version numbers in --manifest via release json.
        "cdn", "meta-dir", "patch",
        "pack-path", "manifest-path", "release-path", "build-path", "patch-path", "md5-path",
    };
    static const std::vector<std::string> sync = {
        "store", "cdn", "meta-dir", "manifest", "key",
        "max-gap", "max-range", "max-vol", "delay", "tag", "exclude-tag", "file", "patch",
        "locked-key-id", "seed", "activate", "progress",
        "pack-path", "manifest-path", "release-path", "build-path", "patch-path", "md5-path",
    };
    static const std::vector<std::string> dump = {"store", "file", "out", "key"};
    static const std::vector<std::string> ls = {"store", "key", "tag", "exclude-tag", "status",
                                                "seed"};
    // activate takes the manifest by path (or bare version via --cdn/--meta-dir) and the filter.
    static const std::vector<std::string> activate = {"store", "manifest", "cdn", "out", "meta-dir",
                                                      "tag", "exclude-tag", "file", "key", "seed",
                                                      "pack-path", "manifest-path", "release-path",
                                                      "build-path", "patch-path", "md5-path"};
    static const std::vector<std::string> gc = {
        "store", "threshold", "max-volumes", "tag", "exclude-tag", "file", "keep-manifest",
        "key", "seed",
    };
    static const std::vector<std::string> rebuild = {"store"};
    static const std::vector<std::string> inspect = {"manifest", "key"};
    static const std::vector<std::string> retain = {
        "cdn", "out", "meta-dir", "verbose", "apply", "json", "verify-hash",
        "pack-path", "manifest-path", "release-path", "build-path", "patch-path", "md5-path",
    };
    static const std::vector<std::string> verify = {
        "manifest", "cdn", "out", "meta-dir",
        "pack-path", "manifest-path", "release-path", "build-path", "patch-path", "md5-path",
    };
    static const std::vector<std::string> diff = {"old", "new", "min", "avg", "max"};

    if (command == "pack")          return &pack;
    if (command == "make-patch")    return &make_patch;
    if (command == "plan")          return &plan;
    if (command == "sync")          return &sync;
    if (command == "dump")          return &dump;
    if (command == "ls")            return &ls;
    if (command == "activate")      return &activate;
    if (command == "gc")            return &gc;
    if (command == "rebuild-index") return &rebuild;
    if (command == "inspect")       return &inspect;
    if (command == "retain")        return &retain;
    if (command == "verify")        return &verify;
    if (command == "diff-dedup")    return &diff;
    return nullptr;
}

inline const OptionSpec* find_option(const std::string& name) {
    const auto& options = all_options();
    for (const auto& o : options) {
        if (name == o.name) return &o;
    }
    return nullptr;
}

struct Entry {
    std::string section; // empty or "global" = every command
    std::string key;
    std::string value;
    std::string source;  // file the line came from
    size_t      line = 0;
};

namespace detail {

inline std::string trim(const std::string& s) {
    size_t begin = 0, end = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}

constexpr size_t kMaxConfigFileBytes = 16u * 1024u * 1024u;

inline std::string read_whole_file(const std::string& path, bool& ok) {
    std::ifstream ifs(casvfs::fsutf8::path_from_utf8(path), std::ios::binary | std::ios::ate);
    if (!ifs) { ok = false; return {}; }
    const std::streamoff sz = ifs.tellg();
    if (sz < 0 || static_cast<uint64_t>(sz) > kMaxConfigFileBytes) {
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

inline bool parse_lines(const std::string& text, const std::string& source,
                        std::vector<Entry>& out, std::string& err);

inline bool load_with_includes(const std::string& path, std::vector<Entry>& out,
                               std::set<std::string>& visited, int depth,
                               std::string& err) {
    if (depth > 8) {
        err = "config include depth exceeded at " + path;
        return false;
    }
    std::error_code ec;
    const std::string absolute =
        casvfs::fsutf8::utf8_from_path(
            std::filesystem::absolute(casvfs::fsutf8::path_from_utf8(path), ec)
                .lexically_normal());
    if (!visited.insert(absolute).second) return true; // already loaded
    bool ok = false;
    const std::string text = read_whole_file(absolute, ok);
    if (!ok) {
        err = "cannot read config file: " + path;
        return false;
    }
    std::vector<Entry> entries;
    if (!parse_lines(text, absolute, entries, err)) return false;

    const std::string base_dir =
        casvfs::fsutf8::utf8_from_path(
            casvfs::fsutf8::path_from_utf8(absolute).parent_path());
    for (auto& e : entries) {
        if (e.key != "include") {
            out.push_back(std::move(e));
            continue;
        }
        std::string include_path = e.value;
        if (!include_path.empty() &&
            !casvfs::fsutf8::path_from_utf8(include_path).is_absolute()) {
            include_path = casvfs::fsutf8::utf8_from_path(
                casvfs::fsutf8::path_from_utf8(base_dir) / casvfs::fsutf8::path_from_utf8(include_path));
        }
        if (!load_with_includes(include_path, out, visited, depth + 1, err)) return false;
    }
    return true;
}

inline bool parse_lines(const std::string& text, const std::string& source,
                        std::vector<Entry>& out, std::string& err) {
    std::istringstream stream(text);
    std::string section;
    std::string raw;
    size_t line_no = 0;
    while (std::getline(stream, raw)) {
        ++line_no;
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();
        const std::string line = trim(raw);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;

        if (line.front() == '[') {
            if (line.back() != ']') {
                err = source + ":" + std::to_string(line_no) + ": malformed section header";
                return false;
            }
            section = trim(line.substr(1, line.size() - 2));
            if (section == "global") section.clear();
            continue;
        }

        const auto eq = line.find('=');
        if (eq == std::string::npos) {
            err = source + ":" + std::to_string(line_no) + ": expected 'key = value'";
            return false;
        }
        Entry entry;
        entry.section = section;
        entry.key     = trim(line.substr(0, eq));
        std::string value = line.substr(eq + 1);
        // Inline comment: '#' or ';' preceded by whitespace, so a value can still
        // contain those characters (e.g. a path with '#' in it). Without this,
        // "out = ./cdn  # note" would silently become a directory named after the
        // comment.
        for (size_t i = 1; i < value.size(); ++i) {
            const char c = value[i];
            if ((c == '#' || c == ';') && std::isspace(static_cast<unsigned char>(value[i - 1]))) {
                value.resize(i);
                break;
            }
        }
        entry.value   = trim(value);
        entry.source  = source;
        entry.line    = line_no;
        if (entry.key.empty()) {
            err = source + ":" + std::to_string(line_no) + ": empty key";
            return false;
        }
        out.push_back(std::move(entry));
    }
    return true;
}

// "env:NAME" / "file:path" indirection keeps real key material out of the config
// file that is committed next to the release definition.
// `raw` and `out` may alias, so every use of `raw` happens before the assignment.
// base_dir is the directory of the .conf file that declared the secret, so a
// relative file: path means the same thing no matter which working directory the
// tool is started from (include = already resolves this way).
inline bool resolve_secret(const std::string& raw, const std::string& base_dir,
                           std::string& out, std::string& err) {
    if (raw.rfind("env:", 0) == 0) {
        const std::string name = raw.substr(4);
        const char* value = std::getenv(name.c_str());
        if (value == nullptr || *value == '\0') {
            err = "environment variable is empty or unset: " + name;
            return false;
        }
        out = trim(value);
        return true;
    }
    if (raw.rfind("file:", 0) == 0) {
        std::string path = raw.substr(5);
        if (!path.empty() && !base_dir.empty() &&
            !casvfs::fsutf8::path_from_utf8(path).is_absolute()) {
            path = casvfs::fsutf8::utf8_from_path(
                casvfs::fsutf8::path_from_utf8(base_dir) / casvfs::fsutf8::path_from_utf8(path));
        }
        bool ok = false;
        const std::string contents = trim(read_whole_file(path, ok));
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

inline std::string redact(const std::string&) {
    return "****";
}

// Options whose value names a filesystem path. Everything else (tag names, virtual asset
// paths, ids, numbers, and output layout templates like pack-path / manifest-path / release-path /
// build-path / patch-path which are relative to --out / --meta-dir / --cdn rather than to the
// .conf file) must be left alone. Keyed by command because `file` is a virtual path for
// sync/dump but a path to a file list is spelled `file-list` for pack.
inline bool is_path_option(const std::string& command, const std::string& key) {
    if (key == "pack") return false; // never reached; kept for readability
    if (command == "pack") {
        // delta-out is the older spelling of out and names the same directory.
        return key == "in" || key == "out" || key == "delta-out" || key == "meta-dir" ||
               key == "prev-pack-dir" || key == "file-list" || key == "prev-manifest";
    }
    // A path written in a config file is relative to that file, so every option that names one has
    // to be listed here or the value silently stays relative to the caller's working directory.
    if (key == "store" || key == "cdn" || key == "meta-dir") return true;
    if (key == "manifest") return true;      // activate / inspect / plan / sync / verify
    if (key == "out") return true;           // dump destination, retain/verify alias of --cdn
    if (key == "keep-manifest") return true; // gc: a release to protect
    if (key == "patch") return true;         // plan / sync: the hotfix to apply
    if (command == "make-patch") return key == "from" || key == "to";
    if (command == "diff-dedup") return key == "old" || key == "new";
    return false;                             // --file is a virtual asset path
}

inline bool is_absolute_path(const std::string& raw) {
    const std::filesystem::path p = casvfs::fsutf8::path_from_utf8(raw);
    // has_root_name()/has_root_directory() also catch Windows forms like "D:x" and "\\x"
    // as well as a bare root-relative "/x", none of which should be prefixed.
    return p.is_absolute() || p.has_root_name() || p.has_root_directory();
}

// A relative path in a config file is relative to that file, not to the caller's working
// directory: a deploy/v201.conf saying `in = ../../assets_v201` has to mean the same thing
// no matter where the tool is started.
inline std::string rebase_path(const std::string& raw, const std::string& base_dir) {
    if (raw.empty() || base_dir.empty() || is_absolute_path(raw)) return raw;
    return casvfs::fsutf8::utf8_from_path(
        (casvfs::fsutf8::path_from_utf8(base_dir) / casvfs::fsutf8::path_from_utf8(raw))
            .lexically_normal());
}

// A secret written as env:NAME / file:PATH only says where the real value comes
// from, so it can be shown as-is; a literal secret is redacted.
inline std::string redact_secret_segment(const std::string& segment) {
    if (segment.rfind("env:", 0) == 0 || segment.rfind("file:", 0) == 0) return segment;
    return redact(segment);
}

// Left-hand side of a --dump-config trace line. Options that carry a secret print
// the indirection as written or the secret redacted, so the trace can be pasted
// into a log without leaking a salt or an envelope key.
inline std::string display_value(const std::string& key, const std::string& raw) {
    if (key == "salt") return redact_secret_segment(raw);
    if (key == "key") {
        const auto sep = raw.find(':');
        // A key without the <id>: prefix is malformed, but it is still written in
        // a config file as "key = <64 hex>", and the skipped-entry line is printed
        // without ever going through validation. Redact it like any other secret.
        if (sep == std::string::npos) return redact_secret_segment(raw);
        return raw.substr(0, sep + 1) + redact_secret_segment(raw.substr(sep + 1));
    }
    if (key == "domain-rule") {
        // <path_prefix>:<key_id>:<salt>
        const auto first = raw.find(':');
        if (first == std::string::npos) return raw;
        const auto second = raw.find(':', first + 1);
        if (second == std::string::npos) return raw;
        return raw.substr(0, second + 1) + redact_secret_segment(raw.substr(second + 1));
    }
    return raw;
}

// Returns the index just past the ':' that ends the n-th field, or npos.
inline size_t skip_fields(const std::string& value, size_t count) {
    size_t pos = std::string::npos;
    size_t from = 0;
    for (size_t i = 0; i < count; ++i) {
        pos = value.find(':', from);
        if (pos == std::string::npos) return std::string::npos;
        from = pos + 1;
    }
    return from;
}

inline bool tokens_for(const std::string& command, const Entry& entry,
                       std::vector<std::string>& tokens,
                       std::string& rendered, std::string& err) {
    const OptionSpec* spec = find_option(entry.key);
    if (spec == nullptr) {
        err = entry.source + ":" + std::to_string(entry.line) +
              ": unknown option '" + entry.key + "'";
        return false;
    }

    std::string value = entry.value;
    // Secrets written as file:./... are relative to the file that declared them,
    // not to the caller's working directory.
    const std::string entry_base_dir =
        casvfs::fsutf8::utf8_from_path(
            casvfs::fsutf8::path_from_utf8(entry.source).parent_path());
    if (spec->takes_value) {
        if (value.empty()) {
            err = entry.source + ":" + std::to_string(entry.line) +
                  ": option '" + entry.key + "' needs a value";
            return false;
        }
        // Secret indirection is resolved here so the tools only ever see hex.
        if (entry.key == "salt") {
            std::string resolved;
            if (!resolve_secret(value, entry_base_dir, resolved, err)) {
                err = entry.source + ":" + std::to_string(entry.line) + ": " + err;
                return false;
            }
            value = std::move(resolved);
            rendered = "--salt " + redact(value);
        } else if (entry.key == "key") {
            const auto sep = value.find(':');
            if (sep == std::string::npos) {
                err = entry.source + ":" + std::to_string(entry.line) +
                      ": key needs <id>:<64hex|env:NAME|file:path>";
                return false;
            }
            std::string secret;
            if (!resolve_secret(value.substr(sep + 1), entry_base_dir, secret, err)) {
                err = entry.source + ":" + std::to_string(entry.line) + ": " + err;
                return false;
            }
            value = value.substr(0, sep + 1) + secret;
            rendered = "--key " + value.substr(0, sep + 1) + redact(secret);
        } else if (entry.key == "domain-rule") {
            // <path_prefix>:<key_id>:<64hex|env:NAME|file:path>. The salt gets the
            // same indirection support as --key, so it never has to be committed.
            const size_t secret_at = skip_fields(value, 2);
            if (secret_at == std::string::npos || secret_at >= value.size()) {
                err = entry.source + ":" + std::to_string(entry.line) +
                      ": domain-rule needs <prefix>:<key_id>:<64hex|env:NAME|file:path>";
                return false;
            }
            std::string secret;
            if (!resolve_secret(value.substr(secret_at), entry_base_dir, secret, err)) {
                err = entry.source + ":" + std::to_string(entry.line) + ": " + err;
                return false;
            }
            value = value.substr(0, secret_at) + secret;
            rendered = "--domain-rule " + value.substr(0, secret_at) + redact(secret);
        } else if (is_path_option(command, entry.key)) {
            // Every filesystem path in a config file is relative to that file, not to the
            // caller's working directory: `in = ../../assets_v201` has to mean the same
            // thing wherever the tool is started. Command-line arguments keep the usual
            // cwd-relative meaning. --file-list is included here, and --file (a virtual
            // asset path) is not.
            //
            // --prev-manifest and --manifest are the exceptions: both also accept a bare version
            // number, and rebasing "261119" against the config file would turn it into a file name
            // that does not exist, silently defeating the layout lookup.
            if ((entry.key == "prev-manifest" || entry.key == "manifest") && !value.empty() &&
                value.find_first_not_of("0123456789") == std::string::npos) {
                rendered = "--" + entry.key + " " + value;
            } else {
                value = rebase_path(value, entry_base_dir);
                rendered = "--" + entry.key + " " + value;
            }
        } else {
            rendered = "--" + entry.key + " " + value;
        }
        tokens.push_back("--" + entry.key);
        tokens.push_back(std::move(value));
        return true;
    }

    // Value-less flags: only trivially parseable truthy values are accepted.
    std::string flag = entry.value;
    std::transform(flag.begin(), flag.end(), flag.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (flag.empty() || flag == "1" || flag == "true" || flag == "yes" || flag == "on") {
        tokens.push_back("--" + entry.key);
        rendered = "--" + entry.key;
        return true;
    }
    if (flag == "0" || flag == "false" || flag == "no" || flag == "off") {
        rendered = "(disabled by " + entry.source + ")";
        return true;
    }
    err = entry.source + ":" + std::to_string(entry.line) +
          ": option '" + entry.key + "' takes no value";
    return false;
}

} // namespace detail

// Expands every --config argument into the equivalent command-line tokens.
//
// `argv` is the raw process argv (argv[1] is the command). Config-derived tokens
// are inserted after the command and before the user's own arguments, so the
// command line always overrides the file (later scalar wins, list options merge).
// `trace` receives one human-readable line per applied entry for --dump-config.
inline bool expand(int argc, char** argv, std::vector<std::string>& out,
                   std::vector<std::string>& trace, std::string& err) {
    out.clear();
    trace.clear();
    if (argc < 2) {
        for (int i = 0; i < argc; ++i) out.emplace_back(argv[i]);
        return true;
    }
    const std::string command = argv[1];

    std::vector<Entry> entries;
    std::vector<std::string> rest; // user arguments, minus --config pairs
    std::set<std::string> visited;

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--config") {
            if (i + 1 >= argc) {
                err = "missing value for --config";
                return false;
            }
            const std::string path = argv[++i];
            if (!detail::load_with_includes(path, entries, visited, 0, err)) return false;
            continue;
        }
        rest.push_back(arg);
    }

    // `gc` serves both local client store GC (`--store`) and as an alias for CDN `retain`
    // (`--cdn`/`--out`/`--apply`/`--verify-hash`/`--json` without `--store`).
    bool gc_as_retain = false;
    if (command == "gc") {
        bool has_store = false;
        bool has_cdn_flag = false;
        for (const auto& tok : rest) {
            if (tok == "--store") has_store = true;
            if (tok == "--cdn" || tok == "--out" || tok == "--apply" ||
                tok == "--verify-hash" || tok == "--json") {
                has_cdn_flag = true;
            }
        }
        gc_as_retain = has_cdn_flag && !has_store;
    }

    const std::string effective_command = gc_as_retain ? std::string("retain") : command;
    const std::vector<std::string>* supported = flags_for(effective_command);
    out.emplace_back(argv[0]);
    out.emplace_back(command);

    for (const auto& entry : entries) {
        // Typos are rejected for every section, including sections that belong to
        // another command: a misspelled option must never be silently ignored.
        if (find_option(entry.key) == nullptr) {
            err = entry.source + ":" + std::to_string(entry.line) +
                  ": unknown option '" + entry.key + "'";
            return false;
        }
        if (!entry.section.empty() && entry.section != command &&
            !(gc_as_retain && entry.section == "retain")) {
            continue;
        }
        if (supported != nullptr &&
            std::find(supported->begin(), supported->end(), entry.key) == supported->end()) {
            // Not accepted by this command: silently skipped so one file can be
            // shared, but --dump-config still shows the reason.
            trace.push_back(entry.source + ":" + std::to_string(entry.line) + "  [" +
                            (entry.section.empty() ? "global" : entry.section) + "] " +
                            entry.key + " = " + detail::display_value(entry.key, entry.value) +
                            "   (skipped: not accepted by '" +
                            effective_command + "')");
            continue;
        }
        std::vector<std::string> tokens;
        std::string rendered;
        if (!detail::tokens_for(effective_command, entry, tokens, rendered, err)) return false;
        for (auto& token : tokens) out.push_back(std::move(token));
        trace.push_back(entry.source + ":" + std::to_string(entry.line) + "  [" +
                        (entry.section.empty() ? "global" : entry.section) + "] " +
                        entry.key + " = " + detail::display_value(entry.key, entry.value) +
                        "   -> " + rendered);
    }

    for (auto& token : rest) out.push_back(std::move(token));
    return true;
}

} // namespace cli_cfg
