// Covers the plugin loader, which is the only part of the transform arrangement that lives in this
// repository. The plugin itself is somebody else's code, so what has to be right here is the
// boundary: what the loader accepts, what it refuses, and how it releases what it took.
//
// Every case runs against a real shared library built for the purpose (tests/dummy_transform.cpp),
// because every interesting failure - a version mismatch, a null vtable entry, an open() that
// fails - is only reachable across a real binary boundary.

#include "transform_plugin.hpp"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::printf("[FAIL] %s\n", what);
        ++g_failures;
    }
}

// Each fixture is built into its own file by the build rules; the names are passed in so the test
// does not hard-code platform suffixes.
struct Fixtures {
    std::string good;          // normal plugin
    std::string missing;       // no casvfs_transform_entry
    std::string null_pointer;  // vtable with a null member
    std::string bad_abi;       // reports casvfs-transform/999
    std::string fail_open;     // open() fails even with no options
};

Fixtures g_fx;

void test_missing_plugin_file() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load("/definitely/not/here/casvfs_transform.dll", "",
                                               reason);
    check(p == nullptr, "a missing plugin file must not load");
    check(reason.find("cannot load") != std::string::npos,
          ("the reason must say the load failed: " + reason).c_str());
}

void test_open_succeeds() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.good, "", reason);
    check(p != nullptr, ("a valid plugin must load: " + reason).c_str());
    if (!p) return;
    check(p->path() == g_fx.good, "the loader must remember which file it loaded");

    // UNCHANGED: bytes are left exactly as they were.
    std::vector<uint8_t> data{'a', 'b', 'c'};
    std::string err;
    check(p->apply("x/y.bin", data, err), "UNCHANGED must report success");
    check(data == std::vector<uint8_t>({'a', 'b', 'c'}),
          "UNCHANGED must not touch the buffer");
    check(p->stats().unchanged.load() == 1, "UNCHANGED must be counted");
    check(p->stats().changed.load() == 0, "UNCHANGED must not count as changed");
}

void test_changed_replaces_bytes() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.good, "upper", reason);
    check(p != nullptr, ("the plugin must open with options: " + reason).c_str());
    if (!p) return;

    std::vector<uint8_t> data{'a', 'B', 'c'};
    std::string err;
    check(p->apply("x/y.bin", data, err), "CHANGED must report success");
    check(data == std::vector<uint8_t>({'A', 'B', 'C'}), "CHANGED must replace the buffer");
    check(p->stats().changed.load() == 1, "CHANGED must be counted");

    // An empty input is legal and must not be special-cased into a crash.
    std::vector<uint8_t> empty;
    check(p->apply("e.bin", empty, err), "an empty file must be accepted");
}

void test_reject_stops_the_run() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.good, "reject", reason);
    check(p != nullptr, ("the plugin must open: " + reason).c_str());
    if (!p) return;

    std::vector<uint8_t> data{'a'};
    std::string err;
    check(!p->apply("bad/file.bin", data, err), "REJECT must report failure");
    check(err.find("bad/file.bin") != std::string::npos,
          ("the error must name the file: " + err).c_str());
    check(err.find("refused on purpose") != std::string::npos,
          ("the error must carry the plugin's message: " + err).c_str());
    check(p->stats().rejected.load() == 1, "REJECT must be counted");
}

void test_internal_error_is_reported_with_its_code() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.good, "error", reason);
    check(p != nullptr, ("the plugin must open: " + reason).c_str());
    if (!p) return;

    std::vector<uint8_t> data{'a'};
    std::string err;
    check(!p->apply("f.bin", data, err), "a negative return must report failure");
    check(err.find("-42") != std::string::npos,
          ("the error must include the code so it can be looked up: " + err).c_str());
}

void test_leak_then_unchanged_is_freed() {
    // A plugin that allocates and then claims UNCHANGED is buggy; the loader must not inherit the
    // leak, because a release calls apply() hundreds of thousands of times.
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.good, "leak-then-unchanged", reason);
    check(p != nullptr, ("the plugin must open: " + reason).c_str());
    if (!p) return;

    for (int i = 0; i < 1000; ++i) {
        std::vector<uint8_t> data{'a'};
        std::string err;
        check(p->apply("f.bin", data, err), "a leaky UNCHANGED must still report success");
    }
    check(p->stats().unchanged.load() == 1000, "every leaky apply must be counted");
}

// The ABI tells a plugin that `err` is writable and NUL-terminated, so a plugin may write to it
// unconditionally. This links a fixture whose open() fails even when no options were passed, which
// is the only way to reach that promise from the no-options path: with a null buffer it either
// crashes outright or loses the message entirely.
void test_open_failure_without_options_still_has_an_error_buffer() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.fail_open, "", reason);
    check(p == nullptr, "an open() failure with no options must not yield a plugin");
    check(reason.find("always fails") != std::string::npos,
          ("the plugin's message must survive the no-options path: " + reason).c_str());

    // The same plugin with options must behave identically - one code path, not two.
    std::string with_opts;
    auto q = casvfs_cli::TransformPlugin::load(g_fx.fail_open, "anything", with_opts);
    check(q == nullptr, "an open() failure must not yield a plugin regardless of options");
    check(with_opts.find("always fails") != std::string::npos,
          ("the plugin's message must survive the options path too: " + with_opts).c_str());
}

void test_open_failure_is_a_load_failure() {
    for (const char* mode : {"fail-open", "fail-open-silent"}) {
        std::string reason;
        auto p = casvfs_cli::TransformPlugin::load(g_fx.good, mode, reason);
        check(p == nullptr, ("an open() failure must not yield a plugin: " + std::string(mode)).c_str());
        check(reason.find(g_fx.good) != std::string::npos,
              ("the reason must name the plugin: " + reason).c_str());
    }

    // The silent variant must still produce a reason rather than an empty string.
    std::string reason;
    (void)casvfs_cli::TransformPlugin::load(g_fx.good, "fail-open-silent", reason);
    check(!reason.empty(), "a plugin that fails without a message must still produce a reason");
}

void test_unterminated_error_buffers_are_safely_terminated() {
    {
        std::string reason;
        auto p = casvfs_cli::TransformPlugin::load(g_fx.good, "fail-open-nonul", reason);
        check(p == nullptr, "fail-open-nonul must fail to load");
        const std::string expected_tail(511, 'E');
        check(reason.find(expected_tail) != std::string::npos,
              "open() non-NUL error buffer must be NUL-terminated at capacity-1");
        check(reason.size() == g_fx.good.size() + 2 + 511,
              "open() non-NUL error buffer must not over-read past the buffer");
    }
    {
        std::string reason;
        auto p = casvfs_cli::TransformPlugin::load(g_fx.good, "reject-nonul", reason);
        check(p != nullptr, ("reject-nonul must open: " + reason).c_str());
        if (!p) return;
        std::vector<uint8_t> data{'a'};
        std::string err;
        check(!p->apply("f.bin", data, err), "reject-nonul must fail");
        const std::string expected_tail(511, 'R');
        check(err == std::string("f.bin: ") + expected_tail,
              "apply() non-NUL error buffer must be NUL-terminated at capacity-1");
    }
}

void test_refuses_a_plugin_without_the_entry_point() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.missing, "", reason);
    check(p == nullptr, "a library without casvfs_transform_entry must not load");
    check(reason.find("casvfs_transform_entry") != std::string::npos,
          ("the reason must name the missing export: " + reason).c_str());
}

void test_refuses_a_null_vtable_member() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.null_pointer, "", reason);
    check(p == nullptr, "a table with a null member must not load");
    check(reason.find("null") != std::string::npos,
          ("the reason must say which problem it is: " + reason).c_str());
}

void test_refuses_a_mismatched_abi() {
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(g_fx.bad_abi, "", reason);
    check(p == nullptr, "a plugin speaking another ABI must not load");
    check(reason.find("ABI") != std::string::npos,
          ("the reason must mention the ABI: " + reason).c_str());
    check(reason.find(CASVFS_TRANSFORM_ABI) != std::string::npos,
          ("the reason must name the version this host speaks: " + reason).c_str());
    check(reason.find("casvfs-transform/999") != std::string::npos,
          ("the reason must name the version the plugin spoke: " + reason).c_str());
}

void test_loads_plugin_from_non_ascii_utf8_directory() {
    namespace fs = std::filesystem;
    const fs::path tmp_dir =
        fs::temp_directory_path() / fs::u8path("casvfs_plugin_\xE4\xB8\xAD\xE6\x96\x87_dir");
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir, ec);
    check(!ec, "non-ASCII temp dir creation must succeed");

    const fs::path src = fs::u8path(g_fx.good);
    const fs::path dst = tmp_dir / src.filename();
    fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
    check(!ec, "copying plugin fixture into non-ASCII dir must succeed");

    const std::string dst_utf8 = dst.u8string();
    std::string reason;
    auto p = casvfs_cli::TransformPlugin::load(dst_utf8, "", reason);
    check(p != nullptr, ("plugin in non-ASCII UTF-8 directory must load: " + reason).c_str());
    p.reset();

    fs::remove_all(tmp_dir, ec);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 6) {
        std::fprintf(stderr,
                     "usage: %s <good> <missing> <null> <badabi> <failopen>\n", argv[0]);
        return 2;
    }
    g_fx.good         = argv[1];
    g_fx.missing      = argv[2];
    g_fx.null_pointer = argv[3];
    g_fx.bad_abi      = argv[4];
    g_fx.fail_open    = argv[5];

    test_missing_plugin_file();
    test_open_succeeds();
    test_changed_replaces_bytes();
    test_reject_stops_the_run();
    test_internal_error_is_reported_with_its_code();
    test_leak_then_unchanged_is_freed();
    test_open_failure_without_options_still_has_an_error_buffer();
    test_open_failure_is_a_load_failure();
    test_unterminated_error_buffers_are_safely_terminated();
    test_refuses_a_plugin_without_the_entry_point();
    test_refuses_a_null_vtable_member();
    test_refuses_a_mismatched_abi();
    test_loads_plugin_from_non_ascii_utf8_directory();

    if (g_failures != 0) {
        std::printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("[PASS] test_transform_plugin\n");
    return 0;
}