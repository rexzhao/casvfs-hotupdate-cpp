// abconv - UnityFS AssetBundle probe / decompressor / uncompressed-rewriter (CLI).
//
// The format work lives in ab_bundle.cpp and is exposed for reuse as ab_rewrite_memory()
// (ab_rewrite.hpp), so the packer's pre-read threads and this CLI share exactly one UnityFS
// implementation. This file only does argument plumbing and file IO; enumeration, scheduling,
// hashing and deleting the sources belong to the caller's script.
//
//   probe    -> compression type, block stats, layout, verdict (read-only)
//   extract  -> the decoded payload stream, no container
//   rewrite  -> the same bundle with every storage block stored raw
//   batch    -> read "in<TAB>out" lines from stdin, one result line each
//
// Wire format reference: Unity 2019.4.25f1 - see ab_bundle.cpp.
//
// Why it exists: the shipped bundles are LZ4HC, and a hot-update pipeline that re-packs them
// wants the decoded bytes; probing first means a script can skip files that are not bundles at
// all (this tree is full of raw .mp3/.zip/.json next to the bundles).
#include <cstdint>
#include <cstdio>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "../src/fs_utf8.hpp"
#include "ab_bundle.hpp"
#include "ab_rewrite.hpp"
#include "utf8_argv.hpp"

namespace {

// fopen()/_fseeki64() take the ANSI code page on Windows, so a path under a non-ASCII
// directory would silently fail to open. `X:/中文/...` reaches here as UTF-8, which is what
// casvfs::fsutf8 is for.
FILE* open_binary_read(const char* utf8Path) {
#if defined(_WIN32)
    const std::wstring wide = casvfs::fsutf8::wide_from_utf8(utf8Path);
    if (wide.empty()) return nullptr;
    return _wfopen(wide.c_str(), L"rb");
#else
    return fopen(utf8Path, "rb");
#endif
}

FILE* open_binary_write(const char* utf8Path) {
#if defined(_WIN32)
    const std::wstring wide = casvfs::fsutf8::wide_from_utf8(utf8Path);
    if (wide.empty()) return nullptr;
    return _wfopen(wide.c_str(), L"wb");
#else
    return fopen(utf8Path, "wb");
#endif
}

// Bundles are read whole: a rewrite needs the input and the output resident anyway, and the
// largest bundle seen in the shipped tree is ~37 MB.
// 64-bit size probes. _ftelli64/_fseeki64 exist only in the MSVC/UCRT headers; a POSIX libc
// has plain ftell/fseek, which are already 64-bit there. glibc rejects the underscore names
// outright, so this has to be spelled per platform rather than aliased.
long long ftell64(FILE* fp) {
#if defined(_WIN32)
    return _ftelli64(fp);
#else
    return static_cast<long long>(ftell(fp));
#endif
}

int fseek64(FILE* fp, long long offset, int origin) {
#if defined(_WIN32)
    return _fseeki64(fp, offset, origin);
#else
    return fseek(fp, static_cast<long>(offset), origin);
#endif
}

bool read_file(const char* utf8Path, std::vector<uint8_t>& out, std::string& err) {
    FILE* fp = open_binary_read(utf8Path);
    if (!fp) {
        err = "cannot open";
        return false;
    }
    if (fseek64(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        err = "cannot seek";
        return false;
    }
    const long long size = ftell64(fp);
    if (size < 0 || fseek64(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        err = "cannot size";
        return false;
    }
    out.resize(size_t(size));
    const bool ok = out.empty() || fread(out.data(), 1, out.size(), fp) == out.size();
    fclose(fp);
    if (!ok) {
        err = "short read";
        out.clear();
    }
    return ok;
}

void remove_path(const char* utf8Path) {
#if defined(_WIN32)
    const std::wstring wide = casvfs::fsutf8::wide_from_utf8(utf8Path);
    if (!wide.empty()) _wremove(wide.c_str());
#else
    remove(utf8Path);
#endif
}

bool write_file(const char* utf8Path, const uint8_t* data, size_t len) {
    FILE* fp = open_binary_write(utf8Path);
    if (!fp) return false;
    const bool ok = len == 0 || fwrite(data, 1, len, fp) == len;
    if (fclose(fp) != 0) return false;
    if (!ok) remove_path(utf8Path);
    return ok;
}

void PrintProbe(const abx::Bundle& b, const char* path) {
    uint64_t plainTotal = 0, compTotal = 0;
    uint32_t formats[8] = {0};
    for (const auto& blk : b.blocks) {
        plainTotal += blk.uncompressedSize;
        compTotal += blk.compressedSize;
        const uint32_t t = blk.Compression();
        if (t < 8) ++formats[t];
    }
    printf("path\t%s\n", path);
    printf("format\tUnityFS\tversion\t%u\trevision\t%s\n", b.version, b.minRevision.c_str());
    printf("flags\t0x%x\tblocksInfoCompression\t%s\tdirectoryCombined\t%d\tinfoAtEnd\t%d\n", b.flags,
           abx::CompressionName(b.BlocksInfoCompression()), int(b.HasDirectory()),
           int(b.HasInfoAtEnd()));
    printf("layout\theader\t%llu\tblocksInfo\t%llu\tsize\t%u\tdataOffset\t%llu\n",
           (unsigned long long)b.headerSize, (unsigned long long)b.blocksInfoOffset,
           b.uncompressedBlocksInfoSize, (unsigned long long)b.dataOffset);
    printf("blocks\t%zu\tplain\t%llu\tcompressed\t%llu\tratio\t%.4f\n", b.blocks.size(),
           (unsigned long long)plainTotal, (unsigned long long)compTotal,
           plainTotal ? double(compTotal) / double(plainTotal) : 0.0);
    for (int i = 0; i < 8; ++i) {
        if (formats[i]) printf("blockfmt\t%s\t%u\n", abx::CompressionName(uint32_t(i)), formats[i]);
    }
    printf("nodes\t%zu\n", b.nodes.size());
    for (const auto& n : b.nodes) {
        printf("node\t%llu\t%llu\t0x%x\t%s\n", (unsigned long long)n.offset,
               (unsigned long long)n.size, n.flags, n.path.c_str());
    }
    printf("verdict\t%s\n", b.AnyCompressedBlock() ? "convertible" : "already-uncompressed");
}

int Usage() {
    fprintf(stderr,
            "abconv -- UnityFS asset bundle probe / uncompressed rewriter (2019.4 format)\n"
            "\n"
            "usage:\n"
            "  abconv probe   <in>                 decide: print compression/layout report\n"
            "  abconv rewrite <in> <out>           decompress + write uncompressed UnityFS\n"
            "  abconv extract <in> <out>           decompress only, dump raw payload stream\n"
            "  abconv batch [rewrite|extract]      read 'in<TAB>out' pairs from stdin\n"
            "options:\n"
            "  --blocksinfo raw|keep   raw = store directory raw, keep = mirror Unity (LZ4HC)\n"
            "\n"
            "batch mode prints one line per job:\n"
            "  OK<TAB>in<TAB>out<TAB>compression<TAB>inBytes<TAB>outBytes\n"
            "  SKIP<TAB>in<TAB>-<TAB>reason\n"
            "  ERR<TAB>in<TAB>-<TAB>reason\n"
            "exit codes: 0 ok, 2 usage, 3 io, 4 not-a-bundle/unsupported, 5 corrupt\n");
    return 2;
}

const char* NameOf(AbRewriteResult r) {
    switch (r) {
        case AbRewriteResult::NotABundle: return "not-a-bundle";
        case AbRewriteResult::AlreadyPlain: return "already-uncompressed";
        case AbRewriteResult::Rewritten: return "rewritten";
        case AbRewriteResult::TooLarge: return "too-large";
        case AbRewriteResult::Unsupported: return "unsupported";
        case AbRewriteResult::Corrupt: return "corrupt";
    }
    return "unknown";
}

// Runs one job. Returns the process/line status code and fills `report` with a batch line.
int RunOne(const char* inPath, const char* outPath, bool rewrite, bool rawBlocksInfo,
           std::string& report) {
    std::vector<uint8_t> input;
    std::string err;
    if (!read_file(inPath, input, err)) {
        report = "ERR\t" + std::string(inPath) + "\t-\t" + err;
        return 3;
    }

    // Same predicate the packer uses, so the CLI and `pack --ab-rewrite` never disagree about
    // what a file is.
    if (!abx::LooksLikeUnityFS(input.data(), input.size())) {
        abx::Bundle ignored;
        std::string perr;
        abx::Parse(input.data(), input.size(), ignored, perr);
        report = "ERR\t" + std::string(inPath) + "\t-\t" + (perr.empty() ? "not a UnityFS bundle" : perr);
        return 4;
    }

    std::vector<uint8_t> output;
    if (rewrite) {
        AbRewriteOptions opt;
        opt.raw_blocks_info = rawBlocksInfo;
        const AbRewriteResult r = ab_rewrite_memory(input.data(), input.size(), opt, output, err);
        if (r == AbRewriteResult::AlreadyPlain) {
            report = "SKIP\t" + std::string(inPath) + "\t-\talready-uncompressed";
            return 0;
        }
        if (r != AbRewriteResult::Rewritten) {
            fprintf(stderr, "error: %s: %s\n", inPath, err.empty() ? NameOf(r) : err.c_str());
            report = "ERR\t" + std::string(inPath) + "\t-\t" + (err.empty() ? NameOf(r) : err);
            return r == AbRewriteResult::Corrupt ? 5 : 4;
        }
    } else {
        abx::Bundle b;
        bool unsupported = false;
        if (!abx::Parse(input.data(), input.size(), b, err, &unsupported)) {
            fprintf(stderr, "error: %s: %s\n", inPath, err.c_str());
            report = "ERR\t" + std::string(inPath) + "\t-\t" + err;
            return 4;
        }
        if (!abx::DecodePayload(input.data(), input.size(), b, output, err)) {
            fprintf(stderr, "error: %s: %s\n", inPath, err.c_str());
            report = "ERR\t" + std::string(inPath) + "\t-\t" + err;
            return 5;
        }
    }

    if (!write_file(outPath, output.data(), output.size())) {
        fprintf(stderr, "error: cannot write %s (parent directory missing?)\n", outPath);
        report = "ERR\t" + std::string(inPath) + "\t-\tcreate-output-failed";
        return 3;
    }

    abx::Bundle stats;
    std::string perr;
    abx::Parse(input.data(), input.size(), stats, perr);
    char tail[96];
    snprintf(tail, sizeof(tail), "%llu\t%llu", (unsigned long long)stats.PlainDataSize(),
             (unsigned long long)output.size());
    report = "OK\t" + std::string(inPath) + "\t" + outPath + "\t" +
             abx::CompressionName(stats.BlocksInfoCompression()) + "\t" + tail;
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
#ifdef _WIN32
    // Keep stdout clean for pipes: LF only, no CRLF translation. Batch output is consumed by
    // awk/cut in the caller's script, and a stray '\r' becomes part of the last field.
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    // Paths arrive as UTF-8 whatever the platform; on Windows the command line is rebuilt from
    // GetCommandLineW (tools/utf8_argv.hpp) so non-ANSI directories survive.
    cli_utf8::Args args = cli_utf8::from_process(argc, argv);
    argc = args.argc();
    argv = args.argv();

    if (argc < 2) return Usage();
    std::string mode = argv[1];
    if (!mode.empty() && mode[0] == '-') mode = mode.substr(mode.size() >= 2 && mode[1] == '-' ? 2 : 1);

    if (mode == "probe" && argc == 3) {
        std::vector<uint8_t> input;
        std::string err;
        if (!read_file(argv[2], input, err)) {
            fprintf(stderr, "error: cannot open %s\n", argv[2]);
            return 3;
        }
        abx::Bundle b;
        if (!abx::Parse(input.data(), input.size(), b, err)) {
            fprintf(stderr, "error: %s: %s\n", argv[2], err.c_str());
            return 4;
        }
        PrintProbe(b, argv[2]);
        return 0;
    }

    if (mode == "rewrite" || mode == "extract") {
        bool rawBlocksInfo = true;  // same default as AbRewriteOptions
        std::vector<const char*> pos;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--blocksinfo") == 0 && i + 1 < argc) {
                rawBlocksInfo = strcmp(argv[++i], "raw") == 0;
            } else {
                pos.push_back(argv[i]);
            }
        }
        if (pos.size() != 2) return Usage();
        std::string report;
        return RunOne(pos[0], pos[1], mode == "rewrite", rawBlocksInfo, report);
    }

    if (mode == "batch") {
        bool rewrite = true;
        bool rawBlocksInfo = true;
        for (int i = 2; i < argc; ++i) {
            std::string m = argv[i];
            if (m == "extract") rewrite = false;
            else if (m == "rewrite") rewrite = true;
            else if (m == "--blocksinfo" && i + 1 < argc) rawBlocksInfo = strcmp(argv[++i], "raw") == 0;
            else return Usage();
        }
        // One line per job, read with std::getline: a fixed 8 KB buffer would silently split an
        // over-long path into two jobs, and the halves would surface as open errors instead of
        // the too-long line the caller actually wrote.
        std::string line;
        while (std::getline(std::cin, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (line.empty() || line[0] == '#') continue;
            const size_t tab = line.find('\t');
            if (tab == std::string::npos) {
                printf("ERR\t%s\t-\tmissing-tab\n", line.c_str());
                fflush(stdout);
                continue;
            }
            std::string report;
            RunOne(line.substr(0, tab).c_str(), line.c_str() + tab + 1, rewrite, rawBlocksInfo,
                   report);
            printf("%s\n", report.c_str());
            fflush(stdout);
        }
        return 0;
    }

    return Usage();
}
